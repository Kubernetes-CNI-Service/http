#!/usr/bin/env python3
"""Fast, read-only regression checks for cross-directory project contracts."""

from __future__ import annotations

from functools import partial
import argparse
import ast
import csv
import contextlib
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import importlib.util
from importlib.machinery import SourceFileLoader
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        spec = importlib.util.spec_from_loader(name, SourceFileLoader(name, str(path)))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(path.parent))   # by value (R-039): the loaded script inserts its own entries at index 0
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


class TemplateContractTests(unittest.TestCase):
    def test_programmatic_setup_checks_restore_commit_before_link_work(self):
        setup = load_module(
            "day0_programmatic_setup_restore_admission",
            ROOT / "DAY0-Prepare/01-a-setup.py",
        )
        with tempfile.TemporaryDirectory(prefix="programmatic-setup-restore-") as name:
            root = Path(name)
            project = root / "DAY0-Prepare" / "restored"
            project.mkdir(parents=True)
            (project / ".finished-source.json").write_text(
                json.dumps({
                    "schema_version": 1, "state": "PREPARED",
                    "source_record": "/offline/Finished-projects/source/record",
                    "project": "source", "record_id": "20260916T083250Z-aaaaaaaaaaaa",
                    "content_sha256": "a" * 64, "include_history": False,
                }, sort_keys=True) + "\n", encoding="ascii",
            )
            with mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 mock.patch.object(setup, "infra_log_root_lock", return_value=contextlib.nullcontext()), \
                 mock.patch.object(setup, "infra_log_pending_state_names", return_value=()), \
                 mock.patch.object(setup, "_rollback_infra_log_migration"), \
                 mock.patch.object(
                     setup, "_setup_impl",
                     side_effect=AssertionError("link transaction entered before restore admission"),
                 ) as impl:
                with self.assertRaises(ValueError):
                    setup.setup(str(project))
                impl.assert_not_called()

    def test_setup_restore_commit_admission_precedes_monitor_and_link_transaction(self):
        setup = load_module(
            "day0_setup_restore_commit_admission", ROOT / "DAY0-Prepare/01-a-setup.py",
        )
        with tempfile.TemporaryDirectory(prefix="setup-restore-admission-") as name:
            root = Path(name)
            day0 = root / "DAY0-Prepare"
            day0.mkdir()
            project = day0 / "restored"
            project.mkdir()
            (project / "01-global.yaml").write_text(
                "project: restored\n"
                "common:\n"
                "  mgmt:\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
                "    ztp:\n"
                "      status: disabled\n",
                encoding="utf-8",
            )
            (project / "02-devices_config.csv").write_text(
                "hostname,type,mac\n", encoding="utf-8",
            )
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n",
                encoding="utf-8",
            )
            receipt_path = project / ".finished-source.json"
            marker_path = project / ".finished-commit.json"
            receipt = {
                "schema_version": 1, "state": "PREPARED",
                "source_record": "/offline/Finished-projects/source/record",
                "project": "source", "record_id": "20260916T083250Z-aaaaaaaaaaaa",
                "content_sha256": "a" * 64, "include_history": False,
            }
            receipt_bytes = (
                json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("ascii")
            identity = project.stat()
            marker = {
                "schema_version": 1, "state": "COMMITTED",
                "receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
                "target_project": project.name,
                "target_dev": identity.st_dev, "target_ino": identity.st_ino,
            }
            marker_bytes = (
                json.dumps(marker, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("ascii")
            args = argparse.Namespace(
                project=str(project), csv_dir=None, p2p_file=None,
                create=False, _server_delegated=False,
                host_role="management-server",
            )
            outside = root / "outside.txt"
            outside.write_bytes(b"outside unchanged\n")

            with mock.patch.object(setup, "HERE", str(day0)), \
                 mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 mock.patch.object(setup, "infra_log_root_lock", return_value=contextlib.nullcontext()), \
                 mock.patch.object(setup, "infra_log_pending_state_names", return_value=()), \
                 mock.patch.object(setup, "_rollback_infra_log_migration"):
                # Neither public entry point may reach its first mutable seam
                # when a visible restore has not committed or its credential
                # is malformed. The mocks prevent any monitor, lock, or link
                # work even when the product is still defective.
                for label, receipt_data, marker_data in (
                    ("prepared", receipt_bytes, None),
                    ("malformed", b"{not-json\n", marker_bytes),
                    ("wrong-directory", receipt_bytes, (
                        json.dumps(dict(marker, target_ino=identity.st_ino + 1),
                                   sort_keys=True, separators=(",", ":")) + "\n"
                    ).encode("ascii")),
                ):
                    with self.subTest(case=label):
                        receipt_path.write_bytes(receipt_data)
                        if marker_data is None:
                            marker_path.unlink(missing_ok=True)
                        else:
                            marker_path.write_bytes(marker_data)
                        with mock.patch.object(
                            setup, "stop_native_ztp_monitors",
                            side_effect=AssertionError("monitor stopped before restore admission"),
                        ) as stop, mock.patch.object(
                            setup, "setup",
                            side_effect=AssertionError("setup entered before restore admission"),
                        ) as enter_setup:
                            with self.assertRaises(ValueError):
                                setup._main_locked(args)
                        stop.assert_not_called()
                        enter_setup.assert_not_called()
                        with mock.patch.object(
                            setup, "_setup_impl",
                            side_effect=AssertionError("link transaction entered before restore admission"),
                        ) as impl:
                            with self.assertRaises(ValueError):
                                setup.setup(str(project))
                        impl.assert_not_called()

                for label, receipt_data, marker_data in (
                    ("committed", receipt_bytes, marker_bytes),
                    ("ordinary", None, None),
                ):
                    with self.subTest(case=label):
                        if receipt_data is None:
                            receipt_path.unlink()
                            marker_path.unlink()
                        else:
                            receipt_path.write_bytes(receipt_data)
                            marker_path.write_bytes(marker_data)
                        with mock.patch.object(setup, "stop_native_ztp_monitors") as stop, \
                             mock.patch.object(setup, "setup") as enter_setup:
                            self.assertEqual(0, setup._main_locked(args))
                        stop.assert_called_once_with(str(root))
                        enter_setup.assert_called_once_with(str(project.resolve()))
                        with mock.patch.object(setup, "_setup_impl", return_value="admitted") as impl:
                            self.assertEqual("admitted", setup.setup(str(project)))
                        impl.assert_called_once_with(str(project), server_delegated=False)
            self.assertEqual(b"outside unchanged\n", outside.read_bytes())

    def test_rehydrated_project_commit_gate_is_bound_and_legacy_safe(self):
        contract = load_module(
            "project_contract_rehydrate_eligibility", ROOT / "tools/project_contract.py",
        )
        with tempfile.TemporaryDirectory(prefix="rehydrate-eligibility-direct-") as name:
            day0 = Path(name) / "DAY0-Prepare"
            day0.mkdir()
            project = day0 / "restored"
            project.mkdir()
            outside = Path(name) / "outside.txt"
            outside.write_bytes(b"outside unchanged\n")

            # Ordinary projects have no restore controls and remain eligible.
            contract.require_project_eligible(project)
            sync_marker = day0.parent / ".sync-code-in-progress"
            sync_marker.write_bytes(b"")
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            sync_marker.unlink()
            sync_marker.symlink_to(outside)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            sync_marker.unlink()
            contract.require_project_eligible(project)
            receipt_path = project / ".finished-source.json"
            ready_path = project / ".finished-commit.ready"
            marker_path = project / ".finished-commit.json"
            receipt = {
                "schema_version": 1,
                "state": "PREPARED",
                "source_record": "/offline/Finished-projects/source/record",
                "project": "source",
                "record_id": "20260916T083250Z-aaaaaaaaaaaa",
                "content_sha256": "a" * 64,
                "include_history": False,
            }
            receipt_bytes = (
                json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("ascii")
            receipt_path.write_bytes(receipt_bytes)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)

            identity = project.stat()
            marker = {
                "schema_version": 1,
                "state": "COMMITTED",
                "receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
                "target_project": "restored",
                "target_dev": identity.st_dev,
                "target_ino": identity.st_ino,
            }
            marker_bytes = (
                json.dumps(marker, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("ascii")
            ready_path.write_bytes(marker_bytes)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            ready_path.unlink()
            marker_path.write_bytes(marker_bytes)
            contract.require_project_eligible(project)
            sync_marker.write_bytes(b"")
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            sync_marker.unlink()
            contract.require_project_eligible(project)

            wrong_inode = dict(marker, target_ino=identity.st_ino + 1)
            marker_path.write_bytes(
                (json.dumps(wrong_inode, sort_keys=True, separators=(",", ":")) + "\n")
                .encode("ascii")
            )
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            marker_path.write_bytes(b"{malformed\n")
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            marker_path.write_bytes(b"x" * 4097)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            marker_path.unlink()
            marker_path.symlink_to(outside)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            marker_path.unlink()
            marker_path.write_bytes(marker_bytes)
            contract.require_project_eligible(project)

            changed = dict(receipt, state="PENDING")
            receipt_path.write_bytes(
                (json.dumps(changed, sort_keys=True, separators=(",", ":")) + "\n")
                .encode("ascii")
            )
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            receipt_path.write_bytes(b"{malformed\n")
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            receipt_path.write_bytes(b"x" * 65537)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            receipt_path.unlink()
            receipt_path.symlink_to(outside)
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            receipt_path.unlink()
            with self.assertRaises(ValueError):
                contract.require_project_eligible(project)
            self.assertEqual(b"outside unchanged\n", outside.read_bytes())

    def test_dynamic_air_firewall_classifier_uses_separator_boundaries(self):
        resolver = load_module(
            "dynamic_air_firewall_boundary_contract",
            ROOT / "ztp/tools/dynamic_air_inventory.py",
        )
        required = (
            "core-fw-01", "edge_fw_2", "fw1", "fw-01", "fw_01",
            "fw", "core-fw", "FW-01", "sw-fw-leaf",
            "fw-01-north", "fw01x",
        )
        excluded = ("spine-fwd-1", "myfwbox", "FWAAA", "fwd", "software-1", "oob.fw.2")
        nodes = {}
        for index, hostname in enumerate(required + excluded, start=1):
            nodes[hostname] = {
                "os": "cumulus-vx-5.16.4",
                "management_interfaces": {"eth0": {
                    "mac_address": f"02:00:00:00:{index // 256:02x}:{index % 256:02x}",
                }},
            }
        with tempfile.TemporaryDirectory() as directory:
            topology = Path(directory) / "boundary-air.json"
            topology.write_text(
                json.dumps({"content": {"nodes": nodes}}), encoding="utf-8",
            )
            classified = {
                item["hostname"]: item["template"]
                for item in resolver.topology_nodes(topology)
            }
        for hostname in required:
            self.assertEqual("fw", classified[hostname], hostname)
        for hostname in excluded:
            self.assertEqual("", classified[hostname], hostname)

    def test_air_non_switch_template_dispatch_renders_up_and_rejects_splitter(self):
        generator = load_module(
            "air_non_switch_template_dispatch_contract",
            ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
        )
        self.assertEqual(
            [{"set": {"interface": {
                "swp1": {"link": {"state": {"up": {}}}, "type": "swp"},
                "swp7": {"link": {"state": {"up": {}}}, "type": "swp"},
            }}}],
            generator._air_template_interface_fragment(
                "fw", {"swp7", "swp1"}, hostname="core-fw-01",
            ),
        )
        self.assertEqual(
            [],
            generator._air_template_interface_fragment(
                "fw", set(), hostname="fw-empty",
            ),
        )
        self.assertEqual(
            [],
            generator._air_template_interface_fragment(
                "oob-leaf", {"swp1"}, hostname="spine-fwd-1",
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            splitter = Path(directory) / "03-splitter.log"
            splitter.write_text(
                "# generated switch splitter inventory\n"
                "leaf01,*,1to4\n"
                "CORE-FW-01,7,1to2\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "core-fw-01.*03-splitter"):
                generator._reject_air_non_switch_splitters(
                    {"core-fw-01": "fw", "leaf01": "oob-leaf"}, splitter,
                )

    def test_standalone_dhcp_guidance_routes_each_runtime_without_mixing(self):
        generator = load_module(
            "dhcp_operator_guidance_contract",
            ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )
        guidance = generator._production_handoff_text()
        self.assertIn("独立生成仅用于开发预览", guidance)
        self.assertIn("DAY0-Prepare/11-load.py", guidance)
        self.assertIn("infra/docker/deploy.sh deploy", guidance)
        self.assertIn("deploy-preloaded <IMAGE_ID>", guidance)
        self.assertIn(
            "没有 source write 且已有运行中的 inactive 控制容器", guidance,
        )
        self.assertNotIn("统一由 DAY0-Prepare/11-load.py", guidance)

    def test_standalone_generator_guidance_returns_to_one_production_transaction(self):
        generator = load_module(
            "operator_guidance_contract",
            ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
        )
        guidance = "\n".join(generator._production_handoff_rows(lambda text="": text))
        self.assertIn("仅用于隔离开发预览", guidance)
        self.assertIn("生产不得逐步", guidance)
        self.assertIn("DAY0-Prepare/11-load.py", guidance)
        self.assertIn("infra/docker/deploy.sh deploy", guidance)
        self.assertIn("deploy-preloaded <IMAGE_ID>", guidance)
        self.assertIn(
            "没有 source write 且已有运行中的 inactive 控制容器", guidance,
        )
        self.assertNotIn(
            "Docker/Supervisor：sudo ./infra/docker/deploy.sh load", guidance,
        )
        self.assertNotIn("systemctl", guidance)

    def test_extra_aaa_users_are_generic_and_reject_unsafe_names(self):
        from tools.cumulus_aaa import extra_aaa_users

        generator = load_module(
            "generic_aaa_user_contract",
            ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
        )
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

        self.assertEqual(
            [{
                "username": "ops-reader",
                "full_name": "Operations: read only #1",
                "hashed_password": "$6$example",
                "role": "nvue-monitor",
            }],
            extra_aaa_users(global_config),
        )

        malicious = {
            "system": {"aaa": {"user": {
                "cumulus": {"hashed-password": "'$6$existing'"},
                "bad-user:\n          injected": {
                    "hashed-password": "$6$example",
                    "role": "system-admin",
                },
            }}}
        }
        with self.assertRaisesRegex(ValueError, "AAA username"):
            extra_aaa_users(malicious)

        templates = ROOT / "ztp/config/cumulus/template/03-templates-j2"
        device_templates = sorted(
            path for path in templates.glob("*.yaml.j2")
            if not path.name.startswith("_")
        )
        self.assertEqual(14, len(device_templates))
        self.assertFalse(os.path.lexists(templates / "_extra_aaa_users.yaml.j2"))
        env = generator.build_env()
        self.assertNotIn("extra_aaa_users", env.globals)
        with mock.patch.object(generator, "_GLOBAL_FILE", str(ROOT / "DAY0-Prepare/template/01-global.yaml")):
            site = generator.load_global("eth")
        site["system"]["aaa"]["user"] = global_config["system"]["aaa"]["user"]
        minimum_users = generator._eth_minimum_for_render(site)[0]["set"]["system"]["aaa"]["user"]
        self.assertEqual(minimum_users["ops-reader"], global_config["system"]["aaa"]["user"]["ops-reader"])
        self.assertEqual(minimum_users["cumulus"]["hashed-password"], "$6$existing")
        for path in device_templates:
            source = path.read_text(encoding="utf-8")
            legacy_customer_user = "vision" + "bay"
            self.assertNotIn(legacy_customer_user, source.casefold(), path.name)
            self.assertNotIn("_extra_aaa_users.yaml.j2", source, path.name)
            with self.subTest(role=path.name):
                device = generator.preprocess_device({
                    "hostname": "EXAMPLE-Leaf01", "template": path.name.removesuffix(".yaml.j2"),
                    "_project_schema_version": 2, "vrfs": [], "has_eth1": False,
                    "eth0_ip": "192.0.2.10/24", "eth0_gw": "192.0.2.1", "lo_ip": "192.0.2.10/32",
                    "bgp_asn": 64512, "system_mac": "02:00:00:00:00:01",
                    "mlag_backup": "192.0.2.11", "mlag_shared_address": "198.51.100.10",
                    "mlag_mac_address": "02:00:00:00:00:02", "mlag_priority": 100,
                })
                # Inspect rendered output (including real Jinja includes) before the minimum is merged.
                raw = env.get_template(path.name).render(d=device, global_=site, g=site)
                system, = [op["set"]["system"] for op in generator._load_generated_yaml(raw) if "set" in op]
                self.assertNotIn("user", system["aaa"])

    def test_public_canonical_templates_are_locked_and_use_safe_examples(self):
        global_config = yaml.safe_load(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
                encoding="utf-8"
            )
        )
        switch_configs = {
            next(iter(entry)): next(iter(entry.values()))
            for entry in global_config["switches"]
        }
        # The source retains one level of YAML quoting. The minimum system
        # must decode it once and serialize a literal locked password.
        self.assertEqual(
            "'*'",
            switch_configs["eth"]["system"]["aaa"]["user"]["cumulus"][
                "hashed-password"
            ],
        )
        generator = load_module(
            "public_template_password_contract",
            ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
        )
        minimum = generator._eth_minimum_for_render(switch_configs["eth"])
        rendered_password = generator._dump_generated_yaml(minimum)
        user = yaml.safe_load(rendered_password)[0]["set"]["system"]["aaa"]["user"]["cumulus"]
        self.assertEqual("*", user["hashed-password"])
        for switch_type in ("ib", "nvl"):
            self.assertEqual(
                "*",
                switch_configs[switch_type]["system"]["aaa"]["user"]["admin"][
                    "password"
                ],
            )

        documentation_networks = tuple(
            ipaddress.ip_network(cidr)
            for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        )
        global_text = (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(
            encoding="utf-8"
        )
        global_addresses = {
            ipaddress.ip_address(value)
            for value in re.findall(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])", global_text)
        }
        self.assertTrue(global_addresses)
        self.assertTrue(
            all(any(address in network for network in documentation_networks)
                for address in global_addresses)
        )
        global_macs = re.findall(
            r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])",
            global_text,
        )
        vrr_base_mac = ":".join(("02", "00", "5e", "01", "00", "00"))
        self.assertTrue(global_macs)
        self.assertTrue(
            all(
                mac.lower().startswith("02:00:")
                or mac.lower() == vrr_base_mac
                for mac in global_macs
            )
        )
        self.assertEqual(
            1,
            sum(mac.lower() == vrr_base_mac for mac in global_macs),
            "the only non-synthetic MAC in the public template is the VRR base",
        )

        with (ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv").open(
            newline="", encoding="utf-8-sig"
        ) as stream:
            subnet_rows = list(csv.DictReader(stream))
        self.assertEqual(3, len(subnet_rows))
        for row in subnet_rows:
            for field in (
                "subnet", "range_start", "range_end", "routers", "ztp_service_ip"
            ):
                address = ipaddress.ip_address(row[field])
                self.assertTrue(
                    any(address in network for network in documentation_networks),
                    (row["shared_network"], field),
                )

        expected_cumulus_default = [{"set": {"system": {
            "aaa": {
                "class": {
                    "nvapply": {
                        "action": "allow",
                        "command-path": {"/": {"permission": "all"}},
                    },
                    "sudo": {
                        "action": "allow",
                        "command-path": {"/": {"permission": "all"}},
                    },
                },
                "role": {"system-admin": {"class": {"nvapply": {}, "sudo": {}}}},
                "user": {"cumulus": {
                    "full-name": "cumulus,,,",
                    "hashed-password": "*",
                    "role": "system-admin",
                }},
            },
            "config": {"auto-save": {"state": "enabled"}},
            "date-time": {"timezone": "Etc/UTC"},
            "dns": {"server": {
                "8.8.8.8": {"vrf": "mgmt"},
            }},
            "ntp": {
                "server": {"ntp.ubuntu.com": {}},
                "state": "enabled",
                "vrf": "mgmt",
            },
        }}}]
        expected_cumulus_5165_default = [{"set": {"system": {
            "aaa": {
                "class": {
                    "nvapply": {
                        "action": "allow",
                        "command-path": {"/": {"permission": "all"}},
                    },
                    "sudo": {
                        "action": "allow",
                        "command-path": {"/": {"permission": "all"}},
                    },
                },
                "role": {"system-admin": {"class": {"nvapply": {}, "sudo": {}}}},
                "user": {"cumulus": {
                    "full-name": "cumulus,,,",
                    "hashed-password": "*",
                    "role": "system-admin",
                }},
            },
            "config": {"auto-save": {"state": "enabled"}},
            "date-time": {"timezone": "Etc/UTC"},
            "dns": {"server": {
                "8.8.8.8": {"vrf": "mgmt"},
            }},
            "ntp": {
                "server": {"ntp.ubuntu.com": {}},
                "state": "enabled",
                "vrf": "mgmt",
            },
        }}}]
        expected_nvos_default = [{"set": {"system": {
            "aaa": {"user": {"admin": {"password": "*"}}},
            "config": {"auto-save": {"state": "enabled"}},
            "date-time": {"timezone": "Etc/UTC"},
            "dns": {"server": {"8.8.8.8": {}}},
            "ntp": {"server": {"ntp.ubuntu.com": {}}},
            "security": {"password-hardening": {"state": "disabled"}},
        }}}]
        expected_defaults = {
            ROOT / "ztp/config/cumulus/default.yaml": expected_cumulus_default,
            ROOT / "ztp/config/cumulus/default_5.16.5.yaml": (
                expected_cumulus_5165_default
            ),
            ROOT / "ztp/config/nvos/default.yaml": expected_nvos_default,
        }
        for path, expected in expected_defaults.items():
            self.assertEqual(
                expected,
                yaml.safe_load(path.read_text(encoding="utf-8")),
                path,
            )

        for key_path in (
            ROOT / "DAY0-Prepare/template/laptop.pub",
            ROOT / "DAY0-Prepare/template/mgmt-server.pub",
        ):
            self.assertEqual(b"", key_path.read_bytes(), key_path)
        binary_placeholders = list(
            (ROOT / "DAY0-Prepare/template").glob("*.bin")
        ) + [ROOT / "DAY0-Prepare/template/p2p.xlsx"]
        self.assertTrue(binary_placeholders)
        for placeholder in binary_placeholders:
            self.assertEqual(0, placeholder.stat().st_size, placeholder)

        for name in ("air-template.json", "air-template-no-oob.json"):
            air_text = (
                ROOT / "DAY0-Prepare/template/p2p-rules" / name
            ).read_text(encoding="utf-8")
            air_addresses = {
                ipaddress.ip_address(value)
                for value in re.findall(
                    r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])",
                    air_text,
                )
            }
            self.assertTrue(
                all(any(address in network for network in documentation_networks)
                    for address in air_addresses),
                name,
            )
            air_macs = re.findall(
                r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])",
                air_text,
            )
            self.assertTrue(air_macs, name)
            self.assertTrue(
                all(mac.lower().startswith("02:00:") for mac in air_macs), name
            )

    def test_infra_common_packages_include_jq(self):
        source = (ROOT / "infra/infra-setup.py").read_text(encoding="utf-8")
        match = re.search(r"^COMMON_PACKAGES = \(([^)]*)\)$", source, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertIn('"jq"', [item.strip() for item in match.group(1).split(",")])
        self.assertIn("self.install_missing(COMMON_PACKAGES,", source)
        shell = (ROOT / "infra/infra-setup.sh").read_text(encoding="utf-8")
        match = re.search(r"^common_packages=\(([^)]*)\)$", shell, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertIn("jq", match.group(1).split())
        self.assertIn('"${common_packages[@]}"', shell)

    def test_public_documentation_boundary_has_safe_entrypoints(self):
        public_paths = (
            ".github/README.md",
            "PUBLIC_REPOSITORY.md",
            "SECURITY.md",
        )
        for relative in public_paths:
            with self.subTest(relative=relative):
                path = ROOT / relative
                self.assertTrue(path.is_file(), relative)
                self.assertTrue(path.read_text(encoding="utf-8").strip(), relative)

        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for relative in (
            "README.md", "USER_MANUAL.md", "DAY0-Prepare/README.md",
            "infra/README.md", "monitor/README.md", "tools/README.md",
        ):
            self.assertIn(f"/{relative}", ignore)

    def test_lldp_analyzer_source_is_deployable_but_runtime_outputs_are_not(self):
        contract = load_module(
            "project_contract_lldp_deploy", ROOT / "tools/project_contract.py",
        )
        self.assertTrue(contract.is_tools_deployable_file(
            "tools/lldp-analyze-tool/analyze_lldp.py"
        ))
        self.assertTrue(contract.is_tools_deployable_file(
            "tools/lldp-analyze-tool/build_report.py"
        ))
        self.assertFalse(contract.is_tools_deployable_file(
            "tools/lldp-analyze-tool/node_modules/pkg/index.js"
        ))
        # I-034 (owner 2026-11-04): 「打包和 sync 都像 lldp-analyze-tool 一样放行
        # ibdiagnet-analyze-tool的代码」; infiniband/monitor/post-collect.py calls it.
        self.assertTrue(contract.is_tools_deployable_file(
            "tools/ibdiagnet-analyze-tool/analyze.py"
        ))
        self.assertNotIn("lldp-analyze-tool/", contract.rsync_excludes())
        # 问题文档 I-034 修法 (2026-11-07 补): the shared rsync patterns stop naming it too.
        self.assertNotIn("ibdiagnet-analyze-tool/", contract.rsync_excludes())

    def test_ib_analyzer_ships_by_upload_and_sync_on_one_file_list(self):
        """I-034 (owner 2026-11-04): the upload package and sync both ship the IB analyzer's code.

        Owner: 「打包和 sync 都像 lldp-analyze-tool 一样放行ibdiagnet-analyze-tool的代码。……我们需要
        保证被调用的脚本都要放行」.  config/port_profiles.csv ships on its own until G14-1 (owner
        2026-11-04, plan B), and the upload package and sync use one data-file list (问题文档 I-034
        修法), so an unlisted data file, the README files, requirements.txt and the setup output
        link stay local on both channels.  O9 (owner 2026-11-07 「同意你的建议。」): neither channel
        ships the two git-tracked P2P template links into the analyzers.
        """
        package = load_module(
            "package_ib_analyzer_shipping", ROOT / "tools/_package_common.py",
        )
        sync = load_module("sync_code_ib_analyzer_shipping", ROOT / "tools/sync-code.py")
        contract = load_module(
            "project_contract_ib_analyzer_shipping", ROOT / "tools/project_contract.py",
        )
        shipped = {
            "tools/ibdiagnet-analyze-tool": {
                "analyze.py", "lib/__init__.py", "lib/topology.py",
                "scripts/validate_ib_topology.py", "config/port_profiles.csv",
            },
            "tools/lldp-analyze-tool": {
                "analyze_lldp.py", "build_report.py", "04-lldp-device-aliases.json",
            },
        }
        local_only = {
            "tools/ibdiagnet-analyze-tool": {
                "README.md", "lib/README.md", "requirements.txt", "config/site-profiles.csv",
            },
            "tools/lldp-analyze-tool": {"README.md", "secrets.json"},
        }
        template_links = {
            "ztp/config/nvos/template/P2P/ibdiagnet-analyze-tool":
                "../../../../../tools/ibdiagnet-analyze-tool",
            "ztp/config/cumulus/template/P2P/lldp-analyze-tool":
                "../../../../../tools/lldp-analyze-tool",
        }
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve() / "http"
            day0 = workspace / "DAY0-Prepare"
            project = day0 / "customer"
            project.mkdir(parents=True)
            (project / "02-devices_config.csv").write_text("hostname\n", encoding="utf-8")
            (day0 / "template").mkdir()
            for name in sync.CODE_DIRECTORIES:
                (workspace / name).mkdir(exist_ok=True)
            (workspace / "requirements-container-top-level.lock").write_text(
                "fixture lock\n", encoding="utf-8",
            )
            for subtree, names in shipped.items():
                for name in names | local_only[subtree]:
                    target = workspace / subtree / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(f"fixture: {name}\n", encoding="utf-8")
            # setup's output links beside the analyzers (ANALYZER_OUTPUT_SPECS)
            (workspace / "tools/ibdiagnet-analyze-tool/99-output-p2p").symlink_to(
                "../../DAY0-Prepare/customer/99-output-p2p",
            )
            for name in ("99-output-p2p", "99-output-monitor"):
                (workspace / "tools/lldp-analyze-tool" / name).symlink_to(
                    f"../../DAY0-Prepare/customer/{name}",
                )
            for link, target in template_links.items():
                (workspace / link).parent.mkdir(parents=True, exist_ok=True)
                (workspace / link).symlink_to(target)

            archive_selected = set(package.deployment_archive_source_paths(workspace))
            with mock.patch.multiple(sync, ROOT=workspace, DAY0=day0), \
                    mock.patch.multiple(
                        sync.project_contract, ROOT=workspace, DAY0=day0,
                        MANIFEST=workspace / "ztp/.setup_manifest",
                    ):
                jobs = {job.label: job for job in sync.build_jobs(project, "/var/www/html")}

            def transmitted(job):
                """Files a local rsync of this exact job sends (what sync-code.py hands rsync)."""
                command = ["rsync", "-a", "--dry-run", "--out-format=%n"]
                for pattern in job.excludes:
                    command += ["--exclude", pattern]
                command += [os.fspath(source) + ("/" if source.is_dir() else "")
                            for source in job.sources]
                command.append(os.fspath(Path(directory) / "destination") + "/")
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertEqual(0, result.returncode, result.stderr)
                return {name for name in result.stdout.splitlines()
                        if name and not name.endswith("/")}

            for subtree, names in shipped.items():
                with self.subTest(channel="upload", subtree=subtree):
                    self.assertEqual(
                        {f"{subtree}/{name}" for name in names},
                        {path for path in archive_selected if path.startswith(subtree + "/")},
                    )
                with self.subTest(channel="sync", subtree=subtree):
                    label = "code:" + subtree   # test_ztp_prefix_runtime_boundary takes jobs by label
                    self.assertIn(label, jobs)
                    self.assertEqual(f"/var/www/html/{subtree}", jobs[label].remote_dir)
                    self.assertEqual(names, transmitted(jobs[label]))
            for link in template_links:
                with self.subTest(template_link=link):
                    self.assertIsNotNone(contract.transfer_exclude_reason(link))
                    self.assertNotIn(
                        link.removeprefix("ztp/"), transmitted(jobs["code:ztp"]),
                    )

    def test_analyzer_virtual_environments_stay_off_tar_sync_and_the_runner(self):
        """review A6 (http dev 2026-11-08): a .venv/ or venv/ inside a deployable analyzer stays local.

        The IB analyzer carries requirements.txt, so a local virtual environment beside the code is
        likely.  Like node_modules (project_contract.NON_DEPLOYMENT_DIR_NAMES), every file below
        either name is left out by the upload package (the real tar filter and the archive selector),
        by sync's analyzer jobs (what a local rsync of each job sends), and by the runner: neither a
        governed source (discover_source_scripts) nor deployment authority (the union of the three
        real selectors deployment_authority_paths combines).  .gitignore already ignores both names.
        """
        package = load_module("package_analyzer_venv", ROOT / "tools/_package_common.py")
        sync = load_module("sync_code_analyzer_venv", ROOT / "tools/sync-code.py")
        activate = load_module("activate_analyzer_venv", ROOT / "infra/docker/activate.py")
        contract = load_module("project_contract_analyzer_venv", ROOT / "tools/project_contract.py")
        runner = load_module("related_runner_analyzer_venv", ROOT / "test_cases/run_related_tests.py")
        code = {
            "tools/ibdiagnet-analyze-tool": {"analyze.py", "lib/topology.py"},
            "tools/lldp-analyze-tool": {"analyze_lldp.py"},
        }
        self.assertEqual(set(code), {f"tools/{name}" for name in contract.DEPLOYABLE_TOOL_SUBTREES})
        environment_files = (
            "pyvenv.cfg", "bin/activate", "bin/pip3.py",
            "lib/python3.9/site-packages/openpyxl/__init__.py",
        )
        local = {
            f"{subtree}/{environment}/{name}"
            for subtree in code for environment in (".venv", "venv") for name in environment_files
        }
        ignored = subprocess.run(
            ["git", "check-ignore", "--no-index", *sorted(local)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(local, set(ignored.stdout.splitlines()), ignored.stderr)

        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve() / "http"
            day0 = workspace / "DAY0-Prepare"
            project = day0 / "customer"
            project.mkdir(parents=True)
            (project / "02-devices_config.csv").write_text("hostname\n", encoding="utf-8")
            (day0 / "template").mkdir()
            for name in set(sync.CODE_DIRECTORIES) | set(activate.IMAGE_SOURCE_SCAN_ROOTS):
                (workspace / name).mkdir(exist_ok=True)
            (workspace / "requirements-container-top-level.lock").write_text(
                "fixture lock\n", encoding="utf-8",
            )
            shipped = {f"{subtree}/{name}" for subtree, names in code.items() for name in names}
            for relative in shipped | local:
                target = workspace / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"fixture: {relative}\n", encoding="utf-8")

            with mock.patch.multiple(
                package, ROOT=workspace, DAY0=day0, MANIFEST=workspace / "ztp/.setup_manifest",
            ):
                archive_filter = package.PackageFilter(
                    project, Path(directory) / "upload.tar.gz",
                    include_images=False, include_apps=False, include_firmware=False,
                    max_file_size=1024 * 1024, day0_all=False, artifact_kind="upload",
                )

            def tar_keeps(relative: str, kind: bytes) -> bool:
                info = tarfile.TarInfo(relative)
                info.type, info.mode, info.size = kind, 0o644, 1 if kind == tarfile.REGTYPE else 0
                return archive_filter(info) is not None

            with mock.patch.multiple(sync, ROOT=workspace, DAY0=day0), \
                    mock.patch.multiple(
                        sync.project_contract, ROOT=workspace, DAY0=day0,
                        MANIFEST=workspace / "ztp/.setup_manifest",
                    ):
                jobs = {job.label: job for job in sync.build_jobs(project, "/var/www/html")}
                sync_root_selected = {
                    path.relative_to(workspace).as_posix()
                    for path in sync.matching_files(workspace, sync.ROOT_CODE_PATTERNS)
                }

            def transmitted(job):
                """Files a local rsync of this exact job sends (what sync-code.py hands rsync)."""
                command = ["rsync", "-a", "--dry-run", "--out-format=%n"]
                for pattern in job.excludes:
                    command += ["--exclude", pattern]
                command += [os.fspath(source) + ("/" if source.is_dir() else "")
                            for source in job.sources]
                command.append(os.fspath(Path(directory) / "destination") + "/")
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertEqual(0, result.returncode, result.stderr)
                return {name for name in result.stdout.splitlines()
                        if name and not name.endswith("/")}

            archive_selected = set(package.deployment_archive_source_paths(workspace))
            governed = set(runner.discover_source_scripts(workspace))
            authority = (sync_root_selected | set(activate.image_source_paths(workspace))
                         | archive_selected)
            for subtree, names in code.items():
                for environment in (".venv", "venv"):
                    with self.subTest(channel="upload directory", path=f"{subtree}/{environment}"):
                        self.assertFalse(tar_keeps(f"{subtree}/{environment}", tarfile.DIRTYPE))
                with self.subTest(channel="upload", subtree=subtree):
                    self.assertEqual(
                        {f"{subtree}/{name}" for name in names},
                        {path for path in archive_selected if path.startswith(subtree + "/")},
                    )
                    self.assertTrue(all(tar_keeps(f"{subtree}/{name}", tarfile.REGTYPE) for name in names))
                with self.subTest(channel="sync", subtree=subtree):
                    self.assertEqual(names, transmitted(jobs["code:" + subtree]))
            for relative in sorted(local):
                with self.subTest(channel="upload file", path=relative):
                    self.assertFalse(tar_keeps(relative, tarfile.REGTYPE))
                    self.assertIsNotNone(contract.transfer_exclude_reason(relative))
            self.assertEqual(set(), local & governed, "runner: governed sources")
            self.assertEqual(set(), local & authority, "runner: deployment authority")
            self.assertTrue(shipped <= governed, "the analyzers' code stays governed")

    def test_every_tracked_ib_analyzer_file_but_docs_and_requirements_is_archive_authority(self):
        # I-034 (owner 2026-11-04): 「我们需要保证被调用的脚本都要放行」.  The analyzer's tracked
        # files are its code, its README files, requirements.txt (pip input, not read at run time)
        # and config/port_profiles.csv, which validate_ib_topology.py reads by default.
        package = load_module(
            "package_ib_analyzer_tracked_authority", ROOT / "tools/_package_common.py",
        )
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--", "tools/ibdiagnet-analyze-tool"],
            cwd=ROOT, capture_output=True, check=False,
        )
        self.assertEqual(0, listed.returncode, listed.stderr)
        tracked = {item.decode("utf-8") for item in listed.stdout.split(b"\0") if item}
        self.assertIn("tools/ibdiagnet-analyze-tool/config/port_profiles.csv", tracked)
        expected = {
            path for path in tracked
            if not Path(path).name.casefold().startswith("readme")
            and path != "tools/ibdiagnet-analyze-tool/requirements.txt"
        }
        selected = set(package.deployment_archive_source_paths(ROOT))
        self.assertEqual(expected, selected & tracked)

    def test_readmes_are_excluded_from_sync_and_shared_transfer_contract(self):
        contract = load_module(
            "project_contract_readme_exclude", ROOT / "tools/project_contract.py",
        )
        sync = load_module("sync_code_readme_exclude", ROOT / "tools/sync-code.py")
        for relative in (
            "README.md",
            "DAY0-Prepare/project/README.txt",
            "tools/lldp-analyze-tool/readme.MD",
        ):
            with self.subTest(relative=relative):
                self.assertEqual(
                    "README documentation", contract.transfer_exclude_reason(relative),
                )
        self.assertFalse(contract.is_tools_deployable_file("tools/README.md"))
        self.assertFalse(contract.is_tools_deployable_file(
            "tools/lldp-analyze-tool/README.md"
        ))
        self.assertIn("[Rr][Ee][Aa][Dd][Mm][Ee]*", contract.rsync_excludes())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("excluded\n", encoding="utf-8")
            (root / "readme.txt").write_text("excluded\n", encoding="utf-8")
            (root / "guide.md").write_text("included\n", encoding="utf-8")
            selected = sync.matching_files(root, ("*.md", "*.txt"))
            self.assertEqual((root / "guide.md",), selected)

    def test_q117_shared_transfer_excludes_only_the_three_exact_monitor_links(self):
        # r1089 WP-9 / Q-117(a): exact workspace path, not a prefix or basename rule.
        contract = load_module(
            "project_contract_q117_transfer", ROOT / "tools/project_contract.py",
        )
        for relative in (
            "ethernet/monitor/99-output-info",
            "infiniband/monitor/99-output-info",
            "nvlink/monitor/99-output-info",
        ):
            with self.subTest(relative=relative):
                self.assertEqual(
                    "local helper-info-collect output link",
                    contract.transfer_exclude_reason(relative),
                )
        for relative in (
            "ethernet/monitor/99-output-info-other",
            "ethernet/monitor/sub/99-output-info",
            "ethernet/monitor/99-output-p2p",
            "ethernet/99-output-info",
            "monitor/99-output-info",
            "ztp/monitor/99-output-info",
        ):
            with self.subTest(relative=relative):
                self.assertIsNone(contract.transfer_exclude_reason(relative))
        self.assertEqual(
            "retired setup link",
            contract.transfer_exclude_reason("monitor/99-output-ufm"),
        )
        self.assertEqual(
            "README documentation",
            contract.transfer_exclude_reason("ethernet/monitor/README.md"),
        )

    def test_q117_family_rsync_jobs_receive_only_the_exact_anchored_monitor_exclusion(self):
        # 04 Q-117(a), WP-9: the new sync rule is limited to /monitor/99-output-info.
        # Build real SyncJobs for an invented tree. Never send a job or discover project credentials.
        families = ("ethernet", "infiniband", "nvlink")
        old_links = {"monitor/99-output-ufm", "ethernet/monitor/99-output-p2p"}
        trap = AssertionError("Q117 job construction must not execute a command or connect")
        with tempfile.TemporaryDirectory(prefix="q117-sync-jobs-") as directory:
            root = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), root.stat().st_uid)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)
            day0 = root / "DAY0-Prepare"
            project = day0 / "synthetic"
            # Real matching_files freezes this nonempty, single-link regular file.
            # A comment-only requirements fixture requires no install or private input.
            lock = root / "requirements-container-top-level.lock"
            lock.write_bytes(b"# synthetic Q117 lock; fixture bytes only\n")
            for relative in (
                "infra", "ztp/monitor", "monitor", "DAY0-Prepare/template",
                "DAY0-Prepare/synthetic", "tools/lldp-analyze-tool",
                "tools/ibdiagnet-analyze-tool",
            ):
                (root / relative).mkdir(parents=True, exist_ok=True)
            for family in families:
                monitor = root / family / "monitor"
                monitor.mkdir(parents=True)
                (monitor / "99-output-info").symlink_to(
                    "../../DAY0-Prepare/activate-project/99-output-info",
                )
                self.assertFalse((monitor / "99-output-info").exists())
                (monitor / "99-output-info-other").touch()
            (root / "ztp/monitor/99-output-info").touch()

            with mock.patch.object(subprocess, "run", side_effect=trap), \
                    mock.patch.object(subprocess, "Popen", side_effect=trap), \
                    mock.patch.object(os, "system", side_effect=trap), \
                    mock.patch("socket.create_connection", side_effect=trap), \
                    mock.patch("socket.socket", side_effect=trap):
                sync = load_module("sync_code_q117_jobs", ROOT / "tools/sync-code.py")
                with mock.patch.multiple(sync, ROOT=root, DAY0=day0), \
                        mock.patch.object(sync, "package_setup_managed_links", return_value=old_links), \
                        mock.patch.object(sync.project_contract, "read_project_input_links", return_value=()) as links:
                    jobs = {
                        job.label: job for job in sync.build_jobs(project, "/synthetic-remote-root")
                    }
                links.assert_called_once_with(project)
            self.assertEqual((lock,), jobs["workspace files"].sources)
            for family in families:
                self.assertEqual((root / family,), jobs[f"code:{family}"].sources)
            self.assertIn("/99-output-ufm", jobs["code:monitor"].excludes)
            self.assertIn("/monitor/99-output-p2p", jobs["code:ethernet"].excludes)
            self.assertIn("/99-output-*/", jobs["project:synthetic"].excludes)
            helper_excludes = {
                label: tuple(pattern for pattern in job.excludes if "99-output-info" in pattern)
                for label, job in jobs.items()
            }
            self.assertEqual(
                {f"code:{family}": ("/monitor/99-output-info",) for family in families},
                {label: patterns for label, patterns in helper_excludes.items() if patterns},
            )
            # Keep the old project/output rules; a second, broad wildcard would
            # silently hide neighbours even with the exact helper rule present.
            for label, expected in {
                "code:ethernet": ["/monitor/99-output-info", "/monitor/99-output-p2p"],
                "code:infiniband": ["/monitor/99-output-info"],
                "code:nvlink": ["/monitor/99-output-info"],
                "code:ztp": [],
                "code:monitor": ["/99-output-ufm"],
                "project:synthetic": ["/99-output-*/"],
            }.items():
                with self.subTest(job=label):
                    self.assertCountEqual(expected, [
                        rule for rule in jobs[label].excludes
                        if "99-output" in rule and not rule.startswith("/config/")
                    ])

    def test_q117_native_tar_members_exclude_only_exact_helper_links(self):
        # 04 Q-117(a), WP-9: exclude only those three paths from the upload tar.
        # Exercise the actual upload archive's member writer/filter without running any entrypoint.
        helper_links = (
            "ethernet/monitor/99-output-info",
            "infiniband/monitor/99-output-info",
            "nvlink/monitor/99-output-info",
        )
        near_names = (
            "ethernet/monitor/99-output-info-other",
            "infiniband/monitor/nested/99-output-info",
            "nvlink/99-output-info",
            "monitor/99-output-info",
            "ztp/monitor/99-output-info",
        )
        old_link = "monitor/99-output-ufm"
        old_output = "DAY0-Prepare/synthetic/99-output-monitor/probe.txt"
        selected_input = "DAY0-Prepare/synthetic/01-global.yaml"
        trap = AssertionError("Q117 archive member regression must not execute or connect")
        with tempfile.TemporaryDirectory(prefix="q117-tar-members-") as directory:
            root = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), root.stat().st_uid)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)
            day0 = root / "DAY0-Prepare"
            project = day0 / "synthetic"
            for relative in (*near_names, old_output, selected_input):
                entry = root / relative
                entry.parent.mkdir(parents=True, exist_ok=True)
                entry.write_bytes(b"synthetic Q117 member\n")
            for relative in (*helper_links, old_link):
                entry = root / relative
                entry.parent.mkdir(parents=True, exist_ok=True)
                missing = day0 / "activate-project" / entry.name
                entry.symlink_to(os.path.relpath(missing, entry.parent))
                self.assertTrue(entry.is_symlink())
                self.assertEqual(missing, entry.resolve(strict=False))
                self.assertFalse(entry.exists())

            with mock.patch.object(subprocess, "run", side_effect=trap), \
                    mock.patch.object(subprocess, "Popen", side_effect=trap), \
                    mock.patch.object(os, "system", side_effect=trap), \
                    mock.patch("socket.create_connection", side_effect=trap), \
                    mock.patch("socket.socket", side_effect=trap):
                package = load_module("package_common_q117_members", ROOT / "tools/_package_common.py")
                with mock.patch.multiple(
                    package, ROOT=root, DAY0=day0, MANIFEST=root / "ztp/.setup_manifest",
                ):
                    package_filter = package.PackageFilter(
                        project, root / "unused-output.tar",
                        include_images=False, include_apps=False, include_firmware=False,
                        max_file_size=4096, day0_all=False, artifact_kind="upload",
                    )
                    output = io.BytesIO()
                    with tarfile.open(
                        fileobj=output, mode="w", dereference=False, format=tarfile.PAX_FORMAT,
                    ) as archive:
                        for source in sorted(root.iterdir()):
                            package._add_reproducible_source(
                                archive, source, f"./{source.name}",
                                package_filter=package_filter, recursive=True,
                            )
                    output.seek(0)
                    with tarfile.open(fileobj=output, mode="r:") as archive:
                        members = {member.name.removeprefix("./"): member for member in archive.getmembers()}

            for relative in (*near_names, selected_input):
                with self.subTest(kept=relative):
                    self.assertIn(relative, members)
                    self.assertTrue(members[relative].isfile())
            self.assertNotIn(old_link, members)
            self.assertNotIn(old_output, members)
            self.assertEqual(set(), set(helper_links) & members.keys())
            self.assertEqual(3, package_filter.reasons.get("local helper-info-collect output link", 0))

    def test_workspace_artifact_scope_is_explicit_and_never_transferred(self):
        contract = load_module(
            "project_contract_root_workspace_exclude",
            ROOT / "tools/project_contract.py",
        )
        for relative in (
            ".git/objects/private",
            "outputs/private-plan.xlsx",
            "cross-review.log",
            ".codex/session.json",
            ".agents/state.json",
            ".claude/settings.local.json",
            ".codex_tmp_analysis/node_modules",
            ".ssh/id_ed25519",
            ".SSH/id_ed25519",
            "infra/.Ssh/id_ed25519",
            "DAY0-Prepare/customer/.ssh/id_ed25519",
        ):
            with self.subTest(root_artifact=relative):
                self.assertIsNotNone(contract.transfer_exclude_reason(relative))

        self.assertIsNone(contract.transfer_exclude_reason(
            "ethernet/outputs/runtime.py"
        ))
        for relative in (
            "ethernet/.git/runtime.py",
            "DAY0-Prepare/customer/.codex/project.json",
            "DAY0-Prepare/customer/.agents/project.json",
            "ztp/config/cumulus/template/.claude/settings.local.json",
            "ethernet/.codex_tmp_component/runtime.py",
        ):
            with self.subTest(nested_metadata=relative):
                self.assertIsNotNone(contract.transfer_exclude_reason(relative))

        excludes = contract.rsync_excludes()
        for pattern in (
            ".git/", ".codex/", ".agents/", ".claude/", ".codex_tmp*/",
            ".[Ss][Ss][Hh]/",
        ):
            with self.subTest(rsync_pattern=pattern):
                self.assertIn(pattern, excludes)
        self.assertNotIn("outputs/", excludes)
        self.assertIsNone(contract.transfer_exclude_reason(".ssh-config/runtime.py"))
        self.assertIsNone(contract.transfer_exclude_reason("infra/my.ssh/runtime.py"))

    def test_root_document_role_policy_is_version_agnostic_and_fail_closed(self):
        contract = load_module(
            "project_contract_root_planning_channels",
            ROOT / "tools/project_contract.py",
        )
        planning_names = (
            "cross-review.log",
            "cross-review_claude.log",
            "cross-review_codex.log",
            "cross-review_future-reviewer.log",
            "request list.log",
            "request list followup.log",
            "v3-dev.log",
            "v3-requirements.md",
            "v3-next-design.md",
            "v4-requirements.md",
            "requirements-v4.md",
            "cross-review-notes.md",
            "release planning notes.md",
            "future-plan.markdown",
        )
        for name in planning_names:
            with self.subTest(root_planning=name):
                self.assertEqual(
                    "local workspace metadata/planning data",
                    contract.transfer_exclude_reason(name),
                )
            with self.subTest(nested_production=name):
                self.assertIsNone(
                    contract.transfer_exclude_reason(f"docs/customer/{name}"),
                )

        transferable = frozenset({
            "AGENTS.md",
            "PUBLIC_REPOSITORY.md",
            "SECURITY.md",
        })
        self.assertEqual(
            transferable,
            contract.ROOT_TRANSFERABLE_DOCUMENT_NAMES,
        )
        for name in transferable:
            with self.subTest(transferable_root_document=name):
                self.assertIsNone(contract.transfer_exclude_reason(name))
                self.assertTrue((ROOT / name).is_file())
                tracked = subprocess.run(
                    ["git", "ls-files", "--error-unmatch", "--", name],
                    cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(0, tracked.returncode, tracked.stderr)
                ignored = subprocess.run(
                    ["git", "check-ignore", "--quiet", "--", name],
                    cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(1, ignored.returncode, ignored.stderr)
        self.assertEqual(
            "private operator documentation",
            contract.transfer_exclude_reason("USER_MANUAL.md"),
        )
        self.assertIsNone(
            contract.transfer_exclude_reason("docs/customer/USER_MANUAL.md"),
        )
        self.assertEqual(
            "README documentation",
            contract.transfer_exclude_reason("README.md"),
        )

    def test_real_ignored_deployment_authority_set_is_empty(self):
        sync = load_module(
            "sync_code_real_ignored_root_set", ROOT / "tools/sync-code.py",
        )
        activate = load_module(
            "activate_real_ignored_root_set", ROOT / "infra/docker/activate.py",
        )
        package = load_module(
            "package_real_ignored_root_set", ROOT / "tools/_package_common.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            subprocess.run(
                ["git", "init", "--quiet"], cwd=workspace, check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            (workspace / ".gitignore").write_bytes(
                (ROOT / ".gitignore").read_bytes()
            )
            for scan_root in activate.IMAGE_SOURCE_SCAN_ROOTS:
                (workspace / scan_root).mkdir(parents=True, exist_ok=True)
            (workspace / "DAY0-Prepare/template").mkdir(parents=True)
            fixtures = (
                ("v3-requirements.md", "private design\n"),
                ("USER_MANUAL.md", "private operator source\n"),
                ("monitor/Issue_Tracker_Template_v1.xlsx", "private workbook\n"),
                ("DAY0-Prepare/template/.DS_Store", "private metadata\n"),
                ("AGENTS.md", "public tracked-shape document\n"),
            )
            for name, payload in fixtures:
                target = workspace / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(payload, encoding="utf-8")
            (workspace / "requirements-container-top-level.lock").write_text(
                "test lock\n", encoding="utf-8",
            )

            ignored_result = subprocess.run(
                [
                    "git", "ls-files", "--others", "--ignored",
                    "--exclude-standard", "-z",
                ],
                cwd=workspace, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(0, ignored_result.returncode, ignored_result.stderr)
            ignored = {
                item.decode("utf-8")
                for item in ignored_result.stdout.split(b"\0") if item
            }
            blockers = {
                "DAY0-Prepare/template/.DS_Store",
                "USER_MANUAL.md",
                "monitor/Issue_Tracker_Template_v1.xlsx",
                "v3-requirements.md",
            }
            self.assertTrue(blockers.issubset(ignored), ignored)

            with mock.patch.object(sync, "ROOT", workspace):
                sync_selected = {
                    path.relative_to(workspace).as_posix()
                    for path in sync.matching_files(
                        workspace, sync.ROOT_CODE_PATTERNS,
                    )
                }
            image_selected = set(activate.image_source_paths(workspace))
            archive_selected = set(
                package.deployment_archive_source_paths(workspace)
            )
            deployment_authority = (
                sync_selected | image_selected | archive_selected
            )
            survivors = ignored & deployment_authority
            if survivors:
                print(
                    "ignored deployment-authority survivors: "
                    + ", ".join(sorted(survivors))
                )
            self.assertEqual(
                set(),
                survivors,
                "no Git-ignored file may survive the union of the three "
                "real deployment selectors",
            )
            self.assertIn("AGENTS.md", deployment_authority)

    def test_deployment_selector_and_transfer_surface_enumerations_are_exact(self):
        runner = load_module(
            "related_runner_deployment_selector_enumeration",
            ROOT / "test_cases/run_related_tests.py",
        )
        expected_selectors = (
            ("tools/sync-code.py", "_impact_sync_selector"),
            ("infra/docker/activate.py", "_impact_image_selector"),
            ("tools/_package_common.py", "_impact_archive_selector"),
        )
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            markers = {
                expected_selectors[0]: workspace / "sync-selector.marker",
                expected_selectors[1]: "image-selector.marker",
                expected_selectors[2]: "archive-selector.marker",
            }
            for marker in markers.values():
                target = marker if isinstance(marker, Path) else workspace / marker
                target.write_text("selector marker\n", encoding="utf-8")

            sync_selector = mock.Mock()
            sync_selector.ROOT_CODE_PATTERNS = ("*.marker",)
            sync_selector.matching_files.return_value = (markers[expected_selectors[0]],)
            image_selector = mock.Mock()
            image_selector.image_source_paths.return_value = (
                markers[expected_selectors[1]],
            )
            archive_selector = mock.Mock()
            archive_selector.deployment_archive_source_paths.return_value = (
                markers[expected_selectors[2]],
            )
            selector_modules = dict(zip(
                expected_selectors,
                (sync_selector, image_selector, archive_selector),
            ))
            measured_selectors = []

            def load_selector(root, relative, module_name):
                self.assertEqual(workspace, root)
                measured_selectors.append((relative, module_name))
                return selector_modules[(relative, module_name)]

            with mock.patch.object(
                runner, "_load_deployment_selector", side_effect=load_selector,
            ):
                selected = runner.deployment_authority_paths(workspace)
            self.assertEqual(list(expected_selectors), measured_selectors)
            self.assertEqual(
                {
                    "sync-selector.marker",
                    "image-selector.marker",
                    "archive-selector.marker",
                },
                selected,
            )

        expected_boundaries = {
            "tools/sync-code.py": {"matching_files.is_deployable"},
            "infra/docker/activate.py": {"image_source_paths"},
            "tools/tar-for-download.py": {
                "create_day0_archive.sanitize_project_archive",
            },
            "tools/_package_common.py": {
                "deployment_archive_source_paths", "PackageFilter.__call__",
            },
        }

        class SharedBoundaryCalls(ast.NodeVisitor):
            def __init__(self):
                self.stack: list[str] = []
                self.calls: set[str] = set()

            def visit_ClassDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_FunctionDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_Call(self, node):
                function = node.func
                name = (
                    function.attr if isinstance(function, ast.Attribute)
                    else function.id if isinstance(function, ast.Name)
                    else ""
                )
                if name == "transfer_exclude_reason":
                    self.calls.add(".".join(self.stack))
                self.generic_visit(node)

        measured = {}
        for relative in expected_boundaries:
            visitor = SharedBoundaryCalls()
            visitor.visit(ast.parse(
                (ROOT / relative).read_text(encoding="utf-8"),
                filename=relative,
            ))
            measured[relative] = visitor.calls
        self.assertEqual(expected_boundaries, measured)

    def test_image_selector_consumes_shared_transfer_boundary(self):
        activate = load_module(
            "activate_shared_transfer_boundary",
            ROOT / "infra/docker/activate.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            for scan_root in activate.IMAGE_SOURCE_SCAN_ROOTS:
                (workspace / scan_root).mkdir(parents=True, exist_ok=True)
            template = workspace / "DAY0-Prepare/template"
            template.mkdir(parents=True)
            fixtures = {
                "DAY0-Prepare/template/.DS_Store": "private metadata\n",
                "DAY0-Prepare/template/p2p.xlsx": "",
                "monitor/Issue_Tracker_Template_v1.xlsx": "private workbook\n",
            }
            for relative, payload in fixtures.items():
                target = workspace / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(payload, encoding="utf-8")

            selected = set(activate.image_source_paths(workspace))
            blockers = {
                "DAY0-Prepare/template/.DS_Store",
                "monitor/Issue_Tracker_Template_v1.xlsx",
            }
            self.assertTrue(blockers.isdisjoint(selected), blockers & selected)
            self.assertIn("DAY0-Prepare/template/p2p.xlsx", selected)

    def test_root_planning_channels_are_rejected_by_sync_and_archive(self):
        sync = load_module(
            "sync_code_root_planning_workflow", ROOT / "tools/sync-code.py",
        )
        package = load_module(
            "package_root_planning_workflow", ROOT / "tools/_package_common.py",
        )
        planning_names = (
            "cross-review_claude.log",
            "cross-review_codex.log",
            "request list.log",
            "v3-dev.log",
            "v3-requirements.md",
            "v4-requirements.md",
            "requirements-v4.md",
            "cross-review-notes.md",
            "release planning notes.md",
        )
        public_names = ("AGENTS.md", "PUBLIC_REPOSITORY.md", "SECURITY.md")
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            for name in (*planning_names, *public_names):
                (workspace / name).write_text(name + "\n", encoding="utf-8")
            (workspace / "requirements-container-top-level.lock").write_text(
                "test lock\n", encoding="utf-8",
            )
            with mock.patch.object(sync, "ROOT", workspace):
                selected = {
                    path.name for path in sync.matching_files(
                        workspace, ("*.md", "*.log"),
                    )
                }
            self.assertEqual(set(public_names), selected)

        package_filter = package.PackageFilter(
            ROOT / "DAY0-Prepare/template",
            Path(tempfile.gettempdir()) / "pub-fix-3-test.tar.gz",
            include_images=False,
            include_apps=False,
            include_firmware=False,
            max_file_size=1024,
        )
        for name in planning_names:
            info = tarfile.TarInfo(name)
            info.size = 1
            with self.subTest(archive=name):
                self.assertIsNone(package_filter(info))
                self.assertEqual(
                    1, package_filter.reasons[
                        "local workspace metadata/planning data"
                    ],
                )
                package_filter.reasons.clear()

    def test_field_reference_artifacts_are_not_sync_runtime_sources(self):
        contract = load_module(
            "project_contract_field_reference_exclude",
            ROOT / "tools/project_contract.py",
        )
        reference_files = (
            "infiniband/bringup/ndr/How to do initial config for IB switches.log",
            "infiniband/bringup/ndr/IB-SW-show-2024-10-15.log",
            "infiniband/bringup/ndr/IB-switches-IP.log",
            "infiniband/bringup/ndr/MLNX-OS_IB_switch_wizard_initialization_quick_guide_EN.docx",
        )
        for relative in reference_files:
            with self.subTest(relative=relative):
                self.assertEqual(
                    "non-code reference artifact",
                    contract.transfer_exclude_reason(relative),
                )
        for relative in (
            "infiniband/bringup/ndr/data-collect-IB.sh",
            "infiniband/bringup/ndr/OS-CPLD-upgrade.sh",
        ):
            with self.subTest(runtime=relative):
                self.assertIsNone(contract.transfer_exclude_reason(relative))

    def test_container_host_runtime_state_is_never_transferred(self):
        contract = load_module(
            "project_contract_container_runtime_exclude",
            ROOT / "tools/project_contract.py",
        )
        runtime_files = (
            "infra/docker/container.env",
            "infra/docker/.env",
            "infra/docker/desired-state.json",
            "infra/docker/runtime-state.json",
        )
        for relative in runtime_files:
            with self.subTest(runtime_file=relative):
                self.assertEqual(
                    "host-specific container runtime",
                    contract.transfer_exclude_reason(relative),
                )

        for relative in (
            "infra/docker/container.env.example",
            "infra/docker/compose.yaml",
            "infra/docker/entrypoint.py",
        ):
            with self.subTest(static_asset=relative):
                self.assertIsNone(contract.transfer_exclude_reason(relative))

        excludes = contract.rsync_excludes()
        for name in (
            "container.env", ".env", "desired-state.json", "runtime-state.json",
        ):
            with self.subTest(rsync_pattern=name):
                self.assertIn(name, excludes)

        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for path in runtime_files:
            self.assertIn(f"/{path}", ignore)

    def test_private_infra_log_receipt_and_atomic_temp_never_transfer(self):
        contract = load_module(
            "project_contract_private_infra_log_state",
            ROOT / "tools/project_contract.py",
        )
        private = (
            "infra/.logs.lock",
            "infra/.logs-migration.json",
            "infra/.logs-migration.ABC123",
        )
        for relative in private:
            with self.subTest(private=relative):
                self.assertEqual(
                    "private infra log migration state",
                    contract.transfer_exclude_reason(relative),
                )
                self.assertTrue(contract.is_image_host_state_path(relative))
        excludes = contract.rsync_excludes()
        self.assertIn(".logs.lock", excludes)
        self.assertIn(".logs-migration.*", excludes)
        for relative in (
            "infra/.logs-migrationx", "infra/.logs-migration",
            "infra/.logs-migration-backup", "infra/.logs-lock",
        ):
            with self.subTest(near_match=relative):
                self.assertIsNone(contract.transfer_exclude_reason(relative))
                self.assertFalse(contract.is_image_host_state_path(relative))

    def test_sync_root_file_selection_uses_shared_transfer_boundary(self):
        sync = load_module(
            "sync_code_root_workspace_exclude", ROOT / "tools/sync-code.py",
        )
        for pattern in (
            ".git/", ".codex/", ".agents/", ".claude/", ".codex_tmp*/",
            ".[Ss][Ss][Hh]/",
        ):
            with self.subTest(sync_rsync_pattern=pattern):
                self.assertIn(pattern, sync.COMMON_EXCLUDES)
        self.assertNotIn("outputs/", sync.COMMON_EXCLUDES)
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            keep = workspace / "deploy.py"
            root_scratch = workspace / ".codex_tmp_generated.py"
            nested_root = workspace / "ethernet"
            nested_scratch = nested_root / ".codex_tmp_component.py"
            nested_outputs = nested_root / "outputs"
            nested_outputs.mkdir(parents=True)
            nested_runtime = nested_outputs / "runtime.py"
            private_directory = workspace / ".Ssh"
            private_directory.mkdir()
            private_key = private_directory / "id_ed25519"
            keep.write_text("pass\n", encoding="utf-8")
            root_scratch.write_text("private\n", encoding="utf-8")
            nested_scratch.write_text("pass\n", encoding="utf-8")
            nested_runtime.write_text("pass\n", encoding="utf-8")
            private_key.write_text("private key sentinel\n", encoding="utf-8")

            with mock.patch.object(sync, "ROOT", workspace):
                self.assertEqual(
                    (keep,), sync.matching_files(workspace, ("*.py",)),
                )
                self.assertEqual(
                    (),
                    sync.matching_files(nested_root, ("*.py",)),
                )
                self.assertEqual(
                    (),
                    sync.matching_files(private_directory, ("*",)),
                )
                self.assertEqual(
                    (nested_runtime,),
                    sync.matching_files(nested_outputs, ("*.py",)),
                )

    def test_existing_project_is_completed_from_template_without_overwrite(self):
        load = load_module("day0_load_template_completion", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            template = root / "template"
            project = root / "project"
            (template / "p2p").mkdir(parents=True)
            (template / "empty-required.pub").touch()
            (template / "p2p/README.txt").write_text("guide\n", encoding="utf-8")
            project.mkdir()
            (project / "customer.txt").write_text("keep\n", encoding="utf-8")
            original = load.TEMPLATE_DIR
            try:
                load.TEMPLATE_DIR = template
                with contextlib.redirect_stdout(io.StringIO()):
                    load.initialize_from_template(project)
            finally:
                load.TEMPLATE_DIR = original
            self.assertEqual("keep\n", (project / "customer.txt").read_text(encoding="utf-8"))
            self.assertTrue((project / "empty-required.pub").is_file())
            self.assertEqual(0, (project / "empty-required.pub").stat().st_size)
            self.assertTrue((project / "p2p").is_dir())

    def test_existing_project_template_dry_run_is_not_reported_as_creation(self):
        load = load_module("day0_load_template_dry_run_log", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            template = root / "template"
            project = root / "project"
            template.mkdir()
            (template / "required.txt").write_text("template\n", encoding="utf-8")
            project.mkdir()
            (project / "customer.txt").write_text("keep\n", encoding="utf-8")
            original = load.TEMPLATE_DIR
            output = io.StringIO()
            try:
                load.TEMPLATE_DIR = template
                with contextlib.redirect_stdout(output):
                    load.initialize_from_template(project, dry_run=True)
            finally:
                load.TEMPLATE_DIR = original
            self.assertIn("[SYNC]", output.getvalue())
            self.assertNotIn("创建项目模板", output.getvalue())
            self.assertFalse((project / "required.txt").exists())

    def test_empty_project_template_dry_run_reports_future_creation(self):
        load = load_module("day0_load_empty_template_dry_run_log", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            template = root / "template"
            project = root / "new-project"
            template.mkdir()
            (template / "required.txt").write_text("template\n", encoding="utf-8")
            original_here = load.HERE
            original_template = load.TEMPLATE_DIR
            output = io.StringIO()
            try:
                load.HERE = root
                load.TEMPLATE_DIR = template
                with contextlib.redirect_stdout(output):
                    result = load.main([str(project), "--dry-run"])
            finally:
                load.HERE = original_here
                load.TEMPLATE_DIR = original_template
            self.assertEqual(2, result)
            self.assertIn("dry-run：实际执行时将创建项目模板", output.getvalue())
            self.assertNotIn("项目模板已创建。", output.getvalue())
            self.assertFalse(project.exists())

    def test_latest_root_versioned_p2p_becomes_stable_root_link(self):
        setup = load_module("day0_setup_versioned_p2p", ROOT / "DAY0-Prepare/01-a-setup.py")
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            older = project / "Customer-P2P-v1.9.xlsx"
            newer = project / "Customer-P2P-v1.10.xlsx"
            older.write_bytes(b"old")
            newer.write_bytes(b"new")
            # Version, not mtime or lexical spelling, is the primary order.
            os.utime(older, (200, 200))
            os.utime(newer, (100, 100))
            (project / "p2p.xlsx").touch()
            old_explicit, old_dry = setup._P2P_FILE, setup._DRY_RUN
            try:
                setup._P2P_FILE = None
                setup._DRY_RUN = False
                selected = setup._select_p2p_source(str(project))
                canonical = setup._ensure_project_p2p_link(str(project), selected)
            finally:
                setup._P2P_FILE, setup._DRY_RUN = old_explicit, old_dry
            self.assertEqual(newer, Path(selected))
            self.assertEqual(project / "p2p.xlsx", Path(canonical))
            self.assertTrue((project / "p2p.xlsx").is_symlink())
            self.assertEqual(newer.resolve(), (project / "p2p.xlsx").resolve())
            self.assertEqual(newer.name, os.readlink(project / "p2p.xlsx"))

    def test_load_passes_root_p2p_basename_to_setup(self):
        load = load_module("day0_load_root_p2p", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(load, "run") as run:
            project = Path(directory) / "project"
            project.mkdir()
            p2p = project / "Customer-P2P-v2.xlsx"
            with zipfile.ZipFile(p2p, "w") as archive:
                archive.writestr("xl/workbook.xml", "<workbook/>")
            (project / "p2p.xlsx").symlink_to(p2p.name)
            with mock.patch.object(load, "active_project", side_effect=[None, project]):
                load.activate_project(project, p2p)
            command = run.call_args.args[0]
            self.assertIn("--p2p-file=Customer-P2P-v2.xlsx", command)
            self.assertIn("--confirm-project-switch", command)

    def test_setup_parser_separates_creation_and_automation_switch_ack(self):
        setup = load_module(
            "day0_setup_explicit_project_actions",
            ROOT / "DAY0-Prepare/01-a-setup.py",
        )
        args = setup._parse_args([
            "--create", "--confirm-project-switch", "new-project",
        ])
        self.assertTrue(args.create)
        self.assertTrue(args.confirm_project_switch)
        self.assertFalse(args.auto_yes)

    def test_load_has_no_entry_dependency_gate_before_auto_infra(self):
        source = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        self.assertNotIn("preflight_runtime_dependencies", source)
        self.assertNotIn("infra_recovery_command", source)
        self.assertNotIn("缺少 load 运行依赖", source)
        self.assertNotIn("load 运行依赖检查", source)

    def test_upload_apps_policy_is_explicit_for_noninteractive_uploads(self):
        upload = load_module("tar_upload_apps_policy", ROOT / "tools/tar-for-upload.py")
        args = argparse.Namespace(
            include_apps=None, dry_run=False, target_os=None, target_arch=None,
        )
        with mock.patch.object(upload.sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "--include-apps"):
                upload.resolve_apps_policy(args)
        args = argparse.Namespace(
            include_apps=None, dry_run=True, target_os=None, target_arch=None,
        )
        with contextlib.redirect_stdout(io.StringIO()):
            upload.resolve_apps_policy(args)
        self.assertFalse(args.include_apps)

    def test_upload_offline_repository_must_match_target_platform(self):
        upload = load_module("tar_upload_platform_policy", ROOT / "tools/tar-for-upload.py")
        args = argparse.Namespace(
            include_apps=True, dry_run=False,
            target_os="ubuntu-22.04", target_arch="amd64",
        )
        with self.assertRaisesRegex(ValueError, "ubuntu-22.04/amd64/Packages.gz"):
            upload.resolve_apps_policy(args)

    def test_upload_rejects_broken_offline_repository_index(self):
        upload = load_module("tar_upload_repo_validation", ROOT / "tools/tar-for-upload.py")
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            with gzip.open(repository / "Packages.gz", "wt", encoding="utf-8") as stream:
                stream.write(
                    "Package: example\nVersion: 1\nArchitecture: amd64\n"
                    "Filename: ./missing.deb\n\n"
                )
            with self.assertRaisesRegex(ValueError, "missing.deb"):
                upload.validate_flat_apt_repository(
                    repository, "ubuntu-24.04/amd64"
                )

    def test_upload_extra_client_platform_requires_offline_apps(self):
        upload = load_module("tar_upload_extra_platform", ROOT / "tools/tar-for-upload.py")
        args = argparse.Namespace(
            include_apps=False, dry_run=False, target_os=None, target_arch=None,
            client_platform=["ubuntu-24.04/arm64"],
        )
        with self.assertRaisesRegex(ValueError, "--client-platform"):
            upload.resolve_apps_policy(args)

    def test_upload_rejects_repository_metadata_for_wrong_os(self):
        upload = load_module("tar_upload_repo_metadata", ROOT / "tools/tar-for-upload.py")
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            stanzas = []
            for package in sorted(upload.REQUIRED_OFFLINE_PACKAGES):
                filename = f"{package}.deb"
                (repository / filename).touch()
                stanzas.append(
                    f"Package: {package}\nVersion: 1\nArchitecture: amd64\n"
                    f"Filename: ./{filename}\n"
                )
            with gzip.open(repository / "Packages.gz", "wt", encoding="utf-8") as stream:
                stream.write("\n".join(stanzas))
            (repository / "repository.meta").write_text(
                "schema_version=1\nos_id=ubuntu\nos_version=22.04\n"
                "architecture=amd64\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "os_version=22.04"):
                upload.validate_flat_apt_repository(
                    repository, "ubuntu-24.04/amd64"
                )

    def test_upload_offline_repository_needs_only_flat_apt_repository(self):
        upload = load_module("tar_upload_no_npm_cache", ROOT / "tools/tar-for-upload.py")
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            stanzas = []
            for package in sorted(upload.REQUIRED_OFFLINE_PACKAGES):
                filename = f"{package}.deb"
                (repository / filename).touch()
                stanzas.append(
                    f"Package: {package}\nVersion: 1\nArchitecture: amd64\n"
                    f"Filename: ./{filename}\n"
                )
            with gzip.open(repository / "Packages.gz", "wt", encoding="utf-8") as stream:
                stream.write("\n".join(stanzas))
            (repository / "repository.meta").write_text(
                "schema_version=1\nos_id=ubuntu\nos_version=24.04\n"
                "architecture=amd64\n",
                encoding="utf-8",
            )
            upload.validate_flat_apt_repository(repository, "ubuntu-24.04/amd64")

    def test_load_auto_infra_precedes_configuration_generation(self):
        source = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        main = source.split("def main(", 1)[1]
        self.assertLess(main.index("prepare_infra("), main.index("generate_configs("))
        self.assertIn('sys.executable, "-B", str(INFRA_DIR / "infra-setup.py"), "--mgmt"', source)

    def test_all_cumulus_lacp_templates_enable_bypass(self):
        templates = ROOT / "ztp/config/cumulus/template/03-templates-j2"
        lacp_templates = []
        for path in sorted(templates.glob("*.yaml.j2")):
            content = path.read_text(encoding="utf-8")
            if "mode: lacp" not in content:
                continue
            lacp_templates.append(path.name)
            self.assertIn(
                "lacp-bypass: enabled",
                content,
                f"{path.name} generates LACP bonds without enabling bypass",
            )
        self.assertTrue(lacp_templates)

    def test_dhcp_shared_network_names_are_unique(self):
        path = ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv"
        with path.open(newline="", encoding="utf-8-sig") as stream:
            names = [row["shared_network"].strip() for row in csv.DictReader(stream)]
        self.assertTrue(all(names))
        self.assertEqual(len(names), len(set(names)))

    def test_all_runtime_output_skeletons_exist(self):
        template = ROOT / "DAY0-Prepare/template"
        expected = {
            "99-output-backup", "99-output-dhcp", "99-output-eth",
            "99-output-ib_nvl", "99-output-infra", "99-output-monitor", "99-output-p2p",
            "99-output-ztp",
        }
        self.assertEqual(expected, {p.name for p in template.glob("99-output-*") if p.is_dir()})
        for directory in expected:
            self.assertTrue((template / directory / ".gitkeep").is_file(), directory)
        for directory in (
            "ndr-upgrade-logs",
            "xdr-initial-setup-logs",
            "xdr-upgrade-logs",
        ):
            self.assertTrue(
                (
                    template
                    / "99-output-ib_nvl/bringup"
                    / directory
                    / ".gitkeep"
                ).is_file(),
                directory,
            )

    def test_monitor_global_is_setup_managed(self):
        setup = load_module("day0_setup_contract", ROOT / "DAY0-Prepare/01-a-setup.py")
        mappings = {(workspace, project) for workspace, project, _ in setup.WORKSPACE_INPUT_MAPPINGS}
        self.assertIn(("monitor/01-global.yaml", "01-global.yaml"), mappings)

    def test_separate_air_inventory_is_fully_retired(self):
        self.assertEqual([], list(ROOT.rglob("02-AIR-devices_config.csv")))
        setup = load_module("day0_setup_unified_inventory", ROOT / "DAY0-Prepare/01-a-setup.py")
        serialized = repr(setup.WORKSPACE_INPUT_MAPPINGS) + repr(setup.MAPPINGS)
        self.assertNotIn("02-AIR-devices_config.csv", serialized)

    def test_ztp_monitor_requires_reachable_environment(self):
        load = load_module("day0_load_ztp_scope", ROOT / "DAY0-Prepare/11-load.py")
        monitor = load_module("day0_ztp_monitor_scope", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        header = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
            "eth1_ip,netmask,eth1_gw,eth1_mac\n"
        )
        rows = (
            "EXAMPLE-Leaf01,eth,oob,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,,,,\n"
            "EXAMPLE-IB01,ib,NA,192.0.2.12,24,192.0.2.1,02:00:00:00:00:12,,,,\n"
            "AIR-EXAMPLE-Leaf01,air,oob,192.0.2.11,24,192.0.2.1,02:00:00:00:01:11,,,,\n"
            "AIR-EXAMPLE-Leaf02,air,oob,192.0.2.13,24,192.0.2.1,02:00:00:00:01:13,,,,\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            inventory = project / "02-devices_config.csv"
            inventory.write_text(header + rows, encoding="utf-8")
            self.assertEqual(
                "air", load.resolve_ztp_monitor_scope(
                    project, "auto", prompt_fn=lambda _: "AIR"
                )
            )
            self.assertEqual("prod", load.resolve_ztp_monitor_scope(project, "prod"))
            read = lambda scope: monitor.read_devices(
                inventory, scope, air_json=project / "missing-air.json",
                dhcp_leases=None,
            )
            self.assertEqual(4, len(read("all")))
            self.assertEqual(2, len(read("prod")))
            self.assertEqual(2, len(read("air")))

            self.assertEqual("air", monitor.parser().parse_args([str(project), "--air"]).scope)
            self.assertEqual("prod", monitor.parser().parse_args([str(project), "--prod"]).scope)
            self.assertEqual(
                "air", monitor.parser().parse_args([str(project), "--type", "air"]).scope
            )
            air_load = load.parse_args([str(project), "--air"])
            prod_load = load.parse_args([str(project), "--prod"])
            self.assertEqual("air", air_load.deployment_scope)
            self.assertEqual("prod", prod_load.deployment_scope)
            self.assertEqual("auto", air_load.ztp_monitor_scope)
            self.assertEqual("auto", prod_load.ztp_monitor_scope)
            self.assertEqual(
                "prod", load.parse_args([str(project), "--type", "prod"]).ztp_monitor_scope
            )

    def test_air_only_topology_nodes_join_active_dhcp_lease_and_ack(self):
        resolver = load_module(
            "dynamic_air_inventory_contract", ROOT / "ztp/tools/dynamic_air_inventory.py",
        )
        monitor = load_module(
            "day0_dynamic_air_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        manual = load_module(
            "manual_dynamic_air_contract", ROOT / "ztp/manual-ztp.py",
        )
        backup = load_module(
            "backup_dynamic_air_contract", ROOT / "ztp/backup/yaml-collect.py",
        )
        html = load_module(
            "monitor_dynamic_air_contract", ROOT / "monitor/generate-monitor-html.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            # R-016 §5.1 (O4 左列): yaml-collect names the AIR project by DAY0-Prepare/activate-project.
            project = Path(directory) / "DAY0-Prepare/site"
            project.mkdir(parents=True)
            (project.parent / "activate-project").symlink_to("site")
            inventory = project / "02-devices_config.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_mac\n"
                "AIR-EXAMPLE-Leaf01,air,oob-leaf,192.0.2.10,24,02:00:00:00:00:10\n",
                encoding="utf-8",
            )
            output = project / "99-output-p2p"
            output.mkdir()
            air_json = output / "p2p-air.json"  # 问题文档 I-031: the producer's fixed name
            air_json.write_text(json.dumps({"content": {"nodes": {
                "AIR-EXAMPLE-Leaf01": {
                    "os": "cumulus-vx-5.16.4",
                    "management_interfaces": {"eth0": {
                        "mac_address": "02:00:00:00:00:10",
                    }},
                },
                "AIR-EXAMPLE-FW01": {
                    "os": "cumulus-vx-5.16.4",
                    "management_interfaces": {"eth0": {
                        "mac_address": "02:00:00:00:00:21",
                    }},
                },
                "AIR-EXAMPLE-FW02": {
                    "os": "cumulus-vx-5.16.4",
                    "management_interfaces": {"eth0": {
                        "mac_address": "02:00:00:00:00:22",
                    }},
                },
                "AIR-EXAMPLE-host": {
                    "os": "ubuntu-24.04",
                    "management_interfaces": {"eth0": {
                        "mac_address": "02:00:00:00:00:23",
                    }},
                },
            }}}), encoding="utf-8")
            leases = project / "dhcpd.leases"
            leases.write_text(
                "lease 192.0.2.20 {\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n"
                "  }\n"
                "lease 192.0.2.20 {\n"
                "  binding state free;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n"
                "  }\n"
                "lease 192.0.2.21 {\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n"
                "  }\n",
                encoding="utf-8",
            )

            dynamic = resolver.dynamic_air_devices(inventory, leases=leases)
            self.assertEqual(["AIR-EXAMPLE-FW01", "AIR-EXAMPLE-FW02"], [d["hostname"] for d in dynamic])
            self.assertEqual("192.0.2.21", dynamic[0]["ip"])
            self.assertEqual("fw", dynamic[0]["template"])
            self.assertEqual("", dynamic[1]["ip"])

            devices = monitor.read_devices(inventory, "air", dhcp_leases=leases)
            self.assertEqual(3, len(devices))
            fw = {device["hostname"]: device for device in devices if device.get("dynamic_dhcp")}
            self.assertEqual(["192.0.2.21"], fw["AIR-EXAMPLE-FW01"]["ssh_ips"])
            self.assertEqual([], fw["AIR-EXAMPLE-FW02"]["ssh_ips"])
            events = monitor.parse_dhcp(
                "2026-08-30T17:00:00+08:00 DHCPACK on 192.0.2.22 "
                "to 02:00:00:00:00:22 via eth0\n"
            )
            monitor.apply_dynamic_dhcp_addresses(devices, events)
            self.assertEqual("192.0.2.22", fw["AIR-EXAMPLE-FW02"]["ip"])
            self.assertEqual("dhcp-event", fw["AIR-EXAMPLE-FW02"]["address_source"])

            manual_devices = manual.read_devices(inventory, dhcp_leases=leases)
            manual_fw = {
                device["hostname"]: device
                for device in manual_devices if device.get("dynamic_dhcp")
            }
            self.assertEqual([("192.0.2.21", "eth0")], manual_fw["AIR-EXAMPLE-FW01"]["candidates"])
            self.assertEqual([], manual_fw["AIR-EXAMPLE-FW02"]["candidates"])
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = manual.main([
                    "-p", str(project), "--dhcp-leases", str(leases),
                    "--dry-run", "AIR-EXAMPLE-FW02",
                ])
            self.assertEqual(2, rc)
            self.assertIn("尚无可用 SSH 地址", stderr.getvalue())
            self.assertNotIn("没有匹配", stderr.getvalue())

            runner = project / "runner"
            runner.mkdir()
            inventory_link = runner / "02-devices_config.csv"
            inventory_link.symlink_to(inventory)
            with mock.patch.object(backup, "HTTP_ROOT", directory):
                backup_devices, backup_warnings = backup.load_dynamic_air_backup_devices(
                    inventory_link, leases,
                )
            self.assertEqual(["AIR-EXAMPLE-FW01"], [d["hostname"] for d in backup_devices])
            self.assertTrue(backup_devices[0]["dynamic_dhcp"])
            self.assertTrue(any("AIR-EXAMPLE-FW02" in warning for warning in backup_warnings))

            report_dir = project / "ztp-status" / "20260830_170000"
            report_dir.mkdir(parents=True)
            (report_dir / "report.json").write_text(json.dumps({
                "project": "dynamic", "generated_at": "2026-08-30T17:00:00+08:00",
                "devices": [{
                    "hostname": "AIR-EXAMPLE-FW01", "type": "air", "template": "fw",
                    "ip": "192.0.2.21", "mac": "02:00:00:00:00:21",
                    "dynamic_dhcp": True, "address_source": "dhcp-lease",
                    "stages": {}, "overall": "warning", "issues": [],
                }],
            }), encoding="utf-8")
            status = html.load_ztp_status(report_dir.parent, inventory, scope="air")
            self.assertEqual(1, len(status["devices"]), status)
            current_dynamic = status["devices"][0]
            self.assertTrue(current_dynamic["dynamic_dhcp"])
            self.assertNotIn("promotion_pending", current_dynamic)

    def test_unbound_dhcp_platforms_are_split_into_managed_and_manual_flows(self):
        runtime = load_module(
            "dhcp_runtime_inventory_contract", ROOT / "ztp/tools/dhcp_runtime_inventory.py",
        )
        monitor = load_module(
            "day0_unbound_dhcp_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        html = load_module(
            "monitor_unbound_dhcp_contract", ROOT / "monitor/generate-monitor-html.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "02-devices_config.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,leaf,192.0.2.10,24,02:00:00:00:00:10\n",
                encoding="utf-8",
            )
            leases = root / "dhcpd.leases"
            leases.write_text(
                "lease 192.0.2.21 {\n"
                "  starts 3 2026/08/30 12:00:00;\n"
                "  ends 3 2099/08/30 13:00:00;\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n}\n"
                "lease 192.0.2.22 {\n"
                "  starts 3 2026/08/30 12:00:00;\n"
                "  ends 3 2099/08/30 13:00:00;\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:22;\n}\n",
                encoding="utf-8",
            )
            journal = (
                "2026-08-30T20:00:00+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=packet msg=DHCPDISCOVER mac=02:00:00:00:00:21 ip=- "
                "known=0 vendor60_hex=43:75:6d:75:6c:75:73 "
                "client61_hex=- user77_hex=-\n"
                "2026-08-30T20:00:01+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=packet msg=DHCPDISCOVER mac=02:00:00:00:00:22 ip=- "
                "known=0 vendor60_hex=- client61_hex=- user77_hex=-\n"
            )

            discovered = runtime.unknown_dhcp_devices(
                journal_text=journal, lease_path=leases, inventory_path=inventory,
            )
            self.assertEqual(["cumulus", "unknown"], sorted(
                item["platform"] for item in discovered
            ))
            devices = monitor.runtime_unknown_devices(
                inventory, journal, scope="prod", dhcp_leases=leases,
            )
            by_platform = {device["platform_family"]: device for device in devices}
            managed = by_platform["cumulus"]
            unknown = by_platform["unknown"]
            self.assertTrue(managed["managed_ztp"])
            self.assertFalse(managed["ssh_collect_enabled"])
            self.assertEqual([], managed["ssh_ips"])
            self.assertEqual({}, managed["candidate_identity"])
            self.assertEqual("pending_eth", managed["type"])
            self.assertEqual("192.0.2.21", managed["ip"])
            managed_issue = next(
                issue for issue in managed["issues"]
                if issue["code"] == "ZTP_MANAGED_IDENTITY_PENDING"
            )["message"]
            self.assertIn("Native/systemd", managed_issue)
            self.assertIn("DAY0-Prepare/11-load.py", managed_issue)
            self.assertIn("Docker/Supervisor", managed_issue)
            self.assertIn("infra/docker/deploy.sh deploy", managed_issue)
            self.assertIn("deploy-preloaded <IMAGE_ID>", managed_issue)
            self.assertIn("source write 后不得 load", managed_issue)
            self.assertFalse(unknown["managed_ztp"])
            self.assertFalse(unknown["ssh_collect_enabled"])
            self.assertEqual("unknown", unknown["type"])

            monitor.analyze_switch(managed, {
                "kind": "ok", "connected_ip": "192.0.2.21", "attempts": [],
                "remote_hostname": "cumulus",
                "remote_eth0_mac": "02:00:00:00:00:21",
                "boot_id": "boot-1", "boot_time": "1",
                "ztp_log": (
                    "[2026-08-30 20:00:02] [ZTP] ZTP START\n"
                    "[2026-08-30 20:00:03] [ZTP] MAC cfg not found, load default cfg\n"
                    "[2026-08-30 20:00:04] [ZTP] Default config:default.yaml patch and save complete\n"
                    "[2026-08-30 20:00:05] [ZTP] SSH public key installed: mgmt-server.pub\n"
                    "[2026-08-30 20:00:06] [ZTP] Cumulus provision complete\n"
                    "======================== ZTP FINISH ========================\n"
                ),
                "ifreload_log": "", "failed_yaml": "", "stderr": "",
                "host_key_refreshed": False,
            })
            self.assertTrue(managed["access_ready"])
            self.assertEqual("success", managed["stages"]["ssh"]["status"])
            self.assertEqual("success", managed["stages"]["ssh_keys"]["status"])
            managed["ztp_round"] = 1
            for stage_value in managed["stages"].values():
                if stage_value["status"] in {"success", "warning"}:
                    stage_value["success_index"] = 1
            monitor.finalize_device(managed)
            unknown["ztp_round"] = 1
            unknown["stages"]["dhcp"]["success_index"] = 1
            monitor.finalize_device(unknown)
            rendered = html.render_ztp_status_rows({
                "available": True,
                "generated_at": "2026-08-30T20:00:10+08:00",
                "devices": [managed, unknown],
            })
            self.assertIn('data-group="production__other"', rendered)
            self.assertIn('ztp-success ztp-dhcp-dynamic">成功1', rendered)
            self.assertIn("DHCP 重新获取（先绑定）", rendered)
            self.assertIn("需要人工识别", rendered)
            self.assertIn("Native/systemd", rendered)
            self.assertIn("DAY0-Prepare/11-load.py", rendered)
            self.assertIn("Docker/Supervisor", rendered)
            self.assertIn("infra/docker/deploy.sh deploy", rendered)
            self.assertIn("deploy-preloaded &lt;IMAGE_ID&gt;", rendered)
            self.assertIn("source write 后不得 load", rendered)

            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,leaf,192.0.2.10,24,02:00:00:00:00:10\n"
                "EXAMPLE-Leaf02,eth,leaf,192.0.2.30,24,02:00:00:00:00:21\n",
                encoding="utf-8",
            )
            remaining = runtime.unknown_dhcp_devices(
                journal_text=journal, lease_path=leases, inventory_path=inventory,
            )
            self.assertEqual(["02:00:00:00:00:22"], [item["mac"] for item in remaining])
            static_devices = monitor.read_devices(
                inventory, "prod", dhcp_leases=leases,
            )
            monitor.apply_static_runtime_lease_fallbacks(
                static_devices, inventory, journal, dhcp_leases=leases,
            )
            leaf02 = next(
                device for device in static_devices if device["hostname"] == "EXAMPLE-Leaf02"
            )
            self.assertIn("192.0.2.21", leaf02["dynamic_lease_ips"])
            self.assertTrue(leaf02["promotion_pending"])
            migrated = monitor.merge_previous_unbound_identities({
                "devices": [{
                    "hostname": "DISCOVERED-CUMULUS-000021",
                    "type": "pending_eth", "mac": "02:00:00:00:00:21",
                    "dynamic_dhcp": True, "unbound_identity": True,
                    "stages": {},
                }],
            }, static_devices)
            self.assertEqual("EXAMPLE-Leaf02", migrated["devices"][0]["hostname"])
            self.assertTrue(migrated["devices"][0]["promotion_pending"])

    def test_dynamic_air_device_promotes_by_mac_and_keeps_old_lease_as_transition(self):
        resolver = load_module(
            "dynamic_air_promotion_contract", ROOT / "ztp/tools/dynamic_air_inventory.py",
        )
        monitor = load_module(
            "day0_dynamic_air_promotion", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        manual = load_module(
            "manual_dynamic_air_promotion", ROOT / "ztp/manual-ztp.py",
        )
        backup = load_module(
            "backup_dynamic_air_promotion", ROOT / "ztp/backup/yaml-collect.py",
        )
        html = load_module(
            "monitor_dynamic_air_promotion", ROOT / "monitor/generate-monitor-html.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            # R-016 §5.1 (O4 左列): yaml-collect names the AIR project by DAY0-Prepare/activate-project.
            project = Path(directory) / "DAY0-Prepare/site"
            project.mkdir(parents=True)
            (project.parent / "activate-project").symlink_to("site")
            inventory = project / "02-devices_config.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,eth1_mac\n"
                "AIR-EXAMPLE-Canonical-Border01,air,border,192.0.2.30,24,192.0.2.1,"
                "02:00:00:00:00:21,,,,\n",
                encoding="utf-8",
            )
            output = project / "99-output-p2p"
            output.mkdir()
            # 问题文档 I-031: the producer's fixed name.
            (output / "p2p-air.json").write_text(json.dumps({"content": {"nodes": {
                # The topology still carries the pre-promotion alias.  MAC is
                # the physical identity and must suppress a duplicate row.
                "AIR-EXAMPLE-Old-FW01": {
                    "os": "cumulus-vx-5.16.4",
                    "management_interfaces": {"eth0": {
                        "mac_address": "02:00:00:00:00:21",
                    }},
                },
            }}}), encoding="utf-8")
            leases = project / "dhcpd.leases"
            leases.write_text(
                "lease 192.0.2.21 {\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n"
                "  }\n",
                encoding="utf-8",
            )

            self.assertEqual([], resolver.dynamic_air_devices(inventory, leases=leases))
            transitions = resolver.static_air_lease_fallbacks(inventory, leases=leases)
            self.assertEqual(1, len(transitions))
            self.assertEqual("AIR-EXAMPLE-Canonical-Border01", transitions[0]["hostname"])
            self.assertEqual("192.0.2.21", transitions[0]["ip"])
            self.assertEqual("192.0.2.30", transitions[0]["configured_ip"])

            devices = monitor.read_devices(inventory, "air", dhcp_leases=leases)
            self.assertEqual(1, len(devices))
            self.assertFalse(devices[0].get("dynamic_dhcp", False))
            self.assertEqual("192.0.2.30", devices[0]["ip"])
            self.assertEqual(
                ["192.0.2.30", "192.0.2.21"], devices[0]["ssh_ips"],
            )
            self.assertEqual(["192.0.2.21"], devices[0]["dynamic_lease_ips"])
            monitor.analyze_switch(devices[0], {
                "kind": "ok", "connected_ip": "192.0.2.21",
                "attempts": [{"ip": "192.0.2.21", "status": "success"}],
                "remote_hostname": "cumulus", "remote_eth0_mac": "02:00:00:00:00:21",
                "host_key_refreshed": False, "ztp_log": "", "ifreload_log": "",
                "failed_yaml": "", "stderr": "", "host_key_commands": [],
            })
            self.assertEqual("success", devices[0]["stages"]["ssh"]["status"])
            self.assertIn(
                "HOSTNAME_TRANSITION", {item["code"] for item in devices[0]["issues"]},
            )

            wrong_identity = monitor.read_devices(inventory, "air", dhcp_leases=leases)[0]
            monitor.analyze_switch(wrong_identity, {
                "kind": "ok", "connected_ip": "192.0.2.21",
                "attempts": [{"ip": "192.0.2.21", "status": "success"}],
                "remote_hostname": "cumulus", "remote_eth0_mac": "02:00:00:00:00:99",
                "host_key_refreshed": False,
                "ztp_log": "[2026-08-30 17:00:00] [ZTP] Cumulus provision complete",
                "ifreload_log": "", "failed_yaml": "", "stderr": "",
                "host_key_commands": [],
            })
            self.assertEqual("failed", wrong_identity["stages"]["ssh"]["status"])
            self.assertEqual("pending", wrong_identity["stages"]["complete"]["status"])
            self.assertIn(
                "MANAGEMENT_MAC_MISMATCH",
                {item["code"] for item in wrong_identity["issues"]},
            )

            manual_device = manual.read_devices(inventory, dhcp_leases=leases)[0]
            self.assertIn(
                ("192.0.2.21", "eth0(DHCP过渡)"), manual_device["candidates"],
            )
            ready, reason = manual.dedicated_yaml_ready(project, manual_device)
            self.assertFalse(ready)
            self.assertIn("latest", reason)
            latest = project / "99-output-eth" / "latest"
            latest.mkdir(parents=True)
            hostname_yaml = latest / "AIR-EXAMPLE-Canonical-Border01.yaml"
            hostname_yaml.write_text("system:\n  hostname: AIR-EXAMPLE-Canonical-Border01\n")
            (latest / "020000000021.yaml").symlink_to(hostname_yaml.name)
            self.assertEqual(
                (True, ""), manual.dedicated_yaml_ready(project, manual_device),
            )
            backup_device = backup.load_devices_csv(inventory)[0]
            with mock.patch.object(backup, "HTTP_ROOT", directory):
                backup.apply_static_air_lease_fallbacks(
                    [backup_device], inventory, leases,
                )
            self.assertEqual(["192.0.2.21"], backup_device["transition_ssh_ips"])

            report_dir = project / "ztp-status" / "20260830_170000"
            report_dir.mkdir(parents=True)
            (report_dir / "report.json").write_text(json.dumps({
                "project": "promotion", "generated_at": "2026-08-30T17:00:00+08:00",
                "devices": [{
                    "hostname": "AIR-EXAMPLE-Canonical-Border01", "type": "air",
                    "template": "fw", "ip": "192.0.2.21",
                    "mac": "02:00:00:00:00:21", "dynamic_dhcp": True,
                    "stages": {}, "overall": "pending",
                }],
            }), encoding="utf-8")
            status = html.load_ztp_status(report_dir.parent, inventory, scope="air")
            self.assertTrue(status.get("available"), status)
            self.assertEqual(1, len(status.get("devices", [])), status)
            promoted = status["devices"][0]
            self.assertNotIn("dynamic_dhcp", promoted)
            self.assertEqual("192.0.2.30", promoted["ip"])
            self.assertTrue(promoted["promotion_pending"])
            self.assertIn(
                "STATIC_PROMOTION_PENDING",
                {item["code"] for item in promoted["issues"]},
            )
            self.assertEqual("border_oob", html.ztp_device_group(promoted))
            # v3.1.6 R-027 (guide 8.13 :2200/:2202) replaced classify_host's
            # "other" group: a dynamic device outside the CSV gets no pie subclass.
            subclass = getattr(html, "switch_status_subclass", None)
            self.assertIsNotNone(subclass, "the CSV classification replaced classify_host")
            dynamic = html.make_missing_switch("AIR-EXAMPLE-Unknown01", "ETH")
            dynamic["dynamic_dhcp"] = True
            self.assertIsNone(subclass(dynamic))
            cron_source = (ROOT / "ethernet/monitor/cron.sh").read_text(
                encoding="utf-8",
            )
            self.assertIn("--include-static-transitions", cron_source)
            self.assertIn('address_source" == "dhcp-lease-transition"', cron_source)

    def test_static_promotion_clears_old_default_success_without_incrementing_round(self):
        monitor = load_module(
            "day0_static_promotion_round", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        previous = {
            "generated_at": "2026-08-30T16:00:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-FW01", "type": "air", "dynamic_dhcp": True,
                "ztp_round": 1, "cycle_started_at": "2026-08-30T15:00:00+08:00",
                "stages": {
                    name: monitor.stage(
                        "success", "old default evidence",
                        "2026-08-30T15:10:00+08:00", 1,
                    ) for name in monitor.STAGE_NAMES
                },
            }],
        }
        device = {
            "hostname": "AIR-EXAMPLE-FW01", "type": "air", "template": "border",
            "ip": "192.0.2.30", "mac": "02:00:00:00:00:21",
            "observed_at": "2026-08-30T17:00:00+08:00",
            "stages": {
                name: monitor.stage(
                    "success", "old default evidence",
                    "2026-08-30T15:10:00+08:00",
                ) for name in monitor.STAGE_NAMES
            },
            "issues": [], "events": [],
        }
        monitor.assign_ztp_rounds([device], previous, {})
        monitor.assign_stage_success_indices([device], previous)
        monitor.finalize_device(device)
        self.assertEqual(1, device["ztp_round"])
        self.assertTrue(device["promotion_pending"])
        self.assertTrue(all(
            item["success_index"] == 0 for item in device["stages"].values()
        ))
        self.assertEqual(0, device["progress"]["percent"])
        self.assertIn(
            "STATIC_PROMOTION_PENDING", {item["code"] for item in device["issues"]},
        )

    def test_default_yaml_apply_is_warning_with_diagnosis(self):
        monitor = load_module(
            "day0_default_yaml_warning", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        device = {
            "hostname": "AIR-EXAMPLE-FW01", "type": "air", "template": "fw",
            "ip": "192.0.2.21", "ssh_ips": ["192.0.2.21"],
            "ssh_interfaces": {"192.0.2.21": "eth0"},
            "mac_plain": "020000000021",
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            "issues": [], "events": [],
        }
        log_text = "\n".join((
            "[2026-08-30 17:00:00] [ZTP] ZTP START",
            "[2026-08-30 17:00:01] [ZTP] MAC cfg not found, load default cfg",
            "[2026-08-30 17:00:02] [ZTP] Default config: patch and save complete",
            "[2026-08-30 17:00:03] [ZTP] Cumulus provision complete",
            "[2026-08-30 17:00:03] [ZTP] ZTP FINISH",
        ))
        monitor.analyze_switch(device, {
            "kind": "ok", "observed_at": "2026-08-30T17:00:04+08:00",
            "connected_ip": "192.0.2.21",
            "attempts": [{"ip": "192.0.2.21", "status": "success"}],
            "host_key_refreshed": False, "remote_hostname": "AIR-EXAMPLE-FW01",
            "remote_eth0_mac": "02:00:00:00:00:21",
            "boot_id": "boot-1", "boot_time": "", "ztp_log": log_text,
            "ifreload_log": "", "failed_yaml": "", "stderr": "",
            "host_key_commands": [],
        }, monitor.dt.timezone(monitor.dt.timedelta(hours=8)))
        self.assertEqual("warning", device["stages"]["config_apply"]["status"])
        self.assertEqual("warning", device["stages"]["complete"]["status"])
        issue = next(item for item in device["issues"] if item["code"] == "DEFAULT_CONFIG_USED")
        self.assertIn("没有专属 MAC YAML", issue["message"])
        self.assertIn("总体状态按警告显示", issue["message"])

    def test_ztp_round_increments_once_for_each_rebuild(self):
        monitor = load_module("day0_ztp_rounds", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        previous = {"devices": [{
            "hostname": "AIR-EXAMPLE-TAN-Leaf01", "ztp_round": 1,
            "boot_id": "old-boot", "cycle_marker": "2026-08-24T10:00:00+00:00",
            "stages": {"complete": {"timestamp": "2026-08-24T10:10:00+00:00"}},
        }]}
        current = [{
            "hostname": "AIR-EXAMPLE-TAN-Leaf01", "boot_id": "",
            "events": [{"source": "dhcp", "kind": "DHCPDISCOVER",
                        "timestamp": "2026-08-24T10:20:00+00:00"}],
        }]
        monitor.assign_ztp_rounds(current, previous)
        self.assertEqual(2, current[0]["ztp_round"])
        self.assertEqual("automatic", current[0]["trigger_source"])
        repeated_previous = {"devices": [dict(current[0])]}
        repeated = [dict(current[0], boot_id="new-boot")]
        monitor.assign_ztp_rounds(repeated, repeated_previous)
        self.assertEqual(2, repeated[0]["ztp_round"])

    def test_manual_and_automatic_ztp_share_one_round_index_with_source(self):
        monitor = load_module("day0_ztp_round_sources", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        previous = {
            "generated_at": "2026-08-24T10:10:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 2,
                "manual_cycle_marker": "", "trigger_source": "automatic",
                "stages": {"complete": {"timestamp": "2026-08-24T10:05:00+00:00"}},
            }],
        }
        current = [{"hostname": "AIR-EXAMPLE-Leaf01", "events": []}]
        marker = {"air-example-leaf01": {
            "timestamp": "2026-08-24T10:20:00+00:00",
            "trigger_source": "manual_web", "trigger_id": "web-123",
        }}
        monitor.assign_ztp_rounds(current, previous, marker)
        self.assertEqual(3, current[0]["ztp_round"])
        self.assertEqual("manual_web", current[0]["trigger_source"])
        self.assertEqual("web-123", current[0]["trigger_id"])
        repeated = [{"hostname": "AIR-EXAMPLE-Leaf01", "events": []}]
        monitor.assign_ztp_rounds(
            repeated, {"generated_at": "2026-08-24T10:21:00+00:00", "devices": current}, marker,
        )
        self.assertEqual(3, repeated[0]["ztp_round"])

    def test_same_manual_trigger_repairs_only_malformed_stored_time(self):
        monitor = load_module(
            "day0_same_trigger_time_repair", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        old_valid = "2026-09-24T08:30:00+08:00"
        new_valid = "2026-09-24T08:45:00+08:00"

        def assign(previous_time, incoming_time, trigger_id="same"):
            previous = {
                "generated_at": "2026-09-24T08:35:00+08:00",
                "devices": [{
                    "hostname": "leaf01", "ztp_round": 2,
                    "manual_cycle_marker": previous_time,
                    "cycle_started_at": previous_time,
                    "trigger_id": "same", "trigger_source": "manual_cli",
                    "manual_operation": "ztp", "stages": {},
                }],
            }
            current = [{"hostname": "leaf01", "events": [], "stages": {}}]
            markers = {"leaf01": {
                "timestamp": incoming_time, "trigger_id": trigger_id,
                "trigger_source": "manual_cli", "operation": "ztp",
                "command_started_at": "2026-09-24T08:44:00+08:00",
                "finished_at": incoming_time,
            }}
            monitor.assign_ztp_rounds(current, previous, markers)
            return current[0]

        repaired = assign("zzz", new_valid)
        self.assertEqual(2, repaired["ztp_round"])
        self.assertEqual("same", repaired["trigger_id"])
        self.assertEqual(new_valid, repaired["manual_cycle_marker"])
        self.assertEqual(new_valid, repaired["cycle_started_at"])
        self.assertEqual(new_valid, repaired["manual_command_finished_at"])

        replay = assign(old_valid, new_valid)
        self.assertEqual(2, replay["ztp_round"])
        self.assertEqual(old_valid, replay["manual_cycle_marker"])
        self.assertEqual(old_valid, replay["cycle_started_at"])

        invalid_incoming = assign(old_valid, "zzz")
        self.assertEqual(2, invalid_incoming["ztp_round"])
        self.assertEqual(old_valid, invalid_incoming["manual_cycle_marker"])

        distinct_trigger = assign("zzz", new_valid, trigger_id="new-trigger")
        self.assertEqual(3, distinct_trigger["ztp_round"])
        self.assertEqual(new_valid, distinct_trigger["manual_cycle_marker"])

    def test_accepted_manual_round_marks_dhcp_as_skipped_with_index(self):
        monitor = load_module(
            "day0_manual_dhcp_skip", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        previous = {
            "generated_at": "2026-08-24T10:10:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 2,
                "manual_cycle_marker": "", "trigger_source": "automatic",
                "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            }],
        }
        current = [{
            "hostname": "AIR-EXAMPLE-Leaf01", "events": [],
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            "issues": [],
        }]
        marker = {"air-example-leaf01": {
            "timestamp": "2026-08-24T10:20:00+00:00",
            "trigger_source": "manual_web", "trigger_id": "web-123",
        }}
        monitor.assign_ztp_rounds(current, previous, marker)
        monitor.assign_stage_success_indices(current, previous)
        monitor.finalize_device(current[0])
        dhcp = current[0]["stages"]["dhcp"]
        self.assertEqual("skipped", dhcp["status"])
        self.assertEqual(3, dhcp["success_index"])
        self.assertEqual(1, current[0]["progress"]["done"])

    def test_accepted_manual_reset_restarts_at_round_one_with_all_stages_pending(self):
        monitor = load_module(
            "day0_manual_reset_round", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        old_stages = {
            name: monitor.stage(
                "success", "old", "2026-08-24T10:00:00+00:00", 5,
            )
            for name in monitor.STAGE_NAMES
        }
        previous = {
            "generated_at": "2026-08-24T10:10:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 5,
                "trigger_source": "automatic", "stages": old_stages,
            }],
        }
        current = [{
            "hostname": "AIR-EXAMPLE-Leaf01", "events": [], "issues": [],
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }]
        marker = {"air-example-leaf01": {
            "timestamp": "2026-08-24T10:20:00+00:00",
            "trigger_source": "manual_reset_web", "trigger_id": "reset-1",
            "operation": "reset",
        }}
        monitor.assign_ztp_rounds(current, previous, marker)
        monitor.assign_stage_success_indices(current, previous)
        self.assertEqual(1, current[0]["ztp_round"])
        self.assertEqual("manual_reset_web", current[0]["trigger_source"])
        self.assertEqual("reset", current[0]["manual_operation"])
        self.assertTrue(all(
            stage["status"] == "pending" and stage["success_index"] == 0
            for stage in current[0]["stages"].values()
        ))

    def test_manual_reset_requires_reboot_before_old_success_can_complete_round_one(self):
        monitor = load_module(
            "day0_manual_reset_reboot_gate", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        old_stages = {
            name: monitor.stage(
                "success", "old", "2026-08-24T10:00:00+00:00", 5,
            )
            for name in monitor.STAGE_NAMES
        }
        previous = {
            "generated_at": "2026-08-24T10:10:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 5,
                "boot_id": "old-boot", "trigger_source": "automatic",
                "stages": old_stages,
            }],
        }
        marker = {"air-example-leaf01": {
            "timestamp": "2026-08-24T10:20:00+00:00",
            "trigger_source": "manual_reset_web", "trigger_id": "reset-1",
            "operation": "reset",
        }}
        before_reboot = [{
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "boot_id": "old-boot", "events": [],
            "issues": [],
            "stages": {
                name: monitor.stage(
                    "success", "still old", "2026-08-24T10:00:00+00:00",
                ) for name in monitor.STAGE_NAMES
            },
        }]
        monitor.assign_ztp_rounds(before_reboot, previous, marker)
        monitor.assign_stage_success_indices(before_reboot, previous)
        monitor.finalize_device(before_reboot[0])
        self.assertEqual(1, before_reboot[0]["ztp_round"])
        self.assertFalse(before_reboot[0]["reset_reboot_observed"])
        self.assertEqual(0, before_reboot[0]["progress"]["percent"])
        self.assertTrue(all(
            item["success_index"] == 0
            for item in before_reboot[0]["stages"].values()
        ))

        after_reboot = [{
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "boot_id": "new-boot", "events": [],
            "issues": [],
            "stages": {
                name: monitor.stage(
                    "success", "new", "2026-08-24T10:21:00+00:00",
                ) for name in monitor.STAGE_NAMES
            },
        }]
        reset_report = {
            "generated_at": "2026-08-24T10:20:10+00:00",
            "devices": before_reboot,
        }
        monitor.assign_ztp_rounds(after_reboot, reset_report, marker)
        monitor.assign_stage_success_indices(after_reboot, reset_report)
        monitor.finalize_device(after_reboot[0])
        self.assertTrue(after_reboot[0]["reset_reboot_observed"])
        self.assertEqual(100, after_reboot[0]["progress"]["percent"])
        self.assertEqual("success", after_reboot[0]["overall"])

    def test_manual_reset_uses_fresh_log_bundle_across_timezone_change(self):
        monitor = load_module(
            "day0_manual_reset_timezone_bundle",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        old_stages = {
            name: monitor.stage(
                "success", "old", "2026-08-31T12:00:00+08:00", 5,
            )
            for name in monitor.STAGE_NAMES
        }
        previous = {
            "generated_at": "2026-08-31T12:40:00+08:00",
            "devices": [{
            "hostname": "AIR-EXAMPLE-OOB-Core01", "ztp_round": 5,
            "boot_id": "old-boot", "trigger_source": "automatic",
            "stages": old_stages,
            }],
        }
        marker = {"air-example-oob-core01": {
            "timestamp": "2026-08-31T12:55:00+08:00",
            "trigger_source": "manual_reset_web", "trigger_id": "reset-tz-1",
            "operation": "reset",
        }}
        mac_plain = "02000000005b"
        device = {
            "hostname": "AIR-EXAMPLE-OOB-Core01", "type": "air",
            "ip": "192.0.2.3", "ssh_ips": ["192.0.2.3"],
            "candidate_identity": {"192.0.2.3": ("eth0", mac_plain)},
            "mac_plain": mac_plain, "issues": [], "events": [],
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }
        device["stages"]["dhcp"] = monitor.stage(
            "success", "DHCPACK", "2026-08-31T12:56:00+08:00",
        )
        # The device starts in UTC (04:57), then the dedicated YAML changes its
        # timezone to UTC+8 before apply/key/complete are logged (12:57).  Every
        # line belongs to one file written after this reset boot.
        ztp_log = "\n".join((
            "[2026-08-31 04:57:24] ======================== ZTP START ========================",
            "[2026-08-31 04:57:27] [ZTP] Network check passed: vrf=mgmt",
            "[2026-08-31 04:57:27] [ZTP] Version matched, continue provisioning",
            "[2026-08-31 04:57:28] [ZTP] Load per-MAC config:http://ztp/latest_yaml/02000000005b.yaml",
            "[2026-08-31 12:57:39] [ZTP] Dedicated config:/tmp/ztp/02000000005b.yaml apply and save complete",
            "[2026-08-31 12:57:39] [ZTP] ACCESS_READY: 2 prefetched SSH public key source(s) installed",
            "[2026-08-31 12:57:39] [ZTP] Cumulus provision complete",
            "[2026-08-31 12:57:39] ======================== ZTP FINISH ========================",
        ))
        boot_epoch = int(monitor.dt.datetime.fromisoformat(
            "2026-08-31T04:56:00+00:00",
        ).timestamp())
        log_mtime = int(monitor.dt.datetime.fromisoformat(
            "2026-08-31T04:57:40+00:00",
        ).timestamp())
        live = "- set:\n    system:\n      hostname: AIR-EXAMPLE-OOB-Core01\n"
        monitor.analyze_switch(device, {
            "kind": "ok", "observed_at": "2026-08-31T13:00:00+08:00",
            "returncode": 0, "batch_mode_verified": True, "identity_frame_valid": True,
            "live_config_observation": {"kind": "ok", "text": live,
                "sha256": hashlib.sha256(live.encode("utf-8")).hexdigest()},
            "connected_ip": "192.0.2.3", "attempts": [], "stderr": "",
            "remote_hostname": "AIR-EXAMPLE-OOB-Core01",
            "remote_eth0_mac": "02:00:00:00:00:5b", "remote_eth1_mac": "",
            "boot_id": "new-boot", "boot_time": str(boot_epoch),
            "ztp_log": ztp_log, "ztp_log_mtime": str(log_mtime),
            "ifreload_log": "", "failed_yaml": "",
            "host_key_refreshed": False, "host_key_commands": [],
        }, monitor.dt.timezone(monitor.dt.timedelta(hours=8)))
        monitor.assign_ztp_rounds([device], previous, marker)
        monitor.assign_stage_success_indices([device], previous)
        monitor.finalize_device(device)

        self.assertEqual(1, device["ztp_round"])
        self.assertTrue(device["reset_reboot_observed"])
        self.assertTrue(device["ztp_log_current_boot"])
        self.assertTrue(monitor._timestamp_near_boundary(
            device["ztp_log_mtime"], device["cycle_started_at"],
        ))
        self.assertEqual(1, device["stages"]["network"]["success_index"])
        self.assertEqual(1, device["stages"]["version"]["success_index"])
        self.assertEqual({"done": 9, "total": 9, "percent": 100}, device["progress"])
        self.assertEqual("success", device["overall"])
        self.assertIn("__ZTP_LOG_MTIME_BEGIN__", monitor.REMOTE_SCRIPT)
        self.assertIn("__ZTP_LOG_POINTER_STATE_BEGIN__", monitor.REMOTE_SCRIPT)
        self.assertIn(
            'log_pointer="$log_dir/latest-log"',
            monitor.REMOTE_SCRIPT,
        )
        self.assertLess(
            monitor.REMOTE_SCRIPT.index('log_pointer="$log_dir/latest-log"'),
            monitor.REMOTE_SCRIPT.index('"$HOME"/ztp-result.log_*'),
        )

    def test_nine_stage_summary_cannot_borrow_missing_or_foreign_current_session(self):
        monitor = load_module("day0_current_session_summary_contract",
                              ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        live = "- set:\n    system:\n      hostname: AIR-EXAMPLE-Leaf01\n"
        # Literal session inputs; no expected value is copied from the observer.
        result = {
            "kind": "ok", "returncode": 0, "batch_mode_verified": True,
            "identity_frame_valid": True, "connected_ip": "192.0.2.10",
            "remote_hostname": "AIR-EXAMPLE-Leaf01",
            "remote_eth0_mac": "02:00:00:00:00:01",
            "live_config_observation": {"kind": "ok", "text": live,
                "sha256": hashlib.sha256(live.encode("utf-8")).hexdigest()},
        }

        def device():
            return {"hostname": "AIR-EXAMPLE-Leaf01", "type": "air",
                "ip": "192.0.2.10", "mac_plain": "020000000001",
                "candidate_identity": {"192.0.2.10": ("eth0", "020000000001")},
                "ztp_round": 1, "events": [], "issues": [],
                "stages": {name: monitor.stage("success", "current",
                    "2026-08-31T13:00:00+08:00", 1) for name in monitor.STAGE_NAMES}}

        positive = device()
        positive["configuration_observation"] = monitor.bind_monitor_live_observation(positive, result)
        monitor.finalize_device(positive)
        self.assertEqual("success", positive["overall"])
        self.assertTrue(monitor.completion_handoff_device_complete(positive))
        mutations = [
            {"returncode": True}, {"returncode": 0.0}, {"returncode": 255},
            {"batch_mode_verified": 1}, {"batch_mode_verified": False},
            {"identity_frame_valid": 1}, {"identity_frame_valid": False},
            {"remote_hostname": "OTHER-Leaf01"},
            {"remote_eth0_mac": "02:00:00:00:00:02"},
            {"live_config_observation": {"kind": "ok", "text": live, "sha256": "a" * 64}},
        ]
        negative_inputs = [(str(mutation), {**result, **mutation}) for mutation in mutations]
        negative_inputs += [("missing " + field, {key: value for key, value in result.items() if key != field})
            for field in ("returncode", "batch_mode_verified", "identity_frame_valid", "live_config_observation")]
        for label, observed in negative_inputs:
            with self.subTest(session=label):
                current = device()
                current["configuration_observation"] = monitor.bind_monitor_live_observation(current, observed)
                monitor.finalize_device(current)
                self.assertEqual({"done": 9, "total": 9, "percent": 100}, current["progress"])
                self.assertEqual("warning", current["overall"])
                self.assertFalse(monitor.completion_handoff_device_complete(current))
                self.assertFalse(monitor.all_devices_complete({"devices": [current]}))
        for kind in (None, "", "server", "ufm", "pending_air"):
            with self.subTest(device_type=kind):
                current = device()
                current["type"] = kind
                monitor.finalize_device(current)
                self.assertEqual("warning", current["overall"])
                self.assertFalse(monitor.completion_handoff_device_complete(current))

    def test_log_pointer_beats_future_mtime_and_invalid_pointer_fails_closed(self):
        monitor = load_module(
            "day0_log_pointer_selection",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        start = monitor.REMOTE_SCRIPT.index("log_dir=/var/lib/nvidia-ztp/logs")
        end = monitor.REMOTE_SCRIPT.index("printf '__IFRELOAD_BEGIN__", start)
        selector = monitor.REMOTE_SCRIPT[start:end]
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            logs = root / "logs"
            home = root / "home"
            logs.mkdir()
            home.mkdir()
            selected = logs / "ztp-result.log_selected"
            stale = logs / "ztp-result.log_stale"
            selected.write_text("SELECTED\n", encoding="utf-8")
            stale.write_text("STALE-FUTURE\n", encoding="utf-8")
            pointer = logs / "latest-log"
            pointer.write_text(selected.name + "\n", encoding="utf-8")
            for path in (selected, stale, pointer):
                path.chmod(0o644)
            future = 4_102_444_800
            os.utime(stale, (future, future))
            owner_mode = f"{pointer.owner()}:644"
            command = selector.replace(
                "log_dir=/var/lib/nvidia-ztp/logs",
                f"log_dir={str(logs)!r}",
            ).replace("root:644", owner_mode).replace(
                "stat -c '%U:%a' --", "stat -f '%Su:%Lp'",
            ).replace(
                "stat -c '%Y' --", "stat -f '%m'",
            )
            result = subprocess.run(
                ["sh", "-c", command], text=True, capture_output=True,
                env={**os.environ, "HOME": str(home)}, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("__ZTP_LOG_POINTER_STATE_BEGIN__\nvalid\n", result.stdout)
            self.assertIn(f"__FILE__={selected}", result.stdout)
            self.assertIn("SELECTED", result.stdout)
            self.assertNotIn("STALE-FUTURE", result.stdout)

            pointer.unlink()
            pointer.symlink_to(stale)
            result = subprocess.run(
                ["sh", "-c", command], text=True, capture_output=True,
                env={**os.environ, "HOME": str(home)}, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("__ZTP_LOG_POINTER_STATE_BEGIN__\ninvalid\n", result.stdout)
            self.assertNotIn("__FILE__=", result.stdout)
            self.assertNotIn("STALE-FUTURE", result.stdout)

    def test_invalid_log_pointer_is_reported_without_mtime_fallback(self):
        monitor = load_module(
            "day0_invalid_log_pointer_analysis",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        device = {
            "hostname": "EXAMPLE-Leaf01", "type": "eth", "ip": "192.0.2.10",
            "ssh_ips": ["192.0.2.10"],
            "candidate_identity": {"192.0.2.10": ("eth0", "020000000001")},
            "mac_plain": "020000000001", "issues": [], "events": [],
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }
        monitor.analyze_switch(device, {
            "kind": "ok", "observed_at": "2026-08-31T13:00:00+08:00",
            "connected_ip": "192.0.2.10", "attempts": [], "stderr": "",
            "remote_hostname": "EXAMPLE-Leaf01",
            "remote_eth0_mac": "02:00:00:00:00:01", "remote_eth1_mac": "",
            "boot_id": "boot-1", "boot_time": "0", "ztp_log": "",
            "ztp_log_pointer_state": "invalid", "ztp_log_mtime": "",
            "ifreload_log": "", "failed_yaml": "",
            "host_key_refreshed": False, "host_key_commands": [],
        }, monitor.dt.timezone.utc)
        codes = [issue["code"] for issue in device["issues"]]
        self.assertIn("ZTP_LOG_POINTER_INVALID", codes)
        self.assertNotIn("ZTP_LOG_NOT_FOUND", codes)

    def test_switch_time_offset_is_measured_only_after_identity_verification(self):
        monitor = load_module(
            "day0_switch_time_measurement",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        def make_device():
            return {
                "hostname": "EXAMPLE-Leaf01", "type": "eth", "ip": "192.0.2.10",
                "ssh_ips": ["192.0.2.10"],
                "ssh_interfaces": {"192.0.2.10": "eth0"},
                "candidate_identity": {
                    "192.0.2.10": ("eth0", "020000000001"),
                },
                "mac_plain": "020000000001", "issues": [], "events": [],
                "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            }
        result = {
            "kind": "ok", "connected_ip": "192.0.2.10", "attempts": [],
            "remote_hostname": "EXAMPLE-Leaf01", "remote_eth0_mac": "02:00:00:00:00:01",
            "remote_eth1_mac": "", "remote_interface_macs": {
                "eth0": "020000000001",
            },
            "local_started_epoch": 1000.0, "local_finished_epoch": 1002.0,
            "remote_time_start": "1000.2", "remote_time_end": "1002.2",
            "host_key_refreshed": False, "boot_id": "", "boot_time": "",
            "ztp_log": "", "ztp_log_mtime": "", "ifreload_log": "",
            "failed_yaml": "", "stderr": "", "host_key_commands": [],
        }
        device = make_device()
        monitor.analyze_switch(device, result)
        self.assertEqual("success", device["time_sync"]["status"])
        self.assertAlmostEqual(0.2, device["time_sync"]["offset_seconds"], places=2)
        self.assertIn("±", device["time_sync"]["detail"])
        self.assertIn("__REMOTE_TIME_START_BEGIN__", monitor.REMOTE_SCRIPT)
        self.assertIn("__REMOTE_TIME_END_BEGIN__", monitor.REMOTE_SCRIPT)

        wrong = make_device()
        monitor.analyze_switch(wrong, {
            **result, "remote_eth0_mac": "02:00:00:00:00:ff",
            "remote_interface_macs": {"eth0": "0200000000ff"},
        })
        self.assertEqual("unknown", wrong["time_sync"]["status"])
        self.assertIn("不能信任", wrong["time_sync"]["detail"])

    def test_incomplete_old_log_keeps_boot_epoch_and_is_rejected(self):
        monitor = load_module(
            "day0_incomplete_stale_log_gate",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        mac_plain = "020000000001"
        device = {
            "hostname": "AIR-EXAMPLE-OOB-Leaf01", "type": "air",
            "ip": "192.0.2.1", "ssh_ips": ["192.0.2.1"],
            "candidate_identity": {"192.0.2.1": ("eth0", mac_plain)},
            "mac_plain": mac_plain, "issues": [], "events": [],
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }
        boot_epoch = int(monitor.dt.datetime.fromisoformat(
            "2026-08-31T10:20:00+00:00",
        ).timestamp())
        log_mtime = int(monitor.dt.datetime.fromisoformat(
            "2026-08-31T10:00:02+00:00",
        ).timestamp())
        # This previous-boot file is deliberately incomplete: the absence of a
        # provision-complete line must not zero the independently valid btime.
        ztp_log = "\n".join((
            "[2026-08-31 10:00:00] [ZTP] ZTP START",
            "[2026-08-31 10:00:01] [ZTP] Network check passed",
        ))
        monitor.analyze_switch(device, {
            "kind": "ok", "observed_at": "2026-08-31T10:21:00+00:00",
            "connected_ip": "192.0.2.1", "attempts": [], "stderr": "",
            "remote_hostname": "AIR-EXAMPLE-OOB-Leaf01",
            "remote_eth0_mac": "02:00:00:00:00:01", "remote_eth1_mac": "",
            "boot_id": "new-boot", "boot_time": str(boot_epoch),
            "ztp_log": ztp_log, "ztp_log_mtime": str(log_mtime),
            "ifreload_log": "", "failed_yaml": "",
            "host_key_refreshed": False, "host_key_commands": [],
        }, monitor.dt.timezone.utc)

        self.assertFalse(device["ztp_log_current_boot"])
        self.assertEqual([], device["ztp_log_stage_names"])
        self.assertEqual("pending", device["stages"]["bootstrap"]["status"])
        self.assertEqual("pending", device["stages"]["network"]["status"])
        self.assertIn(
            "STALE_ZTP_LOG_AFTER_REBOOT",
            {issue["code"] for issue in device["issues"]},
        )

    def test_reset_rejects_pre_boundary_boot_log_and_same_boot_dhcp_noise(self):
        monitor = load_module(
            "day0_reset_generation_boundary_gate",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        boundary = "2026-08-31T10:20:00+00:00"
        old_stages = {
            name: monitor.stage(
                "success", "old", "2026-08-31T09:00:00+00:00", 5,
            )
            for name in monitor.STAGE_NAMES
        }
        previous = {
            "generated_at": "2026-08-31T10:10:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-OOB-Leaf01", "ztp_round": 5,
                "boot_id": "boot-a", "trigger_source": "automatic",
                "stages": old_stages,
            }],
        }
        marker = {"air-example-oob-leaf01": {
            "timestamp": boundary, "trigger_source": "manual_reset_web",
            "trigger_id": "reset-boundary-1", "operation": "reset",
        }}
        log_stages = [
            name for name in monitor.STAGE_NAMES if name not in {"dhcp", "ssh"}
        ]
        pre_boundary_boot = int(monitor.dt.datetime.fromisoformat(
            "2026-08-31T10:00:00+00:00",
        ).timestamp())
        independent_reboot = [{
            "hostname": "AIR-EXAMPLE-OOB-Leaf01", "boot_id": "boot-b",
            "boot_time": str(pre_boundary_boot), "events": [], "issues": [],
            "ztp_log_current_boot": True,
            "ztp_log_mtime": "2026-08-31T10:05:00+00:00",
            "ztp_log_stage_names": log_stages,
            "stages": {
                name: monitor.stage(
                    "success", "pre-reset log", "2026-08-31T10:05:00+00:00",
                )
                for name in monitor.STAGE_NAMES
            },
        }]
        monitor.assign_ztp_rounds(independent_reboot, previous, marker)
        monitor.assign_stage_success_indices(independent_reboot, previous)
        self.assertFalse(independent_reboot[0]["reset_reboot_observed"])
        self.assertTrue(all(
            value["success_index"] == 0
            for value in independent_reboot[0]["stages"].values()
        ))

        # Even a post-boundary DISCOVER is only an early heuristic. Once SSH
        # proves the boot ID is unchanged it must not advance reset stages.
        same_boot = [{
            "hostname": "AIR-EXAMPLE-OOB-Leaf01", "boot_id": "boot-a",
            "boot_time": str(int(monitor.dt.datetime.fromisoformat(
                "2026-08-31T09:00:00+00:00",
            ).timestamp())),
            "events": [{
                "source": "dhcp", "kind": "DHCPDISCOVER",
                "timestamp": "2026-08-31T10:21:00+00:00",
            }],
            "issues": [],
            "stages": {
                name: monitor.stage(
                    "success", "same boot", "2026-08-31T10:21:30+00:00",
                )
                for name in monitor.STAGE_NAMES
            },
        }]
        monitor.assign_ztp_rounds(same_boot, previous, marker)
        monitor.assign_stage_success_indices(same_boot, previous)
        self.assertFalse(same_boot[0]["reset_reboot_observed"])
        self.assertTrue(all(
            value["success_index"] == 0
            for value in same_boot[0]["stages"].values()
        ))

        request_only = dict(same_boot[0])
        request_only["events"] = [{
            "source": "dhcp", "kind": "DHCPREQUEST",
            "timestamp": "2026-08-31T10:22:00+00:00",
        }]
        self.assertEqual("", monitor._latest_dhcp_cycle_marker(request_only))

    def test_reset_log_bundle_does_not_invent_a_missing_stage(self):
        monitor = load_module(
            "day0_manual_reset_incomplete_bundle",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        stages = {
            name: monitor.stage(
                "success", "new", "2026-08-31T04:57:00+08:00",
            )
            for name in monitor.STAGE_NAMES
        }
        stages["version"] = monitor.stage()
        device = {
            "hostname": "AIR-EXAMPLE-OOB-Core01", "ztp_round": 1,
            "trigger_source": "manual_reset_web", "manual_operation": "reset",
            "manual_cycle_marker": "2026-08-31T12:55:00+08:00",
            "cycle_started_at": "2026-08-31T12:55:00+08:00",
            "boot_id": "new-boot", "reset_boot_id_before": "old-boot",
            "reset_reboot_observed": True, "ztp_log_current_boot": True,
            "ztp_log_mtime": "2026-08-31T04:57:40+00:00",
            "ztp_log_stage_names": [
                name for name in monitor.STAGE_NAMES if name not in {"dhcp", "ssh", "version"}
            ],
            "stages": stages, "issues": [],
        }
        monitor.assign_stage_success_indices([device], None)
        monitor.finalize_device(device)
        self.assertEqual("pending", device["stages"]["version"]["status"])
        self.assertEqual(0, device["stages"]["version"]["success_index"])
        self.assertLess(device["progress"]["percent"], 100)

    def test_manual_round_accepts_changed_switch_events_with_small_clock_skew(self):
        monitor = load_module(
            "day0_manual_clock_skew", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        previous_stages = {
            name: monitor.stage(
                "success", "old", "2026-08-24T10:00:00+00:00", 2,
            )
            for name in monitor.STAGE_NAMES
        }
        previous = {"devices": [{
            "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 2,
            "stages": previous_stages,
        }]}
        current_stages = {
            name: monitor.stage(
                "success", "new", "2026-08-24T10:19:57+00:00",
            )
            for name in monitor.STAGE_NAMES
        }
        current = [{
            "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 3,
            "trigger_source": "manual_web",
            "manual_cycle_marker": "2026-08-24T10:20:00+00:00",
            "cycle_started_at": "2026-08-24T10:20:00+00:00",
            "stages": current_stages, "issues": [],
        }]
        monitor.assign_stage_success_indices(current, previous)
        monitor.finalize_device(current[0])
        self.assertEqual("skipped", current[0]["stages"]["dhcp"]["status"])
        self.assertTrue(all(
            int(stage.get("success_index") or 0) == 3
            for stage in current[0]["stages"].values()
        ))
        self.assertEqual(100, current[0]["progress"]["percent"])

    def test_manual_round_reclassifies_complete_log_emitted_before_command_return(self):
        monitor = load_module(
            "day0_manual_command_window_bundle",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        marker_time = "2026-08-31T06:42:22+00:00"
        log_mtime = "2026-08-31T06:40:07+00:00"
        previous_stages = {
            name: monitor.stage() for name in monitor.STAGE_NAMES
        }
        previous_stages["network"] = monitor.stage(
            "success", "ZTP 网络检查通过",
            "2026-08-31T06:40:06+00:00", 1,
        )
        previous_stages["complete"] = monitor.stage(
            "success", "bootstrap 已结束",
            "2026-08-31T06:40:07+00:00", 1,
        )
        previous = {
            "generated_at": "2026-08-31T06:43:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-SITE02-OOB-Staging-Leaf04",
                "type": "air", "ztp_round": 2,
                "cycle_started_at": marker_time,
                "manual_cycle_marker": marker_time,
                "trigger_source": "manual_web", "trigger_id": "web-ztp-2",
                "manual_operation": "ztp", "stages": previous_stages,
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            result_dir = (
                Path(directory) / "manual-trigger/run-2/"
                "AIR-EXAMPLE-SITE02-OOB-Staging-Leaf04"
            )
            result_dir.mkdir(parents=True)
            # This is an existing pre-upgrade result: it has only started_at,
            # so the monitor must use it as the compatible command-window start.
            (result_dir / "result.json").write_text(json.dumps({
                "hostname": "AIR-EXAMPLE-SITE02-OOB-Staging-Leaf04",
                "type": "air", "state": "triggered",
                "started_at": "2026-08-31T06:39:50+00:00",
                "finished_at": marker_time,
                "trigger_source": "manual_web", "trigger_id": "web-ztp-2",
                "operation": "ztp",
            }), encoding="utf-8")
            markers = monitor.latest_manual_trigger_markers(Path(directory))

        current_stages = {
            name: monitor.stage() for name in monitor.STAGE_NAMES
        }
        current_stages["network"] = monitor.stage(
            "success", "ZTP 网络检查通过",
            "2026-08-31T06:40:06+00:00",
        )
        current_stages["complete"] = monitor.stage(
            "success", "bootstrap 已结束",
            "2026-08-31T06:40:07+00:00",
        )
        current = [{
            "hostname": "AIR-EXAMPLE-SITE02-OOB-Staging-Leaf04", "type": "air",
            "events": [], "issues": [], "ztp_log_current_boot": True,
            "ztp_log_mtime": log_mtime,
            "ztp_log_stage_names": ["network", "complete"],
            "stages": current_stages,
        }]
        monitor.assign_ztp_rounds(current, previous, markers)
        monitor.assign_stage_success_indices(current, previous)

        device = current[0]
        self.assertEqual(2, device["ztp_round"])
        self.assertEqual(
            "2026-08-31T06:39:50+00:00",
            device["manual_command_started_at"],
        )
        self.assertEqual(2, device["stages"]["network"]["success_index"])
        self.assertEqual(2, device["stages"]["complete"]["success_index"])

        stale = json.loads(json.dumps(current))
        stale[0]["ztp_log_mtime"] = "2026-08-31T06:38:00+00:00"
        stale[0]["stages"]["network"]["success_index"] = 0
        stale[0]["stages"]["complete"]["success_index"] = 0
        monitor.assign_ztp_rounds(stale, previous, markers)
        monitor.assign_stage_success_indices(stale, previous)
        self.assertEqual(1, stale[0]["stages"]["network"]["success_index"])
        self.assertEqual(1, stale[0]["stages"]["complete"]["success_index"])

    def test_manual_round_binds_exact_log_when_device_clock_is_minutes_behind(self):
        monitor = load_module(
            "day0_manual_command_digest_bundle",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        host = "AIR-EXAMPLE-SITE04-OOB-Rack01-TOR02"
        remote_log = "\n".join((
            "[2026-08-31T07:23:52Z] ======================== ZTP START ========================",
            "[2026-08-31T07:23:54Z] [ZTP] Network check passed: vrf=mgmt, interface=eth0",
            "[2026-08-31T07:23:54Z] [ZTP] Version matched, continue provisioning",
            "[2026-08-31T07:23:54Z] [ZTP] Load per-MAC config:http://server/config.yaml",
            "[2026-08-31T07:23:55Z] [ZTP] Dedicated config:/tmp/config.yaml apply and save complete",
            "[2026-08-31T07:23:55Z] [ZTP] ACCESS_READY: 2 prefetched SSH public key source(s) installed",
            "[2026-08-31T07:23:55Z] [ZTP] Cumulus provision complete",
            "[2026-08-31T07:23:55Z] ======================== ZTP FINISH ========================",
        )) + "\n"
        digest, complete = monitor.ztp_log_evidence(remote_log)
        self.assertTrue(complete)

        with tempfile.TemporaryDirectory() as directory:
            result_dir = Path(directory) / "manual-trigger/run-2" / host
            result_dir.mkdir(parents=True)
            (result_dir / "result.json").write_text(json.dumps({
                "hostname": host, "type": "air", "state": "triggered",
                "started_at": "2026-08-31T07:26:05+00:00",
                "command_started_at": "2026-08-31T07:26:06+00:00",
                "finished_at": "2026-08-31T07:26:10+00:00",
                "trigger_source": "manual_web", "trigger_id": "web-clock-skew",
                "operation": "ztp",
            }), encoding="utf-8")
            (result_dir / "trigger.log").write_text(
                "command: http-manual-ztp-oobofoob\nreturncode: 0\nstdout:\n"
                + remote_log + "\nstderr:\n",
                encoding="utf-8",
            )
            markers = monitor.latest_manual_trigger_markers(Path(directory))

        self.assertEqual(digest, markers[host.casefold()]["command_ztp_log_sha256"])
        self.assertTrue(markers[host.casefold()]["command_ztp_complete"])
        previous_stages = {
            name: monitor.stage("success", "old", "2026-08-31T07:23:55+00:00", 1)
            for name in monitor.STAGE_NAMES
        }
        previous = {
            "generated_at": "2026-08-31T07:25:00+00:00",
            "devices": [{
                "hostname": host, "type": "air", "ztp_round": 1,
                "cycle_started_at": "2026-08-31T07:23:55+00:00",
                "stages": previous_stages,
            }],
        }

        def current_device(log_digest=digest, bootstrap_time="2026-08-31T07:26:06+00:00"):
            stages = {name: monitor.stage() for name in monitor.STAGE_NAMES}
            stages["bootstrap"] = monitor.stage("success", "HTTP 200", bootstrap_time)
            stages["config_http"] = monitor.stage(
                "success", "HTTP 200", "2026-08-31T07:26:08+00:00",
            )
            stages["ssh"] = monitor.stage(
                "success", "identity verified", "2026-08-31T07:26:20+00:00",
            )
            for name in ("network", "version", "config_apply", "ssh_keys", "complete"):
                stages[name] = monitor.stage(
                    "success", "device log", "2026-08-31T07:23:55+00:00",
                )
            return {
                "hostname": host, "type": "air", "events": [], "issues": [],
                "ztp_log_current_boot": True,
                "ztp_log_mtime": "2026-08-31T07:23:55+00:00",
                "ztp_log_sha256": log_digest,
                "ztp_log_stage_names": [
                    "bootstrap", "network", "version", "config_http",
                    "config_apply", "ssh_keys", "complete",
                ],
                "stages": stages,
            }

        current = [current_device()]
        monitor.assign_ztp_rounds(current, previous, markers)
        monitor.assign_stage_success_indices(current, previous)
        self.assertEqual(2, current[0]["ztp_round"])
        for name in ("network", "version", "config_apply", "ssh_keys", "complete"):
            self.assertEqual(2, current[0]["stages"][name]["success_index"], name)

        for rejected in (
            current_device("0" * 64),
            current_device(digest, "2026-08-31T07:20:00+00:00"),
        ):
            sample = [rejected]
            monitor.assign_ztp_rounds(sample, previous, markers)
            monitor.assign_stage_success_indices(sample, previous)
            self.assertEqual(1, sample[0]["stages"]["network"]["success_index"])
            self.assertEqual(1, sample[0]["stages"]["complete"]["success_index"])

    def test_switch_evidence_does_not_move_http_stage_time_backwards(self):
        monitor = load_module(
            "day0_stage_clock_order", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        device = {"stages": {
            "config_http": monitor.stage(
                "success", "HTTP 200", "2026-08-24T10:20:05+00:00"
            ),
        }}
        monitor.set_stage(
            device, "config_http", "success", "交换机已下载专用 YAML",
            "2026-08-24T10:19:59+00:00",
        )
        self.assertEqual(
            "2026-08-24T10:20:05+00:00",
            device["stages"]["config_http"]["timestamp"],
        )

    def test_only_accepted_manual_result_becomes_cycle_marker(self):
        monitor = load_module("day0_manual_markers", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for run, state, source, stamp in (
                ("one", "failed", "manual_web", "2026-08-24T10:00:00+00:00"),
                ("two", "triggered", "manual_cli", "2026-08-24T10:05:00+00:00"),
            ):
                target = root / "manual-trigger" / run / "AIR-EXAMPLE-Leaf01"
                target.mkdir(parents=True)
                (target / "result.json").write_text(json.dumps({
                    "hostname": "AIR-EXAMPLE-Leaf01", "state": state,
                    "started_at": stamp, "trigger_source": source,
                    "trigger_id": run,
                }), encoding="utf-8")
            markers = monitor.latest_manual_trigger_markers(root)
        self.assertEqual("2026-08-24T10:05:00+00:00", markers["air-example-leaf01"]["timestamp"])
        self.assertEqual("manual_cli", markers["air-example-leaf01"]["trigger_source"])
        self.assertEqual("two", markers["air-example-leaf01"]["trigger_id"])

    def test_manual_marker_uses_remote_accept_time_and_survives_midflight_snapshot(self):
        monitor = load_module(
            "day0_manual_accept_race", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        previous = {
            "generated_at": "2026-08-24T10:00:05+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 2,
                # A legacy/in-flight snapshot had seen the start marker but
                # had not associated its trigger id or accepted return yet.
                "manual_cycle_marker": "2026-08-24T10:00:00+00:00",
                "trigger_source": "automatic", "trigger_id": "",
                "stages": {"complete": monitor.stage(
                    "success", "old", "2026-08-24T09:59:00+00:00", 2,
                )},
            }],
        }
        current = [{"hostname": "AIR-EXAMPLE-Leaf01", "events": []}]
        marker = {"air-example-leaf01": {
            "timestamp": "2026-08-24T10:00:10+00:00",
            "trigger_source": "manual_cli", "trigger_id": "cli-123",
        }}
        monitor.assign_ztp_rounds(current, previous, marker)
        self.assertEqual(3, current[0]["ztp_round"])
        self.assertEqual("manual_cli", current[0]["trigger_source"])
        self.assertEqual("cli-123", current[0]["trigger_id"])
        self.assertEqual(marker["air-example-leaf01"]["timestamp"], current[0]["manual_cycle_marker"])

        repeated = [{"hostname": "AIR-EXAMPLE-Leaf01", "events": []}]
        monitor.assign_ztp_rounds(
            repeated,
            {"generated_at": "2026-08-24T10:00:20+00:00", "devices": current},
            marker,
        )
        self.assertEqual(3, repeated[0]["ztp_round"])

    def test_latest_manual_marker_prefers_successful_return_time(self):
        monitor = load_module(
            "day0_manual_accept_time", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "manual-trigger/run/AIR-EXAMPLE-Leaf01"
            target.mkdir(parents=True)
            (target / "result.json").write_text(json.dumps({
                "hostname": "AIR-EXAMPLE-Leaf01", "state": "triggered",
                "started_at": "2026-08-24T10:00:00+00:00",
                "command_started_at": "2026-08-24T10:00:03+00:00",
                "finished_at": "2026-08-24T10:00:10+00:00",
                "trigger_source": "manual_cli", "trigger_id": "cli-123",
            }), encoding="utf-8")
            markers = monitor.latest_manual_trigger_markers(Path(directory))
        self.assertEqual(
            "2026-08-24T10:00:10+00:00",
            markers["air-example-leaf01"]["timestamp"],
        )
        self.assertEqual(
            "2026-08-24T10:00:03+00:00",
            markers["air-example-leaf01"]["command_started_at"],
        )

    def test_completed_monitor_keeps_configured_watch_interval(self):
        source = (ROOT / "DAY0-Prepare/12-ztp-monitor.py").read_text(encoding="utf-8")
        self.assertNotIn("--post-complete-watch", source)
        self.assertIn("controlled_sleep(max(args.watch, 5))", source)

    def test_load_does_not_prompt_or_configure_management_service_ip(self):
        source = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        self.assertNotIn("可选配置管理服务器 service_ip", source)
        self.assertNotIn("是否根据 02-dhcp-subnet_config.csv 把 service_ip", source)
        self.assertNotIn("maybe_configure_service_ips(inputs", source)
        self.assertNotIn('mgmt.get("service_ip"', source)

    def test_load_renders_both_role_specific_manual_ztp_helpers(self):
        load = load_module("day0_load_manual_helpers", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory() as directory:
            ztp_root = Path(directory) / "ztp"
            templates = ztp_root / "templates"
            templates.mkdir(parents=True)
            (templates / "ztp-bootstrap.sh").write_text(
                (ROOT / "ztp/templates/ztp-bootstrap.sh").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            pubkey = Path(directory) / "laptop.pub"
            pubkey.write_text("ssh-ed25519 AAAATEST test\n", encoding="utf-8")
            management_placeholder = Path(directory) / "mgmt-server.pub"
            management_placeholder.touch()
            settings = load.GlobalSettings(
                dhcp_enabled=True, dhcp_package="isc-dhcp-server",
                http_enabled=True, http_package="apache2",
                http_root=ROOT, ztp_enabled=True, ztp_prefix="/ztp",
                http_address="203.0.113.80",
                ztp_ips={
                    "air_oob": ("192.0.2.10",),
                    "air_oobofoob": ("198.51.100.10",),
                },
                versions={"eth": "5.16.4"},
            )
            original = load.ZTP_DIR
            try:
                load.ZTP_DIR = ztp_root
                with contextlib.redirect_stdout(io.StringIO()):
                    load.render_ztp_runtime(
                        settings, (pubkey, management_placeholder),
                        frozenset({"eth"}), dry_run=False,
                    )
            finally:
                load.ZTP_DIR = original
            for filename in (
                "ztp-bootstrap_oob.sh", "ztp-bootstrap_oobofoob.sh",
            ):
                rendered_path = ztp_root / filename
                rendered = rendered_path.read_text(encoding="utf-8")
                self.assertIn(
                    'MANUAL_ZTP_OOB_URL="http://203.0.113.80/ztp/ztp-bootstrap_oob.sh"',
                    rendered,
                )
                self.assertIn(
                    'MANUAL_ZTP_OOBOFOOB_URL="http://203.0.113.80/ztp/ztp-bootstrap_oobofoob.sh"',
                    rendered,
                )
                self.assertIn('ZTP_SERVER="http://203.0.113.80"', rendered)
                self.assertNotIn('reset_helper="/usr/local/sbin/http-manual-reset-${role}"', rendered)
                self.assertNotIn("scheduled Cumulus reinstall", rendered)
                self.assertIn("legacy reset helpers removed", rendered)
                self.assertIn(
                    '"${ZTP_URL_PREFIX}/config/publickey/laptop.pub"', rendered,
                )
                self.assertIn(
                    '"${ZTP_URL_PREFIX}/config/publickey/mgmt-server.pub"', rendered,
                    "empty preparation placeholder must retain the fixed management-key URL",
                )
                syntax = subprocess.run(
                    ["bash", "-n", str(rendered_path)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, syntax.returncode, syntax.stderr)

    def test_load_generates_nvos_ztp_json_from_immutable_safe_template(self):
        load = load_module("day0_load_nvos_ztp_json", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory() as directory:
            ztp_root = Path(directory) / "ztp"
            templates = ztp_root / "templates"
            templates.mkdir(parents=True)
            for filename in ("ztp-bootstrap.sh", "ztp.json"):
                (templates / filename).write_bytes(
                    (ROOT / "ztp/templates" / filename).read_bytes()
                )
            template_before = (templates / "ztp.json").read_bytes()
            pubkey = Path(directory) / "operator.pub"
            pubkey.write_text(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest operator\n",
                encoding="utf-8",
            )
            settings = load.GlobalSettings(
                dhcp_enabled=True, dhcp_package="isc-dhcp-server",
                http_enabled=True, http_package="apache2",
                http_root=ROOT, ztp_enabled=True, ztp_prefix="/day0-ztp",
                http_address="203.0.113.80",
                ztp_ips={"prod_oob": ("192.0.2.20",)},
                versions={"eth": "5.16.4"},
            )
            original = load.ZTP_DIR
            try:
                load.ZTP_DIR = ztp_root
                with contextlib.redirect_stdout(io.StringIO()):
                    load.render_ztp_runtime(
                        settings, (pubkey,), frozenset({"ib"}), dry_run=True,
                    )
                self.assertFalse((ztp_root / "ztp.json").exists())
                with contextlib.redirect_stdout(io.StringIO()):
                    load.render_ztp_runtime(
                        settings, (pubkey,), frozenset({"ib"}), dry_run=False,
                    )
            finally:
                load.ZTP_DIR = original

            self.assertEqual(template_before, (templates / "ztp.json").read_bytes())
            rendered = json.loads((ztp_root / "ztp.json").read_text(encoding="utf-8"))
            self.assertEqual(
                ["203.0.113.80", "localhost"],
                rendered["ztp"]["01-connectivity-check"]["ping-hosts"],
            )
            self.assertEqual(
                "http://203.0.113.80/day0-ztp/config/nvos/disable-password-hardening.nv",
                rendered["ztp"]["02-commands-list"]["url"],
            )
            self.assertEqual(
                "http://203.0.113.80/day0-ztp/ztp-bootstrap_oob.sh",
                rendered["ztp"]["03-provisioning-script"]["url"],
            )

    def test_dhcp_restart_requires_all_ztp_url_ips_on_local_interfaces(self):
        load = load_module("day0_load_dhcp_url_gate", ROOT / "DAY0-Prepare/11-load.py")
        bindings = ("192.0.2.200/24", "198.51.100.200/24")
        assignments = {
            "192.0.2.200": {("bond0", 24)},
            "198.51.100.200": {("bond0", 25)},
        }
        self.assertEqual(
            ["198.51.100.200/24"],
            load.missing_ztp_url_bindings(bindings, assignments),
        )
        source = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        gate = source.index("ensure_ztp_url_network_ready(inputs, dry_run=dry_run)")
        restart = source.index('"restart", "isc-dhcp-server"', gate)
        self.assertLess(gate, restart)
        self.assertIn("非交互模式无法确认接口/路由配置", source)

    def test_ztp_monitor_uses_same_subnet_svi_as_ssh_fallback(self):
        monitor = load_module("day0_ztp_monitor_fallback", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        header = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
            "eth1_ip,netmask,eth1_gw,eth1_mac,vlan_id,svi_ip,netmask\n"
        )
        rows = (
            "EXAMPLE-OOB-Leaf03,eth,oobofoob-leaf,192.0.2.150,24,192.0.2.1,"
            "02:00:00:00:00:30,,,,,100,192.0.2.145,24\n"
            "AIR-EXAMPLE-OOB-Leaf03,air,oobofoob-leaf,192.0.2.150,24,192.0.2.1,"
            "02:00:00:00:01:30,,,,,,,\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "02-devices_config.csv"
            inventory.write_text(header + rows, encoding="utf-8")
            devices = {
                device["hostname"]: device
                for device in monitor.read_devices(
                    inventory, "all", air_json=root / "missing-air.json",
                    dhcp_leases=None,
                )
            }
        self.assertEqual(
            ["192.0.2.150", "192.0.2.145"],
            devices["EXAMPLE-OOB-Leaf03"]["ssh_ips"],
        )
        self.assertEqual(
            ["192.0.2.150", "192.0.2.145"],
            devices["AIR-EXAMPLE-OOB-Leaf03"]["ssh_ips"],
        )
        self.assertEqual(
            {"192.0.2.150": "eth0", "192.0.2.145": "vlan100"},
            devices["AIR-EXAMPLE-OOB-Leaf03"]["ssh_interfaces"],
        )

    def test_ztp_monitor_ssh_falls_back_after_eth0_is_unreachable(self):
        monitor = load_module("day0_ztp_monitor_ssh_fallback", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        device = {
            "hostname": "EXAMPLE-OOB-Staging-Leaf03", "type": "eth", "template": "oobofoob-leaf",
            "ip": "192.0.2.150", "ssh_ips": ["192.0.2.150", "192.0.2.145"],
            "ssh_user": "cumulus", "mac_plain": "0200000000c0",
        }

        def fake_run(command, timeout=20):
            target = next((part for part in command if part.startswith("cumulus@")), "")
            if target.endswith("@192.0.2.150"):
                return {"returncode": 255, "stdout": "", "stderr": "No route to host"}
            return {
                "returncode": 0,
                "stdout": "__HOSTNAME_BEGIN__\nOOB-Staging-Leaf03\n__HOSTNAME_END__\n",
                "stderr": "",
            }

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            monitor, "run_command", side_effect=fake_run,
        ):
            result = monitor.collect_switch(
                device, 2, None, Path(directory) / "known_hosts"
            )
        self.assertEqual("ok", result["kind"])
        self.assertEqual("192.0.2.145", result["connected_ip"])
        self.assertIn("192.0.2.150", result["attempt_errors"][0])
        self.assertEqual([
            {"ip": "192.0.2.150", "status": "failed", "error": "No route to host"},
            {"ip": "192.0.2.145", "status": "success", "error": ""},
        ], result["attempts"])

    def test_ztp_monitor_probes_all_static_same_subnet_addresses_after_first_success(self):
        monitor = load_module(
            "day0_ztp_monitor_multi_address_probe",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        html = load_module(
            "monitor_ztp_multi_address_green",
            ROOT / "monitor/generate-monitor-html.py",
        )
        calls = []

        def fake_run(command, timeout=20):
            calls.append(command)
            return {
                "returncode": 0,
                "stdout": (
                    "__HOSTNAME_BEGIN__\nEXAMPLE-Leaf03\n__HOSTNAME_END__\n"
                    "__ETH0_MAC_BEGIN__\n02:00:00:00:00:30\n__ETH0_MAC_END__\n"
                    "__ETH1_MAC_BEGIN__\n\n__ETH1_MAC_END__\n"
                    "__INTERFACE_MACS_BEGIN__\n"
                    "eth0=02:00:00:00:00:30\n"
                    "vlan100=02:00:00:00:00:30\n"
                    "__INTERFACE_MACS_END__\n"
                ),
                "stderr": "",
            }

        device = {
            "hostname": "EXAMPLE-Leaf03", "type": "eth", "template": "leaf",
            "ip": "192.0.2.150", "ssh_user": "cumulus",
            "ssh_ips": ["192.0.2.150", "192.0.2.145"],
            "ssh_interfaces": {
                "192.0.2.150": "eth0", "192.0.2.145": "vlan100",
            },
            "mac": "02:00:00:00:00:30", "mac_plain": "020000000030",
            "candidate_identity": {
                "192.0.2.150": ("eth0", "020000000030"),
                "192.0.2.145": ("eth0", "020000000030"),
            },
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            "issues": [], "events": [],
        }
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            monitor, "run_command", side_effect=fake_run,
        ):
            result = monitor.collect_switch(
                device, 2, None, Path(directory) / "known_hosts",
            )

        self.assertEqual("192.0.2.150", result["connected_ip"])
        self.assertEqual([
            {"ip": "192.0.2.150", "status": "success", "error": ""},
            {"ip": "192.0.2.145", "status": "success", "error": ""},
        ], result["attempts"])
        self.assertEqual(2, len(calls))
        self.assertIn("__ZTP_LOG_BEGIN__", calls[0][-1])
        self.assertNotIn("__ZTP_LOG_BEGIN__", calls[1][-1])

        monitor.analyze_switch(device, result)
        device.update({"overall": "success", "progress": {"percent": 100}})
        rendered = html.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-09-08T12:00:00+08:00",
            "devices": [device],
        })
        self.assertRegex(
            rendered,
            r'ztp-ip-success[^>]*>.*eth0:</span> 192\.0\.2\.150</span>',
        )
        self.assertRegex(
            rendered,
            r'ztp-ip-standby[^>]*>.*vlan100:</span> 192\.0\.2\.145</span>',
        )
        self.assertIn("备用管理地址", rendered)

    def test_ztp_secondary_address_must_match_device_identity_before_green(self):
        monitor = load_module(
            "day0_ztp_monitor_secondary_identity",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        calls = []

        def fake_run(command, timeout=20):
            calls.append(command)
            target = next(part for part in command if part.startswith("cumulus@"))
            hostname = "EXAMPLE-Leaf03" if target.endswith("192.0.2.150") else "OTHER-Leaf99"
            return {
                "returncode": 0,
                "stdout": (
                    f"__HOSTNAME_BEGIN__\n{hostname}\n__HOSTNAME_END__\n"
                    "__ETH0_MAC_BEGIN__\n02:00:00:00:00:30\n__ETH0_MAC_END__\n"
                    "__ETH1_MAC_BEGIN__\n\n__ETH1_MAC_END__\n"
                    "__INTERFACE_MACS_BEGIN__\n"
                    "eth0=02:00:00:00:00:30\n"
                    "__INTERFACE_MACS_END__\n"
                ),
                "stderr": "",
            }

        device = {
            "hostname": "EXAMPLE-Leaf03", "type": "eth",
            "ip": "192.0.2.150", "ssh_user": "cumulus",
            "ssh_ips": ["192.0.2.150", "192.0.2.145"],
            "mac_plain": "020000000030",
            "candidate_identity": {
                "192.0.2.150": ("eth0", "020000000030"),
                "192.0.2.145": ("eth0", "020000000030"),
            },
        }
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            monitor, "run_command", side_effect=fake_run,
        ):
            result = monitor.collect_switch(
                device, 2, None, Path(directory) / "known_hosts",
            )

        self.assertEqual("192.0.2.150", result["connected_ip"])
        self.assertEqual("success", result["attempts"][0]["status"])
        self.assertEqual("failed", result["attempts"][1]["status"])
        self.assertIn("hostname mismatch", result["attempts"][1]["error"])
        self.assertEqual("EXAMPLE-Leaf03", result["remote_hostname"])
        self.assertEqual(2, len(calls))

    def test_ztp_ip_cell_colors_failed_and_connected_candidates(self):
        html = load_module(
            "monitor_ztp_ip_probe_colors", ROOT / "monitor/generate-monitor-html.py",
        )
        stages = {
            name: {"status": "pending"}
            for name in ("dhcp", "bootstrap", "config_http", "ssh", "network",
                         "version", "config_apply", "ssh_keys", "complete")
        }
        status = {
            "available": True, "generated_at": "2026-08-24T10:00:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf03", "type": "air", "ip": "192.0.2.150",
                "mac": "02:00:00:00:00:03", "stages": stages,
                "overall": "warning", "progress": {"percent": 80}, "issues": [],
                "ip_probe": {
                    "candidates": ["192.0.2.150", "192.0.2.145"],
                    "interfaces": {
                        "192.0.2.150": "eth0", "192.0.2.145": "vlan100",
                    },
                    "connected_ip": "192.0.2.145",
                    "attempts": [
                        {"ip": "192.0.2.150", "status": "failed"},
                        {"ip": "192.0.2.145", "status": "success"},
                    ],
                },
            }],
        }
        rows = html.render_ztp_status_rows(status)
        self.assertRegex(rows, r'ztp-ip-failed[^>]*>.*eth0:</span> 192\.0\.2\.150</span>')
        self.assertRegex(rows, r'ztp-ip-success[^>]*>.*vlan100:</span> 192\.0\.2\.145</span>')

    def test_dynamic_air_dhcp_success_and_eth0_address_are_yellow(self):
        html = load_module(
            "monitor_dynamic_air_dhcp_color", ROOT / "monitor/generate-monitor-html.py",
        )
        stages = {
            name: {"status": "pending", "success_index": 0}
            for name in ("dhcp", "bootstrap", "config_http", "ssh", "network",
                         "version", "config_apply", "ssh_keys", "complete")
        }
        stages["dhcp"] = {
            "status": "success", "success_index": 1,
            "detail": "DHCPACK 192.0.2.21",
        }
        rendered = html.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-08-30T17:00:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-FW01", "type": "air", "template": "fw",
                "ip": "192.0.2.21", "mac": "02:00:00:00:00:21",
                "dynamic_dhcp": True, "address_source": "dhcp-event",
                "ztp_round": 1, "stages": stages, "overall": "running",
                "progress": {"percent": 10}, "issues": [],
                "ip_probe": {
                    "candidates": ["192.0.2.21"],
                    "interfaces": {"192.0.2.21": "eth0"},
                    "connected_ip": "192.0.2.21",
                    "attempts": [{"ip": "192.0.2.21", "status": "success"}],
                },
            }],
        })
        self.assertIn('data-group="air__other"', rendered)
        self.assertIn('ztp-success ztp-dhcp-dynamic">成功1', rendered)
        self.assertIn('class="ztp-ip ztp-ip-dynamic"', rendered)
        self.assertIn("地址由动态 DHCP 分配", rendered)

    def test_missing_eth0_ip_renders_bound_ztp_transit_address_yellow(self):
        html = load_module(
            "monitor_ztp_transit_fallback_color",
            ROOT / "monitor/generate-monitor-html.py",
        )
        stages = {
            name: {"status": "pending", "success_index": 0}
            for name in ("dhcp", "bootstrap", "config_http", "ssh", "network",
                         "version", "config_apply", "ssh_keys", "complete")
        }
        stages["dhcp"] = {
            "status": "success", "success_index": 1,
            "detail": "DHCPACK 198.51.100.201",
        }
        rendered = html.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-08-31T14:37:01+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-FGT-FW", "type": "air", "ip": "",
                "mac": "02:00:00:00:00:49", "ztp_round": 1,
                "stages": stages, "overall": "warning",
                "progress": {"percent": 33}, "issues": [],
                "ssh_ips": ["198.51.100.201"],
                "ztp_transport_ips": ["198.51.100.201"],
                "ip_probe": {
                    "candidates": ["198.51.100.201"],
                    "interfaces": {"198.51.100.201": "ZTP transit (swp2)"},
                    "connected_ip": "198.51.100.201",
                    "attempts": [{
                        "ip": "198.51.100.201", "status": "success",
                    }],
                },
            }],
        })
        self.assertIn('class="ztp-ip ztp-ip-dynamic"', rendered)
        self.assertIn("ZTP transit (swp2):", rendered)
        self.assertIn("198.51.100.201", rendered)
        self.assertIn("ZTP transit 地址已通过双重 MAC 校验", rendered)
        self.assertNotIn("DHCP 未分配", rendered)

    def test_unused_vlan_candidate_is_rendered_gray(self):
        html = load_module(
            "monitor_ztp_unused_vlan_gray", ROOT / "monitor/generate-monitor-html.py",
        )
        stages = {name: {"status": "pending"} for name in (
            "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
            "config_apply", "ssh_keys", "complete",
        )}
        status = {
            "available": True, "generated_at": "2026-08-24T10:00:00+08:00",
            "devices": [{
                "hostname": "EXAMPLE-Leaf03", "type": "eth", "ip": "192.0.2.150",
                "mac": "02:00:00:00:00:03", "stages": stages,
                "overall": "success", "progress": {"percent": 100}, "issues": [],
                "ip_probe": {
                    "candidates": ["192.0.2.150", "192.0.2.145"],
                    "interfaces": {
                        "192.0.2.150": "eth0", "192.0.2.145": "vlan100",
                    },
                    "connected_ip": "192.0.2.150",
                    "attempts": [{"ip": "192.0.2.150", "status": "success"}],
                },
            }],
        }
        rows = html.render_ztp_status_rows(status)
        self.assertRegex(rows, r'ztp-ip-neutral[^>]*>.*vlan100:</span> 192\.0\.2\.145</span>')

    def test_insufficient_identity_is_distinct_from_not_yet_probed(self):
        html = load_module(
            "monitor_ztp_admission_verdict",
            ROOT / "monitor/generate-monitor-html.py",
        )
        stages = {name: {"status": "pending"} for name in (
            "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
            "config_apply", "ssh_keys", "complete",
        )}
        status = {
            "available": True, "generated_at": "2026-09-20T10:00:00+08:00",
            "devices": [{
                "hostname": "EXAMPLE-Leaf04", "type": "eth", "ip": "192.0.2.44",
                "mac": "02:00:00:00:00:44", "stages": stages,
                "overall": "warning", "progress": {"percent": 0}, "issues": [],
                "collection_admission": {
                    "schema_version": 1, "eligible": False,
                    "input_row_identity": {
                        "hostname": "EXAMPLE-Leaf04",
                        "identity_macs": ["020000000044"],
                    },
                    "addresses": [{
                        "address": "192.0.2.44", "eligible": False,
                        "provisioning_relationship": "unknown",
                        "missing_evidence": [
                            "http_identity_claim", "unique_inventory_address",
                            "dhcp_mac_owner", "posthoc_device_identity",
                        ],
                        "paths": {
                            "posthoc_identity": {
                                "status": "identity_mismatch",
                                "source": "ssh-posthoc",
                                "source_kind": "device_reported",
                            },
                        },
                    }],
                },
                "ip_probe": {
                    "candidates": ["192.0.2.44"],
                    "interfaces": {"192.0.2.44": "eth0"},
                    "connected_ip": "", "attempts": [],
                },
            }],
        }
        insufficient = html.render_ztp_status_rows(status)
        self.assertIn("ztp-ip-insufficient", insufficient)
        self.assertIn("HTTP 身份声明", insufficient)
        self.assertIn("清单地址唯一性", insufficient)
        self.assertIn("DHCP MAC owner", insufficient)
        self.assertIn("设备事后身份", insufficient)
        self.assertIn("可能尚未产生，或设备不经本系统配置", insufficient)
        self.assertIn("共享地址需由设备自报或其他可信来源验证", insufficient)
        self.assertIn("设备事后身份与唯一清单行不匹配", insufficient)
        self.assertNotIn("配置错误", insufficient)
        self.assertNotIn("请修复", insufficient)
        self.assertNotIn("该地址尚未探测或报告未记录结果", insufficient)

        status["devices"][0]["collection_admission"]["eligible"] = True
        status["devices"][0]["collection_admission"]["addresses"][0].update({
            "eligible": True, "missing_evidence": [],
        })
        pending = html.render_ztp_status_rows(status)
        self.assertNotIn("ztp-ip-insufficient", pending)
        self.assertIn("该地址尚未探测或报告未记录结果", pending)

    def test_ztp_shared_ip_events_belong_only_to_observed_mac(self):
        monitor = load_module("day0_ztp_monitor_identity", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        devices = [
            {
                "hostname": "EXAMPLE-Border01", "type": "eth", "ip": "192.0.2.10",
                "mac_plain": "020000000001", "events": [],
                "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            },
            {
                "hostname": "AIR-EXAMPLE-Border01", "type": "air", "ip": "192.0.2.10",
                "mac_plain": "020000000002", "events": [],
                "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            },
        ]
        dhcp = [{
            "kind": "DHCPACK", "mac_plain": "020000000002", "ip": "192.0.2.10",
            "timestamp": "2026-08-24T14:30:00+08:00", "raw": "DHCPACK",
        }]
        apache = [{
            "ip": "192.0.2.10", "path": "/ztp/ztp-bootstrap_oob.sh",
            "method": "GET", "status": 200,
            "timestamp": "2026-08-24T14:30:01+08:00", "raw": "GET",
        }]

        owners = monitor.correlate_server_events(devices, dhcp, apache)
        self.assertIs(owners["192.0.2.10"], devices[1])
        self.assertEqual("pending", devices[0]["stages"]["dhcp"]["status"])
        self.assertEqual("pending", devices[0]["stages"]["bootstrap"]["status"])
        self.assertEqual("success", devices[1]["stages"]["dhcp"]["status"])
        self.assertEqual("success", devices[1]["stages"]["bootstrap"]["status"])
        self.assertEqual([devices[1]], monitor.devices_for_switch_collection(devices, owners))

    def test_collection_gate_emits_per_address_admission_verdicts(self):
        monitor = load_module(
            "day0_ztp_admission_verdict",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        shared = [
            {
                "hostname": "EXAMPLE-Border01", "type": "eth",
                "ip": "192.0.2.10", "mac_plain": "020000000001",
            },
            {
                "hostname": "AIR-EXAMPLE-Border01", "type": "air",
                "ip": "192.0.2.10", "mac_plain": "020000000002",
            },
        ]
        self.assertEqual([], monitor.devices_for_switch_collection(shared, {}))
        for device in shared:
            verdict = device["collection_admission"]
            self.assertEqual(1, verdict["schema_version"])
            self.assertFalse(verdict["eligible"])
            self.assertEqual(
                {
                    "hostname": device["hostname"],
                    "identity_macs": [device["mac_plain"]],
                },
                verdict["input_row_identity"],
            )
            address = verdict["addresses"][0]
            self.assertEqual("192.0.2.10", address["address"])
            self.assertFalse(address["eligible"])
            self.assertEqual("unknown", address["provisioning_relationship"])
            self.assertEqual(
                [
                    "http_identity_claim", "unique_inventory_address",
                    "dhcp_mac_owner", "posthoc_device_identity",
                ],
                address["missing_evidence"],
            )
            self.assertEqual("missing", address["paths"]["http_claim"]["status"])
            self.assertEqual("ambiguous", address["paths"]["ip_uniqueness"]["status"])
            self.assertEqual("missing", address["paths"]["dhcp_owner"]["status"])
            self.assertEqual(
                "unknown", address["paths"]["http_claim"]["applicability"],
            )
            self.assertEqual(
                "applicable", address["paths"]["ip_uniqueness"]["applicability"],
            )
            self.assertEqual(
                "unknown", address["paths"]["dhcp_owner"]["applicability"],
            )
            self.assertEqual(
                "local_observation", address["paths"]["http_claim"]["source_kind"],
            )
            self.assertEqual(
                "inventory", address["paths"]["ip_uniqueness"]["source_kind"],
            )
            self.assertEqual(
                "local_observation", address["paths"]["dhcp_owner"]["source_kind"],
            )
            for path in address["paths"].values():
                self.assertEqual("192.0.2.10", path["address"])
                self.assertIn("source", path)
                self.assertIn("observed_identity", path)
                self.assertIn("observation_time", path)

        claim = {
            "ip": "192.0.2.10", "device": shared[0],
            "holder_mac": "020000000099", "requested_mac": "020000000001",
            "claimed_at": "2026-09-20T10:00:00+08:00",
        }
        selected = monitor.devices_for_switch_collection(
            shared, {"192.0.2.10": shared[1]},
            http_identity_claims={"192.0.2.10": claim},
        )
        self.assertEqual(shared, selected)
        prod_paths = shared[0]["collection_admission"]["addresses"][0]["paths"]
        air_paths = shared[1]["collection_admission"]["addresses"][0]["paths"]
        self.assertEqual("matched", prod_paths["http_claim"]["status"])
        self.assertEqual("conflict", prod_paths["dhcp_owner"]["status"])
        self.assertEqual("conflict", air_paths["http_claim"]["status"])
        self.assertEqual("matched", air_paths["dhcp_owner"]["status"])
        self.assertEqual([], shared[0]["collection_admission"]["addresses"][0]["missing_evidence"])
        self.assertEqual([], shared[1]["collection_admission"]["addresses"][0]["missing_evidence"])

        transit_claim = dict(
            claim, ip="198.51.100.201", holder_mac="020000000098",
        )
        selected = monitor.devices_for_switch_collection(
            shared, {},
            http_identity_claims={"198.51.100.201": transit_claim},
        )
        self.assertEqual([shared[0]], selected)
        canonical_http = shared[0]["collection_admission"]["addresses"][0][
            "paths"
        ]["http_claim"]
        self.assertEqual("matched", canonical_http["status"])
        self.assertEqual(
            "198.51.100.201", canonical_http["observed_identity"]["claim_address"],
        )

    def test_air_hostname_keeps_environment_prefix(self):
        monitor = load_module("day0_ztp_monitor_air_hostname", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        device = {
            "hostname": "AIR-EXAMPLE-OOBofOOB-Leaf01", "type": "air",
            "ip": "192.0.2.10", "issues": [],
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }
        result = {
            "kind": "ok", "stderr": "", "remote_hostname": "AIR-EXAMPLE-OOBOFOOB-Leaf01",
            "host_key_refreshed": False, "ztp_log": "", "ifreload_log": "",
            "failed_yaml": "", "host_key_commands": [],
        }
        monitor.analyze_switch(device, result)
        self.assertNotIn("HOSTNAME_MISMATCH", {issue["code"] for issue in device["issues"]})

    def test_ztp_completion_uses_device_log_timestamp(self):
        monitor = load_module(
            "day0_ztp_completion_timestamp", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        timestamp = monitor.ztp_completion_timestamp(
            "[2026-08-24 06:31:07] [ZTP] Cumulus provision complete\n"
            "[2026-08-24 06:31:08] ======================== ZTP FINISH ========================\n",
            monitor.dt.timezone.utc,
        )
        self.assertEqual("2026-08-24T06:31:07+00:00", timestamp)
        self.assertEqual(
            "2026-08-24T06:30:58+00:00",
            monitor.ztp_event_timestamp(
                "[2026-08-24 06:30:58] [ZTP] Network check passed: vrf=default\n",
                r"Network check passed", monitor.dt.timezone.utc,
            ),
        )
        self.assertEqual(
            "2026-08-24T06:31:07+00:00",
            monitor.ztp_completion_timestamp(
                "[2026-08-24T06:31:07Z] [ZTP] Cumulus provision complete\n",
                monitor.dt.timezone(monitor.dt.timedelta(hours=8)),
            ),
        )
        self.assertEqual(
            "2026-08-24T06:30:58+00:00",
            monitor.ztp_event_timestamp(
                "[2026-08-24T06:30:58Z] [ZTP] Network check passed: vrf=default\n",
                r"Network check passed",
                monitor.dt.timezone(monitor.dt.timedelta(hours=8)),
            ),
        )

    def test_bootstrap_logs_use_rfc3339_utc(self):
        expected = "date -u '+%Y-%m-%dT%H:%M:%SZ'"
        legacy = "date '+%Y-%m-%d %H:%M:%S'"
        source = (ROOT / "ztp/templates/ztp-bootstrap.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn(expected, source)
        self.assertNotIn(legacy, source)

    def test_switch_log_stages_keep_their_own_event_times(self):
        monitor = load_module(
            "day0_ztp_stage_event_times", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        device = {
            "hostname": "EXAMPLE-Leaf01", "type": "eth", "ip": "192.0.2.10",
            "issues": [], "ssh_ips": ["192.0.2.10"],
            "ssh_interfaces": {"192.0.2.10": "eth0"},
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }
        log = "\n".join([
            "[2026-08-24 06:30:50] ======================== ZTP START ========================",
            "[2026-08-24 06:30:51] [ZTP] Network check passed: vrf=default",
            "[2026-08-24 06:30:52] [ZTP] Version matched, continue provisioning",
            "[2026-08-24 06:30:53] [ZTP] Load per-MAC config:leaf.yaml",
            "[2026-08-24 06:30:54] [ZTP] Dedicated config:leaf.yaml apply and save complete",
            "[2026-08-24 06:30:55] [ZTP] SSH public key installed: id_ed25519.pub",
            "[2026-08-24 06:30:56] [ZTP] Cumulus provision complete",
            "[2026-08-24 06:30:57] ======================== ZTP FINISH ========================",
        ])
        monitor.analyze_switch(device, {
            "kind": "ok", "connected_ip": "192.0.2.10", "attempts": [],
            "observed_at": "2026-08-24T06:31:00+00:00", "stderr": "",
            "remote_hostname": "EXAMPLE-Leaf01", "host_key_refreshed": False,
            "ztp_log": log, "ifreload_log": "", "failed_yaml": "",
            "host_key_commands": [],
        }, monitor.dt.timezone.utc)
        self.assertEqual(
            "2026-08-24T06:30:51+00:00", device["stages"]["network"]["timestamp"]
        )
        self.assertEqual(
            "2026-08-24T06:30:54+00:00", device["stages"]["config_apply"]["timestamp"]
        )
        self.assertEqual(
            "2026-08-24T06:30:56+00:00", device["stages"]["complete"]["timestamp"]
        )
        self.assertEqual(
            "2026-08-24T06:31:00+00:00", device["stages"]["ssh"]["timestamp"]
        )

    def test_reboot_ignores_completion_log_from_previous_boot(self):
        monitor = load_module(
            "day0_ztp_reboot_cycle", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        device = {
            "hostname": "EXAMPLE-Leaf01", "type": "eth", "ip": "192.0.2.10",
            "issues": [], "ssh_ips": ["192.0.2.10"],
            "ssh_interfaces": {"192.0.2.10": "eth0"},
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
        }
        monitor.analyze_switch(device, {
            "kind": "ok", "connected_ip": "192.0.2.10", "attempts": [],
            "observed_at": "2026-08-24T07:00:00+00:00", "stderr": "",
            "remote_hostname": "EXAMPLE-Leaf01", "host_key_refreshed": False,
            "boot_id": "new-boot", "boot_time": "2000000000",
            "ztp_log": (
                "[2026-08-24 06:30:56] [ZTP] Cumulus provision complete\n"
                "[2026-08-24 06:30:57] ======================== ZTP FINISH ========================\n"
            ),
            "ifreload_log": "", "failed_yaml": "", "host_key_commands": [],
        }, monitor.dt.timezone.utc)
        self.assertEqual("pending", device["stages"]["complete"]["status"])
        self.assertIn(
            "STALE_ZTP_LOG_AFTER_REBOOT",
            {issue["code"] for issue in device["issues"]},
        )

    def test_completion_signature_changes_for_a_new_boot_cycle(self):
        monitor = load_module(
            "day0_ztp_completion_cycle", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        def report(boot_id, timestamp):
            return {"devices": [{
                "hostname": "EXAMPLE-Leaf01", "boot_id": boot_id,
                "stages": {"complete": {"status": "success", "timestamp": timestamp}},
            }]}
        first = monitor.completion_signature(report("boot-a", "2026-08-24T06:00:00+00:00"))
        same = monitor.completion_signature(report("boot-a", "2026-08-24T06:00:00+00:00"))
        second = monitor.completion_signature(report("boot-b", "2026-08-24T08:00:00+00:00"))
        self.assertEqual(first, same)
        self.assertNotEqual(first, second)

    def test_monitor_page_separates_ztp_start_stop_from_collection_controls(self):
        html = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        ztp_cgi = (ROOT / "monitor/ztp-monitor-control.cgi").read_text(encoding="utf-8")
        switch_cgi = (ROOT / "monitor/switch-collection-control.cgi").read_text(encoding="utf-8")
        self.assertIn("/monitor/control/ztp-monitor", html)
        self.assertIn("/monitor/control/switch-collection", html)
        self.assertIn("/monitor/control/manual-ztp", html)
        self.assertNotIn("/cgi-bin/ztp-monitor-control", html)
        self.assertNotIn("/cgi-bin/switch-collection-control", html)
        self.assertNotIn("/cgi-bin/manual-ztp-control", html)
        self.assertIn("credentials: 'same-origin'", html)
        self.assertIn("结束 ZTP 监控", html)
        self.assertIn("开始 ZTP 监控", html)
        self.assertIn("X-Requested-With", html)
        self.assertIn("action not in {\"start\", \"stop\"}", ztp_cgi)
        self.assertNotIn("collect", ztp_cgi)
        self.assertIn('len(actions) != 1 or actions[0] not in {', switch_cgi)
        for action in (
            "collect", "yaml_backup",
            "continuous_collection_start", "continuous_collection_stop",
            "continuous_backup_start", "continuous_backup_stop",
        ):
            self.assertIn(f'"{action}"', switch_cgi)
        self.assertNotIn('"stop"', switch_cgi)
        self.assertIn(
            "only a non-interrupting collection request is supported",
            switch_cgi,
        )
        self.assertIn("body: `action=${{action}}`", html)
        for label in ("信息收集", "配置备份", "持续收集", "持续备份"):
            self.assertIn(label, html)
        self.assertIn("label.textContent = '收集中'", html)
        self.assertIn(
            'CONTROL_AUTH_PYTHON = Path("/usr/bin/python3")', ztp_cgi,
        )
        self.assertIn(
            'CONTROL_AUTH_HELPER = Path("/usr/local/lib/http-ztp/control-auth.py")',
            ztp_cgi,
        )
        self.assertIn(
            'CONTROL_AUTH_CACHE_ROOT = Path("/var/lib/http-ztp-monitor-auth")',
            ztp_cgi,
        )
        self.assertIn(
            'CONTROL_AUTH_CACHE_DIRECTORY_NAME = "monitor-auth"', ztp_cgi,
        )
        self.assertNotIn('CONTROL_AUTH_CACHE_ROOT = Path("/tmp")', ztp_cgi)
        self.assertIn("subprocess.Popen(", ztp_cgi)
        self.assertIn(
            'os.fspath(CONTROL_AUTH_PYTHON), "-I", "-B", "-c", capsule,',
            ztp_cgi,
        )
        self.assertIn("pass_fds=(helper_descriptor,)", ztp_cgi)
        self.assertIn("stdin=subprocess.DEVNULL", ztp_cgi)
        self.assertIn("env=dict(CONTROL_AUTH_SAFE_ENV)", ztp_cgi)
        self.assertIn("close_fds=True", ztp_cgi)
        self.assertIn("CONTROL_AUTH_OUTPUT_LIMIT", ztp_cgi)
        self.assertIn("CONTROL_AUTH_TIMEOUT_SECONDS", ztp_cgi)
        self.assertNotIn("shell=True", ztp_cgi)
        self.assertNotIn("os.system(", ztp_cgi)
        self.assertNotIn(
            "[os.fspath(CONTROL_AUTH_PYTHON), os.fspath(CONTROL_AUTH_HELPER)",
            ztp_cgi,
        )
        self.assertNotIn("subprocess", switch_cgi)

    def test_ztp_control_does_not_recognize_switch_collection_request(self):
        monitor = load_module(
            "day0_ztp_isolated_control", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        with tempfile.TemporaryDirectory() as directory:
            control = Path(directory) / "ztp-monitor.control"
            control.write_text("collect\n", encoding="utf-8")
            self.assertEqual("running", monitor.monitor_control_state(control))

    def test_switch_worker_resources_are_separate_from_ztp(self):
        worker = (ROOT / "monitor/switch-collection-worker.py").read_text(encoding="utf-8")
        switch_cgi = (ROOT / "monitor/switch-collection-control.cgi").read_text(encoding="utf-8")
        for text in (worker, switch_cgi):
            self.assertIn("switch-collection.request", text)
            self.assertIn("switch-collection.pid", text)
            self.assertNotIn("ztp-monitor.control", text)
            self.assertNotIn("ztp-monitor.pid", text)

    def test_switch_collection_pending_request_is_reported_independently(self):
        with tempfile.TemporaryDirectory() as directory:
            cgi_copy = Path(directory) / "switch_collection_cgi.py"
            cgi_copy.write_text(
                (ROOT / "monitor/switch-collection-control.cgi").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            cgi = load_module("switch_collection_cgi", cgi_copy)
            request = Path(directory) / "switch-collection.request"
            request.write_text("collect\n", encoding="utf-8")
            with mock.patch.object(cgi, "REQUEST_FILE", request):
                self.assertEqual("collect", cgi.request_action())

    def test_switch_worker_scope_commands_are_fixed(self):
        worker = load_module(
            "switch_collection_worker", ROOT / "monitor/switch-collection-worker.py"
        )
        air = worker.commands_for_scope("air")
        prod = worker.commands_for_scope("prod")
        self.assertEqual("--air", air[0][-1])
        self.assertIn("--wait-lock", air[0])
        self.assertEqual("600", air[0][air[0].index("--wait-lock") + 1])
        self.assertNotIn("--prod", [item for command in air for item in command])
        self.assertEqual("--prod", prod[0][-1])
        self.assertEqual(3, len(prod))

    def test_manual_collection_waits_for_existing_cron_lock(self):
        for relative in (
            "ethernet/monitor/cron.sh",
            "infiniband/monitor/cron.sh",
            "nvlink/monitor/cron.sh",
        ):
            source = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("--wait-lock", source)
            self.assertIn('flock "${lock_args[@]}" 200', source)
            self.assertIn("LOCK_WAIT=0", source)

    def test_switch_stop_boundaries_preserve_continuous_work_until_drain(self):
        source = (ROOT / "monitor/switch-collection-worker.py").read_text(encoding="utf-8")
        self.assertIn("def stop_all_collectors", source)
        self.assertIn("any(argument in scripts for argument in argv)", source)
        self.assertIn("lane_cancelled(COLLECTION_LANE)", source)
        self.assertNotIn(
            'request_lane_stop(COLLECTION_LANE, origin="manual")', source,
        )
        self.assertIn("def _finalize_continuous_stop_if_requested", source)
        self.assertNotIn(
            'request_lane_stop(COLLECTION_LANE, origin="continuous")', source,
        )
        self.assertNotIn(
            'request_lane_stop(BACKUP_LANE, origin="continuous")', source,
        )
        self.assertNotIn("pkill", source)

    def test_switch_collection_column_reports_success_and_failure(self):
        html = load_module(
            "monitor_switch_collection_result", ROOT / "monitor/generate-monitor-html.py"
        )
        success = html.make_missing_switch("EXAMPLE-Leaf01", "ETH")
        success.update({
            "health": "ok", "collect_time": "2026-08-24 18:30:00",
            "collection_error": "",
        })
        success_row = html.render_sw_list_row(success)
        self.assertIn("collect-ok", success_row)
        self.assertIn("成功 · 2026-08-24 18:30:00", success_row)

        failure = html.make_missing_switch("EXAMPLE-Leaf02", "ETH")
        failure["collection_attempt_time"] = "2026-08-24 18:31:00"
        failure_row = html.render_sw_list_row(failure)
        self.assertIn("collect-fail", failure_row)
        self.assertIn("失败 · 2026-08-24 18:31:00", failure_row)
        self.assertIn("本批次未返回采集文件", failure_row)

    def test_production_archive_name_provides_collection_time(self):
        html = load_module(
            "monitor_prod_archive_time", ROOT / "monitor/generate-monitor-html.py"
        )
        parsed = html.parse_archive_time_utc(Path("20260824-1030-prod.tar.gz"))
        self.assertIsNotNone(parsed)

    def test_paused_monitor_wait_does_not_busy_spin(self):
        monitor = load_module(
            "day0_ztp_pause_wait", ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        )
        with mock.patch.object(
            monitor, "monitor_control_state", side_effect=["paused", "running"]
        ), mock.patch.object(
            monitor.time, "monotonic", side_effect=[0, 0, 1, 2]
        ), mock.patch.object(monitor.time, "sleep") as sleep:
            monitor.paused_sleep(10)
        sleep.assert_called_once_with(2)

    def test_ztp_row_puts_event_times_under_status_and_simplifies_overall(self):
        html = load_module(
            "monitor_ztp_completion_time", ROOT / "monitor/generate-monitor-html.py"
        )
        stages = {name: {"status": "success", "timestamp": ""} for name in (
            "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
            "config_apply", "ssh_keys", "complete",
        )}
        stages["complete"]["timestamp"] = "2026-08-24T06:31:07+00:00"
        status = {
            "available": True, "generated_at": "2026-08-24T14:52:10+08:00",
            "devices": [{
                "hostname": "EXAMPLE-Leaf01", "type": "eth", "ip": "192.0.2.10",
                "mac": "02:00:00:00:00:01", "stages": stages,
                "observed_at": "2026-08-24T14:52:09+08:00",
                "overall": "success", "progress": {"percent": 100}, "issues": [],
            }],
        }
        rows = html.render_ztp_status_rows(status)
        self.assertIn(
            '<span class="ztp-event-time">'
            + html.format_ztp_write_time("2026-08-24T06:31:07+00:00")
            + "</span>",
            rows,
        )
        self.assertNotIn("完成：", rows)
        self.assertIn(
            "检查：" + html.format_ztp_write_time("2026-08-24T14:52:09+08:00"),
            rows,
        )
        self.assertNotIn(
            "检查：" + html.format_ztp_write_time("2026-08-24T14:52:10+08:00"),
            rows,
        )
        self.assertIn(
            '<div class="ztp-meta-row ztp-overall-result">'
            '<span class="ztp-state ztp-success">成功1</span>'
            '<span class="ztp-write-time">来源：自动</span></div>',
            rows,
        )
        self.assertIn(
            '<span class="ztp-diagnosis" title="">原因：-</span>', rows,
        )

    def test_air_completion_handoff_uses_scoped_collection(self):
        monitor = load_module("day0_ztp_monitor_handoff", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        scripts = {
            "ethernet": Path("/collect/ethernet.sh"),
            "infiniband": Path("/collect/infiniband.sh"),
            "nvlink": Path("/collect/nvlink.sh"),
        }
        commands = monitor.completion_collection_commands(
            {"devices": [{"type": "air"}]}, scripts,
        )
        self.assertEqual([["bash", "/collect/ethernet.sh", "--air"]], commands)

    def test_prod_completion_handoff_uses_scoped_collection(self):
        monitor = load_module("day0_ztp_monitor_prod_handoff", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        scripts = {
            "ethernet": Path("/collect/ethernet.sh"),
            "infiniband": Path("/collect/infiniband.sh"),
            "nvlink": Path("/collect/nvlink.sh"),
        }
        commands = monitor.completion_collection_commands(
            {"devices": [{"type": "eth"}, {"type": "ib"}]}, scripts,
        )
        self.assertEqual([
            ["bash", "/collect/ethernet.sh", "--prod"],
            ["bash", "/collect/infiniband.sh"],
        ], commands)

    def test_all_scope_handoff_collects_air_and_prod(self):
        monitor = load_module("day0_ztp_monitor_all_handoff", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        scripts = {
            "ethernet": Path("/collect/ethernet.sh"),
            "infiniband": Path("/collect/infiniband.sh"),
            "nvlink": Path("/collect/nvlink.sh"),
        }
        commands = monitor.completion_collection_commands(
            {"devices": [{"type": "air"}, {"type": "eth"}, {"type": "nvl"}]}, scripts,
        )
        self.assertEqual([
            ["bash", "/collect/ethernet.sh", "--air"],
            ["bash", "/collect/ethernet.sh", "--prod"],
            ["bash", "/collect/nvlink.sh"],
        ], commands)

    def test_ztp_html_refresh_propagates_scope(self):
        monitor = load_module("day0_ztp_monitor_html_scope", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "generate-monitor-html.py"
            script.touch()
            with mock.patch.object(
                monitor, "run_command",
                return_value={"returncode": 0, "stdout": "", "stderr": ""},
            ) as run:
                self.assertTrue(monitor.generate_monitor_html(script, "air"))
            self.assertEqual(
                [sys.executable, str(script), "--type", "air"],
                run.call_args.args[0],
            )

    def test_completion_handoff_logs_collector_output_with_timezone(self):
        monitor = load_module("day0_ztp_monitor_logging", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "cron.sh"
            script.touch()
            report = {"devices": [{"type": "air"}]}
            output = io.StringIO()
            with mock.patch.object(
                monitor, "completion_collection_commands",
                return_value=[["bash", str(script), "--air"]],
            ), mock.patch.object(
                monitor, "run_command",
                return_value={"returncode": 0, "stdout": "cron output\n", "stderr": ""},
            ), mock.patch.object(
                monitor, "generate_monitor_html", return_value=True,
            ), contextlib.redirect_stdout(output):
                self.assertTrue(monitor.run_completion_handoff(report, Path("unused"), 60))
            text = output.getvalue()
            self.assertIn("[COLLECT][stdout] cron output", text)
            self.assertRegex(text, r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}\]")
            cron_log = (script.parent / "cronjob.log").read_text(encoding="utf-8")
            self.assertIn("[ZTP-HANDOFF][RUN]", cron_log)
            self.assertIn("cron output", cron_log)
            self.assertIn("[ZTP-HANDOFF][EXIT] 0", cron_log)

    def test_snapshot_history_keeps_only_three_timestamp_directories(self):
        monitor = load_module("day0_ztp_monitor_retention", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for number in range(5):
                (root / f"20260824_12000{number}").mkdir()
            (root / "fixed-data").mkdir()
            removed = monitor._prune_snapshot_history(root)
            self.assertEqual(2, len(removed))
            snapshots = sorted(path.name for path in root.iterdir() if path.name.startswith("2026"))
            self.assertEqual(
                ["20260824_120002", "20260824_120003", "20260824_120004"], snapshots,
            )
            self.assertTrue((root / "fixed-data").is_dir())

    def test_monitor_ssh_preparation_cannot_consume_host_list_stdin(self):
        script = (ROOT / "ethernet/monitor/cron.sh").read_text(encoding="utf-8")
        self.assertIn(
            'output=$(ssh -n $ssh_options "${user}@${candidate}" "$remote_command" 2>&1)',
            script,
        )

    def test_dynamic_air_monitor_accepts_default_hostname_only_after_mac_match(self):
        source = (ROOT / "ethernet/monitor/cron.sh").read_text(encoding="utf-8")

        def shell_function(name):
            start = source.index(f"{name}() {{")
            end = source.index("\n}\n", start) + 3
            return source[start:end]

        harness_source = "\n".join((
            "#!/bin/bash",
            shell_function("valid_host_entry"),
            shell_function("prepare_ssh_host_resilient"),
            r'''
ssh() {
    local remote="${!#}"
    hostname() { printf '%s\n' "$FAKE_HOSTNAME"; }
    cat() {
        if [[ "$1" == "/sys/class/net/eth0/address" ]]; then
            printf '%s\n' "$FAKE_MAC"
        else
            command cat "$@"
        fi
    }
    eval "$remote"
}
SSH_KEY='ssh-ed25519 AAAATEST monitor-test'
PREPARED_ENTRY=''
prepare_ssh_host_resilient 'AIR-EXAMPLE-FW01|192.0.2.21' cumulus "$TEST_ROOT/monitor" ''
result=$?
printf '__RC__=%s\n__PREPARED__=%s\n' "$result" "$PREPARED_ENTRY"
exit 0
''',
        ))

        def run_case(identity, actual_hostname, actual_mac):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                identities = root / "dynamic-identities"
                identities.write_text(identity, encoding="utf-8")
                harness = root / "harness.sh"
                harness.write_text(harness_source, encoding="utf-8")
                environment = os.environ.copy()
                environment.update({
                    "DYNAMIC_AIR_IDENTITIES": str(identities),
                    "FAKE_HOSTNAME": actual_hostname,
                    "FAKE_MAC": actual_mac,
                    "TEST_ROOT": str(root),
                    "HOME": str(root / "home"),
                })
                return subprocess.run(
                    ["bash", str(harness)], env=environment, cwd=root,
                    capture_output=True, text=True, check=False,
                )

        accepted = run_case(
            "AIR-EXAMPLE-FW01|02:00:00:00:00:21|dhcp-lease\n",
            "cumulus", "02:00:00:00:00:21",
        )
        self.assertIn("__RC__=0", accepted.stdout, accepted)
        self.assertIn("__PREPARED__=AIR-EXAMPLE-FW01|192.0.2.21", accepted.stdout)
        self.assertIn("MAC-VERIFIED-HOSTNAME-TRANSITION", accepted.stdout)

        wrong_mac = run_case(
            "AIR-EXAMPLE-FW01|02:00:00:00:00:21|dhcp-lease\n",
            "cumulus", "02:00:00:00:00:99",
        )
        self.assertIn("__RC__=11", wrong_mac.stdout, wrong_mac)
        self.assertIn("ETH0-MAC-MISMATCH", wrong_mac.stdout)

        ordinary_device = run_case("", "cumulus", "02:00:00:00:00:21")
        self.assertIn("__RC__=11", ordinary_device.stdout, ordinary_device)
        self.assertIn("HOSTNAME-MISMATCH", ordinary_device.stdout)

        self.assertIn('>> "$DYNAMIC_AIR_IDENTITIES"', source)

    def test_air_monitor_target_inherits_same_subnet_production_svi(self):
        script = (ROOT / "ethernet/monitor/cron.sh").read_text(encoding="utf-8")
        parser = re.search(
            r"if awk -F',' '(.*?)\n    ' mode=\"\$mode\"", script, re.S,
        )
        self.assertIsNotNone(parser)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "eth.csv"
            inventory.write_text(
                "hostname,type,eth0_ip,netmask,svi_ip,netmask\n"
                "EXAMPLE-Leaf03,eth,192.0.2.150,26,192.0.2.145,26\n"
                "AIR-EXAMPLE-Site-Leaf03,air,192.0.2.150,26,NA,NA\n",
                encoding="utf-8",
            )
            outputs = {name: root / name for name in ("eth", "spx", "ib", "nv")}
            result = subprocess.run([
                "awk", "-F,", parser.group(1), "mode=eth", "filter=air",
                f"eth_file={outputs['eth']}", f"spx_file={outputs['spx']}",
                f"ib_file={outputs['ib']}", f"nv_file={outputs['nv']}",
                str(inventory),
            ], capture_output=True, text=True, check=False)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(
                "AIR-EXAMPLE-Site-Leaf03|192.0.2.150|192.0.2.145\n",
                outputs["eth"].read_text(encoding="utf-8"),
            )

    def test_ethernet_cron_closes_loop_with_exact_archive(self):
        script = (ROOT / "ethernet/monitor/cron.sh").read_text(encoding="utf-8")
        archive_assignment = 'ETH_ARCHIVE="${dir}.tar.gz"'
        post_command = 'python3 "$POST_COLLECT"'
        self.assertIn(archive_assignment, script)
        self.assertIn('--archive "$ETH_ARCHIVE"', script)
        self.assertIn('--environment "${COLLECTION_ENV:-prod}"', script)
        self.assertLess(script.index(archive_assignment), script.index(post_command))
        self.assertIn(
            'python3 "$HTML_GENERATOR" --type "${COLLECTION_ENV:-prod}"',
            script,
        )
        # Owner 2026-10-21: publish whatever this run collected (info/link archives or UFM data),
        # even when another part of the run failed.
        self.assertIn('elif [[ -n "$INFO_ARCHIVE$LINK_ARCHIVE" ]] || (( UFM_COLLECTED )); then', script)

    def test_ethernet_cron_scopes_no_p2p_convert_to_manual_sudo_argv(self):
        """V5-T01 r3 D21 source contract; do not execute cron, sudo, or the recorders."""
        source = (ROOT / "ethernet/monitor/cron.sh").read_text(encoding="utf-8")
        logical = re.sub(r"[ \t]*\\[ \t]*\n[ \t]*", " ", source)
        _, section, dispatch = logical.partition('\nif [[ -n "$ETH_ARCHIVE" ]]; then\n')
        self.assertTrue(section, "the Ethernet dispatch must start from this run's archive")
        ib_nv = 'elif [[ -n "$INFO_ARCHIVE$LINK_ARCHIVE" ]] || (( UFM_COLLECTED )); then'
        eth_branch, section, page_branch = dispatch.partition(ib_nv)
        self.assertTrue(section, "IB/NV/UFM use the page fallback, not the Ethernet analyzer")
        page_branch, section, _ = page_branch.partition("\n# Switch status ")
        self.assertTrue(section, "page refresh precedes the independent switch-status stage")

        def body_lines(text):
            return [line.strip() for line in text.splitlines()
                    if line.strip() and not line.lstrip().startswith("#")]

        # The shared sudo wrapper supplies no policy flag; it forwards the exact leaf arguments.
        self.assertIn('local command=(python3 -B "$program" "$@")', body_lines(logical))
        self.assertIn('post_args=(--archive "$ETH_ARCHIVE" --environment "${COLLECTION_ENV:-prod}")',
                      body_lines(eth_branch))
        self.assertIn('post_args+=(--worker-context-fd 0)', body_lines(eth_branch))
        self.assertEqual([
            'with_report_writer "$eth_reports" python3 "$POST_COLLECT" "${post_args[@]}" '
            '<&"$WORKER_CONTEXT_FD" || post_rc=$?',
            'with_report_writer "$eth_reports" python3 "$POST_COLLECT" "${post_args[@]}" || post_rc=$?',
        ], [line for line in body_lines(eth_branch) if 'python3 "$POST_COLLECT"' in line])
        self.assertIn('elif ! with_report_writer "${BASE}/99-output-p2p" python3 "$POST_COLLECT" '
                      '--archive "$UFM_IBDIAG_ARCHIVE"; then', body_lines(page_branch))
        self.assertIn('elif ! python3 "$HTML_GENERATOR" --type "${COLLECTION_ENV:-prod}"; then',
                      body_lines(page_branch))

        expected = [
            'with_report_writer "$eth_reports" run_root_step ETH-CLOSED-LOOP "$POST_COLLECT" '
            '--archive "$ETH_ARCHIVE" --environment "${COLLECTION_ENV:-prod}" --no-p2p-convert || post_rc=$?',
            'run_root_step MONITOR-HTML "$HTML_GENERATOR" --type "${COLLECTION_ENV:-prod}" '
            '--no-p2p-convert || page_rc=$?',
        ]
        actual_flagged = [line for line in body_lines(logical) if "--no-p2p-convert" in line]
        self.assertEqual([], [line for line in actual_flagged if line not in expected],
                         "no unattended, worker or shared sudo argument may inherit the manual flag")
        for role, branch, command in zip(("ETH-CLOSED-LOOP", "MONITOR-HTML"),
                                         (eth_branch, page_branch), expected):
            with self.subTest(role=role):
                operator = re.search(r"^    if \(\( CRON_COLLECT_ONLY \)\); then\n(.*?)^    elif ",
                                     branch, re.M | re.S)
                self.assertIsNotNone(operator, "the sudo call must stay inside the manual operator branch")
                self.assertEqual([command], [line for line in body_lines(operator.group(1))
                                             if "run_root_step " in line])

    def test_ethernet_post_collect_accepts_mismatch_report_and_refreshes_scope(self):
        module = load_module(
            "ethernet_post_collect",
            ROOT / "ethernet/monitor/post-collect.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "20260830-1200-air.tar.gz"
            archive.write_bytes(b"archive")
            analyzer = root / "analyze_lldp.py"
            analyzer.touch()
            html_generator = root / "generate-monitor-html.py"
            html_generator.touch()
            output_dir = root / "99-output-p2p"
            output_dir.mkdir()
            air_dot = output_dir / "project-air.dot"
            air_dot.write_text('"AIR-EXAMPLE-A":"swp1" -- "AIR-EXAMPLE-B":"swp1"\n', encoding="utf-8")
            report = output_dir / "20260830-1200-air-ethernet-topology-validation.xlsx"

            def fake_run(command):
                if command[1] == str(analyzer):
                    report.write_bytes(b"xlsx")
                    return subprocess.CompletedProcess(command, 1, "mismatch\n", "")
                return subprocess.CompletedProcess(command, 0, "generated\n", "")

            with mock.patch.object(module, "ANALYZER", analyzer), \
                    mock.patch.object(module, "HTML_GENERATOR", html_generator), \
                    mock.patch.object(module, "OUTPUT_DIR", output_dir), \
                    mock.patch.object(module, "run_command", side_effect=fake_run) as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                result = module.main([
                    "--archive", str(archive), "--environment", "air",
                ])

            self.assertEqual(0, result)
            self.assertEqual(2, run.call_count)
            analyze_command = run.call_args_list[0].args[0]
            self.assertEqual(
                str(archive.resolve()),
                analyze_command[analyze_command.index("--archive") + 1],
            )
            self.assertNotIn("--archive-dir", analyze_command)
            self.assertEqual(
                str(air_dot.resolve()),
                analyze_command[analyze_command.index("--dot") + 1],
            )
            self.assertEqual(
                [sys.executable, str(html_generator), "--type", "air"],
                run.call_args_list[1].args[0],
            )

    def test_ethernet_post_collect_forwards_no_p2p_convert_only_to_page_when_requested(self):
        """V5-T01 r3 D14: run real post-collect main, record children instead of launching them."""
        from test_cases.native_cpld_physical_io import owned_test_root

        module = load_module(
            "ethernet_post_collect_v5r_flag",
            ROOT / "ethernet/monitor/post-collect.py",
        )
        flag = "--no-p2p-convert"
        for manual in (False, True):
            with self.subTest(manual=manual), tempfile.TemporaryDirectory(
                prefix="ethpost-v5r-", dir=owned_test_root(),
            ) as directory:
                root = Path(directory).resolve()
                archive = root / "public-fixture-air.tar.gz"
                archive.write_bytes(b"PUBLIC synthetic archive")
                analyzer = root / "analyze_lldp.py"
                analyzer.touch()
                page = root / "generate-monitor-html.py"
                page.touch()
                output = root / "99-output-p2p"
                output.mkdir()
                dot = output / "fixture-air.dot"
                dot.write_text("digraph public_fixture {}\n", encoding="utf-8")
                report = output / "public-fixture-air-ethernet-topology-validation.xlsx"
                analyzer_argv = [sys.executable, str(analyzer), "--archive", str(archive),
                                 "--dot", str(dot), "--output-dir", str(output)]
                page_argv = [sys.executable, str(page), "--type", "air"]

                def fake_run(command):
                    if command[1] == str(analyzer):
                        report.write_bytes(b"PUBLIC synthetic report")
                    return subprocess.CompletedProcess(command, 0, "", "")

                argv = ["--archive", str(archive), "--environment", "air"]
                if manual:
                    argv.append(flag)
                    page_argv.append(flag)
                with mock.patch.object(module, "ANALYZER", analyzer), \
                        mock.patch.object(module, "HTML_GENERATOR", page), \
                        mock.patch.object(module, "OUTPUT_DIR", output), \
                        mock.patch.object(module, "run_command", side_effect=fake_run) as run, \
                        mock.patch.object(subprocess, "Popen",
                                          side_effect=AssertionError("fixture must not launch a process")), \
                        contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()) as stderr:
                    try:
                        result = module.main(argv)
                    except SystemExit as exc:
                        self.fail(f"post-collect rejected the requested options (rc {exc.code}): {stderr.getvalue()}")
                self.assertEqual(0, result)
                self.assertEqual([mock.call(analyzer_argv), mock.call(page_argv)], run.call_args_list)

    def test_ethernet_post_collect_does_not_refresh_html_without_report(self):
        module = load_module(
            "ethernet_post_collect_failure",
            ROOT / "ethernet/monitor/post-collect.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "20260830-1200-prod.tar.gz"
            archive.write_bytes(b"archive")
            analyzer = root / "analyze_lldp.py"
            analyzer.touch()
            html_generator = root / "generate-monitor-html.py"
            html_generator.touch()
            output_dir = root / "99-output-p2p"
            output_dir.mkdir()
            (output_dir / "project-lldpq.dot").write_text(
                '"A":"swp1" -- "B":"swp1"\n', encoding="utf-8",
            )
            failed = subprocess.CompletedProcess([], 2, "", "builder missing")
            with mock.patch.object(module, "ANALYZER", analyzer), \
                    mock.patch.object(module, "HTML_GENERATOR", html_generator), \
                    mock.patch.object(module, "OUTPUT_DIR", output_dir), \
                    mock.patch.object(module, "run_command", return_value=failed) as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                result = module.main([
                    "--archive", str(archive), "--environment", "prod",
                ])
            self.assertEqual(2, result)
            self.assertEqual(1, run.call_count)


class ZtpDhcpLifecycleContractTests(unittest.TestCase):
    def test_variable_width_isc_mac_keeps_runtime_lease_lifecycle(self):
        monitor = load_module(
            "day0_dhcp_variable_width_mac_contract",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        mac_plain = "0200000000c1"
        common = (
            " known=- vendor60_hex=- client61_hex=- user77_hex=-"
        )
        commit = (
            "2026-08-30T20:00:00+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
            "event=commit msg=5 mac=2:0:0:0:0:c1 ip=192.0.2.21"
            f"{common} lease_state=active\n"
        )
        release = (
            "2026-08-30T20:00:01+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
            "event=release msg=7 mac=2:0:0:0:0:c1 ip=192.0.2.21"
            f"{common} lease_state=released\n"
        )
        expiry = (
            "2026-08-30T20:00:02+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
            "event=expiry msg=- mac=2:0:0:0:0:c1 ip=192.0.2.21"
            f"{common} lease_state=expired\n"
        )

        events = monitor.parse_dhcp(commit + release + expiry)
        self.assertEqual(
            ["LEASE_COMMIT", "LEASE_RELEASE", "LEASE_EXPIRY"],
            [event["kind"] for event in events],
        )
        self.assertEqual({mac_plain}, {event["mac_plain"] for event in events})

        def dynamic_device():
            return {
                "hostname": "EXAMPLE-UNKNOWN-0200000000c1",
                "dynamic_dhcp": True,
                "mac_plain": mac_plain,
                "ip": "",
                "ssh_ips": [],
                "lease_state": "active",
                "address_source": "unresolved",
                "issues": [],
                "unbound_identity": True,
                "platform_family": "cumulus",
            }

        committed = dynamic_device()
        monitor.apply_dynamic_dhcp_addresses(
            [committed], monitor.parse_dhcp(commit),
        )
        self.assertEqual("192.0.2.21", committed["ip"])

        released = dynamic_device()
        monitor.apply_dynamic_dhcp_addresses(
            [released], monitor.parse_dhcp(commit + release),
        )
        self.assertEqual("", released["ip"])

        expired = dynamic_device()
        monitor.apply_dynamic_dhcp_addresses(
            [expired], monitor.parse_dhcp(commit + expiry),
        )
        self.assertEqual("", expired["ip"])

    def test_release_clears_live_ip_and_old_ack_cannot_restore_it(self):
        runtime = load_module(
            "dhcp_runtime_release_contract", ROOT / "ztp/tools/dhcp_runtime_inventory.py",
        )
        monitor = load_module(
            "day0_dhcp_release_contract", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "02-devices_config.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_mac\n",
                encoding="utf-8",
            )
            leases = root / "dhcpd.leases"
            leases.write_text(
                "lease 192.0.2.21 {\n"
                "  starts 3 2026/08/30 10:00:00;\n"
                "  ends 3 2099/08/30 13:00:00;\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n}\n",
                encoding="utf-8",
            )
            journal = (
                "2026-08-30T20:00:00+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=packet msg=1 mac=02:00:00:00:00:21 ip=- known=0 "
                "vendor60_hex=43:75:6d:75:6c:75:73 client61_hex=- user77_hex=-\n"
                "2026-08-30T20:00:01+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=commit msg=5 mac=02:00:00:00:00:21 ip=192.0.2.21 "
                "known=- vendor60_hex=- client61_hex=- user77_hex=- lease_state=active\n"
                "2026-08-30T20:00:02+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=release msg=7 mac=02:00:00:00:00:21 ip=192.0.2.21 "
                "known=- vendor60_hex=- client61_hex=- user77_hex=- lease_state=released\n"
            )

            discovered = runtime.unknown_dhcp_devices(
                journal_text=journal, lease_path=leases, inventory_path=inventory,
            )
            self.assertEqual(1, len(discovered))
            self.assertIsNone(discovered[0]["ip"])
            self.assertEqual("192.0.2.21", discovered[0]["last_lease_ip"])
            self.assertEqual("released", discovered[0]["lease_state"])

            devices = monitor.runtime_unknown_devices(
                inventory, journal, scope="prod", dhcp_leases=leases,
            )
            self.assertEqual(1, len(devices))
            device = devices[0]
            self.assertEqual("", device["ip"])
            self.assertEqual([], device["ssh_ips"])
            self.assertFalse(device["ssh_collect_enabled"])
            self.assertEqual("running", device["stages"]["dhcp"]["status"])
            self.assertIn(
                "DHCP_LEASE_NOT_ACTIVE",
                {issue["code"] for issue in device["issues"]},
            )

            events = monitor.parse_dhcp(
                "2026-08-30T19:59:59+08:00 DHCPACK on 192.0.2.21 "
                "to 02:00:00:00:00:21 via eth0\n" + journal
            )
            monitor.apply_dynamic_dhcp_addresses(devices, events)
            self.assertEqual("", device["ip"])
            self.assertEqual([], device["ssh_ips"])
            self.assertEqual({}, device["candidate_identity"])

    def test_older_lease_file_and_ack_do_not_override_new_journal_commit(self):
        runtime = load_module(
            "dhcp_runtime_recency_contract", ROOT / "ztp/tools/dhcp_runtime_inventory.py",
        )
        monitor = load_module(
            "day0_dhcp_recency_contract", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "02-devices_config.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_mac\n",
                encoding="utf-8",
            )
            leases = root / "dhcpd.leases"
            leases.write_text(
                "lease 192.0.2.21 {\n"
                "  starts 3 2026/08/30 10:00:00;\n"
                "  ends 3 2099/08/30 13:00:00;\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:00:00:21;\n}\n",
                encoding="utf-8",
            )
            journal = (
                "2026-08-30T20:00:00+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=packet msg=1 mac=02:00:00:00:00:21 ip=- known=0 "
                "vendor60_hex=43:75:6d:75:6c:75:73 client61_hex=- user77_hex=-\n"
                "2026-08-30T20:00:01+08:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=commit msg=5 mac=02:00:00:00:00:21 ip=192.0.2.22 "
                "known=- vendor60_hex=- client61_hex=- user77_hex=- lease_state=active\n"
            )
            discovered = runtime.unknown_dhcp_devices(
                journal_text=journal, lease_path=leases, inventory_path=inventory,
            )
            self.assertEqual("192.0.2.22", discovered[0]["ip"])
            self.assertEqual("192.0.2.22", discovered[0]["last_lease_ip"])

            device = {
                "hostname": "AIR-EXAMPLE-FW01", "dynamic_dhcp": True,
                "mac_plain": "020000000021", "ip": "192.0.2.22",
                "ssh_ips": ["192.0.2.22"], "lease_state": "active",
                "address_source": "dhcp-lease", "issues": [],
            }
            old_ack = monitor.parse_dhcp(
                "2026-08-30T19:00:00+08:00 DHCPACK on 192.0.2.21 "
                "to 02:00:00:00:00:21 via eth0\n"
            )
            monitor.apply_dynamic_dhcp_addresses([device], old_ack)
            self.assertEqual("192.0.2.22", device["ip"])
            self.assertEqual(["192.0.2.22"], device["ssh_ips"])

    def test_nvos_success_skips_cumulus_version_stage_and_reaches_100(self):
        monitor = load_module(
            "day0_nvos_version_contract", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        mac_plain = "020000000031"
        device = {
            "hostname": "EXAMPLE-IB-Leaf01", "type": "ib", "template": "leaf",
            "ip": "192.0.2.31", "ssh_ips": ["192.0.2.31"],
            "ssh_interfaces": {"192.0.2.31": "eth0"},
            "mac": "02:00:00:00:00:31", "mac_plain": mac_plain,
            "candidate_identity": {"192.0.2.31": ("eth0", mac_plain)},
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            "issues": [], "events": [], "ztp_round": 1,
        }
        device["stages"]["dhcp"] = monitor.stage(
            "success", "DHCPACK", "2026-08-30T20:00:00+08:00",
        )
        ztp_log = "\n".join((
            "[2026-08-30 20:00:01] [ZTP] ZTP START",
            "[2026-08-30 20:00:02] [ZTP] Network check passed",
            "[2026-08-30 20:00:03] [ZTP] Load per-MAC config:http://mgmt/020000000031.yaml",
            "[2026-08-30 20:00:04] [ZTP] Dedicated config:020000000031.yaml apply and save complete",
            "[2026-08-30 20:00:05] [ZTP] SSH public key installed: mgmt-server.pub",
            "[2026-08-30 20:00:06] [ZTP] NVOS provision complete",
            "[2026-08-30 20:00:06] [ZTP] ZTP FINISH",
        ))
        live = "- set:\n    system:\n      hostname: EXAMPLE-IB-Leaf01\n"
        monitor.analyze_switch(device, {
            "kind": "ok", "observed_at": "2026-08-30T20:00:07+08:00",
            "returncode": 0, "batch_mode_verified": True, "identity_frame_valid": True,
            "live_config_observation": {"kind": "ok", "text": live,
                "sha256": hashlib.sha256(live.encode("utf-8")).hexdigest()},
            "connected_ip": "192.0.2.31", "attempts": [],
            "remote_hostname": "EXAMPLE-IB-Leaf01",
            "remote_eth0_mac": "02:00:00:00:00:31", "remote_eth1_mac": "",
            "boot_id": "boot-nvos-1", "boot_time": "0", "ztp_log": ztp_log,
            "ifreload_log": "", "failed_yaml": "", "stderr": "",
            "host_key_refreshed": False, "host_key_commands": [],
        }, monitor.dt.timezone(monitor.dt.timedelta(hours=8)))
        monitor.assign_stage_success_indices([device], None)
        monitor.finalize_device(device)
        self.assertEqual("skipped", device["stages"]["version"]["status"])
        self.assertEqual(1, device["stages"]["version"]["success_index"])
        self.assertEqual({"done": 9, "total": 9, "percent": 100}, device["progress"])
        self.assertEqual("success", device["overall"])

    def test_boot_identity_survives_missing_ztp_log(self):
        monitor = load_module(
            "day0_boot_without_log_contract", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        mac_plain = "020000000031"
        device = {
            "hostname": "EXAMPLE-IB-Leaf01", "type": "ib", "ip": "192.0.2.31",
            "ssh_ips": ["192.0.2.31"], "ssh_interfaces": {"192.0.2.31": "eth0"},
            "mac_plain": mac_plain,
            "candidate_identity": {"192.0.2.31": ("eth0", mac_plain)},
            "stages": {name: monitor.stage() for name in monitor.STAGE_NAMES},
            "issues": [], "events": [],
        }
        monitor.analyze_switch(device, {
            "kind": "ok", "connected_ip": "192.0.2.31", "attempts": [],
            "remote_hostname": "EXAMPLE-IB-Leaf01",
            "remote_eth0_mac": "02:00:00:00:00:31", "remote_eth1_mac": "",
            "boot_id": "new-boot", "boot_time": "12345", "ztp_log": "",
            "ifreload_log": "", "failed_yaml": "", "stderr": "",
            "host_key_refreshed": False, "host_key_commands": [],
        })
        self.assertEqual("new-boot", device["boot_id"])
        self.assertEqual("12345", device["boot_time"])
        self.assertIn("ZTP_LOG_NOT_FOUND", {item["code"] for item in device["issues"]})

    def test_same_boot_dhcp_request_is_not_a_new_round(self):
        monitor = load_module(
            "day0_request_renewal_round_contract", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        previous = {"devices": [{
            "hostname": "EXAMPLE-IB-Leaf01", "ztp_round": 1, "boot_id": "same-boot",
            "cycle_marker": "2026-08-30T20:00:00+08:00",
            "stages": {"complete": {"timestamp": "2026-08-30T20:05:00+08:00"}},
        }]}
        current = [{
            "hostname": "EXAMPLE-IB-Leaf01", "boot_id": "same-boot",
            "events": [{"source": "dhcp", "kind": "DHCPREQUEST",
                        "timestamp": "2026-08-30T20:10:00+08:00"}],
        }]
        monitor.assign_ztp_rounds(current, previous)
        self.assertEqual(1, current[0]["ztp_round"])

        rebooted = [dict(current[0], boot_id="new-boot")]
        monitor.assign_ztp_rounds(rebooted, previous)
        self.assertEqual(2, rebooted[0]["ztp_round"])

    def test_unbound_pending_or_promoting_device_blocks_completion_handoff(self):
        monitor = load_module(
            "day0_completion_identity_gate", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        sparse = {"hostname": "EXAMPLE-Leaf01", "progress": {"percent": 100}}
        self.assertFalse(monitor.all_devices_complete({"devices": [sparse]}))
        base = {
            **sparse,
            "type": "eth",
            "ztp_round": 1,
            "overall": "success",
            "progress": {"done": 9, "total": 9, "percent": 100},
            "stages": {
                name: {"status": "success", "success_index": 1}
                for name in monitor.STAGE_NAMES
            },
        }
        for flag in ("unbound_identity", "identity_pending", "promotion_pending"):
            device = dict(base, **{flag: True})
            self.assertFalse(monitor.all_devices_complete({"devices": [device]}), flag)
        self.assertTrue(monitor.all_devices_complete({"devices": [base]}))


class DhcpUnifiedInventoryContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dhcp = load_module(
            "dhcp_unified_inventory_contract",
            ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        )

    def load_subnets(
        self, root: Path, rows: str, *, prefix: str = "/ztp",
        http_address: str = "192.0.2.2",
    ):
        source = root / "02-dhcp-subnet_config.csv"
        source.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n" + rows,
            encoding="utf-8",
        )
        return self.dhcp.load_subnet_csv(
            source, prefix, http_address=http_address,
        )

    def write_air_production_inventory(self, root: Path, hostnames: list[str]):
        inventory = root / "02-devices_config.csv"
        lines = [
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac",
        ]
        for index, hostname in enumerate(hostnames, start=10):
            lines.append(
                f"{hostname},eth,leaf,192.0.2.{index},24,192.0.2.1,"
                f"02:00:00:00:00:{index:02x}"
            )
        inventory.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return inventory

    @staticmethod
    def air_record(hostname: str):
        return {
            "src": f"p2p-air.json:content.nodes.{hostname}",
            "hostname": hostname,
            "ip": "192.0.2.200",
            "mac": "02:00:00:00:01:01",
            "type": "eth",
            "iface": "eth0",
            "netmask": "24",
        }

    def test_air_production_resolution_prefers_exact_match(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = self.write_air_production_inventory(root, [
                "oobofoob-pod3-leaf03",
                "example-site-oobofoob-pod3-leaf03",
            ])
            resolved = self.dhcp.inherit_air_records_from_production(
                inventory,
                [self.air_record("AIR-example-site-oobofoob-pod3-leaf03")],
            )

        self.assertEqual(
            "example-site-oobofoob-pod3-leaf03",
            resolved[0]["production_hostname"],
        )
        self.assertEqual("192.0.2.11", resolved[0]["ip"])

    def test_air_production_resolution_uses_longest_one_way_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = self.write_air_production_inventory(root, [
                "oob-pod3-leaf03",
                "oobofoob-pod3-leaf03",
            ])
            resolved = self.dhcp.inherit_air_records_from_production(
                inventory,
                [self.air_record("AIR-example-site-oobofoob-pod3-leaf03")],
            )

        self.assertEqual(
            "oobofoob-pod3-leaf03",
            resolved[0]["production_hostname"],
        )
        self.assertEqual("192.0.2.11", resolved[0]["ip"])

    def test_air_production_resolution_rejects_longest_suffix_tie(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = self.write_air_production_inventory(root, [
                "oobofoob-pod3-leaf03",
                "OOBofOOB-POD3-LEAF03",
            ])
            with self.assertRaisesRegex(ValueError, "匹配到多个 production"):
                self.dhcp.inherit_air_records_from_production(
                    inventory,
                    [self.air_record("AIR-example-site-oobofoob-pod3-leaf03")],
                )

    def test_air_production_resolution_rejects_reverse_or_missing_match(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = self.write_air_production_inventory(
                root, ["site01-oobofoob-pod3-leaf03"],
            )
            with self.assertRaisesRegex(ValueError, "找不到同名 production"):
                self.dhcp.inherit_air_records_from_production(
                    inventory,
                    [self.air_record("AIR-oobofoob-pod3-leaf03")],
                )

    def test_air_production_resolution_requires_hyphen_suffix_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = self.write_air_production_inventory(root, ["border01"])
            with self.assertRaisesRegex(ValueError, "找不到同名 production"):
                self.dhcp.inherit_air_records_from_production(
                    inventory,
                    [self.air_record("AIR-evilborder01")],
                )

    def test_air_rows_are_rebuilt_at_eof_atomically_and_idempotently(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "02-devices_config.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "Prod01,eth,leaf,192.0.2.10,24,192.0.2.1,02:00:00:00:00:01\n"
                "AIR-EXAMPLE-Stale,air,old,192.0.2.99,24,192.0.2.1,02:00:00:00:00:99\n"
                "EXAMPLE-Server01,server,NA,192.0.2.20,24,192.0.2.1,02:00:00:00:00:20\n",
                encoding="utf-8",
            )
            air_records = [{
                "hostname": "AIR-EXAMPLE-Prod01",
                "mac": "02:00:00:00:01:01",
            }]

            self.assertEqual(
                (1, 0, 0),
                self.dhcp.append_air_records_to_csv(
                    str(inventory), air_records, [], production_path=str(inventory)
                ),
            )
            first = inventory.read_bytes()
            with inventory.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(["Prod01", "EXAMPLE-Server01", "AIR-EXAMPLE-Prod01"], [r["hostname"] for r in rows])
            self.assertEqual("air", rows[-1]["type"])

            self.assertEqual("leaf", rows[-1]["template"])
            self.assertEqual("192.0.2.10", rows[-1]["eth0_ip"])

            second_records = [{
                "hostname": "AIR-EXAMPLE-Prod01",
                "mac": "02:00:00:00:01:01",
            }]
            self.assertEqual(
                (0, 0, 1),
                self.dhcp.append_air_records_to_csv(
                    str(inventory), second_records, [], production_path=str(inventory)
                ),
            )
            self.assertEqual(first, inventory.read_bytes())

    def test_current_air_topology_replaces_all_previous_air_records(self):
        records = [
            {
                "hostname": "EXAMPLE-Leaf01", "type": "eth",
                "iface": "eth0", "ip": "192.0.2.10",
            },
            {
                "hostname": "AIR-EXAMPLE-Leaf01", "type": "air",
                "iface": "eth0", "ip": "192.0.2.10",
            },
            {
                "hostname": "AIR-EXAMPLE-Stale01", "type": "air",
                "iface": "eth0", "ip": "192.0.2.10",
            },
        ]

        retained, removed = self.dhcp.exclude_all_air_records(records)

        self.assertEqual(2, removed)
        self.assertEqual(["EXAMPLE-Leaf01"], [item["hostname"] for item in retained])

    def test_site_prefixed_air_device_may_reuse_resolved_production_ip(self):
        production = {
            "hostname": "EXAMPLE-Staging-Border01", "type": "eth",
        }
        air = {
            "hostname": "AIR-EXAMPLE-SITE01-Staging-Border01", "type": "air",
            "production_hostname": "EXAMPLE-Staging-Border01",
        }
        self.assertTrue(self.dhcp._production_air_pair(production, air))

    def test_unrelated_air_device_cannot_reuse_production_ip(self):
        production = {"hostname": "EXAMPLE-Staging-Border01", "type": "eth"}
        air = {
            "hostname": "AIR-EXAMPLE-SITE01-Other01", "type": "air",
            "production_hostname": "Other01",
        }
        self.assertFalse(self.dhcp._production_air_pair(production, air))

    def test_static_record_mask_must_match_declared_dhcp_subnet(self):
        subnets = [{"_network": __import__("ipaddress").ip_network("198.51.100.128/25")}]
        records = [{
            "src": "devices.csv:2", "hostname": "EXAMPLE-TAN01", "iface": "eth0",
            "ip": "198.51.100.147", "netmask": "26",
        }]
        errors = self.dhcp.validate_records_against_subnets(records, subnets)
        self.assertEqual(1, len(errors))
        self.assertIn("198.51.100.128/26", errors[0])
        self.assertIn("198.51.100.128/25", errors[0])

    def test_out_of_scope_static_record_is_not_rejected(self):
        subnets = [{"_network": __import__("ipaddress").ip_network("192.0.2.0/24")}]
        records = [{
            "src": "devices.csv:2", "hostname": "EXAMPLE-Remote01", "iface": "eth0",
            "ip": "198.51.100.10", "netmask": "24",
        }]
        self.assertEqual(
            [], self.dhcp.validate_records_against_subnets(records, subnets)
        )

    def test_platform_boot_options_are_mutually_exclusive_and_cumulus_case_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dhcpd.conf"
            subnets = self.load_subnets(
                root,
                "mgmt,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,192.0.2.2,oob,yes\n",
            )
            self.dhcp.write_dhcpd_conf(target, subnets)
            text = target.read_text(encoding="utf-8")
        self.assertIn(
            'substring(option vendor-class-identifier, 0, 7) = "cumulus"', text,
        )
        self.assertIn(
            'substring(option vendor-class-identifier, 0, 7) = "Cumulus"', text,
        )
        self.assertRegex(
            text,
            r'if substring\(option vendor-class-identifier, 0, 7\) = "cumulus"\n'
            r'\s+or substring\(option vendor-class-identifier, 0, 7\) = "Cumulus" \{\n'
            r'\s+option cumulus-provision-url .*?\n'
            r'\s+\} elsif substring\(option dhcp-client-identifier, 0, 6\) = "NVOS##" \{\n'
            r'\s+option bootfile-name .*?\n'
            r'\s+\} elsif substring\(option user-class, 0, 8\) = "NVOS-ZTP"\n'
            r'\s+or substring\(option user-class, 1, 8\) = "NVOS-ZTP" \{\n'
            r'\s+option bootfile-name ',
        )
        self.assertNotIn("member(", text)
        self.assertNotIn('class "ztp-', text)
        subnet_body = text.split("subnet 192.0.2.0", 1)[1]
        self.assertNotRegex(subnet_body, r'(?m)^\s{4}option bootfile-name')
        self.assertIn(
            'option cumulus-provision-url "http://192.0.2.2/ztp/'
            'ztp-bootstrap_oob.sh";',
            subnet_body,
        )
        self.assertIn(
            'option bootfile-name "http://192.0.2.2/ztp/ztp.json";',
            subnet_body,
        )
        # There is deliberately no catch-all branch: a client that matches none
        # of the Cumulus/NVOS fingerprints gets an address, but no ZTP URL.
        self.assertNotRegex(subnet_body, r'(?m)^\s*else\s*\{')

    def test_disabled_platforms_emit_no_subnet_ztp_options(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dhcpd.conf"
            subnets = self.load_subnets(
                root,
                "plain,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,,none,no\n",
            )
            self.dhcp.write_dhcpd_conf(target, subnets)
            subnet_body = target.read_text(encoding="utf-8").split(
                "subnet 192.0.2.0", 1,
            )[1]
        self.assertNotIn("member(\"ztp-cumulus-vendor60\")", subnet_body)
        self.assertNotIn("member(\"ztp-nvos-client61\")", subnet_body)
        self.assertNotIn("member(\"ztp-nvos-user77\")", subnet_body)
        self.assertNotIn("option cumulus-provision-url", subnet_body)
        self.assertNotIn("option bootfile-name", subnet_body)

    def test_nvos_disabled_emits_only_cumulus_url_with_custom_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dhcpd.conf"
            subnets = self.load_subnets(
                root,
                "cumulus,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,198.51.100.20,oobofoob,no\n",
                prefix="/day0/project-ztp/",
                http_address="198.51.100.20",
            )
            self.dhcp.write_dhcpd_conf(target, subnets)
            subnet_body = target.read_text(encoding="utf-8").split(
                "subnet 192.0.2.0", 1,
            )[1]
        self.assertIn(
            'http://198.51.100.20/day0/project-ztp/'
            'ztp-bootstrap_oobofoob.sh',
            subnet_body,
        )
        self.assertNotIn("option bootfile-name", subnet_body)

    def test_cumulus_profile_none_emits_only_nvos_url(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dhcpd.conf"
            subnets = self.load_subnets(
                root,
                "nvos,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,198.51.100.30,none,yes\n",
                prefix="/project-ztp",
                http_address="198.51.100.30",
            )
            self.dhcp.write_dhcpd_conf(target, subnets)
            subnet_body = target.read_text(encoding="utf-8").split(
                "subnet 192.0.2.0", 1,
            )[1]
        self.assertNotIn("option cumulus-provision-url", subnet_body)
        self.assertIn(
            'option bootfile-name "http://198.51.100.30/project-ztp/ztp.json";',
            subnet_body,
        )

    def test_dhcp_generator_rejects_percent_encoded_ztp_prefix(self):
        with self.assertRaisesRegex(ValueError, "安全绝对 URL path"):
            self.dhcp._validate_ztp_url_prefix("/safe/%2e%2e/ztp")

    def test_subnet_schema_rejects_legacy_urls_invalid_enums_and_service_ip(self):
        cases = (
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "bootfile_name,cumulus_provision_url\n"
                "legacy,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,http://192.0.2.2/ztp/ztp.json,"
                "http://192.0.2.2/ztp/ztp-bootstrap_oob.sh\n",
                "废弃 URL 列|缺少列",
            ),
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,192.0.2.2,invalid,no\n",
                "cumulus_profile",
            ),
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,192.0.2.2,oob,enabled\n",
                "nvos_ztp",
            ),
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,,oob,no\n",
                "ztp_service_ip",
            ),
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
                "192.0.2.1,192.0.2.2,none,no\n",
                "ztp_service_ip",
            ),
        )
        for content, message in cases:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "02-dhcp-subnet_config.csv"
                source.write_text(content, encoding="utf-8")
                output = io.StringIO()
                with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
                    self.dhcp.load_subnet_csv(
                        source, "/ztp", http_address="192.0.2.2",
                    )
                self.assertRegex(output.getvalue(), message)

    def test_pending_mac_and_transit_assignment_do_not_create_fixed_reservation(self):
        records = [{
            "src": "devices.csv:2", "hostname": "EXAMPLE-IB01", "iface": "eth0",
            "type": "ib", "ip": "203.0.113.10", "netmask": "24",
            "mac": "", "dynamic": False,
        }, {
            "src": "devices.csv:3", "hostname": "EXAMPLE-IB02", "iface": "eth0",
            "type": "ib", "ip": "203.0.113.11", "netmask": "24",
            "mac": "02:00:00:00:00:22", "dynamic": False,
        }]
        valid, errors = self.dhcp.validate(records)
        self.assertEqual([], errors)
        subnets = [{
            "_network": __import__("ipaddress").ip_network("192.0.2.0/24"),
            "range_start": "192.0.2.100", "range_end": "192.0.2.200",
        }]
        self.assertEqual([], self.dhcp.plan_dhcp_assignments(valid, subnets))
        self.assertEqual("identity_pending", valid[0]["dhcp_assignment"])
        self.assertEqual("transit_dynamic", valid[1]["dhcp_assignment"])
        with tempfile.TemporaryDirectory() as directory:
            hosts = Path(directory) / "dhcpd_ib.hosts"
            self.dhcp.write_hosts(hosts, valid)
            text = hosts.read_text(encoding="utf-8")
        self.assertNotIn("host EXAMPLE-IB01-eth0", text)
        self.assertIn("host EXAMPLE-IB02-eth0", text)
        self.assertNotIn("fixed-address", text)


class CumulusDhcpRelayUpstreamContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generator = load_module(
            "cumulus_dhcp_relay_upstream_contract",
            ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
        )

    @staticmethod
    def _device():
        return {
            "lo_ip": "203.0.113.1/32",
            "vrfs": [{
                "evpn_vrf": "Vrf_2", "evpn_l3vni": 2,
                "l2vlans": [
                    {"vlan_id": 98, "svi_ip": "198.51.100.126/25",
                     "vrr_ip": "", "vrr_mac": "02:00:00:00:00:98",
                     "dhcp_relay": True, "dhcp_server": "02-ztp"},
                    {"vlan_id": 118, "svi_ip": "198.51.100.190/26",
                     "vrr_ip": "", "vrr_mac": "02:00:00:00:01:18",
                     "dhcp_relay": True, "dhcp_server": "03-bcm"},
                ],
            }],
        }

    def test_each_server_group_resolves_its_own_upstream(self):
        catalog = {"Vrf_2": {
            "02-ztp": {"servers": ["198.51.100.80"], "upstream_interface": ""},
            "03-bcm": {"servers": ["203.0.113.71"], "upstream_interface": ""},
        }}
        relay = self.generator._resolve_device_dhcp_relays(self._device(), catalog)[0]
        groups = {item["name"]: item for item in relay["server_groups"]}
        self.assertEqual(
            ["vlan2_l3", "vlan98"], groups["02-ztp"]["upstream_interfaces"]
        )
        self.assertEqual(
            ["vlan2_l3"], groups["03-bcm"]["upstream_interfaces"]
        )

    def test_explicit_upstream_is_added_without_replacing_defaults(self):
        catalog = {"Vrf_2": {
            "02-ztp": {"servers": ["198.51.100.80"],
                       "upstream_interface": "vlan118"},
            "03-bcm": {"servers": ["203.0.113.71"], "upstream_interface": ""},
        }}
        relay = self.generator._resolve_device_dhcp_relays(self._device(), catalog)[0]
        groups = {item["name"]: item for item in relay["server_groups"]}
        self.assertEqual(
            ["vlan2_l3", "vlan98", "vlan118"],
            groups["02-ztp"]["upstream_interfaces"],
        )


class SetupUnifiedInventoryContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setup = load_module(
            "day0_setup_unified_inventory_contract",
            ROOT / "DAY0-Prepare/01-a-setup.py",
        )

    def test_site_prefixed_air_pair_may_share_ip_when_resolution_is_unique(self):
        self.assertTrue(self.setup._is_matching_production_air_pair(
            "Staging-Border01", "eth",
            "AIR-EXAMPLE-SITE01-Staging-Border01", "air",
            ["Staging-Border01", "EXAMPLE-OOB-Staging-Leaf01"],
        ))

    def test_site_prefixed_air_pair_is_rejected_when_resolution_is_ambiguous(self):
        self.assertFalse(self.setup._is_matching_production_air_pair(
            "EXAMPLE-Leaf01", "eth", "AIR-EXAMPLE-SITE01-Leaf01", "air",
            ["EXAMPLE-Leaf01", "SITE01-Leaf01"],
        ))

    def test_shared_ip_pair_uses_longest_one_way_hyphen_suffix(self):
        production = ["border01", "site-border01"]
        self.assertTrue(self.setup._is_matching_production_air_pair(
            "site-border01", "eth", "AIR-example-site-border01", "air",
            production,
        ))
        self.assertFalse(self.setup._is_matching_production_air_pair(
            "border01", "eth", "AIR-example-site-border01", "air",
            production,
        ))

    def test_shared_ip_pair_rejects_reverse_and_unbounded_suffixes(self):
        self.assertFalse(self.setup._is_matching_production_air_pair(
            "site-border01", "eth", "AIR-border01", "air",
            ["site-border01"],
        ))
        self.assertFalse(self.setup._is_matching_production_air_pair(
            "border01", "eth", "AIR-evilborder01", "air",
            ["border01"],
        ))


class AirTopologyZtpInterfaceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.topology = load_module(
            "air_topology_ztp_interface_contract",
            ROOT / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
        )

    def test_explicit_ztp_eth_interfaces_are_preserved(self):
        links = [
            ("EXAMPLE-Leaf01", "swp1", "site-ztp-server", "eth3"),
            ("EXAMPLE-Leaf02", "swp2", "site-ztp-server", "eth1"),
            ("EXAMPLE-Leaf03", "swp3", "site-ztp-server", "BF-P1"),
            ("EXAMPLE-Leaf04", "swp4", "site-ztp-server", "BF-P2"),
        ]
        mapped = self.topology._air_ztp_server_interfaces(links)
        self.assertEqual(["eth3", "eth1", "eth2", "eth4"], [item[1] for item in mapped])


class MonitorContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.monitor = load_module(
            "monitor_contract", ROOT / "monitor/generate-monitor-html.py"
        )

    def test_project_timezone_is_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            global_file = Path(directory) / "01-global.yaml"
            global_file.write_text(
                "common:\n"
                "  switch:\n"
                "    system:\n"
                "      date-time:\n"
                "        timezone: Asia/Taipei\n",
                encoding="utf-8",
            )
            zone = self.monitor.load_display_timezone(global_file)
        self.assertEqual(str(zone), "Asia/Taipei")

    def test_collection_retention_removes_only_expired_batch_directories(self):
        # Owner 2026-10-22: the retention rule cron.sh applies lives in tools/collection_archive.py.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "eth-info"
            data.mkdir()
            # cron.sh deliberately evaluates retention dates in UTC.  A local
            # date fixture crosses the boundary several hours too early in
            # positive-offset timezones and becomes flaky around midnight.
            utc_today = datetime.now(timezone.utc).date()
            old_day = (utc_today - timedelta(days=8)).strftime("%Y%m%d")
            recent_day = (utc_today - timedelta(days=1)).strftime("%Y%m%d")
            today = utc_today.strftime("%Y%m%d")
            old_batch = data / f"{old_day}-1200-air"
            recent_batch = data / f"{recent_day}-1200-air"
            current_batch = data / f"{today}-1200-air"
            unrelated = data / "operator-notes"
            outside = root / "outside"
            for path in (old_batch, recent_batch, current_batch, unrelated, outside):
                path.mkdir()
                (path / "evidence.info").write_text("fixture\n", encoding="utf-8")
            unsafe_link = data / f"{old_day}-1300-air"
            unsafe_link.symlink_to(outside, target_is_directory=True)
            (data / f"{old_day}-1200-air.tar.gz").write_bytes(b"old archive")
            (data / f"{old_day}-1200-air.csv").write_text("old\n", encoding="utf-8")
            # owner 2026-10-23: the newest file of each kind always stays loose; today's are the newest
            (data / f"{today}-1100-air.tar.gz").write_bytes(b"current archive")
            (data / f"{today}-1100-air.csv").write_text("current\n", encoding="utf-8")

            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "tools/collection_archive.py"), "--retain-days", "7", str(data)],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertFalse(old_batch.exists())
            self.assertFalse((data / f"{old_day}-1200-air.tar.gz").exists())
            self.assertFalse((data / f"{old_day}-1200-air.csv").exists())
            self.assertTrue(recent_batch.is_dir())
            self.assertTrue(current_batch.is_dir())
            self.assertTrue(unrelated.is_dir())
            self.assertTrue(unsafe_link.is_symlink())
            self.assertTrue((outside / "evidence.info").is_file())
            self.assertIn("deleted stale batch directory", result.stdout)

    def test_completion_handoff_signature_survives_monitor_restart(self):
        monitor = load_module(
            "persistent_ztp_handoff_contract",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            state = root / monitor.HANDOFF_STATE_NAME
            signature = (
                ("EXAMPLE-Leaf01", "boot-a", "2026-08-31T12:00:00+00:00"),
                ("EXAMPLE-Leaf02", "boot-b", "2026-08-31T12:00:01+00:00"),
            )
            monitor.persist_completion_handoff_signatures(
                state, project, {"air-ethernet": signature},
            )
            self.assertEqual(
                {"air-ethernet": signature},
                monitor.load_completion_handoff_signatures(state, project),
            )
            other_project = root / "other-project"
            other_project.mkdir()
            self.assertEqual(
                {}, monitor.load_completion_handoff_signatures(state, other_project),
            )
            self.assertEqual(0o644, state.stat().st_mode & 0o777)

    def test_failed_completion_handoff_retries_are_bounded(self):
        monitor = load_module(
            "ztp_handoff_retry_contract",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        self.assertEqual(120, monitor.completion_handoff_retry_delay(None))
        self.assertEqual(120, monitor.completion_handoff_retry_delay(5))
        self.assertEqual(480, monitor.completion_handoff_retry_delay(120))
        self.assertEqual(600, monitor.completion_handoff_retry_delay(3600))

    def test_switch_collection_cooldown_is_shared_across_managed_sources(self):
        gate_module = load_module(
            "switch_collection_cooldown_contract",
            ROOT / "monitor/tools/switch_collection_gate.py",
        )
        clock = [1_000_000.0]
        with tempfile.TemporaryDirectory() as directory:
            status_dir = Path(directory)
            with gate_module.CollectionGate(
                "/project/a", "air", collection_keys=("air-ethernet",),
                status_dir=status_dir,
                clock=lambda: clock[0],
            ) as first:
                self.assertTrue(first.decision.allowed)
                first.mark_success()

            clock[0] += 599
            with gate_module.CollectionGate(
                "/project/a", "air", collection_keys=("air-ethernet",),
                status_dir=status_dir,
                clock=lambda: clock[0],
            ) as second:
                self.assertFalse(second.decision.allowed)
                self.assertEqual("cooldown", second.decision.reason)
                self.assertEqual(1, second.decision.remaining_seconds)

            with gate_module.CollectionGate(
                "/project/b", "air", collection_keys=("air-ethernet",),
                status_dir=status_dir,
                clock=lambda: clock[0],
            ) as other_project:
                self.assertTrue(other_project.decision.allowed)

            clock[0] += 1
            with gate_module.CollectionGate(
                "/project/a", "air", collection_keys=("air-ethernet",),
                status_dir=status_dir,
                clock=lambda: clock[0],
            ) as after_cooldown:
                self.assertTrue(after_cooldown.decision.allowed)

            state = status_dir / gate_module.STATE_NAME
            self.assertEqual(0o600, state.stat().st_mode & 0o777)

    def test_auto_handoff_does_not_treat_manual_cooldown_as_cycle_proof(self):
        monitor = load_module(
            "ztp_handoff_shared_cooldown_contract",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        gate_module = load_module(
            "switch_collection_cooldown_fixture",
            ROOT / "monitor/tools/switch_collection_gate.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            status_dir = root / "status"
            with gate_module.CollectionGate(
                str(project.resolve()), "air", status_dir=status_dir,
            ) as gate:
                gate.mark_success()
            with mock.patch.object(
                monitor, "run_completion_handoff", return_value=True,
            ) as run:
                self.assertTrue(monitor.run_completion_handoff_with_gate(
                    {"scope": "air", "handoff_group": "air-ethernet",
                     "devices": [{"type": "air"}]}, Path("unused"), 60,
                    project, "air-ethernet", status_dir,
                ))
            run.assert_called_once()

    def test_vx_is_parsed_as_virtual_ethernet_without_hiding_health(self):
        def section(command, output):
            return (
                "\n####################################################\n"
                f"# Execute Command: {command}\n"
                "####################################################\n"
                f"{output}\n"
            )

        content = (
            "Device: AIR-EXAMPLE-Leaf01\nSwitch Type: UNKNOWN (VX)\n"
            "Collect Time: 2026-08-24 12:00:00\n"
            + section("nv show platform", "system-type  VX")
            + section("nv show system health", "status      Not OK")
            + section(
                "nv show interface",
                "swp1  up  up  100G  9216  swp\n"
                "swp2  up  down  100G  9216  swp\n"
                "swp3  down  down  100G  9216  swp",
            )
            + section(
                "nv show vrf default router bgp neighbor",
                "Neighbor  Hostname  AS  State  Uptime\n"
                "--------  --------  --  -----  ------\n"
                "swp1  EXAMPLE-Leaf02  65002  established  1d",
            )
            + section(
                "df -PT",
                "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n"
                "/dev/sda1 ext4 1000 200 800 20% /",
            )
            + section(
                "free -b",
                "              total        used        free      shared  buff/cache   available\n"
                "Mem:     1000000000   250000000   500000000           0   250000000   750000000",
            )
            + section(
                "env LC_ALL=C top -bn2 -d 1",
                "top - 12:00:00 up 1 day\n"
                "%Cpu(s): 10.0 us, 5.0 sy, 0.0 ni, 85.0 id, 0.0 wa\n"
                "top - 12:00:01 up 1 day\n"
                "%Cpu(s): 12.0 us, 6.0 sy, 0.0 ni, 82.0 id, 0.0 wa",
            )
        )
        parsed = self.monitor.parse_info_file("AIR-EXAMPLE-Leaf01", content)
        self.assertEqual("ETH", parsed["sw_type"])
        self.assertEqual("not ok", parsed["health"])
        self.assertEqual((1, 3), (parsed["interfaces_up"], parsed["interfaces_total"]))
        self.assertEqual(1, parsed["interfaces_down_count"])
        self.assertEqual(["swp2"], parsed["interfaces_down"])
        row = self.monitor.render_sw_list_row(parsed)
        # v3.1.6 R-030 (guide :2329): A / P / T, only A coloured; no plan here.
        self.assertIn('<span class="if-a i-warn">1</span><span class="if-pt">/—/3</span>', row)
        self.assertIn('(1↓)</span>', row)
        self.assertIn('Admin up / Oper down:', row)
        self.assertNotIn('swp3', row)
        # v3.1.6 R-027 (guide 8.13 :2223) removed the card; its half is the row's
        # V2 bucket for the same collected "Not OK" health (red, :2216).
        self.assertIn('data-bucket="notok"', row)
        self.assertEqual((1, 1), (parsed["bgp_established"], parsed["bgp_total"]))
        self.assertEqual(20, parsed["disk_use"]["/"])
        self.assertEqual(25, parsed["mem_use"])
        self.assertEqual(18, parsed["cpu_use"])
        self.assertRegex(
            (ROOT / "ethernet/monitor/sw-info.sh").read_text(encoding="utf-8"),
            r"VX\)\s+SW_TYPE=\"ETH\"",
        )

    def test_interface_warning_count_is_not_truncated_with_tooltip(self):
        rows = "\n".join(
            f"swp{index}  up  down  100G  9216  swp"
            for index in range(1, 22)
        )
        content = (
            "Device: EXAMPLE-Leaf01\nSwitch Type: ETH (VX)\n"
            "\n####################################################\n"
            "# Execute Command: nv show interface\n"
            "####################################################\n"
            f"{rows}\n"
        )
        parsed = self.monitor.parse_info_file("EXAMPLE-Leaf01", content)
        self.assertEqual(21, parsed["interfaces_down_count"])
        self.assertEqual(20, len(parsed["interfaces_down"]))
        row = self.monitor.render_sw_list_row(parsed)
        self.assertIn("(21↓)</span>", row)
        self.assertIn("… plus 1 more", row)

    def test_switch_status_bgp_uses_colored_health_format(self):
        switch = self.monitor.parse_info_file(
            "EXAMPLE-Leaf01", "Device: EXAMPLE-Leaf01\nSwitch Type: ETH (VX)\n",
        )
        switch["bgp_established"] = 2
        switch["bgp_total"] = 2
        # v3.1.6 R-027 (guide 8.13 :2223) removed the card; its half is the same
        # BGP fact as one whole list cell.
        row = self.monitor.render_sw_list_row(switch)
        self.assertIn('<span class="i-ok">2/2</span>', row)
        self.assertIn('<td class="lst-num"><span class="i-ok">2/2</span></td>', row)

        switch["bgp_established"] = 1
        row = self.monitor.render_sw_list_row(switch)
        self.assertIn('<span class="i-warn">1/2</span>', row)
        self.assertIn('<span class="i-down">(1↓)</span>', row)
        self.assertIn('<td class="lst-num"><span class="i-warn">1/2</span> '
                      '<span class="i-down">(1↓)</span></td>', row)

    def test_switch_status_use_columns_follow_displayed_percentage_thresholds(self):
        displayed_threshold_cases = (
            (44.49, ("44%", "use-ok")),
            (44.5, ("44%", "use-ok")),
            (44.5001, ("45%", "use-warn")),
            (74.5, ("74%", "use-warn")),
            (75.0, ("75%", "use-crit")),
            (75.5, ("76%", "use-crit")),
        )
        for value, result in displayed_threshold_cases:
            with self.subTest(value=value):
                self.assertEqual(
                    result,
                    self.monitor.use_percent_display(value, warn=45),
                )

        self.assertEqual(
            '<span class="use-warn">31%</span>',
            self.monitor.render_use_percent(31, metric="cpu"),
        )
        self.assertEqual(
            '<span class="use-ok">44%</span>',
            self.monitor.render_use_percent(44, metric="memory"),
        )
        with self.assertRaises(TypeError):
            self.monitor.render_use_percent(31)
        with self.assertRaises(ValueError):
            self.monitor.render_use_percent(31, metric="gpu")

        row_cases = (
            (44, {"/": 44, "/var": 45}, "use-ok", "use-ok", "use-warn"),
            (45, {"/": 45, "/var": 44}, "use-warn", "use-warn", "use-ok"),
        )
        for mem_use, disk_use, mem_class, root_class, var_class in row_cases:
            with self.subTest(mem_use=mem_use, disk_use=disk_use):
                switch = self.monitor.parse_info_file(
                    "EXAMPLE-Leaf01",
                    "Device: EXAMPLE-Leaf01\nSwitch Type: ETH (VX)\n",
                )
                switch.update({
                    "cpu_use": 31,
                    "mem_use": mem_use,
                    "disk_use": disk_use,
                })
                row = self.monitor.render_sw_list_row(switch)
                self.assertIn('<span class="use-warn">31%</span>', row)
                self.assertIn(
                    f'<span class="{mem_class}">{mem_use}%</span>', row,
                )
                self.assertIn(
                    '<span class="disk-use-item">'
                    f'{{ /: <span class="{root_class}">'
                    f'{disk_use["/"]}%</span> }}</span>',
                    row,
                )
                self.assertIn(
                    '<span class="disk-use-item">'
                    f'{{ /var: <span class="{var_class}">'
                    f'{disk_use["/var"]}%</span> }}</span>',
                    row,
                )

    def test_switch_status_temperature_uses_collected_max_crit_and_state(self):
        table = """\
Name                       Cur Temp (°C)  Crit Temp  Max Temp  Min Temp  State
-------------------------  -------------  ---------  --------  --------  -----
Asic-Temp-Sensor           64.0           120.0      105.0     5         ok
CPU-Package-Sensor         32.4           100.0      95.0      5         ok
PSU1-Temp-Sensor           28.0           85         63.0      5         ok
"""
        details = self.monitor.parse_temp_table_details(table)
        self.assertEqual(3, len(details))
        self.assertEqual(120.0, details[0]["critical"])
        self.assertEqual(105.0, details[0]["maximum"])
        self.assertEqual("t-ok", self.monitor.temperature_status_class(details[0]))
        self.assertEqual("t-ok", self.monitor.temperature_status_class(details[2]))

        at_max = dict(details[2], current=63.0)
        at_crit = dict(details[2], current=85.0)
        bad_state = dict(details[2], current=28.0, state="alarm")
        self.assertEqual("t-warn", self.monitor.temperature_status_class(at_max))
        self.assertEqual("t-crit", self.monitor.temperature_status_class(at_crit))
        self.assertEqual("t-crit", self.monitor.temperature_status_class(bad_state))
        self.assertEqual("—", self.monitor.render_temperature_values([], []))

        switch = self.monitor.parse_info_file(
            "EXAMPLE-Leaf01",
            "Device: EXAMPLE-Leaf01\nSwitch Type: ETH (SN5610)\n"
            "\n####################################################\n"
            "# Execute Command: nv show platform environment temperature\n"
            "####################################################\n"
            + table,
        )
        row = self.monitor.render_sw_list_row(switch)
        self.assertIn('<span class="t-ok" title="Asic-Temp-Sensor:', row)
        self.assertIn('<span class="t-ok" title="PSU1-Temp-Sensor:', row)
        self.assertIn('Max 105.0°C', row)
        self.assertIn('Crit 85.0°C', row)
        # v3.1.6 R-027 (guide :2223): the card half is the same ASIC sensor shown once.
        self.assertEqual(1, row.count('<span class="t-ok" title="Asic-Temp-Sensor:'))

    def test_switch_status_summarizes_evpn_and_mlag_bonds_after_bgp(self):
        def fixed_row(header, values):
            width = max(
                len(header),
                *(header.index(label) + len(str(value)) for label, value in values.items()),
            )
            chars = [" "] * width
            for label, value in values.items():
                start = header.index(label)
                text = str(value)
                chars[start:start + len(text)] = text
            return "".join(chars).rstrip()

        evpn_header = (
            "ESI                             ESInterface     NHG         DFPref  "
            "VNICnt  MacCnt  RemoteVTEPs       Flags"
        )
        evpn = "\n".join((
            evpn_header,
            "-" * len(evpn_header),
            fixed_row(evpn_header, {
                "ESI": "03:00:00:00:00:00:00:00:00:01", "ESInterface": "bond1s0",
                "NHG": "536870913", "RemoteVTEPs": "203.0.113.1", "Flags": "lrf*bsA",
            }),
            fixed_row(evpn_header, {"RemoteVTEPs": "203.0.113.2"}),
            fixed_row(evpn_header, {
                "ESI": "03:00:00:00:00:00:00:00:00:02", "ESInterface": "bond2",
                "NHG": "536870914", "RemoteVTEPs": "203.0.113.3", "Flags": "lrx*bsA",
            }),
            fixed_row(evpn_header, {
                "ESI": "03:00:00:00:00:00:00:00:00:03", "ESInterface": "bond3",
                "NHG": "536870915", "Flags": "lf*bs",
            }),
            fixed_row(evpn_header, {
                "ESI": "03:00:00:00:00:00:00:00:00:04",
                "NHG": "536870916", "RemoteVTEPs": "203.0.113.4", "Flags": "rA",
            }),
        ))
        evpn_records = self.monitor.parse_evpn_multihoming_bonds(evpn)
        self.assertEqual(["bond1s0", "bond2", "bond3"], [
            item["interface"] for item in evpn_records
        ])
        self.assertEqual(2, sum(bool(item["up"]) for item in evpn_records))
        self.assertEqual(["203.0.113.1", "203.0.113.2"], evpn_records[0]["remote_vteps"])

        # Also cover the NVUE variant where Flags precedes RemoteVTEPs.
        swapped_header = (
            "ESI                             ESInterface     NHG         DFPref  "
            "VNICnt  MacCnt  Flags       RemoteVTEPs"
        )
        swapped = "\n".join((
            swapped_header, "-" * len(swapped_header),
            fixed_row(swapped_header, {
                "ESI": "03:00:00:00:00:00:00:00:00:05", "ESInterface": "bond4",
                "NHG": "536870917", "Flags": "lr*bsA", "RemoteVTEPs": "203.0.113.5",
            }),
        ))
        self.assertTrue(self.monitor.parse_evpn_multihoming_bonds(swapped)[0]["up"])

        clag_header = (
            "Our Interface      Peer Interface     CLAG Id   Conflicts              "
            "Proto-Down Reason"
        )
        clag = "\n".join((
            "The peer is alive", "CLAG Interfaces", clag_header,
            "-" * len(clag_header),
            fixed_row(clag_header, {
                "Our Interface": "bond11s0", "Peer Interface": "-",
                "CLAG Id": "110", "Conflicts": "-", "Proto-Down Reason": "-",
            }),
            fixed_row(clag_header, {
                "Our Interface": "bond13s0", "Peer Interface": "-",
                "CLAG Id": "130", "Conflicts": "-", "Proto-Down Reason": "-",
            }),
            fixed_row(clag_header, {
                "Our Interface": "bond29", "Peer Interface": "bond29",
                "CLAG Id": "29", "Conflicts": "-", "Proto-Down Reason": "-",
            }),
            fixed_row(clag_header, {
                "Our Interface": "bond30", "Peer Interface": "-",
                "CLAG Id": "30", "Conflicts": "-", "Proto-Down Reason": "-",
            }),
        ))
        clag_records = self.monitor.parse_clag_bonds(clag)
        self.assertEqual(4, len(clag_records))
        self.assertEqual(1, sum(bool(item["up"]) for item in clag_records))

        def section(command, output):
            return (
                "\n####################################################\n"
                f"# Execute Command: {command}\n"
                "####################################################\n"
                f"{output}\n"
            )

        parsed = self.monitor.parse_info_file(
            "EXAMPLE-TAN-CP-Leaf01",
            "Device: EXAMPLE-TAN-CP-Leaf01\nSwitch Type: ETH (SN5610)\n"
            + section("nv show evpn multihoming esi", evpn)
            + section("clagctl", clag),
        )
        self.assertEqual((2, 3), (parsed["evpn_bond_up"], parsed["evpn_bond_total"]))
        self.assertEqual((1, 4), (parsed["mlag_bond_up"], parsed["mlag_bond_total"]))
        summary = self.monitor.render_bond_multihoming_summary(parsed)
        self.assertIn("EVPN 2/3 UP", summary)
        self.assertIn("MLAG 1/4 UP", summary)
        row = self.monitor.render_sw_list_row(parsed)
        # v3.1.6 R-028 (guide :2240) adds the CPLD column after SSD.
        # v3.1.6 R-029 (guide :2278) adds 组件需升级 before Health.
        self.assertEqual(23, row.count("<td"))

        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        # v3.1.6 R-027 (guide :2223): the card is gone; the list keeps BGP before the bonds.
        self.assertFalse(hasattr(self.monitor, "render_eth_card"))
        self.assertLess(source.index("<th>BGP</th>"), source.index("<th>EVPN/MLAG Bond</th>"))
        self.assertIn(
            '"<th>NTP Sync</th><th>接口 可用/规划/总数</th><th>BGP</th>"\n'
            '        "<th>EVPN/MLAG Bond</th><th>组件需升级</th><th>健康</th>"',
            source,
        )
        self.assertIn("SWITCH_LIST_COLUMN_COUNT = 23", source)
        self.assertNotIn('colspan="20"', source)
        missing = self.monitor.render_sw_list_row(
            self.monitor.make_missing_switch("AIR-EXAMPLE-Missing", "ETH")
        )
        self.assertIn('colspan="17"', missing)

    def test_cumulus_internal_mounts_are_hidden_from_disk_use(self):
        output = (
            "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n"
            "/dev/sda1 ext4 1000 230 770 23% /\n"
            "/dev/sda2 ext4 1000 10 990 1% /mnt/cl-etc\n"
            "/dev/sda3 ext4 1000 10 990 1% /mnt/cl-system-2\n"
            "/dev/sda4 ext4 1000 20 980 2% /var/log\n"
        )
        self.assertEqual(
            {"/": 23, "/var/log": 2},
            self.monitor.parse_disk_filesystems(output),
        )

    def test_switch_collector_executes_top_with_external_c_locale(self):
        source = (ROOT / "ethernet/monitor/sw-info.sh").read_text(encoding="utf-8")
        self.assertIn('"top -bn2 -d 1"', source)
        self.assertNotIn('"LC_ALL=C top -bn2 -d 1"', source)
        self.assertNotIn('"env LC_ALL=C top -bn2 -d 1"', source)
        self.assertIn('LC_ALL=C bash -c "${cmd}"', source)

    def test_status_tabs_have_independent_auto_refresh_controls(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        for tab in ("ztp", "eth", "spx", "ibl", "nvl"):
            self.assertIn(f"auto_refresh_control('{tab}')", source)
        self.assertIn("const autoRefreshSettings = Object.fromEntries", source)
        self.assertNotIn("let autoRefreshEnabled", source)

    def test_link_validation_tabs_are_next_to_their_status_or_monitor_tabs(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        tabs = source.split('<div id="tabs">', 1)[1].split("</div>", 1)[0]
        tab_ids = re.findall(r"switchTab\('([^']+)'\)", tabs)
        labels = re.findall(r">([^<]+)</button>", tabs)
        # REQ7 retirement batch 2 (2026-10-24): the UFM tab showed only the retired D-70 evidence panel
        # (owner 2026-10-22: no separate UFM page; UFM servers are shown in Switch Status).
        self.assertEqual(
            ["ztp", "eth", "etop", "spx", "itop", "ibl", "nvl", "p2p", "air"],
            tab_ids,
        )
        self.assertEqual(
            [
                "ZTP Status", "Switch Status", "Eth Link Validation",
                "SPX Link Monitor", "IB Link Validation", "IB Link Monitor",
                "NVLink Monitor", "Ethernet Diagram", "AIR Diagram",
            ],
            labels,
        )
        self.assertIn(
            "const TAB_NAMES = ['ztp','eth','etop','spx','itop','ibl','nvl','p2p','air'];",
            source,
        )

    def test_switch_list_has_no_duplicate_global_column_header(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        list_view = source.split('<div id="list-view" style="display:none">', 1)[1].split(
            "</div>", 1
        )[0]
        self.assertNotIn("<thead>", list_view)
        self.assertIn('class="lst-repeat-head"', source)
        self.assertNotIn(".lst-tbl thead th", source)

    def test_refresh_preserves_the_active_tab(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        self.assertIn("function reloadActiveTab()", source)
        self.assertIn("window.setTimeout(reloadActiveTab", source)
        self.assertIn("tabFromLocation() || storageGet(ACTIVE_TAB_KEY)", source)
        self.assertNotIn('id="panel-ztp" class="panel active"', source)
        self.assertNotIn('class="tab active"', source)

    def test_refresh_preserves_switch_card_or_list_view(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        self.assertIn("const SWITCH_VIEW_KEY", source)
        # v3.1.6 R-027 (guide 8.13 :2206): views are pie/list, the pie is the default and
        # an old stored 'card' value falls back to the pie view.
        self.assertIn("storageSet(SWITCH_VIEW_KEY, chosen)", source)
        self.assertIn("(stored === 'list' ? 'list' : 'pie')", source)
        self.assertIn("if (stored === 'card') storageSet(SWITCH_VIEW_KEY, 'pie');", source)
        self.assertNotIn("isCard ? 'card' : 'list'", source)

    def test_switch_collection_does_not_relabel_ztp_control(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        self.assertIn("let ztpMonitorState = 'unknown'", source)
        self.assertIn("let switchCollectionState = 'unknown'", source)
        self.assertIn("function renderZtpMonitorControl", source)
        self.assertIn("function renderSwitchCollectionControl", source)
        ztp_renderer = source.split("function renderZtpMonitorControl", 1)[1].split(
            "async function", 1
        )[0]
        self.assertNotIn("switch-collect-button", ztp_renderer)

    def test_ztp_status_badges_include_current_round(self):
        stages = {
            name: {
                "status": "success", "success_index": 2,
                "detail": "", "timestamp": "",
            }
            for name in (
                "dhcp", "bootstrap", "config_http", "ssh", "network",
                "version", "config_apply", "ssh_keys", "complete",
            )
        }
        html = self.monitor.render_ztp_status_rows({
            "available": True, "generated_at": "2026-08-24T10:00:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-TAN-Leaf01", "type": "air", "template": "tan",
                "ip": "203.0.113.1", "mac": "02:00:00:00:00:55", "ztp_round": 2,
                "stages": stages, "overall": "success", "progress": {"percent": 100},
                "issues": [],
            }],
        })
        self.assertIn(">成功2</span>", html)

    def test_ztp_status_renders_ib_and_nvl_as_separate_groups(self):
        def device(hostname, device_type):
            return {
                "hostname": hostname,
                "type": device_type,
                "ip": "192.0.2.10",
                "mac": "02:00:00:00:00:10",
                "stages": {},
                "overall": "pending",
                "progress": {"percent": 0},
                "issues": [],
            }

        rendered = self.monitor.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-09-06T12:00:00+08:00",
            "devices": [
                device("EXAMPLE-IB01", "ib"),
                device("EXAMPLE-NVL01", "nvl"),
            ],
        })

        self.assertEqual("ib", self.monitor.ztp_device_group({"type": "ib"}))
        self.assertEqual("nvl", self.monitor.ztp_device_group({"type": "nvl"}))
        self.assertIn('data-group="production__ib"', rendered)
        self.assertIn('data-group="production__nvl"', rendered)
        self.assertRegex(
            rendered,
            r'data-group="production__ib"[^>]*data-hostname="EXAMPLE-IB01"',
        )
        self.assertRegex(
            rendered,
            r'data-group="production__nvl"[^>]*data-hostname="EXAMPLE-NVL01"',
        )
        # v3.1.6 R-045 (owner 2026-11-23, OWNER-PENDING A-23; guide 8.27 :2954) replaces the
        # old "<completed>/<total> 台" wave header with three count lines by overall; one
        # pending device per wave is 1 not-done, 0 shown as 0.
        heads = self._v6_heads(rendered)
        self.assertEqual([
            "IB Total: 1 – 完成 0 未完成 1",
            "完成: 0 – 成功 0 警告 0",
            "未完成: 1 – 进行中 0 等待 1 失败 0 未知 0",
        ], heads["production__ib"])
        self.assertEqual([
            "NVL Total: 1 – 完成 0 未完成 1",
            "完成: 0 – 成功 0 警告 0",
            "未完成: 1 – 进行中 0 等待 1 失败 0 未知 0",
        ], heads["production__nvl"])
        self.assertNotIn("IB / NVL", rendered)

    # ── v3.1.6 C1/V6 R-045：ZTP Status 行头三行计数与按状态筛选（指导 8.27 :2940-2962）──
    # 预期只取自需求 R-045 合同 1～6、owner 2026-11-23 原话（OWNER-DECISIONS 第 16 条，
    # OWNER-PENDING A-23）与指导 8.27 第 1～4 条；数字按下面夹具手算，不取自生成器输出。
    # (hostname, type, overall)；overall 为 None 表示报告里没有这个字段。
    V6_DEVICES = (
        ("air-tan-leaf01", "air", "success"),
        ("air-tan-leaf02", "air", "warning"),
        ("air-tan-leaf03", "air", "failed"),
        ("air-oobofoob-leaf01", "air", "running"),
        ("PUBLIC-IB-SW01", "ib", "pending"),
        ("PUBLIC-IB-SW02", "ib", "stale-value"),
        ("PUBLIC-IB-SW03", "ib", None),
    )
    V6_ZERO_HEAD = [
        "完成: 0 – 成功 0 警告 0",
        "未完成: 0 – 进行中 0 等待 0 失败 0 未知 0",
    ]
    # R-045 合同 4、指导 8.27 第 1 条（审阅 F10）：可点的只有这五个子状态，顺序同合同 1。
    V6_CLICKABLE = ["success", "warning", "running", "pending", "failed"]
    V6_LABELS = {"success": "成功", "warning": "警告", "running": "进行中",
                 "pending": "等待", "failed": "失败", "unknown": "未知"}

    @staticmethod
    def _v6_tree(text):
        """Parse HTML with the standard library into (tag, attrs, children) nodes."""
        from html.parser import HTMLParser

        void = {"br", "hr", "img", "input", "link", "meta", "wbr", "col", "source"}

        class Node:
            def __init__(self, tag, attrs, parent):
                self.tag, self.attrs, self.parent, self.children = tag, dict(attrs), parent, []

            def classes(self):
                return (self.attrs.get("class") or "").split()

            def text(self):
                return " ".join("".join(
                    child if isinstance(child, str) else " " + child.text() + " "
                    for child in self.children).split())

            def iter(self):
                for child in self.children:
                    if isinstance(child, Node):
                        yield child
                        yield from child.iter()

        class Tree(HTMLParser):
            def __init__(self):
                super().__init__(convert_charrefs=True)
                self.root = self.current = Node("#root", {}, None)

            def handle_starttag(self, tag, attrs):
                node = Node(tag, attrs, self.current)
                self.current.children.append(node)
                if tag not in void:
                    self.current = node

            def handle_endtag(self, tag):
                node = self.current
                while node.parent is not None and node.tag != tag:
                    node = node.parent
                if node.parent is not None:
                    self.current = node.parent

            def handle_data(self, data):
                self.current.children.append(data)

        tree = Tree()
        tree.feed(text)
        tree.close()
        return tree.root

    def _v6_head_rows(self, text):
        """Map each ZTP header row to its scope: the environment, or environment__wave."""
        heads = {}
        for node in self._v6_tree(text).iter():
            if node.tag != "tr":
                continue
            if "ztp-environment" in node.classes():
                heads[node.attrs["data-environment"]] = node
            elif "ztp-group" in node.classes():
                heads[node.attrs["data-group"]] = node
        return heads

    def _v6_heads(self, text):
        return {
            scope: [line.text() for line in node.iter()
                    if line.tag == "div" and "ztp-head-line" in line.classes()]
            for scope, node in self._v6_head_rows(text).items()
        }

    def _v6_status(self):
        devices = []
        for index, (hostname, device_type, overall) in enumerate(self.V6_DEVICES, 1):
            device = {
                "hostname": hostname, "type": device_type, "template": "",
                "ip": f"192.0.2.{index}", "mac": f"02:00:00:00:00:{index:02x}",
                "stages": {}, "progress": {"percent": 0}, "issues": [],
            }
            if overall is not None:
                device["overall"] = overall
            devices.append(device)
        return {"available": True, "generated_at": "2026-11-26T10:00:00+08:00",
                "devices": devices, "counts": {}, "environment_updates": {}}

    def _v6_page(self, status):
        """Render the real whole page (build_html) with only the ZTP status filled in."""
        stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        return self.monitor.build_html(
            {}, "", 0, "", "", 0, {}, [],
            "", "", stats, None, 0,
            "", "", stats, None, 0,
            "", "", 0, [],
            "", "", stats, None, 0,
            {}, {}, {}, {},
            status,
        )

    def test_v6_ztp_heads_three_lines_count_overall_not_ztp_completed(self):
        status = self._v6_status()
        # The success device has no nine-stage proof: the old header did not count it
        # (ztp_completed); R-045 合同 2 counts it as 完成 by overall.
        self.assertFalse(self.monitor.ztp_completed(status["devices"][0]))
        heads = self._v6_heads(self._v6_page(status))
        expected = {
            "air": ["AIR Total: 4 – 完成 2 未完成 2",
                    "完成: 2 – 成功 1 警告 1",
                    "未完成: 2 – 进行中 1 等待 0 失败 1 未知 0"],
            "air__oobofoob": ["OOBofOOB Total: 1 – 完成 0 未完成 1",
                              "完成: 0 – 成功 0 警告 0",
                              "未完成: 1 – 进行中 1 等待 0 失败 0 未知 0"],
            "air__border_oob": ["OOB / Border Total: 0 – 完成 0 未完成 0", *self.V6_ZERO_HEAD],
            "air__tan": ["TAN Total: 3 – 完成 2 未完成 1",
                         "完成: 2 – 成功 1 警告 1",
                         "未完成: 1 – 进行中 0 等待 0 失败 1 未知 0"],
            # 合同 2：不是五个值之一（含缺字段）的都算未知，未知归未完成。
            "production": ["Production Total: 3 – 完成 0 未完成 3",
                           "完成: 0 – 成功 0 警告 0",
                           "未完成: 3 – 进行中 0 等待 1 失败 0 未知 2"],
            "production__ib": ["IB Total: 3 – 完成 0 未完成 3",
                               "完成: 0 – 成功 0 警告 0",
                               "未完成: 3 – 进行中 0 等待 1 失败 0 未知 2"],
            "production__tan": ["TAN Total: 0 – 完成 0 未完成 0", *self.V6_ZERO_HEAD],
            "unknown": ["Unknown / 未归类 Total: 0 – 完成 0 未完成 0", *self.V6_ZERO_HEAD],
        }
        for scope, lines in expected.items():
            with self.subTest(scope=scope):
                self.assertEqual(lines, heads[scope])
        # Every header has the three lines (3 environments + 3 x 6 waves).
        self.assertEqual(21, len(heads))
        for scope, lines in heads.items():
            with self.subTest(scope=scope):
                self.assertEqual(3, len(lines))

    def test_v6_only_five_sub_status_counts_are_buttons_and_zero_is_disabled(self):
        rows = self._v6_head_rows(self._v6_page(self._v6_status()))
        expected_counts = {
            "air": {"success": 1, "warning": 1, "running": 1, "pending": 0, "failed": 1,
                    "unknown": 0},
            "production__ib": {"success": 0, "warning": 0, "running": 0, "pending": 1,
                               "failed": 0, "unknown": 2},
            "unknown": dict.fromkeys(self.V6_LABELS, 0),
        }
        for scope, row in rows.items():
            with self.subTest(scope=scope):
                buttons = [node for node in row.iter() if node.tag == "button"]
                # 合同 3/4：Total、完成、未完成与「未知」只显示，可点的只有五个子状态。
                self.assertEqual(self.V6_CLICKABLE,
                                 [node.attrs.get("data-status") for node in buttons])
                for button in buttons:
                    count = int(button.attrs["data-count"])
                    status = button.attrs["data-status"]
                    self.assertEqual(scope, button.attrs.get("data-scope"))
                    self.assertEqual(f"{self.V6_LABELS[status]} {count}", button.text())
                    # 合同 3：0 也显示，0 不可点（disabled）。
                    self.assertIs(count == 0, "disabled" in button.attrs, status)
                    # 指导 8.27 第 4 条：颜色沿用现有 .ztp-<状态>。
                    self.assertIn(f"ztp-{status}", button.classes())
                unknown = [node for node in row.iter()
                           if node.attrs.get("data-status") == "unknown"]
                self.assertEqual(1, len(unknown))
                self.assertNotEqual("button", unknown[0].tag)
                self.assertEqual(scope, unknown[0].attrs.get("data-scope"))
                self.assertEqual(f"未知 {unknown[0].attrs['data-count']}", unknown[0].text())
                if scope in expected_counts:
                    self.assertEqual(expected_counts[scope], {
                        node.attrs["data-status"]: int(node.attrs["data-count"])
                        for node in [*buttons, *unknown]
                    })

    def test_v6_row_overall_and_head_counts_share_one_source(self):
        text = self._v6_page(self._v6_status())
        tree = self._v6_tree(text)
        rows = [node for node in tree.iter()
                if node.tag == "tr" and "ztp-row" in node.classes()]
        # 指导 8.27 第 2 条：不是五种值的写 unknown；data-environment/data-group 保留。
        self.assertEqual({
            "air-tan-leaf01": ("air", "air__tan", "success"),
            "air-tan-leaf02": ("air", "air__tan", "warning"),
            "air-tan-leaf03": ("air", "air__tan", "failed"),
            "air-oobofoob-leaf01": ("air", "air__oobofoob", "running"),
            "PUBLIC-IB-SW01": ("production", "production__ib", "pending"),
            "PUBLIC-IB-SW02": ("production", "production__ib", "unknown"),
            "PUBLIC-IB-SW03": ("production", "production__ib", "unknown"),
        }, {
            row.attrs["data-hostname"]: (row.attrs.get("data-environment"),
                                         row.attrs.get("data-group"),
                                         row.attrs.get("data-overall"))
            for row in rows
        })
        counted = 0
        for scope, head in self._v6_head_rows(text).items():
            totals = {}
            for node in head.iter():
                if "data-count" not in node.attrs:
                    continue
                self.assertEqual(scope, node.attrs["data-scope"])
                status = node.attrs["data-status"]
                same_rows = [row for row in rows
                             if scope in (row.attrs["data-environment"], row.attrs["data-group"])
                             and row.attrs["data-overall"] == status]
                with self.subTest(scope=scope, status=status):
                    self.assertEqual(len(same_rows), int(node.attrs["data-count"]))
                totals[status] = int(node.attrs["data-count"])
                counted += 1
            # Total = 完成 + 未完成 = the scope's row count (合同 2).
            scope_rows = [row for row in rows
                          if scope in (row.attrs["data-environment"], row.attrs["data-group"])]
            self.assertEqual(len(scope_rows), sum(totals.values()), scope)
        self.assertEqual(21 * 6, counted)

    def test_v6_ztp_filter_page_structure_follows_v2(self):
        keys = getattr(self.monitor, "ZTP_HASH_KEYS", None)
        self.assertIsNotNone(keys, "the ZTP hash keys are a Python constant like V2 (8.27 第 3 条)")
        text = self._v6_page(self._v6_status())
        declared = re.search(r"const ZTP_HASH_KEYS = (\[[^\]]*\]);", text)
        self.assertIsNotNone(declared)
        self.assertEqual(list(keys), json.loads(declared.group(1)))
        # 合同 4：工具栏下的可删标签栏，另有「清除全部」。
        panel = text.split('<div id="panel-ztp"', 1)[1].split('<table id="ztp-tbl"', 1)[0]
        self.assertIn('id="ztp-status-tags"', panel.split('class="ztp-toolbar"', 1)[1])
        for handler in ("toggleZtpStatusTag", "removeZtpStatusTag", "clearZtpStatusTags",
                        "renderZtpStatusTags", "parseZtpHash", "ztpHashSuffix",
                        "filterZtpStatus"):
            self.assertRegex(text, r"function " + handler + r"\(")
        tags = text.split("function renderZtpStatusTags(", 1)[1].split("\n}", 1)[0]
        self.assertIn("清除全部", tags)
        self.assertIn("clearZtpStatusTags", tags)
        # 标签复用 V2 的可删标签样式（指导 8.27 第 3 条「标签栏、清除全部、hash 读写照 V2」）。
        self.assertIn("switch-tag", tags)
        # 合同 5：行头按钮点击不触发折叠。
        toggle = text.split("function toggleZtpStatusTag(", 1)[1].split("\n}", 1)[0]
        self.assertIn("stopPropagation()", toggle)
        # 合同 6：JS 只按 data-* 做并集、交集。
        self.assertIn("dataset.overall", text.split("function filterZtpStatus(", 1)[1]
                      .split("\n}", 1)[0])
        # 刷新后恢复（同 V2 reloadActiveTab）。
        reload_body = text.split("function reloadActiveTab()", 1)[1].split("\n}", 1)[0]
        self.assertIn("ztpHashSuffix()", reload_body)

    def test_manual_ztp_dhcp_stage_renders_skipped_round(self):
        html = self.monitor.render_ztp_status_rows({
            "available": True, "generated_at": "2026-08-24T10:00:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-TAN-Leaf01", "type": "air", "template": "tan",
                "ip": "203.0.113.1", "mac": "02:00:00:00:00:55", "ztp_round": 3,
                "trigger_source": "manual_web",
                "stages": {
                    "dhcp": {
                        "status": "skipped", "success_index": 3,
                        "detail": "手工 ZTP 直接执行 bootstrap，跳过 DHCP",
                        "timestamp": "2026-08-24T10:00:00+08:00",
                    },
                },
                "overall": "running", "progress": {"percent": 11}, "issues": [],
            }],
        })
        self.assertIn(">跳过3</span>", html)

    def test_ztp_status_hides_previous_round_stage_success(self):
        html = self.monitor.render_ztp_status_rows({
            "available": True, "generated_at": "2026-08-24T10:00:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-TAN-Leaf01", "type": "air", "template": "tan",
                "ip": "203.0.113.1", "mac": "02:00:00:00:00:55", "ztp_round": 3,
                "stages": {
                    "dhcp": {"status": "success", "success_index": 3},
                    "bootstrap": {"status": "success", "success_index": 2},
                },
                "overall": "running", "progress": {"percent": 10}, "issues": [],
            }],
        })
        self.assertRegex(
            html,
            r'data-ztp-stage="dhcp"[^>]*><span class="ztp-state ztp-success">成功3</span>',
        )
        self.assertRegex(
            html,
            r'data-ztp-stage="bootstrap"[^>]*><span class="ztp-stage-event"',
        )
        self.assertIn('>等待</span></span>', html)
        self.assertIn('上一轮成功 index=2；等待第 3 轮新证据', html)

    def test_ztp_status_does_not_show_old_completion_time_for_new_round(self):
        html = self.monitor.render_ztp_status_rows({
            "available": True, "generated_at": "2026-08-24T10:10:00+08:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "template": "tan",
                "ip": "203.0.113.1", "mac": "02:00:00:00:00:55", "ztp_round": 3,
                "stages": {"complete": {
                    "status": "success", "success_index": 2,
                    "timestamp": "2026-08-24T09:00:00+08:00",
                }},
                "overall": "running", "progress": {"percent": 0}, "issues": [],
            }],
        })
        self.assertNotIn('完成：', html)
        self.assertRegex(
            html,
            r'data-ztp-stage="complete"[^>]*>.*?ztp-pending">\u7b49\u5f85</span></span>'
            r'<span class="ztp-event-time">—</span>',
        )

    def test_ibdiagnet_report_is_discovered(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "20260810-08-ibdiagnet2-topology-validation.xlsx"
            report.touch()
            self.assertEqual(
                self.monitor.find_latest_topology_report(Path(directory), "infiniband"),
                report,
            )

    def test_index_local_targets_are_source_files_or_declared_runtime_pages(self):
        text = (ROOT / "index.html").read_text(encoding="utf-8")
        runtime_targets = {"monitor/monitor.html"}
        referenced_runtime = set()
        for href in re.findall(r'href=["\']([^"\']+)', text):
            if "://" in href or href.startswith(("#", "mailto:")):
                continue
            target = href.split("#", 1)[0]
            if target in runtime_targets:
                referenced_runtime.add(target)
                self.assertTrue(
                    (ROOT / "monitor/generate-monitor-html.py").is_file()
                )
                continue
            self.assertTrue((ROOT / target).exists(), href)
        self.assertEqual(runtime_targets, referenced_runtime)

    def test_index_exposes_the_versioned_user_manual(self):
        text = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="user-manual.html"', text)
        self.assertIn("User Manual", text)

    def test_user_manual_has_offline_versioned_chapter_navigation(self):
        path = ROOT / "user-manual.html"
        self.assertTrue(path.is_file(), "versioned User Manual page is missing")
        text = path.read_text(encoding="utf-8")
        self.assertIn('<input id="manual-search"', text)
        self.assertIn('<select id="manual-version"', text)
        self.assertIn('aria-label="用户手册章节"', text)
        self.assertIn('aria-label="本页目录"', text)
        self.assertNotRegex(text, r'<(?:script|link)[^>]+(?:src|href)=["\']https?://')

        expected_versions = {
            "v1": ("V1", "历史版本"),
            "v2": ("V2", "当前稳定版"),
            "v3-dev": ("V3-dev", "开发预览"),
        }
        self.assertEqual(
            set(expected_versions),
            set(re.findall(r'<article[^>]+data-manual-version="([^"]+)"', text)),
        )
        for version, (label, state) in expected_versions.items():
            with self.subTest(version=version):
                self.assertIn(f'value="{version}"', text)
                self.assertIn(label, text)
                self.assertIn(state, text)
                self.assertGreaterEqual(
                    len(re.findall(rf'<section[^>]+id="{re.escape(version)}-[^"]+"', text)),
                    7,
                )

        self.assertIn("Native/systemd", text)
        self.assertIn("Docker/Supervisor", text)
        self.assertIn("Finished-projects", text)
        self.assertIn("V3-dev 内容不能作为 V2 生产操作依据", text)

    def test_user_manual_left_navigation_has_accessible_subsection_trees(self):
        text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        self.assertIn('data-tree-action="expand"', text)
        self.assertIn('data-tree-action="collapse"', text)
        self.assertIn('className = "chapter-subtree"', text)
        self.assertIn('toggle.setAttribute("aria-expanded"', text)
        self.assertIn('toggle.setAttribute("aria-controls"', text)
        self.assertIn("subtree.hidden = !expanded", text)

        anchors = re.findall(
            r'<[^>]+id="([^"]+)"[^>]+data-nav-title="([^"]+)"[^>]*>',
            text,
        )
        anchor_ids = [anchor_id for anchor_id, _title in anchors]
        self.assertEqual(len(anchor_ids), len(set(anchor_ids)))
        self.assertGreaterEqual(len(anchor_ids), 35)

        expected_targets = {
            "v1-local-prepare", "v1-native-bootstrap", "v1-native-update",
            "v2-file-catalog", "v2-file-group-day0-prepare",
            "v2-file-group-infra", "v2-file-group-tools",
            "v2-script-reference", "v2-script-group-infra",
            "v2-script-group-tools", "v2-runbook-project-create",
            "v2-runbook-local-load-proof", "v2-runbook-direct-native-upload",
            "v2-runbook-relay-native-upload", "v2-runbook-remote-native-load",
            "v2-runbook-native-acceptance", "v2-runbook-collection-and-backup",
            "v2-runbook-native-update", "v2-runbook-download-and-import",
            "v2-runbook-native-unload", "v2-runbook-docker-admission",
            "v3-finish-native", "v3-finish-docker", "v3-finished-import",
            "v3-legacy-deployment",
        }
        self.assertTrue(expected_targets.issubset(set(anchor_ids)))

        for version in ("v1", "v2", "v3-dev"):
            start = text.index(f'data-manual-version="{version}"')
            end = text.index("</article>", start)
            article = text[start:end]
            self.assertRegex(article, r'id="[^"]+"[^>]+data-nav-title="[^"]+"')

        self.assertIn("自动展开当前定位项所属章节", text)

    def test_user_manual_orders_directory_scripts_workflows_and_tests(self):
        text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        required_order = {
            "v1": (
                "overview", "directories", "scripts", "workflow",
                "scenario-local", "scenario-deploy", "scenario-operate",
                "scenario-update", "testing", "troubleshoot",
            ),
            "v2": (
                "overview", "directories", "scripts", "workflow",
                "scenario-prepare", "scenario-native", "scenario-docker",
                "scenario-air", "scenario-update", "scenario-results",
                "testing", "troubleshoot",
            ),
            "v3-dev": (
                "overview", "directories", "scripts", "workflow",
                "architecture", "finish", "import", "sharing", "report",
                "compatibility", "validation",
            ),
        }
        for version, suffixes in required_order.items():
            with self.subTest(version=version):
                positions = [text.index(f'id="{version}-{suffix}"') for suffix in suffixes]
                self.assertEqual(sorted(positions), positions)

        for version in required_order:
            start = text.index(f'data-manual-version="{version}"')
            end = text.index("</article>", start)
            article = text[start:end]
            for path in ("DAY0-Prepare/", "tools/", "monitor/", "test_cases/"):
                with self.subTest(version=version, path=path):
                    self.assertIn(path, article)

    def test_user_manual_starts_each_version_with_release_notes(self):
        text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        predecessors = {"v1": "初始基线", "v2": "相对 V1", "v3-dev": "相对 V2"}
        categories = (
            "修复的问题", "架构变化", "新增功能或场景",
            "裁剪或废弃", "依然存在的问题",
        )
        for version, predecessor in predecessors.items():
            start = text.index(f'data-manual-version="{version}"')
            end = text.index("</article>", start)
            article = text[start:end]
            first_section = article.split("<section", 1)[1].split("</section>", 1)[0]
            with self.subTest(version=version):
                self.assertIn("Release Notes", first_section)
                self.assertIn(predecessor, first_section)
                for category in categories:
                    self.assertIn(category, first_section)

    def test_user_manual_names_each_supported_scenario_and_its_boundary(self):
        text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        expected = {
            "v1": {
                "local-prepare", "native-bootstrap", "native-update",
                "results-unload",
            },
            "v2": {
                "local-proof", "native-bootstrap", "docker-bootstrap",
                "air-ethernet", "scoped-production", "native-update",
                "docker-update", "relay-deploy", "results-unload",
            },
            "v3-dev": {
                "finish-native", "finish-docker", "finished-import",
                "legacy-without-footprint",
            },
        }
        for version, scenarios in expected.items():
            start = text.index(f'data-manual-version="{version}"')
            end = text.index("</article>", start)
            article = text[start:end]
            actual = set(re.findall(r'data-scenario="([^"]+)"', article))
            with self.subTest(version=version):
                self.assertEqual(scenarios, actual)

        self.assertIn("预期结果", text)
        self.assertIn("失败恢复", text)
        self.assertIn("验收证据", text)

    def test_user_manual_documents_each_operator_script_with_usage_metadata(self):
        text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        expected = {
            "v1": {
                "DAY0-Prepare/01-a-setup.py", "DAY0-Prepare/02-unsetup.py",
                "DAY0-Prepare/11-load.py", "DAY0-Prepare/12-ztp-monitor.py",
                "DAY0-Prepare/13-unload.py", "tools/tar-for-upload.py",
                "tools/sync-code.py", "tools/tar-for-download.py",
                "tools/import-from-download.py", "tools/collect-ztp-diagnostics.py",
                "infra/deploy_infra.py", "infra/check_infra.py",
                "ztp/manual-ztp.py", "ztp/manual-reset.py",
            },
            "v2": {
                "DAY0-Prepare/01-a-setup.py", "DAY0-Prepare/02-unsetup.py",
                "DAY0-Prepare/11-load.py", "DAY0-Prepare/12-ztp-monitor.py",
                "DAY0-Prepare/13-unload.py", "tools/tar-for-upload.py",
                "tools/deploy-upload-archive.py", "tools/sync-code.py",
                "tools/tar-for-download.py", "tools/import-from-download.py",
                "tools/collect-ztp-diagnostics.py", "tools/password-update.py",
                "tools/package-project-image.py", "tools/package-shared-artifacts.py",
                "tools/deploy-shared-artifacts.py", "infra/deploy_infra.py",
                "infra/check_infra.py", "infra/infra-setup.py",
                "infra/infra-teardown.sh", "infra/docker/deploy.sh",
                "ztp/manual-ztp.py", "ztp/manual-reset.py",
                "ztp/backup/yaml-collect.py", "test_cases/run_related_tests.py",
                "test_cases/run_vm_validation.py",
            },
            "v3-dev": {
                "tools/finish-project.py", "tools/tar-for-download.py",
                "tools/import-from-download.py", "DAY0-Prepare/13-unload.py",
                "infra/docker/deploy.sh",
            },
        }
        for version, scripts in expected.items():
            start = text.index(f'data-manual-version="{version}"')
            end = text.index("</article>", start)
            article = text[start:end]
            actual = set(re.findall(r'data-script="([^"]+)"', article))
            with self.subTest(version=version):
                self.assertEqual(scripts, actual)
            for script in scripts:
                row_match = re.search(
                    rf'<tr data-script="{re.escape(script)}">(.*?)</tr>',
                    article,
                    flags=re.DOTALL,
                )
                with self.subTest(version=version, script=script):
                    self.assertIsNotNone(row_match)
                row = row_match.group(1)
                for field in ("用途", "运行位置", "使用场景", "典型用法", "直接执行"):
                    with self.subTest(version=version, script=script, field=field):
                        self.assertIn(field, row)

    def test_v2_user_manual_has_copyable_end_to_end_operator_runbooks(self):
        text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
        start = text.index('data-manual-version="v2"')
        end = text.index("</article>", start)
        article = text[start:end]
        expected = {
            "project-create", "local-load-proof", "direct-native-upload",
            "relay-native-upload", "remote-native-load", "native-acceptance",
            "native-update", "collection-and-backup", "download-and-import",
            "native-unload", "docker-admission",
        }
        runbooks = {
            match.group(1): match.group(2)
            for match in re.finditer(
                r'<div[^>]*data-runbook="([^"]+)"[^>]*>(.*?)</div>\s*<!-- end runbook -->',
                article,
                flags=re.DOTALL,
            )
        }
        self.assertEqual(expected, set(runbooks))
        for runbook, body in runbooks.items():
            plain = " ".join(re.sub(r"<[^>]+>", " ", body).split())
            with self.subTest(runbook=runbook):
                for field in (
                    "执行位置", "前置条件", "操作命令", "成功判据",
                    "失败处理", "下一步",
                ):
                    self.assertIn(field, plain)
                self.assertGreaterEqual(len(plain), 260)

        required_commands = (
            "01-a-setup.py DAY0-Prepare/&lt;project&gt; --create",
            "11-load.py DAY0-Prepare/&lt;project&gt; --prod --switch eth",
            "run_related_tests.py --check --require-full",
            "tar-for-upload.py DAY0-Prepare/&lt;project&gt;",
            "--deploy-uploaded DAY0-Prepare/dumps/",
            "deploy-upload-archive.py /tmp/&lt;relay-directory&gt;/",
            "cd /var/www/html",
            "--start-services --start-ztp-monitor",
            "sync-code.py DAY0-Prepare/&lt;project&gt;",
            "tar-for-download.py DAY0-Prepare/&lt;project&gt;",
            "import-from-download.py &lt;download.tar.gz&gt; --review-only",
            "13-unload.py DAY0-Prepare/&lt;project&gt; --dry-run",
        )
        for command in required_commands:
            with self.subTest(command=command):
                self.assertIn(command, article)

        self.assertEqual(
            [str(number) for number in range(1, 11)],
            re.findall(r"<h3>Runbook (\d+)：", article),
            "operator runbooks must read in the same numbered order as the page",
        )

        docker = runbooks["docker-admission"]
        self.assertIn("尚未完成成功的端到端真机验收", docker)
        self.assertIn("禁止作为已支持生产流程复制执行", docker)

    def test_eth_archive_environment_metadata_is_authoritative(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = root / "collection.json"
            payload.write_text('{"environment":"air"}\n', encoding="utf-8")
            archive = root / "20260824-1200-prod.tar.gz"
            with tarfile.open(archive, "w:gz") as stream:
                stream.add(payload, arcname="20260824-1200-prod/collection.json")
            selected = self.monitor.find_latest_eth_tars(root)
            self.assertEqual(selected["air"], archive)

    def test_environment_cli_aliases_are_equivalent(self):
        self.assertEqual("all", self.monitor.parse_args([]).scope)
        self.assertEqual("air", self.monitor.parse_args(["--air"]).scope)
        self.assertEqual("prod", self.monitor.parse_args(["--prod"]).scope)
        self.assertEqual("air", self.monitor.parse_args(["--type", "air"]).scope)

    def test_air_scope_keeps_project_ethernet_diagram(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        air_scope = source.split('if scope == "air":', 1)[1].split(
            'elif scope == "prod":', 1
        )[0]
        self.assertNotIn("ethernet_diagram = empty_diagram", air_scope)

    def test_ztp_report_loading_honors_environment_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "devices.csv"
            inventory.write_text(
                "hostname,type,template\n"
                "EXAMPLE-Leaf01,eth,oob-leaf\n"
                "AIR-EXAMPLE-Leaf01,air,oob-leaf\n",
                encoding="utf-8",
            )
            reports = (
                ("prod", "EXAMPLE-Leaf01", "eth"),
                ("air", "AIR-EXAMPLE-Leaf01", "air"),
            )
            for index, (scope, hostname, device_type) in enumerate(reports, start=1):
                run = root / f"20260824_12000{index}"
                run.mkdir()
                (run / "report.json").write_text(json.dumps({
                    "project": "sample", "scope": scope,
                    "generated_at": f"2026-08-24T12:00:0{index}+08:00",
                    "devices": [{"hostname": hostname, "type": device_type, "overall": "success"}],
                }), encoding="utf-8")
            air = self.monitor.load_ztp_status(root, inventory, scope="air")
            prod = self.monitor.load_ztp_status(root, inventory, scope="prod")
            both = self.monitor.load_ztp_status(root, inventory, scope="all")
            self.assertEqual(["AIR-EXAMPLE-Leaf01"], [d["hostname"] for d in air["devices"]])
            self.assertEqual(["EXAMPLE-Leaf01"], [d["hostname"] for d in prod["devices"]])
            self.assertEqual(2, len(both["devices"]))

    def test_switch_status_keeps_unbound_devices_without_collection_archives(self):
        def runtime_device(
            hostname, platform, device_type, managed, product="",
            environment="production",
        ):
            return {
                "hostname": hostname, "type": device_type,
                "environment": environment, "platform_family": platform,
                "product": product, "serial": "", "unbound_identity": True,
                "managed_ztp": managed, "dynamic_dhcp": True,
                "ip": "192.0.2.20", "mac": "02:00:00:00:00:20",
                "lease_state": "active", "ztp_round": 1, "stages": {},
                "overall": "warning", "progress": {"percent": 0}, "issues": [],
            }

        status = {
            "available": True, "source": "fixture", "project": "sample",
            "generated_at": "2026-08-31T00:00:00+08:00",
            "environment_updates": {
                "air": "2026-08-31T00:00:00+08:00",
                "production": "2026-08-31T00:00:00+08:00",
            },
            "counts": {"warning": 6},
            "devices": [
                runtime_device(
                    "DISCOVERED-CUMULUS-020000000010", "cumulus",
                    "pending_eth", True, environment="air",
                ),
                runtime_device(
                    "DISCOVERED-NVOS-020000000011", "nvos",
                    "pending_nvos", True, "unknown-nvos", "air",
                ),
                runtime_device(
                    "UNKNOWN-UNKNOWN-020000000012", "unknown",
                    "unknown", False, environment="air",
                ),
                runtime_device(
                    "DISCOVERED-CUMULUS-020000000020", "cumulus",
                    "pending_eth", True,
                ),
                runtime_device(
                    "DISCOVERED-NVOS-020000000021", "nvos",
                    "pending_nvos", True, "unknown-nvos",
                ),
                runtime_device(
                    "UNKNOWN-UNKNOWN-020000000022", "unknown",
                    "unknown", False,
                ),
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            empty = root / "empty"
            empty.mkdir()
            output = root / "monitor.html"
            with mock.patch.object(
                self.monitor, "load_ztp_status", return_value=status,
            ), mock.patch.object(
                self.monitor, "load_dynamic_air_inventory", return_value=[],
            ), mock.patch.multiple(
                self.monitor,
                generation_lock=partial(self.monitor.generation_lock, root / ".generate-monitor-html.lock"),
                ETH_INFO_DIR=empty, SPX_LINK_DIR=empty,
                IB_INFO_DIR=empty, IBL_LINK_DIR=empty,
                NV_INFO_DIR=empty, NVL_LINK_DIR=empty,
                P2P_OUTPUT_DIR=empty, OUTPUT=output,
                LOG_FILE=root / "generate-monitor.log",
            ):
                self.monitor.main("all")

            document = output.read_text(encoding="utf-8")
            # v3.1.6 R-027 (guide 8.13 :2200/:2206) removed the card view and keeps
            # devices outside the current CSV (DHCP discovered, unbound) in the
            # list only, outside every pie and group denominator.
            list_panel = document.split('<tbody id="lst-body">', 1)[1].split(
                "</tbody>", 1,
            )[0]
            air_group = list_panel.split(
                '<tr class="lst-env" data-environment="air"', 1,
            )[1].split(
                '<tr class="lst-env" data-environment="production"', 1,
            )[0]
            production_group = list_panel.split(
                '<tr class="lst-env" data-environment="production"', 1,
            )[1].split('<tr class="lst-env" data-environment="unknown"', 1)[0]
            for group, suffix in ((air_group, "010"), (production_group, "020")):
                self.assertNotIn('class="lst-sec lst-grp', group)
                self.assertIn(f"DISCOVERED-CUMULUS-020000000{suffix}", group)
                self.assertIn("未绑定 / 未归类设备（不计入饼图） (3)", group)
                unbound_section = group.split(
                    "未绑定 / 未归类设备（不计入饼图） (3)", 1,
                )[1]
                self.assertIn(f"DISCOVERED-CUMULUS-020000000{suffix}", unbound_section)
                self.assertIn(f"DISCOVERED-NVOS-020000000{int(suffix) + 1:03d}", unbound_section)
                self.assertIn(f"UNKNOWN-UNKNOWN-020000000{int(suffix) + 2:03d}", unbound_section)
                self.assertIn("未发起", unbound_section)
                self.assertIn("NVOS 平台已识别", unbound_section)
                self.assertIn("平台未知", unbound_section)
                self.assertNotIn("成功 ·", unbound_section)

    def test_switch_status_marks_unbound_cumulus_unattempted_when_only_other_environment_has_archive(self):
        status = {
            "available": True, "source": "fixture", "project": "sample",
            "generated_at": "2026-08-31T00:00:00+08:00",
            "environment_updates": {
                "air": "2026-08-31T00:00:00+08:00",
                "production": "2026-08-31T00:00:00+08:00",
            },
            "counts": {"warning": 1},
            "devices": [{
                "hostname": "DISCOVERED-CUMULUS-020000000030",
                "type": "pending_eth", "environment": "production",
                "platform_family": "cumulus", "product": "", "serial": "",
                "unbound_identity": True, "managed_ztp": True,
                "dynamic_dhcp": True, "ip": "192.0.2.30",
                "mac": "02:00:00:00:00:30", "lease_state": "active",
                "ztp_round": 1, "stages": {}, "overall": "warning",
                "progress": {"percent": 0}, "issues": [],
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "data"
            data.mkdir()
            output = root / "monitor.html"
            archive_path = data / "20260831_000000-air.tar.gz"
            collection = json.dumps({"environment": "air"}).encode("utf-8")
            with tarfile.open(archive_path, "w:gz") as archive:
                member = tarfile.TarInfo("collection.json")
                member.size = len(collection)
                archive.addfile(member, io.BytesIO(collection))
            with mock.patch.object(
                self.monitor, "load_ztp_status", return_value=status,
            ), mock.patch.object(
                self.monitor, "load_dynamic_air_inventory", return_value=[],
            ), mock.patch.multiple(
                self.monitor,
                generation_lock=partial(self.monitor.generation_lock, root / ".generate-monitor-html.lock"),
                ETH_INFO_DIR=data, SPX_LINK_DIR=data,
                IB_INFO_DIR=data, IBL_LINK_DIR=data,
                NV_INFO_DIR=data, NVL_LINK_DIR=data,
                P2P_OUTPUT_DIR=data, OUTPUT=output,
                LOG_FILE=root / "generate-monitor.log",
            ):
                self.monitor.main("all")

            document = output.read_text(encoding="utf-8")
            # v3.1.6 R-027 (guide 8.13 :2223): the card is gone; the same row in the
            # Production part of the list carries the collection result.
            production_group = document.split(
                '<tr class="lst-env" data-environment="production"', 1,
            )[1].split('<tr class="lst-env" data-environment="unknown"', 1)[0]
            card = production_group.split(
                'data-hostname="DISCOVERED-CUMULUS-020000000030"', 1,
            )[1].split("</tr>", 1)[0]
            self.assertIn("未发起", card)
            self.assertNotIn("失败", card)
            self.assertIn("当前没有可用的 Switch Status 采集归档", card)


class TransferContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "tools"))
        import project_contract
        cls.contract = project_contract

    def test_continuous_interval_floor_is_one_exact_integer_authority(self):
        self.assertIs(
            type(self.contract.MIN_CONTINUOUS_INTERVAL_MINUTES), int,
        )
        self.assertEqual(
            10, self.contract.MIN_CONTINUOUS_INTERVAL_MINUTES,
        )

    def test_mac_preserving_yaml_loader_is_local_and_keeps_numeric_semantics(self):
        mac = ":".join(("46", "38", "39", "01", "01", "01"))
        payload = (
            f"mac-address: {mac}\n"
            f"quoted-mac: '{mac}'\n"
            "autonomous-system: 65001\n"
            "elapsed: 12:34:56\n"
        )
        document = self.contract.safe_load_yaml_preserving_mac(payload)

        self.assertEqual(mac, document["mac-address"])
        self.assertIsInstance(document["mac-address"], str)
        self.assertEqual(mac, document["quoted-mac"])
        self.assertEqual(65001, document["autonomous-system"])
        self.assertIsInstance(document["autonomous-system"], int)
        self.assertEqual(45296, document["elapsed"])
        self.assertIsInstance(document["elapsed"], int)

        # The isolated loader must not mutate PyYAML's process-wide resolver.
        self.assertIsInstance(yaml.safe_load(payload)["mac-address"], int)

    def test_manual_backup_names_are_excluded_from_deploy(self):
        for name in ("01-global_副本.yaml", "global_copy.yaml", "global_bak.yaml"):
            self.assertTrue(self.contract.is_manual_backup_name(name), name)
        self.assertFalse(self.contract.is_manual_backup_name("01-global.yaml"))
        self.assertFalse(self.contract.is_manual_backup_name("Customer IP Assignment.xlsx"))

    def test_scoped_ubuntu_2404_repository_contract_uses_isolated_fixtures(self):
        upload = load_module(
            "tar_upload_scoped_repository_contract",
            ROOT / "tools/tar-for-upload.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for arch in ("amd64", "arm64"):
                repository = root / f"ubuntu-24.04/{arch}"
                repository.mkdir(parents=True)
                stanzas = []
                for package in sorted(upload.REQUIRED_OFFLINE_PACKAGES):
                    filename = f"{package}_1_{arch}.deb"
                    (repository / filename).write_bytes(b"fixture")
                    stanzas.append(
                        f"Package: {package}\nVersion: 1\n"
                        f"Architecture: {arch}\nFilename: ./{filename}\n"
                    )
                packages = "\n".join(stanzas)
                (repository / "Packages").write_text(
                    packages, encoding="utf-8"
                )
                with gzip.open(
                    repository / "Packages.gz", "wt", encoding="utf-8"
                ) as stream:
                    stream.write(packages)
                (repository / "repository.meta").write_text(
                    "schema_version=1\nos_id=ubuntu\nos_version=24.04\n"
                    f"architecture={arch}\n",
                    encoding="utf-8",
                )
                upload.validate_flat_apt_repository(
                    repository, f"ubuntu-24.04/{arch}"
                )


class OptimizeFeedbackContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.feedback = load_module(
            "feedback_contract", ROOT / "ztp/optimize/feedback.py"
        )

    def test_both_environments_use_unified_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory)
            prod = sample / "02-devices_config.csv"
            generated = sample / "generated-latest"
            prod.write_text(
                "hostname,type\nprod01,eth\nair01,air\n", encoding="utf-8"
            )
            generated.mkdir()

            self.assertEqual(
                Path(self.feedback.sample_inventory_for_source(
                    sample, generated, requested_type="air"
                )),
                prod,
            )
            self.assertEqual(
                Path(self.feedback.sample_inventory_for_source(
                    sample, generated, requested_type="prod"
                )),
                prod,
            )

    def test_generated_air_yaml_uses_real_air_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            generated = Path(directory)
            air = generated / "AIR-EXAMPLE-Prod01.yaml"
            air.write_text("- set: {}\n", encoding="utf-8")

            selected = self.feedback.discover_yaml_files(
                generated, allowed_hostnames={"AIR-EXAMPLE-Prod01"},
            )
            self.assertEqual(selected, {"AIR-EXAMPLE-Prod01": air})

    def test_csv_hostname_comes_from_yaml_configuration(self):
        info = {
            "template": "border", "eth0_ip": "NA", "netmask": "NA",
            "eth0_gw": "NA", "eth0_mac": "02:00:00:00:00:01",
            "eth1_ip": "NA", "eth1_nm": "NA", "eth1_gw": "NA",
            "eth1_mac": "NA",
        }
        row, _groups = self.feedback.parse_device(
            {"system": {"hostname": "AIR-EXAMPLE-Border01"}, "interface": {}},
            "AIR-EXAMPLE-Border01", "air", info,
        )
        self.assertEqual(row[0], "AIR-EXAMPLE-Border01")

    def test_managed_monitor_keeps_observed_hostname_drift(self):
        inventory = {"EXAMPLE-OOB-Leaf01": {"type": "eth"}}
        self.assertIsNone(self.feedback.inventory_hostname_filter(
            Path("monitor-prod-latest"), True, inventory,
        ))
        self.assertEqual(
            self.feedback.inventory_hostname_filter(
                Path("generated-latest"), True, inventory,
            ),
            {"EXAMPLE-OOB-Leaf01"},
        )


class ManualZtpContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manual = load_module(
            "manual_ztp_contract", ROOT / "ztp/manual-ztp.py"
        )
        cls.worker = load_module(
            "manual_ztp_worker_contract", ROOT / "monitor/manual-ztp-worker.py"
        )
        cls.cgi = load_module(
            "manual_ztp_cgi_contract", ROOT / "monitor/manual-ztp-control.cgi"
        )

    @staticmethod
    def devices():
        return [
            {"hostname": "AIR-EXAMPLE-SITE01-TAN-Leaf01", "type": "air"},
            {"hostname": "AIR-EXAMPLE-SITE01-TAN-Leaf02", "type": "air"},
            {"hostname": "EXAMPLE-TAN-Leaf01", "type": "eth"},
            {"hostname": "EXAMPLE-IB-Leaf01", "type": "ib"},
        ]

    def test_runtime_recovery_guidance_does_not_force_native_load(self):
        guidance = self.manual.UNIFIED_LOAD_RECOVERY
        self.assertIn("按当前后端重新执行统一 load 事务", guidance)
        self.assertIn("Native/systemd", guidance)
        self.assertIn("DAY0-Prepare/11-load.py", guidance)
        self.assertIn("Docker/Supervisor", guidance)
        self.assertIn("infra/docker/deploy.sh deploy", guidance)
        self.assertIn("deploy-preloaded <IMAGE_ID>", guidance)
        self.assertIn("infra/docker/deploy.sh load", guidance)
        self.assertIn("没有 source write", guidance)
        source = (ROOT / "ztp/manual-ztp.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(source.count("UNIFIED_LOAD_RECOVERY"), 7)
        for stale in (
            "请先完整执行 11-load.py",
            "请重新执行 11-load.py",
            "请等待或重新执行 11-load.py",
            "请先更新 02-devices_config.csv 并完整执行 11-load.py",
            "请先修复生成问题并完整执行 11-load.py",
        ):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, source)

    def test_positional_patterns_and_type_expand_to_deduplicated_devices(self):
        selected = self.manual.select_devices(
            self.devices(), ["AIR-EXAMPLE-SITE01-*", "*-Leaf01"], "air"
        )
        self.assertEqual(
            ["AIR-EXAMPLE-SITE01-TAN-Leaf01", "AIR-EXAMPLE-SITE01-TAN-Leaf02"],
            [device["hostname"] for device in selected],
        )

    def test_any_unmatched_selector_rejects_the_entire_request(self):
        with self.assertRaises(self.manual.ManualZtpError):
            self.manual.select_devices(
                self.devices(), ["AIR-EXAMPLE-SITE01-*", "does-not-exist*"], "air"
            )

    @staticmethod
    def write_ztp_inputs(
        root: Path, rows: str, *, prefix: str = "/ztp",
    ) -> tuple[Path, Path]:
        global_yaml = root / "01-global.yaml"
        global_yaml.write_text(
            "common:\n"
            "  mgmt:\n"
            "    http: {address: 192.0.2.2}\n"
            "    ztp:\n"
            f"      ztp_url_prefix: {prefix}\n",
            encoding="utf-8",
        )
        subnet_csv = root / "02-dhcp-subnet_config.csv"
        subnet_csv.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n" + rows,
            encoding="utf-8",
        )
        return subnet_csv, global_yaml

    def test_manual_urls_use_explicit_http_authority_and_subnet_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            subnet, global_yaml = self.write_ztp_inputs(
                Path(directory),
                "oob,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,192.0.2.2,oob,yes\n"
                "bootstrap,198.51.100.0,255.255.255.0,198.51.100.100,"
                "198.51.100.199,198.51.100.1,198.51.100.2,oobofoob,no\n",
                prefix="/day0/ztp/",
            )
            urls = self.manual.provision_urls(subnet, global_yaml)
        self.assertEqual([
            (
                __import__("ipaddress").ip_network("192.0.2.0/24"),
                "http://192.0.2.2/day0/ztp/ztp-bootstrap_oob.sh",
            ),
            (
                __import__("ipaddress").ip_network("198.51.100.0/24"),
                "http://192.0.2.2/day0/ztp/ztp-bootstrap_oobofoob.sh",
            ),
        ], urls)

    def test_manual_profile_none_does_not_create_cumulus_url(self):
        with tempfile.TemporaryDirectory() as directory:
            subnet, global_yaml = self.write_ztp_inputs(
                Path(directory),
                "disabled,192.0.2.0,255.255.255.0,192.0.2.100,"
                "192.0.2.199,192.0.2.1,,none,no\n",
            )
            with self.assertRaisesRegex(
                self.manual.ManualZtpError, "没有启用 Cumulus ZTP",
            ):
                self.manual.provision_urls(subnet, global_yaml)

    def test_manual_subnet_contract_rejects_invalid_enums_or_service_ip(self):
        invalid_rows = (
            (
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,192.0.2.2,border,no\n",
                "cumulus_profile",
            ),
            (
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,192.0.2.2,oob,enabled\n",
                "nvos_ztp",
            ),
            (
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,,oob,no\n",
                "ztp_service_ip 不能为空",
            ),
            (
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,192.0.2.2,none,no\n",
                "ztp_service_ip 必须为空",
            ),
            (
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,0.0.0.0,oob,no\n",
                "不是可用单播地址",
            ),
            (
                "net,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,239.1.2.3,oob,no\n",
                "不是可用单播地址",
            ),
            (
                "net,2001:db8::,64,2001:db8::100,2001:db8::199,"
                "2001:db8::1,192.0.2.2,oob,no\n",
                "subnet/netmask 无效",
            ),
        )
        for row, message in invalid_rows:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                subnet, global_yaml = self.write_ztp_inputs(Path(directory), row)
                with self.assertRaisesRegex(self.manual.ManualZtpError, message):
                    self.manual.provision_urls(subnet, global_yaml)

    def test_manual_subnet_contract_rejects_legacy_or_duplicate_columns(self):
        invalid_headers = (
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "bootfile_name,cumulus_provision_url\n",
                "已废弃 URL 列",
            ),
            (
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp,nvos_ztp\n",
                "列名重复: nvos_ztp",
            ),
        )
        for header, message in invalid_headers:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                subnet, global_yaml = self.write_ztp_inputs(root, "")
                subnet.write_text(header, encoding="utf-8")
                with self.assertRaisesRegex(self.manual.ManualZtpError, message):
                    self.manual.provision_urls(subnet, global_yaml)

    def test_manual_subnet_contract_rejects_profile_service_ip_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            subnet, global_yaml = self.write_ztp_inputs(
                Path(directory),
                "first,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,192.0.2.2,oob,no\n"
                "second,198.51.100.0,255.255.255.0,198.51.100.100,"
                "198.51.100.199,198.51.100.1,198.51.100.2,oob,no\n",
            )
            with self.assertRaisesRegex(
                self.manual.ManualZtpError, "同一 profile 只能有一个 ztp_service_ip",
            ):
                self.manual.provision_urls(subnet, global_yaml)

    def test_manual_subnet_contract_rejects_nvos_service_ip_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            subnet, global_yaml = self.write_ztp_inputs(
                Path(directory),
                "first,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.199,"
                "192.0.2.1,192.0.2.2,none,yes\n"
                "second,198.51.100.0,255.255.255.0,198.51.100.100,"
                "198.51.100.199,198.51.100.1,198.51.100.2,none,yes\n",
            )
            with self.assertRaisesRegex(
                self.manual.ManualZtpError, "ztp.json 只能有一个 ztp_service_ip",
            ):
                self.manual.provision_urls(subnet, global_yaml)

    def test_manual_transit_lease_selects_the_derived_subnet_url(self):
        with tempfile.TemporaryDirectory() as directory:
            subnet, global_yaml = self.write_ztp_inputs(
                Path(directory),
                "transit,192.0.2.0,255.255.255.0,192.0.2.100,"
                "192.0.2.199,192.0.2.1,192.0.2.2,oobofoob,no\n",
                prefix="/project-ztp",
            )
            urls = self.manual.provision_urls(subnet, global_yaml)
        device = {
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "ip": "198.51.100.10",
            "dynamic_lease_ips": ["192.0.2.123"],
        }
        self.assertEqual(
            "http://192.0.2.2/project-ztp/ztp-bootstrap_oobofoob.sh",
            self.manual.bootstrap_url(device, urls),
        )
        self.assertEqual("192.0.2.123", device["bootstrap_source_ip"])
        self.assertEqual("192.0.2.0/24", device["bootstrap_source_network"])

    def test_gui_worker_command_has_fixed_action_and_exact_hostname(self):
        command = self.worker.command_for("AIR-EXAMPLE-SITE01-TAN-Leaf01", "air")
        self.assertEqual("AIR-EXAMPLE-SITE01-TAN-Leaf01", command[2])
        self.assertIn("--non-interactive", command)
        self.assertNotIn("--refresh-host-key", command)
        self.assertEqual("web", command[command.index("--origin") + 1])
        self.assertNotIn("shell", " ".join(command).casefold())
        self.assertNotIn("http://", " ".join(command).casefold())

    def test_sudo_password_is_only_enabled_for_explicit_url(self):
        default = self.manual.parser().parse_args(["AIR-EXAMPLE-Leaf01"])
        self.manual.apply_sudo_policy(default)
        self.assertFalse(default.sudo_password)

        obsolete = self.manual.parser().parse_args(["AIR-EXAMPLE-Leaf01", "--sudo-password"])
        self.manual.apply_sudo_policy(obsolete)
        self.assertFalse(obsolete.sudo_password)

        explicit = self.manual.parser().parse_args([
            "AIR-EXAMPLE-Leaf01", "--url", "http://192.0.2.1/ztp/ztp-bootstrap_oob.sh",
        ])
        self.manual.apply_sudo_policy(explicit)
        self.assertTrue(explicit.sudo_password)

        rejected = self.manual.parser().parse_args([
            "AIR-EXAMPLE-Leaf01", "--url", "http://192.0.2.1/ztp/ztp-bootstrap_oob.sh",
            "--no-sudo-password",
        ])
        with self.assertRaisesRegex(self.manual.ManualZtpError, "显式 URL"):
            self.manual.apply_sudo_policy(rejected)

    def test_gui_reset_uses_fixed_zero_url_command(self):
        command = self.worker.command_for("AIR-EXAMPLE-Leaf01", "air", "reset")
        self.assertEqual(str(ROOT / "ztp/manual-reset.py"), command[1])
        self.assertNotIn("http://", " ".join(command).casefold())
        self.assertIn("--non-interactive", command)
        self.assertNotIn("--refresh-host-key", command)

    def test_reset_uses_fixed_background_nvue_force_command_without_sudo(self):
        client = mock.Mock()
        client.args.command_timeout = 10
        client.args.non_interactive = True
        client.run.side_effect = [
            mock.Mock(returncode=0, stdout="config\n", stderr=""),
            mock.Mock(returncode=0, stdout="scheduled\n", stderr=""),
        ]
        device = {
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "user": "cumulus",
            "ip": "192.0.2.1", "mac_plain": "020000000001",
        }
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            self.manual, "connect_and_verify", return_value=("192.0.2.1", "eth0"),
        ):
            result = self.manual.trigger_one(
                client, device, "", Path(directory) / "manual-reset/run1",
                "manual_reset_web", "reset-1", "reset",
            )
        self.assertEqual("triggered", result["state"])
        remote = client.run.call_args_list[1].args[2]
        self.assertIn("nohup sh -c", remote)
        self.assertIn("nv action reset system factory-default force", remote)
        self.assertIn("/home/cumulus/http-manual-reset.log", remote)
        self.assertNotIn("onie-install", remote)
        self.assertNotIn("printf", remote)
        client.sudo_command.assert_not_called()

    def test_reset_parser_exposes_no_image_or_sudo_override(self):
        reset_parser = self.manual.parser("reset")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            reset_parser.parse_args([
                "AIR-EXAMPLE-Leaf01", "--image-url", "http://example/image.bin",
            ])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            reset_parser.parse_args(["AIR-EXAMPLE-Leaf01", "--sudo-password"])

    def test_rebuilt_switch_host_key_is_refreshed_then_identity_verified(self):
        client = mock.Mock()
        client.args.connect_timeout = 5
        client.args.refresh_host_key = False
        client.args.ssh_password = False
        client.run.side_effect = [
            mock.Mock(
                returncode=255, stdout="",
                stderr="WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!",
            ),
            mock.Mock(
                returncode=0,
                stdout="AIR-EXAMPLE-Leaf01\n02:00:00:00:00:01\n", stderr="",
            ),
        ]
        device = {
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "user": "cumulus",
            "mac_plain": "020000000001",
            "candidates": [("192.0.2.1", "eth0")],
        }
        self.assertEqual(
            ("192.0.2.1", "eth0"),
            self.manual.connect_and_verify(client, device),
        )
        client.reset_host_key.assert_called_once_with("192.0.2.1")

    def test_production_host_key_mismatch_is_fail_closed_by_default(self):
        client = mock.Mock()
        client.args.connect_timeout = 5
        client.args.refresh_host_key = False
        client.args.ssh_password = False
        client.run.return_value = mock.Mock(
            returncode=255, stdout="",
            stderr="WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!",
        )
        device = {
            "hostname": "EXAMPLE-TAN-Leaf01", "type": "eth", "user": "cumulus",
            "mac_plain": "020000000001",
            "candidates": [("192.0.2.1", "eth0")],
        }
        with self.assertRaisesRegex(
            self.manual.ManualZtpError, "Production defaults to fail-closed",
        ):
            self.manual.connect_and_verify(client, device)
        client.reset_host_key.assert_not_called()
        self.assertEqual(1, client.run.call_count)

    def test_exact_interactive_production_refresh_still_checks_identity(self):
        args = self.manual.parser().parse_args([
            "EXAMPLE-TAN-Leaf01", "--refresh-host-key",
        ])
        device = {
            "hostname": "EXAMPLE-TAN-Leaf01", "type": "eth", "user": "cumulus",
            "mac_plain": "020000000001",
            "candidates": [("192.0.2.1", "eth0")],
        }
        self.manual.validate_host_key_refresh_policy(args, [device])
        invalid_identities = (
            ("EXAMPLE-wrong-host\n02:00:00:00:00:01\n", "hostname"),
            ("EXAMPLE-TAN-Leaf01\n02:00:00:00:00:02\n", "MAC"),
        )
        for stdout, message in invalid_identities:
            with self.subTest(message=message):
                client = mock.Mock(args=args)
                client.run.side_effect = [
                    mock.Mock(
                        returncode=255, stdout="",
                        stderr="WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!",
                    ),
                    mock.Mock(returncode=0, stdout=stdout, stderr=""),
                ]
                with self.assertRaisesRegex(self.manual.ManualZtpError, message):
                    self.manual.connect_and_verify(client, device)
                client.reset_host_key.assert_called_once_with("192.0.2.1")
        client = mock.Mock(args=args)
        client.run.side_effect = [
            mock.Mock(
                returncode=255, stdout="",
                stderr="WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!",
            ),
            mock.Mock(
                returncode=0,
                stdout="EXAMPLE-TAN-Leaf01\n02:00:00:00:00:01\n", stderr="",
            ),
        ]
        self.assertEqual(
            ("192.0.2.1", "eth0"),
            self.manual.connect_and_verify(client, device),
        )
        client.reset_host_key.assert_called_once_with("192.0.2.1")

    def test_refresh_host_key_rejects_gui_noninteractive_and_nonexact_targets(self):
        production = {"hostname": "EXAMPLE-TAN-Leaf01", "type": "eth"}
        air = {"hostname": "AIR-EXAMPLE-Leaf01", "type": "air"}
        cases = (
            (
                [
                    "EXAMPLE-TAN-Leaf01", "--refresh-host-key", "--non-interactive",
                    "--yes",
                ],
                [production],
                "交互 CLI",
            ),
            (
                ["EXAMPLE-TAN-Leaf01", "--refresh-host-key", "--origin", "web"],
                [production],
                "GUI",
            ),
            (
                ["EXAMPLE-TAN-*", "--refresh-host-key"],
                [production],
                "完整 hostname",
            ),
            (
                ["AIR-EXAMPLE-Leaf01", "--refresh-host-key"],
                [air],
                "仅用于 Production",
            ),
        )
        for argv, devices, message in cases:
            with self.subTest(argv=argv), self.assertRaisesRegex(
                self.manual.ManualZtpError, message,
            ):
                args = self.manual.parser().parse_args(argv)
                self.manual.validate_host_key_refresh_policy(args, devices)

    def test_refresh_host_key_help_states_production_identity_risk(self):
        help_text = " ".join(self.manual.parser().format_help().split())
        self.assertIn("--refresh-host-key", help_text)
        self.assertIn("高风险显式授权", help_text)
        self.assertIn("Production", help_text)
        self.assertIn("hostname", help_text)
        self.assertIn("身份 MAC", help_text)

    def test_password_ssh_never_auto_refreshes_air_host_key(self):
        client = mock.Mock()
        client.args.connect_timeout = 5
        client.args.refresh_host_key = False
        client.args.ssh_password = True
        client.run.return_value = mock.Mock(
            returncode=255, stdout="",
            stderr="Host key verification failed",
        )
        device = {
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air", "user": "cumulus",
            "mac_plain": "020000000001",
            "candidates": [("192.0.2.1", "eth0")],
        }
        with self.assertRaisesRegex(
            self.manual.ManualZtpError, "password SSH never refreshes",
        ):
            self.manual.connect_and_verify(client, device)
        client.reset_host_key.assert_not_called()
        self.assertEqual(1, client.run.call_count)

    def test_host_key_failure_does_not_claim_restricted_helper_is_missing(self):
        host_key_error = (
            "action=http-manual-ztp-oobofoob "
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"
        )
        self.assertFalse(self.worker.needs_helper_hint(host_key_error))
        self.assertTrue(self.worker.needs_helper_hint("sudo: a password is required"))

    def test_gui_worker_rejects_wildcard_request_even_if_file_is_modified(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "request.json"
            request.write_text(
                '{"action":"trigger","hostname":"AIR-EXAMPLE-SITE01-*"}\n',
                encoding="utf-8",
            )
            original = self.worker.REQUEST_FILE
            try:
                self.worker.REQUEST_FILE = request
                self.assertEqual([], self.worker.pop_requests())
            finally:
                self.worker.REQUEST_FILE = original

    def test_gui_queue_keeps_different_devices_and_deduplicates_same_device(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "request.json"
            request.write_text('{"requests":[]}\n', encoding="utf-8")
            worker_request = self.worker.REQUEST_FILE
            cgi_request = self.cgi.REQUEST_FILE
            try:
                self.worker.REQUEST_FILE = request
                self.cgi.REQUEST_FILE = request
                self.assertTrue(self.cgi.enqueue_request("AIR-EXAMPLE-Leaf01"))
                self.assertTrue(self.cgi.enqueue_request("AIR-EXAMPLE-Leaf02"))
                self.assertFalse(self.cgi.enqueue_request("air-example-leaf01"))
                queued = self.worker.pop_requests()
            finally:
                self.worker.REQUEST_FILE = worker_request
                self.cgi.REQUEST_FILE = cgi_request
        self.assertEqual(
            {"AIR-EXAMPLE-Leaf01", "AIR-EXAMPLE-Leaf02"},
            {item["hostname"] for item in queued},
        )

    def test_gui_reset_queue_preserves_operation_and_device_isolation(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "request.json"
            request.write_text('{"requests":[]}\n', encoding="utf-8")
            worker_request, cgi_request = self.worker.REQUEST_FILE, self.cgi.REQUEST_FILE
            try:
                self.worker.REQUEST_FILE = request
                self.cgi.REQUEST_FILE = request
                self.assertTrue(self.cgi.enqueue_request("AIR-EXAMPLE-Leaf01", "reset"))
                self.assertTrue(self.cgi.enqueue_request("AIR-EXAMPLE-Leaf02", "trigger"))
                queued = self.worker.pop_requests()
            finally:
                self.worker.REQUEST_FILE = worker_request
                self.cgi.REQUEST_FILE = cgi_request
        self.assertEqual(
            {"AIR-EXAMPLE-Leaf01": "reset", "AIR-EXAMPLE-Leaf02": "trigger"},
            {item["hostname"]: item["action"] for item in queued},
        )

    def test_worker_retains_confirm_while_preview_future_is_still_active(self):
        """The exact confirm must survive preview_ready/future.done ordering."""
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "request.json"
            request.write_text('{"requests":[]}\n', encoding="utf-8")
            worker_request = self.worker.REQUEST_FILE
            cgi_request = self.cgi.REQUEST_FILE
            try:
                self.worker.REQUEST_FILE = request
                self.cgi.REQUEST_FILE = request
                self.assertTrue(self.cgi.enqueue_request(
                    "AIR-EXAMPLE-Leaf01", "trigger", "web:preview-1",
                    "web:preview-1:AIR-EXAMPLE-Leaf01", "confirm",
                ))
                self.assertTrue(self.cgi.enqueue_request(
                    "AIR-EXAMPLE-Leaf02", "trigger", "web:preview-2",
                    "web:preview-2:AIR-EXAMPLE-Leaf02", "preview",
                ))

                runnable = self.worker.pop_requests({"air-example-leaf01"})
                self.assertEqual(
                    ["AIR-EXAMPLE-Leaf02"],
                    [item["hostname"] for item in runnable],
                )
                retained = self.cgi.read_queue()
                self.assertEqual(1, len(retained))
                self.assertEqual("AIR-EXAMPLE-Leaf01", retained[0]["hostname"])
                self.assertEqual("confirm", retained[0]["phase"])
                self.assertEqual("web:preview-1", retained[0]["operation_id"])

                # A CGI request arriving after that poll is preserved alongside
                # the deferred confirm; neither device blocks the other.
                self.assertTrue(self.cgi.enqueue_request(
                    "AIR-EXAMPLE-Leaf03", "trigger", "web:preview-3",
                    "web:preview-3:AIR-EXAMPLE-Leaf03", "preview",
                ))
                next_poll = self.worker.pop_requests()
            finally:
                self.worker.REQUEST_FILE = worker_request
                self.cgi.REQUEST_FILE = cgi_request
        self.assertEqual(
            ["AIR-EXAMPLE-Leaf01", "AIR-EXAMPLE-Leaf03"],
            [item["hostname"] for item in next_poll],
        )
        self.assertEqual("web:preview-1:AIR-EXAMPLE-Leaf01", next_poll[0]["trigger_id"])

    def test_worker_never_truncates_an_oversize_request_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "request.json"
            payload = b"x" * (self.worker.QUEUE_MAX_BYTES + 1)
            request.write_bytes(payload)
            original = self.worker.REQUEST_FILE
            try:
                self.worker.REQUEST_FILE = request
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual([], self.worker.pop_requests())
            finally:
                self.worker.REQUEST_FILE = original
            self.assertEqual(payload, request.read_bytes())

    def test_worker_releases_at_most_one_same_device_request_per_poll(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "request.json"
            request.write_text(json.dumps({"requests": [
                {
                    "action": "trigger", "hostname": "AIR-EXAMPLE-Leaf01",
                    "phase": "preview", "operation_id": "web:first",
                    "trigger_id": "web:first:AIR-EXAMPLE-Leaf01",
                },
                {
                    "action": "trigger", "hostname": "air-example-leaf01",
                    "phase": "confirm", "operation_id": "web:second",
                    "trigger_id": "web:second:AIR-EXAMPLE-Leaf01",
                },
            ]}) + "\n", encoding="utf-8")
            original = self.worker.REQUEST_FILE
            try:
                self.worker.REQUEST_FILE = request
                first_poll = self.worker.pop_requests()
                retained = json.loads(request.read_text(encoding="utf-8"))[
                    "requests"
                ]
                blocked_poll = self.worker.pop_requests({"AIR-EXAMPLE-LEAF01"})
                final_poll = self.worker.pop_requests()
            finally:
                self.worker.REQUEST_FILE = original
        self.assertEqual(["web:first"], [
            item["operation_id"] for item in first_poll
        ])
        self.assertEqual(["web:second"], [
            item["operation_id"] for item in retained
        ])
        self.assertEqual([], blocked_poll)
        self.assertEqual(["web:second"], [
            item["operation_id"] for item in final_poll
        ])

    def test_gui_status_updates_are_independent_per_device(self):
        with tempfile.TemporaryDirectory() as directory:
            status_file = Path(directory) / "status.json"
            original = self.worker.STATUS_FILE
            try:
                self.worker.STATUS_FILE = status_file
                self.worker.initialize_status("air")
                self.worker.write_device_status("AIR-EXAMPLE-Leaf01", "running", scope="air")
                self.worker.write_device_status("AIR-EXAMPLE-Leaf02", "success", scope="air")
                devices = self.worker.read_status("air")["devices"]
            finally:
                self.worker.STATUS_FILE = original
        self.assertEqual("running", devices["AIR-EXAMPLE-Leaf01"]["state"])
        self.assertEqual("success", devices["AIR-EXAMPLE-Leaf02"]["state"])

    def test_worker_discovers_cli_operation_from_active_project(self):
        with tempfile.TemporaryDirectory() as directory:
            # R-016 §5.1, §6 (v3.1.1 WP-9): the active project is the one DAY0-Prepare/activate-project selects.
            root = Path(directory)
            project = root / "DAY0-Prepare/project"
            devices_csv = project / "02-devices_config.csv"
            trigger_dir = project / "99-output-ztp/manual-trigger/20260824_150000"
            trigger_dir.mkdir(parents=True)
            devices_csv.write_text("hostname,type\nAIR-EXAMPLE-Leaf01,air\n", encoding="utf-8")
            (trigger_dir / "summary.json").write_text(json.dumps({
                "project": "project", "trigger_source": "manual_cli",
                "state": "triggered", "requested_at": "2026-08-24T15:00:00+00:00",
                "generated_at": "2026-08-24T15:00:10+00:00",
                "targets": [{"hostname": "AIR-EXAMPLE-Leaf01", "type": "air"}],
                "results": [{
                    "hostname": "AIR-EXAMPLE-Leaf01", "state": "triggered",
                    "trigger_id": "cli-123", "started_at": "2026-08-24T15:00:01+00:00",
                    "finished_at": "2026-08-24T15:00:09+00:00",
                }],
            }), encoding="utf-8")
            (root / "DAY0-Prepare/activate-project").symlink_to(project.name)
            with mock.patch.object(self.worker, "HTTP_ROOT", root):
                operations = self.worker.latest_cli_operations()
        operation = operations["air-example-leaf01"]
        self.assertEqual("triggered", operation["state"])
        self.assertEqual("cli-123", operation["operation_id"])
        self.assertEqual("manual_cli", operation["trigger_source"])

    def test_gui_waits_for_a_new_completed_ztp_round(self):
        old_complete = {
            "ztp_round": 4, "progress": 100,
            "complete_status": "success",
        }
        new_running = {
            "ztp_round": 5, "progress": 80,
            "complete_status": "pending",
        }
        new_complete = {
            "ztp_round": 5, "progress": 100,
            "complete_status": "success",
        }
        self.assertFalse(self.worker.new_round_complete(old_complete, 4))
        self.assertFalse(self.worker.new_round_complete(new_running, 4))
        self.assertTrue(self.worker.new_round_complete(new_complete, 4))

    def test_gui_accepts_exact_current_round_air_baseline_warning_as_complete(self):
        completed_warning = {
            "hostname": "AIR-EXAMPLE-FGT-FW", "ztp_round": 1, "progress": 100,
            "overall": "warning", "complete_status": "warning",
            "complete_success_index": 1, "failure_reason": "",
            "report_generated_at": "2026-09-01T05:59:04+00:00",
            "trigger_source": "manual_reset_web",
            "trigger_id": "reset-air-example-fgt-fw",
        }
        self.assertTrue(self.worker.new_round_complete(
            completed_warning, 0, "2026-09-01T05:52:42+00:00",
            "operation-air-example-fgt-fw", "manual_reset_web",
            "reset-air-example-fgt-fw",
        ))
        for field, value in (
            ("complete_success_index", 0),
            ("overall", "failed"),
            ("failure_reason", "dedicated config failed"),
        ):
            with self.subTest(field=field):
                rejected = {**completed_warning, field: value}
                self.assertFalse(self.worker.new_round_complete(
                    rejected, 0, "2026-09-01T05:52:42+00:00",
                    "operation-air-example-fgt-fw", "manual_reset_web",
                    "reset-air-example-fgt-fw",
                ))

    def test_completion_wait_closes_air_baseline_warning_without_timeout(self):
        completed_warning = {
            "hostname": "AIR-EXAMPLE-FGT-FW", "ztp_round": 1, "progress": 100,
            "overall": "warning", "complete_status": "warning",
            "complete_success_index": 1, "failure_reason": "",
            "report_generated_at": "2026-09-01T05:59:04+00:00",
            "trigger_source": "manual_reset_web",
            "trigger_id": "reset-air-example-fgt-fw",
        }
        with mock.patch.object(
            self.worker, "latest_device_state", return_value=completed_warning,
        ), mock.patch.object(
            self.worker, "write_device_status",
        ) as write_status, mock.patch.object(
            self.worker.time, "sleep",
        ) as sleep:
            result = self.worker.wait_for_completion(
                "AIR-EXAMPLE-FGT-FW", "air", 0,
                "2026-09-01T05:52:42+00:00",
                "2026-09-01T05:52:44+00:00", 60, 1,
                "operation-air-example-fgt-fw", "manual_reset_web", "reset",
                "reset-air-example-fgt-fw", "reset",
            )
        self.assertTrue(result)
        sleep.assert_not_called()
        self.assertEqual("success", write_status.call_args.args[1])
        self.assertEqual("warning", write_status.call_args.kwargs["overall"])
        self.assertEqual(1, write_status.call_args.kwargs["completed_round"])

    def test_gui_completion_requires_the_same_manual_operation(self):
        completed = {
            "ztp_round": 5, "progress": 100,
            "complete_status": "success",
            "report_generated_at": "2026-08-24T10:02:00+08:00",
            "trigger_source": "automatic", "trigger_id": "",
        }
        self.assertFalse(self.worker.new_round_complete(
            completed, 4, "2026-08-24T10:00:00+08:00",
            "cli-123", "manual_cli",
        ))
        completed.update({
            "trigger_source": "manual_cli", "trigger_id": "cli-123",
        })
        self.assertTrue(self.worker.new_round_complete(
            completed, 4, "2026-08-24T10:00:00+08:00",
            "cli-123", "manual_cli",
        ))

    def test_reset_transient_ssh_failure_is_not_a_terminal_operation_failure(self):
        transient = {
            "trigger_id": "reset-123", "trigger_source": "manual_reset_web",
            "report_generated_at": "2026-08-31T13:07:10+08:00",
            "overall": "failed", "complete_status": "pending",
            "failure_reason": "AUTHENTICATION_FAILED",
        }
        self.assertEqual("", self.worker.matching_terminal_failure(
            transient, "2026-08-31T13:07:00+08:00",
            "reset-123", "manual_reset_web",
        ))

        completed_failure = {
            **transient,
            "report_generated_at": "2026-08-31T13:08:30+08:00",
            "ztp_round": 1, "complete_success_index": 1,
            "complete_status": "warning",
            "failure_reason": "专用 YAML apply 失败，已完成默认配置回退",
        }
        self.assertIn("专用 YAML apply 失败", self.worker.matching_terminal_failure(
            completed_failure, "2026-08-31T13:07:00+08:00",
            "reset-123", "manual_reset_web",
        ))

        explicit_complete_failure = {
            **transient, "overall": "running", "complete_status": "failed",
            "failure_reason": "bootstrap terminal failure",
        }
        self.assertEqual(
            "bootstrap terminal failure",
            self.worker.matching_terminal_failure(
                explicit_complete_failure, "2026-08-31T13:07:00+08:00",
                "reset-123", "manual_reset_web",
            ),
        )

        stale_complete = {
            **completed_failure,
            "ztp_round": 5, "complete_success_index": 4,
            "failure_reason": "AUTHENTICATION_FAILED",
        }
        self.assertEqual("", self.worker.matching_terminal_failure(
            stale_complete, "2026-08-31T13:07:00+08:00",
            "reset-123", "manual_reset_web",
        ))

    def test_completion_wait_survives_transient_ssh_failure_then_succeeds(self):
        transient = {
            "hostname": "AIR-EXAMPLE-Border01", "ztp_round": 1, "progress": 33,
            "overall": "failed", "complete_status": "pending",
            "complete_success_index": 0,
            "report_generated_at": "2026-08-31T13:07:10+08:00",
            "trigger_source": "manual_reset_web", "trigger_id": "reset-123",
            "failure_reason": "AUTHENTICATION_FAILED",
        }
        completed = {
            **transient, "progress": 100, "overall": "success",
            "complete_status": "success", "complete_success_index": 1,
            "report_generated_at": "2026-08-31T13:08:30+08:00",
            "failure_reason": "",
        }
        with mock.patch.object(
            self.worker, "latest_device_state", side_effect=[transient, completed],
        ), mock.patch.object(
            self.worker, "write_device_status",
        ) as write_status, mock.patch.object(self.worker.time, "sleep"):
            result = self.worker.wait_for_completion(
                "AIR-EXAMPLE-Border01", "air", 0,
                "2026-08-31T13:07:00+08:00",
                "2026-08-31T13:07:05+08:00", 60, 1,
                "operation-123", "manual_reset_web", "reset", "reset-123",
                "reset",
            )
        self.assertTrue(result)
        written_states = [call.args[1] for call in write_status.call_args_list]
        self.assertEqual(["ztp_running", "success"], written_states)
        self.assertNotIn("failed", written_states)

    def test_failed_operation_reconciliation_requires_exact_completed_report(self):
        failed = {
            "state": "failed", "hostname": "AIR-EXAMPLE-Border01", "scope": "air",
            "started_at": "2026-08-31T13:07:00+08:00",
            "command_finished_at": "2026-08-31T13:07:05+08:00",
            "baseline_round": 0, "expected_round": 1,
            "operation_id": "operation-123", "trigger_id": "reset-123",
            "trigger_source": "manual_reset_web", "operation": "reset",
            "effective_operation": "reset", "requested_operation": "reset",
        }
        completed = {
            "hostname": "AIR-EXAMPLE-Border01", "ztp_round": 1, "progress": 100,
            "overall": "success", "complete_status": "success",
            "complete_success_index": 1,
            "report_generated_at": "2026-08-31T13:08:30+08:00",
            "trigger_source": "manual_reset_web", "trigger_id": "reset-123",
            "failure_reason": "",
        }
        with mock.patch.object(
            self.worker, "read_status",
            return_value={"scope": "air", "devices": {"AIR-EXAMPLE-Border01": failed}},
        ), mock.patch.object(
            self.worker, "latest_device_state", return_value=completed,
        ), mock.patch.object(
            self.worker, "write_device_status",
        ) as write_status:
            corrected = self.worker.reconcile_failed_operations("air", set())
        self.assertEqual(1, corrected)
        self.assertEqual("AIR-EXAMPLE-Border01", write_status.call_args.args[0])
        self.assertEqual("success", write_status.call_args.args[1])
        self.assertEqual(1, write_status.call_args.kwargs["completed_round"])
        self.assertEqual("reset-123", write_status.call_args.kwargs["trigger_id"])

    def test_failed_air_baseline_operation_reconciles_from_warning_completion(self):
        failed = {
            "state": "failed", "hostname": "AIR-EXAMPLE-FGT-FW", "scope": "air",
            "started_at": "2026-09-01T05:52:42+00:00",
            "command_finished_at": "2026-09-01T05:52:44+00:00",
            "baseline_round": 0, "expected_round": 1,
            "operation_id": "operation-air-example-fgt-fw",
            "trigger_id": "reset-air-example-fgt-fw",
            "trigger_source": "manual_reset_web", "operation": "reset",
            "effective_operation": "reset", "requested_operation": "reset",
        }
        completed_warning = {
            "hostname": "AIR-EXAMPLE-FGT-FW", "ztp_round": 1, "progress": 100,
            "overall": "warning", "complete_status": "warning",
            "complete_success_index": 1, "failure_reason": "",
            "report_generated_at": "2026-09-01T05:59:04+00:00",
            "trigger_source": "manual_reset_web",
            "trigger_id": "reset-air-example-fgt-fw",
        }
        with mock.patch.object(
            self.worker, "read_status",
            return_value={"scope": "air", "devices": {"AIR-EXAMPLE-FGT-FW": failed}},
        ), mock.patch.object(
            self.worker, "latest_device_state", return_value=completed_warning,
        ), mock.patch.object(
            self.worker, "write_device_status",
        ) as write_status:
            corrected = self.worker.reconcile_failed_operations("air", set())
        self.assertEqual(1, corrected)
        self.assertEqual("success", write_status.call_args.args[1])
        self.assertEqual("warning", write_status.call_args.kwargs["overall"])
        self.assertEqual(1, write_status.call_args.kwargs["completed_round"])

    def test_failed_operation_reconciliation_rejects_mismatch_or_active_host(self):
        failed = {
            "state": "failed", "hostname": "AIR-EXAMPLE-Border01",
            "started_at": "2026-08-31T13:07:00+08:00",
            "baseline_round": 0, "operation_id": "operation-123",
            "trigger_id": "reset-123", "trigger_source": "manual_reset_web",
            "operation": "reset",
        }
        completed = {
            "hostname": "AIR-EXAMPLE-Border01", "ztp_round": 1, "progress": 100,
            "overall": "success", "complete_status": "success",
            "complete_success_index": 1,
            "report_generated_at": "2026-08-31T13:08:30+08:00",
            "trigger_source": "manual_reset_web", "trigger_id": "other-reset",
        }
        status = {"scope": "air", "devices": {"AIR-EXAMPLE-Border01": failed}}
        with mock.patch.object(
            self.worker, "read_status", return_value=status,
        ), mock.patch.object(
            self.worker, "latest_device_state", return_value=completed,
        ) as latest_state, mock.patch.object(
            self.worker, "write_device_status",
        ) as write_status:
            self.assertEqual(
                0, self.worker.reconcile_failed_operations("air", set())
            )
            latest_state.return_value = {
                **completed, "trigger_id": "reset-123",
                "trigger_source": "manual_cli",
            }
            self.assertEqual(
                0, self.worker.reconcile_failed_operations("air", set())
            )
            latest_state.return_value = {
                **completed, "hostname": "AIR-EXAMPLE-Border02",
                "trigger_id": "reset-123",
            }
            self.assertEqual(
                0, self.worker.reconcile_failed_operations("air", set())
            )
            latest_state.return_value = {
                **completed, "trigger_id": "reset-123",
            }
            self.assertEqual(
                0,
                self.worker.reconcile_failed_operations(
                    "air", {"air-example-border01"},
                ),
            )
        write_status.assert_not_called()

    def test_gui_does_not_accept_an_old_report_when_baseline_is_missing(self):
        old_report = {
            "ztp_round": 4, "progress": 100,
            "complete_status": "success",
            "report_generated_at": "2026-08-24T09:00:00+08:00",
        }
        self.assertFalse(self.worker.new_round_complete(
            old_report, 0, "2026-08-24T10:00:00+08:00",
        ))

    def test_gui_reads_newest_exact_device_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, generated, ztp_round, percent, complete in (
                ("first", "2026-08-24T10:00:00+08:00", 2, 100, "success"),
                ("second", "2026-08-24T10:01:00+08:00", 3, 60, "pending"),
            ):
                run = root / name
                run.mkdir()
                (run / "report.json").write_text(json.dumps({
                    "generated_at": generated,
                    "devices": [{
                        "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": ztp_round,
                        "progress": {"percent": percent}, "overall": "pending",
                        "stages": {"complete": {"status": complete}},
                    }],
                }), encoding="utf-8")
            original = self.worker.ZTP_STATUS_DIR
            try:
                self.worker.ZTP_STATUS_DIR = root
                state = self.worker.latest_device_state("AIR-EXAMPLE-Leaf01")
            finally:
                self.worker.ZTP_STATUS_DIR = original
        self.assertEqual(3, state["ztp_round"])
        self.assertEqual(60, state["progress"])

    def test_gui_device_state_exposes_complete_success_index(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / "current"
            run.mkdir()
            (run / "report.json").write_text(json.dumps({
                "generated_at": "2026-08-31T13:08:30+08:00",
                "devices": [{
                    "hostname": "AIR-EXAMPLE-Border01", "ztp_round": 1,
                    "progress": {"percent": 100}, "overall": "success",
                    "stages": {"complete": {
                        "status": "success", "success_index": 1,
                    }},
                }],
            }), encoding="utf-8")
            original = self.worker.ZTP_STATUS_DIR
            try:
                self.worker.ZTP_STATUS_DIR = root
                state = self.worker.latest_device_state("AIR-EXAMPLE-Border01")
            finally:
                self.worker.ZTP_STATUS_DIR = original
        self.assertEqual(1, state["complete_success_index"])

    def test_gui_completion_wait_closes_only_on_new_successful_round(self):
        completed = {
            "hostname": "AIR-EXAMPLE-Leaf01", "ztp_round": 3,
            "progress": 100, "overall": "success",
            "complete_status": "success",
            "trigger_source": "manual_web", "trigger_id": "",
            "report_generated_at": "2026-08-24T10:02:00+08:00",
        }
        with mock.patch.object(
            self.worker, "latest_device_state", return_value=completed,
        ), mock.patch.object(self.worker, "write_device_status") as write_status:
            self.assertTrue(self.worker.wait_for_completion(
                "AIR-EXAMPLE-Leaf01", "air", 2,
                "2026-08-24T10:00:00+08:00",
                "2026-08-24T10:00:30+08:00", 60, 1,
            ))
        self.assertEqual("AIR-EXAMPLE-Leaf01", write_status.call_args.args[0])
        self.assertEqual("success", write_status.call_args.args[1])
        self.assertEqual(3, write_status.call_args.kwargs["completed_round"])

    def test_cli_finished_marker_matches_report_by_trigger_id(self):
        operation = {
            "operation_id": "cli-123",
            "started_at": "2026-08-24T10:00:00+08:00",
            "updated_at": "2026-08-24T10:00:10+08:00",
        }
        self.assertTrue(self.worker.operation_marker_matches(
            {"trigger_id": "cli-123", "manual_cycle_marker": operation["updated_at"]},
            operation,
        ))
        self.assertFalse(self.worker.operation_marker_matches(
            {"trigger_id": "another", "manual_cycle_marker": operation["updated_at"]},
            operation,
        ))
        operation["operation_id"] = ""
        self.assertTrue(self.worker.operation_marker_matches(
            {"manual_cycle_marker": operation["updated_at"]}, operation,
        ))

    def test_cumulus_gui_uses_restricted_no_argument_helper(self):
        source = (ROOT / "ztp/manual-ztp.py").read_text(encoding="utf-8")
        template = (ROOT / "ztp/templates/ztp-bootstrap.sh").read_text(encoding="utf-8")
        self.assertEqual(
            "/usr/local/sbin/http-manual-ztp-oob",
            self.manual.restricted_helper(
                "http://192.0.2.1/ztp/ztp-bootstrap_oob.sh"
            ),
        )
        self.assertEqual(
            "/usr/local/sbin/http-manual-ztp-oobofoob",
            self.manual.restricted_helper(
                "http://192.0.2.2/ztp/ztp-bootstrap_oobofoob.sh"
            ),
        )
        self.assertIn("http-manual-ztp-oobofoob", source)
        self.assertIn('if [ "\\$#" -ne 0 ]', template)
        self.assertIn('"oob|${MANUAL_ZTP_OOB_URL}"', template)
        self.assertIn('"oobofoob|${MANUAL_ZTP_OOBOFOOB_URL}"', template)
        self.assertIn("cumulus ALL=(root) NOPASSWD: %s", template)
        self.assertNotIn('reset_helper="/usr/local/sbin/http-manual-reset-${role}"', template)
        self.assertNotIn("scheduled Cumulus reinstall", template)
        self.assertIn("legacy reset helpers removed", template)

    def test_interactive_cumulus_trigger_supports_sudo_password(self):
        args = argparse.Namespace(
            sudo_password=True, non_interactive=False,
            ssh_password=False, connect_timeout=10, identity=None,
        )
        with tempfile.TemporaryDirectory() as directory, mock.patch(
            "getpass.getpass", return_value="secret"
        ):
            client = self.manual.SshClient(args, Path(directory) / "known_hosts")
            command, stdin = client.sudo_command(
                {"hostname": "EXAMPLE-Leaf01", "user": "cumulus"},
                ["ztp", "-r", "http://192.0.2.1/ztp/bootstrap.sh"],
            )
        self.assertTrue(command.startswith("sudo -S -p '' -- ztp -r "))
        self.assertEqual("secret\n", stdin)

    def test_manual_result_records_unified_source_and_trigger_id(self):
        client = mock.Mock()
        client.args.command_timeout = 10
        client.args.non_interactive = True
        client.sudo_command.return_value = ("sudo -n helper", "")
        client.run.side_effect = [
            mock.Mock(returncode=0, stdout="config\n", stderr=""),
            mock.Mock(
                returncode=0,
                stdout=(
                    "[2026-08-31T07:23:52Z] ======================== ZTP START ========================\n"
                    "[2026-08-31T07:23:55Z] [ZTP] Cumulus provision complete\n"
                    "[2026-08-31T07:23:55Z] ======================== ZTP FINISH ========================\n"
                ),
                stderr="",
            ),
        ]
        device = {
            "hostname": "AIR-EXAMPLE-Leaf01", "type": "air",
            "ip": "192.0.2.1", "eth0_ip": "192.0.2.1",
            "mac_plain": "020000000001",
        }
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            self.manual, "connect_and_verify", return_value=("192.0.2.1", "eth0"),
        ):
            result = self.manual.trigger_one(
                client, device, "http://192.0.2.2/ztp/ztp-bootstrap_oob.sh",
                Path(directory) / "manual-trigger/run1",
                "manual_web", "web-123",
            )
        self.assertEqual("triggered", result["state"])
        self.assertEqual("manual_web", result["trigger_source"])
        self.assertEqual("web-123", result["trigger_id"])
        self.assertTrue(result["command_started_at"])
        self.assertLessEqual(result["command_started_at"], result["finished_at"])
        self.assertRegex(result["command_ztp_log_sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(result["command_ztp_complete"])

    def test_monitor_button_requires_user_confirmation(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        self.assertIn("手工 ZTP", source)
        self.assertIn("window.confirm", source)
        self.assertIn("ManualZTPControl", source)
        self.assertIn("'ztp_running'", source)
        self.assertIn("ZTP执行中…", source)
        self.assertIn("ZTP 已完成", source)
        cgi = (ROOT / "monitor/manual-ztp-control.cgi").read_text(encoding="utf-8")
        self.assertIn('"queued", "running", "ztp_running", "time_sync_queued", "time_sync_running"', cgi)
        self.assertIn("manualZtpDeviceState", source)
        self.assertIn("resetManualZtpRow", source)
        self.assertIn("manualZtpIntents", source)
        self.assertIn("setManualZtpIntent", source)
        self.assertIn("renderManualZtpFailureRow", source)
        self.assertIn("重试${{idleLabel}}", source)
        self.assertIn("action=preview&operation=${{action}}", source)
        self.assertIn("action=confirm&hostname=${{encodeURIComponent(hostname)}}", source)
        self.assertIn("changed_paths", source)
        # This JavaScript lives inside a Python triple-quoted template.  The
        # source therefore needs two backslashes so the generated HTML keeps
        # one literal ``\\n`` escape instead of emitting a syntax-breaking
        # newline inside a single-quoted JavaScript string.
        self.assertIn("join('\\\\n')", source)
        self.assertIn("requestManualRenew", source)
        self.assertIn("等待${{expected}}", source)
        self.assertIn("CLI执行中…", source)
        self.assertIn("resetReportMatchesIntent", source)
        self.assertIn("manualTriggerSourceLabel", source)
        self.assertIn('class="ztp-overall-meta"', source)
        self.assertIn('class="ztp-meta-row"', source)
        self.assertEqual(3, source.count('class="ztp-overall-meta"'))
        self.assertEqual(3, source.count('class="ztp-meta-row"'))
        self.assertEqual(
            3, source.count('class="ztp-meta-row ztp-overall-result"'),
        )
        self.assertIn(".ztp-meta-row {{ display:flex;", source)
        self.assertIn(".ztp-event-time {{ display:block;", source)
        self.assertIn("root.querySelectorAll('.ztp-event-time')", source)
        self.assertIn("return isReset ? 'CLI 重置' : 'CLI 手工';", source)
        self.assertIn("padding:8px 7px; text-align:center", source)
        self.assertIn("text-align:center; vertical-align:middle", source)
        self.assertIn("margin:1px auto", source)
        self.assertIn(
            "if (!force && isReset && resetReportMatchesIntent(row, deviceState)) return;",
            source,
        )
        self.assertIn(
            "if (!force && !isReset && renderedRound > baselineRound) return;",
            source,
        )
        self.assertIn("workerReset ? 0 : renderedRound", source)
        self.assertIn("workerReset ? 1 : renderedRound + 1", source)
        self.assertIn("nv action reset system factory-default force", source)
        self.assertIn("手工重置：等待系统重启并重新进入 ZTP", source)
        self.assertNotIn("手工重置：等待系统安装并重新进入 ZTP", source)
        self.assertIn("convertDisplayedTimes", source)
        self.assertNotIn("let manualZtpState =", source)
        self.assertIn("requestTimeSync", source)
        self.assertIn("action=time-sync", source)
        self.assertIn("TIME_SYNC_BUSY_STATES", source)
        self.assertIn("const timeSyncOperation = timeSyncBusy", source)
        self.assertIn("if (timeSyncOperation && intent)", source)
        self.assertIn(
            "if ((previewBusy || operationBusy || previewReady) && !intent)",
            source,
        )
        self.assertNotIn("if ((workerBusy || previewReady) && !intent)", source)
        self.assertIn("http-sync-management-time", (
            ROOT / "ztp/templates/ztp-bootstrap.sh"
        ).read_text(encoding="utf-8"))

    def test_rendered_ztp_device_has_exact_hostname_action_button(self):
        monitor = load_module(
            "manual_ztp_monitor_render_contract",
            ROOT / "monitor/generate-monitor-html.py",
        )
        html = monitor.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-08-24T12:00:00+00:00",
            "devices": [{
                "hostname": "AIR-EXAMPLE-SITE01-TAN-Leaf01", "type": "air",
                "template": "tan-leaf", "ip": "192.0.2.10",
                "mac": "02:00:00:00:00:01", "ztp_round": 1,
                "stages": {"dhcp": {
                    "status": "success", "success_index": 1,
                    "timestamp": "2026-08-24T12:00:01+00:00",
                }},
                "time_sync": {
                    "status": "success", "offset_seconds": 0.2,
                    "checked_at": "2026-08-24T12:00:02+00:00",
                },
                "issues": [], "overall": "pending",
                "progress": {"percent": 0},
            }],
        })
        self.assertIn('data-hostname="AIR-EXAMPLE-SITE01-TAN-Leaf01"', html)
        self.assertIn('data-device-type="air"', html)
        self.assertIn('data-ztp-round="1"', html)
        self.assertIn('data-ztp-stage="dhcp"', html)
        self.assertIn('data-ztp-stage="bootstrap"', html)
        self.assertIn('data-ztp-stage="overall"', html)
        self.assertIn('>手工 ZTP</button>', html)
        self.assertIn('>手工重置</button>', html)
        self.assertIn('data-time-sync="status"', html)
        self.assertIn('>时间同步</button>', html)
        self.assertIn(
            '<span class="ztp-event-time">'
            + monitor.format_ztp_write_time("2026-08-24T12:00:01+00:00")
            + "</span>",
            html,
        )
        self.assertIn(
            '<span class="ztp-event-time">'
            + monitor.format_ztp_write_time("2026-08-24T12:00:02+00:00")
            + "</span>",
            html,
        )

    def test_time_sync_worker_uses_fixed_manual_operation(self):
        command = self.worker.command_for(
            "AIR-EXAMPLE-Leaf01", "air", "time-sync", "op-1", "trigger-1",
        )
        self.assertEqual(str(ROOT / "ztp/manual-ztp.py"), command[1])
        self.assertIn("--operation", command)
        self.assertIn("time-sync", command)
        self.assertEqual([
            "--operation", "time-sync",
            "--operation-id", "op-1",
            "--trigger-id", "trigger-1",
        ], command[-6:])
        self.assertNotIn("date", {Path(argument).name for argument in command})

    def test_time_sync_helper_discovers_and_validates_runtime_vrfs(self):
        source = (ROOT / "ztp/templates/ztp-bootstrap.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("ip vrf show 2>/dev/null | awk", source)
        self.assertIn("length(\\$1) <= 15", source)
        self.assertIn("\\$1 ~ /^[A-Za-z0-9_.-]+\\$/", source)
        self.assertIn(
            'ip vrf exec "\\${route}" curl -fsS --connect-timeout 2',
            source,
        )
        self.assertIn("routes=\\$(list_routes)", source)
        self.assertIn("hwclock --systohc --utc", source)
        self.assertIn("url=%s rtc=%s", source)
        self.assertNotIn("for route in direct mgmt", source)
        main_start = source.index(
            'log "======================== ZTP START ========================"'
        )
        sync_call = source.index(
            "if ! sync_management_clock_for_ztp; then", main_start,
        )
        prefetch_call = source.index("\nprefetch_ssh_pubkeys\n", main_start)
        self.assertLess(sync_call, prefetch_call)
        self.assertIn(
            "Refusing to continue with an unverified ZTP-stage clock",
            source,
        )
        self.assertIn("[ZTP] TIME_SYNC_V1 before=", source)

    def test_reset_round_one_rejects_unindexed_old_success_and_then_shows_new_progress(self):
        monitor = load_module(
            "manual_reset_monitor_render_contract",
            ROOT / "monitor/generate-monitor-html.py",
        )
        stages = {
            name: {
                "status": "success", "success_index": 0,
                "timestamp": "2026-08-30T14:00:00+08:00",
            }
            for name in (
                "dhcp", "bootstrap", "config_http", "ssh", "network",
                "version", "config_apply", "ssh_keys", "complete",
            )
        }
        reset_device = {
            "hostname": "AIR-EXAMPLE-TAN-CP-Leaf01", "type": "air",
            "template": "tan-leaf", "ip": "192.0.2.10",
            "mac": "02:00:00:00:00:01", "ztp_round": 1,
            "trigger_source": "manual_reset_web",
            "trigger_id": "reset-2", "manual_operation": "reset",
            "manual_cycle_marker": "2026-08-30T15:00:00+08:00",
            "cycle_started_at": "2026-08-30T15:00:00+08:00",
            "reset_reboot_observed": False,
            "stages": stages, "issues": [], "overall": "running",
            "progress": {"percent": 0},
        }
        self.assertFalse(monitor.ztp_completed(reset_device))
        html = monitor.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-08-30T15:00:05+08:00",
            "devices": [reset_device],
        })
        self.assertIn('data-manual-operation="reset"', html)
        self.assertIn('data-trigger-id="reset-2"', html)
        self.assertIn('data-reset-reboot-observed="false"', html)
        self.assertRegex(
            html,
            r'data-ztp-stage="dhcp"[^>]*>.*?ztp-pending">等待1</span>',
        )
        self.assertRegex(
            html,
            r'data-ztp-stage="complete"[^>]*>.*?ztp-pending">等待1</span>',
        )
        self.assertNotIn("完成：", html)
        self.assertIn("来源：页面重置", html)

        reset_device["reset_reboot_observed"] = True
        reset_device["stages"]["dhcp"] = {
            "status": "success", "success_index": 1,
            "timestamp": "2026-08-30T15:01:00+08:00",
        }
        reset_device["stages"]["bootstrap"] = {
            "status": "pending", "success_index": 0, "timestamp": "",
        }
        html = monitor.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-08-30T15:01:05+08:00",
            "devices": [reset_device],
        })
        self.assertRegex(
            html,
            r'data-ztp-stage="dhcp"[^>]*>.*?ztp-success">成功1</span>',
        )
        self.assertRegex(
            html,
            r'data-ztp-stage="bootstrap"[^>]*>.*?ztp-pending">等待1</span>',
        )

        legacy_device = {
            "ztp_round": 1,
            "stages": {"complete": {"status": "success"}},
        }
        self.assertFalse(monitor.ztp_completed(legacy_device))
        complete_device = {
            "type": "eth",
            "ztp_round": 1,
            "overall": "success",
            "progress": {"done": 9, "total": 9, "percent": 100},
            "stages": {
                name: {"status": "success", "success_index": 1}
                for name in (
                    "dhcp", "bootstrap", "config_http", "ssh", "network",
                    "version", "config_apply", "ssh_keys", "complete",
                )
            },
        }
        self.assertTrue(monitor.ztp_completed(complete_device))

    def test_monitor_converts_all_displayed_times_in_the_browser(self):
        source = (ROOT / "monitor/generate-monitor-html.py").read_text(encoding="utf-8")
        self.assertIn("PAGE_SOURCE_TIME_ZONE", source)
        self.assertIn("sourceWallTimeToDate", source)
        self.assertIn("convertDisplayedTimes();", source)
        self.assertIn("date.getTimezoneOffset()", source)
        self.assertIn("zulu ? 'Z' : offset", source)
        self.assertIn("document.querySelectorAll('iframe')", source)


class EnvironmentProbeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probe = load_module(
            "environment_probe_contract", ROOT / "ztp/tools/environment_probe.py"
        )

    def test_same_ip_is_classified_by_actual_air_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "devices.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,eth0_pfx,eth0_gw,eth0_mac\n"
                "EXAMPLE-Border01,eth,default,192.0.2.10,24,192.0.2.1,02:00:00:00:00:01\n"
                "AIR-EXAMPLE-Border01,air,default,192.0.2.10,24,192.0.2.1,02:00:00:00:00:02\n",
                encoding="utf-8",
            )
            environment, details = self.probe.detect_environment(
                str(inventory),
                probe=lambda _ip, _user, _timeout: (
                    "AIR-EXAMPLE-Border01", "02:00:00:00:00:02"
                ),
            )
            self.assertEqual(environment, "air")
            self.assertEqual(details[0]["ip"], "192.0.2.10")

    def test_same_subnet_svi_is_used_when_eth0_is_unreachable(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "devices.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,svi_ip,netmask\n"
                "EXAMPLE-Leaf03,eth,default,192.0.2.10,24,192.0.2.1,02:00:00:00:00:01,192.0.2.20,24\n"
                "AIR-EXAMPLE-Leaf03,air,default,192.0.2.10,24,192.0.2.1,02:00:00:00:00:02,,\n",
                encoding="utf-8",
            )
            attempts = []

            def probe(ip, _user, _timeout):
                attempts.append(ip)
                if ip == "192.0.2.20":
                    return "AIR-EXAMPLE-Leaf03", "02:00:00:00:00:02"
                return None

            environment, details = self.probe.detect_environment(
                str(inventory), probe=probe,
            )
            self.assertEqual(environment, "air")
            self.assertEqual(attempts, ["192.0.2.10", "192.0.2.20"])
            self.assertEqual(details[0]["connected_ip"], "192.0.2.20")

    def test_conflicting_hostname_and_mac_are_rejected(self):
        prod = self.probe.Identity("EXAMPLE-Border01", "192.0.2.10", "02:00:00:00:00:01", "prod")
        air = self.probe.Identity("AIR-EXAMPLE-Border01", "192.0.2.10", "02:00:00:00:00:02", "air")
        with self.assertRaises(RuntimeError):
            self.probe.classify_identity(
                "AIR-EXAMPLE-Border01", "02:00:00:00:00:01", prod, air
            )

    def test_unknown_actual_mac_is_rejected_even_when_hostname_matches(self):
        prod = self.probe.Identity("EXAMPLE-Border01", "192.0.2.10", "02:00:00:00:00:01", "prod")
        air = self.probe.Identity("AIR-EXAMPLE-Border01", "192.0.2.10", "02:00:00:00:00:02", "air")
        with self.assertRaises(RuntimeError):
            self.probe.classify_identity(
                "AIR-EXAMPLE-Border01", "02:00:00:00:00:ff", prod, air
            )

    def test_duplicate_hostname_is_ambiguous_even_when_mac_is_unique(self):
        prod = self.probe.Identity("EXAMPLE-Leaf01", "192.0.2.10", "02:00:00:00:00:01", "prod")
        air = self.probe.Identity("EXAMPLE-Leaf01", "192.0.2.10", "02:00:00:00:00:02", "air")
        with self.assertRaisesRegex(RuntimeError, "ambiguous hostname.*192\\.0\\.2\\.10"):
            self.probe.classify_identity(
                "EXAMPLE-Leaf01", "02:00:00:00:00:01", prod, air
            )

    def test_duplicate_mac_is_ambiguous_even_when_hostname_is_unique(self):
        prod = self.probe.Identity("EXAMPLE-Leaf01", "192.0.2.10", "02:00:00:00:00:01", "prod")
        air = self.probe.Identity("AIR-EXAMPLE-Leaf01", "192.0.2.10", "02:00:00:00:00:01", "air")
        with self.assertRaisesRegex(RuntimeError, "ambiguous eth0 MAC.*192\\.0\\.2\\.10"):
            self.probe.classify_identity(
                "EXAMPLE-Leaf01", "02:00:00:00:00:01", prod, air
            )

    def test_duplicate_inventory_identity_reports_ambiguity_not_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "devices.csv"
            inventory.write_text(
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,,192.0.2.10,24,02:00:00:00:00:01\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "ambiguous hostname.*192\\.0\\.2\\.10"):
                self.probe.detect_environment(
                    str(inventory),
                    probe=lambda _ip, _user, _timeout: (
                        "EXAMPLE-Leaf01", "02:00:00:00:00:01"
                    ),
                )

    def test_unique_signal_still_classifies_when_hostname_is_missing(self):
        prod = self.probe.Identity("EXAMPLE-Leaf01", "192.0.2.10", "02:00:00:00:00:01", "prod")
        air = self.probe.Identity("AIR-EXAMPLE-Leaf01", "192.0.2.10", "02:00:00:00:00:02", "air")
        self.assertEqual(
            "air",
            self.probe.classify_identity("", "02:00:00:00:00:02", prod, air),
        )

    # I-067 (问题文档 I-067 合同; 04 Q-058; v3.1.6 guide 8.3 :2052-2056): only the manual cron.sh automatic
    # entry may select the one environment whose valid inventory side is non-empty.  The shared function keeps
    # its default (YAML backup calls it without the policy) and the policy never guesses.
    SINGLE_ENVIRONMENT_INVENTORIES = {
        "prod-only": (
            "hostname,type,eth0_ip,netmask,eth0_mac\n"
            "EXAMPLE-Leaf01,eth,192.0.2.11,24,02:00:00:00:00:11\n"
            "EXAMPLE-Spine01,eth_spx,192.0.2.12,24,02:00:00:00:00:12\n"
            "EXAMPLE-Oob01,spx,192.0.2.13,24,02:00:00:00:00:13\n"
            "EXAMPLE-IB01,ib,192.0.2.14,24,02:00:00:00:00:14\n",
            "prod",
        ),
        "air-only": (
            "hostname,type,eth0_ip,netmask,eth0_mac\n"
            "AIR-EXAMPLE-Leaf01,air,192.0.2.21,24,02:00:00:00:00:21\n"
            "AIR-EXAMPLE-Leaf02,AIR,192.0.2.22,24,\n"
            "EXAMPLE-IB01,ib,192.0.2.14,24,02:00:00:00:00:14\n",
            "air",
        ),
    }

    def write_inventory(self, directory: str, text: str) -> str:
        inventory = Path(directory) / "devices.csv"
        inventory.write_text(text, encoding="utf-8")
        return str(inventory)

    def test_default_call_still_rejects_a_single_environment(self):
        # guide 8.3 :2052「共享函数原有未传参行为和 CLI 默认都不变」; 8.4 C5 direct「默认调用仍拒绝原单环境无重叠案例」
        for label, (text, _environment) in self.SINGLE_ENVIRONMENT_INVENTORIES.items():
            with self.subTest(inventory=label), tempfile.TemporaryDirectory() as directory:
                inventory = self.write_inventory(directory, text)
                with self.assertRaisesRegex(RuntimeError, "no overlapping eth0 IP"):
                    self.probe.detect_environment(inventory, probe=lambda *_args: None)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(1, self.probe.main(["--inventory", inventory]))
                self.assertIn("no overlapping eth0 IP", stderr.getvalue())

    def test_single_environment_policy_selects_the_only_valid_side(self):
        # guide 8.3 第 1 条 :2054「仅当一边非空、另一边为空时选非空环境」「选择环境不等于核验设备身份」:
        # the selection needs no reachable device; identity is checked later by the normal login.
        for label, (text, environment) in self.SINGLE_ENVIRONMENT_INVENTORIES.items():
            with self.subTest(inventory=label), tempfile.TemporaryDirectory() as directory:
                inventory = self.write_inventory(directory, text)
                calls = []

                def unreachable(ip, _user, _timeout):
                    calls.append(ip)
                    return None

                selected, details = self.probe.detect_environment(
                    inventory, probe=unreachable, allow_single_environment=True,
                )
                self.assertEqual(environment, selected)
                self.assertEqual([], calls, "there is no overlapping IP to probe")
                self.assertEqual("single-valid-inventory", details[0]["result"])
                self.assertEqual(environment, details[0]["environment"])

    def test_single_environment_policy_never_guesses(self):
        # guide 8.3 第 2 条 :2055「空 type 现行同时属于两边…两边都空、格式错误或仍有歧义不猜。两边都有候选且无重叠 IP 仍拒绝」
        cases = {
            "empty type belongs to both sides": (
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,,192.0.2.10,24,02:00:00:00:00:01\n",
                RuntimeError, "ambiguous hostname.*192\\.0\\.2\\.10",
            ),
            "Production rows plus one empty type row": (
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,192.0.2.11,24,02:00:00:00:00:11\n"
                "EXAMPLE-Leaf02,,192.0.2.12,24,02:00:00:00:00:12\n",
                RuntimeError, "ambiguous hostname.*192\\.0\\.2\\.12",
            ),
            "empty inventory": (
                "hostname,type,eth0_ip,netmask,eth0_mac\n",
                RuntimeError, "no overlapping eth0 IP",
            ),
            "only unusable rows": (
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,NA,24,02:00:00:00:00:11\n"
                ",air,192.0.2.21,24,02:00:00:00:00:21\n",
                RuntimeError, "no overlapping eth0 IP",
            ),
            "both sides without overlap": (
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,192.0.2.11,24,02:00:00:00:00:11\n"
                "AIR-EXAMPLE-Leaf01,air,192.0.2.21,24,02:00:00:00:00:21\n",
                RuntimeError, "no overlapping eth0 IP",
            ),
            "missing column": (
                "hostname,type,eth0_ip\n"
                "EXAMPLE-Leaf01,eth,192.0.2.11\n",
                ValueError, "missing columns: eth0_mac",
            ),
            "duplicate Production IP": (
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,192.0.2.11,24,02:00:00:00:00:11\n"
                "EXAMPLE-Leaf02,eth,192.0.2.11,24,02:00:00:00:00:12\n",
                ValueError, "duplicate Production eth0 IP 192\\.0\\.2\\.11",
            ),
        }
        # the device at each address answers with the identity its (shared) inventory row names
        answers = {
            "192.0.2.10": ("EXAMPLE-Leaf01", "02:00:00:00:00:01"),
            "192.0.2.12": ("EXAMPLE-Leaf02", "02:00:00:00:00:12"),
        }
        for label, (text, error, pattern) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                inventory = self.write_inventory(directory, text)
                with self.assertRaisesRegex(error, pattern):
                    self.probe.detect_environment(
                        inventory,
                        probe=lambda ip, _user, _timeout: answers.get(ip),
                        allow_single_environment=True,
                    )

    def test_single_environment_policy_keeps_the_overlap_identity_probe(self):
        # guide 8.3 第 2 条 :2055「有重叠则沿原带身份核对的 probe 路径」: the actual identity still decides
        text = (
            "hostname,type,eth0_ip,netmask,eth0_mac\n"
            "EXAMPLE-Border01,eth,192.0.2.10,24,02:00:00:00:00:01\n"
            "AIR-EXAMPLE-Border01,air,192.0.2.10,24,02:00:00:00:00:02\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            inventory = self.write_inventory(directory, text)
            environment, details = self.probe.detect_environment(
                inventory,
                probe=lambda _ip, _user, _timeout: ("AIR-EXAMPLE-Border01", "02:00:00:00:00:02"),
                allow_single_environment=True,
            )
            self.assertEqual("air", environment)
            self.assertEqual("192.0.2.10", details[0]["ip"])
            self.assertEqual("air", details[0]["environment"])
            with self.assertRaisesRegex(RuntimeError, "identity conflict at 192\\.0\\.2\\.10"):
                self.probe.detect_environment(
                    inventory,
                    probe=lambda _ip, _user, _timeout: ("AIR-EXAMPLE-Border01", "02:00:00:00:00:01"),
                    allow_single_environment=True,
                )
            with self.assertRaisesRegex(RuntimeError, "cannot identify environment"):
                self.probe.detect_environment(
                    inventory, probe=lambda *_args: None, allow_single_environment=True,
                )

    def test_cli_internal_policy_option_reports_how_the_environment_was_chosen(self):
        # guide 8.3 :2052「cron 经 helper CLI 调用时，可用一个内部策略选项向 helper 传递」; 第 1 条 :2054 the
        # selection is logged as 「单一有效清单选择」, so the helper tells cron.sh which way it chose.
        text, _environment = self.SINGLE_ENVIRONMENT_INVENTORIES["air-only"]
        with tempfile.TemporaryDirectory() as directory:
            inventory = self.write_inventory(directory, text)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                rc = self.probe.main(["--inventory", inventory, "--allow-single-environment"])
            self.assertEqual(0, rc)
            self.assertEqual("air single-valid-inventory\n", stdout.getvalue())
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                rc = self.probe.main(["--inventory", inventory, "--allow-single-environment", "--prod"])
            self.assertEqual(1, rc, "an explicit selection is still compared with the chosen environment")
            self.assertEqual("", stdout.getvalue())


class YamlCollectFallbackContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collector = load_module(
            "yaml_collect_fallback_contract", ROOT / "ztp/backup/yaml-collect.py"
        )

    def test_air_row_inherits_production_same_subnet_svi(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "devices.csv"
            inventory.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,svi_ip,netmask,svi_ip,netmask\n"
                "EXAMPLE-Leaf03,eth,default,192.0.2.10,24,192.0.2.1,02:00:00:00:00:01,198.51.100.20,24,192.0.2.20,24\n"
                "AIR-EXAMPLE-Leaf03,air,default,192.0.2.10,24,192.0.2.1,02:00:00:00:00:02,,,,\n",
                encoding="utf-8",
            )
            devices = self.collector.load_devices_csv(str(inventory))
            by_name = {device["hostname"]: device for device in devices}
            self.assertEqual(
                by_name["EXAMPLE-Leaf03"]["alternate_ssh_ips"], ["192.0.2.20"]
            )
            self.assertEqual(
                by_name["AIR-EXAMPLE-Leaf03"]["alternate_ssh_ips"], ["192.0.2.20"]
            )


class DualYamlPublishContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.publisher = load_module(
            "hostname2mac_contract", ROOT / "ztp/config/cumulus/d-hostname2mac.py"
        )

    def test_pair_gate_allows_only_hostname_delta(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prod = root / "EXAMPLE-Border01.yaml"
            air = root / "AIR-EXAMPLE-Border01.yaml"
            prod.write_text(
                "- set:\n    system:\n      hostname: EXAMPLE-Border01\n"
                "    interface:\n      swp1:\n        description: uplink\n",
                encoding="utf-8",
            )
            air.write_text(prod.read_text().replace(
                "hostname: EXAMPLE-Border01", "hostname: AIR-EXAMPLE-Border01"
            ), encoding="utf-8")
            devices = {
                "border01": {"hostname": "EXAMPLE-Border01", "dev_type": "eth"},
                "air-example-border01": {"hostname": "AIR-EXAMPLE-Border01", "dev_type": "air"},
            }
            self.assertEqual(
                self.publisher._validate_air_production_yaml_pairs(
                    str(root), devices
                ),
                1,
            )
            air.write_text(air.read_text().replace("uplink", "drift"), encoding="utf-8")
            with self.assertRaises(ValueError):
                self.publisher._validate_air_production_yaml_pairs(str(root), devices)


def mini_inventory_release_fixture(project):
    """Independent tiny owner set, never populated from resolver output."""
    project.mkdir()
    output = project / "99-output-ztp"
    output.mkdir()
    private = project / ".load-inventory-independent-mini"
    private.mkdir(mode=0o700)
    source = project / "02-devices_config.csv"
    selected = private / source.name
    header = b"hostname,type,template,eth0_ip,eth0_mac\n"
    rows = (
        b"prod-leaf,eth,leaf,192.0.2.11,02:00:00:00:00:11\n",
        b"AIR-picked-a,air,leaf,192.0.2.21,02:00:00:00:00:21\n",
        b"AIR-picked-b,air,leaf,192.0.2.22,02:00:00:00:00:22\n",
        b"AIR-omitted-a,air,leaf,192.0.2.31,02:00:00:00:00:31\n",
        b"AIR-omitted-b,air,leaf,192.0.2.32,02:00:00:00:00:32\n",
    )
    source.write_bytes(header + b"".join(rows))
    selected.write_bytes(header + b"".join(rows[:3]))
    selected.chmod(0o600)
    global_path = project / "01-global.yaml"
    global_path.write_bytes(b"common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n  timezone: UTC\n")
    subnet_path = project / "02-dhcp-subnet_config.csv"
    subnet_path.write_bytes(b"shared_network,subnet\nmini,192.0.2.0\n")
    workbook = project / "independent P2P.xlsx"
    with zipfile.ZipFile(workbook, "w") as archive:
        archive.writestr("xl/workbook.xml", "<workbook/>")
    (project / "p2p.xlsx").symlink_to(workbook.name)
    parent = {
        "schema_version": 2, "validation": "passed", "project": project.name,
        "deployment_scope": "air", "switch_scope": "eth", "dhcp_status": "disabled",
        "generated_at": "2026-10-12T00:00:00+00:00",
        "inputs": {"devices": hashlib.sha256(source.read_bytes()).hexdigest(),
                   "global": hashlib.sha256(global_path.read_bytes()).hexdigest(),
                   "subnet": hashlib.sha256(subnet_path.read_bytes()).hexdigest(),
                   "p2p": hashlib.sha256(workbook.read_bytes()).hexdigest()},
        "input_paths": {"devices": source.name, "global": global_path.name,
                        "subnet": subnet_path.name, "p2p": workbook.name},
        "input_sources": {}, "components": {},
        "inventory": [
            {"hostname": name, "type": "air", "eth0_mac": mac, "eth1_mac": "",
             "identity_source": origin}
            for name, mac, origin in (
                ("AIR-picked-a", "020000000021", "csv"),
                ("AIR-picked-b", "020000000022", "csv"),
                ("AIR-baseline", "020000000023", "air_json"),
            )
        ],
        "generated_inputs": {"effective_devices": {
            "path": ".load-inventory-independent-mini/02-devices_config.csv",
            "sha256": hashlib.sha256(selected.read_bytes()).hexdigest(),
        }},
    }
    keys = ("project", "deployment_scope", "switch_scope", "dhcp_status", "inputs",
            "input_sources", "components", "inventory", "generated_inputs")
    parent["release_id"] = hashlib.sha256(json.dumps(
        {k: parent[k] for k in keys}, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"),
    ).encode()).hexdigest()[:20]
    parent_path = output / "current-release.json"
    parent_path.write_text(json.dumps(parent) + "\n", encoding="utf-8")
    return parent, source, selected, parent_path


class SelectedMiniInventoryContractTests(unittest.TestCase):
    def setUp(self):
        from tools import project_contract
        self.api = project_contract
        self.temp = tempfile.TemporaryDirectory(prefix="mini-inventory-authority-")
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name).resolve() / "customer"
        self.parent, self.source, self.selected, self.parent_path = mini_inventory_release_fixture(self.project)

    def test_committed_effective_csv_and_parent_targets_are_independent_of_full_source(self):
        selected = self.api.open_release_inventory(self.project)
        self.assertEqual(self.source, selected.source_path)
        self.assertEqual(self.selected, selected.effective_path)
        self.assertEqual(self.parent["release_id"], selected.release_id)
        self.assertEqual({"air-picked-a", "air-picked-b", "air-baseline"}, set(selected.air_targets))
        self.api.recheck_release_inventory(self.project, selected.binding)

    def test_report_namespace_writes_are_not_authority_drift(self):
        selected = self.api.open_release_inventory(self.project)
        (self.project / "monitor-output").mkdir()
        (self.parent_path.parent / "collection-report.json").write_bytes(b"new observation\n")
        self.api.recheck_release_inventory(self.project, selected.binding)

    def test_same_bytes_leaf_and_mutable_namespace_rebind_are_authority_drift(self):
        import stat
        for boundary in ("effective", "parent", "output"):
            with self.subTest(boundary=boundary):
                selected = self.api.open_release_inventory(self.project)
                path = {"effective": self.selected, "parent": self.parent_path,
                        "output": self.parent_path.parent}[boundary]
                held = path.with_name(path.name + ".held")
                path.rename(held)
                try:
                    if boundary == "output":
                        path.mkdir()
                        (path / "current-release.json").write_bytes((held / "current-release.json").read_bytes())
                    else:
                        path.write_bytes(held.read_bytes())
                        path.chmod(stat.S_IMODE(held.stat().st_mode))
                    with self.assertRaisesRegex(ValueError, "inventory.*changed|authority.*changed"):
                        self.api.recheck_release_inventory(self.project, selected.binding)
                finally:
                    if boundary == "output":
                        (path / "current-release.json").unlink()
                        path.rmdir()
                    else:
                        path.unlink()
                    held.rename(path)

    def test_damaged_parent_or_selected_csv_cannot_fallback_to_full_csv(self):
        for boundary in ("parent", "effective", "source", "global"):
            with self.subTest(boundary=boundary):
                path = {"parent": self.parent_path, "effective": self.selected,
                        "source": self.source, "global": self.project / "01-global.yaml"}[boundary]
                before = path.read_bytes()
                path.write_bytes(before + b"independent drift\n")
                try:
                    with self.assertRaises(ValueError):
                        self.api.open_release_inventory(self.project)
                finally:
                    path.write_bytes(before)


if __name__ == "__main__":
    unittest.main()
