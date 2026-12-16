"""Public cross-reader contracts for the NTPB Cumulus AAA extraction."""

import copy
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import yaml

from test_cases.module_loader import load_script
from tools.cumulus_aaa import extra_aaa_users

ROOT = Path(__file__).resolve().parents[1]
FULL = load_script("ntpb_aaa_generator", ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py")
MINIMAL = load_script("ntpb_aaa_publisher", ROOT / "ztp/config/cumulus/d-hostname2mac.py")


class SharedAaaReadersTests(unittest.TestCase):
    def full_system(self, system):
        # Use normal Jinja -> render -> selected local minimum; no retired
        # partial, real project, deployment or inputs outside the fixture.
        with tempfile.TemporaryDirectory() as tmp:
            service = Path(tmp)
            templates = service/"template/03-templates-j2"
            templates.mkdir(parents=True)
            (service/"default.yaml").write_text("- set: {system: {}}\n", encoding="utf-8")
            (templates/"public.yaml.j2").write_text(
                "- set:\n    system:\n      hostname: {{ d.hostname }}\n", encoding="utf-8")
            with mock.patch.multiple(FULL, SCRIPT_DIR=str(templates.parent), TEMPLATES_DIR=str(templates)):
                text = FULL.render(FULL.build_env(), {"system": system}, "leaf",
                                   {"hostname": "leaf", "template": "public", "vrfs": []})
            return yaml.safe_load(text)[0]["set"]["system"]

    def test_both_readers_retain_only_extra_three_fields_and_decode_one_wrapper(self):
        users = {
            "cumulus": {"full-name": "Public", "hashed-password": "'*'", "role": "system-admin"},
            "ops-reader": {"full-name": "Ops: #1", "hashed-password": "'*'",
                           "role": '"read-only"', "not-an-output-field": "discard"},
            "audit": {"hashed-password": '"\'*\'"', "role": "audit"},
        }
        system = {"aaa": {"user": users, "class": {"audit": {}}}}
        before = copy.deepcopy(system)
        expected = {
            "audit": {"hashed-password": "'*'", "role": "audit"},
            "ops-reader": {"full-name": "Ops: #1", "hashed-password": "*", "role": "read-only"},
        }
        self.assertEqual(extra_aaa_users({"system": system}), [
            {"username": "audit", "full_name": None, "hashed_password": "'*'", "role": "audit"},
            {"username": "ops-reader", "full_name": "Ops: #1", "hashed_password": "*", "role": "read-only"},
        ])
        complete_users = {**expected, "cumulus": {**users["cumulus"], "hashed-password": "*"}}
        full_system = self.full_system(system)
        self.assertEqual(full_system["aaa"]["user"], complete_users)
        self.assertEqual(full_system["aaa"]["class"], {"audit": {}})
        normalized = MINIMAL._normalize_default_system({}, system)
        self.assertEqual(normalized["aaa"]["user"], {**expected, "cumulus": {**users["cumulus"], "hashed-password": "*"}})
        self.assertEqual(normalized["aaa"]["class"], {"audit": {}})
        self.assertEqual(system, before)

    def test_minimal_rejects_same_unsafe_names_missing_fields_and_malformed_scalars_as_generator(self):
        for users, error in [
            ({"bad:\ninjected": {"hashed-password": "*", "role": "read-only"}}, "AAA username"),
            ({"reader": {"role": "read-only"}}, "hashed-password"),
            ({"reader": {"hashed-password": "*", "role": False}}, "role"),
            ({"reader": {"hashed-password": "*", "role": "read-only", "full-name": 42}}, "full-name"),
        ]:
            system = {"aaa": {"user": users}}
            for reader in (lambda: extra_aaa_users({"system": system}), lambda: self.full_system(system),
                           lambda: MINIMAL._normalize_default_system({}, system)):
                with self.subTest(error=error, reader=reader), self.assertRaisesRegex(ValueError, error):
                    reader()

    def test_nvos_admin_password_is_not_an_eth_extra_user(self):
        system = {"aaa": {"user": {"admin": {"password": "public-sentinel"}}}}
        with tempfile.TemporaryDirectory() as tmp:
            service = Path(tmp)
            site = service / "public-global.yaml"
            (service / "default.yaml").write_text(yaml.safe_dump([{"set": {"system": {}}}]))
            site.write_text(yaml.safe_dump({"switches": [{f: {"system": system}} for f in ("ib", "nvl")]}))
            for family in ("ib", "nvl"):
                with self.subTest(family=family):
                    data = MINIMAL._render_service_defaults(service, family, global_file=site)
                    self.assertEqual(yaml.safe_load(data["default.yaml"])[0]["set"]["system"], system)
