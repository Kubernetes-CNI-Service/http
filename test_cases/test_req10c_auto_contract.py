"""REQ10C direct contract kept after the --auto and O11 old-watch retirements:
day-0 classification, target cache origin, and P2 baked-cache fail-closed validation.

Values and safety predicates come from requirements §10C, not the implementation.  The
initial-setup --auto watch retired in v3.1.3 (O3) and 02-unsetup's legacy crontab
cleanup retired in v3.1.21 (O11).
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(os.environ.get("REQ10C_TEST_ROOT") or Path(__file__).resolve().parents[1])
INITIAL = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"


class Req10CAutoDirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.initial = load_script("req10c_auto_direct_initial", INITIAL)

    def test_real_environment_card_has_title_and_remains_not_run(self) -> None:
        document = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(
            encoding="utf-8"
        )
        card_id = "TC-REAL-REQ10C-AUTO-001"
        marker = f"## {card_id}"
        self.assertEqual(document.count(marker), 1)
        section = document.split(marker, 1)[1].split("\n## ", 1)[0]
        self.assertTrue(
            section.startswith(" — 自动部署与同 UID crontab 静默验证\n"),
            "REQ10C real-environment card needs a nonempty fixed title",
        )
        status_lines = [
            line for line in section.splitlines() if line.startswith("- Status:")
        ]
        self.assertEqual(
            status_lines,
            ["- Status: OPEN / NOT RUN. Hermetic tests do not satisfy real cron UID, OOB Leaf, or IB device claims."],
        )
        self.assertIn("Same-user crontab writer exclusion", section)
        self.assertIn("owner explicitly selects", section)
        self.assertIn("foreign crontab", section)

    def cache_fixture(self, base: Path):
        p1 = base / "management-tool"
        p2 = base / "leaf-tool"
        p1.mkdir()
        p2.mkdir()
        global_file = p1 / "01-global.yaml"
        global_file.write_text("system:\n  timezone: UTC\n", encoding="ascii")
        csv = base / "ib.csv"
        csv.write_text(
            "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw\n"
            "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:02,,,\n"
            "EXAMPLE-LEAF01,eth,192.0.2.10,24,192.0.2.1,,,,\n", encoding="ascii")
        p2p = base / "p2p.dot"
        p2p.write_text('"EXAMPLE-IB01":"eth0" -- "EXAMPLE-LEAF01":"swp7";\n', encoding="ascii")
        qualification = base / "qualification"
        qualification.mkdir()
        (qualification / "02-devices_config.csv").write_bytes(csv.read_bytes())
        compared = self.initial._compare_inventory(csv, qualification)
        cache = base / "targets.json"
        ib, ethernet = self.initial.load_devices(csv)
        targets = self.initial.build_targets(self.initial.parse_p2p(p2p), ib, ethernet)
        self.initial.save_target_cache(
            cache, csv, p2p, 1, targets, global_file=global_file,
            services=None, public_keys=[], inventory_check=compared,
        )
        return p1, p2, global_file, csv, p2p, cache

    @staticmethod
    def resign_cache(cache: Path, payload: dict) -> None:
        raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        cache.write_bytes(raw)
        cache.with_name(cache.name + ".sha256").write_text(
            f"{hashlib.sha256(raw).hexdigest()}  {cache.name}\n",
            encoding="ascii",
        )

    def test_cache_fixture_has_real_compared_provenance_and_nonjump_direct_source(self):
        with tempfile.TemporaryDirectory(prefix="req10c-qualified-public-") as directory:
            try:
                _, _, _, csv, p2p, cache = self.cache_fixture(Path(directory))
            except self.initial.SetupError as error:
                self.fail("the fixture must qualify its actual PUBLIC input before save: " + str(error))
            payload = json.loads(cache.read_text())
            master = Path(directory) / "qualification/02-devices_config.csv"
            self.assertEqual({"status": "compared",
                "subset_sha256": hashlib.sha256(csv.read_bytes()).hexdigest(),
                "master_sha256": hashlib.sha256(master.read_bytes()).hexdigest()}, payload["inventory_check"])
            self.assertEqual("direct", payload["routes"]["EXAMPLE-IB01"]["path"])
            self.assertEqual("PEER_NOT_JUMP", payload["routes"]["EXAMPLE-IB01"]["reason"])
            self.assertIsNone(payload["targets"][0]["ethernet"])
            self.assertIsNotNone(self.initial.load_target_cache(cache, csv, p2p))

    def test_auto_day0_classification_never_treats_partial_config_as_complete(self) -> None:
        device = self.initial.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "", "",
        )
        state = self.initial.DeviceState
        empty = state((), (), (), (), "nvos", "")
        complete = state(("203.0.113.2/24",), (), ("203.0.113.1",), (),
                         "EXAMPLE-IB01", "")
        partial = state(("203.0.113.2/24",), (), (), (), "EXAMPLE-IB01", "")
        conflict = state(("203.0.113.99/24",), (), ("203.0.113.1",), (),
                         "EXAMPLE-IB01", "")
        self.assertEqual("unconfigured", self.initial.classify_auto_day0(device, empty))
        self.assertEqual("complete", self.initial.classify_auto_day0(device, complete))
        self.assertEqual("terminal", self.initial.classify_auto_day0(device, partial))
        self.assertEqual("terminal", self.initial.classify_auto_day0(device, conflict))

    def test_p1_missing_current_global_invalidates_cache(self) -> None:
        with tempfile.TemporaryDirectory(prefix="req10c-cache-p1-") as directory:
            p1, _, global_file, csv, p2p, cache = self.cache_fixture(Path(directory))
            global_file.unlink()
            self.assertIsNone(self.initial.load_target_cache(
                cache, csv, p2p, public_key_tool=p1,
                allow_baked_missing_global=False,
            ))

    def test_p2_baked_global_remains_valid_without_local_yaml(self) -> None:
        with tempfile.TemporaryDirectory(prefix="req10c-cache-p2-") as directory:
            _, p2, _, csv, p2p, cache = self.cache_fixture(Path(directory))
            with mock.patch.object(
                self.initial, "_global_yaml_subset",
                side_effect=AssertionError("Leaf must not parse global YAML"),
            ):
                cached = self.initial.load_target_cache(
                    cache, csv, p2p, public_key_tool=p2,
                    allow_baked_missing_global=True,
                )
            self.assertIsNotNone(cached, "P2 uses authenticated baked global")
            self.assertEqual(1, cached[0])

    def test_p2_changed_input_still_invalidates_baked_cache(self) -> None:
        with tempfile.TemporaryDirectory(prefix="req10c-cache-stale-") as directory:
            _, p2, _, csv, p2p, cache = self.cache_fixture(Path(directory))
            newer = cache.stat().st_mtime + 30
            os.utime(csv, (newer, newer))
            self.assertIsNone(self.initial.load_target_cache(
                cache, csv, p2p, public_key_tool=p2,
                allow_baked_missing_global=True,
            ))

    def test_cache3_attestation_binds_source_generator_and_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="req10c-cache3-fields-") as directory:
            _, p2, global_file, csv, p2p, cache = self.cache_fixture(Path(directory))
            payload = json.loads(cache.read_text(encoding="utf-8"))
            authority = payload["cache_authority"]
            self.assertEqual(
                hashlib.sha256(csv.read_bytes()).hexdigest(), authority["ib_csv_sha256"]
            )
            self.assertEqual(
                hashlib.sha256(p2p.read_bytes()).hexdigest(), authority["p2p_sha256"]
            )
            self.assertEqual(
                hashlib.sha256(global_file.read_bytes()).hexdigest(),
                authority["global_sha256"],
            )
            self.assertEqual("initial-setup.py", authority["generator"])
            self.assertEqual(
                hashlib.sha256(INITIAL.read_bytes()).hexdigest(),
                authority["generator_sha256"],
            )
            self.assertEqual(
                f"{sys.implementation.name}:{sys.version_info.major}.{sys.version_info.minor}",
                authority["python"],
            )
            self.assertFalse(authority["pyyaml_required"])
            self.assertEqual("not-required", authority["pyyaml_version"])
            self.assertIsNotNone(self.initial.load_target_cache(
                cache, csv, p2p, public_key_tool=p2,
                allow_baked_missing_global=True,
            ))

    def test_cache3_content_changes_invalidate_even_when_mtime_is_older(self) -> None:
        with tempfile.TemporaryDirectory(prefix="req10c-cache3-content-") as directory:
            _, p2, _, csv, p2p, cache = self.cache_fixture(Path(directory))
            older = cache.stat().st_mtime - 30
            csv.write_text("changed CSV but old mtime\n", encoding="ascii")
            os.utime(csv, (older, older))
            self.assertIsNone(self.initial.load_target_cache(
                cache, csv, p2p, public_key_tool=p2,
                allow_baked_missing_global=True,
            ))
        with tempfile.TemporaryDirectory(prefix="req10c-cache3-global-content-") as directory:
            p1, _, global_file, csv, p2p, cache = self.cache_fixture(Path(directory))
            older = cache.stat().st_mtime - 30
            global_file.write_text("system:\n  timezone: Europe/Paris\n", encoding="ascii")
            os.utime(global_file, (older, older))
            self.assertIsNone(self.initial.load_target_cache(
                cache, csv, p2p, public_key_tool=p1,
                allow_baked_missing_global=False,
            ))

    def test_cache3_resigned_identity_mismatch_fails_closed(self) -> None:
        for field, value in (
            ("generator_sha256", "0" * 64),
            ("python", "cpython:0.0"),
            ("pyyaml_required", True),
            ("pyyaml_version", "6.0"),
        ):
            with self.subTest(field=field), tempfile.TemporaryDirectory(
                prefix="req10c-cache3-mutated-"
            ) as directory:
                _, p2, _, csv, p2p, cache = self.cache_fixture(Path(directory))
                payload = json.loads(cache.read_text(encoding="utf-8"))
                payload["cache_authority"][field] = value
                self.resign_cache(cache, payload)
                self.assertIsNone(self.initial.load_target_cache(
                    cache, csv, p2p, public_key_tool=p2,
                    allow_baked_missing_global=True,
                ))

    def test_p2_invalid_baked_cache_fails_closed_before_local_yaml_or_network(self) -> None:
        self.assertIsNotNone(
            importlib.util.find_spec("yaml"),
            "fail-closed proof must run where PyYAML is installed",
        )
        with tempfile.TemporaryDirectory(prefix="req10c-p2-invalid-") as directory:
            base = Path(directory)
            p1 = base / "management-tool"
            p2_tool = base / "leaf-tool"
            p1.mkdir()
            p2_tool.mkdir()
            (p2_tool / "initial-setup.py").write_bytes(INITIAL.read_bytes())
            (p2_tool / "tools").mkdir()
            for name in ("device_identity", "hostname_ranges", "login_path"):
                shutil.copyfile(ROOT / "tools" / (name + ".py"), p2_tool / "tools" / (name + ".py"))
            global_file = p1 / "01-global.yaml"
            global_file.write_text("system:\n  timezone: UTC\n", encoding="ascii")
            csv = base / "ib.csv"
            p2p = base / "p2p.dot"
            csv.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:02,,,\n"
                "EXAMPLE-LEAF01,eth,192.0.2.10,24,192.0.2.1,,,,\n", encoding="ascii")
            p2p.write_text('"EXAMPLE-IB01":"eth0" -- "EXAMPLE-LEAF01":"swp7";\n', encoding="ascii")
            qualification = base / "qualification"
            qualification.mkdir()
            (qualification / "02-devices_config.csv").write_bytes(csv.read_bytes())
            compared = self.initial._compare_inventory(csv, qualification)
            cache = base / "targets.json"
            ib, ethernet = self.initial.load_devices(csv)
            targets = self.initial.build_targets(self.initial.parse_p2p(p2p), ib, ethernet)
            self.initial.save_target_cache(
                cache, csv, p2p, 1, targets,
                global_file=global_file, services=None, public_keys=[], inventory_check=compared,
            )
            newer = cache.stat().st_mtime + 30
            os.utime(csv, (newer, newer))
            argv = [
                "initial-setup.py", "--execution-mode", "ethernet",
                "--ib-csv", str(csv), "--p2p", str(p2p),
                "--target-cache", str(cache), "--report", str(base / "report.log"),
            ]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(self.initial, "__file__", str(p2_tool / "initial-setup.py")), \
                 mock.patch.object(self.initial, "_TOOLS_ROOT", None), \
                 mock.patch.object(sys, "path", list(sys.path)), \
                 mock.patch.dict(sys.modules), \
                 mock.patch.object(self.initial, "_global_yaml_subset") as yaml_subset, \
                 mock.patch.object(self.initial, "load_devices") as parse_csv, \
                 mock.patch.object(self.initial, "collect_ethernet_interfaces") as network, \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                for name in list(sys.modules):
                    if name == "tools" or name.startswith("tools."):
                        del sys.modules[name]
                try:
                    with self.assertRaises(self.initial.SetupError) as caught:
                        self.initial.main()
                finally:
                    if self.initial.REPORT_HANDLE is not None:
                        self.initial.REPORT_HANDLE.close()
                        self.initial.REPORT_HANDLE = None
            self.assertIn("management server", str(caught.exception).casefold())
            yaml_subset.assert_not_called()
            parse_csv.assert_not_called()
            network.assert_not_called()


if __name__ == "__main__":
    unittest.main()
