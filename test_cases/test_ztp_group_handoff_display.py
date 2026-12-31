#!/usr/bin/env python3
"""Display and audit contracts for environment-scoped ZTP handoff."""

from __future__ import annotations

from functools import partial
import datetime as dt
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def private_collector_environment(commands, temporary, platform, health):
    # Hardware commands are fixtures, not macOS executable-launch benchmarks.
    # BASH_ENV is loaded by both the real collector and its real nested bash -c
    # calls. Keep immutable fixture configuration outside the collector's TMPDIR
    # so the original exact cleanup assertions still cover every worker file.
    functions = commands / "private-hardware-functions.sh"
    functions.write_text(
        "hostname() { printf 'Fixture-Switch01\\n'; }\n"
        "nv() { case \"$*\" in\n"
        " 'show platform') printf 'system-type    %s\\n' \"$TEST_F02_PLATFORM\" ;;\n"
        " 'show system health') if [ -n \"$TEST_F02_HEALTH\" ]; then printf 'status      %s\\n' \"$TEST_F02_HEALTH\"; fi ;;\n"
        " *) : ;; esac; }\n"
        "timedatectl() { :; }\ndf() { :; }\nfree() { :; }\ntop() { :; }\nuptime() { :; }\nclagctl() { :; }\n"
    )
    functions.chmod(0o600)
    return {**os.environ, "PATH": str(commands) + ":/usr/bin:/bin", "BASH_ENV": str(functions),
            "TMPDIR": str(temporary), "TEST_F02_PLATFORM": platform,
            "TEST_F02_HEALTH": health, "PS4": "+info-stage:${SECONDS}: "}


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(path.parent))   # by value (R-039): the loaded script inserts its own entries at index 0
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


MONITOR = load_module(
    "ztp_group_handoff_display_monitor",
    ROOT / "DAY0-Prepare/12-ztp-monitor.py",
)
HTML = load_module(
    "ztp_group_handoff_display_html",
    ROOT / "monitor/generate-monitor-html.py",
)

EXPECTED_NINE_STAGES = (
    "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
    "config_apply", "ssh_keys", "complete",
)


class CompletionDisplayParityTests(unittest.TestCase):
    def test_private_hardware_fixture_survives_nested_bash_without_dispatching_executable_shims(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); commands = root / "bin"; temporary = root / "tmp"
            commands.mkdir(); temporary.mkdir()
            for name in ("hostname", "nv", "timedatectl", "df", "free", "top", "uptime", "clagctl"):
                path = commands / name
                path.write_text("#!/bin/sh\nexit 91\n")
                path.chmod(0o700)
            environment = private_collector_environment(commands, temporary, "SN5600", "Not OK")
            result = subprocess.run(["/bin/bash", "-c",
                                     "hostname; nv show platform; nv show system health; "
                                     "timedatectl && df -PT && free -b && top -bn2 -d 1 && uptime -p && clagctl"],
                                    env=environment, cwd=root, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=3)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("Fixture-Switch01\nsystem-type    SN5600\nstatus      Not OK\n", result.stdout)
            self.assertEqual("", result.stderr)
            self.assertEqual(commands / "private-hardware-functions.sh", Path(environment["BASH_ENV"]))

    def test_source_change_is_a_snapshot_change_without_a_new_generation(self):
        row = self.complete_fixture()
        row["configuration_source_observation"] = {
            "schema_version": 1, "source": "monitor_bootstrap_applied", "source_receipt_verified": True,
            "hostname": "Leaf01", "mac_plain": "021122334455", "raw_sha256": "a" * 64,
            "source_fingerprint": "b" * 64, "reason": ""}
        first = MONITOR.snapshot_device_state({"devices": [row]})
        row["configuration_source_observation"]["source_fingerprint"] = "c" * 64
        self.assertNotEqual(first, MONITOR.snapshot_device_state({"devices": [row]}),
                            "source provenance changes cannot disappear as an unchanged report")
        self.assertNotIn("generation", row["configuration_source_observation"])

    def test_next_missing_source_observation_cannot_keep_old_source_or_downgrade_failure(self):
        row = self.complete_fixture()
        row.update(config_method="ztp", mac_plain="021122334455", events=[])
        row["configuration_source_observation"] = {
            "schema_version": 1, "source": "monitor_bootstrap_applied", "source_receipt_verified": True,
            "hostname": "Leaf01", "mac_plain": "021122334455", "raw_sha256": "a" * 64,
            "source_fingerprint": "b" * 64, "reason": ""}
        result = {"kind": "unreachable", "returncode": 255, "stderr": "closed", "attempts": [], "host_key_commands": []}
        MONITOR.analyze_switch(row, result)
        self.assertIs(False, row["configuration_source_observation"]["source_receipt_verified"])
        self.assertEqual("", row["configuration_source_observation"]["raw_sha256"])
        self.assertEqual("", row["configuration_source_observation"]["source_fingerprint"])
        for name in ("config_apply", "complete"):
            row["stages"][name]["status"] = "failed"
        MONITOR.finalize_device(row)
        for name in ("config_apply", "complete"):
            self.assertEqual("failed", row["stages"][name]["status"], "a missing receipt must never soften a hard failure")
        self.assertEqual("failed", row["overall"])
        self.assertFalse(HTML.ztp_completed(row))

    def test_current_bootstrap_source_failure_cannot_borrow_old_nine_stage_success(self):
        from test_cases.test_manual_applied_config import MonitorAppliedConfigObservationTests
        raw = "- set:\n    system:\n      hostname: leaf01\n\n"
        payload = MonitorAppliedConfigObservationTests.wire(raw)
        collector_source = MONITOR.parse_applied_config_observation(
            MonitorAppliedConfigObservationTests.frame(payload), {"mac_plain": "020000000001"})
        for label, source in (
            ("own-source", collector_source),
            ("missing-source", MONITOR.parse_applied_config_observation("", {"mac_plain": "020000000001"})),
            ("not-strict-boolean", {**collector_source, "trusted": 1}),
            ("replayed-fingerprint", {**collector_source, "fingerprint": "a" * 64}),
            ("changed-source-yaml", {**collector_source, "raw_yaml": raw + "# changed\n"}),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                row = self.complete_fixture()
                row.update(hostname="leaf01", ip="192.0.2.10", mac="02:00:00:00:00:01",
                           mac_plain="020000000001", config_method="ztp", events=[])
                prior_stages = copy.deepcopy(row["stages"])
                result = {"kind": "ok", "returncode": 0, "batch_mode_verified": True,
                          "identity_frame_valid": True, "connected_ip": "192.0.2.10",
                          "remote_hostname": "leaf01", "remote_eth0_mac": "02:00:00:00:00:01", "remote_eth1_mac": "",
                          "live_config_observation": {"kind": "ok", "text": raw, "sha256": hashlib.sha256(raw.encode()).hexdigest()},
                          "applied_config_observation": copy.deepcopy(source), "ztp_log": "", "ifreload_log": "",
                          "failed_yaml": "", "stderr": "", "attempts": [], "host_key_commands": []}
                MONITOR.analyze_switch(row, result)
                self.assertIs(True, row["configuration_observation"]["batch_identity_verified"])
                # Adversarial old-stage carry must not hide this connection's
                # explicit missing/invalid bootstrap source observation.
                row.update(stages=prior_stages, issues=[], overall="success")
                MONITOR.finalize_device(row)
                expected = label == "own-source"
                with self.subTest(case=label, check="source"):
                    self.assertIs(expected, row.get("configuration_source_observation", {}).get("source_receipt_verified"))
                with self.subTest(case=label, check="stage"):
                    self.assertEqual("success" if expected else "warning", row["stages"]["config_apply"]["status"])
                with self.subTest(case=label, check="overall"):
                    self.assertIs(expected, row["overall"] == "success")
                report = {"project": "private-source-fixture", "scope": "prod", "devices": [row], "services": {},
                          "generated_at": "2026-09-01T12:00:00+08:00", "since_minutes": 10, "collection_errors": []}
                saved_path = MONITOR.write_report(report, Path(directory), {}) / "report.json"
                saved = json.loads(saved_path.read_text())["devices"][0]
                self.assertNotIn("raw_yaml", saved.get("configuration_source_observation", {}))
                with self.subTest(case=label, check="machine"):
                    self.assertIs(expected, MONITOR.completion_handoff_device_complete(saved))
                with self.subTest(case=label, check="html"):
                    self.assertIs(expected, HTML.ztp_completed(saved))
                self.assertFalse((Path(directory) / "manual-config-sync").exists(), "a source observation cannot mint a generation")

    def test_real_info_collector_classifies_health_without_any_ztp_completion_or_config_receipt(self):
        # Execute the complete production shell collector. Only hardware/system
        # commands are private fixtures; no device/network/service is touched.
        for kind, platform in (("eth", "SN5600"), ("ib", "Q3200"), ("nvl", "MNV72")):
            for health, badge in (("OK", "h-ok"), ("Not OK", "h-err"), ("", "h-unk")):
                with self.subTest(kind=kind, health=health), tempfile.TemporaryDirectory() as directory:
                    project = Path(directory)
                    commands, temporary = project / "bin", project / "tmp"
                    commands.mkdir()
                    temporary.mkdir()
                    hostname = commands / "hostname"
                    hostname.write_text("#!/bin/sh\nprintf 'Fixture-Switch01\\n'\n")
                    hostname.chmod(0o700)
                    nv = commands / "nv"
                    nv.write_text(
                        "#!/bin/sh\ncase \"$*\" in\n"
                        "  'show platform') printf 'system-type    %s\\n' \"$TEST_F02_PLATFORM\" ;;\n"
                        "  'show system health') if [ -n \"$TEST_F02_HEALTH\" ]; then printf 'status      %s\\n' \"$TEST_F02_HEALTH\"; fi ;;\n"
                        "  *) : ;;\nesac\n"
                    )
                    nv.chmod(0o700)
                    for name in ("timedatectl", "df", "free", "top", "uptime", "clagctl"):
                        path = commands / name
                        path.write_text("#!/bin/sh\nexit 0\n")
                        path.chmod(0o700)
                    environment = private_collector_environment(commands, temporary, platform, health)
                    try:
                        collected = subprocess.run(["/bin/bash", "-x", str(ROOT / "ethernet/monitor/sw-info.sh")], cwd=project,
                                                   env=environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8)
                    except subprocess.TimeoutExpired as exc:
                        # Only private hardware fixtures are traced. Keep the
                        # original bound and retain the physical shell phase
                        # before TemporaryDirectory removes its evidence.
                        self.fail(f"private info collector exceeded its unchanged 8s bound; shell trace: {exc.stderr!r}")
                    self.assertEqual(0, collected.returncode, collected.stderr)
                    raw = (project / "monitor/Fixture-Switch01.info").read_text()
                    self.assertEqual(1, raw.count("# Execute Command: nv show system health"))
                    self.assertIn("# Collect complete", raw)
                    self.assertFalse((temporary / "sw-info.lock").exists())
                    self.assertEqual([], list(temporary.iterdir()), "collector must clean its own temporary/lock files")
                    info = HTML.parse_info_file("Fixture-Switch01", raw)
                    self.assertEqual(health.lower() if health else "unknown", info["health"], raw)
                    self.assertIn(f'h-badge {badge}', HTML.render_sw_list_row(info))
                    incomplete = {"hostname": "Fixture-Switch01", "type": kind, "ztp_round": 1,
                                  "config_method": "initial-setup" if kind == "ib" else "ztp",
                                  "issues": [], "stages": {name: MONITOR.stage() for name in EXPECTED_NINE_STAGES}}
                    MONITOR.finalize_device(incomplete)
                    self.assertEqual("pending", incomplete["overall"])
                    self.assertFalse(MONITOR.completion_handoff_device_complete(incomplete))
                    self.assertFalse(HTML.ztp_completed(incomplete))
                    self.assertFalse((project / "99-output-ztp").exists(), "health cannot mint a ZTP/config history")

    @staticmethod
    def complete_fixture():
        return {
            "hostname": "Leaf01", "type": "eth", "ztp_round": 1,
            "boot_id": "boot-Leaf01", "ip": "192.0.2.1",
            "mac": "02:11:22:33:44:55", "overall": "success",
            "progress": {"done": 9, "total": 9, "percent": 100},
            "issues": [],
            "stages": {
                name: {"status": "success", "detail": "independent receipt",
                       "timestamp": "2026-09-01T12:00:00+08:00",
                       "success_index": 1}
                for name in EXPECTED_NINE_STAGES
            },
        }

    def test_html_rejects_nonboolean_false_authority_vetoes(self):
        for flag in ("round_authority_invalid", "unbound_identity",
                     "identity_pending", "promotion_pending"):
            for value in (True, 0, "", None, [], {}):
                with self.subTest(flag=flag, value=value):
                    row = self.complete_fixture()
                    row[flag] = value
                    self.assertFalse(HTML.ztp_completed(row))
                    self.assertFalse(MONITOR.completion_handoff_device_complete(row))
            row = self.complete_fixture()
            row[flag] = False
            self.assertTrue(HTML.ztp_completed(row))
            self.assertTrue(MONITOR.completion_handoff_device_complete(row))

    @staticmethod
    def fresh_observation_fixture():
        return {"schema_version": 1, "source": "monitor_batchmode",
                "batch_identity_verified": True, "hostname": "Leaf01",
                "interface": "eth0", "transport_ip": "192.0.2.1",
                "mac_plain": "021122334455", "live_state_sha256": "a" * 64,
                "reason": ""}

    def test_explicit_invalid_fresh_observation_vetoes_both_completion_consumers(self):
        positive = self.fresh_observation_fixture()
        negatives = [None, False, [], {}, *({**positive, **mutation} for mutation in (
            {"schema_version": True}, {"schema_version": 2},
            {"source": "manual_config_sync_cli"}, {"batch_identity_verified": 1},
            {"batch_identity_verified": False}, {"hostname": "foreign"},
            {"interface": "eth2"}, {"transport_ip": "192.0.2.99"},
            {"mac_plain": "021122334466"}, {"live_state_sha256": ""},
            {"live_state_sha256": "A" * 64}, {"reason": "identity-not-matched"},
            {"old_receipt": True},
        ))]
        negatives.extend({key: value for key, value in positive.items() if key != omitted}
                         for omitted in positive)
        for observation in negatives:
            for consumer, predicate in (("machine", MONITOR.completion_handoff_device_complete),
                                        ("html", HTML.ztp_completed)):
                with self.subTest(observation=observation, consumer=consumer):
                    row = self.complete_fixture()
                    row["configuration_observation"] = copy.deepcopy(observation)
                    self.assertFalse(predicate(row), "old stage successes cannot hide explicit fresh negative evidence")
            with self.subTest(observation=observation, consumer="overall"):
                row = self.complete_fixture()
                row["configuration_observation"] = copy.deepcopy(observation)
                MONITOR.finalize_device(row)
                self.assertNotEqual("success", row["overall"])
        for secondary in (False, True):
            row = self.complete_fixture()
            row["configuration_observation"] = copy.deepcopy(positive)
            if secondary:
                row["candidate_identity"] = {"192.0.2.2": ["eth1", "021122334466"]}
                row["configuration_observation"].update(interface="eth1", transport_ip="192.0.2.2", mac_plain="021122334466")
            MONITOR.finalize_device(row)
            self.assertEqual("success", row["overall"])
            self.assertTrue(MONITOR.completion_handoff_device_complete(row))
            self.assertTrue(HTML.ztp_completed(row))
            with tempfile.TemporaryDirectory() as directory:
                report = {"project": "private-positive-fixture", "scope": "prod", "devices": [row],
                          "generated_at": "2026-09-01T12:00:00+08:00", "since_minutes": 10,
                          "services": {}, "collection_errors": []}
                snapshot = MONITOR.write_report(report, Path(directory), {})
                saved = json.loads((snapshot / "report.json").read_text())["devices"][0]
                self.assertTrue(MONITOR.completion_handoff_device_complete(saved))
                self.assertTrue(HTML.ztp_completed(saved))

    def test_actual_negative_observer_without_manual_journal_survives_report_html_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            row = self.complete_fixture()
            row.update(mac_plain="021122334455", events=[])
            stale_stages = copy.deepcopy(row["stages"])
            # Successful SSH/log input without same-session BatchMode/live proof.
            # No configuration journal exists; its absence cannot erase this
            # real analyzer's explicit new negative observation.
            result = {"kind": "ok", "returncode": 0, "connected_ip": "192.0.2.1",
                      "remote_hostname": "Leaf01", "remote_eth0_mac": "02:11:22:33:44:55",
                      "remote_eth1_mac": "", "ztp_log": "", "ifreload_log": "",
                      "failed_yaml": "", "stderr": "", "attempts": [], "host_key_commands": []}
            MONITOR.analyze_switch(row, result)
            self.assertIs(False, row["configuration_observation"]["batch_identity_verified"])
            history = root / "absent-config-history"
            history.mkdir(mode=0o700)
            MONITOR.apply_current_config_sync_authority(row, result, history, None)
            self.assertNotIn("configuration_authority", row)
            row.update(stages=stale_stages, issues=[], overall="success")
            MONITOR.finalize_device(row)
            self.assertNotEqual("success", row["overall"])
            report = {"project": "private-fixture", "scope": "prod", "devices": [row],
                      "generated_at": "2026-09-01T12:00:00+08:00", "since_minutes": 10,
                      "services": {}, "collection_errors": []}
            snapshot = MONITOR.write_report(report, root / "reports", {})
            saved = json.loads((snapshot / "report.json").read_text())["devices"][0]
            self.assertFalse(MONITOR.completion_handoff_device_complete(saved))
            self.assertFalse(HTML.ztp_completed(saved))
            self.assertEqual({}, MONITOR.ready_completion_handoff_reports(report))
            self.assertFalse(any(path.name.endswith(".json") for path in history.rglob("*")))

    def test_server_ufm_unknown_types_cannot_use_switch_completion_even_with_nine_successes(self):
        for kind in ("server", "ufm", "UFM", "server-ufm", "eth_jump", "future-switch", "", None):
            with self.subTest(kind=kind):
                row = self.complete_fixture()
                row["type"] = kind
                for consumer, predicate in (("machine", MONITOR.completion_handoff_device_complete), ("html", HTML.ztp_completed)):
                    with self.subTest(consumer=consumer):
                        self.assertFalse(predicate(row))
                MONITOR.finalize_device(row)
                self.assertNotEqual("success", row["overall"])
        # Independent declared supported switch families retain completion;
        # future types need reviewed inventory/executor contracts, not inference.
        for kind in ("eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"):
            with self.subTest(supported=kind):
                row = self.complete_fixture()
                row["type"] = kind
                MONITOR.finalize_device(row)
                self.assertEqual("success", row["overall"])
                self.assertTrue(MONITOR.completion_handoff_device_complete(row))
                self.assertTrue(HTML.ztp_completed(row))

    def test_spx_post_provision_collection_and_device_scope(self):
        for kind in ("spx", "spx_leaf", "spx_spine"):
            row = {"type":kind}
            self.assertEqual("prod-spx", MONITOR.completion_handoff_group(row))
            self.assertEqual([["bash",str(ROOT/"spectrumX/monitor/cron.sh"),"--prod"]],
                             MONITOR.completion_collection_commands({"devices":[row]}))
        self.assertEqual("prod-ethernet", MONITOR.completion_handoff_group({"type":"eth_spx"}))
        self.assertEqual([], MONITOR.completion_collection_commands(
            {"devices":[{"type":"server_bcm"},{"type":"server_minerva"}]}))

    def test_actual_analyzer_cannot_promote_a_falsy_malformed_identity_mapping(self):
        text = "- set: {}\n"
        result = {"kind": "ok", "returncode": 0, "batch_mode_verified": True, "identity_frame_valid": True,
                  "connected_ip": "192.0.2.1", "remote_hostname": "Leaf01",
                  "remote_eth0_mac": "02:11:22:33:44:55", "remote_eth1_mac": "",
                  "ztp_log": "", "ifreload_log": "", "failed_yaml": "", "stderr": "",
                  "attempts": [], "host_key_commands": [],
                  "live_config_observation": {"kind": "ok", "text": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}}
        for mapping, valid in ((False, False), (None, False), (0, False), ("", False), ([], False), ({}, True)):
            with self.subTest(mapping=mapping), tempfile.TemporaryDirectory() as directory:
                row = self.complete_fixture()
                row.update(candidate_identity=mapping, mac_plain="021122334455", events=[])
                old = copy.deepcopy(row["stages"])
                MONITOR.analyze_switch(row, result)
                with self.subTest(mapping=mapping, phase="own-observation"):
                    self.assertIs(valid, row["configuration_observation"]["batch_identity_verified"])
                row.update(stages=old, issues=[], overall="success")
                MONITOR.finalize_device(row)
                report = {"project": "private-identity-fixture", "scope": "prod", "devices": [row], "services": {},
                          "collection_errors": [], "generated_at": "2026-09-01T12:00:00+08:00", "since_minutes": 10}
                snapshot = MONITOR.write_report(report, Path(directory), {})
                persisted = json.loads((snapshot / "report.json").read_text())["devices"][0]
                with self.subTest(mapping=mapping, phase="machine"):
                    self.assertEqual(valid, MONITOR.completion_handoff_device_complete(persisted))
                with self.subTest(mapping=mapping, phase="html"):
                    self.assertEqual(valid, HTML.ztp_completed(persisted))
                with self.subTest(mapping=mapping, phase="overall"):
                    self.assertEqual(valid, persisted["overall"] == "success")

    def test_real_report_server_or_ufm_completion_claim_cannot_reach_machine_or_html_completion(self):
        for kind in ("server", "ufm"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                row = self.complete_fixture()
                row["type"] = kind
                report = {"project": "private-fixture", "scope": "prod", "devices": [row],
                          "generated_at": "2026-09-01T12:00:00+08:00", "since_minutes": 10,
                          "services": {}, "collection_errors": []}
                snapshot = MONITOR.write_report(report, Path(directory), {})
                saved = json.loads((snapshot / "report.json").read_text())["devices"][0]
                self.assertFalse(MONITOR.completion_handoff_device_complete(saved))
                self.assertFalse(HTML.ztp_completed(saved))
                self.assertEqual({}, MONITOR.ready_completion_handoff_reports(report))

    def test_finalized_second_round_unknown_time_cannot_publish_overall_success(self):
        invalid_times = ("", "not-a-time", "2026-09-01T12:00:00", None, True,
                         "2026-09-01T10:00:00+08:00")
        for name in EXPECTED_NINE_STAGES:
            for invalid in invalid_times:
                with self.subTest(stage=name, timestamp=invalid):
                    row = self.complete_fixture()
                    row.update(ztp_round=2, cycle_started_at="2026-09-01T11:59:00+08:00")
                    for value in row["stages"].values():
                        value["success_index"] = 2
                    row["stages"][name]["timestamp"] = invalid
                    MONITOR.finalize_device(row)
                    self.assertNotEqual("success", row["overall"], "overall must obey the same current nine-stage proof")
                    self.assertFalse(MONITOR.completion_handoff_device_complete(row))
                    self.assertFalse(HTML.ztp_completed(row))

    def test_real_report_unknown_second_round_time_remains_incomplete_then_current_evidence_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            row = self.complete_fixture()
            row.update(ztp_round=2, cycle_started_at="2026-09-01T11:59:00+08:00")
            for value in row["stages"].values():
                value["success_index"] = 2
            row["stages"]["config_apply"]["timestamp"] = ""
            MONITOR.finalize_device(row)
            report = {"project": "private-fixture", "scope": "prod", "devices": [row],
                      "generated_at": "2026-09-01T12:00:00+08:00", "since_minutes": 10,
                      "services": {}, "collection_errors": []}
            snapshot = MONITOR.write_report(report, root, {})
            saved = json.loads((snapshot / "report.json").read_text())["devices"][0]
            self.assertNotEqual("success", saved["overall"])
            self.assertFalse(HTML.ztp_completed(saved))
            self.assertEqual({}, MONITOR.ready_completion_handoff_reports({"scope": "prod", "devices": [saved]}))
            self.assertIn("CURRENT_NINE_STAGE_PROOF_INCOMPLETE", (snapshot / "devices.csv").read_text())
            self.assertIn("CURRENT_NINE_STAGE_PROOF_INCOMPLETE", (snapshot / "report.md").read_text())
            # New independent, comparable source evidence can recover this
            # derived diagnostic; the original negative snapshot is retained.
            saved["stages"]["config_apply"]["timestamp"] = "2026-09-01T12:00:00+08:00"
            MONITOR.finalize_device(saved)
            self.assertEqual("success", saved["overall"])
            self.assertTrue(MONITOR.completion_handoff_device_complete(saved))
            self.assertTrue(HTML.ztp_completed(saved))
            self.assertNotEqual("success", json.loads((snapshot / "report.json").read_text())["devices"][0]["overall"])

    def test_real_snapshot_history_veto_survives_html_and_next_monitor_cycle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            damaged = root / "20260901_115900"
            damaged.mkdir()
            original = b'{"devices":null}\n'
            (damaged / "report.json").write_bytes(original)
            (root / "latest").symlink_to(damaged.name)
            for _ in range(2):
                row = self.complete_fixture()
                previous = MONITOR._previous_report(root)
                MONITOR.assign_ztp_rounds([row], previous)
                MONITOR.assign_stage_success_indices([row], previous)
                MONITOR.finalize_device(row)
                report = {
                    "project": "private-fixture", "scope": "prod",
                    "generated_at": "2026-09-01T12:00:00+08:00",
                    "since_minutes": 10, "services": {}, "devices": [row],
                    "collection_errors": [],
                }
                snapshot = MONITOR.write_report(report, root, {})
                persisted = json.loads((snapshot / "report.json").read_text())
                saved = persisted["devices"][0]
                self.assertIs(saved["round_authority_invalid"], True)
                self.assertFalse(HTML.ztp_completed(saved))
                self.assertEqual({}, MONITOR.ready_completion_handoff_reports(persisted))
                rendered = HTML.render_ztp_status_rows({
                    "available": True, "devices": [saved],
                })
                self.assertIn("Leaf01", rendered)
                self.assertIn("Previous cycle history", rendered)
            self.assertEqual(original, (damaged / "report.json").read_bytes())

    def test_f02_collector_health_classifies_without_ztp_completion(self):
        unavailable = {"available": False, "error": "no ZTP report"}
        self.assertIn("no ZTP report", HTML.render_ztp_status_rows(unavailable))
        self.assertFalse(MONITOR.completion_handoff_device_complete({
            "hostname": "Leaf01", "type": "eth", "ztp_round": 1,
            "overall": "pending", "progress": {"percent": 0},
        }))

        for raw_health, badge in (("OK", "h-ok"), ("Not OK", "h-err")):
            with self.subTest(raw_health=raw_health):
                info = HTML.parse_info_file(
                    "Leaf01",
                    "Switch Type: ETH (VX)\n"
                    "####################################################\n"
                    "# Execute Command: nv show system health\n"
                    "####################################################\n"
                    f"status      {raw_health}\n",
                )
                self.assertEqual(raw_health.lower(), info["health"])
                # v3.1.6 R-027 (guide 8.13 :2223) removed the card; its half is the
                # same row's V2 bucket (OK green, collected Not OK red).
                self.assertIn('data-bucket="%s"' % ("ok" if badge == "h-ok" else "notok"),
                              HTML.render_sw_list_row(info))
                self.assertIn(f'h-badge {badge}', HTML.render_sw_list_row(info))

    def test_html_completion_uses_same_current_nine_stage_proof_as_handoff(self):
        timestamp = "2026-09-01T12:00:00+08:00"
        boundary = "2026-09-01T11:59:00+08:00"
        current = {
            "hostname": "Leaf01", "type": "eth", "ztp_round": 2,
            "cycle_started_at": boundary, "overall": "success",
            "progress": {"done": 9, "total": 9, "percent": 100},
            "stages": {
                name: {
                    "status": "success", "detail": "fixture source receipt",
                    "timestamp": timestamp, "success_index": 2,
                }
                for name in EXPECTED_NINE_STAGES
            },
        }
        self.assertTrue(MONITOR.completion_handoff_device_complete(current))
        self.assertTrue(HTML.ztp_completed(current))

        invalid_generation = json.loads(json.dumps(current))
        invalid_generation["round_authority_invalid"] = True
        invalid_generation["overall"] = "warning"
        self.assertFalse(MONITOR.completion_handoff_device_complete(invalid_generation))
        self.assertFalse(HTML.ztp_completed(invalid_generation))

        invalid_reset = json.loads(json.dumps(current))
        invalid_reset["manual_operation"] = "reset"
        invalid_reset["reset_reboot_observed"] = "false"
        self.assertFalse(MONITOR.completion_handoff_device_complete(invalid_reset))
        self.assertFalse(HTML.ztp_completed(invalid_reset))

        boolean_stage = json.loads(json.dumps(current))
        boolean_stage["ztp_round"] = 1
        for stage in boolean_stage["stages"].values():
            stage["success_index"] = 1
        boolean_stage["stages"]["config_apply"]["success_index"] = True
        self.assertFalse(MONITOR.completion_handoff_device_complete(boolean_stage))
        self.assertFalse(HTML.ztp_completed(boolean_stage))

        skipped = json.loads(json.dumps(current))
        skipped["stages"]["complete"]["status"] = "skipped"
        skipped["overall"] = "running"
        self.assertFalse(MONITOR.completion_handoff_device_complete(skipped))
        self.assertFalse(HTML.ztp_completed(skipped))

        untimed = json.loads(json.dumps(current))
        untimed["stages"]["ssh_keys"]["timestamp"] = ""
        self.assertFalse(MONITOR.completion_handoff_device_complete(untimed))
        self.assertFalse(HTML.ztp_completed(untimed))

        preboundary = json.loads(json.dumps(current))
        preboundary["stages"]["config_apply"]["timestamp"] = (
            "2026-09-01T10:00:00+08:00"
        )
        self.assertFalse(MONITOR.completion_handoff_device_complete(preboundary))
        self.assertFalse(HTML.ztp_completed(preboundary))

        manual_skew = json.loads(json.dumps(current))
        manual_skew.update({
            "trigger_source": "manual_web", "manual_cycle_marker": boundary,
        })
        for stage_value in manual_skew["stages"].values():
            stage_value["timestamp"] = "2026-09-01T11:58:57+08:00"
        self.assertTrue(MONITOR.completion_handoff_device_complete(manual_skew))
        self.assertTrue(HTML.ztp_completed(manual_skew))

        manual_digest = json.loads(json.dumps(current))
        digest = "a" * 64
        manual_digest.update({
            "trigger_source": "manual_web", "manual_cycle_marker": boundary,
            "manual_command_started_at": boundary,
            "manual_command_finished_at": "2026-09-01T11:59:10+08:00",
            "manual_command_ztp_complete": True,
            "manual_command_ztp_log_sha256": digest,
            "ztp_log_sha256": digest, "ztp_log_current_boot": True,
            "ztp_log_stage_names": [
                "network", "version", "config_apply", "ssh_keys", "complete",
            ],
        })
        for name in manual_digest["ztp_log_stage_names"]:
            manual_digest["stages"][name]["timestamp"] = (
                "2026-09-01T11:56:00+08:00"
            )
        manual_digest["stages"]["bootstrap"]["timestamp"] = (
            "2026-09-01T11:59:04+08:00"
        )
        manual_digest["stages"]["config_http"]["timestamp"] = (
            "2026-09-01T11:59:05+08:00"
        )
        self.assertTrue(MONITOR.completion_handoff_device_complete(manual_digest))
        self.assertTrue(HTML.ztp_completed(manual_digest))
        nonboolean_boot = json.loads(json.dumps(manual_digest))
        nonboolean_boot["ztp_log_current_boot"] = "true"
        self.assertFalse(MONITOR.completion_handoff_device_complete(nonboolean_boot))
        self.assertFalse(HTML.ztp_completed(nonboolean_boot))
        bad_digest = json.loads(json.dumps(manual_digest))
        bad_digest["ztp_log_sha256"] = "0" * 64
        self.assertFalse(MONITOR.completion_handoff_device_complete(bad_digest))
        self.assertFalse(HTML.ztp_completed(bad_digest))

        for stage_name, status in (
            ("config_apply", "skipped"),
            ("config_apply", "warning"),
            ("ssh_keys", "skipped"),
            ("ssh_keys", "warning"),
        ):
            with self.subTest(stage=stage_name, status=status):
                not_applied = json.loads(json.dumps(current))
                not_applied["stages"][stage_name]["status"] = status
                self.assertFalse(
                    MONITOR.completion_handoff_device_complete(not_applied),
                )
                self.assertFalse(HTML.ztp_completed(not_applied))

        for stage_name, device_type in (("dhcp", "eth"), ("version", "ib")):
            with self.subTest(legitimate_skip=stage_name):
                allowed = json.loads(json.dumps(current))
                allowed["type"] = device_type
                allowed["stages"][stage_name]["status"] = "skipped"
                self.assertTrue(MONITOR.completion_handoff_device_complete(allowed))
                self.assertTrue(HTML.ztp_completed(allowed))

        sparse = {"ztp_round": 1, "stages": {"complete": {"status": "success"}}}
        self.assertFalse(MONITOR.completion_handoff_device_complete(sparse))
        self.assertFalse(HTML.ztp_completed(sparse))


def runtime_device(hostname: str, *, environment: str = "unknown") -> dict:
    return {
        "hostname": hostname,
        "type": "pending_nvos",
        "environment": environment,
        "platform_family": "nvos",
        "product": "QM9700",
        "serial": "",
        "unbound_identity": True,
        "managed_ztp": True,
        "dynamic_dhcp": True,
        "ip": "192.0.2.90",
        "mac": "02:00:00:00:00:90",
        "lease_state": "active",
        "ztp_round": 1,
        "stages": {},
        "overall": "warning",
        "progress": {"done": 0, "total": 9, "percent": 0},
        "issues": [],
    }


class CompletionStateAuditTests(unittest.TestCase):
    def test_unchanged_group_preserves_its_original_collected_at(self):
        first = dt.datetime(2026, 9, 1, 10, 0, tzinfo=dt.timezone.utc)
        second = dt.datetime(2026, 9, 1, 10, 5, tzinfo=dt.timezone.utc)
        initial = {
            "air-ethernet": (("AIR-Leaf01", "boot-a", "done-a"),),
            "prod-infiniband": (("IB-Leaf01", "boot-b", "done-b"),),
        }
        updated = dict(initial)
        updated["prod-infiniband"] = (("IB-Leaf01", "boot-c", "done-c"),)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            state = root / MONITOR.HANDOFF_STATE_NAME
            with mock.patch.object(MONITOR, "now_local", side_effect=[first, second]):
                MONITOR.persist_completion_handoff_signatures(state, project, initial)
                MONITOR.persist_completion_handoff_signatures(state, project, updated)

            groups = json.loads(state.read_text(encoding="utf-8"))["groups"]
            self.assertEqual(
                first.isoformat(timespec="seconds"),
                groups["air-ethernet"]["collected_at"],
            )
            self.assertEqual(
                second.isoformat(timespec="seconds"),
                groups["prod-infiniband"]["collected_at"],
            )


class AutomaticHandoffNamingTests(unittest.TestCase):
    def test_process_calls_gate_only_automatic_handoff(self):
        timestamp = "2026-09-01T12:00:00+08:00"
        report = {
            "scope": "all",
            "devices": [{
                "hostname": "AIR-Leaf01", "type": "air", "boot_id": "boot-a",
                "ztp_round": 1, "overall": "success",
                "progress": {"done": 9, "total": 9, "percent": 100},
                "stages": {
                    name: {
                        "status": "success", "detail": "fixture source receipt",
                        "timestamp": timestamp, "success_index": 1,
                    }
                    for name in EXPECTED_NINE_STAGES
                },
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            with mock.patch.object(
                MONITOR, "run_completion_handoff_with_gate", return_value=True,
            ) as handoff, mock.patch.object(
                MONITOR, "persist_completion_handoff_signatures",
            ):
                MONITOR.process_ready_completion_handoffs(
                    report, Path("unused"), 60, project,
                    root / MONITOR.HANDOFF_STATE_NAME,
                    {}, {}, {}, 5, monotonic=lambda: 100.0,
                )
        handoff.assert_called_once()

    def test_automatic_gate_explicitly_disables_time_cooldown(self):
        observed = {}

        class FakeGate:
            def __init__(self, *_args, **kwargs):
                observed.update(kwargs)
                self.decision = type("Decision", (), {"allowed": True})()

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def mark_success(self):
                observed["marked"] = True

        with mock.patch.object(MONITOR, "CollectionGate", FakeGate), mock.patch.object(
            MONITOR, "run_completion_handoff", return_value=True,
        ):
            self.assertTrue(MONITOR.run_completion_handoff_with_gate(
                {"scope": "air", "devices": [{"type": "air"}]},
                Path("unused"), 60, Path("/project"), "air-ethernet",
            ))
        self.assertIs(observed["enforce_cooldown"], False)
        self.assertTrue(observed["marked"])


class EnvironmentDisplayTests(unittest.TestCase):
    def test_log_summary_has_separate_air_production_and_unknown_groups(self):
        report = {"devices": [
            {"hostname": "AIR-Leaf01", "type": "pending_eth",
             "environment": "air", "overall": "pending", "progress": {"percent": 0}},
            {"hostname": "IB-Leaf01", "type": "ib",
             "overall": "success", "progress": {"percent": 100}},
            {"hostname": "DISCOVERED", "type": "pending_eth",
             "environment": "unknown", "overall": "warning", "progress": {"percent": 0}},
        ]}
        with mock.patch.object(MONITOR, "log") as logger:
            MONITOR.print_environment_summary(report)
        messages = [str(call.args[0]) for call in logger.call_args_list]
        self.assertEqual(3, len(messages))
        self.assertTrue(any(message.startswith("[STATUS] AIR: 0/1") for message in messages))
        self.assertTrue(any(message.startswith("[STATUS] Production: 1/1") for message in messages))
        self.assertTrue(any(
            message.startswith("[STATUS] Unknown / 未归类: 0/1")
            for message in messages
        ))

    def test_explicit_unknown_renders_in_its_own_ztp_environment(self):
        device = runtime_device("DISCOVERED-NVOS-020000000090")
        self.assertEqual("unknown", HTML.ztp_environment(device))
        rows = HTML.render_ztp_status_rows({
            "available": True,
            "generated_at": "2026-09-01T10:00:00+08:00",
            "devices": [device],
        })
        self.assertIn('data-environment="unknown"', rows)
        self.assertIn("Unknown", rows)
        self.assertIn("DISCOVERED-NVOS-020000000090", rows)

    def test_all_scope_loads_unknown_report_without_leaking_into_prod_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "devices.csv"
            inventory.write_text("hostname,type,template\n", encoding="utf-8")
            run = root / "20260901_100000"
            run.mkdir()
            (run / "report.json").write_text(json.dumps({
                "project": "sample", "scope": "all",
                "generated_at": "2026-09-01T10:00:00+08:00",
                "devices": [runtime_device("DISCOVERED-NVOS-020000000090")],
            }), encoding="utf-8")
            combined = HTML.load_ztp_status(root, inventory, scope="all")
            production = HTML.load_ztp_status(root, inventory, scope="prod")
        self.assertTrue(combined["available"])
        self.assertEqual(
            ["DISCOVERED-NVOS-020000000090"],
            [device["hostname"] for device in combined["devices"]],
        )
        self.assertEqual(
            "2026-09-01T10:00:00+08:00",
            combined["environment_updates"]["unknown"],
        )
        self.assertFalse(production["available"])

    def test_switch_status_places_explicit_unknown_outside_production(self):
        hostname = "DISCOVERED-NVOS-020000000090"
        status = {
            "available": True, "source": "fixture", "project": "sample",
            "generated_at": "2026-09-01T10:00:00+08:00",
            "environment_updates": {
                "unknown": "2026-09-01T10:00:00+08:00",
            },
            "counts": {"warning": 1},
            "devices": [runtime_device(hostname)],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            empty = root / "empty"
            empty.mkdir()
            output = root / "monitor.html"
            with mock.patch.object(
                HTML, "load_ztp_status", return_value=status,
            ), mock.patch.object(
                HTML, "load_dynamic_air_inventory", return_value=[],
            ), mock.patch.multiple(
                HTML,
                generation_lock=partial(HTML.generation_lock, root / ".generate-monitor-html.lock"),
                ETH_INFO_DIR=empty, SPX_LINK_DIR=empty,
                IB_INFO_DIR=empty, IBL_LINK_DIR=empty,
                NV_INFO_DIR=empty, NVL_LINK_DIR=empty,
                P2P_OUTPUT_DIR=empty, OUTPUT=output,
                LOG_FILE=root / "generate-monitor.log",
            ):
                HTML.main("all")

            document = output.read_text(encoding="utf-8")
        # v3.1.6 R-027 (guide 8.13 :2223) removed the card view; the list keeps the
        # same environment split.
        card_panel = document.split('<tbody id="lst-body">', 1)[1].split(
            "</tbody>", 1,
        )[0]
        production = card_panel.split(
            '<tr class="lst-env" data-environment="production"', 1,
        )[1].split(
            '<tr class="lst-env" data-environment="unknown"', 1,
        )[0]
        unknown = card_panel.split(
            '<tr class="lst-env" data-environment="unknown"', 1,
        )[1]
        self.assertNotIn(hostname, production)
        self.assertIn("Unknown (1)", unknown)
        self.assertIn(hostname, unknown)

    def test_release_identity_flows_from_report_to_dashboard_banner(self):
        release_id = "0123456789abcdefabcd"
        release_time = "2026-09-06T12:00:00+08:00"
        report_time = "2026-09-06T12:01:00+08:00"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "devices.csv"
            inventory.write_text("hostname,type,template\n", encoding="utf-8")
            run = root / "20260906_120100"
            run.mkdir()
            device = runtime_device("AIR-EXAMPLE-Leaf01", environment="air")
            (run / "report.json").write_text(json.dumps({
                "project": "sample",
                "scope": "air",
                "release_id": release_id,
                "release_generated_at": release_time,
                "generated_at": report_time,
                "devices": [device],
            }), encoding="utf-8")

            status = HTML.load_ztp_status(root, inventory, scope="air")
            self.assertEqual(release_id, status["release_id"])
            self.assertEqual(release_time, status["release_generated_at"])

            empty = root / "empty"
            empty.mkdir()
            output = root / "monitor.html"
            with mock.patch.object(
                HTML, "load_ztp_status", return_value=status,
            ), mock.patch.object(
                HTML, "load_dynamic_air_inventory", return_value=[],
            ), mock.patch.object(
                HTML, "DISPLAY_TZ", dt.timezone(dt.timedelta(hours=8)),
            ), mock.patch.multiple(
                HTML,
                generation_lock=partial(HTML.generation_lock, root / ".generate-monitor-html.lock"),
                ETH_INFO_DIR=empty, SPX_LINK_DIR=empty,
                IB_INFO_DIR=empty, IBL_LINK_DIR=empty,
                NV_INFO_DIR=empty, NVL_LINK_DIR=empty,
                P2P_OUTPUT_DIR=empty, OUTPUT=output,
                LOG_FILE=root / "generate-monitor.log",
            ):
                HTML.main("air")
            document = output.read_text(encoding="utf-8")
        toolbar = document.split('<div class="ztp-toolbar">', 1)[1].split(
            "</div>", 1,
        )[0]
        self.assertIn(f"Release: <strong>{release_id}</strong>", toolbar)
        self.assertIn("2026-09-06 12:00:00 UTC+08:00", toolbar)

    def test_full_dashboard_emits_stable_sort_protocol_for_ztp_and_link_rows(self):
        class FrozenDateTime(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                value = cls(2026, 9, 8, 12, 0)
                if tz is None:
                    return value
                return value.replace(tzinfo=HTML.DISPLAY_TZ).astimezone(tz)

        status = {
            "available": True,
            "source": "fixture",
            "project": "sample",
            "generated_at": "2026-09-07T14:28:28+08:00",
            "counts": {"pending": 2},
            "devices": [
                {
                    **runtime_device("AIR-h05-oobofoob-leaf10", environment="air"),
                    "type": "air", "ip": "192.0.2.185",
                },
                {
                    **runtime_device("AIR-h05-oobofoob-leaf2", environment="air"),
                    "type": "air", "ip": "192.0.2.177",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            empty = root / "empty"
            empty.mkdir()
            inventory = root / "02-devices_config.csv"
            inventory.write_text("hostname,type,template\nleaf10,eth_spx,tan-leaf\nleaf2,eth_spx,tan-leaf\n")
            spx = root / "eth_spx-link"
            spx.mkdir()
            (spx / "20260907-1428.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,"
                "Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,"
                "PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                "leaf10,swp10,1E-8,0.01,10,2026-09-07,14:28:00,0,0,0,up,leaf2,swp2\n"
                "leaf2,swp2,9E-9,0.001,2,2026-09-07,14:28:00,0,0,0,up,leaf10,swp10\n",
                encoding="utf-8",
            )
            output = root / "monitor.html"
            with mock.patch.object(
                HTML, "load_ztp_status", return_value=status,
            ), mock.patch.object(
                HTML, "load_dynamic_air_inventory", return_value=[],
            ), mock.patch.object(
                HTML, "datetime", FrozenDateTime,
            ), mock.patch.multiple(
                HTML,
                generation_lock=partial(HTML.generation_lock, root / ".generate-monitor-html.lock"),
                DEVICES_CSV=inventory, ETH_LOG=inventory,
                ETH_INFO_DIR=empty, SPX_LINK_DIR=spx,
                IB_INFO_DIR=empty, IBL_LINK_DIR=empty,
                NV_INFO_DIR=empty, NVL_LINK_DIR=empty,
                P2P_OUTPUT_DIR=empty, OUTPUT=output,
                LOG_FILE=root / "generate-monitor.log",
            ):
                HTML.main("all")
            document = output.read_text(encoding="utf-8")

        ztp_body = document.split('<table id="ztp-tbl"', 1)[1].split(
            "</tbody>", 1,
        )[0]
        self.assertLess(
            ztp_body.index("AIR-h05-oobofoob-leaf2"),
            ztp_body.index("AIR-h05-oobofoob-leaf10"),
        )
        self.assertIn(
            'class="ztp-ip-cell" data-sort-kind="ip" '
            'data-sort-value="3221226161" data-sort-missing="false"',
            ztp_body,
        )
        self.assertIn(
            'data-sort-kind="number" data-sort-value="9E-9" '
            'data-sort-missing="false">9E-9</td>',
            document,
        )
        self.assertIn("environment.groups.sort", document)
        self.assertIn("restoreSortState();", document)


class CommittedMiniInventoryReaderWorkflowTests(unittest.TestCase):
    def setUp(self):
        from test_cases.test_project_contracts import mini_inventory_release_fixture
        # This module's legacy loader pops index zero after the real entrypoint
        # inserts tools/, inadvertently removing its production import path.
        # Model the actual entrypoint's established tools namespace explicitly;
        # Native LOAD's foreign-cwd isolated-interpreter cases remain separate.
        old_path = list(sys.path)
        sys.path.insert(0, str(ROOT / "tools"))
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), old_path))
        self.temp = tempfile.TemporaryDirectory(prefix="mini-monitor-html-workflow-")
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name).resolve() / "customer"
        self.parent, self.source, self.selected, self.parent_path = mini_inventory_release_fixture(self.project)
        output = self.project / "99-output-p2p"
        output.mkdir()
        self.topology = output / "independent-air.json"
        self.topology.write_text(json.dumps({"content": {"nodes": {
            name: {"os": "cumulus", "management_interfaces": {"eth0": {"mac_address": mac}}}
            for name, mac in (
                ("AIR-picked-a", "02:00:00:00:00:21"),
                ("AIR-picked-b", "02:00:00:00:00:22"),
                ("AIR-baseline", "02:00:00:00:00:23"),
            )
        }}}), encoding="utf-8")

    def test_real_monitor_and_html_use_same_committed_mini_csv_and_keep_baseline(self):
        devices = MONITOR.read_devices(self.source, "air", air_json=self.topology, dhcp_leases=None)
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                         {device["hostname"] for device in devices})
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology):
            metadata = HTML.load_ztp_inventory(self.source)
            self.assertEqual({"prod-leaf", "air-picked-a", "air-picked-b"}, set(metadata))
            dynamic = HTML.load_dynamic_air_inventory(self.source)
            self.assertEqual(["AIR-baseline"], [device["hostname"] for device in dynamic])

    def test_present_damaged_parent_cannot_be_hidden_as_empty_html_or_full_monitor(self):
        self.parent_path.write_bytes(b'{"release_id":"broken"}\n')
        with self.assertRaises(ValueError):
            MONITOR.read_devices(self.source, "air", air_json=self.topology, dhcp_leases=None)
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology):
            with self.assertRaises(ValueError):
                HTML.load_ztp_inventory(self.source)
            with self.assertRaises(ValueError):
                HTML.load_dynamic_air_inventory(self.source)

    def _offline_args(self):
        args = MONITOR.parser().parse_args([
            str(self.project), "--offline", "--no-ssh", "--scope", "air",
            "--air-json", str(self.topology),
            "--output-dir", str(self.project / "observations"),
        ])
        for attribute in ("dhcp_log", "apache_log", "dhcp_leases"):
            path = self.project / (attribute + ".txt")
            path.write_bytes(b"")
            setattr(args, attribute, path)
        return args

    def test_real_monitor_report_html_bound_selected_authority_and_mutable_report_namespace(self):
        args = self._offline_args()
        report_path = MONITOR.monitor_once(args, self.project)
        report = json.loads((report_path / "report.json").read_text())
        self.assertEqual(self.parent["release_id"], report["release_id"])
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                         {device["hostname"] for device in report["devices"]})
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology):
            status = HTML.load_ztp_status(args.output_dir, self.source, scope="air")
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                         {device["hostname"] for device in status["devices"]})
        self.assertEqual(3, sum(status["counts"].values()))

    def test_late_selected_csv_rebind_cannot_publish_new_report_or_be_hidden_by_html(self):
        args = self._offline_args()
        original = MONITOR.read_tail
        changed = []
        def rebind_after_targets(path):
            if not changed:
                held = self.selected.with_suffix(".held.csv")
                self.selected.rename(held)
                self.selected.write_bytes(held.read_bytes())
                self.selected.chmod(0o600)
                changed.append(held)
            return original(path)
        with mock.patch.object(MONITOR, "read_tail", side_effect=rebind_after_targets):
            with self.assertRaisesRegex(ValueError, "inventory.*changed|authority.*changed"):
                MONITOR.monitor_once(args, self.project)
        self.assertEqual(1, len(changed))
        self.assertFalse(list(args.output_dir.glob("*/report.json")))
        original_dynamic = HTML.dynamic_air_devices
        def drift_while_topology(*positional, **options):
            devices = original_dynamic(*positional, **options)
            self.selected.write_bytes(self.selected.read_bytes() + b"\n")
            return devices
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology), \
                mock.patch.object(HTML, "dynamic_air_devices", side_effect=drift_while_topology):
            with self.assertRaises(ValueError):
                HTML.load_dynamic_air_inventory(self.source)

    def test_runtime_topology_identity_qualified_bcm_kept_unknown_ufm_is_diagnostic_not_target(self):
        topology = json.loads(self.topology.read_text())
        topology["content"]["nodes"]["bcm-server"] = {
            "os": "ubuntu2404", "management_interfaces": {
                "eth0": {"mac_address": "02:00:00:00:00:41"}},
        }
        topology["content"]["nodes"]["ufm-server"] = {
            "os": "ubuntu2404", "management_interfaces": {
                "eth0": {"mac_address": "02:00:00:00:00:42"}},
        }
        self.topology.write_text(json.dumps(topology))
        bcm = runtime_device("AIR-DISCOVERED-CUMULUS-020000000041", environment="air")
        bcm.update(type="pending_eth", platform_family="cumulus", managed_ztp=True,
                   mac="02:00:00:00:00:41", mac_plain="020000000041")
        bcm["stages"] = {name: {"status": "pending", "detail": "", "timestamp": "", "success_index": 0}
                         for name in ("dhcp", "bootstrap", "config_http", "ssh", "network", "version",
                                      "config_apply", "ssh_keys", "complete")}
        ufm = runtime_device("AIR-UNKNOWN-UNKNOWN-020000000042", environment="air")
        ufm.update(type="unknown", platform_family="unknown", managed_ztp=False,
                   mac="02:00:00:00:00:42", mac_plain="020000000042")
        # DEV F02 (e4d38ce) admits DHCP runtime identities only for a DHCP-enabled
        # release, so this independent parent is resealed in enabled mode first.
        global_path = self.project / "01-global.yaml"
        global_path.write_bytes(global_path.read_bytes().replace(b"status: disabled", b"status: enabled"))
        parent = dict(self.parent)
        parent["dhcp_status"] = "enabled"
        parent["components"] = {"dhcp": {"release_id": "independent-dhcp", "manifest_sha256": "0" * 64}}
        parent["inputs"] = {**parent["inputs"], "global": hashlib.sha256(global_path.read_bytes()).hexdigest()}
        self._seal_parent(parent)
        args = self._offline_args()
        with mock.patch.object(MONITOR, "runtime_unknown_devices", return_value=[bcm, ufm]):
            output = MONITOR.monitor_once(args, self.project)
        report = json.loads((output / "report.json").read_text())
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline", bcm["hostname"]},
                         {device["hostname"] for device in report["devices"]})
        self.assertEqual([ufm["hostname"]], [device["hostname"] for device in report["runtime_diagnostics"]])
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology):
            status = HTML.load_ztp_status(args.output_dir, self.source, scope="air")
        self.assertEqual(4, sum(status["counts"].values()))
        self.assertIn(bcm["hostname"], {device["hostname"] for device in status["devices"]})
        self.assertEqual([ufm["hostname"]], [device["hostname"] for device in status["runtime_diagnostics"]])
        diagnostics_html = HTML.render_runtime_inventory_diagnostics(status)
        self.assertIn(ufm["hostname"], diagnostics_html)
        self.assertIn("Excluded from Main ZTP Progress", diagnostics_html)
        self.assertNotIn(bcm["hostname"], diagnostics_html)

    def test_real_load_parent_commit_then_monitor_report_and_html_never_read_full_air_source(self):
        from test_cases.test_load_release_transaction import LOAD
        self.parent_path.unlink()
        candidate = LOAD.prepare_current_release(self.project, self.parent)
        try:
            self.assertEqual(self.parent_path, LOAD.commit_prepared_release(candidate))
        finally:
            LOAD.discard_prepared_release(candidate)
        args = self._offline_args()
        output = MONITOR.monitor_once(args, self.project)
        self.assertTrue((output / "report.json").is_file())
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology):
            status = HTML.load_ztp_status(args.output_dir, self.source, scope="air")
            self.assertEqual(["AIR-picked-a", "AIR-picked-b"], HTML.read_host_csv(self.source, {"air"}))
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                         {device["hostname"] for device in status["devices"]})
        self.assertEqual(3, sum(status["counts"].values()))

    def test_runtime_bcm_admission_requires_one_topology_eth0_mac_and_cumulus_identity(self):
        from tools.project_contract import topology_qualified_runtime_air_device
        device = {"unbound_identity": True, "managed_ztp": True,
                  "platform_family": "cumulus", "mac": "02:00:00:00:00:23"}
        self.assertTrue(topology_qualified_runtime_air_device(device, self.topology))
        for update in ({"platform_family": "unknown"}, {"managed_ztp": False},
                       {"mac": "02:00:00:00:00:ff"}, {"unbound_identity": False}):
            with self.subTest(update=update):
                self.assertFalse(topology_qualified_runtime_air_device({**device, **update}, self.topology))
        topology = json.loads(self.topology.read_text())
        topology["content"]["nodes"]["independent-duplicate-bcm"] = topology["content"]["nodes"]["AIR-baseline"]
        self.topology.write_text(json.dumps(topology))
        self.assertFalse(topology_qualified_runtime_air_device(device, self.topology))

    def test_report_publication_late_parent_rebind_keeps_hold_evidence_and_old_latest(self):
        import os
        args = self._offline_args()
        first = MONITOR.monitor_once(args, self.project)
        latest_before = os.readlink(args.output_dir / "latest")
        first_bytes = (first / "report.json").read_bytes()
        original = MONITOR.render_markdown
        held = self.parent_path.with_name("independent-held-parent.json")
        def rebind_after_report_stage(report):
            self.parent_path.rename(held)
            self.parent_path.write_bytes(held.read_bytes())
            return original(report)
        with mock.patch.object(MONITOR, "render_markdown", side_effect=rebind_after_report_stage):
            with self.assertRaisesRegex(ValueError, "inventory.*changed|authority.*changed"):
                MONITOR.monitor_once(args, self.project)
        self.assertEqual(latest_before, os.readlink(args.output_dir / "latest"))
        self.assertEqual(first_bytes, (first / "report.json").read_bytes())
        later_reports = sorted({path.resolve() for path in args.output_dir.glob("*/report.json")
                                if path.parent.resolve() != first.resolve()})
        self.assertEqual(1, len(later_reports))
        self.assertEqual("HOLD", json.loads(later_reports[0].read_text())["publication_state"])
        self.assertTrue(held.is_file(), "old parent authority evidence must remain")

    def _seal_parent(self, parent):
        import hashlib
        keys = ("project", "deployment_scope", "switch_scope", "inputs", "input_sources",
                "dhcp_status", "components", "inventory")
        if "generated_inputs" in parent:
            keys += ("generated_inputs",)
        parent["release_id"] = hashlib.sha256(json.dumps(
            {key: parent[key] for key in keys}, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        ).encode()).hexdigest()[:20]
        self.parent_path.write_text(json.dumps(parent) + "\n")

    def test_nonmini_committed_full_source_keeps_all_air_and_baseline(self):
        parent = {key: value for key, value in self.parent.items() if key != "generated_inputs"}
        parent["inventory"] = [*parent["inventory"],
            {"hostname": "AIR-omitted-a", "type": "air", "eth0_mac": "020000000031"},
            {"hostname": "AIR-omitted-b", "type": "air", "eth0_mac": "020000000032"},
        ]
        self._seal_parent(parent)
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-omitted-a", "AIR-omitted-b", "AIR-baseline"},
                         {device["hostname"] for device in MONITOR.read_devices(
                             self.source, "air", air_json=self.topology, dhcp_leases=None)})
        self.assertEqual(["AIR-picked-a", "AIR-picked-b", "AIR-omitted-a", "AIR-omitted-b"],
                         HTML.read_host_csv(self.source, {"air"}))

    def test_new_current_generation_rejects_stale_report_before_new_cycle(self):
        args = self._offline_args()
        MONITOR.monitor_once(args, self.project)
        parent = dict(self.parent)
        parent["inventory"] = [{**record, "independent_generation": "B"} for record in parent["inventory"]]
        self._seal_parent(parent)
        self.assertNotEqual(self.parent["release_id"], parent["release_id"])
        with mock.patch.object(HTML, "DEVICES_CSV", self.source), \
                mock.patch.object(HTML, "ACTIVE_AIR_JSON", self.topology):
            old = HTML.load_ztp_status(args.output_dir, self.source, scope="air")
            self.assertFalse(old["available"])
            self.assertEqual({}, old["counts"])
            MONITOR.monitor_once(args, self.project)
            new = HTML.load_ztp_status(args.output_dir, self.source, scope="air")
        self.assertEqual(parent["release_id"], new["release_id"])
        self.assertEqual(3, sum(new["counts"].values()))

    def test_html_build_late_leaf_rebind_keeps_existing_page_before_atomic_publish(self):
        output = self.project / "independent-monitor.html"
        output.write_bytes(b"old independently qualified page\n")
        empty = self.project / "empty"
        empty.mkdir()
        held = self.selected.with_name("held-effective.csv")
        def build(*_args, **_options):  # DEV build_html also takes version_targets/planned_ports keywords
            self.selected.rename(held)
            self.selected.write_bytes(held.read_bytes())
            self.selected.chmod(0o600)
            return "unqualified new page"
        with mock.patch.multiple(HTML,
                DEVICES_CSV=self.source, ETH_LOG=self.source, IB_LOG=self.source, NV_LOG=self.source,
                ACTIVE_AIR_JSON=self.topology, ETH_INFO_DIR=empty, SPX_LINK_DIR=empty,
                IB_INFO_DIR=empty, IBL_LINK_DIR=empty, NV_INFO_DIR=empty, NVL_LINK_DIR=empty,
                P2P_OUTPUT_DIR=empty, OUTPUT=output, LOG_FILE=self.project / "html-diagnostic.log"), \
                mock.patch.object(HTML, "load_ztp_status", return_value={"available": False}), \
                mock.patch.object(HTML, "build_html", side_effect=build):
            # DEV has no render_ufm_evidence_panel (retired with the UFM panel in v3.1.6).
            with self.assertRaisesRegex(ValueError, "inventory.*changed|authority.*changed"):
                HTML._generate_monitor_html("air")
        self.assertEqual(b"old independently qualified page\n", output.read_bytes())
        self.assertTrue(held.is_file())


if __name__ == "__main__":
    unittest.main()
