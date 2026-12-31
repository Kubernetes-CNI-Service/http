#!/usr/bin/env python3
"""Contracts for type-scoped ZTP-to-Switch collection handoff."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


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
    "ztp_group_handoff_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
)
GATE = load_module(
    "ztp_group_handoff_gate", ROOT / "monitor/tools/switch_collection_gate.py",
)
WORKER = load_module(
    "ztp_group_handoff_worker", ROOT / "monitor/switch-collection-worker.py",
)

EXPECTED_NINE_STAGES = (
    "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
    "config_apply", "ssh_keys", "complete",
)


def device(hostname: str, device_type: str, percent: int = 100, **extra):
    completed = percent == 100
    timestamp = "2026-09-01T12:00:00+08:00" if completed else ""
    value = {
        "hostname": hostname,
        "type": device_type,
        "boot_id": f"boot-{hostname}",
        "ztp_round": 1,
        "overall": "success" if completed else "running",
        "progress": {"done": 9 if completed else 0, "total": 9, "percent": percent},
        "stages": {
            name: {
                "status": "success" if completed else "pending",
                "detail": "fixture source receipt", "timestamp": timestamp,
                "success_index": 1 if completed else 0,
            }
            for name in EXPECTED_NINE_STAGES
        },
        "issues": [],
    }
    value.update(extra)
    return value


def round_device(
    hostname: str, device_type: str, *, round_index: int = 2,
    complete_status: str = "success", cycle_started_at: str = "2026-09-01T11:59:00+08:00",
    stage_timestamp: str = "2026-09-01T12:00:00+08:00",
    stage_statuses: dict[str, str] | None = None,
) -> dict:
    """Independent nine-stage report fixture; never derive expectations from code."""
    value = {
        "hostname": hostname,
        "type": device_type,
        "boot_id": f"boot-{hostname}",
        "ztp_round": round_index,
        "cycle_started_at": cycle_started_at,
        "stages": {
            name: {
                "status": complete_status if name == "complete" else "success",
                "detail": "fixture source receipt",
                "timestamp": stage_timestamp,
                "success_index": round_index,
            }
            for name in EXPECTED_NINE_STAGES
        },
        "issues": [],
    }
    for name, status in (stage_statuses or {}).items():
        if name not in EXPECTED_NINE_STAGES:
            raise ValueError(f"unknown fixture stage: {name}")
        value["stages"][name]["status"] = status
    MONITOR.finalize_device(value)
    return value


def forged_manual_boot_evidence_device() -> dict:
    """An otherwise complete second-round report with a non-boolean boot claim."""
    boundary = "2026-09-01T11:59:00+08:00"
    digest = "a" * 64
    row = round_device(
        "Leaf01", "eth", stage_timestamp="2026-09-01T11:56:00+08:00",
    )
    row.update({
        "trigger_source": "manual_web", "manual_cycle_marker": boundary,
        "manual_command_started_at": boundary,
        "manual_command_finished_at": "2026-09-01T11:59:10+08:00",
        "manual_command_ztp_complete": True,
        "manual_command_ztp_log_sha256": digest,
        "ztp_log_sha256": digest,
        "ztp_log_current_boot": "true",
        "ztp_log_stage_names": list(EXPECTED_NINE_STAGES),
    })
    row["stages"]["bootstrap"]["timestamp"] = "2026-09-01T11:59:04+08:00"
    row["stages"]["config_http"]["timestamp"] = "2026-09-01T11:59:05+08:00"
    return row


def forged_reset_reboot_device() -> dict:
    """A reset report whose apparent reboot proof is a truthy string."""
    boundary = "2026-09-01T11:59:00+08:00"
    row = round_device("Leaf01", "eth")
    row.update({
        "trigger_source": "manual_reset_cli", "manual_operation": "reset",
        "manual_cycle_marker": boundary,
        "reset_reboot_observed": "false",
    })
    return row


def forged_future_previous_receipt_device(index: object = 2) -> dict:
    """A prior round-one snapshot cannot carry a future or noninteger receipt."""
    row = round_device(
        "Leaf01", "eth", stage_statuses={"config_apply": "pending"},
    )
    for stage in row["stages"].values():
        stage["success_index"] = 0
    previous = {"devices": [{
        "hostname": "Leaf01", "ztp_round": 1,
        "stages": {
            "config_apply": {
                "status": "success", "detail": "forged future receipt",
                "timestamp": "2026-09-01T12:00:00+08:00",
                "success_index": index,
            },
        },
    }]}
    MONITOR.assign_stage_success_indices([row], previous)
    MONITOR.finalize_device(row)
    return row


def forged_previous_round_device(round_value: object = "2") -> dict:
    """A malformed persisted generation cannot become current authority."""
    row = round_device("Leaf01", "eth")
    previous = {"devices": [{
        "hostname": "Leaf01", "ztp_round": round_value,
        "boot_id": row["boot_id"],
        "cycle_started_at": row["cycle_started_at"],
        "stages": row["stages"],
    }]}
    MONITOR.assign_ztp_rounds([row], previous)
    MONITOR.finalize_device(row)
    return row


def forged_previous_authority_flag_device(flag: object = 1) -> dict:
    """A persisted non-boolean authority flag cannot certify a cycle."""
    row = round_device("Leaf01", "eth")
    previous = {"devices": [{
        "hostname": "Leaf01", "ztp_round": 2,
        "boot_id": row["boot_id"],
        "cycle_started_at": row["cycle_started_at"],
        "round_authority_invalid": flag,
        "stages": row["stages"],
    }]}
    MONITOR.assign_ztp_rounds([row], previous)
    MONITOR.finalize_device(row)
    return row


def forged_previous_reset_receipt_device(index: object = "invalid") -> dict:
    """A malformed previous reset completion cannot mint a new authority."""
    row = round_device("Leaf01", "eth", round_index=1)
    previous = {"devices": [{
        "hostname": "Leaf01", "ztp_round": 1,
        "boot_id": "old-boot", "trigger_source": "manual_reset_cli",
        "manual_operation": "reset",
        "stages": {"complete": {
            "status": "success", "timestamp": "2026-09-01T10:00:00+08:00",
            "success_index": index,
        }},
    }]}
    MONITOR.assign_ztp_rounds([row], previous)
    MONITOR.finalize_device(row)
    return row


def forged_previous_stage_container_device(stages: object = None) -> dict:
    """A malformed persisted stage container is not cycle authority."""
    row = round_device("Leaf01", "eth", round_index=1)
    previous = {"devices": [{
        "hostname": "Leaf01", "ztp_round": 1,
        "boot_id": "old-boot", "stages": stages,
    }]}
    MONITOR.assign_ztp_rounds([row], previous)
    MONITOR.finalize_device(row)
    return row


def forged_previous_completion_container_device(complete: object = None) -> dict:
    """A malformed persisted completion cannot certify a prior cycle."""
    row = round_device("Leaf01", "eth", round_index=1)
    previous = {"devices": [{
        "hostname": "Leaf01", "ztp_round": 1,
        "boot_id": "old-boot", "stages": {"complete": complete},
    }]}
    MONITOR.assign_ztp_rounds([row], previous)
    MONITOR.finalize_device(row)
    return row


def invalid_previous_report_device(previous: object) -> dict:
    """Unknown/conflicting stored history must not restart at a trusted round one."""
    row = round_device("Leaf01", "eth", round_index=1)
    MONITOR.assign_ztp_rounds([row], previous)
    MONITOR.assign_stage_success_indices([row], previous)
    MONITOR.finalize_device(row)
    return row


class CurrentRoundCompletionTests(unittest.TestCase):
    def test_invalid_previous_report_is_not_fresh_generation_authority(self):
        ambiguous = {"devices": [
            {"hostname": "Leaf01", "ztp_round": 1},
            {"hostname": "leaf01", "ztp_round": 2},
        ]}
        for previous in (0, [], "invalid", {}, {"devices": None},
                         {"devices": {}}, {"devices": [None]},
                         {"devices": [{"hostname": 123}]}, ambiguous):
            with self.subTest(previous=previous):
                row = invalid_previous_report_device(previous)
                self.assertIs(row.get("round_authority_invalid"), True)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual({}, MONITOR.ready_completion_handoff_reports(
                    {"scope": "prod", "devices": [row]},
                ))
                self.assertTrue(any(
                    isinstance(issue, dict)
                    and issue.get("code") == "PREVIOUS_CYCLE_AUTHORITY_INVALID"
                    for issue in row["issues"]
                ))
                next_row = invalid_previous_report_device({"devices": [row]})
                self.assertIs(next_row.get("round_authority_invalid"), True)

        for genesis in (None, {"devices": []}):
            with self.subTest(genesis=genesis):
                row = invalid_previous_report_device(genesis)
                self.assertEqual("success", row["overall"])
                self.assertEqual(["prod-ethernet"], list(
                    MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                ))

    def test_existing_unreadable_snapshot_is_not_missing_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshot = root / "20260901_120000"
            snapshot.mkdir()
            (root / "latest").symlink_to(snapshot.name)
            for raw in ("{broken", "[]", "0", "{}"):
                with self.subTest(raw=raw):
                    (snapshot / "report.json").write_text(raw, encoding="utf-8")
                    loaded = MONITOR._previous_report(root)
                    self.assertIsNotNone(loaded)
                    row = invalid_previous_report_device(loaded)
                    self.assertIs(row.get("round_authority_invalid"), True)
                    self.assertEqual({}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ))
            (snapshot / "report.json").unlink()
            self.assertIsNotNone(MONITOR._previous_report(root))
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(MONITOR._previous_report(Path(directory)))

    def test_history_veto_is_rendered_and_survives_real_snapshot_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            broken = root / "20260901_120000"
            broken.mkdir()
            broken_bytes = '{"devices":null}\n'
            (broken / "report.json").write_text(broken_bytes, encoding="utf-8")
            (root / "latest").symlink_to(broken.name)
            row = invalid_previous_report_device(MONITOR._previous_report(root))
            for poll in range(2):
                row.update({"ip": "192.0.2.1", "mac": "02:11:22:33:44:55"})
                report = {
                    "project": "private-fixture", "generated_at": "2026-09-01T12:00:00+08:00",
                    "since_minutes": 10, "services": {}, "devices": [row],
                    "collection_errors": [],
                }
                snapshot = MONITOR.write_report(report, root, {})
                self.assertIn("PREVIOUS_CYCLE_AUTHORITY_INVALID",
                              (snapshot / "devices.csv").read_text(encoding="utf-8"))
                self.assertIn("Previous cycle history",
                              (snapshot / "report.md").read_text(encoding="utf-8"))
                saved = MONITOR._previous_report(root)
                self.assertIs(saved["devices"][0]["round_authority_invalid"], True)
                row = invalid_previous_report_device(saved)
                self.assertEqual({}, MONITOR.ready_completion_handoff_reports(
                    {"scope": "prod", "devices": [row]},
                ))
            self.assertEqual(broken_bytes,
                             (broken / "report.json").read_text(encoding="utf-8"))

    def test_identity_veto_flags_require_explicit_boolean_false_when_present(self):
        for flag in ("unbound_identity", "identity_pending", "promotion_pending"):
            for value in (True, 0, "", None, [], {}):
                with self.subTest(flag=flag, value=value):
                    row = round_device("Leaf01", "eth")
                    row[flag] = value
                    MONITOR.finalize_device(row)
                    self.assertNotEqual("success", row["overall"])
                    if value is not True:
                        diagnostics = [
                            issue for issue in row["issues"]
                            if issue.get("code") == "AUTHORITY_VETO_INVALID"
                        ]
                        self.assertEqual(1, len(diagnostics))
                        self.assertIn(flag, diagnostics[0]["message"])
                        MONITOR.finalize_device(row)
                        self.assertEqual(1, sum(
                            issue.get("code") == "AUTHORITY_VETO_INVALID"
                            for issue in row["issues"]
                        ))
                    self.assertEqual({}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ))
            row = round_device("Leaf01", "eth")
            row[flag] = False
            MONITOR.finalize_device(row)
            self.assertEqual("success", row["overall"])
            self.assertEqual(["prod-ethernet"], list(
                MONITOR.ready_completion_handoff_reports(
                    {"scope": "prod", "devices": [row]},
                ),
            ))

    def test_unapplied_config_and_missing_key_do_not_count_as_completed_stages(self):
        for stage_name, status in (
            ("config_apply", "skipped"),
            ("config_apply", "warning"),
            ("ssh_keys", "skipped"),
            ("ssh_keys", "warning"),
        ):
            with self.subTest(stage=stage_name, status=status):
                row = round_device(
                    "Leaf01", "eth", stage_statuses={stage_name: status},
                )
                self.assertEqual(8, row["progress"]["done"])
                self.assertEqual(89, row["progress"]["percent"])
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_deliberate_dhcp_and_version_skips_preserve_nine_stage_handoff(self):
        for device_type, skipped, expected_group in (
            ("eth", "dhcp", "prod-ethernet"),
            ("ib", "version", "prod-infiniband"),
        ):
            with self.subTest(device_type=device_type, skipped=skipped):
                row = round_device(
                    "Leaf01", device_type, stage_statuses={skipped: "skipped"},
                )
                self.assertEqual(9, row["progress"]["done"])
                self.assertEqual(100, row["progress"]["percent"])
                self.assertEqual("success", row["overall"])
                self.assertEqual(
                    [expected_group],
                    list(MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    )),
                )

    def test_complete_skipped_cannot_promote_handoff_despite_100_percent(self):
        row = round_device("Leaf01", "eth", complete_status="skipped")
        self.assertEqual(100, row["progress"]["percent"])
        self.assertEqual("running", row["overall"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            ),
        )

    def test_malformed_current_round_index_cannot_crash_or_promote(self):
        row = round_device("Leaf01", "eth")
        row["stages"]["config_apply"]["success_index"] = "not-an-integer"
        MONITOR.finalize_device(row)
        self.assertEqual(8, row["progress"]["done"])
        self.assertNotEqual("success", row["overall"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            ),
        )

    def test_boolean_round_or_stage_index_cannot_promote(self):
        for forged_field in ("ztp_round", "config_apply.success_index"):
            with self.subTest(forged_field=forged_field):
                row = round_device("Leaf01", "eth", round_index=1)
                if forged_field == "ztp_round":
                    row["ztp_round"] = True
                else:
                    row["stages"]["config_apply"]["success_index"] = True
                MONITOR.finalize_device(row)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_second_round_without_comparable_boundary_cannot_index_stages(self):
        row = round_device(
            "Leaf01", "eth", cycle_started_at="", stage_timestamp="",
        )
        for stage_value in row["stages"].values():
            stage_value["success_index"] = 0
        MONITOR.assign_stage_success_indices([row], None)
        MONITOR.finalize_device(row)
        self.assertEqual(
            0, row["progress"]["done"],
            "round 2 cannot infer a fresh success from missing timestamps",
        )
        self.assertNotEqual("success", row["overall"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            ),
        )

    def test_second_round_forged_index_without_timestamp_cannot_handoff(self):
        row = round_device("Leaf01", "eth", stage_timestamp="")
        self.assertEqual(100, row["progress"]["percent"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            ),
        )

    def test_second_round_preboundary_stage_with_forged_index_cannot_handoff(self):
        row = round_device("Leaf01", "eth")
        row["stages"]["config_apply"]["timestamp"] = "2026-09-01T10:00:00+08:00"
        self.assertEqual(100, row["progress"]["percent"])
        self.assertEqual("success", row["overall"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            ),
        )

    def test_accepted_manual_three_second_clock_skew_still_handoffs(self):
        boundary = "2026-09-01T11:59:00+08:00"
        row = round_device(
            "Leaf01", "eth", stage_timestamp="2026-09-01T11:58:57+08:00",
        )
        row.update({
            "trigger_source": "manual_web", "manual_cycle_marker": boundary,
        })
        previous = {"devices": [{
            "hostname": "Leaf01", "ztp_round": 1,
            "stages": {
                name: {
                    "status": "success", "detail": "old source receipt",
                    "timestamp": "2026-09-01T10:00:00+08:00", "success_index": 1,
                }
                for name in EXPECTED_NINE_STAGES
            },
        }]}
        for stage_value in row["stages"].values():
            stage_value["success_index"] = 0
        MONITOR.assign_stage_success_indices([row], previous)
        MONITOR.finalize_device(row)
        self.assertTrue(all(
            stage_value["success_index"] == 2
            for stage_value in row["stages"].values()
        ))
        self.assertEqual(
            ["prod-ethernet"],
            list(MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            )),
        )

    def test_exact_manual_log_digest_allows_minutes_of_device_clock_skew(self):
        boundary = "2026-09-01T11:59:00+08:00"
        digest = "a" * 64
        row = round_device(
            "Leaf01", "eth", stage_timestamp="2026-09-01T11:56:00+08:00",
        )
        row.update({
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
        row["stages"]["bootstrap"]["timestamp"] = "2026-09-01T11:59:04+08:00"
        row["stages"]["config_http"]["timestamp"] = "2026-09-01T11:59:05+08:00"
        row["stages"]["ssh"]["timestamp"] = "2026-09-01T11:59:06+08:00"
        previous = {"devices": [{
            "hostname": "Leaf01", "ztp_round": 1,
            "stages": {
                name: {
                    "status": "success", "detail": "old source receipt",
                    "timestamp": "2026-09-01T10:00:00+08:00", "success_index": 1,
                }
                for name in EXPECTED_NINE_STAGES
            },
        }]}
        for stage_value in row["stages"].values():
            stage_value["success_index"] = 0
        MONITOR.assign_stage_success_indices([row], previous)
        MONITOR.finalize_device(row)
        self.assertTrue(all(
            stage_value["success_index"] == 2
            for stage_value in row["stages"].values()
        ))
        self.assertEqual(
            ["prod-ethernet"],
            list(MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            )),
        )

        wrong_digest = json.loads(json.dumps(row))
        wrong_digest["ztp_log_sha256"] = "0" * 64
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [wrong_digest]},
            ),
        )

    def test_non_boolean_current_boot_claim_cannot_advance_old_stages(self):
        row = forged_manual_boot_evidence_device()
        for stage in row["stages"].values():
            stage["success_index"] = 0
        previous = {"devices": [{
            "hostname": "Leaf01", "ztp_round": 1,
            "stages": {
                name: {
                    "status": "success", "detail": "old source receipt",
                    "timestamp": "2026-09-01T10:00:00+08:00",
                    "success_index": 1,
                }
                for name in EXPECTED_NINE_STAGES
            },
        }]}
        MONITOR.assign_stage_success_indices([row], previous)
        MONITOR.finalize_device(row)
        self.assertNotEqual(2, row["stages"]["config_apply"]["success_index"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            ),
        )

    def test_non_boolean_reset_reboot_claim_cannot_advance_or_handoff(self):
        row = forged_reset_reboot_device()
        for stage in row["stages"].values():
            stage["success_index"] = 0
        previous = {"devices": [{
            "hostname": "Leaf01", "ztp_round": 1,
            "stages": {
                name: {
                    "status": "success", "detail": "old source receipt",
                    "timestamp": "2026-09-01T10:00:00+08:00",
                    "success_index": 1,
                }
                for name in EXPECTED_NINE_STAGES
            },
        }]}
        MONITOR.assign_stage_success_indices([row], previous)
        MONITOR.finalize_device(row)
        self.assertNotEqual(2, row["stages"]["complete"]["success_index"])
        self.assertEqual(
            {}, MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [forged_reset_reboot_device()]},
            ),
        )

    def test_prior_snapshot_future_index_cannot_promote_pending_stage(self):
        for index in (2, "2", True):
            with self.subTest(index=index):
                row = forged_future_previous_receipt_device(index)
                self.assertNotEqual(2, row["stages"]["config_apply"]["success_index"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_malformed_previous_generation_cannot_promote_or_handoff(self):
        for prior_round in ("2", True):
            with self.subTest(prior_round=prior_round):
                row = forged_previous_round_device(prior_round)
                self.assertIs(row.get("round_authority_invalid"), True)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )
                next_row = round_device("Leaf01", "eth")
                MONITOR.assign_ztp_rounds([next_row], {"devices": [row]})
                MONITOR.finalize_device(next_row)
                self.assertIs(next_row.get("round_authority_invalid"), True)
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [next_row]},
                    ),
                )

    def test_malformed_previous_reset_receipt_cannot_promote_or_handoff(self):
        for index in ("invalid", True, 2):
            with self.subTest(index=index):
                row = forged_previous_reset_receipt_device(index)
                self.assertIs(row.get("round_authority_invalid"), True)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_nonboolean_previous_authority_flag_cannot_promote_or_handoff(self):
        for flag in (1, "false", None):
            with self.subTest(flag=flag):
                row = forged_previous_authority_flag_device(flag)
                self.assertIs(row.get("round_authority_invalid"), True)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_current_nonboolean_authority_flag_cannot_complete_or_handoff(self):
        for flag in (0, "", None):
            with self.subTest(flag=flag):
                row = round_device("Leaf01", "eth")
                row["round_authority_invalid"] = flag
                MONITOR.finalize_device(row)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

        valid = round_device("Leaf01", "eth")
        valid["round_authority_invalid"] = False
        MONITOR.finalize_device(valid)
        self.assertEqual("success", valid["overall"])
        self.assertEqual(
            ["prod-ethernet"],
            list(MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [valid]},
            )),
        )

    def test_malformed_persisted_stage_container_cannot_promote_or_handoff(self):
        for stages in (None, []):
            with self.subTest(stages=stages):
                row = forged_previous_stage_container_device(stages)
                self.assertIs(row.get("round_authority_invalid"), True)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_malformed_persisted_completion_container_cannot_promote_or_handoff(self):
        for complete in (None, []):
            with self.subTest(complete=complete):
                row = forged_previous_completion_container_device(complete)
                self.assertIs(row.get("round_authority_invalid"), True)
                self.assertNotEqual("success", row["overall"])
                self.assertEqual(
                    {}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]},
                    ),
                )

    def test_reset_log_bundle_cannot_promote_untimed_second_round_stages(self):
        boundary = "2026-09-01T11:59:00+08:00"
        row = round_device("Leaf01", "eth", stage_timestamp="")
        for stage_value in row["stages"].values():
            stage_value["success_index"] = 0
        row.update({
            "trigger_source": "manual_reset_cli",
            "manual_operation": "reset",
            "manual_cycle_marker": boundary,
            "reset_reboot_observed": True,
            "ztp_log_mtime": boundary,
            "ztp_log_current_boot": True,
            "ztp_log_stage_names": list(EXPECTED_NINE_STAGES),
        })
        MONITOR.assign_stage_success_indices([row], None)
        MONITOR.finalize_device(row)
        self.assertEqual(0, row["progress"]["done"])
        self.assertNotEqual("success", row["overall"])

    def test_current_nine_stage_success_can_handoff_even_with_observation_warning(self):
        row = round_device("Leaf01", "eth")
        row["issues"].append({"code": "PROGRESS_STALLED", "severity": "warning"})
        MONITOR.finalize_device(row)
        self.assertEqual("warning", row["overall"])
        self.assertEqual(
            ["prod-ethernet"],
            list(MONITOR.ready_completion_handoff_reports(
                {"scope": "prod", "devices": [row]},
            )),
        )


class CurrentRoundGateWorkflowTests(unittest.TestCase):
    def test_f02_infra_rows_never_enter_real_monitor_or_inventory_collection_domains(self):
        # F02-7: deployment method and seven-step planning are not Switch
        # completion authority. Literal expected domains are independent of
        # both production mappings. No collector or device operation is run.
        with tempfile.TemporaryDirectory(prefix="f02-infra-switch-boundary-") as directory:
            project = Path(directory)
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template\n"
                "UFM01,server,ufm\n"
                "UFM02,ufm,ib\n"
                "JUMP01,eth_jump,oob-leaf\n"
                "Leaf01,eth,oob-leaf\n"
                "IB01,ib,ib\n"
                "NVL01,nvl,nvl\n"
                "AIR01,air,air\n", encoding="utf-8",
            )
            rows = [
                round_device("UFM01", "server"),
                round_device("UFM02", "ufm"),
                round_device("JUMP01", "eth_jump"),
                round_device("Leaf01", "eth"),
                round_device("IB01", "ib"),
                round_device("NVL01", "nvl"),
                round_device("AIR01", "air"),
            ]
            expected = {
                "air-ethernet": ["AIR01"],
                "prod-ethernet": ["Leaf01"],
                "prod-infiniband": ["IB01"],
                "prod-nvlink": ["NVL01"],
            }
            ready = MONITOR.ready_completion_handoff_reports({"scope": "all", "devices": rows})
            self.assertEqual(expected, {
                key: [row["hostname"] for row in report["devices"]]
                for key, report in ready.items()
            })
            self.assertEqual(("Leaf01", "IB01", "NVL01", "AIR01"),
                             GATE.project_inventory_targets(str(project), "all"))
            self.assertEqual(("Leaf01", "IB01", "NVL01"),
                             GATE.project_inventory_targets(str(project), "prod"))
            self.assertEqual(("AIR01",), GATE.project_inventory_targets(str(project), "air"))
            # A complete-looking infra-only report does not open any domain.
            self.assertEqual({}, MONITOR.ready_completion_handoff_reports(
                {"scope": "all", "devices": rows[:3]}))

    def test_monitor_to_real_collection_gate_rejects_skipped_then_collects_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            collector = root / "collector.sh"
            collector.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            status_dir = root / "status"
            status_dir.mkdir()
            state = root / MONITOR.HANDOFF_STATE_NAME
            calls = []

            # v3.1.2 WP-11: run_command also takes the env carrying the root-parent marker for cron.sh
            def external_collector(command, *, timeout, env=None):
                calls.append((command, timeout))
                return {"returncode": 0, "stdout": "", "stderr": ""}

            forged_round = round_device("Leaf01", "eth", round_index=1)
            forged_round["ztp_round"] = True
            forged_stage = round_device("Leaf01", "eth", round_index=1)
            forged_stage["stages"]["config_apply"]["success_index"] = True
            forged_current_authority = round_device("Leaf01", "eth")
            forged_current_authority["round_authority_invalid"] = 0
            malformed_identity_vetoes = []
            for flag in ("unbound_identity", "identity_pending", "promotion_pending"):
                row = round_device("Leaf01", "eth")
                row[flag] = 0
                MONITOR.finalize_device(row)
                malformed_identity_vetoes.append(row)

            with mock.patch.dict(MONITOR.COLLECTOR_SCRIPTS, {"ethernet": collector}), \
                    mock.patch.object(MONITOR, "run_command", side_effect=external_collector), \
                    mock.patch.object(MONITOR, "generate_monitor_html", return_value=True):
                for invalid in (
                    round_device("Leaf01", "eth", complete_status="skipped"),
                    round_device(
                        "Leaf01", "eth",
                        stage_statuses={"config_apply": "skipped"},
                    ),
                    round_device(
                        "Leaf01", "eth",
                        stage_statuses={"ssh_keys": "warning"},
                    ),
                    round_device(
                        "Leaf01", "eth",
                        stage_timestamp="2026-09-01T10:00:00+08:00",
                    ),
                    forged_round,
                    forged_stage,
                    forged_current_authority,
                    *malformed_identity_vetoes,
                    forged_manual_boot_evidence_device(),
                    forged_reset_reboot_device(),
                    forged_future_previous_receipt_device(),
                    forged_previous_round_device(),
                    forged_previous_authority_flag_device(),
                    forged_previous_reset_receipt_device(),
                    forged_previous_stage_container_device(),
                    forged_previous_completion_container_device(),
                    invalid_previous_report_device({"devices": {}}),
                ):
                    handed_off, retries, retry_after = (
                        MONITOR.process_ready_completion_handoffs(
                            {"scope": "prod", "devices": [invalid]},
                            root / "monitor-html.py", 60, project,
                            state, {}, {}, {}, 5, monotonic=lambda: 100.0,
                            status_dir=status_dir,
                        )
                    )
                    self.assertEqual([], calls)
                    self.assertEqual({}, handed_off)
                    self.assertFalse(state.exists())

                valid = {"scope": "prod", "devices": [
                    round_device("Leaf01", "eth"),
                ]}
                handed_off, retries, retry_after = (
                    MONITOR.process_ready_completion_handoffs(
                        valid, root / "monitor-html.py", 60, project,
                        state, handed_off, retries, retry_after, 5,
                        monotonic=lambda: 100.0, status_dir=status_dir,
                    )
                )
            self.assertEqual(1, len(calls))
            self.assertEqual(["bash", str(collector), "--prod"], calls[0][0])
            self.assertIn("prod-ethernet", handed_off)
            self.assertEqual(
                handed_off, MONITOR.load_completion_handoff_signatures(state, project),
            )


class CompletionGroupTests(unittest.TestCase):
    def test_f02_infra_type_cannot_claim_switch_group_via_method_or_template(self):
        for kind in ("server", "ufm", "eth_jump"):
            for method in ("deploy_infra", "initial-setup", "ztp"):
                with self.subTest(kind=kind, method=method):
                    row = device("UFM01", kind, config_method=method,
                                 template="ib", environment="production")
                    self.assertIsNone(MONITOR.completion_handoff_group(row))
                    self.assertEqual({}, MONITOR.ready_completion_handoff_reports(
                        {"scope": "prod", "devices": [row]}))
        self.assertEqual("prod-infiniband", MONITOR.completion_handoff_group(
            device("IB01", "ib", config_method="initial-setup")))

    def test_completed_air_group_does_not_wait_for_other_types(self):
        report = {
            "scope": "all",
            "devices": [
                device("AIR-Leaf01", "air"),
                device("Leaf01", "eth", 66),
                device("IB-Leaf01", "ib", 11),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        self.assertEqual(["air-ethernet"], list(ready))
        self.assertEqual(
            ["AIR-Leaf01"],
            [item["hostname"] for item in ready["air-ethernet"]["devices"]],
        )
        self.assertEqual("all", ready["air-ethernet"]["scope"])

    def test_one_incomplete_device_waits_for_its_whole_group(self):
        report = {
            "scope": "prod",
            "devices": [
                device("Leaf01", "eth"),
                device("Leaf02", "eth_spx", 99),
                device("IB-Leaf01", "ib"),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        self.assertEqual(["prod-infiniband"], list(ready))

    def test_display_subclasses_do_not_create_extra_handoff_gates(self):
        report = {
            "scope": "prod",
            "devices": [
                device("OOB-Leaf01", "eth", 100, template="oob-leaf"),
                device("TAN-Leaf01", "eth", 50, template="tan-leaf"),
                device("Border01", "eth_spx", 100, template="border"),
                device("IB-Leaf01", "ib", 100),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        self.assertEqual(["prod-infiniband"], list(ready))
        grouped = MONITOR.completion_handoff_reports(report)
        self.assertEqual(
            ["OOB-Leaf01", "TAN-Leaf01", "Border01"],
            [row["hostname"] for row in grouped["prod-ethernet"]["devices"]],
        )

    def test_identity_flags_block_only_their_own_group(self):
        for flag in ("unbound_identity", "identity_pending", "promotion_pending"):
            with self.subTest(flag=flag):
                report = {
                    "scope": "prod",
                    "devices": [
                        device("Leaf01", "eth"),
                        device("IB-Leaf01", "ib", **{flag: True}),
                    ],
                }
                ready = MONITOR.ready_completion_handoff_reports(report)
                self.assertEqual(["prod-ethernet"], list(ready))

    def test_classifiable_pending_devices_block_only_their_group(self):
        report = {
            "scope": "all",
            "devices": [
                device("AIR-Leaf01", "air"),
                device("Pending-AIR", "pending_air", 100, environment="air"),
                device("Leaf01", "eth"),
                device("Pending-ETH", "pending_eth", 100,
                       environment="production"),
                device("IB-Leaf01", "ib"),
                device("Pending-IB", "pending_ib", 100,
                       environment="production"),
                device("NVL-Leaf01", "nvl"),
                device("Pending-NVL", "pending_nvl", 100,
                       environment="production"),
            ],
        }
        self.assertEqual({}, MONITOR.ready_completion_handoff_reports(report))

    def test_air_pending_eth_uses_environment_to_block_air_not_production(self):
        report = {
            "scope": "all",
            "devices": [
                device("AIR-Leaf01", "air"),
                device("AIR-Pending01", "pending_eth", 100, environment="air"),
                device("Leaf01", "eth"),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        self.assertEqual(["prod-ethernet"], list(ready))

    def test_unclassified_runtime_pending_does_not_block_a_known_group(self):
        report = {
            "scope": "all",
            "devices": [
                device("Leaf01", "eth"),
                device("DISCOVERED-CUMULUS", "pending_eth", 0,
                       environment="unknown", identity_pending=True),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        self.assertEqual(["prod-ethernet"], list(ready))

    def test_contradictory_pending_type_and_environment_fail_closed(self):
        rows = [
            device("Bad-AIR", "pending_air", 0, environment="production"),
            device("Bad-IB", "pending_ib", 0, environment="air"),
        ]
        self.assertEqual(
            [None, None],
            [MONITOR.completion_handoff_group(row) for row in rows],
        )
        report = {"scope": "all", "devices": [device("Leaf01", "eth"), *rows]}
        self.assertEqual(
            ["prod-ethernet"],
            list(MONITOR.ready_completion_handoff_reports(report)),
        )

    def test_all_scope_runtime_unknown_is_not_guessed_as_production(self):
        observation = {
            "mac_plain": "020000000099", "mac": "02:00:00:00:00:99",
            "platform": "cumulus", "product": None, "serial": None,
            "ip": "192.0.2.99", "last_lease_ip": "192.0.2.99",
            "last_seen": "2026-09-01T12:00:00+08:00",
            "lease_state": "active", "fingerprints": {}, "issues": [],
        }
        with mock.patch.object(MONITOR, "unknown_dhcp_devices", return_value=[observation]):
            rows = MONITOR.runtime_unknown_devices(
                Path("unused.csv"), "", scope="all", dhcp_leases=None,
            )
        self.assertEqual(1, len(rows))
        self.assertEqual("unknown", rows[0]["environment"])
        self.assertIsNone(MONITOR.completion_handoff_group(rows[0]))

    def test_unknown_and_pending_nvos_neither_block_nor_trigger_known_groups(self):
        report = {
            "scope": "all",
            "devices": [
                device("Leaf01", "eth"),
                device("Unknown01", "unknown", 0),
                device("Unknown-NVOS01", "pending_nvos", 0),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        self.assertEqual(["prod-ethernet"], list(ready))
        unknown_only = {"scope": "all", "devices": report["devices"][1:]}
        self.assertEqual({}, MONITOR.ready_completion_handoff_reports(unknown_only))

    def test_each_group_builds_only_its_own_collection_command(self):
        scripts = {
            "spx": Path("/collect/spx.sh"),
            "ethernet": Path("/collect/ethernet.sh"),
            "infiniband": Path("/collect/infiniband.sh"),
            "nvlink": Path("/collect/nvlink.sh"),
        }
        report = {
            "scope": "all",
            "devices": [
                device("AIR-Leaf01", "air"),
                device("Leaf01", "spx"),
                device("Leaf02", "eth_spx"),
                device("IB-Leaf01", "ib"),
                device("NVL-Leaf01", "nvl"),
            ],
        }
        ready = MONITOR.ready_completion_handoff_reports(report)
        expected = {
            "prod-spx": [["bash", "/collect/spx.sh", "--prod"]],
            "air-ethernet": [["bash", "/collect/ethernet.sh", "--air"]],
            "prod-ethernet": [["bash", "/collect/ethernet.sh", "--prod"]],
            "prod-infiniband": [["bash", "/collect/infiniband.sh"]],
            "prod-nvlink": [["bash", "/collect/nvlink.sh"]],
        }
        self.assertEqual(
            expected,
            {
                key: MONITOR.completion_collection_commands(group_report, scripts)
                for key, group_report in ready.items()
            },
        )


class CompletionStateTests(unittest.TestCase):
    def test_staggered_groups_handoff_once_as_each_type_finishes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            state = root / MONITOR.HANDOFF_STATE_NAME
            handed_off = {}
            retries = {}
            retry_after = {}
            attempts = []

            def run(report, expected_attempts):
                nonlocal handed_off, retries, retry_after
                before = len(attempts)

                def handoff(
                    _report, _html, _timeout, _project, collection_key, **_kwargs,
                ):
                    attempts.append(collection_key)
                    return True

                with mock.patch.object(
                    MONITOR, "run_completion_handoff_with_gate",
                    side_effect=handoff,
                ):
                    handed_off, retries, retry_after = (
                        MONITOR.process_ready_completion_handoffs(
                            report, Path("unused"), 60, project, state,
                            handed_off, retries, retry_after, 5,
                            monotonic=lambda: 100.0,
                        )
                    )
                self.assertEqual(expected_attempts, attempts[before:])

            ethernet_done = device("Leaf01", "eth")
            ib_waiting = device("IB-Leaf01", "ib", 10)
            nvl_waiting = device("NVL-Leaf01", "nvl", 10)
            run(
                {"scope": "prod", "devices": [
                    ethernet_done, ib_waiting, nvl_waiting,
                ]},
                ["prod-ethernet"],
            )
            # An unchanged report is deduplicated and does not recollect.
            before = list(attempts)
            run(
                {"scope": "prod", "devices": [
                    ethernet_done, ib_waiting, nvl_waiting,
                ]},
                [],
            )
            self.assertEqual(before, attempts)
            run(
                {"scope": "prod", "devices": [
                    ethernet_done, device("IB-Leaf01", "ib"), nvl_waiting,
                ]},
                ["prod-infiniband"],
            )
            run(
                {"scope": "prod", "devices": [
                    ethernet_done, device("IB-Leaf01", "ib"),
                    device("NVL-Leaf01", "nvl"),
                ]},
                ["prod-nvlink"],
            )
            self.assertEqual(
                ["prod-ethernet", "prod-infiniband", "prod-nvlink"],
                attempts,
            )
            self.assertEqual(
                set(attempts),
                set(MONITOR.load_completion_handoff_signatures(state, project)),
            )

    def test_group_signatures_are_persisted_together_and_deduplicate_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            state = root / MONITOR.HANDOFF_STATE_NAME
            signatures = {
                "air-ethernet": (("AIR-Leaf01", "boot-a", "done-a"),),
                "prod-infiniband": (("IB-Leaf01", "boot-b", "done-b"),),
            }
            MONITOR.persist_completion_handoff_signatures(state, project, signatures)
            self.assertEqual(
                signatures,
                MONITOR.load_completion_handoff_signatures(state, project),
            )
            self.assertEqual(2, json.loads(state.read_text())["schema_version"])
            self.assertEqual(0o644, state.stat().st_mode & 0o777)

    def test_legacy_state_is_ignored_safely_and_recollected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            state = root / MONITOR.HANDOFF_STATE_NAME
            state.write_text(json.dumps({
                "schema_version": 1,
                "project": str(project.resolve()),
                "scope": "all",
                "signature": [["Leaf01", "boot-a", "done-a"]],
            }), encoding="utf-8")
            self.assertEqual(
                {}, MONITOR.load_completion_handoff_signatures(state, project),
            )

    def test_invalid_group_state_fails_safe_to_recollection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            state = root / MONITOR.HANDOFF_STATE_NAME
            state.write_text(json.dumps({
                "schema_version": 2,
                "project": str(project.resolve()),
                "groups": {"unsafe-group": {"signature": []}},
            }), encoding="utf-8")
            self.assertEqual(
                {}, MONITOR.load_completion_handoff_signatures(state, project),
            )

    def test_failed_ready_group_does_not_prevent_sibling_group_attempt(self):
        report = {
            "scope": "prod",
            "devices": [device("Leaf01", "eth"), device("IB-Leaf01", "ib")],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            attempts = []

            def handoff(group_report, _html, _timeout, _project, collection_key, **_kwargs):
                attempts.append(collection_key)
                return collection_key == "prod-infiniband"

            with mock.patch.object(
                MONITOR, "run_completion_handoff_with_gate", side_effect=handoff,
            ), mock.patch.object(MONITOR, "persist_completion_handoff_signatures"):
                handed_off, retry_signatures, _retry_after = (
                    MONITOR.process_ready_completion_handoffs(
                        report, Path("unused"), 60, project,
                        root / MONITOR.HANDOFF_STATE_NAME,
                        {}, {}, {}, 5, monotonic=lambda: 100.0,
                    )
                )
            self.assertEqual(["prod-ethernet", "prod-infiniband"], attempts)
            self.assertIn("prod-infiniband", handed_off)
            self.assertNotIn("prod-ethernet", handed_off)
            self.assertIn("prod-ethernet", retry_signatures)

    def test_group_gate_io_error_does_not_abort_ready_sibling(self):
        report = {
            "scope": "prod",
            "devices": [device("Leaf01", "eth"), device("IB-Leaf01", "ib")],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            attempts = []

            def handoff(group_report, _html, _timeout, _project, collection_key, **_kwargs):
                attempts.append(collection_key)
                if collection_key == "prod-ethernet":
                    raise PermissionError("cooldown state is not writable")
                return True

            with mock.patch.object(
                MONITOR, "run_completion_handoff_with_gate", side_effect=handoff,
            ), mock.patch.object(MONITOR, "persist_completion_handoff_signatures"):
                handed_off, retry_signatures, _retry_after = (
                    MONITOR.process_ready_completion_handoffs(
                        report, Path("unused"), 60, project,
                        root / MONITOR.HANDOFF_STATE_NAME,
                        {}, {}, {}, 5, monotonic=lambda: 100.0,
                    )
                )
            self.assertEqual(["prod-ethernet", "prod-infiniband"], attempts)
            self.assertIn("prod-infiniband", handed_off)
            self.assertIn("prod-ethernet", retry_signatures)


class CollectionGateScopeTests(unittest.TestCase):
    def test_scope_mapping_uses_exact_one_four_and_five_keys(self):
        self.assertEqual(("air-ethernet",), GATE.collection_keys_for_scope("air"))
        self.assertEqual(
            ("prod-ethernet", "prod-spx", "prod-infiniband", "prod-nvlink"),
            GATE.collection_keys_for_scope("prod"),
        )
        self.assertEqual(
            (
                "air-ethernet", "prod-ethernet", "prod-spx",
                "prod-infiniband", "prod-nvlink",
            ),
            GATE.collection_keys_for_scope("all"),
        )

    def test_explicit_empty_collection_keys_are_rejected(self):
        with self.assertRaises(GATE.CollectionGateError):
            GATE.CollectionGate(
                "project-a", "prod", collection_keys=(),
            )

    def test_yaml_backup_has_independent_ten_minute_cooldown(self):
        self.assertEqual(600, GATE.COOLDOWN_SECONDS)
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("yaml-backup",),
                status_dir=status, cooldown_seconds=600,
                clock=lambda: clock[0],
            ) as backup:
                self.assertTrue(backup.decision.allowed)
                backup.mark_success()

            clock[0] += 599
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("yaml-backup",),
                status_dir=status, cooldown_seconds=600,
                clock=lambda: clock[0],
            ) as cooling:
                self.assertFalse(cooling.decision.allowed)
                self.assertEqual("cooldown", cooling.decision.reason)
                self.assertEqual(1, cooling.decision.remaining_seconds)

            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("prod-ethernet",),
                status_dir=status, cooldown_seconds=600,
                clock=lambda: clock[0],
            ) as switch_status:
                self.assertTrue(switch_status.decision.allowed)

    def test_successful_group_does_not_cool_down_sibling_group(self):
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("prod-ethernet",),
                status_dir=status, cooldown_seconds=60, clock=lambda: clock[0],
            ) as ethernet:
                self.assertTrue(ethernet.decision.allowed)
                ethernet.mark_success()
            clock[0] += 1
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("prod-infiniband",),
                status_dir=status, cooldown_seconds=60, clock=lambda: clock[0],
            ) as infiniband:
                self.assertTrue(infiniband.decision.allowed)

    def test_automatic_handoff_bypasses_time_cooldown_but_keeps_gate(self):
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("prod-ethernet",),
                status_dir=status, cooldown_seconds=60, clock=lambda: clock[0],
            ) as first:
                first.mark_success()
            clock[0] += 1
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("prod-ethernet",),
                status_dir=status, cooldown_seconds=60, clock=lambda: clock[0],
                enforce_cooldown=False,
            ) as new_ztp_round:
                self.assertTrue(new_ztp_round.decision.allowed)

    def test_manual_prod_success_covers_all_three_prod_groups(self):
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            with GATE.CollectionGate(
                "project-a", "prod", status_dir=status,
                cooldown_seconds=60, clock=lambda: clock[0],
            ) as manual:
                self.assertTrue(manual.decision.allowed)
                manual.mark_success()
            clock[0] += 1
            for key in ("prod-ethernet", "prod-infiniband", "prod-nvlink"):
                with self.subTest(key=key), GATE.CollectionGate(
                    "project-a", "prod", collection_keys=(key,),
                    status_dir=status, cooldown_seconds=60, clock=lambda: clock[0],
                ) as automatic:
                    self.assertFalse(automatic.decision.allowed)
                    self.assertEqual("cooldown", automatic.decision.reason)

    def test_multi_group_request_runs_when_any_requested_group_is_fresh(self):
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            with GATE.CollectionGate(
                "project-a", "prod", collection_keys=("prod-ethernet",),
                status_dir=status, cooldown_seconds=60, clock=lambda: clock[0],
            ) as automatic:
                automatic.mark_success()
            clock[0] += 1
            with GATE.CollectionGate(
                "project-a", "prod", status_dir=status,
                cooldown_seconds=60, clock=lambda: clock[0],
            ) as manual:
                self.assertTrue(manual.decision.allowed)

    def test_schema_one_gate_state_is_ignored_instead_of_blocking_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            (status / GATE.STATE_NAME).write_text(json.dumps({
                "schema_version": 1,
                "project": "project-a",
                "scope": "prod",
                "successful_epoch": 1000.0,
                "successful_at": "1970-01-01T00:16:40+00:00",
            }), encoding="utf-8")
            with GATE.CollectionGate(
                "project-a", "prod", status_dir=status,
                cooldown_seconds=60, clock=lambda: 1001.0,
            ) as gate:
                self.assertTrue(gate.decision.allowed)

    def test_unconvertible_state_epoch_is_rejected_as_gate_error(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            (status / GATE.STATE_NAME).write_text(json.dumps({
                "schema_version": 2,
                "project": "project-a",
                "successes": {
                    "prod-ethernet": {
                        "successful_epoch": 1e308,
                        "successful_at": "invalid-but-finite-epoch",
                    },
                },
            }), encoding="utf-8")
            with self.assertRaises(GATE.CollectionGateError):
                with GATE.CollectionGate(
                    "project-a", "prod",
                    collection_keys=("prod-ethernet",),
                    status_dir=status, clock=lambda: 1001.0,
                ):
                    pass

    def test_lock_open_oserror_is_wrapped_as_gate_error(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            (status / GATE.LOCK_NAME).symlink_to(status / "missing-target")
            with self.assertRaises(GATE.CollectionGateError):
                with GATE.CollectionGate(
                    "project-a", "air", status_dir=status,
                ):
                    pass

    def test_lock_wait_is_bounded_and_does_not_wait_on_cooldown(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            holder = GATE.CollectionGate(
                "project-a", "air", status_dir=status,
            )
            holder.__enter__()
            clock = [0.0]

            def advance(seconds):
                clock[0] += seconds

            try:
                with GATE.CollectionGate(
                    "project-a", "air", status_dir=status,
                    lock_wait_seconds=2, monotonic=lambda: clock[0],
                    sleeper=advance, poll_seconds=1,
                ) as waiting:
                    self.assertFalse(waiting.decision.allowed)
                    self.assertEqual("busy", waiting.decision.reason)
                self.assertEqual(2.0, clock[0])
            finally:
                holder.__exit__(None, None, None)

            wall_clock = [1000.0]
            with GATE.CollectionGate(
                "project-a", "air", status_dir=status,
                clock=lambda: wall_clock[0], cooldown_seconds=60,
            ) as successful:
                successful.mark_success()
            wall_clock[0] += 1
            no_sleep = mock.Mock(side_effect=AssertionError("cooldown must not wait"))
            with GATE.CollectionGate(
                "project-a", "air", status_dir=status,
                clock=lambda: wall_clock[0], cooldown_seconds=60,
                lock_wait_seconds=600, sleeper=no_sleep,
            ) as cooling:
                self.assertFalse(cooling.decision.allowed)
                self.assertEqual("cooldown", cooling.decision.reason)
            no_sleep.assert_not_called()

    def test_lock_wait_can_acquire_after_holder_releases(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            holder = GATE.CollectionGate(
                "project-a", "prod",
                collection_keys=("prod-ethernet",), status_dir=status,
            )
            holder.__enter__()
            clock = [0.0]
            released = [False]

            def release_holder(seconds):
                clock[0] += seconds
                if not released[0]:
                    released[0] = True
                    holder.__exit__(None, None, None)

            try:
                with GATE.CollectionGate(
                    "project-a", "prod",
                    collection_keys=("prod-infiniband",), status_dir=status,
                    lock_wait_seconds=2, monotonic=lambda: clock[0],
                    sleeper=release_holder, poll_seconds=0.25,
                ) as acquired:
                    self.assertTrue(acquired.decision.allowed)
            finally:
                holder.__exit__(None, None, None)

    def test_lock_wait_cancellation_releases_contender(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory)
            with GATE.CollectionGate(
                "project-a", "air", status_dir=status,
            ):
                with self.assertRaises(GATE.CollectionGateCancelled):
                    with GATE.CollectionGate(
                        "project-a", "air", status_dir=status,
                        lock_wait_seconds=60, cancel_check=lambda: True,
                    ):
                        pass

    def test_manual_worker_passes_all_scope_keys_to_shared_gate(self):
        captured = {}

        class FakeGate:
            cooldown_seconds = 1800

            def __init__(self, project, scope, **kwargs):
                captured.update(project=project, scope=scope, **kwargs)
                self.decision = GATE.GateDecision(True, "allowed")

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def mark_success(self):
                return "2026-09-01T12:00:00+08:00"

        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(WORKER, "CollectionGate", FakeGate), \
                mock.patch.object(WORKER, "active_project_identity", return_value="/project"), \
                mock.patch.object(WORKER, "commands_for_scope", return_value=[]), \
                mock.patch.object(
                    WORKER, "run_collection_cycle_coordinator",
                    return_value={
                        "identity": {},
                        "outcomes": [{
                            "source_slot": "ethernet/prod",
                            "outcome": "accepted",
                            "child_result": {
                                "schema_version": 1,
                                "task": "switch_collection",
                                "state": "success",
                                "failed_count": 0,
                                "planned": 1,
                                "succeeded": 1,
                                "failed_devices": [],
                            },
                        }],
                        "summary": None,
                    },
                ), \
                mock.patch.object(WORKER, "_publish_progress") as progress, \
                mock.patch.object(WORKER, "write_status"), \
                mock.patch.object(WORKER.subprocess, "run", return_value=completed):
            self.assertTrue(WORKER.collect("all", 60, 37))
        progress.assert_called_once_with(
            False,
            {"ethernet": {"planned": 1, "succeeded": 1, "failed_count": 0, "phase": "success"}},
            WORKER.SCRIPTS["ethernet"].parent / "cronjob.log", None,
        )
        self.assertEqual("all", captured["scope"])
        self.assertEqual(
            GATE.collection_keys_for_scope("all"), captured["collection_keys"],
        )
        self.assertEqual(37, captured["lock_wait_seconds"])
        self.assertTrue(callable(captured["cancel_check"]))


class SwitchCollectionWorkerTests(unittest.TestCase):
    @staticmethod
    def _write_proc_entry(
        proc_root: Path, pid: int, argv: list[str], parent: int = 1,
    ) -> None:
        entry = proc_root / str(pid)
        entry.mkdir()
        entry.joinpath("cmdline").write_bytes(
            b"\0".join(item.encode("utf-8") for item in argv) + b"\0"
        )
        entry.joinpath("stat").write_text(
            f"{pid} (fixture) S {parent} 0 0 0\n", encoding="utf-8",
        )

    def test_process_scan_matches_literal_ib_and_nvlink_symlink_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts_root = root / "scripts"
            scripts_root.mkdir()
            canonical = scripts_root / "ethernet-cron.sh"
            canonical.write_text("#!/bin/sh\n", encoding="utf-8")
            ib_alias = scripts_root / "infiniband-cron.sh"
            nvl_alias = scripts_root / "nvlink-cron.sh"
            ib_alias.symlink_to(canonical)
            nvl_alias.symlink_to(canonical)
            scripts = {
                "ethernet": canonical,
                "infiniband": ib_alias,
                "nvlink": nvl_alias,
            }
            proc_root = root / "proc"
            proc_root.mkdir()
            self._write_proc_entry(
                proc_root, 91001, ["bash", str(ib_alias)],
            )
            self._write_proc_entry(
                proc_root, 91002, ["bash", str(nvl_alias)],
            )
            self._write_proc_entry(
                proc_root, 91003, ["bash", str(canonical)],
            )
            self._write_proc_entry(
                proc_root, 91004, ["bash", "/tmp/unrelated-cron.sh"],
            )
            self._write_proc_entry(
                proc_root, 91005, ["ssh", "admin@switch"], parent=91001,
            )
            with mock.patch.object(WORKER, "SCRIPTS", scripts):
                self.assertEqual(
                    {91001, 91002, 91003, 91005},
                    WORKER.collection_process_ids(proc_root),
                )

    def test_worker_maps_gate_wait_cancellation_to_idle(self):
        class CancelledGate:
            def __init__(self, _project, _scope, **kwargs):
                self.cancel_check = kwargs["cancel_check"]

            def __enter__(self):
                self.assert_cancelled = self.cancel_check()
                raise WORKER.CollectionGateCancelled("operator stop")

            def __exit__(self, *_args):
                return None

        write_status = mock.Mock()
        with mock.patch.object(WORKER, "CollectionGate", CancelledGate), \
                mock.patch.object(WORKER, "active_project_identity", return_value="/project"), \
                mock.patch.object(WORKER, "lane_cancelled", return_value=True), \
                mock.patch.object(WORKER, "stop_all_collectors") as stop_all, \
                mock.patch.object(WORKER, "write_status", write_status):
            self.assertFalse(WORKER.collect("prod", 60, 10))
        states = [call.args[0] for call in write_status.call_args_list]
        self.assertEqual(["collecting", "idle"], states)
        self.assertEqual([], write_status.call_args.kwargs["stopped_pids"])
        stop_all.assert_not_called()


if __name__ == "__main__":
    unittest.main()
