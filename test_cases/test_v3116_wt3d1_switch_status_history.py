"""v3.1.16 DAG-Batch 3 WT-3D1: S8 per-physical-device history & WP-5 terminal range compression.

Independent contract tests written from:
  - v3.1.11 §11 (HISTORY / R-022 S8 physical device collected facts & Q-089 RMA continuity)
  - v3.1.11 §6 / v3.1.16 §3.1 (network-scoped short_key without cross-network false ambiguity)
  - v3.1.16 §5 (WP-5 FORMAT: tools.hostname_ranges.compress for pure same-status terminal lists,
    never compressing JSON/structured fields)
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "monitor/issue-tracker/switch-status.py"
COLLECTION_ARCHIVE = ROOT / "tools/collection_archive.py"
SEP = "#" * 60


def load_switch_status_module(module_name: str = "wt3d1_switch_status_under_test"):
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def section(command: str, output: str) -> str:
    return f"{SEP}\n# Execute Command: {command}\n{SEP}\n{output}\n"


def switch_info(
    host: str,
    *,
    kind: str = "ETH",
    system_type: str = "SN5600",
    serial: str = "SER-ETH-0001",
    version: str = "5.18.0",
    psus=(("PSU1", "ok"), ("PSU2", "ok")),
    fans=(("PSU1/FAN1", "ok"), ("FAN1/1", "ok")),
    sensors=(
        ("Asic-Temp-Sensor", "62", "105", "95", "ok"),
        ("PSU1-Temp-Sensor", "39", "90", "70", "ok"),
    ),
    health: str | None = "OK",
    interfaces: str = "swp1s0 up up 400G 9216 swp\nswp2s0 up up 400G 9216 swp\n",
    extra_sections: tuple[tuple[str, str], ...] = (),
) -> str:
    inventory = [
        "Component  HW Version  Model  Serial  State  Type",
        "---------  ----------  -----  ------  -----  ----",
    ]
    inventory += [f"{name}  A1  M1  S1  {state}  psu" for name, state in psus]
    inventory += [f"{name}  A1  M2  S2  {state}  fan" for name, state in fans]
    temperature = [
        "Name  Cur Temp (C)  Crit Temp  Max Temp  Min Temp  State",
        "----  ------------  ---------  --------  --------  -----",
    ]
    temperature += [
        f"{name}  {cur}  {crit}  {maximum}  5  {state}"
        for name, cur, crit, maximum, state in sensors
    ]
    platform_lines = [f"system-type    {system_type}"]
    if serial is not None:
        platform_lines.insert(0, f"serial-number  {serial}")
    text = (
        f"Device: {host}\nSwitch Type: {kind} ({system_type})\nCollect Time: 2026-10-23 03:00:00\n"
        + section("nv show platform", "\n".join(platform_lines))
        + section("nv show system version", f"product-release  {version}")
        + section("nv show platform inventory", "\n".join(inventory))
        + section("nv show platform environment temperature", "\n".join(temperature))
        + section("nv show interface", interfaces)
    )
    if health is not None:
        text += section("nv show system health", f"status      {health}\nstatus-led  green")
    for cmd, body in extra_sections:
        text += section(cmd, body)
    return text + "# Collect complete\n"


def ufm_info(
    host: str,
    *,
    serial: str = "SER-UFM-0001",
    enterprise: str = "active",
    mgmt_ip: str = "203.0.113.41",
    mgmt_mac: str = "02:00:00:00:04:01",
) -> str:
    return (
        f"Device:       {host}\nServer Type:  UFM\nCollect Time: 2026-10-23 03:00:00\n"
        + section("hostname", host)
        + section("dmidecode -s system-serial-number", serial)
        + section("dmidecode -s system-manufacturer", "NVIDIA")
        + section("dmidecode -s system-product-name", "UFM3.5")
        + section("cat /etc/ufm-release", "UFM_APPLIANCE=2.6.1-5\nUFM_ENTERPRISE=6.26.1-5")
        + section("ip -br link", f"eno8303          UP             {mgmt_mac} <BROADCAST,MULTICAST,UP,LOWER_UP>")
        + section("ip -br addr", f"eno8303          UP             {mgmt_ip}/24")
        + section("mget_temp -d mlx5_0", "58")
        + section("ipmitool sdr type Temperature", "PSU1 Temp        | 07h | ok  | 10.1 | 44 degrees C")
        + section("ipmitool sdr type 'Power Supply'", "Status           | 85h | ok  | 10.1 | Presence detected")
        + section("ipmitool sdr type Fan", "Fan1A            | 38h | ok  |  7.1 | 7560 RPM")
        + section("systemctl is-active ufm-enterprise", enterprise)
        + "# Collect complete\n"
    )


def write_archive(path: Path, members: dict[str, str], environment: str | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = path.name[:-len(".tar.gz")]
    with tarfile.open(path, "w:gz") as bundle:
        entries = dict(members)
        if environment is not None:
            entries["collection.json"] = json.dumps(
                {
                    "schema_version": 1,
                    "environment": environment,
                    "collector": "cron.sh",
                    "device_count": len(members),
                }
            )
        for name, text in entries.items():
            data = text.encode("utf-8")
            member = tarfile.TarInfo(f"{stamp}/{name}")
            member.size = len(data)
            bundle.addfile(member, io.BytesIO(data))
    return path


class SwitchStatusHistoryTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wt3d1-s8-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.project = self.base / "DAY0-Prepare/site-alpha"
        self.output = self.project / "99-output-monitor"
        for directory in (
            "ethernet/eth-info",
            "infiniband/ib-info",
            "infiniband/ufm-info",
            "nvlink/nvsw-info",
        ):
            (self.output / directory).mkdir(parents=True, exist_ok=True)
        (self.project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n    timezone: Etc/UTC\n",
            encoding="utf-8",
        )

    def write_devices_csv(self, rows: list[tuple[str, str, str, str, str]]) -> None:
        lines = ["hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac"]
        for hostname, kind, template, ip, mac in rows:
            lines.append(f"{hostname},{kind},{template},{ip},24,192.0.2.254,{mac}")
        (self.project / "02-devices_config.csv").write_text(
            "\n".join(lines) + "\n",
            encoding="utf-8",
        )

    def run_cli(self, *args: str, project: Path | None = None) -> subprocess.CompletedProcess[str]:
        target_project = project or self.project
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--project-dir", str(target_project), *args],
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
            check=False,
        )

    def issue_doc(self, kind: str, project: Path | None = None) -> dict:
        target = (project or self.project) / "99-output-monitor"
        network = {"eth": "ethernet", "ib": "infiniband", "ufm": "infiniband", "nvl": "nvlink"}[kind]
        path = target / network / "issue-tracker" / f"{kind}-switch-status.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def history_path(self, kind: str, *, environment: str = "prod", project: Path | None = None) -> Path:
        target = (project or self.project) / "99-output-monitor"
        network, status_dir = {
            "eth": ("ethernet", "eth-status"),
            "ib": ("infiniband", "ib-status"),
            "ufm": ("infiniband", "ufm-status"),
            "nvl": ("nvlink", "nvsw-status"),
        }[kind]
        filename = f"{kind}-device-status.json" if environment == "prod" else f"{kind}-{environment}-device-status.json"
        return target / network / status_dir / filename

    def history_doc(self, kind: str, *, environment: str = "prod", project: Path | None = None) -> dict:
        return json.loads(self.history_path(kind, environment=environment, project=project).read_text(encoding="utf-8"))

    @staticmethod
    def by_host(history_doc: dict) -> dict[str, dict]:
        return {entry["hostname"]: entry for entry in history_doc["devices"]}


class S8HealthyPersistenceAndCompatibilityTests(SwitchStatusHistoryTestBase):
    def test_healthy_zero_issue_devices_are_persisted_before_issue_filtering_across_all_four_types(self) -> None:
        self.write_devices_csv(
            [
                ("leaf-oob-01", "eth", "border-leaf", "192.0.2.11", "02:00:00:00:00:11"),
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.12", "02:00:00:00:00:12"),
                ("leaf-spx-01", "eth_spx", "spx-leaf", "192.0.2.13", "02:00:00:00:00:13"),
                ("ib-leaf-01", "ib", "NA", "198.51.100.21", "02:00:00:00:01:21"),
                ("ufm01", "server_ufm", "NA", "203.0.113.41", "02:00:00:00:04:01"),
                ("nvl-tray-01", "nvl", "NA", "198.51.100.31", "02:00:00:00:03:31"),
            ]
        )
        eth_tar = write_archive(
            self.output / "ethernet/eth-info/20261023-0300-prod.tar.gz",
            {
                "leaf-oob-01.info": switch_info(
                    "leaf-oob-01",
                    serial="SER-ETH-0001",
                    psus=(("PSU1", "ok"), ("PSU2", "fail")),
                ),
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-ETH-0002", version="5.18.1"),
                "leaf-spx-01.info": switch_info("leaf-spx-01", serial="SER-ETH-0003", version="5.18.2"),
            },
            environment="prod",
        )
        write_archive(
            self.output / "infiniband/ib-info/20261023-0300.tar.gz",
            {
                "ib-leaf-01.info": switch_info(
                    "ib-leaf-01",
                    kind="IB",
                    system_type="Q3400-RA",
                    serial="SER-IB-0001",
                    interfaces="sw1p1 up 800G 4096 ib Active LinkUp\n",
                )
            },
        )
        write_archive(
            self.output / "infiniband/ufm-info/20261023-0300.tar.gz",
            {"ufm01.info": ufm_info("ufm01", serial="SER-UFM-0001")},
        )
        write_archive(
            self.output / "nvlink/nvsw-info/20261023-0300.tar.gz",
            {
                "nvl-tray-01.info": switch_info(
                    "nvl-tray-01",
                    kind="NVLINK",
                    system_type="MNV72",
                    serial="SER-NVL-0001",
                    psus=(),
                    fans=(),
                    interfaces="acp1 up 400G 256 nvl Active LinkUp\n",
                )
            },
        )

        done = self.run_cli()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

        # Issue Tracker JSON keeps 100% backward-compatible schema: healthy switches get NO row,
        # and issue-tracker directory holds ONLY <kind>-switch-status.json.
        eth_issues = self.issue_doc("eth")
        self.assertEqual(eth_issues["schema"], "switch-status-v1")
        self.assertEqual([r["Host Name"] for r in eth_issues["rows"]], ["leaf-oob-01"])
        self.assertEqual(
            sorted(p.name for p in (self.output / "ethernet/issue-tracker").iterdir()),
            ["eth-switch-status.json"],
        )
        for healthy_kind in ("ib", "ufm", "nvl"):
            self.assertEqual(self.issue_doc(healthy_kind)["rows"], [], healthy_kind)

        # S8 History persists ALL inventory devices BEFORE issue filtering across all 4 status dirs.
        eth_hist = self.history_doc("eth")
        self.assertEqual(eth_hist["schema"], "switch-device-history-v1")
        self.assertEqual(
            (eth_hist["project"], eth_hist["network"], eth_hist["device_type"], eth_hist["environment"]),
            ("site-alpha", "ethernet", "eth", "prod"),
        )
        self.assertEqual(
            eth_hist["source"]["archive_sha256"],
            hashlib.sha256(eth_tar.read_bytes()).hexdigest(),
        )
        eth_by_host = self.by_host(eth_hist)
        self.assertEqual(set(eth_by_host), {"leaf-oob-01", "leaf-tan-01", "leaf-spx-01"})

        for healthy_host, expected_sn, expected_ver in (
            ("leaf-tan-01", "SER-ETH-0002", "5.18.1"),
            ("leaf-spx-01", "SER-ETH-0003", "5.18.2"),
        ):
            rec = eth_by_host[healthy_host]
            self.assertEqual(rec["availability_state"], "Online")
            self.assertTrue(rec["collected"])
            self.assertTrue(rec["healthy"])
            self.assertEqual(rec["issues"], [])
            self.assertEqual(rec["first_success_at"], "2026-10-23T03:00:00Z")
            self.assertEqual(rec["last_success_at"], "2026-10-23T03:00:00Z")
            self.assertEqual(
                rec["current_attempt"],
                {
                    "timestamp": "2026-10-23T03:00:00Z",
                    "archive": "20261023-0300-prod.tar.gz",
                    "status": "success",
                    "failure_reason": None,
                },
            )
            self.assertEqual(rec["last_known_snapshot"]["serial"], expected_sn)
            self.assertEqual(rec["last_known_snapshot"]["version"], expected_ver)
            self.assertEqual(rec["last_known_snapshot"]["health"], "ok")
            self.assertEqual(rec["last_success_source"]["archive"], "20261023-0300-prod.tar.gz")
            self.assertEqual(rec["last_success_source"]["member"], f"{healthy_host}.info")

        unhealthy_rec = eth_by_host["leaf-oob-01"]
        self.assertEqual(unhealthy_rec["availability_state"], "Online")
        self.assertFalse(unhealthy_rec["healthy"])
        self.assertEqual(len(unhealthy_rec["issues"]), 1)

        # Verify IB, UFM, and NVL status directories all carry their healthy devices too.
        self.assertEqual(
            self.by_host(self.history_doc("ib"))["ib-leaf-01"]["last_known_snapshot"]["serial"],
            "SER-IB-0001",
        )
        self.assertEqual(
            self.by_host(self.history_doc("ufm"))["ufm01"]["last_known_snapshot"]["serial"],
            "SER-UFM-0001",
        )
        self.assertEqual(
            self.by_host(self.history_doc("nvl"))["nvl-tray-01"]["last_known_snapshot"]["serial"],
            "SER-NVL-0001",
        )


class S8LifecycleOfflineVsNeverCollectedWorkflowTests(SwitchStatusHistoryTestBase):
    def test_failed_attempt_never_advances_last_success_and_distinguishes_offline_from_never_collected(self) -> None:
        self.write_devices_csv(
            [
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.11", "02:00:00:00:00:11"),
                ("leaf-tan-02", "eth", "tan-leaf", "192.0.2.12", "02:00:00:00:00:12"),
                ("leaf-tan-03", "eth", "tan-leaf", "192.0.2.13", "02:00:00:00:00:13"),
            ]
        )

        # t0 (2026-10-20 03:00Z): leaf-tan-01 & leaf-tan-02 succeed; leaf-tan-03 never answers.
        t0 = write_archive(
            self.output / "ethernet/eth-info/20261020-0300-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-01", version="5.18.0"),
                "leaf-tan-02.info": switch_info("leaf-tan-02", serial="SER-02", version="5.18.0"),
            },
            environment="prod",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(t0)).returncode, 0)
        d0 = self.by_host(self.history_doc("eth"))
        self.assertEqual(d0["leaf-tan-02"]["availability_state"], "Online")
        self.assertEqual(d0["leaf-tan-02"]["first_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d0["leaf-tan-02"]["last_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d0["leaf-tan-03"]["availability_state"], "Never collected")
        self.assertIsNone(d0["leaf-tan-03"]["first_success_at"])
        self.assertIsNone(d0["leaf-tan-03"]["last_success_at"])
        self.assertIsNone(d0["leaf-tan-03"]["last_known_snapshot"])

        # t1 (2026-10-24 04:00Z, 4 days later): leaf-tan-01 succeeds; leaf-tan-02 drops offline; leaf-tan-03 still absent.
        # Run real collection_archive.py first once t1 archive lands so t0 (>3 days old) is rotated away!
        t1 = write_archive(
            self.output / "ethernet/eth-info/20261024-0400-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-01", version="5.18.1"),
            },
            environment="prod",
        )
        archiver = subprocess.run(
            [
                sys.executable,
                "-B",
                str(COLLECTION_ARCHIVE),
                str(self.output / "ethernet/eth-info"),
                str(self.output / "ethernet/eth-status"),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(archiver.returncode, 0, archiver.stdout + archiver.stderr)
        self.assertFalse(t0.exists(), "collection_archive expired the 4-day-old t0 archive")

        res_t1 = self.run_cli("--type", "eth", "--archive", str(t1))
        self.assertEqual(res_t1.returncode, 0, res_t1.stdout + res_t1.stderr)
        hist_t1 = self.history_doc("eth")
        d1 = self.by_host(hist_t1)

        # leaf-tan-01: Online, first_success_at preserved at t0, last_success_at advanced to t1.
        self.assertEqual(d1["leaf-tan-01"]["availability_state"], "Online")
        self.assertEqual(d1["leaf-tan-01"]["first_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d1["leaf-tan-01"]["last_success_at"], "2026-10-24T04:00:00Z")

        # leaf-tan-02: Offline (NOT Never collected), last_success_at MUST NOT advance, t0 snapshot preserved!
        self.assertEqual(d1["leaf-tan-02"]["availability_state"], "Offline")
        self.assertFalse(d1["leaf-tan-02"]["collected"])
        self.assertFalse(d1["leaf-tan-02"]["healthy"])
        self.assertEqual(d1["leaf-tan-02"]["first_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d1["leaf-tan-02"]["last_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d1["leaf-tan-02"]["last_known_snapshot"]["serial"], "SER-02")
        self.assertEqual(d1["leaf-tan-02"]["last_known_snapshot"]["version"], "5.18.0")
        self.assertEqual(d1["leaf-tan-02"]["last_success_source"]["archive"], "20261020-0300-prod.tar.gz")
        self.assertEqual(
            d1["leaf-tan-02"]["current_attempt"],
            {
                "timestamp": "2026-10-24T04:00:00Z",
                "archive": "20261024-0400-prod.tar.gz",
                "status": "failed",
                "failure_reason": "no device information was returned",
            },
        )

        # leaf-tan-03: Never collected, strictly distinct from Offline!
        self.assertEqual(d1["leaf-tan-03"]["availability_state"], "Never collected")
        self.assertIsNone(d1["leaf-tan-03"]["first_success_at"])
        self.assertIsNone(d1["leaf-tan-03"]["last_success_at"])
        self.assertIsNone(d1["leaf-tan-03"]["last_known_snapshot"])
        self.assertEqual(d1["leaf-tan-03"]["current_attempt"]["status"], "failed")
        self.assertEqual(d1["leaf-tan-03"]["current_attempt"]["timestamp"], "2026-10-24T04:00:00Z")
        self.assertEqual(
            (hist_t1["summary"]["online"], hist_t1["summary"]["offline"], hist_t1["summary"]["never_collected"]),
            (1, 1, 1),
        )

        # Total outage round (--no-archive --planned): neither leaf-tan-01 nor leaf-tan-02 advances last_success_at.
        planned = self.base / "planned-all.txt"
        planned.write_text("leaf-tan-01\nleaf-tan-02\nleaf-tan-03\n", encoding="utf-8")
        res_outage = self.run_cli("--type", "eth", "--no-archive", "--planned", str(planned))
        self.assertEqual(res_outage.returncode, 0, res_outage.stdout + res_outage.stderr)
        d_outage = self.by_host(self.history_doc("eth"))
        self.assertEqual(d_outage["leaf-tan-01"]["availability_state"], "Offline")
        self.assertEqual(d_outage["leaf-tan-01"]["last_success_at"], "2026-10-24T04:00:00Z")
        self.assertEqual(d_outage["leaf-tan-02"]["availability_state"], "Offline")
        self.assertEqual(d_outage["leaf-tan-02"]["last_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d_outage["leaf-tan-03"]["availability_state"], "Never collected")
        self.assertIsNone(d_outage["leaf-tan-03"]["last_success_at"])

        # t2 (2026-10-24 06:00Z): leaf-tan-02 recovers with same physical identity.
        t2 = write_archive(
            self.output / "ethernet/eth-info/20261024-0600-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-01", version="5.18.1"),
                "leaf-tan-02.info": switch_info("leaf-tan-02", serial="SER-02", version="5.18.2"),
            },
            environment="prod",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(t2)).returncode, 0)
        d2 = self.by_host(self.history_doc("eth"))
        self.assertEqual(d2["leaf-tan-02"]["availability_state"], "Online")
        self.assertEqual(d2["leaf-tan-02"]["first_success_at"], "2026-10-20T03:00:00Z")
        self.assertEqual(d2["leaf-tan-02"]["last_success_at"], "2026-10-24T06:00:00Z")
        self.assertEqual(d2["leaf-tan-02"]["last_known_snapshot"]["version"], "5.18.2")


class S8RmaAndUnknownIdentityTests(SwitchStatusHistoryTestBase):
    def test_rma_serial_or_mac_change_starts_fresh_history_while_m4_mac_spellings_inherit(self) -> None:
        self.write_devices_csv(
            [
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.11", "02:00:00:00:00:11"),
                ("leaf-tan-02", "eth", "tan-leaf", "192.0.2.12", "02:00:00:00:00:12"),
                ("leaf-tan-03", "eth", "tan-leaf", "192.0.2.13", "02:00:00:00:00:13"),
            ]
        )
        t0 = write_archive(
            self.output / "ethernet/eth-info/20261023-0100-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-ORIG-01", version="5.16.0"),
                "leaf-tan-02.info": switch_info("leaf-tan-02", serial="SER-ORIG-02", version="5.16.0"),
                "leaf-tan-03.info": switch_info("leaf-tan-03", serial="SER-ORIG-03", version="5.16.0"),
            },
            environment="prod",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(t0)).returncode, 0)

        # Round t1 (02:00Z):
        # - leaf-tan-01: CSV MAC rewritten in dotted M4 form (0200.0000.0011 -> same normalized MAC) + same serial -> INHERITS!
        # - leaf-tan-02: RMA hardware swap in rack (serial changes SER-ORIG-02 -> SER-RMA-02, reusing same hostname & IP,
        #   even before CSV eth0_mac is edited) -> FRESH history at t1!
        # - leaf-tan-03: RMA MAC updated in CSV (02:00:00:00:00:13 -> 02-00-00-00-00-93) while new switch is not booted yet ->
        #   FRESH history as Never collected (NOT Offline from old hardware)!
        self.write_devices_csv(
            [
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.11", "0200.0000.0011"),
                ("leaf-tan-02", "eth", "tan-leaf", "192.0.2.12", "02:00:00:00:00:12"),
                ("leaf-tan-03", "eth", "tan-leaf", "192.0.2.13", "02-00-00-00-00-93"),
            ]
        )
        t1 = write_archive(
            self.output / "ethernet/eth-info/20261023-0200-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-ORIG-01", version="5.18.0"),
                "leaf-tan-02.info": switch_info("leaf-tan-02", serial="SER-RMA-02", version="5.18.0"),
            },
            environment="prod",
        )
        res_t1 = self.run_cli("--type", "eth", "--archive", str(t1))
        self.assertEqual(res_t1.returncode, 0, res_t1.stdout + res_t1.stderr)
        d1 = self.by_host(self.history_doc("eth"))

        # leaf-tan-01: M4 normalized MAC & serial both match -> inherited!
        self.assertEqual(d1["leaf-tan-01"]["physical_identity"]["mgmt_mac"], "02:00:00:00:00:11")
        self.assertEqual(d1["leaf-tan-01"]["physical_identity"]["continuity"], "inherited")
        self.assertEqual(d1["leaf-tan-01"]["first_success_at"], "2026-10-23T01:00:00Z")
        self.assertEqual(d1["leaf-tan-01"]["last_success_at"], "2026-10-23T02:00:00Z")

        # leaf-tan-02: RMA serial changed -> fresh history starting at t1!
        self.assertEqual(d1["leaf-tan-02"]["physical_identity"]["serial"], "SER-RMA-02")
        self.assertEqual(d1["leaf-tan-02"]["physical_identity"]["continuity"], "rma_replaced")
        self.assertEqual(d1["leaf-tan-02"]["first_success_at"], "2026-10-23T02:00:00Z")
        self.assertEqual(d1["leaf-tan-02"]["last_success_at"], "2026-10-23T02:00:00Z")
        self.assertEqual(d1["leaf-tan-02"]["last_known_snapshot"]["serial"], "SER-RMA-02")

        # leaf-tan-03: RMA MAC changed & not yet reachable -> Never collected, NOT Offline!
        self.assertEqual(d1["leaf-tan-03"]["physical_identity"]["mgmt_mac"], "02:00:00:00:00:93")
        self.assertEqual(d1["leaf-tan-03"]["physical_identity"]["continuity"], "rma_replaced")
        self.assertEqual(d1["leaf-tan-03"]["availability_state"], "Never collected")
        self.assertIsNone(d1["leaf-tan-03"]["first_success_at"])
        self.assertIsNone(d1["leaf-tan-03"]["last_success_at"])
        self.assertIsNone(d1["leaf-tan-03"]["last_known_snapshot"])

        # Round t2 (03:00Z): leaf-tan-03 boots and is collected with new MAC (even if serial is N/A).
        t2 = write_archive(
            self.output / "ethernet/eth-info/20261023-0300-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-ORIG-01", version="5.18.0"),
                "leaf-tan-02.info": switch_info("leaf-tan-02", serial="SER-RMA-02", version="5.18.0"),
                "leaf-tan-03.info": switch_info("leaf-tan-03", serial="N/A", version="5.18.1"),
            },
            environment="prod",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(t2)).returncode, 0)
        d2 = self.by_host(self.history_doc("eth"))
        self.assertEqual(d2["leaf-tan-03"]["availability_state"], "Online")
        self.assertEqual(d2["leaf-tan-03"]["first_success_at"], "2026-10-23T03:00:00Z")
        self.assertEqual(d2["leaf-tan-03"]["last_success_at"], "2026-10-23T03:00:00Z")

    def test_unknown_physical_identity_never_auto_merges_and_scope_mismatch_never_inherits(self) -> None:
        # Unknown physical identity: CSV eth0_mac is NA and .info serial is N/A.
        self.write_devices_csv(
            [
                ("ib-leaf-01", "ib", "NA", "198.51.100.21", "NA"),
                ("ib-leaf-02", "ib", "NA", "198.51.100.22", "NA"),
            ]
        )
        t0 = write_archive(
            self.output / "infiniband/ib-info/20261023-0100.tar.gz",
            {
                "ib-leaf-01.info": switch_info("ib-leaf-01", kind="IB", system_type="Q3400-RA", serial="N/A"),
                "ib-leaf-02.info": switch_info("ib-leaf-02", kind="IB", system_type="Q3400-RA", serial="SER-IB-KNOWN"),
            },
        )
        self.assertEqual(self.run_cli("--type", "ib", "--archive", str(t0)).returncode, 0)
        d0 = self.by_host(self.history_doc("ib"))
        self.assertFalse(d0["ib-leaf-01"]["physical_identity"]["verified"])
        self.assertTrue(d0["ib-leaf-02"]["physical_identity"]["verified"])

        # t1 (02:00Z):
        # - ib-leaf-01 now reports a real serial (unknown -> known): MUST NOT inherit t0's unverified first_success_at!
        # - ib-leaf-02 now reports N/A serial with NA MAC (known -> unknown): MUST NOT auto-merge into SER-IB-KNOWN!
        t1 = write_archive(
            self.output / "infiniband/ib-info/20261023-0200.tar.gz",
            {
                "ib-leaf-01.info": switch_info("ib-leaf-01", kind="IB", system_type="Q3400-RA", serial="SER-IB-NEW"),
                "ib-leaf-02.info": switch_info("ib-leaf-02", kind="IB", system_type="Q3400-RA", serial=""),
            },
        )
        self.assertEqual(self.run_cli("--type", "ib", "--archive", str(t1)).returncode, 0)
        d1 = self.by_host(self.history_doc("ib"))
        self.assertEqual(d1["ib-leaf-01"]["first_success_at"], "2026-10-23T02:00:00Z")
        self.assertEqual(d1["ib-leaf-01"]["physical_identity"]["continuity"], "unverified_not_merged")
        self.assertEqual(d1["ib-leaf-02"]["first_success_at"], "2026-10-23T02:00:00Z")
        self.assertEqual(d1["ib-leaf-02"]["physical_identity"]["continuity"], "unverified_not_merged")

        # t2 (03:00Z): ib-leaf-02 (which had unverified identity at t1) is missing -> must NOT claim verified Offline!
        t2 = write_archive(
            self.output / "infiniband/ib-info/20261023-0300.tar.gz",
            {
                "ib-leaf-01.info": switch_info("ib-leaf-01", kind="IB", system_type="Q3400-RA", serial="SER-IB-NEW"),
            },
        )
        self.assertEqual(self.run_cli("--type", "ib", "--archive", str(t2)).returncode, 0)
        d2 = self.by_host(self.history_doc("ib"))
        self.assertEqual(d2["ib-leaf-01"]["first_success_at"], "2026-10-23T02:00:00Z")
        self.assertEqual(d2["ib-leaf-01"]["last_success_at"], "2026-10-23T03:00:00Z")
        self.assertEqual(d2["ib-leaf-02"]["availability_state"], "Never collected")
        self.assertIsNone(d2["ib-leaf-02"]["last_success_at"])

        # Cross-project scope isolation: copying site-alpha's ib-device-status.json into site-beta
        # with identical hostname & serial MUST NOT inherit site-alpha's first_success_at!
        other_project = self.base / "DAY0-Prepare/site-beta"
        (other_project / "99-output-monitor/infiniband/ib-info").mkdir(parents=True)
        (other_project / "99-output-monitor/infiniband/ib-status").mkdir(parents=True)
        (other_project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
        (other_project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "ib-leaf-01,ib,NA,198.51.100.21,24,198.51.100.254,NA\n",
            encoding="utf-8",
        )
        (other_project / "99-output-monitor/infiniband/ib-status/ib-device-status.json").write_bytes(
            self.history_path("ib").read_bytes()
        )
        t3_other = write_archive(
            other_project / "99-output-monitor/infiniband/ib-info/20261023-0500.tar.gz",
            {"ib-leaf-01.info": switch_info("ib-leaf-01", kind="IB", system_type="Q3400-RA", serial="SER-IB-NEW")},
        )
        self.assertEqual(self.run_cli("--type", "ib", "--archive", str(t3_other), project=other_project).returncode, 0)
        d_other = self.by_host(self.history_doc("ib", project=other_project))
        self.assertEqual(d_other["ib-leaf-01"]["first_success_at"], "2026-10-23T05:00:00Z")
        self.assertEqual(d_other["ib-leaf-01"]["physical_identity"]["continuity"], "new")


class S8ScopedHostnameAndWp5RangeCompressionTests(SwitchStatusHistoryTestBase):
    def test_cross_network_same_short_key_and_wp5_terminal_range_compression(self) -> None:
        # Cross-network FQDNs sharing short_key 'sw01' are valid per v3.1.16 §3.1,
        # plus contiguous leaf-tan-[01-04] and leaf-oob-[01-03] to test WP-5 compress() on terminal stdout.
        self.write_devices_csv(
            [
                ("sw01.eth.example.test", "eth", "tan-leaf", "192.0.2.10", "02:00:00:00:00:10"),
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.11", "02:00:00:00:00:11"),
                ("leaf-tan-02", "eth", "tan-leaf", "192.0.2.12", "02:00:00:00:00:12"),
                ("leaf-tan-03", "eth", "tan-leaf", "192.0.2.13", "02:00:00:00:00:13"),
                ("leaf-tan-04", "eth", "tan-leaf", "192.0.2.14", "02:00:00:00:00:14"),
                ("leaf-oob-01", "eth", "oob-leaf", "192.0.2.21", "02:00:00:00:00:21"),
                ("leaf-oob-02", "eth", "oob-leaf", "192.0.2.22", "02:00:00:00:00:22"),
                ("leaf-oob-03", "eth", "oob-leaf", "192.0.2.23", "02:00:00:00:00:23"),
                ("sw01.ib.example.test", "ib", "NA", "198.51.100.10", "02:00:00:00:01:10"),
                ("sw01.nvl.example.test", "nvl", "NA", "198.51.100.30", "02:00:00:00:03:10"),
            ]
        )

        # Round 1: sw01.eth and leaf-tan-[01-04] succeed; leaf-oob-[01-03] are never collected; IB/NVL sw01 succeed.
        eth_t0 = write_archive(
            self.output / "ethernet/eth-info/20261023-0100-prod.tar.gz",
            {
                "sw01.info": switch_info("sw01", serial="SER-SW01-ETH"),
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-TAN-01"),
                "leaf-tan-02.info": switch_info("leaf-tan-02", serial="SER-TAN-02"),
                "leaf-tan-03.info": switch_info("leaf-tan-03", serial="SER-TAN-03"),
                "leaf-tan-04.info": switch_info("leaf-tan-04", serial="SER-TAN-04"),
            },
            environment="prod",
        )
        ib_t0 = write_archive(
            self.output / "infiniband/ib-info/20261023-0100.tar.gz",
            {"sw01.info": switch_info("sw01", kind="IB", system_type="Q3400-RA", serial="SER-SW01-IB")},
        )
        nvl_t0 = write_archive(
            self.output / "nvlink/nvsw-info/20261023-0100.tar.gz",
            {"sw01.info": switch_info("sw01", kind="NVLINK", system_type="MNV72", serial="SER-SW01-NVL", psus=(), fans=())},
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(eth_t0)).returncode, 0)
        self.assertEqual(self.run_cli("--type", "ib", "--archive", str(ib_t0)).returncode, 0)
        self.assertEqual(self.run_cli("--type", "nvl", "--archive", str(nvl_t0)).returncode, 0)

        self.assertEqual(
            self.by_host(self.history_doc("eth"))["sw01.eth.example.test"]["availability_state"],
            "Online",
        )
        self.assertEqual(
            self.by_host(self.history_doc("ib"))["sw01.ib.example.test"]["availability_state"],
            "Online",
        )
        self.assertEqual(
            self.by_host(self.history_doc("nvl"))["sw01.nvl.example.test"]["availability_state"],
            "Online",
        )

        # Round 2: only sw01.eth answers -> leaf-tan-[01-04] become Offline, leaf-oob-[01-03] remain Never collected!
        eth_t1 = write_archive(
            self.output / "ethernet/eth-info/20261023-0200-prod.tar.gz",
            {"sw01.info": switch_info("sw01", serial="SER-SW01-ETH")},
            environment="prod",
        )
        res = self.run_cli("--type", "eth", "--archive", str(eth_t1))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        # Terminal output compresses pure same-status host lists via tools.hostname_ranges.compress:
        self.assertIn("leaf-tan-[01-04]", res.stdout)
        self.assertIn("leaf-oob-[01-03]", res.stdout)

        # Structured JSON outputs MUST NEVER compress hostnames!
        issue_hosts = [row["Host Name"] for row in self.issue_doc("eth")["rows"]]
        self.assertEqual(
            issue_hosts,
            [
                "leaf-oob-01",
                "leaf-oob-02",
                "leaf-oob-03",
                "leaf-tan-01",
                "leaf-tan-02",
                "leaf-tan-03",
                "leaf-tan-04",
            ],
        )
        hist_hosts = [entry["hostname"] for entry in self.history_doc("eth")["devices"]]
        for bracket_token in ("leaf-tan-[01-04]", "leaf-oob-[01-03]"):
            self.assertNotIn(bracket_token, issue_hosts)
            self.assertNotIn(bracket_token, hist_hosts)


class S8PartialPlannedCarryAndInventoryRemovalTests(SwitchStatusHistoryTestBase):
    def test_partial_planned_run_preserves_unplanned_history_and_removed_csv_host_is_dropped(self) -> None:
        self.write_devices_csv(
            [
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.11", "02:00:00:00:00:11"),
                ("leaf-spx-01", "eth_spx", "spx-leaf", "192.0.2.13", "02:00:00:00:00:13"),
            ]
        )
        t0 = write_archive(
            self.output / "ethernet/eth-info/20261023-0100-prod.tar.gz",
            {
                "leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-TAN-01"),
                "leaf-spx-01.info": switch_info("leaf-spx-01", serial="SER-SPX-01"),
            },
            environment="prod",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(t0)).returncode, 0)

        # Partial run plans ONLY leaf-spx-01: leaf-tan-01's Online history must be carried intact!
        t1 = write_archive(
            self.output / "ethernet/eth-info/20261023-0200-prod.tar.gz",
            {"leaf-spx-01.info": switch_info("leaf-spx-01", serial="SER-SPX-01", version="5.18.1")},
            environment="prod",
        )
        planned = self.base / "planned-spx.txt"
        planned.write_text("leaf-spx-01\n", encoding="utf-8")
        self.assertEqual(
            self.run_cli("--type", "eth", "--archive", str(t1), "--planned", str(planned)).returncode,
            0,
        )
        d1 = self.by_host(self.history_doc("eth"))
        self.assertEqual(set(d1), {"leaf-tan-01", "leaf-spx-01"})
        self.assertEqual(d1["leaf-tan-01"]["availability_state"], "Online")
        self.assertEqual(d1["leaf-tan-01"]["last_success_at"], "2026-10-23T01:00:00Z")
        self.assertTrue(d1["leaf-tan-01"]["carried"])
        self.assertEqual(d1["leaf-spx-01"]["last_success_at"], "2026-10-23T02:00:00Z")

        # Removing leaf-tan-01 from 02-devices_config.csv drops it from new history output without deleting archives.
        self.write_devices_csv(
            [("leaf-spx-01", "eth_spx", "spx-leaf", "192.0.2.13", "02:00:00:00:00:13")]
        )
        t2 = write_archive(
            self.output / "ethernet/eth-info/20261023-0300-prod.tar.gz",
            {"leaf-spx-01.info": switch_info("leaf-spx-01", serial="SER-SPX-01", version="5.18.2")},
            environment="prod",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(t2)).returncode, 0)
        d2 = self.by_host(self.history_doc("eth"))
        self.assertEqual(set(d2), {"leaf-spx-01"})
        self.assertTrue(t0.is_file() and t1.is_file() and t2.is_file())

    def test_air_environment_history_is_isolated_from_prod_and_rejects_mismatched_archive(self) -> None:
        self.write_devices_csv(
            [
                ("leaf-tan-01", "eth", "tan-leaf", "192.0.2.11", "02:00:00:00:00:11"),
                ("air-leaf-01", "air", "tan-leaf", "192.0.2.61", "02:00:00:00:02:61"),
            ]
        )
        prod_tar = write_archive(
            self.output / "ethernet/eth-info/20261023-0100-prod.tar.gz",
            {"leaf-tan-01.info": switch_info("leaf-tan-01", serial="SER-PROD-01")},
            environment="prod",
        )
        air_tar = write_archive(
            self.output / "ethernet/eth-info/20261023-0200-air.tar.gz",
            {"air-leaf-01.info": switch_info("air-leaf-01", serial="SER-AIR-01", health="Not OK")},
            environment="air",
        )
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(prod_tar)).returncode, 0)
        self.assertEqual(self.run_cli("--type", "eth", "--archive", str(air_tar)).returncode, 0)

        # Prod and AIR histories live in isolated scope files and Issue Tracker keeps prod-only contract.
        prod_hist = self.history_doc("eth", environment="prod")
        air_hist = self.history_doc("eth", environment="air")
        self.assertEqual([d["hostname"] for d in prod_hist["devices"]], ["leaf-tan-01"])
        self.assertEqual([d["hostname"] for d in air_hist["devices"]], ["air-leaf-01"])
        self.assertEqual(self.issue_doc("eth")["rows"], [])

        # Passing an AIR archive with --environment prod fails closed (exit 2) without overwriting prod state.
        mismatch = self.run_cli("--type", "eth", "--environment", "prod", "--archive", str(air_tar))
        self.assertEqual(mismatch.returncode, 2)
        self.assertIn("environment", mismatch.stdout + mismatch.stderr)
        self.assertEqual(self.history_doc("eth", environment="prod")["source"]["archive"], prod_tar.name)

    def test_observed_snapshot_mac_rma_replacement_and_atomic_stage_rollback(self) -> None:
        # UFM row with NA CSV eth0_mac: observed ip -br link MAC change alone triggers fresh RMA history.
        self.write_devices_csv([("ufm01", "server_ufm", "NA", "203.0.113.41", "NA")])
        u0 = write_archive(
            self.output / "infiniband/ufm-info/20261023-0100.tar.gz",
            {"ufm01.info": ufm_info("ufm01", serial="N/A", mgmt_mac="02:00:00:00:04:01")},
        )
        self.assertEqual(self.run_cli("--type", "ufm", "--archive", str(u0)).returncode, 0)
        d0 = self.by_host(self.history_doc("ufm"))["ufm01"]
        self.assertEqual(d0["physical_identity"]["mgmt_mac"], "02:00:00:00:04:01")
        self.assertEqual(d0["first_success_at"], "2026-10-23T01:00:00Z")

        # Same IP, N/A serial, DIFFERENT observed NIC MAC -> RMA replacement resets first_success_at!
        u1 = write_archive(
            self.output / "infiniband/ufm-info/20261023-0200.tar.gz",
            {"ufm01.info": ufm_info("ufm01", serial="N/A", mgmt_mac="02:00:00:00:04:99")},
        )
        self.assertEqual(self.run_cli("--type", "ufm", "--archive", str(u1)).returncode, 0)
        d1 = self.by_host(self.history_doc("ufm"))["ufm01"]
        self.assertEqual(d1["physical_identity"]["mgmt_mac"], "02:00:00:00:04:99")
        self.assertEqual(d1["physical_identity"]["continuity"], "rma_replaced")
        self.assertEqual(d1["first_success_at"], "2026-10-23T02:00:00Z")

        # Atomic two-file staging rollback: if staging the second file fails, the first target stays untouched!
        mod = load_switch_status_module("wt3d1_stage_rollback")
        hist_file = self.history_path("ufm")
        issue_file = self.output / "infiniband/issue-tracker/ufm-switch-status.json"
        prior_hist_bytes = hist_file.read_bytes()
        prior_issue_bytes = issue_file.read_bytes()

        real_stage = mod._stage_status_document

        def fail_on_second(doc, dest, *, suffix=""):
            if dest == issue_file:
                raise OSError("simulated disk full on issue-tracker stage")
            return real_stage(doc, dest, suffix=suffix)

        mod._stage_status_document = fail_on_second
        with self.assertRaises(OSError):
            mod.write_bundle_documents({"schema": "new"}, hist_file, {"schema": "new-issue"}, issue_file)
        self.assertEqual(hist_file.read_bytes(), prior_hist_bytes)
        self.assertEqual(issue_file.read_bytes(), prior_issue_bytes)
        self.assertEqual([p.name for p in hist_file.parent.iterdir()], ["ufm-device-status.json"])

    def test_direct_format_host_list_delegates_to_hostname_ranges_compress(self) -> None:
        mod = load_switch_status_module("wt3d1_format_direct")
        self.assertEqual(
            mod.format_host_list(["leaf-01", "leaf-02", "leaf-03", "leaf-05", "spine-a", "spine-b"]),
            "leaf-[01-03], leaf-05, spine-[a-b]",
        )


class S8MutantFlipVerificationTests(unittest.TestCase):
    """Explicit mutant-flip checks proving assertions catch broken S8 invariants."""

    @staticmethod
    def _assert_s8_invariants(mod) -> None:
        parser = mod.monitor_parser()
        zone = timezone.utc
        inventory_t0 = [
            {
                "hostname": "leaf-01",
                "type": "eth",
                "template": "tan-leaf",
                "eth0_ip": "192.0.2.11",
                "eth0_mac": "02:00:00:00:00:11",
            },
            {
                "hostname": "leaf-02",
                "type": "eth",
                "template": "tan-leaf",
                "eth0_ip": "192.0.2.12",
                "eth0_mac": "02:00:00:00:00:12",
            },
            {
                "hostname": "leaf-unverified",
                "type": "eth",
                "template": "tan-leaf",
                "eth0_ip": "192.0.2.13",
                "eth0_mac": "NA",
            },
        ]
        with tempfile.TemporaryDirectory(prefix="wt3d1-mut-") as tmp:
            base = Path(tmp)
            t0 = write_archive(
                base / "20261023-0100-prod.tar.gz",
                {
                    "leaf-01.info": switch_info("leaf-01", serial="SER-01"),
                    "leaf-unverified.info": switch_info("leaf-unverified", serial="N/A"),
                },
                environment="prod",
            )
            _issue0, hist0 = mod.build_bundle(
                parser,
                "eth",
                project_name="site-mut",
                environment="prod",
                inventory=inventory_t0,
                planned=None,
                archive=t0,
                zone=zone,
                previous_issues=(),
                previous_history=None,
            )
            # t1: leaf-01 & leaf-02 missing; leaf-unverified now gets a serial
            t1 = write_archive(
                base / "20261023-0200-prod.tar.gz",
                {"leaf-unverified.info": switch_info("leaf-unverified", serial="SER-LATER")},
                environment="prod",
            )
            _issue1, hist1 = mod.build_bundle(
                parser,
                "eth",
                project_name="site-mut",
                environment="prod",
                inventory=inventory_t0,
                planned=None,
                archive=t1,
                zone=zone,
                previous_issues=(),
                previous_history=hist0,
            )
            by_h1 = {d["hostname"]: d for d in hist1["devices"]}
            if by_h1["leaf-01"]["last_success_at"] != "2026-10-23T01:00:00Z":
                raise AssertionError("failed attempt advanced last_success_at")
            if by_h1["leaf-01"]["availability_state"] != "Offline":
                raise AssertionError("previously collected device not Offline")
            if by_h1["leaf-02"]["availability_state"] != "Never collected":
                raise AssertionError("never collected device misclassified")
            if by_h1["leaf-unverified"]["first_success_at"] != "2026-10-23T02:00:00Z":
                raise AssertionError("unknown physical identity auto-merged")

            # t2: RMA serial replacement on leaf-01
            t2 = write_archive(
                base / "20261023-0300-prod.tar.gz",
                {"leaf-01.info": switch_info("leaf-01", serial="SER-RMA-99")},
                environment="prod",
            )
            _issue2, hist2 = mod.build_bundle(
                parser,
                "eth",
                project_name="site-mut",
                environment="prod",
                inventory=inventory_t0,
                planned=None,
                archive=t2,
                zone=zone,
                previous_issues=(),
                previous_history=hist1,
            )
            by_h2 = {d["hostname"]: d for d in hist2["devices"]}
            if by_h2["leaf-01"]["first_success_at"] != "2026-10-23T03:00:00Z":
                raise AssertionError("RMA serial replacement leaked old first_success_at")

    def test_invariants_pass_on_real_module_and_fail_on_each_mutant(self) -> None:
        real_mod = load_switch_status_module("wt3d1_mutant_base")
        self._assert_s8_invariants(real_mod)

        # Mutant 1: physical identity check blindly returns True (merges RMA & unknown identities)
        mut_identity = load_switch_status_module("wt3d1_mutant_identity")
        mut_identity.physical_identity_matches = lambda *_args, **_kwargs: (True, "inherited")
        with self.assertRaises(AssertionError):
            self._assert_s8_invariants(mut_identity)

        # Mutant 2: missing state collapses Never collected into Offline
        mut_state = load_switch_status_module("wt3d1_mutant_state")
        mut_state.classify_availability_state = lambda *, collected, has_prior_success: (
            "Online" if collected else "Offline"
        )
        with self.assertRaises(AssertionError):
            self._assert_s8_invariants(mut_state)

        # Mutant 3: failed collection advances last_success_at to current attempt timestamp
        mut_advance = load_switch_status_module("wt3d1_mutant_advance")
        orig_record = mut_advance.build_device_history_record

        def buggy_record(*args, **kwargs):
            rec = copy.deepcopy(orig_record(*args, **kwargs))
            if not rec["collected"]:
                rec["last_success_at"] = rec["current_attempt"]["timestamp"]
            return rec

        mut_advance.build_device_history_record = buggy_record
        with self.assertRaises(AssertionError):
            self._assert_s8_invariants(mut_advance)


if __name__ == "__main__":
    unittest.main()
