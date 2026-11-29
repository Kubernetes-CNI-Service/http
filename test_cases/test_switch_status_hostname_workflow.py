"""Switch-status finds a CSV full-name device in a collection that reports its short name (v3.1.7 H10 WP-5).

Workflow: the real monitor/issue-tracker/switch-status.py runs as a script, loads the real monitor page parser
and through it the real tools/device_identity.py. The inventory writes full names, the cron.sh archive holds
the switches' short names; the rows must be found, not "Not collected" (问题文档 I-007 :425「是不是同一台设备」;
开发计划 §3 H10 行下的「名字」条).
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "monitor/issue-tracker/switch-status.py"
SEP = "#" * 60
DOMAIN = "site07.example.test"


def section(command, output):
    return f"{SEP}\n# Execute Command: {command}\n{SEP}\n{output}\n"


def switch_info(host):
    """One sw-info.sh snapshot with a failed PSU, so the found switch still gets a row."""
    inventory = ["Component  HW Version  Model  Serial  State  Type",
                 "---------  ----------  -----  ------  -----  ----",
                 "PSU1  A1  M1  S1  ok  psu", "PSU2  A1  M1  S1  fail  psu", "FAN1/1  A1  M2  S2  ok  fan"]
    temperature = ["Name  Cur Temp (C)  Crit Temp  Max Temp  Min Temp  State",
                   "----  ------------  ---------  --------  --------  -----",
                   "Asic-Temp-Sensor  64  105  95  5  ok"]
    return (f"Device: {host}\nSwitch Type: ETH (SN5600)\nCollect Time: 2026-10-23 03:00:00\n"
            + section("nv show platform", "serial-number  SER-NAME-0001\nsystem-type    SN5600")
            + section("nv show platform inventory", "\n".join(inventory))
            + section("nv show platform environment temperature", "\n".join(temperature))
            + section("nv show system health", "status      OK\nstatus-led  green")
            + "# Collect complete\n")


class SwitchStatusHostnameWorkflowTests(unittest.TestCase):
    def test_full_csv_name_is_found_by_its_collected_short_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "DAY0-Prepare/site"
            output = project / "99-output-monitor"
            for directory in ("ethernet/eth-info", "infiniband/ib-info", "infiniband/ufm-info", "nvlink/nvsw-info"):
                (output / directory).mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                f"leaf-tan-01.{DOMAIN},eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11\n"
                f"leaf-tan-02.{DOMAIN},eth,tan-leaf,192.0.2.12,24,192.0.2.254,02:00:00:00:00:12\n", encoding="utf-8")
            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            archive = output / "ethernet/eth-info/20261023-0300-prod.tar.gz"
            members = {"leaf-tan-01.info": switch_info("leaf-tan-01"),
                       "collection.json": json.dumps({"schema_version": 1, "environment": "prod",
                                                      "collector": "cron.sh", "device_count": 1})}
            with tarfile.open(archive, "w:gz") as bundle:
                for name, text in members.items():
                    data = text.encode("utf-8")
                    member = tarfile.TarInfo(f"20261023-0300-prod/{name}")
                    member.size = len(data)
                    bundle.addfile(member, io.BytesIO(data))
            done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--project-dir", str(project), "--type", "eth",
                                   "--archive", str(archive)], capture_output=True, text=True, timeout=120,
                                  stdin=subprocess.DEVNULL, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            document = json.loads((output / "ethernet/issue-tracker/eth-switch-status.json").read_text(encoding="utf-8"))
        rows = {row["Host Name"]: row["Issue Description"] for row in document["rows"]}
        self.assertEqual(document["collected"], 1, rows)
        self.assertNotIn("Not collected", rows[f"leaf-tan-01.{DOMAIN}"])
        self.assertIn("PSU2", rows[f"leaf-tan-01.{DOMAIN}"])
        self.assertIn("Not collected", rows[f"leaf-tan-02.{DOMAIN}"], "the other switch is really absent")

    def test_two_inventory_rows_with_one_short_name_are_not_guessed(self):
        # 问题文档 :428「短名必须唯一」; v3.1.7 指导 WP-5 第 1 条 (:1056): several inventory rows with one short name
        # are never matched to a snapshot, and one warning line names the short name and the count.
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "DAY0-Prepare/site"
            output = project / "99-output-monitor"
            for directory in ("ethernet/eth-info", "infiniband/ib-info", "infiniband/ufm-info", "nvlink/nvsw-info"):
                (output / directory).mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                f"leaf-tan-01.{DOMAIN},eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11\n"
                "leaf-tan-01.site08.example.test,eth,tan-leaf,192.0.2.12,24,192.0.2.254,02:00:00:00:00:12\n",
                encoding="utf-8")
            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            archive = output / "ethernet/eth-info/20261023-0300-prod.tar.gz"
            members = {"leaf-tan-01.info": switch_info("leaf-tan-01"),
                       "collection.json": json.dumps({"schema_version": 1, "environment": "prod",
                                                      "collector": "cron.sh", "device_count": 1})}
            with tarfile.open(archive, "w:gz") as bundle:
                for name, text in members.items():
                    data = text.encode("utf-8")
                    member = tarfile.TarInfo(f"20261023-0300-prod/{name}")
                    member.size = len(data)
                    bundle.addfile(member, io.BytesIO(data))
            done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--project-dir", str(project), "--type", "eth",
                                   "--archive", str(archive)], capture_output=True, text=True, timeout=120,
                                  stdin=subprocess.DEVNULL, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            document = json.loads((output / "ethernet/issue-tracker/eth-switch-status.json").read_text(encoding="utf-8"))
        rows = {row["Host Name"]: row["Issue Description"] for row in document["rows"]}
        for host in (f"leaf-tan-01.{DOMAIN}", "leaf-tan-01.site08.example.test"):
            self.assertIn("Not collected", rows[host], rows)
            self.assertNotIn("PSU2", rows[host], rows)
        warnings = [line for line in (done.stdout + done.stderr).splitlines()
                    if "leaf-tan-01" in line and " 2 " in line and "." not in line.split("leaf-tan-01", 1)[1][:1]]
        self.assertEqual(len(warnings), 2, done.stdout + done.stderr)   # one per inventory row looked up

    def test_two_snapshots_with_one_short_name_are_not_guessed(self):
        # 问题文档 :428「短名必须唯一」; v3.1.7 指导 WP-5 第 1 条 (:1056)「不取其中一台」「记一行警告写明这个短名和几台」:
        # the archive holds two snapshots with the inventory row's short name; neither is taken, one warning line
        # names the short name and the count (independent review S3).
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "DAY0-Prepare/site"
            output = project / "99-output-monitor"
            for directory in ("ethernet/eth-info", "infiniband/ib-info", "infiniband/ufm-info", "nvlink/nvsw-info"):
                (output / directory).mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                f"leaf-tan-01.{DOMAIN},eth,tan-leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11\n", encoding="utf-8")
            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            archive = output / "ethernet/eth-info/20261023-0300-prod.tar.gz"
            members = {f"leaf-tan-01.{DOMAIN}.info": switch_info(f"leaf-tan-01.{DOMAIN}"),
                       "leaf-tan-01.site08.example.test.info": switch_info("leaf-tan-01.site08.example.test"),
                       "collection.json": json.dumps({"schema_version": 1, "environment": "prod",
                                                      "collector": "cron.sh", "device_count": 2})}
            with tarfile.open(archive, "w:gz") as bundle:
                for name, text in members.items():
                    data = text.encode("utf-8")
                    member = tarfile.TarInfo(f"20261023-0300-prod/{name}")
                    member.size = len(data)
                    bundle.addfile(member, io.BytesIO(data))
            done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--project-dir", str(project), "--type", "eth",
                                   "--archive", str(archive)], capture_output=True, text=True, timeout=120,
                                  stdin=subprocess.DEVNULL, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            document = json.loads((output / "ethernet/issue-tracker/eth-switch-status.json").read_text(encoding="utf-8"))
        rows = {row["Host Name"]: row["Issue Description"] for row in document["rows"]}
        self.assertIn("Not collected", rows[f"leaf-tan-01.{DOMAIN}"], rows)
        self.assertNotIn("PSU2", rows[f"leaf-tan-01.{DOMAIN}"], rows)
        warnings = [line for line in (done.stdout + done.stderr).splitlines()
                    if "leaf-tan-01" in line and " 2 " in line and "." not in line.split("leaf-tan-01", 1)[1][:1]]
        self.assertEqual(len(warnings), 1, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
