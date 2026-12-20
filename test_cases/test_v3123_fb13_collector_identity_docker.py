#!/usr/bin/env python3
"""Independent contract & multi-script workflow tests for v3.1.23 Codex Feedback-13 (`FB13B`):

Covers:
1. `M2` (`monitor/collector-cron.py`):
   - `_extract_ufm_remote_identities` / `_verify_ufm_candidate_identity` ignores peer hostnames and
     arbitrary `Serial:` lines in command body output (`ufm status`, `ufm_ha_cluster status`, `lsblk`),
     rejects conflicting header self-identity fields (`Device:` vs `Short Host:`, or conflicting self-SNs),
     and rejects cross-domain duplicate-short-key FQDN mismatches;
   - `ufm_ha_start` and `ufm_ibdiag_start` verify VIP holder identity BEFORE issuing `mkdir`/`scp`/`nohup`,
     ensuring zero background tasks or remote files on a wrong VIP holder while preserving normal + failover runs;
   - End-to-end `collector-cron.py` -> `switch-status.py` workflow proving a wrong UFM node mentioning
     `ufm01.site-a` in body output is never archived and never advances `switch-status.py` history.
2. `M3` & `N1` (`monitor/issue-tracker/switch-status.py`):
   - `M3`: Deterministic global 1-to-1 snapshot claiming across both CSV row orders (`[mgmt-a, mgmt-b]` and
     `[mgmt-b, mgmt-a]`), single archive (`ufm01.site-b.info`), dual archives (`ufm01.site-a.info` +
     `ufm01.site-b.info`), ambiguous shortname-only archive (`ufm01.info`), and UFM HA failover role migration;
   - `N1`: `reset_replaced_device_history` and `device-replacements.json` cutoff resolution strictly isolate
     same-short-name cross-network FQDNs (`sw01.eth.test` vs `sw01.ib.test` vs `sw01.nvl.test`) across both
     orders and filter replacement records by `device_type` / `type` / `network`.
3. `M4a` & `M5` (`ztp/backup/yaml-collect.py` & `monitor/collector-cron.py`):
   - `M4a`: Static backup fails closed (0 YAML written) when `eth0_mac` or `sn` SSH read fails (`rc != 0`),
     returns empty, returns placeholder (`UNKNOWN`, `NA`, `Default string`, `To be filled by O.E.M.`), or mismatches;
   - `M5` (`yaml-collect.py`): Static or dynamic-transition device with configured `sn` enforces BOTH `eth0_mac`
     AND `sn` on `transition_ssh_ips` / `dynamic_dhcp`, while pure dynamic devices without configured `sn` keep MAC-only;
   - `M5` (`collector-cron.py`): `prepare_ssh_host_resilient` enforces configured inventory `sn` alongside runtime
     `eth0_mac` when matched via `dhcp-lease-transition`, writing zero `authorized_keys` on SN mismatch.
4. `M4b` (`tools/collect-ztp-diagnostics.py`):
   - `REMOTE_PROBE` emits explicit `short_host=`, `eth0_mac=`, `eth1_mac=`, `sn=` lines even when `eth1` is absent;
   - `collect_live_device` enforces conjunctive identity checks (`hostname`, `MAC`, and `SN` whenever configured,
     never allowing empty/placeholder `SN` to pass when `expected_sn` is set) with zero payload files written on failure.
5. `M6` (`tools/etc_hosts.py`):
   - `project_bound_master_rows` rejects duplicate single-value columns (`sn`, `config_method`, `template`,
     `eth0_gw`, `eth0_mac`, `eth1_ip`, `eth1_mac`, `bmc_ip`) and truncated non-server rows (`eth`, `ib`, `nvl`, `spx`, `air`),
     while accepting valid repeated VLAN/EVPN `netmask` groups and valid `server`/`server_mgmt`/`server_ufm` short rows
     (unless `source_yaml_*` metadata columns are present).
6. `M7` (`docker/entrypoint.py` & `tools/http-doctor.py`):
   - `entrypoint.py`: `record_active_runtime_state` checks `supervisorctl start switch-collection` result and
     post-start `supervisorctl status` (polling `STARTING`), recording `active=False` and raising `RuntimeError`
     (`EntrypointError`, CLI exit `1`) if `switch-collection` fails to reach `RUNNING`;
   - `http-doctor.py`: When `dhcp-server` is disabled in `01-global.yaml`, reports `status="OK"`,
     `state="DISABLED (expected)"`, and `host_observed_state` whether host `isc-dhcp-server.service` is `inactive`,
     `failed`, or `active`, skips scoring lease pools (`verification_state="disabled_expected"`), and prints
     `DISABLED (expected)` for both DHCP service and DHCP pool in human output.
7. `L5-dup` (`host-tools/deploy.sh`):
   - Rejects multiple conflicting `# image-id:` lines in `SHA256SUMS` regardless of order (`A` then `B` AND `B` then `A`),
     and rejects `manifest.json` `Config` sha256 vs `# image-id:` conflicts BEFORE `docker load` and BEFORE stopping or
     removing any existing container.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_mod(name: str, rel_path: str):
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    assert spec is not None and spec.loader is not None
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


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_tar_gz(target: Path, members: dict[str, str | bytes], *, prefix_stamp: bool = True) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    stamp = target.name[: -len(".tar.gz")] if target.name.endswith(".tar.gz") else "bundle"
    with tarfile.open(target, "w:gz") as tf:
        for rel_name, content in sorted(members.items()):
            raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            arcname = f"{stamp}/{rel_name}" if prefix_stamp else rel_name
            ti = tarfile.TarInfo(arcname)
            ti.size = len(raw)
            ti.mtime = 1797681900
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(raw))
    return target


def _cmd_section(cmd: str, body: str) -> str:
    sep = "#" * 52
    return f"\n{sep}\n# Execute Command: {cmd}\n{sep}\n{body}\n"


def _ufm_info_doc(
    host: str,
    *,
    short_host: str | None = None,
    header_serial: str = "MT2600UFM01",
    dmi_serial: str | None = None,
    mac: str = "02:00:00:00:aa:01",
    enterprise: str = "active",
    extra_body: str = "",
    collect_time: str = "2026-12-20 10:00:00",
) -> str:
    eff_short = short_host if short_host is not None else host.split(".", 1)[0]
    eff_dmi_sn = header_serial if dmi_serial is None else dmi_serial
    return (
        "====================================================\n"
        f"Device:       {host}\n"
        f"Short Host:   {eff_short}\n"
        f"Serial:       {header_serial}\n"
        "Server Type:  UFM\n"
        f"Collect Time: {collect_time}\n"
        "====================================================\n"
        + _cmd_section("hostname", host)
        + _cmd_section("dmidecode -s system-serial-number", eff_dmi_sn)
        + _cmd_section("dmidecode -s system-manufacturer", "NVIDIA")
        + _cmd_section("dmidecode -s system-product-name", "UFM3.5")
        + _cmd_section("cat /etc/ufm-release", "UFM_APPLIANCE=6.23.0-5")
        + _cmd_section("ip -br link", f"eno1 UP {mac} <BROADCAST,UP>")
        + _cmd_section("systemctl is-active ufm-enterprise", enterprise)
        + ( _cmd_section("ufm status", extra_body) if extra_body else "" )
        + "\n====================================================\n"
        "# Collect complete\n"
        "====================================================\n"
    )


def _ufm_ha_doc(primary: str, standby: str, *, mac: str = "02:00:00:00:aa:01") -> str:
    ha_body = (
        f"Current DC: {primary} (version 2.1.2) - partition with quorum\n"
        "2 nodes configured\n"
        f"Online: [ {primary} {standby} ]\n"
        "Full List of Resources:\n"
        "  * Clone Set: drbd_res-clone [drbd_res] (promotable):\n"
        f"    * Masters: [ {primary} ]\n"
        f"    * Slaves: [ {standby} ]\n"
        "  * Resource Group: ufm-ha-group:\n"
        f"    * ufm-vip\t(ocf::heartbeat:IPaddr2):\tStarted {primary}\n"
        f"    * ufm-enterprise\t(systemd:ufm-enterprise):\tStarted {primary}\n"
        "Daemon Status:\n"
        "  corosync: active/enabled\n"
        "  pacemaker: active/enabled\n"
        "DRBD_CONNECTIVITY: Connected\n"
        "DISK_STATE: UpToDate\n"
        "PEER_DISK_STATE: UpToDate\n"
        "VIRTUAL_IP: 198.51.100.39\n"
    )
    return (
        "====================================================\n"
        f"Device:       {primary}\n"
        f"Short Host:   {primary.split('.', 1)[0]}\n"
        "Serial:       MT2600UFM01\n"
        "Server Type:  UFM-HA\n"
        "Collect Time: 2026-12-20 10:00:00\n"
        "====================================================\n"
        + _cmd_section("hostname", primary)
        + _cmd_section("ip -br link", f"eno1 UP {mac} <BROADCAST,UP>")
        + _cmd_section("ufm_ha_cluster status", ha_body)
        + _cmd_section("ufm_enterprise_sanity.sh", "Sanity tests completed successfully!")
        + "\n====================================================\n"
        "# Collect complete\n"
        "====================================================\n"
    )


class Fb13M2UfmSelfIdentityAndVipPrecheckTests(unittest.TestCase):
    """`M2`: Strict UFM self-identity header/probe extraction, conflict rejection & pre-nohup VIP verification."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.collector = _load_mod("fb13_collector_mod", "monitor/collector-cron.py")
        cls.sw_status = _load_mod("fb13_sw_status_mod", "monitor/issue-tracker/switch-status.py")

    def test_m2_body_peer_hostname_and_body_serial_never_satisfy_ufm_identity_and_header_conflicts_fail(self) -> None:
        parsed = self.collector.parse_collector_argv(["--network", "infiniband", "--scope", "prod"])
        runner = self.collector.CollectorRun(parsed)
        runner.inventory_macs = {}
        runner.inventory_sns = {}
        runner.ufm_hosts = ["ufm01.site-a|198.51.100.31", "ufm02.site-a|198.51.100.32"]
        runner.ufm_candidates = list(runner.ufm_hosts)

        # 1) Exact Codex M2 reproduction: Device/Short Host are `ufm02.site-a` / `ufm02`, body mentions `ufm01.site-a` on its own line!
        wrong_snap_with_peer_line = _ufm_info_doc(
            "ufm02.site-a",
            header_serial="",
            dmi_serial="",
            extra_body="Peer Node:\nufm01.site-a\nSerial: UFMSN0001\n",
        )
        ok_peer, why_peer = runner._verify_ufm_candidate_identity("ufm01.site-a", wrong_snap_with_peer_line)
        self.assertFalse(ok_peer, f"Body mention of ufm01.site-a must never pass: {why_peer}")
        ok_self, _ = runner._verify_ufm_candidate_identity("ufm02.site-a", wrong_snap_with_peer_line)
        self.assertTrue(ok_self)

        # 2) Body `Serial: UFMSN0001` inside lsblk/ufm status MUST NOT satisfy configured SN `UFMSN0001`!
        runner.inventory_sns = {"ufm01.site-a": "UFMSN0001"}
        ok_body_sn, why_body_sn = runner._verify_ufm_candidate_identity("ufm01.site-a", wrong_snap_with_peer_line)
        self.assertFalse(ok_body_sn, why_body_sn)

        # 3) Conflicting authoritative self-identity header fields (`Device: ufm02.site-a` vs `Short Host: ufm01`) -> FAIL CLOSED!
        runner.inventory_sns = {}
        conflicting_host_hdr = _ufm_info_doc("ufm02.site-a", short_host="ufm01", header_serial="", dmi_serial="")
        for target in ("ufm01.site-a", "ufm02.site-a"):
            ok_conf_h, why_conf_h = runner._verify_ufm_candidate_identity(target, conflicting_host_hdr)
            self.assertFalse(ok_conf_h, f"{target} must reject conflicting self-hostname headers")
            self.assertIn("冲突", why_conf_h)

        # 4) Conflicting authoritative self-serial sources (`Serial: UFMSN0001` vs `dmidecode: UFMSN0002`) -> FAIL CLOSED!
        runner.inventory_sns = {"ufm01.site-a": "UFMSN0001"}
        conflicting_sn_doc = _ufm_info_doc("ufm01.site-a", header_serial="UFMSN0001", dmi_serial="UFMSN0002")
        ok_conf_sn, why_conf_sn = runner._verify_ufm_candidate_identity("ufm01.site-a", conflicting_sn_doc)
        self.assertFalse(ok_conf_sn)
        self.assertIn("冲突", why_conf_sn)

        # 5) Cross-domain UFMs sharing short_key (`ufm01.site-a` vs `ufm01.site-b`): `Device: ufm01.site-b` rejected for `ufm01.site-a`!
        runner.inventory_sns = {}
        runner.ufm_hosts = ["ufm01.site-a|198.51.100.31", "ufm01.site-b|198.51.100.32"]
        runner.ufm_candidates = list(runner.ufm_hosts)
        site_b_doc = _ufm_info_doc("ufm01.site-b", short_host="ufm01", header_serial="", dmi_serial="")
        ok_wrong_dom, _ = runner._verify_ufm_candidate_identity("ufm01.site-a", site_b_doc)
        ok_right_dom, _ = runner._verify_ufm_candidate_identity("ufm01.site-b", site_b_doc)
        self.assertFalse(ok_wrong_dom)
        self.assertTrue(ok_right_dom)

        # 6) Legacy fallback (`# Execute Command: hostname` without explicit header fields) works when consistent:
        legacy_doc = _cmd_section("hostname", "ufm01.site-a") + "\n# Collect complete\n"
        ok_leg, _ = runner._verify_ufm_candidate_identity("ufm01.site-a", legacy_doc)
        ok_leg_wrong, _ = runner._verify_ufm_candidate_identity("ufm01.site-b", legacy_doc)
        self.assertTrue(ok_leg)
        self.assertFalse(ok_leg_wrong)

    def test_m2_vip_wrong_holder_never_launches_nohup_and_workflow_blocks_poisoned_ufm_snapshot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb13-m2-wf-") as td:
            base = Path(td).resolve()
            mon = base / "infiniband/monitor"
            (mon / "ufm-info").mkdir(parents=True)
            (mon / "ufm-ibdiagnet").mkdir(parents=True)
            shutil.copy2(ROOT / "infiniband/monitor/ufm-info.sh", mon / "ufm-info.sh")
            shutil.copy2(ROOT / "infiniband/monitor/ufm-ibdiagnet.sh", mon / "ufm-ibdiagnet.sh")
            (mon / "01-global.yaml").write_text('servers:\n  - ufm:\n      vip: "198.51.100.39"\n', encoding="utf-8")

            runner = self.collector.CollectorRun(self.collector.ParsedCollectorArgs(entry_path=str(mon / "cron.sh")))
            runner.ssh_opts = []
            runner.ufm_hosts = ["ufm01.site-a|198.51.100.31", "ufm02.site-a|198.51.100.32"]
            runner.ufm_candidates = list(runner.ufm_hosts)
            runner.inventory_macs = {
                "ufm01.site-a": "02:00:00:00:aa:01",
                "ufm02.site-a": "02:00:00:00:aa:02",
            }
            runner.inventory_sns = {}

            vip_commands: list[str] = []
            scp_calls: list[list[str]] = []

            def fake_ufm_ssh_rogue(host: str, cmd: str) -> subprocess.CompletedProcess[str]:
                if host == "198.51.100.39":
                    vip_commands.append(cmd)
                    # Rogue VIP node mentions `ufm01.site-a` in unrelated line, but its own identity is `rogue-box`!
                    return subprocess.CompletedProcess(
                        ["ssh"],
                        0,
                        "vip_hostname=rogue-box.lab\nvip_short_hostname=rogue-box\nvip_serial=ROGUESN01\n"
                        "eno1 UP 02:00:00:00:ff:99\nufm01.site-a\n",
                        "",
                    )
                return subprocess.CompletedProcess(["ssh"], 0, "", "")

            with mock.patch.object(runner, "ufm_ssh", side_effect=fake_ufm_ssh_rogue), mock.patch.object(
                self.collector,
                "_run_cmd",
                side_effect=lambda argv, **_kw: (scp_calls.append(list(argv)), subprocess.CompletedProcess(list(argv), 0, "", ""))[1],
            ):
                self.assertFalse(runner.ufm_ha_start())
                self.assertFalse(runner.ufm_ibdiag_start())

            self.assertEqual([], [c for c in vip_commands if "nohup" in c], f"nohup launched on rogue VIP: {vip_commands}")
            self.assertEqual([], [c for c in vip_commands if "mkdir" in c], f"mkdir ran on rogue VIP: {vip_commands}")
            self.assertEqual([], scp_calls, f"scp ran on rogue VIP: {scp_calls}")

            # Now verify real `ufm_info_fetch` -> `switch-status.py` workflow when `198.51.100.31` returns
            # `ufm02.site-a` header with standalone `ufm01.site-a` in body (no MAC/SN configured):
            proj = base / "DAY0-Prepare/site-m2"
            (proj / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
            (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            (proj / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "ufm01.site-a,server_ufm,NA,198.51.100.31,\n"
                "ufm02.site-a,server_ufm,NA,198.51.100.32,\n",
                encoding="utf-8",
            )

            fetch_runner = self.collector.CollectorRun(self.collector.ParsedCollectorArgs(entry_path=str(mon / "cron.sh")))
            fetch_runner.ssh_opts = []
            fetch_runner.retrieve_first_wait = 0
            fetch_runner.retrieve_poll = 0
            fetch_runner.ufm_wait = 2
            fetch_runner.ufm_info_started = 0.0
            fetch_runner.ufm_hosts = ["ufm01.site-a|198.51.100.31", "ufm02.site-a|198.51.100.32"]
            fetch_runner.ufm_candidates = list(fetch_runner.ufm_hosts)
            fetch_runner.ufm_triggered = [
                ("ufm01.site-a", "198.51.100.31", ""),
                ("ufm02.site-a", "198.51.100.32", ""),
            ]
            info_stage = mon / "ufm-info/20261220-1000"
            info_stage.mkdir(parents=True)
            fetch_runner.ufm_info_dir = info_stage

            poisoned_for_ufm01 = _ufm_info_doc(
                "ufm02.site-a",
                header_serial="",
                dmi_serial="",
                extra_body="ufm01.site-a\n",
            )
            valid_for_ufm02 = _ufm_info_doc("ufm02.site-a", header_serial="MT2600UFM02")

            orig_run_cmd = self.collector._run_cmd

            def fake_scp_cmd(argv, **_kw):
                argv_l = [str(a) for a in argv]
                if argv_l and argv_l[0] == "scp":
                    src, dst = argv_l[-2], Path(argv_l[-1])
                    if "198.51.100.31:" in src:
                        dst.write_text(poisoned_for_ufm01, encoding="utf-8")
                    elif "198.51.100.32:" in src:
                        dst.write_text(valid_for_ufm02, encoding="utf-8")
                    return subprocess.CompletedProcess(argv_l, 0, "", "")
                return orig_run_cmd(argv, **_kw)

            with mock.patch.object(
                fetch_runner,
                "ufm_ssh",
                side_effect=lambda _h, cmd: subprocess.CompletedProcess(
                    ["ssh"], 1 if ".ufm-obs.tgz" in cmd else 0, "/root/monitor/node.info\n", ""
                ),
            ), mock.patch.object(self.collector, "_run_cmd", side_effect=fake_scp_cmd):
                fetch_ok = fetch_runner.ufm_info_fetch()

            self.assertFalse(fetch_ok, "Poisoned ufm01 snapshot must make ufm_info_fetch report partial failure")
            tar_path = Path(fetch_runner.ufm_info_archive)
            self.assertTrue(tar_path.is_file())
            with tarfile.open(tar_path, "r:gz") as tf:
                archived_names = {Path(m.name).name for m in tf.getmembers() if m.isfile()}
            self.assertEqual({"ufm02.site-a.info"}, archived_names)

            # Feed real produced archive into `switch-status.py`: ufm01.site-a MUST remain Never collected!
            rc_sw = self.sw_status.main(["--project-dir", str(proj), "--device-type", "ufm", "--archive", str(tar_path)])
            self.assertEqual(0, rc_sw)
            hist_doc = json.loads((proj / "99-output-monitor/infiniband/ufm-status/ufm-device-status.json").read_text(encoding="utf-8"))
            by_h = {d["hostname"]: d for d in hist_doc["devices"]}
            self.assertFalse(by_h["ufm01.site-a"]["collected"])
            self.assertEqual("Never collected", by_h["ufm01.site-a"]["availability_state"])
            self.assertTrue(by_h["ufm02.site-a"]["collected"])
            self.assertEqual("Online", by_h["ufm02.site-a"]["availability_state"])


class Fb13M3AndN1SwitchStatusMatchingAndCutoffTests(unittest.TestCase):
    """`M3` 1-to-1 UFM/switch snapshot claiming & `N1` cross-network exact-FQDN replacement cutoff isolation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.sw_status = _load_mod("fb13_m3_sw_status", "monitor/issue-tracker/switch-status.py")

    def test_m3_one_to_one_alias_snapshot_claiming_both_orders_dual_domains_short_ambiguity_and_ha_failover(self) -> None:
        for reversed_rows in (False, True):
            with self.subTest(reversed_rows=reversed_rows), tempfile.TemporaryDirectory(prefix="fb13-m3-") as td:
                proj = Path(td).resolve() / "site-m3"
                (proj / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
                (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
                rows = [
                    "mgmt-a,server_ufm,NA,198.51.100.31,02:00:00:00:aa:01",
                    "mgmt-b,server_ufm,NA,198.51.100.32,02:00:00:00:aa:02",
                ]
                if reversed_rows:
                    rows.reverse()
                (proj / "02-devices_config.csv").write_text(
                    "hostname,type,template,eth0_ip,eth0_mac\n" + "\n".join(rows) + "\n",
                    encoding="utf-8",
                )
                (proj / "04-device-aliases.csv").write_text(
                    "P2P Device Name,Alias\n"
                    "ufm01.site-a,mgmt-a\n"
                    "ufm01.site-b,mgmt-b\n",
                    encoding="utf-8",
                )

                # 1) Single archive `ufm01.site-b.info`: ONLY `mgmt-b` may claim it; `mgmt-a` stays uncollected!
                arch_single = _make_tar_gz(
                    proj / "99-output-monitor/infiniband/ufm-info/20261220-1000.tar.gz",
                    {"ufm01.site-b.info": _ufm_info_doc("ufm01.site-b", header_serial="MT2600UFM01B")},
                )
                self.assertEqual(
                    0,
                    self.sw_status.main(["--project-dir", str(proj), "--device-type", "ufm", "--archive", str(arch_single)]),
                )
                hist_path = proj / "99-output-monitor/infiniband/ufm-status/ufm-device-status.json"
                by_h1 = {d["hostname"]: d for d in json.loads(hist_path.read_text(encoding="utf-8"))["devices"]}
                self.assertFalse(by_h1["mgmt-a"]["collected"])
                self.assertIsNone(by_h1["mgmt-a"]["last_success_at"])
                self.assertEqual("", by_h1["mgmt-a"]["physical_identity"]["serial"])
                self.assertTrue(by_h1["mgmt-b"]["collected"])
                self.assertIsNotNone(by_h1["mgmt-b"]["last_success_at"])
                self.assertEqual("MT2600UFM01B", by_h1["mgmt-b"]["physical_identity"]["serial"])

                # 2) Shortname-only archive `ufm01.info` against 2 `ufm01.*` alias candidates -> NEITHER claims it!
                hist_path.unlink()
                arch_short = _make_tar_gz(
                    proj / "99-output-monitor/infiniband/ufm-info/20261220-1005.tar.gz",
                    {"ufm01.info": _ufm_info_doc("ufm01", header_serial="MT2600AMB99")},
                )
                self.assertEqual(
                    0,
                    self.sw_status.main(["--project-dir", str(proj), "--device-type", "ufm", "--archive", str(arch_short)]),
                )
                by_h_amb = {d["hostname"]: d for d in json.loads(hist_path.read_text(encoding="utf-8"))["devices"]}
                for h_key in ("mgmt-a", "mgmt-b"):
                    self.assertFalse(by_h_amb[h_key]["collected"], by_h_amb[h_key])
                    self.assertIsNone(by_h_amb[h_key]["last_success_at"])
                    self.assertIn("ambiguous", str(by_h_amb[h_key]["current_attempt"]["failure_reason"]).lower())

                # 3) Dual snapshots `ufm01.site-a.info` + `ufm01.site-b.info`: each binds 1-to-1 to its exact owner!
                arch_dual = _make_tar_gz(
                    proj / "99-output-monitor/infiniband/ufm-info/20261220-1010.tar.gz",
                    {
                        "ufm01.site-a.info": _ufm_info_doc("ufm01.site-a", header_serial="MT2600UFMA1"),
                        "ufm01.site-b.info": _ufm_info_doc("ufm01.site-b", header_serial="MT2600UFMB2"),
                    },
                )
                self.assertEqual(
                    0,
                    self.sw_status.main(["--project-dir", str(proj), "--device-type", "ufm", "--archive", str(arch_dual)]),
                )
                by_h_dual = {d["hostname"]: d for d in json.loads(hist_path.read_text(encoding="utf-8"))["devices"]}
                self.assertEqual("MT2600UFMA1", by_h_dual["mgmt-a"]["physical_identity"]["serial"])
                self.assertEqual("MT2600UFMB2", by_h_dual["mgmt-b"]["physical_identity"]["serial"])

        # 4) UFM HA failover migration across `ufm01.site-a` (mgmt-a) <-> `ufm02.site-a` (mgmt-b):
        with tempfile.TemporaryDirectory(prefix="fb13-m3-ha-") as td_ha:
            proj_ha = Path(td_ha).resolve() / "site-ha"
            (proj_ha / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
            (proj_ha / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            (proj_ha / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "mgmt-a,server_ufm,NA,198.51.100.31,02:00:00:00:aa:01\n"
                "mgmt-b,server_ufm,NA,198.51.100.32,02:00:00:00:aa:02\n",
                encoding="utf-8",
            )
            (proj_ha / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\n"
                "ufm01.site-a,mgmt-a\n"
                "ufm02.site-a,mgmt-b\n",
                encoding="utf-8",
            )
            obs_manifest = json.dumps({
                "schema": "ufm-obs-v1",
                "status": "complete",
                "endpoints": {"unhealthy_ports": {"status": "ok", "http_status": 200}},
            })
            arch_r1 = _make_tar_gz(
                proj_ha / "99-output-monitor/infiniband/ufm-info/20261220-1100.tar.gz",
                {
                    "ufm01.site-a.info": _ufm_info_doc("ufm01.site-a", header_serial="SNUFM01", enterprise="active"),
                    "ufm02.site-a.info": _ufm_info_doc("ufm02.site-a", header_serial="SNUFM02", enterprise="inactive"),
                    "ufm01.site-a.ha": _ufm_ha_doc("ufm01.site-a", "ufm02.site-a"),
                    "ufm-obs/obs-manifest.json": obs_manifest,
                    "ufm-obs/unhealthy_ports.json": "[]",
                },
            )
            self.assertEqual(0, self.sw_status.main(["--project-dir", str(proj_ha), "--device-type", "ufm", "--archive", str(arch_r1)]))
            h_r1 = {
                d["hostname"]: d
                for d in json.loads((proj_ha / "99-output-monitor/infiniband/ufm-status/ufm-device-status.json").read_text(encoding="utf-8"))["devices"]
            }
            self.assertEqual("complete", h_r1["mgmt-a"]["ufm_unhealthy_summary"]["status"])
            self.assertEqual("standby", h_r1["mgmt-b"]["ufm_unhealthy_summary"]["status"])

            # Failover to ufm02.site-a (mgmt-b becomes primary, mgmt-a becomes standby):
            arch_r2 = _make_tar_gz(
                proj_ha / "99-output-monitor/infiniband/ufm-info/20261220-1110.tar.gz",
                {
                    "ufm01.site-a.info": _ufm_info_doc("ufm01.site-a", header_serial="SNUFM01", enterprise="inactive", collect_time="2026-12-20 11:10:00"),
                    "ufm02.site-a.info": _ufm_info_doc("ufm02.site-a", header_serial="SNUFM02", enterprise="active", collect_time="2026-12-20 11:10:00"),
                    "ufm02.site-a.ha": _ufm_ha_doc("ufm02.site-a", "ufm01.site-a"),
                    "ufm-obs/obs-manifest.json": obs_manifest,
                    "ufm-obs/unhealthy_ports.json": "[]",
                },
            )
            self.assertEqual(0, self.sw_status.main(["--project-dir", str(proj_ha), "--device-type", "ufm", "--archive", str(arch_r2)]))
            h_r2 = {
                d["hostname"]: d
                for d in json.loads((proj_ha / "99-output-monitor/infiniband/ufm-status/ufm-device-status.json").read_text(encoding="utf-8"))["devices"]
            }
            self.assertEqual("standby", h_r2["mgmt-a"]["ufm_unhealthy_summary"]["status"])
            self.assertEqual("complete", h_r2["mgmt-b"]["ufm_unhealthy_summary"]["status"])

    def test_n1_switch_status_replacement_reset_and_cutoff_isolate_same_short_key_across_networks(self) -> None:
        from test_cases.test_switch_status import switch_info

        for reversed_order in (False, True):
            for replaced_target, untouched_kinds in (
                ("sw01.eth.test", ("ib", "nvl")),
                ("sw01.ib.test", ("eth", "nvl")),
            ):
                with self.subTest(reversed_order=reversed_order, replaced_target=replaced_target), tempfile.TemporaryDirectory(
                    prefix="fb13-n1-sw-"
                ) as td:
                    proj = Path(td).resolve() / "site-n1"
                    for sub in (
                        "99-output-ztp",
                        "99-output-monitor/ethernet/eth-info",
                        "99-output-monitor/infiniband/ib-info",
                        "99-output-monitor/nvlink/nvsw-info",
                    ):
                        (proj / sub).mkdir(parents=True)
                    (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
                    rows = [
                        "sw01.eth.test,eth,tan-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11",
                        "sw01.ib.test,ib,NA,192.0.2.12,24,192.0.2.1,02:00:00:00:00:12",
                        "sw01.nvl.test,nvl,NA,192.0.2.13,24,192.0.2.1,02:00:00:00:00:13",
                    ]
                    if reversed_order:
                        rows.reverse()
                    (proj / "02-devices_config.csv").write_text(
                        "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n" + "\n".join(rows) + "\n",
                        encoding="utf-8",
                    )

                    eth_arch = _make_tar_gz(
                        proj / "99-output-monitor/ethernet/eth-info/20261220-1100-prod.tar.gz",
                        {"sw01.eth.test.info": switch_info("sw01.eth.test", kind="ETH", serial="SN-ETH-01")},
                    )
                    ib_arch = _make_tar_gz(
                        proj / "99-output-monitor/infiniband/ib-info/20261220-1100.tar.gz",
                        {"sw01.ib.test.info": switch_info("sw01.ib.test", kind="IB", system_type="QM9700", serial="SN-IB-01")},
                    )
                    nvl_arch = _make_tar_gz(
                        proj / "99-output-monitor/nvlink/nvsw-info/20261220-1100.tar.gz",
                        {"sw01.nvl.test.info": switch_info("sw01.nvl.test", kind="NVLINK", system_type="MNV72", serial="SN-NVL-01", psus=(), fans=())},
                    )
                    for k, ar in (("eth", eth_arch), ("ib", ib_arch), ("nvl", nvl_arch)):
                        self.assertEqual(0, self.sw_status.main(["--project-dir", str(proj), "--device-type", k, "--archive", str(ar)]))

                    hist_files = {
                        "eth": proj / "99-output-monitor/ethernet/eth-status/eth-device-status.json",
                        "ib": proj / "99-output-monitor/infiniband/ib-status/ib-device-status.json",
                        "nvl": proj / "99-output-monitor/nvlink/nvsw-status/nvl-device-status.json",
                    }
                    before_bytes = {k: hist_files[k].read_bytes() for k in hist_files}

                    # Reset ONLY `replaced_target` at 12:00Z!
                    res = self.sw_status.reset_replaced_device_history(proj, [replaced_target], effective_at="2026-12-20T12:00:00Z")
                    self.assertEqual([replaced_target], res["reset_hosts"])
                    target_kind = replaced_target.split(".")[1]
                    after_target = json.loads(hist_files[target_kind].read_text(encoding="utf-8"))
                    self.assertEqual("Never collected", after_target["devices"][0]["availability_state"])

                    # Untouched networks MUST remain byte-for-byte unchanged AND remain Online!
                    for uk in untouched_kinds:
                        self.assertEqual(before_bytes[uk], hist_files[uk].read_bytes(), f"{uk} history was modified by {replaced_target}!")

                    # Also verify a pre-12:00Z archive (`11:55Z`) for an untouched network is NOT blocked by `device-replacements.json`!
                    if "ib" in untouched_kinds:
                        ib_arch_1155 = _make_tar_gz(
                            proj / "99-output-monitor/infiniband/ib-info/20261220-1155.tar.gz",
                            {"sw01.ib.test.info": switch_info("sw01.ib.test", kind="IB", system_type="QM9700", serial="SN-IB-01")},
                        )
                        self.assertEqual(
                            0,
                            self.sw_status.main(["--project-dir", str(proj), "--device-type", "ib", "--archive", str(ib_arch_1155)]),
                        )
                        ib_doc_1155 = json.loads(hist_files["ib"].read_text(encoding="utf-8"))
                        self.assertEqual("Online", ib_doc_1155["devices"][0]["availability_state"])


class Fb13M4AndM5IdentityGatesTests(unittest.TestCase):
    """`M4a`, `M4b`, and `M5` across `yaml-collect.py`, `collect-ztp-diagnostics.py`, and `collector-cron.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.backup = _load_mod("fb13_yaml_collect_mod", "ztp/backup/yaml-collect.py")
        cls.diag = _load_mod("fb13_diag_mod", "tools/collect-ztp-diagnostics.py")
        cls.collector = _load_mod("fb13_coll_m5_mod", "monitor/collector-cron.py")

    def test_m4a_and_m5_yaml_collect_fail_closed_on_static_and_transitional_identity_failures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb13-m4a-") as td:
            base = Path(td).resolve()
            static_dev = {
                "hostname": "leaf-static-01",
                "fmt": "eth",
                "eth0_ip": "192.0.2.10",
                "eth0_pfx": "24",
                "eth0_gw": "192.0.2.1",
                "eth0_mac": "02:00:00:00:00:10",
                "sn": "SERIAL01",
                "eth1_ip": "",
                "eth1_pfx": "",
                "eth1_gw": "",
                "eth1_mac": "",
                "alternate_ssh_ips": [],
                "transition_ssh_ips": [],
                "dynamic_dhcp": False,
            }

            failure_scenarios = {
                "sn_read_rc1": {"mac": ("02:00:00:00:00:10\n", "", 0), "sn": ("", "cmd failed", 1)},
                "sn_empty": {"mac": ("02:00:00:00:00:10\n", "", 0), "sn": ("\n", "", 0)},
                "sn_unknown": {"mac": ("02:00:00:00:00:10\n", "", 0), "sn": ("UNKNOWN\n", "", 0)},
                "sn_placeholder_oem": {"mac": ("02:00:00:00:00:10\n", "", 0), "sn": ("To be filled by O.E.M.\n", "", 0)},
                "sn_wrong": {"mac": ("02:00:00:00:00:10\n", "", 0), "sn": ("SERIAL99\n", "", 0)},
                "mac_read_rc1": {"mac": ("", "io err", 1), "sn": ("SERIAL01\n", "", 0)},
                "mac_empty": {"mac": ("\n", "", 0), "sn": ("SERIAL01\n", "", 0)},
                "mac_wrong": {"mac": ("02:00:00:00:00:99\n", "", 0), "sn": ("SERIAL01\n", "", 0)},
            }
            for label, spec in failure_scenarios.items():
                with self.subTest(case=label):
                    out_dir = base / f"out-{label}"
                    (out_dir / "eth").mkdir(parents=True)

                    def _fake_ssh(_u, _p, _ip, cmd, _spec=spec, **_kw):
                        if cmd.startswith("hostname"):
                            return "leaf-static-01\n", "", 0
                        if "eth0/address" in cmd:
                            return _spec["mac"]
                        if cmd == self.backup.SN_CMD or "serial-number" in cmd or "0x23" in cmd:
                            return _spec["sn"]
                        if cmd.startswith("sudo "):
                            raise AssertionError(f"startup.yaml fetch must not execute when {label} fails identity gate")
                        return "", "", 0

                    with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
                        self.backup, "_ssh", side_effect=_fake_ssh
                    ):
                        log, res = self.backup.collect_device(static_dev, str(out_dir), None, "", "")
                    self.assertIsNone(res, f"{label} should have failed closed: {log}")
                    self.assertFalse((out_dir / "eth/leaf-static-01.yaml").exists())
                    self.assertTrue(any("[ERROR]" in ln for ln in log), log)

            # Positive static control: matching MAC + matching SERIAL01 writes YAML!
            ok_dir = base / "out-static-ok"
            (ok_dir / "eth").mkdir(parents=True)
            with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
                self.backup,
                "_ssh",
                side_effect=lambda _u, _p, _ip, cmd, **_kw: (
                    ("leaf-static-01\n", "", 0)
                    if cmd.startswith("hostname")
                    else ("02:00:00:00:00:10\n", "", 0)
                    if "eth0/address" in cmd
                    else ("SERIAL01\n", "", 0)
                    if (cmd == self.backup.SN_CMD or "serial-number" in cmd)
                    else ("- set:\n    system:\n      hostname: leaf-static-01\n", "", 0)
                    if cmd.startswith("sudo ")
                    else ("", "", 0)
                ),
            ):
                log_ok, res_ok = self.backup.collect_device(static_dev, str(ok_dir), None, "", "")
            self.assertIsNotNone(res_ok, log_ok)
            self.assertTrue(res_ok["yaml_ok"])
            self.assertTrue((ok_dir / "eth/leaf-static-01.yaml").is_file())

            # M5 in `yaml-collect.py`: static row via `transition_ssh_ips` AND `dynamic_dhcp=True` with configured `sn`
            # MUST reject wrong/empty SN even when MAC matches, while pure dynamic without `sn` passes by MAC!
            for mode_name, extra_fields in (
                ("transition_static", {"transition_ssh_ips": ["192.0.2.200"], "eth0_ip": "", "dynamic_dhcp": False}),
                ("dynamic_with_sn", {"eth0_ip": "192.0.2.201", "dynamic_dhcp": True}),
            ):
                with self.subTest(m5_mode=mode_name):
                    m5_dev = {**static_dev, **extra_fields}
                    bad_dir = base / f"out-m5-bad-{mode_name}"
                    (bad_dir / "eth").mkdir(parents=True)
                    with mock.patch.object(self.backup, "_ENVIRONMENT", "prod"), mock.patch.object(
                        self.backup,
                        "_ssh",
                        side_effect=lambda _u, _p, _ip, cmd, **_kw: (
                            ("cumulus\n", "", 0)
                            if cmd.startswith("hostname")
                            else ("02:00:00:00:00:10\n", "", 0)
                            if "eth0/address" in cmd
                            else ("WRONG_SN99\n", "", 0)
                            if ("serial-number" in cmd or "0x23" in cmd or cmd == self.backup.SN_CMD)
                            else ("- set: {}\n", "", 0)
                        ),
                    ):
                        log_m5_bad, res_m5_bad = self.backup.collect_device(m5_dev, str(bad_dir), None, "", "")
                    self.assertIsNone(res_m5_bad, log_m5_bad)
                    self.assertFalse((bad_dir / "eth/leaf-static-01.yaml").exists())

            # Pure dynamic AIR device without configured SN keeps MAC-only verification:
            pure_dyn_dev = {**static_dev, "sn": "", "eth0_ip": "192.0.2.202", "dynamic_dhcp": True}
            dyn_ok_dir = base / "out-m5-pure-dyn-ok"
            (dyn_ok_dir / "eth").mkdir(parents=True)
            with mock.patch.object(self.backup, "_ENVIRONMENT", "air"), mock.patch.object(
                self.backup,
                "_ssh",
                side_effect=lambda _u, _p, _ip, cmd, **_kw: (
                    ("cumulus\n", "", 0)
                    if cmd.startswith("hostname")
                    else ("02:00:00:00:00:10\n", "", 0)
                    if "eth0/address" in cmd
                    else ("- set:\n    system:\n      hostname: air-leaf\n", "", 0)
                    if cmd.startswith("sudo ")
                    else ("", "", 0)
                ),
            ):
                log_dyn_ok, res_dyn_ok = self.backup.collect_device(pure_dyn_dev, str(dyn_ok_dir), None, "", "")
            self.assertIsNotNone(res_dyn_ok, log_dyn_ok)
            self.assertTrue(res_dyn_ok["yaml_ok"])

    def test_m4b_diagnostics_tagged_probe_without_eth1_and_conjunctive_sn_mac_enforcement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb13-m4b-") as td:
            base = Path(td).resolve()
            kh = base / "known_hosts"
            kh.write_text("", encoding="utf-8")

            # Execute the REAL `REMOTE_PROBE` shell script inside an isolated fake sysfs WITHOUT `eth1`!
            fake_sys = base / "sys/class/net"
            (fake_sys / "eth0").mkdir(parents=True)
            (fake_sys / "eth0/address").write_text("02:00:00:00:aa:11\n", encoding="utf-8")
            fake_bin = base / "bin"
            _write_exec(fake_bin / "hostname", "#!/bin/sh\necho sw-diag01\n")
            _write_exec(fake_bin / "decode-syseeprom", "#!/bin/sh\nprintf 'Serial Number 0x23  SERIAL01\\n'\n")
            for stub_cmd in ("nv", "timedatectl", "ztp", "ssh-keygen", "journalctl", "clagctl"):
                _write_exec(fake_bin / stub_cmd, "#!/bin/sh\nexit 0\n")

            probe_script = self.diag.REMOTE_PROBE.replace("/sys/class/net", str(fake_sys))
            env = {
                **os.environ,
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "HOME": str(base),
            }
            real_probe_proc = subprocess.run(
                ["/bin/sh", "-c", probe_script],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(0, real_probe_proc.returncode)
            id_section = self.diag.marker(real_probe_proc.stdout, "IDENTITY")
            self.assertIn("short_host=sw-diag01", id_section)
            self.assertIn("eth0_mac=02:00:00:00:aa:11", id_section)
            self.assertIn("eth1_mac=", id_section)
            self.assertIn("sn=SERIAL01", id_section)

            # 1) Pure-SN device (`mac=""`, `sn="SERIAL01"`) with missing `eth1` -> ACCEPTED & writes payload files!
            stage_sn_ok = base / "stage-sn-ok"
            builder_sn_ok = self.diag.BundleBuilder(stage_sn_ok, "art-sn-ok")
            with mock.patch.object(
                self.diag,
                "run_bounded_command",
                return_value={"returncode": 0, "timed_out": False, "output": real_probe_proc.stdout},
            ):
                self.diag.collect_live_device(
                    builder_sn_ok,
                    {"hostname": "sw-diag01", "type": "eth", "ip": "192.0.2.11", "mac": "", "sn": "SERIAL01"},
                    identity=None,
                    known_hosts=kh,
                )
            self.assertTrue((stage_sn_ok / "devices/sw-diag01/state.txt").is_file())

            # 2) Dual `MAC + SN` device where MAC matches, `eth1` is missing, and `expected_sn="SERIAL_OTHER"` (or remote SN empty/UNKNOWN)
            #    -> MUST REJECT with 0 payload files written!
            for bad_sn_probe in (
                real_probe_proc.stdout,  # remote SN is SERIAL01 != SERIAL_OTHER
                real_probe_proc.stdout.replace("sn=SERIAL01", "sn="),  # empty remote SN
                real_probe_proc.stdout.replace("sn=SERIAL01", "sn=UNKNOWN"),  # placeholder remote SN
            ):
                stage_bad = base / f"stage-bad-{abs(hash(bad_sn_probe))}"
                builder_bad = self.diag.BundleBuilder(stage_bad, "art-bad")
                with mock.patch.object(
                    self.diag,
                    "run_bounded_command",
                    return_value={"returncode": 0, "timed_out": False, "output": bad_sn_probe},
                ):
                    self.diag.collect_live_device(
                        builder_bad,
                        {
                            "hostname": "sw-diag01",
                            "type": "eth",
                            "ip": "192.0.2.11",
                            "mac": "02:00:00:00:aa:11",
                            "sn": "SERIAL_OTHER",
                        },
                        identity=None,
                        known_hosts=kh,
                    )
                dev_dir = stage_bad / "devices/sw-diag01"
                self.assertFalse((dev_dir / "state.txt").exists())
                self.assertFalse((dev_dir / "ztp-result.log").exists())
                self.assertFalse((dev_dir / "nv-config-show.yaml").exists())
                attempts_doc = json.loads((dev_dir / "connection-attempts.json").read_text(encoding="utf-8"))
                self.assertFalse(attempts_doc[0]["sn_match"])
                self.assertTrue(any("identity gates" in w for w in builder_bad.warnings))

    def test_m5_collector_cron_enforces_inventory_sn_on_dhcp_lease_transition(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb13-m5-coll-") as td:
            base = Path(td).resolve()
            bin_dir = base / "bin"
            remote_sn_file = base / "remote_sn.txt"
            auth_keys = base / "rhome/.ssh/authorized_keys"
            (base / "sys/class/net/eth0").mkdir(parents=True)
            (base / "sys/class/net/eth0/address").write_text("02:00:00:aa:00:11\n", encoding="utf-8")

            _write_exec(
                bin_dir / "ssh",
                f"#!{sys.executable}\n"
                "import os, pathlib, subprocess, sys\n"
                "cmd = sys.argv[-1]\n"
                f"rhome = pathlib.Path({str(base / 'rhome')!r})\n"
                "rhome.mkdir(parents=True, exist_ok=True)\n"
                f"cmd = cmd.replace('/sys/class/net', {str(base / 'sys/class/net')!r})\n"
                "env = dict(os.environ, HOME=str(rhome), "
                f"UFM_INFO_DMI_SERIAL={str(remote_sn_file)!r})\n"
                "sys.exit(subprocess.call(['/bin/bash', '-c', cmd], env=env))\n",
            )

            parsed = self.collector.parse_collector_argv(["--network", "ethernet", "--scope", "prod"])
            runner = self.collector.CollectorRun(parsed)
            runner.ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFb13M5Key"
            runner.inventory_macs = {"sw-trans-01": "02:00:00:aa:00:11"}
            runner.inventory_sns = {"sw-trans-01": "SERIAL01", "air-dyn-01": ""}
            runner.dynamic_identities = [
                "sw-trans-01|020000aa0011|dhcp-lease-transition",
                "air-dyn-01|020000aa0011|p2p-air.json",
            ]

            with mock.patch.dict(os.environ, {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}):
                # 1) Correct MAC (`02:00:00:aa:00:11`), WRONG SN (`WRONG_SN`) -> MUST reject (rc=11) with 0 authorized_keys!
                remote_sn_file.write_text("WRONG_SN\n", encoding="utf-8")
                rc_bad, prep_bad, reason_bad, logs_bad = runner.prepare_ssh_host_resilient(
                    "sw-trans-01|192.0.2.210", "cumulus", str(base / "rem"), ()
                )
                self.assertEqual(11, rc_bad, logs_bad)
                self.assertEqual("", prep_bad)
                self.assertIn("SN-MISMATCH", logs_bad)
                self.assertFalse(auth_keys.exists(), "authorized_keys must not be written when SN mismatches")

                # 2) Pure dynamic `air-dyn-01` without configured SN passes by MAC even with `WRONG_SN` on DMI:
                rc_air, prep_air, *_ = runner.prepare_ssh_host_resilient(
                    "air-dyn-01|192.0.2.211", "cumulus", str(base / "rem"), ()
                )
                self.assertEqual(0, rc_air)
                self.assertEqual("air-dyn-01|192.0.2.211", prep_air)
                auth_keys.unlink(missing_ok=True)

                # 3) Correct MAC + matching SN (`SERIAL01`) on `sw-trans-01` -> passes (rc=0) and installs key!
                remote_sn_file.write_text("SERIAL01\n", encoding="utf-8")
                rc_ok, prep_ok, _, logs_ok = runner.prepare_ssh_host_resilient(
                    "sw-trans-01|192.0.2.210", "cumulus", str(base / "rem"), ()
                )
                self.assertEqual(0, rc_ok, logs_ok)
                self.assertEqual("sw-trans-01|192.0.2.210", prep_ok)
                self.assertTrue(auth_keys.is_file())


class Fb13M6EtcHostsProjectionTests(unittest.TestCase):
    """`M6`: `tools/etc_hosts.py::project_bound_master_rows` header duplicate & short-row rules."""

    def test_m6_rejects_duplicate_single_value_columns_and_short_switch_rows_while_keeping_valid_cases(self) -> None:
        from tools import etc_hosts

        def _proj(csv_text: str):
            raw = csv_text.encode("utf-8")
            return etc_hosts.project_bound_master_rows(raw, hashlib.sha256(raw).hexdigest())

        # 1) Truncated 5-cell ETH/IB/NVL/SPX/AIR rows under an 8-column header MUST return None!
        for sw_type in ("eth", "eth_spx", "spx", "ib", "nvl", "air", "eth_jump"):
            with self.subTest(truncated_type=sw_type):
                self.assertIsNone(
                    _proj(
                        "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                        f"sw01,SN0001,{sw_type},leaf,192.0.2.11\n"
                    )
                )

        # 2) Duplicate single-value columns MUST return None!
        for dup_col in ("sn", "config_method", "template", "eth0_gw", "eth0_mac", "eth1_ip", "eth1_mac", "bmc_ip"):
            with self.subTest(dup_col=dup_col):
                self.assertIsNone(
                    _proj(
                        f"hostname,type,eth0_ip,{dup_col},{dup_col}\n"
                        "leaf01,eth,192.0.2.11,val1,val2\n"
                    )
                )

        # 3) Short server row when `source_yaml_*` metadata columns are present MUST still return None!
        self.assertIsNone(
            _proj(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,source_yaml_b64,source_yaml_sha256,source_fields_sha256\n"
                "ufm01,server_ufm,NA,192.0.2.31,24,192.0.2.1,02:00:00:00:aa:01\n"
            )
        )

        # 4) Valid full switch row with repeated VLAN/EVPN groups + short `server`, `server_mgmt`, `server_ufm` rows PASS!
        valid_csv = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
            "vlan_id,svi_ip,netmask,vlan_ports,vlan_id,svi_ip,netmask,vlan_ports,config_method,sn\n"
            "leaf01,eth,tan-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,,,,,,10,10.0.0.1,24,swp1,20,10.0.1.1,24,swp2,ztp,SN0011\n"
            "ufm01,server_ufm,NA,192.0.2.31,24,192.0.2.1,02:00:00:00:aa:01\n"
            "mgmt01,server_mgmt,NA,192.0.2.32,24,192.0.2.1,02:00:00:00:aa:02\n"
            "srv01,server,NA,192.0.2.33,24,192.0.2.1,02:00:00:00:aa:03\n"
        )
        self.assertEqual(
            (
                {"hostname": "leaf01", "eth0_ip": "192.0.2.11"},
                {"hostname": "ufm01", "eth0_ip": "192.0.2.31"},
                {"hostname": "mgmt01", "eth0_ip": "192.0.2.32"},
                {"hostname": "srv01", "eth0_ip": "192.0.2.33"},
            ),
            _proj(valid_csv),
        )


class Fb13M7AndL5DockerDoctorAndDeployTests(unittest.TestCase):
    """`M7` (`docker/entrypoint.py` + `tools/http-doctor.py`) & `L5-dup` (`host-tools/deploy.sh`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.entrypoint = _load_mod("fb13_entrypoint_mod", "docker/entrypoint.py")
        cls.doctor = _load_mod("fb13_doctor_mod", "tools/http-doctor.py")

    def test_m7_entrypoint_verifies_switch_collection_start_and_fails_closed_when_not_running(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb13-m7-ep-") as td:
            base = Path(td).resolve()
            fake_root = base / "srv/http-ztp"
            (fake_root / "infra/apache").mkdir(parents=True)
            shutil.copy2(ROOT / "infra/apache/boundary.py", fake_root / "infra/apache/boundary.py")
            for cgi_name in ("ztp-monitor-control.cgi", "switch-collection-control.cgi", "manual-ztp-control.cgi"):
                (fake_root / "monitor").mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / "monitor" / cgi_name, fake_root / "monitor" / cgi_name)

            proj = fake_root / "DAY0-Prepare/pure-mon"
            (proj / "99-output-ztp").mkdir(parents=True)
            os.symlink("pure-mon", fake_root / "DAY0-Prepare/activate-project")
            (proj / "01-global.yaml").write_text(
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
                "    ztp:\n"
                "      status: disabled\n"
                "    http:\n"
                "      status: enabled\n"
                "      address: 192.0.2.250\n"
                "      port: 8080\n",
                encoding="utf-8",
            )
            (proj / "02-devices_config.csv").write_text("hostname,type,eth0_ip\nib-sw01,ib,192.0.2.10\n", encoding="utf-8")
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({"schema_version": 2, "release_id": "rel-pure-mon", "http_status": "enabled", "dhcp_status": "disabled"}),
                encoding="utf-8",
            )

            state_dir = base / "var/lib/http-ztp"
            boundary_conf = base / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
            listeners_conf = base / "etc/apache2/conf-enabled/http-ztp-listeners.conf"
            cgi_dir = base / "usr/lib/cgi-bin"

            with (
                mock.patch.object(self.entrypoint, "DEFAULT_STATE_DIR", state_dir),
                mock.patch.object(self.entrypoint, "DEFAULT_BOUNDARY_CONF", boundary_conf),
                mock.patch.object(self.entrypoint, "DEFAULT_LISTENERS_CONF", listeners_conf),
                mock.patch.object(self.entrypoint, "DEFAULT_CGI_BIN_DIR", cgi_dir),
            ):
                # 1) STOPPED & FATAL initial states where `supervisorctl start switch-collection` fails ->
                #    MUST re-query status, write `active=False` to `active-runtime.json`, and raise RuntimeError (CLI rc=1)!
                for init_state in ("STOPPED", "FATAL"):
                    with self.subTest(init_state=init_state):
                        status_queries = {"n": 0}

                        def _failing_start_runner(cmd, _st=init_state, _q=status_queries, **_kw):
                            argv = [str(x) for x in cmd]
                            if argv[:2] == ["supervisorctl", "status"]:
                                _q["n"] += 1
                                out = (
                                    "apache2                          RUNNING   pid 21, uptime 0:01:00\n"
                                    f"switch-collection                {_st}     Exited\n"
                                )
                                return subprocess.CompletedProcess(argv, 0 if _st == "STOPPED" else 3, out, "")
                            if argv[:3] == ["supervisorctl", "start", "switch-collection"]:
                                return subprocess.CompletedProcess(argv, 1, "switch-collection: ERROR (spawn error)\n", "")
                            return subprocess.CompletedProcess(argv, 0, "", "")

                        with self.assertRaises(RuntimeError):
                            self.entrypoint.record_active_runtime_state(
                                http_root=fake_root,
                                project_dir=proj,
                                deployment_scope="prod",
                                state_dir=state_dir,
                                start_services=True,
                                runner=_failing_start_runner,
                            )
                        self.assertGreaterEqual(status_queries["n"], 2, "Must re-query supervisorctl status after start")
                        saved_bad = json.loads((state_dir / "active-runtime.json").read_text(encoding="utf-8"))
                        self.assertFalse(saved_bad["active"])
                        self.assertTrue(saved_bad.get("last_error"))
                        self.assertEqual(init_state, saved_bad["observed_services"]["switch-collection"])

                        # Also verify CLI `post-load` returns non-zero (1):
                        with mock.patch.object(self.entrypoint.subprocess, "run", side_effect=_failing_start_runner):
                            rc_cli = self.entrypoint.main([
                                "--http-root", str(fake_root),
                                "post-load", "-p", "pure-mon", "--deployment-scope", "prod", "--start-services",
                            ])
                        self.assertEqual(1, rc_cli)

                # 2) `STOPPED -> start rc=0 -> STARTING -> RUNNING`: polls briefly, updates `observed_running`, writes `active=True`!
                seq = {"status": 0}

                def _starting_to_running_runner(cmd, **_kw):
                    argv = [str(x) for x in cmd]
                    if argv[:2] == ["supervisorctl", "status"]:
                        seq["status"] += 1
                        sw_st = "STOPPED" if seq["status"] == 1 else ("STARTING" if seq["status"] == 2 else "RUNNING")
                        out = (
                            "apache2                          RUNNING   pid 21, uptime 0:01:00\n"
                            f"switch-collection                {sw_st}   pid 33, uptime 0:00:01\n"
                        )
                        return subprocess.CompletedProcess(argv, 0, out, "")
                    return subprocess.CompletedProcess(argv, 0, "switch-collection: started\n", "")

                ok_doc = self.entrypoint.record_active_runtime_state(
                    http_root=fake_root,
                    project_dir=proj,
                    deployment_scope="prod",
                    state_dir=state_dir,
                    start_services=True,
                    runner=_starting_to_running_runner,
                )
                self.assertTrue(ok_doc["active"])
                self.assertEqual("RUNNING", ok_doc["observed_services"]["switch-collection"])
                self.assertIn("switch-collection", ok_doc["observed_running"])

    def test_m7_http_doctor_dhcp_disabled_expected_across_inactive_failed_active_and_skips_pool_scoring(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb13-m7-doc-") as td:
            base = Path(td).resolve()
            repo = base / "repo"
            (repo / "infra").mkdir(parents=True)
            shutil.copy2(ROOT / "infra/dependencies.json", repo / "infra/dependencies.json")
            proj = repo / "DAY0-Prepare/pure-mon"
            (proj / "99-output-ztp").mkdir(parents=True)
            (repo / "DAY0-Prepare/activate-project").symlink_to("pure-mon")

            g_txt = (
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
                "    ztp:\n"
                "      status: disabled\n"
            )
            (proj / "01-global.yaml").write_text(g_txt, encoding="utf-8")
            (proj / "02-devices_config.csv").write_text("hostname,type,eth0_ip\nib-sw01,ib,192.0.2.10\n", encoding="utf-8")
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({
                    "release_id": "b" * 20,
                    "inputs": {
                        "global": hashlib.sha256(g_txt.encode("utf-8")).hexdigest(),
                        "devices": hashlib.sha256((proj / "02-devices_config.csv").read_bytes()).hexdigest(),
                    },
                }),
                encoding="utf-8",
            )
            # Corrupt/unreadable external lease file must NOT be scored or cause ERROR/WARN when DHCP is disabled!
            corrupt_leases = base / "external-dhcpd.leases"
            corrupt_leases.write_text("lease 192.0.2.10 {\n  binding state active;\n", encoding="utf-8")
            (repo / "monitor/status").mkdir(parents=True, exist_ok=True)
            (repo / "monitor/status/switch-collection.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")

            for host_dhcp_state, sub_state in (("inactive", "dead"), ("failed", "failed"), ("active", "running")):
                with self.subTest(host_dhcp_state=host_dhcp_state):
                    def _runner(cmd, _st=host_dhcp_state, _sub=sub_state, **_kw):
                        unit = cmd[-1]
                        if unit == "apache2.service":
                            out = "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123\n"
                        else:
                            out = f"LoadState=loaded\nActiveState={_st}\nSubState={_sub}\nMainPID=0\n"
                        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

                    with (
                        mock.patch.object(
                            self.doctor.storage_budget,
                            "collect_project_storage_report",
                            return_value={"status": "ok", "categories": {}, "mountpoints": []},
                        ),
                        mock.patch.object(
                            self.doctor,
                            "_inspect_venvs_and_deps",
                            return_value={"status": "OK", "venvs": {}, "detail": "ok"},
                        ),
                    ):
                        rep = self.doctor.inspect_health(
                            repo,
                            state_root=base / "state",
                            finish_state_root=base / "finish",
                            legacy_web_root=base / "no-legacy",
                            command_runner=_runner,
                            leases_path=corrupt_leases,
                        )
                    self.assertEqual("OK", rep["overall_status"], rep)
                    dhcp_svc = rep["services"]["isc_dhcp_server"]
                    self.assertEqual("OK", dhcp_svc["status"])
                    self.assertEqual("DISABLED (expected)", dhcp_svc["state"])
                    self.assertTrue(dhcp_svc["disabled_by_config"])
                    self.assertEqual(host_dhcp_state, dhcp_svc["host_observed_state"])
                    self.assertIn(f"host service={host_dhcp_state}", dhcp_svc["detail"])

                    pools = rep["dhcp_pools"]
                    self.assertEqual("OK", pools["status"])
                    self.assertEqual("DISABLED (expected)", pools["state"])
                    self.assertEqual("disabled_expected", pools["verification_state"])
                    self.assertTrue(pools["disabled_by_config"])

                    human = self.doctor._render_human_report(rep)
                    self.assertGreaterEqual(human.count("DISABLED (expected)"), 2, human)

    def test_l5_dup_deploy_sh_rejects_conflicting_image_id_headers_in_both_orders_and_archive_config_mismatch(self) -> None:
        from test_cases.test_v3122_generic_docker_deploy import (
            DeployShCliAndSubcommandsWorkflowTests,
            _write_minimal_project as _write_docker_project,
        )

        class _DockerHarness(DeployShCliAndSubcommandsWorkflowTests):
            def runTest(self) -> None:
                pass

        dh = _DockerHarness()
        dh.setUp()
        try:
            base = Path(dh._tmp.name)
            bin_dir = dh.bin_dir
            state_path = dh.mock_state_file
            img_a = dh.image_id
            img_b = "sha256:" + ("9" * 64)

            def _reset_running_container() -> None:
                state_path.write_text(
                    json.dumps(
                        {
                            "calls": [],
                            "image_present": False,
                            "image_id": img_a,
                            "container": {
                                "name": "http-ztp",
                                "running": True,
                                "image": img_a,
                                "image_id": img_a,
                                "mounts": [],
                                "labels": {"com.nvidia.http-ztp.managed": "true"},
                                "envs": {},
                            },
                            "health_rc": 0,
                            "load_rc": 0,
                            "services_stopped": False,
                            "logs_text": "",
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )

            proj_dir = base / "proj-l5-dup"
            _write_docker_project(proj_dir)
            bundle_dir = base / "bundle-l5-dup"
            bundle_dir.mkdir(exist_ok=True)
            (bundle_dir / "README.txt").write_text("delivery\n", encoding="utf-8")
            readme_sha = hashlib.sha256(b"delivery\n").hexdigest()

            base_env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "HTTP_ZTP_BUNDLE_ROOT": str(bundle_dir),
                "HTTP_ZTP_HOST_STATE_DIR": str(base / "host-state"),
            }

            # 1) Conflicting `# image-id:` lines in BOTH orders (`A` then `B` AND `B` then `A`) MUST fail BEFORE `docker load` / `docker rm` / `docker run`!
            for order_label, first_id, second_id in (("A_then_B", img_a, img_b), ("B_then_A", img_b, img_a)):
                with self.subTest(order=order_label):
                    _reset_running_container()
                    (bundle_dir / "SHA256SUMS").write_text(
                        f"# image-id: {first_id}\n# image-id: {second_id}\n{readme_sha}  README.txt\n",
                        encoding="utf-8",
                    )
                    res = subprocess.run(
                        ["/bin/bash", str(ROOT / "host-tools/deploy.sh"), "up", "--project-dir", str(proj_dir), "--no-upgrade", "--require-manifest"],
                        env=base_env,
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    self.assertNotEqual(0, res.returncode, f"{order_label} unexpectedly succeeded: {res.stdout}\n{res.stderr}")
                    self.assertIn("conflicting # image-id", res.stderr)
                    st = json.loads(state_path.read_text(encoding="utf-8"))
                    self.assertIsNotNone(st["container"], f"{order_label} must not remove existing container")
                    verbs = [c[0] for c in st["calls"] if c]
                    self.assertNotIn("load", verbs)
                    self.assertNotIn("rm", verbs)
                    self.assertNotIn("run", verbs)

            # 2) Image tar archive `manifest.json` Config sha256 (`img_b`) disagreeing with `# image-id: img_a` MUST fail BEFORE `docker load`!
            _reset_running_container()
            img_tar = bundle_dir / "http-ztp-image.tar"
            manifest_bytes = json.dumps([{"Config": f"blobs/sha256/{'9' * 64}"}]).encode("utf-8")
            with tarfile.open(img_tar, "w") as tf:
                ti = tarfile.TarInfo("manifest.json")
                ti.size = len(manifest_bytes)
                tf.addfile(ti, io.BytesIO(manifest_bytes))
            tar_sha = hashlib.sha256(img_tar.read_bytes()).hexdigest()
            (bundle_dir / "SHA256SUMS").write_text(
                f"# image-id: {img_a}\n{readme_sha}  README.txt\n{tar_sha}  http-ztp-image.tar\n",
                encoding="utf-8",
            )
            res_arch_mismatch = subprocess.run(
                ["/bin/bash", str(ROOT / "host-tools/deploy.sh"), "up", "--project-dir", str(proj_dir), "--no-upgrade", "--require-manifest"],
                env=base_env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertNotEqual(0, res_arch_mismatch.returncode)
            st_arch = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertIsNotNone(st_arch["container"])
            self.assertNotIn("load", [c[0] for c in st_arch["calls"] if c])
            self.assertNotIn("rm", [c[0] for c in st_arch["calls"] if c])
        finally:
            dh.tearDown()


if __name__ == "__main__":
    unittest.main()
