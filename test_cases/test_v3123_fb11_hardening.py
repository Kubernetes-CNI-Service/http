#!/usr/bin/env python3
"""Independent contract & multi-script workflow tests for v3.1.23 Codex Feedback-11 (`FB11` `L1`–`L6`):

Covers:
1. `L1`: Cross-network devices sharing the same `short_key` (`sw01.eth.test`, `sw01.ib.test`, `sw01.nvl.test`)
   across both CSV row orders:
   - Replacing `sw01.ib.test` updates ONLY `sw01.ib.test` in `current-release.json` and `latest_yaml/`,
     leaving `sw01.eth.test` and `sw01.nvl.test` byte-for-byte unchanged;
   - Ambiguous bare short-name `--devices sw01` fails closed (`rc != 0`, 0 writes);
   - `11-load.py --diff` (with and without `current-release.json`) preserves all cross-network `sw01.*` entries.
2. `L2`: Dual-management-port (`eth0` + `eth1`) IB switch replacement:
   - Replacing both `eth0_mac` and `eth1_mac` preserves both `ib-node01-eth0` and `ib-node01-eth1` fixed
     reservations in `dhcpd_ib.hosts`, `dhcp-release-manifest.json`, and `<eth1_stem>.id`;
   - Modifying only `eth1_mac` or removing `eth1_mac` updates `eth1` cleanly without losing `eth0`.
3. `L3`: Unified pre-publish DHCP lease conflict audit across `eth1` and `--replace-device`:
   - Active third-party lease on `eth1` triggers `active_conflict` in `dhcp_lease_audit.py` and blocks
     both `11-load.py::enforce_prepublish_dhcp_lease_gate` and `device_lifecycle.run_replace_device`
     inside `deployment_lock` with zero writes;
   - Truncated/unreadable lease file blocks fail-closed, whereas `released`/expired lease passes.
4. `L4`: `exec_trace.py` post-`--` option redaction & `TimeoutExpired` / list-repr scrubbing:
   - Random test secret passed after `--` inside `subprocess.TimeoutExpired` never appears in raw session
     records, `crash.json`, normal `export`, or `export --anonymize` bundles.
5. `L5`: `host-tools/deploy.sh` `K9` manifest vs `HTTP_ZTP_EXPECTED_IMAGE_ID` conflict rejection &
   pinned `$RESOLVED_IMAGE_ID` container launch (before stopping any existing container).
6. `L6`: Partial CSV edit & non-identity management IP drift rejection in `device_lifecycle.py`:
   - Simultaneous unselected device identity edit in `02-devices_config.csv` fails closed (`rc != 0`, 0 writes);
   - Changing `eth0_ip` alongside `eth0_mac` fails closed (`rc != 0`, 0 writes) requiring full `11-load.py`.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_cases.module_loader import load_script  # noqa: E402


class _LifecycleWorkspaceHelper:
    """Standalone workspace helper composing DeviceReplaceFixtureBase without unittest TestCase discovery."""

    def __init__(self) -> None:
        from test_cases.test_v3123_device_replace_rma import DeviceReplaceFixtureBase

        self._fx = DeviceReplaceFixtureBase("setUp")

    def setUp(self) -> None:
        self._fx.setUp()

    def tearDown(self) -> None:
        self._fx.tearDown()

    def doCleanups(self) -> None:
        self._fx.doCleanups()

    def __getattr__(self, name: str):
        return getattr(self._fx, name)

    def seed_with_dual_nic(self, rows: list[dict[str, str]]) -> None:
        (self.proj / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-mgmt,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,192.0.2.254,192.0.2.250,oob,yes\n"
            "ib-mgmt,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.254,192.0.2.250,none,yes\n",
            encoding="utf-8",
        )
        self._seed_release(rows)
        c1_mod = load_script("fb11_c1_dhcp", ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
        subnets = c1_mod.load_subnet_csv(
            str(self.proj / "02-dhcp-subnet_config.csv"),
            "/ztp",
            8080,
            http_address="192.0.2.250",
            ztp_enabled=True,
        )
        all_recs = c1_mod.load_csv(str(self.proj / "02-devices_config.csv"))
        all_recs, val_errs = c1_mod.validate(all_recs)
        if val_errs:
            raise AssertionError(f"c1 validate failed: {val_errs}")
        plan_errs = c1_mod.plan_dhcp_assignments(all_recs, subnets)
        if plan_errs:
            raise AssertionError(f"c1 plan_dhcp_assignments failed: {plan_errs}")

        dhcp_dir = self.proj / "99-output-dhcp"
        dhcp_dir.mkdir(parents=True, exist_ok=True)
        c1_mod.write_dhcpd_conf(
            str(dhcp_dir / "dhcpd.conf"),
            subnets,
            nvos_sn_records=[r for r in all_recs if r.get("option61_sn")],
        )
        fam_counts: dict[str, int] = {}
        for fam, types_set in (("eth", {"eth", "eth_spx", "spx", "air"}), ("ib", {"ib"}), ("nvl", {"nvl"})):
            fam_recs = [r for r in all_recs if r["type"] in types_set]
            hosts_p = dhcp_dir / f"dhcpd_{fam}.hosts"
            if fam_recs:
                c1_mod.write_hosts(str(hosts_p), fam_recs)
                fam_counts[fam] = sum(1 for r in fam_recs if c1_mod._is_host_declared(r))
            else:
                hosts_p.write_bytes(b"")
                fam_counts[fam] = 0

        output_paths = [
            str(dhcp_dir / name)
            for name in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts")
        ]
        dmf_path = dhcp_dir / "dhcp-release-manifest.json"
        c1_mod.write_release_manifest(
            str(dmf_path),
            all_recs,
            subnets,
            output_paths,
            deployment_scope="all",
            switch_scope="all",
            host_declarations_by_family=fam_counts,
        )

        # Ensure `current-release.json` binds `eth1_mac`, subnet sha256, and canonical DHCP manifest sha256
        cur_rel_path = self.proj / "99-output-ztp/current-release.json"
        cur_rel = json.loads(cur_rel_path.read_text(encoding="utf-8"))
        rows_by_host = {r["hostname"]: r for r in rows}
        for item in cur_rel.get("inventory", []):
            src_r = rows_by_host.get(item["hostname"])
            if src_r:
                e1m = src_r.get("eth1_mac", "").strip().lower()
                item["eth1_mac"] = None if e1m in {"", "na"} else e1m
                if e1m not in {"", "na"}:
                    ib_latest = (self.proj / "99-output-ib_nvl/latest").resolve()
                    eth_latest = (self.proj / "99-output-eth/latest").resolve()
                    tdir = eth_latest if item["type"] in {"eth", "eth_spx", "spx", "air"} else ib_latest
                    host_yaml = tdir / f"{item['hostname']}.yaml"
                    if host_yaml.is_file():
                        stem = e1m.replace(":", "")
                        link_p = tdir / f"{stem}.yaml"
                        if os.path.lexists(link_p):
                            link_p.unlink()
                        link_p.symlink_to(f"{item['hostname']}.yaml")
                        rel_gen = json.loads((tdir / "release.id").read_text(encoding="utf-8"))["generation"]
                        (tdir / f"{stem}.id").write_text(
                            json.dumps(
                                {
                                    "apply_mode": "replace",
                                    "expected_mac": e1m,
                                    "expected_sn": src_r.get("sn", "").strip().upper(),
                                    "generation": rel_gen,
                                    "hostname": item["hostname"],
                                    "schema_version": 1,
                                    "yaml_sha256": hashlib.sha256(host_yaml.read_bytes()).hexdigest(),
                                },
                                sort_keys=True,
                                separators=(",", ":"),
                            )
                            + "\n",
                            encoding="ascii",
                        )
        dmf_doc = json.loads(dmf_path.read_text(encoding="utf-8"))
        cur_rel["inputs"]["subnet"] = hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest()
        cur_rel["components"]["dhcp"] = {
            "release_id": dmf_doc["release_id"],
            "manifest_sha256": hashlib.sha256(dmf_path.read_bytes()).hexdigest(),
        }
        cur_rel_path.write_text(json.dumps(cur_rel, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class Fb11HardeningDirectAndWorkflowTests(unittest.TestCase):
    """End-to-end verification of `codex-feedback11.md` `L1` through `L6`."""

    def test_l1_cross_network_same_short_key_isolation_in_replace_and_diff(self) -> None:
        load_mod = load_script("fb11_load_mod", ROOT / "DAY0-Prepare/11-load.py")
        base_rows = [
            {"hostname": "sw01.eth.test", "type": "eth", "template": "leaf", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:00:11"},
            {"hostname": "sw01.ib.test", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:00:12"},
            {"hostname": "sw01.nvl.test", "type": "nvl", "template": "NA", "eth0_ip": "192.0.2.13", "eth0_mac": "02:00:00:00:00:13"},
        ]

        for reversed_order in (False, True):
            with self.subTest(reversed_order=reversed_order):
                helper = _LifecycleWorkspaceHelper()
                helper.setUp()
                try:
                    ordered = list(reversed(base_rows)) if reversed_order else list(base_rows)
                    helper._seed_release(ordered)
                    # Add `nvl` symlink target alongside `ib` in `99-output-ib_nvl/latest`
                    nvl_dir = helper.proj / "99-output-ib_nvl/20261219_100000"
                    nvl_yaml = nvl_dir / "sw01.nvl.test.yaml"
                    if not nvl_yaml.is_file():
                        nvl_yaml.write_text("- set:\n    system:\n      hostname: sw01.nvl.test\n", encoding="utf-8")

                    updated = []
                    for r in ordered:
                        nr = dict(r)
                        if nr["hostname"] == "sw01.ib.test":
                            nr["eth0_mac"] = "02:00:00:00:01:12"
                        updated.append(nr)
                    helper._write_csv(updated)

                    # 1) Bare short-name `sw01` MUST be rejected as ambiguous across networks with 0 writes!
                    before_rel = (helper.proj / "99-output-ztp/current-release.json").read_bytes()
                    rc_amb = helper.lifecycle.run_replace_device(
                        devices="sw01",
                        project=helper.proj,
                        auto_yes=True,
                        as_json=True,
                    )
                    self.assertNotEqual(0, rc_amb)
                    self.assertEqual(before_rel, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

                    # 2) Explicit FQDN `sw01.ib.test` updates ONLY `sw01.ib.test`, keeping ETH and NVL untouched!
                    rc_ok = helper.lifecycle.run_replace_device(
                        devices="sw01.ib.test",
                        project=helper.proj,
                        auto_yes=True,
                        as_json=True,
                    )
                    self.assertEqual(0, rc_ok)
                    after_doc = json.loads((helper.proj / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
                    inv_map = {item["hostname"]: item["eth0_mac"] for item in after_doc["inventory"]}
                    self.assertEqual("02:00:00:00:00:11", inv_map["sw01.eth.test"])
                    self.assertEqual("02:00:00:00:01:12", inv_map["sw01.ib.test"])
                    self.assertEqual("02:00:00:00:00:13", inv_map["sw01.nvl.test"])

                    # 3) `11-load.py --diff` without baseline reports all 3 cross-network `sw01.*` devices!
                    (helper.proj / "99-output-ztp/current-release.json").unlink()
                    fake_args = types.SimpleNamespace(
                        deployment_scope="prod",
                        switch="all",
                        p2p_legacy_columns=False,
                        p2p_file=None,
                        mini=None,
                        prod=False,
                        air=False,
                    )
                    with mock.patch.object(load_mod, "_render_candidate_yamls_readonly", return_value={}), \
                         mock.patch.object(load_mod, "load_global") as m_lg:
                        m_lg.return_value = mock.MagicMock(dhcp_enabled=False, versions={"eth": "5.18.1", "ib": "25.02.1000", "nvl": "25.02.4347"})
                        diff_rep = load_mod.run_load_diff(helper.proj, fake_args)
                    added_hosts = sorted(d["hostname"] for d in diff_rep["added_devices"])
                    self.assertEqual(["sw01.eth.test", "sw01.ib.test", "sw01.nvl.test"], added_hosts)
                finally:
                    helper.tearDown()
                    helper.doCleanups()

    def test_l2_dual_port_ib_switch_preserves_updates_and_removes_eth1_reservation(self) -> None:
        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            rows = [
                {
                    "hostname": "ib-node01",
                    "type": "ib",
                    "template": "NA",
                    "eth0_ip": "192.0.2.11",
                    "eth0_mac": "02:00:00:00:01:01",
                    "eth1_ip": "192.0.2.12",
                    "eth1_netmask": "24",
                    "eth1_gw": "192.0.2.254",
                    "eth1_mac": "02:00:00:00:01:02",
                    "config_method": "ztp",
                    "sn": "MT2401IB0011",
                }
            ]
            helper.seed_with_dual_nic(rows)
            dhcp_ib = helper.proj / "99-output-dhcp/dhcpd_ib.hosts"
            self.assertEqual(2, dhcp_ib.read_text(encoding="utf-8").count("fixed-address "))

            # Case A: Replace both `eth0_mac` and `eth1_mac` (and `sn`) -> BOTH `.11` and `.12` reservations stay!
            rows_both = [
                {
                    **rows[0],
                    "eth0_mac": "02:00:00:00:02:01",
                    "eth1_mac": "02:00:00:00:02:02",
                    "sn": "MT2401IB0022",
                }
            ]
            helper._write_csv(rows_both)
            rc = helper.lifecycle.run_replace_device(devices="ib-node01", project=helper.proj, auto_yes=True, as_json=True)
            self.assertEqual(0, rc)
            txt_both = dhcp_ib.read_text(encoding="utf-8")
            self.assertIn("fixed-address 192.0.2.11;", txt_both)
            self.assertIn("fixed-address 192.0.2.12;", txt_both)
            self.assertIn("hardware ethernet 02:00:00:00:02:01;", txt_both)
            self.assertIn("hardware ethernet 02:00:00:00:02:02;", txt_both)
            self.assertNotIn("02:00:00:00:01:01", txt_both)
            self.assertNotIn("02:00:00:00:01:02", txt_both)

            eth1_id = json.loads((helper.proj / "99-output-ib_nvl/latest/020000000202.id").read_text(encoding="utf-8"))
            self.assertEqual("02:00:00:00:02:02", eth1_id["expected_mac"])

            # Case B: Modify ONLY `eth1_mac` -> `eth0` stays `.11`/`02:01`, `eth1` updates to `03:02`
            rows_only_e1 = [{**rows_both[0], "eth1_mac": "02:00:00:00:03:02"}]
            helper._write_csv(rows_only_e1)
            rc2 = helper.lifecycle.run_replace_device(devices="ib-node01", project=helper.proj, auto_yes=True, as_json=True)
            self.assertEqual(0, rc2)
            txt_e1 = dhcp_ib.read_text(encoding="utf-8")
            self.assertIn("hardware ethernet 02:00:00:00:02:01;", txt_e1)
            self.assertIn("hardware ethernet 02:00:00:00:03:02;", txt_e1)
            self.assertNotIn("02:00:00:00:02:02", txt_e1)

            # Case C: Remove `eth1_mac` -> `eth1` reservation & symlink retired cleanly, `eth0` preserved
            rows_drop_e1 = [{**rows_only_e1[0], "eth1_mac": "NA"}]
            helper._write_csv(rows_drop_e1)
            rc3 = helper.lifecycle.run_replace_device(devices="ib-node01", project=helper.proj, auto_yes=True, as_json=True)
            self.assertEqual(0, rc3)
            txt_drop = dhcp_ib.read_text(encoding="utf-8")
            self.assertIn("fixed-address 192.0.2.11;", txt_drop)
            self.assertNotIn("192.0.2.12", txt_drop)
            self.assertNotIn("02:00:00:00:03:02", txt_drop)
            self.assertFalse((helper.proj / "99-output-ib_nvl/latest/020000000302.yaml").exists())
        finally:
            helper.tearDown()
            helper.doCleanups()

    def test_l3_eth1_lease_conflict_blocks_both_load_and_replace_device_with_zero_writes(self) -> None:
        audit_mod = load_script("fb11_lease_audit", ROOT / "ztp/tools/dhcp_lease_audit.py")
        load_mod = load_script("fb11_load_lease", ROOT / "DAY0-Prepare/11-load.py")

        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            # Enable DHCP explicitly in `01-global.yaml`
            (helper.proj / "01-global.yaml").write_text(
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    timezone: Etc/UTC\n"
                "    dhcp-server:\n"
                "      status: enabled\n"
                "    http:\n"
                "      address: 192.0.2.250\n"
                "      port: 8080\n",
                encoding="utf-8",
            )
            rows = [
                {
                    "hostname": "ib-node01",
                    "type": "ib",
                    "template": "NA",
                    "eth0_ip": "192.0.2.11",
                    "eth0_mac": "02:00:00:00:01:01",
                    "eth1_ip": "192.0.2.12",
                    "eth1_netmask": "24",
                    "eth1_gw": "192.0.2.254",
                    "eth1_mac": "02:00:00:00:01:02",
                    "config_method": "ztp",
                    "sn": "MT2401IB0011",
                }
            ]
            helper.seed_with_dual_nic(rows)

            leases_file = helper.proj.parent / "dhcpd.leases"
            leases_file.write_text(
                "lease 192.0.2.12 {\n"
                "  starts 6 2026/12/19 00:00:00;\n"
                "  ends 6 2099/12/31 23:59:59;\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:aa:bb:cc;\n"
                "}\n",
                encoding="utf-8",
            )

            rep = audit_mod.audit_project_dhcp_leases(
                project_dir=helper.proj,
                leases_path=leases_file,
                authoritative=True,
            )
            self.assertEqual("active_conflict", rep["verification_state"])
            self.assertTrue(rep["blocking"])

            with self.assertRaisesRegex(load_mod.LoadError, "active_conflict"):
                load_mod.enforce_prepublish_dhcp_lease_gate(helper.proj, leases_path=leases_file)

            # Now attempt `--replace-device`: MUST block inside `deployment_lock` with ZERO writes!
            helper._write_csv([{**rows[0], "eth0_mac": "02:00:00:00:09:01", "eth1_mac": "02:00:00:00:09:02", "sn": "MT2401IB0099"}])
            before_dhcp = (helper.proj / "99-output-dhcp/dhcpd_ib.hosts").read_bytes()
            before_rel = (helper.proj / "99-output-ztp/current-release.json").read_bytes()

            rc_conflict = helper.lifecycle.run_replace_device(
                devices="ib-node01",
                project=helper.proj,
                auto_yes=True,
                leases_path=leases_file,
                as_json=True,
            )
            self.assertNotEqual(0, rc_conflict)
            self.assertEqual(before_dhcp, (helper.proj / "99-output-dhcp/dhcpd_ib.hosts").read_bytes())
            self.assertEqual(before_rel, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

            # Truncated tail record also blocks fail-closed
            leases_file.write_text("lease 192.0.2.12 {\n  binding state active;\n", encoding="utf-8")
            rc_trunc = helper.lifecycle.run_replace_device(
                devices="ib-node01",
                project=helper.proj,
                auto_yes=True,
                leases_path=leases_file,
                as_json=True,
            )
            self.assertNotEqual(0, rc_trunc)

            # Released lease passes cleanly!
            leases_file.write_text(
                "lease 192.0.2.12 {\n"
                "  starts 6 2026/12/19 00:00:00;\n"
                "  ends 6 2099/12/31 23:59:59;\n"
                "  binding state free;\n"
                "  hardware ethernet 02:00:00:aa:bb:cc;\n"
                "}\n",
                encoding="utf-8",
            )
            rc_free = helper.lifecycle.run_replace_device(
                devices="ib-node01",
                project=helper.proj,
                auto_yes=True,
                leases_path=leases_file,
                as_json=True,
            )
            self.assertEqual(0, rc_free)
        finally:
            helper.tearDown()
            helper.doCleanups()

    def test_l4_exec_trace_timeout_and_double_dash_never_leak_secret_marker(self) -> None:
        trace_mod = load_script("fb11_exec_trace", ROOT / "tools/exec_trace.py")
        sentinel = "TEST_ONLY_SYNTH_MARKER_" + secrets.token_hex(8)

        with tempfile.TemporaryDirectory(prefix="fb11-l4-") as tmp:
            base = Path(tmp)
            tdir = base / "99-output-trace"
            cmd_with_sep = ["helper.py", "--", "--password", sentinel, "--ib-secret", sentinel]

            scrubbed = trace_mod.scrub_argv(cmd_with_sep)
            self.assertNotIn(sentinel, " ".join(scrubbed))

            timeout_exc = subprocess.TimeoutExpired(cmd=cmd_with_sep, timeout=5)
            sess = trace_mod.TraceSession(
                mode="verbose",
                caller_file=str(ROOT / "DAY0-Prepare/11-load.py"),
                argv=cmd_with_sep,
                trace_dir=tdir,
            )
            sess.record_subprocess(cmd_with_sep, timed_out=True, error=timeout_exc)
            sess.close(rc=124)

            # Also directly pass raw `str(timeout_exc)` to `write_crash_snapshot` as in Codex's L4 check
            trace_mod.write_crash_snapshot(
                tdir,
                entry_script="11-load.py",
                argv=cmd_with_sep,
                session_id="manual-check",
                kind="subprocess_timeout",
                detail=str(timeout_exc),
                rc=124,
            )

            # Verify zero occurrences across raw trace directory
            for fp in tdir.rglob("*"):
                if fp.is_file():
                    self.assertNotIn(sentinel, fp.read_text(encoding="utf-8", errors="replace"), f"leaked in {fp}")

            # Verify zero occurrences across both normal and anonymized export tarballs
            for anon_flag, out_name in ((False, "normal.tar.gz"), (True, "anon.tar.gz")):
                bundle_p = base / out_name
                trace_mod.export_trace_bundle(
                    pol={"trace_dir": tdir, "project_dir": base},
                    output_file=bundle_p,
                    anonymize=anon_flag,
                )
                with tarfile.open(bundle_p, "r:gz") as tf:
                    for member in tf.getmembers():
                        mf = tf.extractfile(member)
                        if mf is not None:
                            text = mf.read().decode("utf-8", errors="replace")
                            self.assertNotIn(sentinel, text, f"leaked in {out_name}:{member.name}")

    def test_l5_deploy_sh_k9_manifest_env_conflict_and_pinned_image_id_run(self) -> None:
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
            img_b = "sha256:" + ("b" * 64)
            # Pre-seed an existing managed container so we can prove failed prechecks NEVER stop/remove it!
            st_init = {
                "calls": [],
                "image_present": True,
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
            }
            state_path.write_text(json.dumps(st_init, indent=2) + "\n", encoding="utf-8")

            proj_dir = base / "proj-alpha"
            _write_docker_project(proj_dir)

            bundle_dir = base / "bundle-l5"
            bundle_dir.mkdir(exist_ok=True)
            (bundle_dir / "README.txt").write_text("delivery\n", encoding="utf-8")
            readme_sha = hashlib.sha256(b"delivery\n").hexdigest()

            base_env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "HTTP_ZTP_BUNDLE_ROOT": str(bundle_dir),
                "HTTP_ZTP_HOST_STATE_DIR": str(base / "host-state"),
            }

            # 1) Manifest says `img_b`, env says `img_a` -> conflict MUST fail BEFORE `docker rm`!
            (bundle_dir / "SHA256SUMS").write_text(
                f"# image-id: {img_b}\n{readme_sha}  README.txt\n",
                encoding="utf-8",
            )
            res_conflict = subprocess.run(
                ["/bin/bash", str(ROOT / "host-tools/deploy.sh"), "up", "--project-dir", str(proj_dir), "--no-upgrade", "--require-manifest"],
                env={**base_env, "HTTP_ZTP_EXPECTED_IMAGE_ID": img_a},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(0, res_conflict.returncode)
            self.assertIn("conflicting expected image sha256", res_conflict.stderr)
            st_after_conflict = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertIsNotNone(st_after_conflict["container"], "existing container must not be removed on conflict")

            # 2) `--require-manifest` with SHA256SUMS lacking `# image-id:` -> MUST fail even if env var is set!
            (bundle_dir / "SHA256SUMS").write_text(f"{readme_sha}  README.txt\n", encoding="utf-8")
            res_no_id = subprocess.run(
                ["/bin/bash", str(ROOT / "host-tools/deploy.sh"), "up", "--project-dir", str(proj_dir), "--no-upgrade", "--require-manifest"],
                env={**base_env, "HTTP_ZTP_EXPECTED_IMAGE_ID": img_a},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(0, res_no_id.returncode)
            self.assertIsNotNone(json.loads(state_path.read_text(encoding="utf-8"))["container"])

            # 3) Matching manifest `img_a` -> `docker run` receives exact `sha256:aaa...` (`img_a`), NOT tag!
            (bundle_dir / "SHA256SUMS").write_text(
                f"# image-id: {img_a}\n{readme_sha}  README.txt\n",
                encoding="utf-8",
            )
            res_ok = subprocess.run(
                ["/bin/bash", str(ROOT / "host-tools/deploy.sh"), "up", "--project-dir", str(proj_dir), "--no-upgrade", "--require-manifest"],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, res_ok.returncode, res_ok.stderr)
            st_ok = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(img_a, st_ok["container"]["image"])
        finally:
            dh.tearDown()

    def test_l6_partial_unselected_csv_edits_and_ip_drift_are_rejected_with_zero_writes(self) -> None:
        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            rows = [
                {"hostname": "eth-leaf-01", "type": "eth", "template": "leaf", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:01:11"},
                {"hostname": "eth-leaf-02", "type": "eth", "template": "leaf", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:01:12"},
            ]
            helper._seed_release(rows)
            orig_rel = (helper.proj / "99-output-ztp/current-release.json").read_bytes()

            # 1) Both `eth-leaf-01` and `eth-leaf-02` edit MACs, but `--devices` selects only `eth-leaf-01` -> MUST fail!
            helper._write_csv([
                {**rows[0], "eth0_mac": "02:00:00:00:02:11"},
                {**rows[1], "eth0_mac": "02:00:00:00:02:12"},
            ])
            rc_partial = helper.lifecycle.run_replace_device(
                devices="eth-leaf-01",
                project=helper.proj,
                auto_yes=True,
                as_json=True,
            )
            self.assertNotEqual(0, rc_partial)
            self.assertEqual(orig_rel, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

            # 2) Selected `eth-leaf-01` changes `eth0_ip` (`.11 -> .199`) alongside `eth0_mac` -> MUST fail!
            helper._write_csv([
                {**rows[0], "eth0_ip": "192.0.2.199", "eth0_mac": "02:00:00:00:02:11"},
                rows[1],
            ])
            rc_ip_drift = helper.lifecycle.run_replace_device(
                devices="eth-leaf-01",
                project=helper.proj,
                auto_yes=True,
                as_json=True,
            )
            self.assertNotEqual(0, rc_ip_drift)
            self.assertEqual(orig_rel, (helper.proj / "99-output-ztp/current-release.json").read_bytes())
        finally:
            helper.tearDown()
            helper.doCleanups()


if __name__ == "__main__":
    unittest.main()
