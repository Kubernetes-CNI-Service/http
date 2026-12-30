#!/usr/bin/env python3
"""Independent contract & multi-script workflow tests for v3.1.23 Codex Feedback-13 (`FB13A`):

Covers:
1. `N1` (`tools/device_lifecycle.py`): Cross-network same-`short_key` (`sw01.eth.test` vs `sw01.ib.test`)
   isolation across ZTP receipts (`applied`, `manual-config-sync`, `configuration-methods`, bare shortnames),
   monitor `<net>-device-status.json` history, and `99-output-bringup/device-state.json`.
2. `N2` (`tools/device_lifecycle.py`): Multi-device cross-network replacement (`sw01.eth.test,sw01.ib.test`)
   in both orders, mid-step failure journal recovery, and re-run idempotency.
3. `N3` (`tools/device_lifecycle.py` + `tools/http-doctor.py`): Full semantic CSV drift gate rejecting
   non-identity edits on BOTH unselected rows (`eth0_ip`, `template`) and selected rows (`eth0_gw`, `template`)
   with zero writes so `http-doctor._inspect_load_drift` continues to report `WARN / load_required / ["devices"]`.
4. `N4` (`tools/device_lifecycle.py`): Published `dhcp_status` authority & candidate `01-global.yaml`
   policy drift hard-block; `dhcp_status=disabled` skips DHCP lease gate and never touches `99-output-dhcp/`.
5. `N5` & `N6` (`c1-generate_dhcp.py` -> `device_lifecycle.py` -> `11-load.py::validate_dhcp_output_sources`):
   Canonical DHCP release manifest `devices` & `counts` (`inventory_interfaces`, `host_declarations`,
   `identity_pending`, `fixed`, `transit_dynamic`, `dynamic_known`, `host_declarations_by_family`) across
   `eth1` removal/addition with 0-byte empty family includes, plus `transit_dynamic` strategy & IP drift guard.
6. `N7`, `N8`, `M9`, `M10`, `N9` (`DAY0-Prepare/11-load.py` + `tools/device_lifecycle.py` + `tools/topology_refresh.py`):
   - `N7`: Cross-network provisioned evidence isolation in `11-load.py --diff` across all 4 sources;
   - `N8`: `next_apply_command` preserves `--prod`/`--air`/`--switch`/`--p2p-file`/`--p2p-legacy-columns`, and
     `--replace-device` rejects contradicting `--deployment-scope` / `--switch`;
   - `M9`: `--refresh-topology --dry-run` (and conflicting load flags) fails closed with zero project writes;
   - `M10`: `--replace-device --expected-input-digest` enforces 64-hex format & exact digest (pre-lock + in-lock);
   - `N9`: `11-load.py --help` epilog points to tracked `user-manual.html` and `docs/scripts/README.md`.
7. `M1` (`DAY0-Prepare/13-unload.py`): Pure-monitoring / `dhcp_status=disabled` unload never queries or stops
   `isc-dhcp-server` on either `supervisor` or `systemd` backend (including `--dry-run`, `--stop-only`,
   and `--teardown-infra`), while authoritative `dhcp_status=enabled` still stops load-managed DHCP even if
   an unpublished `01-global.yaml` was edited to `disabled`.
"""

from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_cases.module_loader import load_script  # noqa: E402
from test_cases.test_v3123_fb11_hardening import _LifecycleWorkspaceHelper  # noqa: E402


def _make_history_doc(
    *,
    project_name: str,
    network: str,
    device_type: str,
    environment: str = "prod",
    devices: list[dict[str, object]],
) -> dict[str, object]:
    return {
        "schema": "switch-device-history-v1",
        "project": project_name,
        "network": network,
        "device_type": device_type,
        "environment": environment,
        "generated_at": "2026-12-19T11:00:00Z",
        "summary": {
            "inventory_total": len(devices),
            "collected": sum(1 for d in devices if d.get("collected")),
            "healthy": sum(1 for d in devices if d.get("healthy")),
            "with_problems": 0,
            "online": sum(1 for d in devices if d.get("availability_state") == "Online"),
            "offline": 0,
            "never_collected": sum(1 for d in devices if d.get("availability_state") == "Never collected"),
            "missing": 0,
            "carried": 0,
        },
        "devices": devices,
    }


def _make_online_history_device(hostname: str, csv_type: str, oob_ip: str, mac: str, sn: str) -> dict[str, object]:
    return {
        "hostname": hostname,
        "csv_type": csv_type,
        "oob_ip": oob_ip,
        "template": "leaf" if csv_type == "eth" else "NA",
        "availability_state": "Online",
        "status": "HEALTHY",
        "display_status": "HEALTHY",
        "collected": True,
        "healthy": True,
        "carried": False,
        "first_success_at": "2026-12-19T10:55:00Z",
        "last_success_at": "2026-12-19T10:55:00Z",
        "last_success_source": "20261219-1055.tar.gz",
        "last_known_snapshot": {"version": "25.02.1000"},
        "physical_identity": {
            "serial": sn,
            "mgmt_mac": mac,
            "inventory_mac": mac,
            "observed_serial": sn,
            "observed_mac": mac,
            "verified": True,
            "continuity": "verified",
        },
        "issues": [],
    }


def _snapshot_project_tree(proj: Path) -> dict[str, tuple[str, object]]:
    state: dict[str, tuple[str, object]] = {}
    for root_s, dirs, files in os.walk(proj, followlinks=False):
        dirs.sort()
        files.sort()
        cur = Path(root_s)
        for d in dirs:
            dp = cur / d
            rel = dp.relative_to(proj).as_posix()
            if dp.is_symlink():
                state[rel] = ("symlink", os.readlink(dp))
            else:
                state[rel] = ("dir", None)
        for fn in files:
            fp = cur / fn
            rel = fp.relative_to(proj).as_posix()
            if fp.is_symlink():
                state[rel] = ("symlink", os.readlink(fp))
            else:
                state[rel] = ("file", hashlib.sha256(fp.read_bytes()).hexdigest())
    return state


class Fb13LifecycleLoadUnloadContractAndWorkflowTests(unittest.TestCase):
    """Comprehensive TDD tests closing `codex-feedback13.md` `N1`–`N9`, `M1`, `M9`, `M10`."""

    def test_n1_cross_network_same_short_key_preserves_other_network_receipts_history_and_bringup_state(self) -> None:
        from tools import bringup_state as bs

        base_rows = [
            {
                "hostname": "sw01.eth.test",
                "type": "eth",
                "template": "leaf",
                "eth0_ip": "192.0.2.11",
                "eth0_mac": "02:00:00:00:00:11",
                "sn": "SN01ETHOLD",
            },
            {
                "hostname": "sw01.ib.test",
                "type": "ib",
                "template": "NA",
                "eth0_ip": "192.0.2.12",
                "eth0_mac": "02:00:00:00:00:12",
                "sn": "MT2401IBOLD",
            },
        ]

        for reversed_order in (False, True):
            with self.subTest(replace="eth", reversed_order=reversed_order):
                helper = _LifecycleWorkspaceHelper()
                helper.setUp()
                try:
                    ordered = list(reversed(base_rows)) if reversed_order else list(base_rows)
                    helper._seed_release(ordered)

                    # 1) Seed IB bringup_state as finished
                    bdoc = bs.create_initial_device_state(ib_devices=["sw01.ib.test"], now="2026-12-19T10:30:00Z")
                    for st_name in bs.IB_STAGES:
                        bdoc["devices"]["sw01.ib.test"]["stages"][st_name]["state"] = "finished"  # type: ignore[index]
                    bs.write_device_state(helper.proj, bdoc)
                    bstate_before = bs.device_state_path(helper.proj).read_bytes()

                    # 2) Seed IB receipts (FQDN dir, FQDN applied json, FQDN method json, AND bare shortname with IB MAC)
                    #    plus ETH receipt (FQDN dir + bare shortname with ETH old MAC)
                    ib_mcs_dir = helper.proj / "99-output-ztp/manual-config-sync/20261219T104000Z/sw01.ib.test"
                    ib_mcs_dir.mkdir(parents=True)
                    (ib_mcs_dir / "result.json").write_text(
                        json.dumps({"hostname": "sw01.ib.test", "mac": "02:00:00:00:00:12", "state": "triggered"}) + "\n",
                        encoding="utf-8",
                    )
                    eth_mcs_dir = helper.proj / "99-output-ztp/manual-config-sync/20261219T104000Z/sw01.eth.test"
                    eth_mcs_dir.mkdir(parents=True)
                    (eth_mcs_dir / "result.json").write_text(
                        json.dumps({"hostname": "sw01.eth.test", "mac": "02:00:00:00:00:11", "state": "triggered"}) + "\n",
                        encoding="utf-8",
                    )

                    applied_dir = helper.proj / "99-output-ztp/applied"
                    applied_dir.mkdir(parents=True, exist_ok=True)
                    ib_applied = applied_dir / "sw01.ib.test.json"
                    ib_applied.write_text(
                        json.dumps({"hostname": "sw01.ib.test", "eth0_mac": "02:00:00:00:00:12", "state": "success"}) + "\n",
                        encoding="utf-8",
                    )
                    ib_bare_applied = applied_dir / "sw01-legacy-ib.json"
                    ib_bare_applied.write_text(
                        json.dumps({"hostname": "sw01", "eth0_mac": "02:00:00:00:00:12", "state": "success"}) + "\n",
                        encoding="utf-8",
                    )
                    eth_bare_applied = applied_dir / "sw01-legacy-eth.json"
                    eth_bare_applied.write_text(
                        json.dumps({"hostname": "sw01", "eth0_mac": "02:00:00:00:00:11", "state": "success"}) + "\n",
                        encoding="utf-8",
                    )

                    cm_dir = helper.proj / "99-output-ztp/configuration-methods"
                    cm_dir.mkdir(parents=True, exist_ok=True)
                    ib_cm = cm_dir / "sw01.ib.test.method.json"
                    ib_cm.write_text(
                        json.dumps({"hostname": "sw01.ib.test", "eth0_mac": "02:00:00:00:00:12", "state": "success"}) + "\n",
                        encoding="utf-8",
                    )

                    # 3) Seed BOTH `ib-device-status.json` (Online) and `eth-device-status.json` (Online)
                    ib_hist_path = helper.proj / "99-output-monitor/infiniband/ib-status/ib-device-status.json"
                    ib_hist_path.write_text(
                        json.dumps(
                            _make_history_doc(
                                project_name=helper.proj.name,
                                network="infiniband",
                                device_type="ib",
                                devices=[
                                    _make_online_history_device(
                                        "sw01.ib.test", "ib", "192.0.2.12", "02:00:00:00:00:12", "MT2401IBOLD"
                                    )
                                ],
                            ),
                            indent=2,
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    ib_hist_before = ib_hist_path.read_bytes()

                    eth_hist_path = helper.proj / "99-output-monitor/ethernet/eth-status/eth-device-status.json"
                    eth_hist_path.write_text(
                        json.dumps(
                            _make_history_doc(
                                project_name=helper.proj.name,
                                network="ethernet",
                                device_type="eth",
                                devices=[
                                    _make_online_history_device(
                                        "sw01.eth.test", "eth", "192.0.2.11", "02:00:00:00:00:11", "SN01ETHOLD"
                                    )
                                ],
                            ),
                            indent=2,
                        )
                        + "\n",
                        encoding="utf-8",
                    )

                    # Replace ONLY `sw01.eth.test` (MAC + SN)
                    updated_rows = []
                    for r in ordered:
                        nr = dict(r)
                        if nr["hostname"] == "sw01.eth.test":
                            nr["eth0_mac"] = "02:00:00:00:01:11"
                            nr["sn"] = "SN01ETHNEW"
                        updated_rows.append(nr)
                    helper._write_csv(updated_rows)

                    rc = helper.lifecycle.run_replace_device(
                        devices="sw01.eth.test",
                        project=helper.proj,
                        auto_yes=True,
                        as_json=True,
                        operator_known_hosts=helper.operator_kh,
                        now="2026-12-20T01:00:00Z",
                    )
                    self.assertEqual(0, rc)

                    # Verify IB bringup_state is 100% untouched byte-for-byte (finished preserved!)
                    self.assertEqual(bstate_before, bs.device_state_path(helper.proj).read_bytes())
                    bdoc_after = bs.load_device_state(helper.proj)
                    assert bdoc_after is not None
                    for st_name in bs.IB_STAGES:
                        self.assertEqual("finished", bdoc_after["devices"]["sw01.ib.test"]["stages"][st_name]["state"])  # type: ignore[index]

                    # Verify ALL IB receipts remain in place, while ETH receipts WERE archived!
                    self.assertTrue((ib_mcs_dir / "result.json").is_file())
                    self.assertTrue(ib_applied.is_file())
                    self.assertTrue(ib_bare_applied.is_file())
                    self.assertTrue(ib_cm.is_file())
                    self.assertFalse(eth_mcs_dir.exists())
                    self.assertFalse(eth_bare_applied.exists())

                    # Verify IB monitor history is 100% untouched Online, while ETH monitor history reset!
                    self.assertEqual(ib_hist_before, ib_hist_path.read_bytes())
                    eth_hist_after = json.loads(eth_hist_path.read_text(encoding="utf-8"))
                    self.assertEqual("Never collected", eth_hist_after["devices"][0]["availability_state"])
                finally:
                    helper.tearDown()
                    helper.doCleanups()

        # Symmetric direction: replacing `sw01.ib.test` preserves `sw01.eth.test` receipts & monitor history
        helper_ib = _LifecycleWorkspaceHelper()
        helper_ib.setUp()
        try:
            helper_ib._seed_release(base_rows)
            eth_mcs = helper_ib.proj / "99-output-ztp/manual-config-sync/20261219T104000Z/sw01.eth.test"
            eth_mcs.mkdir(parents=True)
            (eth_mcs / "result.json").write_text(
                json.dumps({"hostname": "sw01.eth.test", "mac": "02:00:00:00:00:11", "state": "triggered"}) + "\n",
                encoding="utf-8",
            )
            eth_hist = helper_ib.proj / "99-output-monitor/ethernet/eth-status/eth-device-status.json"
            eth_hist.write_text(
                json.dumps(
                    _make_history_doc(
                        project_name=helper_ib.proj.name,
                        network="ethernet",
                        device_type="eth",
                        devices=[
                            _make_online_history_device(
                                "sw01.eth.test", "eth", "192.0.2.11", "02:00:00:00:00:11", "SN01ETHOLD"
                            )
                        ],
                    ),
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            eth_hist_bytes = eth_hist.read_bytes()

            helper_ib._write_csv(
                [
                    base_rows[0],
                    {**base_rows[1], "eth0_mac": "02:00:00:00:02:12", "sn": "MT2401IBNEW"},
                ]
            )
            rc_ib = helper_ib.lifecycle.run_replace_device(
                devices="sw01.ib.test",
                project=helper_ib.proj,
                auto_yes=True,
                as_json=True,
                operator_known_hosts=helper_ib.operator_kh,
                now="2026-12-20T01:05:00Z",
            )
            self.assertEqual(0, rc_ib)
            self.assertTrue((eth_mcs / "result.json").is_file())
            self.assertEqual(eth_hist_bytes, eth_hist.read_bytes())
        finally:
            helper_ib.tearDown()
            helper_ib.doCleanups()

    def test_n2_multi_device_cross_network_replace_both_orders_midstep_recovery_and_rerun_idempotency(self) -> None:
        base_rows = [
            {"hostname": "sw01.eth.test", "type": "eth", "template": "leaf", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:00:11"},
            {"hostname": "sw01.ib.test", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:00:12"},
        ]

        for devices_arg in ("sw01.eth.test,sw01.ib.test", "sw01.ib.test,sw01.eth.test"):
            with self.subTest(devices_arg=devices_arg):
                helper = _LifecycleWorkspaceHelper()
                helper.setUp()
                try:
                    helper._seed_release(base_rows)
                    helper._write_csv(
                        [
                            {**base_rows[0], "eth0_mac": "02:00:00:00:09:11"},
                            {**base_rows[1], "eth0_mac": "02:00:00:00:09:12"},
                        ]
                    )

                    # Inject mid-step failure on the 2nd Step 4 invocation to test partial-batch recovery!
                    real_invoke = helper.lifecycle._invoke_switch_status_reset
                    call_counter = {"n": 0}

                    def flaky_step4(*args, **kwargs):
                        call_counter["n"] += 1
                        if call_counter["n"] == 2:
                            raise RuntimeError("simulated transient step4 error on second host")
                        return real_invoke(*args, **kwargs)

                    with mock.patch.object(helper.lifecycle, "_invoke_switch_status_reset", side_effect=flaky_step4), \
                         redirect_stderr(io.StringIO()):
                        rc_mid = helper.lifecycle.run_replace_device(
                            devices=devices_arg,
                            project=helper.proj,
                            auto_yes=True,
                            as_json=True,
                            operator_known_hosts=helper.operator_kh,
                            now="2026-12-20T02:00:00Z",
                        )
                    self.assertNotEqual(0, rc_mid)

                    # Retry exact same command -> recovers half-finished batch cleanly (rc=0)!
                    rc_rec = helper.lifecycle.run_replace_device(
                        devices=devices_arg,
                        project=helper.proj,
                        auto_yes=True,
                        as_json=True,
                        operator_known_hosts=helper.operator_kh,
                        now="2026-12-20T02:01:00Z",
                    )
                    self.assertEqual(0, rc_rec)

                    rep_doc = json.loads((helper.proj / "99-output-ztp/device-replacements.json").read_text(encoding="utf-8"))
                    self.assertIn("sw01.eth.test", rep_doc["devices"])
                    self.assertIn("sw01.ib.test", rep_doc["devices"])
                    self.assertEqual("02:00:00:00:09:11", rep_doc["devices"]["sw01.eth.test"]["new_mac"])
                    self.assertEqual("02:00:00:00:09:12", rep_doc["devices"]["sw01.ib.test"]["new_mac"])

                    # Re-run exact same command again (post-completion idempotency) -> rc=0!
                    rc_idem = helper.lifecycle.run_replace_device(
                        devices=devices_arg,
                        project=helper.proj,
                        auto_yes=True,
                        as_json=True,
                        operator_known_hosts=helper.operator_kh,
                        now="2026-12-20T02:02:00Z",
                    )
                    self.assertEqual(0, rc_idem)
                finally:
                    helper.tearDown()
                    helper.doCleanups()

    def test_n3_semantic_csv_drift_blocks_unselected_ip_template_and_selected_gw_keeping_doctor_warn(self) -> None:
        doctor_mod = load_script("fb13_http_doctor", ROOT / "tools/http-doctor.py")
        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            base_rows = [
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "template": "leaf",
                    "eth0_ip": "192.0.2.11",
                    "eth0_gw": "192.0.2.254",
                    "eth0_mac": "02:00:00:00:01:11",
                },
                {
                    "hostname": "eth-leaf-02",
                    "type": "eth",
                    "template": "leaf",
                    "eth0_ip": "192.0.2.12",
                    "eth0_gw": "192.0.2.254",
                    "eth0_mac": "02:00:00:00:01:12",
                },
            ]
            helper._seed_release(base_rows)
            orig_rel_bytes = (helper.proj / "99-output-ztp/current-release.json").read_bytes()
            orig_hosts_bytes = (helper.proj / "99-output-dhcp/dhcpd_eth.hosts").read_bytes()

            drift_cases = [
                (
                    "unselected_b_changes_eth0_ip",
                    [
                        {**base_rows[0], "eth0_mac": "02:00:00:00:02:11"},
                        {**base_rows[1], "eth0_ip": "192.0.2.33"},
                    ],
                ),
                (
                    "unselected_b_changes_template",
                    [
                        {**base_rows[0], "eth0_mac": "02:00:00:00:02:11"},
                        {**base_rows[1], "template": "spine"},
                    ],
                ),
                (
                    "selected_a_changes_eth0_gw",
                    [
                        {**base_rows[0], "eth0_mac": "02:00:00:00:02:11", "eth0_gw": "192.0.2.1"},
                        base_rows[1],
                    ],
                ),
                (
                    "selected_a_changes_template",
                    [
                        {**base_rows[0], "eth0_mac": "02:00:00:00:02:11", "template": "spine"},
                        base_rows[1],
                    ],
                ),
            ]

            for label, mutated_rows in drift_cases:
                with self.subTest(case=label):
                    helper._write_csv(mutated_rows)
                    pre_drift = doctor_mod._inspect_load_drift(helper.proj, http_root=helper.root)
                    self.assertIn("devices", pre_drift["drifted_inputs"])

                    with redirect_stderr(io.StringIO()):
                        rc = helper.lifecycle.run_replace_device(
                            devices="eth-leaf-01",
                            project=helper.proj,
                            auto_yes=True,
                            as_json=True,
                            operator_known_hosts=helper.operator_kh,
                        )
                    self.assertNotEqual(0, rc, f"{label} must fail closed")
                    self.assertEqual(orig_rel_bytes, (helper.proj / "99-output-ztp/current-release.json").read_bytes())
                    self.assertEqual(orig_hosts_bytes, (helper.proj / "99-output-dhcp/dhcpd_eth.hosts").read_bytes())

                    # Downstream `http-doctor` MUST still report `devices` drift (never masked as `clean`)!
                    post_drift = doctor_mod._inspect_load_drift(helper.proj, http_root=helper.root)
                    self.assertEqual("WARN", post_drift["status"])
                    self.assertEqual("load_required", post_drift["drift_state"])
                    self.assertIn("devices", post_drift["drifted_inputs"])

            # Control: pure MAC replacement on `eth-leaf-01` succeeds and updates `inputs.devices` cleanly
            helper._write_csv(
                [
                    {**base_rows[0], "eth0_mac": "02:00:00:00:02:11"},
                    base_rows[1],
                ]
            )
            rc_ok = helper.lifecycle.run_replace_device(
                devices="eth-leaf-01",
                project=helper.proj,
                auto_yes=True,
                as_json=True,
                operator_known_hosts=helper.operator_kh,
            )
            self.assertEqual(0, rc_ok)
            clean_drift = doctor_mod._inspect_load_drift(helper.proj, http_root=helper.root)
            self.assertEqual("clean", clean_drift["drift_state"])
            self.assertEqual([], clean_drift["drifted_inputs"])
        finally:
            helper.tearDown()
            helper.doCleanups()

    def test_n4_published_dhcp_status_authority_blocks_unpublished_disable_and_protects_disabled_project(self) -> None:
        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            enabled_global = (
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    timezone: Etc/UTC\n"
                "    dhcp-server:\n"
                "      status: enabled\n"
                "    ztp:\n"
                "      status: enabled\n"
                "    http:\n"
                "      address: 192.0.2.250\n"
                "      port: 8080\n"
            )
            disabled_global = (
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    timezone: Etc/UTC\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
                "    ztp:\n"
                "      status: disabled\n"
                "    http:\n"
                "      address: 192.0.2.250\n"
                "      port: 8080\n"
            )
            (helper.proj / "01-global.yaml").write_text(enabled_global, encoding="utf-8")
            rows = [
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "template": "leaf",
                    "eth0_ip": "192.0.2.11",
                    "eth0_mac": "02:00:00:00:01:11",
                }
            ]
            helper._seed_release(rows)

            leases_file = helper.root / "conflict.leases"
            leases_file.write_text(
                "lease 192.0.2.11 {\n"
                "  starts 6 2026/12/19 00:00:00;\n"
                "  ends never;\n"
                "  binding state active;\n"
                "  hardware ethernet 02:00:00:de:ad:99;\n"
                "}\n",
                encoding="utf-8",
            )

            helper._write_csv([{**rows[0], "eth0_mac": "02:00:00:00:02:11"}])
            before_rel = (helper.proj / "99-output-ztp/current-release.json").read_bytes()
            before_hosts = (helper.proj / "99-output-dhcp/dhcpd_eth.hosts").read_bytes()
            before_dmf = (helper.proj / "99-output-dhcp/dhcp-release-manifest.json").read_bytes()

            # 1) Candidate `01-global.yaml` flipped to disabled WITHOUT running full `11-load.py` -> MUST BLOCK!
            (helper.proj / "01-global.yaml").write_text(disabled_global, encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                rc_bypass = helper.lifecycle.run_replace_device(
                    devices="eth-leaf-01",
                    project=helper.proj,
                    auto_yes=True,
                    leases_path=leases_file,
                    as_json=True,
                    operator_known_hosts=helper.operator_kh,
                )
            self.assertNotEqual(0, rc_bypass)
            self.assertEqual(before_rel, (helper.proj / "99-output-ztp/current-release.json").read_bytes())
            self.assertEqual(before_hosts, (helper.proj / "99-output-dhcp/dhcpd_eth.hosts").read_bytes())
            self.assertEqual(before_dmf, (helper.proj / "99-output-dhcp/dhcp-release-manifest.json").read_bytes())

            # 2) Genuinely published `dhcp_status="disabled"` project with residual `99-output-dhcp/`:
            #    - Editing candidate `01-global.yaml` to `enabled` without `11-load.py` blocks fail-closed;
            #    - Matching `disabled` `01-global.yaml` skips lease gate AND leaves residual `99-output-dhcp/` untouched!
            rel_doc = json.loads(before_rel.decode("utf-8"))
            rel_doc["dhcp_status"] = "disabled"
            rel_doc["inputs"]["global"] = hashlib.sha256(disabled_global.encode("utf-8")).hexdigest()
            rel_doc["components"].pop("dhcp", None)
            (helper.proj / "99-output-ztp/current-release.json").write_text(
                json.dumps(rel_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            disabled_rel_bytes = (helper.proj / "99-output-ztp/current-release.json").read_bytes()

            (helper.proj / "01-global.yaml").write_text(enabled_global, encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                rc_rev_mismatch = helper.lifecycle.run_replace_device(
                    devices="eth-leaf-01",
                    project=helper.proj,
                    auto_yes=True,
                    leases_path=leases_file,
                    as_json=True,
                    operator_known_hosts=helper.operator_kh,
                )
            self.assertNotEqual(0, rc_rev_mismatch)
            self.assertEqual(disabled_rel_bytes, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

            (helper.proj / "01-global.yaml").write_text(disabled_global, encoding="utf-8")
            rc_dis_ok = helper.lifecycle.run_replace_device(
                devices="eth-leaf-01",
                project=helper.proj,
                auto_yes=True,
                leases_path=leases_file,
                as_json=True,
                operator_known_hosts=helper.operator_kh,
            )
            self.assertEqual(0, rc_dis_ok)
            self.assertEqual(before_hosts, (helper.proj / "99-output-dhcp/dhcpd_eth.hosts").read_bytes())
            self.assertEqual(before_dmf, (helper.proj / "99-output-dhcp/dhcp-release-manifest.json").read_bytes())
            after_rel = json.loads((helper.proj / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
            self.assertEqual("disabled", after_rel["dhcp_status"])
            self.assertEqual("02:00:00:00:02:11", after_rel["inventory"][0]["eth0_mac"])
        finally:
            helper.tearDown()
            helper.doCleanups()

    def test_n5_n6_canonical_c1_dhcp_manifest_counts_validate_sources_and_transit_dynamic_preservation(self) -> None:
        load_mod = load_script("fb13_load_dhcp_val", ROOT / "DAY0-Prepare/11-load.py")

        def _dhcp_mappings(proj: Path) -> dict[Path, Path]:
            ddir = proj / "99-output-dhcp"
            return {
                ddir / name: Path("/etc/dhcp") / name
                for name in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts")
            }

        # Part A (`N5`): Dual-NIC -> drop `eth1`, and Single-NIC -> add legal `eth1`, validated by `validate_dhcp_output_sources`!
        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            dual_rows = [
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
            helper.seed_with_dual_nic(dual_rows)
            # `dhcpd_eth.hosts` and `dhcpd_nvl.hosts` are 0-byte empty includes!
            self.assertEqual(0, (helper.proj / "99-output-dhcp/dhcpd_eth.hosts").stat().st_size)
            self.assertEqual(0, (helper.proj / "99-output-dhcp/dhcpd_nvl.hosts").stat().st_size)
            load_mod.validate_dhcp_output_sources(_dhcp_mappings(helper.proj))

            # 1) Dual-NIC -> delete `eth1_mac` while replacing `eth0_mac`
            helper._write_csv(
                [
                    {
                        **dual_rows[0],
                        "eth0_mac": "02:00:00:00:02:01",
                        "eth1_mac": "NA",
                        "sn": "MT2401IB0022",
                    }
                ]
            )
            self.assertEqual(
                0,
                helper.lifecycle.run_replace_device(
                    devices="ib-node01", project=helper.proj, auto_yes=True, as_json=True
                ),
            )
            load_mod.validate_dhcp_output_sources(_dhcp_mappings(helper.proj))
            dmf_after_drop = json.loads((helper.proj / "99-output-dhcp/dhcp-release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(1, dmf_after_drop["counts"]["inventory_interfaces"])
            self.assertEqual(1, dmf_after_drop["counts"]["host_declarations"])
            self.assertEqual(1, dmf_after_drop["counts"]["fixed"])
            self.assertEqual({"eth": 0, "ib": 1, "nvl": 0}, dmf_after_drop["counts"]["host_declarations_by_family"])

            # 2) Single-NIC -> add legal `eth1` (`192.0.2.13` + `02:00:00:00:03:02`) while replacing `eth0_mac`
            helper._write_csv(
                [
                    {
                        **dual_rows[0],
                        "eth0_mac": "02:00:00:00:03:01",
                        "eth1_ip": "192.0.2.13",
                        "eth1_netmask": "24",
                        "eth1_gw": "192.0.2.254",
                        "eth1_mac": "02:00:00:00:03:02",
                        "sn": "MT2401IB0033",
                    }
                ]
            )
            self.assertEqual(
                0,
                helper.lifecycle.run_replace_device(
                    devices="ib-node01", project=helper.proj, auto_yes=True, as_json=True
                ),
            )
            load_mod.validate_dhcp_output_sources(_dhcp_mappings(helper.proj))
            dmf_after_add = json.loads((helper.proj / "99-output-dhcp/dhcp-release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(2, dmf_after_add["counts"]["inventory_interfaces"])
            self.assertEqual(2, dmf_after_add["counts"]["host_declarations"])
            self.assertEqual(2, dmf_after_add["counts"]["fixed"])
            self.assertEqual({"eth": 0, "ib": 2, "nvl": 0}, dmf_after_add["counts"]["host_declarations_by_family"])
            eth1_entry = [d for d in dmf_after_add["devices"] if d["interface"] == "eth1"][0]
            self.assertEqual("192.0.2.13", eth1_entry["planned_ip"])
            self.assertEqual("192.0.2.13", eth1_entry["fixed_address"])
            self.assertEqual("fixed", eth1_entry["dhcp_assignment"])
            self.assertTrue(eth1_entry["host_declared"])
        finally:
            helper.tearDown()
            helper.doCleanups()

        # Part B (`N6`): `transit_dynamic` IB switch (`203.0.113.11`, outside served subnets `192.0.2.0/24` & `198.51.100.0/24`)
        helper_td = _LifecycleWorkspaceHelper()
        helper_td.setUp()
        try:
            td_rows = [
                {
                    "hostname": "ib-transit-01",
                    "type": "ib",
                    "template": "NA",
                    "eth0_ip": "203.0.113.11",
                    "eth0_gw": "203.0.113.254",
                    "eth0_mac": "02:00:00:00:05:11",
                    "config_method": "ztp",
                    "sn": "MT2401TD0011",
                }
            ]
            helper_td.seed_with_dual_nic(td_rows)
            load_mod.validate_dhcp_output_sources(_dhcp_mappings(helper_td.proj))
            hosts_ib = helper_td.proj / "99-output-dhcp/dhcpd_ib.hosts"
            self.assertNotIn("fixed-address", hosts_ib.read_text(encoding="utf-8"))

            # 1) Pure MAC replacement on `transit_dynamic`: MUST NOT emit `fixed-address`!
            helper_td._write_csv([{**td_rows[0], "eth0_mac": "02:00:00:00:06:11", "sn": "MT2401TD0022"}])
            self.assertEqual(
                0,
                helper_td.lifecycle.run_replace_device(
                    devices="ib-transit-01", project=helper_td.proj, auto_yes=True, as_json=True
                ),
            )
            load_mod.validate_dhcp_output_sources(_dhcp_mappings(helper_td.proj))
            hosts_txt = hosts_ib.read_text(encoding="utf-8")
            self.assertIn("hardware ethernet 02:00:00:00:06:11;", hosts_txt)
            self.assertNotIn("fixed-address", hosts_txt)
            dmf_td = json.loads((helper_td.proj / "99-output-dhcp/dhcp-release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual("transit_dynamic", dmf_td["devices"][0]["dhcp_assignment"])
            self.assertIsNone(dmf_td["devices"][0]["fixed_address"])
            self.assertEqual(1, dmf_td["counts"]["transit_dynamic"])
            self.assertEqual(0, dmf_td["counts"]["fixed"])

            # 2) Changing planned IP (`203.0.113.11 -> 203.0.113.33`) on `transit_dynamic` MUST fail closed!
            before_td_hosts = hosts_ib.read_bytes()
            before_td_rel = (helper_td.proj / "99-output-ztp/current-release.json").read_bytes()
            helper_td._write_csv(
                [{**td_rows[0], "eth0_ip": "203.0.113.33", "eth0_mac": "02:00:00:00:07:11", "sn": "MT2401TD0033"}]
            )
            with redirect_stderr(io.StringIO()):
                rc_td_ip = helper_td.lifecycle.run_replace_device(
                    devices="ib-transit-01", project=helper_td.proj, auto_yes=True, as_json=True
                )
            self.assertNotEqual(0, rc_td_ip)
            self.assertEqual(before_td_hosts, hosts_ib.read_bytes())
            self.assertEqual(before_td_rel, (helper_td.proj / "99-output-ztp/current-release.json").read_bytes())
        finally:
            helper_td.tearDown()
            helper_td.doCleanups()

    def test_n7_load_diff_provisioned_evidence_cross_network_isolation_across_all_four_sources(self) -> None:
        load_mod = load_script("fb13_load_diff_n7", ROOT / "DAY0-Prepare/11-load.py")
        rows = [
            {"hostname": "sw01.eth.test", "type": "eth", "template": "leaf", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:00:11"},
            {"hostname": "sw01.ib.test", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:00:12"},
        ]

        cand_rendered = {
            "sw01.eth.test": ("", [{"set": {"router": {"bgp": {"autonomous-system": 65201}}}}]),
            "sw01.ib.test": ("", [{"set": {"router": {"bgp": {"autonomous-system": 65202}}}}]),
        }
        base_yamls = {
            ("sw01.eth.test", "eth"): ("", [{"set": {"router": {"bgp": {"autonomous-system": 65101}}}}]),
            ("sw01.ib.test", "ib"): ("", [{"set": {"router": {"bgp": {"autonomous-system": 65102}}}}]),
        }

        def _run_diff(proj: Path) -> dict[str, object]:
            fake_args = types.SimpleNamespace(
                deployment_scope="prod",
                switch_scope=None,
                p2p_legacy_columns=False,
                p2p_file=None,
                mini=None,
                host_role="workstation",
            )
            with mock.patch.object(load_mod, "_render_candidate_yamls_readonly", return_value=cand_rendered), \
                 mock.patch.object(load_mod, "_locate_baseline_yaml", side_effect=lambda _p, hn, dt: base_yamls.get((hn, dt))), \
                 mock.patch.object(load_mod, "load_global") as m_lg, \
                 mock.patch.object(load_mod, "ZTP_DIR", proj / "isolated-ztp-dir"):
                m_lg.return_value = mock.MagicMock(
                    dhcp_enabled=True,
                    versions={"eth": "5.18.1", "ib": "25.02.1000", "nvl": "25.02.4347"},
                )
                return load_mod.run_load_diff(proj, fake_args)

        def _seed_v2_method_receipt(proj: Path, hostname: str, dtype: str, ip_addr: str, mac_hex: str) -> None:
            import config_sync_authority as csa

            mroot = proj / "99-output-ztp/configuration-methods"
            mroot.mkdir(parents=True, exist_ok=True)
            os.chmod(mroot, 0o700)
            ticket = csa.begin_method(mroot, hostname, "op-fb13-01", "trig-fb13-01", "ztp_monitor_cycle")
            csa.finish_method(
                mroot,
                ticket,
                {
                    "schema_version": 2,
                    "record_type": "configuration_method",
                    "hostname": hostname,
                    "type": dtype,
                    "config_method": "ztp",
                    "generation": ticket["generation"],
                    "source_identity": ticket["source_identity"],
                    "operation_id": ticket["operation_id"],
                    "trigger_id": ticket["trigger_id"],
                    "trigger_source": ticket["trigger_source"],
                    "state": "success",
                    "reason": "",
                    "batch_identity_verified": True,
                    "config_verified": True,
                    "interface": "eth0",
                    "transport_ip": ip_addr,
                    "mac_plain": mac_hex,
                    "live_state_sha256": "a" * 64,
                    "input_sha256": "b" * 64,
                    "source_receipt_sha256": "c" * 64,
                },
            )

        source_scenarios = [
            ("none", None, [], ["sw01.eth.test", "sw01.ib.test"]),
            (
                "manual_config_sync_eth_only",
                lambda proj: (
                    (proj / "99-output-ztp/manual-config-sync").mkdir(parents=True, exist_ok=True),
                    (proj / "99-output-ztp/manual-config-sync/sw01.eth.test.receipt.json").write_text(
                        json.dumps({"hostname": "sw01.eth.test", "state": "success"}) + "\n", encoding="utf-8"
                    ),
                ),
                ["sw01.eth.test"],
                ["sw01.ib.test"],
            ),
            (
                "configuration_methods_eth_only",
                lambda proj: _seed_v2_method_receipt(proj, "sw01.eth.test", "eth", "192.0.2.11", "020000000011"),
                ["sw01.eth.test"],
                ["sw01.ib.test"],
            ),
            (
                "ztp_status_ib_only",
                lambda proj: (proj / "99-output-ztp/ztp-status.json").write_text(
                    json.dumps(
                        {
                            "devices": {
                                "sw01.ib.test": {"hostname": "sw01.ib.test", "completed": True, "status": "completed"}
                            }
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                ),
                ["sw01.ib.test"],
                ["sw01.eth.test"],
            ),
            (
                "bringup_state_ib_only_even_bare_shortname",
                lambda proj: (proj / "99-output-bringup/device-state.json").write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "devices": {
                                "sw01": {
                                    "family": "ib",
                                    "stages": {"initial_setup": {"state": "finished"}},
                                }
                            },
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                ),
                ["sw01.ib.test"],
                ["sw01.eth.test"],
            ),
            (
                "ambiguous_bare_shortname_receipt_does_not_leak",
                lambda proj: (
                    (proj / "99-output-ztp/manual-config-sync").mkdir(parents=True, exist_ok=True),
                    (proj / "99-output-ztp/manual-config-sync/sw01.receipt.json").write_text(
                        json.dumps({"hostname": "sw01", "state": "success"}) + "\n", encoding="utf-8"
                    ),
                ),
                [],
                ["sw01.eth.test", "sw01.ib.test"],
            ),
        ]

        for label, seeder, exp_prov, exp_unprov in source_scenarios:
            with self.subTest(scenario=label):
                helper = _LifecycleWorkspaceHelper()
                helper.setUp()
                try:
                    helper._seed_release(rows)
                    if seeder is not None:
                        seeder(helper.proj)
                    rep = _run_diff(helper.proj)
                    got_prov = sorted(d["hostname"] for d in rep["provisioned_config_drifted"])  # type: ignore[index]
                    got_unprov = sorted(d["hostname"] for d in rep["unprovisioned_config_updated"])  # type: ignore[index]
                    self.assertEqual(exp_prov, got_prov)
                    self.assertEqual(exp_unprov, got_unprov)
                finally:
                    helper.tearDown()
                    helper.doCleanups()

    def test_n8_m9_m10_n9_load_cli_scope_preservation_refresh_dry_run_and_replace_digest_scope_gates(self) -> None:
        load_mod = load_script("fb13_load_cli_gates", ROOT / "DAY0-Prepare/11-load.py")

        # 1) `N9`: `11-load.py --help` epilog cites tracked `user-manual.html` & `docs/scripts/README.md`
        help_text = load_mod._build_parser().format_help()
        self.assertIn("user-manual.html", help_text)
        self.assertIn("docs/scripts/README.md", help_text)
        self.assertNotIn("USER_MANUAL.md", help_text)

        helper = _LifecycleWorkspaceHelper()
        helper.setUp()
        try:
            rows = [
                {"hostname": "sw01.eth.test", "type": "eth", "template": "leaf", "eth0_ip": "192.0.2.11", "eth0_mac": "02:00:00:00:00:11"},
                {"hostname": "sw01.ib.test", "type": "ib", "template": "NA", "eth0_ip": "192.0.2.12", "eth0_mac": "02:00:00:00:00:12"},
            ]
            helper._seed_release(rows)
            (helper.proj / "p2p").mkdir(exist_ok=True)
            (helper.proj / "p2p/sub.xlsx").write_bytes(b"alt-p2p-workbook")

            # 2) `N8` (part 1): `next_apply_command` round-trips `--prod --switch ib --p2p-file --p2p-legacy-columns`!
            diff_args = load_mod.parse_args(
                ["-p", str(helper.proj), "--prod", "--switch", "ib", "--p2p-file", "p2p/sub.xlsx", "--p2p-legacy-columns", "--diff", "--json"]
            )
            with mock.patch.object(load_mod, "_render_candidate_yamls_readonly", return_value={}), \
                 mock.patch.object(load_mod, "load_global") as m_lg, \
                 mock.patch.object(load_mod, "HERE", helper.day0), \
                 mock.patch.object(load_mod, "HTTP_ROOT", helper.root), \
                 mock.patch.object(load_mod, "ZTP_DIR", helper.root / "ztp"):
                m_lg.return_value = mock.MagicMock(dhcp_enabled=True, versions={"ib": "25.02.1000"})
                diff_rep = load_mod.run_load_diff(helper.proj, diff_args)
                no_upgrade_args = load_mod.parse_args([
                    "-p", str(helper.proj), "--host-role", "management-server",
                    "--prod", "--no-upgrade", "--diff", "--json",
                ])
                with mock.patch.object(load_mod, "runtime_os", return_value="Linux"):
                    preview = load_mod.run_load_diff(helper.proj, no_upgrade_args)

            suggested = preview["next_apply_command"]
            flags = shlex.split(suggested)
            self.assertEqual(1, flags.count("--no-upgrade"))
            self.assertIn("--prod", flags)
            self.assertNotIn("--diff", flags)
            self.assertEqual("management-server", flags[flags.index("--host-role") + 1])
            self.assertEqual(preview["input_digest_sha256"],
                             flags[flags.index("--expected-input-digest") + 1])
            self.assertIn(suggested, load_mod._render_load_diff_human(preview))
            next_tokens = shlex.split(str(diff_rep["next_apply_command"]))
            self.assertNotIn("--no-upgrade", next_tokens)
            self.assertEqual(["sudo", "python3", "DAY0-Prepare/11-load.py"], next_tokens[:3])
            with mock.patch.object(load_mod, "HTTP_ROOT", helper.root):
                reparsed = load_mod.parse_args(next_tokens[3:])
            self.assertEqual("prod", load_mod.validate_deployment_scope_options(reparsed))
            self.assertEqual("ib", load_mod.validate_switch_scope_options(reparsed, "prod"))
            self.assertEqual("p2p/sub.xlsx", reparsed.p2p_file)
            self.assertTrue(reparsed.p2p_legacy_columns)
            load_mod.verify_expected_input_digest(
                helper.proj, reparsed.expected_input_digest, p2p_file=reparsed.p2p_file
            )

            # 3) `M9`: `--refresh-topology --dry-run` (and conflicting load flags) fails closed with ZERO project mutations!
            snap_before_m9 = _snapshot_project_tree(helper.proj)
            for bad_argv in (
                ["-p", str(helper.proj), "--refresh-topology", "--dry-run", "--json"],
                ["-p", str(helper.proj), "--refresh-topology", "--expected-input-digest", "a" * 64],
                ["-p", str(helper.proj), "--refresh-topology", "--start-services"],
            ):
                proc_m9 = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "DAY0-Prepare/11-load.py"), *bad_argv],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(0, proc_m9.returncode, f"expected non-zero for {bad_argv}")
                self.assertEqual(snap_before_m9, _snapshot_project_tree(helper.proj))

            # 4) `N8` (part 2) & `M10`: `--replace-device` scope contradiction & `--expected-input-digest` enforcement!
            helper._write_csv(
                [
                    {**rows[0], "eth0_mac": "02:00:00:00:04:11"},
                    rows[1],
                ]
            )
            before_rel_bytes = (helper.proj / "99-output-ztp/current-release.json").read_bytes()

            # 4a) Contradictory `--switch ib` and `--deployment-scope air` on prod ETH target -> fail closed, 0 writes!
            for scope_bad in (
                ["-p", str(helper.proj), "--replace-device", "sw01.eth.test", "--switch", "ib", "-y", "--json"],
                ["-p", str(helper.proj), "--replace-device", "sw01.eth.test", "--deployment-scope", "air", "-y", "--json"],
                ["-p", str(helper.proj), "--replace-device", "sw01.eth.test", "--air", "-y", "--json"],
            ):
                proc_sc = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "DAY0-Prepare/11-load.py"), *scope_bad],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(0, proc_sc.returncode, f"expected scope rejection for {scope_bad}")
                self.assertEqual(before_rel_bytes, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

            # 4b) `M10`: malformed digest, 64-zeros with `--dry-run`, and 64-zeros without `--dry-run` -> all fail closed!
            for digest_bad in (
                ["-p", str(helper.proj), "--replace-device", "sw01.eth.test", "--expected-input-digest", "bad-hex", "-y"],
                ["-p", str(helper.proj), "--replace-device", "sw01.eth.test", "--expected-input-digest", "0" * 64, "--dry-run", "--json"],
                ["-p", str(helper.proj), "--replace-device", "sw01.eth.test", "--expected-input-digest", "0" * 64, "-y", "--json"],
            ):
                proc_dg = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "DAY0-Prepare/11-load.py"), *digest_bad],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(0, proc_dg.returncode, f"expected digest rejection for {digest_bad}")
                self.assertEqual(before_rel_bytes, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

            # 4c) `M10`: valid digest computed, THEN input modified before replace -> fails closed with 0 writes!
            stale_digest = load_mod.compute_project_input_digest(helper.proj)
            (helper.proj / "p2p.xlsx").write_bytes(b"modified-after-preview")
            proc_stale = subprocess.run(
                [
                    sys.executable, "-B", str(ROOT / "DAY0-Prepare/11-load.py"),
                    "-p", str(helper.proj), "--replace-device", "sw01.eth.test",
                    "--expected-input-digest", stale_digest, "-y", "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(0, proc_stale.returncode)
            self.assertEqual(before_rel_bytes, (helper.proj / "99-output-ztp/current-release.json").read_bytes())

            # 4d) `M10` + `N8`: matching `--expected-input-digest` + matching `--prod --switch eth` succeeds!
            valid_digest = load_mod.compute_project_input_digest(helper.proj)
            with mock.patch.object(helper.lifecycle, "_resolve_default_operator_known_hosts", return_value=[helper.operator_kh]):
                rc_good = load_mod.cli(
                    [
                        "-p", str(helper.proj),
                        "--replace-device", "sw01.eth.test",
                        "--prod", "--switch", "eth",
                        "--expected-input-digest", valid_digest,
                        "-y", "--json",
                    ]
                )
            self.assertEqual(0, rc_good)
            after_rel = json.loads((helper.proj / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
            inv_by_h = {i["hostname"]: i["eth0_mac"] for i in after_rel["inventory"]}
            self.assertEqual("02:00:00:00:04:11", inv_by_h["sw01.eth.test"])
        finally:
            helper.tearDown()
            helper.doCleanups()

    def test_m1_pure_monitoring_unload_preserves_external_dhcp_on_both_supervisor_and_systemd(self) -> None:
        unload_mod = load_script("fb13_unload_m1", ROOT / "DAY0-Prepare/13-unload.py")

        @contextmanager
        def _noop_lock(*_a, **_kw):
            yield 9

        with tempfile.TemporaryDirectory(prefix="fb13-m1-") as tmp:
            base = Path(tmp).resolve()
            http_root = base / "http"
            day0 = http_root / "DAY0-Prepare"
            proj = day0 / "site-mon"
            (proj / "99-output-ztp").mkdir(parents=True)
            (http_root / "ztp/status").mkdir(parents=True)
            (day0 / "activate-project").symlink_to("site-mon")

            disabled_global = (
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
            )
            (proj / "01-global.yaml").write_text(disabled_global, encoding="utf-8")
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({"schema_version": 2, "dhcp_status": "disabled", "components": {}}) + "\n",
                encoding="utf-8",
            )
            self.assertTrue(unload_mod.project_dhcp_disabled(proj))

            # 1) Supervisor backend (`main(["-y"])` and `main(["--dry-run"])`): NEVER stops `isc-dhcp-server`!
            sup_stopped: list[str] = []
            sup_queried: list[str] = []

            class _FakeSupervisorBackend:
                name = "supervisor"

                def is_active(self, service: str) -> bool:
                    sup_queried.append(service)
                    return True

                def stop(self, service: str) -> None:
                    sup_stopped.append(service)

            with mock.patch.multiple(
                unload_mod,
                HTTP_ROOT=http_root,
                HERE=day0,
                ZTP_DIR=http_root / "ztp",
                deployment_lock=_noop_lock,
                service_runtime_backend=lambda: _FakeSupervisorBackend(),
                remove_project_links=lambda *_a, **_kw: None,
                remove_ztp_prefix_publication=lambda *_a, **_kw: None,
            ), mock.patch.object(os, "geteuid", return_value=0), redirect_stdout(io.StringIO()):
                rc_sup_dry = unload_mod.main(["--dry-run"])
                self.assertEqual(0, rc_sup_dry)
                self.assertNotIn("isc-dhcp-server", sup_queried)

                sup_queried.clear()
                rc_sup = unload_mod.main(["-y"])
                self.assertEqual(0, rc_sup)

            self.assertNotIn("isc-dhcp-server", sup_stopped)
            self.assertNotIn("isc-dhcp-server", sup_queried)
            self.assertIn("apache2", sup_stopped)

            # 2) Systemd backend (`main(["-y", "--teardown-infra"])`): NEVER queries or stops `isc-dhcp-server`!
            sysd_cmds: list[list[str]] = []

            class _FakeSystemdBackend:
                name = "systemd"

            def _fake_subproc_run(cmd, *_a, **_kw):
                argv = [str(x) for x in cmd]
                sysd_cmds.append(argv)
                return types.SimpleNamespace(returncode=0)

            fake_ident = types.SimpleNamespace(banner="[INFO] operator=root", refusal=None, operator=None)
            with mock.patch.multiple(
                unload_mod,
                HTTP_ROOT=http_root,
                HERE=day0,
                ZTP_DIR=http_root / "ztp",
                deployment_lock=_noop_lock,
                service_runtime_backend=lambda: _FakeSystemdBackend(),
                stop_native_ztp_monitors=lambda *_a, **_kw: [],
                remove_project_links=lambda *_a, **_kw: None,
                remove_ztp_prefix_publication=lambda *_a, **_kw: None,
                teardown_infra=lambda *_a, **_kw: None,
            ), mock.patch.object(unload_mod.operator_identity, "resolve_operator", return_value=fake_ident), \
                 mock.patch.object(unload_mod.shutil, "which", return_value="/bin/systemctl"), \
                 mock.patch.object(unload_mod.subprocess, "run", side_effect=_fake_subproc_run), \
                 mock.patch.object(os, "geteuid", return_value=0), \
                 redirect_stdout(io.StringIO()):
                rc_sysd = unload_mod.main(["-y", "--teardown-infra"])
                self.assertEqual(0, rc_sysd)

            flat_cmds = [" ".join(c) for c in sysd_cmds]
            self.assertFalse(any("isc-dhcp-server" in c for c in flat_cmds), flat_cmds)
            self.assertTrue(any(c.endswith("stop apache2") for c in flat_cmds), flat_cmds)

            # 3) Published `dhcp_status="enabled"` (even with empty `components={}`) + unpublished `01-global.yaml`
            #    edited to `disabled` -> `project_dhcp_disabled` MUST be False so load-managed DHCP IS stopped!
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({"schema_version": 2, "dhcp_status": "enabled", "components": {}}) + "\n",
                encoding="utf-8",
            )
            self.assertFalse(unload_mod.project_dhcp_disabled(proj))
            sup_stopped.clear()
            with mock.patch.multiple(
                unload_mod,
                HTTP_ROOT=http_root,
                HERE=day0,
                ZTP_DIR=http_root / "ztp",
                deployment_lock=_noop_lock,
                service_runtime_backend=lambda: _FakeSupervisorBackend(),
                unmanaged_dhcp_runtime_files=lambda: [],
                remove_dhcp_runtime_files=lambda **_kw: [],
                remove_project_links=lambda *_a, **_kw: None,
                remove_ztp_prefix_publication=lambda *_a, **_kw: None,
            ), mock.patch.object(os, "geteuid", return_value=0), redirect_stdout(io.StringIO()):
                self.assertEqual(0, unload_mod.main(["-y"]))
            self.assertIn("isc-dhcp-server", sup_stopped)
            self.assertIn("apache2", sup_stopped)


if __name__ == "__main__":
    unittest.main()
