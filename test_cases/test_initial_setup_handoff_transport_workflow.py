#!/usr/bin/env python3
"""PUBLIC real-reader data handoff into canonical initial-setup transport.
No full LOAD/SETUP CLI, device, real SSH, hash backend, or automatic manual helper.
"""
from __future__ import annotations
import csv
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from test_cases import private_public_fixture_input
from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
LOAD = load_script("initial_handoff_workflow_load", ROOT / "DAY0-Prepare/11-load.py")
SETUP = load_script("initial_handoff_workflow_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
INITIAL = load_script("initial_handoff_workflow_initial",
    ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py")

DEVICE_HEADER = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
    "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
    "vlan_ports", "bgp_asn", "bgp_ports", "bond_ports", "bond_type",
    "bond_mac", "peerlink_ports", "vrl", "evpn_vrf", "evpn_l3vni",
    "evpn_l3vlan", "dhcp_relay", "evpn_l2vni", "evpn_l2vlan", "svi_ip",
    "netmask", "vrr_ip", "vrr_mac", "vlan_ports",
)

def public_rows(*, login_ip=""):
    ib = [""] * 37
    ib[:7] = ["EXAMPLE-IB01", "ib", "NA", "198.51.100.2", "24",
              "198.51.100.1", "02:00:00:00:00:02"]
    transit = [""] * 37
    transit[:4] = ["EXAMPLE-JUMP01", "eth_jump", "", login_ip]
    return ib, transit

def write_public_inventory(path, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream).writerows((DEVICE_HEADER, *rows))

class InitialHandoffRealReaderTransportWorkflowTests(unittest.TestCase):
    def test_handoff_collects_without_original_and_only_bound_cases_request_it(self):
        class OriginalValueDenied(RuntimeError):
            pass

        module_path = ROOT / "test_cases/test_initial_setup_handoff_transport.py"
        key = "handoff_transport_password"
        public = (
            ("ResponderTests", "test_outer_and_inner_passwords_are_distinct"),
            ("ResponderTests", "test_readonly_expiry_notice_blocks_before_new_password"),
            ("ResponderTests", "test_missing_independent_new_password_fails"),
            ("TransportTests", "test_frame_status_and_nonce"),
        )
        protected = (
            ("ResponderTests", "test_current_new_and_retype"),
            ("ResponderTests", "test_ipv4_verification_uses_ib_password"),
            ("TransportTests", "test_real_pty_completed_password_change"),
        )
        with patch.dict(sys.modules), patch.object(private_public_fixture_input, "require_fixture_value",
                                                   side_effect=OriginalValueDenied) as denied:
            try:
                module = load_script("public_handoff_fixture_collection_probe", module_path)
            except OriginalValueDenied:
                denied.assert_called_once_with(key)
                self.fail("protected handoff fixture requested during unprotected collection")
            self.assertEqual(module_path, Path(module.__file__).resolve())
            suite = unittest.TestLoader().loadTestsFromModule(module)
            ids = {case.id() for group in suite for case in group}
            self.assertEqual(23, suite.countTestCases())
            self.assertEqual(23, len(ids))
            for class_name, method in public + protected:
                self.assertIn(f"{module.__name__}.{class_name}.{method}", ids)
            denied.assert_not_called()

            def case(method):
                class_name, name = method
                return getattr(module, class_name)(name)

            with patch.object(module.app, "interactive_run", side_effect=AssertionError("unexpected transport")):
                public_result = unittest.TestResult()
                unittest.TestSuite(case(method) for method in public).run(public_result)
                self.assertEqual((4, True, []), (public_result.testsRun, public_result.wasSuccessful(),
                                                 public_result.skipped))
                denied.assert_not_called()
                for method in protected:
                    with self.subTest(method=method):
                        denied.reset_mock()
                        one = case(method)
                        with self.assertRaises(OriginalValueDenied):
                            getattr(one, one._testMethodName)()
                        denied.assert_called_once_with(key)

    def test_blank_inventory_survives_three_readers_but_remote_connection_refuses(self):
        self.assertEqual(37, len(DEVICE_HEADER))
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "02-devices_config.csv"
            rows = public_rows()
            self.assertEqual([37, 37], [len(row) for row in rows])
            write_public_inventory(path, rows)
            self.assertEqual(frozenset({"ib", "eth_jump"}), LOAD.load_device_types(path))
            self.assertEqual(([], []), SETUP._validate_eth_csv(str(path)))
            ib, transit = INITIAL.load_devices(path)
            self.assertEqual({"example-ib01"}, set(ib))
            self.assertEqual({"example-jump01"}, set(transit))
            device = transit["example-jump01"]
            self.assertEqual("", device.login_ip)
            with patch.object(INITIAL, "interactive_run") as external:
                with self.assertRaisesRegex(INITIAL.SetupError, "login address"):
                    INITIAL.run_on_ethernet(device, "PUBLIC-user", "PUBLIC-ONLY",
                                            ["hostname"], 5)
            external.assert_not_called()
            # T14 (guide :2300; P3c map :341): the local carrier is the remote fixed-PATH exec
            # (v15 reference outer_ssh_command :1960-1970).
            self.assertEqual(
                ["sh", "-c",
                 "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; exec hostname"],
                INITIAL.outer_ssh_command(device, "PUBLIC-user", ["hostname"], 5, local=True))

    def test_supplied_invalid_metadata_is_rejected_by_all_three_before_dispatch(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "02-devices_config.csv"
            write_public_inventory(path, public_rows(login_ip="999.0.2.1"))
            with patch.object(INITIAL, "interactive_run") as external:
                with self.subTest(reader="LOAD"):
                    with self.assertRaises(LOAD.LoadError) as caught:
                        LOAD.load_device_types(path)
                    self.assertIn("eth0_ip", str(caught.exception))
                    self.assertIn("999.0.2.1", str(caught.exception))
                with self.subTest(reader="SETUP"):
                    errors, _warnings = SETUP._validate_eth_csv(str(path))
                    self.assertTrue(any("eth0_ip" in error and "999.0.2.1" in error
                                        for error in errors), errors)
                with self.subTest(reader="INITIAL"):
                    # v315 r617 O10/O22: only INITIAL becomes per-jump; both
                    # independent LOAD/SETUP rejections above remain untouched.
                    try:
                        _ib, transit = INITIAL.load_devices(path)
                    except INITIAL.SetupError as error:
                        self.fail("O22 must retain the unavailable jump: " + str(error))
                    device = transit["example-jump01"]
                    self.assertEqual("", device.login_ip)
                    self.assertTrue(hasattr(device, "jump_candidates"))
                    self.assertEqual((), device.jump_candidates)
                    self.assertTrue(hasattr(device, "input_issues"))
                    issues = repr([(item.field, item.value, item.problem) for item in device.input_issues])
                    self.assertIn("eth0_ip", issues)
                    self.assertIn("999.0.2.1", issues)
            external.assert_not_called()

    def test_qualified_inventory_reaches_real_carrier_and_cleans_only_prompt_lines(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "02-devices_config.csv"
            write_public_inventory(path, public_rows(login_ip="198.51.100.10"))
            self.assertEqual(frozenset({"ib", "eth_jump"}), LOAD.load_device_types(path))
            self.assertEqual(([], []), SETUP._validate_eth_csv(str(path)))
            ib, transit = INITIAL.load_devices(path)
            self.assertEqual({"example-ib01"}, set(ib))
            device = transit["example-jump01"]
            self.assertEqual("198.51.100.10", device.login_ip)
            raw = "PUBLIC-user@198.51.100.10's password:\nPUBLIC-JUMP01\n"
            with patch.object(INITIAL, "interactive_run",
                              return_value=INITIAL.SessionResult(raw, 0)) as external:
                actual = INITIAL.run_on_ethernet(
                    device, "PUBLIC-user", "PUBLIC-ONLY-NOT-A-CREDENTIAL",
                    ["hostname"], 5)
            external.assert_called_once()
            self.assertEqual("PUBLIC-JUMP01\n", actual)
            dispatched = external.call_args.args[0]
            self.assertEqual("ssh", dispatched[0])
            self.assertEqual("PUBLIC-user@198.51.100.10", dispatched[-2])
            self.assertEqual(
                "sh -c 'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; exec hostname'",
                dispatched[-1],
            )
            self.assertIn("ControlMaster=no", dispatched)
            self.assertIn("ControlPath=none", dispatched)


if __name__ == "__main__":
    unittest.main()
