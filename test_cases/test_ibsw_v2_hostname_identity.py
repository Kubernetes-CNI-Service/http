"""IB upgrade v2 host-name rules (v3.1.7 H10 WP-4, 问题文档 I-007).

The identity check compares short names and still requires the eth0 MAC (rule 4); the same check guards the
first host-key pin of v3.1.6 U7 (OD-A3 (a), 04 Q-124 OW-2); OOB-leaf grouping meets P2P and CSV names by
short name, with the "-" suffix rule kept as the fallback (WP-1 census: the upgrade class is not 0); and
upgrade2.py stops with ERROR and 2 before any switch when two inventory rows share a short name (rule 5).
Real tools/ibsw_v2_device.py, tools/fleet_distribution.py and upgrade2.py; synthetic inputs only.
"""
from __future__ import annotations

import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "infiniband/bringup/xdr-upgrade/upgrade2.py"
sys.path.insert(0, str(ROOT / "tools"))

import fleet_distribution as dist  # noqa: E402
import ibsw_v2_device as ib  # noqa: E402
from ibsw_upgrade_contract import InventoryDevice  # noqa: E402

DOMAIN = "site07.example.test"
MAC = "02:00:00:00:00:41"


def identity(hostname, mac=MAC):
    """The `hostname; cat /sys/class/net/eth0/address` answer of a switch."""
    return {"identity": (0, f"{hostname}\n{mac}\n".encode("ascii"), b"")}


def load_entry():
    spec = importlib.util.spec_from_file_location("ibsw_upgrade2_hostname_identity", ENTRY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Session:
    def __init__(self, answer):
        self.answer = answer

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def run(self, _command):
        return SimpleNamespace(rc=0, stdout=self.answer, stderr=b"")


class IbswV2HostnameIdentityTests(unittest.TestCase):
    def test_switch_short_name_and_csv_full_name_pass_with_the_mac(self):
        # 问题文档 :425「是不是同一台设备」, :513「每个改动点至少一条用例，覆盖四种组合」; I-007「不符合规则的地方」
        # 小节「直接报错」表的「身份核验」行
        for label, csv_name, switch_name in (("switch short, CSV full", f"sw01.{DOMAIN}", "sw01"),
                                             ("switch full, CSV short", "sw01", f"sw01.{DOMAIN}"),
                                             ("case differs", "SW01", "sw01"),
                                             ("both full, case differs", f"sw01.{DOMAIN}", f"SW01.{DOMAIN.upper()}")):
            with self.subTest(label):
                try:
                    ib.check_identity(identity(switch_name), InventoryDevice(csv_name, "192.0.2.41", MAC))
                except ib.DeviceError as error:
                    self.fail(f"{switch_name} reported for CSV {csv_name} with the right MAC: {error.code}")

    def test_other_short_name_or_other_mac_is_still_a_mismatch(self):
        # 问题文档 :425「是不是同一台设备」: the MAC stays the second condition
        for label, switch_name, mac in (("other short name", "sw02", MAC),
                                        ("same short name, other MAC", "sw01", "02:00:00:00:00:99")):
            with self.subTest(label):
                with self.assertRaises(ib.DeviceError) as raised:
                    ib.check_identity(identity(switch_name, mac), InventoryDevice(f"sw01.{DOMAIN}", "192.0.2.41", MAC))
                self.assertEqual(raised.exception.code, "DEVICE_IDENTITY_MISMATCH")

    def test_first_host_key_pin_uses_the_same_short_name_check(self):
        # OD-A3 (a), 04 Q-124 OW-2 (owner 2026-11-28): v3.1.6 U7 reuses check_identity; under --plan a switch
        # reporting its short name for a full CSV name with the right MAC is WOULD_PIN; another MAC is not.
        entry = load_entry()
        with tempfile.TemporaryDirectory() as tmp:
            known_hosts = Path(tmp) / "known_hosts"
            known_hosts.write_text("# synthetic, no entry for the switch\n", encoding="utf-8")
            args = SimpleNamespace(known_hosts=str(known_hosts), upgrade=False)
            device = InventoryDevice(f"sw01.{DOMAIN}", "192.0.2.41", MAC)
            for label, mac, state in (("short x full, MAC right", MAC, "WOULD_PIN"),
                                      ("short x full, other MAC", "02:00:00:00:00:99", "NOT_PINNED")):
                with self.subTest(label):
                    def connect(_device, _credentials, answer=f"sw01\n{mac}\n".encode("ascii")):
                        return _Session(answer), ("ssh-ed25519", b"synthetic-blob", "SHA256:synthetic")
                    rows, review = entry._pin_unknown_host_keys(args, [device], None, editor=None, run_id="run",
                                                                connect=connect, out=io.StringIO())
                    self.assertEqual([row["state"] for row in rows], [state])
                    if state == "NOT_PINNED":
                        self.assertEqual(review, {device.hostname: "DEVICE_IDENTITY_MISMATCH"})
                    else:
                        self.assertEqual((rows[0]["basis"], review), ("hostname+MAC", {}))

    def test_oob_groups_follow_short_names(self):
        # 问题文档 :462「按 OOB leaf 分组失效，全部归入」, :513「每个改动点至少一条用例，覆盖四种组合」
        with tempfile.TemporaryDirectory() as tmp:
            p2p = Path(tmp) / "p2p.csv"
            p2p.write_text("a-node,a-port,z-node,z-port\n"
                           "sw01,eth0,oob-leaf01,swp1\n"
                           f"sw02.{DOMAIN},eth0,oob-leaf02,swp1\n"
                           "oob-leaf01,swp3,SW03,mgmt\n", encoding="utf-8")
            hostnames = [f"sw01.{DOMAIN}", "sw02", f"sw03.{DOMAIN}"]
            groups, warnings = dist.oob_groups(p2p, hostnames)
        self.assertEqual(groups, {f"sw01.{DOMAIN}": "oob-leaf01", "sw02": "oob-leaf02", f"sw03.{DOMAIN}": "oob-leaf01"})
        self.assertEqual(warnings, [])

    def test_duplicate_short_names_stop_before_any_device(self):
        # 问题文档 :428「短名必须唯一」, :514「全名在不同域、短名相同的两行，load」; v3.1.4 guide :1060 (ERROR, 2)
        from test_cases.ibsw_upgrade_runtime_fixture import HEADER, OwnedWorkflow
        # guide WP-4 step 3 (:989): the check covers devices and blocked_devices; a row without eth0_mac is blocked
        for label, second_mac in (("two devices", "02:00:00:00:00:2a"), ("one device, one blocked row", "na")):
            with self.subTest(label):
                fixture = OwnedWorkflow(self)
                rows = [",".join([name, "ib", "nvos", address, "24", "192.0.2.1", mac] + ["na"] * 12)
                        for name, address, mac in (
                            ("example-ib01.site07.example.test", "192.0.2.41", "02:00:00:00:00:29"),
                            ("example-ib01.site08.example.test", "192.0.2.42", second_mac))]
                (fixture.project / "02-devices_config.csv").write_text(HEADER + "\n" + "\n".join(rows) + "\n")
                self.assertEqual(fixture.run(["--plan"]), 2)
                self.assertIn("ERROR: duplicate short host names: example-ib01: example-ib01.site07.example.test, "
                              "example-ib01.site08.example.test", fixture.out.getvalue())
                self.assertIsNone(fixture.ops, "no switch was contacted")
                self.assertEqual(fixture.reports(), [])

    def test_oob_groups_keep_the_dash_suffix_fallback(self):
        # owner 04 Q-133「同意」(WP-1 census: the upgrade class is not 0, so the fuzzy part stays as the fallback);
        # guide WP-4 step 2 (:988): when resolve finds no short name, the names_match "-" suffix rule still groups
        with tempfile.TemporaryDirectory() as tmp:
            p2p = Path(tmp) / "p2p.csv"
            p2p.write_text("a-node,a-port,z-node,z-port\n"
                           "r01-sw04,eth0,oob-leaf04,swp1\n", encoding="utf-8")
            groups, warnings = dist.oob_groups(p2p, ["sw04"])   # short names differ: r01-sw04 against sw04
        self.assertEqual(groups, {"sw04": "oob-leaf04"})
        self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()
