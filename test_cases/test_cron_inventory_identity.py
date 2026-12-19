"""Direct tests for collector-cron.py's inventory MAC rule and key-preparation failure reasons (I-018, v3.1.6 C1)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
MAC_SPELLINGS = ROOT / "test_cases/fixtures/mac_spellings.tsv"


def mac_spellings():
    rows = MAC_SPELLINGS.read_text(encoding="utf-8").splitlines()
    assert rows[0] == "input\texpected", rows[0]
    return [tuple(row.split("\t", 1)) for row in rows[1:]]


FAKE_SSH_BIN = r'''#!/bin/bash
remote="${!#}"
target="${@: -2:1}"
ip="${target#*@}"
printf '%s\n' "$ip" >> "$SSH_CALLS"
IFS=$'\t' read -r mode name mac < <(awk -F'\t' -v ip="$ip" '$1 == ip { print $2 "\t" $3 "\t" $4 }' "$FAKE_HOSTS")
case "$mode" in
    auth) echo "admin@${ip}: Permission denied (publickey,password)." >&2; exit 255 ;;
    down) echo "ssh: connect to host ${ip} port 22: Connection timed out" >&2; exit 255 ;;
esac
hostname() { printf '%s\n' "$name"; }
cat() {
    if [[ "$1" == "/sys/class/net/eth0/address" ]]; then
        printf '%s\n' "$mac"
    else
        command cat "$@"
    fi
}
eval "$remote"
'''

DRIVER_PY = r'''import importlib.util, os, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("cc_inv_id", os.environ["COLLECTOR_PY"])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

action = sys.argv[1]
if action == "load_macs":
    macs = mod.load_inventory_macs_dict(os.environ["TEST_CSV"])
    Path(os.environ["INVENTORY_MACS"]).write_text(
        "".join(f"{k}|{v}\n" for k, v in macs.items()), encoding="utf-8"
    )
    sys.exit(0)

args = mod.ParsedCollectorArgs(network_override="infiniband")
runner = mod.CollectorRun(args)
runner.ssh_key = "ssh-ed25519 AAAATEST monitor-test"
runner.ssh_opts = []
runner.log = lambda msg: print(f"[log] {msg}", flush=True)
runner.create_ssh_askpass_helper = lambda: (print("unexpected password prompt", file=sys.stderr) or False)
runner.inventory_macs = mod.load_inventory_macs_dict(os.environ["TEST_CSV"])
runner.dynamic_identities = [
    l for l in Path(os.environ["DYNAMIC_AIR_IDENTITIES"]).read_text(encoding="utf-8").splitlines() if l.strip()
]

if action == "prepare_one":
    rc, prepared, reason, console_text = runner.prepare_ssh_host_resilient(
        os.environ["TEST_ENTRY"], "admin", os.path.join(os.environ["TEST_ROOT"], "remote"), []
    )
    runner._emit_console_records(console_text)
    print(f"__RC__={rc}\n__PREPARED__={prepared}")
elif action == "deploy":
    hosts = [
        l for l in Path(os.environ["TEST_HOSTS"]).read_text(encoding="utf-8").splitlines() if l.strip()
    ]
    ok, surviving = runner.deploy_ssh_keys(
        hosts, os.environ["TEST_LABEL"], "admin", os.path.join(os.environ["TEST_ROOT"], "remote"),
        failure_sink=os.environ.get("KEY_FAILURE_SINK", "result"),
    )
    Path(os.environ["TEST_HOSTS"]).write_text("".join(f"{r}\n" for r in surviving), encoding="utf-8")
    Path(os.environ["DEVICE_FAILURES"]).write_text(
        "".join(f"{h}\t{op}\t{rsn}\n" for h, op, rsn in runner.device_failures), encoding="utf-8"
    )
    print(f"__RC__={0 if ok else 1}")
'''

OUTCOMES = (
    ("sw-a", "sw-a|192.0.2.300", "ok", "sw-a", "", "", ""),
    ("sw-b", "sw-b|192.0.2.12|192.0.2.999", "ok", "sw-b", "", "", ""),
    ("sw-c", "sw-c|192.0.2.13", "ok", "sw-c", "02:00:00:00:00:13", "", "sw-c|not-a-mac|dhcp-lease"),
    ("sw-d", "sw-d|192.0.2.14", "ok", "other-d", "", "", ""),
    ("sw-e", "sw-e|192.0.2.15", "ok", "sw-e", "02:00:00:00:00:99", "02:00:00:00:00:15", ""),
    ("sw-f", "sw-f|192.0.2.16", "ok", "sw-f", "02:00:00:00:00:16", "02:00:00:00:16", ""),
    ("sw-g", "sw-g|192.0.2.17", "auth", "sw-g", "", "", ""),
    ("sw-h", "sw-h|192.0.2.18", "down", "sw-h", "", "", ""),
)
EXPECTED_REASONS = {
    "sw-a": "unsafe hostname/IP entry",
    "sw-b": "unsafe fallback IP entry",
    "sw-c": "invalid authoritative runtime eth0 MAC",
    "sw-d": "hostname identity mismatch",
    "sw-e": "management MAC identity mismatch",
    "sw-f": "eth0_mac not recognised",
    "sw-g": "authentication rejected",
    "sw-h": "SSH transport or remote preparation failed",
}


class CronInventoryIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        ssh_bin = self.bin_dir / "ssh"
        ssh_bin.write_text(FAKE_SSH_BIN, encoding="utf-8")
        ssh_bin.chmod(0o755)
        (self.root / "home").mkdir()
        self.csv = self.root / "inventory.csv"
        self.hosts = self.root / "fake-hosts.tsv"
        self.calls = self.root / "ssh-calls"
        self.identities = self.root / "dynamic-identities"
        self.failures = self.root / "device-failures"
        self.inventory_macs = self.root / "inventory-macs"
        for path in (self.hosts, self.calls, self.identities, self.failures, self.inventory_macs):
            path.write_text("", encoding="utf-8")

    def run_driver(self, action: str, **env):
        environment = dict(
            os.environ,
            PATH=f"{self.bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            COLLECTOR_PY=str(COLLECTOR_PY),
            TEST_ROOT=str(self.root),
            TEST_CSV=str(self.csv),
            HOME=str(self.root / "home"),
            FAKE_HOSTS=str(self.hosts),
            SSH_CALLS=str(self.calls),
            DYNAMIC_AIR_IDENTITIES=str(self.identities),
            DEVICE_FAILURES=str(self.failures),
            INVENTORY_MACS=str(self.inventory_macs),
            **env,
        )
        return subprocess.run(
            [sys.executable, "-B", "-c", DRIVER_PY, action],
            cwd=self.root, env=environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=60, check=False,
        )

    def load_macs(self, csv_text):
        self.csv.write_bytes(csv_text.encode("utf-8"))
        result = self.run_driver("load_macs")
        self.assertEqual(result.returncode, 0, result)
        return self.inventory_macs.read_text(encoding="utf-8").splitlines()

    def write_hosts(self, rows):
        self.hosts.write_text("".join("\t".join(row) + "\n" for row in rows), encoding="utf-8")

    def prepare_one(self, entry, csv_mac, remote_hostname, remote_mac):
        name, ip = entry.split("|")[:2]
        self.csv.write_text(f"hostname,type,eth0_ip,eth0_mac\n{name},ib,{ip},{csv_mac}\n", encoding="utf-8")
        self.write_hosts([(ip, "ok", remote_hostname, remote_mac)])
        return self.run_driver("prepare_one", TEST_ENTRY=entry)

    def deploy(self, rows, label, sink):
        lines = ["hostname,type,eth0_ip,eth0_mac"]
        lines += [f"{name},ib,{entry.split('|')[1]},{csv_mac}" for name, entry, _m, _h, _r, csv_mac, _i in rows]
        self.csv.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.write_hosts([(entry.split("|")[1], mode, hostname, mac)
                          for _n, entry, mode, hostname, mac, _c, _i in rows])
        self.identities.write_text("".join(identity + "\n" for *_rest, identity in rows if identity),
                                   encoding="utf-8")
        hosts = self.root / "hosts"
        hosts.write_text("".join(entry + "\n" for _n, entry, *_rest in rows), encoding="utf-8")
        self.failures.write_text("", encoding="utf-8")
        return self.run_driver("deploy", TEST_HOSTS=str(hosts), TEST_LABEL=label, KEY_FAILURE_SINK=sink)

    def recorded_reasons(self):
        reasons = {}
        for line in self.failures.read_text(encoding="utf-8").splitlines():
            name, operation, reason = line.split("\t")
            self.assertEqual(operation, "ssh_prepare", line)
            reasons[name] = reason
        return reasons

    def test_load_inventory_macs_follows_the_shared_fixture(self):
        spellings = mac_spellings()
        rows = ["hostname,type,eth0_ip,eth0_mac"]
        rows += [f"dev{index:02d},ib,192.0.2.{index},{text}" for index, (text, _expected) in enumerate(spellings, 1)]
        expected = []
        for index, (_text, wanted) in enumerate(spellings, 1):
            if wanted == "MISSING":
                continue
            expected.append(f"dev{index:02d}|{'invalid' if wanted == 'INVALID' else wanted}")
        self.assertEqual(self.load_macs("\n".join(rows) + "\n"), expected)

    def test_crlf_and_missing_mac_column(self):
        crlf = ("hostname,type,eth0_ip,eth0_mac\r\n"
                "dev01,ib,192.0.2.1,02:00:00:00:00:01\r\n"
                "dev02,ib,192.0.2.2,02-AB-CD-EF-00-02\r\n"
                "dev03,ib,192.0.2.3,\r\n")
        self.assertEqual(self.load_macs(crlf), ["dev01|02:00:00:00:00:01", "dev02|02:ab:cd:ef:00:02"])
        without_column = ("hostname,type,eth0_ip\n"
                          "dev01,ib,192.0.2.1\n"
                          "dev02,ib,192.0.2.2\n")
        self.assertEqual(self.load_macs(without_column), [], "no eth0_mac column: every device has no MAC")

    def test_unrecognised_mac_rejects_before_any_ssh(self):
        result = self.prepare_one("sw-f|192.0.2.16", "02:00:00:00:16", "sw-f", "02:00:00:00:00:16")
        self.assertIn("__RC__=11", result.stdout, result)
        self.assertIn("[KEY][ETH0-MAC-INVALID] sw-f (192.0.2.16): eth0_mac not recognised", result.stderr)
        self.assertEqual(self.calls.read_text(encoding="utf-8"), "", "no ssh to a device whose MAC is unreadable")
        self.assertIn("__PREPARED__=\n", result.stdout)

    def test_missing_mac_still_checks_the_hostname(self):
        rejected = self.prepare_one("sw-d|192.0.2.14", "", "other-d", "02:00:00:00:00:14")
        self.assertIn("__RC__=11", rejected.stdout, rejected)
        self.assertIn("[KEY][HOSTNAME-MISMATCH][ERROR] 192.0.2.14: CSV=sw-d, switch=other-d", rejected.stdout)
        self.assertIn("hostname identity mismatch", rejected.stderr)
        self.assertEqual(self.calls.read_text(encoding="utf-8"), "192.0.2.14\n")
        self.calls.write_text("", encoding="utf-8")
        accepted = self.prepare_one("sw-d|192.0.2.14", "NA", "sw-d", "02:00:00:00:00:14")
        self.assertIn("__RC__=0", accepted.stdout, accepted)
        self.assertIn("__PREPARED__=sw-d|192.0.2.14", accepted.stdout)

    def test_identity_mismatch_is_not_tagged_unreachable(self):
        hostname = self.prepare_one("sw-d|192.0.2.14", "", "other-d", "02:00:00:00:00:14")
        mac = self.prepare_one("sw-e|192.0.2.15", "02:00:00:00:00:15", "sw-e", "02:00:00:00:00:99")
        for result, phrase in ((hostname, "hostname identity mismatch"),
                               (mac, "management MAC identity mismatch")):
            self.assertIn("__RC__=11", result.stdout, result)
            output = result.stdout + result.stderr
            self.assertNotIn("[KEY][UNREACHABLE]", output)
            self.assertIn("[KEY][IDENTITY-MISMATCH]", result.stderr)
            self.assertIn(phrase, result.stderr)

    def test_each_failure_keeps_its_own_reason(self):
        switches = self.deploy(OUTCOMES, "IB", "result")
        self.assertIn("__RC__=0", switches.stdout, switches)
        self.assertEqual(self.recorded_reasons(), EXPECTED_REASONS)
        ufm = self.deploy(OUTCOMES, "UFM", "log")
        self.assertIn("__RC__=0", ufm.stdout, ufm)
        self.assertEqual(self.failures.read_text(encoding="utf-8"), "", "a UFM never joins the switch result")
        logged = {}
        for line in ufm.stdout.splitlines():
            if line.startswith("[log] [KEY] ERROR: UFM "):
                rest = line[len("[log] [KEY] ERROR: UFM "):]
                dev, rsn = rest.split(": ", 1)
                logged[dev] = rsn
        self.assertEqual(logged, EXPECTED_REASONS)
        for result in (switches, ufm):
            self.assertNotIn("authentication or transport", result.stdout + result.stderr)

    def test_auth_failures_moved_without_a_terminal_say_authentication(self):
        refused = [row for row in OUTCOMES if row[0] == "sw-g"]
        result = self.deploy(refused, "IB", "result")
        self.assertIn("no interactive terminal for password authentication", result.stdout, result)
        self.assertNotIn("unexpected password prompt", result.stderr)
        self.assertEqual(self.recorded_reasons(), {"sw-g": "authentication rejected"})

    def test_missing_mac_compares_short_names_both_sides(self):
        combinations = (
            ("CSV full name, switch short name", "sw-k.site01.example.test", "sw-k"),
            ("CSV short name, switch short name", "sw-k", "sw-k"),
            ("case differs", "SW-K", "sw-k"),
            ("switch reports the full name, CSV short name", "sw-k", "sw-k.site01.example.test"),
        )
        for label, csv_name, switch_name in combinations:
            with self.subTest(label):
                self.calls.write_text("", encoding="utf-8")
                result = self.prepare_one(f"{csv_name}|192.0.2.20", "", switch_name, "02:00:00:00:00:20")
                self.assertIn("__RC__=0", result.stdout, result)
                self.assertIn(f"__PREPARED__={csv_name}|192.0.2.20\n", result.stdout)
                self.assertNotIn("HOSTNAME-MISMATCH", result.stdout + result.stderr)

    def test_missing_mac_different_short_names_still_rejected(self):
        for csv_name, switch_name in (("sw-k.site01.example.test", "sw-m"),
                                      ("sw-k", "sw-m.site01.example.test"),
                                      ("sw-k.site01.example.test", "sw-k1.site01.example.test")):
            with self.subTest(csv=csv_name, switch=switch_name):
                result = self.prepare_one(f"{csv_name}|192.0.2.21", "", switch_name, "02:00:00:00:00:21")
                self.assertIn("__RC__=11", result.stdout, result)
                self.assertIn(f"[KEY][HOSTNAME-MISMATCH][ERROR] 192.0.2.21: CSV={csv_name}, switch={switch_name}",
                              result.stdout)
                self.assertIn("hostname identity mismatch", result.stderr)
                self.assertFalse((self.root / "home/.ssh/authorized_keys").exists(),
                                 "the authorized_keys command never ran")
                self.assertIn("__PREPARED__=\n", result.stdout)


if __name__ == "__main__":
    unittest.main()
