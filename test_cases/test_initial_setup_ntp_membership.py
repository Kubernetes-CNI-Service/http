"""Independent original NTP membership literals; no transport or device calls."""
import unittest
from pathlib import Path
from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
app = load_script("initial_ntp_membership_literals", ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py")


class NtpIdempotenceTests(unittest.TestCase):
    services = {"dns": ["192.0.2.53"], "ntp": ["192.0.2.123", "ntp.example.com"],
                "timezone": "Etc/UTC"}
    common = ("nv set system dns server 192.0.2.53\n"
              "nv set system date-time timezone Etc/UTC\n")
    complete = [
        ["nv", "set", "system", "ntp", "server", "192.0.2.123", "iburst", "enabled"],
        ["nv", "set", "system", "ntp", "server", "192.0.2.123", "state", "enabled"],
        ["nv", "set", "system", "ntp", "server", "ntp.example.com", "iburst", "enabled"],
        ["nv", "set", "system", "ntp", "server", "ntp.example.com", "state", "enabled"],
    ]

    def assert_only_missing(self, current, expected):
        self.assertEqual(app.desired_service_commands(self.services, current), expected)
        completed = current + "".join(" ".join(row) + "\n" for row in expected)
        self.assertEqual(app.desired_service_commands(self.services, completed), [])

    def test_enabled_servers_do_not_repeat(self):
        current = self.common + ("nv set system ntp server 192.0.2.123 state enabled\n"
                                 "nv set system ntp server ntp.example.com state enabled\n")
        self.assert_only_missing(current, [self.complete[0], self.complete[2]])

    def test_extra_server_properties_are_not_reset(self):
        current = self.common + ("nv set system ntp server 192.0.2.123 iburst enabled\n"
                                 "nv set system ntp server 192.0.2.123 state enabled\n"
                                 "nv set system ntp server ntp.example.com association-type pool\n")
        self.assert_only_missing(current, self.complete[2:])

    def test_server_identifier_is_not_a_substring(self):
        current = self.common + ("nv set system ntp server 192.0.2.12 state enabled\n"
                                 "nv set system ntp server ntp.example.com.evil state enabled\n")
        self.assert_only_missing(current, self.complete)

    def test_bare_server_lines_remain_idempotent(self):
        current = self.common + ("nv set system ntp server 192.0.2.123\n"
                                 "nv set system ntp server ntp.example.com\n")
        self.assert_only_missing(current, self.complete)

    def test_whitespace_quoting_and_dns_case(self):
        current = self.common + (" nv  set system ntp server '192.0.2.123' state enabled\n"
                                 "nv set system ntp server NTP.EXAMPLE.COM. state enabled\n")
        self.assert_only_missing(current, [self.complete[0], self.complete[2]])

    def test_malformed_ntp_readback_blocks_verification(self):
        current = self.common + "nv set system ntp server '192.0.2.123 state enabled\n"
        with self.assertRaises(app.SetupError):
            app.desired_service_commands(self.services, current)


if __name__ == "__main__":
    unittest.main()
