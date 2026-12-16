"""Q-143/Q-144: global NTP server forms, identity and switch projections."""
import ast
from pathlib import Path
import unittest
import warnings


class NtpServerContractTests(unittest.TestCase):
    def setUp(self):
        # Import inside the case so a missing implementation is a named RED.
        from tools import ntp_servers
        self.ntp = ntp_servers

    def test_switch_defaults_and_explicit_overrides_are_shared_by_all_projections(self):
        raw = ["192.0.2.123", {"time.example.test": {"state": "disabled"}},
               {"clock.example.test": {"iburst": "disabled"}}, {"other.example.test": None},
               {"empty.example.test": {}}]
        rows = self.ntp.parse_ntp_servers(raw)
        expected_hosts = ("192.0.2.123", "time.example.test", "clock.example.test",
                          "other.example.test", "empty.example.test")
        self.assertEqual(self.ntp.server_hosts(rows), list(expected_hosts))
        expected = [{"iburst": "enabled", "state": "enabled"},
                    {"iburst": "enabled", "state": "disabled"},
                    {"iburst": "disabled", "state": "enabled"}]
        self.assertEqual([self.ntp.switch_options(row) for row in rows], expected + [expected[0]]*2)
        self.assertEqual(self.ntp.nvue_server_mapping(rows), dict(zip(expected_hosts, expected+[expected[0]]*2)))
        self.assertEqual(self.ntp.nvos_server_commands(rows),
                         [["nv","set","system","ntp","server",host,k,v]
                          for host,options in zip(expected_hosts, expected+[expected[0]]*2) for k,v in options.items()])

    def test_hostname_and_ipv6_aliases_preserve_first_spelling_and_report_both_positions(self):
        for first,second in ((" TIME.Example.test. ","time.example.test"),
                             ("2001:0db8::01","2001:db8::1"),
                             ("::1","0:0:0:0:0:0:0:1")):
            with self.subTest(first=first), warnings.catch_warnings(record=True) as notes:
                warnings.simplefilter("always")
                parsed=self.ntp.parse_ntp_servers([first,{second:{}}])
                self.assertEqual(self.ntp.server_hosts(parsed),[first.strip()])
                self.assertEqual(len(notes),1)
                self.assertIn("server[0]",str(notes[0].message));self.assertIn("server[1]",str(notes[0].message))
                with self.assertRaises(ValueError) as refused:
                    self.ntp.parse_ntp_servers([first,{second:{"iburst":"disabled"}}])
                self.assertIn("server[0]",str(refused.exception));self.assertIn("server[1]",str(refused.exception))

    def test_rejects_unknown_option_bad_token_wrong_shape_and_yaml_booleans(self):
        for bad in ({}, {"one": None,"two": None},{True: None},{"": {}},{" one two ": {}},
                    "x;id",":not-an-ip",4,{"one":True},{"one":{"burst":"enabled"}},{"one":{"state":True}},
                    {"one":{"iburst":"on"}},{"one":{"state":"Enabled"}}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,r"server\[1\]"):
                self.ntp.parse_ntp_servers(["ok.example.test",bad])
        for bad in (None,"clock.example.test",{"one":{}}):
            with self.subTest(top=bad), self.assertRaises(ValueError):
                self.ntp.parse_ntp_servers(bad)

    def test_empty_input_and_module_uses_only_standard_library(self):
        p = self.ntp.parse_ntp_servers([])
        self.assertEqual(self.ntp.server_hosts(p),[])
        self.assertEqual(self.ntp.nvue_server_mapping(p),{})
        self.assertEqual(self.ntp.nvos_server_commands(p),[])
        source=ast.parse(Path(self.ntp.__file__).read_text(encoding="utf-8"))
        allowed={"collections","dataclasses","ipaddress","re","warnings","types","typing","__future__"}
        for node in ast.walk(source):
            if isinstance(node,ast.Import):self.assertTrue(all(s.name.split(".")[0] in allowed for s in node.names))
            if isinstance(node,ast.ImportFrom):self.assertIn(node.module.split(".")[0],allowed)
