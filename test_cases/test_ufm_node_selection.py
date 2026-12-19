"""ufm-setup-upgrade --node takes a name list of tools/hostname_ranges.py (v3.1.7 H10 WP-9, R-003).

Expected values come from 需求文档 R-003 (:119-132, the three forms and the list), P3b :107-124 (an item without
"." is a short name; the items matching nothing are listed together), R-012 设计 :230 (bringup calls
config-upgrade --apply --yes --node <list>), H10b-O2 (a) / H10b-O8 (a) and the v3.1.6 guide (B0 :1183, :1186,
:1196; B6 :1915).  main() runs up to the Session, as CommandLineTest.run_main of test_ufm_setup_upgrade does:
the Session is a recorder, nothing logs in.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_cases.test_ufm_setup_upgrade as tufm

ufm = tufm.ufm
U1, U2 = "ufm01.site01.example.test", "ufm02.site01.example.test"
UFM01_NO_GW = tufm.UFM01.replace("198.51.101.254", "")   # B0-O7 (a): ufm01's own input is incomplete


class Terminal:
    @staticmethod
    def isatty():
        return True


class UfmNodeSelectionTests(unittest.TestCase):
    def run_main(self, argv, rows=None):
        """(exit code, prompts, what the Session received, printed lines, result.json nodes or None)."""
        prompts, captured, printed = [], {}, []

        class RecordingSession:
            def __init__(self, plan, creds, *args, **kwargs):
                captured.update(plan=plan, direct_access=kwargs["direct_access"],
                                refresh_host_key=kwargs["refresh_host_key"])

            def visit(self, nodes, status):
                captured["visited"] = [node.hostname for node in nodes]
                return [ufm.NodeResult(node.hostname, "primary", status=status) for node in nodes]

            def check(self, nodes):
                # Model a completed key-only check; no node requests the password fallback.
                return self.visit(nodes, "COMPLIANT")

            def config_upgrade_all(self, nodes):
                return self.visit(nodes, "UPGRADED")

            def ha_setup(self, nodes):
                return self.visit(nodes, "HA_CONFIGURED")

            def ha_post_config_command(self, nodes):
                return self.visit(nodes, "HA_POST_UP_TO_DATE")

        with tempfile.TemporaryDirectory() as tmp:
            inputs = tufm.make_inputs(Path(tmp), csv_rows=rows)
            with mock.patch.object(ufm, "read_secret", side_effect=lambda text: prompts.append(text) or "New-Pw-2026!"), \
                    mock.patch.object(ufm, "Session", RecordingSession), mock.patch.object(sys, "stdin", Terminal()), \
                    mock.patch("builtins.print", side_effect=lambda *a, **k: printed.append(" ".join(map(str, a)))):
                code = ufm.main(["--input-dir", str(inputs)] + argv)
            results = sorted((inputs / ufm.LOGS_NAME).glob("*/result.json"))
            nodes = ({item["hostname"]: item for item in json.loads(results[-1].read_text())["nodes"]}
                     if results else None)
        return code, prompts, captured, printed, nodes

    def test_node_accepts_a_list_ranges_and_short_names(self):
        # 需求文档 :119-123「模式由三种成分自由组合」; REQ23 (--devices <EXPR>); P3b :120 (short names)
        cases = {"ufm01,ufm02": [U1, U2], "ufm02, ufm01": [U1, U2], "*": [U1, U2], "ufm0[1-2]": [U1, U2],
                 "ufm*2": [U2], "ufm[01-01]": [U1], f"{U2}": [U2], "UFM01": [U1], "ufm01.site01.example.*": [U1]}
        for value, expected in cases.items():
            with self.subTest(node=value):
                code, prompts, captured, printed, _nodes = self.run_main(["check", "--devices", value])
                self.assertEqual(code, 0, printed)
                self.assertEqual(captured["visited"], expected)
                self.assertEqual(len(prompts), 0, "a key-only check must not prompt")

    def test_bad_or_unmatched_node_exits_2_before_login(self):
        # P3b :112, :123; tools/hostname_ranges.py :29 (a caller turns SelectorError into exit 2); H10b-O2 (a)
        cases = {"ufm0?": "ufm0?", "ufm0[12]": "[12]", "ufm[1-12]": "[1-12]", "ufm0[a-D]": "[a-D]", "ufm01,": "empty",
                 "ufm09": "ufm09", "ufm01,ufm09,oob-leaf117": "ufm09, oob-leaf117"}
        for command in (["check"], ["config-upgrade", "--apply", "--yes"]):
            for value, named in cases.items():
                with self.subTest(command=command[0], node=value):
                    code, prompts, captured, printed, nodes = self.run_main(command + ["--devices", value])
                    self.assertEqual(code, 2, printed)
                    errors = [line for line in printed if line.startswith("ERROR: ")]
                    self.assertEqual(len(errors), 1, printed)
                    self.assertIn("--devices", errors[0])
                    self.assertIn(named, errors[0])
                    self.assertEqual((prompts, captured, nodes), ([], {}, None), "no password, no session, no run")

    def test_pair_commands_run_when_both_are_listed(self):
        # CommandLineTest.test_new_password_is_asked_first_and_reused_for_the_ipmi_user :3581-3586@ab54e0c: the pair
        # commands always take both UFMs; a list of both runs them, one UFM alone is still refused with 1
        for command in (["ha-setup", "--apply", "--yes"], ["ha-post-config", "--apply", "--yes"]):
            for value in ("ufm01,ufm02", "ufm0[1-2]"):
                with self.subTest(command=command[0], node=value):
                    code, _prompts, captured, printed, _nodes = self.run_main(command + ["--devices", value])
                    self.assertEqual(code, 0, printed)
                    self.assertEqual(captured["visited"], [U1, U2])
            with self.subTest(command=command[0], node="ufm01"):
                code, _prompts, captured, _printed, _nodes = self.run_main(command + ["--devices", "ufm01"])
                self.assertEqual((code, captured), (1, {}))

    def test_direct_access_and_refresh_host_key_ignore_node(self):
        # v3.1.6 guide :1183, :1186, :1915 (D1b-O17 (a)): both are matched against every server_ufm, --devices or not
        for value in ("ufm01", "ufm0[1-1]"):
            with self.subTest(node=value):
                code, _prompts, captured, printed, _nodes = self.run_main(
                    ["check", "--devices", value, "--direct-access", "ufm02", "--refresh-host-key", "ufm02"])
                self.assertEqual(code, 0, printed)
                self.assertEqual(captured["visited"], [U1])
                self.assertEqual((captured["direct_access"], captured["refresh_host_key"]), ({U2}, {U2}))

    def test_node_on_an_incomplete_ufm_reports_input_incomplete(self):
        # H10b-O8 (a); v3.1.6 guide :1196 (B0-O7 (a)): --devices <the incomplete UFM> gives B0's INPUT_INCOMPLETE without
        # a password or a session, never "matches nothing"; a list with the complete UFM checks that one as usual
        rows = tufm.OTHER_ROWS + [UFM01_NO_GW, tufm.UFM02]
        for value in ("ufm01", "ufm*1", "ufm0[1-1]"):
            with self.subTest(node=value):
                code, prompts, captured, printed, nodes = self.run_main(["check", "--devices", value], rows)
                self.assertEqual(code, 1, printed)
                self.assertEqual((prompts, captured), ([], {}))
                self.assertIsNotNone(nodes, printed)
                self.assertEqual(sorted(nodes), [U1])
                self.assertEqual(nodes[U1]["status"], "INPUT_INCOMPLETE")
                self.assertFalse([line for line in printed if "--devices" in line], printed)
        code, prompts, captured, printed, nodes = self.run_main(["check", "--devices", "ufm01,ufm02"], rows)
        self.assertEqual(code, 1, printed)
        self.assertIn("visited", captured, printed)
        self.assertEqual(captured["visited"], [U2])
        self.assertEqual({name: item["status"] for name, item in nodes.items()},
                         {U1: "INPUT_INCOMPLETE", U2: "COMPLIANT"})
        # guide WP-9 step 3 (:1483) "本地 nodes 与 skipped 都按它过滤" (independent review M2): the incomplete UFM that is not
        # listed is neither recorded nor counted, so a pair command on the other one alone is still refused with 1
        code, prompts, captured, printed, nodes = self.run_main(["check", "--devices", "ufm02"], rows)
        self.assertEqual(code, 0, printed)
        self.assertEqual(captured["visited"], [U2])
        self.assertEqual(sorted(nodes), [U2])
        code, _prompts, captured, _printed, _nodes = self.run_main(["ha-setup", "--apply", "--yes", "--devices", "ufm02"], rows)
        self.assertEqual((code, captured), (1, {}))

    def test_single_node_keeps_the_netplan_expectation(self):
        # v3.1.6 guide :1915 (B6): the pair facts and plan.nodes are not narrowed by --devices; only the local list is
        for value in ("ufm01", "ufm0[1-1]"):
            with self.subTest(node=value):
                code, _prompts, captured, printed, _nodes = self.run_main(
                    ["config-upgrade", "--apply", "--yes", "--devices", value])
                self.assertEqual(code, 0, printed)
                self.assertEqual(captured["visited"], [U1])
                plan = captured["plan"]
                self.assertEqual([node.hostname for node in plan.nodes], [U1, U2])
                self.assertEqual(plan.source_ufm_count, 2)
                self.assertEqual(ufm.node_netplan(plan, plan.nodes[0]), tufm.UFM01_NETPLAN)

    def test_inputs_only_checks_the_node_list_too(self):
        # guide WP-9 step 4 (编码准则② 入口校验): check --inputs-only checks the written form and the match of --devices as
        # well; it still narrows nothing (B0: test_direct_access_selector expects 0 with --devices ufm01)
        for value, expected in (("ufm09", 2), ("ufm0?", 2), ("ufm01", 0), ("ufm0[1-2]", 0)):
            with self.subTest(node=value):
                code, prompts, captured, printed, nodes = self.run_main(["check", "--inputs-only", "--devices", value])
                self.assertEqual(code, expected, printed)
                self.assertEqual(len([line for line in printed if line.startswith("ERROR: --devices")]), expected // 2)
                self.assertEqual((prompts, captured, nodes), ([], {}, None))

    def test_empty_node_keeps_meaning_every_ufm(self):
        # REQ23 (v3.1.22): omitting --devices visits every UFM, whereas an explicit empty selector string
        # (--devices "" or legacy --node "") is rejected by argparse with exit 2.
        code, _prompts, captured, printed, _nodes = self.run_main(["check"])
        self.assertEqual(code, 0, printed)
        self.assertEqual(captured["visited"], [U1, U2])
        for flag in ("--devices", "--node"):
            with self.subTest(flag=flag), mock.patch("sys.stderr"), self.assertRaises(SystemExit) as raised:
                self.run_main(["check", flag, ""])
            self.assertEqual(2, raised.exception.code)

    def test_help_names_the_list(self):
        # REQ23 (v3.1.22): --help documents canonical --devices EXPR with 4-element contract; legacy --node is suppressed.
        with mock.patch("builtins.print"), mock.patch.object(sys, "stdout") as out, self.assertRaises(SystemExit):
            ufm.parse_args(["check", "--help"])
        text = "".join("".join(call.args[0] for call in out.write.call_args_list).split())   # help wraps lines
        self.assertNotIn("--node", text)
        for literal in ("--devicesEXPR", "tools/hostname_ranges.py", "[01-04]", "非空主机名范围表达式", "server_ufm", "HA双机子命令"):
            self.assertIn(literal, text)


if __name__ == "__main__":
    unittest.main()
