#!/usr/bin/env python3
"""Workflow contract: DAY0 generation stops at a malformed P2P workbook."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


DIRECT = load_module(
    "xlsx_zero_row_direct_helpers",
    ROOT / "test_cases/test_xlsx_zero_row_fail_closed.py",
)
LOAD = load_module("xlsx_zero_row_day0_load", ROOT / "DAY0-Prepare/11-load.py")


class XlsxFailClosedWorkflowTests(unittest.TestCase):
    def _unknown_cli(self, *, explicit_no, duplicate):
        """D3: real main, real select/readline on a pipe or /dev/null, real isolated project."""
        from contextlib import redirect_stdout, redirect_stderr
        import finished_project_state
        import hashlib
        import io
        import os

        def workbook(path):
            book = DIRECT.openpyxl.Workbook()
            try:
                sheet = book.active
                sheet.title = "TAN-Links"
                DIRECT._detected_headers(sheet)
                row = ["leaf01", "swp1", "unlisted-node", "eth2"]
                sheet.append(row)
                if duplicate:
                    sheet.append(row)
                book.save(path)
            finally:
                book.close()

        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            paths = DIRECT.prepare_runtime(root, workbook)
            leaves = [paths["output"] / ("rack-links" + suffix) for suffix in
                      ("-lldpq.dot", "-description-intent.json", "-splitter-profiles.json")]
            for leaf in leaves:
                leaf.write_bytes(b"stale triplet\n")
            other = paths["output"] / "other-lldpq.dot"
            other.write_bytes(b"unrelated\n")
            if explicit_no:
                rd, wr = os.pipe()
                with os.fdopen(wr, "wb") as sender:
                    sender.write(b"n\n")
                stdin = os.fdopen(rd, encoding="ascii")
            else:
                stdin = open(os.devnull, encoding="ascii")
            out, err = io.StringIO(), io.StringIO()
            reads = []
            readline = stdin.readline

            def observe_read(*args, **kwargs):
                # Preserve the real fd, select and readline; sample both channels
                # at the read boundary instead of concatenating stdout and stderr.
                before = out.getvalue(), err.getvalue()
                answer = readline(*args, **kwargs)
                reads.append((*before, answer))
                return answer

            argv = [str(DIRECT.SCRIPT), "--project", str(paths["devices"].parent),
                    "--deployment-scope", "prod"]  # no -y
            cli = DIRECT.P2P
            with stdin, mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(stdin, "readline", observe_read), \
                    mock.patch.object(cli, "HTTP_ROOT", root), mock.patch.object(cli, "_AUTO_YES", False), \
                    mock.patch.object(finished_project_state, "FINISH_STATE_ROOT", root / "absent-finish"), \
                    mock.patch.object(cli, "stop_native_ztp_monitors"), \
                    redirect_stdout(out), redirect_stderr(err):
                try:
                    cli.main()
                except SystemExit as stop:
                    rc = stop.code
                else:
                    rc = 0
            stdout, stderr = out.getvalue(), err.getvalue()
            self.assertEqual(other.read_bytes(), b"unrelated\n")
            self.assertIn("WARNING:", stdout)
            self.assertIn("unlisted-node", stdout)
            cancel = "已中止。"
            reason = "[重复链路] leaf01:swp1 -- unlisted-node:eth2  (记录 #1 与 #2)"
            self.assertEqual(1, len(reads), (stdout, stderr))
            prior_out, prior_err, answer = reads[0]
            self.assertEqual("n\n" if explicit_no else "", answer)
            self.assertIn("是否继续生成？[y/N]", prior_out)
            self.assertNotIn(cancel, prior_out)
            self.assertNotIn("重复或端口冲突记录", prior_err)
            self.assertNotIn("Generated:", prior_out)
            if explicit_no or duplicate:
                self.assertEqual(rc, 1, (stdout, stderr))
                self.assertNotIn("Generated:", stdout)
                self.assertFalse(any(leaf.exists() for leaf in leaves))
                if explicit_no:
                    self.assertIn(cancel, stdout)
                    self.assertNotIn("重复或端口冲突记录", stderr)
                else:
                    self.assertNotIn(cancel, stdout)
                    self.assertIn("2 条自连接、重复或端口冲突记录", stderr)
                    self.assertIn(reason, stderr)
            else:
                self.assertEqual(rc, 0, (stdout, stderr))
                self.assertNotIn(cancel, stdout)
                self.assertIn("Generated:", stdout)
                dot = leaves[0].read_bytes()
                self.assertIn(b'"leaf01":"swp1" -- "unlisted-node":"eth2"', dot)
                for sidecar in leaves[1:]:
                    self.assertEqual(json.loads(sidecar.read_bytes())["lldpq_sha256"],
                                     hashlib.sha256(dot).hexdigest())

    def test_unknown_cli_explicit_n_aborts_before_duplicate_check(self):
        self._unknown_cli(explicit_no=True, duplicate=True)

    def test_unknown_cli_eof_reaches_duplicate_rejection(self):
        self._unknown_cli(explicit_no=False, duplicate=True)

    def test_unknown_cli_eof_without_duplicates_publishes_triplet(self):
        self._unknown_cli(explicit_no=False, duplicate=False)

    def test_explicit_load_legacy_flag_reaches_real_producer_once_for_mixed_workbook(self):
        import openpyxl

        def _make_workbook(*, include_unheadered_non_aux: bool):
            def writer(path):
                book = openpyxl.Workbook()
                book.active.title = "OOB Fabric"
                book.active.cell(2, 18)  # known auxiliary drawing sheet: skipped under .13 F01
                plan = book.create_sheet("OOB Plan")
                plan.cell(1, 2, "Core POD")
                plan.cell(2, 1, "sum")
                plan.cell(2, 4, "HPS(Weka BMC)")
                if include_unheadered_non_aux:
                    custom = book.create_sheet("OOB Custom Sheet")
                    custom.cell(2, 18)  # non-auxiliary unheadered sheet: requires --p2p-legacy-columns
                link = book.create_sheet("TAN OBJ-LF")
                link.cell(1, 5, "Source")
                link.cell(1, 11, "Dest")
                for col, label in ((7, "name"), (8, "HCA/port"), (13, "name"), (14, "port")):
                    link.cell(2, col, label)
                link.cell(2, 23)
                for col, value in zip((7, 8, 13, 14), ("leaf01", "swp1", "leaf02", "swp1")):
                    link.cell(3, col, value)
                book.save(path)
                book.close()
            return writer

        cases = (
            # .13 F01: known auxiliary tabs (OOB Fabric, OOB Plan) succeed WITHOUT --p2p-legacy-columns
            (False, [], True),
            # Non-auxiliary unheadered sheet still fails closed without --p2p-legacy-columns,
            # and forwards --legacy-columns exactly once when opted in.
            (True, [], False),
            (True, ["--p2p-legacy-columns"] * 2, True),
        )
        for include_non_aux, flags, succeeds in cases:
            with self.subTest(include_non_aux=include_non_aux, flags=flags), tempfile.TemporaryDirectory() as name:
                root = Path(name).resolve()
                paths = DIRECT.prepare_runtime(root, _make_workbook(include_unheadered_non_aux=include_non_aux))
                policy = root / "03-air-topology-policy.json"
                policy.write_text('{}\n')
                args = LOAD.parse_args(["example-project", *flags])
                commands = []

                def run_producer(command, *, cwd, **_kwargs):
                    commands.append(list(command))
                    if command[1] != "b-xlsx_to_dot.py":
                        self.assertEqual("c1-generate_dhcp.py", command[1])
                        raise DIRECT.LegacyReached("DHCP reached after real P2P")
                    self.assertEqual(paths["p2p_dir"], Path(cwd))
                    caught, stdout, stderr = DIRECT.invoke_main(paths, list(command[2:]))
                    if caught is not None:
                        if not succeeds:
                            self.assertIn("sheet OOB Custom Sheet: 表头自动检测失败", stderr)
                        raise caught

                with mock.patch.object(LOAD, "ZTP_DIR", root / "ztp"), mock.patch.object(
                    LOAD, "run", side_effect=run_producer,
                ), self.assertRaises(DIRECT.LegacyReached if succeeds else SystemExit) as result:
                    LOAD.generate_configs(
                        frozenset({"eth"}), install_dhcp=False, deployment_scope="prod",
                        p2p_legacy_columns=args.p2p_legacy_columns, air_topology_policy=policy,
                    )
                self.assertEqual(1 if flags else 0, commands[0].count("--legacy-columns"))
                self.assertEqual(2 if succeeds else 1, len(commands))
                if succeeds:
                    doc = json.loads((paths["output"] / "rack-links-splitter-profiles.json").read_text())
                    self.assertEqual([], doc["profiles"])
                    self.assertIn('"leaf01":"swp1" -- "leaf02":"swp1"',
                                  (paths["output"] / "rack-links-lldpq.dot").read_text())
                else:
                    self.assertEqual(1, result.exception.code)
                    self.assertFalse((paths["output"] / "rack-links-splitter-profiles.json").exists())

    def test_generate_configs_stops_before_dhcp_generator_and_publication(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            paths = DIRECT.prepare_runtime(root, DIRECT.make_legacy_column_workbook)
            exact_dot, exact_intent, unrelated = DIRECT.stale_artifacts(paths)
            commands: list[list[str]] = []
            resolver = mock.Mock(
                side_effect=DIRECT.LegacyReached("malformed workbook escaped"),
            )

            def run_real_p2p(command, *, cwd, **_kwargs):
                commands.append(list(command))
                self.assertEqual(paths["p2p_dir"], Path(cwd))
                caught, stdout, stderr = DIRECT.invoke_main(
                    paths, list(command[2:]), load_inventory=resolver,
                )
                if caught is not None:
                    raise caught
                self.fail("malformed workbook unexpectedly completed: " + stdout + stderr)

            with mock.patch.object(LOAD, "ZTP_DIR", root / "ztp"), \
                    mock.patch.object(LOAD, "run", side_effect=run_real_p2p):
                caught = None
                try:
                    LOAD.generate_configs(
                        frozenset({"eth"}), install_dhcp=False,
                        eth_version="5.16.4",
                    )
                except BaseException as exc:
                    caught = exc

            self.assertIsInstance(caught, SystemExit)
            self.assertEqual(1, caught.code)
            self.assertEqual(1, len(commands), commands)
            self.assertEqual("b-xlsx_to_dot.py", commands[0][1])
            self.assertFalse(any("c1-generate_dhcp.py" in command for command in commands))
            self.assertFalse(any("90-c2-generate_configs.py" in command for command in commands))
            self.assertFalse(any("d-hostname2mac.py" in command for command in commands))
            resolver.assert_not_called()
            self.assertFalse(exact_dot.exists())
            self.assertFalse(exact_intent.exists())
            self.assertTrue(all(path.is_file() for path in unrelated), unrelated)


if __name__ == "__main__":
    unittest.main()
