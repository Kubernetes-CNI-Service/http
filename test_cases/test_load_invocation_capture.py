"""WP-14 S9/S10/N2/N3 — the caller's invocation, not a replay command."""
import ast
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lr_capture", ROOT / "tools" / "load_invocation.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)


class NativeInvocationTests(unittest.TestCase):
    def test_real_workstation_cli_captures_caller_before_load_rejects_invalid_import_scope(self):
        # main rejects import+AIR before project selection, locks, or host work.
        # Launch the unmodified checkout entrypoint with its real argv[0], not runpy.
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp).resolve() / "public-\x1b[31mcase"
            cwd.mkdir()
            entry = os.path.relpath(ROOT / "DAY0-Prepare/11-load.py", cwd)
            args = ["public-demo", "--host-role", "workstation", "--dry-run", "--air", "--import-configs"]
            done = subprocess.run([sys.executable, "-B", entry, *args], cwd=cwd,
                                  env=dict(os.environ, PWD="/public-wrong-pwd"),
                                  text=True, capture_output=True, timeout=120)
            self.assertNotEqual(0, done.returncode)
            self.assertIn("--import-configs 首批仅支持", done.stderr + done.stdout)
            lines = [x for x in done.stdout.splitlines() if x.startswith("[RECEIPT] 本次调用（仅显示）：")]
            self.assertEqual(1, len(lines))
            self.assertNotIn("\x1b", lines[0])
            observed = json.loads(lines[0].split("：", 1)[1])
            self.assertEqual(sys.executable, observed["executable"])
            self.assertEqual((str(cwd), entry, args, "air", "eth"),
                             tuple(observed[k] for k in ("cwd", "argv0", "argv", "deployment_scope", "switch_scope")))
            self.assertEqual([], list(cwd.iterdir()))

    def test_caller_identity_and_start_time_are_not_reconstructed_from_the_environment(self):
        started = datetime(2026, 4, 15, 1, 2, 3, tzinfo=timezone(timedelta(hours=8)))
        with patch.dict("os.environ", {"PWD": "/wrong", "SUDO_USER": "not-an-identity"}), \
             patch("os.getcwd", return_value="/project/actual"), patch("os.getuid", return_value=501), \
             patch("sys.argv", ["../11-load.py", "demo"]), patch("sys.executable", "/python"):
            facts = capture.capture(started)
        self.assertEqual("/project/actual", facts["cwd"])
        self.assertEqual("../11-load.py", facts["argv0"])
        self.assertEqual("/python", facts["executable"])
        self.assertEqual(501, facts["uid"])
        self.assertEqual("2026-04-14T17:02:03+00:00", facts["started_at_utc"])
        self.assertTrue(facts["display_tz"])
        self.assertNotIn("not-an-identity", str(facts))

    def test_unavailable_cwd_records_reason_not_an_untrusted_path(self):
        with patch("os.getcwd", side_effect=FileNotFoundError(2, "removed")):
            facts = capture.capture(datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertIsNone(facts["cwd"])
        self.assertEqual("FileNotFoundError", facts["cwd_error"])

    def test_accepted_tokens_retain_order_spelling_and_relative_paths(self):
        raw = ["demo", "--ssh-dir", "../keys", "--p2p-file=Selected.xlsx", "--type", "air", "--update-passwords"]
        self.assertEqual(raw, capture.accepted_argv(raw))
        self.assertEqual(["--", "-demo"], capture.accepted_argv(["--", "-demo"]))

    def test_unreviewed_option_does_not_disclose_its_value(self):
        for raw in (["demo", "--token", "not-a-real-secret"], ["--new-option=not-a-real-secret", "demo"]):
            self.assertIsNone(capture.accepted_argv(raw))

    def test_parser_never_adds_unreviewed_password_token_or_key_input(self):
        source = ast.parse((ROOT / "DAY0-Prepare/11-load.py").read_bytes())
        parser = next(n for n in source.body if isinstance(n, ast.FunctionDef) and n.name == "_build_parser")
        fields = {}
        for n in ast.walk(parser):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add_argument":
                for name in n.args:
                    if isinstance(name, ast.Constant) and isinstance(name.value, str) and name.value.startswith("--"):
                        fields[name.value] = n
        sensitive = {k for k in fields if any(word in k for word in ("password", "token", "key", "secret"))}
        self.assertEqual({"--update-passwords"}, sensitive)
        self.assertTrue(any(x.arg == "action" and isinstance(x.value, ast.Constant) and x.value.value == "store_true"
                            for x in fields["--update-passwords"].keywords))
