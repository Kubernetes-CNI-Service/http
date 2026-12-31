"""Independent password-DOM contracts and worker->CGI->generated-page workflow (`v3.1.25` `R25-21/23`).

Canonical tests use Python only. Browser/event-loop evidence is separately
recorded in REAL_ENVIRONMENT; source assertions do not claim browser execution.

Migrated in `WT-25-1E` (`03` §4.3) with zero security weakening:
1. Preserves top-level `<dialog>` `cancel` & `close` (`!dialog.open`) listeners for BOTH
   `#yaml-backup-dialog` (manual `Backup Config`) and `#auto-schedule-dialog` (`Auto -> Config`),
   ensuring reopen clears before `showModal()` and late `close` events never wipe fresh input.
2. Enforces `maxlength="256"` (`MAX_PASSWORD_UTF8_BYTES = 256`) across all manual and `Auto -> Config`
   password `<input type="password">` controls (`#yaml-backup-password`, `#yaml-backup-pw-eth`,
   `#yaml-backup-pw-ib`, `#yaml-backup-pw-nvl`, `#auto-pw-eth`, `#auto-pw-ib`, `#auto-pw-nvl`).
3. Preserves synchronous capture-then-clear-before-`await fetch`, `Cancel` zero-request,
   `credentials: 'same-origin'`, `'X-Requested-With': 'SwitchCollectionControl'`, `cache: 'no-store'`,
   and no-leakage (never written to console, URL, storage, or `document.title`) contracts, while
   allowing manual `Backup Config` when `Auto` is in `Paused` or `Scheduled` state (`R25-21`).
"""
from __future__ import annotations

import importlib.util
from importlib.machinery import SourceFileLoader
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "monitor/generate-monitor-html.py"
# The JS variable `password`, not the quoted form field name nor the element id.
PASSWORD_VARIABLE = r"(?<![-\w'])password(?![-\w'])"

MANUAL_PW_IDS = (
    "yaml-backup-password",
    "yaml-backup-pw-eth",
    "yaml-backup-pw-spx",
    "yaml-backup-pw-ib",
    "yaml-backup-pw-nvl",
)
AUTO_PW_IDS = (
    "auto-pw-eth",
    "auto-pw-spx",
    "auto-pw-ib",
    "auto-pw-nvl",
)


def load_script(name, path):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    try:
        loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def generated_page():
    html = load_script("backup_dialog_html", SOURCE)
    stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
    return html.build_html(
        {}, "", 0, "", "", 0, {}, "",
        "", "", stats, None, 0, "", "", stats, None, 0,
        "", "", 0, "", "", "", stats, None, 0,
        {}, {}, {}, {},
        {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
    )


def function_body(page, name):
    # Complete generated JS function at column zero, not a Python f-string.
    pattern = r"(?:async )?function " + re.escape(name) + r"\([^\n]*\) \{\n(.*?)\n\}"
    match = re.search(pattern, page, re.S)
    if match is None:
        raise AssertionError("missing generated function " + name)
    return match.group(1)


class BackupDialogDirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = generated_page()

    def test_clear_helpers_only_clear_password_dom_for_manual_and_auto_dialogs(self):
        manual_body = function_body(self.page, "clearYamlBackupPassword")
        self.assertEqual(
            manual_body.strip(),
            "const input = document.getElementById('yaml-backup-password');\n  if (input) input.value = '';",
        )
        auto_body = function_body(self.page, "clearAutoSchedulePasswordInputs")
        self.assertIn("AUTO_SCHEDULE_PW_SLOTS.forEach", auto_body)
        slots = self.page.split("const AUTO_SCHEDULE_PW_SLOTS = [", 1)[1].split("];", 1)[0]
        for pw_id in AUTO_PW_IDS:
            self.assertIn(pw_id, slots)
        self.assertNotIn("fetch(", auto_body)
        self.assertIn(".value = '';", auto_body)

    def test_cancel_and_closed_event_clear_without_cancelling_default_or_reopen(self):
        self.assertIn("yamlBackupDialog?.addEventListener('cancel', clearYamlBackupPassword);", self.page)
        self.assertIn(
            "yamlBackupDialog?.addEventListener('close', () => {\n  if (!yamlBackupDialog.open) clearYamlBackupPassword();\n});",
            self.page,
        )
        registration = self.page.split("const yamlBackupDialog =", 1)[1].split("async function submitYamlBackupDialog", 1)[0]
        for forbidden in ("preventDefault", "requestYamlBackup", "requestContinuousBackupStart", "yamlBackupDialogMode =", ".close("):
            self.assertNotIn(forbidden, registration)

        self.assertIn("autoScheduleDialog?.addEventListener('cancel', clearAutoSchedulePasswordInputs);", self.page)
        self.assertIn(
            "autoScheduleDialog?.addEventListener('close', () => {\n  if (!autoScheduleDialog.open) clearAutoSchedulePasswordInputs();\n});",
            self.page,
        )
        auto_reg = self.page.split("const autoScheduleDialog =", 1)[1].split("async function submitAutoScheduleDialog", 1)[0]
        for forbidden in ("preventDefault", "postAutoScheduleAction", "fetch(", ".close("):
            self.assertNotIn(forbidden, auto_reg)

    def test_submit_capture_clear_close_request_order_and_256_maxlength_contract(self):
        body = function_body(self.page, "submitYamlBackupDialog")
        markers = [
            "event.preventDefault();",
            "const password = input?.value || '';",
            "if (input) input.value = '';",
            "if (dialog?.open) dialog.close();",
            "if (yamlBackupDialogMode === 'continuous') await requestContinuousBackupStart(password);",
            "else await requestYamlBackup(password);",
        ]
        self.assertEqual(sorted(body.index(value) for value in markers), [body.index(value) for value in markers])
        self.assertEqual(body.count("requestContinuousBackupStart(password)"), 1)
        self.assertEqual(body.count("requestYamlBackup(password)"), 1)

        opened = function_body(self.page, "openYamlBackupDialog")
        # v3.1.25 R25-21: Scheduled auto mode permits manual Backup Config (only active busy/cooling blocks).
        self.assertNotIn("if (continuousBackupEnabled && mode === 'manual') return;", opened)
        self.assertIn("if (!dialog || !input) return;", opened)
        self.assertLess(opened.index("input.value = '';"), opened.index("dialog.showModal();"))
        self.assertIn("input.focus();", opened)
        self.assertIn('onclick="closeYamlBackupDialog()">Cancel</button>', self.page)

        # Auto -> Config submit MUST read & clear all 3 password inputs synchronously BEFORE await fetch!
        auto_submit = function_body(self.page, "submitAutoScheduleDialog")
        self.assertIn("event.preventDefault();", auto_submit)
        consume_pos = auto_submit.index("consumeAutoSchedulePasswordInputs()")
        await_pos = auto_submit.index("await postAutoScheduleAction(")
        self.assertLess(consume_pos, await_pos)
        consume_body = function_body(self.page, "consumeAutoSchedulePasswordInputs")
        self.assertIn("el.value = '';", consume_body)
        self.assertNotIn("await ", consume_body)
        self.assertNotIn("fetch(", consume_body)

        auto_cancel = function_body(self.page, "closeAutoScheduleDialog")
        self.assertIn("clearAutoSchedulePasswordInputs();", auto_cancel)
        self.assertNotIn("fetch(", auto_cancel)
        self.assertIn('onclick="closeAutoScheduleDialog()">Cancel</button>', self.page)

        # Every password input across BOTH dialogs MUST enforce maxlength="256" (zero maxlength="1024"):
        pw_inputs = re.findall(r'<input\b[^>]*type="password"[^>]*>', self.page)
        self.assertEqual(len(MANUAL_PW_IDS) + len(AUTO_PW_IDS), len(pw_inputs), pw_inputs)
        for tag in pw_inputs:
            self.assertIn('maxlength="256"', tag)
            self.assertNotIn('maxlength="1024"', tag)
        for pw_id in (*MANUAL_PW_IDS, *AUTO_PW_IDS):
            self.assertRegex(self.page, rf'<input\b[^>]*id="{re.escape(pw_id)}"[^>]*type="password"[^>]*maxlength="256"')

    def test_manual_and_auto_actions_keep_control_auth_headers_and_no_replay(self):
        for name, action in (
            ("requestYamlBackup", "yaml_backup"),
            ("requestContinuousBackupStart", "continuous_backup_start"),
        ):
            with self.subTest(name=name):
                body = function_body(self.page, name)
                self.assertIn("action: '" + action + "'", body)
                self.assertIn("body.set('password', password);", body)
                self.assertIn("credentials: 'same-origin'", body)
                self.assertIn("'X-Requested-With': 'SwitchCollectionControl'", body)
                self.assertIn("cache: 'no-store'", body)
                self.assertEqual(body.count("await fetch("), 1)

        auto_post = function_body(self.page, "postAutoScheduleAction")
        self.assertIn("credentials: 'same-origin'", auto_post)
        self.assertIn("'X-Requested-With': 'SwitchCollectionControl'", auto_post)
        self.assertIn("cache: 'no-store'", auto_post)
        self.assertEqual(auto_post.count("await fetch("), 1)
        for ctx_key in (
            "expected_project",
            "expected_scope",
            "expected_activation_epoch",
            "expected_schedule_version",
            "request_id",
        ):
            self.assertIn(ctx_key, auto_post)


class BackupDialogGuideTests(unittest.TestCase):
    """指导 :181、:185 与 R25-23 的行为，逐条写死在生成页源码上（不执行 JS）。"""

    @classmethod
    def setUpClass(cls):
        cls.page = generated_page()

    def test_listeners_are_registered_once_at_top_level_after_both_dialog_elements(self):
        lines = self.page.splitlines()
        for var_name, dialog_id, clear_fn in (
            ("yamlBackupDialog", "yaml-backup-dialog", "clearYamlBackupPassword"),
            ("autoScheduleDialog", "auto-schedule-dialog", "clearAutoSchedulePasswordInputs"),
        ):
            with self.subTest(dialog=dialog_id):
                declarations = [
                    index for index, line in enumerate(lines)
                    if re.search(rf"\b(?:const|let|var|function)\s+{re.escape(var_name)}\b", line)
                ]
                self.assertEqual(1, len(declarations), f"exactly one top-level {var_name} binding")
                declaration = lines[declarations[0]]
                self.assertEqual(f"const {var_name} = document.getElementById('{dialog_id}');", declaration)
                element = self.page.index(f'<dialog id="{dialog_id}"')
                script = self.page.rindex("<script>", 0, self.page.index(declaration))
                self.assertLess(element, script, "the dialog element must exist before the registering script runs")
                self.assertNotIn("</script>", self.page[script:self.page.index(declaration)])
                for event in ("cancel", "close"):
                    registrations = [
                        line for line in lines
                        if "addEventListener('" + event + "'" in line and var_name in line
                    ]
                    self.assertEqual(1, len(registrations))
                    self.assertTrue(registrations[0].startswith(f"{var_name}?.addEventListener("), registrations[0])
                handler = self.page.split(f"{var_name}?.addEventListener('close', () => {{\n", 1)[1].split("\n});", 1)[0]
                self.assertEqual(f"  if (!{var_name}.open) {clear_fn}();", handler)

    def test_reopen_clears_before_show_and_late_close_checks_the_live_open_flag(self):
        opened = function_body(self.page, "openYamlBackupDialog")
        shown = opened.index("dialog.showModal();")
        self.assertEqual(1, opened.count("input.value = '';"))
        self.assertLess(opened.index("input.value = '';"), shown)
        self.assertNotIn(".value", opened[shown:])
        self.assertNotIn("clearYamlBackupPassword", opened)

        auto_opened = function_body(self.page, "openAutoScheduleDialog")
        auto_shown = auto_opened.index("dialog.showModal();")
        self.assertLess(auto_opened.index("clearAutoSchedulePasswordInputs();"), auto_shown)

    def test_password_value_reaches_only_the_post_body(self):
        allowed_readers = {"openYamlBackupDialog", "closeYamlBackupDialog", "clearYamlBackupPassword", "submitYamlBackupDialog"}
        owners = []
        current = None
        for line in self.page.splitlines():
            match = re.match(r"(?:async )?function (\w+)\(", line)
            if match:
                current = match.group(1)
            elif line.startswith("}"):
                current = None
            if "getElementById('yaml-backup-password')" in line:
                owners.append(current)
        self.assertEqual(sorted(allowed_readers), sorted(owners))
        for name in sorted(allowed_readers - {"submitYamlBackupDialog"}):
            with self.subTest(reader=name):
                body = function_body(self.page, name)
                self.assertEqual([], re.findall(r"input\??\.value(?!\s*=\s*'';)", body))
        expected_uses = {
            "submitYamlBackupDialog": [
                "const password = input?.value || '';",
                "if (yamlBackupDialogMode === 'continuous') await requestContinuousBackupStart(password);",
                "else await requestYamlBackup(password);",
            ],
            "requestYamlBackup": ["body.set('password', password);"],
            "requestContinuousBackupStart": ["body.set('password', password);"],
        }
        for name, expected in expected_uses.items():
            with self.subTest(carrier=name):
                body = function_body(self.page, name)
                self.assertEqual(expected, [line.strip() for line in body.splitlines() if re.search(PASSWORD_VARIABLE, line)])
                for forbidden in ("console.", "storageSet(", "localStorage", "sessionStorage", "location", "history.", "encodeURIComponent"):
                    self.assertNotIn(forbidden, body)
        outside = [
            line for line in self.page.split("<script>", 1)[1].splitlines()
            if re.search(PASSWORD_VARIABLE, line) and not line.startswith(("  ", "async function request"))
        ]
        self.assertEqual([], outside, "no top-level statement may carry the password value")
        for fn_name in ("consumeAutoSchedulePasswordInputs", "submitAutoScheduleDialog", "postAutoScheduleAction"):
            with self.subTest(auto_carrier=fn_name):
                fn_src = function_body(self.page, fn_name)
                for forbidden in ("console.", "storageSet(", "localStorage", "sessionStorage", "history.", "document.title"):
                    self.assertNotIn(forbidden, fn_src)
        for name in ("requestYamlBackup", "requestContinuousBackupStart"):
            with self.subTest(transport=name):
                body = function_body(self.page, name)
                self.assertEqual(1, body.count("await fetch(SWITCH_COLLECTION_URL, {"))
                self.assertIn("method: 'POST'", body)
                self.assertIn("body: body.toString(), cache: 'no-store',", body)

    def test_request_body_holding_the_password_is_used_only_as_the_post_body(self):
        expected = {
            "requestYamlBackup": [
                "const body = new URLSearchParams({action: 'yaml_backup'});",
                "body.set('password', password);",
                "body: body.toString(), cache: 'no-store',",
            ],
            "requestContinuousBackupStart": [
                "const body = new URLSearchParams({",
                "body.set('password', password);",
                "}, body: body.toString(), cache: 'no-store',",
            ],
        }
        for name, lines in expected.items():
            with self.subTest(request=name):
                body = function_body(self.page, name)
                self.assertEqual(lines, [line.strip() for line in body.splitlines() if re.search(r"\bbody\b", line)])
                self.assertNotIn("document.title", body)


class BackupDialogGeneratedWorkflowTests(unittest.TestCase):
    def test_real_worker_status_cgi_views_and_generated_manual_plus_auto_dialogs(self):
        worker = load_script("backup_dialog_worker", ROOT / "monitor/switch-collection-worker.py")
        control = load_script("backup_dialog_control", ROOT / "monitor/switch-collection-control.cgi")
        page = generated_page()
        with tempfile.TemporaryDirectory(prefix="backup-dialog-") as temporary:
            status = Path(temporary)
            yaml_path = status / "yaml-backup.status.json"
            continuous_path = status / "continuous-backup.status.json"
            auto_path = status / "auto-schedule.status.json"
            active_id_path = status / "active-identity.json"
            active_id_path.write_text(
                json.dumps({"project": "demo-proj", "scope": "prod", "activation_epoch": 3, "state": "active"}),
                encoding="utf-8",
            )
            with mock.patch.multiple(
                worker,
                STATUS_DIR=status,
                YAML_BACKUP_STATUS_FILE=yaml_path,
                CONTINUOUS_BACKUP_STATUS_FILE=continuous_path,
            ):
                worker.write_yaml_backup_status("idle")
                worker.write_continuous_backup_status("stopped", enabled=False, interval_minutes=60)
            with mock.patch.multiple(
                control,
                YAML_BACKUP_STATUS_FILE=yaml_path,
                CONTINUOUS_BACKUP_STATUS_FILE=continuous_path,
                AUTO_SCHEDULE_STATUS_FILE=auto_path,
                ACTIVE_IDENTITY_FILE=active_id_path,
                STATUS_FILE=status / "switch.status",
                PID_FILE=status / "worker.pid",
                REQUEST_FILE=status / "request",
                CONTINUOUS_STATUS_FILE=status / "collection.status",
            ):
                for view, expected in (
                    ("yaml_backup", {"state": "idle"}),
                    ("continuous_backup", {"state": "stopped", "enabled": False, "interval_minutes": 60}),
                ):
                    with self.subTest(view=view), mock.patch.dict(
                        os.environ,
                        {
                            "CONTROL_REQUIRE_AUTH": "1",
                            "AUTH_TYPE": "Basic",
                            "REMOTE_USER": "nvis",
                            "PATH_INFO": "",
                            "SCRIPT_NAME": "/monitor/control/switch-collection",
                            "REQUEST_METHOD": "GET",
                            "QUERY_STRING": "view=" + view,
                        },
                        clear=True,
                    ), mock.patch.object(control, "respond") as response, mock.patch.object(
                        control, "send_yaml_backup_request"
                    ) as send, mock.patch.object(control, "write_request") as request:
                        control.main()
                        response.assert_called_once()
                        payload = response.call_args.args[0]
                        for key, value in expected.items():
                            self.assertEqual(payload[key], value)
                        self.assertFalse(payload["process_alive"])
                        send.assert_not_called()
                        request.assert_not_called()
                        self.assertIn("?view=" + view, page)

                # Verify unified `view=auto_schedule` sanitized credential schema & Link 20..360 bounds:
                with mock.patch.dict(
                    os.environ,
                    {
                        "CONTROL_REQUIRE_AUTH": "1",
                        "AUTH_TYPE": "Basic",
                        "REMOTE_USER": "nvis",
                        "PATH_INFO": "",
                        "SCRIPT_NAME": "/monitor/control/switch-collection",
                        "REQUEST_METHOD": "GET",
                        "QUERY_STRING": "view=auto_schedule",
                    },
                    clear=True,
                ), mock.patch.object(control, "respond") as response:
                    control.main()
                    response.assert_called_once()
                    auto_payload = response.call_args.args[0]
                    self.assertEqual(20, auto_payload["categories"]["link"]["min_interval"])
                    self.assertEqual(360, auto_payload["categories"]["link"]["max_interval"])
                    self.assertEqual(30, auto_payload["categories"]["link"]["saved_interval"])
                    creds = auto_payload["categories"]["config"]["credentials"]
                    self.assertEqual({"eth", "spx", "ib", "nvl"}, set(creds.keys()))
                    for plat_info in creds.values():
                        self.assertFalse(plat_info["has_password"])
                        self.assertFalse(plat_info["auth_halted"])
                        self.assertNotIn("password", plat_info)
                    self.assertIn("?view=auto_schedule", page)
            self.assertFalse((status / "request").exists())

        self.assertIn("openYamlBackupDialog('manual')", page)
        self.assertIn("openAutoScheduleDialog()", page)
        self.assertIn("yamlBackupDialog?.addEventListener('cancel', clearYamlBackupPassword);", page)
        self.assertIn("if (!yamlBackupDialog.open) clearYamlBackupPassword();", page)
        self.assertIn("autoScheduleDialog?.addEventListener('cancel', clearAutoSchedulePasswordInputs);", page)
        self.assertIn("if (!autoScheduleDialog.open) clearAutoSchedulePasswordInputs();", page)
        self.assertIn("pending_verification", page)


if __name__ == "__main__":
    unittest.main()
