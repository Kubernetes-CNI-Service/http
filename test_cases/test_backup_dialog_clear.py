"""Independent password-DOM contracts and worker→CGI→generated-page workflow.

Canonical tests use Python only. Browser/event-loop evidence is separately
recorded in REAL_ENVIRONMENT; source assertions do not claim browser execution.

Ported from TEST caef836 (C211, v3.1.8 WP-1). The guide-only cases in
``BackupDialogGuideTests`` pin 指导 :181「在 dialog 的 cancel 与 close（且
!dialog.open）事件里清空口令输入；不把口令放日志/URL/storage」 and :185「重开对话框
可用新值、迟到 close 不清新输入」 on the generated page source (the v3.1.6 guide 8.13
precedent: the page JavaScript is not executed; interactions are witnessed by
the REAL_ENVIRONMENT card).
"""
from __future__ import annotations

import importlib.util
from importlib.machinery import SourceFileLoader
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

    def test_clear_helper_only_clears_optional_password_dom(self):
        body = function_body(self.page, "clearYamlBackupPassword")
        self.assertEqual(body.strip(), "const input = document.getElementById('yaml-backup-password');\n  if (input) input.value = '';")

    def test_cancel_and_closed_event_clear_without_cancelling_default_or_reopen(self):
        self.assertIn("yamlBackupDialog?.addEventListener('cancel', clearYamlBackupPassword);", self.page)
        self.assertIn("yamlBackupDialog?.addEventListener('close', () => {\n  if (!yamlBackupDialog.open) clearYamlBackupPassword();\n});", self.page)
        registration = self.page.split("const yamlBackupDialog =", 1)[1].split("async function submitYamlBackupDialog", 1)[0]
        for forbidden in ("preventDefault", "requestYamlBackup", "requestContinuousBackupStart", "yamlBackupDialogMode =", ".close("):
            self.assertNotIn(forbidden, registration)

    def test_submit_capture_clear_close_request_order_and_existing_mode_contract(self):
        body = function_body(self.page, "submitYamlBackupDialog")
        markers = ["event.preventDefault();", "const password = input?.value || '';", "if (input) input.value = '';", "if (dialog?.open) dialog.close();", "if (yamlBackupDialogMode === 'continuous') await requestContinuousBackupStart(password);", "else await requestYamlBackup(password);"]
        self.assertEqual(sorted(body.index(value) for value in markers), [body.index(value) for value in markers])
        self.assertEqual(body.count("requestContinuousBackupStart(password)"), 1)
        self.assertEqual(body.count("requestYamlBackup(password)"), 1)
        opened = function_body(self.page, "openYamlBackupDialog")
        self.assertIn("if (continuousBackupEnabled && mode === 'manual') return;", opened)
        self.assertIn("if (!dialog || !input) return;", opened)
        self.assertLess(opened.index("input.value = '';"), opened.index("dialog.showModal();"))
        self.assertIn("input.focus();", opened)
        self.assertIn('type="password" autocomplete="current-password" maxlength="1024"', self.page)
        self.assertIn('onclick="closeYamlBackupDialog()">Cancel</button>', self.page)

    def test_both_actions_keep_original_control_auth_headers_and_no_replay(self):
        for name, action in (("requestYamlBackup", "yaml_backup"), ("requestContinuousBackupStart", "continuous_backup_start")):
            with self.subTest(name=name):
                body = function_body(self.page, name)
                self.assertIn("action: '" + action + "'", body)
                self.assertIn("body.set('password', password);", body)
                self.assertIn("credentials: 'same-origin'", body)
                self.assertIn("'X-Requested-With': 'SwitchCollectionControl'", body)
                self.assertIn("cache: 'no-store'", body)
                self.assertEqual(body.count("await fetch("), 1)


class BackupDialogGuideTests(unittest.TestCase):
    """指导 :181、:185 的行为，逐条写死在生成页源码上（不执行 JS）。"""

    @classmethod
    def setUpClass(cls):
        cls.page = generated_page()

    def test_listeners_are_registered_once_at_top_level_after_the_dialog_element(self):
        # 指导 :181：监听必须真的挂到 dialog 上——注册语句在顶层脚本里（列 0，不在函数体内），
        # 位于 <dialog> 元素之后，且全页只声明一次（重复 const 会让整段脚本语法错误）。
        lines = self.page.splitlines()
        declarations = [index for index, line in enumerate(lines)
                        if re.search(r"\b(?:const|let|var|function)\s+yamlBackupDialog\b", line)]
        self.assertEqual(1, len(declarations), "exactly one top-level yamlBackupDialog binding")
        declaration = lines[declarations[0]]
        self.assertEqual("const yamlBackupDialog = document.getElementById('yaml-backup-dialog');", declaration)
        element = self.page.index('<dialog id="yaml-backup-dialog"')
        script = self.page.rindex("<script>", 0, self.page.index(declaration))
        self.assertLess(element, script, "the dialog element must exist before the registering script runs")
        self.assertNotIn("</script>", self.page[script:self.page.index(declaration)])
        for event in ("cancel", "close"):
            with self.subTest(event=event):
                registrations = [line for line in lines if "addEventListener('" + event + "'" in line and "yamlBackupDialog" in line]
                self.assertEqual(1, len(registrations))
                self.assertTrue(registrations[0].startswith("yamlBackupDialog?.addEventListener("), registrations[0])

    def test_reopen_clears_before_show_and_late_close_checks_the_live_open_flag(self):
        # 指导 :185「重开对话框可用新值、迟到 close 不清新输入」：打开时先清空再 showModal，
        # showModal 之后不再写 input.value；close 监听读同一个 dialog 元素的实时 open，
        # 重开后（open 为真）才到达的旧 close 不清空新输入。
        opened = function_body(self.page, "openYamlBackupDialog")
        shown = opened.index("dialog.showModal();")
        self.assertEqual(1, opened.count("input.value = '';"))
        self.assertLess(opened.index("input.value = '';"), shown)
        self.assertNotIn(".value", opened[shown:])
        self.assertNotIn("clearYamlBackupPassword", opened)
        self.assertIn("yamlBackupDialog?.addEventListener('close', () => {\n", self.page)
        handler = self.page.split("yamlBackupDialog?.addEventListener('close', () => {\n", 1)[1].split("\n});", 1)[0]
        self.assertEqual("  if (!yamlBackupDialog.open) clearYamlBackupPassword();", handler)
        cancel = [line for line in self.page.splitlines() if "addEventListener('cancel'" in line and "yamlBackupDialog" in line]
        self.assertEqual(["yamlBackupDialog?.addEventListener('cancel', clearYamlBackupPassword);"], cancel)

    def test_password_value_reaches_only_the_post_body(self):
        # 指导 :181「不把口令放日志/URL/storage」：口令输入框只被四个对话框函数取到；
        # 输入值只在 submit 里读出一次；`password` 只沿 submit → 两个请求函数 → POST body 流动。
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
        outside = [line for line in self.page.split("<script>", 1)[1].splitlines()
                   if re.search(PASSWORD_VARIABLE, line) and not line.startswith(("  ", "async function request"))]
        self.assertEqual([], outside, "no top-level statement may carry the password value")
        for name in ("requestYamlBackup", "requestContinuousBackupStart"):
            with self.subTest(transport=name):
                body = function_body(self.page, name)
                self.assertEqual(1, body.count("await fetch(SWITCH_COLLECTION_URL, {"))
                self.assertIn("method: 'POST'", body)
                self.assertIn("body: body.toString(), cache: 'no-store',", body)

    def test_request_body_holding_the_password_is_used_only_as_the_post_body(self):
        # 独审建议 r8：口令装进 URLSearchParams `body` 之后，只能被建出来、set 进口令、作为 POST 正文
        # 发出；不得再被写到页面标题、DOM 文字或其他去处（白名单，不是黑名单）。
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
    def test_real_worker_status_cgi_views_and_generated_dialog_share_two_modes(self):
        worker = load_script("backup_dialog_worker", ROOT / "monitor/switch-collection-worker.py")
        control = load_script("backup_dialog_control", ROOT / "monitor/switch-collection-control.cgi")
        page = generated_page()
        # Real file producer/reader, with only private paths and response transport
        # redirected. No collector/socket/action/service is invoked. The private
        # directory lives under the run's own TMPDIR, not in the source tree.
        with tempfile.TemporaryDirectory(prefix="backup-dialog-") as temporary:
            status = Path(temporary)
            yaml_path, continuous_path = status / "yaml-backup.status.json", status / "continuous-backup.status.json"
            with mock.patch.multiple(worker, STATUS_DIR=status, YAML_BACKUP_STATUS_FILE=yaml_path, CONTINUOUS_BACKUP_STATUS_FILE=continuous_path):
                worker.write_yaml_backup_status("idle")
                worker.write_continuous_backup_status("stopped", enabled=False, interval_minutes=60)
            with mock.patch.multiple(control, YAML_BACKUP_STATUS_FILE=yaml_path, CONTINUOUS_BACKUP_STATUS_FILE=continuous_path, STATUS_FILE=status / "switch.status", PID_FILE=status / "worker.pid", REQUEST_FILE=status / "request", CONTINUOUS_STATUS_FILE=status / "collection.status"):
                for view, expected in (("yaml_backup", {"state": "idle"}), ("continuous_backup", {"state": "stopped", "enabled": False, "interval_minutes": 60})):
                    with self.subTest(view=view), mock.patch.dict(os.environ, {"CONTROL_REQUIRE_AUTH": "1", "AUTH_TYPE": "Basic", "REMOTE_USER": "nvis", "PATH_INFO": "", "SCRIPT_NAME": "/monitor/control/switch-collection", "REQUEST_METHOD": "GET", "QUERY_STRING": "view=" + view}, clear=True), mock.patch.object(control, "respond") as response, mock.patch.object(control, "send_yaml_backup_request") as send, mock.patch.object(control, "write_request") as request:
                        control.main()
                        response.assert_called_once()
                        payload = response.call_args.args[0]
                        for key, value in expected.items():
                            self.assertEqual(payload[key], value)
                        self.assertFalse(payload["process_alive"])
                        send.assert_not_called()
                        request.assert_not_called()
                        self.assertIn("?view=" + view, page)
            self.assertFalse((status / "request").exists())
        self.assertIn("openYamlBackupDialog('manual')", page)
        self.assertIn("openYamlBackupDialog('continuous')", page)
        self.assertIn("yamlBackupDialog?.addEventListener('cancel', clearYamlBackupPassword);", page)
        self.assertIn("if (!yamlBackupDialog.open) clearYamlBackupPassword();", page)


if __name__ == "__main__":
    unittest.main()
