#!/usr/bin/env python3
"""TDD closure suite for v3.1.23 owner drift items D-01, D-02, D-03, and CLI epilogs.

Covers:
1. D-01: Retirement of `-v` / `--verbose` on `90-c2-generate_configs.py` (ETH + NVOS)
   and `initial-setup.py` (IB + NVL), plus verification across all 60 operator CLIs
   that zero scripts accept `-v` / `--verbose` as a verbose logging flag.
2. D-02: `DAY0-Prepare/template/01-global.yaml` (`[已支持·可选·v3.1.21 REQ-BIOS-AUTO]`,
   RFC 5737 documentation IPs in `servers: - ufm:`, default-enabled `rest:` & `telemetry:`
   documentation, uncommented validation via `project_contract.normalize_ufm_obs_policy`,
   and `01-a-setup.py --check-template`), plus `DAY0-Prepare/template/README.txt`.
3. Stale `USER_MANUAL.md` CLI epilog cleanup across `01-a-setup.py`, `12-ztp-monitor.py`,
   `13-unload.py`, `90-c2-generate_configs.py`, and `c1-generate_dhcp.py`.
4. D-03: `tools/exec_trace.py::activate_for_script_cli` lazy Fail-Open CLI activation
   wired across all remaining non-`helper-` Python operator scripts (zero trace files
   when `disabled`, zero side effects on `--help`/`--version`, session + metrics recorded
   when `execution-trace` is `enabled` in an isolated temp project, and zero `exec_trace`
   references in `helper-*` scripts).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402
from test_cases.test_v3122_manual_slim import REQUIRED_OPERATOR_CLIS  # noqa: E402
from tools import exec_trace, project_contract  # noqa: E402


RFC5737_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
LOOPBACK_IP = ipaddress.ip_address("127.0.0.1")

NEWLY_WIRED_TRACE_SCRIPTS = (
    "DAY0-Prepare/02-unsetup.py",
    "DAY0-Prepare/13-unload.py",
    "tools/import-from-download.py",
    "tools/load-record.py",
    "tools/storage_budget.py",
    "tools/ufm_rest_snapshot.py",
    "ztp/tools/dhcp_lease_audit.py",
    "ztp/tools/ztp_event_timeline.py",
    "ztp/manual-ztp.py",
    "ztp/manual-reset.py",
    "ztp/backup/yaml-collect.py",
    "ztp/config/cumulus/d-hostname2mac.py",
    "ztp/config/cumulus/template/90-c2-generate_configs.py",
    "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
    "ztp/config/nvos/template/P2P/p2p-to-validation.py",
    "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
    "ztp/optimize/feedback.py",
    "infiniband/bringup/xdr-initial-setup/initial-setup.py",
    "monitor/generate-monitor-html.py",
    "infra/deploy_infra.py",
    "infra/check_infra.py",
)


def _clean_env(**extra: str) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("HTTP_TRACE")
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra)
    return env


def _write_trace_enabled_project(day0_dir: Path, name: str = "proj-trace") -> Path:
    proj = day0_dir / name
    proj.mkdir(parents=True, exist_ok=True)
    os.chmod(proj, 0o700)
    tpl_global = (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8")
    enabled_global = tpl_global.replace(
        "# execution-trace:\n"
        "    #   status: disabled",
        "execution-trace:\n"
        "      status: enabled",
    )
    if "execution-trace:\n      status: enabled" not in enabled_global:
        enabled_global = (
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    execution-trace:\n"
            "      status: enabled\n"
            "      mode: light\n"
            "    dhcp-server:\n"
            "      status: enabled\n"
            "      package: isc-dhcp-server\n"
            "    http:\n"
            "      status: enabled\n"
            "      address: 203.0.113.80\n"
            "      http_root: /var/www/html\n"
            "      package: apache2\n"
            "      port: 8080\n"
            "    ztp:\n"
            "      status: enabled\n"
            "      ztp_url_prefix: /ztp\n"
        )
    (proj / "01-global.yaml").write_text(enabled_global, encoding="utf-8")
    shutil.copyfile(
        ROOT / "DAY0-Prepare/template/02-devices_config.csv",
        proj / "02-devices_config.csv",
    )
    shutil.copyfile(
        ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv",
        proj / "02-dhcp-subnet_config.csv",
    )
    ptr = day0_dir / "activate-project"
    if os.path.lexists(ptr):
        ptr.unlink()
    ptr.symlink_to(name)
    return proj


class D01RetireVerboseFlagsTests(unittest.TestCase):
    """D-01: Retire `-v` / `--verbose` on `90-c2-generate_configs.py`, `initial-setup.py`, and all 60 CLIs."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3123-d01-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_90_c2_generate_configs_retires_verbose_and_preserves_internal_default(self) -> None:
        gen_mod = load_script(
            "d01_90_c2_gen",
            ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
        )
        for branch in ("eth", "ib"):
            help_text = gen_mod.generation_parser(branch).format_help()
            self.assertNotRegex(help_text, r"(?<!\w)-v(?!\w)|--verbose")
            parsed = gen_mod.parse_generation_args([], branch=branch)
            self.assertIs(False, parsed.verbose)

        for rel in (
            "ztp/config/cumulus/template/90-c2-generate_configs.py",
            "ztp/config/nvos/template/90-c2-generate_configs.py",
        ):
            script_path = ROOT / rel
            help_proc = subprocess.run(
                [sys.executable, "-B", str(script_path), "--help"],
                cwd=self.workdir,
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, help_proc.returncode, help_proc.stderr)
            self.assertNotRegex(help_proc.stdout, r"(?<!\w)-v(?!\w)|--verbose")
            self.assertEqual([], list(self.workdir.iterdir()))

            # Help still takes precedence when combined with retired -v / --verbose
            mixed_help = subprocess.run(
                [sys.executable, "-B", str(script_path), "-v", "--help"],
                cwd=self.workdir,
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, mixed_help.returncode, mixed_help.stderr)

            for bad_flag in ("-v", "--verbose", "--verbose=1"):
                with self.subTest(script=rel, flag=bad_flag):
                    proc = subprocess.run(
                        [sys.executable, "-B", str(script_path), bad_flag],
                        cwd=self.workdir,
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    self.assertEqual(2, proc.returncode, f"{rel} {bad_flag}: {proc.stderr}")
                    self.assertRegex(
                        proc.stderr,
                        r"(?i)-v|--verbose|已统一移除|已退役",
                    )
                    self.assertEqual([], list(self.workdir.iterdir()))

    def test_initial_setup_retires_verbose_on_ib_and_nvlink_entrypoints(self) -> None:
        init_mod = load_script(
            "d01_initial_setup",
            ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py",
        )
        self.assertNotIn("--verbose", (init_mod.__doc__ or ""))
        with mock.patch.object(sys, "argv", ["initial-setup.py", "--plan"]):
            ns = init_mod.parse_args()
        self.assertIs(False, getattr(ns, "verbose", None))

        for rel in (
            "infiniband/bringup/xdr-initial-setup/initial-setup.py",
            "nvlink/bringup/initial-setup/initial-setup.py",
        ):
            script_path = ROOT / rel
            help_proc = subprocess.run(
                [sys.executable, "-B", str(script_path), "--help"],
                cwd=self.workdir,
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, help_proc.returncode, help_proc.stderr)
            self.assertNotRegex(help_proc.stdout, r"(?<!\w)-v(?!\w)|--verbose")
            self.assertEqual([], list(self.workdir.iterdir()))

            for bad_flag in ("-v", "--verbose", "--verbose=1"):
                with self.subTest(script=rel, flag=bad_flag):
                    proc = subprocess.run(
                        [sys.executable, "-B", str(script_path), bad_flag],
                        cwd=self.workdir,
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    self.assertEqual(2, proc.returncode, f"{rel} {bad_flag}: {proc.stderr}")
                    self.assertIn("verbose flag -v/--verbose was retired", proc.stderr)
                    self.assertEqual([], list(self.workdir.iterdir()))

    def test_zero_of_50_operator_scripts_accept_v_or_verbose(self) -> None:
        self.assertEqual(60, len(REQUIRED_OPERATOR_CLIS))
        self.assertTrue({
            "ethernet/monitor/bcm-info.sh",
            "spectrumX/monitor/cron.sh",
            "spectrumX/monitor/sw-info.sh",
            "spectrumX/monitor/sw-link.sh",
            "spectrumX/monitor/minerva-info.sh",
            "spectrumX/monitor/post-collect.py",
        }.issubset(REQUIRED_OPERATOR_CLIS))
        self.assertIn("DAY0-Prepare/devices-classify.py", REQUIRED_OPERATOR_CLIS)
        self.assertIn("tools/helper-prepare-ssh.py", REQUIRED_OPERATOR_CLIS)

        def _probe_one(idx_rel: tuple[int, str]) -> list[str]:
            idx, rel = idx_rel
            failures: list[str] = []
            sub_cwd = self.workdir / f"cli-{idx:02d}"
            sub_cwd.mkdir(parents=True, exist_ok=True)
            script_path = ROOT / rel
            base_cmd = (
                ["bash", str(script_path)]
                if script_path.suffix == ".sh"
                else [sys.executable, "-B", str(script_path)]
            )
            help_res = subprocess.run(
                [*base_cmd, "--help"],
                cwd=sub_cwd,
                stdin=subprocess.DEVNULL,
                env=_clean_env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
            )
            if help_res.returncode != 0:
                failures.append(f"{rel} --help failed (rc={help_res.returncode}): {help_res.stderr}")
            elif re.search(r"(?<!\w)-v(?!\w)|--verbose", help_res.stdout):
                failures.append(f"{rel} --help still advertises -v/--verbose")

            for vflag in ("-v", "--verbose"):
                bad = subprocess.run(
                    [*base_cmd, vflag],
                    cwd=sub_cwd,
                    stdin=subprocess.DEVNULL,
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                    check=False,
                )
                if bad.returncode == 0:
                    failures.append(
                        f"{rel} unexpectedly accepted {vflag}: stdout={bad.stdout} stderr={bad.stderr}"
                    )
                leftover = list(sub_cwd.iterdir())
                if leftover:
                    failures.append(f"{rel} {vflag} left files in cwd: {leftover}")
            return failures

        with ThreadPoolExecutor(max_workers=8) as pool:
            all_failures = [
                msg
                for batch in pool.map(_probe_one, enumerate(REQUIRED_OPERATOR_CLIS))
                for msg in batch
            ]
        self.assertEqual([], all_failures)


class D02TemplateAndEpilogCleanupTests(unittest.TestCase):
    """D-02 & USER_MANUAL.md epilog cleanup."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3123-d02-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_template_01_global_yaml_bios_tag_rfc5737_ips_and_ufm_obs_policy(self) -> None:
        tpl_path = ROOT / "DAY0-Prepare/template/01-global.yaml"
        raw_text = tpl_path.read_text(encoding="utf-8")

        # 1) Stale v3.1.21 planning tag fixed
        self.assertNotIn("[规划支持·v3.1.21", raw_text)
        self.assertIn("# [已支持·可选·v3.1.21 REQ-BIOS-AUTO]", raw_text)

        # 2) Every IPv4 literal in template (active + commented) is RFC 5737 or 127.0.0.1
        found_ips = [
            ipaddress.ip_address(m)
            for m in re.findall(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])", raw_text)
        ]
        self.assertGreater(len(found_ips), 5)
        non_doc_ips = [
            str(ip)
            for ip in found_ips
            if ip != LOOPBACK_IP and not any(ip in net for net in RFC5737_NETWORKS)
        ]
        self.assertEqual([], non_doc_ips, f"Non-RFC5737 example IPs found in template: {non_doc_ips}")

        # 3) UFM rest: and telemetry: default-enabled parameters documented
        self.assertIn("rest:", raw_text)
        self.assertIn("telemetry:", raw_text)
        self.assertIn("auth_mode: remote_user", raw_text)
        self.assertIn("primary_port: 9001", raw_text)
        self.assertIn("secondary_port: 9002", raw_text)
        self.assertIn("/csv/xcset/low_freq_debug", raw_text)

        # 4) Uncommenting the `# servers:` UFM block parses and passes normalize_ufm_obs_policy + setup validator
        marker = "\n# servers:\n"
        self.assertIn(marker, raw_text)
        prefix, servers_commented = raw_text.split(marker, 1)
        uncommented_lines = ["servers:"]
        for line in servers_commented.splitlines():
            if line.startswith("# "):
                uncommented_lines.append(line[2:])
            elif line == "#":
                uncommented_lines.append("")
            else:
                uncommented_lines.append(line)
        uncommented_yaml = prefix + "\n" + "\n".join(uncommented_lines) + "\n"

        parsed_doc = project_contract.safe_load_global_yaml(uncommented_yaml)
        obs_pol = project_contract.normalize_ufm_obs_policy(parsed_doc)
        self.assertEqual("enabled", obs_pol["rest"]["status"])
        self.assertEqual("explicit", obs_pol["rest"]["presence"])
        self.assertEqual("local", obs_pol["rest"]["mode"])
        self.assertEqual(8000, obs_pol["rest"]["port"])
        self.assertEqual("remote_user", obs_pol["rest"]["auth_mode"])
        self.assertEqual("admin", obs_pol["rest"]["remote_user"])
        self.assertIs(False, obs_pol["rest"]["verify_tls"])
        self.assertEqual(15, obs_pol["rest"]["timeout_sec"])
        self.assertEqual(16777216, obs_pol["rest"]["max_response_bytes"])

        self.assertEqual("enabled", obs_pol["telemetry"]["status"])
        self.assertEqual("explicit", obs_pol["telemetry"]["presence"])
        self.assertEqual("127.0.0.1", obs_pol["telemetry"]["host"])
        self.assertEqual(9001, obs_pol["telemetry"]["primary_port"])
        self.assertEqual(9002, obs_pol["telemetry"]["secondary_port"])
        self.assertEqual("/csv/xcset/low_freq_debug", obs_pol["telemetry"]["primary_path"])
        self.assertEqual("/csv/xcset/low_freq_debug", obs_pol["telemetry"]["secondary_path"])
        self.assertEqual(15, obs_pol["telemetry"]["timeout_sec"])
        self.assertEqual(67108864, obs_pol["telemetry"]["max_response_bytes"])

        uncommented_file = self.workdir / "01-global-ufm-uncommented.yaml"
        uncommented_file.write_text(uncommented_yaml, encoding="utf-8")
        setup_mod = load_script("d02_setup_mod", ROOT / "DAY0-Prepare/01-a-setup.py")
        errs, _warns = setup_mod._validate_global_yaml(str(uncommented_file))
        self.assertEqual([], errs)

        # 5) `01-a-setup.py --check-template` exits 0
        chk = subprocess.run(
            [sys.executable, "-B", str(ROOT / "DAY0-Prepare/01-a-setup.py"), "--check-template", "--json"],
            cwd=self.workdir,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(0, chk.returncode, chk.stderr)
        chk_doc = json.loads(chk.stdout)
        self.assertTrue(chk_doc["ok"])
        self.assertEqual([], chk_doc["missing_required"])

    def test_template_readme_and_five_cli_epilogs_replace_user_manual_md(self) -> None:
        readme_text = (ROOT / "DAY0-Prepare/template/README.txt").read_text(encoding="utf-8")
        self.assertIn("user-manual.html 与 docs/scripts/README.md", readme_text)
        self.assertNotIn("USER_MANUAL.md", readme_text)

        for rel in (
            "DAY0-Prepare/01-a-setup.py",
            "DAY0-Prepare/12-ztp-monitor.py",
            "DAY0-Prepare/13-unload.py",
            "ztp/config/cumulus/template/90-c2-generate_configs.py",
            "ztp/config/nvos/template/90-c2-generate_configs.py",
            "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
        ):
            with self.subTest(script=rel):
                res = subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel), "--help"],
                    cwd=self.workdir,
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(0, res.returncode, res.stderr)
                self.assertIn("user-manual.html", res.stdout)
                self.assertIn("docs/scripts/README.md", res.stdout)
                self.assertNotIn("USER_MANUAL.md", res.stdout)


class D03ExecTraceCliWiringTests(unittest.TestCase):
    """D-03: Lazy Fail-Open `exec_trace` wiring across all non-`helper-` Python operator CLIs."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3123-d03-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        os.chmod(self.workdir, 0o700)
        exec_trace.reset_trace_for_testing()
        self.addCleanup(exec_trace.reset_trace_for_testing)

    def test_activate_for_script_cli_helper_contracts(self) -> None:
        self.assertTrue(hasattr(exec_trace, "activate_for_script_cli"))

        fake_repo = self.workdir / "repo"
        day0 = fake_repo / "DAY0-Prepare"
        proj = _write_trace_enabled_project(day0, "proj-alpha")
        caller = fake_repo / "tools" / "demo-entry.py"
        caller.parent.mkdir(parents=True, exist_ok=True)
        caller.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

        # 1) Immediate no-op on -h, --help, --version, -V even when enabled + HTTP_TRACE=verbose
        for help_flag in ("-h", "--help", "--version", "-V"):
            with mock.patch.dict(os.environ, _clean_env(HTTP_TRACE="verbose"), clear=True):
                exec_trace.reset_trace_for_testing()
                sess = exec_trace.activate_for_script_cli(
                    caller, [help_flag], project_hint=proj, http_root=fake_repo
                )
                self.assertEqual("off", sess.mode)
                self.assertFalse((proj / "99-output-trace").exists())

        # 2) Disabled project produces zero trace directory/files
        proj_off = day0 / "proj-off"
        proj_off.mkdir(parents=True)
        shutil.copyfile(ROOT / "DAY0-Prepare/template/01-global.yaml", proj_off / "01-global.yaml")
        with mock.patch.dict(os.environ, _clean_env(), clear=True):
            exec_trace.reset_trace_for_testing()
            sess_off = exec_trace.activate_for_script_cli(
                caller, ["--dry-run"], project_hint=proj_off, http_root=fake_repo
            )
            self.assertEqual("off", sess_off.mode)
            self.assertFalse((proj_off / "99-output-trace").exists())

        # 3) Enabled project records scrubbed session + metrics and Fail-Open never raises
        secret_pw = "TopSecretPassw0rd99"
        with mock.patch.dict(os.environ, _clean_env(), clear=True):
            exec_trace.reset_trace_for_testing()
            sess_on = exec_trace.activate_for_script_cli(
                caller,
                ["--password", secret_pw, "--dry-run"],
                project_hint=proj,
                http_root=fake_repo,
            )
            self.assertEqual("light", sess_on.mode)
            sess_on.close(rc=0)
            exec_trace.reset_trace_for_testing()

        trace_dir = proj / "99-output-trace"
        self.assertTrue(trace_dir.is_dir())
        sessions = list((trace_dir / "sessions").glob("*/session.json"))
        self.assertEqual(1, len(sessions))
        sess_text = sessions[0].read_text(encoding="utf-8")
        self.assertNotIn(secret_pw, sess_text)
        sess_doc = json.loads(sess_text)
        self.assertEqual("demo-entry.py", sess_doc["entry_script"])
        self.assertIn("<redacted:secret>", sess_doc["scrubbed_argv"])

        # 4) Fail-open guarantee on broken/unwritable trace path
        blocking_file = self.workdir / "not-a-dir"
        blocking_file.write_text("file", encoding="utf-8")
        with mock.patch.dict(
            os.environ,
            _clean_env(HTTP_TRACE="light", HTTP_TRACE_NO_PROJECT_DIR=str(blocking_file / "sub")),
            clear=True,
        ), mock.patch("sys.stderr", new=open(os.devnull, "w", encoding="utf-8")) as devnull:
            try:
                exec_trace.reset_trace_for_testing()
                broken_sess = exec_trace.activate_for_script_cli(
                    self.workdir / "orphan.py", ["--run"], http_root=self.workdir / "no-repo"
                )
                self.assertTrue(broken_sess._disabled)
            finally:
                devnull.close()

    def test_all_50_catalog_non_helper_python_scripts_wire_exec_trace_and_helpers_stay_clean(self) -> None:
        helper_entries = [
            rel for rel in REQUIRED_OPERATOR_CLIS if Path(rel).name.startswith("helper-")
        ]
        self.assertGreaterEqual(len(helper_entries), 3)
        for rel in helper_entries:
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("exec_trace", text, f"helper script {rel} must not reference exec_trace")

        py_operator_entries = [
            rel
            for rel in REQUIRED_OPERATOR_CLIS
            if (ROOT / rel).resolve().suffix == ".py"
            and not Path(rel).name.startswith("helper-")
            and rel != "tools/exec_trace.py"
        ]
        self.assertEqual(45, len(py_operator_entries))
        self.assertIn("spectrumX/monitor/post-collect.py", py_operator_entries)

        for rel in (*py_operator_entries, *NEWLY_WIRED_TRACE_SCRIPTS):
            resolved = (ROOT / rel).resolve()
            src = resolved.read_text(encoding="utf-8")
            with self.subTest(script=rel):
                self.assertTrue(
                    "exec_trace" in src or "project_loader" in src,
                    f"{rel} ({resolved.relative_to(ROOT)}) does not wire exec_trace or project_loader",
                )

    def test_newly_wired_scripts_record_trace_when_enabled_and_stay_silent_on_help_or_disabled(self) -> None:
        # Build an isolated miniature workspace with DAY0-Prepare/<proj> so active-project
        # resolution works cleanly without mutating the real repository!
        # Run every real CLI against the per-test lock, including feedback and dry-run commands.
        lock = (self.workdir / ".deployment.lock").resolve()
        isolated_lock = mock.patch.dict(os.environ, HTTP_ZTP_DEPLOYMENT_LOCK=str(lock))
        isolated_lock.start()
        self.addCleanup(isolated_lock.stop)
        sbx_repo = self.workdir / "sbx-repo"
        day0 = sbx_repo / "DAY0-Prepare"
        proj_on = _write_trace_enabled_project(day0, "proj-enabled")
        proj_off = day0 / "proj-disabled"
        proj_off.mkdir(parents=True)
        shutil.copyfile(ROOT / "DAY0-Prepare/template/01-global.yaml", proj_off / "01-global.yaml")
        shutil.copyfile(ROOT / "DAY0-Prepare/template/02-devices_config.csv", proj_off / "02-devices_config.csv")
        shutil.copyfile(ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv", proj_off / "02-dhcp-subnet_config.csv")

        # Stage minimal ufm-obs input for ufm_rest_snapshot.py summarize
        ufm_json = self.workdir / "unhealthy_ports.json"
        ufm_json.write_text("[]\n", encoding="utf-8")

        # 1) `--help` on all 21 newly wired scripts produces ZERO trace files even with HTTP_TRACE=verbose
        help_trace_guard = self.workdir / "help-trace-must-not-exist"
        for rel in NEWLY_WIRED_TRACE_SCRIPTS:
            with self.subTest(phase="help_no_side_effect", script=rel):
                res = subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel), "--help"],
                    cwd=self.workdir,
                    stdin=subprocess.DEVNULL,
                    env=_clean_env(
                        HTTP_TRACE="verbose",
                        HTTP_TRACE_NO_PROJECT_DIR=str(help_trace_guard),
                    ),
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(0, res.returncode, f"{rel} --help failed: {res.stderr}")
                self.assertFalse(help_trace_guard.exists(), f"{rel} --help created trace dir")

        # 2) Disabled project: invoking scripts with project_hint / cwd produces ZERO 99-output-trace
        for rel, cli_args_list in (
            ("tools/storage_budget.py", ["-p", str(proj_off), "--json"]),
            ("ztp/tools/dhcp_lease_audit.py", ["-p", str(proj_off), "--leases-file", str(self.workdir / "no.leases"), "--json"]),
            ("ztp/tools/ztp_event_timeline.py", ["--project-dir", str(proj_off), "--read-only", "--json"]),
            ("DAY0-Prepare/13-unload.py", ["--dry-run", "-y", str(proj_off)]),
        ):
            with self.subTest(phase="disabled_silent", script=rel):
                subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel), *cli_args_list],
                    cwd=self.workdir,
                    stdin=subprocess.DEVNULL,
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertFalse(
                    (proj_off / "99-output-trace").exists(),
                    f"{rel} created 99-output-trace when execution-trace is disabled",
                )

        # 3) Enabled project (via Tier 3 `01-global.yaml` `status: enabled` / inherited `HTTP_TRACE_ACTIVE_DIR`
        #    for scripts without `-p` so we never touch the real repo's `DAY0-Prepare/activate-project`!):
        trace_dir = proj_on / "99-output-trace"
        invocations: list[tuple[str, list[str]]] = [
            ("DAY0-Prepare/02-unsetup.py", ["--dry-run"]),
            ("DAY0-Prepare/13-unload.py", ["--dry-run", "-y"]),
            ("tools/import-from-download.py", [str(self.workdir / "missing.tar.gz"), "--review-only"]),
            ("tools/load-record.py", ["show", "--json"]),
            ("tools/storage_budget.py", ["-p", str(proj_on), "--json"]),
            ("tools/ufm_rest_snapshot.py", ["summarize", "--file", str(ufm_json), "--json"]),
            ("ztp/tools/dhcp_lease_audit.py", ["-p", str(proj_on), "--leases-file", str(self.workdir / "no.leases"), "--json"]),
            ("ztp/tools/ztp_event_timeline.py", ["--project-dir", str(proj_on), "--read-only", "--json"]),
            ("ztp/manual-ztp.py", ["--devices", "nonexistent-sw", "--dry-run", "-p", str(proj_on)]),
            ("ztp/manual-reset.py", ["--devices", "nonexistent-sw", "--dry-run", "-p", str(proj_on)]),
            ("ztp/backup/yaml-collect.py", ["--scope", "air", "-y"]),
            ("ztp/config/cumulus/d-hostname2mac.py", [str(self.workdir / "missing-yaml-dir")]),
            ("ztp/config/cumulus/template/90-c2-generate_configs.py", ["-y", "--devices-file", str(self.workdir / "missing.csv"), "--skip-descriptions"]),
            ("ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py", ["--project", str(proj_on)]),
            ("ztp/config/nvos/template/P2P/p2p-to-validation.py", ["-p", str(proj_on)]),
            ("ztp/config/isc-dhcp-server/c1-generate_dhcp.py", ["-y", "--devices-file", str(self.workdir / "missing.csv")]),
            ("ztp/optimize/feedback.py", ["--recover-global-writeback-state", "--global-file", str(self.workdir / "missing-global.yaml")]),
            ("infiniband/bringup/xdr-initial-setup/initial-setup.py", ["--project-dir", str(proj_on), "--plan"]),
            ("monitor/generate-monitor-html.py", ["--no-p2p-convert"]),
            ("infra/deploy_infra.py", ["--devices-file", str(self.workdir / "missing.csv")]),
            ("infra/check_infra.py", ["--devices-file", str(self.workdir / "missing.csv"), "--clients-only", "--output-dir", str(self.workdir / "chk-out")]),
        ]

        # Run generate-monitor-html.py and infra/{deploy_infra,check_infra}.py inside sbx_repo so
        # HTTP_ROOT / SCRIPT_DIR == sbx_repo and we never touch real monitor/monitor.html or infra/logs!
        staged_mon_dir = sbx_repo / "monitor"
        staged_mon_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "monitor/generate-monitor-html.py", staged_mon_dir / "generate-monitor-html.py")
        (staged_mon_dir / "tools").symlink_to(ROOT / "monitor/tools", target_is_directory=True)
        (staged_mon_dir / "templates").symlink_to(ROOT / "monitor/templates", target_is_directory=True)
        staged_infra_dir = sbx_repo / "infra"
        staged_infra_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "infra/deploy_infra.py", staged_infra_dir / "deploy_infra.py")
        shutil.copyfile(ROOT / "infra/check_infra.py", staged_infra_dir / "check_infra.py")
        if not os.path.lexists(sbx_repo / "tools"):
            (sbx_repo / "tools").symlink_to(ROOT / "tools", target_is_directory=True)
        if not os.path.lexists(sbx_repo / "ztp"):
            (sbx_repo / "ztp").symlink_to(ROOT / "ztp", target_is_directory=True)

        staged_overrides = {
            "monitor/generate-monitor-html.py": staged_mon_dir / "generate-monitor-html.py",
            "infra/deploy_infra.py": staged_infra_dir / "deploy_infra.py",
            "infra/check_infra.py": staged_infra_dir / "check_infra.py",
        }
        for rel, args_list in invocations:
            script_exec = staged_overrides.get(rel, ROOT / rel)
            before_sessions = (
                set((trace_dir / "sessions").iterdir())
                if (trace_dir / "sessions").is_dir()
                else set()
            )
            with self.subTest(phase="enabled_records_session", script=rel):
                subprocess.run(
                    [sys.executable, "-B", str(script_exec), *args_list],
                    cwd=self.workdir,
                    stdin=subprocess.DEVNULL,
                    env=_clean_env(HTTP_TRACE_ACTIVE_DIR=str(trace_dir)),
                    capture_output=True,
                    text=True,
                    timeout=25,
                    check=False,
                )
                after_sessions = (
                    set((trace_dir / "sessions").iterdir())
                    if (trace_dir / "sessions").is_dir()
                    else set()
                )
                new_dirs = sorted(after_sessions - before_sessions)
                self.assertEqual(
                    1,
                    len(new_dirs),
                    f"{rel} did not record a trace session in {trace_dir}/sessions",
                )
                sdoc = json.loads((new_dirs[0] / "session.json").read_text(encoding="utf-8"))
                self.assertEqual(Path(rel).name, sdoc["entry_script"])


if __name__ == "__main__":
    unittest.main()
