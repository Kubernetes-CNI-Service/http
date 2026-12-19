#!/usr/bin/env python3
"""Direct and end-to-end workflow tests for v3.1.21 WT-21-2A (BU1.2 & BU1.3).

Covers:
1. CLI entrypoint, relative symlinks (ethernet/nvlink -> infiniband), --help zero
   side effects, strict allow_abbrev=False, and absence of -v/--verbose;
2. Direct family adapter argv/cwd construction, detached session (stdin=DEVNULL),
   inherited pipe --credentials-fd custody, and structured outcome classification
   (including exit 75 ALREADY_RUNNING deferral and UFM HA subcommand rules);
3. End-to-end bringup.py workflows: P1 .bringup.lock exit 75 & R-016 inventory
   subset gate, parallel IBSW + 2-node UFM HA gate vs single-node HA skip,
   Y21-1 single-round transient retry & exit 75 deferral + resume, deployed
   patch zero-write collection, and --watch periodic polling.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
BRINGUP_DIR = REPO_ROOT / "infiniband" / "bringup"
for _p in (str(REPO_ROOT), str(TOOLS_DIR), str(BRINGUP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from infiniband.bringup import bringup as bringup_cli  # noqa: E402
from tools import bringup_family_ibsw as ibsw_fam  # noqa: E402
from tools import bringup_family_ufm as ufm_fam  # noqa: E402
from tools import bringup_state as bs  # noqa: E402


CSV_HEADER = "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"


def _write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o755)


class BringupCliEntrypointAndSymlinkTests(unittest.TestCase):
    def test_canonical_and_symlinks_permissions_and_targets(self) -> None:
        canonical = REPO_ROOT / "infiniband" / "bringup" / "bringup.py"
        self.assertTrue(canonical.is_file())
        self.assertFalse(canonical.is_symlink())
        self.assertTrue(os.access(canonical, os.X_OK))

        for net in ("ethernet", "nvlink"):
            link = REPO_ROOT / net / "bringup" / "bringup.py"
            self.assertTrue(link.is_symlink(), f"{link} must be a relative symlink")
            self.assertEqual(os.readlink(link), "../../infiniband/bringup/bringup.py")
            self.assertEqual(link.resolve(strict=True), canonical.resolve(strict=True))

    def test_help_zero_side_effects_across_all_three_entrypoints(self) -> None:
        entrypoints = (
            REPO_ROOT / "infiniband" / "bringup" / "bringup.py",
            REPO_ROOT / "ethernet" / "bringup" / "bringup.py",
            REPO_ROOT / "nvlink" / "bringup" / "bringup.py",
        )
        with tempfile.TemporaryDirectory(prefix="bu-help-") as tmp:
            caller_cwd = Path(tmp).resolve()
            for entry in entrypoints:
                for flag in ("--help", "-h"):
                    res = subprocess.run(
                        [sys.executable, "-B", str(entry), flag],
                        cwd=caller_cwd,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, f"{entry} {flag}: {res.stderr}")
                    self.assertIn("usage:", res.stdout.casefold())
                    self.assertNotIn("--verbose", res.stdout)
                    self.assertEqual(list(caller_cwd.iterdir()), [])

    def test_rejects_verbose_abbreviations_and_legacy_flags(self) -> None:
        for bad_argv in (
            ["-v"],
            ["--verbose"],
            ["--stat"],
            ["--proj", "/tmp"],
            ["--config", "patch"],
            ["--type", "ib"],
            ["--force"],
            ["--plan", "--apply"],
            ["--plan", "--status"],
            ["--status", "--yes"],
            ["--plan", "--watch"],
        ):
            with self.subTest(bad_argv=bad_argv):
                stderr_buf = io.StringIO()
                old_err = sys.stderr
                try:
                    sys.stderr = stderr_buf
                    rc = bringup_cli.run_bringup(
                        bad_argv,
                        entry_path=REPO_ROOT / "infiniband" / "bringup" / "bringup.py",
                    )
                finally:
                    sys.stderr = old_err
                self.assertEqual(rc, 2)

    def test_ethernet_and_nvlink_symlinks_route_and_fail_cleanly(self) -> None:
        for net_dir, expected_word in (("ethernet", "ethernet"), ("nvlink", "nvlink")):
            link = REPO_ROOT / net_dir / "bringup" / "bringup.py"
            res = subprocess.run(
                [sys.executable, "-B", str(link), "--status"],
                cwd=REPO_ROOT,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn(expected_word, res.stderr.casefold())
            self.assertIn("not yet implemented", res.stderr.casefold())

    def test_status_mode_readonly_live_events_and_corrupt_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-status-") as tmp:
            proj = Path(tmp) / "DAY0-Prepare" / "site-s1"
            proj.mkdir(parents=True)
            entry = REPO_ROOT / "infiniband" / "bringup" / "bringup.py"

            # 1. Uninitialized project: creates zero files/dirs.
            out_buf = io.StringIO()
            rc_uninit = bringup_cli._run_status_mode(proj, json_output=True, out_stream=out_buf)
            self.assertEqual(rc_uninit, 0)
            self.assertFalse((proj / "99-output-bringup").exists())
            parsed0 = json.loads(out_buf.getvalue())
            self.assertFalse(parsed0["initialized"])
            self.assertFalse(parsed0["running"])

            # 2. Active lock + partial-EOF events.jsonl.
            doc = bs.create_initial_device_state(
                ib_devices=["ib-sw-01"],
                ufm_devices=["ufm-01"],
                run_id="20261218-190000",
                now="2026-12-18T19:00:00Z",
            )
            doc = bs.update_stage_state(doc, "ib-sw-01", "initial_setup", "finished")
            doc = bs.update_stage_state(doc, "ib-sw-01", "os", "in-progress")
            bs.write_device_state(proj, doc)

            ev_dir = proj / "99-output-ib_nvl" / "bringup" / "xdr-upgrade-logs" / "run-01"
            ev_dir.mkdir(parents=True)
            (ev_dir / "events.jsonl").write_text(
                json.dumps({"hostname": "ib-sw-01", "component": "os", "event": "PROBING"})
                + "\n"
                + '{"hostname": "ib-sw-01", "truncated_partial_eof',
                encoding="utf-8",
            )

            with bs.acquire_bringup_lock(proj):
                res_live = subprocess.run(
                    [sys.executable, "-B", str(entry), "--project-dir", str(proj), "--status", "--json"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
            self.assertEqual(res_live.returncode, 0, res_live.stderr)
            live_doc = json.loads(res_live.stdout)
            self.assertTrue(live_doc["running"])
            self.assertEqual(live_doc["live_upgrade_events"]["ib-sw-01"], "os:PROBING")

            # 3. Corrupt device-state.json fails closed with exit 1 without deleting file.
            state_path = bs.device_state_path(proj)
            state_path.write_text("{broken-json\n", encoding="utf-8")
            res_bad = subprocess.run(
                [sys.executable, "-B", str(entry), "--project-dir", str(proj), "--status"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_bad.returncode, 1)
            self.assertTrue(state_path.is_file())


class FamilyAdapterDirectTests(unittest.TestCase):
    def test_command_builders_and_strict_credential_rules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-fam-cmd-") as tmp:
            root = Path(tmp) / "http"
            proj = root / "DAY0-Prepare" / "proj-a"
            proj.mkdir(parents=True)
            (proj / "p2p.xlsx").write_bytes(b"synthetic")
            rep = proj / "99-output-ib_nvl" / "bringup" / "xdr-initial-setup-logs" / "r.txt"

            init_cmd = ibsw_fam.build_initial_setup_command(
                http_root=root,
                project_dir=proj,
                devices=["ib-leaf-01", "ib-leaf-02"],
                apply=True,
                config_mode="replace",
                report_path=rep,
                credentials_fd=7,
                direct_access="ib-leaf-01",
                ignore_cable_check=True,
                connect_timeout=15,
            )
            self.assertIn("--inventory-checked", init_cmd)
            self.assertIn("--apply", init_cmd)
            self.assertIn("--yes", init_cmd)
            self.assertNotIn("--force", init_cmd)
            self.assertNotIn("--verbose", init_cmd)
            self.assertEqual(init_cmd[init_cmd.index("--config-mode") + 1], "replace")
            self.assertEqual(init_cmd[init_cmd.index("--credentials-fd") + 1], "7")

            for comp in ("os", "bios", "cpld"):
                upg_cmd = ibsw_fam.build_upgrade_command(
                    http_root=root,
                    project_dir=proj,
                    devices=["ib-leaf-01"],
                    apply=True,
                    component=comp,
                    credentials_fd=8,
                )
                self.assertIn(f"--{comp}", upg_cmd)
                self.assertIn("--upgrade", upg_cmd)
                self.assertIn("--inventory-checked", upg_cmd)
                self.assertNotIn("--skip-canary", upg_cmd)

            with self.assertRaises(ValueError):
                ibsw_fam.build_upgrade_command(
                    http_root=root, project_dir=proj, devices=["ib-leaf-01"], apply=True, component=None
                )

            col_cmd = ibsw_fam.build_collect_command(
                http_root=root, devices=["ib-leaf-01", "ufm-01"], wait_lock_seconds=1800, credentials_fd=9
            )
            self.assertEqual(
                col_cmd,
                [
                    "bash",
                    str(root / "infiniband" / "monitor" / "cron.sh"),
                    "--devices",
                    "ib-leaf-01,ufm-01",
                    "--wait-lock",
                    "1800",
                    "--credentials-fd",
                    "9",
                ],
            )

            # UFM credential rules: factory password allowed on check/config-upgrade (when distinct),
            # never included on ha-setup or ha-post-config!
            c_check = ufm_fam.build_ufm_credentials(
                command="check",
                ufm_root_password="secret-value",
                ufm_factory_password="placeholder",
            )
            self.assertIn("ufm_factory_password", c_check)
            c_same = ufm_fam.build_ufm_credentials(
                command="config-upgrade",
                ufm_root_password="secret-value",
                ufm_factory_password="secret-value",
            )
            self.assertNotIn("ufm_factory_password", c_same)
            for ha_cmd in ("ha-setup", "ha-post-config"):
                c_ha = ufm_fam.build_ufm_credentials(
                    command=ha_cmd,
                    ufm_root_password="secret-value",
                    ufm_factory_password="placeholder",
                )
                self.assertNotIn("ufm_factory_password", c_ha)

    def test_detached_child_new_session_devnull_stdin_and_pipe_fd_custody(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-detached-") as tmp:
            work = Path(tmp)
            probe_script = work / "probe_child.py"
            out_json = work / "probe_out.json"
            _write_executable(
                probe_script,
                textwrap.dedent(
                    """\
                    #!/usr/bin/env python3
                    import getpass, json, os, stat, sys
                    fd = int(sys.argv[1])
                    is_fifo = stat.S_ISFIFO(os.fstat(fd).st_mode)
                    raw = os.read(fd, 4096).decode("utf-8")
                    os.close(fd)
                    stdin_eof = (sys.stdin.read() == "")
                    tty_failed = False
                    try:
                        getpass.getpass("Prompt should fail fast without TTY: ")
                    except Exception:
                        tty_failed = True
                    report = {
                        "pid": os.getpid(),
                        "sid": os.getsid(0),
                        "fd_ge_3": fd >= 3,
                        "is_fifo": is_fifo,
                        "stdin_eof": stdin_eof,
                        "PayloadKeys": sorted(json.loads(raw).keys()),
                        "argv_clean": all("secret-value" not in a for a in sys.argv),
                        "env_clean": all("secret-value" not in v for v in os.environ.values()),
                        "tty_failed_or_eof": tty_failed or stdin_eof,
                    }
                    with open(sys.argv[2], "w", encoding="utf-8") as fh:
                        json.dump(report, fh)
                    """
                ),
            )
            console_log = work / "child.console.log"
            inv = ibsw_fam.run_detached_child(
                lambda fd: [sys.executable, "-B", str(probe_script), str(fd), str(out_json)],
                cwd=work,
                console_log=console_log,
                credentials_payload={"switch_password": "secret-value"},
                timeout=10.0,
            )
            self.assertEqual(inv.returncode, 0)
            self.assertNotIn("secret-value", " ".join(inv.argv))
            self.assertNotIn("secret-value", console_log.read_text(encoding="utf-8"))
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["pid"], data["sid"])
            self.assertTrue(data["fd_ge_3"])
            self.assertTrue(data["is_fifo"])
            self.assertTrue(data["stdin_eof"])
            self.assertEqual(data["PayloadKeys"], ["switch_password"])
            self.assertTrue(data["argv_clean"])
            self.assertTrue(data["env_clean"])

    def test_structured_classifications_ibsw_and_ufm(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-classify-") as tmp:
            base = Path(tmp)

            # 1. IBSW initial-setup: exit 75 lock busy vs structured summary.json
            clog_busy = base / "init_busy.log"
            clog_busy.write_text("ALREADY_RUNNING: runtime guard held\n", encoding="utf-8")
            b_busy = ibsw_fam.classify_initial_setup_run(
                requested_devices=["ib-01"],
                returncode=75,
                console_log=clog_busy,
                report_path=base / "rep.txt",
                apply=True,
            )
            self.assertTrue(b_busy.lock_busy)
            self.assertEqual(b_busy.outcomes["ib-01"].disposition, ibsw_fam.DISPOSITION_DEFERRED)

            s_dir = base / "devices-run1"
            s_dir.mkdir()
            summary_path = s_dir / "summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "records": {
                            "ib-ok": {
                                "hostname": "ib-ok",
                                "outcome": "ALREADY_CONFIGURED",
                                "category": "CHECKED_EXISTING_CONFIGURATION",
                                "verified_complete": True,
                                "needs_change": False,
                                "existing_configuration": ["hostname", "eth0"],
                                "ztp": {"status": "success"},
                            },
                            "ib-hk": {
                                "hostname": "ib-hk",
                                "outcome": "CHECK_ONLY",
                                "category": "CHECKED_HOST_KEY_REFRESH_PENDING",
                            },
                            "ib-conflict": {
                                "hostname": "ib-conflict",
                                "outcome": "CHECK_ONLY",
                                "category": "BLOCKED_NETWORK_CONFLICT",
                                "conflicts": ["eth0_ip mismatch"],
                            },
                            "ib-jump-down": {
                                "hostname": "ib-jump-down",
                                "outcome": "FAILED",
                                "category": "FAILED_OOB_JUMP_UNREACHABLE",
                                "writes_attempted": False,
                            },
                            "ib-jump-midwrite": {
                                "hostname": "ib-jump-midwrite",
                                "outcome": "FAILED",
                                "category": "FAILED_OOB_JUMP_UNREACHABLE",
                                "writes_attempted": True,
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            clog_init = base / "init_ok.log"
            clog_init.write_text(f"Structured results: {summary_path}\n", encoding="utf-8")

            pre_b = ibsw_fam.classify_initial_setup_run(
                requested_devices=["ib-ok", "ib-hk", "ib-conflict", "ib-jump-down"],
                returncode=2,
                console_log=clog_init,
                report_path=base / "rep.txt",
                apply=False,
                config_mode="patch",
            )
            self.assertFalse(pre_b.channel_input_error)
            self.assertEqual(pre_b.outcomes["ib-ok"].disposition, ibsw_fam.DISPOSITION_FINISHED)
            self.assertIn("ZTP provisioned", pre_b.outcomes["ib-ok"].reason)
            self.assertEqual(pre_b.outcomes["ib-hk"].disposition, ibsw_fam.DISPOSITION_READY)
            self.assertEqual(pre_b.outcomes["ib-conflict"].disposition, ibsw_fam.DISPOSITION_MANUAL)
            self.assertEqual(pre_b.outcomes["ib-jump-down"].disposition, ibsw_fam.DISPOSITION_NOT_READY)

            # In replace mode, conflicts do not block initial_setup precheck.
            rep_b = ibsw_fam.classify_initial_setup_run(
                requested_devices=["ib-ok"],
                returncode=0,
                console_log=clog_init,
                report_path=base / "rep.txt",
                apply=False,
                config_mode="replace",
            )
            self.assertEqual(rep_b.outcomes["ib-ok"].disposition, ibsw_fam.DISPOSITION_READY)

            app_b = ibsw_fam.classify_initial_setup_run(
                requested_devices=["ib-hk", "ib-jump-down", "ib-jump-midwrite"],
                returncode=2,
                console_log=clog_init,
                report_path=base / "rep.txt",
                apply=True,
            )
            self.assertEqual(app_b.outcomes["ib-hk"].disposition, ibsw_fam.DISPOSITION_MANUAL)
            self.assertEqual(app_b.outcomes["ib-jump-down"].disposition, ibsw_fam.DISPOSITION_NOT_READY)
            self.assertEqual(app_b.outcomes["ib-jump-midwrite"].disposition, ibsw_fam.DISPOSITION_RETRYABLE)

            # 2. UFM HA subcommand selection & paired HA failure propagation
            self.assertEqual(ufm_fam.select_ufm_ha_subcommand("SKIPPED"), "skip")
            self.assertEqual(ufm_fam.select_ufm_ha_subcommand("WOULD_CHANGE"), "ha-setup")
            self.assertEqual(ufm_fam.select_ufm_ha_subcommand("OK"), "ha-post-config")
            self.assertEqual(ufm_fam.select_ufm_ha_subcommand("MISMATCH"), "manual")
            self.assertEqual(ufm_fam.select_ufm_ha_subcommand("UNHEALTHY"), "manual")
            self.assertEqual(ufm_fam.select_ufm_ha_subcommand("UNKNOWN"), "manual")

            ufm_logs = base / "ufm-logs"
            ha_run = ufm_logs / "20261218-ha-setup"
            ha_run.mkdir(parents=True)
            (ha_run / "result.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {"hostname": "ufm-01", "status": "HA_CONFIGURED", "detail": "ok"},
                            {"hostname": "ufm-02", "status": "HA_SYNC_FAILED", "detail": "drbd timeout"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            clog_ha = base / "ha.log"
            clog_ha.write_text(f"运行目录: {ha_run}\n", encoding="utf-8")
            ha_b = ufm_fam.classify_ufm_ha_run(
                requested_nodes=["ufm-01", "ufm-02"],
                subcommand="ha-setup",
                returncode=1,
                console_log=clog_ha,
                logs_dir=ufm_logs,
            )
            self.assertEqual(ha_b.outcomes["ufm-01"].disposition, ufm_fam.DISPOSITION_MANUAL)
            self.assertEqual(ha_b.outcomes["ufm-02"].disposition, ufm_fam.DISPOSITION_MANUAL)


def _setup_synthetic_http_tree(base: Path, *, behavior_file: Path, calls_jsonl: Path) -> Path:
    """Create an isolated HTTP tree linking real bringup.py/tools and controlled child entries."""
    http_root = base / "http-tree"
    (http_root / "DAY0-Prepare").mkdir(parents=True)
    (http_root / "tools").symlink_to(REPO_ROOT / "tools", target_is_directory=True)

    bu_dir = http_root / "infiniband" / "bringup"
    bu_dir.mkdir(parents=True)
    sh_target = REPO_ROOT / "infiniband" / "bringup" / "bringup.py"
    (bu_dir / "bringup.py").write_bytes(sh_target.read_bytes())
    os.chmod(bu_dir / "bringup.py", 0o755)
    for net in ("ethernet", "nvlink"):
        ldir = http_root / net / "bringup"
        ldir.mkdir(parents=True)
        (ldir / "bringup.py").symlink_to("../../infiniband/bringup/bringup.py")

    common_preamble = f"""\
import json, os, stat, sys
from pathlib import Path
BEHAVIOR = json.loads(Path({str(behavior_file)!r}).read_text(encoding="utf-8"))
CALLS_PATH = Path({str(calls_jsonl)!r})

def read_pipe_fd(argv):
    if "--credentials-fd" not in argv:
        return None
    fd = int(argv[argv.index("--credentials-fd") + 1])
    assert fd >= 3 and stat.S_ISFIFO(os.fstat(fd).st_mode)
    raw = os.read(fd, 65536).decode("utf-8")
    os.close(fd)
    return json.loads(raw)

def record_call(script_id, argv, cred_keys):
    assert sys.stdin.read() == ""
    row = {{"script": script_id, "argv": argv, "cred_keys": sorted(cred_keys or []), "cwd": os.getcwd()}}
    with CALLS_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\\n")
    with CALLS_PATH.open("r", encoding="utf-8") as fh:
        return sum(1 for _ in fh)
"""

    # 1. Controlled initial-setup.py
    _write_executable(
        bu_dir / "xdr-initial-setup" / "initial-setup.py",
        "#!/usr/bin/env python3\n"
        + common_preamble
        + textwrap.dedent(
            """\
            argv = sys.argv[1:]
            creds = read_pipe_fd(argv)
            call_no = record_call("initial-setup", argv, creds.keys() if creds else [])
            apply = "--apply" in argv
            cfg_mode = argv[argv.index("--config-mode") + 1]
            devs = argv[argv.index("--devices") + 1].split(",")
            rep = Path(argv[argv.index("--report") + 1])
            sdir = rep.parent / f"devices-{call_no}"
            sdir.mkdir(parents=True, exist_ok=True)
            beh = BEHAVIOR.get("initial_setup", {})
            if beh.get("lock_busy"):
                sys.stderr.write("ALREADY_RUNNING: runtime lock held\\n")
                raise SystemExit(75)
            records = {}
            for idx, h in enumerate(devs):
                spec = beh.get("Apply" if apply else "Check", {}).get(h, {})
                if isinstance(spec, list):
                    used = sum(
                        1 for line in CALLS_PATH.read_text(encoding="utf-8").splitlines()
                        if json.loads(line)["script"] == "initial-setup"
                        and ("--apply" in json.loads(line)["argv"]) == apply
                        and h in json.loads(line)["argv"][json.loads(line)["argv"].index("--devices") + 1].split(",")
                    )
                    spec = spec[min(used - 1, len(spec) - 1)]
                if apply:
                    records[h] = {
                        "hostname": h,
                        "outcome": spec.get("outcome", "CONFIGURED"),
                        "category": spec.get("category", "CHECKED_AND_CONFIGURED"),
                        "verified_complete": spec.get("verified_complete", True),
                        "conflicts": spec.get("conflicts", []),
                        "writes_attempted": spec.get("writes_attempted", True),
                    }
                else:
                    records[h] = {
                        "hostname": h,
                        "outcome": spec.get("outcome", "CHECK_ONLY"),
                        "category": spec.get("category", "CHECKED_NEEDS_CONFIGURATION"),
                        "verified_complete": spec.get("verified_complete", False),
                        "needs_change": spec.get("needs_change", True),
                        "conflicts": spec.get("conflicts", []),
                    }
            spath = sdir / "summary.json"
            spath.write_text(json.dumps({"records": records, "config_mode": cfg_mode}), encoding="utf-8")
            print(f"Structured results: {spath}")
            raise SystemExit(0)
            """
        ),
    )

    # 2. Controlled upgrade.py
    _write_executable(
        bu_dir / "xdr-upgrade" / "upgrade.py",
        "#!/usr/bin/env python3\n"
        + common_preamble
        + textwrap.dedent(
            """\
            argv = sys.argv[1:]
            creds = read_pipe_fd(argv)
            assert creds and "switch_password" in creds
            call_no = record_call("upgrade", argv, creds.keys())
            proj = Path(argv[argv.index("--project") + 1])
            devs = argv[argv.index("--devices") + 1].split(",")
            apply = "--upgrade" in argv
            comp = next((c for c in ("os", "bios", "cpld") if f"--{c}" in argv), "plan")
            beh = BEHAVIOR.get("upgrade", {})
            key_stage = comp if apply else "plan"
            stage_beh = beh.get(key_stage, {})
            prev_calls = [
                json.loads(line) for line in CALLS_PATH.read_text(encoding="utf-8").splitlines()
                if json.loads(line)["script"] == "upgrade"
                and ((f"--{comp}" in json.loads(line)["argv"] and "--upgrade" in json.loads(line)["argv"]) if apply else ("--plan" in json.loads(line)["argv"]))
            ]
            call_idx = len(prev_calls) - 1
            if stage_beh.get("lock_busy_indices") and call_idx in stage_beh["lock_busy_indices"]:
                sys.stderr.write("ALREADY_RUNNING: /tmp/http-ib-bringup.runtime.lock\\n")
                raise SystemExit(75)
            rdir = proj / "99-output-ib_nvl" / "bringup" / "xdr-upgrade-logs" / f"run-{call_no}"
            rdir.mkdir(parents=True, exist_ok=True)
            rows = []
            for h in devs:
                h_spec = stage_beh.get(h, {})
                if isinstance(h_spec, list):
                    h_spec = h_spec[min(call_idx, len(h_spec) - 1)]
                if h_spec.get("lock_busy"):
                    sys.stderr.write("ALREADY_RUNNING: /tmp/http-ib-bringup.runtime.lock\\n")
                    raise SystemExit(75)
                cat = h_spec.get("category", "UPGRADED" if apply else "AT_TARGET")
                default_targets = {
                    "os": "25.03.2008",
                    "bios": "0ACQF_06.01.009",
                    "cpld": "CPLD000123_REV0400",
                }
                comps_out = h_spec.get("components", [
                    {"component": c, "current": "1.0", "target": default_targets.get(c, "2.0"), "result": "UPGRADED" if apply else cat}
                    for c in (("os", "bios", "cpld") if comp == "plan" else (comp,))
                ])
                rows.append({"hostname": h, "category": cat, "reason": h_spec.get("reason", ""), "components": comps_out, "performed": []})
            (rdir / "run-report.json").write_text(
                json.dumps({"family": "ib", "run_id": f"r{call_no}", "hold": None, "devices": rows, "password_rejected_by": []}),
                encoding="utf-8",
            )
            print(f"[RUN] evidence: {rdir}")
            raise SystemExit(0)
            """
        ),
    )

    # 3. Controlled ufm-setup-upgrade.py
    _write_executable(
        bu_dir / "ufm-setup-upgrade" / "ufm-setup-upgrade.py",
        "#!/usr/bin/env python3\n"
        + common_preamble
        + textwrap.dedent(
            """\
            argv = sys.argv[1:]
            creds = read_pipe_fd(argv)
            assert creds and "ufm_root_password" in creds
            subcmd = next(c for c in ("check", "config-upgrade", "ha-setup", "ha-post-config") if c in argv)
            if subcmd in ("ha-setup", "ha-post-config"):
                assert "ufm_factory_password" not in creds
            call_no = record_call(f"ufm:{subcmd}", argv, creds.keys())
            in_dir = Path(argv[argv.index("--input-dir") + 1]) if "--input-dir" in argv else Path.cwd()
            nodes = argv[argv.index("--node") + 1].split(",") if "--node" in argv else BEHAVIOR.get("ufm_pair", ["ufm-01", "ufm-02"])
            rdir = in_dir / "ufm-setup-upgrade-logs" / f"20261218-{subcmd}-{call_no}"
            rdir.mkdir(parents=True, exist_ok=True)
            ubeh = BEHAVIOR.get("ufm", {}).get(subcmd, {})
            out_nodes = []
            for h in nodes:
                nspec = ubeh.get(h, {})
                if subcmd == "check":
                    ha_out = nspec.get("ha_outcome", ubeh.get("ha_outcome", "WOULD_CHANGE"))
                    steps = [{"step": "ha_config", "outcome": ha_out, "detail": "ha check"}] if len(nodes) == 2 else []
                    out_nodes.append({
                        "hostname": h,
                        "status": nspec.get("status", "NEEDS_CONFIGURATION"),
                        "detail": nspec.get("detail", "needs setup"),
                        "phases": {
                            "config": {"status": nspec.get("cfg_status", "WOULD_CHANGE"), "reason": "cfg"},
                            "upgrade": {"status": nspec.get("upg_status", "WOULD_CHANGE"), "reason": "upg"},
                        },
                        "steps": steps,
                        "facts": {},
                    })
                elif subcmd == "config-upgrade":
                    out_nodes.append({
                        "hostname": h,
                        "status": nspec.get("status", "UPGRADED"),
                        "detail": "done",
                        "phases": {
                            "config": {"status": nspec.get("cfg_status", "DONE"), "reason": "configured"},
                            "upgrade": {"status": nspec.get("upg_status", "DONE"), "reason": "upgraded"},
                        },
                        "steps": [],
                        "facts": {},
                    })
                else:
                    out_nodes.append({"hostname": h, "status": nspec.get("status", "HA_CONFIGURED"), "detail": "ha active"})
            (rdir / "result.json").write_text(json.dumps({"nodes": out_nodes, "input_sha256": {"ib_csv": "abc"}}), encoding="utf-8")
            print(f"运行目录: {rdir}")
            raise SystemExit(0)
            """
        ),
    )

    # 4. Controlled infiniband/monitor/cron.sh
    _write_executable(
        http_root / "infiniband" / "monitor" / "_cron_impl.py",
        "#!/usr/bin/env python3\n"
        + common_preamble
        + textwrap.dedent(
            """\
            argv = sys.argv[1:]
            creds = read_pipe_fd(argv)
            record_call("cron.sh", argv, creds.keys() if creds else [])
            devs = argv[argv.index("--devices") + 1].split(",")
            failed = BEHAVIOR.get("collect_failed", [])
            payload = {
                "schema_version": 1,
                "task": "switch_collection",
                "state": "partial" if failed else "success",
                "planned": len(devs),
                "succeeded": len(devs) - len(failed),
                "failed_count": len(failed),
                "failed_devices": failed,
            }
            print("[HTTP_ZTP_TASK_RESULT] " + json.dumps(payload, separators=(",", ":")))
            """
        ),
    )
    _write_executable(
        http_root / "infiniband" / "monitor" / "cron.sh",
        f'#!/usr/bin/env bash\nexec "{sys.executable}" -B "$(dirname "$0")/_cron_impl.py" "$@"\n',
    )
    return http_root


def _write_project_inputs(
    proj: Path,
    *,
    ib_rows: list[str],
    master_extra_rows: list[str] | None = None,
    include_upgrade_policy: bool = True,
) -> None:
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "p2p.xlsx").write_bytes(b"synthetic-p2p")
    ib_text = CSV_HEADER + "".join(r + "\n" for r in ib_rows)
    master_rows = [
        r.replace(",eth_jump,", ",eth,") for r in ib_rows
    ] + list(master_extra_rows or [])
    master_text = CSV_HEADER + "".join(r + "\n" for r in master_rows)
    (proj / "ib.csv").write_text(ib_text, encoding="utf-8")
    (proj / "02-devices_config.csv").write_text(master_text, encoding="utf-8")

    global_doc: dict[str, object] = {
        "schema_version": 2,
        "common": {"mgmt": {"http": {"status": "enabled", "address": "192.0.2.250", "port": 80, "http_root": str(proj.parents[1])}}},
        "switches": [
            {
                "ib": {
                    "version": "25-03-2008",
                    **(
                        {
                            "upgrade": {
                                "package_dir": str(proj),
                                "packages": {
                                    "os": {"sub_dir": "image", "files": [{"file": "nvos-25.03.2008.bin", "version": "25.03.2008"}]},
                                    "bios": {"auto_update": True, "version": "0ACQF_06.01.009"},
                                    "cpld": {
                                        "sub_dir": "firmware",
                                        "burn": {"file": "FUI1_BURN_CPLD000123_REV0400.vme"},
                                        "refresh": {"file": "FUI1_REFRESH_CPLD000123_REV0400.vme"},
                                    },
                                },
                            }
                        }
                        if include_upgrade_policy
                        else {}
                    ),
                }
            }
        ],
    }
    (proj / "01-global.yaml").write_text(json.dumps(global_doc, indent=2) + "\n", encoding="utf-8")


class BringupEndToEndWorkflowTests(unittest.TestCase):
    def _open_cred_fd(self, payload: dict[str, object]) -> int:
        return ibsw_fam.open_credentials_pipe(payload)

    def test_p1_bringup_lock_busy_exits_75_and_inventory_subset_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-p1-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text("{}", encoding="utf-8")
            calls_file.write_text("", encoding="utf-8")
            http_root = _setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-p1"
            _write_project_inputs(
                proj,
                ib_rows=[
                    "ib-leaf-01,ib,tpl,192.0.2.11,24,192.0.2.1,02:00:00:00:01:11",
                    "oob-leaf-01,eth_jump,tpl,192.0.2.201,24,192.0.2.1,02:00:00:00:02:01",
                ],
            )
            entry = http_root / "infiniband" / "bringup" / "bringup.py"

            # 1. Hold .bringup.lock -> bringup.py subprocess exits 75 immediately before P2/P3.
            with bs.acquire_bringup_lock(proj):
                rfd = self._open_cred_fd({"ib_target_password": "secret-value"})
                try:
                    res_busy = subprocess.run(
                        [
                            sys.executable, "-B", str(entry),
                            "--project-dir", str(proj),
                            "--apply", "--yes",
                            "--credentials-fd", str(rfd),
                        ],
                        stdin=subprocess.DEVNULL,
                        pass_fds=(rfd,),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                finally:
                    os.close(rfd)
            self.assertEqual(res_busy.returncode, 75, res_busy.stderr)
            self.assertIn("ALREADY_RUNNING", res_busy.stderr)
            self.assertEqual(calls_file.read_text(encoding="utf-8"), "")

            # 2. Inventory mismatch between ib.csv and 02-devices_config.csv -> exits 2 with zero child calls.
            (proj / "ib.csv").write_text(
                CSV_HEADER + "ib-leaf-01,ib,tpl,192.0.2.99,24,192.0.2.1,02:00:00:00:01:11\n",
                encoding="utf-8",
            )
            rfd2 = self._open_cred_fd({"ib_target_password": "secret-value"})
            rc_mis = bringup_cli.run_bringup(
                ["--project-dir", str(proj), "--plan", "--credentials-fd", str(rfd2)],
                entry_path=entry,
                http_root=http_root,
            )
            self.assertEqual(rc_mis, 2)
            self.assertEqual(calls_file.read_text(encoding="utf-8"), "")

    def test_end_to_end_parallel_ibsw_and_two_node_ufm_ha_workflow_via_subprocess(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-e2e-ha-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text(
                json.dumps({"ufm_pair": ["site-ufm01", "site-ufm02"]}),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            http_root = _setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-ha"
            _write_project_inputs(
                proj,
                ib_rows=[
                    "ib-leaf-01,ib,tpl,192.0.2.11,24,192.0.2.1,02:00:00:00:01:11",
                    "ib-leaf-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:01:12",
                    "site-ufm02,server_ufm,tpl,192.0.2.32,24,192.0.2.1,02:00:00:00:01:32",
                    "site-ufm01,server_ufm,tpl,192.0.2.31,24,192.0.2.1,02:00:00:00:01:31",
                    "oob-jump-01,eth_jump,tpl,192.0.2.201,24,192.0.2.1,02:00:00:00:02:01",
                ],
            )
            entry = http_root / "infiniband" / "bringup" / "bringup.py"
            rfd = self._open_cred_fd(
                {
                    "ib_target_password": "secret-value",
                    "nvos_initial_password": "placeholder",
                    "ufm_root_password": "secret-value",
                    "ufm_factory_password": "placeholder",
                    "jump_passwords": {"oob-jump-01": "secret-value"},
                }
            )
            try:
                res = subprocess.run(
                    [
                        sys.executable, "-B", str(entry),
                        "--project-dir", str(proj),
                        "--apply", "--yes", "--json",
                        "--credentials-fd", str(rfd),
                    ],
                    stdin=subprocess.DEVNULL,
                    pass_fds=(rfd,),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            finally:
                os.close(rfd)

            self.assertEqual(res.returncode, 0, res.stderr)
            report = json.loads(res.stdout)
            self.assertEqual(
                sorted(report["completed"]),
                ["ib-leaf-01", "ib-leaf-02", "site-ufm01", "site-ufm02"],
            )
            self.assertEqual(report["incomplete"], [])
            self.assertEqual(report["manual_required"], [])

            calls = [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
            scripts_called = [c["script"] for c in calls]
            # Verify IB order: initial-setup (check) -> initial-setup (--apply) -> --os -> --bios -> --cpld
            ib_calls = [c for c in calls if c["script"] in {"initial-setup", "upgrade"}]
            self.assertEqual(
                [
                    ("apply" if "--apply" in c["argv"] else "check")
                    if c["script"] == "initial-setup"
                    else next(x for x in ("--os", "--bios", "--cpld", "--plan") if x in c["argv"])
                    for c in ib_calls
                ],
                ["check", "apply", "--os", "--bios", "--cpld"],
            )
            # Verify UFM order: check -> config-upgrade -> ha-setup -> cron.sh
            ufm_calls = [c["script"] for c in calls if c["script"].startswith("ufm:")]
            self.assertEqual(ufm_calls, ["ufm:check", "ufm:config-upgrade", "ufm:ha-setup"])
            ha_call = next(c for c in calls if c["script"] == "ufm:ha-setup")
            self.assertNotIn("ufm_factory_password", ha_call["cred_keys"])
            self.assertEqual(scripts_called[-1], "cron.sh")

            # Verify persisted device-state.json mode 0600 and zero secrets in output tree.
            state_file = bs.device_state_path(proj)
            self.assertEqual(stat.S_IMODE(state_file.lstat().st_mode), 0o600)
            for out_file in (proj / "99-output-bringup").rglob("*"):
                if out_file.is_file():
                    content = out_file.read_text(encoding="utf-8", errors="replace")
                    self.assertNotIn("secret-value", content)
                    self.assertNotIn("placeholder", content)

    def test_single_node_ufm_skips_ha_and_completes_collection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-solo-ufm-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text("{}", encoding="utf-8")
            calls_file.write_text("", encoding="utf-8")
            http_root = _setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-solo"
            _write_project_inputs(
                proj,
                ib_rows=["ufm-solo-01,server_ufm,tpl,192.0.2.41,24,192.0.2.1,02:00:00:00:01:41"],
                include_upgrade_policy=False,
            )
            rfd = self._open_cred_fd({"ufm_root_password": "secret-value"})
            rc = bringup_cli.run_bringup(
                ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(rfd)],
                entry_path=http_root / "infiniband" / "bringup" / "bringup.py",
                http_root=http_root,
                short_retry_seconds=0.0,
            )
            self.assertEqual(rc, 0)
            calls = [json.loads(line)["script"] for line in calls_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(calls, ["ufm:check", "ufm:config-upgrade", "cron.sh"])
            doc = bs.load_device_state(proj)
            assert doc is not None
            self.assertEqual(doc["ufm_cluster"]["mode"], "single")
            self.assertEqual(doc["devices"]["ufm-solo-01"]["stages"]["ha"]["state"], "finished")
            self.assertEqual(doc["devices"]["ufm-solo-01"]["stages"]["collect"]["state"], "finished")

    def test_y21_1_transient_short_retry_exit_75_deferral_manual_isolation_and_resume(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-y21-resume-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text(
                json.dumps(
                    {
                        "initial_setup": {
                            "Check": {
                                "ib-sw-03": {
                                    "outcome": "CHECK_ONLY",
                                    "category": "BLOCKED_NETWORK_CONFLICT",
                                    "conflicts": ["eth0_ip conflict"],
                                }
                            }
                        },
                        "upgrade": {
                            "os": {
                                "ib-sw-01": [
                                    {"category": "FAILED", "reason": "transient transfer error"},
                                    {"category": "UPGRADED"},
                                ],
                                "ib-sw-02": [
                                    {"category": "FAILED", "reason": "transient transfer error"},
                                    {"category": "FAILED", "reason": "still transferring"},
                                ],
                            },
                            "bios": {
                                "lock_busy_indices": [0],
                                "ib-sw-01": {"category": "UPGRADED"},
                            },
                            "cpld": {
                                "ib-sw-01": {"category": "UPGRADED"},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            http_root = _setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-r1"
            _write_project_inputs(
                proj,
                ib_rows=[
                    "ib-sw-01,ib,tpl,192.0.2.11,24,192.0.2.1,02:00:00:00:01:11",
                    "ib-sw-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:01:12",
                    "ib-sw-03,ib,tpl,192.0.2.13,24,192.0.2.1,02:00:00:00:01:13",
                ],
            )
            now_ref = [1_766_000_000.0]
            rfd1 = self._open_cred_fd({"ib_target_password": "secret-value"})
            rc1 = bringup_cli.run_bringup(
                ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(rfd1)],
                entry_path=http_root / "infiniband" / "bringup" / "bringup.py",
                http_root=http_root,
                clock_fn=lambda: now_ref[0],
                sleep_fn=lambda s: now_ref.__setitem__(0, now_ref[0] + s),
                short_retry_seconds=0.01,
            )
            self.assertEqual(rc1, 1)
            doc1 = bs.load_device_state(proj)
            assert doc1 is not None
            # ib-sw-01 recovered on 1 short retry (and recovered from 1 bios exit 75 deferral) and completed all stages + collection!
            self.assertTrue(bs.is_device_completed(doc1["devices"]["ib-sw-01"]))
            self.assertEqual(doc1["devices"]["ib-sw-01"]["stages"]["bios"]["attempts"], 0)
            # ib-sw-02 failed os twice -> stays ready with backoff next_at (attempts=2, NOT manual!)
            self.assertEqual(doc1["devices"]["ib-sw-02"]["stages"]["os"]["state"], "ready")
            self.assertEqual(doc1["devices"]["ib-sw-02"]["stages"]["os"]["attempts"], 2)
            self.assertIsNotNone(doc1["devices"]["ib-sw-02"]["stages"]["os"]["next_at"])
            # ib-sw-03 halted in manual at initial_setup
            self.assertEqual(doc1["devices"]["ib-sw-03"]["stages"]["initial_setup"]["state"], "manual")

            # Operator resolves conflict on ib-sw-03 and transient issue clears on ib-sw-02; advance clock past 35m backoff.
            now_ref[0] += 2400.0
            beh_file.write_text(
                json.dumps(
                    {
                        "initial_setup": {
                            "Check": {
                                "ib-sw-01": {"outcome": "ALREADY_CONFIGURED", "category": "CHECKED_EXISTING_CONFIGURATION", "verified_complete": True, "needs_change": False},
                                "ib-sw-02": {"outcome": "ALREADY_CONFIGURED", "category": "CHECKED_EXISTING_CONFIGURATION", "verified_complete": True, "needs_change": False},
                                "ib-sw-03": {"outcome": "CHECK_ONLY", "category": "CHECKED_NEEDS_CONFIGURATION"},
                            }
                        },
                        "upgrade": {
                            "plan": {
                                "ib-sw-01": {"category": "AT_TARGET"},
                                "ib-sw-02": {
                                    "category": "NOT_EXECUTED",
                                    "components": [
                                        {"component": "os", "result": "NOT_EXECUTED"},
                                        {"component": "bios", "result": "NOT_EXECUTED"},
                                        {"component": "cpld", "result": "NOT_EXECUTED"},
                                    ],
                                },
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            rfd2 = self._open_cred_fd({"ib_target_password": "secret-value"})
            rc2 = bringup_cli.run_bringup(
                ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(rfd2)],
                entry_path=http_root / "infiniband" / "bringup" / "bringup.py",
                http_root=http_root,
                clock_fn=lambda: now_ref[0],
                sleep_fn=lambda s: now_ref.__setitem__(0, now_ref[0] + s),
                short_retry_seconds=0.01,
            )
            self.assertEqual(rc2, 0)
            doc2 = bs.load_device_state(proj)
            assert doc2 is not None
            for host in ("ib-sw-01", "ib-sw-02", "ib-sw-03"):
                self.assertTrue(bs.is_device_completed(doc2["devices"][host]))

            # Verify ib-sw-01 was NOT re-applied, re-upgraded, or re-collected in Run 2!
            r2_calls = [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
            for c in r2_calls:
                if c["script"] == "initial-setup" and "--apply" in c["argv"]:
                    self.assertEqual(c["argv"][c["argv"].index("--devices") + 1], "ib-sw-03")
                if c["script"] == "cron.sh":
                    self.assertEqual(c["argv"][c["argv"].index("--devices") + 1], "ib-sw-02,ib-sw-03")

    def test_persistent_exit_75_child_deferral_keeps_zero_attempts_and_never_marks_manual(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-exit75-defer-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text(
                json.dumps(
                    {
                        "upgrade": {
                            "os": {
                                "lock_busy_indices": [0, 1],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            http_root = _setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-75"
            _write_project_inputs(
                proj,
                ib_rows=["ib-sw-75,ib,tpl,192.0.2.75,24,192.0.2.1,02:00:00:00:01:75"],
            )
            now_ref = [1_766_200_000.0]
            rfd = self._open_cred_fd({"ib_target_password": "secret-value"})
            rc = bringup_cli.run_bringup(
                ["--project-dir", str(proj), "--apply", "--yes", "--json", "--credentials-fd", str(rfd)],
                entry_path=http_root / "infiniband" / "bringup" / "bringup.py",
                http_root=http_root,
                clock_fn=lambda: now_ref[0],
                sleep_fn=lambda s: now_ref.__setitem__(0, now_ref[0] + s),
                short_retry_seconds=0.01,
            )
            self.assertEqual(rc, 1)
            doc = bs.load_device_state(proj)
            assert doc is not None
            os_stage = doc["devices"]["ib-sw-75"]["stages"]["os"]
            self.assertEqual(os_stage["state"], "ready")
            self.assertEqual(os_stage["attempts"], 0)
            self.assertIn("deferred", os_stage["reason"])
            self.assertIsNotNone(os_stage["next_at"])

    def test_deployed_patch_zero_writes_and_watch_polling_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bu-deployed-watch-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"

            # Part A: Deployed environment under default patch -> 0 apply/upgrade/config-upgrade calls, 1 cron.sh!
            beh_file.write_text(
                json.dumps(
                    {
                        "initial_setup": {
                            "Check": {
                                "ib-dep-01": {
                                    "outcome": "ALREADY_CONFIGURED",
                                    "category": "CHECKED_EXISTING_CONFIGURATION",
                                    "verified_complete": True,
                                    "needs_change": False,
                                }
                            }
                        },
                        "upgrade": {"plan": {"ib-dep-01": {"category": "AT_TARGET"}}},
                        "ufm": {
                            "check": {
                                "ha_outcome": "SKIPPED",
                                "ufm-01": {"status": "COMPLIANT", "cfg_status": "DONE", "upg_status": "NOT_NEEDED"},
                                "ufm-02": {"status": "COMPLIANT", "cfg_status": "DONE", "upg_status": "NOT_NEEDED"},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            http_root = _setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj_dep = http_root / "DAY0-Prepare" / "proj-deployed"
            _write_project_inputs(
                proj_dep,
                ib_rows=[
                    "ib-dep-01,ib,tpl,192.0.2.11,24,192.0.2.1,02:00:00:00:01:11",
                    "ufm-01,server_ufm,tpl,192.0.2.31,24,192.0.2.1,02:00:00:00:01:31",
                    "ufm-02,server_ufm,tpl,192.0.2.32,24,192.0.2.1,02:00:00:00:01:32",
                ],
            )
            rfd = self._open_cred_fd({"ib_target_password": "secret-value", "ufm_root_password": "secret-value"})
            rc_dep = bringup_cli.run_bringup(
                ["--project-dir", str(proj_dep), "--apply", "--yes", "--credentials-fd", str(rfd)],
                entry_path=http_root / "infiniband" / "bringup" / "bringup.py",
                http_root=http_root,
            )
            self.assertEqual(rc_dep, 0)
            dep_calls = [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
            for c in dep_calls:
                self.assertNotIn("--apply", c["argv"])
                self.assertNotIn("--upgrade", c["argv"])
            self.assertEqual([c["script"] for c in dep_calls].count("cron.sh"), 1)

            # Part B: --watch polling brings an initially unreachable switch to completion.
            proj_watch = http_root / "DAY0-Prepare" / "proj-watch"
            _write_project_inputs(
                proj_watch,
                ib_rows=["ib-late-01,ib,tpl,192.0.2.51,24,192.0.2.1,02:00:00:00:01:51"],
            )
            beh_file.write_text(
                json.dumps(
                    {
                        "initial_setup": {
                            "Check": {
                                "ib-late-01": [
                                    {"outcome": "SKIPPED", "category": "SKIPPED_OOB_UNREACHABLE"},
                                    {"outcome": "CHECK_ONLY", "category": "CHECKED_NEEDS_CONFIGURATION"},
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            clock_val = [1_766_100_000.0]
            sleeps_recorded: list[float] = []

            def fake_sleep(seconds: float) -> None:
                sleeps_recorded.append(seconds)
                clock_val[0] += max(seconds, 1.0)

            rfd_w = self._open_cred_fd({"ib_target_password": "secret-value"})
            rc_watch = bringup_cli.run_bringup(
                ["--project-dir", str(proj_watch), "--apply", "--yes", "--watch", "--credentials-fd", str(rfd_w)],
                entry_path=http_root / "infiniband" / "bringup" / "bringup.py",
                http_root=http_root,
                clock_fn=lambda: clock_val[0],
                sleep_fn=fake_sleep,
                max_watch_rounds=5,
            )
            self.assertEqual(rc_watch, 0)
            self.assertTrue(any(s >= 1800 for s in sleeps_recorded))
            w_doc = bs.load_device_state(proj_watch)
            assert w_doc is not None
            self.assertTrue(bs.is_device_completed(w_doc["devices"]["ib-late-01"]))

    def test_real_ufm_script_cli_and_result_contract_via_bringup_plan(self) -> None:
        """Verify real bringup.py -> real ufm-setup-upgrade.py check CLI, pipe FD, and result.json contract."""
        import base64
        import struct
        from xml.sax.saxutils import escape
        import zipfile

        with tempfile.TemporaryDirectory(prefix="bu-real-ufm-") as tmp:
            proj = Path(tmp) / "proj-real-ufm"
            proj.mkdir(parents=True)
            main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
            p2p_rows = [
                ["Name", "Port", "Name", "Port"],
                ["ufm01", "8303", "oob-leaf01", "17"],
                ["ufm02", "8303", "oob-leaf01", "18"],
                ["ufm01", "8403", "ufm02", "8403"],
                ["ufm01", "BMC", "oob-leaf01", "19"],
                ["ufm02", "BMC", "oob-leaf01", "20"],
                ["ufm01", "IB0", "ib-leaf01", "1"],
                ["ufm02", "IB0", "ib-leaf01", "2"],
            ]
            sheet_body = "".join(
                f'<row r="{r}">'
                + "".join(
                    f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>'
                    for c, v in enumerate(row)
                )
                + "</row>"
                for r, row in enumerate(p2p_rows, 1)
            )
            with zipfile.ZipFile(proj / "p2p.xlsx", "w") as zf:
                zf.writestr(
                    "xl/workbook.xml",
                    f'<workbook xmlns="{main_ns}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                    '<sheets><sheet name="P2P" sheetId="1" r:id="rId1"/></sheets></workbook>',
                )
                zf.writestr(
                    "xl/_rels/workbook.xml.rels",
                    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
                )
                zf.writestr(
                    "xl/worksheets/sheet1.xml",
                    f'<worksheet xmlns="{main_ns}"><sheetData>{sheet_body}</sheetData></worksheet>',
                )

            # Runtime-computed dummy ssh-ed25519 pubkey (never stored as a literal in source).
            alg = b"ssh-ed25519"
            key_blob = struct.pack(">I", len(alg)) + alg + struct.pack(">I", 32) + bytes(range(32))
            pub_line = "ssh-ed25519 " + base64.b64encode(key_blob).decode("ascii") + " synthetic-test\n"
            pub_dir = proj / "publickey"
            pub_dir.mkdir()
            (pub_dir / "mgmt-server.pub").write_text(pub_line, encoding="utf-8")

            rows = [
                "oob-leaf01,eth_jump,NA,NA,NA,NA,02:00:00:00:02:10\n",
                "ufm01,server_ufm,NA,192.0.2.61,24,192.0.2.1,02:00:00:00:01:61\n",
                "ufm02,server_ufm,NA,192.0.2.62,24,192.0.2.1,02:00:00:00:01:62\n",
            ]
            ib_csv_content = CSV_HEADER + "".join(rows)
            master_csv_content = CSV_HEADER + "".join(r.replace(",eth_jump,", ",eth,") for r in rows)
            (proj / "ib.csv").write_text(ib_csv_content, encoding="utf-8")
            (proj / "02-devices_config.csv").write_text(master_csv_content, encoding="utf-8")
            (proj / "01-global.yaml").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "common": {
                            "switch": {
                                "system": {
                                    "dns": {"server": ["192.0.2.53"]},
                                    "ntp": {"server": ["192.0.2.123"]},
                                    "date-time": {"timezone": "Etc/UTC"},
                                }
                            },
                            "mgmt": {
                                "http": {
                                    "status": "enabled",
                                    "address": "198.51.100.250",
                                    "port": 8088,
                                    "http_root": str(REPO_ROOT),
                                }
                            },
                        },
                        "switches": [{"eth": {"system": {}}}],
                        "servers": [
                            {
                                "ufm": {
                                    "version": "2.6.1-8",
                                    "vip": "192.0.2.63",
                                    "interfaces": {
                                        "alias": {"eth0": "eno8303"},
                                        "primary": {
                                            "ipmi": {"address": "192.0.2.64/24"},
                                            "eno8403": "198.51.100.1/30",
                                            "ib0": "203.0.113.1/24",
                                        },
                                        "secondary": {
                                            "ipmi": {"address": "192.0.2.65/24"},
                                            "eno8403": "198.51.100.2/30",
                                            "ib0": "203.0.113.2/24",
                                        },
                                    },
                                }
                            }
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            rfd = self._open_cred_fd(
                {
                    "ufm_root_password": "secret-value",
                    "ufm_factory_password": "placeholder",
                }
            )
            out_buf = io.StringIO()
            old_out = sys.stdout
            try:
                sys.stdout = out_buf
                rc = bringup_cli.run_bringup(
                    [
                        "--project-dir", str(proj),
                        "--only", "ufm",
                        "--plan",
                        "--json",
                        "--connect-timeout", "1",
                        "--credentials-fd", str(rfd),
                    ],
                    entry_path=REPO_ROOT / "infiniband" / "bringup" / "bringup.py",
                    http_root=REPO_ROOT,
                )
            finally:
                sys.stdout = old_out
            self.assertEqual(rc, 0)
            console_logs = list((proj / "ufm-setup-upgrade-logs").glob("*.console.log"))
            diag = console_logs[0].read_text(encoding="utf-8") if console_logs else "no console log"
            self.assertIn("运行目录:", diag)
            result_files = list((proj / "ufm-setup-upgrade-logs").glob("*-check*/result.json"))
            if "out of pty devices" not in diag:
                self.assertEqual(len(result_files), 1, diag)
            self.assertIsNone(bs.load_device_state(proj))
            plan_doc = json.loads(out_buf.getvalue())
            for host in ("ufm01", "ufm02"):
                self.assertIn(
                    plan_doc["devices"][host]["stages"]["config"]["state"],
                    {"not-ready", "manual"},
                )


if __name__ == "__main__":
    unittest.main()
