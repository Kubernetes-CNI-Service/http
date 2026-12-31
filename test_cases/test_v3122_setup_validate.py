#!/usr/bin/env python3
"""v3.1.22 WT-22-1A direct & workflow contract tests (`#09` + `#10`).

Covers:
1. `P11` (§4.2): tracked relative symlinks `nvlink/bringup/initial-setup/initial-setup.py`
   and `nvlink/bringup/upgrade/upgrade.py` with safe `--help`.
2. `REQ19` (§5.0) + `P1` (§1.1): `01-a-setup.py` & `02-unsetup.py` `project-files`
   lifecycle across existing non-symlink `PROJECT_FILES_LINK_DIRS`, non-symlink
   collision refusal, `.setup_manifest` recording, and `import-configs/{eth,spx,ib,nvl}`.
3. `FB3-03` (§7.2 #1) + `REQ23` (§7.3): `02-unsetup.py` stops native ZTP monitors ONLY
   after deployment lock + operator check + active-project match + confirmation;
   `13-unload.py` verifies positional / `--expect-project` matches `activate-project`
   inside deployment lock (including inherited lock FD) BEFORE stopping any service.
4. `REQ12` (§5.1) + `BUG-12` (§5.8) + `REQ24` (§8.1, §8.2 #2) + `REQ23` (`--json`):
   `01-a-setup.py --validate [<project>] [--json]` 1-second pure read-only static
   inspector reporting all findings in one pass, `server_*` short-row tolerance,
   switch `eth0_ip` subnet coverage, breakout `peerlink_ports` (`swp63s0/swp64s0`),
   mixed-Cumulus-version `eth`+`spx` shared subnet `sn`-only conflict gate,
   IB `config_method=initial-setup` missing `eth0_mac` gate, `p2p.xlsx` `unknown`
   device sample highlighting, and `--json` on all 4 read-only modes.
"""

from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import site
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import openpyxl
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from test_cases.module_loader import load_script  # noqa: E402
from tools import deployment_lock, operator_identity, project_contract, project_loader  # noqa: E402


def _public_key_line(seed: int, comment: str) -> str:
    def _part(raw: bytes) -> bytes:
        return struct.pack(">I", len(raw)) + raw

    blob = _part(b"ssh-ed25519") + _part(bytes([seed]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + f" {comment}\n"


def _copy_indexed_tree(dest: Path) -> None:
    listed = subprocess.run(
        ["git", "--no-optional-locks", "-C", os.fspath(ROOT), "ls-files", "--cached", "-z"],
        check=True,
        capture_output=True,
    ).stdout
    for raw in listed.split(b"\0"):
        if not raw:
            continue
        rel = Path(os.fsdecode(raw))
        if rel.parts[0] == "test_cases":
            continue
        src = ROOT / rel
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            dst.symlink_to(os.readlink(src))
        elif src.is_file():
            shutil.copy2(src, dst)
    # Overlay current lane edits under test:
    for rel_str in (
        "DAY0-Prepare/01-a-setup.py",
        "DAY0-Prepare/02-unsetup.py",
        "DAY0-Prepare/13-unload.py",
        "nvlink/bringup/initial-setup/initial-setup.py",
        "nvlink/bringup/upgrade/upgrade.py",
        "nvlink/bringup/nmx-setup/nmx-setup.py",
    ):
        src = ROOT / rel_str
        dst = dest / rel_str
        dst.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(dst):
            dst.unlink()
        if src.is_symlink():
            dst.symlink_to(os.readlink(src))
        elif src.is_file():
            shutil.copy2(src, dst)


def _tree_digest_snapshot(root: Path) -> dict[str, tuple[object, ...]]:
    snap: dict[str, tuple[object, ...]] = {}
    for cur, dirs, files in os.walk(root):
        for name in (*dirs, *files):
            p = Path(cur) / name
            rel = p.relative_to(root).as_posix()
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                snap[rel] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                snap[rel] = ("dir", stat.S_IMODE(st.st_mode))
            else:
                snap[rel] = (
                    "file",
                    stat.S_IMODE(st.st_mode),
                    st.st_mtime_ns,
                    hashlib.sha256(p.read_bytes()).hexdigest(),
                )
    return snap


def _build_p2p_workbook(path: Path, edges: list[tuple[str, str, str, str]]) -> None:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "OOB_Links"
    ws.append(["Source Hostname", "Source Port", "Destination Hostname", "Destination Port"])
    for row in edges:
        ws.append(list(row))
    wb.save(path)


def _seed_project(
    proj: Path,
    *,
    eth_version: str = "5.16.4",
    spx_version: str | None = None,
    device_rows: list[list[str]] | None = None,
    p2p_edges: list[tuple[str, str, str, str]] | None = None,
    seed: int = 17,
) -> None:
    proj.mkdir(parents=True, exist_ok=True)
    global_doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
    for item in global_doc["switches"]:
        if "eth" in item:
            item["eth"]["version"] = eth_version
            item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$fixture$safe-hash-value"
        elif "ib" in item:
            item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-ib-hash"
        elif "nvl" in item:
            item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-nvl-hash"
    if spx_version is not None:
        global_doc["switches"].insert(
            1,
            {
                "spx": {
                    "version": spx_version,
                    "yaml-file": {"source": "built-in"},
                    "bridge": {"domain": {"br_default": {"stp": {"priority": 4096}}}},
                    "system": {
                        "aaa": {"user": {"cumulus": {"hashed-password": "$6$fixture$safe-spx-hash"}}},
                        "ntp": {"vrf": "mgmt"},
                        "dns": {"vrf": "mgmt"},
                    },
                }
            },
        )
    (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")
    shutil.copy2(ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv", proj / "02-dhcp-subnet_config.csv")

    tmpl_header = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
    header = [*tmpl_header, "config_method"] if "config_method" not in tmpl_header else list(tmpl_header)
    if device_rows is None:
        r_eth = [""] * len(header)
        for col_name, col_val in (
            ("hostname", "oob-leaf-01"),
            ("type", "eth"),
            ("template", "oob-leaf"),
            ("eth0_ip", "198.51.100.11"),
            ("eth0_gw", "198.51.100.254"),
            ("eth0_mac", "02:00:00:00:01:11"),
            ("eth1_ip", "NA"),
            ("eth1_gw", "NA"),
            ("eth1_mac", "NA"),
            ("lo_ip", "203.0.113.201"),
            ("bgp_asn", "65001"),
            ("bgp_ports", "swp49"),
            ("vrl", "false"),
            ("config_method", "ztp"),
            ("sn", "MT2501ETH011"),
        ):
            r_eth[header.index(col_name)] = col_val
        r_eth[header.index("eth0_ip") + 1] = "24"
        r_eth[header.index("eth1_ip") + 1] = "NA"
        # Short server_ufm row omitting trailing commas:
        ufm_width = header.index("eth0_mac") + 1
        r_ufm = [""] * ufm_width
        for col_name, col_val in (
            ("hostname", "ufm-node-01"),
            ("type", "server_ufm"),
            ("template", "NA"),
            ("eth0_ip", "198.51.100.21"),
            ("eth0_gw", "198.51.100.254"),
            ("eth0_mac", "02:00:00:00:01:21"),
        ):
            r_ufm[header.index(col_name)] = col_val
        r_ufm[header.index("eth0_ip") + 1] = "24"
        device_rows = [r_eth, r_ufm]

    with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(device_rows)

    if not os.path.lexists(proj / "ib.csv"):
        (proj / "ib.csv").symlink_to("02-devices_config.csv")
    (proj / "laptop.pub").write_text(_public_key_line(seed, "operator@laptop"), encoding="ascii")
    (proj / "mgmt-server.pub").write_text(_public_key_line(seed + 1, "mgmt@server"), encoding="ascii")
    shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules", dirs_exist_ok=True)
    if p2p_edges is None:
        p2p_edges = [("oob-leaf-01", "swp1", "dgx-gpu-01", "eth0")]
    _build_p2p_workbook(proj / "Site_P2P_v1.xlsx", p2p_edges)


class P11NvlinkTrackedSymlinksTests(unittest.TestCase):
    """§4.2: nvlink/bringup/{initial-setup/initial-setup.py,upgrade/upgrade.py} symlinks."""

    EXPECTED_SYMLINKS = (
        (
            "nvlink/bringup/initial-setup/initial-setup.py",
            "../../../infiniband/bringup/xdr-initial-setup/initial-setup.py",
            "infiniband/bringup/xdr-initial-setup/initial-setup.py",
        ),
        (
            "nvlink/bringup/upgrade/upgrade.py",
            "../../../infiniband/bringup/xdr-upgrade/upgrade.py",
            "infiniband/bringup/xdr-upgrade/upgrade.py",
        ),
    )

    def test_nvlink_bringup_symlinks_exact_relative_targets_and_safe_help(self) -> None:
        for link_rel, expected_target, canonical_rel in self.EXPECTED_SYMLINKS:
            with self.subTest(link=link_rel):
                link_path = ROOT / link_rel
                self.assertTrue(link_path.is_symlink(), f"{link_rel} must be a symlink")
                self.assertEqual(expected_target, os.readlink(link_path))
                self.assertEqual((ROOT / canonical_rel).resolve(strict=True), link_path.resolve(strict=True))
                res = subprocess.run(
                    [sys.executable, "-B", os.fspath(link_path), "--help"],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(0, res.returncode, res.stderr)
                self.assertIn("usage:", res.stdout.casefold())


class Req19ProjectFilesLifecycleWorkflowTests(unittest.TestCase):
    """REQ19 + §1.1 workflow across 01-a-setup.py, 02-unsetup.py, and project_loader.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1a-req19-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http = self.base / "http"
        _copy_indexed_tree(self.http)
        self.home = self.base / "home"
        (self.home / ".ssh").mkdir(parents=True, mode=0o700)
        (self.home / ".ssh/id_ed25519.pub").write_text(_public_key_line(31, "op@laptop"), encoding="ascii")
        self.lock_file = self.base / "deployment.lock"
        self.proj_a = self.http / "DAY0-Prepare/site-alpha"
        self.proj_b = self.http / "DAY0-Prepare/site-beta"
        _seed_project(self.proj_a, seed=31)
        _seed_project(self.proj_b, seed=31)

    def _run(self, script_rel: str, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "HOME": os.fspath(self.home),
            "PYTHONUSERBASE": site.getuserbase(),
            "PYTHONDONTWRITEBYTECODE": "1",
            operator_identity.DEPLOYMENT_LOCK_ENV: os.fspath(self.lock_file),
        }
        return subprocess.run(
            [sys.executable, "-B", os.fspath(self.http / script_rel), *args],
            cwd=self.http,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_setup_creates_project_files_links_and_import_configs_and_unsetup_cleans_all(self) -> None:
        # In Batch 2+ (WT-22-2D), nvlink/bringup/nmx-setup/nmx-setup.py is tracked, so all 16 dirs exist!
        self.assertTrue((self.http / "nvlink/bringup/nmx-setup/nmx-setup.py").is_file())

        res_a = self._run("DAY0-Prepare/01-a-setup.py", "--host-role=workstation", "--no-upgrade", "-y", "-p", "site-alpha")
        self.assertEqual(0, res_a.returncode, res_a.stdout + res_a.stderr)

        # §1.1: import-configs/{eth,spx,ib,nvl} skeleton subdirs created in project
        for fam in ("eth", "spx", "ib", "nvl"):
            self.assertTrue((self.proj_a / "import-configs" / fam).is_dir(), fam)

        # REQ19: all 16 existing non-symlink dirs in PROJECT_FILES_LINK_DIRS (including nvlink/bringup/nmx-setup)
        # automatically receive relative project-files!
        self.assertEqual(16, len(project_contract.PROJECT_FILES_LINK_DIRS))
        self.assertIn("spectrumX/monitor", project_contract.PROJECT_FILES_LINK_DIRS)
        self.assertTrue({"nvlink/bringup/initial-setup", "nvlink/bringup/upgrade"}.issubset(
            project_contract.PROJECT_FILES_LINK_DIRS))
        manifest_lines = set((self.http / "ztp/.setup_manifest").read_text(encoding="utf-8").splitlines()[1:])
        for link_dir in project_contract.PROJECT_FILES_LINK_DIRS:
            pf = self.http / link_dir / "project-files"
            with self.subTest(link_dir=link_dir):
                self.assertTrue(pf.is_symlink(), f"missing {pf}")
                self.assertEqual(project_contract.project_files_link_target(link_dir), os.readlink(pf))
                self.assertEqual(self.proj_a.resolve(), pf.resolve(strict=True))
                # R-016 Q5: .setup_manifest records table + shared + dynamic links only, not project-files
                self.assertNotIn(os.fspath(self.http.resolve() / link_dir / "project-files"), manifest_lines)

        # Tier 2 resolution via project_loader works from nmx-setup.py and bringup.py
        for entry_rel in ("nvlink/bringup/bringup.py", "nvlink/bringup/nmx-setup/nmx-setup.py"):
            resolved = project_loader.resolve_project_dir(
                caller_file=self.http / entry_rel,
                http_root=self.http,
            )
            self.assertEqual(self.proj_a.resolve(), resolved)

        # Absent directory in PROJECT_FILES_LINK_DIRS stays absent (setup never mkdirs missing script dirs),
        # and restoring it links project-files cleanly when switching to site-beta!
        shutil.rmtree(self.http / "nvlink/bringup/nmx-setup")
        res_absent = self._run("DAY0-Prepare/01-a-setup.py", "--host-role=workstation", "--no-upgrade", "-y", "--project", "site-beta")
        self.assertEqual(0, res_absent.returncode, res_absent.stdout + res_absent.stderr)
        self.assertFalse((self.http / "nvlink/bringup/nmx-setup").exists())

        (self.http / "nvlink/bringup/nmx-setup").mkdir(parents=True)
        res_b = self._run("DAY0-Prepare/01-a-setup.py", "--host-role=workstation", "--no-upgrade", "-y", "--project", "site-beta")
        self.assertEqual(0, res_b.returncode, res_b.stdout + res_b.stderr)
        nmx_pf = self.http / "nvlink/bringup/nmx-setup/project-files"
        self.assertTrue(nmx_pf.is_symlink())
        self.assertEqual("../../../DAY0-Prepare/activate-project", os.readlink(nmx_pf))
        self.assertEqual(self.proj_b.resolve(), nmx_pf.resolve(strict=True))

        # Non-symlink file/dir collision at <link_dir>/project-files fails closed without overwriting!
        nmx_pf.unlink()
        nmx_pf.write_text("do-not-overwrite\n", encoding="utf-8")
        res_collision = self._run("DAY0-Prepare/01-a-setup.py", "--host-role=workstation", "--no-upgrade", "-y", "-p", "site-beta")
        self.assertEqual(1, res_collision.returncode)
        self.assertEqual("do-not-overwrite\n", nmx_pf.read_text(encoding="utf-8"))
        nmx_pf.unlink()
        self.assertEqual(0, self._run("DAY0-Prepare/01-a-setup.py", "--host-role=workstation", "--no-upgrade", "-y", "-p", "site-beta").returncode)

        # 02-unsetup.py --expect-project site-beta removes ALL 15 project-files symlinks cleanly!
        res_unsetup = self._run("DAY0-Prepare/02-unsetup.py", "--expect-project", "site-beta", "-y")
        self.assertEqual(0, res_unsetup.returncode, res_unsetup.stdout + res_unsetup.stderr)
        for link_dir in project_contract.PROJECT_FILES_LINK_DIRS:
            pf = self.http / link_dir / "project-files"
            self.assertFalse(os.path.lexists(pf), f"dangling {pf} survived unsetup")


class Fb303UnsetupAndUnloadSafetyWorkflowTests(unittest.TestCase):
    """FB3-03 + REQ23 safety ordering & active-project match fences in 02-unsetup.py & 13-unload.py."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.unsetup = load_script("wt22_1a_unsetup", ROOT / "DAY0-Prepare/02-unsetup.py")
        cls.unload = load_script("wt22_1a_unload", ROOT / "DAY0-Prepare/13-unload.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1a-fb303-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http = self.base / "http"
        self.day0 = self.http / "DAY0-Prepare"
        self.proj_active = self.day0 / "site-active"
        self.proj_other = self.day0 / "site-other"
        self.proj_active.mkdir(parents=True)
        self.proj_other.mkdir(parents=True)
        (self.proj_active / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (self.proj_other / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (self.http / "infra").mkdir(parents=True)
        (self.http / "ztp").mkdir(parents=True)
        (self.http / "tools/project-files").parent.mkdir(parents=True, exist_ok=True)
        (self.http / "tools/project-files").symlink_to("../DAY0-Prepare/activate-project")
        (self.day0 / "activate-project").symlink_to("site-active")
        (self.http / "ztp/.setup_manifest").write_text(
            f"# setup manifest — proj: {self.proj_active}\n", encoding="utf-8"
        )
        self.lock_file = self.base / "deployment.lock"

    def test_unsetup_cli_and_stop_monitors_only_after_project_match_and_confirmation(self) -> None:
        # Mutual exclusion, allow_abbrev=False, and -v/--verbose rejection (exit 2)
        for bad_argv in (
            ["site-active", "--expect-project", "site-active"],
            ["--dry"],
            ["-v"],
            ["--verbose"],
        ):
            with self.subTest(bad_argv=bad_argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    self.unsetup._parse_args(bad_argv)
                self.assertEqual(2, ctx.exception.code)

        events: list[str] = []

        @contextmanager
        def fake_lock(*_a, **_kw):
            events.append("lock")
            yield 11

        def spy_stop(_root):
            events.append("stop_monitors")
            return ()

        patches = mock.patch.multiple(
            self.unsetup,
            HTTP_BASE=os.fspath(self.http),
            HERE=os.fspath(self.day0),
            ZTP=os.fspath(self.http / "ztp"),
            MANIFEST_FILE=os.fspath(self.http / "ztp/.setup_manifest"),
            deployment_lock=fake_lock,
            stop_native_ztp_monitors=spy_stop,
        )

        # 1) Wrong positional project -> exit 1, ZERO monitor stops!
        events.clear()
        with patches, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = self.unsetup.main(["site-other", "-y"])
        self.assertEqual(1, rc)
        self.assertNotIn("stop_monitors", events)
        self.assertTrue((self.day0 / "activate-project").is_symlink())

        # 2) Wrong --expect-project -> exit 1, ZERO monitor stops!
        events.clear()
        with patches, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = self.unsetup.main(["--expect-project", "site-other", "-y"])
        self.assertEqual(1, rc)
        self.assertNotIn("stop_monitors", events)
        self.assertTrue((self.day0 / "activate-project").is_symlink())

        # 3) Interactive user cancels ('n') -> exit 0, ZERO monitor stops!
        events.clear()
        with patches, mock.patch("builtins.input", return_value="n") as prompt_mock, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = self.unsetup.main(["--expect-project", "site-active"])
        self.assertEqual(0, rc)
        prompt_mock.assert_called_once()
        self.assertNotIn("stop_monitors", events)
        self.assertTrue((self.day0 / "activate-project").is_symlink())

        # 4) Interactive user confirms ('y') on matching --expect-project ->
        #    lock -> confirm -> stop_monitors -> unlink!
        events.clear()

        def confirm_yes(_prompt: str) -> str:
            events.append("user_confirmed")
            return "y"

        with patches, mock.patch("builtins.input", side_effect=confirm_yes), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = self.unsetup.main(["--expect-project", "site-active"])
        self.assertEqual(0, rc)
        self.assertEqual(["lock", "user_confirmed", "stop_monitors"], events)
        self.assertFalse(os.path.lexists(self.day0 / "activate-project"))
        self.assertFalse(os.path.lexists(self.http / "tools/project-files"))

        # 5) With no active project, --expect-project refuses with exit 1 and 0 monitor stops!
        events.clear()
        with patches, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = self.unsetup.main(["--expect-project", "site-active", "-y"])
        self.assertEqual(1, rc)
        self.assertNotIn("stop_monitors", events)

    def test_unload_verifies_expected_project_inside_lock_and_with_inherited_fd_before_stopping(self) -> None:
        # CLI contracts: mutual exclusion, allow_abbrev=False, -v and retired --finish-transaction rejected
        for bad_argv in (
            ["site-active", "--expect-project", "site-active"],
            ["--stop"],
            ["-v"],
            ["--verbose"],
            ["--expect-project", "site-active", "--stop-only", "--finish-transaction", "tx-1"],
        ):
            with self.subTest(bad_argv=bad_argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    self.unload.parse_args(bad_argv)
                self.assertEqual(2, ctx.exception.code)

        ok_args = self.unload.parse_args(["--expect-project", "site-active", "--stop-only"])
        self.assertEqual("site-active", ok_args.expect_project)
        self.assertTrue(ok_args.stop_only)

        stopped_events: list[str] = []
        env = {operator_identity.DEPLOYMENT_LOCK_ENV: os.fspath(self.lock_file)}

        def _run_unload_inproc(argv: list[str], *, flip_pointer_on_lock: bool = False) -> tuple[int, str]:
            out = io.StringIO()
            real_lock = self.unload.deployment_lock

            @contextmanager
            def wrapped_lock(*l_args, **l_kwargs):
                with real_lock(*l_args, **l_kwargs) as fd:
                    if flip_pointer_on_lock:
                        (self.day0 / "activate-project").unlink()
                        (self.day0 / "activate-project").symlink_to("site-other")
                    yield fd

            with ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env, clear=False))
                stack.enter_context(mock.patch.multiple(
                    self.unload,
                    HTTP_ROOT=self.http,
                    HERE=self.day0,
                    ZTP_DIR=self.http / "ztp",
                    deployment_lock=wrapped_lock,
                    service_runtime_backend=lambda: SimpleNamespace(name="systemd"),
                    stop_monitor=lambda *_a, **_k: stopped_events.append("stop_monitor"),
                    stop_monitor_workers=lambda *_a, **_k: stopped_events.append("stop_workers"),
                    stop_services=lambda *_a, **_k: stopped_events.append("stop_services"),
                ))
                stack.enter_context(mock.patch.object(self.unload.os, "geteuid", return_value=0))
                stack.enter_context(redirect_stdout(out))
                stack.enter_context(redirect_stderr(out))
                rc = self.unload.main(argv)
            return rc, out.getvalue()

        # 1) Wrong positional project or wrong --expect-project -> exit 1, 0 services stopped
        for argv in (
            ["site-other", "--stop-only", "--yes"],
            ["--expect-project", "site-other", "--stop-only", "--yes"],
            ["--expect-project", "nonexistent-proj", "--yes"],
        ):
            stopped_events.clear()
            rc, msg = _run_unload_inproc(argv)
            self.assertEqual(1, rc, msg)
            self.assertEqual([], stopped_events)

        # 2) Pointer flips to site-other right before lock acquisition -> re-check inside lock aborts with 0 stops!
        stopped_events.clear()
        rc_race, msg_race = _run_unload_inproc(
            ["--expect-project", "site-active", "--stop-only", "--yes"],
            flip_pointer_on_lock=True,
        )
        self.assertEqual(1, rc_race, msg_race)
        self.assertEqual([], stopped_events)

        # Restore pointer to site-active and test inherited lock FD (tar-for-download.py --stop-services pattern)
        (self.day0 / "activate-project").unlink()
        (self.day0 / "activate-project").symlink_to("site-active")
        with mock.patch.dict(os.environ, env, clear=False):
            with deployment_lock.deployment_lock(self.http) as held_fd:
                assert held_fd is not None
                # Child copy 1: pointer flips to site-other right as inherited lock FD is entered -> exit 1, 0 stops!
                child_fd_bad = os.dup(held_fd)
                inh_bad = deployment_lock.inherited_lock_subprocess_kwargs(child_fd_bad)
                try:
                    with mock.patch.dict(os.environ, {**env, **inh_bad["env"]}, clear=False):
                        stopped_events.clear()
                        rc_bad_inh, _ = _run_unload_inproc(
                            ["--expect-project", "site-active", "--stop-only", "--yes"],
                            flip_pointer_on_lock=True,
                        )
                        self.assertEqual(1, rc_bad_inh)
                        self.assertEqual([], stopped_events)
                finally:
                    try:
                        os.close(child_fd_bad)
                    except OSError:
                        pass
                (self.day0 / "activate-project").unlink()
                (self.day0 / "activate-project").symlink_to("site-active")

                # Child copy 2: matching --expect-project inside inherited lock FD -> exit 0, stops services
                child_fd_ok = os.dup(held_fd)
                inh_ok = deployment_lock.inherited_lock_subprocess_kwargs(child_fd_ok)
                with mock.patch.dict(os.environ, {**env, **inh_ok["env"]}, clear=False):
                    stopped_events.clear()
                    rc_ok_inh, msg_ok_inh = _run_unload_inproc(
                        ["--expect-project", "site-active", "--stop-only", "--yes"]
                    )
                    self.assertEqual(0, rc_ok_inh, msg_ok_inh)
                    self.assertEqual(["stop_monitor", "stop_workers", "stop_services"], stopped_events)


class Req12SetupValidateAndBug12Tests(unittest.TestCase):
    """REQ12 `--validate`, BUG-12 breakout peerlink_ports, REQ24 mixed-version SN gate, and `--json`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.setup = load_script("wt22_1a_setup", ROOT / "DAY0-Prepare/01-a-setup.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1a-validate-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http = self.base / "http"
        _copy_indexed_tree(self.http)
        self.day0 = self.http / "DAY0-Prepare"
        self.lock_file = self.base / "deployment.lock"

    def _run_setup_inproc(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.multiple(
            self.setup,
            HERE=os.fspath(self.day0),
            HTTP_BASE=os.fspath(self.http),
            ZTP=os.fspath(self.http / "ztp"),
            TEMPLATE_DIR=os.fspath(self.day0 / "template"),
            IMAGE_DIR=os.fspath(self.http / "image"),
            MANIFEST_FILE=os.fspath(self.http / "ztp/.setup_manifest"),
        ), redirect_stdout(out), redirect_stderr(err):
            try:
                rc = self.setup.main(argv)
            except SystemExit as exc:
                rc = int(exc.code if exc.code is not None else 0)
        return rc, out.getvalue(), err.getvalue()

    def test_bug12_breakout_subport_peerlink_ports_accepted_and_conflicts_rejected(self) -> None:
        self.assertEqual(["swp63s0", "swp64s0"], self.setup._expand_v2_peerlink_ports("swp63s0/swp64s0"))
        self.assertEqual(["swp63s0", "swp63s1"], self.setup._expand_v2_peerlink_ports("swp63s0-1"))
        self.assertEqual(["swp63s0", "swp64s0"], self.setup._expand_v2_peerlink_ports("swp63-64s0"))
        for bad in ("swp63/swp63s0", "swp63s0/swp63", "swp63s0/swp63s0", "swp63s2-1", "swp0s0"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.setup._expand_v2_peerlink_ports(bad)

        # Full MLAG pair project with swp63s0/swp64s0 passes --validate with 0 errors!
        tmpl_hdr = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        header = [*tmpl_hdr, "config_method"] if "config_method" not in tmpl_hdr else list(tmpl_hdr)
        rows = []
        vlan1_start = header.index("vlan_id")
        for idx, host in enumerate(("border-01", "border-02"), start=1):
            r = [""] * len(header)
            for col_name, col_val in (
                ("hostname", host),
                ("type", "eth"),
                ("template", "border"),
                ("eth0_ip", f"198.51.100.{10 + idx}"),
                ("eth0_gw", "198.51.100.254"),
                ("eth0_mac", f"02:00:00:00:02:0{idx}"),
                ("eth1_ip", "NA"),
                ("eth1_gw", "NA"),
                ("eth1_mac", "NA"),
                ("lo_ip", f"203.0.113.{10 + idx}"),
                ("bgp_asn", "65001"),
                ("bgp_ports", "swp51"),
                ("bond_ports", "bond1"),
                ("bond_type", "mlag"),
                ("bond_mac", "02:00:00:ff:01:ff"),
                ("peerlink_ports", "swp63s0/swp64s0"),
                ("vrl", "false"),
                ("config_method", "ztp"),
                ("sn", f"MT2502MLAG0{idx}"),
            ):
                r[header.index(col_name)] = col_val
            r[header.index("eth0_ip") + 1] = "24"
            r[header.index("eth1_ip") + 1] = "NA"
            r[vlan1_start : vlan1_start + 4] = ["100", f"192.0.2.{idx}", "24", "bond1"]
            rows.append(r)

        proj = self.day0 / "site-mlag-breakout"
        _seed_project(
            proj,
            device_rows=rows,
            p2p_edges=[("border-01", "swp63s0", "border-02", "swp63s0")],
        )
        rc, stdout, stderr = self._run_setup_inproc(["--validate", "site-mlag-breakout", "--json"])
        self.assertEqual(0, rc, stdout + stderr)
        report = json.loads(stdout)
        self.assertTrue(report["ok"], report)
        self.assertEqual(0, report["error_count"])

    def test_validate_is_pure_readonly_lockfree_and_reports_all_findings_in_one_pass(self) -> None:
        tmpl_hdr = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        header = [*tmpl_hdr, "config_method"] if "config_method" not in tmpl_hdr else list(tmpl_hdr)

        # 1) Switch with eth0_ip NOT covered by any DHCP subnet (192.168.99.11) + duplicate SN
        r1 = [""] * len(header)
        for col_name, col_val in (
            ("hostname", "oob-leaf-01"),
            ("type", "eth"),
            ("template", "oob-leaf"),
            ("eth0_ip", "192.168.99.11"),
            ("eth0_gw", "192.168.99.1"),
            ("eth0_mac", "02:00:00:00:03:01"),
            ("lo_ip", "203.0.113.211"),
            ("bgp_asn", "65001"),
            ("bgp_ports", "swp49"),
            ("peerlink_ports", "swp63/swp63s0"),  # parent + subport conflict!
            ("vrl", "false"),
            ("config_method", "ztp"),
            ("sn", "MT2503DUP999"),
        ):
            r1[header.index(col_name)] = col_val
        r1[header.index("eth0_ip") + 1] = "24"

        # 2) IB switch with config_method=initial-setup missing eth0_mac + duplicate SN
        r2 = [""] * len(header)
        for col_name, col_val in (
            ("hostname", "ib-spine-01"),
            ("type", "ib"),
            ("template", "NA"),
            ("eth0_ip", "203.0.113.31"),
            ("eth0_gw", "203.0.113.254"),
            ("eth0_mac", "NA"),
            ("config_method", "initial-setup"),
            ("sn", "mt2503dup999"),
        ):
            r2[header.index(col_name)] = col_val
        r2[header.index("eth0_ip") + 1] = "24"

        # 3) Short server_ufm row omitting trailing commas (valid — must NOT error or mutate file!)
        ufm_width = header.index("eth0_mac") + 1
        r3 = [""] * ufm_width
        for col_name, col_val in (
            ("hostname", "ufm-01"),
            ("type", "server_ufm"),
            ("template", "NA"),
            ("eth0_ip", "198.51.100.41"),
            ("eth0_gw", "198.51.100.254"),
            ("eth0_mac", "02:00:00:00:03:41"),
        ):
            r3[header.index(col_name)] = col_val
        r3[header.index("eth0_ip") + 1] = "24"

        proj = self.day0 / "site-multi-err"
        _seed_project(
            proj,
            device_rows=[r1, r2, r3],
            p2p_edges=[
                ("oob-leaf-01", "swp1", "mystery-box-01", "port1"),
                ("oob-leaf-01", "swp2", "mystery-widget-02", "port2"),
            ],
        )
        # Inject multiple 01-global.yaml errors simultaneously (Cumulus single-quoted '*', localhost fabricstudio URL, bad bcm)
        global_doc = yaml.safe_load((proj / "01-global.yaml").read_text(encoding="utf-8"))
        global_doc["common"]["mgmt"]["http"]["fabricstudio_web_url"] = "https://localhost:8443"
        global_doc["common"]["mgmt"]["bcm"] = {"status": "enabled"}  # missing endpoint!
        for item in global_doc["switches"]:
            if "eth" in item:
                item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "*"  # single-quoted '*' bug!
                item["eth"]["yaml-file"] = {"source": "invalid-src"}
        (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")

        # Hold the deployment lock externally to prove --validate NEVER attempts to acquire it!
        env = {operator_identity.DEPLOYMENT_LOCK_ENV: os.fspath(self.lock_file)}
        before_snap = _tree_digest_snapshot(self.http)
        with mock.patch.dict(os.environ, env, clear=False):
            held = deployment_lock.acquire_lock_descriptor(self.http)
            try:
                rc, stdout, stderr = self._run_setup_inproc(["--validate", "-p", "site-multi-err", "--json"])
            finally:
                deployment_lock.release_lock_descriptor(held)
        after_snap = _tree_digest_snapshot(self.http)

        self.assertEqual(before_snap, after_snap, "--validate must be 100% read-only on disk")
        self.assertNotEqual(0, rc)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])
        all_errs_text = "\n".join(payload["errors"])
        all_warns_text = "\n".join(payload["warnings"])

        # Every single error across global YAML, devices CSV, subnet coverage, and P2P unknown samples reported in ONE pass!
        self.assertIn("localhost", all_errs_text)
        self.assertIn("common.mgmt.bcm", all_errs_text)
        self.assertIn("yaml-file", all_errs_text)
        self.assertTrue("'*'" in all_errs_text or "引号" in all_errs_text or "hashed-password" in all_errs_text, all_errs_text)
        self.assertIn("192.168.99.11", all_errs_text)
        self.assertIn("MT2503DUP999", all_errs_text)
        self.assertIn("initial-setup", all_errs_text)
        self.assertIn("eth0_mac", all_errs_text)
        self.assertIn("swp63", all_errs_text)
        self.assertNotIn("ufm-01", all_errs_text, "7-col server_ufm short row must pass without error")

        # P2P unknown devices highlighted in both structured field and warnings!
        unknown_info = payload["p2p_unknown_devices"]
        self.assertGreaterEqual(unknown_info["count"], 2)
        self.assertIn("mystery-box-01", unknown_info["samples"])
        self.assertIn("mystery-widget-02", unknown_info["samples"])
        self.assertIn("unknown", all_warns_text)

    def test_req24_mixed_cumulus_version_shared_subnet_sn_only_conflict_gate(self) -> None:
        tmpl_hdr = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        header = [*tmpl_hdr, "config_method"] if "config_method" not in tmpl_hdr else list(tmpl_hdr)

        def _make_cumulus_row(host: str, dtype: str, ip: str, gw: str, mac: str, sn: str, lo_idx: int) -> list[str]:
            r = [""] * len(header)
            for col_name, col_val in (
                ("hostname", host),
                ("type", dtype),
                ("template", "mini" if dtype == "spx" else "oob-leaf"),
                ("eth0_ip", ip),
                ("eth0_gw", gw),
                ("eth0_mac", mac),
                ("eth1_ip", "NA"),
                ("eth1_gw", "NA"),
                ("eth1_mac", "NA"),
                ("lo_ip", f"203.0.113.{200 + lo_idx}"),
                ("bgp_asn", "65001"),
                ("bgp_ports", "swp49"),
                ("vrl", "false"),
                ("config_method", "ztp"),
                ("sn", sn),
            ):
                r[header.index(col_name)] = col_val
            r[header.index("eth0_ip") + 1] = "24"
            r[header.index("eth1_ip") + 1] = "NA"
            return r

        # Case A (BLOCKED): eth (5.16.4) + standalone spx (5.19.0) in SAME subnet 198.51.100.0/24,
        # and spx-leaf-01 has sn WITHOUT eth0_mac!
        proj_conflict = self.day0 / "site-spx-conflict"
        _seed_project(
            proj_conflict,
            eth_version="5.16.4",
            spx_version="5.19.0",
            device_rows=[
                _make_cumulus_row("eth-leaf-01", "eth", "198.51.100.11", "198.51.100.254", "02:00:00:00:05:11", "MT2505ETH01", 1),
                _make_cumulus_row("spx-leaf-01", "spx", "198.51.100.12", "198.51.100.254", "NA", "MT2505SPX01", 2),
            ],
            p2p_edges=[("eth-leaf-01", "swp1", "spx-leaf-01", "swp1")],
        )
        rc_bad, out_bad, _ = self._run_setup_inproc(["--validate", "site-spx-conflict", "--json"])
        self.assertNotEqual(0, rc_bad, out_bad)
        bad_doc = json.loads(out_bad)
        joined_bad = "\n".join(bad_doc["errors"])
        self.assertIn("spx-leaf-01", joined_bad)
        self.assertIn("eth0_mac", joined_bad)
        self.assertTrue("拆分子网" in joined_bad or "子网" in joined_bad, joined_bad)
        self.assertTrue("统一" in joined_bad or "版本" in joined_bad, joined_bad)

        # Case B (ALLOWED): eth (5.16.4) + spx (5.19.0) in same subnet, BOTH have eth0_mac!
        proj_with_mac = self.day0 / "site-spx-with-mac"
        _seed_project(
            proj_with_mac,
            eth_version="5.16.4",
            spx_version="5.19.0",
            device_rows=[
                _make_cumulus_row("eth-leaf-01", "eth", "198.51.100.11", "198.51.100.254", "02:00:00:00:06:11", "MT2506ETH01", 3),
                _make_cumulus_row("spx-leaf-01", "spx", "198.51.100.12", "198.51.100.254", "02:00:00:00:06:12", "MT2506SPX01", 4),
            ],
            p2p_edges=[("eth-leaf-01", "swp1", "spx-leaf-01", "swp1")],
        )
        rc_mac, out_mac, _ = self._run_setup_inproc(["--validate", "site-spx-with-mac", "--json"])
        self.assertEqual(0, rc_mac, out_mac)

        # Case C (ALLOWED): eth (5.16.4) + sn-only spx (5.16.4, unified version) in same subnet!
        proj_same_ver = self.day0 / "site-spx-same-ver"
        _seed_project(
            proj_same_ver,
            eth_version="5.16.4",
            spx_version="5.16.4",
            device_rows=[
                _make_cumulus_row("eth-leaf-01", "eth", "198.51.100.11", "198.51.100.254", "02:00:00:00:07:11", "MT2507ETH01", 5),
                _make_cumulus_row("spx-leaf-01", "spx", "198.51.100.12", "198.51.100.254", "NA", "MT2507SPX01", 6),
            ],
            p2p_edges=[("eth-leaf-01", "swp1", "spx-leaf-01", "swp1")],
        )
        rc_same, out_same, _ = self._run_setup_inproc(["--validate", "site-spx-same-ver", "--json"])
        self.assertEqual(0, rc_same, out_same)

        # Case D (ALLOWED): eth (5.16.4) in 198.51.100.0/24 + sn-only spx (5.19.0) in 192.0.2.0/24 (split subnets)!
        proj_split = self.day0 / "site-spx-split"
        _seed_project(
            proj_split,
            eth_version="5.16.4",
            spx_version="5.19.0",
            device_rows=[
                _make_cumulus_row("eth-leaf-01", "eth", "198.51.100.11", "198.51.100.254", "02:00:00:00:08:11", "MT2508ETH01", 7),
                _make_cumulus_row("spx-leaf-01", "spx", "192.0.2.12", "192.0.2.254", "NA", "MT2508SPX01", 8),
            ],
            p2p_edges=[("eth-leaf-01", "swp1", "spx-leaf-01", "swp1")],
        )
        rc_split, out_split, _ = self._run_setup_inproc(["--validate", "site-spx-split", "--json"])
        self.assertEqual(0, rc_split, out_split)

    def test_req23_json_modes_and_cli_flags_on_01_a_setup(self) -> None:
        proj = self.day0 / "site-json"
        _seed_project(proj)

        # CLI negative gates: mutual exclusion of positional + -p, allow_abbrev=False, -v/--verbose
        for bad_argv in (
            ["site-json", "-p", "site-json"],
            ["--stat"],
            ["-v", "--status"],
            ["--verbose", "--list-projects"],
        ):
            with self.subTest(bad_argv=bad_argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    self.setup._parse_args(bad_argv)
                self.assertEqual(2, ctx.exception.code)

        # --allow-validation-warnings sets force/allow_validation_warnings
        parsed_warn = self.setup._parse_args(["-p", "site-json", "--allow-validation-warnings"])
        self.assertEqual("site-json", parsed_warn.project)
        self.assertTrue(parsed_warn.force)
        self.assertTrue(parsed_warn.allow_validation_warnings)

        # --check-template --json
        rc_ct, out_ct, _ = self._run_setup_inproc(["--check-template", "--json"])
        self.assertEqual(0, rc_ct, out_ct)
        ct_doc = json.loads(out_ct)
        self.assertEqual("check-template", ct_doc["mode"])
        self.assertTrue(ct_doc["ok"])

        # --list-projects --json
        rc_lp, out_lp, _ = self._run_setup_inproc(["--list-projects", "--json"])
        self.assertEqual(0, rc_lp, out_lp)
        lp_doc = json.loads(out_lp)
        self.assertEqual("list-projects", lp_doc["mode"])
        self.assertEqual(["site-json"], [item["name"] for item in lp_doc["projects"]])

        # --status --json before activation -> ok=False, rc=1, valid JSON
        rc_st0, out_st0, _ = self._run_setup_inproc(["--status", "--json"])
        self.assertEqual(1, rc_st0)
        st0_doc = json.loads(out_st0)
        self.assertFalse(st0_doc["ok"])

        # Activate via -p site-json, then --status --json and --validate --json (defaulting to active project!)
        env = {operator_identity.DEPLOYMENT_LOCK_ENV: os.fspath(self.lock_file)}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(self.setup, "_prepare_laptop_public_key"):
            rc_act, out_act, err_act = self._run_setup_inproc(
                ["--host-role=workstation", "--no-upgrade", "-y", "-p", "site-json"]
            )
        self.assertEqual(0, rc_act, out_act + err_act)

        rc_st1, out_st1, _ = self._run_setup_inproc(["--status", "--json"])
        self.assertEqual(0, rc_st1, out_st1)
        st1_doc = json.loads(out_st1)
        self.assertTrue(st1_doc["ok"])
        self.assertEqual("site-json", st1_doc["project"])

        rc_val_default, out_val_default, _ = self._run_setup_inproc(["--validate", "--json"])
        self.assertEqual(0, rc_val_default, out_val_default)
        val_doc = json.loads(out_val_default)
        self.assertTrue(val_doc["ok"])
        self.assertEqual("site-json", val_doc["project"])


if __name__ == "__main__":
    unittest.main()
