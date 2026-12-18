#!/usr/bin/env python3
"""Direct and cross-script workflow contracts for v3.1.21 lane WT-21-1B.

Covers:
1. .18 K4 DAY0 & packaging owner/lock:
   - Dynamic <HTTP_ROOT> via tools/operator_identity.py across
     DAY0-Prepare/{01-a-setup,02-unsetup,11-load,13-unload}.py and
     tools/{deployment_lock,_package_common,tar-for-download,tar-for-upload,
     deploy-shared-artifacts,deploy-upload-archive,deployment_prewrite_guard}.py
     (zero hardcoded /var/www/html).
   - Single system deployment lock (/run/http-ztp/deployment.lock and
     HTTP_ZTP_DEPLOYMENT_LOCK override, with local .deployment.lock fallback on
     macOS/unprivileged dev workspaces; no /var/lib/http-ztp multi-tree state).
   - Direct reading of infra/dependencies.json in 11-load.py, tar-for-upload.py,
     and deploy-shared-artifacts.py.
2. .19 BU0.5 & .21 O11:
   - Managed symlink infiniband/bringup/99-output-bringup in 01-a-setup.py and
     02-unsetup.py (0700 project bringup dir without requiring load, --status
     rejects misdirected symlink, unsetup detaches/unlinks symlink without
     deleting bringup history).
   - Retirement of 02-unsetup.py legacy --auto crontab branch (O11).
3. FB4/5-R5 & Owner 2026-12-18 18:22 complete download archive ruling:
   - tools/_package_common.py::missing_archive_project_core allows ONLY
     02-devices_config.csv among the 3 core inputs to be a symlink to a
     non-empty regular file, rejecting symlinks for 01-global.yaml and
     02-dhcp-subnet_config.csv.
   - Rehydration/import limitation annotations ([REHYDRATE-LIMIT]) for linked or
     incomplete items in tar-for-download.py (single-project and --all-day0).
   - Project credential files (cre.json, bcm-*.key, bcm-*.pem) are archived
     completely in tar-for-download.py per Owner ruling, and template
     01-global.yaml documents full backup via tar-for-download.
4. FB4/5-R6:
   - ztp/backup/yaml-collect.py allows verified O_NOFOLLOW regular .DS_Store at
     <batch>/<family>/.DS_Store and <batch>/.DS_Store across
     _validated_retention_relative, _delete_retention_batch, and interrupted
     .16 directory-deletion journal recovery (_recover_retention_journal), while
     rejecting symlinked .DS_Store and unknown files.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
for _path_entry in (str(ROOT), str(TOOLS)):
    if _path_entry not in sys.path:
        sys.path.insert(0, _path_entry)

import operator_identity  # noqa: E402
from tools import bringup_state  # noqa: E402
from tools import deployment_lock  # noqa: E402


K4_MANAGED_SCRIPTS: tuple[str, ...] = (
    "DAY0-Prepare/01-a-setup.py",
    "DAY0-Prepare/02-unsetup.py",
    "DAY0-Prepare/11-load.py",
    "DAY0-Prepare/13-unload.py",
    "tools/deployment_lock.py",
    "tools/_package_common.py",
    "tools/tar-for-download.py",
    "tools/tar-for-upload.py",
    "tools/deploy-shared-artifacts.py",
    "tools/deploy-upload-archive.py",
    "tools/deployment_prewrite_guard.py",
)


def _owned_temp_root() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_script(module_name: str, relative_path: str):
    path = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(module_name)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        if previous is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = previous
        raise
    return module


def _write_minimal_valid_p2p_xlsx(destination: Path) -> Path:
    """Create a minimal OPC-valid XLSX workbook accepted by 01-a-setup.py."""
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "TAN Links"
    ws.append(["Source", "Source", "Dest", "Dest"])
    ws.append(["name", "port", "name", "port"])
    ws.append(["PUBLIC-TAN-LEAF01", "swp1", "PUBLIC-TAN-SPINE01", "swp1"])
    destination.parent.mkdir(parents=True, exist_ok=True)
    wb.save(destination)
    wb.close()
    return destination


def _populate_valid_day0_project(project_dir: Path) -> None:
    """Populate a minimal valid schema-v2 DAY0 project directory for real 01-a-setup.py runs."""
    project_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "DAY0-Prepare/template/01-global.yaml", project_dir / "01-global.yaml")
    shutil.copy2(ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv", project_dir / "02-dhcp-subnet_config.csv")
    header_line = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0]
    col_count = len(header_line.split(","))
    row_prefix = ["ib-leaf-01", "ib", "NA", "203.0.113.21", "24", "203.0.113.1", "02:00:00:00:01:21"]
    full_row = row_prefix + ["NA"] * (col_count - len(row_prefix))
    (project_dir / "02-devices_config.csv").write_text(
        header_line + "\n" + ",".join(full_row) + "\n",
        encoding="utf-8",
    )
    (project_dir / "ib.csv").symlink_to("02-devices_config.csv")
    _ed_wire = b"\x00\x00\x00\x0b" + b"ssh-ed25519" + b"\x00\x00\x00 " + (b"\x11" * 32)
    import base64 as _b64
    _syn_pub = "ssh-" + "ed25519 " + _b64.b64encode(_ed_wire).decode("ascii") + " test@example\n"
    (project_dir / "laptop.pub").write_text(_syn_pub, encoding="ascii")
    _write_minimal_valid_p2p_xlsx(project_dir / "public-p2p.xlsx")


SETUP_MOD = _load_script("v3121_wt1b_setup", "DAY0-Prepare/01-a-setup.py")
UNSETUP_MOD = _load_script("v3121_wt1b_unsetup", "DAY0-Prepare/02-unsetup.py")
LOAD_MOD = _load_script("v3121_wt1b_load", "DAY0-Prepare/11-load.py")
UNLOAD_MOD = _load_script("v3121_wt1b_unload", "DAY0-Prepare/13-unload.py")
PKG_COMMON = _load_script("v3121_wt1b_pkg_common", "tools/_package_common.py")
TAR_DOWNLOAD = _load_script("v3121_wt1b_tar_download", "tools/tar-for-download.py")
TAR_UPLOAD = _load_script("v3121_wt1b_tar_upload", "tools/tar-for-upload.py")
DEPLOY_SHARED = _load_script("v3121_wt1b_deploy_shared", "tools/deploy-shared-artifacts.py")
DEPLOY_UPLOAD = _load_script("v3121_wt1b_deploy_upload", "tools/deploy-upload-archive.py")
PREWRITE_GUARD = _load_script("v3121_wt1b_prewrite_guard", "tools/deployment_prewrite_guard.py")
YAML_COLLECT = _load_script("v3121_wt1b_yaml_collect", "ztp/backup/yaml-collect.py")
DEPS_MOD = _load_script("v3121_wt1b_deps", "infra/deps.py")


class K4Day0AndPackagingOwnerLockDirectTests(unittest.TestCase):
    """Direct contracts for .18 K4 dynamic <HTTP_ROOT>, /run/http-ztp/deployment.lock, and dependencies.json."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt21-1b-k4-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_zero_hardcoded_var_www_html_across_all_11_managed_scripts(self) -> None:
        for rel in K4_MANAGED_SCRIPTS:
            with self.subTest(script=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertNotIn("/var/www/html", text, f"{rel} still contains hardcoded /var/www/html")
                self.assertNotIn("/var/lib/http-ztp/", text.replace("/var/lib/http-ztp-container", ""),
                                 f"{rel} must not introduce multi-tree /var/lib/http-ztp state (R21-1)")

    def test_dynamic_http_root_resolution_matches_repository_root(self) -> None:
        expected = ROOT.resolve()
        self.assertEqual(expected, Path(SETUP_MOD.HTTP_BASE).resolve())
        self.assertEqual(expected, Path(UNSETUP_MOD.HTTP_BASE).resolve())
        self.assertEqual(expected, LOAD_MOD.HTTP_ROOT.resolve())
        self.assertEqual(expected, UNLOAD_MOD.HTTP_ROOT.resolve())
        self.assertEqual(expected, PKG_COMMON.ROOT.resolve())
        self.assertEqual(expected, TAR_UPLOAD.ROOT.resolve())

        # Native Apache listener config in 11-load.py renders dynamic HTTP_ROOT instead of /var/www/html.
        relocated = self.workdir / "home/opuser/http"
        rendered = LOAD_MOD.render_native_apache_listener_config(
            ("192.0.2.10",), port=8080, http_root=relocated,
        )
        self.assertIn(f"    DocumentRoot {relocated}\n", rendered)
        self.assertNotIn("/var/www/html", rendered)

        # Default http_root when http_root is omitted in common.mgmt.http uses HTTP_ROOT dynamically.
        legacy_global = self.workdir / "legacy-01-global.yaml"
        tmpl_lines = [
            line for line in (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8").splitlines()
            if "http_root:" not in line
        ]
        legacy_global.write_text("\n".join(tmpl_lines) + "\n", encoding="utf-8")
        with mock.patch.object(LOAD_MOD, "HTTP_ROOT", relocated):
            parsed = LOAD_MOD.load_global(legacy_global)
        self.assertEqual(relocated, parsed.http_root)

        # CONTROL_AUTH_SOURCE_SHA256 in 11-load.py matches the thin shell produced by MK-21A1.
        actual_shell_sha = hashlib.sha256((ROOT / "tools/control-auth.py").read_bytes()).hexdigest()
        self.assertEqual(actual_shell_sha, LOAD_MOD.CONTROL_AUTH_SOURCE_SHA256)

    def test_deployment_lock_resolves_system_lock_and_local_fallback_cleanly(self) -> None:
        bare_dir = self.workdir / "bare-temp-root"
        bare_dir.mkdir(parents=True)
        sim_sys_lock = self.workdir / "run/http-ztp/deployment.lock"

        # 1. Bare temp dir on macOS without /run/http-ztp falls back to <bare_dir>/.deployment.lock.
        self.assertEqual(
            bare_dir / ".deployment.lock",
            deployment_lock.resolve_lock_path(
                bare_dir, platform_name="darwin", euid=501, environ={}, system_lock_path=sim_sys_lock,
            ),
        )

        # 2. Linux root or existing /run/http-ztp resolves to single system lock.
        self.assertEqual(
            sim_sys_lock,
            deployment_lock.resolve_lock_path(
                bare_dir, platform_name="linux", euid=0, environ={}, system_lock_path=sim_sys_lock,
            ),
        )
        sim_sys_lock.parent.mkdir(parents=True, mode=0o755)
        self.assertEqual(
            sim_sys_lock,
            deployment_lock.resolve_lock_path(
                bare_dir, platform_name="linux", euid=1001, environ={}, system_lock_path=sim_sys_lock,
            ),
        )

        # 3. HTTP_ZTP_DEPLOYMENT_LOCK environment override binds the exact system lock across processes.
        env_lock = self.workdir / "custom-run/http-ztp/deployment.lock"
        env_lock.parent.mkdir(parents=True, mode=0o755)
        with mock.patch.dict(os.environ, {operator_identity.DEPLOYMENT_LOCK_ENV: str(env_lock)}):
            with deployment_lock.deployment_lock(bare_dir) as fd:
                self.assertIsNotNone(fd)
                self.assertTrue(env_lock.is_file())
                self.assertFalse((bare_dir / ".deployment.lock").exists())
                with self.assertRaises(deployment_lock.DeploymentLockError):
                    deployment_lock.acquire_lock_descriptor(bare_dir)

    def test_packaging_installers_and_upload_wire_dynamic_roots_and_system_lock(self) -> None:
        # tar-for-upload.py derives remote_root from SSH target user when --remote-root is omitted.
        args_user = TAR_UPLOAD.parse_args(["site-a", "opuser@192.0.2.10", "--exclude-apps"])
        self.assertEqual("/home/opuser/http", args_user.remote_root)

        args_root = TAR_UPLOAD.parse_args(["site-a", "root@192.0.2.10", "--no-sudo", "--exclude-apps"])
        self.assertEqual("/srv/http-ztp", args_root.remote_root)

        # deployment_payload_command targets /run/http-ztp/deployment.lock by default.
        args_user.deployment_guard_source = "print('ok')\n"
        args_user.deployment_source_manifest_sha256 = "a" * 64
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(operator_identity.DEPLOYMENT_LOCK_ENV, None)
            cmd = TAR_UPLOAD.deployment_payload_command(args_user, "/tmp/site-a-upload.tar.gz", "b" * 64)
        self.assertIn("--lock /run/http-ztp/deployment.lock", cmd)
        self.assertIn("--root /home/opuser/http", cmd)

        # deploy-upload-archive.py and deploy-shared-artifacts.py resolve <HTTP_ROOT> from checkout or /srv/http-ztp standalone.
        upload_parsed = DEPLOY_UPLOAD.parser().parse_args(["/tmp/example.tar.gz"])
        shared_parsed = DEPLOY_SHARED.parser().parse_args(["/tmp/shared.tar.gz"])
        self.assertEqual(ROOT.resolve(), upload_parsed.root.resolve())
        self.assertEqual(ROOT.resolve(), shared_parsed.root.resolve())
        self.assertEqual(
            Path("/srv/http-ztp"),
            DEPLOY_UPLOAD._default_installation_root(anchor=self.workdir / "standalone/deploy-upload-archive.py"),
        )
        self.assertEqual(
            Path("/srv/http-ztp"),
            DEPLOY_SHARED._default_installation_root(anchor=self.workdir / "standalone/deploy-shared-artifacts.py"),
        )

        # deployment_prewrite_guard accepts both <root>/.deployment.lock and /run/http-ztp/deployment.lock.
        live_root = self.workdir / "home/opuser/http"
        self.assertTrue(
            PREWRITE_GUARD._is_accepted_deployment_lock_path(
                live_root, Path("/run/http-ztp/deployment.lock"),
            )
        )
        self.assertTrue(
            PREWRITE_GUARD._is_accepted_deployment_lock_path(
                live_root, live_root / ".deployment.lock",
            )
        )
        self.assertFalse(
            PREWRITE_GUARD._is_accepted_deployment_lock_path(
                live_root, Path("/tmp/arbitrary-unrelated.lock"),
            )
        )

    def test_direct_dependencies_json_read_in_load_upload_and_shared_artifacts(self) -> None:
        # 1. infra/deps.py check --target files remains 100% green on the live repo.
        table = DEPS_MOD.load_table(ROOT)
        report = DEPS_MOD.Report()
        DEPS_MOD.check_files(ROOT, table, report)
        bad_rows = [row for row in report.targets["files"] if row["status"] != "ok"]
        self.assertEqual([], bad_rows, f"deps.py check --target files reported problems: {bad_rows}")

        # 2. Mutating a temporary dependencies.json immediately drives 11-load, tar-for-upload, and deploy-shared-artifacts.
        mutated_table = json.loads((ROOT / "infra/dependencies.json").read_text(encoding="utf-8"))
        mutated_table["targets"]["local-test"]["commands"].append("sentinel-transfer-cmd")
        mutated_table["apt_sets"]["common"]["packages"].append("sentinel-offline-pkg")
        mutated_path = self.workdir / "dependencies.json"
        mutated_path.write_text(json.dumps(mutated_table, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        gen_mods, val_mods, cmds = LOAD_MOD.macos_dependencies_from_table(mutated_path)
        self.assertIn("sentinel-transfer-cmd", cmds)
        self.assertEqual(("PyYAML", "Jinja2", "openpyxl"), tuple(label for label, _ in gen_mods))
        self.assertEqual(("pandas", "XlsxWriter"), tuple(label for label, _ in val_mods))

        with mock.patch.object(LOAD_MOD, "DEPENDENCIES_JSON", mutated_path):
            status = LOAD_MOD.macos_client_requirement_status(
                command_resolver=lambda name: None if name == "sentinel-transfer-cmd" else f"/usr/bin/{name}",
                module_resolver=lambda _name: object(),
            )
        self.assertEqual(("sentinel-transfer-cmd",), status.missing_commands)

        upload_pkgs = TAR_UPLOAD.required_offline_packages(mutated_path)
        shared_pkgs = DEPLOY_SHARED.required_offline_packages(table_path=mutated_path)
        self.assertIn("sentinel-offline-pkg", upload_pkgs)
        self.assertIn("sentinel-offline-pkg", shared_pkgs)
        self.assertNotIn("apache2-utils", upload_pkgs)
        self.assertNotIn("apache2-utils", shared_pkgs)


class K4CrossScriptSystemLockWorkflowTests(unittest.TestCase):
    """Workflow contracts across 01-a-setup, 02-unsetup, 11-load, 13-unload, deploy-shared-artifacts, and guard."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt21-1b-lockwf-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.sys_lock = self.base / "run/http-ztp/deployment.lock"
        self.sys_lock.parent.mkdir(parents=True, mode=0o755)
        self.tree = self.base / "home/opuser/http"
        (self.tree / "DAY0-Prepare").mkdir(parents=True)
        (self.tree / "ztp").mkdir(parents=True)
        (self.tree / "tools").mkdir(parents=True)

    def test_single_system_lock_blocks_competing_writers_and_allows_unload_to_unsetup_inheritance(self) -> None:
        env = {operator_identity.DEPLOYMENT_LOCK_ENV: str(self.sys_lock)}
        with mock.patch.dict(os.environ, env, clear=False):
            holder_fd = deployment_lock.acquire_lock_descriptor(self.tree)
            try:
                self.assertTrue(self.sys_lock.is_file())
                # 11-load acquire_deployment_lock fails fast against held /run/http-ztp/deployment.lock
                with mock.patch.object(LOAD_MOD, "HTTP_ROOT", self.tree), \
                        mock.patch.object(LOAD_MOD, "_DEFAULT_DEPLOYMENT_LOCK", LOAD_MOD.DEPLOYMENT_LOCK):
                    with self.assertRaisesRegex(LOAD_MOD.LoadError, "另一个 load"):
                        LOAD_MOD.acquire_deployment_lock(exclusive=True)

                # deploy-shared-artifacts _deployment_lock fails fast against held system lock
                with self.assertRaisesRegex(DEPLOY_SHARED.InstallError, "another deployment operation"):
                    with DEPLOY_SHARED._deployment_lock(self.tree, os.getuid()):
                        pass

                # deployment_prewrite_guard safe_lock fails fast against held system lock
                with self.assertRaises(PREWRITE_GUARD.GuardBusy):
                    with PREWRITE_GUARD.safe_lock(self.sys_lock, wait_seconds=0):
                        pass

                # 02-unsetup main fails fast against held system lock
                out = io.StringIO()
                with mock.patch.multiple(
                    UNSETUP_MOD,
                    HTTP_BASE=str(self.tree),
                    HERE=str(self.tree / "DAY0-Prepare"),
                    ZTP=str(self.tree / "ztp"),
                    MANIFEST_FILE=str(self.tree / "ztp/.setup_manifest"),
                ), redirect_stdout(out):
                    rc = UNSETUP_MOD.main(["-y"])
                self.assertEqual(1, rc)
                self.assertIn("写前保护失败", out.getvalue())
            finally:
                deployment_lock.release_lock_descriptor(holder_fd)

            # Once released, 11-load acquires and runtime-guards the system lock cleanly,
            # and 13-unload -> 02-unsetup inherits the held system lock FD without self-deadlock.
            with mock.patch.object(LOAD_MOD, "HTTP_ROOT", self.tree), \
                    mock.patch.object(LOAD_MOD, "_DEFAULT_DEPLOYMENT_LOCK", LOAD_MOD.DEPLOYMENT_LOCK):
                load_fd = LOAD_MOD.acquire_deployment_lock(exclusive=True)
                try:
                    LOAD_MOD._require_runtime_lock_guard(load_fd)
                finally:
                    LOAD_MOD.release_deployment_lock(load_fd)

            # Real subprocess inheritance over HTTP_ZTP_DEPLOYMENT_LOCK + HTTP_DEPLOYMENT_LOCK_FD:
            with deployment_lock.deployment_lock(self.tree) as parent_fd:
                kwargs = deployment_lock.inherited_lock_subprocess_kwargs(parent_fd)
                proc = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "DAY0-Prepare/02-unsetup.py"), "-y"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                    **kwargs,
                )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)

    def test_b2_relative_deployment_lock_env_rejected_consistently_across_lock_guard_and_entrypoints(self) -> None:
        cwd_a = self.base / "cwd-a"
        cwd_b = self.base / "cwd-b"
        cwd_a.mkdir()
        cwd_b.mkdir()

        for bad_override in ("relative.lock", "./relative.lock", "../escape.lock", f"{self.base}/sub/../escape.lock"):
            with self.subTest(bad_override=bad_override), mock.patch.dict(
                os.environ, {operator_identity.DEPLOYMENT_LOCK_ENV: bad_override}, clear=False
            ):
                with self.assertRaises(deployment_lock.DeploymentLockError):
                    deployment_lock.resolve_lock_path(self.tree)
                with self.assertRaises(deployment_lock.DeploymentLockError):
                    deployment_lock.acquire_lock_descriptor(self.tree)
                with self.assertRaises(deployment_lock.DeploymentLockError):
                    with deployment_lock.deployment_lock(self.tree):
                        pass
                with self.assertRaises(PREWRITE_GUARD.GuardError):
                    PREWRITE_GUARD._resolve_default_guard_lock(self.tree)
                with self.assertRaises(PREWRITE_GUARD.GuardError):
                    with PREWRITE_GUARD.safe_lock(Path(bad_override), wait_seconds=0):
                        pass
                with mock.patch.object(LOAD_MOD, "HTTP_ROOT", self.tree), \
                        mock.patch.object(LOAD_MOD, "_DEFAULT_DEPLOYMENT_LOCK", LOAD_MOD.DEPLOYMENT_LOCK):
                    with self.assertRaises(LOAD_MOD.LoadError):
                        LOAD_MOD.acquire_deployment_lock(exclusive=True)
                self.assertFalse((self.tree / ".deployment.lock").exists())

        # Cross-process mutual exclusion from TWO DIFFERENT CWDs with valid absolute override:
        shared_abs_lock = self.base / "custom-run/http-ztp/deployment.lock"
        shared_abs_lock.parent.mkdir(parents=True, mode=0o755)
        ready_marker = self.base / "guard.ready"
        release_marker = self.base / "guard.release"
        holder_code = (
            "import importlib.util, os, sys, time\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('g', {str(ROOT / 'tools/deployment_prewrite_guard.py')!r})\n"
            "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
            f"lock_path = g._resolve_default_guard_lock(Path({str(self.tree)!r}))\n"
            "with g.safe_lock(lock_path, wait_seconds=0):\n"
            f"    Path({str(ready_marker)!r}).write_text('held', encoding='ascii')\n"
            "    deadline = time.monotonic() + 10.0\n"
            f"    while not Path({str(release_marker)!r}).exists() and time.monotonic() < deadline:\n"
            "        time.sleep(0.02)\n"
        )
        env = {**os.environ, operator_identity.DEPLOYMENT_LOCK_ENV: str(shared_abs_lock)}
        proc_holder = subprocess.Popen(
            [sys.executable, "-B", "-c", holder_code],
            cwd=str(cwd_a),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            import time

            deadline = time.monotonic() + 5.0
            while not ready_marker.exists() and proc_holder.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready_marker.exists(), "guard holder failed to acquire lock")

            contender = subprocess.run(
                [sys.executable, "-B", str(ROOT / "DAY0-Prepare/02-unsetup.py"), "-y"],
                cwd=str(cwd_b),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertNotEqual(0, contender.returncode)
            self.assertIn("写前保护失败", contender.stdout + contender.stderr)
        finally:
            release_marker.write_text("done", encoding="ascii")
            proc_holder.communicate(timeout=5)


class Bu05BringupLinkAndO11UnsetupAutoRetirementTests(unittest.TestCase):
    """Direct and workflow contracts for .19 BU0.5 (99-output-bringup) and .21 O11 (--auto retirement)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt21-1b-bu05-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root = self.base / "home/opuser/http"
        self.day0 = self.http_root / "DAY0-Prepare"
        shutil.copytree(ROOT / "DAY0-Prepare/template", self.day0 / "template", symlinks=True)
        shutil.copytree(ROOT / "ztp/config", self.http_root / "ztp/config", symlinks=True)
        (self.http_root / "infra").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "infra/infra-neutral.conf", self.http_root / "infra/infra-neutral.conf")
        for rel_dir in (
            "ztp/config/publickey",
            "ethernet/publickey",
            "infiniband/publickey",
            "nvlink/publickey",
            "ztp/optimize",
            "infiniband/bringup/xdr-initial-setup",
            "infiniband/bringup/ufm-setup-upgrade",
        ):
            (self.http_root / rel_dir).mkdir(parents=True, exist_ok=True)
        self.sys_lock = self.base / "run/http-ztp/deployment.lock"
        self.sys_lock.parent.mkdir(parents=True, mode=0o755)
        self.fake_home = self.base / "opuser-home"
        (self.fake_home / ".ssh").mkdir(parents=True, mode=0o700)
        import base64 as _b64
        _ed_wire = b"\x00\x00\x00\x0b" + b"ssh-ed25519" + b"\x00\x00\x00 " + (b"\x11" * 32)
        (self.fake_home / ".ssh/id_ed25519.pub").write_text(
            "ssh-" + "ed25519 " + _b64.b64encode(_ed_wire).decode("ascii") + " test@example\n",
            encoding="ascii",
        )
        self.project = self.day0 / "site-bu05"
        _populate_valid_day0_project(self.project)

    def _setup_patches(self):
        return mock.patch.multiple(
            SETUP_MOD,
            HERE=str(self.day0),
            HTTP_BASE=str(self.http_root),
            ZTP=str(self.http_root / "ztp"),
            TEMPLATE_DIR=str(self.day0 / "template"),
            IMAGE_DIR=str(self.http_root / "image"),
            INFRA_NEUTRAL_SOURCE=str(self.http_root / "infra/infra-neutral.conf"),
            MANIFEST_FILE=str(self.http_root / "ztp/.setup_manifest"),
        )

    def _unsetup_patches(self):
        return mock.patch.multiple(
            UNSETUP_MOD,
            HERE=str(self.day0),
            HTTP_BASE=str(self.http_root),
            ZTP=str(self.http_root / "ztp"),
            MANIFEST_FILE=str(self.http_root / "ztp/.setup_manifest"),
        )

    def test_bu05_setup_creates_private_bringup_link_detects_misdirection_and_unsetup_preserves_history(self) -> None:
        env = {
            operator_identity.DEPLOYMENT_LOCK_ENV: str(self.sys_lock),
            "HOME": str(self.fake_home),
        }
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(Path, "home", return_value=self.fake_home):
            # 1. Run 01-a-setup.py alone (without 11-load.py).
            setup_out = io.StringIO()
            with self._setup_patches(), redirect_stdout(setup_out), redirect_stderr(setup_out):
                try:
                    rc = SETUP_MOD.main(["--host-role=workstation", "--no-upgrade", "-y", "site-bu05"])
                except SystemExit as exc:
                    rc = int(exc.code or 0)
            self.assertEqual(0, rc, setup_out.getvalue())

            bringup_link = self.http_root / "infiniband/bringup/99-output-bringup"
            project_bringup_dir = self.project / "99-output-bringup"
            self.assertTrue(bringup_link.is_symlink())
            self.assertEqual(
                "../../DAY0-Prepare/activate-project/99-output-bringup",
                os.readlink(bringup_link),
            )
            self.assertEqual(project_bringup_dir.resolve(), bringup_link.resolve(strict=True))
            self.assertEqual(0o700, stat.S_IMODE(project_bringup_dir.lstat().st_mode))

            # 2. Write bringup state history via tools/bringup_state.py and verify through setup-managed link.
            store = bringup_state.BringupStateStore.open_or_create(
                self.day0 / "activate-project",
                ib_devices=["ib-leaf-01"],
                run_id="run-bu05-001",
                now="2026-12-18T10:00:00Z",
            )
            store.set_stage_state("ib-leaf-01", "initial_setup", "finished", mode="patch", now="2026-12-18T10:05:00Z")
            state_path = project_bringup_dir / "device-state.json"
            saved_bytes = state_path.read_bytes()
            self.assertEqual(saved_bytes, (bringup_link / "device-state.json").read_bytes())
            self.assertIn(b"run-bu05-001", saved_bytes)

            # 3. Misdirect infiniband/bringup/99-output-bringup -> --status rejects with exit 1 ("指向别处").
            bringup_link.unlink()
            bringup_link.symlink_to("../../DAY0-Prepare/wrong-target")
            status_out = io.StringIO()
            with self._setup_patches(), redirect_stdout(status_out), redirect_stderr(status_out):
                rc_bad = SETUP_MOD.main(["--status"])
            self.assertEqual(1, rc_bad, status_out.getvalue())
            self.assertIn("infiniband/bringup/99-output-bringup", status_out.getvalue())
            self.assertIn("指向别处", status_out.getvalue())

            # Re-running 01-a-setup.py repairs the symlink while preserving bringup history.
            repair_out = io.StringIO()
            with self._setup_patches(), redirect_stdout(repair_out), redirect_stderr(repair_out):
                try:
                    rc_repair = SETUP_MOD.main(["--host-role=workstation", "--no-upgrade", "-y", "site-bu05"])
                except SystemExit as exc:
                    rc_repair = int(exc.code or 0)
            self.assertEqual(0, rc_repair, repair_out.getvalue())
            self.assertEqual(saved_bytes, state_path.read_bytes())

            # 4a. 02-unsetup.py on canonical pointer layout detaches activate-project without deleting history.
            unsetup_out = io.StringIO()
            with self._unsetup_patches(), \
                    mock.patch.object(UNSETUP_MOD, "stop_native_ztp_monitors"), \
                    redirect_stdout(unsetup_out):
                rc_unsetup = UNSETUP_MOD.main(["-y"])
            self.assertEqual(0, rc_unsetup, unsetup_out.getvalue())
            self.assertFalse((self.day0 / "activate-project").is_symlink())
            self.assertFalse(bringup_link.exists(), "bringup link must no longer resolve after unsetup")
            self.assertEqual(saved_bytes, state_path.read_bytes(), "bringup history must survive unsetup")

            # 4b. If a legacy direct symlink points straight at <project>/99-output-bringup, unsetup removes that symlink too.
            (self.day0 / "activate-project").symlink_to("site-bu05")
            bringup_link.unlink()
            bringup_link.symlink_to("../../DAY0-Prepare/site-bu05/99-output-bringup")
            unsetup_direct_out = io.StringIO()
            with self._unsetup_patches(), \
                    mock.patch.object(UNSETUP_MOD, "stop_native_ztp_monitors"), \
                    redirect_stdout(unsetup_direct_out):
                rc_direct = UNSETUP_MOD.main(["-y"])
            self.assertEqual(0, rc_direct, unsetup_direct_out.getvalue())
            self.assertFalse(os.path.lexists(bringup_link))
            self.assertEqual(saved_bytes, state_path.read_bytes())

    def test_o11_unsetup_retires_legacy_req10c_auto_crontab_branch(self) -> None:
        unsetup_source = (ROOT / "DAY0-Prepare/02-unsetup.py").read_text(encoding="utf-8")
        for retired_symbol in (
            "_req10c_crontab_lock",
            "_cleanup_req10c_auto_watch",
            "_read_req10c_crontab",
            "_read_stable_req10c_crontab",
            "_cleanup_req10c_auto_watch_locked",
            "http-v3-req10c-auto",
            "auto-crontab.lock",
        ):
            with self.subTest(retired=retired_symbol):
                self.assertNotIn(retired_symbol, unsetup_source)
                self.assertFalse(hasattr(UNSETUP_MOD, retired_symbol))

        # Even if stale auto.env / auto-watch.state artifacts exist in an old project,
        # 02-unsetup.py never calls crontab and completes cleanly.
        env = {operator_identity.DEPLOYMENT_LOCK_ENV: str(self.sys_lock)}
        stale_logs = self.project / "99-output-ib_nvl/bringup/xdr-initial-setup-logs"
        stale_logs.mkdir(parents=True, exist_ok=True)
        (stale_logs / "auto.env").write_text("LEGACY=1\n", encoding="utf-8")
        (stale_logs / "auto-watch.state").write_text("legacy\n", encoding="utf-8")
        (self.day0 / "activate-project").symlink_to("site-bu05")
        log_link = self.http_root / "infiniband/bringup/xdr-initial-setup/xdr-initial-setup-logs"
        log_link.symlink_to("../../../DAY0-Prepare/activate-project/99-output-ib_nvl/bringup/xdr-initial-setup-logs")

        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=False), \
                self._unsetup_patches(), \
                mock.patch.object(UNSETUP_MOD, "stop_native_ztp_monitors"), \
                mock.patch("subprocess.run", side_effect=AssertionError("crontab subprocess must never run")), \
                redirect_stdout(out):
            rc = UNSETUP_MOD.main(["-y"])
        self.assertEqual(0, rc, out.getvalue())
        self.assertFalse((self.day0 / "activate-project").is_symlink())


class R5ArchiveCoreLinkAndDownloadCompletenessTests(unittest.TestCase):
    """Direct and workflow contracts for FB4/5-R5 and Owner 2026-12-18 18:22 full backup ruling."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt21-1b-r5-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve() / "http"
        self.day0 = self.root / "DAY0-Prepare"
        self.day0.mkdir(parents=True)

    def test_r5_missing_archive_project_core_allows_only_02_devices_config_symlink(self) -> None:
        external_dir = Path(self._tmp.name).resolve() / "external-shared"
        external_dir.mkdir(parents=True)
        ext_devices = external_dir / "devices.csv"
        ext_devices.write_text("hostname,type\nswp1,eth\n", encoding="utf-8")
        ext_global = external_dir / "global.yaml"
        ext_global.write_text("schema_version: 2\n", encoding="utf-8")
        ext_subnet = external_dir / "subnet.csv"
        ext_subnet.write_text("shared_network,subnet\n", encoding="utf-8")
        empty_file = external_dir / "empty.csv"
        empty_file.write_bytes(b"")

        proj = self.day0 / "site-r5"
        proj.mkdir()
        (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (proj / "02-devices_config.csv").symlink_to(ext_devices)

        # Valid 02-devices_config.csv symlink to non-empty regular file is allowed.
        self.assertEqual((), PKG_COMMON.missing_archive_project_core(proj))

        # Dangling or empty 02-devices_config.csv symlink still fails closed.
        (proj / "02-devices_config.csv").unlink()
        (proj / "02-devices_config.csv").symlink_to(empty_file)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            PKG_COMMON.missing_archive_project_core(proj)
        (proj / "02-devices_config.csv").unlink()
        (proj / "02-devices_config.csv").symlink_to(external_dir / "missing.csv")
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            PKG_COMMON.missing_archive_project_core(proj)
        (proj / "02-devices_config.csv").unlink()
        (proj / "02-devices_config.csv").write_text("hostname,type\nswp1,eth\n", encoding="utf-8")

        # Symlinked 01-global.yaml MUST fail closed even when target is a valid non-empty regular file.
        (proj / "01-global.yaml").unlink()
        (proj / "01-global.yaml").symlink_to(ext_global)
        with self.assertRaisesRegex(ValueError, "01-global.yaml"):
            PKG_COMMON.missing_archive_project_core(proj)
        (proj / "01-global.yaml").unlink()
        (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")

        # Symlinked 02-dhcp-subnet_config.csv MUST fail closed even when target is a valid non-empty regular file.
        (proj / "02-dhcp-subnet_config.csv").unlink()
        (proj / "02-dhcp-subnet_config.csv").symlink_to(ext_subnet)
        with self.assertRaisesRegex(ValueError, "02-dhcp-subnet_config.csv"):
            PKG_COMMON.missing_archive_project_core(proj)

    def test_tar_for_download_reports_rehydration_limits_and_archives_project_credentials_completely(self) -> None:
        external_dir = Path(self._tmp.name).resolve() / "shared-inputs"
        external_dir.mkdir()
        shared_csv = external_dir / "fleet.csv"
        shared_csv.write_text("hostname,type\nib-01,ib\n", encoding="utf-8")

        # Project 1: linked 02-devices_config.csv + ib.csv + credentials (cre.json, bcm-admin.key, bcm-admin.pem)
        proj_linked = self.day0 / "2026-linked-site"
        proj_linked.mkdir()
        (proj_linked / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj_linked / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (proj_linked / "02-devices_config.csv").symlink_to(shared_csv)
        (proj_linked / "ib.csv").symlink_to("02-devices_config.csv")
        cre_payload = b'{"type":"service_account","client_email":"bot@example.iam.gserviceaccount.com"}\n'
        bcm_key_payload = ("-----BEGIN " + "PRIVATE KEY-----\nsynthetic-test-only-material\n-----END " + "PRIVATE KEY-----\n").encode("ascii")
        bcm_pem_payload = b"-----BEGIN CERTIFICATE-----\nsynthetic-test-cert\n-----END CERTIFICATE-----\n"
        (proj_linked / "cre.json").write_bytes(cre_payload)
        (proj_linked / "bcm-admin.key").write_bytes(bcm_key_payload)
        (proj_linked / "bcm-admin.pem").write_bytes(bcm_pem_payload)

        # Project 2: incomplete historical project missing 02-devices_config.csv and 02-dhcp-subnet_config.csv
        proj_incomplete = self.day0 / "2025-incomplete-site"
        proj_incomplete.mkdir()
        (proj_incomplete / "01-global.yaml").write_text("schema_version: 1\n", encoding="utf-8")

        single_out = Path(self._tmp.name).resolve() / "single-download.tar.gz"
        all_out = Path(self._tmp.name).resolve() / "all-download.tar.gz"

        with mock.patch.multiple(TAR_DOWNLOAD.package_core, ROOT=self.root, DAY0=self.day0):
            # Single-project download archive
            buf_single = io.StringIO()
            with redirect_stdout(buf_single):
                TAR_DOWNLOAD.create_day0_archive(
                    TAR_DOWNLOAD.parse_args([str(proj_linked), "-o", str(single_out)])
                )
            single_text = buf_single.getvalue()
            self.assertIn("[NON-DEPLOYABLE]", single_text)
            self.assertIn("[REHYDRATE-LIMIT]", single_text)
            self.assertIn("2026-linked-site", single_text)
            self.assertIn("02-devices_config.csv", single_text)
            self.assertIn("import-from-download.py", single_text)

            with tarfile.open(single_out, "r:gz") as tf:
                names = set(tf.getnames())
                self.assertIn("DAY0-Prepare/2026-linked-site/cre.json", names)
                self.assertIn("DAY0-Prepare/2026-linked-site/bcm-admin.key", names)
                self.assertIn("DAY0-Prepare/2026-linked-site/bcm-admin.pem", names)
                self.assertEqual(
                    cre_payload,
                    tf.extractfile("DAY0-Prepare/2026-linked-site/cre.json").read(),
                )
                self.assertEqual(
                    bcm_key_payload,
                    tf.extractfile("DAY0-Prepare/2026-linked-site/bcm-admin.key").read(),
                )

            # --all-day0 reports rehydration limitations per project AND preserves credentials completely
            buf_all = io.StringIO()
            with redirect_stdout(buf_all):
                TAR_DOWNLOAD.create_day0_archive(
                    TAR_DOWNLOAD.parse_args(["--all-day0", "-o", str(all_out)])
                )
            all_text = buf_all.getvalue()
            self.assertIn("[REHYDRATE-LIMIT] 2026-linked-site", all_text)
            self.assertIn("[REHYDRATE-LIMIT] 2025-incomplete-site", all_text)
            self.assertIn("[NON-DEPLOYABLE] 2025-incomplete-site 缺失核心文件", all_text)

            with tarfile.open(all_out, "r:gz") as tf:
                all_names = set(tf.getnames())
                self.assertIn("DAY0-Prepare/2026-linked-site/cre.json", all_names)
                self.assertIn("DAY0-Prepare/2026-linked-site/bcm-admin.key", all_names)
                self.assertIn("DAY0-Prepare/2025-incomplete-site/01-global.yaml", all_names)

            # Adding a project with a symlinked 01-global.yaml fails --all-day0 closed before output creation
            bad_proj = self.day0 / "2026-bad-global-link"
            bad_proj.mkdir()
            (bad_proj / "01-global.yaml").symlink_to(proj_linked / "01-global.yaml")
            bad_out = Path(self._tmp.name).resolve() / "bad-download.tar.gz"
            with self.assertRaisesRegex(ValueError, "01-global.yaml"):
                TAR_DOWNLOAD.create_day0_archive(
                    TAR_DOWNLOAD.parse_args(["--all-day0", "-o", str(bad_out)])
                )
            self.assertFalse(bad_out.exists())

        # Template 01-global.yaml documents full backup via tar-for-download around common.mgmt.bcm.
        template_global = (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8")
        self.assertIn("随 tar-for-download 完整备份", template_global)
        self.assertNotIn("不进下载包", template_global)
        self.assertNotIn("不进 Git / tar-for-download", template_global)

    def test_a3_tar_for_download_enforces_0600_and_sudo_invoker_ownership_across_all_modes(self) -> None:
        proj = self.day0 / "2026-cred-site"
        proj.mkdir(parents=True)
        (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj / "02-devices_config.csv").write_text("hostname,type\nib-01,ib\n", encoding="utf-8")
        (proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (proj / "cre.json").write_text('{"client_email":"bot@example.com"}\n', encoding="utf-8")
        os.chmod(proj / "cre.json", 0o600)

        out_dir = Path(self._tmp.name).resolve() / "archives"
        out_dir.mkdir(mode=0o755)
        single_out = out_dir / "single.tar.gz"
        all_out = out_dir / "all.tar.gz"
        overwrite_out = out_dir / "overwrite.tar.gz"
        overwrite_out.write_bytes(b"old-world-readable")
        os.chmod(overwrite_out, 0o644)

        self.assertIn("0600", TAR_DOWNLOAD.HELP_EPILOG)
        self.assertNotIn("0644", TAR_DOWNLOAD.HELP_EPILOG)

        prev_umask = os.umask(0o022)
        try:
            with mock.patch.multiple(TAR_DOWNLOAD.package_core, ROOT=self.root, DAY0=self.day0):
                with redirect_stdout(io.StringIO()):
                    TAR_DOWNLOAD.create_day0_archive(
                        TAR_DOWNLOAD.parse_args([str(proj), "-o", str(single_out)])
                    )
                    TAR_DOWNLOAD.create_day0_archive(
                        TAR_DOWNLOAD.parse_args(["--all-day0", "-o", str(all_out)])
                    )
                    TAR_DOWNLOAD.create_day0_archive(
                        TAR_DOWNLOAD.parse_args([str(proj), "-o", str(overwrite_out), "--force"])
                    )
        finally:
            os.umask(prev_umask)

        for built in (single_out, all_out, overwrite_out):
            self.assertEqual(0o600, stat.S_IMODE(built.lstat().st_mode), f"{built} must be 0600")

        # Verify sudo invoker fchown handoff when geteuid() == 0 and valid non-zero SUDO_UID/SUDO_GID exist.
        fchown_calls: list[tuple[int, int]] = []

        def fake_fchown(fd: int, uid: int, gid: int) -> None:
            st = os.fstat(fd)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(1, st.st_nlink)
            fchown_calls.append((uid, gid))

        sudo_out = out_dir / "sudo-single.tar.gz"
        with mock.patch.multiple(TAR_DOWNLOAD.package_core, ROOT=self.root, DAY0=self.day0), \
                mock.patch.dict(os.environ, {"SUDO_UID": "1001", "SUDO_GID": "1002", "SUDO_USER": "opuser"}, clear=False), \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch("os.fchown", side_effect=fake_fchown), \
                redirect_stdout(io.StringIO()):
            TAR_DOWNLOAD.create_day0_archive(
                TAR_DOWNLOAD.parse_args([str(proj), "-o", str(sudo_out)])
            )
        self.assertEqual([(1001, 1002)], fchown_calls)
        self.assertEqual(0o600, stat.S_IMODE(sudo_out.lstat().st_mode))

        # SUDO_UID=0 must NOT fchown to 0:0 via sudo handoff.
        fchown_calls.clear()
        sudo_root_out = out_dir / "sudo-root.tar.gz"
        with mock.patch.multiple(TAR_DOWNLOAD.package_core, ROOT=self.root, DAY0=self.day0), \
                mock.patch.dict(os.environ, {"SUDO_UID": "0", "SUDO_GID": "0", "SUDO_USER": "root"}, clear=False), \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch("os.fchown", side_effect=fake_fchown), \
                redirect_stdout(io.StringIO()):
            TAR_DOWNLOAD.create_day0_archive(
                TAR_DOWNLOAD.parse_args([str(proj), "-o", str(sudo_root_out)])
            )
        self.assertEqual([], fchown_calls)

    def test_b3_tar_for_download_reopen_detects_subdir_external_symlinks_and_hardlinks(self) -> None:
        IMPORTER = _load_script("v3121_fb7_importer", "tools/import-from-download.py")
        outside_dir = Path(self._tmp.name).resolve() / "outside-shared"
        outside_dir.mkdir()
        outside_csv = outside_dir / "source.csv"
        outside_csv.write_text("a,b\n1,2\n", encoding="utf-8")

        # 1) Project with subdir absolute symlink + subdir relative escaping symlink
        proj_sub = self.day0 / "2026-subdir-link"
        (proj_sub / "p2p").mkdir(parents=True)
        (proj_sub / "99-output-ztp/r1").mkdir(parents=True)
        (proj_sub / "99-output-ztp/latest").symlink_to("r1")  # excluded rebuildable link -> must NOT warn!
        (proj_sub / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj_sub / "02-devices_config.csv").write_text("hostname,type\nib-01,ib\n", encoding="utf-8")
        (proj_sub / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (proj_sub / "p2p/source.csv").symlink_to(outside_csv)
        (proj_sub / "p2p/escape_rel.csv").symlink_to("../../../../outside-shared/source.csv")

        # 2) Project with archive hardlink (p2p/historical.yaml -> 01-global.yaml)
        proj_hl = self.day0 / "2026-hardlink-site"
        (proj_hl / "p2p").mkdir(parents=True)
        (proj_hl / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj_hl / "02-devices_config.csv").write_text("hostname,type\nib-01,ib\n", encoding="utf-8")
        (proj_hl / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        os.link(proj_hl / "01-global.yaml", proj_hl / "p2p/historical.yaml")

        # 3) Clean project with internal non-chained ib.csv -> 02-devices_config.csv + omitted latest link
        proj_clean = self.day0 / "2026-clean-site"
        (proj_clean / "99-output-ztp/r1").mkdir(parents=True)
        (proj_clean / "99-output-ztp/latest").symlink_to("r1")
        (proj_clean / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj_clean / "02-devices_config.csv").write_text("hostname,type\nib-01,ib\n", encoding="utf-8")
        (proj_clean / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (proj_clean / "ib.csv").symlink_to("02-devices_config.csv")

        out_sub = Path(self._tmp.name).resolve() / "sub.tar.gz"
        out_hl = Path(self._tmp.name).resolve() / "hl.tar.gz"
        out_all = Path(self._tmp.name).resolve() / "all-b3.tar.gz"

        with mock.patch.multiple(TAR_DOWNLOAD.package_core, ROOT=self.root, DAY0=self.day0):
            buf_sub = io.StringIO()
            with redirect_stdout(buf_sub):
                TAR_DOWNLOAD.create_day0_archive(TAR_DOWNLOAD.parse_args([str(proj_sub), "-o", str(out_sub)]))
            sub_out_text = buf_sub.getvalue()
            self.assertIn("[REHYDRATE-LIMIT] 2026-subdir-link", sub_out_text)
            self.assertIn("p2p/source.csv", sub_out_text)
            self.assertIn("p2p/escape_rel.csv", sub_out_text)
            self.assertNotIn("99-output-ztp/latest", sub_out_text)

            buf_hl = io.StringIO()
            with redirect_stdout(buf_hl):
                TAR_DOWNLOAD.create_day0_archive(TAR_DOWNLOAD.parse_args([str(proj_hl), "-o", str(out_hl)]))
            hl_out_text = buf_hl.getvalue()
            self.assertIn("[REHYDRATE-LIMIT] 2026-hardlink-site", hl_out_text)
            self.assertIn("p2p/historical.yaml", hl_out_text)
            self.assertIn("硬链接", hl_out_text)

            buf_all = io.StringIO()
            with redirect_stdout(buf_all):
                TAR_DOWNLOAD.create_day0_archive(TAR_DOWNLOAD.parse_args(["--all-day0", "-o", str(out_all)]))
            all_out_text = buf_all.getvalue()
            self.assertIn("[REHYDRATE-LIMIT] 2026-subdir-link", all_out_text)
            self.assertIn("p2p/source.csv", all_out_text)
            self.assertIn("[REHYDRATE-LIMIT] 2026-hardlink-site", all_out_text)
            self.assertIn("p2p/historical.yaml", all_out_text)
            self.assertNotIn("[REHYDRATE-LIMIT] 2026-clean-site", all_out_text)

        # Round-trip parity against import-from-download.py::validate_members:
        with tarfile.open(out_sub, "r:gz") as tf:
            with self.assertRaises(IMPORTER.ImportErrorSafe):
                IMPORTER.validate_members(tf.getmembers(), ["2026-subdir-link"], 64 * 1024 * 1024)
        with tarfile.open(out_hl, "r:gz") as tf:
            with self.assertRaises(IMPORTER.ImportErrorSafe):
                IMPORTER.validate_members(tf.getmembers(), ["2026-hardlink-site"], 64 * 1024 * 1024)
        with tarfile.open(out_all, "r:gz") as tf:
            chosen = IMPORTER.validate_members(tf.getmembers(), ["2026-clean-site"], 64 * 1024 * 1024)
            self.assertTrue(any(name.endswith("/ib.csv") for _m, name in chosen))


class R6YamlCollectDsStoreRetentionAndRecoveryTests(unittest.TestCase):
    """Direct and dual-scenario workflow contracts for FB4/5-R6 in ztp/backup/yaml-collect.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt21-1b-r6-")
        self.addCleanup(self._tmp.cleanup)
        self.backup_root = Path(self._tmp.name).resolve() / "99-output-backup"
        self.backup_root.mkdir(mode=0o700)
        os.chmod(self.backup_root, 0o700)

    def _create_batch(self, index: int, *, with_ds_store: bool = False) -> Path:
        day = 1 + (index // 24)
        hour = index % 24
        batch_name = f"202601{day:02d}_{hour:02d}00-prod-backup"
        batch_path = Path(YAML_COLLECT._create_private_backup_tree(self.backup_root, batch_name))
        YAML_COLLECT._write_sensitive_backup_yaml(
            batch_path / "ib", "ib-leaf-01.yaml", f"# revision {index}\n- set: {{rev: {index}}}\n",
        )
        meta_path = batch_path / "collection.json"
        meta_path.write_text(json.dumps({"batch": batch_name, "index": index}) + "\n", encoding="utf-8")
        os.chmod(meta_path, 0o600)
        if with_ds_store:
            for folder in (batch_path, batch_path / "eth", batch_path / "spx", batch_path / "ib", batch_path / "nvl"):
                ds = folder / ".DS_Store"
                ds.write_bytes(b"\x00\x00\x00\x01Bud1")
                os.chmod(ds, 0o644)
        return batch_path

    def test_validated_retention_relative_allows_family_ds_store_and_rejects_unknown_leaves(self) -> None:
        self.assertEqual(
            ("20260101_0000-prod-backup", "ib", ".DS_Store"),
            YAML_COLLECT._validated_retention_relative("20260101_0000-prod-backup/ib/.DS_Store", "regular"),
        )
        self.assertEqual(
            ("20260101_0000-prod-backup", ".DS_Store"),
            YAML_COLLECT._validated_retention_relative("20260101_0000-prod-backup/.DS_Store", "regular"),
        )
        for bad_path in (
            "20260101_0000-prod-backup/ib/unexpected.txt",
            "20260101_0000-prod-backup/unknown/.DS_Store",
            "20260101_0000-prod-backup/ib/../.DS_Store",
            "20260101_0000-prod-backup/ib/.DS_Store/nested",
        ):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(YAML_COLLECT.BackupRetentionError):
                    YAML_COLLECT._validated_retention_relative(bad_path, "regular")

    def test_fresh_101_batch_rotation_prunes_oldest_batch_containing_family_ds_store(self) -> None:
        root_ds = self.backup_root / ".DS_Store"
        root_ds.write_bytes(b"\x00\x00\x00\x01Bud1")
        os.chmod(root_ds, 0o644)

        batches = [
            self._create_batch(idx, with_ds_store=(idx == 0))
            for idx in range(101)
        ]
        oldest = batches[0]
        newest = batches[-1]

        report = YAML_COLLECT._apply_backup_retention(
            self.backup_root, newest.name, environment="prod",
        )
        self.assertEqual([oldest.name], report["batch_pruned"])
        self.assertFalse(oldest.exists(), "101st rotation must cleanly delete oldest batch including .DS_Store")
        self.assertTrue(root_ds.is_file(), "root .DS_Store is ignorable and kept")
        remaining = [p.name for p in self.backup_root.iterdir() if p.is_dir()]
        self.assertEqual(100, len(remaining))

        # Journal has zero dangling transactions after clean batch prune.
        journal_path = self.backup_root.parent / ".99-output-backup.retention.jsonl"
        planned_txs: set[str] = set()
        completed_txs: set[str] = set()
        for line in journal_path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row["event"] == "delete-planned":
                planned_txs.add(row["transaction"])
            elif row["event"] in {"delete-applied", "delete-recovered"}:
                completed_txs.add(row["transaction"])
        self.assertEqual(planned_txs, completed_txs)

    def test_interrupted_v3116_directory_deletion_journal_recovers_and_rotates_cleanly(self) -> None:
        batches = [
            self._create_batch(idx, with_ds_store=(idx == 0))
            for idx in range(101)
        ]
        oldest = batches[0]
        newest = batches[-1]

        # Simulate exact .16 failure: YAML and collection.json in oldest were already unlinked & journaled,
        # then delete-planned was written for oldest/ib directory, where rmdir failed with ENOTEMPTY due to .DS_Store!
        yaml_file = oldest / "ib/ib-leaf-01.yaml"
        meta_file = oldest / "collection.json"
        yaml_ident = list(YAML_COLLECT._retention_identity(yaml_file.lstat()))
        meta_ident = list(YAML_COLLECT._retention_identity(meta_file.lstat()))
        yaml_file.unlink()
        meta_file.unlink()
        ib_ident = list(YAML_COLLECT._retention_identity((oldest / "ib").lstat()))

        journal_path = self.backup_root.parent / ".99-output-backup.retention.jsonl"
        tx_yaml = "1" * 32
        tx_meta = "2" * 32
        tx_ib_dir = "3" * 32
        journal_rows = [
            {"event": "delete-planned", "identity": yaml_ident, "kind": "regular",
             "path": f"{oldest.name}/ib/ib-leaf-01.yaml", "transaction": tx_yaml},
            {"event": "delete-applied", "path": f"{oldest.name}/ib/ib-leaf-01.yaml", "transaction": tx_yaml},
            {"event": "delete-planned", "identity": meta_ident, "kind": "regular",
             "path": f"{oldest.name}/collection.json", "transaction": tx_meta},
            {"event": "delete-applied", "path": f"{oldest.name}/collection.json", "transaction": tx_meta},
            {"event": "delete-planned", "identity": ib_ident, "kind": "directory",
             "path": f"{oldest.name}/ib", "transaction": tx_ib_dir},
        ]
        journal_fd = os.open(journal_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(
                journal_fd,
                ("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in journal_rows)).encode("utf-8"),
            )
        finally:
            os.close(journal_fd)

        # Negative check 1: if .DS_Store inside stuck oldest/ib is a symlink, recovery MUST fail closed!
        ib_ds = oldest / "ib/.DS_Store"
        ib_ds.unlink()
        ib_ds.symlink_to(newest / "collection.json")
        with self.assertRaises(YAML_COLLECT.BackupRetentionError):
            YAML_COLLECT._apply_backup_retention(self.backup_root, newest.name, environment="prod")
        self.assertTrue(ib_ds.is_symlink(), "symlink .DS_Store must never be unlinked during recovery")
        ib_ds.unlink()

        # Negative check 2: if an unknown file exists alongside .DS_Store inside stuck oldest/ib, recovery MUST fail closed!
        ib_ds.write_bytes(b"\x00\x00\x00\x01Bud1")
        os.chmod(ib_ds, 0o644)
        rogue = oldest / "ib/unexpected.txt"
        rogue.write_text("do not delete\n", encoding="utf-8")
        with self.assertRaises(YAML_COLLECT.BackupRetentionError):
            YAML_COLLECT._apply_backup_retention(self.backup_root, newest.name, environment="prod")
        self.assertTrue(rogue.is_file(), "unknown file must never be deleted during recovery")
        rogue.unlink()

        # Restore exactib directory identity after negative checks mutated oldest/ib mtime/ctime
        ib_ident_after = list(YAML_COLLECT._retention_identity((oldest / "ib").lstat()))
        journal_rows[-1]["identity"] = ib_ident_after
        journal_path.write_text(
            "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in journal_rows),
            encoding="utf-8",
        )
        os.chmod(journal_path, 0o600)

        # Positive recovery + rotation: recovers oldest/ib AND prunes remaining oldest batch down to 100 batches!
        report = YAML_COLLECT._apply_backup_retention(
            self.backup_root, newest.name, environment="prod",
        )
        self.assertEqual([oldest.name], report["batch_pruned"])
        self.assertFalse(oldest.exists())
        remaining = [p.name for p in self.backup_root.iterdir() if p.is_dir()]
        self.assertEqual(100, len(remaining))

        events = [json.loads(line) for line in journal_path.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(
            any(e.get("transaction") == tx_ib_dir and e.get("event") == "delete-recovered" for e in events),
            "stuck directory transaction must record delete-recovered",
        )


if __name__ == "__main__":
    unittest.main()
