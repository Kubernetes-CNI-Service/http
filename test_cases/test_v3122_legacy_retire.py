#!/usr/bin/env python3
"""v3.1.22 WT-22-3A contracts: legacy Docker/upload-sync/finish-project retirement & FB9-J4/J5/J6.

Covers:
  1. Full-repo `git ls-files`, AST import scan, and decoupled module source scan proving zero
     remaining retired assets or active imports/references to legacy Docker (`infra/docker/*`),
     upload/sync/shared-artifact bundles, or `finish-project` 4-piece suite.
  2. Clean `--help` (exit 0) across `11-load.py`, `generate-monitor-html.py`,
     `import-from-download.py`, `tar-for-download.py`, `initial-setup.py`, and `upgrade.py`,
     plus retired-flag rejection (`11-load.py --type`, `import-from-download.py --finish`,
     `tar-for-download.py --full-workspace`), legacy `finish-pending.json` operator hint,
     and dynamic `infra/apache/boundary.py` verification on Supervisor backend.
  3. `FB9-J4` (omitted `--project` + `activate-project` switch A -> B or inode replacement during
     confirmation prompt -> 0 `13-unload` calls, 0 archives), `FB9-J5` (2 MiB free disk + 3 MiB
     external symlinked `02-devices_config.csv` -> fails BEFORE `13-unload` with 0 stop calls),
     and `FB9-J6` (simulated Linux without `.git` -> collects service snapshot & marks
     `git_head: unknown`).
"""

from __future__ import annotations

import ast
from collections import namedtuple
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import operator_identity  # noqa: E402

DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])

RETIRED_EXACT_PATHS = frozenset({
    "requirements-container-top-level.lock",
    "tools/package-project-image.py",
    "tools/sync-code.py",
    "tools/tar-for-upload.py",
    "tools/deploy-upload-archive.py",
    "tools/deployment_prewrite_guard.py",
    "tools/package-shared-artifacts.py",
    "tools/deploy-shared-artifacts.py",
    "tools/finish-project.py",
    "tools/finished_bundle.py",
    "tools/finished_project_state.py",
    "tools/rehydrate-finished.py",
    "Finished-projects/.gitignore",
    "Finished-projects/README.txt",
    "test_cases/test_finish_project.py",
    "test_cases/test_finished_bundle.py",
    "test_cases/test_finish_transaction_state.py",
    "test_cases/test_finish_deployment_interlock.py",
    "test_cases/test_finish_native_workflow.py",
    "test_cases/test_finish_docker_workflow.py",
    "test_cases/test_finish_whitelist_workflow.py",
    "test_cases/test_finished_project_import.py",
    "test_cases/test_finished_project_rehydrate.py",
    "test_cases/test_finished_project_lifecycle.py",
    "test_cases/test_ztp_container_runtime.py",
    "test_cases/test_image_context_safety.py",
    "test_cases/test_docker_management_ssh_key.py",
    "test_cases/test_docker_destructive_confirmation.py",
    "test_cases/test_docker_destructive_confirmation_workflow.py",
    "test_cases/test_project_image_bundle.py",
    "test_cases/test_project_image_owned_guard.py",
    "test_cases/project_image_owned_guard_outer.py",
    "test_cases/test_upload_package_contract.py",
    "test_cases/test_shared_artifact_bundle.py",
    "test_cases/test_deploy_upload_archive.py",
    "test_cases/test_predeploy_test_gate.py",
})

RETIRED_IMPORT_MODULES = frozenset({
    "finished_project_state",
    "finished_bundle",
    "finish_project",
    "rehydrate_finished",
    "sync_code",
    "tar_for_upload",
    "deploy_upload_archive",
    "deployment_prewrite_guard",
    "package_shared_artifacts",
    "deploy_shared_artifacts",
    "package_project_image",
})

RETIRED_SOURCE_TOKENS = (
    "finished_project_state",
    "finished_bundle",
    "finish-project",
    "rehydrate-finished",
    "sync-code",
    "tar-for-upload",
    "deploy-upload-archive",
    "deployment_prewrite_guard",
    "package-shared-artifacts",
    "deploy-shared-artifacts",
    "package-project-image",
    "infra/docker/",
)

DECOUPLED_WT22_3A_FILES = (
    "AGENTS.md",
    ".gitignore",
    "DAY0-Prepare/11-load.py",
    "tools/deployment_lock.py",
    "monitor/generate-monitor-html.py",
    "tools/import-from-download.py",
    "tools/_package_common.py",
    "tools/tar-for-download.py",
    "infiniband/bringup/xdr-initial-setup/initial-setup.py",
    "infiniband/bringup/xdr-upgrade/upgrade.py",
    "infra/dependencies.json",
)


def _owned_temp_root() -> Path:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp"
    base = Path(raw).resolve()
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_module(module_name: str, relative: str):
    target = ROOT / relative
    spec = importlib.util.spec_from_file_location(module_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _is_allowed_passive_line(relative: str, line: str) -> bool:
    """Allow only neutral residual-marker checks and passive legacy recovery text."""
    if relative == "DAY0-Prepare/11-load.py":
        if ".sync-code-in-progress" in line or "sync-code" in line and "同步" in line:
            return True
        if "finish-project 已在 v3.1.22 退役" in line:
            return True
        if "recover-monitor-authority" in line:
            return True
    if relative == "monitor/generate-monitor-html.py":
        if "deploy-preloaded" in line or "infra/docker/deploy.sh deploy" in line:
            return True
    if relative == "tools/import-from-download.py":
        if ".sync-code-global.sha256" in line or "sync-code 共同基线" in line:
            return True
    return False


class LegacyRetirementCensusTests(unittest.TestCase):
    """Full-repo census proving complete retirement and zero active coupling."""

    def test_retired_files_and_infra_docker_directory_are_completely_removed(self) -> None:
        tracked = subprocess.check_output(
            ["git", "--no-optional-locks", "-C", str(ROOT), "ls-files"],
            text=True,
        ).splitlines()
        tracked_set = set(tracked)

        lingering_docker = [p for p in tracked if p.startswith("infra/docker/")]
        lingering_finished_dir = [p for p in tracked if p.startswith("Finished-projects/")]
        self.assertEqual([], lingering_docker)
        self.assertEqual([], lingering_finished_dir)
        self.assertEqual(set(), RETIRED_EXACT_PATHS & tracked_set)

        for rel in RETIRED_EXACT_PATHS:
            self.assertFalse((ROOT / rel).exists(), f"retired file still on disk: {rel}")
        self.assertFalse((ROOT / "infra/docker").exists())
        self.assertEqual(
            0,
            subprocess.run(
                ["git", "--no-optional-locks", "-C", str(ROOT), "check-ignore", "-q", "Finished-projects/probe"],
                check=False,
            ).returncode,
        )
        # Root .dockerignore belongs to WT-22-3B and must remain intact!
        self.assertTrue((ROOT / ".dockerignore").is_file())
        self.assertTrue((ROOT / "infra/requirements-issue-tracker-engine.txt").is_file())

    def test_ast_and_source_scan_prove_zero_imports_or_active_references(self) -> None:
        tracked = subprocess.check_output(
            ["git", "--no-optional-locks", "-C", str(ROOT), "ls-files"],
            text=True,
        ).splitlines()

        third_party_prefixes = (
            "monitor/issue-tracker/cabletracker/",
            "ztp/tools/spx_config/",
        )
        bad_imports: list[str] = []
        for rel in tracked:
            if rel.startswith(("test_cases/", "docs/", *third_party_prefixes)):
                continue
            if not rel.endswith((".py", ".cgi")):
                continue
            path = ROOT / rel
            if path.is_symlink() or not path.is_file():
                continue
            tree = ast.parse(path.read_bytes(), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = alias.name.replace("-", "_").split(".")
                        if any(part in RETIRED_IMPORT_MODULES for part in parts) or alias.name.startswith("infra.docker"):
                            bad_imports.append(f"{rel}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mod_norm = node.module.replace("-", "_")
                    parts = mod_norm.split(".")
                    if any(part in RETIRED_IMPORT_MODULES for part in parts) or node.module.startswith("infra.docker"):
                        bad_imports.append(f"{rel}:{node.lineno}: from {node.module} import ...")
        self.assertEqual([], bad_imports)

        token_re = re.compile("|".join(re.escape(tok) for tok in RETIRED_SOURCE_TOKENS))
        active_hits: list[str] = []
        for rel in DECOUPLED_WT22_3A_FILES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for lineno, raw_line in enumerate(text.splitlines(), 1):
                stripped = raw_line.strip()
                if stripped.startswith("#"):
                    continue
                if token_re.search(raw_line) and not _is_allowed_passive_line(rel, raw_line):
                    active_hits.append(f"{rel}:{lineno}: {stripped[:120]}")
        self.assertEqual([], active_hits)

        # Neutral project_contract.py reserved-name protection & http-doctor.py residual check remain intact
        pc_text = (ROOT / "tools/project_contract.py").read_text(encoding="utf-8")
        self.assertIn("Finished-projects", pc_text)
        doctor_text = (ROOT / "tools/http-doctor.py").read_text(encoding="utf-8")
        self.assertIn("finish-pending.json", doctor_text)

    def test_decoupled_entrypoints_help_and_retired_flags_behave_cleanly(self) -> None:
        entrypoints = (
            "DAY0-Prepare/11-load.py",
            "monitor/generate-monitor-html.py",
            "tools/import-from-download.py",
            "tools/tar-for-download.py",
            "infiniband/bringup/xdr-initial-setup/initial-setup.py",
            "infiniband/bringup/xdr-upgrade/upgrade.py",
        )
        for rel in entrypoints:
            with self.subTest(entrypoint=rel):
                res = subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel), "--help"],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(0, res.returncode, f"{rel} --help failed:\n{res.stderr}")
                self.assertIn("usage:", res.stdout.casefold())

        # Retired CLI flags exit 2 with actionable guidance
        retired_checks = (
            ("DAY0-Prepare/11-load.py", ["--type", "prod"], "--ztp-monitor-scope"),
            ("tools/import-from-download.py", ["demo.tar.gz", "--finish"], "REQ27"),
            ("tools/tar-for-download.py", ["--full-workspace"], "REQ22-B"),
        )
        for rel, bad_args, expected_hint in retired_checks:
            with self.subTest(script=rel, bad_args=bad_args):
                res = subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel), *bad_args],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(2, res.returncode, res.stdout + res.stderr)
                self.assertIn(expected_hint, res.stderr)

    def test_load_lock_and_supervisor_dynamic_apache_boundary_contracts(self) -> None:
        load_mod = _load_module("wt22_3a_load_under_test", "DAY0-Prepare/11-load.py")
        lock_mod = _load_module("wt22_3a_lock_under_test", "tools/deployment_lock.py")
        boundary_mod = _load_module("wt22_3a_boundary_under_test", "infra/apache/boundary.py")
        importer_mod = _load_module("wt22_3a_importer_under_test", "tools/import-from-download.py")

        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt22-3a-decouple-") as tmp:
            base = Path(tmp).resolve()
            lock_path = base / "deployment.lock"

            # 1) deployment_lock accepts optional finish_transaction_id as a harmless no-op
            with lock_mod.deployment_lock(base, finish_transaction_id="legacy-tx-01", lock_path=lock_path) as fd:
                self.assertIsInstance(fd, int)

            # 2) 11-load.py emits clear operator cleanup guidance when legacy finish-pending.json exists
            legacy_pending = base / "finish-pending.json"
            legacy_pending.write_text('{"project":"legacy-site"}\n', encoding="utf-8")
            with mock.patch.multiple(
                load_mod,
                DEPLOYMENT_LOCK=lock_path,
                LEGACY_FINISH_PENDING_PATH=legacy_pending,
            ):
                with self.assertRaisesRegex(load_mod.LoadError, "finish-pending.json.*http-doctor"):
                    load_mod.acquire_deployment_lock(exclusive=True)
            # Lock must be released after refusing!
            with lock_mod.deployment_lock(base, lock_path=lock_path) as fd2:
                self.assertIsInstance(fd2, int)

            # 3) 11-load.py supervisor backend validates Apache boundary dynamically via infra/apache/boundary.py
            http_root = base / "srv/http-ztp"
            (http_root / "infra/apache").mkdir(parents=True)
            (http_root / "infra/apache/boundary.py").write_bytes(
                (ROOT / "infra/apache/boundary.py").read_bytes()
            )
            conf_file = base / "http-ztp-public-boundary.conf"
            rendered = boundary_mod.render_apache_public_boundary(
                http_root, ztp_url_prefix="/ztp-container"
            )
            conf_file.write_text(rendered, encoding="utf-8")
            supervisor = SimpleNamespace(name="supervisor")
            with mock.patch.multiple(
                load_mod,
                HTTP_ROOT=http_root,
                INFRA_DIR=http_root / "infra",
                APACHE_PUBLIC_BOUNDARY_CONF=conf_file,
            ), redirect_stdout(io.StringIO()):
                load_mod.verify_apache_publication_boundary(
                    runtime_backend=supervisor, ztp_url_prefix="/ztp-container"
                )
                with self.assertRaisesRegex(load_mod.LoadError, "不一致"):
                    load_mod.verify_apache_publication_boundary(
                        runtime_backend=supervisor, ztp_url_prefix="/ztp"
                    )

            # 4) import-from-download.py rejects legacy http-ztp-finished/ bundle cleanly
            retired_tar = base / "http-ztp-finished-legacy.tar.gz"
            with tarfile.open(retired_tar, "w:gz") as tf:
                d = tarfile.TarInfo("http-ztp-finished")
                d.type = tarfile.DIRTYPE
                d.mode = 0o700
                tf.addfile(d)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = importer_mod.main([str(retired_tar), "--review-only", "--review-root", str(base / "rev")])
            self.assertEqual(1, rc)
            self.assertIn("http-ztp-finished", err_buf.getvalue())


class TarForDownloadFb9HardeningTests(unittest.TestCase):
    """FB9-J4 + J5 + J6 tests on tools/tar-for-download.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt22-3a-fb9-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root = self.base / "http"
        self.day0 = self.http_root / "DAY0-Prepare"
        self.proj_a = self.day0 / "site-alpha"
        self.proj_b = self.day0 / "site-beta"
        for proj in (self.proj_a, self.proj_b):
            proj.mkdir(parents=True)
            (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
            (proj / "02-devices_config.csv").write_text("hostname,type\nleaf-01,eth\n", encoding="utf-8")
            (proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
        (self.day0 / "activate-project").symlink_to("site-alpha")
        self.lock_file = self.base / "deployment.lock"
        self.download = _load_module("wt22_3a_tar_download_fb9", "tools/tar-for-download.py")

    def test_fb9_j4_omitted_project_switch_and_inode_swap_during_prompt_abort_before_unload(self) -> None:
        unload_calls: list[list[str]] = []

        def fake_unload(cmd, **_kw):
            unload_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="[OK]\n", stderr="")

        # Scenario 1: --project omitted; activate-project switches A -> B at confirmation callback!
        out_switch = self.base / "switch-race.tar.gz"

        def switch_active_to_b(_prompt: str) -> str:
            ptr = self.day0 / "activate-project"
            tmp_ptr = self.day0 / ".activate-project.race"
            tmp_ptr.symlink_to("site-beta")
            os.replace(tmp_ptr, ptr)
            return "yes"

        with mock.patch.dict(os.environ, {
            operator_identity.DEPLOYMENT_LOCK_ENV: str(self.lock_file),
            "HTTP_ZTP_RUNTIME_BACKEND": "systemd",
        }), mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.day0,
        ), mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(sys.stdin, "isatty", return_value=True):
            with self.assertRaisesRegex(ValueError, "激活项目|身份|已变化"):
                self.download.create_day0_archive(
                    self.download.parse_args(["--stop-services", "-o", str(out_switch)]),
                    http_root=self.http_root,
                    unload_runner=fake_unload,
                    input_fn=switch_active_to_b,
                )

        self.assertEqual([], unload_calls, "13-unload must NOT be called when activate-project switched!")
        self.assertFalse(out_switch.exists())
        self.assertEqual([], list(self.base.glob(".*.tar.gz")))

        # Scenario 2: Same project name site-alpha, but directory replaced with a new inode during prompt!
        (self.day0 / "activate-project").unlink()
        (self.day0 / "activate-project").symlink_to("site-alpha")
        out_inode = self.base / "inode-race.tar.gz"

        def replace_project_a_inode(_prompt: str) -> str:
            moved = self.day0 / ".site-alpha.old"
            self.proj_a.rename(moved)
            self.proj_a.mkdir()
            for name in ("01-global.yaml", "02-devices_config.csv", "02-dhcp-subnet_config.csv"):
                (self.proj_a / name).write_bytes((moved / name).read_bytes())
            return "yes"

        with mock.patch.dict(os.environ, {
            operator_identity.DEPLOYMENT_LOCK_ENV: str(self.lock_file),
            "HTTP_ZTP_RUNTIME_BACKEND": "systemd",
        }), mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.day0,
        ), mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(sys.stdin, "isatty", return_value=True):
            with self.assertRaisesRegex(ValueError, "激活项目|inode|身份|已变化"):
                self.download.create_day0_archive(
                    self.download.parse_args(["--stop-services", "-o", str(out_inode)]),
                    http_root=self.http_root,
                    unload_runner=fake_unload,
                    input_fn=replace_project_a_inode,
                )

        self.assertEqual([], unload_calls, "13-unload must NOT be called when project inode changed!")
        self.assertFalse(out_inode.exists())

    def test_fb9_j5_external_symlink_size_and_readability_checked_before_13_unload(self) -> None:
        ext_dir = self.base / "external-inputs"
        ext_dir.mkdir()
        big_csv = ext_dir / "master-3mib-devices.csv"
        header = b"hostname,type\n"
        big_csv.write_bytes(header + b"x" * (3 * 1024 * 1024 - len(header)))

        proj_csv = self.proj_a / "02-devices_config.csv"
        proj_csv.unlink()
        proj_csv.symlink_to(big_csv)

        unload_calls: list[list[str]] = []

        def fake_unload(cmd, **_kw):
            unload_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="[OK]\n", stderr="")

        out_low_disk = self.base / "low-disk.tar.gz"
        two_mib = 2 * 1024 * 1024
        with mock.patch.dict(os.environ, {
            operator_identity.DEPLOYMENT_LOCK_ENV: str(self.lock_file),
            "HTTP_ZTP_RUNTIME_BACKEND": "systemd",
        }), mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.day0,
        ), mock.patch("os.geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "空间不足"):
                self.download.create_day0_archive(
                    self.download.parse_args(["--stop-services", "--yes", "-o", str(out_low_disk)]),
                    http_root=self.http_root,
                    unload_runner=fake_unload,
                    disk_usage_fn=lambda _p: DiskUsage(total=10 * two_mib, used=8 * two_mib, free=two_mib),
                )

        self.assertEqual([], unload_calls, "2 MiB free + 3 MiB symlink target must fail BEFORE 13-unload!")
        self.assertFalse(out_low_disk.exists())

        # Broken external symlink also fails BEFORE 13-unload even when free disk space is ample!
        big_csv.unlink()
        out_broken = self.base / "broken-link.tar.gz"
        with mock.patch.dict(os.environ, {
            operator_identity.DEPLOYMENT_LOCK_ENV: str(self.lock_file),
            "HTTP_ZTP_RUNTIME_BACKEND": "systemd",
        }), mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.day0,
        ), mock.patch("os.geteuid", return_value=0):
            with self.assertRaises((OSError, ValueError, RuntimeError)):
                self.download.create_day0_archive(
                    self.download.parse_args(["--stop-services", "--yes", "-o", str(out_broken)]),
                    http_root=self.http_root,
                    unload_runner=fake_unload,
                    disk_usage_fn=lambda _p: DiskUsage(total=100 * two_mib, used=two_mib, free=99 * two_mib),
                )
        self.assertEqual([], unload_calls, "Broken external input symlink must fail BEFORE 13-unload!")
        self.assertFalse(out_broken.exists())

    def test_fb9_j6_linux_without_dot_git_collects_service_snapshot_and_marks_git_head_unknown(self) -> None:
        self.assertFalse((self.http_root / ".git").exists())
        fake_etc = self.base / "fake-linux-fs"
        dhcp_conf = fake_etc / "etc/dhcp/dhcpd.conf"
        dhcp_leases = fake_etc / "var/lib/dhcp/dhcpd.leases"
        apache_sites = fake_etc / "etc/apache2/sites-enabled"
        dhcp_conf.parent.mkdir(parents=True)
        dhcp_leases.parent.mkdir(parents=True)
        apache_sites.mkdir(parents=True)
        dhcp_conf.write_text("authoritative;\n", encoding="utf-8")
        dhcp_leases.write_text("lease 192.0.2.50 { binding state active; }\n", encoding="utf-8")
        (apache_sites / "http-ztp.conf").write_text("<VirtualHost *:80>\n</VirtualHost>\n", encoding="utf-8")

        fake_host_paths = {
            "etc/dhcp/dhcpd.conf": dhcp_conf,
            "var/lib/dhcp/dhcpd.leases": dhcp_leases,
            "var/log/apache2/access.log": fake_etc / "var/log/apache2/missing-access.log",
        }

        def fake_linux_runner(cmd, **_kw):
            prog = cmd[0]
            return subprocess.CompletedProcess(cmd, 0, stdout=f"simulated-{prog}-ok\n", stderr="")

        out_tar = self.base / "linux-no-git-download.tar.gz"
        with mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.day0,
        ), mock.patch.multiple(
            self.download,
            DEFAULT_HOST_SNAPSHOT_PATHS=fake_host_paths,
            APACHE_SITES_ENABLED_DIR=apache_sites,
        ), mock.patch.object(self.download.sys, "platform", "linux"), \
                mock.patch.object(self.download.shutil, "which", return_value="/usr/bin/fake"), \
                redirect_stdout(io.StringIO()):
            self.download.create_day0_archive(
                self.download.parse_args(["-p", "site-alpha", "-o", str(out_tar)]),
                http_root=self.http_root,
                service_snapshot_paths=None,
                command_runner=fake_linux_runner,
            )

        with tarfile.open(out_tar, "r:gz") as tf:
            names = set(tf.getnames())
            self.assertIn("service-snapshot/etc/dhcp/dhcpd.conf", names)
            self.assertIn("service-snapshot/var/lib/dhcp/dhcpd.leases", names)
            self.assertIn("service-snapshot/etc/apache2/sites-enabled/http-ztp.conf", names)
            self.assertIn("service-snapshot/services-status.txt", names)
            self.assertIn("service-snapshot/journalctl.txt", names)
            summary = tf.extractfile("service-snapshot/host-summary.txt").read().decode("utf-8")
            self.assertIn("git_head: unknown", summary)
            self.assertIn("simulated-ip-ok", summary)
            manifest = json.loads(tf.extractfile("archive-manifest.json").read().decode("utf-8"))
            self.assertIsNone(manifest["git_head"])


if __name__ == "__main__":
    unittest.main()
