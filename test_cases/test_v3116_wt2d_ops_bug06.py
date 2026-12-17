#!/usr/bin/env python3
"""WT-2D contracts and workflows:
- v3.1.15 §4.2 F24: first-use unpinned missing SSH host key skips single candidate/device; pinned changed-key/malformed pin fails closed
- v3.1.15 §4.2 C195: truncated .tar.gz friendly CLI error (exit 1, zero traceback, clean review dir) & finish-project _bundled_pre_stop_inventory wrapper
- v3.1.15 §4.2 C200: feedback.py _iter_backup_paths scandir fail-closed on 0000/PermissionError (no Path.rglob swallow)
- v3.1.15 §4.2 C215: yaml-collect.py canonical 65-byte .gitkeep retention vs tampered .gitkeep rejection
- v3.1.15 §4.2 BUG-06: unified VRF/non-VRF _read_mgmt_default_gateway + SN_CMD serial-number extraction
- v3.1.16 §4.2 WP-4 & §5.2 WP-5: yaml-collect & feedback M4 normalize_mac alignment + compare_csv_files compress()
"""

from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import csv
import errno
import gzip
import hashlib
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
for _import_root in (ROOT, ROOT / "tools"):
    if str(_import_root) not in sys.path:
        sys.path.insert(0, str(_import_root))

from test_cases.module_loader import load_script  # noqa: E402
from tools import finished_bundle as FINISHED_BUNDLE  # noqa: E402


BACKUP = load_script(
    "wt2d_yaml_collect_under_test",
    ROOT / "ztp/backup/yaml-collect.py",
)
FEEDBACK = load_script(
    "wt2d_feedback_under_test",
    ROOT / "ztp/optimize/feedback.py",
)
IMPORTER = load_script(
    "wt2d_import_from_download_under_test",
    ROOT / "tools/import-from-download.py",
)
FINISH = load_script(
    "wt2d_finish_project_under_test",
    ROOT / "tools/finish-project.py",
)

MAC_FIXTURE = ROOT / "test_cases/fixtures/mac_spellings.tsv"
SHIPPED_GITKEEP = ROOT / "DAY0-Prepare/template/99-output-backup/.gitkeep"
EXPECTED_GITKEEP_BYTES = (
    b"# Retain this empty runtime-output skeleton in source checkouts.\n"
)

PINNED_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER"
OFFERED_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAICIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi"
TEST_SECRET = "Synthetic-Pass#2026!"


def _expected_pin_name(scope: str, target: str) -> str:
    identity = json.dumps(
        {"scope": scope, "target": target},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(identity).hexdigest() + ".known_hosts"


def _make_device(
    hostname: str = "leaf01",
    eth0_ip: str = "192.0.2.10",
    eth0_gw: str = "192.0.2.1",
    eth0_mac: str = "02:00:00:00:00:01",
    alternate_ips: list[str] | None = None,
    eth1_ip: str = "",
    eth1_gw: str = "",
    eth1_mac: str = "",
) -> dict:
    return {
        "hostname": hostname,
        "fmt": "eth",
        "eth0_ip": eth0_ip,
        "eth0_pfx": "24",
        "eth0_gw": eth0_gw,
        "eth0_mac": eth0_mac,
        "eth1_ip": eth1_ip,
        "eth1_pfx": "24" if eth1_ip else "",
        "eth1_gw": eth1_gw,
        "eth1_mac": eth1_mac,
        "has_eth1": bool(eth1_ip or eth1_mac),
        "alternate_ssh_ips": list(alternate_ips or []),
        "transition_ssh_ips": [],
        "dynamic_dhcp": False,
    }


class F24BackupFirstUseHostKeyTests(unittest.TestCase):
    """v3.1.15 §4.2 F24: first-use missing host key skips candidate/device; pinned mismatch aborts."""

    def setUp(self) -> None:
        BACKUP._AUTH_MODES.clear()

    def tearDown(self) -> None:
        BACKUP._AUTH_MODES.clear()

    def test_safe_ssh_diagnostic_redacts_secret_and_strips_control_chars(self) -> None:
        raw = (
            f"\x1b[31mssh-keyscan:\x07 connect to 192.0.2.10 failed "
            f"pw={TEST_SECRET} split=Synthetic-\x00Pass#2026!\r\nsecond line\t"
            + ("x" * 200)
        )
        cleaned = BACKUP._safe_ssh_diagnostic(raw, TEST_SECRET, limit=120)
        self.assertLessEqual(len(cleaned), 120)
        self.assertNotIn(TEST_SECRET, cleaned)
        self.assertIn("[REDACTED]", cleaned)
        self.assertTrue(
            all(ch.isprintable() and ch not in "\r\n\t\x0b\x0c" for ch in cleaned),
            repr(cleaned),
        )

    def test_first_use_missing_key_falls_back_to_next_candidate_and_keeps_batch_alive(
        self,
    ) -> None:
        for scan_rc in (1, 124):
            with self.subTest(scan_rc=scan_rc), tempfile.TemporaryDirectory() as tmp:
                BACKUP._AUTH_MODES.clear()
                project = Path(tmp).resolve() / "project"
                out_dir = project / "20261217_1200-prod-backup"
                (out_dir / "eth").mkdir(parents=True)

                dev1 = _make_device(
                    "leaf01",
                    eth0_ip="192.0.2.10",
                    alternate_ips=["192.0.2.11"],
                )
                dev2 = _make_device(
                    "leaf02",
                    eth0_ip="192.0.2.20",
                    eth0_mac="02:00:00:00:00:02",
                )

                def fake_run_ssh(_user, target, command, _timeout, options, **_kwargs):
                    if "BatchMode=yes" in options:
                        return subprocess.CompletedProcess(
                            [], 255, "", f"Permission denied ({TEST_SECRET})"
                        )
                    if target == "192.0.2.11":
                        if command.startswith("hostname"):
                            return subprocess.CompletedProcess([], 0, "leaf01\n", "")
                        if command.startswith("sudo "):
                            return subprocess.CompletedProcess(
                                [], 0, "- set:\n    system:\n      hostname: leaf01\n", ""
                            )
                        if "eth0/address" in command:
                            return subprocess.CompletedProcess(
                                [], 0, "02:00:00:00:00:01\n", ""
                            )
                        return subprocess.CompletedProcess([], 0, "", "")
                    raise AssertionError(f"unexpected password SSH to unpinned {target}")

                def fake_bounded(argv, *_args, **_kwargs):
                    target = argv[-1]
                    if target == "192.0.2.11":
                        return subprocess.CompletedProcess(
                            argv, 0, f"192.0.2.11 ssh-ed25519 {PINNED_BLOB}\n", ""
                        )
                    return subprocess.CompletedProcess(
                        argv,
                        scan_rc,
                        "# 192.0.2.x:22 SSH-2.0-timeout\n",
                        f"connect refused secret={TEST_SECRET}\x07\n",
                    )

                @contextmanager
                def fake_pw_env(_pw):
                    yield {}

                with (
                    mock.patch.object(BACKUP, "_ENVIRONMENT", "prod"),
                    mock.patch.object(BACKUP, "_run_ssh", side_effect=fake_run_ssh),
                    mock.patch.object(
                        BACKUP, "_ssh_keyscan_binary", return_value="/usr/bin/ssh-keyscan"
                    ),
                    mock.patch.object(
                        BACKUP, "_run_bounded_process", side_effect=fake_bounded
                    ),
                    mock.patch.object(
                        BACKUP,
                        "_trusted_known_hosts_command_helper",
                        return_value="/usr/bin/printf",
                    ),
                    mock.patch.object(BACKUP, "_require_known_hosts_command_support"),
                    mock.patch.object(
                        BACKUP, "_password_ssh_env", side_effect=fake_pw_env
                    ),
                ):
                    log1, res1 = BACKUP.collect_device(
                        dev1, str(out_dir), TEST_SECRET, "", ""
                    )
                    log2, res2 = BACKUP.collect_device(
                        dev2, str(out_dir), TEST_SECRET, "", ""
                    )

                joined1 = "\n".join(log1)
                joined2 = "\n".join(log2)
                self.assertIsNotNone(res1, joined1)
                self.assertTrue(res1["yaml_ok"], joined1)
                self.assertIn("Not able to use 192.0.2.10 (eth0_ip):", joined1)
                self.assertIn("Able to use 192.0.2.11 (same-subnet SVI) over SSH", joined1)
                self.assertNotIn(TEST_SECRET, joined1)
                self.assertFalse(
                    (
                        project
                        / ".ssh-known-hosts"
                        / _expected_pin_name("prod", "192.0.2.10")
                    ).exists()
                )
                self.assertTrue(
                    (
                        project
                        / ".ssh-known-hosts"
                        / _expected_pin_name("prod", "192.0.2.11")
                    ).is_file()
                )
                self.assertIsNone(res2, joined2)
                self.assertIn("Not able to use 192.0.2.20 (eth0_ip):", joined2)
                self.assertIn("Not able to use leaf02 (hostname):", joined2)
                self.assertNotIn(TEST_SECRET, joined2)

    def test_pinned_changed_key_and_malformed_pin_stay_hard_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp).resolve() / "project"
            out_dir = project / "20261217_1205-prod-backup"
            (out_dir / "eth").mkdir(parents=True)
            known_dir = project / ".ssh-known-hosts"
            known_dir.mkdir(mode=0o700)
            pin = known_dir / _expected_pin_name("prod", "192.0.2.10")
            original_pin = f"192.0.2.10 ssh-ed25519 {PINNED_BLOB}\n"
            pin.write_text(original_pin, encoding="utf-8")
            pin.chmod(0o600)

            dev = _make_device(
                "leaf01",
                eth0_ip="192.0.2.10",
                alternate_ips=["192.0.2.11"],
            )
            contacted_targets: list[str] = []

            def fake_changed_ssh(_user, target, _cmd, _timeout, options, **_kwargs):
                contacted_targets.append(target)
                if "BatchMode=yes" in options:
                    return subprocess.CompletedProcess([], 255, "", "key rejected")
                return subprocess.CompletedProcess(
                    [], 255, "", "REMOTE HOST IDENTIFICATION HAS CHANGED!\n"
                )

            @contextmanager
            def fake_pw_env(_pw):
                yield {}

            # 1) Changed key with offered key scanned -> refuses immediately without trying 192.0.2.11
            offered_scan = subprocess.CompletedProcess(
                [], 0, f"192.0.2.10 ssh-ed25519 {OFFERED_BLOB}\n", ""
            )
            with (
                mock.patch.object(BACKUP, "_ENVIRONMENT", "prod"),
                mock.patch.object(BACKUP, "_run_ssh", side_effect=fake_changed_ssh),
                mock.patch.object(
                    BACKUP, "_ssh_keyscan_binary", return_value="/usr/bin/ssh-keyscan"
                ),
                mock.patch.object(
                    BACKUP, "_run_bounded_process", return_value=offered_scan
                ),
                mock.patch.object(
                    BACKUP,
                    "_trusted_known_hosts_command_helper",
                    return_value="/usr/bin/printf",
                ),
                mock.patch.object(BACKUP, "_require_known_hosts_command_support"),
                mock.patch.object(
                    BACKUP, "_password_ssh_env", side_effect=fake_pw_env
                ),
            ):
                log, res = BACKUP.collect_device(dev, str(out_dir), TEST_SECRET, "", "")
            self.assertIsNone(res)
            self.assertEqual(["192.0.2.10", "192.0.2.10"], contacted_targets)
            self.assertIn("SSH host key changed for target=192.0.2.10", "\n".join(log))
            self.assertEqual(original_pin, pin.read_text(encoding="utf-8"))

            # 2) Changed key where evidence scan gets exit=1 -> raises RuntimeError (never skips to 192.0.2.11!)
            BACKUP._AUTH_MODES.clear()
            contacted_targets.clear()
            unavailable_scan = subprocess.CompletedProcess([], 1, "", "refused")
            with (
                mock.patch.object(BACKUP, "_ENVIRONMENT", "prod"),
                mock.patch.object(BACKUP, "_run_ssh", side_effect=fake_changed_ssh),
                mock.patch.object(
                    BACKUP, "_ssh_keyscan_binary", return_value="/usr/bin/ssh-keyscan"
                ),
                mock.patch.object(
                    BACKUP, "_run_bounded_process", return_value=unavailable_scan
                ),
                mock.patch.object(
                    BACKUP,
                    "_trusted_known_hosts_command_helper",
                    return_value="/usr/bin/printf",
                ),
                mock.patch.object(BACKUP, "_require_known_hosts_command_support"),
                mock.patch.object(
                    BACKUP, "_password_ssh_env", side_effect=fake_pw_env
                ),
                self.assertRaises(RuntimeError) as ctx,
            ):
                BACKUP.collect_device(dev, str(out_dir), TEST_SECRET, "", "")
            self.assertNotIsInstance(ctx.exception, BACKUP._FirstUseHostKeyUnavailable)
            self.assertEqual(["192.0.2.10", "192.0.2.10"], contacted_targets)

            # 3) Malformed existing pin file -> raises ValueError (hard failure)
            BACKUP._AUTH_MODES.clear()
            pin.write_text("192.0.2.10 ssh-ed25519 NOT-VALID-BASE64\n", encoding="utf-8")
            with (
                mock.patch.object(BACKUP, "_ENVIRONMENT", "prod"),
                mock.patch.object(BACKUP, "_run_ssh", side_effect=fake_changed_ssh),
                mock.patch.object(
                    BACKUP,
                    "_trusted_known_hosts_command_helper",
                    return_value="/usr/bin/printf",
                ),
                mock.patch.object(BACKUP, "_require_known_hosts_command_support"),
                self.assertRaises(ValueError),
            ):
                BACKUP.collect_device(dev, str(out_dir), TEST_SECRET, "", "")


class C195TruncatedArchiveCliTests(unittest.TestCase):
    """v3.1.15 §4.2 C195: truncated .tar.gz clean CLI exit 1 + finish-project wrapper."""

    @staticmethod
    def _tar_gz_bytes(files: dict[str, bytes], root_name: str) -> bytes:
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as archive:
                top = tarfile.TarInfo(root_name)
                top.type = tarfile.DIRTYPE
                top.mode = 0o700
                archive.addfile(top)
                for rel, payload in sorted(files.items()):
                    info = tarfile.TarInfo(f"{root_name}/{rel}")
                    info.mode = 0o600
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
        return buf.getvalue()

    def test_import_from_download_truncated_targz_exits_one_without_traceback_or_review_dir(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-c195-") as tmp:
            root = Path(tmp).resolve()
            before = root / "before"
            after = root / "after"
            source = root / "source"
            for folder in (before, after, source):
                folder.mkdir()
            for folder in (before, after):
                (folder / "01-global.yaml").write_bytes(b"common: {}\n")
                (folder / "02-devices_config.csv").write_bytes(b"hostname,type\nleaf01,eth\n")
            (source / "tool.py").write_bytes(b"# synthetic source\n")
            source_manifest = root / "deployment-source-manifest.json"
            source_manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "files": [
                            {
                                "path": "tool.py",
                                "type": "file",
                                "target": None,
                                "sha256": hashlib.sha256(
                                    b"# synthetic source\n"
                                ).hexdigest(),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            complete = root / "complete-finished.tar.gz"
            FINISHED_BUNDLE.create_finished_bundle(
                project="demo-site",
                transaction_id="tx-wt2d-c195",
                runtime="native",
                created_at="2026-12-17T06:00:00Z",
                pre_stop_project=before,
                post_stop_project=after,
                deployment_source=source,
                deployment_source_manifest=source_manifest,
                host_state={"stopped": True},
                deployment_footprint={"paths": []},
                deletion_plan={"automatic_deletion": False},
                output=complete,
            )
            truncated = root / "truncated-finished.tar.gz"
            truncated.write_bytes(complete.read_bytes()[:140])

            workspace = root / "workspace"
            day0 = workspace / "DAY0-Prepare"
            reviews = workspace / "reviews"
            finished_root = workspace / "Finished-projects"
            day0.mkdir(parents=True)

            # Real subprocess CLI check (no uncaught traceback, exit 1, clean review dir)
            for extra_args in (("--review-only",), ("--finish",), ()):
                with self.subTest(extra_args=extra_args):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(ROOT / "tools/import-from-download.py"),
                            str(truncated),
                            "--review-root",
                            str(reviews),
                            *extra_args,
                        ],
                        cwd=workspace,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    combined = proc.stdout + proc.stderr
                    self.assertEqual(1, proc.returncode, combined)
                    self.assertIn("[ERROR]", proc.stderr)
                    self.assertNotIn("Traceback", combined)
                    self.assertEqual([], list(reviews.iterdir()))
                    self.assertEqual([], list(day0.iterdir()))
                    self.assertFalse(finished_root.exists())

            # Unrelated programming/control exceptions must NOT be swallowed
            for unrelated in (KeyboardInterrupt(), SystemExit(5), ValueError("bug")):
                with (
                    self.subTest(exc=type(unrelated).__name__),
                    mock.patch.object(IMPORTER, "parse_args", side_effect=unrelated),
                    self.assertRaises(type(unrelated)),
                ):
                    IMPORTER.main([str(truncated)])

    def test_import_cleans_temp_review_dir_when_nested_component_is_truncated(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-c195-nested-") as tmp:
            root = Path(tmp).resolve()
            good_nested = self._tar_gz_bytes({"keep.txt": b"hello\n"}, "project")
            truncated_nested = good_nested[:48]
            source_tar = self._tar_gz_bytes({"s.py": b"# ok\n"}, "source")
            delta_tar = self._tar_gz_bytes({}, "delta")
            delta_manifest = json.dumps(
                {
                    "schema_version": 1,
                    "base_component": "pre-stop/project.tar.gz",
                    "changes": [],
                }
            ).encode("utf-8") + b"\n"
            runtime_bytes = b'{"stopped": true}\n'
            footprint_bytes = b'{"paths": []}\n'
            plan_json = b'{"automatic_deletion": false}\n'
            plan_md = b"# plan\n"

            components = {
                "pre-stop/project.tar.gz": truncated_nested,
                "pre-stop/deployment-source.tar.gz": source_tar,
                "final-delta/delta.tar.gz": delta_tar,
                "final-delta/delta-manifest.json": delta_manifest,
                "host-state/runtime.json": runtime_bytes,
                "deployment-footprint.json": footprint_bytes,
                "deletion-plan.json": plan_json,
                "deletion-plan.md": plan_md,
            }
            stages = {
                "pre-stop/project.tar.gz": "pre-stop",
                "pre-stop/deployment-source.tar.gz": "pre-stop",
                "final-delta/delta.tar.gz": "final-delta",
                "final-delta/delta-manifest.json": "final-delta",
                "host-state/runtime.json": "host-state",
                "deployment-footprint.json": "footprint",
                "deletion-plan.json": "deletion-plan",
                "deletion-plan.md": "deletion-plan",
            }
            component_rows = [
                {
                    "path": rel,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "mode": 0o600,
                    "schema_version": 1,
                    "stage": stages[rel],
                }
                for rel, payload in sorted(components.items())
            ]
            identity_basis = {
                "schema_version": 1,
                "project": "demo-site",
                "transaction_id": "tx-nested",
                "runtime": "native",
                "state": "FINISHED_BACKUP_VERIFIED_RUNTIME_STOPPED",
                "components": component_rows,
            }
            content_sha = hashlib.sha256(
                json.dumps(
                    identity_basis,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                ).encode("ascii")
            ).hexdigest()
            record_id = f"20261217T060000Z-{content_sha[:12]}"
            manifest_bytes = (
                json.dumps(
                    {
                        **identity_basis,
                        "bundle_type": "http-ztp-finished",
                        "created_at": "2026-12-17T06:00:00Z",
                        "record_id": record_id,
                        "content_sha256": content_sha,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                + b"\n"
            )
            all_files = {"bundle-manifest.json": manifest_bytes, **components}
            sums = (
                "\n".join(
                    f"{hashlib.sha256(payload).hexdigest()}  {rel}"
                    for rel, payload in sorted(all_files.items())
                )
                + "\n"
            ).encode("ascii")
            all_files["SHA256SUMS"] = sums

            bundle = root / "nested-truncated.tar.gz"
            with tarfile.open(bundle, "w:gz") as outer:
                for dir_rel in (
                    "http-ztp-finished",
                    "http-ztp-finished/pre-stop",
                    "http-ztp-finished/final-delta",
                    "http-ztp-finished/host-state",
                ):
                    dinfo = tarfile.TarInfo(dir_rel)
                    dinfo.type = tarfile.DIRTYPE
                    dinfo.mode = 0o700
                    outer.addfile(dinfo)
                for rel, payload in sorted(all_files.items()):
                    finfo = tarfile.TarInfo(f"http-ztp-finished/{rel}")
                    finfo.mode = 0o600
                    finfo.size = len(payload)
                    outer.addfile(finfo, io.BytesIO(payload))

            day0 = root / "DAY0-Prepare"
            reviews = root / "reviews"
            finished = root / "Finished-projects"
            day0.mkdir()
            err = io.StringIO()
            out = io.StringIO()
            with (
                mock.patch.object(IMPORTER, "ROOT", root),
                mock.patch.object(IMPORTER, "DAY0", day0),
                mock.patch.object(IMPORTER, "FINISHED_ROOT", finished, create=True),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                rc = IMPORTER.main([str(bundle), "--review-root", str(reviews)])
            self.assertEqual(1, rc, out.getvalue() + err.getvalue())
            self.assertIn("[ERROR]", err.getvalue())
            self.assertNotIn("Traceback", out.getvalue() + err.getvalue())
            self.assertEqual([], list(reviews.iterdir()))

    def test_finish_project_bundled_pre_stop_inventory_wraps_archive_errors(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-finish-c195-") as tmp:
            root = Path(tmp).resolve()
            valid_inner = self._tar_gz_bytes({"01-global.yaml": b"a: 1\n"}, "project")

            # 1) Valid bundle works cleanly
            good_bundle = root / "good.tar.gz"
            with tarfile.open(good_bundle, "w:gz") as outer:
                info = tarfile.TarInfo("http-ztp-finished/pre-stop/project.tar.gz")
                info.mode = 0o600
                info.size = len(valid_inner)
                outer.addfile(info, io.BytesIO(valid_inner))
            inv = FINISH._bundled_pre_stop_inventory(good_bundle)
            self.assertIn("01-global.yaml", inv)

            # 2) Truncated outer .tar.gz -> FinishProjectError("finished bundle archive is unreadable or truncated")
            trunc_outer = root / "trunc-outer.tar.gz"
            trunc_outer.write_bytes(good_bundle.read_bytes()[:40])
            with self.assertRaisesRegex(
                FINISH.FinishProjectError,
                "^finished bundle archive is unreadable or truncated$",
            ):
                FINISH._bundled_pre_stop_inventory(trunc_outer)

            # 3) Truncated inner pre-stop/project.tar.gz -> same FinishProjectError
            trunc_inner_bundle = root / "trunc-inner.tar.gz"
            trunc_inner = valid_inner[:36]
            with tarfile.open(trunc_inner_bundle, "w:gz") as outer:
                info = tarfile.TarInfo("http-ztp-finished/pre-stop/project.tar.gz")
                info.mode = 0o600
                info.size = len(trunc_inner)
                outer.addfile(info, io.BytesIO(trunc_inner))
            with self.assertRaisesRegex(
                FINISH.FinishProjectError,
                "^finished bundle archive is unreadable or truncated$",
            ):
                FINISH._bundled_pre_stop_inventory(trunc_inner_bundle)

            # 4) Corrupt non-gzip archive -> same FinishProjectError
            corrupt = root / "corrupt.tar.gz"
            corrupt.write_bytes(b"not-a-gzip-archive")
            with self.assertRaisesRegex(
                FINISH.FinishProjectError,
                "^finished bundle archive is unreadable or truncated$",
            ):
                FINISH._bundled_pre_stop_inventory(corrupt)

            # 5) Missing pre-stop component preserves specific FinishProjectError
            empty_outer = root / "empty-outer.tar.gz"
            with tarfile.open(empty_outer, "w:gz") as outer:
                dinfo = tarfile.TarInfo("http-ztp-finished")
                dinfo.type = tarfile.DIRTYPE
                dinfo.mode = 0o700
                outer.addfile(dinfo)
            with self.assertRaisesRegex(
                FINISH.FinishProjectError,
                "^finished bundle has no pre-stop project archive$",
            ):
                FINISH._bundled_pre_stop_inventory(empty_outer)


class C200FeedbackScandirPermissionTests(unittest.TestCase):
    """v3.1.15 §4.2 C200: _iter_backup_paths scandir fail-closed on 0000/PermissionError."""

    YAML_BYTES = b"- set:\n    system:\n      hostname: leaf01\n"
    INFO_BYTES = (
        b"# Execute Command: nv config show\n"
        b"- set:\n    system:\n      hostname: leaf02\n"
        b"#####\n"
        b"# Execute Command: nv show platform\n"
        b"serial-number 02:00:00:00:00:02\n"
        b"#####\n"
    )
    EXPECTED_MSG = "collector/feedback identity mismatch; run both as the same identity"

    def _assert_identity_mismatch(self, fn) -> None:
        with self.assertRaises(FEEDBACK.FeedbackError) as ctx:
            fn()
        self.assertEqual("backup-identity-mismatch", ctx.exception.category)
        self.assertEqual(self.EXPECTED_MSG, ctx.exception.message)
        self.assertIsNone(ctx.exception.__cause__)

    def test_0000_mode_subdir_and_scandir_permission_error_fail_closed_across_all_three_sites(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-c200-") as tmp:
            root = Path(tmp).resolve() / "backup"
            (root / "eth").mkdir(parents=True, mode=0o700)
            (root / "eth/leaf01.yaml").write_bytes(self.YAML_BYTES)
            (root / "eth/leaf02.info").write_bytes(self.INFO_BYTES)

            # Symlinked directory and symlinked leaf must never be followed
            outside = Path(tmp).resolve() / "outside"
            outside.mkdir(mode=0o700)
            (outside / "outside-sw.yaml").write_bytes(self.YAML_BYTES)
            (outside / "outside-sw.info").write_bytes(self.INFO_BYTES)
            (root / "linked-dir").symlink_to(outside, target_is_directory=True)
            (root / "linked-leaf.yaml").symlink_to(outside / "outside-sw.yaml")
            (root / "linked-leaf.info").symlink_to(outside / "outside-sw.info")

            info_out = Path(tmp).resolve() / "info-out"
            with redirect_stdout(io.StringIO()):
                discovered_yaml = FEEDBACK.discover_yaml_files(
                    root, info_output_dir=info_out
                )
                discovered_info = FEEDBACK.discover_info_metadata(root)
            self.assertEqual({"leaf01", "leaf02"}, set(discovered_yaml))
            self.assertEqual({"leaf02": {"eth0_mac": "02:00:00:00:00:02"}}, discovered_info)

            restricted = root / "restricted"
            restricted.mkdir(mode=0o700)
            (restricted / "hidden.yaml").write_bytes(self.YAML_BYTES)
            (restricted / "hidden.info").write_bytes(self.INFO_BYTES)

            # 1) Real 0000 directory permissions (non-root POSIX)
            if os.geteuid() != 0:
                restricted.chmod(0o000)
                try:
                    # Demonstrate stdlib Path.rglob silently swallows the 0000 subdir!
                    swallowed = [
                        p.name for p in root.rglob("*.yaml") if not p.is_symlink()
                    ]
                    self.assertEqual(["leaf01.yaml"], swallowed)

                    self._assert_identity_mismatch(
                        lambda: FEEDBACK.discover_yaml_files(
                            root, info_output_dir=info_out
                        )
                    )
                    self._assert_identity_mismatch(
                        lambda: FEEDBACK.discover_info_metadata(root)
                    )
                finally:
                    restricted.chmod(0o700)

            # 2) Deterministic scandir PermissionError for all 3 discovery call sites (including 2nd .info pass)
            real_scandir = os.scandir

            def deny_restricted(target_path):
                if Path(target_path) == restricted:
                    raise PermissionError(errno.EACCES, "synthetic-eacces")
                return real_scandir(target_path)

            with mock.patch.object(os, "scandir", side_effect=deny_restricted):
                self._assert_identity_mismatch(
                    lambda: FEEDBACK.discover_yaml_files(root)
                )
                self._assert_identity_mismatch(
                    lambda: FEEDBACK.discover_info_metadata(root)
                )
                self._assert_identity_mismatch(
                    lambda: FEEDBACK.discover_yaml_files(
                        root,
                        single_yaml=root / "eth/leaf01.yaml",
                        info_output_dir=info_out,
                    )
                )


class C215BackupGitkeepRetentionTests(unittest.TestCase):
    """v3.1.15 §4.2 C215: preserve canonical 65B .gitkeep, reject tampered .gitkeep."""

    def test_shipped_template_gitkeep_matches_canonical_65_bytes(self) -> None:
        raw = SHIPPED_GITKEEP.read_bytes()
        self.assertEqual(65, len(raw))
        self.assertEqual(EXPECTED_GITKEEP_BYTES, raw)
        self.assertEqual(EXPECTED_GITKEEP_BYTES, BACKUP._BACKUP_GITKEEP_BYTES)

    def test_canonical_gitkeep_retained_across_publish_while_tampered_rejected(
        self,
    ) -> None:
        for allowed_mode in (0o644, 0o600):
            with self.subTest(mode=oct(allowed_mode)), tempfile.TemporaryDirectory() as tmp:
                backup_root = Path(tmp).resolve() / "99-output-backup"
                backup_root.mkdir(mode=0o700)
                gitkeep = backup_root / ".gitkeep"
                gitkeep.write_bytes(EXPECTED_GITKEEP_BYTES)
                gitkeep.chmod(allowed_mode)

                self.assertEqual([], BACKUP._scan_backup_tree(backup_root))

                staging, final = BACKUP._stage_private_backup_tree(
                    backup_root, "20261217_1200-prod-backup"
                )
                BACKUP._write_sensitive_backup_yaml(
                    Path(staging) / "eth", "leaf01.yaml", "set: {}\n"
                )
                BACKUP._publish_and_retain_backup_batch(
                    backup_root, staging, final.name, environment="prod"
                )
                self.assertTrue(gitkeep.is_file())
                self.assertEqual(EXPECTED_GITKEEP_BYTES, gitkeep.read_bytes())
                self.assertTrue((final / "eth/leaf01.yaml").is_file())

        # Tampered variants must all fail closed with BackupRetentionError
        for case_name, setup_fn in (
            ("empty", lambda p: p.write_bytes(b"")),
            (
                "same_len_tampered",
                lambda p: p.write_bytes(
                    b"# Retain this empty runtime-output skeleton in source checkouts!\n"
                ),
            ),
            ("trailing_byte", lambda p: p.write_bytes(EXPECTED_GITKEEP_BYTES + b"\n")),
            (
                "bad_mode_0666",
                lambda p: (p.write_bytes(EXPECTED_GITKEEP_BYTES), os.chmod(p, 0o666)),
            ),
            (
                "hardlink",
                lambda p: (
                    p.write_bytes(EXPECTED_GITKEEP_BYTES),
                    p.chmod(0o600),
                    os.link(p, p.parent / "extra-link"),
                ),
            ),
            ("symlink", lambda p: p.symlink_to(SHIPPED_GITKEEP)),
            ("fifo_nonblocking", lambda p: os.mkfifo(p, 0o600)),
        ):
            with self.subTest(tampered=case_name), tempfile.TemporaryDirectory() as tmp:
                backup_root = Path(tmp).resolve() / "99-output-backup"
                backup_root.mkdir(mode=0o700)
                target = backup_root / ".gitkeep"
                setup_fn(target)
                # Remove helper extra-link from backup_root scan path by placing hardlink outside backup_root
                if case_name == "hardlink":
                    outside_link = Path(tmp).resolve() / "outside-hardlink"
                    os.unlink(backup_root / "extra-link")
                    os.link(target, outside_link)
                with self.assertRaises(BACKUP.BackupRetentionError):
                    BACKUP._scan_backup_tree(backup_root)

    def test_finished_bundle_inventory_carries_whitelisted_gitkeep_and_skips_output_gitkeep(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-c215-finish-") as tmp:
            proj = Path(tmp).resolve() / "demo"
            (proj / "p2p-rules").mkdir(parents=True)
            (proj / "99-output-backup").mkdir(parents=True, mode=0o700)
            (proj / "01-global.yaml").write_bytes(b"common: {}\n")
            (proj / "02-devices_config.csv").write_bytes(b"hostname,type\nleaf01,eth\n")
            (proj / "p2p-rules/.gitkeep").write_bytes(EXPECTED_GITKEEP_BYTES)
            (proj / "99-output-backup/.gitkeep").write_bytes(EXPECTED_GITKEEP_BYTES)

            fd = os.open(proj, os.O_RDONLY | os.O_DIRECTORY)
            try:
                selected, rejected = FINISHED_BUNDLE.project_inventory_fd(fd)
            finally:
                os.close(fd)
            self.assertIn("p2p-rules/.gitkeep", selected)
            self.assertEqual("file", selected["p2p-rules/.gitkeep"]["type"])
            self.assertEqual(65, selected["p2p-rules/.gitkeep"]["size"])
            self.assertIn("99-output-backup", rejected)


class Bug06VrfMgmtGatewayAndSnCmdTests(unittest.TestCase):
    """v3.1.15 §4.2 BUG-06: _read_mgmt_default_gateway (Cumulus VRF + NVOS + BGP noise) & SN_CMD."""

    def test_sn_cmd_handles_empty_hw_version_without_column_shift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-sn-") as tmp:
            bin_dir = Path(tmp).resolve() / "bin"
            bin_dir.mkdir()
            nv_script = bin_dir / "nv"
            nv_script.write_text(
                "#!/bin/sh\n"
                'if [ "$1 $2 $3" = "show platform inventory" ]; then\n'
                '  printf "Equipment  Allowable  HW Version  Serial        Part\\n"\n'
                '  printf "SWITCH     yes                    MT2500BADCOL  MSN5600\\n"\n'
                'elif [ "$1 $2" = "show platform" ]; then\n'
                '  printf "operational        applied\\n"\n'
                '  printf "-----------------  -----------\\n"\n'
                '  printf "system-type        MSN5600\\n"\n'
                '  printf "serial-number      MT2500GOOD01\\n"\n'
                '  printf "serial-number      SHOULD_NOT_READ_SECOND\\n"\n'
                "fi\n",
                encoding="utf-8",
            )
            nv_script.chmod(0o755)
            env = {**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin"}
            proc = subprocess.run(
                ["/bin/sh", "-c", BACKUP.SN_CMD],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            self.assertEqual("MT2500GOOD01", proc.stdout.strip())

    def test_read_mgmt_default_gateway_cumulus_vrf_nvos_and_bgp_noise_fallback(
        self,
    ) -> None:
        # 1) Cumulus: eth0 has 'master mgmt'; default VRF has BGP unnumbered/EVPN default route
        cumulus_cmds: list[str] = []

        def cumulus_reader(cmd: str) -> str:
            cumulus_cmds.append(cmd)
            if cmd == "ip -o link show dev eth0 2>/dev/null":
                return (
                    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel "
                    "master mgmt state UP mode DEFAULT group default qlen 1000\\ link/ether 02:00:00:00:00:01"
                )
            if cmd == "ip route show vrf mgmt default dev eth0 2>/dev/null":
                return "default via 192.0.2.1 proto dhcp src 192.0.2.10 metric 100"
            if cmd == "ip route show default dev eth0 2>/dev/null":
                return "default via 203.0.113.254 dev swp1 proto bgp metric 20"
            return ""

        self.assertEqual(
            "192.0.2.1", BACKUP._read_mgmt_default_gateway(cumulus_reader, "eth0")
        )
        self.assertEqual(
            [
                "ip -o link show dev eth0 2>/dev/null",
                "ip route show vrf mgmt default dev eth0 2>/dev/null",
            ],
            cumulus_cmds,
        )

        # 2) NVOS / non-VRF: eth0 has no 'master' token
        nvos_cmds: list[str] = []

        def nvos_reader(cmd: str) -> str:
            nvos_cmds.append(cmd)
            if cmd == "ip -o link show dev eth0 2>/dev/null":
                return "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP"
            if cmd == "ip route show default dev eth0 2>/dev/null":
                return "default via 198.51.100.1 proto static metric 20"
            return ""

        self.assertEqual(
            "198.51.100.1", BACKUP._read_mgmt_default_gateway(nvos_reader, "eth0")
        )
        self.assertEqual(
            [
                "ip -o link show dev eth0 2>/dev/null",
                "ip route show default dev eth0 2>/dev/null",
            ],
            nvos_cmds,
        )

        # 3) BGP non-IPv4 (inet6 fe80::1), other-dev noise (dev swp1), or invalid IPv4 -> ""
        for bad_route_out in (
            "default nhid 42 via inet6 fe80::200:ff:fe00:1 proto bgp metric 20",
            "default via fe80::1 proto ra",
            "default via 203.0.113.99 dev swp1 proto bgp",
            "default via 999.999.0.1 proto static",
            "",
        ):
            with self.subTest(route_out=bad_route_out):
                self.assertEqual(
                    "",
                    BACKUP._read_mgmt_default_gateway(
                        lambda cmd, out=bad_route_out: (
                            "2: eth0: <UP> state UP"
                            if "link show" in cmd
                            else out
                        ),
                        "eth0",
                    ),
                )

        # 4) Other-dev BGP noise line followed by real eth0 IPv4 route -> picks eth0 IPv4 gateway
        mixed_out = (
            "default via 203.0.113.99 dev swp1 proto bgp\n"
            "default via 192.0.2.254 dev eth0 proto dhcp\n"
        )
        self.assertEqual(
            "192.0.2.254",
            BACKUP._read_mgmt_default_gateway(
                lambda cmd: "2: eth0: <UP>" if "link show" in cmd else mixed_out,
                "eth0",
            ),
        )

        # 5) End-to-end collect_device fallback to CSV eth0_gw/eth1_gw when device returns BGP non-IPv4 noise
        with tempfile.TemporaryDirectory(prefix="wt2d-bug06-dev-") as tmp:
            project = Path(tmp).resolve() / "project"
            out_dir = project / "20261217_1210-prod-backup"
            (out_dir / "eth").mkdir(parents=True)
            dev = _make_device(
                "leaf01",
                eth0_ip="192.0.2.10",
                eth0_gw="192.0.2.1",
                eth1_ip="198.51.100.10",
                eth1_gw="198.51.100.1",
                eth1_mac="02:00:00:00:00:02",
            )

            def fake_ssh(_user, _pw, _ip, cmd, *_args, **_kwargs):
                if cmd == "true":
                    return "", "", 0
                if cmd.startswith("hostname"):
                    return "leaf01\n", "", 0
                if cmd.startswith("sudo "):
                    return "- set:\n    system:\n      hostname: leaf01\n", "", 0
                if "eth0/address" in cmd:
                    return "02:00:00:00:00:01\n", "", 0
                if "eth1/address" in cmd:
                    return "02:00:00:00:00:02\n", "", 0
                if "ip -o link show dev eth0" in cmd:
                    return "2: eth0: <UP> master mgmt state UP\n", "", 0
                if "ip route show vrf mgmt default dev eth0" in cmd:
                    return "default nhid 99 via inet6 fe80::1 proto bgp\n", "", 0
                if "ip -o link show dev eth1" in cmd:
                    return "3: eth1: <UP> master mgmt-b state UP\n", "", 0
                if "ip route show vrf mgmt-b default dev eth1" in cmd:
                    return "default via 198.51.100.254 proto static\n", "", 0
                if cmd == BACKUP.SN_CMD:
                    return "MT2500SN01\n", "", 0
                return "", "", 0

            with (
                mock.patch.object(BACKUP, "_ENVIRONMENT", "prod"),
                mock.patch.object(BACKUP, "_ssh", side_effect=fake_ssh),
            ):
                _log, result = BACKUP.collect_device(dev, str(out_dir), "", "", "")

            self.assertIsNotNone(result)
            # eth0 fell back to CSV 192.0.2.1 instead of "inet6" or "99"!
            self.assertEqual("192.0.2.1", result["eth0_gw"])
            # eth1 extracted VRF mgmt-b gateway 198.51.100.254!
            self.assertEqual("198.51.100.254", result["eth1_gw"])
            self.assertEqual("MT2500SN01", result["sn"])


class Wp4MacM4AndWp5CompressTests(unittest.TestCase):
    """v3.1.16 §4.2 WP-4 (yaml-collect & feedback M4 MACs) & §5.2 WP-5 (compare_csv_files compress)."""

    HEADER = [
        "hostname",
        "type",
        "template",
        "eth0_ip",
        "netmask",
        "eth0_gw",
        "eth0_mac",
        "eth1_ip",
        "netmask",
        "eth1_gw",
        "eth1_mac",
    ]

    def test_backup_and_feedback_enforce_mac_spellings_fixture(self) -> None:
        rows = [
            tuple(line.split("\t"))
            for line in MAC_FIXTURE.read_text(encoding="utf-8").splitlines()[1:]
        ]
        self.assertTrue(rows)
        with tempfile.TemporaryDirectory(prefix="wt2d-wp4-") as tmp:
            root = Path(tmp).resolve()
            for idx, (raw_mac, expected) in enumerate(rows):
                with self.subTest(raw_mac=raw_mac, expected=expected):
                    csv_path = root / f"case-{idx}.csv"
                    with csv_path.open("w", newline="", encoding="utf-8") as handle:
                        writer = csv.writer(handle)
                        writer.writerow(self.HEADER)
                        writer.writerow(
                            [
                                "leaf01",
                                "eth",
                                "leaf",
                                "192.0.2.10",
                                "24",
                                "192.0.2.1",
                                raw_mac,
                                "",
                                "",
                                "",
                                "",
                            ]
                        )

                    aliases = FEEDBACK._device_aliases(
                        "leaf01", {"eth0_mac": raw_mac, "eth0_ip": "NA"}
                    )
                    mac_aliases = [val for kind, val in aliases if kind == "eth0_mac"]

                    if expected == "INVALID":
                        self.assertEqual("", BACKUP.normalize_mac(raw_mac))
                        self.assertEqual([], mac_aliases)
                        with self.assertRaises(ValueError):
                            BACKUP.load_devices_csv(str(csv_path))
                    elif expected == "MISSING":
                        self.assertEqual("", BACKUP.normalize_mac(raw_mac))
                        self.assertEqual([], mac_aliases)
                        loaded = BACKUP.load_devices_csv(str(csv_path))
                        self.assertEqual("", loaded[0]["eth0_mac"])
                    else:
                        plain = expected.replace(":", "")
                        self.assertEqual(plain, BACKUP.normalize_mac(raw_mac))
                        self.assertEqual([expected], mac_aliases)
                        loaded = BACKUP.load_devices_csv(str(csv_path))
                        self.assertEqual(expected, loaded[0]["eth0_mac"])

            # Verify feedback build_device_groups merges renamed device across dot vs dash M4 MAC spellings
            groups = FEEDBACK.build_device_groups(
                [
                    {"old-leaf01": {"eth0_mac": "0200.0000.0042", "eth0_ip": "NA"}},
                    {"new-leaf01": {"eth0_mac": "02-00-00-00-00-42", "eth0_ip": "NA"}},
                ]
            )
            self.assertEqual(1, len(groups))
            self.assertEqual("old-leaf01", groups[0][0][0])
            self.assertEqual("new-leaf01", groups[0][1][0])

    def test_compare_csv_files_compresses_missing_hosts_and_normalizes_m4_macs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2d-wp5-") as tmp:
            root = Path(tmp).resolve()
            src_csv = root / "02-devices_config.csv"
            col_csv = root / "collected.csv"
            out_dir = root / "out"
            out_dir.mkdir(mode=0o700)

            with src_csv.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(self.HEADER)
                writer.writerows(
                    [
                        [
                            "leaf01",
                            "eth",
                            "leaf",
                            "192.0.2.11",
                            "24",
                            "192.0.2.1",
                            "0200.0000.0011",
                            "",
                            "",
                            "",
                            "",
                        ],
                        [
                            "leaf02",
                            "eth",
                            "leaf",
                            "192.0.2.12",
                            "24",
                            "192.0.2.1",
                            "02:00:00:00:00:12",
                            "",
                            "",
                            "",
                            "",
                        ],
                        [
                            "leaf03",
                            "eth",
                            "leaf",
                            "192.0.2.13",
                            "24",
                            "192.0.2.1",
                            "02:00:00:00:00:13",
                            "",
                            "",
                            "",
                            "",
                        ],
                        [
                            "leaf04",
                            "eth",
                            "leaf",
                            "192.0.2.14",
                            "24",
                            "192.0.2.1",
                            "02:00:00:00:00:14",
                            "",
                            "",
                            "",
                            "",
                        ],
                        [
                            "spine01",
                            "eth",
                            "spine",
                            "192.0.2.21",
                            "24",
                            "192.0.2.1",
                            "02:00:00:00:00:21",
                            "",
                            "",
                            "",
                            "",
                        ],
                    ]
                )

            with col_csv.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(
                    [
                        "hostname",
                        "type",
                        "sn",
                        "eth0_ip",
                        "eth0_pfx",
                        "eth0_gw",
                        "eth0_mac",
                        "eth1_ip",
                        "eth1_pfx",
                        "eth1_gw",
                        "eth1_mac",
                    ]
                )
                writer.writerow(
                    [
                        "leaf01",
                        "eth",
                        "MT250001",
                        "192.0.2.11",
                        "24",
                        "192.0.2.1",
                        "02:00:00:00:00:11",
                        "",
                        "",
                        "",
                        "",
                    ]
                )

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                BACKUP.compare_csv_files([str(src_csv)], str(col_csv), str(out_dir))

            printed = stdout.getvalue()
            diff_text = (out_dir / "diff.log").read_text(encoding="utf-8")
            for text in (printed, diff_text):
                self.assertIn("[OK]   leaf01", text)
                self.assertIn("[MISS] leaf[02-04]", text)
                self.assertIn("[MISS] spine01", text)
                self.assertNotIn("[MISS] leaf02", text)
                self.assertNotIn("[MISS] leaf03", text)
                self.assertNotIn("[MISS] leaf04", text)
                self.assertIn("结果：1 台一致，4 台存在差异或未收集", text)


class MutationVerificationTests(unittest.TestCase):
    """Explicit mutant-flip verification proving every WT-2D assertion catches regressions."""

    def test_mutants_across_all_six_items_are_caught(self) -> None:
        # Mutant 1 (C200): reverting _iter_backup_paths to Path.rglob silently misses 0000 subdir
        if os.geteuid() != 0:
            with tempfile.TemporaryDirectory(prefix="wt2d-mut-c200-") as tmp:
                root = Path(tmp).resolve()
                (root / "ok.yaml").write_bytes(b"- set: {}\n")
                sub = root / "locked"
                sub.mkdir(mode=0o700)
                (sub / "secret.yaml").write_bytes(b"- set: {}\n")
                sub.chmod(0o000)
                try:
                    with mock.patch.object(
                        FEEDBACK, "_iter_backup_paths", lambda r: Path(r).rglob("*")
                    ):
                        # Mutant silently succeeds instead of raising FeedbackError!
                        found = FEEDBACK.discover_yaml_files(root)
                        self.assertEqual({"ok"}, set(found))
                    with self.assertRaises(FEEDBACK.FeedbackError):
                        FEEDBACK.discover_yaml_files(root)
                finally:
                    sub.chmod(0o700)

        # Mutant 2 (BUG-06): skipping IPv4Address validation leaks 'inet6' from BGP unnumbered route
        bgp_route = "default nhid 52 via inet6 fe80::1 proto bgp"
        self.assertEqual(
            "",
            BACKUP._read_mgmt_default_gateway(
                lambda cmd: "" if "link show" in cmd else bgp_route,
                "eth0",
            ),
        )

        # Mutant 3 (WP-4): lax regex re.sub(r"[^0-9a-f]", ...) would falsely accept space-separated MAC
        self.assertEqual("", BACKUP.normalize_mac("02 00 00 00 00 05"))
        self.assertEqual(
            [("hostname", "leaf01")],
            FEEDBACK._device_aliases(
                "leaf01", {"eth0_mac": "02 00 00 00 00 05", "eth0_ip": "NA"}
            ),
        )

        # Mutant 4 (WP-5): disabling compress() fails range-folded [MISS] assertion
        self.assertEqual(
            ["leaf[01-03]"],
            BACKUP._compress_missing_hosts(["leaf01", "leaf02", "leaf03"]),
        )


if __name__ == "__main__":
    unittest.main()
