#!/usr/bin/env python3
"""Workflow contracts for N30: finish carries only the locked project and necessary code.

指导 v3.1.10 WP-5（:468-488）：允许 = 锁定项目目录的受管输入＋必要代码（以部署源码清单为唯一来源，即与
tar-for-upload、sync-code 同源的受管源码成员）；拒绝逐路径列；计划阶段和真正写之前按受控目标算剩余空间，
ENOSPC 与源变化 fail closed，清自己的临时文件，保旧 bundle；真实 finish→verify→import/rehydrate。
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock

from tools import finished_bundle
from tools import finished_project_state as state
from test_cases.test_finished_bundle import (
    ALLOWED_PROJECT_FILES,
    ALLOWED_PROJECT_LINKS,
    SENTINEL,
    build_whitelist_project,
    covered,
)


ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "infra/docker/activate.py"
CARRIER = "infra/docker/deployment-source-manifest.json"
TRANSACTION = "finish-20261130T090000Z-0123456789abcdef"
CREATED = "2026-11-30T09:00:00Z"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.path[0]
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


CODE_FILES = {
    "requirements-container-top-level.lock": b"pyyaml==6.0.1\n",
    "infra/docker/runtime.conf": b"mode=native\n",
    "monitor/page.py": b"print('page')\n",
    "ethernet/monitor/collect.sh": b"echo eth\n",
    "infiniband/run.sh": b"echo ib\n",
    "nvlink/run.sh": b"echo nvl\n",
    "ztp/ztp.py": b"print('ztp')\n",
    "tools/finish_marker.py": b"print('tool')\n",
    "DAY0-Prepare/11-load.py": b"print('load')\n",
    "DAY0-Prepare/template/01-global.yaml": b"common: {}\n",
}
CODE_SENTINELS = (
    "image/os.bin",
    "apps/noble-amd64/pkg.deb",
    "firmware/fw.bin",
    "DAY0-Prepare/other/01-global.yaml",
    "DAY0-Prepare/other/99-output-ztp/result.txt",
    "monitor/99-output-monitor/report.json",
    "tools/id_rsa",
    "ztp/cre.json",
    "Finished-projects/customer/20260101T000000Z-0123456789ab/record.json",
)


def build_repository(base: Path) -> tuple[Path, Path, dict[str, str]]:
    repository = base / "repository"
    for relative, payload in CODE_FILES.items():
        path = repository / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    for relative in CODE_SENTINELS:
        path = repository / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(SENTINEL)
    project = repository / "DAY0-Prepare/customer"
    sentinels = build_whitelist_project(project, base / "outside")
    return repository, project, sentinels


def builder_paths(repository: Path, scratch: Path) -> set[str]:
    """Run the deployment source manifest builder independently of finish."""
    manifest = scratch / "independent-source-manifest.json"
    completed = subprocess.run(
        [sys.executable, "-B", str(BUILDER), "build-source-manifest",
         "--source-root", str(repository), "--manifest", str(manifest)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr or completed.stdout)
    return {row["path"] for row in json.loads(manifest.read_text(encoding="utf-8"))["files"]}


def nested(bundle: Path, component: str) -> dict[str, tuple[tarfile.TarInfo, bytes | None]]:
    with tarfile.open(bundle, "r:gz") as outer:
        stream = outer.extractfile(f"http-ztp-finished/{component}")
        assert stream is not None
        with stream:
            payload = stream.read()
    result: dict[str, tuple[tarfile.TarInfo, bytes | None]] = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as inner:
        for member in inner.getmembers():
            body = None
            if member.isfile():
                handle = inner.extractfile(member)
                assert handle is not None
                body = handle.read()
            result[member.name] = (member, body)
    return result


def short_statvfs(available: int):
    return types.SimpleNamespace(f_bavail=available, f_frsize=1, f_bsize=1)


class FinishWhitelistWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.finish = load_module("finish_whitelist_workflow_finish", ROOT / "tools/finish-project.py")
        self.patches = [
            mock.patch.object(state, "_required_owner_uid", return_value=os.getuid()),
            mock.patch.object(state, "_required_owner_gid", return_value=os.getgid()),
        ]
        for patch in self.patches:
            patch.start()
        self.addCleanup(lambda: [patch.stop() for patch in reversed(self.patches)])

    def _finish(self, repository: Path, state_root: Path, stop=None):
        def default_stop(**_kwargs):
            return {"stopped": True, "backend": "systemd"}

        with mock.patch.object(self.finish, "REPOSITORY", repository), \
                mock.patch.object(state, "FINISH_STATE_ROOT", state_root), \
                mock.patch.object(self.finish, "stop_runtime", side_effect=stop or default_stop):
            return self.finish.execute_finish(
                repository=repository, project_name="customer", runtime="native",
                state_root=state_root, runtime_only_stop=True,
                transaction_id=TRANSACTION, created_at=CREATED,
            )

    def test_real_finish_verify_import_rehydrate_carries_only_whitelist(self):
        with tempfile.TemporaryDirectory(prefix="n30-finish-") as directory:
            base = Path(directory)
            repository, project, sentinels = build_repository(base)
            state_root = base / "finish-state"
            changed_global = b"common: {finished: true}\n"

            def stop(**_kwargs):
                (project / "01-global.yaml").write_bytes(changed_global)
                (project / "99-output-ztp/after-stop.txt").write_bytes(SENTINEL)
                (project / "cre.json").write_bytes(SENTINEL + b"rotated\n")
                return {"stopped": True, "backend": "systemd"}

            result = self._finish(repository, state_root, stop)
            verified = self.finish.verify_finished_bundle(
                result.bundle_path, expected_project="customer",
                expected_transaction_id=TRANSACTION, expected_runtime="native",
                expected_created_at=CREATED,
            )
            self.assertEqual(result.record_id, verified.record_id)

            project_members = nested(result.bundle_path, "pre-stop/project.tar.gz")
            files = {
                name.split("/", 1)[1] for name, (member, _body) in project_members.items()
                if not member.isdir()
            }
            self.assertEqual(set(ALLOWED_PROJECT_FILES) | set(ALLOWED_PROJECT_LINKS), files)
            delta = nested(result.bundle_path, "final-delta/delta.tar.gz")
            self.assertEqual({"delta", "delta/01-global.yaml"}, set(delta))

            source_members = nested(result.bundle_path, "pre-stop/deployment-source.tar.gz")
            source_files = {
                name.split("/", 1)[1] for name, (member, _body) in source_members.items()
                if not member.isdir()
            }
            independent = builder_paths(repository, base)
            self.assertEqual(independent | {CARRIER}, source_files)
            carrier = json.loads(source_members[f"source/{CARRIER}"][1].decode("utf-8"))
            self.assertEqual(independent, {row["path"] for row in carrier["files"]})
            self.assertEqual(set(CODE_FILES), independent)

            for component in (
                "pre-stop/project.tar.gz", "pre-stop/deployment-source.tar.gz",
                "final-delta/delta.tar.gz",
            ):
                for name, (_member, body) in nested(result.bundle_path, component).items():
                    with self.subTest(component=component, member=name):
                        self.assertNotIn(SENTINEL.strip(), body or b"")
                        for forbidden in CODE_SENTINELS:
                            self.assertFalse(name.endswith(forbidden))
            for relative in sentinels:
                with self.subTest(project_sentinel=relative):
                    self.assertNotIn(f"project/{relative}", project_members)

            importer = load_module(
                "finish_whitelist_workflow_importer", ROOT / "tools/import-from-download.py",
            )
            recovery = base / "recovery"
            day0 = recovery / "DAY0-Prepare"
            day0.mkdir(parents=True)
            finished_root = recovery / "Finished-projects"
            output = io.StringIO()
            with mock.patch.object(importer, "ROOT", recovery), \
                    mock.patch.object(importer, "DAY0", day0), \
                    mock.patch.object(importer, "FINISHED_ROOT", finished_root, create=True), \
                    redirect_stdout(output), redirect_stderr(output):
                code = importer.main([
                    str(result.bundle_path), "--review-root", str(recovery / "reviews"),
                    "--finish",
                ])
            self.assertEqual(0, code, output.getvalue())
            record = finished_root / "customer" / result.record_id
            rehydrate = load_module(
                "finish_whitelist_workflow_rehydrate", ROOT / "tools/rehydrate-finished.py",
            )
            target = rehydrate.rehydrate_record(
                record=record, day0_root=day0, new_project="customer-restored",
                include_history=True,
            )
            self.assertEqual(changed_global, (target / "01-global.yaml").read_bytes())
            self.assertEqual(
                ALLOWED_PROJECT_FILES["02-devices_config.csv"],
                (target / "02-devices_config.csv").read_bytes(),
            )
            for path in target.rglob("*"):
                relative = path.relative_to(target).as_posix()
                with self.subTest(restored=relative):
                    self.assertFalse(relative.startswith("99-output-"))
                    if path.is_file() and not path.is_symlink():
                        self.assertNotIn(SENTINEL.strip(), path.read_bytes())

    def test_plan_lists_rejections_and_bounds_capacity_of_the_real_finish(self):
        with tempfile.TemporaryDirectory(prefix="n30-plan-") as directory:
            base = Path(directory)
            repository, project, sentinels = build_repository(base)
            state_root = base / "finish-state"
            before = sorted(
                path.relative_to(base).as_posix() for path in base.rglob("*")
            )
            with mock.patch.object(self.finish, "REPOSITORY", repository):
                plan = self.finish.build_plan(
                    repository=repository, project_name="customer", runtime="native",
                    state_root=state_root,
                )
            self.assertEqual(
                before, sorted(path.relative_to(base).as_posix() for path in base.rglob("*")),
            )
            self.assertFalse(state_root.exists())
            rejected = dict(plan["rejected_project_paths"])
            for relative in sentinels:
                with self.subTest(path=relative):
                    self.assertTrue(covered(relative, rejected))
            self.assertEqual(
                len(ALLOWED_PROJECT_FILES) + len(ALLOWED_PROJECT_LINKS), plan["project_objects"],
            )
            # 链接输入按目标内容的普通文件携带，计入字节。
            self.assertEqual(
                sum(len(payload) for payload in ALLOWED_PROJECT_FILES.values())
                + sum(len(ALLOWED_PROJECT_FILES[target]) for target in ALLOWED_PROJECT_LINKS.values()),
                plan["project_bytes"],
            )
            self.assertEqual(len(CODE_FILES), plan["source_members"])
            self.assertTrue(plan["capacity"]["sufficient"])
            required = sum(row["required_bytes"] for row in plan["capacity"]["targets"])

            result = self._finish(repository, state_root)
            snapshot = state_root / state.TRANSACTIONS_NAME / TRANSACTION / "components/pre-stop-project"
            snapshot_bytes = sum(
                path.lstat().st_size for path in snapshot.rglob("*")
                if path.is_file() and not path.is_symlink()
            )
            actual = result.bundle_path.stat().st_size + snapshot_bytes
            # 下界：估算覆盖真实落盘（包＋必要副本）；上界：不超过选中字节的固定倍数加常数，不为整树或大目录预留。
            self.assertGreaterEqual(required, actual)
            selected = plan["project_bytes"] + plan["source_bytes"]
            self.assertLessEqual(required, 8 * selected + 8 * 1024 * 1024)
            self.assertEqual(sum(len(payload) for payload in CODE_FILES.values()), plan["source_bytes"])

    def test_capacity_boundary_is_checked_before_any_state_write(self):
        with tempfile.TemporaryDirectory(prefix="n30-capacity-") as directory:
            base = Path(directory)
            repository, project, _sentinels = build_repository(base)
            state_root = base / "finish-state"
            with mock.patch.object(self.finish, "REPOSITORY", repository):
                plan = self.finish.build_plan(
                    repository=repository, project_name="customer", runtime="native",
                    state_root=state_root,
                )
            targets = plan["capacity"]["targets"]
            self.assertEqual(1, len(targets), targets)
            required = targets[0]["required_bytes"]
            stop = mock.Mock(return_value={"stopped": True, "backend": "systemd"})
            with mock.patch.object(finished_bundle.os, "statvfs",
                                   return_value=short_statvfs(required - 1)):
                with self.assertRaisesRegex(
                    (self.finish.FinishProjectError, finished_bundle.BundleError), "space",
                ):
                    self._finish(repository, state_root, stop)
            stop.assert_not_called()
            self.assertFalse(state_root.exists())
            with mock.patch.object(finished_bundle.os, "statvfs",
                                   return_value=short_statvfs(required)):
                result = self._finish(repository, state_root)
            self.assertTrue(result.bundle_path.is_file())

    def test_capacity_is_rechecked_after_stop_before_the_bundle_is_written(self):
        # 指导 :476「计划阶段和真正写之前按受控目标算剩余空间」：停后、写包前再核一次，不足时 fail closed 且可续。
        with tempfile.TemporaryDirectory(prefix="n30-late-capacity-") as directory:
            base = Path(directory)
            repository, _project, _sentinels = build_repository(base)
            state_root = base / "finish-state"
            real_statvfs = os.statvfs
            calls = []

            def statvfs(path):
                calls.append(path)
                if len(calls) == 1:
                    return real_statvfs(path)
                return short_statvfs(0)

            stop = mock.Mock(return_value={"stopped": True, "backend": "systemd"})
            create = mock.Mock(side_effect=self.finish.create_finished_bundle)
            with mock.patch.object(finished_bundle.os, "statvfs", side_effect=statvfs), \
                    mock.patch.object(self.finish, "create_finished_bundle", create):
                with self.assertRaisesRegex(
                    (self.finish.FinishProjectError, finished_bundle.BundleError), "space",
                ):
                    self._finish(repository, state_root, stop)
            stop.assert_called_once()
            create.assert_not_called()
            self.assertGreaterEqual(len(calls), 2)
            components = state_root / state.TRANSACTIONS_NAME / TRANSACTION / "components"
            self.assertEqual(["pre-stop-project"], sorted(os.listdir(components)))
            self.assertEqual("failed", state.read_transaction(TRANSACTION, root=state_root)["state"])
            with mock.patch.object(self.finish, "REPOSITORY", repository), \
                    mock.patch.object(self.finish, "stop_runtime",
                                      side_effect=AssertionError("runtime stopped twice")):
                resumed = self.finish.execute_resume(
                    repository=repository, transaction_id=TRANSACTION, state_root=state_root,
                )
            self.assertTrue(resumed.bundle_path.is_file())

    def test_resume_checks_space_before_copying_an_existing_bundle(self):
        with tempfile.TemporaryDirectory(prefix="n30-resume-capacity-") as directory:
            base = Path(directory)
            repository, _project, _sentinels = build_repository(base)
            state_root = base / "finish-state"
            original = state.advance_transaction
            failed = []

            def advance(transaction_id, new_state, **kwargs):
                if new_state == "final_delta_complete" and not failed:
                    failed.append(new_state)
                    raise OSError(errno.EIO, "injected receipt failure")
                return original(transaction_id, new_state, **kwargs)

            with mock.patch.object(state, "advance_transaction", side_effect=advance):
                with self.assertRaises(OSError):
                    self._finish(repository, state_root)
            components = state_root / state.TRANSACTIONS_NAME / TRANSACTION / "components"
            published = [name for name in os.listdir(components) if name != "pre-stop-project"]
            self.assertEqual(1, len(published))
            before = (components / published[0]).read_bytes()
            with mock.patch.object(self.finish, "REPOSITORY", repository), \
                    mock.patch.object(finished_bundle.os, "statvfs", return_value=short_statvfs(0)):
                with self.assertRaisesRegex(
                    (self.finish.FinishProjectError, finished_bundle.BundleError), "space",
                ):
                    self.finish.execute_resume(
                        repository=repository, transaction_id=TRANSACTION, state_root=state_root,
                    )
            self.assertEqual(before, (components / published[0]).read_bytes())
            with mock.patch.object(self.finish, "REPOSITORY", repository):
                resumed = self.finish.execute_resume(
                    repository=repository, transaction_id=TRANSACTION, state_root=state_root,
                )
            self.assertEqual(before, resumed.bundle_path.read_bytes())

    def test_bundle_step_budget_covers_measured_temporary_and_component_peaks(self):
        # 审阅 S1：不可压缩的 24 MiB 受管输入（停后内容不同）下，停后写包前那次核对给临时目录和事务 components
        # 各自算的需求，覆盖写包期间两处实测的最高占用（:476「计划阶段和真正写之前按受控目标算剩余空间（临时＋包＋必要副本）」）。
        size = 24 * 1024 * 1024
        with tempfile.TemporaryDirectory(prefix="n30-peak-") as directory:
            base = Path(directory)
            repository, project, _sentinels = build_repository(base)
            (project / "Big-P2P-v9.9.xlsx").write_bytes(os.urandom(size))
            state_root = base / "finish-state"
            components = state_root / state.TRANSACTIONS_NAME / TRANSACTION / "components"
            temporary = Path(tempfile.gettempdir())

            def used(tree: Path) -> int:
                return sum(
                    os.lstat(os.path.join(folder, item)).st_blocks * 512
                    for folder, _dirs, files in os.walk(tree) for item in files
                )

            def temporary_usage() -> int:
                return sum(used(item) for item in temporary.glob("http-finish*"))

            peaks = {"temporary": 0, "components": 0}
            real_link = os.link

            def measuring_link(*args, **kwargs):
                snapshot = used(components / "pre-stop-project")
                peaks["temporary"] = max(peaks["temporary"], temporary_usage())
                peaks["components"] = max(peaks["components"], used(components) - snapshot)
                return real_link(*args, **kwargs)

            recorded = []
            real_targets = self.finish.free_space_targets

            def recording_targets(requirements):
                recorded.append(dict(requirements))
                return real_targets(requirements)

            def stop(**_kwargs):
                (project / "Big-P2P-v9.9.xlsx").write_bytes(os.urandom(size))
                return {"stopped": True, "backend": "systemd"}

            with mock.patch.object(finished_bundle.os, "link", measuring_link), \
                    mock.patch.object(self.finish, "free_space_targets", recording_targets):
                result = self._finish(repository, state_root, stop)
            self.assertTrue(result.bundle_path.is_file())
            bundle_step = [row for row in recorded if components in row]
            self.assertEqual(1, len(bundle_step), recorded)
            self.assertGreater(peaks["temporary"], 2 * size)
            self.assertGreaterEqual(bundle_step[0][temporary], peaks["temporary"])
            self.assertGreaterEqual(bundle_step[0][components], peaks["components"])

    def test_publish_enospc_leaves_no_partial_bundle_and_resume_finishes(self):
        with tempfile.TemporaryDirectory(prefix="n30-enospc-") as directory:
            base = Path(directory)
            repository, _project, _sentinels = build_repository(base)
            state_root = base / "finish-state"
            original = self.finish._copy_file_descriptors
            calls = []

            def failing_copy(source_fd, destination_fd):
                calls.append(destination_fd)
                if len(calls) == 1:
                    os.write(destination_fd, b"partial")
                    raise OSError(errno.ENOSPC, "No space left on device")
                return original(source_fd, destination_fd)

            with mock.patch.object(self.finish, "_copy_file_descriptors", failing_copy):
                with self.assertRaises(OSError):
                    self._finish(repository, state_root)
            components = state_root / state.TRANSACTIONS_NAME / TRANSACTION / "components"
            self.assertEqual(["pre-stop-project"], sorted(os.listdir(components)))
            receipt = state.read_transaction(TRANSACTION, root=state_root)
            self.assertEqual("failed", receipt["state"])
            temporary = Path(tempfile.gettempdir())
            self.assertEqual([], sorted(item.name for item in temporary.glob("http-finish*")))

            stop = mock.Mock(side_effect=AssertionError("runtime stopped twice"))
            with mock.patch.object(self.finish, "REPOSITORY", repository), \
                    mock.patch.object(self.finish, "stop_runtime", stop):
                resumed = self.finish.execute_resume(
                    repository=repository, transaction_id=TRANSACTION, state_root=state_root,
                )
            stop.assert_not_called()
            self.finish.verify_finished_bundle(
                resumed.bundle_path, expected_project="customer",
                expected_transaction_id=TRANSACTION, expected_runtime="native",
                expected_created_at=CREATED,
            )
            self.assertEqual(
                sorted(["pre-stop-project", resumed.bundle_path.name]),
                sorted(os.listdir(components)),
            )


if __name__ == "__main__":
    unittest.main()
