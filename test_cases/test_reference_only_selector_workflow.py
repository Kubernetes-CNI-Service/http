#!/usr/bin/env python3
"""Workflow contracts binding every deployment selector to one disposition."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
DOCKER = ROOT / "infra/docker"
for directory in (TOOLS, DOCKER):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

import project_contract as CONTRACT  # noqa: E402


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ARCHIVE = load_module("reference_only_archive", ROOT / "tools/_package_common.py")
RUNNER = load_module("reference_only_runner", ROOT / "test_cases/run_related_tests.py")


CABLETRACKER_REFERENCE_PATHS = (
    "monitor/cabletracker-main/.env.example",
    "monitor/cabletracker-main/.gitignore",
    "monitor/cabletracker-main/.gitlab-ci.yml",
    "monitor/cabletracker-main/Dockerfile",
    "monitor/cabletracker-main/README.md",
    "monitor/cabletracker-main/cabletracker_runner.py",
    "monitor/cabletracker-main/docker-compose.yaml",
    "monitor/cabletracker-main/mapping_v4.json",
    "monitor/cabletracker-main/refresh_cvt_sum.py",
    "monitor/cabletracker-main/requirements.txt",
    "monitor/cabletracker-main/tests/fixtures/cvt_offline_sample.json",
    "monitor/cabletracker-main/tests/test_cvt_sum.py",
    "monitor/cabletracker-main/tests/test_offline_workflow.py",
    "monitor/cabletracker-main/tmp.json",
)


def package_filter(root: Path, project: Path, output: Path):
    with mock.patch.multiple(
        ARCHIVE,
        ROOT=root,
        DAY0=root / "DAY0-Prepare",
        MANIFEST=root / "ztp/.setup_manifest",
    ):
        return ARCHIVE.PackageFilter(
            project,
            output,
            include_images=False,
            include_apps=False,
            include_firmware=False,
            max_file_size=1024 * 1024,
            day0_all=False,
            artifact_kind="upload",
        )


def selected_by_package_filter(filter_, relative: str) -> bool:
    info = tarfile.TarInfo(relative)
    info.type = tarfile.REGTYPE
    info.mode = 0o644
    info.size = 1
    return filter_(info) is not None


def directory_selected_by_package_filter(filter_, relative: str) -> bool:
    info = tarfile.TarInfo(relative)
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.size = 0
    return filter_(info) is not None


class ReferenceOnlySelectorWorkflowTests(unittest.TestCase):


    def test_manifest_audit_uses_central_reference_disposition(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in (
                "monitor/runtime.py",
                "tools/runtime.py",
                "monitor/vendor-reference/opaque.runtime.py",
                "test_cases/test_dummy.py",
                "README.support",
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("VALUE = True\n", encoding="utf-8")
            test_id = "test_cases.test_dummy"
            scripts = {
                "monitor/runtime.py": "monitor/runtime.py",
                "tools/runtime.py": "tools/runtime.py",
            }
            manifest = {
                "schema_version": 1,
                "baseline_tests": [test_id],
                "tracked_support": ["README.support"],
                "scripts": scripts,
                "test_rules": [{
                    "id": "runtime-direct",
                    "paths": ["monitor/*.py", "tools/*.py"],
                    "tests": [test_id],
                }],
                "workflows": [{
                    "id": "runtime-workflow",
                    "members": ["monitor/*.py", "tools/*.py"],
                    "tests": [test_id],
                }],
                "path_rules": [{
                    "paths": ["README.support"],
                    "tests": [test_id],
                }],
                "test_suites": [{
                    "id": "runtime",
                    "description": "isolated reference disposition fixture",
                    "tests": [test_id],
                }],
            }
            manifest_path = root / "test_cases/script_test_manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8",
            )
            reference_subtrees = getattr(
                CONTRACT, "REFERENCE_ONLY_SUBTREES", frozenset(),
            ) | {"monitor/vendor-reference"}
            with mock.patch.object(
                CONTRACT, "REFERENCE_ONLY_SUBTREES", reference_subtrees,
                create=True,
            ), mock.patch.object(
                RUNNER, "deployment_authority_paths", return_value=set(scripts),
            ):
                try:
                    validated = RUNNER.load_and_validate_manifest(root, manifest_path)
                except RUNNER.ImpactError as exc:
                    self.fail(f"manifest audit did not use central disposition: {exc}")
            self.assertEqual(scripts, validated["scripts"])


    def test_runner_authority_does_not_depend_on_checkout_path_spelling(self):
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory) / "checkout"
            alias.symlink_to(ROOT, target_is_directory=True)
            resolved = RUNNER.deployment_authority_paths(ROOT)
            aliased = RUNNER.deployment_authority_paths(alias)
        self.assertEqual(set(), aliased - resolved)
        self.assertEqual(set(), resolved - aliased)
        self.assertEqual(
            {},
            {
                relative: CONTRACT.transfer_exclude_reason(relative)
                for relative in sorted(aliased)
                if CONTRACT.transfer_exclude_reason(relative) is not None
            },
        )

    def test_consumers_do_not_own_reference_prefix_tables(self):
        for relative in (
            "tools/_package_common.py",
            "test_cases/run_related_tests.py",
        ):
            with self.subTest(relative=relative):
                source = (ROOT / relative).read_text(encoding="utf-8")
                self.assertNotIn("cabletracker-main", source.casefold())


if __name__ == "__main__":
    unittest.main()
