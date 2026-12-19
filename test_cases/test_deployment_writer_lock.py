#!/usr/bin/env python3
"""Isolated contracts for active DAY0 and tools deployment lock writers."""

from __future__ import annotations

import importlib.util
import inspect
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


DEPLOYMENT_LOCK = load_module("deployment_lock_contract", TOOLS / "deployment_lock.py")


def unwrap_argparse_hyphenated_words(text: str) -> str:
    """Remove whitespace that argparse inserts after a wrapped ASCII hyphen."""
    return re.sub(
        r"(?<=[A-Za-z])-\r?\n[ \t]+(?=[A-Za-z])", "-", text,
    )


def argparse_option_help(help_text: str, option: str) -> str:
    """Return one complete argparse option block independent of terminal width."""
    match = re.search(
        rf"(?m)^[ \t]+{re.escape(option)}(?:[ \t]|$)", help_text,
    )
    if match is None:
        raise AssertionError(f"missing argparse option block: {option}")
    block = help_text[match.start():].split("\n\n", 1)[0]
    unwrapped = unwrap_argparse_hyphenated_words(block)
    return " ".join(
        line.strip() for line in unwrapped.splitlines()
    )


class ActiveDeploymentWriterLockTests(unittest.TestCase):
    """Contracts for active deployment_lock writers (load/setup/unsetup/unload/download/password-update/hotfix)."""

    def test_help_wrap_normalizer_does_not_hide_a_same_line_typo(self):
        self.assertEqual(
            "deploy-preloaded",
            unwrap_argparse_hyphenated_words("deploy-\n    preloaded"),
        )
        self.assertEqual(
            "deploy- preloaded",
            unwrap_argparse_hyphenated_words("deploy- preloaded"),
        )

    def test_deployment_lock_dry_run_skips_creation_and_exclusive_blocks_foreign_contender(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            lock_path = root / ".deployment.lock"
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {DEPLOYMENT_LOCK.LOCK_FD_ENV, "HTTP_ZTP_DEPLOYMENT_LOCK_PATH"}
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with DEPLOYMENT_LOCK.deployment_lock(root, lock_path=lock_path, dry_run=True) as dry_fd:
                    self.assertIsNone(dry_fd)
                    self.assertFalse(lock_path.exists())

                with DEPLOYMENT_LOCK.deployment_lock(root, lock_path=lock_path) as held_fd:
                    self.assertIsInstance(held_fd, int)
                    self.assertTrue(lock_path.is_file())
                    contender = subprocess.run(
                        [
                            sys.executable,
                            "-c",
                            (
                                "import sys; sys.path.insert(0, sys.argv[1]); "
                                "import deployment_lock; "
                                "deployment_lock.acquire_lock_path_descriptor(sys.argv[2])"
                            ),
                            str(TOOLS),
                            str(lock_path),
                        ],
                        env=clean_env,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                    self.assertNotEqual(0, contender.returncode)
                    self.assertIn(
                        "another load/setup/unsetup/unload or deployment operation is active",
                        contender.stderr,
                    )

                after_fd = DEPLOYMENT_LOCK.acquire_lock_path_descriptor(lock_path)
                DEPLOYMENT_LOCK.release_lock_descriptor(after_fd)

    def test_deployment_lock_rejects_symlink_and_hardlink_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real_target = root / "real.lock"
            real_target.write_bytes(b"")
            symlink_lock = root / "symlink.lock"
            symlink_lock.symlink_to(real_target)
            with self.assertRaises(DEPLOYMENT_LOCK.DeploymentLockError):
                DEPLOYMENT_LOCK.acquire_lock_path_descriptor(symlink_lock)

            hardlink_lock = root / "hardlink.lock"
            os.link(real_target, hardlink_lock)
            self.assertEqual(2, hardlink_lock.stat().st_nlink)
            with self.assertRaisesRegex(DEPLOYMENT_LOCK.DeploymentLockError, "one hard link"):
                DEPLOYMENT_LOCK.acquire_lock_path_descriptor(hardlink_lock)

    def test_inherited_lock_fd_cooperates_in_child_without_unlocking_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            lock_path = root / ".deployment.lock"
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {DEPLOYMENT_LOCK.LOCK_FD_ENV, "HTTP_ZTP_DEPLOYMENT_LOCK_PATH"}
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with DEPLOYMENT_LOCK.deployment_lock(root, lock_path=lock_path) as parent_fd:
                    child_fd = os.dup(parent_fd)
                    try:
                        child_kwargs = DEPLOYMENT_LOCK.inherited_lock_subprocess_kwargs(child_fd)
                        child = subprocess.run(
                            [
                                sys.executable,
                                "-c",
                                (
                                    "import sys; sys.path.insert(0, sys.argv[1]); "
                                    "import deployment_lock; "
                                    "ctx = deployment_lock.deployment_lock(sys.argv[2], lock_path=sys.argv[3]); "
                                    "fd = ctx.__enter__(); "
                                    "assert isinstance(fd, int); "
                                    "ctx.__exit__(None, None, None)"
                                ),
                                str(TOOLS),
                                str(root),
                                str(lock_path),
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=15,
                            **child_kwargs,
                        )
                    finally:
                        os.close(child_fd)
                    self.assertEqual(0, child.returncode, child.stderr)

                    # Parent's exclusive flock must STILL be held after cooperating child exits.
                    contender = subprocess.run(
                        [
                            sys.executable,
                            "-c",
                            (
                                "import sys; sys.path.insert(0, sys.argv[1]); "
                                "import deployment_lock; "
                                "deployment_lock.acquire_lock_path_descriptor(sys.argv[2])"
                            ),
                            str(TOOLS),
                            str(lock_path),
                        ],
                        env=clean_env,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                    self.assertNotEqual(0, contender.returncode)

    def test_active_writers_bind_canonical_deployment_lock_and_have_zero_retired_guard_refs(self):
        active_lock_writers = (
            ("writer_11_load", ROOT / "DAY0-Prepare/11-load.py", True),
            ("writer_01_setup", ROOT / "DAY0-Prepare/01-a-setup.py", True),
            ("writer_02_unsetup", ROOT / "DAY0-Prepare/02-unsetup.py", True),
            ("writer_13_unload", ROOT / "DAY0-Prepare/13-unload.py", True),
            ("writer_tar_download", TOOLS / "tar-for-download.py", False),
            ("writer_password_update", TOOLS / "password-update.py", True),
            ("writer_hotfix", TOOLS / "hotfix.py", False),
        )
        canonical_lock_file = (TOOLS / "deployment_lock.py").resolve()
        for mod_name, script_path, imports_symbol in active_lock_writers:
            with self.subTest(script=script_path.name):
                source = script_path.read_text(encoding="utf-8")
                self.assertNotIn("deployment_prewrite_guard", source)
                self.assertNotIn("deploy-upload-archive", source)
                mod = load_module(mod_name, script_path)
                fn = mod.deployment_lock if imports_symbol else mod.deployment_lock.deployment_lock
                unwrapped = inspect.unwrap(fn)
                self.assertEqual(
                    Path(unwrapped.__globals__["__file__"]).resolve(),
                    canonical_lock_file,
                )

        import_mod = load_module("writer_import_download", TOOLS / "import-from-download.py")
        import_source = (TOOLS / "import-from-download.py").read_text(encoding="utf-8")
        self.assertNotIn("deployment_prewrite_guard", import_source)
        self.assertTrue(callable(getattr(import_mod, "main", None)))


if __name__ == "__main__":
    unittest.main()
