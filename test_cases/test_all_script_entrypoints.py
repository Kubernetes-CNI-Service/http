#!/usr/bin/env python3
"""Repository-wide source-script syntax and non-mutating entrypoint contracts."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import warnings
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from test_cases import run_related_tests as RUNNER  # noqa: E402

SOURCE_DOMAINS = (
    "DAY0-Prepare/",
    "ethernet/monitor/",
    "infiniband/bringup/",
    "infiniband/monitor/",
    "infra/",
    "monitor/",
    "nvlink/monitor/",
    "tools/",
    "ztp/",
)
# These operator-facing shell entrypoints implement an explicit, non-mutating
# help path.  Keep the list deliberate: invoking an arbitrary collection or
# bootstrap shell script merely to probe its CLI could contact a switch.
SHELL_HELP_ENTRYPOINTS = (
    "ethernet/monitor/cron.sh",
    "infiniband/bringup/ndr/data-collect-IB.sh",
    "infiniband/bringup/ndr/OS-CPLD-upgrade.sh",
    "infiniband/bringup/xdr-upgrade/upgrade.sh",
    "infra/infra-setup.sh",
    "infra/infra-teardown.sh",
)

# A few legacy operator entrypoints deliberately use a small hand-written
# parser instead of argparse.  Their help paths still form part of the same
# non-mutating CLI contract and therefore need explicit coverage.
MANUAL_HELP_ENTRYPOINTS = (
    "infra/infra-setup.py",
    "tools/lldp-analyze-tool/build_report.py",
    "ztp/backup/yaml-collect.py",
    "ztp/config/cumulus/d-hostname2mac.py",
    "ztp/config/nvos/d-hostname2mac.py",
    "ztp/config/cumulus/template/90-c2-generate_configs.py",
    "ztp/config/nvos/template/90-c2-generate_configs.py",
    "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
    "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
    "ztp/manual-reset.py",
)


def source_scripts() -> list[Path]:
    """Use the same pruned, canonical source frame as the test runner."""
    return [ROOT / relative for relative in RUNNER.discover_source_scripts(ROOT)]


def helper_scripts() -> list[Path]:
    """Use the manifest's helper glob, without admitting helper-named directories."""
    helpers = [path for path in source_scripts()
               if RUNNER.path_matches(path.relative_to(ROOT).as_posix(), ["*/helper-*"])]
    for path in helpers:
        if not path.name.startswith("helper-"):
            raise AssertionError("helper glob matched a directory, not a helper filename: "
                                 + path.relative_to(ROOT).as_posix())
    return helpers


class AllScriptEntrypointTests(unittest.TestCase):
    def test_python_help_children_receive_independent_runner_roots(self):
        trusted = os.environ["HTTP_TEST_OWNED_ROOT"]
        temporary = os.environ["TMPDIR"]
        seen = []
        original_run = subprocess.run

        def boundary(command, **kwargs):
            if command[-1] != "--help":
                return original_run(command, **kwargs)
            environment = kwargs["env"]
            self.assertEqual(trusted, environment.get("HTTP_TEST_OWNED_ROOT"))
            self.assertEqual(temporary, environment.get("TMPDIR"))
            self.assertEqual(15, kwargs["timeout"])
            seen.append(command)
            return subprocess.CompletedProcess(command, 0, "usage: PUBLIC fixture\n")

        with mock.patch.object(subprocess, "run", side_effect=boundary):
            self.test_every_argparse_entrypoint_has_safe_help()
            argparse_count = len(seen)
            self.test_manual_python_entrypoints_have_safe_help()
        self.assertGreaterEqual(argparse_count, 35)
        self.assertEqual(argparse_count + len(MANUAL_HELP_ENTRYPOINTS), len(seen))

    def test_helper_scripts_have_safe_help(self):
        helpers = helper_scripts()
        self.assertTrue(helpers, "at least one helper script must be tracked")
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if "TMPDIR" in os.environ:
            environment["TMPDIR"] = os.environ["TMPDIR"]
        failures = []
        with tempfile.TemporaryDirectory(prefix="helper-help-") as directory:
            for path in helpers:
                relative = path.relative_to(ROOT).as_posix()
                self.assertIn(path.suffix, {".sh", ".py"}, relative)
                command = (["bash", str(path), "--help"] if path.suffix == ".sh"
                           else [sys.executable, str(path), "--help"])
                try:
                    result = subprocess.run(
                        command, cwd=Path(directory).resolve(), env=environment,
                        stdin=subprocess.DEVNULL, text=True, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, timeout=10 if path.suffix == ".sh" else 15,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    failures.append(f"{relative}: --help timed out")
                    continue
                if result.returncode:
                    failures.append(f"{relative}: rc={result.returncode}: {result.stdout[-500:]}")
                elif "usage:" not in result.stdout.casefold():
                    failures.append(f"{relative}: --help omitted usage text")
        self.assertEqual([], failures)

    def test_helper_scripts_are_not_referenced_by_other_scripts(self):
        scripts = source_scripts()
        references = []
        for helper in helper_scripts():
            name = helper.name.encode("utf-8")
            for path in scripts:
                if path != helper and name in path.read_bytes():
                    references.append((helper.name, path.relative_to(ROOT).as_posix()))
        self.assertEqual([], references)

    def test_public_source_inventory_prunes_known_non_source_trees(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in (
                "infra/entry.py",
                ".private/entry.py",
                "outputs/bundle/deep/ignored.py",
                "test_cases/deep/ignored.py",
                "ztp/99-output-old/deep/ignored.py",
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("pass\n", encoding="utf-8")
            (root / "alias.py").symlink_to("infra/entry.py")
            with mock.patch.object(sys.modules[__name__], "ROOT", root), \
                    mock.patch.object(Path, "rglob", side_effect=AssertionError(
                        "public source inventory traversed the whole tree"
                    )):
                discovered = source_scripts()
        self.assertEqual(
            [".private/entry.py", "alias.py", "infra/entry.py"],
            [path.relative_to(root).as_posix() for path in discovered],
        )

    def test_xdr_upgrade_readme_uses_documentation_networks(self):
        readme = (
            ROOT / "infiniband/bringup/xdr-upgrade/README.md"
        ).read_text(encoding="utf-8")
        addresses = {
            ipaddress.ip_address(value)
            for value in re.findall(
                r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", readme,
            )
        }
        documentation_networks = tuple(
            ipaddress.ip_network(cidr)
            for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        )

        self.assertTrue(addresses)
        self.assertTrue(
            all(
                any(address in network for network in documentation_networks)
                for address in addresses
            ),
            sorted(map(str, addresses)),
        )

    def test_every_source_script_is_classified_and_parses(self):
        scripts = source_scripts()
        self.assertGreaterEqual(len(scripts), 90)
        unclassified = []
        failures = []
        for path in scripts:
            relative = path.relative_to(ROOT).as_posix()
            if not relative.startswith(SOURCE_DOMAINS):
                unclassified.append(relative)
            if path.suffix == ".sh":
                result = subprocess.run(
                    ["bash", "-n", str(path)], cwd=ROOT,
                    stdin=subprocess.DEVNULL, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=10, check=False,
                )
                if result.returncode:
                    failures.append(f"{relative}: {result.stdout.strip()}")
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error")
                    compile(path.read_bytes(), str(path), "exec")
            except (SyntaxError, UnicodeError, Warning) as exc:
                failures.append(f"{relative}: {exc}")
        self.assertEqual([], unclassified)
        self.assertEqual([], failures)

    def test_every_argparse_entrypoint_has_safe_help(self):
        candidates = []
        for path in source_scripts():
            if path.suffix not in {".py", ".cgi"}:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if (
                ("import argparse" in text or "from argparse" in text)
                and re.search(
                    r"__name__\s*==\s*['\"]__main__['\"]", text,
                )
            ):
                candidates.append(path)
        self.assertGreaterEqual(len(candidates), 35)
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_TEST_OWNED_ROOT": os.environ["HTTP_TEST_OWNED_ROOT"],
            "TMPDIR": os.environ["TMPDIR"],
        }
        failures = []
        for path in candidates:
            relative = path.relative_to(ROOT).as_posix()
            try:
                result = subprocess.run(
                    [sys.executable, str(path), "--help"], cwd=ROOT,
                    env=environment, stdin=subprocess.DEVNULL, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=15, check=False,
                )
            except subprocess.TimeoutExpired:
                failures.append(f"{relative}: --help timed out")
                continue
            if result.returncode:
                failures.append(
                    f"{relative}: rc={result.returncode}: {result.stdout[-500:]}"
                )
            elif "usage:" not in result.stdout.casefold():
                failures.append(f"{relative}: --help omitted usage text")
        self.assertEqual([], failures)

    def test_operator_shell_entrypoints_have_safe_help(self):
        failures = []
        scratch = tempfile.TemporaryDirectory(prefix="operator-shell-help-")
        self.addCleanup(scratch.cleanup)
        caller = Path(scratch.name).resolve()
        for relative in SHELL_HELP_ENTRYPOINTS:
            path = ROOT / relative
            self.assertTrue(path.is_file(), relative)
            try:
                result = subprocess.run(
                    ["bash", str(path), "--help"], cwd=caller,
                    stdin=subprocess.DEVNULL, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=10, check=False,
                )
            except subprocess.TimeoutExpired:
                failures.append(f"{relative}: --help timed out")
                continue
            if result.returncode:
                failures.append(
                    f"{relative}: rc={result.returncode}: {result.stdout[-500:]}"
                )
            elif "usage:" not in result.stdout.casefold():
                failures.append(f"{relative}: --help omitted usage text")
            self.assertFalse(any(caller.iterdir()), f"{relative}: --help left files in caller directory")
        self.assertEqual([], failures)

    def test_manual_python_entrypoints_have_safe_help(self):
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_TEST_OWNED_ROOT": os.environ["HTTP_TEST_OWNED_ROOT"],
            "TMPDIR": os.environ["TMPDIR"],
        }
        failures = []
        for relative in MANUAL_HELP_ENTRYPOINTS:
            path = ROOT / relative
            self.assertTrue(path.is_file(), relative)
            try:
                result = subprocess.run(
                    [sys.executable, str(path), "--help"], cwd=ROOT,
                    env=environment, stdin=subprocess.DEVNULL, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=15, check=False,
                )
            except subprocess.TimeoutExpired:
                failures.append(f"{relative}: --help timed out")
                continue
            if result.returncode:
                failures.append(
                    f"{relative}: rc={result.returncode}: {result.stdout[-500:]}"
                )
            elif not result.stdout.strip():
                failures.append(f"{relative}: --help omitted help text")
        self.assertEqual([], failures)

    def test_rendered_bootstraps_are_generated_outputs_not_sources(self):
        template = ROOT / "ztp/templates/ztp-bootstrap.sh"
        self.assertIn(template, source_scripts())
        discovered = {
            path.relative_to(ROOT).as_posix() for path in source_scripts()
        }
        self.assertTrue(RUNNER.GENERATED_RUNTIME_SCRIPTS.isdisjoint(discovered))
        self.assertFalse(any(path.startswith("outputs/") for path in discovered))
        source = template.read_text(encoding="utf-8")
        self.assertIn('ZTP_SERVER="http://127.0.0.1"', source)
        self.assertIn('ZTP_UPGRADE_ENABLED="false"', source)


if __name__ == "__main__":
    unittest.main()
