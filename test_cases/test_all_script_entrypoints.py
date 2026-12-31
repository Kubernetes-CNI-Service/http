#!/usr/bin/env python3
"""Repository-wide source-script syntax and non-mutating entrypoint contracts."""

from __future__ import annotations

import importlib.util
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
    "docker/",
    "ethernet/bringup/",
    "ethernet/monitor/",
    "spectrumX/monitor/",
    "host-tools/",
    "infiniband/bringup/",
    "infiniband/monitor/",
    "infra/",
    "monitor/",
    "nvlink/bringup/",
    "nvlink/monitor/",
    "tools/",
    "ztp/",
)
# These operator-facing shell entrypoints implement an explicit, non-mutating
# help path.  Keep the list deliberate: invoking an arbitrary collection or
# bootstrap shell script merely to probe its CLI could contact a switch.
SHELL_HELP_ENTRYPOINTS = (
    "ethernet/monitor/cron.sh",
    "spectrumX/monitor/cron.sh",
    "host-tools/deploy.sh",
    "infiniband/bringup/ndr/data-collect-IB.sh",
    "infiniband/bringup/ndr/OS-CPLD-upgrade.sh",
    "infiniband/bringup/xdr-upgrade/upgrade.sh",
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

# This byte-pinned upstream engine needs its separate service-dependency
# interpreter even for argparse. No other discovered CLI uses that role.
TRACKER_HELP_ENTRYPOINT = "monitor/issue-tracker/cabletracker/cabletracker_runner.py"

# Unmodified vendored Fabric Studio package modules (`WT-22-1B`, zero-modification rule)
# use package-relative imports (`from . import ...`) and must be invoked via `python3 -m <pkg>`
# with `ztp/tools` on `PYTHONPATH`.
VENDORED_SPX_PACKAGE_MODULES = {
    "ztp/tools/spx_config/cli.py": "spx_config.cli",
    "ztp/tools/spx_config/data_archive.py": "spx_config.data_archive",
    "ztp/tools/spx_config/site_network/__main__.py": "spx_config.site_network",
}

# Scripts scheduled for retirement in `WT-22-3A` (`v3.1.22` Batch 3): ignore if absent on disk
# so this suite passes both standalone on `WT-22-3C` and after `WT-22-3A` merges.
RETIRED_IN_V3122 = frozenset({
    "tools/sync-code.py",
    "tools/tar-for-upload.py",
    "tools/deploy-upload-archive.py",
    "tools/deployment_prewrite_guard.py",
    "tools/package-shared-artifacts.py",
    "tools/deploy-shared-artifacts.py",
    "tools/package-project-image.py",
    "tools/finish-project.py",
    "tools/finished_bundle.py",
    "tools/finished_project_state.py",
    "tools/rehydrate-finished.py",
})

# Managed WT-22-3C CLI scripts enforcing `REQ23`: `allow_abbrev=False` and zero `-v`/`--verbose`.
REQ23_MANAGED_CLI_SCRIPTS = (
    "DAY0-Prepare/12-ztp-monitor.py",
    "DAY0-Prepare/13-unload.py",
    "ztp/backup/yaml-collect.py",
    "ztp/manual-ztp.py",
    "ztp/manual-reset.py",
    "tools/collect-ztp-diagnostics.py",
    "ethernet/monitor/post-collect.py",
    "infiniband/monitor/post-collect.py",
    "nvlink/monitor/post-collect.py",
    "monitor/issue-tracker/switch-status.py",
    "monitor/issue-tracker/issue-tracker-sync.py",
    "monitor/switch-collection-worker.py",
    "monitor/manual-ztp-worker.py",
    "ztp/optimize/feedback.py",
    "tools/os-image-download.py",
    "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
    "tools/generation_report.py",
    "infra/check_infra.py",
    "infra/deploy_infra.py",
    "infra/infra-setup.py",
    "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py",
)

# Public imports used by the enumerated Python CLIs, plus their import-time
# dependencies. Project individual packages, never the parent's site or sys.path.
HELP_PACKAGES = (
    "yaml", "pandas", "numpy", "dateutil", "six", "pytz", "tzdata",
    "xlsxwriter", "openpyxl", "et_xmlfile", "jinja2", "markupsafe",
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
    def python_help_environment(self):
        scratch = tempfile.TemporaryDirectory(prefix="python-help-packages-")
        self.addCleanup(scratch.cleanup)
        packages = Path(scratch.name).resolve()
        for name in HELP_PACKAGES:
            spec = importlib.util.find_spec(name)
            self.assertIsNotNone(spec, f"missing installed CLI dependency: {name}")
            init = Path(spec.origin).resolve(strict=True)
            # Imported six.py exposes six.moves as a namespace. Its origin
            # still names the single installed file, not a package directory.
            if init.name == name + ".py":
                source = init
            else:
                self.assertEqual((name, "__init__.py"), (init.parent.name, init.name))
                source = init.parent
            self.assertIn(source.parent.name, {"site-packages", "dist-packages"}, name)
            self.assertFalse(source.is_relative_to(ROOT), name)
            self.assertEqual(source.name, name if source.is_dir() else name + ".py")
            (packages / source.name).symlink_to(source, target_is_directory=source.is_dir())
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LC_ALL": "C", "LANG": "C", "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_TEST_OWNED_ROOT": os.environ["HTTP_TEST_OWNED_ROOT"],
            "TMPDIR": os.environ["TMPDIR"], "PYTHONNOUSERSITE": "1",
            "PYTHONPATH": str(packages),
        }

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
            if command[-2] == str(ROOT / TRACKER_HELP_ENTRYPOINT):
                expected_python = sys.executable
                d12_root = next((p for p in (Path(trusted), *Path(trusted).parents) if p.name.startswith("D12-tracker-")), None)
                if sys.platform == "darwin" and d12_root is not None:
                    expected_python = str(d12_root.parent / "venv/bin/python3")
                self.assertEqual([expected_python, "-I", "-B"], command[:-2])
                self.assertNotIn("PYTHONPATH", environment)
                seen.append(command)
                return subprocess.CompletedProcess(command, 0, "usage: PUBLIC fixture\n")
            if len(command) == 4 and command[1] == "-m" and command[2] in VENDORED_SPX_PACKAGE_MODULES.values():
                py_parts = environment["PYTHONPATH"].split(os.pathsep)
                self.assertEqual(str((ROOT / "ztp/tools").resolve()), py_parts[0])
                seen.append(command)
                return subprocess.CompletedProcess(command, 0, "usage: PUBLIC fixture\n")
            projection = Path(environment["PYTHONPATH"])
            self.assertTrue(projection.is_relative_to(Path(temporary).resolve()))
            self.assertEqual(
                {"yaml", "pandas", "numpy", "dateutil", "six.py", "pytz", "tzdata",
                 "xlsxwriter", "openpyxl", "et_xmlfile", "jinja2", "markupsafe"},
                {p.name for p in projection.iterdir()},
            )
            seen.append(command)
            return subprocess.CompletedProcess(command, 0, "usage: PUBLIC fixture\n")

        active_manual = [
            rel for rel in MANUAL_HELP_ENTRYPOINTS
            if (ROOT / rel).is_file() or rel not in RETIRED_IN_V3122
        ]
        with mock.patch.object(subprocess, "run", side_effect=boundary):
            self.test_every_argparse_entrypoint_has_safe_help()
            argparse_count = len(seen)
            self.test_pinned_cabletracker_argparse_entrypoint_has_safe_help()
            self.test_vendored_spx_package_entrypoints_have_safe_help()
            self.test_manual_python_entrypoints_have_safe_help()
        ordinary, dedicated = self.argparse_help_partition()
        spx_paths = [ROOT / rel for rel in VENDORED_SPX_PACKAGE_MODULES if (ROOT / rel).is_file()]
        self.assertEqual(ordinary, [Path(cmd[1]) for cmd in seen[:argparse_count]])
        self.assertEqual([ROOT / TRACKER_HELP_ENTRYPOINT], [Path(seen[argparse_count][-2])])
        self.assertEqual(len(dedicated), 1 + len(spx_paths))
        self.assertGreaterEqual(argparse_count + len(dedicated), 35)
        self.assertEqual(argparse_count + len(dedicated) + len(active_manual), len(seen))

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
            ROOT / "docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md"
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

    def argparse_help_partition(self):
        candidates = []
        for path in source_scripts():
            if path.suffix not in {".py", ".cgi"} and not (
                path.is_symlink() and Path(os.readlink(path)).suffix in {".py", ".cgi"}
            ):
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
        spx_dedicated = [ROOT / rel for rel in VENDORED_SPX_PACKAGE_MODULES if (ROOT / rel) in candidates]
        dedicated = [ROOT / TRACKER_HELP_ENTRYPOINT, *spx_dedicated]
        ordinary = [p for p in candidates if p not in dedicated]
        self.assertFalse(set(ordinary).intersection(dedicated))
        self.assertCountEqual(candidates, ordinary + dedicated)
        return ordinary, dedicated

    def test_vendored_spx_package_entrypoints_have_safe_help(self):
        env = dict(self.python_help_environment())
        extra_scratch = tempfile.TemporaryDirectory(prefix="spx-help-shim-")
        self.addCleanup(extra_scratch.cleanup)
        shim_dir = Path(extra_scratch.name).resolve()
        if importlib.util.find_spec("passlib") is None:
            pkg = shim_dir / "passlib"
            pkg.mkdir(parents=True, exist_ok=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "hash.py").write_text("sha512_crypt = None\n", encoding="utf-8")
        else:
            spec = importlib.util.find_spec("passlib")
            assert spec is not None and spec.origin is not None
            src_pkg = Path(spec.origin).resolve(strict=True).parent
            (shim_dir / "passlib").symlink_to(src_pkg, target_is_directory=True)
        env["PYTHONPATH"] = os.pathsep.join([
            str((ROOT / "ztp/tools").resolve()),
            env["PYTHONPATH"],
            str(shim_dir),
        ])
        failures = []
        for rel, mod_name in VENDORED_SPX_PACKAGE_MODULES.items():
            if not (ROOT / rel).is_file():
                continue
            result = subprocess.run(
                [sys.executable, "-m", mod_name, "--help"],
                cwd=ROOT, env=env, stdin=subprocess.DEVNULL, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False,
            )
            if result.returncode != 0:
                failures.append(f"{rel} (-m {mod_name}): rc={result.returncode}: {result.stdout[-500:]}")
            elif "usage:" not in result.stdout.casefold():
                failures.append(f"{rel} (-m {mod_name}): --help omitted usage text")
        self.assertEqual([], failures)

    def test_pinned_cabletracker_argparse_entrypoint_has_safe_help(self):
        script = ROOT / TRACKER_HELP_ENTRYPOINT
        python = sys.executable
        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"])
        d12_root = next((p for p in (owned, *owned.parents) if p.name.startswith("D12-tracker-")), None)
        if sys.platform == "darwin" and d12_root is not None:
            # Only D12 creates this private scratch beside the preverified Tracker
            # environment. Keep its launch path: resolving it loses the site prefix.
            self.assertEqual(str(owned), os.environ["TMPDIR"])
            self.assertEqual(owned, owned.resolve(strict=True))
            for folder in (d12_root, d12_root.parent):
                info = folder.stat()
                self.assertEqual((os.getuid(), 0o700), (info.st_uid, info.st_mode & 0o777))
            env_bin = d12_root.parent / "venv" / "bin"
            self.assertEqual(env_bin, env_bin.resolve(strict=True))
            child = env_bin / "python3"
            self.assertTrue(child.samefile(sys.executable))
            python = str(child)
        result = subprocess.run(
            [python, "-I", "-B", str(script), "--help"], cwd=ROOT,
            env={"PATH": os.defpath, "LC_ALL": "C", "LANG": "C",
                 "TMPDIR": os.environ["TMPDIR"],
                 "HTTP_TEST_OWNED_ROOT": os.environ["HTTP_TEST_OWNED_ROOT"]},
            stdin=subprocess.DEVNULL, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=15, check=False,
        )
        self.assertEqual(0, result.returncode)
        self.assertIn("usage:", result.stdout.casefold())

    def test_every_argparse_entrypoint_has_safe_help(self):
        candidates, _ = self.argparse_help_partition()
        environment = self.python_help_environment()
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
            if relative in RETIRED_IN_V3122 and not path.exists():
                continue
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
        environment = self.python_help_environment()
        failures = []
        for relative in MANUAL_HELP_ENTRYPOINTS:
            path = ROOT / relative
            if relative in RETIRED_IN_V3122 and not path.exists():
                continue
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

    def test_req23_managed_cli_parsers_enforce_no_abbrev_and_zero_verbose(self):
        import ast

        violations = []
        for relative in REQ23_MANAGED_CLI_SCRIPTS:
            path = ROOT / relative
            if relative in RETIRED_IN_V3122 and not path.exists():
                continue
            self.assertTrue(path.is_file(), relative)
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=relative)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func_name = (
                    node.func.attr if isinstance(node.func, ast.Attribute)
                    else node.func.id if isinstance(node.func, ast.Name)
                    else ""
                )
                if func_name == "ArgumentParser":
                    kw_abbrev = next((k.value for k in node.keywords if k.arg == "allow_abbrev"), None)
                    if not (isinstance(kw_abbrev, ast.Constant) and kw_abbrev.value is False):
                        violations.append(f"{relative}:{node.lineno}: ArgumentParser missing allow_abbrev=False")
                elif func_name == "add_argument":
                    flags = {
                        a.value for a in node.args
                        if isinstance(a, ast.Constant) and isinstance(a.value, str)
                    }
                    if flags & {"-v", "--verbose"}:
                        violations.append(f"{relative}:{node.lineno}: registers forbidden -v/--verbose")
        self.assertEqual([], violations)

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
