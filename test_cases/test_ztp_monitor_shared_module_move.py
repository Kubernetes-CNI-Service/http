#!/usr/bin/env python3
"""R-039 ZTP-MOVE: behavioral contract for shared ZTP/monitor modules under ztp/tools/ and monitor/tools/."""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import os
import re
import runpy
import site
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]

MOVES = {
    "ztp/config_sync_authority.py": "ztp/tools/config_sync_authority.py",
    "ztp/dhcp_runtime_inventory.py": "ztp/tools/dhcp_runtime_inventory.py",
    "ztp/dynamic_air_inventory.py": "ztp/tools/dynamic_air_inventory.py",
    "ztp/environment_probe.py": "ztp/tools/environment_probe.py",
    "ztp/nvue_normalizer.py": "ztp/tools/nvue_normalizer.py",
    "ztp/config/topology_rules.py": "ztp/tools/topology_rules.py",
    "ztp/config/ib_topology_provenance.py": "ztp/tools/ib_topology_provenance.py",
    "ztp/backup/_bounded_process.py": "ztp/tools/_bounded_process.py",
    "ztp/backup/_bounded_process_launcher.py": "ztp/tools/_bounded_process_launcher.py",
    "ztp/optimize/sample_links.py": "ztp/tools/sample_links.py",
    "monitor/collection_ufm_run_binding.py": "monitor/tools/collection_ufm_run_binding.py",
    "monitor/collection_v2_emitter.py": "monitor/tools/collection_v2_emitter.py",
    "monitor/dot_to_html.py": "monitor/tools/dot_to_html.py",
    "monitor/issue_tracker_activity_source.py": "monitor/tools/issue_tracker_activity_source.py",
    "monitor/switch_collection_gate.py": "monitor/tools/switch_collection_gate.py",
    "monitor/issue_tracker_cycle_source.py": "monitor/tools/issue_tracker_cycle_source.py",
}
STEMS = frozenset(Path(old).stem for old in MOVES)

BASE_MODE = {old: 0o644 for old in MOVES}
BASE_MODE["monitor/dot_to_html.py"] = 0o755

BOUNDED_PROCESS_SHA256 = {
    "_bounded_process.py": "3ec254c596423a0fc93ef895f6226c62584672ec37a878c068524b30f30d221e",
    "_bounded_process_launcher.py": "2ef142cf049d1496d8d5321015529592576d6a724c4b9c6b5b50c5c551a8c1fa",
}

CLI_MODULES = (
    "monitor/tools/collection_v2_emitter.py",
    "monitor/tools/dot_to_html.py",
    "ztp/tools/config_sync_authority.py",
    "ztp/tools/dhcp_runtime_inventory.py",
    "ztp/tools/dynamic_air_inventory.py",
    "ztp/tools/environment_probe.py",
)

IMPORT_PACKAGES = frozenset({
    "ztp", "ztp.config", "ztp.backup", "ztp.optimize", "ztp.tools", "monitor", "monitor.tools", "tools",
})

OLD_NAME_ALLOWED_FILES = frozenset({
    "test_cases/script_test_manifest.json",
    "test_cases/script_test_approved_hashes.json",
    "test_cases/full_shard_plan.json",
    "test_cases/test_test_case_repository.py",
    "test_cases/test_ztp_monitor_shared_module_move.py",
    "test_cases/test_public_clean_clone_workflow.py",
    "test_cases/test_public_s_phase_contract.py",
})


def tracked_files() -> list[str]:
    output = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True,
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
    ).stdout.decode()
    return [name for name in output.split("\0") if name]


def old_location_patterns() -> tuple[re.Pattern[str], ...]:
    patterns = []
    for old in MOVES:
        old_dir, name = old.rsplit("/", 1)
        stem = name[:-3]
        patterns.append(re.compile(r"(?<![\w.-])" + re.escape(old) + r"(?![\w.-])"))
        dotted = old[:-3].replace("/", ".")
        patterns.append(re.compile(r"(?<![\w.])" + re.escape(dotted) + r"(?![\w])"))
        package = old_dir.replace("/", ".")
        patterns.append(re.compile(r"\bfrom\s+" + re.escape(package) + r"\s+import\s+[^\n]*\b" + stem + r"\b"))
        last_dir = old_dir.rsplit("/", 1)[-1]
        patterns.append(re.compile(r"""["']""" + re.escape(last_dir) + r"""["']\s*[/,]\s*["']""" + re.escape(name) + r"""["']"""))
        patterns.append(re.compile(r"""["']""" + re.escape(last_dir) + "/" + re.escape(name) + r"""["']"""))
    return tuple(patterns)


def production_python_files() -> list[str]:
    return [name for name in tracked_files()
            if name.endswith(".py") and not name.startswith("test_cases/") and not (ROOT / name).is_symlink()]


def import_inventory(relatives) -> set[tuple[str, str, str]]:
    found = set()
    for relative in relatives:
        tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.rpartition(".")[2] in STEMS:
                        found.add((alias.name.rpartition(".")[2], f"import {alias.name}", relative))
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                last = node.module.rpartition(".")[2]
                if last in STEMS:
                    found.add((last, f"from {node.module}", relative))
                if node.module in IMPORT_PACKAGES:
                    for alias in node.names:
                        if alias.name in STEMS:
                            found.add((alias.name, f"from {node.module} import", relative))
    return found


class SharedModuleLocationTests(unittest.TestCase):
    def test_each_module_lives_only_at_its_new_path(self):
        tracked = tracked_files()
        names: dict[str, list[str]] = {}
        for relative in tracked:
            names.setdefault(relative.rsplit("/", 1)[-1], []).append(relative)
        for old, new in MOVES.items():
            with self.subTest(module=old):
                self.assertTrue((ROOT / new).is_file() and not (ROOT / new).is_symlink(), f"{new} is not a regular file")
                self.assertFalse(os.path.lexists(ROOT / old), f"{old} still exists")
                self.assertEqual([new], names.get(new.rsplit("/", 1)[-1]), "one tracked copy at the new path")
                self.assertEqual(BASE_MODE[old], (ROOT / new).stat().st_mode & 0o777, "file mode kept")

    def test_new_directories_stay_namespace_directories_without_shadowing_tools(self):
        for directory in ("ztp/tools", "monitor/tools"):
            with self.subTest(directory=directory):
                self.assertTrue((ROOT / directory).is_dir(), f"{directory} is missing")
                self.assertFalse((ROOT / directory / "__init__.py").exists())
                for new in MOVES.values():
                    if new.startswith(directory + "/"):
                        self.assertTrue((ROOT / new).is_file(), f"{new} is missing")
        top_level = {path.stem for path in (ROOT / "tools").glob("*.py")}
        self.assertEqual(set(), top_level & STEMS, "a tools/ module would share a name with a moved module")

    def test_command_line_help_exits_cleanly(self):
        with tempfile.TemporaryDirectory(prefix="ztp-move-help-") as scratch:
            environment = {
                "PATH": scratch,
                "HOME": scratch,
                "LANG": "en_US.UTF-8",
                "PYTHONUSERBASE": site.getuserbase(),
            }
            for relative in CLI_MODULES:
                with self.subTest(module=relative):
                    result = subprocess.run(
                        [sys.executable, "-B", str(ROOT / relative), "--help"],
                        cwd=scratch, env=environment,
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                    )
                    self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
                    self.assertTrue(result.stdout.strip())


class SharedModuleCallerTests(unittest.TestCase):
    def test_monitor_and_worker_share_one_canonical_gate_identity(self):
        monitor = ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        worker = ROOT / "monitor/switch-collection-worker.py"
        gate_path = ROOT / "monitor/tools/switch_collection_gate.py"
        canonical = "monitor.tools.switch_collection_gate"
        legacy = "switch_collection_gate"
        external_path = [item for item in sys.path
                         if not Path(os.path.abspath(item)).is_relative_to(ROOT)]

        for order in ((monitor, worker), (worker, monitor)):
            with self.subTest(first=order[0].name), mock.patch.dict(sys.modules), \
                    mock.patch.object(sys, "path", list(sys.path)), \
                    mock.patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected launch")):
                for name in ("monitor", "monitor.tools", canonical, legacy):
                    sys.modules.pop(name, None)
                callers = {}
                for path in order:
                    sys.path[:] = [str(path.parent), *external_path]
                    callers[path] = runpy.run_path(str(path), run_name="_r039_gate_source_probe_" + path.stem)

                for key in ("CollectionGate", "CollectionGateError"):
                    left, right = callers[monitor][key], callers[worker][key]
                    for value in (left, right):
                        self.assertEqual(gate_path, Path(sys.modules[value.__module__].__file__).resolve())
                    self.assertIs(left, right, "same gate source loaded as two identities")
                    self.assertIs(left, vars(sys.modules[canonical])[key])
                self.assertNotIn(legacy, sys.modules)

    def _reviewed_historical_receipt_lines(self, relative: str, text: str, *, bare: bool = False) -> set[int]:
        windows = []
        if relative == "test_cases/test_ib_post_collect.py" and not bare:
            windows = [
                ("""        release = "8872744c50435143cee5541df7dc375fe1f755f7"
        expected = {
            "ztp/config/nvos/template/P2P/p2p-to-validation.py": ("100755", "ee18dfa38e5cae0848e72bd8b8c7414c3646471f"),
            "ztp/config/ib_topology_provenance.py": ("100644", "a71d5f85693cbfb1e10e79aabb5d1c0b943136ce"),
            "ztp/config/topology_rules.py": ("100644", "caa892607d9eda3b0e025c895a5aca51a2c49507"),
        }""", (3, 4)),
                ("""                self.assertEqual(str(root / "ztp/config/topology_rules.py"),
                                 record["sources"]["topology_rules"]["path"])""", (0,)),
            ]
        if relative == "ztp/tools/ib_topology_provenance.py":
            windows = [
                ('''    previous = installed.parent / "config" / "topology_rules.py"
    if (role == "topology_rules" and path == previous and old["resolved_path"] == str(previous)
            and not os.path.lexists(previous)):
        target = installed / "topology_rules.py"''', (0, 3) if bare else (0,)),
            ]
            if not bare:
                windows.append(("""    previous_rules = root / "ztp/config/topology_rules.py"
    for role, old in record["sources"].items():
        _check_identity_shape(old, role)
        if role in OPTIONAL_CVT_ROLES:  # advisory only
            continue
        current, aliases = inputs[role]
        if (role == "topology_rules" and old["path"] == old["resolved_path"] == str(previous_rules)
                and not os.path.lexists(previous_rules)):
            changed = True  # exact supported ZTP-MOVE transition""", (0,)))
        allowed: set[int] = set()
        for context, offsets in windows:
            needle = "\n" + context + "\n"
            if needle in text:
                start = text.count("\n", 0, text.index(needle)) + 2
                allowed.update(start + i for i in offsets)
        return allowed

    def test_no_tracked_file_names_an_old_location(self):
        combined = re.compile("|".join(f"(?:{pattern.pattern})" for pattern in old_location_patterns()))
        stems = tuple(stem.encode() for stem in STEMS)
        hits = []
        for relative in tracked_files():
            path = ROOT / relative
            if relative in OLD_NAME_ALLOWED_FILES or path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if b"\0" in data[:8192] or not any(stem in data for stem in stems):
                continue
            text = data.decode("utf-8", errors="replace")
            allowed = self._reviewed_historical_receipt_lines(relative, text)
            for number, line in enumerate(text.split("\n"), 1):
                if combined.search(line) and number not in allowed:
                    hits.append(f"{relative}:{number}: {line.strip()[:160]}")
        self.assertEqual([], hits)

    def test_bare_name_joins_to_a_moved_module_go_through_a_tools_directory(self):
        names = "|".join(re.escape(old.rsplit("/", 1)[1]) for old in MOVES)
        join = re.compile(r"""/\s*["'](?:""" + names + r""")["']""")
        hits = []
        for relative in production_python_files():
            text = (ROOT / relative).read_text(encoding="utf-8")
            allowed = self._reviewed_historical_receipt_lines(relative, text, bare=True)
            for number, line in enumerate(text.split("\n"), 1):
                if join.search(line) and "tools" not in line.lower() and number not in allowed:
                    hits.append(f"{relative}:{number}: {line.strip()[:160]}")
        self.assertEqual([], hits)

    def test_no_moved_module_is_reachable_as_a_tools_namespace_member(self):
        everything = [name for name in tracked_files() if name.endswith(".py") and not (ROOT / name).is_symlink()]
        leaks = sorted(entry for entry in import_inventory(everything)
                       if entry[1].startswith(("import tools.", "from tools.", "from tools import")))
        self.assertEqual([], leaks)

    def test_cron_helper_paths_resolve_to_the_moved_modules(self):
        source = (ROOT / "monitor/collector-cron.py").read_text(encoding="utf-8")
        expected = (
            "monitor/tools/collection_v2_emitter.py",
            "ztp/tools/dynamic_air_inventory.py",
            "ztp/tools/dhcp_runtime_inventory.py",
            "ztp/tools/environment_probe.py",
        )
        for relative in expected:
            with self.subTest(helper=relative):
                self.assertIn(f'self.http_root / "{relative}"', source)
                self.assertTrue((ROOT / relative).is_file())


class SharedModuleBoundaryTests(unittest.TestCase):
    def test_new_locations_are_denied_over_http_without_touching_the_apache_rules(self):
        import tempfile
        from test_cases import test_apache_publication_boundary as boundary

        docker_spec = importlib.util.spec_from_file_location(
            "_ztp_move_docker_entrypoint", ROOT / "docker/entrypoint.py",
        )
        docker_entrypoint = importlib.util.module_from_spec(docker_spec)
        docker_spec.loader.exec_module(docker_entrypoint)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            docker_boundary_path = tmp_root / "http-ztp-public-boundary.conf"
            docker_entrypoint.render_and_install_apache_configs(
                http_root=Path("/srv/http-ztp"),
                boundary_conf_path=docker_boundary_path,
                listeners_conf_path=tmp_root / "http-ztp-listeners.conf",
                cgi_bin_dir=tmp_root / "cgi-bin",
            )
            docker_config = docker_boundary_path.read_text(encoding="utf-8")

        configs = {
            "native": boundary.rendered_python_boundary(),
            "native-custom-prefix": boundary.rendered_python_boundary(ztp_url_prefix="/custom-prefix"),
            "docker": docker_config,
        }
        self.assertEqual(configs["native"], configs["docker"])
        for label, config in configs.items():
            patterns = boundary.location_patterns(config)
            self.assertIn("Options -Indexes", config)
            for new in MOVES.values():
                with self.subTest(config=label, path=new):
                    self.assertTrue(any(pattern.search("/" + new) for pattern in patterns))
                    self.assertTrue(any(pattern.search("/custom-prefix/" + new.split("/", 1)[1])
                                        for pattern in patterns))

    def test_yaml_collect_keeps_both_bounded_process_pins_and_loads_them_from_ztp_tools(self):
        source = (ROOT / "ztp/backup/yaml-collect.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        pins = [ast.literal_eval(node.value) for node in tree.body
                if isinstance(node, ast.Assign)
                and [getattr(target, "id", None) for target in node.targets] == ["_BOUNDED_SOURCE_SHA256"]]
        self.assertEqual([BOUNDED_PROCESS_SHA256], pins)
        self.assertTrue((ROOT / "ztp/tools/_bounded_process.py").is_file(), "ztp/tools/_bounded_process.py is missing")
        module_name = "_ztp_move_yaml_collect"
        spec = importlib.util.spec_from_file_location(module_name, ROOT / "ztp/backup/yaml-collect.py")
        collector = importlib.util.module_from_spec(spec)
        saved_path = list(sys.path)
        sys.modules[module_name] = collector
        try:
            spec.loader.exec_module(collector)
            sources = collector._verify_bounded_sources()
            bounded = collector._load_bounded_process()
        finally:
            sys.modules.pop(module_name, None)
            sys.path[:] = saved_path
        for name in ("_bounded_process.py", "_bounded_process_launcher.py"):
            self.assertEqual((ROOT / "ztp/tools" / name).read_bytes(), sources[name])
        self.assertEqual(str(ROOT / "ztp/tools/_bounded_process.py"), bounded.__file__)
        self.assertEqual(ROOT / "ztp/tools/_bounded_process_launcher.py", bounded.LAUNCHER)

    def test_cycle_source_is_one_ordinary_monitor_tools_module(self):
        self.assertTrue((ROOT / "monitor/tools/issue_tracker_cycle_source.py").is_file(),
                        "monitor/tools/issue_tracker_cycle_source.py is missing")
        first = importlib.import_module("monitor.tools.issue_tracker_cycle_source")
        from monitor.tools import issue_tracker_cycle_source as second
        self.assertIs(first, second)
        self.assertEqual(str(ROOT / "monitor/tools/issue_tracker_cycle_source.py"), first.__file__)
        self.assertIs(first._HELD_CYCLE_REPLAY, second._HELD_CYCLE_REPLAY)
        self.assertIs(first._LIVE_CYCLE_REPLAYS, second._LIVE_CYCLE_REPLAYS)
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("monitor.issue_tracker_cycle_source")
        for workflow in ("test_eth_activity_cycle_handoff_workflow", "test_setup_collection_link_evidence_workflow",
                         "test_ufm_req7_ib_cycle_workflow"):
            with self.subTest(workflow=workflow):
                tree = ast.parse((ROOT / "test_cases" / f"{workflow}.py").read_text(encoding="utf-8"))
                modules = {node.module for node in ast.walk(tree)
                           if isinstance(node, ast.ImportFrom) and node.module
                           and node.module.endswith("issue_tracker_cycle_source")}
                self.assertEqual({"monitor.tools.issue_tracker_cycle_source"}, modules)


if __name__ == "__main__":
    unittest.main()
