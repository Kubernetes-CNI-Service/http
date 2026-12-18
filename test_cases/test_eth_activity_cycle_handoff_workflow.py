"""Hermetic real ETH analyzer -> cron -> emitter -> worker cycle handoff.

SSH/SCP are shimmed; the production Python and Shell entrypoints are copied
byte-for-byte into a private fixture root.  No real crontab or device runs.
cron.sh's `id -u` answers 0, the euid of a cron.sh the root worker starts.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from test_cases import test_collection_cycle_handoff_workflow as handoff_workflow
from tools.project_contract import pointer_link_target
from test_cases.test_collection_cycle_worker_contract import WORKER
from monitor.tools.issue_tracker_cycle_source import read_completed_cycle_evidence
from monitor.tools.issue_tracker_activity_source import validate_eth_cycle_binding


ROOT = Path(__file__).resolve().parents[1]

# Before K4 the switch-collection worker is root (v3.1.2 guide 3.1 已定 2, owner 2026-11-07; a Linux
# management server's load refuses a non-root run), and the cron.sh it starts keeps running as root with
# the root-parent marker.  O14 (owner 2026-11-07, guide WP-11 step 4): a non-root cron.sh with a project
# pointer only collects, so it never runs the Ethernet closed loop whose LLDP analyzer writes the sidecar
# below.  The test user cannot become root (guide 2.2 item 6), so cron.sh's `id -u` answers 0 while the
# process stays the test user, as test_cron_operator_identity plays it; the real worker adds the marker
# itself.  It goes in through this fixture's BASH_ENV like the other process-boundary shims, so the
# copied cron.sh stays byte-for-byte; every other id call is the real one.
ROOT_WORKER_EUID_SHIM = r'''id() {
    if [[ "$#" -eq 1 && "$1" == "-u" ]]; then
        echo 0
        return 0
    fi
    command id "$@"
}
'''


class EthActivityCycleHandoffWorkflowTests(unittest.TestCase):
    def _analyzer_trace_script(self, script):
        """Capture per-fabric phases without rewriting the native context FD."""
        for channel in ("stdout", "stderr"):
            marker = (
                f'(root / "fixture-child-{channel}.txt").write_text('
                f'{channel}, encoding="utf-8")'
            )
            self.assertEqual(1, script.count(marker),
                             "the original phase marker must be unique")
            trace = (
                '(root / f"fixture-child-{Path(arguments[0]).parent.parent.name}-'
                f'{channel}.txt").write_text({channel}, encoding="utf-8")'
            )
            script = script.replace(marker, marker + "\n" + trace, 1)
        return script

    def test_analyzer_trace_adapter_preserves_original_seekable_context(self):
        """Phase capture must not depend on or rebuild an obsolete pipe image."""
        source = (
            "import tempfile\n"
            "with tempfile.TemporaryFile(mode=\"w+b\") as rewritten_context:\n"
            "    rewritten_context.write(raw_context)\n"
            "    rewritten_context.flush()\n"
            "    rewritten_context.seek(0)\n"
            "    os.dup2(rewritten_context.fileno(), descriptor)\n"
            '(root / "fixture-child-stdout.txt").write_text(stdout, encoding="utf-8")\n'
            '(root / "fixture-child-stderr.txt").write_text(stderr, encoding="utf-8")\n'
        )
        expected = (
            "import tempfile\n"
            "with tempfile.TemporaryFile(mode=\"w+b\") as rewritten_context:\n"
            "    rewritten_context.write(raw_context)\n"
            "    rewritten_context.flush()\n"
            "    rewritten_context.seek(0)\n"
            "    os.dup2(rewritten_context.fileno(), descriptor)\n"
            '(root / "fixture-child-stdout.txt").write_text(stdout, encoding="utf-8")\n'
            '(root / f"fixture-child-{Path(arguments[0]).parent.parent.name}-stdout.txt").write_text(stdout, encoding="utf-8")\n'
            '(root / "fixture-child-stderr.txt").write_text(stderr, encoding="utf-8")\n'
            '(root / f"fixture-child-{Path(arguments[0]).parent.parent.name}-stderr.txt").write_text(stderr, encoding="utf-8")\n'
        )
        self.assertTrue(hasattr(self, "_analyzer_trace_script"),
                        "phase adapter must preserve the native context image")
        actual = self._analyzer_trace_script(source)
        self.assertEqual(expected, actual)
        self.assertEqual(1, actual.count("import tempfile\n"))
        marker = '(root / "fixture-child-stderr.txt").write_text(stderr, encoding="utf-8")'
        for malformed in (source.replace(marker, "", 1), source + marker + "\n"):
            with self.subTest(boundary="phase-trace-marker"):
                with self.assertRaises(AssertionError):
                    self._analyzer_trace_script(malformed)

    def test_real_analyzer_sidecar_is_bound_to_worker_completion(self):
        self._assert_published_cycle(load_selected_b=False)

    def test_setup_and_explicit_load_bind_b_converters_to_published_worker_cycle(self):
        self._assert_published_cycle(load_selected_b=True)

    def _assert_published_cycle(self, *, load_selected_b):
        helper = handoff_workflow.CollectionCycleHandoffWorkflowTests(
            "test_managed_real_collectors_emit_run_bound_v2_evidence"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = helper.make_layout(directory)
            boundary = root / "fixture-bin/bash"
            script = boundary.read_text(encoding="utf-8")
            boundary.write_text(self._analyzer_trace_script(script), encoding="utf-8")
            bash_env = root / "fixture-bash-env.sh"
            bash_env.write_text(bash_env.read_text(encoding="utf-8") + ROOT_WORKER_EUID_SHIM,
                                encoding="utf-8")
            analyzer = root / "tools/lldp-analyze-tool"
            # The real report builder and location reader import runtime dependencies from script path.
            import et_xmlfile
            import openpyxl
            import xlsxwriter
            for runtime_pkg in (xlsxwriter, openpyxl, et_xmlfile):
                handoff_workflow.bind_fixture_package(analyzer, runtime_pkg)
            shutil.copy2(ROOT / "tools/lldp-analyze-tool/analyze_lldp.py",
                         analyzer / "analyze_lldp.py")
            shutil.copy2(ROOT / "tools/lldp-analyze-tool/build_report.py",
                         analyzer / "build_report.py")
            (root / "monitor/tools").mkdir(parents=True, exist_ok=True)   # R-039: monitor/tools/
            shutil.copy2(ROOT / "monitor/tools/issue_tracker_activity_source.py",
                         root / "monitor/tools/issue_tracker_activity_source.py")
            p2p = root / "ztp/config/cumulus/template/P2P"
            if load_selected_b:
                from test_cases.test_load_ib_cvt import SelectedIbProjectTests
                producer = SelectedIbProjectTests()
                producer._prepare_selected_projects(root.resolve())
                project, selected, produced_dot, cvt, a_before, a_state = producer._produce_selected_b(
                    for_worker=True)
                dot = produced_dot.read_bytes()
                cvt_sha = hashlib.sha256(cvt.read_bytes()).hexdigest()
                # Use setup's real *directory* bridge. Both readers get regular leaves;
                # post-collect with the worker FD takes its DOT from the private freeze.
                reports = analyzer / "99-output-p2p"
                reports.rename(analyzer / "fixture-unused-reports")
                reports.symlink_to(pointer_link_target("tools/lldp-analyze-tool/99-output-p2p",
                                                        "99-output-p2p"), target_is_directory=True)
                self.assertEqual(project / "99-output-p2p", reports.resolve(strict=True))
                self.assertFalse(produced_dot.is_symlink())
                self.assertEqual([], list(reports.glob("*-ethernet-topology-validation.xlsx")))
            else:
                p2p.mkdir(parents=True)
                project = root / "DAY0-Prepare/fixture-project"
                project.mkdir(parents=True)
                selected = project / "selected-fabric.xlsx"
                selected.write_bytes(b"literal selected P2P source bytes")
                (project / "p2p.xlsx").symlink_to(selected.name)
                # R-016 §2: the pointer layout; setup's P2P link goes through activate-project.
                (root / "DAY0-Prepare/activate-project").symlink_to(project.name)
                (p2p / "p2p.xlsx").symlink_to(
                    pointer_link_target("ztp/config/cumulus/template/P2P/p2p.xlsx", "p2p.xlsx"),
                )
                (project / "p2p-rules").mkdir()
                (project / "p2p-rules/01-inventory.log").write_bytes(b"[Eth-SW]\nleaf-*\n")
                output = p2p / "output-p2p"
                output.mkdir()
                dot = b'"leaf-a":"swp1" -- "leaf-z":"swp2"\n'
                (output / "selected-fabric-lldpq.dot").write_bytes(dot)
                (analyzer / "99-output-p2p/selected-fabric-lldpq.dot").write_bytes(dot)
            project_identity = str(project.resolve())
            topology_rules = root / "ztp/tools/topology_rules.py"
            topology_rules.parent.mkdir(parents=True, exist_ok=True)   # R-039: ztp/tools/
            shutil.copy2(ROOT / "ztp/tools/topology_rules.py", topology_rules)
            shutil.copy2(ROOT / "ztp/tools/p2p_standardize.py", root / "ztp/tools/p2p_standardize.py")
            shutil.copy2(ROOT / "tools/p2p_project_rules.py", root / "tools/p2p_project_rules.py")
            shutil.copy2(ROOT / "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
                         analyzer / "04-lldp-device-aliases.json")

            bootstrap = handoff_workflow.BOOTSTRAP
            self.assertIn('    "sequence": 7,', bootstrap)
            with mock.patch.object(
                handoff_workflow, "BOOTSTRAP",
                bootstrap.replace('    "sequence": 7,', '    "sequence": 1,', 1),
            ):
                completed, payload, traces = helper.run_workflow(
                    root, "prod", action="persisted", project_identity=project_identity,
                )
            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertIsNotNone(payload, completed.stdout)
            assert payload is not None
            self.assertTrue(payload["returned"], payload)
            self.assertEqual(
                {"start", "launch", "completion"},
                {record["kind"] for record in payload["persisted"]["records"].values()},
            )
            eth = next(item for item in payload["result"]["outcomes"]
                       if item["source_slot"] == "ethernet/prod")
            eth_raw_streams = {}
            if eth["outcome"] != "accepted":
                for channel in ("stdout", "stderr"):
                    path = root / f"fixture-child-ethernet-{channel}.txt"
                    try:
                        eth_raw_streams[channel] = {
                            "state": "present",
                            "text": path.read_text(encoding="utf-8", errors="replace"),
                        }
                    except FileNotFoundError:
                        eth_raw_streams[channel] = {"state": "absent"}
                    except OSError as exc:
                        eth_raw_streams[channel] = {
                            "state": "read_error", "type": type(exc).__name__,
                            "errno": exc.errno,
                        }
            self.assertEqual("accepted", eth["outcome"],
                             json.dumps({
                                 "eth_evidence": eth["evidence"],
                                 "eth_raw_streams": eth_raw_streams,
                                 "slot_outcomes": [
                                     {"source_slot": item["source_slot"],
                                      "outcome": item["outcome"]}
                                     for item in payload["result"]["outcomes"]
                                 ],
                             }, ensure_ascii=False, sort_keys=True) + "\n"
                             + "\n".join(f"{path}: {path.read_text(errors='replace')[:3000]}"
                                       for path in root.rglob("*activity*.json")))
            binding = next(item for item in traces
                           if item["context"]["source_slot"] == "ethernet/prod")
            activity = binding["context"]["activity"]
            self.assertEqual("ethernet/prod", activity["source_slot"])
            self.assertEqual(selected.read_bytes(),
                             Path(activity["topology"]["path"]).read_bytes())
            self.assertEqual(dot, Path(activity["sources"]["dot"]["path"]).read_bytes())
            if load_selected_b:
                split = produced_dot.with_name("dual-b-splitter-profiles.json")
                for origin, frozen in (
                        (selected, activity["topology"]),
                        (produced_dot, activity["sources"]["dot"]),
                        (project / "p2p-rules/01-inventory.log", activity["sources"]["inventory"]),
                        (project / "p2p-rules/02-port-mapping.log", activity["derivation_sources"]["port_mapping"]),
                        (split, activity["derivation_sources"]["splitter_profiles"])):
                    self.assertEqual(origin.read_bytes(), Path(frozen["path"]).read_bytes(), origin.name)
                    self.assertEqual(hashlib.sha256(origin.read_bytes()).hexdigest(), frozen["sha256"])
                self.assertEqual(cvt_sha, hashlib.sha256(cvt.read_bytes()).hexdigest())
                published = list((project / "99-output-p2p").glob("*-ethernet-topology-validation.xlsx"))
                self.assertEqual(1, len(published))
                self.assertFalse(published[0].is_symlink())
                self.assertGreater(published[0].stat().st_size, 0)
                self.assertEqual(a_before, a_state())
            sidecar_dir = Path(binding["context"]["artifacts"]["evidence"]).parent
            private_sidecar = sidecar_dir / "activity-observation.json"
            self.assertTrue(private_sidecar.is_file(),
                            (root / "fixture-child-ethernet-stdout.txt").read_text() + "\n" +
                            (root / "fixture-child-ethernet-stderr.txt").read_text())
            evidence = json.loads((sidecar_dir / "evidence-manifest.json").read_bytes())
            role = next(item for item in evidence["roles"]
                        if item["role"] == "activity_observation")
            self.assertEqual(hashlib.sha256(private_sidecar.read_bytes()).hexdigest(),
                             role["sha256"])
            self.assertEqual(payload["result"]["identity"],
                             json.loads(private_sidecar.read_bytes())["cycle_binding"]["identity"])
            with mock.patch.object(WORKER, "HTTP_ROOT", root.resolve()):
                self.assertTrue(WORKER._collection_slot_artifacts_match(
                    eth["child_result"], binding["context"]["artifacts"],
                    binding["context"],
                ))
                replay = copy.deepcopy(binding["context"])
                replay["identity"]["run_token"] = "abcdefabcdef4abc8abcdefabcdefabc"
                replay["identity"] = WORKER.build_collection_cycle_identity(
                    project_identity, "prod", 1,
                    replay["identity"]["run_token"],
                )
                self.assertFalse(WORKER._collection_slot_artifacts_match(
                    eth["child_result"], binding["context"]["artifacts"], replay,
                ), "an older sidecar cannot bind to a different worker cycle")
                wrong_slot = copy.deepcopy(binding["context"])
                wrong_slot["source_slot"] = "ethernet/air"
                self.assertFalse(WORKER._collection_slot_artifacts_match(
                    eth["child_result"], binding["context"]["artifacts"], wrong_slot,
                ), "an Ethernet prod sidecar cannot bind to the air slot")
                info_role = evidence["roles"][0]
                info = root / info_role["relative_path"]
                held_info = info.read_bytes()
                info.write_bytes(b"foreign archive Y")
                try:
                    self.assertFalse(WORKER._collection_slot_artifacts_match(
                        eth["child_result"], binding["context"]["artifacts"],
                        binding["context"],
                    ), "a different archive cannot substitute for sidecar source X")
                finally:
                    info.write_bytes(held_info)
                frozen_dot = Path(activity["sources"]["dot"]["path"])
                held_dot = frozen_dot.read_bytes()
                frozen_dot.write_bytes(held_dot + b"// later plan mutation\n")
                try:
                    self.assertFalse(WORKER._collection_slot_artifacts_match(
                        eth["child_result"], binding["context"]["artifacts"],
                        binding["context"],
                    ), "post-launch plan mutation cannot pass completion")
                finally:
                    frozen_dot.write_bytes(held_dot)
            with WORKER.CollectionGate(
                project_identity, "prod", status_dir=root / "monitor/status",
                enforce_cooldown=False, lane="collection",
            ) as gate:
                store = WORKER.CollectionCycleStore(gate=gate)
                cycles = read_completed_cycle_evidence(store)
                self.assertEqual(1, len(cycles))
                self.assertEqual(payload["result"]["identity"]["cycle_id"],
                                 cycles[0].cycle_id)
                forged_sidecar = root / "forged-B.activity.json"
                forged = json.loads(private_sidecar.read_bytes())
                forged["cycle_binding"]["identity"] = (
                    WORKER.build_collection_cycle_identity(
                        project_identity, "prod", 2,
                        "abcdefabcdef4abc8abcdefabcdefabc",
                    )
                )
                validate_eth_cycle_binding(forged["cycle_binding"])
                forged_sidecar.write_text(json.dumps(forged), encoding="utf-8")
                self.assertEqual(cycles, read_completed_cycle_evidence(store),
                                 "a caller-authored sidecar adds no durable worker cycle")


if __name__ == "__main__":
    unittest.main()
