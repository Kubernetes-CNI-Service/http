"""Native receipt-store invariants, using only an owned synthetic project."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tools import load_record_store as store


class NativeLoadRecords(unittest.TestCase):
    def test_a_later_failed_attempt_retains_the_exact_serving_record(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(store, "RECORD_UID", os.geteuid()):
            project = Path(folder).resolve() / "public-demo"
            output = project / "99-output-ztp"
            rid = "0a" * 10
            (output / "generations" / rid).mkdir(parents=True)
            raw = ('{"schema_version":2,"release_id":"%s","project":"public-demo"}\n' % rid).encode()
            (output / "current-release.json").write_bytes(raw)
            (output / "generations" / rid / "current-release.json").write_bytes(raw)
            (output / "current").symlink_to("generations/" + rid)
            held = []
            def guard():
                held.append(True)
            def begin():
                return store.begin(project, guard, invocation=None, effective={"host_role":"management-server"})
            with begin() as first:
                first.finish("committed_serving", release_id=rid, expected_manifest_sha256=hashlib.sha256(raw).hexdigest())
            leaf = output / "load-records/current_success.json"
            old = leaf.read_bytes()
            token = json.loads(old)
            self.assertEqual(("finished", "committed_serving", project.name, "native", "operator"),
                             tuple(token[k] for k in ("phase","result","project","backend","invoked_by")))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), token["release_manifest_sha256"])
            self.assertEqual("generations/"+rid, token["selector_target"])
            with begin() as second:
                second.finish("committed_then_failed", release_id=rid, expected_manifest_sha256=hashlib.sha256(raw).hexdigest(),
                              failure_phase="service_start")
            self.assertEqual(old, leaf.read_bytes())
            attempts = [json.loads(p.read_bytes()) for p in leaf.parent.glob("attempt-*.json")]
            self.assertEqual({"committed_then_failed","committed_serving"}, {r["result"] for r in attempts})
            self.assertTrue(all(r["invocation"] is None for r in attempts))
            self.assertTrue(held)

    def test_missing_selector_is_not_derived_from_the_manifest(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(store, "RECORD_UID", os.geteuid()):
            project = Path(folder).resolve() / "public-demo"
            output = project / "99-output-ztp"
            output.mkdir(parents=True)
            rid = "11" * 10
            (output / "current-release.json").write_text(json.dumps({"schema_version":2, "project":project.name,
                                                                   "release_id":rid}))
            with store.begin(project, lambda: None, invocation=None, effective={}) as a:
                a.finish("committed_serving", release_id=rid, expected_manifest_sha256=hashlib.sha256(
                    (output/"current-release.json").read_bytes()).hexdigest())
            records = output / "load-records"
            attempt, = records.glob("attempt-*.json")
            self.assertIsNone(json.loads(attempt.read_text())["selector_target"])
            self.assertFalse((records / "current_success.json").exists())
