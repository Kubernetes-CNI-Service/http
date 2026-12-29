#!/usr/bin/env python3
"""Independent direct & workflow tests for v3.1.24 MK-24A core contracts."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import _package_common as package_common  # noqa: E402
from tools import control_auth  # noqa: E402
from tools import exec_trace  # noqa: E402
from tools import project_contract  # noqa: E402


def _make_minimal_xlsx(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
    return path


class Mk24aCoreContractTests(unittest.TestCase):
    def test_tracked_runtime_skeleton_readmes_exist(self) -> None:
        for rel in ("apps/README.md", "image/README.md", "firmware/README.md"):
            with self.subTest(rel=rel):
                target = ROOT / rel
                self.assertTrue(target.is_file(), f"missing skeleton README: {rel}")
                self.assertGreater(target.stat().st_size, 40)

    def test_ber_threshold_normalization_and_template_presence(self) -> None:
        self.assertEqual(1.5e-12, project_contract.normalize_ber_threshold({}))
        self.assertEqual(1.5e-12, project_contract.normalize_ber_threshold(
            {"common": {"switch": {"ber-threshold": "1.5E-12"}}}))
        self.assertEqual(1.5e-12, project_contract.normalize_ber_threshold({"common": {"switch": {}}}))
        self.assertAlmostEqual(
            2.5e-10,
            project_contract.normalize_ber_threshold({"common": {"switch": {"ber-threshold": "2.5E-10"}}}),
            places=20,
        )
        for bad in (0, -1e-12, 1.0, 2.0, True, False, "nan", "inf", "not-a-number"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                project_contract.normalize_ber_threshold({"common": {"switch": {"ber-threshold": bad}}})

        tpl_doc = project_contract.safe_load_global_yaml(
            (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(1.5e-12, project_contract.normalize_ber_threshold(tpl_doc))

    def test_global_domain_hashes_and_open_release_inventory_exempt_independent_ops(self) -> None:
        base_yaml = (
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    dhcp-server: {status: disabled, package: isc-dhcp-server}\n"
            "    ztp: {status: disabled, ztp_url_prefix: /ztp}\n"
            "    http: {status: enabled, address: 192.0.2.10, port: 8080, http_root: /srv/http-ztp, package: apache2}\n"
            "    issue-tracker: {status: disabled}\n"
            "  switch:\n"
            "    ber-threshold: 1.5E-12\n"
            "    system: {date-time: {timezone: Etc/UTC}}\n"
            "switches:\n"
            "- eth: {version: 5.16.4, system: {}}\n"
            "- ib:\n"
            "    version: '25.03.1014'\n"
            "    upgrade: {package_dir: /srv/http-ztp, packages: {ssd: {version: 'CE00A474'}}}\n"
            "    system: {}\n"
            "- nvl: {version: '25.02.4000', system: {}}\n"
            "servers:\n"
            "- ufm:\n"
            "    version: '2.6.1-5'\n"
            "    vip: '192.0.2.250'\n"
            "    upgrade: {target_version: '2.6.1-6'}\n"
            "    monitoring: {interval: 60}\n"
        )
        edited_yaml = (
            "# Added operator comment without load\n"
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    dhcp-server: {status: disabled, package: isc-dhcp-server}\n"
            "    ztp: {status: disabled, ztp_url_prefix: /ztp}\n"
            "    http: {status: enabled, address: 192.0.2.10, port: 8080, http_root: /srv/http-ztp, package: apache2}\n"
            "    issue-tracker: {status: enabled, spreadsheet_id: '1A9IOa3jNXqDfh4B3cllI5q18f9FwMx8U4xQE2gIffO0', credentials: cre.json}\n"
            "    bcm: {status: enabled, endpoint: 'https://198.51.100.10:8081'}\n"
            "    execution-trace: {status: enabled, mode: light}\n"
            "  switch:\n"
            "    ber-threshold: 5.0E-11\n"
            "    system: {date-time: {timezone: Etc/UTC}}\n"
            "switches:\n"
            "- eth: {version: 5.18.1, system: {}}\n"
            "- ib:\n"
            "    version: '25.03.1015'\n"
            "    upgrade: {package_dir: /srv/http-ztp, packages: {ssd: {version: 'CE00B999'}}}\n"
            "    system: {}\n"
            "- nvl:\n"
            "    version: '25.02.4354'\n"
            "    upgrade: {package_dir: /srv/http-ztp}\n"
            "    system: {}\n"
            "servers:\n"
            "- ufm:\n"
            "    version: '2.6.1-5'\n"
            "    vip: '192.0.2.250'\n"
            "    upgrade: {target_version: '2.6.2-1'}\n"
            "    monitoring: {interval: 120}\n"
        )
        doc1 = project_contract.safe_load_global_yaml(base_yaml)
        doc2 = project_contract.safe_load_global_yaml(edited_yaml)
        h1 = project_contract.compute_global_yaml_domain_hashes(doc1)
        h2 = project_contract.compute_global_yaml_domain_hashes(doc2)
        self.assertEqual(h1["ztp_delivery_sha256"], h2["ztp_delivery_sha256"])
        self.assertNotEqual(h1["independent_ops_sha256"], h2["independent_ops_sha256"])

        # In ZTP-enabled mode, changing switches[].eth.version MUST change ztp_delivery_sha256
        ztp_on_1 = project_contract.safe_load_global_yaml(
            base_yaml.replace("status: disabled", "status: enabled")
        )
        ztp_on_2 = project_contract.safe_load_global_yaml(
            base_yaml.replace("status: disabled", "status: enabled").replace("5.16.4", "5.18.1")
        )
        self.assertNotEqual(
            project_contract.compute_global_yaml_domain_hashes(ztp_on_1)["ztp_delivery_sha256"],
            project_contract.compute_global_yaml_domain_hashes(ztp_on_2)["ztp_delivery_sha256"],
        )

        # Verify open_release_inventory accepts edited_yaml without raising global drift
        tmp_parent = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp")
        with tempfile.TemporaryDirectory(prefix="mk24a-rel-", dir=tmp_parent) as td:
            root = Path(td).resolve()
            os.chmod(root, 0o755)
            proj = root / "DAY0-Prepare/site-a"
            proj.mkdir(parents=True, mode=0o755)
            csv_bytes = (
                b"hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                b"oob-sw01,SN0001,eth,leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11\n"
            )
            (proj / "02-devices_config.csv").write_bytes(csv_bytes)
            (proj / "01-global.yaml").write_text(edited_yaml, encoding="utf-8")
            basis = {
                "project": "site-a",
                "deployment_scope": "prod",
                "switch_scope": "all",
                "dhcp_status": "disabled",
                "inputs": {
                    "global": hashlib.sha256(base_yaml.encode("utf-8")).hexdigest(),
                    "devices": hashlib.sha256(csv_bytes).hexdigest(),
                    "subnet": "0" * 64,
                    "p2p": "0" * 64,
                },
                "input_sources": {"p2p": "p2p.xlsx"},
                "components": ["http"],
                "inventory": [
                    {
                        "hostname": "oob-sw01",
                        "type": "eth",
                        "eth0_mac": "02:00:00:00:00:11",
                        "sn": "SN0001",
                    }
                ],
            }
            rel_id = hashlib.sha256(
                json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()[:20]
            out_ztp = proj / "99-output-ztp"
            gen_dir = out_ztp / "generations" / rel_id
            (gen_dir / "inputs").mkdir(parents=True, mode=0o755)
            (gen_dir / "inputs/global").write_text(base_yaml, encoding="utf-8")
            parent_doc = {
                "schema_version": 2,
                "release_id": rel_id,
                "generated_at": "2026-12-22T09:00:00+00:00",
                "validation": "passed",
                "ztp_delivery_sha256": "f" * 64,  # simulate legacy v3.1.23 algorithm digest!
                "independent_ops_sha256": h1["independent_ops_sha256"],
                **basis,
            }
            parent_bytes = (json.dumps(parent_doc, sort_keys=True) + "\n").encode("utf-8")
            (out_ztp / "current-release.json").write_bytes(parent_bytes)
            (gen_dir / "current-release.json").write_bytes(parent_bytes)
            (out_ztp / "current").symlink_to(f"generations/{rel_id}")
            os.chmod(gen_dir / "inputs", 0o555)
            os.chmod(gen_dir, 0o555)

            opened = project_contract.open_release_inventory(proj)
            self.assertEqual("site-a", opened.source_path.parent.name)

            # http-doctor baseline resolver must also re-hash sealed frozen global rather than stale parent digest
            import importlib.util
            spec = importlib.util.spec_from_file_location("http_doctor_mod", ROOT / "tools/http-doctor.py")
            assert spec and spec.loader
            doctor_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(doctor_mod)
            resolved_dom = doctor_mod._resolve_baseline_global_domains(proj, parent_doc)
            self.assertEqual(h1["ztp_delivery_sha256"], resolved_dom["ztp_delivery_sha256"])

            # Mutating HTTP port (ZTP/infra delivery field) MUST still fail closed!
            (proj / "01-global.yaml").write_text(
                edited_yaml.replace("port: 8080", "port: 9090"), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "inventory global input SHA-256 drift"):
                project_contract.open_release_inventory(proj)

            os.chmod(gen_dir / "inputs", 0o755)
            os.chmod(gen_dir, 0o755)

    def test_bare_p2p_filename_resolves_unique_p2p_subdir_workbook(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk24a-p2p-") as td:
            proj = Path(td).resolve() / "proj"
            wb = _make_minimal_xlsx(proj / "p2p/Site P2P_v1.4.xlsx")
            self.assertEqual(wb, package_common.select_project_p2p_source(proj, "Site P2P_v1.4.xlsx"))

    def test_factory_records_match_documented_initial_verifiers(self) -> None:
        ht = shutil.which("htpasswd", path="/usr/sbin:/usr/bin:/opt/homebrew/bin:/usr/local/bin")
        if not ht:
            self.skipTest("htpasswd binary unavailable on host")
        with tempfile.NamedTemporaryFile(prefix="mk24a-ht-", delete=False) as tf:
            tf.write(control_auth.FACTORY_RECORDS)
            ht_file = Path(tf.name)
        try:
            u1, p1 = "nvis", "".join(("nvi", "dia"))
            u2, p2 = "admin", "admin"
            for user, pw in ((u1, p1), (u2, p2)):
                res = subprocess.run(
                    [ht, "-vi", str(ht_file), user],
                    input=(pw + "\n").encode("ascii"),
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(0, res.returncode, f"initial login check failed for {user}: {res.stderr!r}")
        finally:
            ht_file.unlink(missing_ok=True)

    def test_exec_trace_hands_root_created_entries_to_project_operator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk24a-trace-") as td:
            proj = Path(td).resolve() / "DAY0-Prepare/proj-op"
            proj.mkdir(parents=True)
            fake_stat = os.stat_result((0o040755, 1, 1, 1, 1003, 1005, 4096, 0, 0, 0))
            orig_lstat = Path.lstat

            def _patched_lstat(self_path: Path):
                if self_path == proj:
                    return fake_stat
                return orig_lstat(self_path)

            with mock.patch("os.geteuid", return_value=0), \
                    mock.patch.object(Path, "lstat", _patched_lstat), \
                    mock.patch("os.chown") as m_chown, \
                    mock.patch("os.fchown") as m_fchown:
                tdir = proj / "99-output-trace"
                exec_trace._atomic_write_0600(tdir / "sessions/s1/session.json", b"{}\n")
                self.assertTrue(any(call.args[1:3] == (1003, 1005) for call in m_chown.call_args_list))
                self.assertTrue(any(call.args[1:3] == (1003, 1005) for call in m_fchown.call_args_list))

    def test_collection_v2_emitter_maps_legacy_operation_to_operations_list(self) -> None:
        from monitor.tools import collection_v2_emitter as emitter
        from test_cases.test_collection_v2_emitter_contract import CollectionV2EmitterContractTests

        helper = CollectionV2EmitterContractTests()
        with tempfile.TemporaryDirectory(prefix="mk24a-v2emit-") as td:
            root = Path(td).resolve()
            args = helper.fixture(root)
            # Expand planned inventory to 3 switches: 1 succeeded, 2 failed (single-op & multi-op)
            ctx = json.loads(args.context_file.read_bytes())
            inv_path = Path(ctx["artifacts"]["input_inventory"])
            frozen = (
                b"hostname,type,eth0_ip\n"
                b"leaf-ib-01,ib,192.0.2.11\n"
                b"leaf-ib-02,ib,192.0.2.12\n"
                b"leaf-ib-03,ib,192.0.2.13\n"
            )
            inv_path.write_bytes(frozen)
            ctx["input_inventory_sha256"] = hashlib.sha256(frozen).hexdigest()
            args.context_file.write_bytes(emitter.canonical(ctx))
            args.planned_file.write_text("leaf-ib-01\nleaf-ib-02\nleaf-ib-03\n", encoding="utf-8")
            args.legacy_result_file.write_text(
                emitter.PREFIX
                + json.dumps(
                    {
                        "schema_version": 1,
                        "task": "switch_collection",
                        "state": "partial",
                        "planned": 3,
                        "succeeded": 1,
                        "failed_count": 2,
                        "failed_devices": [
                            {
                                "hostname": "leaf-ib-02",
                                "operation": "ssh_prepare",
                                "reason": "SSH key authentication rejected",
                            },
                            {
                                "hostname": "leaf-ib-03",
                                "operation": "collection,ssh_prepare",
                                "reason": "SSH command timed out",
                            },
                        ],
                    },
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )
            with mock.patch.object(emitter, "ROOT", root):
                child, _ev, _env, _sdir = emitter.build_result(args)
            self.assertEqual("partial", child["state"])
            self.assertEqual(3, child["planned"])
            self.assertEqual(1, child["succeeded"])
            self.assertEqual(2, child["failed_count"])
            self.assertEqual(
                [
                    {
                        "hostname": "leaf-ib-02",
                        "operations": ["ssh_prepare"],
                        "reason": "SSH key authentication rejected",
                    },
                    {
                        "hostname": "leaf-ib-03",
                        "operations": ["collection", "ssh_prepare"],
                        "reason": "SSH command timed out",
                    },
                ],
                child["failed_devices"],
            )


if __name__ == "__main__":
    unittest.main()
