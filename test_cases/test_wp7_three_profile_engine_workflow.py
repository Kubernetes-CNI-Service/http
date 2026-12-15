"""WP7, step 2: one public project, one converted CVT, both offline IB consumers."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


class ThreeProfileEngineWorkflowTests(unittest.TestCase):
    def test_same_three_profile_cvt_reaches_analyzer_and_locked_engine(self):
        from openpyxl import load_workbook
        from test_cases.test_ib_analysis_domain import write_ibdiagnet_fixture
        from test_cases.test_ib_cvt_project_output import write_endpoint_sheets
        from test_cases.test_issue_tracker_sync_workflow import engine_read, load_wrapper, write_tar
        from test_cases.test_load_ib_cvt import CVT_STEP2_MODELS, SelectedIbProjectTests
        from ztp.tools.ib_topology_provenance import read_report_provenance

        root = Path(__file__).resolve().parents[1]
        # Use the existing explicit-B/active-A fixture, without inheriting/re-discovering its tests.
        fixture = SelectedIbProjectTests("test_one_project_cvt_resolves_three_server_models_without_a_port_catalog")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        _, wires, _ = fixture.write_public_profile_fixture()
        write_endpoint_sheets(fixture.book, wires, [])
        run = fixture.run_selected()
        self.assertEqual(0, run.returncode, run.stderr)
        cvt = fixture.b / "99-output-p2p/second-fabric-cvt.xlsx"

        # Independent §32.3 literals, not values read from the converted workbook or either report.
        planned, mapped = [], []
        for host, _profile, ports in CVT_STEP2_MODELS:
            for item in ports.split():
                physical, rdma, nic, bus = item.split(":")
                peer = f"sw{len(planned) + 1}p1"
                planned.append((host, "mlx5_" + rdma, "fixture-leaf", peer))
                mapped.append((host, physical, "mlx5_" + rdma, nic,
                               bus.replace("/", ":") + ":00.0", peer))
        self.assertEqual([8, 8, 4], [len(ports.split()) for _, _, ports in CVT_STEP2_MODELS])

        # Synthetic observed equipment deliberately differs from the planned fabric. Assert
        # the *plan* and circuit identities, not live-link success or telemetry we didn't collect.
        snapshot = fixture.root / "public-run"
        snapshot.mkdir()
        write_ibdiagnet_fixture(snapshot)
        bodies = {"ibdiagnet2/" + f.name: f.read_bytes() for f in snapshot.iterdir()}
        bodies["ibdiagnet2/ibdiagnet2.iblinkinfo"] = (
            b"Switch: 0x0000000000000001 MF0;leaf01:MQM9700/U1:\n"
            b'   1    1[  ] ==( 4X 212.5 Gbps Active/  LinkUp)==>       2    1[  ] "server01 mlx5_0" ( )\n')
        archive = fixture.root / "public_ibdiagnet2.tgz"
        write_tar(archive, bodies)
        def hashes():
            return tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (cvt, archive))
        identities = hashes()
        analyzer = root / "tools/ibdiagnet-analyze-tool/analyze.py"
        report = cvt.parent / "same-fabric-validation.xlsx"
        completed = subprocess.run([sys.executable, "-B", str(analyzer), "--ibdiagnet", str(archive),
                                    "--p2p", str(cvt), "--output", str(report)], cwd=fixture.root,
                                   capture_output=True, text=True, timeout=300, check=False)
        self.assertEqual(0, completed.returncode, completed.stderr)
        origin = read_report_provenance(report)
        for key, path, digest in zip(("cvt", "actual"), (cvt, archive), identities):
            self.assertEqual((str(path.resolve()), digest),
                             (origin[key]["resolved_path"], origin[key]["sha256"]))
        book = load_workbook(report, read_only=True)
        try:
            rows = iter(book["P2P_Link_Table"].values)
            header = next(rows)
            cols = [header.index(k) for k in ("DstDevice", "DstPort", "SrcDevice", "SrcPort")]
            self.assertCountEqual(planned, [tuple(row[i] for i in cols) for row in rows])
        finally:
            book.close()

        engine = root / "monitor/issue-tracker/cabletracker"
        lock = json.loads((engine.parent / "engine.lock.json").read_text())["files"]
        for name in ("ibdiagnet/generate_report.py", "cabletracker_runner.py"):
            self.assertEqual(lock[name], hashlib.sha256((engine / name).read_bytes()).hexdigest())
        converted = fixture.root / "engine-circuits.json"
        self.assertEqual(identities, hashes())
        load_wrapper().convert_ib(archive, cvt, converted, lambda _: None)
        rows = json.loads(converted.read_text())
        def host_first(a, z, name):
            self.assertTrue((name(a) == "fixture-leaf") != (name(z) == "fixture-leaf"))
            return (z, a) if name(a) == "fixture-leaf" else (a, z)
        endpoints = []
        for row in rows:
            self.assertEqual("ib", row["protocol"])
            host, peer = host_first(row["a_endpoint"], row["z_endpoint"], lambda ep: ep["node"])
            endpoints.append((host["node"], host["physical_port"], host["rdma_name"], host["nic_os_name"],
                              host["pci_address"], peer["port"]))
        self.assertCountEqual(mapped, endpoints)
        # The locked offline source adapter exposes planned display ports, not PCI columns.
        actual = []
        for link in engine_read(converted, "cvt"):
            self.assertEqual("ib", link["protocol"])
            host, peer = host_first(link["a"], link["z"], lambda ep: ep[0])
            actual.append((host[0], host[1], peer[1]))
        self.assertCountEqual([(h, port, peer) for h, port, _, _, _, peer in mapped], actual)
        self.assertEqual(identities, hashes())
