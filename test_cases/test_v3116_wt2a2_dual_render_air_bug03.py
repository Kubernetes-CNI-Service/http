r"""Behavioral and multi-script workflow tests for WT-2A2 (v3.1.16 / 3.1.6R2).

Covers:
1. Dual-render integration with `ztp.tools.p2p_standardize.standardize_p2p_workbook`:
   - `b-xlsx_to_dot.py` (`sheet_scope="eth"`): `extract_xlsx` wrapper compatibility, `.13 F01`
     auxiliary sheet skip (headerless `OOB Fabric`/`OOB Plan`/`Tan Fabric` skipped cleanly while
     headered `Tan Fabric` is parsed), zero-row fail-closed diagnostics, and `publish_lldpq_products`
     atomic rollback.
   - `p2p-to-validation.py` (`sheet_scope="ib"`): workbook CL/CS row extraction delegated to
     `standardize_p2p_workbook`, 4-sheet CVT generation (`write_cvt_workbook`), `cvt_template`
     7-role provenance enforcement (`Q-171` negative test: receipt missing `cvt_template` rejected
     without mutating existing CVT/receipt bytes), and `publish_cvt_workbook` atomic rollback.
2. `.13 F02` + `.15 C224` (`b-xlsx_to_dot.py`):
   - Retained server port filter uses `"bmc" in value` (`idrac-bmc`, `bmc0`, `BF3-BMC`) while
     keeping the peer switch port recorded in `unconnected` in `_air_json_links_from_lldpq`;
   - Per-retained-server independent interface sequence `eth0..ethN` (`_air_retained_server_interfaces`),
     while `ztp-server` stays `eth1..ethN`;
   - Retained BCM/UFM nodes default to generic Ubuntu 24.04 VM (`os="generic/ubuntu2404"`,
     `memory="8192"`, `cpus="8"`, `storage="80"`, `oob=False` / `"false"`, switch `labels` stripped).
3. `BUG-03` three items:
   - Item 1: `_AIR_MODEL_RULES` `tor` word-boundary regex `(?:^|[-_.])tor(?:[-_.\d]|$)` so
     `stor-leaf01` / `tan-stor-spine01` are NOT misclassified as `SN2201` while `tor-01` /
     `rack1-tor2` match `SN2201`;
   - Item 2: `_allocate_air_mgmt_ips` & `_air_oob_config` keep `<= 244` nodes on identical `/24`
     (`11..254`), expand `245..1010` nodes cleanly to `/22` skipping network/broadcast octets without
     `.255`/`.256` crash and setting `/22` in `oob["subnets"]`, and reject `> 1010` with `ValueError`;
   - Item 3: `p2p-to-validation.py::server_ib_ports` PCI BDF regex accepts 4-8 hex domain
     (`10000:01:00.0`) and domainless shorthand (`01:00.0`) while rejecting malformed BDFs.
4. `.16` `p2p-to-validation.py` `compress()` human-readable range formatting on `:528` & `:1318`.
"""
from __future__ import annotations

from argparse import Namespace
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import openpyxl
import xlsxwriter

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztp.tools import ib_topology_provenance as IB_PROV  # noqa: E402
from ztp.tools import p2p_standardize as P2P_STD  # noqa: E402

ETH_SCRIPT = ROOT / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"
IB_SCRIPT = ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
IB_VALIDATOR = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"

CVT_HEADERS = {
    "Nodes": (
        "FabricId", "Rack", "Unit", "TrayIndex", "NodeName", "NodeType",
        "NodeOs", "NodeModel", "ServerProfile", "Managed", "CredentialProfile", "IP",
    ),
    "DC Floor Layout": (
        "FabricId", "DataHall", "ScalableUnit", "Rack", "RackType", "RackGroup",
    ),
    "Links": (
        "Protocol", "A-Node", "A-Port", "A-Module-PN", "A-Connector",
        "A-MPO-Connector", "Z-Node", "Z-Port", "Z-MPO-Connector", "Source-Ref",
    ),
    "Server Profile": (
        "ServerProfile", "PhysicalPort", "RDMAName", "CustomNICName", "NICOSName", "PCIAddress",
    ),
}


def _load_script_module(name: str, path: Path):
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


ETH_MOD = _load_script_module("wt2a2_eth_p2p", ETH_SCRIPT)
IB_MOD = _load_script_module("wt2a2_ib_cvt", IB_SCRIPT)


def _write_xlsx_openpyxl(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> str:
    wb = openpyxl.Workbook()
    try:
        wb.remove(wb.active)
        for title, rows in sheets:
            ws = wb.create_sheet(title=title)
            for row in rows:
                ws.append(list(row))
        wb.save(path)
    finally:
        wb.close()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_cvt_template_xlsxwriter(path: Path, profile_rows: list[tuple[object, ...]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with xlsxwriter.Workbook(str(path)) as wb:
        for sheet_name, headers in CVT_HEADERS.items():
            ws = wb.add_worksheet(sheet_name)
            ws.write_row(0, 0, headers)
            if sheet_name == "Server Profile":
                for row_idx, row in enumerate(profile_rows, start=1):
                    ws.write_row(row_idx, 0, row)
            else:
                ws.write_row(1, 0, ["EXAMPLE"] * len(headers))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _air_oob_template() -> dict[str, object]:
    return {
        "format": "JSON",
        "ztp": None,
        "content": {
            "model_port_profiles": {
                "oob-mgmt-server": ["eth0", "eth1-9"],
            },
            "nodes": {
                "TAN-Leaf": {
                    "cpu": 2,
                    "memory": 4096,
                    "storage": 20,
                    "os": "cumulus-vx-5.16.4",
                    "oob": True,
                },
                "TAN-Spine": {
                    "cpu": 4,
                    "memory": 4096,
                    "storage": 20,
                    "os": "cumulus-vx-5.16.4",
                    "oob": True,
                },
                "OOB-Leaf": {
                    "cpu": 2,
                    "memory": 2048,
                    "storage": 20,
                    "os": "cumulus-vx-5.16.4",
                    "oob": True,
                },
                "ztp-server": {
                    "cpu": 1,
                    "memory": 2048,
                    "storage": 10,
                    "os": "oob-mgmt-server",
                    "labels": {"group": "SERVER", "model": "oob-mgmt-server"},
                    "management_interfaces": {
                        "eth0": {"ip": "192.0.2.10", "mac_address": "02:00:00:00:00:11"},
                    },
                    "oob": True,
                },
            },
            "links": [],
            "oob": {
                "nodes": {
                    "oob-mgmt-server": {"cpu": 2, "memory": 4096, "storage": 20},
                    "oob-mgmt-switch": {"cpu": 4, "memory": 4096, "storage": 20},
                },
                "enable_dhcp": True,
                "subnets": {
                    "192.0.2.0/24": {"gateway_ip": "192.0.2.1"},
                },
            },
        },
    }


class EthStandardizeIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt2a2-eth-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def test_extract_xlsx_delegates_to_standardize_p2p_workbook_and_honors_f01(self) -> None:
        wb_skip = self.tmp / "eth_f01_skip.xlsx"
        _write_xlsx_openpyxl(
            wb_skip,
            [
                ("OOB Fabric", [["Topology Overview Diagram"]]),
                ("OOB Plan", [["", "Core POD"], ["sum", "", "", "BMC Matrix"]]),
                ("Tan Fabric", [["Rack Visual Only"]]),
                (
                    "TAN-Leaf-Spine",
                    [
                        ["Source", "", "Dest", ""],
                        ["name", "port", "name", "port"],
                        ["tan-leaf01", "1", "tan-spine01", "1"],
                        ["tan-leaf01", "2", "Empty", ""],
                    ],
                ),
            ],
        )

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with mock.patch.object(
            P2P_STD, "standardize_p2p_workbook", wraps=P2P_STD.standardize_p2p_workbook
        ) as spy_std, redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            tuples = ETH_MOD.extract_xlsx(wb_skip)

        self.assertGreaterEqual(spy_std.call_count, 1)
        self.assertEqual("eth", spy_std.call_args.kwargs.get("sheet_scope"))
        self.assertEqual(
            [
                ("tan-leaf01", "1", "tan-spine01", "1"),
                ("tan-leaf01", "2", "Empty", ""),
            ],
            tuples,
        )
        for aux_tab in ("OOB Fabric", "OOB Plan", "Tan Fabric"):
            self.assertIn(f"跳过辅助工作表 {aux_tab}", stderr_buf.getvalue())

        # A sheet named `Tan Fabric` WITH valid Source/Dest headers MUST still be parsed!
        wb_headered = self.tmp / "eth_f01_headered.xlsx"
        _write_xlsx_openpyxl(
            wb_headered,
            [
                (
                    "Tan Fabric",
                    [
                        ["Source", "", "Dest", ""],
                        ["name", "port", "name", "port"],
                        ["tan-leaf01", "3", "tan-spine01", "3"],
                    ],
                ),
            ],
        )
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rows_headered = ETH_MOD._extract_xlsx_rows(wb_headered)
        self.assertEqual(
            [{"sheet": "Tan Fabric", "row": 3, "fields": ("tan-leaf01", "3", "tan-spine01", "3")}],
            rows_headered,
        )

    def test_load_skips_known_auxiliary_tabs_without_legacy_mode(self) -> None:
        """Workflow contract (.13 F01): 11-load.py -> b-xlsx_to_dot.py skips OOB Fabric / OOB Plan without --p2p-legacy-columns."""
        from test_cases.test_xlsx_zero_row_fail_closed import LegacyReached, invoke_main, prepare_runtime
        from test_cases.test_xlsx_zero_row_workflow import LOAD

        def write_mixed_workbook(path: Path) -> None:
            book = openpyxl.Workbook()
            book.active.title = "OOB Fabric"
            book.active.cell(2, 18)
            plan = book.create_sheet("OOB Plan")
            plan.cell(1, 2, "Core POD")
            plan.cell(2, 1, "sum")
            plan.cell(2, 4, "HPS(Weka BMC)")
            link = book.create_sheet("TAN OBJ-LF")
            link.cell(1, 5, "Source")
            link.cell(1, 11, "Dest")
            for col, label in ((7, "name"), (8, "HCA/port"), (13, "name"), (14, "port")):
                link.cell(2, col, label)
            for col, value in zip((7, 8, 13, 14), ("leaf01", "swp1", "leaf02", "swp1")):
                link.cell(3, col, value)
            book.save(path)
            book.close()

        for flags in ([], ["--p2p-legacy-columns"] * 2):
            with self.subTest(flags=flags):
                case_root = self.tmp / ("legacy_on" if flags else "legacy_off")
                paths = prepare_runtime(case_root, write_mixed_workbook)
                policy = case_root / "03-air-topology-policy.json"
                policy.write_text("{}\n", encoding="utf-8")
                args = LOAD.parse_args(["example-project", *flags])
                commands: list[list[str]] = []

                def run_producer(command, *, cwd, **_kwargs):
                    commands.append(list(command))
                    if command[1] != "b-xlsx_to_dot.py":
                        self.assertEqual("c1-generate_dhcp.py", command[1])
                        raise LegacyReached("DHCP reached after real P2P")
                    self.assertEqual(paths["p2p_dir"], Path(cwd))
                    caught, _stdout, _stderr = invoke_main(paths, list(command[2:]))
                    if caught is not None:
                        raise caught

                with mock.patch.object(LOAD, "ZTP_DIR", case_root / "ztp"), mock.patch.object(
                    LOAD, "run", side_effect=run_producer
                ), self.assertRaises(LegacyReached):
                    LOAD.generate_configs(
                        frozenset({"eth"}),
                        install_dhcp=False,
                        deployment_scope="prod",
                        p2p_legacy_columns=args.p2p_legacy_columns,
                        air_topology_policy=policy,
                    )
                self.assertEqual(1 if flags else 0, commands[0].count("--legacy-columns"))
                self.assertEqual(2, len(commands))
                self.assertIn(
                    '"leaf01":"swp1" -- "leaf02":"swp1"',
                    (paths["output"] / "rack-links-lldpq.dot").read_text(encoding="utf-8"),
                )

    def test_zero_row_fail_closed_and_publish_lldpq_products_atomic_rollback(self) -> None:
        from test_cases.test_xlsx_zero_row_fail_closed import invoke_main, make_zero_row_workbook, prepare_runtime

        zero_root = self.tmp / "zero_case"
        paths = prepare_runtime(zero_root, make_zero_row_workbook)
        caught, stdout, stderr = invoke_main(paths, ["-y", "--deployment-scope", "prod"])
        self.assertIsInstance(caught, SystemExit)
        self.assertEqual(1, caught.code)
        self.assertIn("No P2P records extracted", stdout + stderr)
        self.assertIn("TAN-Links", stdout + stderr)
        self.assertIn("OOB-Links", stdout + stderr)

        # Atomic rollback check on publish_lldpq_products
        pub_dir = self.tmp / "pub_case"
        pub_dir.mkdir()
        names = (
            "design-lldpq.dot",
            "design-description-intent.json",
            "design-splitter-profiles.json",
        )
        prior = (b"old-dot\n", b"old-intent\n", b"old-splitter\n")
        for name, data in zip(names, prior):
            (pub_dir / name).write_bytes(data)

        real_replace = os.replace
        publish_attempts: list[str] = []

        def fail_on_third(src, dst, *args, **kwargs):
            if os.fsdecode(src).endswith(".new.tmp"):
                publish_attempts.append(Path(os.fsdecode(dst)).name)
                if len(publish_attempts) == 3:
                    raise OSError("simulated splitter sidecar replace failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", side_effect=fail_on_third):
            with self.assertRaisesRegex(OSError, "simulated splitter sidecar replace failure"):
                ETH_MOD.publish_lldpq_products(
                    pub_dir / names[0],
                    (b"new-dot\n", b"new-intent\n", b"new-splitter\n"),
                    lambda: None,
                )

        self.assertEqual(list(names), publish_attempts)
        self.assertEqual(
            {name: data for name, data in zip(names, prior)},
            {p.name: p.read_bytes() for p in pub_dir.iterdir()},
        )


class IbCvtStandardizeIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt2a2-ib-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def _stage_ib_project(self, root: Path) -> tuple[Path, Path]:
        day0 = root / "DAY0-Prepare"
        project = day0 / "ib-proj"
        rules = project / "p2p-rules"
        out = project / "99-output-p2p"
        rules.mkdir(parents=True)
        out.mkdir(parents=True)
        (day0 / "activate-project").symlink_to("ib-proj")

        (rules / "01-inventory.log").write_text(
            "[IB-SW]\n*ib-leaf*\n*ib-spine*\n\n[SMC-B300]\n*hgx*\n\n[ufm]\n*ufm*\n",
            encoding="utf-8",
        )
        (rules / "02-port-mapping.log").write_text(
            "[IB-SW]\n1to2#/1,sw#p1\n1to2#/2,sw#p2\n",
            encoding="utf-8",
        )
        (rules / "03-splitter.log").write_text("ib-leaf01,*,1to2\n", encoding="utf-8")
        _write_cvt_template_xlsxwriter(
            rules / "cvt-template.xlsx",
            [
                ("SMC_B300_CX8", "1", "mlx5_0", "", "ibp0", "0000:3d:00.0"),
                ("SMC_B300_CX8", "2", "mlx5_1", "", "ibp1", "10000:01:00.0"),
            ],
        )
        (project / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip\nib-leaf01,ib,192.0.2.11\nib-spine01,ib,192.0.2.12\n",
            encoding="utf-8",
        )
        p2p_file = project / "cluster-links.xlsx"
        _write_xlsx_openpyxl(
            p2p_file,
            [
                ("OOB Fabric", [["Auxiliary Drawing Sheet"]]),
                (
                    "IB CL-CS",
                    [
                        [
                            "Floor", "Rack", "U", "name", "Hostname", "Port",
                            "Floor", "Rack", "U", "name", "Hostname", "Port",
                        ],
                        ["2F", "R01", "40U", "LBL-L1", "ib-leaf01", "1/1", "2F", "R02", "1U", "LBL-H1", "hgx-01", "HCA1"],
                        ["2F", "R01", "40U", "LBL-L1", "ib-leaf01", "1/2", "2F", "R02", "1U", "LBL-H1", "hgx-01", "HCA2"],
                        ["2F", "R01", "40U", "LBL-L1", "ib-leaf01", "2/1", "2F", "R03", "42U", "LBL-S1", "ib-spine01", "1"],
                    ],
                ),
            ],
        )
        (project / "p2p.xlsx").symlink_to("cluster-links.xlsx")
        return project, p2p_file

    def test_build_cvt_delegates_to_standardize_p2p_workbook_and_preserves_4_sheets_and_q171(self) -> None:
        project, p2p_file = self._stage_ib_project(self.tmp)
        p2p_sha = hashlib.sha256(p2p_file.read_bytes()).hexdigest()

        with mock.patch.object(IB_MOD, "REPOSITORY_ROOT", self.tmp), mock.patch.object(
            IB_MOD, "CONFIG_ROOT", self.tmp / "ztp/config"
        ), mock.patch.object(
            P2P_STD, "standardize_p2p_workbook", wraps=P2P_STD.standardize_p2p_workbook
        ) as spy_std, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            (self.tmp / "ztp/tools").mkdir(parents=True, exist_ok=True)
            (self.tmp / "ztp/tools/topology_rules.py").write_bytes(
                (ROOT / "ztp/tools/topology_rules.py").read_bytes()
            )
            args = Namespace(
                project=str(project),
                output=None,
                fabric_id="FAB1",
                inventory=None,
                port_map=None,
                splitter=None,
                cvt_template=None,
                devices=None,
                report_only_inventory_hints=True,
                expect_p2p_sha256=p2p_sha,
                expect_inventory_sha256=None,
            )
            cvt_path, unknown, malformed, sheets = IB_MOD.convert(args)

        self.assertGreaterEqual(spy_std.call_count, 1)
        self.assertEqual("ib", spy_std.call_args.kwargs.get("sheet_scope"))
        self.assertEqual(0, unknown)
        self.assertEqual(0, malformed)
        self.assertEqual([("IB CL-CS", 3)], sheets)
        self.assertTrue(cvt_path.is_file())

        # Verify 4-sheet CVT structure
        wb = openpyxl.load_workbook(cvt_path, read_only=True, data_only=True)
        try:
            self.assertEqual(["Nodes", "DC Floor Layout", "Links", "Server Profile"], wb.sheetnames)
            links_rows = list(wb["Links"].iter_rows(min_row=2, values_only=True))
            self.assertEqual(
                [
                    ("ib", "ib-leaf01", "sw1p1", "hgx-01", "1", "IB CL-CS!2"),
                    ("ib", "ib-leaf01", "sw1p2", "hgx-01", "2", "IB CL-CS!3"),
                    ("ib", "ib-leaf01", "sw2p1", "ib-spine01", "1", "IB CL-CS!4"),
                ],
                [(r[0], r[1], r[2], r[6], r[7], r[9]) for r in links_rows],
            )
        finally:
            wb.close()

        # Verify 7-role provenance including cvt_template
        sidecar = Path(f"{cvt_path}.provenance.json")
        record = IB_PROV.read_cvt_provenance(cvt_path)
        self.assertEqual(
            {"p2p", "inventory", "port_map", "splitter", "converter", "topology_rules", "cvt_template"},
            set(record["sources"]),
        )
        self.assertEqual("hostname", record["advisory"]["name_column"])

        # Q-171 negative test: receipt missing `cvt_template` MUST be rejected without mutating CVT/receipt bytes!
        original_cvt_bytes = cvt_path.read_bytes()
        original_sidecar_bytes = sidecar.read_bytes()
        iblinkinfo = self.tmp / "iblinkinfo.log"
        iblinkinfo.write_text(
            "Switch: 0x1 MF0;ib-leaf01:MQM9700/U1:\n"
            ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "MF0;ib-spine01:MQM9700/U1"\n',
            encoding="utf-8",
        )
        report_out = self.tmp / "validation-report.xlsx"

        for with_legacy_devices in (False, True):
            with self.subTest(with_legacy_devices=with_legacy_devices):
                tampered = json.loads(original_sidecar_bytes.decode("utf-8"))
                del tampered["sources"]["cvt_template"]
                if with_legacy_devices:
                    tampered["sources"]["devices"] = dict(tampered["sources"]["inventory"])
                tampered_bytes = (json.dumps(tampered, sort_keys=True) + "\n").encode("utf-8")
                sidecar.write_bytes(tampered_bytes)

                with self.assertRaisesRegex(IB_PROV.ProvenanceError, "重新 load"):
                    IB_PROV.read_cvt_provenance(cvt_path)

                proc = subprocess.run(
                    [
                        sys.executable, "-B", str(IB_VALIDATOR),
                        "--iblinkinfo", str(iblinkinfo),
                        "--p2p", str(cvt_path),
                        "--output", str(report_out),
                    ],
                    cwd=self.tmp,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertNotEqual(0, proc.returncode)
                self.assertIn("重新 load", proc.stderr)
                self.assertFalse(report_out.exists())
                self.assertEqual(original_cvt_bytes, cvt_path.read_bytes())
                self.assertEqual(tampered_bytes, sidecar.read_bytes())

        # Restore valid receipt and verify publish_cvt_workbook atomic rollback on fault
        sidecar.write_bytes(original_sidecar_bytes)
        before_cvt = cvt_path.read_bytes()
        with mock.patch.object(IB_MOD, "CONFIG_ROOT", self.tmp / "ztp/config"):
            with self.assertRaisesRegex(RuntimeError, "simulated provenance commit failure"):
                IB_MOD.publish_cvt_workbook(
                    cvt_path,
                    [],
                    [],
                    [],
                    [],
                    commit_provenance=lambda _owner, _cb: (_ for _ in ()).throw(
                        RuntimeError("simulated provenance commit failure")
                    ),
                )
        self.assertEqual(before_cvt, cvt_path.read_bytes())
        self.assertEqual(original_sidecar_bytes, sidecar.read_bytes())


class AirRetainedServerF02AndC224Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt2a2-air-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        self.inv_patterns, self.type_order = ETH_MOD.load_inventory(
            ROOT / "DAY0-Prepare/template/p2p-rules/01-inventory.log"
        )

    def test_bmc_substring_filtered_and_peer_switch_port_recorded_unconnected(self) -> None:
        lldpq_dot = self.tmp / "lldpq.dot"
        air_dot = self.tmp / "air.dot"
        air_json = self.tmp / "p2p-air.json"
        template = self.tmp / "air-template.json"
        template.write_text(json.dumps(_air_oob_template()), encoding="utf-8")

        lldpq_dot.write_text(
            '"OOB-Leaf01":"swp1" -- "demo-ztp-server":"BF-P1"\n'
            '"OOB-Leaf01":"swp2" -- "demo-ztp-server":"iDRAC-BMC"\n'
            '"OOB-Leaf02":"swp5" -- "Rack-BCM-01":"enp10s0"\n'
            '"OOB-Leaf02":"swp6" -- "Rack-BCM-01":"mgmt0"\n'
            '"OOB-Leaf02":"swp11" -- "Rack-BCM-01":"idrac-bmc"\n'
            '"OOB-Leaf02":"swp12" -- "Rack-BCM-01":"bmc0"\n'
            '"OOB-Leaf03":"swp7" -- "Site-UFM-01":"P1"\n'
            '"OOB-Leaf03":"swp8" -- "Site-UFM-01":"ipmi_bmc_port"\n'
            '"OOB-Leaf03":"swp9" -- "Site-UFM-02":"P2"\n',
            encoding="utf-8",
        )

        # Direct helper checks
        for bmc_port in ("bmc0", "idrac-bmc", "BF3-BMC", "ipmi_bmc_port"):
            self.assertTrue(ETH_MOD._air_drop_server_port("Rack-BCM-01", bmc_port))
            self.assertTrue(ETH_MOD._air_drop_server_port("Site-UFM-01", bmc_port))
            self.assertTrue(ETH_MOD._air_drop_server_port("demo-ztp-server", bmc_port))

        with redirect_stdout(io.StringIO()):
            ETH_MOD.generate_air_dot(
                lldpq_dot,
                air_dot,
                self.inv_patterns,
                self.type_order,
                os_version="5.18.1",
                template_file=template,
            )

        dot_nodes_list, dot_links = ETH_MOD._parse_air_dot(air_dot)
        dot_nodes = dict(dot_nodes_list)

        # Directly inspect _air_json_links_from_lldpq unconnected list!
        connected, unconnected = ETH_MOD._air_json_links_from_lldpq(
            lldpq_dot, dot_nodes_list, dot_links
        )
        self.assertIn(("AIR-OOB-Leaf01", "swp2"), unconnected)
        self.assertIn(("AIR-OOB-Leaf02", "swp11"), unconnected)
        self.assertIn(("AIR-OOB-Leaf02", "swp12"), unconnected)
        self.assertIn(("AIR-OOB-Leaf03", "swp8"), unconnected)
        self.assertFalse(
            any("bmc" in p1.casefold() or "bmc" in p2.casefold() for _n1, p1, _n2, p2 in connected)
        )
        self.assertFalse(any("bmc" in port.casefold() for _node, port in unconnected))

        # Per-retained-server independent eth0..ethN vs ztp-server eth1..ethN
        conn_pairs = {frozenset(((a, ap), (b, bp))) for a, ap, b, bp in connected}
        self.assertIn(frozenset((("AIR-OOB-Leaf01", "swp1"), ("ztp-server", "eth1"))), conn_pairs)
        self.assertIn(frozenset((("AIR-OOB-Leaf02", "swp5"), ("AIR-Rack-BCM-01", "eth0"))), conn_pairs)
        self.assertIn(frozenset((("AIR-OOB-Leaf02", "swp6"), ("AIR-Rack-BCM-01", "eth1"))), conn_pairs)
        self.assertIn(frozenset((("AIR-OOB-Leaf03", "swp7"), ("AIR-Site-UFM-01", "eth0"))), conn_pairs)
        self.assertIn(frozenset((("AIR-OOB-Leaf03", "swp9"), ("AIR-Site-UFM-02", "eth0"))), conn_pairs)

        # Check DOT & JSON VM attributes for retained BCM/UFM (.13 F02 + .15 C224)
        for srv_node in ("AIR-Rack-BCM-01", "AIR-Site-UFM-01", "AIR-Site-UFM-02"):
            self.assertEqual("generic/ubuntu2404", dot_nodes[srv_node]["os"])
            self.assertEqual("8192", dot_nodes[srv_node]["memory"])
            self.assertEqual("8", dot_nodes[srv_node]["cpus"])
            self.assertEqual("80", dot_nodes[srv_node]["storage"])
            self.assertEqual("false", dot_nodes[srv_node]["oob"])
            self.assertNotIn("model", dot_nodes[srv_node])

        with redirect_stdout(io.StringIO()):
            ETH_MOD.generate_air_json(air_dot, air_json, template, lldpq_file=lldpq_dot)
        doc = json.loads(air_json.read_text(encoding="utf-8"))
        jnodes = doc["content"]["nodes"]
        for srv_node in ("AIR-Rack-BCM-01", "AIR-Site-UFM-01", "AIR-Site-UFM-02"):
            self.assertEqual("generic/ubuntu2404", jnodes[srv_node]["os"])
            self.assertEqual(8192, jnodes[srv_node]["memory"])
            self.assertEqual(8, jnodes[srv_node]["cpu"])
            self.assertEqual(80, jnodes[srv_node]["storage"])
            self.assertIs(False, jnodes[srv_node]["oob"])
            self.assertNotIn("labels", jnodes[srv_node])

        # ztp-server and switches keep their own OS and attributes
        self.assertEqual("oob-mgmt-server", jnodes["ztp-server"]["os"])
        self.assertIs(True, jnodes["ztp-server"]["oob"])
        self.assertIn("labels", jnodes["ztp-server"])
        self.assertEqual("cumulus-vx-5.18.1", jnodes["AIR-OOB-Leaf01"]["os"])


class Bug03AndCompressFormattingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt2a2-bug03-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def test_bug03_item1_tor_word_boundary_prevents_stor_leaf_misclassification(self) -> None:
        # Substring 'tor' inside 'stor'/'storage'/'director'/'monitor' MUST NOT match SN2201
        for non_tor in ("stor-leaf01", "tan-stor-spine01", "storage-leaf02", "director-sw01", "monitor-sw01"):
            with self.subTest(non_tor=non_tor):
                self.assertEqual("SN5610", ETH_MOD._air_model(non_tor))

        # Word-bounded 'tor' tokens MUST still match SN2201
        for real_tor in ("tor-01", "tor01", "rack1-tor2", "oob_tor.1", "pod01-tor"):
            with self.subTest(real_tor=real_tor):
                self.assertEqual("SN2201", ETH_MOD._air_model(real_tor))

        # Verify end-to-end through generate_air_dot when template has no hardcoded labels.model
        lldpq_dot = self.tmp / "tor_vs_stor.dot"
        air_dot = self.tmp / "tor_vs_stor-air.dot"
        tpl = self.tmp / "tpl.json"
        tpl.write_text(json.dumps(_air_oob_template()), encoding="utf-8")
        lldpq_dot.write_text('"stor-leaf01":"swp1" -- "rack1-tor2":"swp1"\n', encoding="utf-8")
        inv_patterns, type_order = ETH_MOD.load_inventory(
            ROOT / "DAY0-Prepare/template/p2p-rules/01-inventory.log"
        )
        inv_patterns = dict(inv_patterns)
        inv_patterns["Eth-SW"] = list(inv_patterns.get("Eth-SW", [])) + ["*stor*", "*tor*"]

        with redirect_stdout(io.StringIO()):
            ETH_MOD.generate_air_dot(lldpq_dot, air_dot, inv_patterns, type_order, template_file=tpl)
        dot_nodes = dict(ETH_MOD._parse_air_dot(air_dot)[0])
        self.assertEqual("SN5610", dot_nodes["AIR-stor-leaf01"]["model"])
        self.assertEqual("4", dot_nodes["AIR-stor-leaf01"]["cpus"])
        self.assertEqual("SN2201", dot_nodes["AIR-rack1-tor2"]["model"])
        self.assertEqual("2", dot_nodes["AIR-rack1-tor2"]["cpus"])

    def test_bug03_item2_air_mgmt_ip_allocation_244_1010_and_overflow_guard(self) -> None:
        # 1) <= 244 nodes: exact /24 offsets 11..254
        ips_244 = ETH_MOD._allocate_air_mgmt_ips(244)
        self.assertEqual(244, len(ips_244))
        self.assertEqual(244, len(set(ips_244)))
        parsed_244 = [ipaddress.IPv4Address(ip) for ip in ips_244]
        self.assertEqual((192, 168, 200, 11), tuple(parsed_244[0].packed))
        self.assertEqual((192, 168, 200, 254), tuple(parsed_244[-1].packed))
        oob_244 = ETH_MOD._air_oob_config(_air_oob_template()["content"]["oob"], ips_244)
        (subnet_244,) = list(oob_244["subnets"].keys())
        self.assertTrue(subnet_244.endswith("/24"), subnet_244)

        # 2) 245..1010 nodes: expands cleanly to /22 skipping .0 and .255 octets
        ips_1010 = ETH_MOD._allocate_air_mgmt_ips(1010)
        self.assertEqual(1010, len(ips_1010))
        self.assertEqual(1010, len(set(ips_1010)))
        self.assertEqual(ips_244, ips_1010[:244])
        net_22 = ipaddress.IPv4Network((0xC0A8C800, 22))
        gateway_ip = net_22.network_address + 1
        for ip_text in ips_1010:
            addr = ipaddress.IPv4Address(ip_text)
            self.assertIn(addr, net_22)
            self.assertNotEqual(gateway_ip, addr)
            self.assertNotIn(addr.packed[3], (0, 255), f"network/broadcast octet leaked: {ip_text}")
        oob_1010 = ETH_MOD._air_oob_config(_air_oob_template()["content"]["oob"], ips_1010)
        (subnet_1010,) = list(oob_1010["subnets"].keys())
        self.assertTrue(subnet_1010.endswith("/22"), subnet_1010)
        self.assertEqual(str(gateway_ip), oob_1010["subnets"][subnet_1010]["gateway_ip"])

        # End-to-end 260-node AIR DOT + AIR JSON generation (previously crashed with .255/.256!)
        lldpq_260 = self.tmp / "scale260.dot"
        air_260 = self.tmp / "scale260-air.dot"
        json_260 = self.tmp / "p2p-air.json"
        tpl = self.tmp / "tpl.json"
        tpl.write_text(json.dumps(_air_oob_template()), encoding="utf-8")
        edges = [f'"TAN-Spine01":"swp{i}" -- "TAN-Leaf{i:03d}":"swp1"' for i in range(1, 260)]
        lldpq_260.write_text("\n".join(edges) + "\n", encoding="utf-8")
        inv_patterns, type_order = ETH_MOD.load_inventory(
            ROOT / "DAY0-Prepare/template/p2p-rules/01-inventory.log"
        )
        with redirect_stdout(io.StringIO()):
            ETH_MOD.generate_air_dot(lldpq_260, air_260, inv_patterns, type_order, template_file=tpl)
            ETH_MOD.generate_air_json(air_260, json_260, tpl, lldpq_file=lldpq_260)
        doc_260 = json.loads(json_260.read_text(encoding="utf-8"))
        self.assertEqual(260, len(doc_260["content"]["nodes"]))
        (sub_key,) = list(doc_260["content"]["oob"]["subnets"].keys())
        self.assertTrue(sub_key.endswith("/22"), sub_key)

        # 3) > 1010 nodes: raises clear ValueError
        with self.assertRaisesRegex(ValueError, r"/22.*1010|max 1010"):
            ETH_MOD._allocate_air_mgmt_ips(1011)

    def test_bug03_item3_server_ib_ports_accepts_4_to_8_hex_domain_and_shorthand(self) -> None:
        inv = self.tmp / "01-inventory.log"
        inv.write_text("[IB-SW]\n*leaf*\n[SMC-B300]\n*hgx*\n", encoding="utf-8")
        pmap = self.tmp / "02-port-mapping.log"
        pmap.write_text("", encoding="utf-8")
        spl = self.tmp / "03-splitter.log"
        spl.write_text("", encoding="utf-8")
        rules = IB_MOD.RuleSet(inv, pmap, spl)

        links = [
            IB_MOD.ExtractedLink("CL", i + 2, "ib-leaf01", f"sw1p{i + 1}", "", "", "", "hgx-01", f"HCA{i + 1}", "", "", "")
            for i in range(4)
        ]
        valid_profiles = [
            ["SMC_B300_CX8", "1", "mlx5_0", "", "ibp0", "0000:3d:00.0"],       # 4-hex domain
            ["SMC_B300_CX8", "2", "mlx5_1", "", "ibp1", "10000:01:00.0"],      # 5-hex VMD domain
            ["SMC_B300_CX8", "3", "mlx5_2", "", "ibp2", "deadbeef:0a:1f.7"],   # 8-hex domain
            ["SMC_B300_CX8", "4", "mlx5_3", "", "ibp3", "01:00.0"],            # domainless shorthand
        ]
        with redirect_stdout(io.StringIO()):
            resolved = IB_MOD.server_ib_ports(links, rules, valid_profiles)
        self.assertEqual(
            {
                ("hgx-01", "HCA1"): "1",
                ("hgx-01", "HCA2"): "2",
                ("hgx-01", "HCA3"): "3",
                ("hgx-01", "HCA4"): "4",
            },
            resolved,
        )

        for bad_pci in (
            "123:01:00.0",        # 3-hex domain (too short)
            "123456789:01:00.0",  # 9-hex domain (too long)
            "01:00.8",            # function > 7
            "01:00",              # missing .function
            "gggg:01:00.0",       # non-hex domain
            ":01:00.0",           # empty domain with colon
        ):
            with self.subTest(bad_pci=bad_pci):
                bad_rows = [list(r) for r in valid_profiles]
                bad_rows[0][5] = bad_pci
                with self.assertRaisesRegex(IB_MOD.ConversionError, "PCIAddress"):
                    IB_MOD.server_ib_ports(links, rules, bad_rows)

    def test_v3116_p2p_to_validation_compress_human_readable_formatting(self) -> None:
        # 1) validate_links (:528) compresses contiguous hostnames with identical link count
        links = [
            IB_MOD.ExtractedLink("CL", 2, "ib-leaf01", "sw1p1", "", "", "", "ib-spine01", "sw1p1", "", "", ""),
            IB_MOD.ExtractedLink("CL", 3, "ib-leaf02", "sw1p1", "", "", "", "ib-spine01", "sw1p2", "", "", ""),
            IB_MOD.ExtractedLink("CL", 4, "ib-leaf03", "sw1p1", "", "", "", "ib-spine01", "sw1p3", "", "", ""),
            IB_MOD.ExtractedLink("CL", 5, "ib-leaf04", "sw1p1", "", "", "", "ib-spine01", "sw1p4", "", "", ""),
            IB_MOD.ExtractedLink("CL", 6, "ib-leaf04", "sw1p2", "", "", "", "ib-spine01", "sw1p5", "", "", ""),
        ]
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            IB_MOD.validate_links(links)
        self.assertIn("1 links: ib-leaf[01-03]", out_buf.getvalue())

        # 2) build_cvt (:1318) compresses absent switches/UFMs in stderr warning
        day0 = self.tmp / "DAY0-Prepare"
        proj = day0 / "comp-proj"
        rules = proj / "p2p-rules"
        out = proj / "99-output-p2p"
        rules.mkdir(parents=True)
        out.mkdir(parents=True)
        (rules / "01-inventory.log").write_text("[IB-SW]\n*ib-leaf*\n*ib-spine*\n[ufm]\n*ufm*\n", encoding="utf-8")
        (rules / "02-port-mapping.log").write_text("", encoding="utf-8")
        (rules / "03-splitter.log").write_text("", encoding="utf-8")
        _write_cvt_template_xlsxwriter(
            rules / "cvt-template.xlsx",
            [("SMC_B300_CX8", "1", "mlx5_0", "", "ibp0", "0000:3d:00.0")],
        )
        # Only ib-spine01 is in 02-devices_config.csv; ib-leaf01..03 and ufm01..02 are absent!
        (proj / "02-devices_config.csv").write_text("hostname,type\nib-spine01,ib\n", encoding="utf-8")
        p2p_path = proj / "absent.xlsx"
        _write_xlsx_openpyxl(
            p2p_path,
            [
                (
                    "CL-Links",
                    [
                        ["Name", "Port", "Name", "Port"],
                        ["ib-leaf01", "sw1p1", "ib-spine01", "sw1p1"],
                        ["ib-leaf02", "sw1p1", "ib-spine01", "sw1p2"],
                        ["ib-leaf03", "sw1p1", "ib-spine01", "sw1p3"],
                        ["ufm01", "ib0", "ib-spine01", "sw1p4"],
                        ["ufm02", "ib0", "ib-spine01", "sw1p5"],
                    ],
                )
            ],
        )
        (proj / "p2p.xlsx").symlink_to("absent.xlsx")
        (self.tmp / "ztp/tools").mkdir(parents=True, exist_ok=True)
        (self.tmp / "ztp/tools/topology_rules.py").write_bytes(
            (ROOT / "ztp/tools/topology_rules.py").read_bytes()
        )

        err_buf = io.StringIO()
        with mock.patch.object(IB_MOD, "REPOSITORY_ROOT", self.tmp), mock.patch.object(
            IB_MOD, "CONFIG_ROOT", self.tmp / "ztp/config"
        ), redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
            IB_MOD.build_cvt(
                Namespace(
                    project=str(proj),
                    output=None,
                    fabric_id="",
                    inventory=None,
                    port_map=None,
                    splitter=None,
                    cvt_template=None,
                    devices=None,
                    report_only_inventory_hints=True,
                    expect_p2p_sha256=None,
                    expect_inventory_sha256=None,
                )
            )
        self.assertIn(
            "WARNING: 5 switch/UFM name(s) in the P2P are not in 02-devices_config.csv: ib-leaf[01-03], ufm[01-02]",
            err_buf.getvalue(),
        )


class DualRenderMultiScriptWorkflowTests(unittest.TestCase):
    def test_single_dual_fabric_workbook_renders_eth_dot_air_and_ib_cvt_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2a2-dual-") as tmp_dir:
            root = Path(tmp_dir).resolve()
            eth_p2p_dir = root / "ztp/config/cumulus/template/P2P"
            eth_p2p_dir.mkdir(parents=True)
            (root / "ztp/tools").mkdir(parents=True)
            (root / "ztp/tools/topology_rules.py").write_bytes(
                (ROOT / "ztp/tools/topology_rules.py").read_bytes()
            )

            project = root / "DAY0-Prepare/dual-site"
            rules = project / "p2p-rules"
            output = project / "99-output-p2p"
            rules.mkdir(parents=True)
            output.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("dual-site")

            (rules / "01-inventory.log").write_text(
                "[Eth-SW]\n*stor-leaf*\n*tor*\n*oob-leaf*\n\n"
                "[IB-SW]\n*ib-leaf*\n\n"
                "[SMC-B300]\n*hgx*\n",
                encoding="utf-8",
            )
            (rules / "02-port-mapping.log").write_text(
                "[Eth-SW]\n1to1#,swp#\n\n[IB-SW]\n1to1#,sw#p1\n",
                encoding="utf-8",
            )
            (rules / "03-splitter.log").write_text("", encoding="utf-8")
            (rules / "lldpq-template.dot").write_text("/* dual workflow */\n", encoding="utf-8")
            (rules / "air-template-no-oob.json").write_text(
                json.dumps(_air_oob_template()), encoding="utf-8"
            )
            _write_cvt_template_xlsxwriter(
                rules / "cvt-template.xlsx",
                [
                    ("SMC_B300_CX8", "1", "mlx5_0", "", "ibp0", "10000:01:00.0"),
                    ("SMC_B300_CX8", "2", "mlx5_1", "", "ibp1", "02:00.0"),
                ],
            )
            (project / "02-devices_config.csv").write_text(
                "hostname,type\nstor-leaf01,eth\nrack1-tor1,eth\noob-leaf01,eth\nib-leaf01,ib\n",
                encoding="utf-8",
            )

            workbook = project / "site-design.xlsx"
            wb_sha = _write_xlsx_openpyxl(
                workbook,
                [
                    ("BasicData", [["Device", "SU/POD"], ["stor-leaf01", "SU01"], ["ib-leaf01", "POD02"]]),
                    ("OOB Fabric", [["Visual Architecture Overview"]]),
                    (
                        "TAN-OOB-Links",
                        [
                            ["Source", "", "Dest", ""],
                            ["name", "port", "name", "port"],
                            ["stor-leaf01", "1", "rack1-tor1", "1"],
                            ["oob-leaf01", "2", "demo-ztp-server", "BF-P1"],
                            ["oob-leaf01", "3", "Rack-BCM-01", "P1"],
                            ["oob-leaf01", "4", "Rack-BCM-01", "idrac-bmc"],
                        ],
                    ),
                    (
                        "CL-IB-Links",
                        [
                            ["Name", "Port", "Name", "Port"],
                            ["ib-leaf01", "1", "hgx-01", "HCA1"],
                            ["ib-leaf01", "2", "hgx-01", "HCA2"],
                        ],
                    ),
                ],
            )
            (project / "p2p.xlsx").symlink_to("site-design.xlsx")
            for name in ("01-inventory.log", "02-port-mapping.log"):
                (eth_p2p_dir / name).symlink_to(rules / name)
            (eth_p2p_dir / "p2p.xlsx").symlink_to(project / "p2p.xlsx")
            (eth_p2p_dir / "output-p2p").symlink_to(output, target_is_directory=True)
            (eth_p2p_dir.parent / "02-devices_config.csv").symlink_to(project / "02-devices_config.csv")

            # 1) Run real ETH renderer (b-xlsx_to_dot.py)
            with mock.patch.multiple(
                ETH_MOD,
                SCRIPT_DIR=str(eth_p2p_dir),
                DEFAULT_INV=str(rules / "01-inventory.log"),
                DEFAULT_PORT_MAP=str(rules / "02-port-mapping.log"),
                DEVICES_CONFIG=str(project / "02-devices_config.csv"),
                AIR_JSON_TEMPLATE=str(rules / "air-template-no-oob.json"),
                HTTP_ROOT=root,
                deployment_lock=lambda _r: nullcontext(),
                stop_native_ztp_monitors=mock.Mock(),
            ), mock.patch.object(
                sys, "argv", ["b-xlsx_to_dot.py", "-y", "--project", str(project), "--os-version", "5.18.1"]
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                ETH_MOD.main()

            # 2) Run real IB CVT renderer (p2p-to-validation.py)
            with mock.patch.object(IB_MOD, "REPOSITORY_ROOT", root), mock.patch.object(
                IB_MOD, "CONFIG_ROOT", root / "ztp/config"
            ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                cvt_path, _unk, _mal, _sheets = IB_MOD.convert(
                    Namespace(
                        project=str(project),
                        output=None,
                        fabric_id="DUAL",
                        inventory=None,
                        port_map=None,
                        splitter=None,
                        cvt_template=None,
                        devices=None,
                        report_only_inventory_hints=True,
                        expect_p2p_sha256=wb_sha,
                        expect_inventory_sha256=None,
                    )
                )

            # Verify ETH + AIR outputs
            air_doc = json.loads((output / "p2p-air.json").read_text(encoding="utf-8"))
            air_nodes = air_doc["content"]["nodes"]
            self.assertEqual("generic/ubuntu2404", air_nodes["AIR-Rack-BCM-01"]["os"])
            self.assertIs(False, air_nodes["AIR-Rack-BCM-01"]["oob"])
            self.assertNotIn("labels", air_nodes["AIR-Rack-BCM-01"])
            air_dot_nodes = dict(ETH_MOD._parse_air_dot(output / "site-design-air.dot")[0])
            self.assertEqual("SN5610", air_dot_nodes["AIR-stor-leaf01"]["model"])
            self.assertEqual("SN2201", air_dot_nodes["AIR-rack1-tor1"]["model"])

            # Verify IB CVT + real validate_ib_topology.py acceptance
            iblink = root / "iblinkinfo.log"
            iblink.write_text(
                "Switch: 0x1 MF0;ib-leaf01:MQM9700/U1:\n"
                ' 10 1[  ] ==( 4X 200 Gbps Active / LinkUp )==> 20 1[  ] "hgx-01 mlx5_0"\n'
                ' 10 2[  ] ==( 4X 200 Gbps Active / LinkUp )==> 21 1[  ] "hgx-01 mlx5_1"\n',
                encoding="utf-8",
            )
            val_report = output / "ib-validation.xlsx"
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(IB_VALIDATOR),
                    "--iblinkinfo", str(iblink),
                    "--p2p", str(cvt_path),
                    "--output", str(val_report),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
            self.assertEqual(
                hashlib.sha256(cvt_path.read_bytes()).hexdigest(),
                IB_PROV.read_report_provenance(val_report)["expected_topology_sha256"],
            )


if __name__ == "__main__":
    unittest.main()
