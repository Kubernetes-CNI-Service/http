"""R28-01/02/04. Check planning, observations, statuses and IDs across report boundaries."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import openpyxl

from test_cases.test_v3122_miswire_attribution import ETH_ANALYZER, _load_module, _make_info_file, _write_tar_gz


CATEGORIES = ("Matching", "Loose Matching", "Miswired", "Down", "Unconfirmed", "Undefined")
SHEETS = [label.replace(" ", "_") + "_Links" for label in CATEGORIES]


def records(book, name):
    rows = iter(book[name].values)
    header = next(rows)
    return [dict(zip(header, row)) for row in rows]


class ValidationReportTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="validation-28-")
        self.addCleanup(root.cleanup)
        self.project = Path(root.name).resolve() / "DAY0-Prepare" / "2099-site"
        self.out = self.project / "99-output-p2p"
        self.out.mkdir(parents=True)
        (self.project / "99-output-monitor").mkdir()
        rules = self.project / "p2p-rules"
        rules.mkdir()
        (rules / "01-inventory.log").write_text("[Eth-SW]\nleaf*\nspine*\n[Server]\ngpu*\n")
        (rules / "02-port-mapping.log").write_text("[Eth-SW]\n1to1#,swp#\n")
        self.dot = self.out / "example-lldpq.dot"
        self.hosts = self.project / "04-host-interfaces.csv"
        self.archive = self.project / "20261219-0100-prod.tar.gz"
        self.report = self.out / "20261219-0100-prod-ethernet-topology-validation.xlsx"
        self.payload = self.project / "wire.json"

    def analyze(self, *options):
        proc = subprocess.run([
            sys.executable, "-B", str(ETH_ANALYZER), "--archive", str(self.archive),
            "--dot", str(self.dot), "--project-dir", str(self.project),
            "--output-dir", str(self.out), "--payload-json", str(self.payload), *options,
        ], text=True, capture_output=True, timeout=60)
        self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
        self.assertIn("Generated:", proc.stdout, proc.stdout + proc.stderr)
        return proc.stdout

    def test_six_categories_include_only_unplanned_up_in_undefined(self):
        self.dot.write_text("".join(
            f'"leaf01":"swp{i}" -- "gpu{i}":"eth0"\n' for i in range(1, 9)))
        self.hosts.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "data,gpu2,,eth0,02:00:00:00:00:02,,,,\n"
            "site-import,gpu6,,eth1,02:00:00:00:00:66,,,,\n")
        _write_tar_gz(self.archive, {"leaf01.info": _make_info_file([
            ("swp1", "up", "gpu1", "eth0"),
            ("swp2", "up", "", ""),
            ("swp3", "up", "gpu3", "eth8"),
            ("swp4", "down", "", ""),
            ("swp5", "up", "", ""),
            ("swp6", "up", "gpu6", "02:00:00:00:00:06"),
            ("swp7", "up", "gpu3", "eth0"),
            ("swp99", "up", "", ""),
        ], extra_sections=[("bridge fdb show", "02:00:00:00:00:02 dev swp2 master br_default\n")])})
        stdout = self.analyze()
        expected = [["swp1"], ["swp2"], ["swp3", "swp7"], ["swp4", "swp8"], ["swp5", "swp6"], ["swp99"]]
        doc = json.loads(self.payload.read_text())
        self.assertEqual(8, doc["row_count"])
        book = openpyxl.load_workbook(self.report, read_only=True)
        try:
            self.assertEqual(SHEETS, book.sheetnames[-6:])
            summary = {r["Metric"]: r["Value"] for r in records(book, "Summary")}
            self.assertEqual(9, summary["Classified Rows"])
            self.assertEqual(0, summary["Accounting Check"])
            self.assertEqual("FAIL", summary["Validation Result"])
            for label, sheet, ports in zip(CATEGORIES, SHEETS, expected):
                self.assertRegex(stdout, rf"(?m)^ +{label} +: +{len(ports)}$")
                self.assertEqual(len(ports), summary[label + " Links"])
                self.assertEqual(ports, [r["interface_a"] for r in doc[sheet.lower()]])
                self.assertEqual(ports, [r.get("Interface A", r.get("Interface")) for r in records(book, sheet)])
            p5, p6 = records(book, "Unconfirmed_Links")
            self.assertEqual("NO_LLDP", p5["Status"])
            self.assertEqual(("gpu6", "eth0", "gpu6", "02:00:00:00:00:06", "DOT:6"),
                             tuple(p6[k] for k in ("Expected Device B", "Expected Interface B",
                                                   "A Remote Host", "A Remote Port", "Source Ref")))
            self.assertTrue(p6["Detail"])
        finally:
            book.close()
        with self.hosts.open("a") as stream:
            stream.write("site-import,gpu6,,eth0,02:00:00:00:00:06,,,,\n")
        self.analyze()
        book = openpyxl.load_workbook(self.report, read_only=True)
        try:
            self.assertEqual([p5["ID"]], [r["ID"] for r in records(book, "Unconfirmed_Links")])
            self.assertEqual(p6["ID"], records(book, "Loose_Matching_Links")[1]["ID"])
        finally:
            book.close()


    def test_post_collect_projects_all_planned_rows_once_from_grouped_payload(self):
        post = _load_module("validation28_post", ETH_ANALYZER.parents[2] / "ethernet/monitor/post-collect.py")
        def row(port, status):
            return {"device_a": "leaf", "interface_a": port, "device_b": "gpu",
                    "interface_b": "eth0", "status": status}
        data = {"matching_links": [], "loose_matching_links": [row("swp1", "CONFIRMED_HOST_MAC")],
                "miswired_links": [row("swp2", "WRONG_HOST_MAC")], "down_links": [row("swp3", "DOWN")],
                "missing_links": [row("swp3", "DOWN")], "unconfirmed_links": [row("swp4", "NO_LLDP")],
                "undefined_links": [{"device_a": "leaf", "interface_a": "swp99"}]}
        doc = post._project_lldpq_wire_document(data, 1234.5)
        self.assertEqual(4, doc["row_count"])
        self.assertEqual(["SUCCESS", "FAILED", "FAILED", "WARNING"], [r["status"] for r in doc["rows"]])

    def make_spx(self, reversed_order=False):
        self.inventory = self.project / "02-devices_config.csv"
        self.inventory.write_text("hostname,type\nleaf01,eth\nleaf02,spx_leaf\nspine01,spx_spine\nleaf03,eth_spx\n")
        self.hosts.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "site-import,gpu01,,NIC1,02:00:00:00:01:01,,,,\n"
            "data,gpu02,,NIC1,02:00:00:00:02:01,,,,\n")
        pairs = [("leaf01", "swp1", "leaf02", "eth0"),
                 ("leaf02", "swp1", "spine01", "swp8"),
                 ("leaf02", "swp2", "gpu01", "NIC1"),
                 ("leaf03", "swp8", "gpu01", "LOM")]
        self.dot.write_text("".join(
            f'"{z}":"{zp}" -- "{a}":"{ap}"\n' if reversed_order else f'"{a}":"{ap}" -- "{z}":"{zp}"\n'
            for a, ap, z, zp in pairs))
        return pairs

    def test_spx_sheet_is_included_before_network_assignment(self):
        from ztp.tools import p2p_standardize
        converter = _load_module("spx_dot28", ETH_ANALYZER.parents[2] /
                                 "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py")
        pairs = self.make_spx()
        self.inventory.write_text("hostname,type,bond_ports\nleaf02,spx_leaf,bond1s1\nspine01,spx_spine,bond2s0\n")
        self.assertEqual({"leaf02": {"1": {1}}, "spine01": {"2": {0}}},
                         converter._extract_csv_breakout_subports(self.inventory))
        from tools import topology_refresh
        from types import SimpleNamespace
        ctx = SimpleNamespace(devices=[SimpleNamespace(type=t) for t in ("spx_leaf", "air")])
        self.assertEqual(("all", ("prod", "air")), topology_refresh._resolve_effective_scope("auto", ctx, None))
        for sheets in ({"SPX": pairs}, {"SPX CL": pairs}, {"TAN": pairs[:1], "SPX Fabric": pairs[1:3], "OOB": pairs[3:]}):
            book = openpyxl.Workbook()
            book.remove(book.active)
            for name, rows in sheets.items():
                sheet = book.create_sheet(name)
                sheet.append(["Source", "", "Dest", ""])
                sheet.append(["Name", "Port", "Name", "Port"])
                for row in rows:
                    sheet.append(row)
            path = self.project / "p2p.xlsx"
            book.save(path)
            book.close()
            self.assertEqual(list(sheets), list(converter._scanned_xlsx_sheets(path)))
            self.assertEqual((True, False, list(sheets)), topology_refresh._inspect_workbook_sheet_kinds(path))
            model = p2p_standardize.standardize_p2p_workbook(path, sheet_scope="eth")
            self.assertEqual(4, len(model.links))

    def test_networks_split_plan_not_observations_and_invalidate_on_inventory_change(self):
        analyzer = _load_module("validation28_spx", ETH_ANALYZER)
        from tools.project_contract import compute_eth_validation_provenance
        for reverse in (False, True):
            self.make_spx(reverse)
            _write_tar_gz(self.archive, {
                "leaf01.info": _make_info_file([("swp1", "up", "leaf02", "eth0")]),
                "leaf03.info": _make_info_file([("swp8", "up", "gpu01", "LOM")]),
                "leaf02.info": _make_info_file([("eth0", "up", "leaf01", "swp1"),
                                                ("swp1", "up", "spine01", "swp8"),
                                                ("swp2", "up", "gpu02", "NIC1"),
                                                ("swp7", "up", "", "")]),
                "spine01.info": _make_info_file([("swp8", "up", "leaf02", "swp1")]),
            })
            self.assertEqual({"swp1", "swp2"}, analyzer.network_plan_ports(self.project, self.dot, "spx")["leaf02"])
            self.assertEqual({"swp1"}, analyzer.network_plan_ports(self.project, self.dot, "eth")["leaf01"])
            digests = {}
            for net, name in (("eth", "ethernet"), ("spx", "spx")):
                self.analyze("--network", net)
                data = json.loads(self.payload.read_text())
                self.assertEqual(net, data["metadata"]["network"])
                self.assertEqual(2, data["row_count"])
                report = self.out / f"20261219-0100-prod-{name}-topology-validation.xlsx"
                props = analyzer.read_eth_report_provenance(report)
                self.assertEqual(net, props["lldp_prov_network"])
                digests[net] = props["lldp_prov_rules_sha256"]
                book = openpyxl.load_workbook(report, read_only=True)
                try:
                    self.assertEqual(SHEETS, book.sheetnames[-6:])
                    self.assertEqual(2, len(records(book, "P2P_Link_Table")))
                    if net == "eth":
                        self.assertEqual(["leaf01", "leaf03"], [r["Device A"] for r in records(book, "Matching_Links")])
                        self.assertFalse(records(book, "Undefined_Links"))
                    else:
                        self.assertEqual(1, len(records(book, "Matching_Links")))
                        wrong, = records(book, "Miswired_Links")
                        self.assertEqual(("gpu01", "gpu02"), (wrong["Expected Device B"], wrong["A Remote Host"]))
                        self.assertEqual(["swp7"], [r["Interface"] for r in records(book, "Undefined_Links")])
                finally:
                    book.close()
            self.assertNotEqual(digests["eth"], digests["spx"])
            self.inventory.write_text(self.inventory.read_text().replace("leaf03,eth_spx", "leaf03,spx"))
            for net, count in (("eth", 1), ("spx", 3)):
                self.assertNotIn("[SKIPPED]", self.analyze("--network", net))
                self.assertEqual(count, json.loads(self.payload.read_text())["row_count"])
                prov = compute_eth_validation_provenance(project_dir=self.project, network=net)
                self.assertNotEqual(digests[net], prov["report_properties"]["lldp_prov_rules_sha256"])

    def test_spx_incomplete_host_plan_is_distinct_from_missing_planning(self):
        self.make_spx()
        _write_tar_gz(self.archive, {"leaf02.info": _make_info_file([("swp2", "up", "", "")])})
        self.analyze("--network", "spx")
        data = json.loads(self.payload.read_text())
        self.assertEqual(["swp2"], [r["interface_a"] for r in data["unconfirmed_links"]])
        self.assertEqual(1, len(data["down_links"]))
        _write_tar_gz(self.archive, {"leaf02.info": _make_info_file([("swp2", "up", "gpu01", "02:00:00:00:01:01")])})
        self.analyze("--network", "spx")
        data = json.loads(self.payload.read_text())
        self.assertEqual(["swp2"], [r["interface_a"] for r in data["loose_matching_links"]])
        self.dot.write_text('"mystery01":"swp7" -- "gpu01":"NIC1"\n')
        analyzer = _load_module("validation28_ambiguous", ETH_ANALYZER)
        with self.assertRaisesRegex(ValueError, "mystery01.*gpu01"):
            analyzer.network_plan_ports(self.project, self.dot, "spx")
        self.dot.write_text('"leaf01":"swp1" -- "leaf02":"eth0"\n')
        proc = subprocess.run([sys.executable, "-B", str(ETH_ANALYZER), "--network", "spx",
                               "--archive", str(self.archive), "--dot", str(self.dot),
                               "--project-dir", str(self.project)], text=True, capture_output=True, timeout=60)
        self.assertEqual(2, proc.returncode)
        self.assertIn("no SPX planned links", proc.stderr)

    def test_spx_ledger_extends_legacy_without_reassigning_ids(self):
        from monitor.tools import link_id_ledger as ledger
        path = self.project / "99-output-monitor/link-id-ledger.json"
        key = ledger.canonical_link_key("eth", "leaf", "swp1", "server", "eth0")
        path.write_text(json.dumps({"schema": ledger.LEDGER_SCHEMA, "next_seq": {"eth": 100002, "ib": 200001},
                                    "links": {"eth": {key: "100001"}, "ib": {}}}))
        spx_key = ledger.canonical_link_key("spx", "leaf", "swp1", "server", "eth0")
        first = ledger.assign_link_ids("spx", [spx_key], monitor_dir=path.parent)
        self.assertNotEqual("100001", first[spx_key])
        self.assertEqual("100001", ledger.assign_link_ids("eth", [key], monitor_dir=path.parent)[key])
        self.assertEqual(first, ledger.assign_link_ids("spx", [spx_key], monitor_dir=path.parent))

    def test_refresh_routes_separate_real_archives_and_post_collect_receipts(self):
        from types import SimpleNamespace
        from monitor.tools import alias_extractor
        from tools import topology_refresh

        self.make_spx()
        root = self.project / "99-output-monitor"
        eth = root / "ethernet/eth-info" / self.archive.name
        spx = root / "spectrumX/spx-info" / self.archive.name
        _write_tar_gz(eth, {"leaf01.info": _make_info_file([("swp1", "up", "leaf02", "eth0")]),
                            "leaf03.info": _make_info_file([("swp8", "up", "gpu01", "LOM")])})
        _write_tar_gz(spx, {"leaf02.info": _make_info_file([("swp1", "up", "spine01", "swp8"),
                                                         ("swp2", "up", "", "")]),
                            "spine01.info": _make_info_file([("swp8", "up", "leaf02", "swp1")])})
        for net, archive in (("eth", eth), ("spx", spx)):
            self.assertEqual((True, "ok"), alias_extractor.is_complete_eth_snapshot(
                archive, devices_csv_path=self.inventory, network=net))
        kwargs = {"ctx": SimpleNamespace(project_dir=self.project), "http_root": ETH_ANALYZER.parents[2],
                  "target_envs": ["prod"]}
        targets, dirs = topology_refresh._discover_validation_targets(**kwargs)
        self.assertEqual([("prod", spx)], targets["spx"])
        self.assertEqual([("prod", eth)], targets["eth"])
        reports = topology_refresh._refresh_local_validation_reports(**kwargs)
        for net, report_label in (("eth", "ethernet"), ("spx", "spx")):
            path = Path(reports[net][0]["latest_b"])
            self.assertEqual(dirs[net], path.parent)
            doc = json.loads(path.read_text())
            self.assertEqual("verified", doc["verified_state"], doc["unverified_reason"])
            self.assertEqual(f"{net}-post-collect-b-v1", doc["schema"])
            self.assertTrue(doc["report"]["name"].endswith(f"-{report_label}-topology-validation.xlsx"))
            payload = json.loads(Path(doc["payload"]["path"]).read_text())
            self.assertEqual(net, payload["metadata"]["network"])
            self.assertEqual(2, payload["row_count"])
            self.assertEqual(1 if net == "spx" else 0, len(payload["unconfirmed_links"]))
