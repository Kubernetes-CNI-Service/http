"""v3.1.28 report, browser and server projection contracts."""
import json
import tempfile
import unittest
from pathlib import Path

from test_cases.test_v3116_wt3d2_monitor_html import _write_minimal_xlsx
from test_cases import test_v3125_viewport_sort_filter_export as ui

page = ui.PAGE_MOD
store = page.domain_bundle_store
CLASSES = ("Matching", "Loose_Matching", "Miswired", "Down", "Unconfirmed", "Undefined")


def make_report(directory, network, *, legacy=False, empty=False):
    path = directory / ("20261231-0041-prod-" + network + "-topology-validation.xlsx")
    sheets = []
    status = "PENDING_HOST_OS" if network == "infiniband" else "NO_LLDP"
    for category in CLASSES:
        if legacy and category == "Unconfirmed":
            continue
        rows = [["ID", "SrcDevice", "SrcPort", "Status", "Expected_DstDevice", "Expected_DstPort",
                 "Actual_DstDevice", "Actual_DstPort", "Reason", "Source-Ref"]]
        if category == "Unconfirmed" or (legacy and category == "Undefined"):
            if not empty:
                rows.append(["209510", "leaf1", "swp1", status, "gpu1", "NIC1", "scout", "eth0",
                             "Registration missing", "TAN!42"])
        elif category == "Undefined":
            rows.append(["209511", "leaf1", "swp9", "UP", "", "", "spare", "eth1", "Not planned", ""])
        sheets.append((category + "_Links", rows))
    _write_minimal_xlsx(path, sheets)
    return page.load_topology_validation(directory, network, "prod")


def make_bundle(report, dom, network):
    return store.build_validation_domain_bundle_v1(
        dom, report, project="test", scope="prod", network=network,
        row_env_fn=page.topology_row_environment, row_sort_key_fn=page.air_first_row_key, ascii_fn=str)


class ValidationPages(unittest.TestCase):
    def test_six_class_workbooks_preserve_evidence_and_legacy_does_not_reclassify(self):
        for network, dom, tab in (("ethernet", "eth_val", "etop"), ("infiniband", "ib_val", "itop"), ("spx", "spx_val", "spx_val")):
            with self.subTest(network=network), tempfile.TemporaryDirectory() as tmp:
                report = make_report(Path(tmp), network)
                self.assertEqual(tuple(report["counts"]), CLASSES)
                self.assertEqual(list(report["counts"].values()), [0, 0, 0, 0, 1, 1])
                self.assertEqual(report["result"], "FAIL")
                panel = page.render_topology_panel(report, tab, network)
                self.assertIn('data-total="unconfirmed">Unconfirmed 1', panel)
                self.assertIn('<option value="unconfirmed">', panel)
                self.assertIn(f'data-bundle-domain="{dom}"', panel)
                if network == "spx":
                    self.assertIn('data-deferred-bundle="1"', panel)
                    self.assertNotIn("Registration missing", panel)
                else:
                    self.assertIn('data-category="unconfirmed"', panel)
                    self.assertIn("Registration missing", panel)
                bundle, metrics = make_bundle(report, dom, network)
                self.assertEqual((bundle["rows"]["count"], metrics["attention"]), (2, 2))
                if network == "infiniband":
                    self.assertEqual(report["ib_denominators"]["non_matching_rows"], 2)
                cells = [bundle["strings"][i] for i in bundle["rows"]["cells_s"][0]]
                self.assertIn("Registration missing", cells[bundle["headers"].index("Detail")])
                for value in ("209510", "gpu1", "NIC1", "scout", "eth0", "TAN!42"):
                    self.assertIn(value, cells)
                self.assertIn("PENDING_HOST_OS" if network == "infiniband" else "NO_LLDP",
                              cells[bundle["headers"].index("Detail")])
                empty = make_report(Path(tmp), network, empty=True)
                self.assertEqual(empty["counts"]["Unconfirmed"], 0)
                old = make_report(Path(tmp), network, legacy=True)
                self.assertNotIn("Unconfirmed", old["counts"])
                self.assertEqual(old["counts"]["Undefined"], 1)
                self.assertNotIn('data-total="unconfirmed"', page.render_topology_panel(old, tab, network))


class BrowserPages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, _, _, _, html = ui._build_full_9domain_artifacts()
        cls.prelude = "\n".join((ui._node_dom_prelude(), "const HTML_DOC="+json.dumps(html)+";",
                                 "global.window.location.protocol='file:';global.window.location.hash='#ztp';",
                                 "mountRenderedHtmlSkeleton(HTML_DOC);", ui._extract_last_script(html)))

    def run_page(self, actions):
        return ui._run_node_json(self.prelude + "\n" + actions +
                                 "\nconsole.log(JSON.stringify(result)); process.exit(0);")

    def test_pending_is_expanded_filtered_and_exported_as_attention(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle, _ = make_bundle(make_report(Path(tmp), "ethernet"), "eth_val", "ethernet")
        result = self.run_page("const report="+json.dumps(bundle)+""";
RefreshCoordinator.injectDecodedBundleForTest("eth_val", "a".repeat(64), report);
const prefix="etop-topo", categories=()=>getTopologyDisplayPlan(prefix).matchedRows.map(r=>r.categorySlug);
const result={all:categories(),attention:buildTopologyCsvText(prefix,'attention')};
document.getElementById(prefix+'-category').value="unconfirmed";
result.filtered=categories();
result.current=buildTopologyCsvText(prefix,'current');
""")
        self.assertEqual(result["all"], ["unconfirmed", "undefined"])
        self.assertEqual(result["filtered"], ["unconfirmed"])
        self.assertIn("209510", result["attention"])
        self.assertIn("209510", result["current"])
        self.assertNotIn("209511", result["current"])

    def test_network_routes_credentials_and_isolated_filters(self):
        result = self.run_page(r"""
const routes=['#spx','#eth_spx','#spx-val','#spx-link'].map(h=>{window.location.hash=h;return tabFromLocation()});
const calls=[];
postAutoScheduleAction=(action,extra)=>{calls.push([action,extra]);return new Promise(()=>{})};
const el = id=>document.getElementById(id);
el('auto-cat-config').checked=true;
el('auto-interval-config').value='12';
el('auto-pw-eth').value='one'; el('auto-pw-spx').value='two';
submitAutoScheduleDialog({preventDefault(){}});
el('auto-cat-config').checked=false; el('auto-cat-device').checked=true;
el('auto-interval-device').value='1'; el('auto-pw-spx').value='no-device-secret';
submitAutoScheduleDialog({preventDefault(){}});
el('auto-pw-eth').value='keep'; el('auto-pw-spx').value='clear';
requestAutoScheduleClearPasswords('spx');
const drafts=[el('auto-pw-eth').value,el('auto-pw-spx').value];
requestAutoScheduleClearPasswords();
el('yaml-backup-pw-eth').value='one'; el('yaml-backup-pw-spx').value='two';
switchTab('spx'); el('spx-search').value='old-network';
switchTab('spx_link'); el('spx_link-search').value='new-network';
const counts=getTopologyDisplayPlan('spx_val-topo').matchedRows.length;
const result={routes,calls,drafts,tabs:TAB_NAMES,pw:consumeYamlBackupPlatformInputs(),counts,
  searches:[el('spx-search').value,el('spx_link-search').value],domains:_TAB_TO_BUNDLE_DOMAIN};
""")
        self.assertEqual(result["tabs"], ["ztp","eth","etop","spx","spx_val","spx_link","itop","ibl","nvl","p2p","air"])
        self.assertEqual(result["routes"], ["spx", "spx", "spx_val", "spx_link"])
        self.assertEqual(result["domains"]["spx_link"], "spx_link")
        self.assertEqual(result["domains"]["spx_val"], "spx_val")
        self.assertEqual(result["searches"], ["old-network", "new-network"])
        self.assertEqual(result["pw"], {"eth_password":"one","spx_password":"two"})
        self.assertEqual(result["drafts"], ["keep", ""])
        calls = result["calls"]
        self.assertEqual(calls[0][1]["spx_password"], "two")
        self.assertEqual(calls[0][1]["eth_password"], "one")
        self.assertNotIn("spx_password", calls[1][1])
        self.assertEqual(calls[2][1]["platforms"], ["spx"])
        self.assertEqual(calls[3][1]["platforms"], ["eth", "spx", "ib", "nvl"])

    def test_ubuntu_archives_to_published_rows_and_refresh(self):
        from datetime import timezone
        from test_cases import test_v3128_collection as samples
        from test_cases.test_monitor_switch_status_view_workflow import write_project, generate_page

        status = samples.module("v3128_page_status", "monitor/issue-tracker/switch-status.py")
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "project"
            project.mkdir()
            write_project(project, [("bcm01", "server_bcm", ""), ("minerva01", "server_minerva", "")])
            output = project / "99-output-monitor"
            paths = {"BCM_STATUS_DIR": output / "ethernet/bcm-status",
                     "MINERVA_STATUS_DIR": output / "spectrumX/minerva-status"}
            inventory = page._read_full_inventory_rows(project / "02-devices_config.csv")
            previous = {}
            for healthy in (True, False):
                for kind in ("bcm", "minerva"):
                    host = kind+"01"
                    text = samples.snapshot(host, kind.upper())
                    if kind == "bcm":
                        text += (samples.FIX / "bcm-active.info.txt").read_text()
                        text += samples.section("cmsh -c 'device;list'", (samples.FIX / "cmsh-device-list-2312.txt").read_text())
                    file = samples.archive(project, {host: text}) if healthy or kind == "bcm" else None
                    issue, history = status.build_bundle(page, kind, inventory=inventory, planned=None, archive=file,
                                                         zone=timezone.utc, previous_history=previous.get(kind))
                    previous[kind] = history
                    path = paths[kind.upper()+"_STATUS_DIR"]
                    path.mkdir(parents=True, exist_ok=True)
                    (path / f"{kind}-device-status.json").write_text(json.dumps(history))
                    issues = path.parent / "issue-tracker"
                    issues.mkdir(exist_ok=True)
                    (issues / f"{kind}-switch-status.json").write_text(json.dumps(issue))
                html = generate_page(self, page, project, **paths)
                self.assertIn('<tbody id="spx_link-tbody"></tbody>', html)
                self.assertIn('id="spx_link-notice" class="link-notice">SPX not configured', html)
                self.assertIn('data-group="production-spx" data-cat="minerva"', html)
                self.assertIn('data-group="production-eth" data-cat="bcm"', html)
                self.assertIn("583/1189/*", html)
                self.assertIn("SPX: <strong>1</strong>", html)
                summary = json.loads((project / "monitor/data/summary.json").read_text())
                info = summary["domains"]["switch_status"]
                raw = (project / "monitor" / info["bundle"]).read_bytes()
                data = store.decode_mdb1_bundle(raw, expected_content_sha256=info["content_sha256"])
                self.assertEqual(data["devices"]["count"], 2)
                result = self.run_page("const incoming=" + json.dumps(data) + r""";
const shadow = document.createElement('tbody');
const fig=document.createElement('figure');
fig.setAttribute("class","pie"); fig.setAttribute("data-group","production-spx");
fig.setAttribute("data-cat","minerva"); fig.setAttribute("data-label","SPX | Minerva");
fig.innerHTML='<figcaption></figcaption><svg class="pie-svg"><g></g><text class="pie-total"></text></svg><div class="pie-legend"></div>';
document.body.appendChild(fig);
_populateSwitchShadowFromBundle(incoming, shadow);
const result = {offline:fig.dataset.offline,html:shadow.innerHTML, rows:incoming.table_rows_s.map(r=>r.map(i=>incoming.strings[i]))};
""")
                self.assertEqual(result["offline"], "0" if healthy else "1")
                self.assertIn("gb300pod2 569/594", result["html"])
                self.assertIn("BCM: 11.32.0<br>Ubuntu: 24.04", result["html"])
                self.assertIn("enp8s0", result["html"])
                self.assertIn("1/-/2", result["rows"][0][16])
                self.assertEqual(result["rows"][0][17], "583/1189/*")
                self.assertEqual(result["rows"][1][0], "Production / SPX / Minerva")
                self.assertIn("OK | " if healthy else "Offline | Last OK", result["rows"][1][-1])


def server(kind="bcm"):
    host = kind + "01"
    snapshot = {"health": "OK", "version": "Ubuntu: 24.04", "kernel_version": "6.8.0",
                "interfaces_up": 2, "interfaces_total": 3, "server_interface_details": ["eno1 UP"]}
    if kind == "bcm":
        snapshot.update(version="BCM: 11.32.0\nUbuntu: 24.04", ha_summary="Passive / OK", ha_ok=True,
                        managed_nodes={"up": 583, "total": 1189, "categories": {"gb300": {"up": 14, "total": 594}}})
    doc = {"devices": [{"hostname": host, "collected": True, "last_success_at": "2026-12-31T12:00:00Z",
                        "last_known_snapshot": snapshot}]}
    return page.project_status_document_devices(doc, [{"hostname": host, "type": "server_"+kind}], kind=kind)[0]


class UbuntuPages(unittest.TestCase):
    def test_bcm_columns_are_independent_and_ha_failure_is_actionable(self):
        sw = server()
        self.assertEqual(page.switch_status_subclass(sw), ("bcm", "BCM"))
        targets = {"eth": {"sw": "5.18.3"}}
        self.assertFalse(page._switch_alerts(sw, "eth", targets, {}))
        for up, nodes in ((2, "583/1189/*"), (3, "583/1189/*"), (3, "2/4/*"), (3, "0/0/*"), (3, "N/A")):
            sw["interfaces_up"] = up
            if nodes == "N/A":
                sw.update(managed_nodes=None, managed_nodes_error="cmsh failed")
            elif nodes != "583/1189/*":
                sw["managed_nodes"] = dict(up=int(nodes[0]), total=int(nodes[2]), categories={})
            row = page.format_switch_xlsx_row(sw, category_label="BCM", family="eth")
            self.assertEqual(row[4], "BCM: 11.32.0\nUbuntu: 24.04")
            self.assertEqual(row[16:19], [f"{up}/-/3", nodes, "Passive / OK"])
            html = page.render_sw_list_row(sw, "eth", targets, {})
            self.assertIn("eno1 UP", html)
            self.assertIn("6.8.0", html)
            self.assertIn("BCM: 11.32.0<br>Ubuntu: 24.04", html)
            if nodes == "583/1189/*":
                self.assertIn("Managed Nodes", html)
                self.assertIn("gb300 14/594", html)
            if nodes == "N/A":
                self.assertIn("cmsh failed", html)
        sw.update(ha_summary="Passive / FAILED", ha_ok=False)
        self.assertEqual(set(page._switch_alerts(sw, "eth", targets, {})), {"bond"})

    def test_minerva_only_no_switch_checks(self):
        sw = server("minerva")
        self.assertEqual(page.switch_status_placement(sw)["family"], "spx")
        self.assertEqual(page.switch_status_subclass(sw)[1], "Minerva")
        row = page.format_switch_xlsx_row(sw, category_label="Minerva", family="spx")
        self.assertEqual(row[16:19], ["2/-/3", "N/A", "N/A"])
        self.assertFalse(page._switch_alerts(sw, "spx", {"spx":{"sw":"5.19.0"}}, {}))


class IndependentSpx(unittest.TestCase):
    def test_inventory_group_versions_and_roles(self):
        entries = [("fabric-spine01", "spx_leaf"), ("fabric-leaf01", "spx_spine"),
                   ("fabric-lf02.site", "spx"), ("fabric-sp02.site", "spx"), ("fabric-sw03.leaf.site", "spx"),
                   ("ns-leaf01", "eth_spx"), ("oob-leaf01", "eth")]
        inv = [dict(hostname=h, type=t, template="mini") for h, t in entries]
        eth = page.project_status_document_devices(None, inv, kind="eth")
        compute = page.project_status_document_devices(None, inv, kind="spx")
        self.assertEqual([len(eth),len(compute)], [2,5])
        self.assertEqual({s["hostname"]:page.switch_status_subclass(s)[1] for s in compute}, {
            "fabric-spine01":"Leaf", "fabric-leaf01":"Spine", "fabric-lf02.site":"Leaf",
            "fabric-sp02.site":"Spine", "fabric-sw03.leaf.site":"Unassigned"})
        self.assertEqual({page.switch_status_subclass(s)[1] for s in eth}, {"Ungrouped", "Eth_SPX"})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "01-global.yaml"
            path.write_text("switches:\n  - eth: {version: 5.18.3}\n  - spx: {version: 5.19.0}\n")
            targets = page.load_version_targets(path)
        self.assertEqual(targets["spx"]["sw"], "5.19.0")
        for sw in eth + compute:
            sw.update(health="ok", availability_state="Online", version="5.18.3" if sw in eth or "lf02" in sw["hostname"] else "5.19.0")
        facts = []
        payload = page.build_switch_xlsx_payload({"production":eth + [server()]}, [], [],
            spx_devices=compute + [server("minerva")], row_facts=facts, version_targets=targets)
        self.assertEqual(len(payload["rows"]), 9)
        self.assertEqual([r[1] for r, f in zip(payload["rows"], facts) if f["comparison"]["diff"]], ["fabric-lf02.site"])
        self.assertEqual(payload["rows"][0][0], "Production / Ethernet / BCM")
        self.assertEqual(payload["rows"][3][0], "Production / SPX / Minerva")

    def test_history_separated_before_comparison_and_current_batch_wins(self):
        from unittest.mock import patch
        from datetime import timezone
        header = "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Oper-Status\n"
        with tempfile.TemporaryDirectory() as tmp, patch.object(page, "DISPLAY_TZ", timezone.utc), patch.object(page, "LOG_FILE", Path(tmp)/"gen.log"):
            for domain, host, other in (("spx", "ns1", "fabric1"), ("spx_link", "fabric1", "ns1")):
                root = Path(tmp)/domain
                hist = root / "history"
                hist.mkdir(parents=True)
                (hist/"20261231-0000.csv").write_text(header+f"{host},swp1,0,10,0,up\n{other},swp1,0,99,9,down\n")
                (hist/"20261231-0100.csv").write_text(header+f"{host},swp1,0,90,20,down\n")
                (root/"20261231-0100.csv").write_text(header+f"{host},swp1,0,12,0,up\n{other},swp2,0,10,4,up\n")
                (root/"20270115-0100.csv").write_text(header+f"{other},swp3,0,10,6,up\n")
                def read(hosts):
                    return page._load_link_domain_section(root, domain=domain, log_tag="Test", empty_dir_label=domain,
                        max_snaps=240, diff_hours=[1], watch_fields=["Effective-Error"], expected_inventory_hosts=hosts)
                _, body, _, _, count, meta = read([host])
                self.assertEqual(count, 2)
                self.assertEqual(meta["total_ports"], 1)
                bundle, _ = store.build_link_domain_bundle_v1(domain, meta, project="demo", scope="prod")
                self.assertEqual(bundle["snapshot_count"], 2)
                self.assertEqual(bundle["snapshot_at"], "2026-12-31 01:00")
                self.assertIn(">+2<",body)
                self.assertIn(host, page.export_link_csv_text(meta))
                self.assertNotIn(other, page.export_link_csv_text(meta))
                self.assertIsNone(read([])[-1])

    def test_real_split_plans_reports_and_inventory_reassignment(self):
        from test_cases.test_v3128_validation import ValidationReportTests, _write_tar_gz, _make_info_file
        import hashlib

        case = ValidationReportTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.make_spx()
        book = case.project / "p2p.xlsx"
        book.write_bytes(b"bound plan")
        case.dot = case.dot.rename(case.out / "p2p-lldpq.dot")
        rules = case.project / "p2p-rules"
        sidecar = {"schema_version":1, "source_workbook":book.name, "profiles":[]}
        for name, path in (("workbook", book), ("lldpq", case.dot), ("inventory", rules / "01-inventory.log"),
                           ("port_mapping", rules / "02-port-mapping.log")):
            sidecar[name+"_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        (case.out / "p2p-splitter-profiles.json").write_text(json.dumps(sidecar))
        plans = page.load_planned_ports(case.out, book)
        self.assertEqual(plans["spx"]["ports"]["leaf02"], ["swp1", "swp2"])
        self.assertEqual(plans["spx"]["ports"]["spine01"], ["swp8"])
        self.assertNotIn("leaf02", plans["eth"]["ports"])
        self.assertEqual(plans["eth"]["ports"]["leaf01"], ["swp1"])
        _write_tar_gz(case.archive, {
            "leaf01.info": _make_info_file([("swp1", "up", "leaf02", "eth0")]),
            "leaf03.info": _make_info_file([("swp8", "up", "gpu01", "LOM")]),
            "leaf02.info": _make_info_file([("swp1", "up", "spine01", "swp8"), ("swp2", "up", "", "")]),
            "spine01.info": _make_info_file([("swp8", "up", "leaf02", "swp1")]),
        })
        for network in ("eth", "spx"):
            case.analyze("--network", network)
        other = case.out / "20261219-0100-prod-spx-topology-validation.xlsx"
        (case.out / "20261219-0200-prod-spx-topology-validation.xlsx").write_bytes(case.report.read_bytes())
        report = page.load_topology_validation(case.out, "spx", "prod")
        self.assertIn(other.name, report["source"])
        self.assertEqual(report["counts"]["Unconfirmed"], 1)
        self.assertEqual(page.load_topology_validation(case.out, "ethernet", "prod")["counts"]["Matching"], 2)
        case.inventory.write_text(case.inventory.read_text().replace("leaf03,eth_spx", "leaf03,spx_leaf"))
        for network in ("ethernet", "spx"):
            self.assertIsNone(page.load_topology_validation(case.out, network, "prod")["path"])

        # A project without a separate SPX fabric still plans the BCM host's Linux NICs.
        case.inventory.write_text("hostname,type\nleaf01,eth\nbcm01,server_bcm\n")
        case.dot.write_text('"leaf01":"swp1" -- "bcm01":"eno1"\n')
        sidecar["lldpq_sha256"] = hashlib.sha256(case.dot.read_bytes()).hexdigest()
        (case.out / "p2p-splitter-profiles.json").write_text(json.dumps(sidecar))
        plans = page.load_planned_ports(case.out, book)
        self.assertEqual(page.planned_ports_for(server(), "eth", plans)[0], 1)


class DocumentationTests(unittest.TestCase):
    def test_operator_views_link_to_all_six_new_script_references(self):
        import re
        root = Path(__file__).resolve().parents[1]
        manual = (root/"user-manual.html").read_text()
        catalog = (root/"docs/scripts/README.md").read_text()
        sections = re.split(r"^## [0-9]+\. ", catalog, flags=re.M)[1:]
        self.assertEqual(len(sections), 10)
        for section in sections:
            prefix, size = re.match(r"`([^`]+)`.*（([0-9]+) 篇）", section).groups()
            rows = re.findall(r"^\| `([^`]+)` \|", section, re.M)
            self.assertEqual(len(rows), int(size), prefix)
            self.assertTrue(all(row.startswith(prefix) for row in rows), prefix)
        for script in ("ethernet/monitor/bcm-info.sh", "spectrumX/monitor/minerva-info.sh",
                       "spectrumX/monitor/sw-info.sh", "spectrumX/monitor/sw-link.sh",
                       "spectrumX/monitor/cron.sh", "spectrumX/monitor/post-collect.py"):
            rel = str(Path(script).with_suffix(".md"))
            detail = "docs/scripts/" + rel
            self.assertEqual(manual.count(f'data-script-reference="{script}"'), 1)
            self.assertIn(f"]({rel})", catalog)
            for name in ("user-manual.html", "index.html", "architecture-flow.md"):
                self.assertIn(detail, (root/name).read_text())
            self.assertEqual(re.findall(r"^## (\d+)\.", (root/detail).read_text(), re.M), list("123456"))
        for term in ("#eth_spx", "#spx-val", "#spx-link", "Unconfirmed", "server_minerva", "server_bcm",
                     "spx_leaf", "spx_spine", "--import-network spx"):
            self.assertIn(term, manual)
