"""Small, deterministic regressions for the same page contracts as the external Chrome suite."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from pathlib import Path

from test_cases import test_v3125_viewport_sort_filter_export as ui


class PageContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, _, _, summary, html = ui._build_full_9domain_artifacts()
        cls.prelude = "\n".join((
            ui._node_dom_prelude(), "const HTML_DOC=" + json.dumps(html) + ";",
            "const SUMMARY_DOC=" + json.dumps(summary) + ";",
            "global.window.location.protocol='file:';global.window.location.hash='#ztp';",
            "global.fetch=async()=>{throw Error('unexpected network')};",
            "mountRenderedHtmlSkeleton(HTML_DOC);", ui._extract_last_script(html),
        ))

    def run_page(self, actions):
        return ui._run_node_json(self.prelude + "\n" + actions +
                                 "\nconsole.log(JSON.stringify(result)); process.exit(0);")

    def test_task_progress_and_logs(self):
        data=self.run_page(r"""
const line={phase:'collect',planned:54,succeeded:32,failed_count:1,remaining:21,elapsed_seconds:7,updated_at:'2026-12-30T12:41:09Z',log_path:'/srv/http-ztp/ethernet/monitor/cronjob.log'};
renderSwitchCollectionControl({process_alive:true,state:'collecting',progress:{trigger:'auto',category:'link',networks:{ethernet:line}}});
renderYamlBackupControl({process_alive:true,state:'failed',reason:'source rejected',progress:{trigger:'manual',category:'config',networks:{eth:{...line,log_path:'/srv/http-ztp/monitor/status/yaml-backup.log'}}}});
const result=['switch-task-progress','backup-task-progress'].map(id=>document.getElementById(id).textContent);
""")
        self.assertIn("21",data[0])
        self.assertIn("tail -F /srv/http-ztp/ethernet/monitor/cronjob.log",data[0])
        self.assertIn("source rejected",data[1])
        self.assertIn("tail -F /srv/http-ztp/monitor/status/yaml-backup.log",data[1])

    def test_auto_jobs_show_independent_status_and_actual_start(self):
        result = self.run_page(r"""
process.env.TZ = 'Asia/Shanghai';
window.location.protocol = "http:";
const cats = {
  device:{enabled:true, status:"Running", last_actual_started_epoch:Date.parse("2026-12-30T12:41:09Z")/1000},
  link:{enabled:true, status:"Scheduled", last_actual_started_epoch:Date.parse("2026-12-30T12:33:34Z")/1000},
  config:{enabled:false, status:"Paused", last_actual_started_epoch:null}
};
const summary = document.getElementById("auto-schedule-state");
const draw = () => {
  renderAutoScheduleControl({process_alive:true, categories:cats});
  convertDisplayedTimes();
  return Array.from(summary.querySelectorAll("tr"), row=>Array.from(row.children, c=>c.textContent));
};
const result = {first: draw()};
Object.values(cats).forEach(c=>{ c.enabled=true; c.status="Scheduled"; });
cats.config.last_actual_started_epoch=Date.parse("2026-12-30T10:44:01Z")/1000;
result.second = draw();
cats.device.enabled=false; cats.device.status="Paused"; cats.device.next_due_epoch=1900000000;
result.paused=draw();
renderAutoScheduleControl({process_alive:false, categories:cats});
result.stopped=summary.textContent;
result.legacy=HTML_DOC.includes("Device / Link / Config schedules");
""")
        self.assertEqual(result["first"], [
            ["Cronjob", "Status", "Last-Run"],
            ["Device", "Running", "2026-12-30 20:41:09"],
            ["Link", "Scheduled", "2026-12-30 20:33:34"],
            ["Backup", "Paused", "—"],
        ])
        self.assertEqual([r[1] for r in result["second"][1:]], ["Scheduled"] * 3)
        self.assertEqual(result["second"][3][2], "2026-12-30 18:44:01")
        self.assertEqual(result["paused"][1], ["Device", "Paused", "2026-12-30 20:41:09"])
        self.assertEqual(result["paused"][2:], result["second"][2:])
        self.assertIn("Stopped", result["stopped"])
        self.assertFalse(result["legacy"])

    def test_auto_owns_only_the_corresponding_manual_action(self):
        result = self.run_page(r"""
window.location.protocol = "http:";
switchCollectionState = yamlBackupState = "idle";
const buttons = () => ["switch-collect-button","yaml-backup-button","auto-schedule-button"]
    .map(id => !!document.getElementById(id).disabled);
const state = categories => {
  renderAutoScheduleControl({process_alive:true, categories});
  return buttons();
};
const scheduled = {enabled:true,status:"Scheduled"};
const running = {enabled:true,status:"Running"};
const draining = {enabled:false,status:"Paused",in_flight_run_id:"still-active"};
_autoScheduleSnapshot=null; renderCollectionControls();
const result = {pending:buttons(), device:state({device:scheduled}), link:state({link:scheduled}),
    hint:document.getElementById('switch-collect-button').title,
    config:state({config:scheduled}), both:state({device:running,config:running}),
    stopping:state({device:draining}), backupStopping:state({config:draining}),
    ready:state({device:{enabled:false,status:"Paused"}})};
const calls = [];
globalThis.fetch=(_url,options)=>{calls.push(options.body);return new Promise(()=>{});};
state({device:scheduled,config:scheduled}); requestYamlBackup(""); requestSwitchCollection();
result.blocked=calls.length;
state({}); requestYamlBackup(""); requestSwitchCollection();
result.submitted=calls;
switchCollectionCooling=true; result.cooldown=state({});
switchCollectionCooling=false; yamlBackupState="collecting"; result.busy=state({});
""")
        self.assertEqual(result["pending"][:2], [True, True])
        self.assertIn("Link", result["hint"])
        self.assertEqual(result["blocked"], 0)
        self.assertEqual(result["submitted"], ["action=yaml_backup&password=", "action=collect"])
        for name in ("device", "link", "stopping", "cooldown"):
            self.assertEqual(result[name], [True, False, False], name)
        for name in ("config", "backupStopping", "busy"):
            self.assertEqual(result[name], [False, True, False], name)
        self.assertEqual(result["both"], [True, True, False])
        self.assertEqual(result["ready"], [False, False, False])

    def test_undefined_uses_only_unique_endpoints_in_the_same_report(self):
        page = ui.PAGE_MOD
        store = page.domain_bundle_store
        for network, plan_headers, plan, headers, observed, expected in (
            ("ethernet", ["Device A", "Interface A", "Device B", "Interface B", "Source Ref"],
             ["gpu1", "BMC", "leaf1", "swp1", "DOT:10"],
             ["Device", "Interface", "LLDP Remote Host", "LLDP Remote Port"],
             ["leaf1", "swp1", "scout", "eth0"], ("gpu1", "BMC", "DOT:10")),
            ("infiniband", ["SrcDevice", "SrcPort_Alias", "SrcPort", "DstDevice", "DstPort_Alias", "DstPort", "Source-Ref"],
             ["leaf1", "sw1p1", "sw1p1", "gpu2", "G1", "mlx5_0", "GPU!18"],
             ["SrcDevice", "SrcPort", "DstDevice", "DstPort"],
             ["leaf1.site", "sw1p1", "scout", "ibp3s0"], ("gpu2", "mlx5_0", "GPU!18")),
        ):
            with self.subTest(network=network):
                unknown = [observed[0], "spare", "unplanned", "eth2"]
                tables = {"P2P_Link_Table": [plan_headers, plan], "Undefined_Links": [headers, observed, unknown]}
                with patch.object(store, "read_xlsx_tables_stdlib", return_value=tables):
                    report = page.load_topology_report(Path("sample.xlsx"), network=network)
                sec = next(s for s in report["sections"] if s["label"] == "Undefined")
                rows = {}
                for raw in sec["rows"]:
                    row, _ = store.normalize_topology_row_to_unified(
                        raw, sec["headers"], category_label="Undefined", network=network, ascii_fn=str)
                    rows[row["SrcPort"]] = row
                linked = rows[observed[1]]
                self.assertEqual(expected, tuple(linked[k] for k in ("Expected_DstDevice", "Expected_DstPort", "Source-Ref")))
                self.assertEqual(tuple(observed[2:]), (linked["Actual_DstDevice"], linked["Actual_DstPort"]))
                if network == "infiniband":
                    self.assertEqual("G1", linked["Expected_DstPort_Alias"])
                self.assertEqual("-", rows["spare"]["Expected_DstDevice"])
                self.assertEqual("-", rows["spare"]["Expected_DstPort"])
                self.assertEqual("unplanned", rows["spare"]["Actual_DstDevice"])

    def test_validation_marks_only_explicit_missing_and_preserves_reason_in_export(self):
        page = ui.PAGE_MOD
        store = page.domain_bundle_store
        for network, tab in (("ethernet", "etop"), ("infiniband", "itop")):
            with self.subTest(network=network):
                headers = ["ID", "Status", "SrcOper", "Expected_DstDevice", "Expected_DstPort", "Detail"]
                raw = [["101", "DOWN", "down", "gpu1", "eth0", "port down"],
                       ["102", "MISSING_DEVICE", "-", "gpu2", "eth1", "no snapshot"],
                       ["103", "MISSING_INTERFACE", "", "gpu3", "eth2", "not in snapshot"],
                       ["104", "", "", "gpu4", "eth3", ""]]
                with patch.object(store, "read_xlsx_tables_stdlib", return_value={"Down_Links": [headers]+raw}):
                    report = page.load_topology_report(Path("sample.xlsx"), network=network)
                panel = page.render_topology_panel(report, tab, network)
                self.assertIn("Down 4 (2 No Data)", panel)
                self.assertEqual(2, report["down_subcounts"]["UNVERIFIED_MISSING_INTERFACE"])
                out = []
                for row in raw:
                    view, status = store.normalize_topology_row_to_unified(
                        row, headers, category_label="Down", network=network, ascii_fn=str)
                    self.assertEqual(row[1], status)
                    self.assertEqual(row[3:5], [view["Expected_DstDevice"], view["Expected_DstPort"]])
                    self.assertEqual("NO DATA" in view["Detail"], row[0] in ("102", "103"))
                    if row[0] in ("102", "103"):
                        self.assertIn(row[1], view["Detail"])
                        self.assertIn(row[5], view["Detail"])
                    out.append([row[0], view["Detail"], view["Expected_DstDevice"]])
                result = self.run_page("const tab="+json.dumps(tab)+", data="+json.dumps(out)+r""";
const pref=tab+'-topo',dom=tab==='etop'?'eth_val':'ib_val';
function apply(rows,hash){
 const strings=['','Down','DOWN','MISSING_DEVICE','MISSING_INTERFACE','production'];
 const b={domain:dom,strings,headers:['ID','Detail','Expected_DstDevice'],
 rows:{count:rows.length,category_s:rows.map(()=>1),env_s:rows.map(()=>5),
 status_s:[2,3,4,0],cells_s:rows.map(r=>r.map(s=>strings.push(s)-1))}};
 RefreshCoordinator.injectDecodedBundleForTest(dom,hash.repeat(64),b);
 return [getTopologyDisplayPlan(pref).totals.noData||0,buildTopologyCsvText(pref,'attention')];
}
const result=[apply(data,'a'),apply(data.slice(0,1),'b')];
""")
                self.assertEqual([2, 0], [r[0] for r in result])
                self.assertRegex(result[0][1], r"102.*NO DATA.*MISSING_DEVICE.*no snapshot.*gpu2")
                self.assertRegex(result[0][1], r"103.*NO DATA.*MISSING_INTERFACE.*gpu3")
                self.assertNotIn("NO DATA", result[1][1])

    def test_operator_reference_matches_current_inputs_and_common_controls(self):
        repo = Path(__file__).resolve().parents[1]
        manual = (repo / "user-manual.html").read_text()
        for token in ("Source,P2P Device Name,Alias,Generator Name",
                      "source,hostname,sn,interface,mac,ip,bond_master,timestamp", "guid",
                      "Access Check", "Health Check", "Upgrade Check", "Config Check", "All Good",
                      "MISSING_DEVICE", "MISSING_INTERFACE", "Loose Matching", "NO DATA"):
            self.assertIn(token, manual, token)
        self.assertNotIn("rack_unit,iface,role", manual)
        for net, width in (("SPX", 50), ("IB", 42), ("NVLink", 29)):
            self.assertRegex(manual, rf"{net}.{{0,55}}{width} 列", net)
        tools = repo / "docs/scripts/tools"
        for file, keys in (("helper-info-collect.md", ("tools/project-files/99-output-info/", "02-devices_config.csv")),
                           ("bcm-device-sync.md", ("guid", "--allow-sim-sources", "HTTP_ALLOW_SIM_SOURCES=1"))):
            doc = (tools / file).read_text()
            for key in keys:
                self.assertIn(key, doc, key)

    def test_validation_totals_are_read_only_and_actions_stay_in_toolbar(self):
        for tab, title in (("etop", "Ethernet"), ("itop", "InfiniBand")):
            with self.subTest(tab=tab):
                topo = dict(path=Path("test.xlsx"), href="test.xlsx", sections=[], result="FAIL",
                            counts=dict(Matching=7, Loose_Matching=0, Miswired=2, Down=3,
                                        Undefined=1, Unchecked=4),
                            ib_denominators=dict(plane_faulty_links=1, plane_faulty_rows=2))
                panel = ui.PAGE_MOD.render_topology_panel(topo, tab, title)
                summary = panel.split('class="topo-summary">', 1)[1].split('</div>', 1)[0]
                self.assertNotRegex(summary, r"<(?:button|a)\b|on(?:click|keydown)=|role=|tabindex=|aria-pressed=|Show Good|Hide Good")
                for total in ("Matching 7", "Loose Match 0", "Miswired 2", "Down 3", "Undefined 1", "Unchecked 4"):
                    self.assertIn(total, summary)
                toolbar = panel.split('class="topo-toolbar">', 1)[1].split('</div>', 1)[0]
                self.assertIn('href="test.xlsx" download', toolbar)
                self.assertEqual(tab == "itop", "Plane Faulty 1 (2 rows)" in summary)
                self.assertEqual(tab == "itop", "topo-plane-toggle" in toolbar)

    def test_eth_lldp_uses_the_archive_bound_to_the_report_not_report_generation_or_link_time(self):
        page = ui.PAGE_MOD
        report = dict(path=Path('20261228-0900-prod-ethernet-topology-validation.xlsx'),
                      source='report.xlsx', generated='2026-12-28 08:54:16+08:00',
                      summary={'Collection Archive': '/private/old-host/20261222-0919-prod.tar.gz'},
                      sections=[], result='PASS', href='report.xlsx')
        with patch.object(page, 'find_topology_reports', return_value=[report['path']]), \
                patch.object(page, 'load_topology_report', return_value=report), \
                patch.object(page, 'topology_report_environments', return_value={'production'}), \
                patch.object(page, 'DISPLAY_TZ', timezone(timedelta(hours=8))):
            topo = page.load_topology_validation(Path('.'), 'ethernet', 'prod')
            expected = 'Production: 2026-12-22 17:19+08:00'
            self.assertEqual(topo['eth_device_observed_at'], expected)
            panel = page.render_topology_panel(topo, 'etop', 'Ethernet')
            self.assertIn('Device LLDP', panel)
            self.assertIn(expected, panel)
            self.assertNotIn('old-host', panel)
            bundle, meta = ui.dbs.build_validation_domain_bundle_v1(
                'eth_val', topo, project='probe', scope='prod', network='eth',
                row_env_fn=page.topology_row_environment, row_sort_key_fn=page.air_first_row_key,
                ascii_fn=page._ascii_ui)
            self.assertEqual(bundle['eth_device_observed_at'], expected)
            self.assertEqual(meta['extra_fields']['eth_device_observed_at'], expected)
            self.assertEqual('report.xlsx',meta['extra_fields']['report_source'])
            # The bridge snapshot and the LLDP archive have different timestamps.
            for batch in ("20261222-0919-fdb-20261229-063016-prod.tar.gz",
                          "20261222-0919-fdb-20261229-063016-sim18-prod.tar.gz"):
                report["summary"]["Collection Archive"] = "/replay/" + batch
                bound = page.load_topology_validation(Path("."), "ethernet", "prod")
                self.assertEqual(expected, bound["eth_device_observed_at"], batch)
                self.assertIn(expected, page.render_topology_panel(bound, "etop", "Ethernet"))
            report["summary"]["Collection Archive"] = "unbound-fdb-20261229-063016-prod.tar.gz"
            unknown = page.load_topology_validation(Path("."), "ethernet", "prod")
            self.assertIsNone(unknown["eth_device_observed_at"])
            report['summary'].clear()
            missing = page.load_topology_validation(Path('.'), 'ethernet', 'prod')
            self.assertIsNone(missing['eth_device_observed_at'])
            self.assertIn('Unavailable', page.render_topology_panel(missing, 'etop', 'Ethernet'))

    def test_ethernet_server_generated_svg_and_fixed_publication(self):
        from xml.etree import ElementTree as ET
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            dot = folder / "Sharon AI P2P-lldpq.dot"
            dot.write_text('graph "probe" { "spine":"swp1" -- "leaf":"swp1" }')
            def publish():
                return ui.PAGE_MOD.ensure_latest_diagram(folder, '*-lldpq.dot', '*-lldpq.html')
            first, built = publish()
            self.assertTrue(built)
            self.assertEqual('Sharon AI P2P-lldpq.html',first["source"])
            self.assertTrue(first['href'].startswith('99-output-p2p/ethernet-lldpq.html?'))
            svg = folder / 'ethernet-lldpq.svg'
            xml = ET.parse(svg).getroot()
            self.assertEqual(len(xml.findall(".//*[@class='node']")), 2)
            self.assertEqual(len(xml.findall(".//*[@class='port-label']")), 2)
            self.assertIn('class="port-label"', (folder/'ethernet-lldpq.html').read_text())
            stamp = svg.stat().st_mtime_ns
            self.assertFalse(publish()[1])
            self.assertEqual(stamp, svg.stat().st_mtime_ns)
            dot.write_text(dot.read_text().replace("swp1","swp3"))
            second, built = publish()
            self.assertTrue(built)
            self.assertNotEqual(first['href'],second['href'])
            self.assertIn('swp3',svg.read_text())

    def test_earlier_viewer_newer_than_dot_does_not_hide_overlay_or_export(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            dot = folder / "probe-air.dot"
            dot.write_text('graph "probe" {\n "spine":"swp1" -- "leaf":"swp1"\n}\n')
            html = dot.with_suffix(".html")
            html.write_text('<html><meta name="monitor-viewer" content="26.1"><script>const graph = {};</script></html>')
            _, built = ui.PAGE_MOD.ensure_latest_diagram(folder, '*-air.dot', '*-air.html')
            self.assertTrue(built)
            self.assertIn('applyMonitorTopologyAnomalies', html.read_text())
            self.assertIn('id="exportSvg"', html.read_text())
            _, built = ui.PAGE_MOD.ensure_latest_diagram(folder, '*-air.dot', '*-air.html')
            self.assertFalse(built)

    def test_diagram_port_label_spacing_across_cells_and_wide_labels(self):
        viewer = (Path(__file__).resolve().parents[1] / 'monitor/templates/topology_viewer.html').read_text()
        layout = viewer[viewer.index('function positionPortLabels('):viewer.index('function endpointBoundary(')]
        positions = ui._run_node_json(layout + r"""
const actual=[];
const points=[[120,31,34],[159,32,34],[227,32,34],[320,80,290],[465,80,34]];
const labels=points.map(([x,y,labelWidth],i)=>({
  label:{setAttribute:(name,v)=>actual[i]=v},x,y,labelWidth,baseDistance:0,
  segmentLength:200+i,ux:1,uy:0
}));
positionPortLabels(labels);
console.log(JSON.stringify(actual));
""")
        self.assertEqual(positions, ['translate(120 31)', 'translate(187 32)', 'translate(227 32)',
                                     'translate(320 80)', 'translate(493 80)'])

    def test_ztp_default_shows_pending_and_failed_but_not_completed(self):
        result = self.run_page(r"""
const zp = document.getElementById('panel-ztp');
const rows = ['success','failed','pending','running','warning'].map(status => {
  const row=document.createElement('tr');
  row.setAttribute('class','ztp-row');row.setAttribute('data-overall', status);
  zp.appendChild(row);return row;
});
const visible=()=>rows.filter(r=>!r.classList.contains('hidden')).map(r=>r.dataset.overall);
filterZtpStatus();const before=visible();
toggleZtpGood();const after=visible();toggleZtpGood();
const result=[before,after,visible()];
""")
        attention = ['failed', 'pending', 'running', 'warning']
        self.assertEqual(result, [attention, ['success'] + attention, attention])


    def test_row_facts_are_not_limited_to_xlsx_columns(self):
        device = dict(hostname='ns-leaf033', sw_type='ETH', health='NOT OK',
                      model='SN5610', availability_state='Online', cpu_use=98, mem_use=45,
                      disk_use={'/': 34}, ntp_sync=False, interfaces_down=['swp2'],
                      interfaces_up=1, interfaces_total=2, interfaces_down_count=1,
                      cpld_slots=[dict(slot=1, name='CPLD1', actual='3.0')], bgp_total=2,
                      bgp_established=1, psu_fail=1, fan_fail=1,
                      asic_temperature_details=[dict(name="core", current=80, maximum=78, critical=95)])
        facts = ui.PAGE_MOD.switch_row_facts(device, 'eth', None, None)
        self.assertEqual(facts['bucket'], 'notok')
        self.assertEqual(facts['cpld'][0]['actual'], '3.0')
        self.assertEqual(facts['cpu'][1], 'use-crit')
        self.assertEqual(facts['memory'][1], 'use-warn')
        self.assertEqual(facts['asic_temp'][0][1], 't-warn')
        self.assertIn('swp2', facts['down'])
        self.assertNotIn('<td', json.dumps(facts))

    def test_hostname_check_and_export_use_only_switch_columns(self):
        cases = ['flap', 'link-warn', 'no-ports', 'healthy', 'psu', 'offline', 'missing',
                 'upgrade', 'ntp', 'usage', 'interfaces', 'bgp', 'bond']
        devices, rows, facts = [], [], []
        for name in cases:
            health = 'NOT OK' if name in ('psu', 'missing') else 'OK'
            collection = {'offline': 'Offline', 'missing': 'Failed | - (MISSING: no sample)'}.get(name, 'OK | -')
            devices.append(ui.hc.rollup_device_health(
                hostname=name, raw_health=health, online=name != 'offline',
                disposition='due_but_missing' if name == 'missing' else 'ok',
                measured_ports=int(name != 'no-ports'), problem_ports=int(name == 'flap'),
                warning_ports=int(name == 'link-warn'), upgrade_needed=name == 'upgrade'))
            rows.append(['Production / Ethernet / TAN', name, health, collection,
                         'No' if name in ('ntp', 'upgrade', 'psu') else 'Yes', '7/8/12' if name == 'interfaces' else '8/8/12',
                         '3/4 (1 down)' if name == 'bgp' else '4/4', 'EVPN 1/2' if name == 'bond' else '-'])
            facts.append(dict(family='eth', comparison=dict(diff=['sw'] if name == 'upgrade' else []),
                              cpu=['92%', 'use-crit'] if name == 'usage' else ['5%', 'use-ok']))
        bundle, counts = ui.dbs.build_switch_status_domain_bundle_v1(
            rows, ['Category', 'Hostname', 'Health', 'Collection', 'NTP Sync', 'Interfaces', 'BGP', 'HA'],
            list(reversed(devices)), project='proj-v25', scope='prod', row_facts=facts)
        self.assertEqual(counts, dict(attention=8, unverified=1, good=4))
        self.assertEqual(bundle['summary']['measured_ports'], 12)
        result = self.run_page("const incoming=" + json.dumps(bundle) + r""";
const table = document.createElement('tbody');
_populateSwitchShadowFromBundle(incoming, table);
const rows = Array.from(table.querySelectorAll('tr.lst-row'));
const names = pred => rows.filter(pred).map(r => r.dataset.hn).sort();
const byStatus = key => names(r => r.dataset.hnStatus === key);
_renderSwitchChecks(rows, rows.filter(r => r.dataset.isGood === '0'));
const result = {attention:names(r => r.cells[0].classList.contains('hn-problem')),
                health:rows.map(r=>r.cells.find(c=>c.innerHTML.includes('class="h-badge ')).textContent),
                colors:['problem','warning','unverified','good'].map(byStatus),
                bar:document.getElementById('switch-good-bar').innerHTML.replace(/<[^>]*>/g,''),
                device:names(r => switchRowMatchesButton(r, 'device')),
                config:names(r => switchRowMatchesButton(r, 'config')),
                upgrade:names(r => switchRowMatchesButton(r, 'upgrade')),
                initial:names(r => switchRowMatchesButton(r, '')),
                good:names(r => r.dataset.isGood==='1'),
                ntp:rows.find(r=>r.dataset.hn==='ntp').cells[0].getAttribute('title')};
""")
        alerts = ['bgp', 'bond', 'interfaces', 'missing', 'ntp', 'offline', 'psu', 'upgrade', 'usage']
        self.assertEqual(result['attention'], alerts)
        self.assertEqual(result['colors'], [
            ['psu'], ['upgrade'], ['missing', 'offline'],
            ['bgp', 'bond', 'flap', 'healthy', 'interfaces', 'link-warn', 'no-ports', 'ntp', 'usage']])
        self.assertEqual(result['health'].count('OK'), 10)
        self.assertEqual(result['health'].count('NOT OK'), 3)
        for label in ('Access Check 2', 'Health Check 1', 'Upgrade Check 1', 'Config Check 6', 'All Good 4'):
            self.assertIn(label, result['bar'])
        self.assertEqual(result['initial'], alerts)
        self.assertEqual(result['device'], ['missing', 'offline', 'psu'])
        self.assertEqual(result['config'], ['bgp', 'bond', 'interfaces', 'ntp', 'psu', 'upgrade'])
        self.assertEqual(result['upgrade'], ['upgrade'])
        self.assertEqual(result['good'], ['flap', 'healthy', 'link-warn', 'no-ports'])
        self.assertIn('NTP Sync', result['ntp'])
        dev = bundle['devices']
        self.assertEqual(sorted(bundle['strings'][hn] for hn, good in
                                zip(dev['hostname_s'], dev['is_switch_all_good']) if not good), alerts)

    def test_network_checks_are_separate_from_resources_and_cached_offline_columns(self):
        # Current access state belongs in Collection, separate from the binary Health badge.
        cached = ui.PAGE_MOD.parse_info_file('ib-spine01', 'Switch Type: IB (QM9700)', family='IB')
        cached.update(health='OK', availability_state='Offline',
                      last_success_display='2026-12-01 01:00:00', collection_error='SSH timeout')
        offline = ui.PAGE_MOD.render_sw_list_row(cached, 'ib')
        self.assertIn('data-hn-status="unverified"', offline)
        self.assertIn('>NOT OK<', offline)
        collection = offline.split('<td class="collect-cell">', 1)[1].split('</td>', 1)[0]
        self.assertIn('>Offline<', collection)
        self.assertIn('Last OK 2026-12-01 01:00:00', collection)
        self.assertIn('SSH timeout', collection)
        cases = [('lid', 'Online', {'lids': [['ASIC0', 0]]}),
                 ('hot', 'Online', {'asic_temp': [['85C', 't-warn', 'core']]}),
                 ('resource', 'Online', {'memory': ['99%', 'use-crit']}),
                 ('stale', 'Offline', {'lids': [['ASIC0', 0]]}),
                 ('ok', 'Online', {'lids': [['ASIC0', 10]]})]
        rows = [['Production / InfiniBand / Leaf', name, 'OK', 'Offline' if av == 'Offline' else 'OK | -']
                for name, av, _ in cases]
        facts = [dict(family='ib', availability=av, **extra) for _, av, extra in cases]
        bundle, _ = ui.dbs.build_switch_status_domain_bundle_v1(
            rows, ['Category', 'Hostname', 'Health', 'Collection'], [], project='proj-v25', scope='prod',
            row_facts=facts)
        result = self.run_page("const incoming=" + json.dumps(bundle) + r""";
const table = document.createElement('tbody');
_populateSwitchShadowFromBundle(incoming,table);
const rows = Array.from(table.querySelectorAll('tr.lst-row'));
const result = ['', 'device', 'config', 'upgrade'].map(key =>
  rows.filter(r => switchRowMatchesButton(r,key)).map(r => r.dataset.hn));
""")
        self.assertEqual(result, [['lid', 'hot', 'resource', 'stale'], ['stale'], ['lid'], []])

    def test_all_switch_column_alerts_respect_applicability(self):
        for label, value, facts, family, key in [
            ('NTP Sync', 'No', {}, 'eth', 'ntp_sync'),
            ('PSU', '3/4 (1 down)', {}, 'eth', 'psu'),
            ('FAN', '13/14 (1 down)', {}, 'eth', 'fan'),
            ('Interfaces', '5/4/12', {}, 'ib', 'interfaces'),
            ('Interfaces', '5/-/12 (1 down)', {}, 'eth', 'interfaces'),
            ('BGP', '7/8', {}, 'eth', 'bgp'),
            ('HA', 'MLAG 1/2', {}, 'eth', 'bond'),
            ('HA', 'nmx-c', {'ha_ok':False}, 'nvl', 'bond'),
            ('Health', 'NOT OK', {}, 'eth', 'health'),
            ('Collection', 'Failed | -', {}, 'ib', 'collect'),
            ('', '', {'cpu':['80%', 'use-crit']}, 'eth', 'cpu_use'),
            ('', '', {'memory':['47%', 'use-warn']}, 'ib', 'mem_use'),
            ('', '', {'disk':[['/', ['89%', 'use-crit']]]}, 'eth', 'disk_use'),
            ('', '', {'asic_temp':[['87C','t-warn','']]}, 'ib', 'asic_temp'),
            ('', '', {'psu_temp':[['92C','t-crit','']]}, 'eth', 'psu_temp'),
            ('', '', {'lids':[['ASIC0',0]]}, 'ib', 'asic_lid'),
            ('', '', {'erot_diverged':True, 'erot_slots':[{}]}, 'nvl', 'erot_version'),
            ('', '', {'leak':'leak'}, 'nvl', 'leaking'),
            ('', '', {'comparison':{'diff':['ssd']}}, 'eth', 'upgrade'),
        ]:
            with self.subTest(key=key, value=value):
                self.assertIn(key, ui.dbs.switch_column_alerts({label:value}, facts, family))
        self.assertEqual({}, ui.dbs.switch_column_alerts(
            {'Health':'OK', 'Collection':'OK | -', 'Interfaces':'4/4/12', 'BGP':'-', 'HA':'N/A',
             'NTP Sync':'-', 'PSU':'-', 'FAN':'-'}, {'lids':[['ASIC0',0]], 'leak':'leak'}, 'eth'))
        self.assertEqual({}, ui.dbs.switch_column_alerts({'BGP':'0/8', 'HA':'Not Ready'},
                                                          {'ha_ok':False}, 'ib'))

    def test_generator_to_bundle_to_empty_switch_table_keeps_colors_and_group_membership(self):
        hc = ui.hc
        devices = [hc.rollup_device_health(hostname=hn, disposition='ok', dev_qual_bits=0,
                   link_applicable=True, online=True, raw_health='NOT OK' if i == 0 else 'OK',
                   measured_ports=1, problem_ports=int(i == 0), warning_ports=int(i == 1),
                   good_up_ports=int(i > 1)) for i, hn in enumerate(['leaf-%03d' % j for j in range(201)])]
        rows = [['Production / Ethernet / OOB / Border', d.hostname,
                 'NOT OK' if i == 0 else 'OK', 'OK | -', '3/4 (1 down) PSU2 (bad)' if i == 0 else '4/4',
                 '13/14 (1 down) PSU2/FAN (absent)' if i == 0 else '14/14',
                 '25/44/88 (19 down)' if i == 0 else '44/44/88', 'No' if i == 0 else 'Yes', 'EVPN 0/4' if i == 0 else 'MLAG 4/4']
                for i, d in enumerate(devices)]
        bundle, _ = ui.dbs.build_switch_status_domain_bundle_v1(
            rows, ['Category', 'Hostname', 'Health', 'Collection', 'PSU', 'FAN', 'Interfaces', 'NTP Sync', 'HA'],
            devices, project='proj-v25', scope='prod', row_facts=[{'family':'eth'} for _ in devices])
        result = self.run_page("const incoming=" + json.dumps(bundle) + r""";
const table = document.createElement('tbody');
_populateSwitchShadowFromBundle(incoming,table);
const all = Array.from(table.querySelectorAll('tr.lst-row'));
const result = {n:all.length,keys:all.slice(0,3).map(e=>e.dataset.bucket),
   problems:all.slice(0,3).map(e=>e.dataset.problem),
   counts:['device','config','upgrade'].map(k=>table.querySelector('button[data-button="'+k+'"]')?.textContent),
   ha:all.slice(0,2).map(r=>r.cells.find(c=>c.innerHTML.includes('EVPN')||c.innerHTML.includes('MLAG'))?.innerHTML),
   warnings:all[0].cells.filter(c=>c.innerHTML.includes('class="i-down"')).length};
""")
        self.assertEqual(result["n"], 201)
        self.assertEqual(result["keys"], ["notok", "ok", "ok"])
        self.assertEqual(result["problems"], ["1", "0", "0"])
        self.assertEqual(result['counts'], ['Device Check 1 (NO DATA 0, NOT OK 1)', 'Config Check 1', 'Upgrade Check 0'])
        self.assertEqual(result["warnings"], 3)
        self.assertIn('i-warn', result['ha'][0])
        self.assertIn('i-ok', result['ha'][1])

    def test_switch_multi_select_unions_diffs_checks_and_survives_refresh(self):
        cases = [('fault', 'NOT OK', 'Yes', []), ('net', 'OK', 'No', []),
                 ('both', 'NOT OK', 'No', ['sw', 'bios']), ('sw', 'OK', 'Yes', ['sw']),
                 ('bios', 'OK', 'Yes', ['bios']), ('ssd', 'OK', 'Yes', ['ssd']),
                 ('cpld', 'OK', 'Yes', ['cpld']), ('clean', 'OK', 'Yes', [])]
        rows = [['Production / InfiniBand / Leaf', hn, health, 'OK | -', ntp]
                for hn, health, ntp, _ in cases]
        targets = {k: '1' for k in ('sw', 'bios', 'ssd', 'cpld')}
        facts = [dict(family='ib', comparison=dict(diff=diff, targets=targets)) for _, _, _, diff in cases]
        bundle, _ = ui.dbs.build_switch_status_domain_bundle_v1(
            rows, ['Category', 'Hostname', 'Health', 'Collection', 'NTP Sync'], [],
            project='proj-v25', scope='prod', row_facts=facts)
        result = self.run_page("const incoming=" + json.dumps(bundle) + r""";
const shadow = document.createElement('tbody');
_populateSwitchShadowFromBundle(incoming, shadow);
_switchShadowBody = shadow;
switchState = {view:'list', q:'', pie:'', btn:{}};
const group = 'production-ib';
const filtered = () => getSwitchMatchedRows().map(r=>r.dataset.hn);
const active = () => Array.from(shadow.querySelectorAll('button.grp-btn'))
  .filter(b=>b.classList.contains('grp-active') && b.getAttribute('aria-pressed')==='true')
  .map(b=>b.dataset.button).sort();
const hit = key => {
  selectGroupButton(shadow.querySelector('button[data-button="'+key+'"]'));
  return filtered();
};
const result = {sw:hit('sw'), diff:hit('bios'), plus:hit('device'), union:hit('config'), active:active()};
const url = '#eth'+switchHashSuffix();
switchState.btn = parseSwitchHash(url).btn;
applySwitchFilters();
result.restored = [filtered(),active()];
result.minus = hit('device');
result.ssd = hit('ssd'); result.cpld = hit('cpld');
result.up = hit('upgrade'); result.still = hit('bios');
searchSwitches({value:'net'}); result.search = filtered(); searchSwitches({value:''});
result.diffsOff = (hit('sw'), hit('ssd'), hit('cpld'), hit('upgrade'));
result.back = hit('config');
result.all = (hit('device'), hit('config'), hit('all'));
result.afterAll = hit('bios');
clearSwitchFilters(); result.reset = [filtered(),active()];
""")
        default = ['fault', 'net', 'both', 'sw', 'bios', 'ssd', 'cpld']
        self.assertEqual(result['sw'], ['both', 'sw'])
        self.assertEqual(result['diff'], ['both', 'sw', 'bios'])
        self.assertEqual(result['plus'], ['fault', 'both', 'sw', 'bios'])
        self.assertEqual(result['union'], default[:5])
        self.assertEqual(result['active'], ['bios', 'config', 'device', 'sw'])
        self.assertEqual(result['restored'], [default[:5], result['active']])
        self.assertEqual(result['minus'], default[1:5])
        self.assertEqual(result['ssd'], default[1:6])
        for key in ('cpld', 'up', 'still'):
            self.assertEqual(result[key], default[1:])
        self.assertEqual(result['search'], ['net'])
        self.assertEqual(result['diffsOff'], ['net', 'both'])
        self.assertEqual(result['back'], default)
        self.assertEqual(result['all'], default + ['clean'])
        self.assertEqual(result['afterAll'], ['both', 'bios'])
        self.assertEqual(result['reset'], [default, []])

    def test_global_checks_expand_and_union_groups_without_losing_alerts_or_search(self):
        # Missing and offline rows have a placeholder or historical NOT OK value.
        cases = [
            ('Ethernet', 'missing', 'NOT OK', 'Failed | - (MISSING: no sample)', 'No', []),
            ('Ethernet', 'stale', 'NOT OK', 'Offline', 'No', []),
            ('Ethernet', 'fault', 'NOT OK', 'OK | -', 'No', []),
            ('Ethernet', 'clean', 'OK', 'OK | -', 'Yes', []),
            ('InfiniBand', 'both', 'OK', 'OK | -', 'No', ['sw', 'bios']),
            ('InfiniBand', 'cpu', 'OK', 'OK | -', 'Yes', []),
            ('NVLink', 'firmware', 'OK', 'OK | -', 'Yes', ['erot']),
            ('NVLink', 'okay', 'OK', 'OK | -', 'Yes', []),
        ]
        rows = [['Production / ' + fam + ' / Leaf', hn, health, coll, ntp]
                for fam, hn, health, coll, ntp, diff in cases]
        facts = [dict(family={'Ethernet': 'eth', 'InfiniBand': 'ib', 'NVLink': 'nvl'}[fam],
                      comparison=dict(diff=diff, targets={'sw': '1', 'bios': '2'}),
                      cpu=['97%', 'use-crit'] if hn == 'cpu' else ['1%', 'use-ok'])
                 for fam, hn, _, _, _, diff in cases]
        bundle, _ = ui.dbs.build_switch_status_domain_bundle_v1(
            rows, ['Category', 'Hostname', 'Health', 'Collection', 'NTP Sync'], [],
            project='proj-v25', scope='prod', row_facts=facts)
        result = self.run_page("const incoming=" + json.dumps(bundle) + r""";
const shadow = document.createElement('tbody');
_populateSwitchShadowFromBundle(incoming, shadow);
_switchShadowBody=shadow;
switchState = {view:'list', q:'', pie:'', btn:{}};
applySwitchFilters();
const visible = () => getSwitchMatchedRows().map(r=>r.dataset.hn).sort();
const bar = document.getElementById('switch-good-bar');
const labels = () => Array.from(bar.querySelectorAll('button')).map(b=>b.textContent.trim());
const active = () => Array.from(bar.querySelectorAll('button')).filter(b=>b.getAttribute('aria-pressed')==='true').map(b=>b.dataset.check);
const hit = key => {document.getElementById('switch-'+key+'-btn').click();return visible();};
const local = () => selectGroupButton(shadow.querySelector('button[data-group="production-eth"][data-button="device"]'));
const result={initial:visible(),labels:labels()};
toggleCat(shadow.querySelector('tr.lst-cat'));
toggleListSwitchType(shadow.querySelector('tr.lst-sec'));
toggleListEnvironment(shadow.querySelector('tr.lst-env'));
result.folded=visible();
result.access=hit('access');
result.health=hit('health');
result.alsoConfig=hit('config');
result.upgrade=hit('upgrade');
result.plusGood=hit('good');
result.active=active();
result.onlyGood=(hit('access'),hit('health'),hit('upgrade'),hit('config'),visible());
local();result.local=visible();
result.withUpgrade=hit('upgrade');
searchSwitches({value:'ok'});result.search=visible();result.counts=labels();
const hash='#eth'+switchHashSuffix();
clearSwitchFilters();
switchState=parseSwitchHash(hash);applySwitchFilters();
result.afterReload=[visible(),active()];
searchSwitches({value:''});result.restored=visible();
local();result.noLocal=visible();
result.noUpgrade=hit('upgrade');
result.last=hit('good');
hit('health');clearSwitchFilters();result.clear=[visible(),active()];
""")
        default = ['both', 'cpu', 'fault', 'firmware', 'missing', 'stale']
        labels = ['Access Check 2', 'Health Check 1', 'Upgrade Check 2', 'Config Check 2', 'All Good 2']
        self.assertEqual(result['labels'], labels)
        self.assertEqual(result['initial'], default)
        self.assertEqual(result['folded'], [])
        self.assertEqual(result['access'], ['missing', 'stale'])
        self.assertEqual(result['health'], ['fault', 'missing', 'stale'])
        self.assertEqual(result['alsoConfig'], ['both', 'fault', 'missing', 'stale'])
        self.assertEqual(result['upgrade'], ['both', 'fault', 'firmware', 'missing', 'stale'])
        self.assertEqual(result['plusGood'], ['both', 'clean', 'fault', 'firmware', 'missing', 'okay', 'stale'])
        self.assertEqual(result['active'], ['access', 'health', 'upgrade', 'config', 'good'])
        self.assertEqual(result['onlyGood'], ['clean', 'okay'])
        self.assertEqual(result['local'], ['clean', 'fault', 'missing', 'okay', 'stale'])
        self.assertEqual(result['withUpgrade'], result['plusGood'])
        self.assertEqual(result['counts'], labels)
        self.assertEqual(result['search'], ['okay'])
        self.assertEqual(result['afterReload'], [['okay'], ['upgrade', 'good']])
        self.assertEqual(result['restored'], result['plusGood'])
        self.assertEqual(result['noLocal'], ['both', 'clean', 'firmware', 'okay'])
        self.assertEqual(result['noUpgrade'], ['clean', 'okay'])
        self.assertEqual(result['last'], default)
        self.assertEqual(result['clear'], [default, []])

    def test_validation_filters_apply_to_full_data_and_respect_case_modes_and_reset(self):
        result = self.run_page(r"""
const pref='etop-topo';
const b={domain:'eth_val',headers:['ID','Status'],strings:['','Miswired','WRONG_HOST_MAC','Down','DOWN','100265','100266','production','Matching','100267'],
 rows:{count:3,category_s:[1,3,8],status_s:[2,4,0],env_s:[7,7,7],cells_s:[[5,2],[6,4],[9,0]]}};
RefreshCoordinator.injectDecodedBundleForTest('eth_val','c'.repeat(64),b);
function set(id,v){let e=document.getElementById(pref+'-'+id);if(!e){e=document.createElement('input');e.setAttribute('id',pref+'-'+id);document.body.appendChild(e)}e.value=v}
const ids=()=>getTopologyDisplayPlan(pref).matchedRows.map(r=>r.cells[0]);
set('category','all');set('status','wrong_host_mac');set('search','');const a=ids();
set('status','all');set('search-mode','not_contains');set('search','100265');const b1=ids();
set('search-mode','regex');set('search','^100265');const c=ids();
set('search-mode','contains');set('search','!100265');const d=ids();
set('search','');set('category','matching');const e=ids();
const result=[a,b1,c,d,e,getTopologyDisplayPlan(pref).totalRows];
""")
        self.assertEqual(result, [['100265'], ['100266'], ['100265'], ['100266'], ['100267'], 3])

    def test_static_link_rows_label_only_ports_absent_from_a_known_plan(self):
        now = datetime(2026, 12, 22, 9, 19, tzinfo=timezone.utc)
        headers = ['Hostname', 'Interface', 'Effective-BER', 'Effective-Error',
                   'Carrier-Down-Count', 'QP1-Drops-Receive', 'QP1-Drops-Transmit', 'State']
        rows = {('ib-leaf01', port): ['ib-leaf01', port, '0', '0', '0', '0', '0', state]
                for port, state in [('sw19p1', 'up'), ('sw19p2', 'down'), ('sw20p1', 'up')]}
        def render(plan):
            return ui.PAGE_MOD.build_link_content(
                [(now, Path('cur.csv'), rows)], headers, rows, now, [1], ui.PAGE_MOD.IBL_WATCH_FIELDS,
                domain='ibl', planned_port_map=plan)[1]
        body = render({'ib-leaf01': {'sw20p1'}})
        self.assertIn('sw19p1 <span class="unused-port-tag cell-warn"', body)
        self.assertIn('sw19p2 <span class="unused-port-tag"', body)
        self.assertEqual(body.count('>(Unused)</span>'), 2)
        self.assertNotIn('unused-port-tag', render({}))

    def test_celsius_display_in_switch_and_link_rows_keeps_raw_data(self):
        device = dict(hostname="leaf01", sw_type="ETH", health="OK",
                      asic_temperature_details=[dict(name="ASIC", current=83.5, maximum=80, critical=95)])
        facts = ui.PAGE_MOD.switch_row_facts(device, "eth", None, None)
        summary = ui.hc.rollup_device_health(hostname="leaf01", raw_health="OK", online=True,
                                             disposition="ok", measured_ports=1)
        sw, _ = ui.dbs.build_switch_status_domain_bundle_v1(
            [["Production / Ethernet / TAN", "leaf01", "OK", "OK | -", "84C", "31C/32C"]],
            ["Category", "Hostname", "Health", "Collection", "ASIC Temp", "PSU Temp"],
            [summary], project="proj-v25", scope="prod", row_facts=[facts])
        link = ui._build_40col_link_bundle(12, domain="spx")
        for i, value in enumerate(("-3C", "42C", "-")):
            link["ports"]["temp_s"][i] = len(link["strings"])
            link["strings"].append(value)
        result = self.run_page("const sw=" + json.dumps(sw) + ", b=" + json.dumps(link) + r""";
const table = document.createElement('tbody');
_populateSwitchShadowFromBundle(sw, table);
const html = table.querySelector('tr.lst-row').cells.map(c => c.innerHTML).join(' ');
RefreshCoordinator.injectDecodedBundleForTest('spx', 'a'.repeat(64), b);
switchTab('spx'); spx.onShowSelectChange('all'); spx.expandAllGroups();
const body = document.getElementById('spx-tbody').innerHTML;
const temps = [0,1,2].map(i => {
  const row = body.split('data-port="'+b.strings[b.ports.port_s[i]]+'">')[1].split('</tr>')[0];
  return [[...row.matchAll(/<td[^>]*>(.*?)<\/td>/gs)][1][1], _buildPortCellsFromBundle(b,i).exportCells[1]];
});
const result = {html, temps};
""")
        self.assertIn('class="t-warn"', result["html"])
        self.assertIn("ASIC: 83.5°C | Max 80.0°C | Crit 95.0°C", result["html"])
        self.assertIn("84°C", result["html"])
        self.assertIn("31°C/32°C", result["html"])
        self.assertEqual([["-3°C", "-3C"], ["42°C", "42C"], ["-", "-"]], result["temps"])

    def test_channel_power_survives_the_link_bundle_and_is_scoped_to_each_port(self):
        now = datetime(2026, 12, 22, 9, 26, tzinfo=timezone.utc)
        headers = ["Hostname", "Interface", "Effective-BER", "Effective-Error",
                   "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State"]
        rows = {("ib-leaf01", p): ["ib-leaf01", p, "0", "0", "0", "0", "0", "up"]
                for p in ("sw1p1", "sw1p2", "sw2p1")}
        channels = {n: dict(rx_dbm=rx, tx_dbm=tx, rx_low=-10, rx_high=2, tx_low=-6, tx_high=3)
                    for n, rx, tx in ((1, -14, 0.5), (2, -2, 0), (3, -1, 4), (4, -11, 0.2))}
        signals = {"ib-leaf01": {"sw1": dict(present=True, optical=True, channels=channels)}}
        meta = {}
        ui.PAGE_MOD.build_link_content(
            [(now, Path("ib.csv"), rows)], headers, rows, now, [1], ui.PAGE_MOD.IBL_WATCH_FIELDS,
            transceiver_signals=signals, domain="ibl", meta_out=meta)
        bundle, _ = ui.PAGE_MOD.domain_bundle_store.build_link_domain_bundle_v1(
            "ibl", meta, project="optics", scope="prod")
        p, strings = bundle["ports"], bundle["strings"]
        tips = {strings[port]: (strings[p["signal_s"][i]], strings[p["signal_tip_s"][i]])
                for i, port in enumerate(p["port_s"])}
        self.assertEqual(("L", "Ch1: RX -14.00 / TX 0.50 dBm\nCh2: RX -2.00 / TX 0.00 dBm"), tips["sw1p1"])
        self.assertEqual(("H/L", "Ch3: RX -1.00 / TX 4.00 dBm\nCh4: RX -11.00 / TX 0.20 dBm"), tips["sw1p2"])
        self.assertEqual(("-", ""), tips["sw2p1"])

    def test_virtual_signal_hover_is_escaped_and_does_not_change_csv(self):
        link = ui._build_40col_link_bundle(12, domain="spx")
        ports, strings = link["ports"], link["strings"]
        for i, label in enumerate(("H", "L", "H/L")):
            ports["signal_s"][i] = len(strings)
            strings.append(label)
        ports["signal_tip_s"] = [0] * 12
        ports["optical_ev_s"] = [0] * 12
        for i in range(3):
            ports["signal_tip_s"][i] = len(strings)
            strings.append(f'Ch{i + 1}: RX -12.00 / TX 5.00 dBm\n"channel" <tag>')
        result = self.run_page("const b=" + json.dumps(link) + r""";
RefreshCoordinator.injectDecodedBundleForTest('spx', 'a'.repeat(64), b);
switchTab('spx'); spx.onShowSelectChange('all'); spx.expandAllGroups();
const signalCells = () => {
  const html = document.getElementById('spx-tbody').innerHTML;
  return [0,1,2].map(i => {
    const port = b.strings[b.ports.port_s[i]];
    const row = html.split('data-port="'+port+'">')[1].split('</tr>')[0];
    const td = [...row.matchAll(/<td([^>]*)>(.*?)<\/td>/gs)][b.headers.front_headers.indexOf('Signal')];
    const csv = _buildPortCellsFromBundle(b,i).exportCells[b.headers.export_headers.indexOf('Signal')];
    return [td[2], csv, td[1].includes('title="Ch'+(i+1)+': RX -12.00 / TX 5.00 dBm'),
            td[1].includes('&quot;channel&quot; &lt;tag&gt;')];
  });
};
const result = signalCells();
""")
        self.assertEqual([[x, x, True, True] for x in ("H", "L", "H/L")], result)

    def test_unused_unknown_and_recovery(self):
        for domain in ("spx", "ibl"):
            for available, count, label in ((False, 0, "Unknown"), (True, 0, "0"), (True, 2, "2")):
                meta = ui.PAGE_MOD._build_missing_only_link_meta(domain, ["switch"])
                meta.update(plan_available=available, unused_count=count)
                self.assertIn(f"Unused ({label})", ui.PAGE_MOD._render_link_problem_buttons(domain, meta))
                bundle, _ = ui.dbs.build_link_domain_bundle_v1(domain, meta, project="demo", scope="prod")
                self.assertEqual(available, bundle["plan_available"])
            link = ui._build_40col_link_bundle(12, domain=domain)
            result = self.run_page("const b=" + json.dumps(link) + r""";
const result=[];
for(const [available,count,sha] of [[false,0,'a'],[true,0,'b'],[true,1,'c']]){
    b.plan_available=available;
    b.ports.is_unused.fill(0); b.ports.is_unused[0]=count;
    RefreshCoordinator.injectDecodedBundleForTest(b.domain,sha.repeat(64),b);
    switchTab(b.domain);
    (b.domain==='spx'?spx:ibl).onShowSelectChange('all');
    result.push(document.getElementById(b.domain+'-unused-btn').textContent);
}
""")
            self.assertEqual(["Unused (Unknown)", "Unused (0)", "Unused (1)"], result)

    def test_device_batch_time_ignores_link_and_ufm(self):
        rows = [{"_device_batch_utc":"2026-12-30T20:41:00+08:00","last_success_at":"2026-12-31T01:00:00Z"},
                {"last_success_at":"2026-12-30T12:39:00Z"},
                {"sw_type":"ufm","collect_time":"2026-12-31 10:00:00"},
                {"_device_batch_utc":"invalid","last_success_at":"2026-12-30T12:40:00Z"}]
        self.assertEqual("2026-12-30T12:41:00Z", ui.PAGE_MOD._device_batch_utc(rows))
        self.assertIsNone(ui.PAGE_MOD._device_batch_utc([{},rows[2]]))

    def test_refresh_header_only_after_adoption(self):
        result=ui._run_node_json(self.prelude + r"""
(async () => {
 switchTab("etop");
 const current=RefreshCoordinator.getBundle("eth_val");
 const doc=JSON.parse(JSON.stringify(SUMMARY_DOC));
 doc.published_at="2026-12-30T11:11:01Z";
 doc.domains.eth_val.observed_at="2026-12-29T13:00:00Z";
 window.location.protocol="http:";
 global.fetch = async url=> ({ok:String(url).includes("summary.json"),status:200,
    headers:{get:()=>null},json:async()=>doc});
 const header=()=>document.getElementById("monitor-generated").textContent;
 const read=()=>document.getElementById("etop-generated").textContent;
 const first=await RefreshCoordinator.pollSummaryNow();
 const accepted=[header(),read()];
 doc.published_at="2026-12-31T23:11:00Z";
 doc.domains.eth_val.content_sha256="f".repeat(64);
 doc.domains.eth_val.observed_at="2026-12-31T22:00:00Z";
 const second=await RefreshCoordinator.pollSummaryNow();
 console.log(JSON.stringify([first,second,...accepted,header(),read()]));
 process.exit(0);
})().catch(e=>{console.error(e);process.exit(1);});
""")
        self.assertEqual([True,False], result[:2])
        self.assertIn("2026-12-30",result[2])
        self.assertIn("2026-12-29",result[3])
        self.assertEqual(result[2:4], result[4:])

    def test_validation_metadata_and_refresh_follow_adopted_content(self):
        bundles, _, _, _, _ = ui._build_full_9domain_artifacts()
        for tab, domain in (("etop", "eth_val"), ("itop", "ib_val")):
            bundle = bundles[domain]
            bundle.update(source="validation-latest.xlsx", generated="2026-12-30T12:45:09Z",
                          downloads=[{"href":"99-output-p2p/new.xlsx", "label":"Production"}])
            out = self.run_page("const b="+json.dumps(bundle)+";const tab="+json.dumps(tab)+r""";
RefreshCoordinator.injectDecodedBundleForTest(b.domain,'c'.repeat(64),b);
switchTab(tab);
const read = id=>document.getElementById(tab+'-'+id);
const result = [read("report").textContent,read("generated").textContent,
                read("downloads").querySelector("a").getAttribute("href")];
""")
            self.assertEqual("validation-latest.xlsx", out[0])
            self.assertIn("2026-12-30", out[1])
            self.assertEqual("99-output-p2p/new.xlsx", out[2])

    def test_unused_badge_follows_interface_without_changing_names_or_csv_values(self):
        link = ui._build_40col_link_bundle(12, domain="spx")
        ports = link["ports"]
        ports["is_unused"] = [1, 1] + [0] * 10
        ports["tone_bits"][:3] = [ui.hc.encode_tone_bits(ui.hc.REASON_UNPLANNED_UP), 0, 0]
        ports["severity"][:3] = [ui.hc.SEVERITY_WARNING, ui.hc.SEVERITY_GOOD, ui.hc.SEVERITY_GOOD]
        for i, state in enumerate(("up", "down", "up")):
            ports["oper_s"][i] = link["strings"].index(state)
        result = self.run_page("const b=" + json.dumps(link) + r""";
RefreshCoordinator.injectDecodedBundleForTest('spx', 'a'.repeat(64), b);
switchTab('spx');
spx.onShowSelectChange('all');
spx.expandAllGroups();
const markup = document.getElementById('spx-tbody').innerHTML;
const result = [0,1,2].map(i=>{
    const name = b.strings[b.ports.port_s[i]];
    const row = markup.split('data-port="'+name+'">')[1].split('</tr>')[0];
    const cells = Array.from(row.matchAll(/<td[^>]*>(.*?)<\/td>/g), m=>m[1]);
    const value = cells[b.headers.front_headers.indexOf('Interface')];
    const csv = _buildPortCellsFromBundle(b,i).exportCells[b.headers.export_headers.indexOf('Interface')];
    return [value.startsWith(name), (row.match(/unused-port-tag/g)||[]).length,
            value.includes('>(Unused)</span>'), value.includes('cell-warn'), csv === name];
});
""")
        self.assertEqual(result, [[True, 1, True, True, True], [True, 1, True, False, True],
                                  [True, 0, False, False, True]])

    def test_good_button_counts_devices_across_filters_and_includes_missing_devices(self):
        # Four devices with measurements (one healthy), plus one missing switch.
        link = ui._build_40col_link_bundle(12, domain="nvl", include_missing_dev=True)
        result = self.run_page("const b=" + json.dumps(link) + r""";
RefreshCoordinator.injectDecodedBundleForTest('nvl', '7'.repeat(64), b);
switchTab('nvl');
nvl.resetToAttention();
const label = () => document.getElementById('nvl-good-dev-btn').textContent;
const result = [label()];
nvl.toggleGoodDevices();
result.push(label());
document.getElementById('nvl-search').value='prod-missing-sw99';
nvl.applyFilters();
result.push(label());
nvl.toggleGoodDevices();
result.push(label());
""")
        self.assertEqual(result, ['Show Good (1/5)', 'Hide Good (1/5)', 'Hide Good (1/5)', 'Show Good (1/5)'])
        missing = ui.PAGE_MOD._build_missing_only_link_meta('nvl', ['first-switch', 'second-switch'])
        self.assertIn('Show Good (0/2)', ui.PAGE_MOD._render_link_problem_buttons('nvl', missing))
        # _link_for_page drops raw device records on a warm L2 hit, keeping the rollups.
        missing.pop('bundle_device_records')
        self.assertIn('Show Good (0/2)', ui.PAGE_MOD._render_link_problem_buttons('nvl', missing))

    def test_link_problem_group_stays_red_with_warnings_and_after_collapse(self):
        css = (Path(__file__).resolve().parents[1] / "monitor/templates/monitor_styles.css").read_text()
        for size, problems, verdict, background in ((4, 0, 1, "#fef9c3"), (5, 1, 2, "#fee2e2")):
            with self.subTest(problems=problems):
                link = ui._build_40col_link_bundle(size, domain="spx")
                result = self.run_page("const b=" + json.dumps(link) + r""";
RefreshCoordinator.injectDecodedBundleForTest('spx', 'c'.repeat(64), b);
switchTab('spx'); spx.onShowSelectChange('all'); spx.expandAllGroups();
const group = () => Array.from(document.getElementById('spx-tbody').innerHTML.matchAll(
    /<tr class="grp\b[^"]*"[^>]*>.*?<\/tr>/g), m => m[0]).find(r => r.includes('data-dev="air-leaf01"'));
const result = [group()];
spx.toggleSingleDevice('air-leaf01'); result.push(group());
""")
                self.assertIn("collapsed", result[1])
                for row in result:
                    self.assertIn(f"Problems: {problems} | Warnings: 1", row)
                    self.assertIn(f'data-verdict="{verdict}"', row)
                self.assertRegex(css, rf'tr\.grp\[data-verdict="{verdict}"\] td[^{{]*\{{[^}}]*background:\s*{background}')

    def test_show_good_restores_healthy_group_color_and_port_count_only_for_complete_groups(self):
        link = ui._build_40col_link_bundle(12, domain="nvl", include_missing_dev=True)
        result = self.run_page("const b=" + json.dumps(link) + r""";
RefreshCoordinator.injectDecodedBundleForTest('nvl', 'b'.repeat(64), b);
switchTab('nvl');
nvl.onShowSelectChange('problems');
const groups = () => Array.from(document.getElementById('nvl-tbody').innerHTML.matchAll(
    /<tr class="grp\b[^"]*"[^>]*>.*?<\/tr>/g), item => item[0]);
const healthy = () => groups().filter(row=>row.includes('grp-no-issue-badge'));
const result = [healthy().length];
nvl.toggleGoodDevices();
result.push(healthy().length, healthy()[0]?.includes('nvl-good-sw09'),
    healthy()[0]?.includes('No problem ports (1 port)'),
    groups().filter(row=>row.includes('data-verdict="0"')).length,
    groups().some(row=>row.includes('grp-unverified')&&!row.includes('grp-no-issue')));
const countPorts = () => (document.getElementById('nvl-tbody').innerHTML
    .match(/data-dev="nvl-good-sw09" data-port="/g) || []).length;
result.push(countPorts());
nvl.toggleSingleDevice('nvl-good-sw09');
result.push(countPorts());
nvl.toggleGoodDevices();
result.push(healthy().length);
""")
        self.assertEqual(result, [0, 1, True, True, 1, True, 0, 1, 0])

    def test_high_ber_counts_yellow_and_red_only_across_link_tabs(self):
        for domain in ("spx", "ibl", "nvl"):
            with self.subTest(domain=domain):
                link = ui._build_40col_link_bundle(12, domain=domain)
                bits = [ui.hc.REASON_BER_WARN, ui.hc.REASON_BER_HIGH, ui.hc.REASON_INVALID_BER,
                        ui.hc.REASON_BER_MISSING_ONLINE, ui.hc.REASON_ERR_NONZERO]
                link["ports"]["reason_bits"] = bits + [0] * 7
                link["ports"]["severity"] = [1, 2, 1, 1, 1] + [0] * 7
                result = self.run_page("const b=" + json.dumps(link) + r""";
const dom=b.domain;
RefreshCoordinator.injectDecodedBundleForTest(dom, 'a'.repeat(64), b);
switchTab(dom);
const btn=document.getElementById(dom+'-prob-ber');
const spec={showMode:'problems',activeProbs:new Set(['ber']),allProbs:['down','ber']};
const plan=deriveDisplayPlan(b,spec);
const result=[btn.textContent,plan.matchedPorts.map(r=>r.pIdx).sort(),plan.hiddenAttentionCount];
""")
                self.assertEqual(["High BER (2)", [0, 1], 3], result)

    def test_change_and_new_are_independent_of_problem_chips(self):
        link = ui._build_40col_link_bundle(60, domain="nvl")
        result = self.run_page("const b=" + json.dumps(link) + r""";
const n=b.ports.severity.length;
b.ports.is_new=Array(n).fill(0); b.ports.is_new[4]=1;
b.ports.is_changed=Array(n).fill(0); b.ports.is_changed[6]=1;
function count(mode,badge){return deriveDisplayPlan(b,{showMode:mode,badge,activeProbs:new Set()}).matchedPorts.length}
const result=[count('changes',null),count('problems','chg'),count('problems','new'),count('problems','same')];
""")
        self.assertEqual(result, [2, 1, 1, 58])


if __name__ == "__main__":
    unittest.main()
