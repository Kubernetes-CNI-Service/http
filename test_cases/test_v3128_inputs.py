"""Operator contracts for v3.1.28 inputs and load publication."""
from pathlib import Path
import tempfile
import unittest
from tools import project_contract as contract

ROOT = Path(__file__).resolve().parents[1]


class ServiceAndReportTests(unittest.TestCase):
    def test_minerva_independent_from_bcm_and_validation(self):
        doc = {"schema_version": 2, "common": {"mgmt": {
            "bcm": {"status": "enabled", "endpoint": "https://192.0.2.10"}}}}
        self.assertEqual("disabled", contract.normalize_minerva_policy(doc)["status"])
        config = {"status": "enabled", "endpoint": "https://192.0.2.11", "verify_tls": "ca.pem"}
        doc["common"]["mgmt"]["minerva"] = config
        resolved = contract.normalize_minerva_policy(doc)
        self.assertEqual(("minerva.pem", "minerva.key", "ca.pem"),
                         tuple(resolved[x] for x in ("cert", "key", "verify_tls")))
        self.assertEqual("bcm-admin.key", contract.normalize_bcm_policy(doc)["key"])
        config["key"] = "../bad.key"
        with self.assertRaisesRegex(ValueError, "common.mgmt.minerva.key"):
            contract.normalize_minerva_policy(doc)

    def test_report_digest_distinguishes_network_and_membership(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            master = p/"02-devices_config.csv"
            master.write_text("hostname,type\nA,eth_spx\nB,spx_leaf\nC,server_minerva\n")
            self.assertEqual({"a": "eth", "b": "spx"}, contract.validation_switch_networks(p))
            def compute(net):
                return contract.compute_eth_validation_provenance(project_dir=p, network=net)
            old = compute("eth")
            other = compute("spx")
            self.assertEqual("spx", other["report_properties"]["lldp_prov_network"])
            self.assertNotEqual(old["provenance_sha256"],other["provenance_sha256"])
            master.write_text("hostname,type\nA,eth_spx\nB,eth\nC,server_minerva\n")
            for net, prev in (("eth", old), ("spx", other)):
                self.assertNotEqual(prev["provenance_sha256"],compute(net)["provenance_sha256"])

    def test_six_inventories_and_identity(self):
        from tools import device_identity as identity, devices_csv, inventory_subset as inv
        import csv
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            master = p / inv.MASTER
            master.write_text("hostname,type,eth0_ip\na,eth,\nb,eth_spx,\nc,spx,\nd,spx_leaf,\ne,spx_spine,\nf,server_bcm,\ng,server_minerva,\nh,server_ufm,\n")
            inv.refresh_classifications(master)
            for k, expected in {"eth":["eth","eth_spx"],"ib":["server_ufm"],"nvsw":[],
                                "spx":["spx","spx_leaf","spx_spine"],"bcm":["server_bcm"],
                                "minerva":["server_minerva"]}.items():
                with (p/(k+".csv")).open() as f:
                    self.assertEqual(expected, [r["type"] for r in csv.DictReader(f)])
            for role in ("spx_leaf", "spx_spine", "spx"):
                self.assertEqual("spx", identity.monitoring_network(role))
                self.assertEqual("eth", identity.device_network_from_type(role))
                self.assertEqual("ztp", devices_csv.resolve_device_config_method(role))
                self.assertEqual("ztp", contract.resolve_device_config_method(role))
            self.assertEqual("eth", identity.monitoring_network("eth_spx"))
            for server in ("server_bcm","server_minerva"):
                self.assertIn(server, devices_csv.NO_EXECUTOR_DEVICE_TYPES)

    def test_network_setup_contract(self):
        links = {item.path:item.target for item in contract.SETUP_LINK_SPECS}
        for folder,name in (("ethernet","bcm"), ("spectrumX","spx"), ("spectrumX","minerva")):
            self.assertEqual(name+".csv", links[folder+"/monitor/"+name+".csv"])
            for end in ("-status","-info"):
                self.assertEqual("99-output-monitor/"+folder+"/"+name+end,links[folder+"/monitor/"+name+end])
        self.assertIn("spectrumX/monitor",contract.PROJECT_FILES_LINK_DIRS)
        self.assertIn("spectrumX/publickey",contract.PUBLICKEY_DIRECTORIES)
        self.assertEqual("99-output-monitor/ethernet/eth_spx-link",links["ethernet/monitor/eth_spx-link"])
        self.assertNotIn("ethernet/monitor/spx-link",links)

    def test_mini_transaction_preserves_business_and_server_exclusion(self):
        from test_cases.test_activate_project_workflow import Workspace, FIRST
        import yaml, os, copy
        from pathlib import Path
        import sys
        from unittest.mock import patch
        with patch.dict(sys.modules), patch.object(sys, "path", sys.path[:]), tempfile.TemporaryDirectory() as d:
            ws=Workspace(Path(d))
            p=ws.project(FIRST)
            glob=p/'01-global.yaml'
            g=yaml.safe_load(glob.read_bytes())
            default=yaml.safe_load((ROOT / 'DAY0-Prepare/template/01-global.yaml').read_bytes())
            default['common']['mgmt']=g['common']['mgmt']
            default['switches']=default['switches'][:1]
            default['switches'][0]['eth']['system']['aaa']['user']['cumulus']['hashed-password']='$6$fixture$safe-value'
            g=default
            spx=copy.deepcopy(g['switches'][0]['eth'])
            spx.update({'version':'5.19.0','yaml-file':{'source':'fabricstudio','input':'fabricstudio/spx.yaml','planes':[0]}})
            g['switches'].append({'spx':spx})
            glob.write_text(yaml.safe_dump(g,sort_keys=False))
            inv=p/'02-devices_config.csv'

            data=[(ROOT / 'DAY0-Prepare/template/02-devices_config.csv').read_text().splitlines()[0]]
            for n,name in enumerate(['leaf-p0-su00-r0-0','spine-p0-s00','spine-p0-s01'],21):
                row=['']*len(data[0].split(','))
                row[:8]=[name,'',('spx_leaf','spx_spine','spx')[n-21],'mini','192.0.2.'+str(n),'24','192.0.2.1','02:00:00:00:00:'+str(n)]

                data.append(','.join(row))
            data.extend(['bcm01,,server_bcm,,192.0.2.40','minerva01,,server_minerva,,192.0.2.41'])
            inv.write_text('\n'.join(data)+'\n')
            before=inv.read_bytes()
            fs=p/'fabricstudio/spx.yaml'
            fs.parent.mkdir(exist_ok=True)
            spec={'schema_version':1,'fabric':{'topology':'two-tier','ra_version':'2.4','platform':'GB300','model':'SN5610','cumulus_version':'5.19.0','network_mode':'l3evpn','plane_count':2,'su_count':1,'spine_count':2,'rail_count':1,'leaves_per_rail':1,'hosts_per_su':1},'tenants':[{'name':'tenant01','vni':4001,'default':True}]}
            fs.write_text(yaml.safe_dump(spec))
            raw=fs.read_bytes()
            def check(which,proc,ok=True):
                if (proc.returncode==0)!=ok:
                    self.fail(which+" "+proc.stdout[-1200:])
                assert inv.read_bytes()==before and not (p/'99-output-ztp/mini').exists()
            import openpyxl,shutil
            book=openpyxl.Workbook()
            tab=book.active
            tab.title='TAN-Test'
            tab.append(['Hostname','Port','Hostname','Port'])
            for n in [0,1]:
                tab.append(['leaf-p0-su00-r0-0','swp'+str(n+1),'spine-p0-s0'+str(n),'swp1'])
            book.save(next(p.glob('*.xlsx')))
            shutil.copytree(ws.http/'DAY0-Prepare/template/p2p-rules',p/'p2p-rules')
            rules=p/'p2p-rules/01-inventory.log'
            rules.write_text(rules.read_text().replace('[Eth-SW]','[Eth-SW]\nleaf-p0-*\nspine-p0-*'))
            check("setup" ,ws.setup(FIRST,'-y'))
            for item in ("bcm.csv", "spx.csv", "minerva.csv"):
                net = "ethernet" if item == "bcm.csv" else "spectrumX"
                self.assertTrue((p/item).is_file() and not (p/item).is_symlink())
                self.assertTrue((ws.http/net/"monitor"/item).samefile(p/item))
            check("preview",ws.load_dry_run(FIRST))
            assert raw==fs.read_bytes()
            fs.unlink()
            failed=ws.load_dry_run(FIRST)
            check('missing',failed,False)
            saved=spx['yaml-file']
            spx['yaml-file']={'source':'built-in'}
            glob.write_text(yaml.safe_dump(g,sort_keys=False))
            check('builtin',ws.load_dry_run(FIRST))
            spx['yaml-file']=saved
            glob.write_text(yaml.safe_dump(g,sort_keys=False))
            fs.write_bytes(raw)
            check('restore',ws.load_dry_run(FIRST))
            from test_cases.module_loader import load_script
            load=load_script('isolated_mini_cli', ws.http/'DAY0-Prepare/11-load.py')
            assert load.ZTP_DIR==ws.http/'ztp'
            from unittest.mock import patch
            from contextlib import redirect_stdout,redirect_stderr
            import io,site
            def generate(label):
                with patch.object(load,'runtime_os',return_value="Linux"), patch.dict(os.environ, HOME=str(ws.home),PYTHONUSERBASE=site.getuserbase()):
                    capture=io.StringIO()
                    with redirect_stdout(capture),redirect_stderr(capture):
                        result=load.main([str(p),'--host-role','workstation','--prod','--switch','eth','--no-upgrade'])
                    out=capture.getvalue()
                    if label=='missing':
                        assert result!=0 and 'spx.yaml' in out and '[mini] 已保存' in out, out[-1200:]
                    else:
                        assert result==0,out[-1200:]
            generate('complete')
            def pubfiles():
                return {str(f):f.read_bytes() for f in (p/'99-output-eth').glob('*_combine/*.yaml')}
            def minifiles():
                return [f.read_bytes() for f in sorted((p/'99-output-ztp/mini').glob('*/spx/leaf-p0-su00-r0-0.yaml'))]
            def leaf():
                path=sorted((p/'99-output-eth').glob('*_combine/leaf-p0-su00-r0-0.yaml'))[-1]
                v=yaml.safe_load(path.read_bytes())[0]['set']
                assert v['system']['hostname']=='leaf-p0-su00-r0-0'
                assert '192.0.2.21/24' in str(v['interface']['eth0'])
                return v
            import time
            completed=pubfiles()
            original=leaf()
            assert 'bgp' in str(original) and 'swp' in str(original['interface'])
            fs.unlink()
            time.sleep(1.1)
            generate('missing')
            assert completed==pubfiles() and len(minifiles())==2
            spx['yaml-file']={'source':'built-in'}
            glob.write_text(yaml.safe_dump(g,sort_keys=False))
            time.sleep(1.1)
            generate('minimal')
            assert 'swp' not in str(leaf()['interface']) and 'bgp' not in str(leaf())
            fs.write_bytes(raw)
            spx['yaml-file']=saved
            glob.write_text(yaml.safe_dump(g,sort_keys=False))
            time.sleep(1.1)
            generate('restored')
            assert original==leaf() and inv.read_bytes()==before and fs.read_bytes()==raw
            assert len(minifiles())==4 and len(set(minifiles()))==1

    def test_setup_and_load_spx_gate_reads_commented_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            master = Path(d) / "02-devices_config.csv"
            master.write_text("# inventory\n\nhostname,type,template\nleaf,eth_spx,tan-leaf\n")
            contract.validate_spx_inventory({}, master)
            with master.open("a") as f:
                f.write("fabric,spx_leaf,mini\n")
            with self.assertRaisesRegex(ValueError, "fabric.*spx.version"):
                contract.validate_spx_inventory({}, master)
            contract.validate_spx_inventory({"switches":[{"spx":{"version":"5.19.0"}}]}, master)

    def test_independent_spx_version_and_sources(self):
        doc = {"schema_version":2, "switches":[{"eth":{"version":"5.15.0"}}]}
        with self.assertRaisesRegex(ValueError, "spx.version"):
            contract.validate_spx_templates(doc, [("sw","mini")])
        doc["switches"].append({"spx":{"version":"5.19.0","yaml-file":{}}})
        contract.validate_spx_templates(doc, [("sw","mini")])
        with self.assertRaisesRegex(ValueError, "mini"):
            contract.validate_spx_templates(doc, [("sw","tan-leaf")])
        config = {"common":{"mgmt":{"minerva":{"status":"disabled","endpoint":"https://192.0.2.1"}}}}
        before = contract.compute_global_yaml_domain_hashes(config)
        config["common"]["mgmt"]["minerva"]["endpoint"] = "https://192.0.2.2"
        after = contract.compute_global_yaml_domain_hashes(config)
        self.assertEqual(before["ztp_delivery_sha256"], after["ztp_delivery_sha256"])
        self.assertNotEqual(before["independent_ops_sha256"], after["independent_ops_sha256"])

    def test_local_spx_never_uses_eth_rows(self):
        from tools import inventory_subset as inv
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/inv.MASTER).write_text("hostname,type\na,eth_spx\nb,spx_leaf\n")
            local = p/"command"
            local.mkdir()
            (local/"spx.csv").write_text("hostname,type\na,eth_spx\n")
            with self.assertRaisesRegex(ValueError, "spx.csv"):
                inv.network_path(local,p,"spx.csv")

    def test_management_readers_split_monitor_only_servers(self):
        import hashlib
        from tools import etc_hosts
        from test_cases.module_loader import load_script
        from ztp.tools import config_sync_authority, environment_probe, ztp_event_timeline, topology_rules
        manual = load_script("manual28", ROOT/"ztp/manual-ztp.py")
        diag = load_script("diagnostics28", ROOT/"tools/collect-ztp-diagnostics.py")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            path = p / "02-devices_config.csv"
            header = (ROOT/"DAY0-Prepare/template"/path.name).read_text().splitlines()[0]
            lines = [header]
            for n,role in enumerate(("spx_leaf","spx_spine","spx","eth_spx"),1):
                row = [""]*len(header.split(","))
                row[:8] = ["node"+str(n),"",role,"mini","192.0.2."+str(n),"24","192.0.2.254","02:00:00:00:00:0"+str(n)]
                lines.append(",".join(row))
            lines.extend(["head,,server_bcm,,192.0.2.10","ops,,server_minerva,,192.0.2.11"])
            path.write_text("\n".join(lines)+"\n")
            raw = path.read_bytes()
            self.assertIsNotNone(etc_hosts.project_bound_master_rows(raw,hashlib.sha256(raw).hexdigest()))
            self.assertEqual(4,len(environment_probe.load_inventory(str(path),"prod")))
            for role in ("spx_leaf","spx_spine"):
                self.assertIn(role,config_sync_authority.METHOD_EXECUTORS["ztp_monitor_cycle"][1])
                self.assertTrue(manual.type_matches(role,"spx"))
                self.assertIn("Eth-SW", str(topology_rules.unknown_inventory_comments(["node"],{"node":{role}})))
            for result in (manual.read_devices(path,dhcp_leases=p/"empty"),
                           ztp_event_timeline.load_project_devices(path),diag._csv_device_fallback_records(p)):
                self.assertEqual(["node1","node2","node3","node4"],sorted(r["hostname"] for r in result))
