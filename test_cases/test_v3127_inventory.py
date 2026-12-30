"""Project master and local selections are separate contracts."""
import csv
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from tools import inventory_subset as inv
from tools import project_contract as contract

ROOT = Path(__file__).resolve().parents[1]
CLASSIFIER = ROOT / 'DAY0-Prepare/devices-classify.py'
MASTER = '02-devices_config.csv'
ROWS = """hostname,type,eth0_ip,note
a,eth,192.0.2.1,"name, x"
b,eth_spx,192.0.2.2,
j,eth_jump,192.0.2.3,
c,ib,192.0.2.4,
u,server_ufm,192.0.2.5,
n,nvl,192.0.2.6,
x,server,192.0.2.7,
"""

class ClassificationTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.p = Path(t.name).resolve()
        self.m = self.p / MASTER
        self.m.write_text(ROWS)
        self.work = self.p / 'work'
        self.work.mkdir()

    def classify(self, *args):
        r = subprocess.run([sys.executable,'-B',str(CLASSIFIER),'--input-file',str(self.m),*args],
                           cwd=self.work, text=True,capture_output=True)
        self.assertEqual(0,r.returncode,r.stderr)
    def rows(self, name):
        with (self.p/name).open(encoding='utf-8-sig',newline='') as f:
            data = list(csv.reader(f))
        self.assertEqual(['hostname','type','eth0_ip','note'], data[0])
        return data[1:]

    def test_cli_shared_helpers_and_migration(self):
        (self.p/'ib.csv').symlink_to(MASTER)
        self.classify()
        self.assertEqual(self.m.read_text(),ROWS)
        self.assertFalse((self.p/'ib.csv').is_symlink())
        self.assertEqual([x[0] for x in self.rows('ib.csv')],['j','c','u'])
        self.assertEqual([x[0] for x in self.rows('nvsw.csv')],['j','n'])
        self.assertEqual(self.rows('eth.csv'),[['a','eth','192.0.2.1','name, x'],['b','eth_spx','192.0.2.2','']])
        self.m.write_text(ROWS.replace('c,ib','c,nvl'))
        self.classify('--output-types','ib,nvsw')
        self.assertEqual([x[0] for x in self.rows('ib.csv')],['j','u'])
        self.assertEqual([x[0] for x in self.rows('nvsw.csv')],['j','c','n'])
        self.classify()
        self.assertFalse((self.work/'ib.csv').exists())

    def test_local_and_outputs(self):
        inv.refresh_classifications(self.m)
        f = self.work/'ib.csv'
        f.write_text(ROWS.splitlines()[0]+'\n'+ROWS.splitlines()[4]+'\n')
        self.assertEqual(inv.network_path(self.work,self.p,'ib.csv'), f)
        inv.refresh_classifications(self.m)
        self.assertEqual(len(f.read_text().splitlines()),2)
        for text in ('',ROWS.splitlines()[0]+'\n',ROWS.replace('c,ib','c,nvl'),ROWS+ROWS.splitlines()[4]):
            f.write_text(text)
            with self.assertRaises(ValueError):
                inv.network_path(self.work,self.p,'ib.csv')
        f.unlink()
        self.assertEqual(inv.network_path(self.work,self.p,'ib.csv'),self.p/'ib.csv')
        def path():
            return inv.output_path(self.work,self.p,'logs','99-output/logs')
        self.assertEqual(path(),self.p/'99-output/logs')
        (self.work/'logs').mkdir()
        self.assertEqual(path(),self.work/'logs')

    def test_legacy_real_selection_preserved(self):
        f=self.p/'ib.csv'
        subset=ROWS.splitlines()[0]+'\n'+ROWS.splitlines()[4]+'\n'
        f.write_text(subset)
        with self.assertRaisesRegex(ValueError,'ib.csv'):
            inv.refresh_classifications(self.m)
        self.assertEqual(f.read_text(),subset)
        self.assertFalse((self.p/'eth.csv').exists())

    def test_setup_contract(self):
        for d in ('upgrade','initial-setup'):
            self.assertIn('nvlink/bringup/'+d,contract.PROJECT_FILES_LINK_DIRS)
        entries=[s for s in contract.SETUP_LINK_SPECS if Path(s.path).name in ('eth.csv','ib.csv','nvsw.csv')]
        self.assertEqual(len(entries),9)
        for s in entries:
            self.assertEqual((s.base,s.target),('project',Path(s.path).name))

    def test_project_mutation_and_scope(self):
        inv.refresh_classifications(self.m)
        f=self.p/'ib.csv'
        self.assertTrue(inv.generated(f))
        self.m.write_text(ROWS.replace('192.0.2.4','192.0.2.41'))
        with self.assertRaises(ValueError):
            inv.network_path(self.work,self.p,'ib.csv')
        inv.refresh_classifications(self.m,dry_run=True)
        self.assertEqual(self.rows('ib.csv')[1][2],'192.0.2.4')
        inv.refresh_classifications(self.m)
        self.assertEqual(self.rows('ib.csv')[1][2],'192.0.2.41')
        f.write_text('')
        self.assertFalse(inv.generated(f))
        with self.assertRaises(ValueError):
            inv.refresh_classifications(self.m)

    def test_aliases_for_management_relays(self):
        from tools import fleet_distribution
        (self.p/'04-device-aliases.csv').write_text('Source,P2P Device Name,Alias,Generator Name\np2p,c,plan-c,\np2p,a,plan-a,\n')
        dot=self.p/'links.dot'
        dot.write_text('"plan-c":"mgmt" -- "plan-a":"swp2"\n')
        groups, notes=fleet_distribution.oob_groups(dot,['c'])
        self.assertEqual({'c':'a'},groups)
        self.assertEqual([],notes)

    def test_management_template(self):
        import runpy
        from unittest.mock import patch
        m=runpy.run_path(str(ROOT/'nvlink/bringup/initial-setup/initial-setup.py'))
        inv.refresh_classifications(self.m)
        inventory, peers=m['load_devices'](self.p/'nvsw.csv',target_type='nvl',project_dir=self.p)
        self.assertEqual({'n'},set(inventory))
        self.assertIn('a',peers)
        book=self.p/'intra-rack.xlsx'
        book.write_bytes(b'A')
        with patch('ztp.tools.p2p_standardize.inspect_intra_rack_binding',
                   return_value={'links':[('a','swp3','n','eth0'),('a','swp4','n','bmc'),('a','swp5','x','eth0')]}):
            extra=m['add_rack_management']([],inventory,self.p)
            self.assertEqual([m['Link']('a','swp3','n','eth0')],extra)
            planned=[m['Link']('a','swp1','n','eth0')]
            self.assertEqual(planned,m['add_rack_management'](planned,inventory,self.p))
            h=m['rack_digest'](self.p)
            book.write_bytes(b'B')
            self.assertNotEqual(h,m['rack_digest'](self.p))

    def test_local_scope_uses_effective_values(self):
        f=self.work/'ib.csv'
        f.write_text(ROWS.splitlines()[0]+'\n'+ROWS.splitlines()[4]+'\n')
        active=ROWS.replace('192.0.2.4','192.0.2.44')
        result=inv.restrict_payload(active.encode(),f).decode().splitlines()
        self.assertEqual(result,[active.splitlines()[0],active.splitlines()[4]])
        with self.assertRaises(ValueError):
            inv.restrict_payload(ROWS.splitlines()[0].encode(),f)

    def test_classification_uses_selected_plan_and_resolves_both_names(self):
        import openpyxl,runpy
        def plan(path, source, dest):
            book=openpyxl.Workbook()
            ws=book.active
            ws.append(['Name','Port','Name','Port'])
            ws.append([source, 'swp3',dest,'mgmt'])
            ws.append(['n','eth0','b','swp9'])
            ws.append(['n','bmc','a','swp5'])
            book.save(path)
        (self.p/'04-device-aliases.csv').write_text('Source,P2P Device Name,Alias,Generator Name\np2p,c,plan-c,\np2p,a,plan-a,\n')
        book=self.p/'p2p.xlsx'
        plan(book,'plan-a','plan-c')
        self.classify()
        self.assertEqual(self.rows('ib.csv')[0],['a','eth_jump','192.0.2.1','name, x'])
        self.assertEqual([x[:2] for x in self.rows('nvsw.csv')],[['b','eth_jump'],['j','eth_jump'],['n','nvl']])
        self.assertEqual(self.m.read_text(),ROWS)
        for name in ('ib.csv','nvsw.csv','eth.csv'):
            self.assertEqual(inv.network_path(self.work,self.p,name),self.p/name)
        m=runpy.run_path(str(ROOT/'infiniband/bringup/xdr-initial-setup/initial-setup.py'))
        links=m['management_links'](book,{},self.p)
        self.assertEqual((links[0].left_device,links[0].right_device),('a','c'))
        self.assertEqual(m['_compare_nvl_csv_bytes']((self.p/'nvsw.csv').read_bytes(),self.m.read_bytes()),[])
        self.m.write_text(ROWS.replace("192.0.2.1,", "192.0.2.101,"))
        book.rename(book.with_suffix(".bak"))
        inv.refresh_classifications(self.m, identity_only=True)
        self.assertEqual(self.rows("ib.csv")[0][:3], ["a", "eth_jump", "192.0.2.101"])
        self.assertEqual(self.rows("nvsw.csv")[0][:2], ["b", "eth_jump"])
        plan(book,'b','c')
        inv.refresh_classifications(self.m)
        self.assertEqual([x[0] for x in self.rows('ib.csv')],['b','j','c','u'])
        self.assertEqual([x[1] for x in self.rows('eth.csv')],['eth','eth_spx'])

    def test_setup_selects_new_p2p_before_classifying_and_replaces_old_peers(self):
        import openpyxl
        from test_cases.test_independent_ib_csv_workflow import IbInventorySandbox
        with tempfile.TemporaryDirectory() as home:
            site = IbInventorySandbox(Path(home))
            source = site.project / MASTER
            original = source.read_bytes()
            for n, expected in ((1, True), (2, False), (1, True)):
                book = openpyxl.Workbook()
                book.active.append(["Name", "Port", "Name", "Port"])
                book.active.append(["EXAMPLE-IB-Leaf01", "mgmt" if n == 1 else "swp1",
                                    "EXAMPLE-OOB-Leaf01", "swp1"])
                book_path = site.project / f"Site P2P_v{n}.0.xlsx"
                book.save(book_path)
                cmd = [sys.executable, "-B", str(site.http / "DAY0-Prepare/01-a-setup.py"),
                       "-y", "--host-role=workstation", "--no-upgrade",
                       "--p2p-file=" + book_path.name, str(site.project)]
                result = site.run(cmd)
                self.assertEqual(result.returncode, 0, result.stdout[-1800:])
                self.assertEqual((site.project / "p2p.xlsx").resolve(), book_path)
                ib = site.project / "ib.csv"
                self.assertFalse(ib.is_symlink())
                self.assertEqual("EXAMPLE-OOB-Leaf01,eth_jump," in ib.read_text(), expected)
                self.assertEqual(source.read_bytes(), original)
                self.assertEqual((site.http / "infiniband/monitor/ib.csv").resolve(), ib)
