"""Operator workflows introduced for 3.1.27."""
import os
from pathlib import Path
import tempfile
import runpy
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]


class OperatorTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.p=Path(tmp.name)

    def test_ssh_selection(self):
        mod=runpy.run_path(str(ROOT/'tools/helper-prepare-ssh.py'))
        f=self.p/'02-devices_config.csv'
        f.write_text('hostname,type,eth0_ip\n' + ''.join(
            f'leaf{i:03d},{kind},192.0.2.{i}\n' for i,kind in enumerate(
                ('eth','eth_spx','eth_jump','ib','nvl','server','server_ufm'),1)))
        self.assertEqual([x[1] for x in mod['targets'](f,None,None)],
                         ['cumulus']*3+['admin']*2)
        self.assertEqual(mod['targets'](f,'ib','leaf[002-005]'),[('leaf004','admin','192.0.2.4')])
        self.assertEqual(mod['targets'](f,'eth','leaf004'),[])
        f.write_text('hostname,type,eth0_ip\na,eth_spx,192.0.2.1\nb,spx_leaf,192.0.2.2\n')
        groups={}
        rows=mod['targets'](f,None,None,groups=groups)
        self.assertEqual(['eth','spx'],[groups[row[0]] for row in rows])

    def test_password_not_in_arguments_and_check_again(self):
        m=runpy.run_path(str(ROOT/'tools/helper-prepare-ssh.py'))
        node=('node','admin','192.0.2.1')
        with patch('subprocess.run',return_value=SimpleNamespace(returncode=0)) as call:
            self.assertTrue(m['install'](node,'ssh-ed25519 AAAA','only-in-fd'))
        self.assertEqual(call.call_count,2)
        self.assertNotIn('only-in-fd',str(call.call_args_list))
        self.assertIn('BatchMode=yes',call.call_args.args[0])

    def test_interpreter_selection_locked_targets(self):
        from infra import deps
        t={'platforms':['linux-cp312-x86_64']}
        with patch.object(deps.shutil,'which',return_value='/tools/python3.12'),patch.object(
                deps,'probe_platform',return_value='linux-cp312-x86_64'):
            self.assertEqual(deps.compatible_python(t,self.p,'linux-cp314-x86_64'),'/tools/python3.12')

    def test_worker_dependencies(self):
        from tools import ssh_key_preparation as trusted
        import shutil
        base=self.p/'ztp/tools'
        base.mkdir(parents=True)
        for name in ('_bounded_process.py','_bounded_process_launcher.py'):
            shutil.copyfile(ROOT/'ztp/tools'/name,base/name)
        trusted.prepare_backup_dependencies(self.p)
        (base/'_bounded_process.py').write_bytes(b'bad')
        with self.assertRaisesRegex(ValueError,'_bounded_process.py'):
            trusted.prepare_backup_dependencies(self.p)

    def test_image_verification(self):
        import sys
        with patch.object(sys,'path',[str(ROOT/'tools'),*sys.path]):
            from fleet_engine import PackageInfo
        image=self.p/'image.bin'
        image.write_bytes(b'abc')
        pkg=SimpleNamespace(file=image.name,path=str(image),url=None)
        digest='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        side=self.p/'image.bin.sha256'
        self.assertIsNone(PackageInfo.read(pkg).sidecar)
        for text in (digest,digest.upper()+'  image.bin',digest+' *image.bin'):
            side.write_text(text+'\n')
            self.assertEqual(PackageInfo.read(pkg).sha256,digest)
        for text in ('',digest+'  other.bin','0'*64,digest+'\n'+digest):
            side.write_text(text)
            with self.assertRaises(ValueError):
                PackageInfo.read(pkg)

    def test_only_needed_packages(self):
        import sys
        with patch.object(sys,'path',[str(ROOT/'tools'),*sys.path]):
            from ibsw_device import IbFamily
        os_image=SimpleNamespace(file='os.bin',path='/demo/os.bin')
        bios=SimpleNamespace(file='unused.bin',path='/demo/unused.bin')
        family=IbFamily(SimpleNamespace(os=[os_image],bios=bios,cpld_burn=None))
        self.assertEqual([os_image],family.required_packages(SimpleNamespace(needed=['os'],os_path=[os_image])))

    def test_ha_rolling_plan(self):
        from test_cases.test_ufm_setup_upgrade import ufm
        a,b='2.6.1-5','2.7.10-3'
        self.assertEqual(ufm.rolling_steps(a,a,b),['standby','failover','primary'])
        self.assertEqual(ufm.rolling_steps(a,b,b),['failover','primary'])
        self.assertEqual(ufm.rolling_steps(b,a,b),['standby'])
        self.assertEqual(ufm.rolling_steps(b,b,b),[])
        with self.assertRaises(ufm.UfmError):
            ufm.rolling_steps('2.8.0-1',b,b)

    def test_ha_runtime_roles_and_stop(self):
        from test_cases.test_ufm_setup_upgrade import ufm
        from unittest.mock import Mock
        nodes=[SimpleNamespace(hostname=n) for n in ('one','two')]
        for apply, healthy in ((False,True),(True,True),(True,False)):
            with self.subTest(apply=apply,healthy=healthy):
                s=object.__new__(ufm.Session)
                s.apply=apply
                s.plan=SimpleNamespace(version='2.7.10-3',vip='192.0.2.1',role_of=lambda n:n.hostname)
                s.say=s.authorize=s.connect=Mock()
                s.ha_log=lambda name:'/root/.setup/run/switch.log'
                s.rolling_roles=Mock(return_value=(nodes[1],nodes[0]))
                versions={'one':'2.6.1-5','two':'2.6.1-5'}
                s.rolling_version=lambda node,result:versions[node.hostname]
                events=[]
                def upgrade(node,result):
                    events.append(node.hostname)
                    versions[node.hostname]=s.plan.version
                    return 'UPGRADED'
                s.step_upgrade=upgrade
                s.run_script=lambda n,*a:events.append('switch-'+n.hostname)
                s.wait_ha_status=Mock(side_effect=None if healthy else ufm.UfmError('DRBD'))
                s.rolling_roles=lambda ns,rs,expected=None: (expected or nodes[1],nodes[0])
                s.ha_upgrade(nodes)
                self.assertEqual(events,([] if not apply else
                    ['one','switch-two','two'] if healthy else ['one']))

    def test_ztp_optional_checksum_and_transport_errors(self):
        import subprocess
        path=ROOT/'ztp/templates/ztp-bootstrap.sh'
        text=path.read_text()
        snippet=text[text.index('ztp_verify_install_image() {'):].split('\n}',1)[0]+'\n}'
        harness='''
log() { :; }
ztp_curl() {
  if [[ "$*" == *'.sha256'* ]]; then
    printf '%s' "$CHECKSUM" > "$TMP_DIR/selected.sha256"
    printf '%s' "$HTTP_STATUS"
  else
    printf abc > "$TMP_DIR/selected.bin"
  fi
}
USE_IMG_URL=http://example.test/selected.bin
ztp_verify_install_image || exit 1
printf '%s' "$USE_IMG_URL"
'''
        digest='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        for status,value,ok in [('404','unused',True),('403','',False),('500','',False),
                                ('200',digest,True),('200',digest+'  selected.bin',True),
                                ('200',digest+'  wrong.bin',False),('200','0'*64,False)]:
            r=subprocess.run(['bash','-c',snippet+harness],capture_output=True,text=True,
                             env=dict(os.environ,TMP_DIR=str(self.p),HTTP_STATUS=status,CHECKSUM=value))
            self.assertEqual(r.returncode==0,ok,(status,r.stderr))
            if ok:self.assertEqual(r.stdout, 'http://example.test/selected.bin' if status=='404' else str(self.p/'selected.bin'))
