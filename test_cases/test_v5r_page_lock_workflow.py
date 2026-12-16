"""W4. Real, unprivileged deployment exclusion; no valid LOAD target or services."""
import hashlib
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import unittest

from test_cases import test_monitor_switch_status_eth_dot_workflow as eth


LOAD_FILES = ("DAY0-Prepare/11-load.py", "tools/generation_report.py",
              "tools/infra_components.py", "tools/ssh_key_preparation.py",
              "tools/operator_identity.py", "tools/_package_common.py")
BUSY = "另一个 load 或人工 ZTP/重置操作正在使用部署 release；请等待其完成后重试"


def child(root, action, signal_fd=-1, release_fd=-1):
    sys.path[:0] = [str(root / "tools"), str(root)]
    import finished_project_state
    finished_project_state.FINISH_STATE_ROOT = root / "absent-finish-state"
    if action == "load":
        load = eth.load_module("v5r_load_w4", root / "DAY0-Prepare/11-load.py")
        return load.main(["--host-role=workstation", str(root / "outside-DAY0")])
    def wait():
        os.write(signal_fd,b"R")
        if not select.select([release_fd], [], [], 25)[0] or os.read(release_fd,1) != b"G":
            raise RuntimeError("test gate was not released")
    if action == "lock":
        from deployment_lock import deployment_lock
        with deployment_lock(root):
            wait()
        return 0
    page = eth.load_module("v5r_page_w4",root/"monitor/generate-monitor-html.py")
    if action == "publish":
        import errno
        import fcntl
        original = os.replace
        def at_first_replace(src, dst, *a, **kw):
            if dst == "rack-links-lldpq.dot":
                # A shared publisher would also block LOAD; require an exclusive publisher.
                with (root / ".deployment.lock").open("rb") as reader:
                    try:
                        fcntl.flock(reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    except OSError as exc:
                        if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                            raise
                    else:
                        raise AssertionError("shared reader acquired deployment lock during DOT publication")
                wait()
            return original(src,dst,*a,**kw)
        os.replace = at_first_replace
    reason=page._generate_page_lldpq("prod",{"production":[{"hostname":"leaf01"}]})
    loaded = "_http_v5_eth_converter" in sys.modules
    if action == "publish":
        return 0 if loaded and reason is None else 2
    raise ValueError("unknown test child action: " + action)


class PageVersusLoad(unittest.TestCase):
    def test_first_replace_excludes_real_load_and_reverse_excludes_page(self):
        fixture = eth.EthernetPageProducts("test_same_input_page_and_original_cli_publish_identical_triplet")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root=fixture.root
        for name in LOAD_FILES:
            dest=root/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(eth.ROOT/name,dest)
        def snapshot(base):
            data={}
            for path in base.rglob("*"):
                if path.is_symlink():
                    data[str(path.relative_to(base))]=os.readlink(path)
                elif path.is_file() and path.name != ".deployment.lock":
                    data[str(path.relative_to(base))]=(path.stat().st_ino,
                        hashlib.sha256(path.read_bytes()).hexdigest())
            return data
        def spawn(action,write=-1,read=-1):
            boot=("from test_cases.test_v5r_page_lock_workflow import Path,child;"
                  "import sys;sys.exit(child(Path(sys.argv[1]),sys.argv[2],int(sys.argv[3]),int(sys.argv[4])))")
            if action == "busy-page":
                # Start only the real page: importing this test module would preload the ETH fixture converter.
                boot = ("import runpy,sys; from pathlib import Path; root=Path(sys.argv[1]);"
                        "sys.path[:0]=[str(root/'tools'),str(root)]; import finished_project_state as state;"
                        "state.FINISH_STATE_ROOT=root/'absent-finish-state';"
                        "sys.argv=[str(root/'monitor/generate-monitor-html.py'),'--prod'];"
                        "runpy.run_path(sys.argv[0],run_name='__main__');"
                        "print('D10 loaded:', '_http_v5_eth_converter' in sys.modules,"
                        "'_http_v5_ib_converter' in sys.modules)")
            return subprocess.Popen([sys.executable,"-B","-c",boot,str(root),action,str(write),str(read)],
                 cwd=root if action == "busy-page" else eth.ROOT,
                 stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                 text=True,pass_fds=tuple(n for n in (write,read) if n>=0))
        def completed(proc):
            try:
                out,err=proc.communicate(timeout=35)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
            return proc.returncode,out,err
        def race(holder,contender,check):
            ready, notify = os.pipe()
            release, go = os.pipe()
            proc = None
            try:
                proc=spawn(holder,notify,release)
                os.close(notify); notify=-1
                self.assertTrue(select.select([ready],[],[],25)[0],"holder did not reach real gate")
                self.assertEqual(b"R",os.read(ready,1),"holder exited before the real gate")
                baseline = snapshot(root if contender=="load" else fixture.paths["output"])
                check(*completed(spawn(contender)))
                self.assertEqual(baseline,snapshot(root if contender=="load" else fixture.paths["output"]))
                os.write(go,b"G")
                rc,out,err=completed(proc)
                self.assertEqual(0,rc,(out,err))
            finally:
                for fd in (ready,notify,release,go):
                    if fd>=0: os.close(fd)
                if proc is not None and proc.poll() is None:
                    proc.kill(); proc.communicate()
        def busy(rc,out,err):
            self.assertEqual(1,rc,(out,err))
            self.assertIn(BUSY,err)
            self.assertNotIn("运行平台：",out)
        race("publish","load",busy)
        self.assertTrue(all(p.is_file() for p in fixture.leaves))
        before = snapshot(root)
        rc,out,err=completed(spawn("load"))
        self.assertEqual(1,rc,(out,err))
        self.assertIn("运行平台：",out)
        self.assertIn("下的独立项目目录", err)
        self.assertNotIn(BUSY,err)
        self.assertEqual(before,snapshot(root))
        for path in fixture.leaves: path.unlink()
        monitor = self._stage_dual_page(fixture)
        def refused(rc,out,err):
            self.assertEqual(0,rc,(out,err))
            for route in ("ETH-DOT", "IB-CVT"):
                self.assertIn("[" + route + "] 未生成：load/setup/unload 等部署操作进行中，本次不生成："
                              "another load/setup/unsetup/unload", out)
            self.assertIn("D10 loaded: False False", out.splitlines())
            self.assertTrue((monitor / "monitor.html").is_file())
        race("lock","busy-page",refused)
        self.assertEqual([], list(fixture.paths["output"].iterdir()))
        self.assertFalse(any(p.exists() for p in fixture.leaves))

    def _stage_dual_page(self, fixture):
        root = fixture.root
        # Real --prod page: ETH needs a collected switch, IB an active inventory row.
        from test_cases import test_monitor_switch_status_view as view
        from openpyxl import load_workbook
        monitor = root / "monitor"
        devices = fixture.paths["devices"]
        (monitor / "02-devices_config.csv").symlink_to(devices)
        ib = root / "infiniband/monitor"
        ib.mkdir(parents=True, exist_ok=True)
        (ib / "ib.csv").symlink_to(devices)
        with devices.open("a", encoding="utf-8") as stream:
            stream.write("leaf01,eth,tan-leaf,192.0.2.11,,,,,,,\n"
                         "leaf02,eth,tan-leaf,192.0.2.12,,,,,,,\n"
                         "ib01,ib,NA,192.0.2.13,,,,,,,\n")
        eth.write_tar(monitor / "ethernet/eth-info/20261201-0200-prod.tar.gz",
                      {n + ".info": view.info_text("ETH", interfaces=view.eth_ports(1)).encode()
                       for n in ("leaf01", "leaf02")})
        book_path = (fixture.project / "p2p.xlsx").resolve(strict=True)
        book = load_workbook(book_path)
        try:
            sheet = book.create_sheet("CL links")
            sheet.append(("Name", "Port", "Name", "Port"))
            sheet.append(("ib01", "sw1p1", "server01", "mlx5_0"))
            book.save(book_path)
        finally:
            book.close()
        nvos = root / "ztp/config/nvos/template/P2P"
        rules = fixture.project / "p2p-rules"
        with fixture.paths["inventory"].open("a", encoding="utf-8") as stream:
            stream.write("\n[IB-SW]\nib01\n[server]\nserver01\n")
        (rules / "03-splitter.log").write_bytes(b"")
        shutil.copyfile(eth.ROOT / "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx",
                        rules / "cvt-template.xlsx")
        for name in ("01-inventory.log", "02-port-mapping.log", "03-splitter.log", "cvt-template.xlsx"):
            (nvos / name).symlink_to(rules / name)
        shutil.copyfile(eth.ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py",
                        nvos / "p2p-to-validation.py")
        shutil.copyfile(eth.ROOT / "tools/hostname_ranges.py", root / "tools/hostname_ranges.py")
        self.assertEqual([], list(fixture.paths["output"].iterdir()))
        self.assertFalse((monitor / "monitor.html").exists())
        return monitor

    def test_automatic_prod_refresh_reads_both_current_products_without_lock_or_converter(self):
        import json
        fixture = eth.EthernetPageProducts("test_same_input_page_and_original_cli_publish_identical_triplet")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root = fixture.root
        shutil.copyfile(eth.ROOT / "tools/generation_report.py", root / "tools/generation_report.py")
        self._stage_dual_page(fixture)
        # Cold page each time. Observe real flock and module execution, not the
        # ordinary reads of converter source required by IB provenance.
        boot = """
import fcntl, json, os, runpy, sys
from pathlib import Path
root = Path.cwd()
sys.path[:0] = [str(root / 'tools'), str(root)]
import finished_project_state as state
state.FINISH_STATE_ROOT = root / 'absent-finish-state'
lock = (root / '.deployment.lock').stat()
events = []
def observe(event, args):
    if event == 'fcntl.flock' and not (args[1] & fcntl.LOCK_UN):
        if os.path.samestat(os.fstat(args[0]), lock):
            events.append('deployment')
    if event == 'exec':
        name = Path(args[0].co_filename).name
        if name in ('b-xlsx_to_dot.py', 'p2p-to-validation.py'):
            events.append(name)
sys.addaudithook(observe)
sys.argv = [str(root / 'monitor/generate-monitor-html.py'), '--prod']
page = runpy.run_path(sys.argv[0], run_name='__main__')
plans = page['load_planned_ports']()
print('D17:', json.dumps([events, plans['eth']['counts'], plans['ib']['counts']]))
"""
        def refresh():
            result = subprocess.run([sys.executable, "-B", "-c", boot], cwd=root,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
            log = result.stdout + result.stderr
            self.assertEqual(0, result.returncode, log)
            self.assertTrue((root / "monitor/monitor.html").is_file(), log)
            self.assertIn("[PLAN-ETH] DOT rack-links-lldpq.dot", log)
            self.assertIn("[PLAN-IB] CVT rack-links-cvt.xlsx", log)
            records = [line[5:] for line in result.stdout.splitlines() if line.startswith("D17: ")]
            self.assertEqual(1, len(records), log)
            events, ethernet, infiniband = json.loads(records[0])
            self.assertEqual({"leaf01": 1, "leaf02": 1}, ethernet, log)
            self.assertEqual(1, (infiniband or {}).get("ib01"), log)
            return events

        output = fixture.paths["output"]
        cvt = output / "rack-links-cvt.xlsx"
        products = (*fixture.leaves, cvt, Path(str(cvt) + ".provenance.json"))
        def snapshot():
            return [(p.stat().st_ino, hashlib.sha256(p.read_bytes()).hexdigest()) for p in products]

        first = refresh()
        self.assertEqual({"deployment", "b-xlsx_to_dot.py", "p2p-to-validation.py"}, set(first))
        before = snapshot()
        self.assertEqual([], refresh())
        self.assertEqual(before, snapshot())

    def test_page_refuses_split_converter_bindings_and_missing_active_project_without_writes(self):
        fixture = eth.EthernetPageProducts("test_same_input_page_and_original_cli_publish_identical_triplet")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root = fixture.root
        shutil.copyfile(eth.ROOT / "tools/generation_report.py", root / "tools/generation_report.py")
        self._stage_dual_page(fixture)
        # The fixture restores the entire module cache on cleanup, including IB.
        sys.modules.pop("_http_v5_ib_converter", None)
        day0 = fixture.project.parent
        other = day0 / "other"
        foreign = other / "99-output-p2p"
        foreign.mkdir(parents=True)
        # Same name and contents, different real project. A broken link or an
        # absent workbook would not exercise the identity check.
        shutil.copyfile(fixture.project / "rack-links.xlsx", other / "rack-links.xlsx")
        (other / "p2p.xlsx").symlink_to("rack-links.xlsx")
        nvos = root / "ztp/config/nvos/template/P2P"
        cumulus = fixture.paths["p2p_dir"]
        active = day0 / "activate-project"

        def snapshot():
            state = {}
            for p in day0.rglob("*"):
                info = p.lstat()
                value = (os.readlink(p) if p.is_symlink() else
                         hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
                state[p.relative_to(day0)] = info.st_ino, info.st_mtime_ns, value
            return state

        def refresh():
            page = fixture.page
            return (page._generate_page_lldpq("prod", {"production": [{"hostname": "leaf01"}]}),
                    page._generate_missing_page_cvt("prod"))

        for link, target in ((nvos / "p2p.xlsx", other / "p2p.xlsx"),
                             (cumulus / "output-p2p", foreign), (active, None)):
            with self.subTest(link=link.relative_to(root)):
                original = os.readlink(link)
                link.unlink()
                try:
                    if target is None:
                        self.assertFalse(os.path.lexists(active))
                    else:
                        link.symlink_to(target)
                        self.assertNotEqual((nvos / link.name).resolve(strict=True),
                                            (cumulus / link.name).resolve(strict=True))
                    before = snapshot()
                    reasons = refresh()
                    self.assertEqual(before, snapshot())
                    for reason in reasons:
                        self.assertRegex(reason or "", r"活动项目|active project")
                finally:
                    if link.is_symlink():
                        link.unlink()
                    link.symlink_to(original)

        # All three bindings restored: identical inputs really do produce both sets.
        self.assertEqual((None, None), refresh())
        cvt = fixture.paths["output"] / "rack-links-cvt.xlsx"
        for path in (*fixture.leaves, cvt, Path(str(cvt) + ".provenance.json")):
            self.assertTrue(path.is_file(), path)
        self.assertEqual([], list(foreign.iterdir()))


class PageLockRefusalReasons(unittest.TestCase):
    def setUp(self):
        self.fixture = eth.EthernetPageProducts("test_same_input_page_and_original_cli_publish_identical_triplet")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        self.lock = self.root / ".deployment.lock"

    def reason(self):
        result = self.fixture.page._generate_page_lldpq("prod", {"production":[{"hostname":"leaf01"}]})
        self.assertNotIn("_http_v5_eth_converter", sys.modules)
        self.assertEqual([], list(self.fixture.paths["output"].iterdir()))
        return result or ""

    def test_read_only_lock_reports_permission_not_contention(self):
        self.assertNotEqual(0, os.geteuid(), "real EACCES requires the normal non-root test user")
        self.lock.chmod(0o400)
        self.assertEqual("无权取得部署锁，本次不生成", self.reason())
        self.assertEqual(0o400, self.lock.stat().st_mode & 0o777)

    def test_symlink_lock_reports_invalid_without_touching_the_target(self):
        target = self.root / "not-a-lock"
        target.write_bytes(b"unchanged public target")
        self.lock.unlink()
        self.lock.symlink_to(target)
        self.assertTrue(self.reason().startswith("部署锁异常："))
        self.assertTrue(self.lock.is_symlink())
        self.assertEqual(b"unchanged public target", target.read_bytes())

    def test_inherited_lock_variable_is_not_consumed_by_either_network(self):
        from unittest import mock

        self.lock.unlink()
        # Deliberately not an FD: the page must not parse, inspect or re-lock it.
        with mock.patch.dict(os.environ, {"HTTP_DEPLOYMENT_LOCK_FD":"not-an-fd"}):
            for reason in (self.reason(), self.fixture.page._generate_missing_page_cvt("prod")):
                self.assertEqual("部署父进程持锁中，本次不生成", reason)
        self.assertFalse(self.lock.exists())
        self.assertNotIn("_http_v5_ib_converter", sys.modules)

    def test_real_pending_marker_reports_finish_and_releases_the_lock(self):
        import fcntl
        import finished_project_state
        from unittest import mock
        from test_cases.test_finish_deployment_interlock import FinishDeploymentInterlockTests

        # Only the authority identity is mapped to this ordinary test account;
        # the pending file, original validator and independent flock are real.
        marker = FinishDeploymentInterlockTests()._pending(finished_project_state.FINISH_STATE_ROOT)
        identity = marker.stat()
        before = marker.read_bytes()
        with mock.patch.object(finished_project_state, "_required_owner_uid", return_value=identity.st_uid), \
             mock.patch.object(finished_project_state, "_required_owner_gid", return_value=identity.st_gid):
            self.assertEqual("finish 事务未完成，本次不生成", self.reason())
        self.assertEqual(before, marker.read_bytes())
        with self.lock.open("r+") as independent:
            fcntl.flock(independent, fcntl.LOCK_EX | fcntl.LOCK_NB)


class CronPageOwnership(unittest.TestCase):
    def run_arm(self, manual):
        import importlib
        prior_path = sys.path[:]
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), prior_path))
        from test_cases import test_cron_operator_identity_workflow as cron
        fixture=cron.CronOperatorSudoRefreshWorkflowTests(
            "test_manual_operator_run_refreshes_the_page_once_through_sudo")
        self.addCleanup(fixture.doCleanups)
        root=fixture.stage_page()
        if not manual:  # only the positive generation arm models an already loaded project
            (root/".deployment.lock").touch(mode=0o644)
        self.assertNotEqual(0,os.geteuid(),"both cron arms run as an ordinary test account")
        paths=eth.prepare_runtime(root,eth.direct_fixture.XlsxFailClosedDirectTests._linked_workbook)
        project=paths["output"].parent
        paths["port_map"].write_bytes(b"[Eth-SW]\nP1,swp11\n")
        monitor=root/"monitor"
        (monitor/"02-devices_config.csv").symlink_to(paths["devices"])
        (monitor/"ethernet").symlink_to(root/"ethernet/monitor",target_is_directory=True)
        (monitor/"99-output-p2p").symlink_to(paths["output"],target_is_directory=True)
        report_dir=root/"tools/lldp-analyze-tool/99-output-p2p"
        (report_dir/"fixture-air.dot").rename(paths["output"]/"rack-links-air.dot")
        report_dir.rmdir()
        report_dir.symlink_to(paths["output"],target_is_directory=True)
        other=root/"ztp/config/nvos/template/P2P"
        other.mkdir(parents=True)
        (other/"p2p.xlsx").symlink_to(project/"p2p.xlsx")
        (other/"output-p2p").symlink_to(paths["output"],target_is_directory=True)
        if not manual:
            # V5-T01 §6.4 W5: both converters are available to root; only ETH should load.
            for name in (*eth.FILES, "ztp/config/nvos/template/P2P/p2p-to-validation.py",
                         "tools/hostname_ranges.py"):
                if name.startswith("tools/lldp-analyze-tool/"): continue   # retain the cron fixture report writer
                dest=root/name
                dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(eth.ROOT/name,dest)
        site=root/"public-modules"
        site.mkdir()
        for module in ("yaml","openpyxl","et_xmlfile"):
            package=importlib.import_module(module)
            (site/module).symlink_to(Path(package.__file__).resolve().parent,target_is_directory=True)
        # Observe fixed names only; never substitute converter or lock state. Keep finish authority private.
        (site/"sitecustomize.py").write_text(
            "import atexit,sys\nfrom pathlib import Path\n"
            "root=Path(__file__).resolve().parents[1]\n"
            "if sys.argv and Path(sys.argv[0]).absolute()==root/'monitor/generate-monitor-html.py':\n"
            " if (root/'tools/finished_project_state.py').is_file():\n"
            "  sys.path.insert(0,str(root/'tools')); import finished_project_state as f\n"
            "  f.FINISH_STATE_ROOT=root/'absent-finish-state'\n"
            " def witness(event,args):\n"
            "  if event=='open' and isinstance(args[0],str) and Path(args[0]).name in "
            "('b-xlsx_to_dot.py','p2p-to-validation.py','.deployment.lock'):\n"
            "   with (root/'logs/page-activity').open('a') as out: print(Path(args[0]).name,file=out)\n"
            " sys.addaudithook(witness)\n"
            " (root/'logs/page-start').write_text('start')\n"
            " @atexit.register\n"
            " def finish():\n"
            "  (root/'logs/page-modules').write_text(' '.join(str(int(n in sys.modules)) for n in "
            "('_http_v5_eth_converter','_http_v5_ib_converter')))\n", encoding="utf-8")
        leaves=tuple(paths["output"]/("rack-links"+suffix) for suffix in
            ("-lldpq.dot","-description-intent.json","-splitter-profiles.json"))
        original={p:p.read_bytes() for p in (project/"p2p.xlsx", paths["inventory"],paths["port_map"])}
        completed=fixture.run_cron(root,"--air",area="ethernet", FAKE_SUDO="nopasswd",
            FAKE_EUID=str(cron.direct.ME.pw_uid) if manual else "0", PYTHONPATH=str(site))
        log=completed.stdout+completed.stderr
        self.assertEqual(0,completed.returncode,log)
        self.assertEqual(1,fixture.pages_built(root),log)
        self.assertIn("closed loop complete",log)
        self.assertTrue((root/"logs/page-start").is_file(),log)
        self.assertEqual(original,{p:p.read_bytes() for p in original})
        activity=root/"logs/page-activity"
        if manual:
            fixture.assert_one_sudo_post_collect(root,log)
            self.assertEqual("0 0",(root/"logs/page-modules").read_text())
            self.assertFalse(activity.exists())
            self.assertFalse(any(p.exists() for p in leaves))
            self.assertFalse((root/".deployment.lock").exists())
        else:
            self.assertEqual([],cron.direct.records(root,"sudo.jsonl"),log)
            self.assertEqual("1 0",(root/"logs/page-modules").read_text())
            self.assertTrue(all(p.is_file() for p in leaves),log)
            self.assertIn(".deployment.lock",activity.read_text().splitlines())
            self.assertIn("b-xlsx_to_dot.py",activity.read_text().splitlines())

    def test_operator_sudo_refresh_writes_html_but_not_p2p(self): self.run_arm(True)
    def test_fake_root_cron_generates_in_bound_project_without_sudo(self): self.run_arm(False)
