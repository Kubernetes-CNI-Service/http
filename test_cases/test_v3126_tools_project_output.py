"""v3.1.26: default tool outputs follow one project, never the invocation directory."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import project_pointer

ROOT = Path(__file__).resolve().parents[1]


class ProjectOutputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.a = self.root / "DAY0-Prepare/a"
        self.b = self.a.with_name("b")
        self.a.mkdir(parents=True)
        self.b.mkdir()
        self.active = self.a.with_name("activate-project")
        self.active.symlink_to("a")
        self.link = self.tools / "project-files"
        self.link.symlink_to("../DAY0-Prepare/activate-project")
        self.cwd = self.root / "unrelated"
        self.cwd.mkdir()
        for name in ("project_pointer.py", "helper-nv-verify.py"):
            shutil.copy2(ROOT / "tools" / name, self.tools / name)

    def invoke(self, code, *args):
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code, str(self.root), str(ROOT), *map(str, args)],
            cwd=self.cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=45, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        return proc.stdout

    def test_selection_is_pinned_and_rejects_redirects(self):
        dest = project_pointer.tools_output_directory(self.root, "99-output-info")
        self.active.unlink()
        self.active.symlink_to("b")
        self.assertEqual(self.a / "99-output-info", dest)
        self.assertFalse(dest.exists())
        self.assertEqual(self.b / "99-output-info",
                         project_pointer.tools_output_directory(self.root, "99-output-info"))
        self.link.unlink()
        self.link.symlink_to(self.a)
        with self.assertRaises(ValueError):
            project_pointer.tools_output_directory(self.root, "99-output-info")
        self.link.unlink()
        self.assertEqual(self.b / "99-output-info",
                         project_pointer.tools_output_directory(self.root, "99-output-info"))
        (self.b / "99-output-info").symlink_to(self.cwd)
        for name in ("99-output-info", "../escape", "99-output-x/../escape"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                project_pointer.tools_output_directory(self.root, name)
        self.active.unlink()
        with self.assertRaises(ValueError):
            project_pointer.tools_output_directory(self.root, "99-output-p2p")

    def test_nv_csv_and_replay_use_project_out_and_keep_explicit_override(self):
        inv = self.cwd / "device_config.csv"
        inv.write_text("hostname,type,eth0_ip\nleaf-01,eth,192.0.2.1\n", encoding="utf-8")
        # Stop before any dispatch or analysis. Both paths have already selected their output.
        driver = """
from pathlib import Path
import os, runpy, sys
root = Path(sys.argv[1])
helper = root / 'tools/helper-nv-verify.py'
sys.argv = [str(helper)] + sys.argv[3:]
main = runpy.run_path(str(helper))['main']
def benchmark(rows, skipped, args):
    print('HOST', rows[0]['hostname'])
    print('BENCH', args.out)
    return 0
def stop(path, obj):
    print('REPLAY', path.parent.parent)
    raise SystemExit(0)
def guard(event, args):
    if event in ('subprocess.Popen', 'socket.connect', 'os.system'):
        raise SystemExit(77)
sys.addaudithook(guard)
main.__globals__.update(run_csv=benchmark, dump=stop)
raise SystemExit(main())
"""
        self.invoke(driver, "--dry-run", "--mode", "compare")
        self.assertEqual([], list(self.a.iterdir()))
        self.assertIn("BENCH " + str(self.a / "99-output-nv-verify"), self.invoke(driver, "--mode", "compare"))
        inv.rename(self.a / "02-devices_config.csv")
        preview = self.invoke(driver, "--dry-run", "--all")
        self.assertIn(str(self.a / "02-devices_config.csv"), preview)
        self.assertFalse((self.a / "99-output-nv-verify").exists())
        using_project = self.invoke(driver, "--mode", "compare")
        self.assertIn(str(self.a / "02-devices_config.csv"), using_project)
        (self.cwd / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip\nlocal-01,eth,192.0.2.22\n", encoding="utf-8")
        self.assertIn("HOST local-01", self.invoke(driver, "--mode", "compare"))
        self.assertIn("HOST leaf-01", self.invoke(driver, "--devices-file", self.a / "02-devices_config.csv"))
        self.assertIn("REPLAY " + str(self.a / "99-output-nv-verify"), self.invoke(driver, "--replay", self.cwd))
        self.assertFalse((self.cwd / "nv-full-evidence").exists())
        self.active.unlink()
        self.assertIn("BENCH " + str(self.cwd / "manual"), self.invoke(driver, "--out", self.cwd / "manual"))

    def test_trace_archive_default_and_explicit_target(self):
        self.invoke("""
from pathlib import Path
import sys, tarfile
root, source = map(Path, sys.argv[1:3])
sys.path.insert(0, str(source))
from tools import exec_trace
project = root / 'DAY0-Prepare/a'
policy = {'project_dir': project, 'trace_dir': project / '99-output-trace'}
first = exec_trace.export_trace_bundle(pol=policy)
assert first.parent == project / '99-output-trace', first
assert first.stat().st_mode & 0o777 == 0o600
second = exec_trace.export_trace_bundle(pol=policy, output_file='manual.tar.gz')
assert second == Path.cwd() / 'manual.tar.gz'
with tarfile.open(second) as f:
    assert 'trace-manifest.json' in f.getnames()
    assert not any(x.endswith('.tar.gz') for x in f.getnames())
""")
        self.assertEqual([], list(self.cwd.glob("trace-bundle-*")))

    def test_analyzer_help_and_explicit_alias_error_before_project_output(self):
        # A bad explicit alias file is actionable even on a fresh clone without setup.
        invalid = self.cwd / "aliases.json"
        invalid.write_text("[]", encoding="utf-8")
        self.active.unlink()
        self.invoke("""
from pathlib import Path
import contextlib, io, runpy, sys
root, source = map(Path, sys.argv[1:3])
eth = runpy.run_path(str(source / 'tools/lldp-analyze-tool/analyze_lldp.py'))
eth['main'].__globals__['WORKSPACE'] = root
stderr = io.StringIO()
with contextlib.redirect_stderr(stderr):
    assert eth['main'](['--dot', 'plan.dot', '--device-aliases', 'aliases.json']) == 2
assert 'alias' in stderr.getvalue().lower(), stderr.getvalue()
assert not (root / 'tools/99-output-p2p').exists()
""")
        help_run = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/ibdiagnet-analyze-tool/analyze.py"), "--help"],
            cwd=self.cwd, capture_output=True, text=True, timeout=30, check=True,
        )
        text = " ".join(help_run.stdout.split())
        self.assertIn("write the analysis workbook", text)
        self.assertIn("tools/project-files/99-output-p2p", text)
        self.assertIn("batch mode", text)

    def test_eth_and_ib_share_project_after_switch_and_honor_bound_inputs(self):
        # The three real analyzer entry points resolve paths only. No hardware or SSH.
        self.invoke("""
from pathlib import Path
import runpy, sys
root, source = map(Path, sys.argv[1:3])
eth = runpy.run_path(str(source / 'tools/lldp-analyze-tool/analyze_lldp.py'))
ib = runpy.run_path(str(source / 'tools/ibdiagnet-analyze-tool/analyze.py'))
eth_dir = eth['default_output_directory']
ib_dir = ib['default_validation_directory']
eth_dir.__globals__['WORKSPACE'] = root
ib_dir.__globals__['_REPO_ROOT'] = root
a, b = root / 'DAY0-Prepare/a', root / 'DAY0-Prepare/b'
assert eth_dir() == a / '99-output-p2p'
assert ib_dir(Path('cvt.xlsx')) == a / '99-output-p2p'
pointer = a.parent / 'activate-project'
pointer.unlink()
pointer.symlink_to('b')
assert eth_dir() == b / '99-output-p2p'
assert ib_dir(Path('cvt.xlsx')) == b / '99-output-p2p'
assert ib_dir(a / '99-output-p2p/cvt.xlsx') == a / '99-output-p2p'
assert eth_dir(project=a) == a / '99-output-p2p'
assert not (a / '99-output-p2p').exists()
assert not (b / '99-output-p2p').exists()
# The real tools/ invocation may select project-files. A foreign symlink may not.
import os
os.chdir(root / 'tools')
(b / '99-output-p2p').mkdir()
for entry, name in ((eth['main'], 'lldp-analyze-tool/analyze_lldp.py'),
                    (ib['parse_args'], 'ibdiagnet-analyze-tool/analyze.py')):
    script = Path.cwd() / name
    script.parent.mkdir()
    script.touch()
    entry.__globals__.update(__file__=str(script), HTTP_ROOT=root)
    sys.argv = [str(script)]
    if name.startswith('lldp'):
        seen = []
        def stop(directory, **kw):
            seen.append(directory)
            raise ValueError('probe reached DOT discovery')
        entry.__globals__['discover_dot'] = stop
        entry([])
        assert seen == [b / '99-output-p2p'], seen
    else:
        assert Path(entry([]).batch_dir) == b / '99-output-p2p'
offline = root / 'offline'
(offline / "ib-info").mkdir(parents=True)
(offline / "cvt.xlsx").touch()
(offline / "ib-info/a-iblinkinfo.log").touch()
forwarded = []
ib['main'].__globals__['validate_main'] = forwarded.append
ib['main']([str(offline)])
assert len(forwarded) == 1, forwarded
argv = forwarded[0]
assert Path(argv[argv.index('--output') + 1]).parent == b / '99-output-p2p', argv
assert not (offline / 'a-iblinkinfo.log').exists()
assert not list(offline.glob('*validation.xlsx'))
ib['main']([str(offline), '--output', str(root / 'chosen')])
argv = forwarded[-1]
assert Path(argv[argv.index('--output') + 1]).parent == root / 'chosen', argv
""")

    def test_devices_cli_and_snmac_from_tools_inventory_precedence(self):
        self.invoke("""
from pathlib import Path
import sys, runpy, os
root, src = map(Path, sys.argv[1:3])
os.chdir(root / 'tools')
sys.path[:0] = [str(src / 'tools'), str(src)]
inventory = root / 'DAY0-Prepare/a/02-devices_config.csv'
inventory.write_text('hostname,type,eth0_mac,eth1_mac,sn\\nleaf-a,eth,,,\\n')
csv_main = runpy.run_path(str(src / 'tools/devices_csv.py'))['main']
ns = csv_main.__globals__
ns['__file__'] = str(root / 'tools/devices_csv.py')
observed = []
ns['read_columns'] = lambda path, **kw: observed.append(path.resolve()) or []
assert csv_main([]) == 0 and observed.pop() == inventory
local = Path.cwd() / '02-devices_config.csv'
local.write_bytes(inventory.read_bytes())
assert csv_main([]) == 0 and observed.pop() == local
assert csv_main(['--file', str(inventory)]) == 0 and observed.pop() == inventory
helper = runpy.run_path(str(src / 'tools/helper-extract-snmac.py'))['main']
helper.__globals__.update(HTTP_ROOT=root, SCRIPT_DIR=root / 'tools')
info = root / 'leaf-a.info'
info.write_text('Device: leaf-a\\n')
import contextlib, io, json
for opts, expected in [([], local), (['-p','a'], inventory), (['--devices-file', str(inventory)], inventory)]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        helper(['--check', '--json', '--info', str(info), *opts])
    assert Path(json.loads(out.getvalue())['csv_path']).resolve() == expected
assert inventory.read_bytes() == local.read_bytes()
""")

    def test_independent_reports_and_ufm_normalization_from_tools(self):
        self.invoke("""
import sys, os, runpy
from pathlib import Path
root, src = map(Path, sys.argv[1:3])
os.chdir(root / 'tools')
sys.path[:0] = [str(src / 'tools'), str(src), str(src / 'tools/ibdiagnet-analyze-tool')]
project = root / 'DAY0-Prepare/a'
from lib.reporting import report_output
for name in ('parse_ib_partition_config','parse_ib_smdb','parse_m_keys','show_ib_inventory',
             'check_hca_ooo_sl_mask','check_ib_link_errors'):
    script = root / ('tools/ibdiagnet-analyze-tool/scripts/' + name + '.py')
    out = Path(report_output(None, script))
    assert out.parent == project / '99-output-ib-analysis' and name in out.name, out
    assert str(report_output('manual.xlsx', script)) == 'manual.xlsx'
    main = runpy.run_path(str(src / script.relative_to(root)))['main']
    import argparse
    main.__globals__['parse_args'] = lambda: argparse.Namespace(output=None)
    calls = []
    def stop(value, source):
        calls.append((value, Path(source).name))
        raise SystemExit(77)
    main.__globals__['report_output'] = stop
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 77
    assert calls == [(None, name + '.py')], calls
builder = runpy.run_path(str(src / 'tools/lldp-analyze-tool/build_report.py'))['main']
payload = Path.cwd() / 'sw.json'
payload.write_text('{"metadata":{}}')
outputs = []
builder.__globals__.update(REPO_ROOT=root, build=lambda payload, dest: outputs.append(dest))
assert builder([str(payload)]) == 0
assert outputs[-1] == project / '99-output-p2p/sw-report.xlsx'
assert builder([str(payload), 'explicit.xlsx']) == 0 and outputs[-1] == Path('explicit.xlsx')
ufm = runpy.run_path(str(src / 'tools/ufm_rest_snapshot.py'))['main']
ufm.__globals__.update(REPO_ROOT=root, normalize_obs_dir=lambda raw, output: outputs.append(Path(output)) or {})
assert ufm(['normalize-dir','--input-dir',str(root / 'unrelated'),'--json']) == 0
assert outputs[-1].parent == project / '99-output-info' and outputs[-1].name.startswith('ufm-obs-')
assert ufm(['normalize-dir','--input-dir','raw','--output-dir','explicit','--json']) == 0
assert outputs[-1] == Path('explicit')
""")
