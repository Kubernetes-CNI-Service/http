"""R-015 / v3.1.4 WP-A1: v2 uses shared templates, not the v1 bundle."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path("infiniband/bringup/xdr-upgrade")
V1_ONLY = ("ibsw_upgrade_driver.py", "ibsw_upgrade_inputs.py",
           "ibsw_upgrade_pipeline.py", "ibsw_upgrade_scp.py", "_package_common.py")
TEMPLATES = ("upgrade-component.sh", "upgrade-owned-runner.sh")


def trimmed_tree(root, *, flat=False):
    """Copy real v2 sources; deliberately omit the declared v1-only files."""
    tools = root / "tools"
    scripts = tools if flat else root / SCRIPTS
    tools.mkdir(parents=True)
    scripts.mkdir(parents=True, exist_ok=True)
    for source in (ROOT / "tools").glob("*.py"):
        if source.name not in V1_ONLY:
            shutil.copyfile(source, tools / source.name)
    for name in (*TEMPLATES, "upgrade.py", "ibsw-check.sh"):
        shutil.copyfile(ROOT / SCRIPTS / name, scripts / name)
    # fleet_distribution reuses the real initial-setup P2P parser (not v1 upgrade).
    setup = root / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
    setup.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py", setup)
    return tools, scripts


def child(root, program):
    return subprocess.run([sys.executable, "-B", "-c", program, str(root)],
                          cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=60)


class UpgradeLayoutIndependenceTests(unittest.TestCase):
    def test_v2_imports_renders_and_builds_runner_without_v1_files(self):
        # R-015, approved WP-A1: import, render and runner all work without v1.
        with tempfile.TemporaryDirectory(prefix="upgrade-layout-") as directory:
            root = Path(directory).resolve()
            trimmed_tree(root)
            done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); sys.path.insert(0,str(root/'tools'))
import ibsw_device
import ibsw_upgrade_component as component
import ibsw_upgrade_executor as executor
from ibsw_upgrade_contract import InventoryDevice, load_global_text, normalize_upgrade
document=load_global_text(''' + repr("""schema_version: 2
switches:
- ib:
    version: '25.02.8008'
    upgrade:
      package_dir: /images
      packages:
        os:
          sub_dir: image
          files:
          - file: nvos-amd64-25.02.7002.bin
          - file: nvos-amd64-25.02.8008.bin
""") + ''')
policy=normalize_upgrade(document, selected=('os',), method='local')
device=InventoryDevice('literal-node','192.0.2.41','02:00:00:00:00:41')
step=component.render_declared_step(policy,device,component='os',run_id='literal-run',method='local')
assert 'IBSW_COMPONENT=os' in step.script
binding={'run_id':'literal-run','node':{'hostname':'literal-node'},'stage':'os-0001',
         'component':'os','script_sha256':'a'*64}
remote='/home/admin/.ibsw-literal-run-literal-node-os-0001-'+'b'*32+'/step.sh'
runner=executor._owned_runner_bytes(binding,remote)
assert runner.endswith((root/'infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh').read_bytes())
print('v2 render and runner OK')
''')
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("v2 render and runner OK", done.stdout)

    def test_v2_layout_refuses_template_only_decoy(self):
        with tempfile.TemporaryDirectory(prefix="upgrade-decoy-") as directory:
            root = Path(directory).resolve()
            tools, scripts = trimmed_tree(root)
            (scripts / "upgrade.py").unlink()
            done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); sys.path.insert(0,str(root/'tools'))
try:
 import ibsw_upgrade_component
except (OSError,ValueError):
 pass
else:
 raise AssertionError('templates without v2 entry must not select a layout')
''')
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_v2_missing_selected_template_refuses_other_tree_template(self):
        for name in TEMPLATES:
            with self.subTest(template=name), tempfile.TemporaryDirectory(prefix="upgrade-selected-") as directory:
                root = Path(directory).resolve()
                tools, scripts = trimmed_tree(root)
                (scripts / name).unlink()
                shutil.copyfile(ROOT / SCRIPTS / name, tools / name)
                done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); sys.path.insert(0,str(root/'tools'))
try:
 import ibsw_upgrade_component, ibsw_upgrade_executor
except (OSError,ValueError):
 pass
else:
 raise AssertionError('missing selected template must not use local decoy')
''')
                self.assertEqual(done.returncode, 0, done.stderr)


    def test_v2_rejects_distinct_layout_entries_and_mixed_sources(self):
        for local_entry in ("upgrade.py", None):
            with self.subTest(local_entry=local_entry), tempfile.TemporaryDirectory(prefix="upgrade-conflict-") as directory:
                root = Path(directory).resolve()
                tools, scripts = trimmed_tree(root)
                if local_entry:
                    shutil.copyfile(ROOT / SCRIPTS / local_entry, tools / local_entry)
                    expected = "ambiguous fixed runtime layouts"
                else:
                    # Existence is the contract; do not restore or execute a retired driver.
                    (scripts / "ibsw_upgrade_driver.py").touch()
                    expected = "fixed runtime layout/source disagreement"
                done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); sys.path.insert(0,str(root/'tools'))
try:
 import ibsw_upgrade_component
except ValueError as error:
 print(str(error))
else:
 raise AssertionError('distinct layouts or mixed canonical source must refuse')
''')
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(done.stdout.strip(), expected)

    def test_v1_and_v2_entries_in_same_directory_are_not_distinct_layouts(self):
        with tempfile.TemporaryDirectory(prefix="upgrade-coexisting-") as directory:
            root = Path(directory).resolve()
            tools, scripts = trimmed_tree(root)
            shutil.copyfile(ROOT / SCRIPTS / "upgrade.py", scripts / "upgrade.py")
            done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); sys.path.insert(0,str(root/'tools'))
import ibsw_device, ibsw_upgrade_component, ibsw_upgrade_executor
assert ibsw_upgrade_component._TEMPLATE.parent == root/'infiniband/bringup/xdr-upgrade'
assert ibsw_upgrade_executor._RUNNER.parent == root/'infiniband/bringup/xdr-upgrade'
''')
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_v1_audit_sees_the_same_layout_objects(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import ibsw_upgrade_contract as contract
        import ibsw_upgrade_component as component
        import ibsw_upgrade_executor as executor
        self.assertIs(component._fixed_layout, contract._fixed_layout)
        self.assertIs(executor._fixed_layout, contract._fixed_layout)


    def test_v2_flat_templates_render_and_build_runner_without_v1(self):
        # Same shared-layout contract; this tests the renderer, not a flat v2 entry workflow.
        with tempfile.TemporaryDirectory(prefix="upgrade-v2-flat-") as directory:
            root = Path(directory).resolve()
            trimmed_tree(root, flat=True)
            done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); tools=root/'tools'; sys.path.insert(0,str(tools))
import ibsw_upgrade_component as component
import ibsw_upgrade_executor as executor
from ibsw_upgrade_contract import UpgradePolicy, Package, InventoryDevice
assert component._TEMPLATE == tools/'upgrade-component.sh'
assert executor._RUNNER == tools/'upgrade-owned-runner.sh'
package=Package('nvos-amd64-25.02.8008.bin','25.02.8008','/images/nvos-amd64-25.02.8008.bin')
policy=UpgradePolicy('/images','25.02.8008',(package,))
device=InventoryDevice('literal-node','192.0.2.41','02:00:00:00:00:41')
step=component.render_declared_step(policy,device,component='os',run_id='literal-run',method='local')
assert step.target_version == '25.02.8008'
assert 'nv action install system image' in step.script
binding={'run_id':'literal-run','node':{'hostname':'literal-node'},'stage':'os-0001',
         'component':'os','script_sha256':'a'*64}
remote='/home/admin/.ibsw-literal-run-literal-node-os-0001-'+'b'*32+'/step.sh'
assert executor._owned_runner_bytes(binding,remote).endswith((tools/'upgrade-owned-runner.sh').read_bytes())
''')
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_v2_flat_missing_selected_template_refuses_canonical_template_decoy(self):
        for name in TEMPLATES:
            with self.subTest(template=name), tempfile.TemporaryDirectory(prefix="upgrade-v2-flat-decoy-") as directory:
                root = Path(directory).resolve()
                tools, scripts = trimmed_tree(root, flat=True)
                (scripts / name).unlink()
                other = root / SCRIPTS
                other.mkdir(parents=True)
                for template in TEMPLATES:
                    shutil.copyfile(ROOT / SCRIPTS / template, other / template)
                done = child(root, '''import sys
from pathlib import Path
root=Path(sys.argv[1]); sys.path.insert(0,str(root/'tools'))
try:
 import ibsw_upgrade_component, ibsw_upgrade_executor
except (ValueError,OSError):
 pass
else:
 raise AssertionError('v2 flat missing selected template must not adopt canonical decoy')
''')
                self.assertEqual(done.returncode, 0, done.stderr)
