"""R-015 / v3.1.4 WP-A1: v2 uses shared templates, not the v1 bundle."""
from pathlib import Path
import base64
import hashlib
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


# Historical test data only, never an image-admission or execution path.
# The blob IDs are the three published v3.1.6 A1 postimages (also identical in
# v3.1.4/v3.1.5 and the B5 parent). The other whole SHA-256 values and bounded
# spans describe only the exact A6 changes. Keep A1's original hash oracle below.
_A6_HISTORY = {
    "tools/ibsw_upgrade_contract.py": (
        "56c613155e0f7c98d0a8b355c98c70aa2434c5ae",
        "35672e60d55c6800838f3d3ee0ae372212f9e0af55136bf8a475b75d8081d887",
        "dee681fa58753b6692841614d21b1a142e5f6a43ea6f7493e76a72c7849ad1d5",
        (
            (1080, 56, "d3f1c8c29d6d212e35e5ce7d26f2155f69884192ebf9cf464cf6ea298b14d290",
             1080, 547, "c71ebe6acb5b221ac1290b241f0956da10e24188e1228ae890e36a6660960df5"),
            (23278, 636, "c1e0d47064f39ee2bd53abe3b2184c4a5b2f04dbf5e3be101717570051f8f3c4",
             23769, 903, "974d3d760a049d16a4dc4c298d4ff15f346b6c14c34737eb39c720d5b1c2e08b"),
            (25974, 98, "b9259ecb35eebf59107106666ad5d226c6058dcf0d7f38ee8e0090386c72dc0c",
             26732, 97, "334c37610e39d3f41c0500713b8ac1923e4f83afd32d8e0289834186ce123d9b"),
        ),
    ),
    "tools/ibsw_upgrade_component.py": (
        "a48cac007981a2b6b6b3a3418fed45455c133de1",
        "f90061991606848fdf3f14f9ffe77f45793d0755cb398bd822772ae0d3c0bea8",
        "f82728f37538512873468f6d7e51a8718a0412c0aa47ec615f8dbad8c0ce8226",
        (
            (10606, 609, "c6ceae390f2740e222e2320065a25abc4e736814e7275cae399e76d60af86985",
             10606, 453, "58889952019f24cc3b2d77287f7bb0eb96181cbd197fbe2500eb83bb96ff28ac"),
        ),
    ),
    "tools/ibsw_upgrade_executor.py": (
        "1130e035c72476670310cc4274ee125218db4a35",
        "d8bada7c8b9ceae773a557b1ddf73c50e670b6361b57dcd56e27a15937e0c81d",
        "c89c6c1c267e490ee507941c3a3480e314ef8564dfc054063af721399f9aa500",
        (
            (592, 202, "c04bf84cfa97a6ed84b77677c7cf7b189ec3ba0ea7603d1e62eb9e6539483495",
             592, 166, "0f26bf5b0d475e0a3bef6ca1219fcc9b75642f635b7e3d7f5b467f9d456363d7"),
            (5603, 2505, "9c7736aae0b2ba519d8c822df95bd0b4d72385101dd415f6420eb8bfd376e4ee",
             5567, 256, "65a47976daad789dd65f93317e4cd1ae9eade33e07d160e0e7ca39e486c88e45"),
            (8546, 2784, "9ad9a829839d469519fb2f633e16e71b8779d06f66e4c491b638b9de990f12cb",
             6261, 270, "563aba209a90d043a6869c4aceb540c5308bf0810b763f6c8deadf64f9c7a5b1"),
            (13021, 1423, "fdc91adf92a1a67324e7db8e5603fe6c96820c7526d5c49de4bc53a9ed753646",
             8222, 200, "363faf80cf8848405f4f443f36d3e3f93384df35df61b9ee2d8e494987fc0618"),
            (15316, 14277, "15d78723f1ea2ee7adfc7b8b10217b036b18ff0d2fe85f9b7fe824fa4539b64e",
             9294, 306, "25f5a585a31856e6692e223454838248b358c4126e158ba3dd38afcc01d1b3f3"),
            (30696, 19042, "dd653204793395d2a7599a43b627a83e0b07b75ae1efc8066bfa4eb877ea63d2",
             10703, 181, "dd3fbba3780292832304e3e653d31d5396988ced1b09112ddc95f513f98173b5"),
            (52211, 4555, "589bd099a2a71c8357ec24a4813cfa6f794b286aecda7b27854894175a0a395c",
             13357, 119, "ff2fcc0723cb3849bc6d55aeb94be0838ae1be2f1bb2c1cbd1353e13fc89d4c1"),
            (57123, 19446, "6cd709f9f63281d9403d3c34dd61e3bc761fcff9323ab214ca734088429f3e19",
             13833, 180, "0c72bb82795603e6986d808167d58a1d8bb14894ad2fd8919508d17422597eb3"),
            (85305, 8806, "d75bd6d7b977ba07702cc7812dae85bf47869cbdd5568e791714503416880b72",
             22749, 313, "10ed425da2423472c477a9756f82702691cbb66ea988b8d1dc9d8dfccf6e7973"),
            (95673, 22642, "6b7a9872ee98a5753f8b1577ebcbb54d3e2128cba720b96955aaf56292b780db",
             24624, 20, "029070d17f3e9b49de2d497db66b66ed7dc681de55abb0e1fde8d206badc0e5a"),
        ),
    ),
}


_A6_FIXTURES = ROOT / "test_cases" / "fixtures"
_A6_OS22_DONOR = "ibsw3-source-inverse/os22/candidate/"
_A6_SUPPLEMENT = "ibsw-a6-source-inverse.spans.txt"
_A6_SUPPLEMENT_FILE_SHA256 = "8a28ab7f703583067622bc95fa970b91d70affa2fd14fa78f4e80ddac1ae44bd"
_A6_SUPPLEMENT_SHA256 = "d600df51fbe79ed41480164adcdfaf1ed0e3b3014aea7601011d0b5ac84649f6"


def _read_a6_fixture(name, size, expected_sha):
    path = _A6_FIXTURES / name
    try:
        if not path.is_file() or path.resolve(strict=True) != path:
            raise AssertionError("A6 witness fixture is not a canonical regular file")
        with path.open("rb") as stream:
            raw = stream.read(size + 1)
    except OSError as error:
        raise AssertionError(f"A6 witness fixture unavailable: {name}") from error
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise AssertionError(f"A6 witness fixture differs: {name}")
    return raw


def _decode_a6_supplement(encoded):
    if (type(encoded) is not bytes or len(encoded) != 365 or not encoded.endswith(b"\n")
            or hashlib.sha256(encoded).hexdigest() != _A6_SUPPLEMENT_FILE_SHA256):
        raise AssertionError("exact A6 witness encoding required")
    data = base64.b64decode(encoded[:-1], validate=True)
    if len(data) != 272 or hashlib.sha256(data).hexdigest() != _A6_SUPPLEMENT_SHA256:
        raise AssertionError("exact A6 witness supplement required")
    return data


def _a6_supplement():
    return _decode_a6_supplement(_read_a6_fixture(_A6_SUPPLEMENT, 365, _A6_SUPPLEMENT_FILE_SHA256))


def _a6_prior_spans(relative, current):
    """Reuse independently pinned data slices; no local Git history is needed."""
    if relative == "tools/ibsw_upgrade_contract.py":
        from test_cases import native_os_safe_image as source

        # This independent A1 literal already contains 97 of the third span's 98 bytes.
        a1_contract_preimage = source._UPGRADE_LAYOUT_LAYERS[relative][2][0][1]
        extra = _a6_supplement()
        return (
            current[1080:1083] + current[1574:1627],
            current[23769:23985] + extra[:182] + current[24434:24672],
            current[26732:26733] + a1_contract_preimage[:97],
        )
    if relative == "tools/ibsw_upgrade_component.py":
        donor = _read_a6_fixture(_A6_OS22_DONOR + relative + ".txt", 18122,
                                 "95339d60968b36ccf6139e0349d0e0cdfcd8a0d5829c7039b4e41852c817795d")
        return (donor[10575:11184],)
    if relative == "tools/ibsw_upgrade_executor.py":
        donor = _read_a6_fixture(_A6_OS22_DONOR + relative + ".txt", 118245,
                                 "31bb2577b9817a7cf3e105e64119bc6b1d49f3fbc8531e83ae1664526741036f")
        extra = _a6_supplement()
        return (
            donor[592:794],
            donor[5564:8069],
            donor[8507:11291],
            donor[12982:14405],
            donor[15277:29554],
            donor[30657:49699],
            donor[52172:56727],
            donor[57084:58799] + extra[182:190] + donor[58799:72634]
            + extra[190:267] + donor[72693:72875] + extra[267:272] + donor[72875:76499],
            donor[85235:94041],
            donor[95603:118245],
        )
    raise AssertionError("fixed A6 history path required")


def _portable_a1_postimage(relative, current):
    """Reconstruct fixed published A1 bytes in memory; do not import or write them."""
    if relative not in _A6_HISTORY or type(current) is not bytes:
        raise AssertionError("fixed A6 history path and exact bytes required")
    blob_id, old_sha, new_sha, spans = _A6_HISTORY[relative]
    if hashlib.sha256(current).hexdigest() != new_sha:
        raise AssertionError("whole A6 source differs")
    old_spans = _a6_prior_spans(relative, current)
    if len(old_spans) != len(spans):
        raise AssertionError("exact A6 history span count differs")
    pieces, cursor, old_cursor = [], 0, 0
    for old, (old_offset, old_size, old_pin, offset, size, new_pin) in zip(old_spans, spans):
        new = current[offset:offset + size]
        if (offset < cursor or old_offset != old_cursor + offset - cursor
                or len(old) != old_size or hashlib.sha256(old).hexdigest() != old_pin
                or len(new) != size or hashlib.sha256(new).hexdigest() != new_pin
                or current.count(new) != 1):
            raise AssertionError("exact A6 history donor span differs")
        pieces.extend((current[cursor:offset], old))
        cursor, old_cursor = offset + size, old_offset + old_size
    witness = b"".join((*pieces, current[cursor:]))
    if hashlib.sha256(witness).hexdigest() != old_sha:
        raise AssertionError(f"whole published A1 postimage differs: {relative} at {blob_id}")
    return witness


def _restore_a6_layout_history(relative, current, witness):
    """Invert only the exact A6 source deltas on these test data bytes."""
    if relative not in _A6_HISTORY or type(current) is not bytes or type(witness) is not bytes:
        raise AssertionError("fixed A6 history path and exact bytes required")
    _, old_sha, new_sha, spans = _A6_HISTORY[relative]
    if hashlib.sha256(current).hexdigest() != new_sha:
        raise AssertionError("whole A6 source differs")
    if hashlib.sha256(witness).hexdigest() != old_sha:
        raise AssertionError("whole published A1 postimage differs")
    pieces, old_cursor, cursor = [], 0, 0
    for old_offset, old_size, old_span_sha, offset, size, span_sha in spans:
        old = witness[old_offset:old_offset + old_size]
        new = current[offset:offset + size]
        if (old_offset < old_cursor or offset < cursor
                or len(old) != old_size or len(new) != size
                or hashlib.sha256(old).hexdigest() != old_span_sha
                or hashlib.sha256(new).hexdigest() != span_sha
                or witness.count(old) != 1 or current.count(new) != 1
                or witness[old_cursor:old_offset] != current[cursor:offset]):
            raise AssertionError("exact A6 history span differs")
        pieces.extend((current[cursor:offset], old))
        old_cursor, cursor = old_offset + old_size, offset + size
    pieces.append(current[cursor:])
    original = b"".join(pieces)
    if original != witness:
        raise AssertionError("whole A1 postimage differs after A6 inverse")
    return original


def _a1_postimage_from_a6(relative):
    current = (ROOT / relative).read_bytes()
    return _restore_a6_layout_history(relative, current, _portable_a1_postimage(relative, current))


class UpgradeLayoutSourceInverseTests(unittest.TestCase):
    # Independent whole preimages read from the unchanged v3.1.3 tag before A1.
    EXPECTED_PREVIOUS = {
        "tools/ibsw_upgrade_contract.py": "e9163ecf5363db5401377d1e044cc36750b0045168d119a9f40bf5dd9d1f616b",
        "tools/ibsw_upgrade_component.py": "95339d60968b36ccf6139e0349d0e0cdfcd8a0d5829c7039b4e41852c817795d",
        "tools/ibsw_upgrade_executor.py": "6edf4f6655a6b18e137f5447abe36999eddbcf80000a6b1c47dbe771baab022e",
    }

    def test_exact_outer_inverse_recovers_all_three_previous_sources(self):
        from test_cases import native_os_safe_image as source
        restore = getattr(source, "_restore_upgrade_layout_layer", None)
        self.assertTrue(callable(restore), "approved A1 outer source inverse required")
        for relative, expected in self.EXPECTED_PREVIOUS.items():
            with self.subTest(source=relative):
                original = restore(relative, _a1_postimage_from_a6(relative))
                self.assertEqual(hashlib.sha256(original).hexdigest(), expected)

    def test_outer_inverse_refuses_unchanged_partial_duplicate_and_external_drift(self):
        from test_cases import native_os_safe_image as source
        restore = getattr(source, "_restore_upgrade_layout_layer", None)
        self.assertTrue(callable(restore), "approved A1 outer source inverse required")
        for relative in self.EXPECTED_PREVIOUS:
            current = _a1_postimage_from_a6(relative)
            previous = restore(relative, current)
            mutations = {
                "unchanged-previous": previous,
                "partial": current[:-1],
                "duplicate": current + current,
                "outside-prefix": b"# foreign prefix\n" + current,
                "outside-suffix": current + b"# foreign suffix\n",
                "changed-call": current.replace(b"_shared_script_layout", b"_shared_script_layout_drift", 1),
                "wrong-type": bytearray(current),
            }
            for label, payload in mutations.items():
                with self.subTest(source=relative, fault=label), self.assertRaises(AssertionError):
                    restore(relative, payload)

    def test_a6_history_outer_layer_rejects_wrong_stage_and_tampered_bytes(self):
        encoded = _read_a6_fixture(_A6_SUPPLEMENT, 365, _A6_SUPPLEMENT_FILE_SHA256)
        self.assertEqual(272, len(_decode_a6_supplement(encoded)))
        other_prefix = b"B" if encoded.startswith(b"A") else b"A"
        for label, payload in (
            ("partial", encoded[:-1]), ("surplus", encoded + b"\n"),
            ("changed-byte", other_prefix + encoded[1:]), ("wrong-type", bytearray(encoded)),
        ):
            with self.subTest(supplement=label), self.assertRaises(AssertionError):
                _decode_a6_supplement(payload)
        for relative in self.EXPECTED_PREVIOUS:
            current = (ROOT / relative).read_bytes()
            witness = _portable_a1_postimage(relative, current)
            self.assertEqual(witness, _restore_a6_layout_history(relative, current, witness))
            faults = {
                "previous-stage": (witness, witness),
                "partial": (current[:-1], witness),
                "duplicate": (current + current, witness),
                "outside-prefix": (b"# foreign prefix\n" + current, witness),
                "outside-suffix": (current + b"# foreign suffix\n", witness),
                "wrong-witness": (current, witness[:-1]),
                "wrong-type": (bytearray(current), witness),
            }
            for label, (payload, prior) in faults.items():
                with self.subTest(source=relative, fault=label), self.assertRaises(AssertionError):
                    _restore_a6_layout_history(relative, payload, prior)
                if label != "wrong-witness":
                    with self.subTest(portable_source=relative, fault=label), self.assertRaises(AssertionError):
                        _portable_a1_postimage(relative, payload)


