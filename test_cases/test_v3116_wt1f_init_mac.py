"""v3.1.16 WT-1F (.16 §4.2 H4/3A): initial-setup.py::normalize_mac M4 & Q-168 contract.

Verifies:
1. 100% row-for-row equivalence between tools.device_identity.normalize_mac and
   infiniband/bringup/xdr-initial-setup/initial-setup.py::normalize_mac on every row of
   test_cases/fixtures/mac_spellings.tsv (valid M4 spellings, MAC_NA_WORDS -> "", INVALID -> SetupError).
2. Rejection of curly quotes (‘’“”) and straight quotes without pre-stripping (3A), while
   initial-setup.py::clean() retains its existing behavior for non-MAC callers.
3. Exact SetupError("invalid <field>: ...") message contract across direct and downstream callers
   (verify_fdb_eth0_mac, initial_method_input_digest).
4. Q-168 invariance: _H4_REPOSITORY_TOOLS stays strictly at its 3 repository-only modules and
   tools.device_identity remains Leaf-eligible in _TOOLS_MODULES.
5. Dual OOB Leaf execution: 3-file Leaf layout delegates to <leaf>/tools/device_identity.py, and
   standalone self-contained Leaf copies without tools/device_identity.py match M4 100% without
   crashing on missing tools layout.
"""
from __future__ import annotations

import ast
from contextlib import ExitStack
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402
from tools import device_identity as DI  # noqa: E402

INITIAL_PATH = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
FIXTURE_PATH = ROOT / "test_cases/fixtures/mac_spellings.tsv"
INITIAL = load_script("v3116_wt1f_initial_setup", INITIAL_PATH)

EXPECTED_H4_TOOLS = frozenset({
    "tools.etc_hosts",
    "tools.h4_host_role",
    "tools.ztp_service_runtime",
})

CURLY_AND_QUOTED_INVALID_CASES = (
    "\u201c02:00:00:00:00:01\u201d",
    "\u201802:00:00:00:00:01\u2019",
    "\u201c0200.0000.0001\u201d",
    "\u201d02-00-00-00-00-01\u201c",
    " \u201c02:00:00:00:00:01\u201d ",
    "\u201cNA\u201d",
    "\u2018tbd\u2019",
    "\u2018-\u2019",
    "\u201c\u201d",
    '"02:00:00:00:00:01"',
    "'02:00:00:00:00:01'",
)


def load_mac_fixture_rows() -> list[tuple[str, str]]:
    lines = FIXTURE_PATH.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "input\texpected", lines[0]
    rows = [tuple(line.split("\t")) for line in lines[1:]]
    assert len(rows) >= 30 and all(len(row) == 2 for row in rows), rows
    return rows  # type: ignore[return-value]


class InitialSetupNormalizeMacM4Tests(unittest.TestCase):
    def assert_m4_equivalence(self, normalize_fn, setup_error_cls, *, field: str = "eth0_mac") -> None:
        rows = load_mac_fixture_rows()
        categories = {expected if expected in {"MISSING", "INVALID"} else "VALID" for _, expected in rows}
        self.assertEqual({"VALID", "MISSING", "INVALID"}, categories)

        for raw_value, expected in rows:
            with self.subTest(value=raw_value, expected=expected):
                if expected == "MISSING":
                    self.assertEqual("", DI.normalize_mac(raw_value))
                    self.assertEqual("", normalize_fn(raw_value, field=field))
                elif expected == "INVALID":
                    with self.assertRaises(ValueError):
                        DI.normalize_mac(raw_value)
                    with self.assertRaises(setup_error_cls) as caught:
                        normalize_fn(raw_value, field=field)
                    self.assertEqual(
                        f"invalid {field}: {raw_value.strip()!r}",
                        str(caught.exception),
                    )
                else:
                    self.assertEqual(expected, DI.normalize_mac(raw_value))
                    self.assertEqual(expected, normalize_fn(raw_value, field=field))

        for quoted in CURLY_AND_QUOTED_INVALID_CASES:
            with self.subTest(quoted=quoted):
                with self.assertRaises(ValueError):
                    DI.normalize_mac(quoted)
                with self.assertRaises(setup_error_cls) as caught:
                    normalize_fn(quoted, field=field)
                self.assertEqual(
                    f"invalid {field}: {quoted.strip()!r}",
                    str(caught.exception),
                )

    def test_mac_spellings_tsv_and_curly_quotes_match_device_identity_row_for_row(self) -> None:
        self.assert_m4_equivalence(INITIAL.normalize_mac, INITIAL.SetupError, field="eth0_mac")
        self.assertEqual("", INITIAL.normalize_mac(None, field="eth0_mac"))  # type: ignore[arg-type]
        # Non-MAC callers of clean() keep existing curly-quote stripping untouched.
        self.assertEqual("example-ib01", INITIAL.clean("\u201cexample-ib01\u201d"))

    def test_single_nibble_space_and_caller_setup_error_contracts(self) -> None:
        explicit_invalid = (
            ("2:0:0:0:0:1", "CSV eth0 MAC"),
            ("02:00:00:00:00:1", "example-ib01.eth0_mac"),
            ("02 00 00 00 00 01", "observed eth0 MAC"),
            ("02_00_00_00_00_01", "initial method eth0 MAC"),
            ("\u201c02:00:00:00:00:17\u201d", "example-jump01.swp7.fdb_mac"),
        )
        for bad_mac, field in explicit_invalid:
            with self.subTest(bad_mac=bad_mac, field=field):
                with self.assertRaises(ValueError):
                    DI.normalize_mac(bad_mac)
                with self.assertRaises(INITIAL.SetupError) as caught:
                    INITIAL.normalize_mac(bad_mac, field=field)
                self.assertEqual(f"invalid {field}: {bad_mac.strip()!r}", str(caught.exception))

        # Downstream caller 1: verify_fdb_eth0_mac accepts M4 spellings and rejects curly quotes.
        ib = INITIAL.Device(
            "example-ib01.site.example", "ib", "192.0.2.10", "192.0.2.10/24",
            "192.0.2.1", "02:00:00:00:00:17", "", "",
        )
        jump = INITIAL.Device(
            "example-jump01.site.example", "eth_jump", "198.51.100.1", "", "", "", "", "",
        )
        target = INITIAL.Target(ib, jump, "swp7", "eth0")
        INITIAL.verify_fdb_eth0_mac(target, "0200.0000.0017")
        INITIAL.verify_fdb_eth0_mac(target, "02-00-00-00-00-17")
        with self.assertRaises(INITIAL.SetupError) as fdb_err:
            INITIAL.verify_fdb_eth0_mac(target, "\u201c02:00:00:00:00:17\u201d")
        self.assertEqual(
            "invalid example-jump01.site.example.swp7.fdb_mac: '\u201c02:00:00:00:00:17\u201d'",
            str(fdb_err.exception),
        )

        # Downstream caller 2: initial_method_input_digest normalizes M4 spellings identically.
        services = {"dns": ["192.0.2.53"], "ntp": ["ntp.example"], "timezone": "Etc/UTC"}
        ib_dotted = INITIAL.Device(
            "example-ib01.site.example", "ib", "192.0.2.10", "192.0.2.10/24",
            "192.0.2.1", "0200.0000.0017", "", "",
        )
        self.assertEqual(
            INITIAL.initial_method_input_digest(target, services, []),
            INITIAL.initial_method_input_digest(
                INITIAL.Target(ib_dotted, jump, "swp7", "eth0"), services, [],
            ),
        )

    def test_q168_h4_repository_tools_three_module_invariance(self) -> None:
        self.assertEqual(EXPECTED_H4_TOOLS, INITIAL._H4_REPOSITORY_TOOLS)
        self.assertEqual(3, len(INITIAL._H4_REPOSITORY_TOOLS))
        self.assertIn("tools.device_identity", INITIAL._TOOLS_MODULES)
        self.assertNotIn("tools.device_identity", INITIAL._H4_REPOSITORY_TOOLS)
        self.assertNotIn("tools.device_identity", INITIAL._REPOSITORY_ONLY_TOOLS)

        tree = ast.parse(INITIAL_PATH.read_text(encoding="utf-8"), filename=str(INITIAL_PATH))
        assignments = [
            node for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "_H4_REPOSITORY_TOOLS"
                    for target in node.targets)
        ]
        self.assertEqual(1, len(assignments))
        call = assignments[0].value
        self.assertIsInstance(call, ast.Call)
        assert isinstance(call, ast.Call)
        self.assertEqual(1, len(call.args))
        literal_set = ast.literal_eval(call.args[0])
        self.assertEqual(set(EXPECTED_H4_TOOLS), set(literal_set))
        self.assertEqual(3, len(literal_set))
        self.assertRegex(INITIAL._REPOSITORY_REVISION, r"^http-v3\.\d+\.\d+$")

    def test_leaf_with_tools_and_standalone_self_contained_leaf_without_tools(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt1f-leaf-modes-") as raw_dir:
            base = Path(raw_dir).resolve()

            # Mode 1: Standard 3-file OOB Leaf layout (<leaf>/initial-setup.py + <leaf>/tools/*.py)
            leaf_with_tools = base / "leaf-with-tools"
            (leaf_with_tools / "tools").mkdir(parents=True)
            leaf_script = leaf_with_tools / "initial-setup.py"
            shutil.copyfile(INITIAL_PATH, leaf_script)
            for mod_name in ("device_identity", "hostname_ranges", "login_path"):
                shutil.copyfile(
                    ROOT / "tools" / f"{mod_name}.py",
                    leaf_with_tools / "tools" / f"{mod_name}.py",
                )

            with ExitStack() as stack:
                stack.enter_context(mock.patch.dict(sys.modules))
                for key in list(sys.modules):
                    if key == "tools" or key.startswith("tools."):
                        del sys.modules[key]
                clean_path = [
                    entry for entry in sys.path
                    if Path(entry or ".").resolve() not in {ROOT, ROOT / "tools"}
                ]
                stack.enter_context(mock.patch.object(sys, "path", [str(leaf_with_tools), *clean_path]))
                leaf_app = load_script("wt1f_leaf_with_tools", leaf_script)
                self.assert_m4_equivalence(leaf_app.normalize_mac, leaf_app.SetupError, field="eth0_mac")
                loaded_di = sys.modules.get("tools.device_identity")
                self.assertIsNotNone(loaded_di)
                self.assertEqual(
                    (leaf_with_tools / "tools" / "device_identity.py").resolve(),
                    Path(loaded_di.__file__).resolve(),  # type: ignore[arg-type]
                )

            # Mode 2: Standalone self-contained copy (<standalone>/initial-setup.py without tools/)
            # and partial Leaf directory (<partial>/tools/ missing device_identity.py).
            for variant, make_empty_tools in (("no_tools_dir", False), ("missing_device_identity", True)):
                with self.subTest(standalone_variant=variant), ExitStack() as stack:
                    standalone_dir = base / f"standalone-{variant}"
                    standalone_dir.mkdir(parents=True)
                    if make_empty_tools:
                        (standalone_dir / "tools").mkdir()
                    standalone_script = standalone_dir / "initial-setup.py"
                    shutil.copyfile(INITIAL_PATH, standalone_script)

                    stack.enter_context(mock.patch.dict(sys.modules))
                    for key in list(sys.modules):
                        if key == "tools" or key.startswith("tools."):
                            del sys.modules[key]
                    clean_path = [
                        entry for entry in sys.path
                        if Path(entry or ".").resolve() not in {ROOT, ROOT / "tools"}
                    ]
                    stack.enter_context(mock.patch.object(sys, "path", [str(standalone_dir), *clean_path]))
                    standalone_app = load_script(f"wt1f_standalone_{variant}", standalone_script)
                    with self.assertRaises(standalone_app.SetupError):
                        standalone_app._import_tools("tools.device_identity")
                    # normalize_mac must still work self-contained with 100% M4 equivalence!
                    self.assert_m4_equivalence(
                        standalone_app.normalize_mac,
                        standalone_app.SetupError,
                        field="eth0_mac",
                    )


if __name__ == "__main__":
    unittest.main()
