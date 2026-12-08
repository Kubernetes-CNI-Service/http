#!/usr/bin/env python3
"""Day-0 typed argv boundary of xdr-initial-setup, pinned by the fixed vectors it used to share.

v3.1.10 H2 (guide WP-3 :418 and 3.3 OD-2 :282, owner 04 Q-124): the UFM file transport this module once
compared with is retired as a UFM local source bridge; the module is rewritten, not removed, because it also
loads initial-setup.py.  The accepted and rejected vectors below are the ones both carriers shared.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
INITIAL_SETUP = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    old = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if old is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = old
    return module


class InitialSetupTypedArgvWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.initial = load("initial_setup_typed_argv_contract", INITIAL_SETUP)

    def test_independent_typed_argv_contract_has_fixed_shared_vectors(self):
        accepted = (
            ["hostname"],
            ["bridge", "fdb", "show"],
            ["ip", "neighbor"],
            ["printf", "%s", "value with spaces"],
        )
        rejected = (
            "hostname",
            [],
            ["hostname", "bad\ncarrier"],
            ["hostname", ""],
            ["hostname", 1],
        )
        for vector in accepted:
            with self.subTest(vector=vector):
                # The retired transport's typed_argv returned list(vector) for each accepted vector.
                self.assertEqual(list(vector), self.initial.typed_argv(vector, label="workflow"))
        for vector in rejected:
            with self.subTest(vector=vector):
                with self.assertRaises(self.initial.SetupError):
                    self.initial.typed_argv(vector, label="workflow")


if __name__ == "__main__":
    unittest.main()
