"""Direct coverage of the retained A6 schedule data functions, not dispatch.

The route assertions retain the independent cab5079 canary-cover expectations
without its retired v1 fixture or any producer, device, file or network IO.
"""

import copy
from dataclasses import replace
import importlib
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
DATA_DIR = "/pure-schedule-fixture"
OLD, LEFT, RIGHT, TARGET = "25.02.7002", "25.02.8008", "25.02.8010", "25.03.1014"


def _file(version):
    return f"nvos-amd64-{version}.bin"


def _row(host, *path):
    return {
        "hostname": host, "component": "os", "current": path[0], "target": TARGET,
        "path": list(path), "action": "UPGRADE_REQUIRED" if len(path) > 1 else "AT_TARGET_NO_FLASH",
        "files": [_file(v) for v in path[1:]],
        "package_paths": [f"{DATA_DIR}/{_file(v)}" for v in path[1:]],
    }


class UpgradeScheduleDirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        previous = sys.path[:]
        try:
            sys.path[:0] = [str(TOOLS), str(ROOT)]
            cls.contract = importlib.import_module("ibsw_upgrade_contract")
            cls.schedule = importlib.import_module("ibsw_upgrade_schedule")
        finally:
            sys.path[:] = previous
        for module, name in (
            (cls.contract, "ibsw_upgrade_contract"), (cls.schedule, "ibsw_upgrade_schedule"),
        ):
            if Path(module.__file__).resolve(strict=True) != TOOLS / f"{name}.py":
                raise AssertionError("direct schedule fixtures require canonical checkout sources")
        if cls.schedule.UpgradePolicy is not cls.contract.UpgradePolicy:
            raise AssertionError("schedule and fixture must use the same real UpgradePolicy")

    def setUp(self):
        self.policy = self.contract.UpgradePolicy(
            DATA_DIR, TARGET,
            os=tuple(self.contract.Package(_file(v), v, f"{DATA_DIR}/{_file(v)}")
                     for v in (OLD, LEFT, RIGHT, TARGET)),
            os_stages=((0,), (1, 2), (3,)),
        )
        self.bios = self.contract.Package("fixture-bios.bin", "0ACQF_1.0", f"{DATA_DIR}/fixture-bios.bin")
        self.burn = self.contract.Package("fixture-burn.vme", None, f"{DATA_DIR}/fixture-burn.vme")
        self.refresh = self.contract.Package("fixture-refresh.vme", None, f"{DATA_DIR}/fixture-refresh.vme")

    def test_declared_step_keys_only_name_selected_artifacts(self):
        complete = replace(self.policy, bios=self.bios, cpld_burn=self.burn, cpld_refresh=self.refresh)
        for component, index, expected in (("os", 0, "os-0000"), ("os", 3, "os-0003"),
                                           ("bios", 0, "bios"), ("cpld", 0, "cpld")):
            with self.subTest(component=component, index=index):
                self.assertEqual(expected, self.schedule.declared_step_key(complete, component, index))

    def test_declared_step_keys_reject_undeclared_or_noninteger_candidates(self):
        complete = replace(self.policy, bios=self.bios, cpld_burn=self.burn, cpld_refresh=self.refresh)
        for label, policy, component, index in (
            ("negative-index", complete, "os", -1), ("out-of-range", complete, "os", 4),
            ("boolean-index", complete, "os", True), ("string-index", complete, "os", "1"),
            ("wrong-policy", object(), "os", 0), ("fourth-component", complete, "ssd", 0),
            ("bios-not-declared", self.policy, "bios", 0), ("bios-extra-index", complete, "bios", 1),
            ("cpld-missing-refresh", replace(self.policy, cpld_burn=self.burn), "cpld", 0),
            ("cpld-extra-index", complete, "cpld", 1),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                self.schedule.declared_step_key(policy, component, index)

    def test_distinct_maximal_routes_cover_only_complete_matching_suffixes(self):
        names = ("left-short", "right-short", "left-long", "right-long", "left-tie", "at-target")
        rows = [
            _row("right-long", OLD, RIGHT, TARGET),
            _row("left-tie", OLD, LEFT, TARGET),
            _row("at-target", TARGET),
            _row("left-long", OLD, LEFT, TARGET),
            _row("right-short", RIGHT, TARGET),
            _row("left-short", LEFT, TARGET),
        ]
        before = copy.deepcopy(rows)
        self.assertEqual({
            "canaries": ["left-long", "right-long"],
            "routes": [
                {"hostname": "left-long", "path": [OLD, LEFT, TARGET],
                 "files": ["nvos-amd64-25.02.8008.bin", "nvos-amd64-25.03.1014.bin"],
                 "covers": ["left-short", "left-long", "left-tie"]},
                {"hostname": "right-long", "path": [OLD, RIGHT, TARGET],
                 "files": ["nvos-amd64-25.02.8010.bin", "nvos-amd64-25.03.1014.bin"],
                 "covers": ["right-short", "right-long"]},
            ],
        }, self.schedule.select_os_canaries(self.policy, rows, names))
        self.assertEqual(before, rows)

    def test_at_target_rows_never_choose_a_canary(self):
        rows = [_row("already-b", TARGET), _row("already-a", TARGET)]
        self.assertEqual(
            {"canaries": [], "routes": []},
            self.schedule.select_os_canaries(self.policy, rows, ("already-a", "already-b")),
        )

    def test_flat_chain_also_prefers_the_longest_actual_path(self):
        # cab5079 test_ibsw225_os_canary_coverage.py:72–80: use the
        # same two declared versions without an explicit stage table.
        terminal = "25.03.1010"
        policy = self.contract.UpgradePolicy(
            DATA_DIR, terminal,
            os=tuple(self.contract.Package(_file(v), v, f"{DATA_DIR}/{_file(v)}")
                     for v in (LEFT, terminal)),
        )
        rows = [dict(_row("at-target", terminal), target=terminal),
                dict(_row("needs-upgrade", LEFT, terminal), target=terminal)]
        self.assertEqual(["needs-upgrade"], self.schedule.select_os_canaries(
            policy, rows, ("at-target", "needs-upgrade"),
        )["canaries"])

    def test_three_independent_branches_are_not_silently_capped_at_two(self):
        # cab5079 test_ibsw225_os_canary_coverage.py:97–106: insert the
        # same third stage alternative, but encounter it last in host order.
        middle = "25.02.8009"
        branch = self.contract.Package(_file(middle), middle, f"{DATA_DIR}/{_file(middle)}")
        policy = replace(self.policy, os=(*self.policy.os[:2], branch, *self.policy.os[2:]),
                         os_stages=((0,), (1, 2, 3), (4,)))
        names = ("left-branch", "right-branch", "middle-branch")
        rows = [_row(name, version, TARGET) for name, version in zip(names, (LEFT, RIGHT, middle))]
        self.assertEqual(list(names), self.schedule.select_os_canaries(policy, rows, names)["canaries"])

    def test_routes_refuse_missing_duplicate_foreign_or_forged_facts(self):
        left = _row("left", OLD, LEFT, TARGET)
        right = _row("right", RIGHT, TARGET)
        for label, rows, names in (
            ("missing-row", [left], ("left", "right")),
            ("duplicate-row", [left, left], ("left",)),
            ("foreign-row", [left, right], ("left",)),
            ("casefold-duplicate", [left, dict(left, hostname="LEFT")], ("left", "LEFT")),
            ("other-component", [dict(left, component="bios")], ("left",)),
            ("unknown-current", [dict(left, current="25.02.9999")], ("left",)),
            ("unknown-target", [dict(left, target="25.03.9999")], ("left",)),
            ("skipped-stage", [_row("left", OLD, TARGET)], ("left",)),
            ("false-no-op", [dict(left, action="AT_TARGET_NO_FLASH")], ("left",)),
            ("different-package-name", [dict(left, files=["wrong.bin"])], ("left",)),
            ("different-package-path", [dict(left, package_paths=["/wrong.bin"])], ("left",)),
        ):
            with self.subTest(case=label), self.assertRaisesRegex(
                self.contract.SharedUpgradeHold, r"\AOS_CANARY_ROUTE_PLAN_INVALID\Z",
            ):
                self.schedule.select_os_canaries(self.policy, rows, names)
