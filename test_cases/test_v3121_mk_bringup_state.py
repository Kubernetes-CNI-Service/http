#!/usr/bin/env python3
"""Direct and cross-module contract tests for v3.1.21 MK-21A2.

Covers:
1. ``tools/bringup_state.py`` (``.19 BU1.1 STATE`` & ``Y21-1``):
   - IB switch stage chain (``initial_setup -> os -> bios -> cpld -> collect``)
     and UFM stage chain (``config -> upgrade -> ha -> collect``);
   - Per-device per-stage enum (``not-ready | ready | in-progress | finished | manual``),
     timestamps, summary reasons, and attempt counters;
   - UFM HA unlock gate: 2-node pair unlocks ``ha`` to ``ready`` iff BOTH
     ``primary`` and ``secondary`` have finished ``config`` and ``upgrade``;
     peer ``manual`` blocks paired ``ha`` into ``manual``; single-node UFM
     marks ``ha`` finished without blocking ``collect`` once ``config`` and
     ``upgrade`` finish;
   - Cross-run reconciliation (interrupted ``in-progress``, ``replace`` vs ``patch``
     mode re-entry, factory reset, and manual retry);
   - Atomic ``device-state.json`` replacement (same-dir temp + ``fsync`` +
     ``os.replace``, mode ``0600``) and thread-safe single-writer store;
   - Non-blocking ``.bringup.lock`` (``fcntl.flock(..., LOCK_EX | LOCK_NB)``),
     read-only ``is_bringup_running(project_dir)``, ``read_bringup_progress``, and
     ``collectable_ib_devices_during_bringup(project_dir, all_ib_hostnames)``;
2. ``tools/project_contract.py`` (``REQ-BIOS-AUTO`` & dynamic repo root):
   - All three valid ``switches[].ib.upgrade.packages.bios`` combinations plus
     strict negative checks (non-bool ``auto_update``, missing ``file`` when
     ``auto_update`` is ``False``, empty/missing ``version``, unsafe ``file``),
     while preserving ``os``, ``cpld``, ``ssd``, and legacy 3-tuple unpacking;
   - Cross-module integration with ``ibsw_upgrade_contract.load_global_text``
     and ``normalize_upgrade``;
   - Dynamic repository-root resolution replacing hardcoded ``/var/www/html``.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from tools import bringup_state as bs  # noqa: E402
from tools import ibsw_upgrade_contract  # noqa: E402
from tools import project_contract as pc  # noqa: E402


class BringupStateProgressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk21a2-state-")
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name) / "DAY0-Prepare" / "site-alpha"
        self.project.mkdir(parents=True)

    def test_ib_switch_stage_chain_unlocks_strictly_in_order(self) -> None:
        doc = bs.create_initial_device_state(
            ib_devices=[
                "ib-leaf-01",
                {"hostname": "ib-leaf-02", "reachable": False, "reason": "SSH timeout"},
            ],
            now="2026-12-18T08:00:00Z",
        )
        self.assertEqual(
            tuple(doc["devices"]["ib-leaf-01"]["stages"].keys()),
            ("initial_setup", "os", "bios", "cpld", "collect"),
        )
        self.assertEqual(
            [doc["devices"]["ib-leaf-01"]["stages"][s]["state"] for s in bs.IB_STAGES],
            ["ready", "not-ready", "not-ready", "not-ready", "not-ready"],
        )
        self.assertEqual(
            doc["devices"]["ib-leaf-02"]["stages"]["initial_setup"]["state"],
            "not-ready",
        )
        self.assertEqual(
            doc["devices"]["ib-leaf-02"]["stages"]["initial_setup"]["reason"],
            "SSH timeout",
        )
        self.assertEqual(bs.ready_devices_for_stage(doc, "ib", "initial_setup"), ["ib-leaf-01"])
        self.assertEqual(bs.ready_devices_for_stage(doc, "ib", "os"), [])

        expected_chain = (
            ("initial_setup", "os"),
            ("os", "bios"),
            ("bios", "cpld"),
            ("cpld", "collect"),
            ("collect", None),
        )
        for idx, (current_stage, next_stage) in enumerate(expected_chain, start=1):
            doc = bs.update_stage_state(
                doc,
                "ib-leaf-01",
                current_stage,
                "in-progress",
                reason=f"running {current_stage}",
                now=f"2026-12-18T08:0{idx}:00Z",
            )
            stage_info = doc["devices"]["ib-leaf-01"]["stages"][current_stage]
            self.assertEqual(stage_info["state"], "in-progress")
            self.assertEqual(stage_info["reason"], f"running {current_stage}")
            self.assertEqual(stage_info["updated_at"], f"2026-12-18T08:0{idx}:00Z")
            if next_stage is not None:
                self.assertEqual(doc["devices"]["ib-leaf-01"]["stages"][next_stage]["state"], "not-ready")

            doc = bs.update_stage_state(
                doc,
                "ib-leaf-01",
                current_stage,
                "finished",
                reason=f"{current_stage} done",
                mode="patch" if current_stage == "initial_setup" else None,
                now=f"2026-12-18T08:0{idx}:30Z",
            )
            self.assertEqual(doc["devices"]["ib-leaf-01"]["stages"][current_stage]["state"], "finished")
            if next_stage is not None:
                self.assertEqual(doc["devices"]["ib-leaf-01"]["stages"][next_stage]["state"], "ready")
                self.assertEqual(bs.ready_devices_for_stage(doc, "ib", next_stage), ["ib-leaf-01"])

        self.assertTrue(bs.is_device_completed(doc["devices"]["ib-leaf-01"]))
        self.assertFalse(bs.is_device_completed(doc["devices"]["ib-leaf-02"]))
        self.assertFalse(bs.is_all_terminal(doc))

    def test_attempts_backoff_next_at_and_manual_halt_downstream(self) -> None:
        doc = bs.create_initial_device_state(
            ib_devices=["ib-spine-01"],
            now="2026-12-18T09:00:00Z",
        )
        doc = bs.update_stage_state(
            doc,
            "ib-spine-01",
            "initial_setup",
            "finished",
            reason="configured",
            now="2026-12-18T09:01:00Z",
        )
        doc = bs.update_stage_state(
            doc,
            "ib-spine-01",
            "os",
            "ready",
            reason="transfer interrupted",
            increment_attempts=True,
            next_at="2026-12-18T09:20:00Z",
            now="2026-12-18T09:05:00Z",
        )
        os_stage = doc["devices"]["ib-spine-01"]["stages"]["os"]
        self.assertEqual(os_stage["attempts"], 1)
        self.assertEqual(os_stage["reason"], "transfer interrupted")
        self.assertEqual(
            bs.ready_devices_for_stage(doc, "ib", "os", now="2026-12-18T09:10:00Z"),
            [],
        )
        self.assertEqual(
            bs.ready_devices_for_stage(doc, "ib", "os", now="2026-12-18T09:20:00Z"),
            ["ib-spine-01"],
        )

        doc = bs.update_stage_state(
            doc,
            "ib-spine-01",
            "os",
            "manual",
            reason="HEALTH_BLOCKED",
            increment_attempts=True,
            now="2026-12-18T09:25:00Z",
        )
        self.assertEqual(doc["devices"]["ib-spine-01"]["stages"]["os"]["attempts"], 2)
        self.assertEqual(doc["devices"]["ib-spine-01"]["stages"]["bios"]["state"], "not-ready")
        self.assertEqual(doc["devices"]["ib-spine-01"]["stages"]["collect"]["state"], "not-ready")
        self.assertFalse(bs.is_device_completed(doc["devices"]["ib-spine-01"]))
        self.assertTrue(bs.is_device_terminal(doc["devices"]["ib-spine-01"]))
        self.assertTrue(bs.is_all_terminal(doc))

    def test_ufm_ha_pair_unlocks_only_after_both_nodes_finish_config_and_upgrade(self) -> None:
        # Pass secondary first to verify deterministic ufm01 primary detection.
        doc = bs.create_initial_device_state(
            ufm_devices=["site-ufm02", "site-ufm01"],
            now="2026-12-18T10:00:00Z",
        )
        self.assertEqual(doc["ufm_cluster"]["mode"], "ha")
        self.assertEqual(doc["ufm_cluster"]["primary"], "site-ufm01")
        self.assertEqual(doc["ufm_cluster"]["secondary"], "site-ufm02")
        for host in ("site-ufm01", "site-ufm02"):
            self.assertEqual(
                tuple(doc["devices"][host]["stages"].keys()),
                ("config", "upgrade", "ha", "collect"),
            )
            self.assertEqual(doc["devices"][host]["stages"]["ha"]["state"], "not-ready")

        doc = bs.update_stage_state(doc, "site-ufm01", "config", "finished", now="2026-12-18T10:01:00Z")
        doc = bs.update_stage_state(doc, "site-ufm01", "upgrade", "finished", now="2026-12-18T10:02:00Z")
        doc = bs.update_stage_state(doc, "site-ufm02", "config", "finished", now="2026-12-18T10:02:30Z")
        self.assertEqual(doc["devices"]["site-ufm02"]["stages"]["upgrade"]["state"], "ready")
        self.assertEqual(doc["devices"]["site-ufm01"]["stages"]["ha"]["state"], "not-ready")
        self.assertEqual(doc["devices"]["site-ufm02"]["stages"]["ha"]["state"], "not-ready")
        self.assertEqual(bs.ready_devices_for_stage(doc, "ufm", "ha"), [])

        doc = bs.update_stage_state(doc, "site-ufm02", "upgrade", "in-progress", now="2026-12-18T10:03:00Z")
        self.assertEqual(doc["devices"]["site-ufm01"]["stages"]["ha"]["state"], "not-ready")
        self.assertEqual(doc["devices"]["site-ufm02"]["stages"]["ha"]["state"], "not-ready")

        doc = bs.update_stage_state(doc, "site-ufm02", "upgrade", "finished", now="2026-12-18T10:05:00Z")
        self.assertEqual(doc["devices"]["site-ufm01"]["stages"]["ha"]["state"], "ready")
        self.assertEqual(doc["devices"]["site-ufm02"]["stages"]["ha"]["state"], "ready")
        self.assertEqual(bs.ready_devices_for_stage(doc, "ufm", "ha"), ["site-ufm02", "site-ufm01"])

        doc = bs.update_stage_state(doc, "site-ufm01", "ha", "finished", now="2026-12-18T10:10:00Z")
        doc = bs.update_stage_state(doc, "site-ufm02", "ha", "finished", now="2026-12-18T10:10:00Z")
        self.assertEqual(bs.ready_devices_for_stage(doc, "ufm", "collect"), ["site-ufm02", "site-ufm01"])

        # Reject >2 UFMs and conflicting roles.
        with self.assertRaises(bs.DeviceStateError):
            bs.create_initial_device_state(ufm_devices=["ufm-01", "ufm-02", "ufm-03"])
        with self.assertRaises(bs.DeviceStateError):
            bs.create_initial_device_state(ufm_devices=[("ufm-01", "primary"), ("ufm-02", "primary")])

    def test_ufm_peer_manual_blocks_paired_ha_and_recovers_on_rerun(self) -> None:
        doc = bs.create_initial_device_state(
            ufm_devices=["ufm-a", "ufm-b"],
            ufm_roles={"primary": "ufm-a", "secondary": "ufm-b"},
            now="2026-12-18T11:00:00Z",
        )
        doc = bs.update_stage_state(doc, "ufm-a", "config", "finished", now="2026-12-18T11:01:00Z")
        doc = bs.update_stage_state(doc, "ufm-a", "upgrade", "finished", now="2026-12-18T11:02:00Z")
        doc = bs.update_stage_state(doc, "ufm-b", "config", "finished", now="2026-12-18T11:02:00Z")
        doc = bs.update_stage_state(
            doc,
            "ufm-b",
            "upgrade",
            "manual",
            reason="STEP_FAILED_UPGRADE",
            now="2026-12-18T11:03:00Z",
        )
        self.assertEqual(doc["devices"]["ufm-a"]["stages"]["ha"]["state"], "manual")
        self.assertEqual(doc["devices"]["ufm-b"]["stages"]["ha"]["state"], "manual")
        self.assertTrue(bs.is_all_terminal(doc))

        doc = bs.reconcile_for_rerun(
            doc,
            retry_manual_devices=["ufm-b"],
            now="2026-12-18T11:30:00Z",
        )
        self.assertEqual(doc["devices"]["ufm-b"]["stages"]["upgrade"]["state"], "ready")
        self.assertEqual(doc["devices"]["ufm-a"]["stages"]["ha"]["state"], "not-ready")
        self.assertEqual(doc["devices"]["ufm-b"]["stages"]["ha"]["state"], "not-ready")

        doc = bs.update_stage_state(doc, "ufm-b", "upgrade", "finished", now="2026-12-18T11:35:00Z")
        self.assertEqual(doc["devices"]["ufm-a"]["stages"]["ha"]["state"], "ready")
        self.assertEqual(doc["devices"]["ufm-b"]["stages"]["ha"]["state"], "ready")

        # Direct HA failure (not peer-blocked) stays manual until explicitly retried.
        doc = bs.update_stage_state(
            doc, "ufm-a", "ha", "manual", reason="HA_SYNC_TIMEOUT", now="2026-12-18T11:40:00Z"
        )
        doc = bs.update_stage_state(
            doc, "ufm-b", "ha", "manual", reason="HA_SYNC_TIMEOUT", now="2026-12-18T11:40:00Z"
        )
        doc = bs.reconcile_for_rerun(doc, now="2026-12-18T11:45:00Z")
        self.assertEqual(doc["devices"]["ufm-a"]["stages"]["ha"]["state"], "manual")

    def test_rerun_reconciles_in_progress_replace_mode_and_factory_reset(self) -> None:
        doc = bs.create_initial_device_state(
            ib_devices=["ib-patch-done", "ib-replace-done", "ib-crashed"],
            now="2026-12-18T12:00:00Z",
        )
        for stage in bs.IB_STAGES:
            doc = bs.update_stage_state(
                doc,
                "ib-patch-done",
                stage,
                "finished",
                mode="patch" if stage == "initial_setup" else None,
            )
            doc = bs.update_stage_state(
                doc,
                "ib-replace-done",
                stage,
                "finished",
                mode="replace" if stage == "initial_setup" else None,
            )
        doc = bs.update_stage_state(doc, "ib-crashed", "initial_setup", "finished", mode="replace")
        doc = bs.update_stage_state(doc, "ib-crashed", "os", "in-progress", attempts=2)

        reconciled = bs.reconcile_for_rerun(
            doc,
            config_mode="replace",
            factory_reset_devices=["ib-replace-done"],
            now="2026-12-18T12:30:00Z",
        )
        # Patch-completed switch resets initial_setup to ready under replace mode; downstream re-locks.
        self.assertEqual(
            [reconciled["devices"]["ib-patch-done"]["stages"][s]["state"] for s in bs.IB_STAGES],
            ["ready", "not-ready", "not-ready", "not-ready", "not-ready"],
        )
        # Factory-reset switch resets back to initial_setup=ready.
        self.assertEqual(
            [reconciled["devices"]["ib-replace-done"]["stages"][s]["state"] for s in bs.IB_STAGES],
            ["ready", "not-ready", "not-ready", "not-ready", "not-ready"],
        )
        # Interrupted in-progress OS stage returns to ready while preserving attempts=2 and replace-finished initial_setup.
        self.assertEqual(reconciled["devices"]["ib-crashed"]["stages"]["initial_setup"]["state"], "finished")
        self.assertEqual(reconciled["devices"]["ib-crashed"]["stages"]["os"]["state"], "ready")
        self.assertEqual(reconciled["devices"]["ib-crashed"]["stages"]["os"]["attempts"], 2)

    def test_single_node_ufm_marks_ha_not_required_and_unlocks_collect_after_upgrade(self) -> None:
        doc = bs.create_initial_device_state(
            ufm_devices=["ufm-solo-01"],
            now="2026-12-18T12:00:00Z",
        )
        self.assertEqual(doc["ufm_cluster"]["mode"], "single")
        solo = doc["devices"]["ufm-solo-01"]["stages"]
        self.assertEqual(solo["config"]["state"], "ready")
        self.assertEqual(solo["upgrade"]["state"], "not-ready")
        self.assertEqual(solo["ha"]["state"], "finished")
        self.assertIn("single-node", solo["ha"]["reason"])
        self.assertEqual(solo["collect"]["state"], "not-ready")

        doc = bs.update_stage_state(doc, "ufm-solo-01", "config", "finished", now="2026-12-18T12:01:00Z")
        self.assertEqual(doc["devices"]["ufm-solo-01"]["stages"]["upgrade"]["state"], "ready")
        self.assertEqual(doc["devices"]["ufm-solo-01"]["stages"]["collect"]["state"], "not-ready")

        doc = bs.update_stage_state(doc, "ufm-solo-01", "upgrade", "finished", now="2026-12-18T12:02:00Z")
        self.assertEqual(doc["devices"]["ufm-solo-01"]["stages"]["ha"]["state"], "finished")
        self.assertEqual(doc["devices"]["ufm-solo-01"]["stages"]["collect"]["state"], "ready")

    def test_atomic_write_permissions_validation_and_thread_safe_store(self) -> None:
        self.assertIsNone(bs.read_bringup_progress(self.project))

        replace_calls: list[tuple[str, str]] = []
        fsync_calls: list[int] = []
        real_replace = os.replace
        real_fsync = os.fsync

        def spy_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            src_path, dst_path = Path(src), Path(dst)
            self.assertEqual(src_path.parent, dst_path.parent)
            replace_calls.append((src_path.name, dst_path.name))
            real_replace(src, dst)

        def spy_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        store = bs.BringupStateStore.open_or_create(
            self.project,
            ib_devices=[f"ib-sw-{i:02d}" for i in range(1, 7)],
            ufm_devices=["ufm-01", "ufm-02"],
            run_id="20261218-1200",
            now="2026-12-18T12:00:00Z",
        )
        with mock.patch("os.replace", side_effect=spy_replace), mock.patch("os.fsync", side_effect=spy_fsync):
            store.set_stage_state("ib-sw-01", "initial_setup", "finished", reason="ok")
        self.assertTrue(replace_calls)
        self.assertTrue(fsync_calls)

        state_file = bs.device_state_path(self.project)
        self.assertEqual(state_file, self.project / "99-output-bringup" / "device-state.json")
        mode = stat.S_IMODE(state_file.lstat().st_mode)
        self.assertEqual(mode, 0o600)
        leftover_tmps = [p.name for p in state_file.parent.iterdir() if p.name.startswith(".device-state.")]
        self.assertEqual(leftover_tmps, [])

        # Reject world/group-writable modes.
        with self.assertRaises(bs.DeviceStateError):
            bs.write_device_state(self.project, store.snapshot(), mode=0o666)

        errors: list[BaseException] = []

        def ib_worker() -> None:
            try:
                for idx in range(1, 7):
                    host = f"ib-sw-{idx:02d}"
                    for stage in bs.IB_STAGES:
                        store.set_stage_state(host, stage, "finished", reason=f"{stage}-ok")
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def ufm_worker() -> None:
            try:
                for host in ("ufm-01", "ufm-02"):
                    store.set_stage_state(host, "config", "finished", reason="cfg-ok")
                    store.set_stage_state(host, "upgrade", "finished", reason="upg-ok")
                store.set_many_stage_states(
                    [
                        {"hostname": "ufm-01", "stage": "ha", "state": "finished", "reason": "ha-ok"},
                        {"hostname": "ufm-02", "stage": "ha", "state": "finished", "reason": "ha-ok"},
                        {"hostname": "ufm-01", "stage": "collect", "state": "finished", "reason": "col-ok"},
                        {"hostname": "ufm-02", "stage": "collect", "state": "finished", "reason": "col-ok"},
                    ]
                )
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=ib_worker)
        t2 = threading.Thread(target=ufm_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        self.assertEqual(errors, [])

        reloaded = bs.load_device_state(self.project)
        assert reloaded is not None
        for idx in range(1, 7):
            self.assertTrue(bs.is_device_completed(reloaded["devices"][f"ib-sw-{idx:02d}"]))
        for host in ("ufm-01", "ufm-02"):
            self.assertTrue(bs.is_device_completed(reloaded["devices"][host]))

        with bs.acquire_bringup_lock(self.project):
            live_progress = bs.read_bringup_progress(self.project)
            assert live_progress is not None
            self.assertTrue(live_progress["running"])
            self.assertEqual(live_progress["families"]["ib"]["completed_devices"], 6)
            self.assertEqual(live_progress["families"]["ufm"]["completed_devices"], 2)

        idle_progress = bs.read_bringup_progress(self.project)
        assert idle_progress is not None
        self.assertFalse(idle_progress["running"])

    def test_strict_validation_rejects_corrupt_states_and_symlinks(self) -> None:
        doc = bs.create_initial_device_state(ib_devices=["ib-sw-01"], ufm_devices=["ufm-01", "ufm-02"])
        bad_enum = copy.deepcopy(doc)
        bad_enum["devices"]["ib-sw-01"]["stages"]["os"]["state"] = "unknown-state"
        with self.assertRaises(bs.DeviceStateError):
            bs.validate_device_state(bad_enum)

        bad_attempts = copy.deepcopy(doc)
        bad_attempts["devices"]["ib-sw-01"]["stages"]["os"]["attempts"] = True
        with self.assertRaises(bs.DeviceStateError):
            bs.validate_device_state(bad_attempts)

        bad_ufm_ha = copy.deepcopy(doc)
        bad_ufm_ha["devices"]["ufm-01"]["stages"]["ha"]["state"] = "ready"
        with self.assertRaises(bs.DeviceStateError):
            bs.validate_device_state(bad_ufm_ha)

        # F4: finished state cannot bypass prior-stage or 2-node UFM HA prerequisites.
        bad_ufm_ha_finished = copy.deepcopy(doc)
        bad_ufm_ha_finished["devices"]["ufm-01"]["stages"]["ha"]["state"] = "finished"
        with self.assertRaises(bs.DeviceStateError):
            bs.validate_device_state(bad_ufm_ha_finished)

        bad_ib_finished = copy.deepcopy(doc)
        bad_ib_finished["devices"]["ib-sw-01"]["stages"]["bios"]["state"] = "finished"
        with self.assertRaises(bs.DeviceStateError):
            bs.validate_device_state(bad_ib_finished)

        out_dir = self.project / "99-output-bringup"
        out_dir.mkdir(parents=True, exist_ok=True)
        decoy = self.project / "decoy.json"
        decoy.write_text(json.dumps(doc), encoding="utf-8")
        (out_dir / "device-state.json").symlink_to(decoy)
        with self.assertRaises(bs.DeviceStateError):
            bs.load_device_state(self.project)

    def test_f4_rejects_out_of_order_finished_and_invalidates_peer_ha_on_single_side_reset(self) -> None:
        doc = bs.create_initial_device_state(
            ib_devices=["ib-01"],
            ufm_devices=["site-ufm01", "site-ufm02"],
            now="2026-12-18T14:00:00Z",
        )
        # 1. Out-of-order finished before any config/upgrade must fail closed.
        with self.assertRaises(bs.DeviceStateError):
            bs.update_stage_state(doc, "site-ufm01", "ha", "finished")
        with self.assertRaises(bs.DeviceStateError):
            bs.update_stage_state(doc, "ib-01", "os", "finished")

        # 2. Only primary finished config + upgrade while secondary has not -> ha=finished rejected.
        doc = bs.update_stage_state(doc, "site-ufm01", "config", "finished")
        doc = bs.update_stage_state(doc, "site-ufm01", "upgrade", "finished")
        with self.assertRaises(bs.DeviceStateError):
            bs.update_stage_state(doc, "site-ufm01", "ha", "finished")
        self.assertEqual(bs.ready_devices_for_stage(doc, "ufm", "collect"), [])

        # Corrupt disk payload with premature ha=finished fails both write and load.
        corrupt_doc = copy.deepcopy(doc)
        corrupt_doc["devices"]["site-ufm01"]["stages"]["ha"]["state"] = "finished"
        with self.assertRaises(bs.DeviceStateError):
            bs.write_device_state(self.project, corrupt_doc)
        (self.project / "99-output-bringup").mkdir(parents=True, exist_ok=True)
        (self.project / "99-output-bringup/device-state.json").write_text(
            json.dumps(corrupt_doc), encoding="utf-8"
        )
        with self.assertRaises(bs.DeviceStateError):
            bs.load_device_state(self.project)
        (self.project / "99-output-bringup/device-state.json").unlink()

        # 3. Complete full 2-node UFM cluster cleanly.
        doc = bs.update_stage_state(doc, "site-ufm02", "config", "finished")
        doc = bs.update_stage_state(doc, "site-ufm02", "upgrade", "finished")
        doc = bs.update_stage_state(doc, "site-ufm01", "ha", "finished")
        doc = bs.update_stage_state(doc, "site-ufm02", "ha", "finished")
        doc = bs.update_stage_state(doc, "site-ufm01", "collect", "finished")
        doc = bs.update_stage_state(doc, "site-ufm02", "collect", "finished")
        bs.write_device_state(self.project, doc)
        reloaded = bs.load_device_state(self.project)
        assert reloaded is not None
        self.assertTrue(bs.is_device_completed(reloaded["devices"]["site-ufm01"]))
        self.assertTrue(bs.is_device_completed(reloaded["devices"]["site-ufm02"]))

        # 4. Single-side factory reset invalidates peer's stale ha and collect!
        after_reset = bs.reconcile_for_rerun(
            reloaded,
            factory_reset_devices=["site-ufm02"],
            now="2026-12-18T14:30:00Z",
        )
        self.assertEqual(after_reset["devices"]["site-ufm01"]["stages"]["config"]["state"], "finished")
        self.assertEqual(after_reset["devices"]["site-ufm01"]["stages"]["upgrade"]["state"], "finished")
        self.assertEqual(after_reset["devices"]["site-ufm01"]["stages"]["ha"]["state"], "not-ready")
        self.assertEqual(after_reset["devices"]["site-ufm01"]["stages"]["collect"]["state"], "not-ready")
        # Stale late HA receipt while peer is reset must fail closed.
        with self.assertRaises(bs.DeviceStateError):
            bs.update_stage_state(after_reset, "site-ufm01", "ha", "finished")

        # Once secondary finishes config + upgrade again, BOTH nodes re-enter HA ready list.
        after_reset = bs.update_stage_state(after_reset, "site-ufm02", "config", "finished")
        after_reset = bs.update_stage_state(after_reset, "site-ufm02", "upgrade", "finished")
        self.assertEqual(
            bs.ready_devices_for_stage(after_reset, "ufm", "ha"),
            ["site-ufm01", "site-ufm02"],
        )

        # Single-side update_stage_state downgrade below upgrade=finished also invalidates peer HA.
        both_done = bs.update_stage_state(after_reset, "site-ufm01", "ha", "finished")
        both_done = bs.update_stage_state(both_done, "site-ufm02", "ha", "finished")
        downgraded = bs.update_stage_state(both_done, "site-ufm02", "upgrade", "ready")
        self.assertEqual(downgraded["devices"]["site-ufm01"]["stages"]["ha"]["state"], "not-ready")
        self.assertEqual(downgraded["devices"]["site-ufm02"]["stages"]["ha"]["state"], "not-ready")

        # Single-node UFM retains HA exemption while still blocking premature collect=finished.
        solo = bs.create_initial_device_state(ufm_devices=["ufm-solo-01"])
        self.assertEqual(solo["devices"]["ufm-solo-01"]["stages"]["ha"]["state"], "finished")
        with self.assertRaises(bs.DeviceStateError):
            bs.update_stage_state(solo, "ufm-solo-01", "collect", "finished")

    def test_f7_rejects_cross_project_output_symlink_while_supporting_repo_entry_link(self) -> None:
        http_root = Path(self._tmp.name).resolve() / "http-tree"
        p1 = http_root / "DAY0-Prepare/proj-p1"
        p2 = http_root / "DAY0-Prepare/proj-p2"
        p1.mkdir(parents=True)
        p2.mkdir(parents=True)

        doc_p2 = bs.create_initial_device_state(ib_devices=["ib-02"])
        bs.write_device_state(p2, doc_p2)

        # Cross-project symlink P1/99-output-bringup -> P2/99-output-bringup must fail closed!
        (p1 / "99-output-bringup").symlink_to(p2 / "99-output-bringup")
        doc_p1 = bs.create_initial_device_state(ib_devices=["ib-01"])

        with self.assertRaises(bs.DeviceStateError):
            bs.acquire_bringup_lock(p1)
        self.assertFalse(bs.is_bringup_running(p2))

        with self.assertRaises(bs.DeviceStateError):
            bs.write_device_state(p1, doc_p1)
        with self.assertRaises(bs.DeviceStateError):
            bs.load_device_state(p1)

        reloaded_p2 = bs.load_device_state(p2)
        assert reloaded_p2 is not None
        self.assertEqual(["ib-02"], list(reloaded_p2["devices"].keys()))

        # Repo-level managed entry symlink <http_root>/infiniband/bringup/99-output-bringup
        # -> ../../DAY0-Prepare/activate-project/99-output-bringup remains supported for valid P2.
        bringup_entry = http_root / "infiniband/bringup"
        bringup_entry.mkdir(parents=True)
        (http_root / "DAY0-Prepare/activate-project").symlink_to("proj-p2")
        (bringup_entry / "99-output-bringup").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-bringup"
        )
        with bs.acquire_bringup_lock(bringup_entry):
            self.assertTrue(bs.is_bringup_running(p2))
            self.assertTrue(bs.is_bringup_running(bringup_entry))
            entry_loaded = bs.load_device_state(bringup_entry)
            assert entry_loaded is not None
            self.assertEqual(["ib-02"], list(entry_loaded["devices"].keys()))

        # If active project points to P1 (whose 99-output-bringup is a cross-project symlink), entry link also fails closed.
        (http_root / "DAY0-Prepare/activate-project").unlink()
        (http_root / "DAY0-Prepare/activate-project").symlink_to("proj-p1")
        with self.assertRaises(bs.DeviceStateError):
            bs.load_device_state(bringup_entry)


class BringupLockAndCollectionAvoidanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk21a2-lock-")
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name) / "DAY0-Prepare" / "site-beta"
        self.project.mkdir(parents=True)

    def test_nonblocking_flock_concurrency_and_readonly_probe(self) -> None:
        self.assertFalse(bs.is_bringup_running(self.project))
        self.assertFalse((self.project / "99-output-bringup").exists())

        with bs.acquire_bringup_lock(self.project) as lock_handle:
            self.assertTrue(lock_handle.path.is_file())
            self.assertTrue(bs.is_bringup_running(self.project))
            with self.assertRaises(bs.BringupLockBusyError):
                bs.acquire_bringup_lock(self.project)

            probe_code = (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "from tools import bringup_state as bs; "
                "running = bs.is_bringup_running(sys.argv[2]); "
                "busy = False\n"
                "try:\n"
                "    bs.acquire_bringup_lock(sys.argv[2])\n"
                "except BlockingIOError:\n"
                "    busy = True\n"
                "assert running is True and busy is True, (running, busy)"
            )
            proc = subprocess.run(
                [sys.executable, "-B", "-c", probe_code, str(REPO_ROOT), str(self.project)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

        self.assertFalse(bs.is_bringup_running(self.project))
        reacquired = bs.acquire_bringup_lock(self.project)
        self.assertTrue(bs.is_bringup_running(self.project))
        reacquired.release()
        self.assertFalse(bs.is_bringup_running(self.project))

    def test_collectable_ib_devices_during_bringup_filters_in_flight_only_when_locked(self) -> None:
        import errno

        all_ib = ["IB-SW-01", "ib-sw-02", "ib-sw-03", "ib-sw-04", "ib-sw-05"]

        # F3: While locked before device-state.json exists (or if moved away), emits warning and returns []!
        missing_warnings: list[str] = []
        with bs.acquire_bringup_lock(self.project):
            self.assertEqual(
                bs.collectable_ib_devices_during_bringup(
                    self.project,
                    all_ib,
                    on_warning=missing_warnings.append,
                ),
                [],
            )
        self.assertEqual(len(missing_warnings), 1)
        self.assertIn("missing", missing_warnings[0])

        doc = bs.create_initial_device_state(
            ib_devices=[
                "ib-sw-01",
                "ib-sw-02",
                "ib-sw-03",
                {"hostname": "ib-sw-05", "in_scope": False},
            ],
            now="2026-12-18T13:00:00Z",
        )
        for stage in bs.IB_STAGES:
            doc = bs.update_stage_state(doc, "ib-sw-01", stage, "finished")
        doc = bs.update_stage_state(doc, "ib-sw-02", "initial_setup", "finished")
        doc = bs.update_stage_state(doc, "ib-sw-02", "os", "in-progress")
        doc = bs.update_stage_state(doc, "ib-sw-03", "initial_setup", "finished")
        doc = bs.update_stage_state(doc, "ib-sw-03", "os", "finished")
        doc = bs.update_stage_state(doc, "ib-sw-03", "bios", "manual", reason="BMC_PRESENT")
        bs.write_device_state(self.project, doc)

        # Without .bringup.lock held -> full list returned unchanged.
        self.assertEqual(
            bs.collectable_ib_devices_during_bringup(self.project, all_ib),
            all_ib,
        )

        # With .bringup.lock held -> ONLY all-finished (IB-SW-01), absent (ib-sw-04), and in_scope=False (ib-sw-05).
        with bs.acquire_bringup_lock(self.project):
            self.assertEqual(
                bs.collectable_ib_devices_during_bringup(self.project, all_ib),
                ["IB-SW-01", "ib-sw-04", "ib-sw-05"],
            )
            self.assertEqual(
                bs.collectable_ib_devices_during_bringup(self.project, ["ib-sw-02", "ib-sw-03"]),
                [],
            )

            # F3: Corrupt device-state.json while locked -> emits warning and returns [] (never all_ib!).
            warnings_seen: list[str] = []
            bs.device_state_path(self.project).write_text("{corrupt json\n", encoding="utf-8")
            self.assertEqual(
                bs.collectable_ib_devices_during_bringup(
                    self.project,
                    all_ib,
                    on_warning=warnings_seen.append,
                ),
                [],
            )
            self.assertEqual(len(warnings_seen), 1)

        # F3: PermissionError / unexpected OSError when probing .bringup.lock must NOT report "not running".
        bs.write_device_state(self.project, doc)
        real_open = bs.os.open
        lock_target = (self.project.resolve() / "99-output-bringup/.bringup.lock")

        def deny_lock_open(path, flags, *args, **kwargs):
            if Path(path) == lock_target:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_open(path, flags, *args, **kwargs)

        perm_warnings: list[str] = []
        with mock.patch.object(bs.os, "open", side_effect=deny_lock_open):
            self.assertTrue(bs.is_bringup_running(self.project))
            self.assertEqual(
                bs.collectable_ib_devices_during_bringup(
                    self.project,
                    all_ib,
                    on_warning=perm_warnings.append,
                ),
                [],
            )
        self.assertEqual(len(perm_warnings), 1)

        # Once lock is genuinely unlocked and state is valid, full list resumes.
        self.assertFalse(bs.is_bringup_running(self.project))
        self.assertEqual(
            bs.collectable_ib_devices_during_bringup(self.project, all_ib),
            all_ib,
        )

    def test_b4_fifo_bringup_lock_never_blocks_open_and_returns_conservative_locked(self) -> None:
        """FB7 B4: if .bringup.lock is a writerless FIFO, probe must not hang on open() and must report locked."""
        import time

        doc = bs.create_initial_device_state(ib_devices=["ib-sw-01", "ib-sw-02"])
        for stage in bs.IB_STAGES:
            doc = bs.update_stage_state(doc, "ib-sw-01", stage, "finished")
        bs.write_device_state(self.project, doc)

        fifo_lock = self.project / "99-output-bringup" / ".bringup.lock"
        if fifo_lock.exists():
            fifo_lock.unlink()
        os.mkfifo(fifo_lock, 0o600)

        probe_script = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "from tools import bringup_state as bs\n"
            "warns = []\n"
            "running = bs.is_bringup_running(sys.argv[1])\n"
            "allowed = bs.collectable_ib_devices_during_bringup(\n"
            "    sys.argv[1], ['ib-sw-01', 'ib-sw-02'], on_warning=warns.append\n"
            ")\n"
            "print(json.dumps({'running': running, 'allowed': allowed, 'warns': warns}))\n"
        )
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe_script, str(self.project)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLess(elapsed, 1.5, "FIFO .bringup.lock probe must return immediately via O_NONBLOCK")
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["running"])
        self.assertEqual(payload["allowed"], [])
        self.assertEqual(len(payload["warns"]), 1)
        self.assertIn("non-regular", payload["warns"][0])


class ProjectContractBiosAutoAndDynamicRootTests(unittest.TestCase):
    def _global_doc(self, bios_block: object, *, include_package_dir: bool = False, package_dir: str = "/opt/pkg") -> dict:
        upgrade: dict[str, object] = {
            "packages": {
                "os": {
                    "sub_dir": "image",
                    "files": [
                        {"file": "nvos-amd64-25.02.7002.bin", "version": "25.02.7002"},
                        {"file": "nvos-amd64-25.03.2008.bin", "version": "25.03.2008"},
                    ],
                },
                "bios": bios_block,
                "cpld": {
                    "sub_dir": "firmware",
                    "burn": {"file": "FUI1_BURN_CPLD000123_REV0400.vme"},
                    "refresh": {"file": "FUI1_REFRESH_CPLD000123_REV0400.vme"},
                },
                "ssd": {"version": "CE00A474"},
            }
        }
        if include_package_dir:
            upgrade["package_dir"] = package_dir
        return {
            "schema_version": 2,
            "switches": [
                {
                    "ib": {
                        "version": "25-03-2008",
                        "upgrade": upgrade,
                    }
                }
            ],
        }

    def test_bios_combination_1_auto_update_only_without_file(self) -> None:
        doc = self._global_doc({"auto_update": True, "version": "0ACQF_06.01.009"})
        yaml_text = json.dumps(doc)
        parsed = ibsw_upgrade_contract.load_global_text(yaml_text)
        result = pc.validate_optional_ib_upgrade(parsed)
        assert result is not None
        final_os, root, validated = result
        self.assertEqual(final_os, "25.03.2008")
        self.assertEqual(root, str(REPO_ROOT))
        bios = validated["bios"]
        self.assertIsInstance(bios, pc.IbBiosUpgradeSpec)
        self.assertIs(bios.auto_update, True)
        self.assertEqual(bios.version, "0ACQF_06.01.009")
        self.assertIsNone(bios.file)
        self.assertEqual(bios.sub_dir, "")
        self.assertEqual(
            bios.to_dict(),
            {"auto_update": True, "version": "0ACQF_06.01.009", "file": None, "sub_dir": ""},
        )
        self.assertEqual(dict(bios), bios.to_dict())
        self.assertEqual(len(validated["os"]), 2)
        self.assertEqual(validated["cpld"][0], "FUI1_BURN_CPLD000123_REV0400.vme")
        self.assertEqual(validated["ssd"], "CE00A474")
        os_policy = ibsw_upgrade_contract.normalize_upgrade(parsed, selected=("os",), method="local")
        self.assertEqual(os_policy.final_os, "25.03.2008")
        self.assertIsNone(os_policy.bios)

    def test_bios_combination_2_file_only_legacy_compatible(self) -> None:
        for extra in ({}, {"auto_update": False}):
            with self.subTest(extra=extra):
                block = {"sub_dir": "firmware", "file": "0ACQF.cab", "version": "0ACQF_06.01.008", **extra}
                doc = self._global_doc(block, include_package_dir=True, package_dir="/srv/http-ztp")
                result = pc.validate_optional_ib_upgrade(doc)
                assert result is not None
                _final_os, root, validated = result
                self.assertEqual(root, "/srv/http-ztp")
                bios = validated["bios"]
                self.assertIs(bios.auto_update, False)
                self.assertEqual(bios.file, "0ACQF.cab")
                self.assertEqual(bios.version, "0ACQF_06.01.008")
                self.assertEqual(bios.sub_dir, "firmware")
                self.assertEqual(tuple(bios), ("0ACQF.cab", "0ACQF_06.01.008", "firmware"))
                policy = ibsw_upgrade_contract.normalize_upgrade(
                    doc, selected=("os", "bios", "cpld"), method="local"
                )
                assert policy.bios is not None
                self.assertEqual(policy.bios.file, "0ACQF.cab")
                self.assertEqual(policy.bios.version, "0ACQF_06.01.008")
                self.assertEqual(policy.bios.path, "/srv/http-ztp/firmware/0ACQF.cab")

    def test_bios_combination_3_auto_update_with_fallback_file(self) -> None:
        doc = self._global_doc(
            {
                "auto_update": True,
                "sub_dir": "firmware",
                "file": "0BCDE.cab",
                "version": "0BCDE_02.04.001",
            }
        )
        result = pc.validate_optional_ib_upgrade(doc)
        assert result is not None
        bios = result[2]["bios"]
        self.assertIs(bios.auto_update, True)
        self.assertEqual(bios.file, "0BCDE.cab")
        self.assertEqual(bios.version, "0BCDE_02.04.001")
        self.assertEqual(bios.sub_dir, "firmware")
        self.assertEqual(bios["auto_update"], True)
        self.assertEqual(bios["file"], "0BCDE.cab")
        self.assertEqual(bios["version"], "0BCDE_02.04.001")

    def test_bios_strict_negative_cases_fail_closed(self) -> None:
        invalid_blocks = [
            {"auto_update": "true", "version": "0ACQF_06.01.009"},
            {"auto_update": "false", "file": "0ACQF.cab", "version": "0ACQF_06.01.009"},
            {"auto_update": 1, "version": "0ACQF_06.01.009"},
            {"auto_update": 0, "file": "0ACQF.cab", "version": "0ACQF_06.01.009"},
            {"auto_update": None, "file": "0ACQF.cab", "version": "0ACQF_06.01.009"},
            {"version": "0ACQF_06.01.009"},
            {"auto_update": False, "version": "0ACQF_06.01.009"},
            {"auto_update": False, "file": "", "version": "0ACQF_06.01.009"},
            {"auto_update": False, "file": None, "version": "0ACQF_06.01.009"},
            {"auto_update": True, "file": "", "version": "0ACQF_06.01.009"},
            {"auto_update": True, "file": "../0ACQF.cab", "version": "0ACQF_06.01.009"},
            {"auto_update": True, "file": "nested/0ACQF.cab", "version": "0ACQF_06.01.009"},
            {"auto_update": True, "file": None, "version": "0ACQF_06.01.009"},
            {"auto_update": True},
            {"file": "0ACQF.cab"},
            {"auto_update": True, "version": ""},
            {"auto_update": True, "version": "   "},
            {"auto_update": True, "version": "0ACQF 06.01"},
            {"auto_update": True, "version": 601},
            {"auto_update": True, "version": True},
            {"auto_update": True, "version": "0ACQF_06.01.009", "unexpected": True},
            None,
            "0ACQF_06.01.009",
        ]
        for bad in invalid_blocks:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pc.validate_optional_ib_upgrade(self._global_doc(bad))

    def test_dynamic_repo_root_eliminates_hardcoded_var_www_html_in_project_contract(self) -> None:
        self.assertEqual(pc.REPOSITORY_ROOT, REPO_ROOT)
        self.assertEqual(pc.DEFAULT_HTTP_ROOT, REPO_ROOT)
        with tempfile.TemporaryDirectory(prefix="mk21a2-root-") as tmp:
            fake_tree = Path(tmp).resolve() / "operator-http"
            anchor = fake_tree / "tools" / "project_contract.py"
            anchor.parent.mkdir(parents=True)
            anchor.write_text("# synthetic\n", encoding="utf-8")
            self.assertEqual(pc.default_http_root(anchor), fake_tree)
        source_text = (TOOLS_DIR / "project_contract.py").read_text(encoding="utf-8")
        self.assertNotIn("/var/www/html", source_text)


if __name__ == "__main__":
    unittest.main()
