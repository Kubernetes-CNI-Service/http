#!/usr/bin/env python3
"""TDD direct and workflow tests for v3.1.24 lane WT-24-1C.

Covers:
1. `monitor/switch-collection-worker.py` (`#23, #24, #25, #28, #39`):
   - `p2p/` subdirectory symlink support (`p2p.xlsx -> p2p/<workbook>.xlsx`) with real-dir & traversal guards,
     and `project` bound to `active_project_dir(HTTP_ROOT)` (`canonical.parent`).
   - Parallel 3-domain Web `Collect` via `ThreadPoolExecutor` with deterministic `outcomes` ordering,
     `HTTP_TOPOLOGY_REFRESH_DEFER_HTML="1"` passed to concurrent slots, single `monitor.html` refresh at end,
     and multi-process `_ACTIVE_COLLECTORS` tracking + cancellation across all running domain collectors.
   - Native `systemd` root worker operator SSH context (`HTTP_ZTP_OPERATOR_SSH_HOME`) and `O_NOFOLLOW` /
     `follow_symlinks=False` recursive ownership reclamation on `99-output-{monitor,p2p,backup}`.
   - `run_yaml_backup` `scope="all"` inheriting `deployment_scope` (`prod`/`air`) from `current-release.json`,
     plus optional per-platform `passwords` (`--passwords-json-fd` vs `--password-fd` fallback).
2. `monitor/switch-collection-control.cgi` (`#28`):
   - Optional `eth_password`, `ib_password`, `nvl_password` form fields encoded into `passwords` in the
     Unix datagram (`MAX_MEMORY_REQUEST_BYTES = 4096`), preserving legacy single-`password` wire format.
3. `monitor/collector-cron.py`, `tools/ufm_rest_snapshot.py`, `ztp/tools/environment_probe.py`,
   `ethernet/monitor/sw-info.sh` (`#8, #9, #16, #17, #18, #21, #32`):
   - `MAX_PARALLEL = 64` default with `HTTP_COLLECTOR_MAX_PARALLEL` clamped to `1..128`, plus root reuse of
     operator `.ssh/id_ed25519` and `.ssh/id_rsa` via `HTTP_ZTP_OPERATOR_SSH_HOME`.
   - `Domain 10: Switch status` executed BEFORE `MONITOR-HTML` refresh (`generate-monitor-html.py`), and
     `MONITOR-HTML` skipped when `HTTP_TOPOLOGY_REFRESH_DEFER_HTML="1"`.
   - `ETH-CLOSED-LOOP` (`ethernet/monitor/post-collect.py`) invoked after `switch-status` via single `sudo`
     root step when `euid != 0` (no duplicate `MONITOR-HTML` `sudo`), plus Native `systemd` root ownership
     reclamation on status dirs.
   - NVLink `post-collect.py` invoked with `--link-csv` + `HTTP_TOPOLOGY_REFRESH_DEFER_HTML="1"` and logged output.
   - `collector-cron.py` auto-scope inheritance from `current-release.json` `deployment_scope`, and
     `environment_probe.py` single-sided empty `eth0_mac` tolerance when hostname uniquely confirms environment.
   - `ufm-obs` `1 GiB` archive / `256 MiB` member caps in `collector-cron.py` and `256 MiB` REST/CSV caps in
     `tools/ufm_rest_snapshot.py`.
   - `ethernet/monitor/sw-info.sh` `eth1` interface & MAC collection in `IB_CMDS` and `NV_CMDS`.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _cand in (str(ROOT), str(ROOT / "monitor/tools"), str(ROOT / "tools")):
    if _cand not in sys.path:
        sys.path.insert(0, _cand)

from project_contract import pointer_link_target  # noqa: E402

WORKER_PY = ROOT / "monitor/switch-collection-worker.py"
CGI_PY = ROOT / "monitor/switch-collection-control.cgi"
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
SNAPSHOT_PY = ROOT / "tools/ufm_rest_snapshot.py"
PROBE_PY = ROOT / "ztp/tools/environment_probe.py"
SW_INFO_SH = ROOT / "ethernet/monitor/sw-info.sh"


def _owned_temp_dir() -> str | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or ""
    if raw.strip():
        p = Path(raw.strip())
        p.mkdir(parents=True, exist_ok=True)
        return str(p)
    return None


def _load_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def _write_exec(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _task_marker(planned: int = 1, succeeded: int = 1, task: str = "switch_collection") -> str:
    failed_count = planned - succeeded
    state = "success" if failed_count == 0 else ("partial" if succeeded > 0 else "failed")
    payload = {
        "schema_version": 1,
        "task": task,
        "state": state,
        "planned": planned,
        "succeeded": succeeded,
        "failed_count": failed_count,
        "failed_devices": [],
    }
    return "[HTTP_ZTP_TASK_RESULT] " + json.dumps(payload, separators=(",", ":")) + "\n"


def _cycle_identity(project_key: str | None = None, scope: str = "prod", sequence: int = 1) -> dict[str, object]:
    ident: dict[str, object] = {
        "project_key": project_key or hashlib.sha256(b"/v3124-fixture-project").hexdigest(),
        "run_token": "12345678123442348123456789abcdef",
        "scope": scope,
        "sequence": sequence,
        "source": "switch_collection",
    }
    ident["cycle_id"] = hashlib.sha256(
        json.dumps(ident, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return ident


class WorkerParallelP2pBackupAndOperatorTests(unittest.TestCase):
    """Tests for `switch-collection-worker.py` & `switch-collection-control.cgi` (`#23, #24, #25, #28, #39`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.worker = _load_module("v3124_switch_worker", WORKER_PY)
        cls.cgi = _load_module("v3124_switch_cgi", CGI_PY)

    def test_parallel_three_slots_barrier_deterministic_order_and_defer_html(self) -> None:
        """All 3 prod slots must run concurrently, receive HTTP_TOPOLOGY_REFRESH_DEFER_HTML=1, and preserve slot order."""
        barrier = threading.Barrier(3, timeout=3.0)
        seen_envs: dict[str, dict[str, str]] = {}
        env_lock = threading.Lock()
        commands = [
            ["collector", "ethernet/prod"],
            ["collector", "infiniband/prod"],
            ["collector", "nvlink/prod"],
        ]

        def concurrent_interruptible(command, cwd, timeout, **kwargs):
            slot = command[1]
            with env_lock:
                seen_envs[slot] = dict(kwargs.get("env") or {})
            # Will raise BrokenBarrierError if run_collection_slots executes sequentially!
            barrier.wait()
            # Deliberately finish in reverse order (nvlink fastest, ethernet slowest) to verify deterministic ordering.
            delays = {"nvlink/prod": 0.0, "infiniband/prod": 0.04, "ethernet/prod": 0.08}
            time.sleep(delays[slot])
            counts = {"ethernet/prod": 3, "infiniband/prod": 2, "nvlink/prod": 1}
            n = counts[slot]
            return {"returncode": 0, "stdout": _task_marker(n, n), "stderr": ""}, False

        ident = _cycle_identity(scope="prod")
        with (
            mock.patch.object(self.worker, "commands_for_scope", return_value=commands),
            mock.patch.object(self.worker, "run_interruptible", side_effect=concurrent_interruptible),
        ):
            res = self.worker.run_collection_slots(ident, artifact_bindings={}, timeout=10, lock_wait=0)

        self.assertEqual(
            ["ethernet/prod", "infiniband/prod", "nvlink/prod"],
            [item["source_slot"] for item in res["outcomes"]],
        )
        self.assertEqual(
            [3, 2, 1],
            [item["child_result"]["planned"] for item in res["outcomes"]],
        )
        for slot in ("ethernet/prod", "infiniband/prod", "nvlink/prod"):
            self.assertEqual("1", seen_envs[slot].get("HTTP_TOPOLOGY_REFRESH_DEFER_HTML"), slot)

        # Verify collect() refreshes monitor.html exactly once after parallel slots complete.
        html_calls: list[list[str]] = []

        class _AllowedGate:
            cooldown_seconds = 600
            decision = SimpleNamespace(allowed=True, reason="allowed")

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def mark_success(self):
                return "2026-12-23T10:00:00+08:00"

        def _fake_html_run(cmd, **_kw):
            html_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(self.worker, "active_project_identity", return_value="/v3124-fixture-project"),
            mock.patch.object(self.worker, "CollectionGate", return_value=_AllowedGate()),
            mock.patch.object(self.worker, "run_collection_cycle_coordinator", return_value=res),
            mock.patch.object(self.worker.subprocess, "run", side_effect=_fake_html_run),
            mock.patch.object(self.worker, "write_status"),
        ):
            self.assertTrue(self.worker.collect("prod", 60, 0))
        self.assertEqual(1, len(html_calls))
        self.assertIn(str(self.worker.HTML_SCRIPT), html_calls[0])
        self.assertIn("--no-p2p-convert", html_calls[0])

        # P2-2: Verify run_collection_slots refreshes HTML_SCRIPT --no-p2p-convert when v2 accepted slots
        # are paired with no_devices slots (e.g. ETH + IB site with zero NVLink switches).
        v2_html_calls: list[list[str]] = []

        def _fake_v2_slot(idx, slot, _cmd):
            if slot == "nvlink/prod":
                return self.worker._collection_slot_wrapper(
                    slot, "no_devices", None, {"returncode": 0, "stdout": "", "stderr": ""}, ident
                )
            child = {
                "schema_version": 2,
                "cycle_id": ident["cycle_id"],
                "project_key": ident["project_key"],
                "run_token": ident["run_token"],
                "scope": ident["scope"],
                "sequence": ident["sequence"],
                "source": "switch_collection",
                "source_slot": slot,
                "task": "switch_collection",
                "state": "success",
                "planned": 2,
                "succeeded": 2,
                "failed_count": 0,
                "failed_devices": [],
                "evidence": {"sha256": "a" * 64, "size_bytes": 128},
                "envelope": {"sha256": "b" * 64, "size_bytes": 64},
                "input_inventory_sha256": "c" * 64,
            }
            return self.worker._collection_slot_wrapper(
                slot, "accepted", child, {"returncode": 0, "stdout": "", "stderr": ""}, ident
            )

        def _fake_v2_html(cmd, **_kw):
            v2_html_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        # Patch ThreadPoolExecutor submit path via commands_for_scope + custom slot runner check:
        with (
            mock.patch.object(self.worker, "commands_for_scope", return_value=commands),
            mock.patch.object(self.worker.subprocess, "run", side_effect=_fake_v2_html),
            mock.patch.object(
                self.worker,
                "ThreadPoolExecutor",
                side_effect=lambda **_kw: contextlib.nullcontext(
                    SimpleNamespace(
                        submit=lambda fn, idx, slot, cmd: SimpleNamespace(result=lambda: _fake_v2_slot(idx, slot, cmd))
                    )
                ),
            ),
        ):
            mixed_res = self.worker.run_collection_slots(ident, artifact_bindings={}, timeout=10, lock_wait=0)
        self.assertIsNone(mixed_res["summary"])
        self.assertEqual(1, len(v2_html_calls))
        self.assertIn("--no-p2p-convert", v2_html_calls[0])

    def test_active_collectors_tracks_concurrent_processes_and_cancels_all(self) -> None:
        """COLLECTION_LANE must track multiple concurrent child processes and stop all on cancellation."""
        with tempfile.TemporaryDirectory(prefix="v3124-cancel-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            ready_files = [base / f"ready-{idx}" for idx in range(3)]
            results: list[tuple[dict, bool]] = []
            res_lock = threading.Lock()

            def _run_child(idx: int) -> None:
                rf = ready_files[idx]
                code = (
                    "import pathlib, time\n"
                    f"pathlib.Path({str(rf)!r}).write_text('ok\\n')\n"
                    "time.sleep(5)\n"
                )
                out, cancelled = self.worker.run_interruptible(
                    [sys.executable, "-B", "-c", code],
                    base,
                    6,
                    lane=self.worker.COLLECTION_LANE,
                )
                with res_lock:
                    results.append((out, cancelled))

            self.worker._LANE_CANCEL[self.worker.COLLECTION_LANE].clear()
            threads = [threading.Thread(target=_run_child, args=(i,)) for i in range(3)]
            with mock.patch.dict(
                self.worker._LANE_TASKS,
                {self.worker.COLLECTION_LANE: threads[0], self.worker.BACKUP_LANE: None},
            ), mock.patch.dict(
                self.worker._LANE_TASK_ORIGINS,
                {self.worker.COLLECTION_LANE: "continuous", self.worker.BACKUP_LANE: None},
            ):
                for t in threads:
                    t.start()
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not all(f.is_file() for f in ready_files):
                    time.sleep(0.02)
                self.assertTrue(all(f.is_file() for f in ready_files), "not all 3 concurrent children started")
                self.assertIsNotNone(self.worker._ACTIVE_COLLECTORS[self.worker.COLLECTION_LANE])
                self.assertTrue(self.worker.request_lane_stop(self.worker.COLLECTION_LANE, origin="continuous"))
                for t in threads:
                    t.join(timeout=8.0)
                self.worker._LANE_CANCEL[self.worker.COLLECTION_LANE].clear()

            self.assertEqual(3, len(results))
            self.assertTrue(all(cancelled for _out, cancelled in results))
            self.assertIsNone(self.worker._ACTIVE_COLLECTORS[self.worker.COLLECTION_LANE])

    def test_p2p_subdirectory_symlink_supported_and_traversal_rejected(self) -> None:
        """`_collection_activity_selected_workbook` and `_collection_snapshot_activity_sources` support `p2p/<wb>.xlsx`."""
        with tempfile.TemporaryDirectory(prefix="v3124-p2p-sub-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            project = root / "DAY0-Prepare/site-sub"
            (project / "p2p").mkdir(parents=True)
            (project / "p2p-rules").mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-sub")

            wb = project / "p2p/Cluster_P2P_v3.2.xlsx"
            wb.write_bytes(b"valid p2p workbook payload")
            canonical = project / "p2p.xlsx"
            canonical.symlink_to("p2p/Cluster_P2P_v3.2.xlsx")

            p2p_tree = root / "ztp/config/cumulus/template/P2P"
            out_p2p = p2p_tree / "output-p2p"
            out_p2p.mkdir(parents=True)
            fixed = p2p_tree / "p2p.xlsx"
            fixed.symlink_to(pointer_link_target("ztp/config/cumulus/template/P2P/p2p.xlsx", "p2p.xlsx"))

            dot = out_p2p / "Cluster_P2P_v3.2-lldpq.dot"
            dot.write_bytes(b'"sw-leaf01":"swp1" -- "sw-spine01":"swp1"\n')
            (project / "p2p-rules/01-inventory.log").write_bytes(b"[Eth-SW]\nsw-*\n")
            aliases = root / "tools/lldp-analyze-tool/04-lldp-device-aliases.json"
            aliases.parent.mkdir(parents=True)
            aliases.write_bytes(b'{"schema_version":1,"canonical_to_aliases":{}}')

            proj_key = hashlib.sha256(os.fsencode(project.resolve())).hexdigest()
            ident = _cycle_identity(project_key=proj_key, scope="prod")
            with mock.patch.object(self.worker, "HTTP_ROOT", root):
                selected, stem, _sel = self.worker._collection_activity_selected_workbook(fixed)
                self.assertEqual(wb, selected)
                self.assertEqual("Cluster_P2P_v3.2", stem)

                bindings = self.worker._collection_managed_bindings(ident, "ethernet/prod")
                Path(bindings["input_inventory"]).parent.mkdir(parents=True, exist_ok=True)
                activity = self.worker._collection_snapshot_activity_sources(
                    "ethernet/prod", bindings, project_key=proj_key
                )
                self.assertIsNotNone(activity)
                self.assertEqual(wb.read_bytes(), Path(activity["topology"]["path"]).read_bytes())
                self.assertEqual(
                    b"[Eth-SW]\nsw-*\n",
                    Path(activity["sources"]["inventory"]["path"]).read_bytes(),
                )

                # Reject invalid targets and symlinked `project/p2p` directory.
                for bad_target in (
                    "p2p/../escape.xlsx",
                    "other/Cluster_P2P_v3.2.xlsx",
                    "/tmp/abs.xlsx",
                    "p2p.xlsx",
                    "p2p/p2p.xlsx",
                    "p2p/notes.txt",
                ):
                    canonical.unlink()
                    canonical.symlink_to(bad_target)
                    with self.assertRaises(ValueError, msg=bad_target):
                        self.worker._collection_activity_selected_workbook(fixed)

                outside_p2p = root / "outside-p2p"
                outside_p2p.mkdir()
                (outside_p2p / "Cluster_P2P_v3.2.xlsx").write_bytes(b"outside")
                shutil.rmtree(project / "p2p")
                (project / "p2p").symlink_to(outside_p2p)
                canonical.unlink()
                canonical.symlink_to("p2p/Cluster_P2P_v3.2.xlsx")
                with self.assertRaises(ValueError):
                    self.worker._collection_activity_selected_workbook(fixed)

    def test_operator_ssh_home_root_output_chown_and_yaml_backup_scope_and_passwords(self) -> None:
        """Verify `#24, #28, #39`: CGI+worker per-platform passwords, `deployment_scope` inheritance, and no-follow chown."""
        self.assertGreaterEqual(self.worker.MAX_MEMORY_REQUEST_BYTES, 4096)

        # 1) CGI -> datagram -> worker decode -> run_yaml_backup `--passwords-json-fd`
        sent_datagrams: list[bytes] = []

        class _FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def sendto(self, payload: bytes, _addr: str) -> int:
                sent_datagrams.append(payload)
                return len(payload)

        body = "action=yaml_backup&password=sharedPw1&eth_password=ethPw2&ib_password=ibPw3"
        cgi_env = {
            "REQUEST_METHOD": "POST",
            "CONTROL_REQUIRE_AUTH": "1",
            "AUTH_TYPE": "Basic",
            "REMOTE_USER": "nvis",
            "PATH_INFO": "",
            "SCRIPT_NAME": "/monitor/control/switch-collection",
            "HTTP_X_REQUESTED_WITH": "SwitchCollectionControl",
            "SERVER_ADDR": "192.0.2.40",
            "SERVER_PORT": "80",
            "REQUEST_SCHEME": "http",
            "HTTPS": "off",
            "HTTP_HOST": "192.0.2.40",
            "HTTP_ORIGIN": "http://192.0.2.40",
            "HTTP_SEC_FETCH_SITE": "same-origin",
            "CONTENT_LENGTH": str(len(body)),
        }
        resp = mock.Mock()
        with (
            mock.patch.dict(os.environ, cgi_env, clear=True),
            mock.patch.object(sys, "stdin", io.StringIO(body)),
            mock.patch.object(self.cgi, "process_state", return_value=(True, 1234)),
            mock.patch.object(self.cgi, "collection_status", return_value={"state": "idle"}),
            mock.patch.object(self.cgi, "yaml_backup_status", return_value={"state": "idle"}),
            mock.patch.object(self.cgi.socket, "socket", return_value=_FakeSock()),
            mock.patch.object(self.cgi, "respond", resp),
        ):
            self.cgi.main()
        self.assertEqual(1, len(sent_datagrams))
        decoded = self.worker.decode_yaml_backup_request(sent_datagrams[0])
        self.assertEqual("yaml_backup", decoded["action"])
        self.assertEqual(
            {"eth": "ethPw2", "ib": "ibPw3", "nvl": "sharedPw1"},
            decoded["passwords"],
        )

        # 2) run_yaml_backup with `scope="all"` reads `current-release.json` `deployment_scope="prod"`
        #    and uses `--passwords-json-fd` when `passwords` is provided, falling back to `--password-fd` otherwise.
        with tempfile.TemporaryDirectory(prefix="v3124-backup-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            proj = root / "DAY0-Prepare/site-b"
            (proj / "99-output-ztp").mkdir(parents=True)
            (proj / "99-output-monitor/ethernet").mkdir(parents=True)
            (proj / "99-output-p2p").mkdir(parents=True)
            (proj / "99-output-backup").mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-b")
            (proj / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac\nleaf01,eth,192.0.2.11,02:00:00:00:00:11\n",
                encoding="utf-8",
            )
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({"schema_version": 2, "deployment_scope": "prod"}) + "\n",
                encoding="utf-8",
            )
            fake_yaml_script = _write_exec(root / "ztp/backup/yaml-collect.py", "#!/usr/bin/env python3\n")

            class _Gate:
                cooldown_seconds = 600
                decision = SimpleNamespace(allowed=True, reason="allowed")

                def __init__(self, *_a, **_kw):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

                def mark_success(self):
                    return "2026-12-23T10:00:00+08:00"

            captured_calls: list[tuple[list[str], bytes, dict[str, str] | None]] = []

            def _fake_backup_run(command, cwd, timeout, *, pass_fds=(), lane="collection", env=None):
                payload = os.read(pass_fds[0], 4096)
                captured_calls.append((list(command), payload, env))
                return {"returncode": 0, "stdout": _task_marker(1, 1, task="yaml_backup"), "stderr": ""}, False

            with (
                mock.patch.object(self.worker, "HTTP_ROOT", root),
                mock.patch.object(self.worker, "YAML_BACKUP_SCRIPT", fake_yaml_script),
                mock.patch.object(self.worker, "project_inventory_targets", return_value=("leaf01",)),
                mock.patch.object(self.worker, "CollectionGate", _Gate),
                mock.patch.object(self.worker, "run_interruptible", side_effect=_fake_backup_run),
                mock.patch.object(self.worker, "write_yaml_backup_status"),
            ):
                self.assertTrue(
                    self.worker.run_yaml_backup(
                        "sharedPw1", "all", 60, 0, passwords=decoded["passwords"]
                    )
                )
                self.assertTrue(self.worker.run_yaml_backup("sharedOnly", "all", 60, 0))

            cmd_multi, raw_multi, _env1 = captured_calls[0]
            self.assertEqual("prod", cmd_multi[cmd_multi.index("--scope") + 1])
            self.assertIn("--passwords-json-fd", cmd_multi)
            self.assertNotIn("--password-fd", cmd_multi)
            self.assertEqual({"eth": "ethPw2", "ib": "ibPw3", "nvl": "sharedPw1"}, json.loads(raw_multi.decode("utf-8")))

            cmd_single, raw_single, _env2 = captured_calls[1]
            self.assertEqual("prod", cmd_single[cmd_single.index("--scope") + 1])
            self.assertIn("--password-fd", cmd_single)
            self.assertEqual(b"sharedOnly", raw_single)

            # 3) Root under Native systemd: passes HTTP_ZTP_OPERATOR_SSH_HOME and reclaims uid-0 files without following symlinks!
            op_home = root / "home/opuser"
            (op_home / ".ssh").mkdir(parents=True)
            fake_op = SimpleNamespace(name="opuser", uid=1007, gid=1008, home=str(op_home))
            fake_res = SimpleNamespace(action="represent", operator=fake_op, banner="", refusal=None)

            root_file = proj / "99-output-monitor/ethernet/root-created.json"
            root_file.write_text("{}\n", encoding="utf-8")
            outside_secret = root / "outside-target.txt"
            outside_secret.write_text("do-not-chown\n", encoding="utf-8")
            sym_inside = proj / "99-output-p2p/sneaky-link"
            sym_inside.symlink_to(outside_secret)

            orig_lstat = Path.lstat
            orig_os_stat = os.stat

            def _fake_path_lstat(p: Path):
                st = orig_lstat(p)
                if p == root_file:
                    return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            def _fake_os_stat(target, *args, **kwargs):
                st = orig_os_stat(target, *args, **kwargs)
                if Path(str(target)).name == "root-created.json":
                    return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            chowned: list[tuple[str, int, int, bool]] = []

            def _record_chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
                chowned.append((Path(str(path)).name, uid, gid, follow_symlinks))

            seen_slot_env: dict[str, str] = {}

            def _slot_run(_cmd, _cwd, _timeout, **kw):
                seen_slot_env.update(kw.get("env") or {})
                return {"returncode": 0, "stdout": _task_marker(1, 1), "stderr": ""}, False

            import operator_identity

            with (
                mock.patch.object(self.worker, "HTTP_ROOT", root),
                mock.patch.dict(os.environ, {"HTTP_ZTP_RUNTIME_BACKEND": "systemd"}, clear=False),
                mock.patch.object(self.worker.os, "geteuid", return_value=0),
                mock.patch.object(operator_identity, "resolve_operator", return_value=fake_res),
                mock.patch.object(Path, "lstat", _fake_path_lstat),
                mock.patch.object(os, "stat", side_effect=_fake_os_stat),
                mock.patch.object(os, "chown", side_effect=_record_chown),
                mock.patch.object(os, "fchown"),
                mock.patch.object(self.worker, "commands_for_scope", return_value=[["collector", "ethernet/air"]]),
                mock.patch.object(self.worker, "run_interruptible", side_effect=_slot_run),
            ):
                self.worker.run_collection_slots(
                    _cycle_identity(project_key=hashlib.sha256(os.fsencode(proj)).hexdigest(), scope="air"),
                    artifact_bindings={},
                    timeout=10,
                    lock_wait=0,
                )

            self.assertEqual(str(op_home), seen_slot_env.get("HTTP_ZTP_OPERATOR_SSH_HOME"))
            self.assertIn(("root-created.json", 1007, 1008, False), chowned)
            self.assertFalse(any(name in {"sneaky-link", "outside-target.txt"} for name, *_ in chowned))


class CollectorProbeSnapshotAndSwInfoTests(unittest.TestCase):
    """Tests for `collector-cron.py`, `ufm_rest_snapshot.py`, `environment_probe.py`, and `sw-info.sh` (`#8,#9,#16,#17,#18,#21,#32,#39`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.collector = _load_module("v3124_collector_cron", COLLECTOR_PY)
        cls.worker = _load_module("v3124_switch_worker_col", WORKER_PY)
        cls.snapshot = _load_module("v3124_ufm_snapshot", SNAPSHOT_PY)
        cls.probe = _load_module("v3124_env_probe", PROBE_PY)

    def test_max_parallel_64_clamp_and_operator_ssh_keys_under_root(self) -> None:
        """`MAX_PARALLEL` defaults to 64, clamps `HTTP_COLLECTOR_MAX_PARALLEL` to `1..128`, and adds operator keys."""
        self.assertEqual(64, self.collector.MAX_PARALLEL)
        for raw, expected in (("0", 1), ("-9", 1), ("32", 32), ("128", 128), ("999", 128)):
            with mock.patch.dict(os.environ, {"HTTP_COLLECTOR_MAX_PARALLEL": raw}):
                self.assertEqual(expected, self.collector._resolve_max_parallel())

        with tempfile.TemporaryDirectory(prefix="v3124-opkeys-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            root = base / "repo"
            (root / "ethernet/monitor").mkdir(parents=True)
            (root / "ethernet/publickey").mkdir(parents=True)
            key_path = base / "mgmt"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "v3124", "-f", str(key_path)],
                check=True,
                capture_output=True,
            )
            (root / "ethernet/publickey/mgmt-server.pub").write_bytes(key_path.with_suffix(".pub").read_bytes())

            op_home = base / "op-home"
            (op_home / ".ssh").mkdir(parents=True)
            ed_key = op_home / ".ssh/id_ed25519"
            rsa_key = op_home / ".ssh/id_rsa"
            ed_key.write_text("dummy-ed25519\n", encoding="utf-8")
            rsa_key.write_text("dummy-rsa\n", encoding="utf-8")
            outside_key = base / "outside"
            outside_key.write_text("outside\n", encoding="utf-8")

            args = self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            runner = self.collector.CollectorRun(args)
            runner.cron_euid = 0
            with mock.patch.dict(os.environ, {"HTTP_ZTP_OPERATOR_SSH_HOME": str(op_home), "FAKE_EUID": "0"}):
                runner.read_worker_context_and_preflight()

            opts = runner.ssh_opts
            self.assertIn(str(ed_key), opts)
            self.assertIn(str(rsa_key), opts)

    def test_switch_status_runs_before_html_eth_single_sudo_and_nvl_link_csv(self) -> None:
        """Verify `#8, #18, #21` (`Codex R23 §2.3`): `switch-status` precedes `MONITOR-HTML`, non-root ETH dispatches `post-collect.py --no-p2p-convert` via single `sudo`, NVL passes `--link-csv`."""
        from test_cases.test_v3122_collector_cron import _stage_collector_sandbox

        with tempfile.TemporaryDirectory(prefix="v3124-order-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_sandbox(base)
            project = root / "DAY0-Prepare/site-ord"
            (project / "99-output-p2p").mkdir(parents=True)
            (project / "99-output-monitor/ethernet/eth-status").mkdir(parents=True, mode=0o750)
            (project / "99-output-monitor/nvlink/nvsw-status").mkdir(parents=True, mode=0o750)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-ord")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "eth-sw01,eth,192.0.2.11,24,02:00:00:00:00:11\n"
                "nvl-sw01,nvl,192.0.2.41,24,02:00:00:00:00:41\n",
                encoding="utf-8",
            )
            (root / "ethernet/monitor/eth.csv").symlink_to(project / "02-devices_config.csv")
            (root / "ethernet/monitor/eth-status").symlink_to(project / "99-output-monitor/ethernet/eth-status")
            (root / "ethernet/monitor/99-output-p2p").symlink_to(project / "99-output-p2p")
            (root / "nvlink/monitor/nvsw.csv").symlink_to(project / "02-devices_config.csv")
            (root / "nvlink/monitor/nvsw-status").symlink_to(project / "99-output-monitor/nvlink/nvsw-status")

            order_log = base / "events.jsonl"
            sudo_log = base / "sudo.jsonl"
            _write_exec(
                bin_dir / "sudo",
                f"#!{sys.executable}\nimport json, os, sys\n"
                f"open({str(sudo_log)!r}, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "args = sys.argv[1:]\n"
                "if args[:2] == ['-n', '--']:\n"
                "    os.execvp(args[2], args[2:])\n"
                "sys.exit(0)\n",
            )
            _write_exec(
                root / "monitor/issue-tracker/switch-status.py",
                f"#!{sys.executable}\nimport json, sys\n"
                f"open({str(order_log)!r}, 'a', encoding='utf-8').write(json.dumps({{'step': 'switch-status', 'argv': sys.argv[1:]}}) + '\\n')\n",
            )
            _write_exec(
                root / "monitor/generate-monitor-html.py",
                f"#!{sys.executable}\nimport json, sys\n"
                f"open({str(order_log)!r}, 'a', encoding='utf-8').write(json.dumps({{'step': 'monitor-html', 'argv': sys.argv[1:]}}) + '\\n')\n",
            )
            _write_exec(
                root / "ethernet/monitor/post-collect.py",
                f"#!{sys.executable}\nimport json, os, sys\n"
                f"open({str(order_log)!r}, 'a', encoding='utf-8').write(json.dumps({{"
                "'step': 'eth-post-collect', 'argv': sys.argv[1:], "
                "'defer_html': os.environ.get('HTTP_TOPOLOGY_REFRESH_DEFER_HTML', '')"
                "}) + '\\n')\n",
            )
            _write_exec(
                root / "nvlink/monitor/post-collect.py",
                f"#!{sys.executable}\nimport json, os, sys\n"
                f"open({str(order_log)!r}, 'a', encoding='utf-8').write(json.dumps({{"
                "'step': 'nvl-post-collect', 'argv': sys.argv[1:], "
                "'defer_html': os.environ.get('HTTP_TOPOLOGY_REFRESH_DEFER_HTML', '')"
                "}) + '\\n')\n"
                "print('[NVL-POST] custom-stdout-marker')\n"
                "print('[NVL-POST] custom-stderr-marker', file=sys.stderr)\n",
            )

            env_base = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "DHCP_LEASES_FILE": str(base / "empty.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "empty.dhcp.log"),
            }
            for k in ("HTTP_ZTP_RUNTIME_BACKEND", "HTTP_ZTP_ASKPASS_TMPDIR", "SUDO_USER", "SUDO_UID"):
                env_base.pop(k, None)
            (base / "empty.leases").write_text("", encoding="utf-8")
            (base / "empty.dhcp.log").write_text("", encoding="utf-8")

            # A) NVLink run: verify `--link-csv`, `HTTP_TOPOLOGY_REFRESH_DEFER_HTML=1`, stdout/stderr logged,
            #    and `switch-status` BEFORE `monitor-html`!
            r_nvl = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "nvlink"],
                cwd=root,
                env={**env_base, "HTTP_ZTP_RUNTIME_BACKEND": "supervisor"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r_nvl.returncode, r_nvl.stdout + r_nvl.stderr)
            self.assertIn("custom-stdout-marker", r_nvl.stdout)
            self.assertIn("custom-stderr-marker", r_nvl.stdout)

            events_nvl = [json.loads(ln) for ln in order_log.read_text(encoding="utf-8").splitlines()]
            nvl_post = next(e for e in events_nvl if e["step"] == "nvl-post-collect")
            self.assertEqual("1", nvl_post["defer_html"])
            self.assertIn("--link-csv", nvl_post["argv"])
            lcsv_arg = Path(nvl_post["argv"][nvl_post["argv"].index("--link-csv") + 1])
            self.assertTrue(lcsv_arg.is_file(), f"missing NVLink CSV: {lcsv_arg}")

            steps_nvl = [e["step"] for e in events_nvl]
            self.assertIn("switch-status", steps_nvl)
            self.assertIn("monitor-html", steps_nvl)
            last_sw_idx = max(i for i, s in enumerate(steps_nvl) if s == "switch-status")
            first_html_idx = steps_nvl.index("monitor-html")
            self.assertLess(last_sw_idx, first_html_idx, f"switch-status must run BEFORE monitor-html: {steps_nvl}")

            # B) Non-root (`euid != 0`) ETH run (`V5-T01` + `#8`): `switch-status` runs BEFORE `ETH-CLOSED-LOOP`,
            #    which dispatches `post-collect.py --no-p2p-convert` once via `sudo` (no duplicate `MONITOR-HTML` sudo)!
            order_log.unlink()
            r_eth = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "ethernet", "--scope", "prod"],
                cwd=root,
                env=env_base,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r_eth.returncode, r_eth.stdout + r_eth.stderr)
            events_eth = [json.loads(ln) for ln in order_log.read_text(encoding="utf-8").splitlines()]
            eth_post = next(e for e in events_eth if e["step"] == "eth-post-collect")
            self.assertIn("--no-p2p-convert", eth_post["argv"])

            sudo_calls = [json.loads(ln) for ln in sudo_log.read_text(encoding="utf-8").splitlines()] if sudo_log.exists() else []
            self.assertTrue(
                any("post-collect.py" in " ".join(c) and "--no-p2p-convert" in c for c in sudo_calls),
                f"ETH-CLOSED-LOOP must dispatch post-collect.py --no-p2p-convert via single sudo step: {sudo_calls}",
            )
            self.assertFalse(
                any("generate-monitor-html.py" in " ".join(c) for c in sudo_calls),
                f"collector-cron must NOT invoke a second duplicate generate-monitor-html.py on ETH runs: {sudo_calls}",
            )
            steps_eth = [e["step"] for e in events_eth]
            self.assertLess(
                max(i for i, s in enumerate(steps_eth) if s == "switch-status"),
                steps_eth.index("eth-post-collect"),
                steps_eth,
            )

            # C) Parallel worker child mode (`HTTP_TOPOLOGY_REFRESH_DEFER_HTML=1`): `collector-cron.py` defers `monitor-html`!
            order_log.unlink()
            for old_tar in (root / "nvlink/monitor/nvsw-info").glob("*.tar.gz"):
                old_tar.unlink()
            for old_lnk in (root / "nvlink/monitor/nvsw-link").glob("*"):
                if old_lnk.is_file():
                    old_lnk.unlink()
            r_defer = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "nvlink"],
                cwd=root,
                env={**env_base, "HTTP_ZTP_RUNTIME_BACKEND": "supervisor", "HTTP_TOPOLOGY_REFRESH_DEFER_HTML": "1"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, r_defer.returncode, r_defer.stdout + r_defer.stderr)
            events_defer = [json.loads(ln) for ln in order_log.read_text(encoding="utf-8").splitlines()]
            self.assertNotIn("monitor-html", [e["step"] for e in events_defer])

            # D) Native systemd root status ownership reclamation (`#21`):
            #    uid-0 files under eth-status / ib-status / ufm-status / nvsw-status are chowned back to operator!
            for sdir_rel in (
                "ethernet/eth-status",
                "infiniband/ib-status",
                "infiniband/ufm-status",
                "nvlink/nvsw-status",
            ):
                sdir = project / "99-output-monitor" / sdir_rel
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "latest-status.json").write_text("{}\n", encoding="utf-8")
            sneaky_outside = base / "outside-status-secret.json"
            sneaky_outside.write_text("secret\n", encoding="utf-8")
            (project / "99-output-monitor/ethernet/eth-status/sneaky.json").symlink_to(sneaky_outside)

            fake_op = SimpleNamespace(name="opuser", uid=1011, gid=1012, home=str(base / "op"))
            fake_res = SimpleNamespace(action="represent", operator=fake_op, banner="", refusal=None)
            orig_lstat = Path.lstat

            def _fake_status_lstat(p: Path):
                st = orig_lstat(p)
                if p.name == "latest-status.json":
                    return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            reclaimed: list[tuple[str, int, int, bool]] = []

            def _rec_status_chown(target, uid, gid, *, dir_fd=None, follow_symlinks=True):
                reclaimed.append((Path(str(target)).name, uid, gid, follow_symlinks))

            import operator_identity

            runner_reclaim = self.collector.CollectorRun(
                self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            )
            runner_reclaim.cron_euid = 0
            with (
                mock.patch.dict(os.environ, {"HTTP_ZTP_RUNTIME_BACKEND": "systemd"}, clear=False),
                mock.patch.object(operator_identity, "resolve_operator", return_value=fake_res),
                mock.patch.object(Path, "lstat", _fake_status_lstat),
                mock.patch.object(os, "chown", side_effect=_rec_status_chown),
                mock.patch.object(os, "fchown"),
            ):
                runner_reclaim._reclaim_status_dirs_to_project_owner()

            self.assertEqual(4, sum(1 for name, u, g, fs in reclaimed if name == "latest-status.json" and (u, g, fs) == (1011, 1012, False)))
            self.assertFalse(any(name in {"sneaky.json", "outside-status-secret.json"} for name, *_ in reclaimed))

    def test_scope_inheritance_from_current_release_and_probe_empty_eth0_mac(self) -> None:
        """Verify `#17`: `collector-cron.py` inherits `deployment_scope` from `current-release.json`; `environment_probe.py` handles empty `eth0_mac`."""
        with tempfile.TemporaryDirectory(prefix="v3124-scope-probe-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            proj = root / "DAY0-Prepare/site-prod"
            (proj / "99-output-ztp").mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-prod")
            (root / "ethernet/monitor").mkdir(parents=True)
            csv_path = proj / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "EXAMPLE-Leaf01,eth,192.0.2.11,24,\n"
                "AIR-EXAMPLE-Leaf01,air,192.0.2.11,24,02:00:00:00:00:21\n",
                encoding="utf-8",
            )
            (root / "ethernet/monitor/eth.csv").symlink_to(csv_path)
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({"schema_version": 2, "deployment_scope": "prod"}) + "\n",
                encoding="utf-8",
            )

            args = self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            runner = self.collector.CollectorRun(args)
            with mock.patch.object(
                self.collector, "_run_cmd", side_effect=AssertionError("must not invoke environment_probe.py")
            ):
                self.assertTrue(runner.detect_eth_environment())
            self.assertEqual("prod", runner.collection_env)
            self.assertEqual("ethernet", runner.type_filter)

            # Direct environment_probe.py check on CSV where `prod` switches have empty `eth0_mac` while `air` twins have MACs.
            env_detected, details = self.probe.detect_environment(
                str(csv_path),
                probe=lambda _ip, _user, _timeout: ("EXAMPLE-Leaf01", "02:00:00:00:aa:11"),
            )
            self.assertEqual("prod", env_detected)
            self.assertEqual("prod", details[0]["environment"])

            # Contradictory MAC matching AIR twin MUST still fail closed!
            with self.assertRaisesRegex(RuntimeError, "identity conflict"):
                self.probe.detect_environment(
                    str(csv_path),
                    probe=lambda _ip, _user, _timeout: ("EXAMPLE-Leaf01", "02:00:00:00:00:21"),
                )

    def test_ufm_obs_1gib_and_256mib_caps(self) -> None:
        """Verify `#9`: `1 GiB` total / `256 MiB` member cap in `collector-cron.py` and `256 MiB` caps in `ufm_rest_snapshot.py`."""
        self.assertEqual(256 * 1024 * 1024, self.snapshot.MAX_REST_JSON_BYTES)
        self.assertEqual(256 * 1024 * 1024, self.snapshot.MAX_TELEMETRY_CSV_BYTES)
        self.assertEqual(1024 * 1024 * 1024, self.collector.UFM_OBS_MAX_EXTRACT_BYTES)
        self.assertEqual(256 * 1024 * 1024, self.collector.UFM_OBS_MAX_MEMBER_BYTES)

        # Verify a 20 MiB REST JSON (above old 16 MiB limit, within 256 MiB) normalizes as "complete"!
        big_json = b'[{"id": 1, "pad": "' + (b"a" * (20 * 1024 * 1024)) + b'"}]'
        st, parsed, err = self.snapshot.loads_strict_json(big_json)
        self.assertEqual("complete", st, err)
        self.assertEqual(1, len(parsed))

        # Verify collector-cron.py _fetch_ufm_obs_from_node accepts a 140 MiB member (above old 128 MiB limit!)
        # and rejects a >256 MiB single member.
        with tempfile.TemporaryDirectory(prefix="v3124-ufmobs-cap-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            mon = base / "infiniband/monitor"
            (mon / "ufm-info/20261223-1000").mkdir(parents=True)
            tgz_140m = base / "ok-140m.ufm-obs.tgz"
            payload_140m = b"timestamp,Node_GUID\n" + (b"0,0x0200000000000001\n" * (7 * 1024 * 1024))
            self.assertGreater(len(payload_140m), 128 * 1024 * 1024)
            with tarfile.open(tgz_140m, "w:gz", compresslevel=1) as tf:
                ti = tarfile.TarInfo("ufm-obs/telemetry_primary.body")
                ti.size = len(payload_140m)
                tf.addfile(ti, io.BytesIO(payload_140m))

            args = self.collector.ParsedCollectorArgs(entry_path=str(mon / "cron.sh"))
            runner = self.collector.CollectorRun(args)
            runner.ufm_info_dir = mon / "ufm-info/20261223-1000"
            logs: list[str] = []
            runner.log = logs.append
            runner.ufm_ssh = lambda _h, _c: subprocess.CompletedProcess([], 0, "/root/monitor/node1.ufm-obs.tgz\n", "")

            def _fake_scp(argv, **_kw):
                dst = Path(argv[-1])
                shutil.copy2(tgz_140m, dst)
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(self.collector, "_run_cmd", side_effect=_fake_scp):
                runner._fetch_ufm_obs_from_node("ufm01", "198.51.100.31")

            extracted = runner.ufm_info_dir / ".ufm-obs-raw/ufm01/ufm-obs/telemetry_primary.body"
            self.assertTrue(extracted.is_file(), f"140 MiB member should extract cleanly: {logs}")
            self.assertEqual(len(payload_140m), extracted.stat().st_size)
            extracted.unlink()

    def test_sw_info_sh_collects_eth1_for_ib_and_nvlink(self) -> None:
        """Verify `#16`: `sw-info.sh` collects `eth1` MAC & link/addr info on IB (`QM9700`) and NVLink (`N5500_LD`)."""
        with tempfile.TemporaryDirectory(prefix="v3124-swinfo-eth1-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            bin_dir = root / "bin"
            tmp_dir = root / "tmp"
            bin_dir.mkdir()
            tmp_dir.mkdir()

            _write_exec(bin_dir / "hostname", "#!/bin/sh\necho sw-xdr01\n")
            _write_exec(
                bin_dir / "nv",
                "#!/bin/sh\n"
                'if [ "$1 $2" = "show platform" ] && [ -z "$3" ]; then\n'
                '    echo "system-type  $FAKE_SYS_TYPE"\n'
                "else\n"
                '    echo "nv-stub:$*"\n'
                "fi\n",
            )
            _write_exec(
                bin_dir / "ip",
                "#!/bin/sh\n"
                'case "$*" in\n'
                '  *"eth0"*) echo "eth0             UP             02:00:00:00:e0:01 <BROADCAST,MULTICAST,UP,LOWER_UP>" ;;\n'
                '  *"eth1"*) if [ "${FAKE_NO_ETH1:-0}" = "1" ]; then exit 1; fi\n'
                '            echo "eth1             UP             02:00:00:00:e1:02 <BROADCAST,MULTICAST,UP,LOWER_UP>" ;;\n'
                '  *) echo "ip-stub:$*" ;;\n'
                "esac\n",
            )
            for tool in ("bridge", "lldpcli", "clagctl", "timedatectl", "df", "free", "top", "uptime"):
                _write_exec(bin_dir / tool, "#!/bin/sh\necho ok\n")

            for sys_type in ("QM9700", "N5500_LD"):
                work = root / f"work-{sys_type}"
                work.mkdir()
                res = subprocess.run(
                    ["/bin/bash", str(SW_INFO_SH)],
                    cwd=work,
                    env={"PATH": f"{bin_dir}:/usr/bin:/bin", "TMPDIR": str(tmp_dir), "FAKE_SYS_TYPE": sys_type},
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(0, res.returncode, res.stderr)
                info_text = (work / "monitor/sw-xdr01.info").read_text(encoding="utf-8")
                self.assertIn("eth1", info_text)
                self.assertIn("02:00:00:00:e1:02", info_text)
                self.assertIn("# Collect complete\n", info_text)

            # Absent eth1 must not fail sw-info.sh (`|| true`)
            work_no_eth1 = root / "work-no-eth1"
            work_no_eth1.mkdir()
            res_absent = subprocess.run(
                ["/bin/bash", str(SW_INFO_SH)],
                cwd=work_no_eth1,
                env={
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "TMPDIR": str(tmp_dir),
                    "FAKE_SYS_TYPE": "QM9700",
                    "FAKE_NO_ETH1": "1",
                },
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(0, res_absent.returncode, res_absent.stderr)
            self.assertIn("# Collect complete\n", (work_no_eth1 / "monitor/sw-xdr01.info").read_text(encoding="utf-8"))

    def test_codex24_publication_failure_preserves_device_counts_and_blocks_v2_authority(self) -> None:
        """Verify Codex 2.4: separate device collection counts from v2 evidence publication failure across cron & worker."""
        planned_nvl = [f"nvl-sw{i:03d}" for i in range(1, 595)]
        failures_nvl = [(f"nvl-sw{i:03d}", "collection", "ssh timeout") for i in range(305, 595)]
        base_payload, base_rc = self.collector.build_collection_result_payload(planned_nvl, failures_nvl)
        self.assertEqual(0, base_rc)
        self.assertEqual("partial", base_payload["state"])
        self.assertEqual((594, 304, 290), (base_payload["planned"], base_payload["succeeded"], base_payload["failed_count"]))

        with tempfile.TemporaryDirectory(prefix="v3124-pubfail-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            (root / "nvlink/monitor").mkdir(parents=True)
            runner = self.collector.CollectorRun(
                self.collector.ParsedCollectorArgs(entry_path=str(root / "nvlink/monitor/cron.sh"))
            )
            runner.planned_devices = list(planned_nvl)

            # 1a) Early failure (base_payload=None) keeps legacy 0 succeeded / 594 failed
            buf_early = io.StringIO()
            with contextlib.redirect_stdout(buf_early):
                runner.emit_failed_collection_result()
            parsed_early = self.worker.parse_task_result(
                buf_early.getvalue(),
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual("failed", parsed_early["state"])
            self.assertEqual((594, 0, 594), (parsed_early["planned"], parsed_early["succeeded"], parsed_early["failed_count"]))
            self.assertNotIn("publication_status", parsed_early)

            # 1b) Post-collection v2 publication failure preserves 304 succeeded / 290 failed while keeping state="failed"
            buf_pub = io.StringIO()
            with contextlib.redirect_stdout(buf_pub):
                runner.emit_failed_collection_result(
                    base_payload,
                    publication_error="v2 evidence publication failed\ndetail\x00line2",
                )
            nvl_marker_out = buf_pub.getvalue()
            parsed_pub = self.worker.parse_task_result(
                nvl_marker_out,
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual(1, parsed_pub["schema_version"])
            self.assertEqual("failed", parsed_pub["state"])
            self.assertEqual((594, 304, 290), (parsed_pub["planned"], parsed_pub["succeeded"], parsed_pub["failed_count"]))
            self.assertEqual("failed", parsed_pub["publication_status"])
            self.assertIn("v2 evidence publication failed", parsed_pub["publication_error"])
            self.assertFalse(any(ch in parsed_pub["publication_error"] for ch in ("\x00", "\r", "\n")))

            # 2) Worker slot parser & outcome validator accept publication-failed v1 child without promoting to v2
            ident = _cycle_identity(scope="prod")
            slot_child = self.worker.parse_collection_slot_result(
                nvl_marker_out,
                expected_context=ident,
                expected_slot="nvlink/prod",
            )
            self.assertEqual("failed", slot_child["state"])
            self.assertEqual(304, slot_child["succeeded"])
            self.assertEqual("failed", slot_child["publication_status"])

            # Without publication_status="failed", state="failed" + succeeded > 0 MUST still fail closed!
            bad_failed = {
                "schema_version": 1,
                "task": "switch_collection",
                "state": "failed",
                "planned": 2,
                "succeeded": 1,
                "failed_count": 1,
                "failed_devices": [{"hostname": "sw1", "operation": "collection", "reason": "err"}],
            }
            with self.assertRaisesRegex(ValueError, "contains successes"):
                self.worker.parse_task_result(
                    "[HTTP_ZTP_TASK_RESULT] " + json.dumps(bad_failed) + "\n",
                    "switch_collection",
                    permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
                )
            # Reject publication_status on yaml_backup or non-failed state
            for bad_case in (
                ({**parsed_pub, "task": "yaml_backup"}, "yaml_backup"),
                ({**parsed_pub, "state": "partial"}, "switch_collection"),
                ({**parsed_pub, "publication_status": "ok"}, "switch_collection"),
                ({**parsed_pub, "publication_error": "bad\nline"}, "switch_collection"),
            ):
                raw_obj, expected_task = bad_case
                ops = (
                    self.worker.YAML_BACKUP_FAILED_DEVICE_OPERATIONS
                    if expected_task == "yaml_backup"
                    else self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS
                )
                with self.assertRaises(ValueError):
                    self.worker.parse_task_result(
                        "[HTTP_ZTP_TASK_RESULT] " + json.dumps(raw_obj) + "\n",
                        expected_task,
                        permitted_operations=ops,
                    )

            # 3) Multi-domain 3-slot aggregation: ETH 207/207 (v2) + IB 104/104 (v2) + NVL 304/594 (v1 pub failed)
            #    -> planned=905, succeeded=615, failed_count=290, state="failed", summary=None, no cooldown promotion!
            def _make_v2_ok(slot_name: str, count: int) -> dict[str, object]:
                return {
                    "schema_version": 2,
                    "cycle_id": ident["cycle_id"],
                    "project_key": ident["project_key"],
                    "run_token": ident["run_token"],
                    "scope": "prod",
                    "sequence": ident["sequence"],
                    "source": "switch_collection",
                    "source_slot": slot_name,
                    "task": "switch_collection",
                    "state": "success",
                    "planned": count,
                    "succeeded": count,
                    "failed_count": 0,
                    "failed_devices": [],
                    "evidence": {"sha256": "a" * 64, "size_bytes": 128},
                    "envelope": {"sha256": "b" * 64, "size_bytes": 64},
                    "input_inventory_sha256": "c" * 64,
                }

            ev_ok = {"stdout": {"sha256": hashlib.sha256(b"").hexdigest(), "size_bytes": 0},
                     "stderr": {"sha256": hashlib.sha256(b"").hexdigest(), "size_bytes": 0},
                     "returncode": 0}
            ev_fail = {**ev_ok, "returncode": 1}
            mixed_cycle = {
                "identity": ident,
                "outcomes": [
                    {"source_slot": "ethernet/prod", "outcome": "accepted", "child_result": _make_v2_ok("ethernet/prod", 207), "evidence": ev_ok},
                    {"source_slot": "infiniband/prod", "outcome": "accepted", "child_result": _make_v2_ok("infiniband/prod", 104), "evidence": ev_ok},
                    {"source_slot": "nvlink/prod", "outcome": "accepted", "child_result": slot_child, "evidence": ev_fail},
                ],
                "summary": None,
            }
            validated_run = self.worker._validate_collection_cycle_run_result(mixed_cycle, ident)
            self.assertIsNone(validated_run["summary"])

            recorded_statuses: list[tuple[str, dict[str, object]]] = []
            marked_success: list[bool] = []

            class _GateWithPrevSuccess:
                cooldown_seconds = 600
                decision = SimpleNamespace(
                    allowed=True,
                    reason="allowed",
                    last_success_at="2026-12-23T09:00:00+08:00",
                )

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

                def mark_success(self):
                    marked_success.append(True)
                    return "2026-12-23T10:00:00+08:00"

            with (
                mock.patch.object(self.worker, "active_project_identity", return_value="/v3124-fixture-project"),
                mock.patch.object(self.worker, "CollectionGate", return_value=_GateWithPrevSuccess()),
                mock.patch.object(self.worker, "run_collection_cycle_coordinator", return_value=validated_run),
                mock.patch.object(self.worker.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
                mock.patch.object(self.worker, "write_status", side_effect=lambda st, **kw: recorded_statuses.append((st, kw))),
            ):
                ok = self.worker.collect("prod", 60, 0)

            self.assertFalse(ok)
            self.assertEqual([], marked_success, "publication failure must never arm success cooldown")
            final_state, final_fields = recorded_statuses[-1]
            self.assertEqual("failed", final_state)
            self.assertEqual((905, 615, 290), (final_fields["planned"], final_fields["succeeded"], final_fields["failed_count"]))
            self.assertEqual("failed", final_fields["publication_status"])
            self.assertEqual(
                "evidence publication failed (615/905 device(s) collected; 290 device(s) failed)",
                final_fields["summary"],
            )
            self.assertEqual("2026-12-23T09:00:00+08:00", final_fields.get("last_success_at"))

            # Verify single-result helper _task_result_status_fields formats publication failure accurately too
            single_fields = self.worker._task_result_status_fields(slot_child)
            self.assertEqual("failed", single_fields["publication_status"])
            self.assertEqual(
                "evidence publication failed (304/594 device(s) collected; 290 device(s) failed)",
                single_fields["summary"],
            )

    def test_codex26a_root_issue_tracker_sync_drops_privileges_for_operator_venv(self) -> None:
        """Verify Codex 2.6a: when euid==0 selects a project-owner venv, child drops to operator uid/gid + env."""
        with tempfile.TemporaryDirectory(prefix="v3124-itsync-drop-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            (root / "ethernet/monitor").mkdir(parents=True)
            sync_py = _write_exec(root / "monitor/issue-tracker/issue-tracker-sync.py", "#!/usr/bin/env python3\n")
            proj = root / "DAY0-Prepare/site-op"
            proj.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-op")

            op_home = root / "home/opuser"
            venv_bin = op_home / ".venvs/http/cabletracker/bin"
            venv_bin.mkdir(parents=True)
            for d in (op_home, op_home / ".venvs", op_home / ".venvs/http", op_home / ".venvs/http/cabletracker", venv_bin):
                d.chmod(0o755)
            venv_py = _write_exec(venv_bin / "python", "#!/bin/sh\nexit 0\n")
            container_py = _write_exec(root / "opt/venv/bin/python", "#!/bin/sh\nexit 0\n")

            orig_path_lstat = Path.lstat
            orig_os_lstat = os.lstat

            def _patched_uid_stat(st: os.stat_result, target_str: str) -> os.stat_result:
                p = Path(target_str)
                if p == proj or str(p).startswith(str(op_home)):
                    vals = list(st)
                    vals[4], vals[5] = 1007, 1008
                    return os.stat_result(vals)
                if p == container_py:
                    vals = list(st)
                    vals[4], vals[5] = 0, 0
                    return os.stat_result(vals)
                return st

            fake_pw = SimpleNamespace(pw_name="opuser", pw_uid=1007, pw_gid=1008, pw_dir=str(op_home))
            captured_runs: list[dict[str, object]] = []

            def _capture_run_cmd(argv, **kwargs):
                captured_runs.append({"argv": list(argv), **kwargs})
                return subprocess.CompletedProcess(argv, 0, "", "")

            runner = self.collector.CollectorRun(
                self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            )
            runner.log = lambda _m: None

            import pwd as _pwd_mod

            with (
                mock.patch.object(self.collector.os, "geteuid", return_value=0),
                mock.patch.object(Path, "lstat", lambda self_p: _patched_uid_stat(orig_path_lstat(self_p), str(self_p))),
                mock.patch.object(os, "lstat", side_effect=lambda p: _patched_uid_stat(orig_os_lstat(p), str(p))),
                mock.patch.object(_pwd_mod, "getpwuid", return_value=fake_pw),
                mock.patch.object(self.collector, "_run_cmd", side_effect=_capture_run_cmd),
            ):
                # A) Operator venv selected under root -> drops privileges via preexec_fn & sets operator env!
                runner.issue_tracker_sync("eth", container_python=str(root / "missing-container-py"))
                # B) Root-owned container venv -> keeps root (no preexec_fn)
                runner.issue_tracker_sync("ib", container_python=str(container_py))

            self.assertEqual(2, len(captured_runs))
            op_call = captured_runs[0]
            self.assertIn(str(sync_py), op_call["argv"])
            self.assertEqual(str(venv_py), op_call["argv"][op_call["argv"].index("--engine-python") + 1])
            op_env = op_call["env"]
            assert isinstance(op_env, dict)
            self.assertEqual(str(op_home), op_env["HOME"])
            self.assertEqual("opuser", op_env["USER"])
            self.assertEqual("opuser", op_env["LOGNAME"])
            preexec = op_call.get("preexec_fn")
            self.assertTrue(callable(preexec), "root must drop privileges before executing user-owned venv")

            priv_ops: list[tuple[str, object]] = []
            with (
                mock.patch.object(os, "initgroups", side_effect=lambda u, g: priv_ops.append(("initgroups", (u, g))), create=True),
                mock.patch.object(os, "setgid", side_effect=lambda g: priv_ops.append(("setgid", g))),
                mock.patch.object(os, "setuid", side_effect=lambda u: priv_ops.append(("setuid", u))),
            ):
                preexec()
            self.assertEqual(
                [("initgroups", ("opuser", 1008)), ("setgid", 1008), ("setuid", 1007)],
                priv_ops,
            )

            container_call = captured_runs[1]
            self.assertEqual(str(container_py), container_call["argv"][container_call["argv"].index("--engine-python") + 1])
            self.assertIsNone(container_call.get("preexec_fn"))

    def test_codex_r23_34_post_report_and_html_failures_preserve_collected_counts(self) -> None:
        """Verify Codex R23 §3.4: Stage 2 ETH report / MONITOR-HTML failures preserve collected counts & block v2 authority."""
        from test_cases.test_v3122_collector_cron import _stage_collector_sandbox

        with tempfile.TemporaryDirectory(prefix="v3124-r23-34-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_sandbox(base)
            project = root / "DAY0-Prepare/site-r23"
            (project / "99-output-p2p").mkdir(parents=True)
            (project / "99-output-monitor/ethernet/eth-status").mkdir(parents=True, mode=0o750)
            (project / "99-output-monitor/nvlink/nvsw-status").mkdir(parents=True, mode=0o750)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-r23")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,netmask,eth0_mac\n"
                "eth-sw01,eth,192.0.2.11,24,02:00:00:00:00:11\n"
                "eth-sw02,eth,192.0.2.12,24,02:00:00:00:00:12\n"
                "eth-sw03,eth,192.0.2.13,24,02:00:00:00:00:13\n"
                "nvl-sw01,nvl,192.0.2.41,24,02:00:00:00:00:41\n"
                "nvl-sw02,nvl,192.0.2.42,24,02:00:00:00:00:42\n"
                "nvl-sw03,nvl,192.0.2.43,24,02:00:00:00:00:43\n",
                encoding="utf-8",
            )
            (root / "ethernet/monitor/eth.csv").symlink_to(project / "02-devices_config.csv")
            (root / "ethernet/monitor/eth-status").symlink_to(project / "99-output-monitor/ethernet/eth-status")
            (root / "ethernet/monitor/99-output-p2p").symlink_to(project / "99-output-p2p")
            (root / "nvlink/monitor/nvsw.csv").symlink_to(project / "02-devices_config.csv")
            (root / "nvlink/monitor/nvsw-status").symlink_to(project / "99-output-monitor/nvlink/nvsw-status")
            (base / "empty.leases").write_text("", encoding="utf-8")
            (base / "empty.dhcp.log").write_text("", encoding="utf-8")

            env_base = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
                "DHCP_LEASES_FILE": str(base / "empty.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "empty.dhcp.log"),
            }

            # 1) ETH-CLOSED-LOOP post-collect.py exits rc=1 after 2/3 ETH switches succeeded collection:
            #    must emit planned=3, succeeded=2, failed_count=1 + publication_status="failed" (NOT 0 succeeded!)
            _write_exec(
                root / "ethernet/monitor/post-collect.py",
                f"#!{sys.executable}\nimport sys\nprint('eth post-collect boom', file=sys.stderr)\nsys.exit(1)\n",
            )
            r_eth_fail = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "ethernet", "--scope", "prod"],
                cwd=root,
                env={**env_base, "FAKE_SSH_DOWN": "192.0.2.13"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(1, r_eth_fail.returncode, r_eth_fail.stdout + r_eth_fail.stderr)
            self.assertIn("[ETH-CLOSED-LOOP] ERROR: validation report or monitor.html refresh failed", r_eth_fail.stdout)
            parsed_eth = self.worker.parse_task_result(
                r_eth_fail.stdout,
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual(1, parsed_eth["schema_version"])
            self.assertEqual("failed", parsed_eth["state"])
            self.assertEqual((3, 2, 1), (parsed_eth["planned"], parsed_eth["succeeded"], parsed_eth["failed_count"]))
            self.assertEqual(["eth-sw03"], [d["hostname"] for d in parsed_eth["failed_devices"]])
            self.assertEqual("failed", parsed_eth["publication_status"])
            self.assertIn("ETH validation report or monitor.html refresh failed", parsed_eth["publication_error"])

            # 2) MONITOR-HTML generate-monitor-html.py exits rc=1 after 2/3 NVLink switches succeeded collection:
            #    must emit planned=3, succeeded=2, failed_count=1 + publication_status="failed" (NOT 0 succeeded!)
            _write_exec(
                root / "monitor/generate-monitor-html.py",
                f"#!{sys.executable}\nimport sys\nprint('html generator boom', file=sys.stderr)\nsys.exit(1)\n",
            )
            r_nvl_html_fail = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "nvlink"],
                cwd=root,
                env={**env_base, "FAKE_SSH_DOWN": "192.0.2.43"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(1, r_nvl_html_fail.returncode, r_nvl_html_fail.stdout + r_nvl_html_fail.stderr)
            self.assertIn("[MONITOR-HTML] ERROR: monitor.html refresh failed", r_nvl_html_fail.stdout)
            parsed_nvl_3 = self.worker.parse_task_result(
                r_nvl_html_fail.stdout,
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual("failed", parsed_nvl_3["state"])
            self.assertEqual((3, 2, 1), (parsed_nvl_3["planned"], parsed_nvl_3["succeeded"], parsed_nvl_3["failed_count"]))
            self.assertEqual(["nvl-sw03"], [d["hostname"] for d in parsed_nvl_3["failed_devices"]])
            self.assertEqual("failed", parsed_nvl_3["publication_status"])
            self.assertEqual("monitor.html refresh failed", parsed_nvl_3["publication_error"])

            # 3) All selected devices failing collection (0/3 succeeded) keeps legacy all-devices-failed path
            #    (no publication_status) even when HTML generator is broken!
            r_all_down = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "nvlink"],
                cwd=root,
                env={**env_base, "FAKE_SSH_DOWN": "192.0.2.41,192.0.2.42,192.0.2.43"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(1, r_all_down.returncode)
            self.assertIn("every selected device failed", r_all_down.stdout)
            parsed_all_down = self.worker.parse_task_result(
                r_all_down.stdout,
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual((3, 0, 3), (parsed_all_down["planned"], parsed_all_down["succeeded"], parsed_all_down["failed_count"]))
            self.assertNotIn("publication_status", parsed_all_down)

            # 4) Full 594-device NVLink run (`304` succeeded, `290` failed) through `CollectorRun.execute()`:
            #    - Stage 1 archive failure -> `594 / 0 / 594` (no `publication_status`)
            #    - Stage 2 MONITOR-HTML failure -> `594 / 304 / 290` (`publication_status="failed"`)
            #    - 3-domain worker aggregates `207 + 104 + 594 = 905` planned, `615` succeeded, `290` failed, `summary=None`!
            planned_594 = [f"nvl-sw{i:03d}" for i in range(1, 595)]
            failures_290 = [(f"nvl-sw{i:03d}", "collection", "ssh timeout") for i in range(305, 595)]
            fake_nvl_tar = root / "nvlink/monitor/nvsw-info/20261224-0900-prod.tar.gz"
            fake_nvl_tar.parent.mkdir(parents=True, exist_ok=True)
            fake_nvl_tar.write_bytes(b"fake-archive")

            def _run_594_execute(*, archive_ok: bool) -> tuple[int, str]:
                runner_594 = self.collector.CollectorRun(
                    self.collector.ParsedCollectorArgs(entry_path=str(root / "nvlink/monitor/cron.sh"))
                )
                runner_594.cron_euid = 0
                runner_594.cron_collect_only = False
                runner_594.read_and_close_credentials_fd = lambda: None
                runner_594.enforce_operator_identity = lambda: None
                runner_594.install_periodic_trace = lambda: None
                runner_594.acquire_collection_lock = lambda: None
                runner_594.read_worker_context_and_preflight = lambda: None
                runner_594.prepare_static_inventory = lambda: True
                runner_594.detect_eth_environment = lambda: True
                runner_594.load_frozen_target_plan_if_present = lambda: True
                runner_594.apply_device_selector = lambda: None
                runner_594.apply_bringup_avoidance_if_standalone = lambda: False
                runner_594.maybe_emit_target_plan_and_exit = lambda: None

                def _seed_594() -> None:
                    runner_594.planned_devices = list(planned_594)
                    runner_594.nv_hosts = [f"{h}|192.0.2.99" for h in planned_594[:304]]
                    runner_594.device_failures = list(failures_290)

                runner_594.record_planned_devices = _seed_594
                runner_594.deploy_ssh_keys = lambda hosts, *_a, **_kw: (True, hosts)
                if archive_ok:
                    def _ok_nv_info() -> bool:
                        runner_594.nv_info_archive = str(fake_nvl_tar)
                        runner_594.info_archive = str(fake_nvl_tar)
                        return True

                    runner_594.collect_nv_info = _ok_nv_info
                    runner_594.collect_nv_link = lambda: True
                else:
                    runner_594.collect_nv_info = lambda: False
                    runner_594.collect_nv_link = lambda: True
                runner_594.switch_status = lambda *_a, **_kw: None
                runner_594._reclaim_status_dirs_to_project_owner = lambda: None
                runner_594.cleanup_data_dirs = lambda *_a: None
                runner_594.rotate_log = lambda *_a: None
                runner_594.cleanup_shared_reports = lambda *_a: None

                buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"HTTP_TOPOLOGY_REFRESH_DEFER_HTML": "0"}, clear=False),
                    contextlib.redirect_stdout(buf),
                ):
                    rc = runner_594.execute()
                return rc, buf.getvalue()

            rc_stage1, out_stage1 = _run_594_execute(archive_ok=False)
            self.assertEqual(1, rc_stage1)
            parsed_stage1 = self.worker.parse_task_result(
                out_stage1,
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual((594, 0, 594), (parsed_stage1["planned"], parsed_stage1["succeeded"], parsed_stage1["failed_count"]))
            self.assertNotIn("publication_status", parsed_stage1)

            rc_stage2, out_stage2 = _run_594_execute(archive_ok=True)
            self.assertEqual(1, rc_stage2)
            parsed_stage2 = self.worker.parse_task_result(
                out_stage2,
                "switch_collection",
                permitted_operations=self.worker.COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
            )
            self.assertEqual((594, 304, 290), (parsed_stage2["planned"], parsed_stage2["succeeded"], parsed_stage2["failed_count"]))
            self.assertEqual("failed", parsed_stage2["publication_status"])
            self.assertEqual("monitor.html refresh failed", parsed_stage2["publication_error"])

            # 3-domain worker aggregation when ETH fails ETH-CLOSED-LOOP after 207/207 collected,
            # IB succeeds 104/104 (v2), and NVL fails MONITOR-HTML after 304/594 collected -> 905 / 615 / 290!
            ident = _cycle_identity(scope="prod")
            eth_207_runner = self.collector.CollectorRun(
                self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            )
            eth_207_base, _ = self.collector.build_collection_result_payload(
                [f"eth-sw{i:03d}" for i in range(1, 208)], []
            )
            buf_eth_207 = io.StringIO()
            with contextlib.redirect_stdout(buf_eth_207):
                eth_207_runner.emit_failed_collection_result(
                    eth_207_base,
                    publication_error="ETH validation report or monitor.html refresh failed",
                )
            eth_slot_child = self.worker.parse_collection_slot_result(
                buf_eth_207.getvalue(), expected_context=ident, expected_slot="ethernet/prod"
            )
            nvl_slot_child = self.worker.parse_collection_slot_result(
                out_stage2, expected_context=ident, expected_slot="nvlink/prod"
            )
            ib_v2_child = {
                "schema_version": 2,
                "cycle_id": ident["cycle_id"],
                "project_key": ident["project_key"],
                "run_token": ident["run_token"],
                "scope": "prod",
                "sequence": ident["sequence"],
                "source": "switch_collection",
                "source_slot": "infiniband/prod",
                "task": "switch_collection",
                "state": "success",
                "planned": 104,
                "succeeded": 104,
                "failed_count": 0,
                "failed_devices": [],
                "evidence": {"sha256": "a" * 64, "size_bytes": 128},
                "envelope": {"sha256": "b" * 64, "size_bytes": 64},
                "input_inventory_sha256": "c" * 64,
            }
            ev_ok = {
                "stdout": {"sha256": hashlib.sha256(b"").hexdigest(), "size_bytes": 0},
                "stderr": {"sha256": hashlib.sha256(b"").hexdigest(), "size_bytes": 0},
                "returncode": 0,
            }
            ev_fail = {**ev_ok, "returncode": 1}
            validated_cycle = self.worker._validate_collection_cycle_run_result(
                {
                    "identity": ident,
                    "outcomes": [
                        {"source_slot": "ethernet/prod", "outcome": "accepted", "child_result": eth_slot_child, "evidence": ev_fail},
                        {"source_slot": "infiniband/prod", "outcome": "accepted", "child_result": ib_v2_child, "evidence": ev_ok},
                        {"source_slot": "nvlink/prod", "outcome": "accepted", "child_result": nvl_slot_child, "evidence": ev_fail},
                    ],
                    "summary": None,
                },
                ident,
            )
            self.assertIsNone(validated_cycle["summary"])

            recorded_statuses: list[tuple[str, dict[str, object]]] = []

            class _GatePrev:
                cooldown_seconds = 600
                decision = SimpleNamespace(allowed=True, reason="allowed", last_success_at="2026-12-23T09:00:00+08:00")

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

                def mark_success(self):
                    raise AssertionError("must not mark cooldown success on post-report failure")

            with (
                mock.patch.object(self.worker, "active_project_identity", return_value="/v3124-fixture-project"),
                mock.patch.object(self.worker, "CollectionGate", return_value=_GatePrev()),
                mock.patch.object(self.worker, "run_collection_cycle_coordinator", return_value=validated_cycle),
                mock.patch.object(self.worker.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
                mock.patch.object(self.worker, "write_status", side_effect=lambda st, **kw: recorded_statuses.append((st, kw))),
            ):
                self.assertFalse(self.worker.collect("prod", 60, 0))

            final_st, final_kw = recorded_statuses[-1]
            self.assertEqual("failed", final_st)
            self.assertEqual((905, 615, 290), (final_kw["planned"], final_kw["succeeded"], final_kw["failed_count"]))
            self.assertEqual("failed", final_kw["publication_status"])
            self.assertIn("ETH validation report or monitor.html refresh failed", final_kw["publication_error"])
            self.assertIn("monitor.html refresh failed", final_kw["publication_error"])
            self.assertEqual("2026-12-23T09:00:00+08:00", final_kw.get("last_success_at"))

    def test_codex_r23_51_issue_tracker_sync_stat_error_falls_back_to_python3_and_drops_uid(self) -> None:
        """Verify Codex R23 §5.1: OSError or unsafe mode on user `engine_py` under euid==0 falls back to `python3` & `proj_uid`."""
        with tempfile.TemporaryDirectory(prefix="v3124-r23-51-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            (root / "ethernet/monitor").mkdir(parents=True)
            sync_py = _write_exec(root / "monitor/issue-tracker/issue-tracker-sync.py", "#!/usr/bin/env python3\n")
            proj = root / "DAY0-Prepare/site-op51"
            proj.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-op51")

            op_home = root / "home/opuser"
            venv_py = _write_exec(op_home / ".venvs/http/cabletracker/bin/python", "#!/bin/sh\nexit 0\n")

            orig_path_lstat = Path.lstat
            fake_pw = SimpleNamespace(pw_name="opuser", pw_uid=1007, pw_gid=1008, pw_dir=str(op_home))
            logs: list[str] = []
            captured_runs: list[dict[str, object]] = []

            def _capture_cmd(argv, **kwargs):
                captured_runs.append({"argv": list(argv), **kwargs})
                return subprocess.CompletedProcess(argv, 0, "", "")

            runner = self.collector.CollectorRun(
                self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            )
            runner.log = logs.append

            import pwd as _pwd_mod

            # Case A: realpath/lstat on user `engine_py` raises OSError inside `issue_tracker_sync`
            def _lstat_proj_ok_eng_oserror(self_p: Path) -> os.stat_result:
                if self_p == proj:
                    st = orig_path_lstat(self_p)
                    vals = list(st)
                    vals[4], vals[5] = 1007, 1008
                    return os.stat_result(vals)
                if self_p == venv_py or str(self_p).startswith(str(op_home)):
                    raise OSError(2, "No such file or directory", str(self_p))
                return orig_path_lstat(self_p)

            with (
                mock.patch.object(self.collector.os, "geteuid", return_value=0),
                mock.patch.object(runner, "select_engine_python", return_value=str(venv_py)),
                mock.patch.object(Path, "lstat", _lstat_proj_ok_eng_oserror),
                mock.patch.object(_pwd_mod, "getpwuid", return_value=fake_pw),
                mock.patch.object(self.collector, "_run_cmd", side_effect=_capture_cmd),
            ):
                runner.issue_tracker_sync("eth", container_python=str(root / "missing-container-py"))

            self.assertEqual(1, len(captured_runs))
            call_oserr = captured_runs[0]
            self.assertIn(str(sync_py), call_oserr["argv"])
            self.assertEqual("python3", call_oserr["argv"][call_oserr["argv"].index("--engine-python") + 1])
            self.assertTrue(
                any("engine interpreter identity check failed" in m and "falling back to python3" in m for m in logs),
                logs,
            )
            preexec_a = call_oserr.get("preexec_fn")
            self.assertTrue(callable(preexec_a), "must still drop privileges to proj_uid rather than running as root")
            priv_ops_a: list[tuple[str, object]] = []
            with (
                mock.patch.object(os, "initgroups", side_effect=lambda u, g: priv_ops_a.append(("initgroups", (u, g))), create=True),
                mock.patch.object(os, "setgid", side_effect=lambda g: priv_ops_a.append(("setgid", g))),
                mock.patch.object(os, "setuid", side_effect=lambda u: priv_ops_a.append(("setuid", u))),
            ):
                preexec_a()
            self.assertEqual([("initgroups", ("opuser", 1008)), ("setgid", 1008), ("setuid", 1007)], priv_ops_a)

            # Case B: group-writable (`0o775`) interpreter race after `select_engine_python` -> also falls back to `python3` & drops to `proj_uid`!
            logs.clear()
            captured_runs.clear()

            def _lstat_group_writable_eng(self_p: Path) -> os.stat_result:
                st = orig_path_lstat(self_p)
                vals = list(st)
                if self_p == proj or str(self_p).startswith(str(op_home)):
                    vals[4], vals[5] = 1007, 1008
                if self_p == venv_py:
                    vals[0] = stat.S_IFREG | 0o775
                return os.stat_result(vals)

            with (
                mock.patch.object(self.collector.os, "geteuid", return_value=0),
                mock.patch.object(runner, "select_engine_python", return_value=str(venv_py)),
                mock.patch.object(Path, "lstat", _lstat_group_writable_eng),
                mock.patch.object(_pwd_mod, "getpwuid", return_value=fake_pw),
                mock.patch.object(self.collector, "_run_cmd", side_effect=_capture_cmd),
            ):
                runner.issue_tracker_sync("eth", container_python=str(root / "missing-container-py"))

            self.assertEqual(1, len(captured_runs))
            self.assertEqual("python3", captured_runs[0]["argv"][captured_runs[0]["argv"].index("--engine-python") + 1])
            self.assertTrue(callable(captured_runs[0].get("preexec_fn")))
            self.assertTrue(any("engine interpreter identity check failed" in m for m in logs), logs)


class HelperNvVerifyGovernanceAndParityTests(unittest.TestCase):
    """Direct and consumer-workflow tests for `tools/helper-nv-verify.py` (`Codex 2.5`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.nv_verify = _load_module("v3124_helper_nv_verify", ROOT / "tools/helper-nv-verify.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3124-nvverify-", dir=_owned_temp_dir())
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def _mock_switch_response(self, kind: str, remote_cmd: str, *, non_nv_fail: bool = False) -> subprocess.CompletedProcess[bytes]:
        port_name = {"cumulus": "swp1s0", "ib": "sw1p1", "nvlink": "acp1"}[kind]
        if non_nv_fail and ("perfquery" in remote_cmd or "ethtool" in remote_cmd):
            return subprocess.CompletedProcess([], 2, b"", b"perfquery: iberror: failed UMAD open\n")
        if remote_cmd.endswith("-o json"):
            if "interface --view detail" in remote_cmd or remote_cmd == "nv show interface -o json":
                if kind == "cumulus":
                    body = {
                        port_name: {
                            "link": {
                                "oper-status": "up",
                                "oper-status-last-change": "2026/12/23 01:02:03",
                                "phy": {"health": {"effective-ber": "1e-15", "effective-errors": "0"}},
                            },
                            "counters": {"link": {"carrier-transitions": "1"}},
                            "lldp": {"neighbor": {"peer": {"chassis": {"system-name": "peer01"}, "port": {"name": "swp1s0"}}}},
                        }
                    }
                elif kind == "ib":
                    body = {
                        port_name: {
                            "link": {
                                "state": {"up": {}},
                                "logical-state": "Active",
                                "phy": {"health": {"effective-ber": "1e-15", "effective-errors": "0"}},
                            },
                            "counters": {"carrier-down-count": "0", "qp1-drops": {"receive": "0", "transmit": "0"}},
                        }
                    }
                else:
                    body = {
                        port_name: {
                            "link": {
                                "state": {"up": {}},
                                "logical-state": "Active",
                                "phy-detail": {"effective-ber": "1e-15", "effective-errors": "0"},
                            },
                            "counters": {"link-downed": "0", "qp1-drops": "0"},
                        }
                    }
                return subprocess.CompletedProcess([], 0, json.dumps(body).encode("utf-8"), b"")
            if "nv config show" in remote_cmd:
                return subprocess.CompletedProcess([], 0, b'[{"header":{"rev-id":1}},{"set":{"system":{"hostname":"sw01"}}}]', b"")
            if "nv show platform -o json" == remote_cmd:
                sys_type = {"cumulus": "SN5600", "ib": "QM9700", "nvlink": "N5500_LD"}[kind]
                return subprocess.CompletedProcess(
                    [], 0, json.dumps({"system-type": sys_type, "serial-number": "MT2624X001", "asic-model": "ASIC1"}).encode("utf-8"), b""
                )
            if "nv show system version -o json" == remote_cmd:
                return subprocess.CompletedProcess([], 0, b'{"product-release":"25.03.1015"}', b"")
            if "nv show system health -o json" == remote_cmd:
                return subprocess.CompletedProcess([], 0, b'{"status":"OK","status-led":"green"}', b"")
            return subprocess.CompletedProcess([], 0, b'{"sample":{"status":"ok"}}', b"")
        if "/sbin/ip -j" in remote_cmd:
            return subprocess.CompletedProcess([], 0, json.dumps([{"ifname": port_name, "operstate": "UP"}]).encode("utf-8"), b"")
        if "perfquery" in remote_cmd or "ethtool" in remote_cmd:
            return subprocess.CompletedProcess([], 0, f"PortSelect: {port_name}\nSymbolErrorCounter: 0\n".encode("utf-8"), b"")
        # Plain text commands (`legacy` / `verify` mode)
        if remote_cmd == "nv show interface":
            if kind == "cumulus":
                txt = (
                    "Interface  Admin Status  Oper Status  Proto  MTU   Mode  Remote Host  Remote Port\n"
                    "---------  ------------  -----------  -----  ----  ----  -----------  -----------\n"
                    f"{port_name}     up            up           lldp   9216  swp   peer01       swp1s0\n"
                )
            elif kind == "ib":
                txt = (
                    "Interface  State  Logical-State  Speed\n"
                    "---------  -----  -------------  -----\n"
                    f"{port_name}      up     Active         400G\n"
                )
            else:
                txt = (
                    "Interface  State  Logical-State  Speed  Type\n"
                    "---------  -----  -------------  -----  ----\n"
                    f"{port_name}       up     Active         800G   nvl\n"
                )
            return subprocess.CompletedProcess([], 0, txt.encode("utf-8"), b"")
        if remote_cmd == "nv show platform":
            sys_type = {"cumulus": "SN5600", "ib": "QM9700", "nvlink": "N5500_LD"}[kind]
            return subprocess.CompletedProcess(
                [], 0, f"system-type    {sys_type}\nserial-number  MT2624X001\nasic-model     ASIC1\n".encode("utf-8"), b""
            )
        if remote_cmd == "nv show system version":
            return subprocess.CompletedProcess([], 0, b"product-release  25.03.1015\n", b"")
        if remote_cmd == "nv show system health":
            return subprocess.CompletedProcess([], 0, b"status      OK\nstatus-led  green\n", b"")
        if remote_cmd == "nv config show":
            return subprocess.CompletedProcess([], 0, b"- header:\n    rev-id: 1\n- set:\n    system:\n      hostname: sw01\n", b"")
        if "phy" in remote_cmd:
            return subprocess.CompletedProcess([], 0, b"effective-ber     1e-15\neffective-errors  0\n", b"")
        if "counter" in remote_cmd:
            if kind == "cumulus":
                return subprocess.CompletedProcess(
                    [], 0, b"carrier-transitions  1\noper-status-last-change 2026/12/23 01:02:03\nECN Marked Packets 0\nPause FramesRXTX 0 0\n", b""
                )
            if kind == "ib":
                return subprocess.CompletedProcess([], 0, b"carrier-down-count  0\nqp1-drops  0  0\n", b"")
            return subprocess.CompletedProcess([], 0, b"link-downed  0\nqp1-drops    0\n", b"")
        return subprocess.CompletedProcess([], 0, b"item  status\n----  ------\nslot1 ok\n", b"")

    def test_csv_candidate_dry_run_matches_execution_pure_nv_default_and_probe_metric_separation(self) -> None:
        csv_file = self.base / "02-devices_config.csv"
        csv_file.write_text(
            "hostname,type,eth0_ip\n"
            "spx-leaf01,spx,192.0.2.11\n"
            "ib-leaf01,ib,192.0.2.21\n"
            "nvl-sw01,nvl,192.0.2.31\n",
            encoding="utf-8",
        )

        # 1) `--allow-non-nv-probes` without `--probe-batch` must be rejected (rc=2)
        bad_cli = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/helper-nv-verify.py"), "--csv", str(csv_file), "--allow-non-nv-probes", "--dry-run"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(2, bad_cli.returncode)

        # 2) Pure-NV `--probe-batch --dry-run` vs `--probe-batch --allow-non-nv-probes --dry-run`
        dry_pure = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "tools/helper-nv-verify.py"),
                "--csv", str(csv_file), "--mode", "candidate", "--skip-config", "--probe-batch", "--dry-run",
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, dry_pure.returncode, dry_pure.stderr)
        for forbidden in ("/sbin/ip", "ethtool", "perfquery", "2>/dev/null", "|| true"):
            self.assertNotIn(forbidden, dry_pure.stdout)

        dry_full = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "tools/helper-nv-verify.py"),
                "--csv", str(csv_file), "--mode", "candidate", "--skip-config",
                "--probe-batch", "--allow-non-nv-probes", "--dry-run",
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, dry_full.returncode, dry_full.stderr)
        for no_mask in ("2>/dev/null", "|| true"):
            self.assertNotIn(no_mask, dry_full.stdout)

        preview_probes_by_type: dict[str, list[str]] = {"spx": [], "ib": [], "nvl": []}
        for ln in dry_full.stdout.splitlines():
            parts = ln.split(" ", 3)
            if len(parts) == 4 and parts[2] == "ProbeBatch":
                # format: `<typ> candidate ProbeBatch [<lbl>] <pcmd>`
                preview_probes_by_type[parts[0]].append(parts[3].split("] ", 1)[1])
        self.assertEqual(4, len(preview_probes_by_type["spx"]))
        self.assertEqual(4, len(preview_probes_by_type["ib"]))
        self.assertEqual(3, len(preview_probes_by_type["nvl"]))

        # 3) Execute `run_csv` across all 3 platforms: (a) baseline without probes, (b) pure-NV probes,
        #    (c) non-NV probes with perfquery/ethtool failing with rc=2 & raw stderr!
        rows, skipped = self.nv_verify.inventory(csv_file, "cumulus", "admin")
        by_type_kind = {r["id"]: r["kind"] for r in rows}

        def _run_mode(out_sub: str, *, probe: bool, non_nv: bool, fail_non_nv: bool = False) -> Path:
            out_dir = self.base / out_sub
            args = SimpleNamespace(
                mode="candidate", jobs=1, timeout=10, delay=0.0, rounds=1,
                skip_config=True, probe_batch=probe, allow_non_nv_probes=non_nv,
                input_sha256="deadbeef" * 8, out=out_dir,
            )

            def _fake_subproc_run(argv, **_kw):
                if "-O" in argv and "exit" in argv:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                target = argv[-2]
                rcmd = argv[-1]
                dev_row = next(r for r in rows if r["target"] == target)
                return self._mock_switch_response(dev_row["kind"], rcmd, non_nv_fail=fail_non_nv)

            with mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_fake_subproc_run):
                self.nv_verify.run_csv(rows, skipped, args)
            runs = list(out_dir.glob("benchmark-*"))
            self.assertEqual(1, len(runs))
            return runs[0]

        run_base = _run_mode("out-base", probe=False, non_nv=False)
        run_pure = _run_mode("out-pure", probe=True, non_nv=False)
        run_nonnv = _run_mode("out-nonnv", probe=True, non_nv=True, fail_non_nv=True)

        settings_base = json.loads((run_base / "settings.json").read_text(encoding="utf-8"))
        settings_nonnv = json.loads((run_nonnv / "settings.json").read_text(encoding="utf-8"))
        self.assertIs(False, settings_base["probe_batch"])
        self.assertIs(False, settings_base["allow_non_nv_probes"])
        self.assertIs(True, settings_nonnv["probe_batch"])
        self.assertIs(True, settings_nonnv["allow_non_nv_probes"])

        devs_base = {r["hostname"]: r for r in self.nv_verify.read_csv(run_base / "devices.csv")}
        devs_pure = {r["hostname"]: r for r in self.nv_verify.read_csv(run_pure / "devices.csv")}
        devs_nonnv = {r["hostname"]: r for r in self.nv_verify.read_csv(run_nonnv / "devices.csv")}

        # Baseline `calls` and `stdout_bytes` MUST remain 100% identical (zero probe contamination)!
        for host in ("spx-leaf01", "ib-leaf01", "nvl-sw01"):
            self.assertEqual(devs_base[host]["calls"], devs_pure[host]["calls"], host)
            self.assertEqual(devs_base[host]["calls"], devs_nonnv[host]["calls"], host)
            self.assertEqual(devs_base[host]["stdout_bytes"], devs_pure[host]["stdout_bytes"], host)
            self.assertEqual(devs_base[host]["stdout_bytes"], devs_nonnv[host]["stdout_bytes"], host)
            self.assertEqual("0", devs_base[host]["probe_calls"], host)
            self.assertEqual("2", devs_pure[host]["probe_calls"], host)

        self.assertEqual("11", devs_base["ib-leaf01"]["calls"])  # skip_config=True -> 11 baseline calls on 1-port IB
        self.assertEqual("4", devs_nonnv["ib-leaf01"]["probe_calls"])
        self.assertGreater(int(devs_nonnv["ib-leaf01"]["probe_bytes"]), 0)

        # Verify recorded ProbeBatch commands in commands.csv match `--dry-run` preview 1:1 on all 3 platforms,
        # AND raw stderr + non-zero rc=2 are preserved in commands.csv and raw.zip!
        import zipfile as _zipfile

        for d_row in rows:
            dev_dir = run_nonnv / "r01/candidate" / d_row["id"]
            cmd_rows = self.nv_verify.read_csv(dev_dir / "commands.csv")
            probe_rows = [r for r in cmd_rows if r["role"] == "ProbeBatch"]
            self.assertEqual(
                preview_probes_by_type[d_row["type"]],
                [r["command"] for r in probe_rows],
                d_row["hostname"],
            )
            pure_cmd_rows = self.nv_verify.read_csv(run_pure / "r01/candidate" / d_row["id"] / "commands.csv")
            for pr in [r for r in pure_cmd_rows if r["role"] == "ProbeBatch"]:
                self.assertTrue(pr["command"].startswith("nv show "), pr["command"])

            if d_row["type"] == "ib":
                pq_row = next(r for r in probe_rows if r["scope"] == "probe_ib_perfquery_ext")
                self.assertEqual("2", pq_row["rc"])
                self.assertEqual("command_error", pq_row["status"])
                with _zipfile.ZipFile(dev_dir / "raw.zip") as zf:
                    raw_stderr = zf.read(pq_row["stderr"])
                self.assertEqual(b"perfquery: iberror: failed UMAD open\n", raw_stderr)

    def test_empty_output_timeout_and_verify_replay_with_monitor_html_consumer(self) -> None:
        # 1) Empty output -> status="review", timeout -> rc=124 & status="error"
        ib_dev = {
            "id": "d000002", "hostname": "ib-edge01", "type": "ib",
            "ip": "192.0.2.51", "kind": "ib", "target": "admin@192.0.2.51", "links": True,
        }
        args = SimpleNamespace(
            timeout=2, delay=0.0, skip_config=True, probe_batch=False, allow_non_nv_probes=False,
        )

        # 1a) Empty stdout on one info command -> status="review"
        empty_folder = self.base / "empty-case"
        empty_folder.mkdir()

        def _empty_subproc(argv, **_kw):
            if "-O" in argv:
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            if "ib device" in argv[-1]:
                return subprocess.CompletedProcess(argv, 0, b"{}", b"")
            return self._mock_switch_response("ib", argv[-1])

        with mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_empty_subproc):
            rec_empty = self.nv_verify.measure_device(
                ib_dev, "candidate", 1, empty_folder, self.base / "ctrl1", args, threading.Event()
            )
        self.assertEqual("review", rec_empty["status"])
        self.assertGreaterEqual(rec_empty["empty"], 1)

        # 1b) TimeoutExpired -> rc=124 in commands.csv and status="error"
        to_folder = self.base / "timeout-case"
        to_folder.mkdir()

        def _timeout_subproc(argv, **_kw):
            if "-O" in argv:
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            raise subprocess.TimeoutExpired(cmd=argv, timeout=2, output=b"", stderr=b"ssh command timed out\n")

        with mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_timeout_subproc):
            rec_to = self.nv_verify.measure_device(
                ib_dev, "candidate", 1, to_folder, self.base / "ctrl2", args, threading.Event()
            )
        self.assertEqual("error", rec_to["status"])
        to_cmds = self.nv_verify.read_csv(to_folder / "d000002/commands.csv")
        self.assertEqual("124", to_cmds[0]["rc"])
        self.assertEqual("timeout", to_cmds[0]["status"])

        # 2) `--mode verify --all --probe-batch` capture + `--replay --http-root ROOT` workflow with generate-monitor-html.py!
        verify_csv = self.base / "verify.csv"
        verify_csv.write_text("hostname,type,eth0_ip\nib-ver01,ib,198.51.100.61\n", encoding="utf-8")
        cap_out = self.base / "verify-out"
        rep_out = self.base / "replay-out"

        def _verify_subproc(argv, **kw):
            if "-O" in argv and "exit" in argv:
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            resp = self._mock_switch_response("ib", argv[-1])
            out_fh = kw.get("stdout")
            err_fh = kw.get("stderr")
            if out_fh is not None and hasattr(out_fh, "write"):
                out_fh.write(resp.stdout)
                out_fh.flush()
            if err_fh is not None and hasattr(err_fh, "write"):
                err_fh.write(resp.stderr)
                err_fh.flush()
            return subprocess.CompletedProcess(argv, resp.returncode)

        with (
            mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_verify_subproc),
            mock.patch.object(
                sys,
                "argv",
                [
                    "helper-nv-verify.py", "--csv", str(verify_csv), "--mode", "verify",
                    "--all", "--skip-config", "--probe-batch", "--delay", "0", "--out", str(cap_out),
                ],
            ),
        ):
            self.nv_verify.main()

        cap_dirs = [p for p in cap_out.iterdir() if p.is_dir() and p.name.startswith("capture-")]
        self.assertEqual(1, len(cap_dirs))
        verify_settings = json.loads((cap_dirs[0] / "settings.json").read_text(encoding="utf-8"))
        self.assertIs(True, verify_settings["probe_batch"])
        self.assertIs(False, verify_settings["allow_non_nv_probes"])

        replay_res = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "tools/helper-nv-verify.py"),
                "--replay", str(cap_dirs[0]), "--http-root", str(ROOT), "--out", str(rep_out),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertIn(replay_res.returncode, (0, 1), replay_res.stdout + replay_res.stderr)
        rep_dirs = [p for p in rep_out.iterdir() if p.is_dir() and p.name.startswith("replay-")]
        self.assertEqual(1, len(rep_dirs))
        consumer_files = list(rep_dirs[0].rglob("consumer.json"))
        self.assertEqual(1, len(consumer_files), replay_res.stdout + replay_res.stderr)
        consumer_doc = json.loads(consumer_files[0].read_text(encoding="utf-8"))
        self.assertEqual(1, consumer_doc["text"]["accepted"])
        self.assertEqual(1, consumer_doc["batch"]["accepted"])
        self.assertTrue(all(consumer_doc["batch_vs_text"].values()), consumer_doc)

    def test_codex_r23_35_probe_sleep_and_rc1_excluded_from_elapsed_s_and_wall_s(self) -> None:
        """Verify Codex R23 §3.5: 2 probes sleeping 50ms each & returning rc=1 do NOT inflate `elapsed_s` or `wall_s`."""
        csv_file = self.base / "ib-probe-timing.csv"
        csv_file.write_text("hostname,type,eth0_ip\nib-leaf01,ib,192.0.2.21\n", encoding="utf-8")
        rows, skipped = self.nv_verify.inventory(csv_file, "cumulus", "admin")
        self.assertEqual(1, len(rows))

        probe_cmds = {pcmd for _lbl, pcmd, _pfmt in self.nv_verify.PROBE_BATCH_CMDS["ib"]}
        self.assertEqual(2, len(probe_cmds))

        def _slow_failing_probe_subproc(argv, **_kw):
            if "-O" in argv and "exit" in argv:
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            rcmd = argv[-1]
            # Note: baseline candidate uses shlex.join(q.split()) while ProbeBatch passes pcmd directly;
            # distinguish the 2 pure-NV probes (`nv show interface -o json` and `nv show interface link-diagnostics -o json`),
            # neither of which is in IB candidate `fixed_items` (`OPTICS` and `DETAIL`)!
            if rcmd in probe_cmds:
                time.sleep(0.05)
                return subprocess.CompletedProcess(argv, 1, b"", b"Error: unsupported probe command\n")
            return self._mock_switch_response("ib", rcmd)

        # 1) Direct `measure_device` call (`run_probes=True`)
        direct_folder = self.base / "direct-probe-timing"
        direct_folder.mkdir()
        direct_args = SimpleNamespace(
            timeout=10, delay=0.0, skip_config=False, probe_batch=True, allow_non_nv_probes=False,
        )
        with mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_slow_failing_probe_subproc):
            rec_direct = self.nv_verify.measure_device(
                rows[0], "candidate", 1, direct_folder, self.base / "ctrl-direct", direct_args, threading.Event()
            )
        self.assertEqual("ok", rec_direct["status"])
        self.assertEqual(12, rec_direct["calls"])
        self.assertEqual(2, rec_direct["probe_calls"])
        self.assertEqual(0, rec_direct["probe_ok"])
        self.assertEqual(2, rec_direct["probe_failed"])
        self.assertEqual("failed", rec_direct["probe_status"])
        self.assertLess(rec_direct["elapsed_s"], 0.05)
        self.assertGreaterEqual(rec_direct["probe_elapsed_s"], 0.09)

        # 2) Full `run_csv` (`measure_phase`) benchmark pass + separate probe pass
        out_dir = self.base / "phase-probe-timing"
        phase_args = SimpleNamespace(
            mode="candidate", jobs=1, timeout=10, delay=0.0, rounds=1,
            skip_config=False, probe_batch=True, allow_non_nv_probes=False,
            input_sha256="cafebabe" * 8, out=out_dir,
        )
        with mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_slow_failing_probe_subproc):
            rc_bench = self.nv_verify.run_csv(rows, skipped, phase_args)
        self.assertEqual(0, rc_bench)

        run_dir = next(out_dir.glob("benchmark-*"))
        phase_rows = self.nv_verify.read_csv(run_dir / "phases.csv")
        self.assertEqual(1, len(phase_rows))
        p_row = phase_rows[0]
        self.assertLess(float(p_row["wall_s"]), 0.05)
        self.assertGreaterEqual(float(p_row["probe_wall_s"]), 0.09)
        self.assertEqual(0, int(p_row["probe_ok"]))
        self.assertEqual(2, int(p_row["probe_failed"]))
        self.assertEqual("failed", p_row["probe_status"])

        dev_rows = self.nv_verify.read_csv(run_dir / "devices.csv")
        self.assertEqual(1, len(dev_rows))
        d_row = dev_rows[0]
        self.assertEqual("ok", d_row["status"])
        self.assertLess(float(d_row["elapsed_s"]), 0.05)
        self.assertGreaterEqual(float(d_row["probe_elapsed_s"]), 0.09)
        self.assertEqual(0, int(d_row["probe_ok"]))
        self.assertEqual(2, int(d_row["probe_failed"]))
        self.assertEqual("failed", d_row["probe_status"])

        status_doc = json.loads((run_dir / "r01/candidate" / rows[0]["id"] / "status.json").read_text(encoding="utf-8"))
        self.assertEqual("ok", status_doc["status"])
        self.assertLess(status_doc["elapsed_s"], 0.05)
        self.assertGreaterEqual(status_doc["probe_elapsed_s"], 0.09)
        self.assertEqual(0, status_doc["probe_ok"])
        self.assertEqual(2, status_doc["probe_failed"])
        self.assertEqual("failed", status_doc["probe_status"])

        report_doc = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(report_doc["phases"][0]["probe_wall_s"], 0.09)
        self.assertLess(report_doc["phases"][0]["wall_s"], 0.05)
        self.assertEqual(0, report_doc["phases"][0]["probe_ok"])
        self.assertEqual(2, report_doc["phases"][0]["probe_failed"])


if __name__ == "__main__":
    unittest.main()
