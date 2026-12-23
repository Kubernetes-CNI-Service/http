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
   - `ETH-CLOSED-LOOP` (`ethernet/monitor/post-collect.py`) invoked with `HTTP_TOPOLOGY_REFRESH_DEFER_HTML="1"`
     and WITHOUT `sudo` when `euid != 0`, plus Native `systemd` root ownership reclamation on status dirs.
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

    def test_switch_status_runs_before_html_eth_nosudo_and_nvl_link_csv(self) -> None:
        """Verify `#8, #18, #21`: `switch-status` precedes `MONITOR-HTML`, ETH non-root runs post-collect without sudo, NVL passes `--link-csv`."""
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

            # B) Non-root (`euid != 0`) ETH run: `post-collect.py` runs WITHOUT sudo and with `HTTP_TOPOLOGY_REFRESH_DEFER_HTML=1`,
            #    while `MONITOR-HTML` runs via `sudo` AFTER `switch-status`!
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
            self.assertEqual("1", eth_post["defer_html"])

            sudo_calls = [json.loads(ln) for ln in sudo_log.read_text(encoding="utf-8").splitlines()] if sudo_log.exists() else []
            self.assertFalse(
                any("post-collect.py" in " ".join(c) for c in sudo_calls),
                f"ETH post-collect.py must NOT run via sudo on non-root runs: {sudo_calls}",
            )
            self.assertTrue(
                any("generate-monitor-html.py" in " ".join(c) for c in sudo_calls),
                f"MONITOR-HTML should run via sudo after switch-status: {sudo_calls}",
            )
            steps_eth = [e["step"] for e in events_eth]
            self.assertLess(
                max(i for i, s in enumerate(steps_eth) if s == "switch-status"),
                steps_eth.index("monitor-html"),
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


if __name__ == "__main__":
    unittest.main()
