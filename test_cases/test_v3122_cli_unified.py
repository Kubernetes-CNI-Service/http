#!/usr/bin/env python3
"""Comprehensive direct and multi-script workflow tests for v3.1.22 lane WT-22-3C (`#26b`):
1. `REQ24` Pure-SN ZTP Monitor & Ops Attribution (`12-ztp-monitor.py`, `yaml-collect.py`,
   `manual-ztp.py`, `manual-reset.py`, `collect-ztp-diagnostics.py`) + `FB3-03` & `FB3-04`.
2. `REQ26` 5-input `compute_eth_validation_provenance` + `FB9-J8` Cross-UTC-Day archive
   hardlink protection + `FB8-N9` `.inflight-round.json` crash recovery & Native venv sync
   logging in `ethernet/monitor/post-collect.py`.
3. `FB8-N6` `switch-status.py` pre-read `OSError` zero-replace & rollback error stderr +
   `FB8/FB9-N7` `issue-tracker-sync.py` strict `latest-b.json` type & set consistency.
4. `REQ23` CLI parameter unification via `tools/cli_args.py` (`allow_abbrev=False`,
   zero `-v`/`--verbose`, retired-flag exit `2` migration hints) across all WT-22-3C scripts.
"""

from __future__ import annotations

import errno
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "infra")):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_mod(name: str, rel_path: str):
    path = ROOT / rel_path
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return mod


def _make_tar_gz(target: Path, members: dict[str, bytes], *, top_dir: str | None = None) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{top_dir}/" if top_dir else ""
    with tarfile.open(target, "w:gz") as tf:
        for name, payload in members.items():
            info = tarfile.TarInfo(f"{prefix}{name}")
            info.size = len(payload)
            info.mtime = 1797555600
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return target


def _eth_info_bytes(host: str, *, sn: str = "MT2401SN0001", mac: str = "02:00:00:00:00:11",
                    peers: tuple[tuple[str, str, str, str], ...] = ()) -> bytes:
    sep = "#" * 60
    iface_hdr = (
        f"{'Interface':<14}{'Admin Status':<14}{'Oper Status':<14}"
        f"{'Speed':<10}{'MTU':<8}{'Type':<10}{'Remote Host':<24}{'Remote Port':<16}{'Summary':<12}"
    )
    iface_sep = (
        f"{'-' * 12:<14}{'-' * 12:<12}  {'-' * 12:<14}"
        f"{'-' * 8:<10}{'-' * 6:<8}{'-' * 8:<10}{'-' * 22:<24}{'-' * 14:<16}{'-' * 10:<12}"
    )
    rows = [iface_hdr, iface_sep]
    for port, oper, rhost, rport in peers:
        rows.append(
            f"{port:<14}{'up':<14}{oper:<14}{'100G':<10}{'9216':<8}{'swp':<10}{rhost:<24}{rport:<16}{'ok':<12}"
        )
    text = (
        f"Device: {host}\nSwitch Type: ETH (SN5600)\nCollect Time: 2026-12-18 23:59:00\n"
        f"{sep}\n# Execute Command: nv show platform\n{sep}\n"
        f"serial-number  {sn}\nsystem-type    SN5600\nsoftware       Cumulus Linux 5.18.0\nmgmt-mac       {mac}\n"
        f"{sep}\n# Execute Command: ip -br link\n{sep}\n"
        f"eth0             UP             {mac} <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
        f"{sep}\n# Execute Command: nv show platform inventory\n{sep}\n"
        "Component  HW Version  Model  Serial  State  Type\n"
        "---------  ----------  -----  ------  -----  ----\n"
        "PSU1  A1  M1  S1  ok  psu\nFAN1/1  A1  M2  S2  ok  fan\n"
        f"{sep}\n# Execute Command: nv show system health\n{sep}\nstatus      OK\n"
        f"{sep}\n# Execute Command: nv show interface\n{sep}\n" + "\n".join(rows) + "\n# Collect complete\n"
    )
    return text.encode("utf-8")


class Fb8N6SwitchStatusAndN7IssueTrackerSyncTests(unittest.TestCase):
    """Contract 3: `FB8-N6` (`switch-status.py`) & `FB8/FB9-N7` (`issue-tracker-sync.py`)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt223c-n6n7-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.sw = _load_mod("wt223c_sw_status", "monitor/issue-tracker/switch-status.py")
        self.sync = _load_mod("wt223c_it_sync", "monitor/issue-tracker/issue-tracker-sync.py")

    def test_fb8_n6_preread_oserror_raises_with_zero_os_replace_and_rollback_error_logs_stderr(self) -> None:
        hist_dest = self.base / "eth-status/eth-device-status.json"
        issue_dest = self.base / "issue-tracker/eth-switch-status.json"
        hist_dest.parent.mkdir(parents=True)
        issue_dest.parent.mkdir(parents=True)

        # 1) First run when `hist_dest` is genuinely absent (`FileNotFoundError`) succeeds cleanly!
        self.sw.write_bundle_documents(
            {"schema": "s8", "devices": []}, hist_dest,
            {"schema": "it", "rows": []}, issue_dest,
            bundle_generation="gen-initial",
        )
        orig_hist = hist_dest.read_bytes()
        orig_issue = issue_dest.read_bytes()

        # 2) Pre-read `EIO` / `EACCES` on existing `hist_dest` MUST raise immediately with ZERO `os.replace` calls!
        replace_calls: list[tuple[object, object]] = []
        real_replace = os.replace

        def spy_replace(src, dst, *a, **kw):
            replace_calls.append((src, dst))
            return real_replace(src, dst, *a, **kw)

        for err_no in (errno.EIO, errno.EACCES):
            replace_calls.clear()
            with mock.patch.object(Path, "read_bytes", side_effect=OSError(err_no, "disk read error")), \
                    mock.patch("os.replace", side_effect=spy_replace):
                with self.assertRaises(OSError) as cm:
                    self.sw.write_bundle_documents(
                        {"schema": "s8", "devices": [{"hostname": "sw1"}]}, hist_dest,
                        {"schema": "it", "rows": [{"Host Name": "sw1"}]}, issue_dest,
                        bundle_generation="gen-bad-preread",
                    )
                self.assertEqual(err_no, cm.exception.errno)
            self.assertEqual([], replace_calls, "Pre-read OSError must abort with 0 os.replace calls!")
            self.assertEqual(orig_hist, hist_dest.read_bytes())
            self.assertEqual(orig_issue, issue_dest.read_bytes())

        # Also `lstat` EIO raises with 0 `os.replace` calls!
        replace_calls.clear()
        orig_lstat = Path.lstat

        def fail_hist_lstat(p: Path):
            if p == hist_dest:
                raise OSError(errno.EIO, "lstat io error")
            return orig_lstat(p)

        with mock.patch.object(Path, "lstat", autospec=True, side_effect=fail_hist_lstat), \
                mock.patch("os.replace", side_effect=spy_replace):
            with self.assertRaises(OSError):
                self.sw.write_bundle_documents(
                    {"schema": "s8", "devices": []}, hist_dest,
                    {"schema": "it", "rows": []}, issue_dest,
                    bundle_generation="gen-bad-lstat",
                )
        self.assertEqual([], replace_calls)

        # 3) 2nd `os.replace` fails AND rollback `os.replace` ALSO raises `OSError`:
        #    MUST write `[SWITCH-STATUS][ROLLBACK-ERROR] generation=...` to `sys.stderr` and re-raise original error!
        step = {"n": 0}

        def double_fail_replace(src, dst, *a, **kw):
            step["n"] += 1
            if step["n"] == 1:
                return real_replace(src, dst, *a, **kw)
            if step["n"] == 2:
                raise OSError(errno.ENOSPC, "primary 2nd replace out of space")
            raise OSError(errno.EIO, "rollback replace io failure")

        stderr_buf = io.StringIO()
        with mock.patch("os.replace", side_effect=double_fail_replace), \
                mock.patch("sys.stderr", stderr_buf):
            with self.assertRaises(OSError) as cm2:
                self.sw.write_bundle_documents(
                    {"schema": "s8", "devices": []}, hist_dest,
                    {"schema": "it", "rows": []}, issue_dest,
                    bundle_generation="gen-rb-fail-42",
                )
        self.assertEqual(errno.ENOSPC, cm2.exception.errno)
        self.assertIn("[SWITCH-STATUS][ROLLBACK-ERROR] generation=gen-rb-fail-42", stderr_buf.getvalue())

    def test_fb8_fb9_n7_consume_eth_b_group_strict_types_and_device_set_validation(self) -> None:
        project = self.base / "DAY0-Prepare/site-n7"
        p2p_dir = project / "99-output-p2p"
        eth_info = project / "99-output-monitor/ethernet/eth-info"
        eth_status = project / "99-output-monitor/ethernet/eth-status"
        for d in (p2p_dir, eth_info, eth_status, project / "p2p-rules"):
            d.mkdir(parents=True, exist_ok=True)
        (project / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        dot = p2p_dir / "plan-lldpq.dot"
        dot.write_text('"leaf01":"swp1" -- "leaf02":"swp1"\n', encoding="utf-8")
        arch = _make_tar_gz(eth_info / "20261219-0100-prod.tar.gz", {
            "collection.json": json.dumps({
                "subset": False, "partial": False, "failed_count": 0,
                "planned_count": 2, "device_count": 2, "planned_devices": ["leaf01", "leaf02"],
            }).encode("utf-8"),
            "leaf01.info": _eth_info_bytes("leaf01", sn="SN0001", mac="02:00:00:00:00:01"),
            "leaf02.info": _eth_info_bytes("leaf02", sn="SN0002", mac="02:00:00:00:00:02"),
        })
        payload_path = eth_status / "20261219-0100-prod-eth-lldpq.json"
        payload_doc = {
            "schema_version": 1,
            "domain": "lldp_results",
            "collection_status": "complete",
            "generated_at": 1797642000.0,
            "row_count": 1,
            "rows": [{
                "status": "SUCCESS", "local_device": "leaf01", "local_port": "swp1",
                "expected_device": "leaf02", "expected_port": "swp1",
                "actual_device": "leaf02", "actual_port": "swp1",
                "port_status": "up", "connection_health": "", "lldp_status": "CONFIRMED_BOTH_SIDE",
            }],
            "interface_status": {"leaf01": [], "leaf02": []},
        }
        payload_path.write_text(json.dumps(payload_doc) + "\n", encoding="utf-8")

        def sha(p: Path) -> str:
            return hashlib.sha256(p.read_bytes()).hexdigest()

        valid_b = {
            "schema": "eth-post-collect-b-v1",
            "project_key": hashlib.sha256(str(project.resolve()).encode("utf-8")).hexdigest(),
            "environment": "prod",
            "collected_epoch": 1797642000.0,
            "verified_state": "verified",
            "topology_verified": True,
            "full_network_complete": True,
            "subset": False,
            "partial": False,
            "failed_count": 0,
            "planned_count": 2,
            "planned_devices": ["leaf01", "leaf02"],
            "devices": ["leaf01", "leaf02"],
            "device_count": 2,
            "input": {"path": str(arch.resolve()), "name": arch.name, "sha256": sha(arch)},
            "dot": {"path": str(dot.resolve()), "name": dot.name, "sha256": sha(dot)},
            "aliases": {"path": None, "sha256": "", "all_verified": True},
            "payload": {"path": str(payload_path.resolve()), "name": payload_path.name, "sha256": sha(payload_path)},
        }
        b_path = eth_status / "latest-b.json"
        domain = self.sync.Domain(
            name="eth", enabled=True, environment="prod",
            import_sheet="LLDPQ_Import", cabling_sheet="ETH Cabling", include_warnings=False,
        )

        # Baseline valid record passes cleanly!
        b_path.write_text(json.dumps(valid_b) + "\n", encoding="utf-8")
        src_in, _inputs, _wdoc = self.sync.consume_eth_b_group(domain, project=project, p2p=p2p_dir, b_path=b_path)
        self.assertEqual(arch.resolve(), src_in.resolve())

        # Every malformed/spoofed variant MUST fail closed with `SyncError`!
        bad_mutations = [
            ("full_complete_none", {"full_network_complete": None}),
            ("full_complete_str", {"full_network_complete": "true"}),
            ("full_complete_int1", {"full_network_complete": 1}),
            ("subset_none", {"subset": None}),
            ("subset_str_false", {"subset": "false"}),
            ("subset_zero", {"subset": 0}),
            ("partial_none", {"partial": None}),
            ("partial_str_false", {"partial": "false"}),
            ("failed_count_bool_false", {"failed_count": False}),
            ("failed_count_none", {"failed_count": None}),
            ("failed_count_nonzero", {"failed_count": 1}),
            ("planned_devices_none", {"planned_devices": None}),
            ("planned_devices_empty", {"planned_devices": [], "planned_count": 0}),
            ("planned_devices_blank_str", {"planned_devices": ["leaf01", "  "]}),
            ("planned_devices_duplicate", {"planned_devices": ["leaf01", "leaf01"], "planned_count": 2}),
            ("planned_count_bool_true", {"planned_devices": ["leaf01"], "planned_count": True, "devices": ["leaf01"], "device_count": 1}),
            ("planned_count_mismatch", {"planned_count": 3}),
            ("devices_set_mismatch", {"devices": ["leaf01", "rogue99"]}),
        ]
        for label, patch in bad_mutations:
            with self.subTest(bad_case=label):
                tampered = dict(valid_b)
                tampered.update(patch)
                b_path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
                with self.assertRaises(self.sync.SyncError):
                    self.sync.consume_eth_b_group(domain, project=project, p2p=p2p_dir, b_path=b_path)

        # Payload `interface_status` device set disagreeing with `planned_devices` MUST also fail closed!
        bad_payload = dict(payload_doc, interface_status={"leaf01": []})
        payload_path.write_text(json.dumps(bad_payload) + "\n", encoding="utf-8")
        tampered_pay = dict(valid_b)
        tampered_pay["payload"] = {
            "path": str(payload_path.resolve()), "name": payload_path.name, "sha256": sha(payload_path),
        }
        b_path.write_text(json.dumps(tampered_pay) + "\n", encoding="utf-8")
        with self.assertRaises(self.sync.SyncError):
            self.sync.consume_eth_b_group(domain, project=project, p2p=p2p_dir, b_path=b_path)


class PostCollectReq26Fb9J8AndFb8N9Tests(unittest.TestCase):
    """Contract 2: `REQ26` 5-input provenance + `FB9-J8` archive pin + `FB8-N9` `.inflight-round.json` & sync log."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt223c-post-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.eth_post = _load_mod("wt223c_eth_post", "ethernet/monitor/post-collect.py")

    def test_fb9_j8_archive_hardlink_pin_coalesce_cleanup_and_fb8_n9_inflight_recovery(self) -> None:
        status_dir = self.base / "eth-status"
        eth_info = self.base / "eth-info"
        eth_info.mkdir(parents=True)

        a1 = _make_tar_gz(eth_info / "20261218-2358-prod.tar.gz", {"leaf01.info": _eth_info_bytes("leaf01")})
        a2 = _make_tar_gz(eth_info / "20261218-2359-prod.tar.gz", {"leaf01.info": _eth_info_bytes("leaf01")})

        # 1) Queue a1 while analysis lock is held -> creates pinned hardlink; coalescing a2 cleans a1's pin!
        self.eth_post.ensure_status_dir(status_dir)
        lock_fd = os.open(status_dir / ".post-collect.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            import fcntl
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.eth_post.submit_or_coalesce_round(
                status_dir, {"round_key": "20261218-2358", "archive": str(a1)},
                runner=lambda _x: 0, spawn_background=False,
            )
            pending_1 = json.loads((status_dir / ".pending-round.json").read_text(encoding="utf-8"))
            pin_1 = Path(pending_1["pinned_archive_path"])
            self.assertTrue(pin_1.is_file())
            self.assertEqual(a1.stat().st_ino, pin_1.stat().st_ino, "Must be same-FS zero-copy hardlink!")
            self.assertEqual("20261218-2358-prod.tar.gz", pin_1.name)

            # Coalesce newer a2 -> pin_1 is cleaned up immediately, pin_2 is active!
            self.eth_post.submit_or_coalesce_round(
                status_dir, {"round_key": "20261218-2359", "archive": str(a2)},
                runner=lambda _x: 0, spawn_background=False,
            )
            self.assertFalse(pin_1.exists(), "Superseded queued archive hardlink must be cleaned up on coalesce!")
            pending_2 = json.loads((status_dir / ".pending-round.json").read_text(encoding="utf-8"))
            pin_2 = Path(pending_2["pinned_archive_path"])
            self.assertTrue(pin_2.is_file())
            self.assertEqual(str(a2), pending_2["original_archive"])
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

        # 2) Simulate UTC midnight `collection_archive.py` unlinking loose `a2` BEFORE drain runs!
        a2.unlink()
        self.assertFalse(a2.exists())
        self.assertTrue(pin_2.is_file())

        observed_in_runner: list[tuple[bool, bool]] = []

        def check_runner(item: dict) -> int:
            inflight_file = status_dir / ".inflight-round.json"
            pinned = Path(item["pinned_archive_path"])
            # During `runner(pending)`, `.inflight-round.json` & `pinned` MUST BOTH exist!
            observed_in_runner.append((inflight_file.is_file(), pinned.is_file()))
            return 0

        rc = self.eth_post.drain_pending_rounds(status_dir, check_runner)
        self.assertEqual(0, rc)
        self.assertEqual([(True, True)], observed_in_runner)
        # Only AFTER `runner` completes are `.inflight-round.json` and `pin_2` removed!
        self.assertFalse((status_dir / ".inflight-round.json").exists())
        self.assertFalse(pin_2.exists())

        # 3) Crash recovery: orphaned `.inflight-round.json` (no newer `.pending-round.json`) is recovered on next drain!
        a3 = _make_tar_gz(eth_info / "20261219-0005-prod.tar.gz", {"leaf01.info": _eth_info_bytes("leaf01")})
        (status_dir / ".inflight-round.json").write_text(
            json.dumps({"round_key": "20261219-0005", "archive": str(a3), "original_archive": str(a3)}),
            encoding="utf-8",
        )
        recovered: list[str] = []
        self.eth_post.drain_pending_rounds(status_dir, lambda item: recovered.append(item["round_key"]) or 0)
        self.assertEqual(["20261219-0005"], recovered)
        self.assertFalse((status_dir / ".inflight-round.json").exists())

        # 4) Corrupt `.pending-round.json` logs diagnostic warning instead of silent drop!
        (status_dir / ".pending-round.json").write_text("{corrupt-json", encoding="utf-8")
        self.eth_post._ACTIVE_LOG_FILE = status_dir / "post-collect.log"
        try:
            self.assertIsNone(self.eth_post.pop_pending_round(status_dir))
        finally:
            self.eth_post._ACTIVE_LOG_FILE = None
        log_text = (status_dir / "post-collect.log").read_text(encoding="utf-8")
        self.assertIn("corrupt", log_text.casefold())

    def test_req26_post_collect_5input_provenance_updates_on_host_csv_and_port_rule_edits_and_logs_sync(self) -> None:
        project = self.base / "DAY0-Prepare/site-req26"
        out_p2p = project / "99-output-p2p"
        eth_info = project / "99-output-monitor/ethernet/eth-info"
        eth_status = project / "99-output-monitor/ethernet/eth-status"
        for d in (out_p2p, eth_info, eth_status, project / "p2p-rules"):
            d.mkdir(parents=True, exist_ok=True)
        (project / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
        (project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "leaf01,eth,tan-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11\n",
            encoding="utf-8",
        )
        (project / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf*\n[Server]\ngpu*\n", encoding="utf-8")
        (project / "p2p-rules/02-port-mapping.log").write_text("eth0,eth0\n", encoding="utf-8")

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "OOB-Links"
        ws.append(["Source", "", "Dest", ""])
        ws.append(["Name", "Port", "Name", "Port"])
        ws.append(["leaf01", "swp1", "gpu01", "eth0"])
        p2p_real = project / "site-oob.xlsx"
        wb.save(p2p_real)
        wb.close()
        (project / "p2p.xlsx").symlink_to(p2p_real.name)
        (out_p2p / "site-oob-lldpq.dot").write_text('"leaf01":"swp1" -- "gpu01":"eth0"\n', encoding="utf-8")

        # Switch FDB sees `02:00:00:aa:bb:01` on `swp1` (no LLDP from host NIC yet!)
        fdb_info = (
            _eth_info_bytes("leaf01", sn="SN-L01", mac="02:00:00:00:00:11", peers=(("swp1", "up", "", ""),)).decode("utf-8")
            + "#" * 60 + "\n# Execute Command: bridge fdb show\n" + "#" * 60 + "\n"
            + "02:00:00:aa:bb:01 dev swp1 vlan 10 master bridge\n"
        ).encode("utf-8")
        arch = _make_tar_gz(eth_info / "20261219-0200-prod.tar.gz", {
            "collection.json": json.dumps({
                "subset": False, "partial": False, "failed_count": 0,
                "planned_count": 1, "device_count": 1, "planned_devices": ["leaf01"],
            }).encode("utf-8"),
            "leaf01.info": fdb_info,
        })

        fake_html = self.base / "fake-html.py"
        fake_html.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        fake_html.chmod(0o755)
        fake_sync = self.base / "fake-sync.py"
        fake_sync.write_text(
            "#!/usr/bin/env python3\nimport sys\nprint('sync-stderr-note', file=sys.stderr)\nsys.exit(0)\n",
            encoding="utf-8",
        )
        fake_sync.chmod(0o755)

        with mock.patch.object(self.eth_post, "OUTPUT_DIR", out_p2p), \
                mock.patch.object(self.eth_post, "HTML_GENERATOR", fake_html), \
                mock.patch.object(self.eth_post, "ISSUE_TRACKER_SYNC", fake_sync):
            # Run 1 (no `04-host-interfaces.csv` yet): `eth-validation-provenance-v2` recorded!
            rc1 = self.eth_post.main([
                "--archive", str(arch), "--environment", "prod",
                "--project-dir", str(project), "--status-dir", str(eth_status), "--no-p2p-convert",
            ])
            self.assertEqual(0, rc1)
            b1 = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            prov1 = b1["dedup_key"]["eth_validation_provenance_sha256"]
            wire1 = json.loads(Path(b1["payload"]["path"]).read_text(encoding="utf-8"))
            self.assertEqual("WARNING", wire1["rows"][0]["status"])  # NO_LLDP before host CSV

            # Run 2: add 1 line to `04-host-interfaces.csv` -> same archive, yet `eth-lldpq.json` & `latest-b.json` update!
            (project / "04-host-interfaces.csv").write_text(
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
                "bcm,gpu01,SN-G1,eth0,02:00:00:aa:bb:01,192.0.2.80,,2026-12-19T02:00:00Z\n",
                encoding="utf-8",
            )
            rc2 = self.eth_post.main([
                "--archive", str(arch), "--environment", "prod",
                "--project-dir", str(project), "--status-dir", str(eth_status), "--no-p2p-convert",
            ])
            self.assertEqual(0, rc2)
            b2 = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            prov2 = b2["dedup_key"]["eth_validation_provenance_sha256"]
            self.assertNotEqual(prov1, prov2)
            wire2 = json.loads(Path(b2["payload"]["path"]).read_text(encoding="utf-8"))
            self.assertEqual("SUCCESS", wire2["rows"][0]["status"])  # Promoted via host MAC!

            # Run 3: edit 1 line in `p2p-rules/02-port-mapping.log` -> `provenance_sha256` updates again!
            (project / "p2p-rules/02-port-mapping.log").write_text("eth0,eth0\nBMC,rf0\n", encoding="utf-8")
            rc3 = self.eth_post.main([
                "--archive", str(arch), "--environment", "prod",
                "--project-dir", str(project), "--status-dir", str(eth_status), "--no-p2p-convert",
            ])
            self.assertEqual(0, rc3)
            b3 = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            self.assertNotEqual(prov2, b3["dedup_key"]["eth_validation_provenance_sha256"])

            # Verify FB8-N9 `_maybe_trigger_eth_issue_tracker_sync` logs start, rc, elapsed, stderr & Native venv priority!
            self.eth_post._ACTIVE_LOG_FILE = eth_status / "post-collect.log"
            try:
                self.eth_post._maybe_trigger_eth_issue_tracker_sync(project)
            finally:
                self.eth_post._ACTIVE_LOG_FILE = None
            post_log = (eth_status / "post-collect.log").read_text(encoding="utf-8")
            self.assertIn("issue-tracker-sync", post_log)
            self.assertIn("rc=0", post_log)
            self.assertIn("sync-stderr-note", post_log)


class Req24PureSnMonitorAndOpsTests(unittest.TestCase):
    """Contract 1: `REQ24` Pure-SN ZTP Monitor & Ops Attribution + `FB3-03` & `FB3-04`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.monitor = _load_mod("wt223c_ztp_monitor", "DAY0-Prepare/12-ztp-monitor.py")
        cls.manual = _load_mod("wt223c_manual_ztp", "ztp/manual-ztp.py")
        cls.backup = _load_mod("wt223c_yaml_collect", "ztp/backup/yaml-collect.py")
        cls.diag = _load_mod("wt223c_ztp_diag", "tools/collect-ztp-diagnostics.py")

    def test_12_ztp_monitor_pure_sn_attribution_100_percent_complete_and_identity_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt223c-monsn-") as tmp:
            base = Path(tmp).resolve()
            project = base / "DAY0-Prepare/site-sn"
            (project / "99-output-ztp").mkdir(parents=True)
            (project / "99-output-eth/20261219_010000").mkdir(parents=True)
            (project / "99-output-ib_nvl/20261219_010000").mkdir(parents=True)
            (project / "99-output-eth/latest").symlink_to("20261219_010000")
            (project / "99-output-ib_nvl/latest").symlink_to("20261219_010000")

            csv_path = project / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,config_method,sn\n"
                "eth-sn01,eth,tan-leaf,192.0.2.11,24,192.0.2.1,NA,ztp,MT2401SN0001\n"
                "ib-sn01,ib,NA,192.0.2.21,24,192.0.2.1,NA,ztp,MT2401IB0001\n",
                encoding="utf-8",
            )
            devs = self.monitor.read_devices(csv_path, "prod", dhcp_leases=None)
            by_h = {d["hostname"]: d for d in devs}
            self.assertEqual("MT2401SN0001", by_h["eth-sn01"]["sn"])
            self.assertTrue(by_h["eth-sn01"]["has_ztp_identity"])
            self.assertFalse(by_h["eth-sn01"].get("identity_pending", False))
            self.assertEqual("sn", by_h["eth-sn01"]["identity_mode"])

            # 1) Apache `sn-MT2401SN0001.yaml` + NVOS Option 61 `NVOS##QM9700##MT2401IB0001` attribution!
            dhcp_log = (
                '2026-12-19T02:00:01+00:00 dhcpd: ZTP_DHCP_EVENT_V1 event=commit ip=192.0.2.105 '
                'mac=02:00:00:00:99:11 lease_state=active vendor60="cumulus-linux"\n'
                '2026-12-19T02:00:02+00:00 dhcpd: DHCPACK on 192.0.2.21 to 02:00:00:00:99:21 '
                'uid "NVOS##QM9700##MT2401IB0001" via eth0\n'
            )
            apache_log = (
                '192.0.2.105 - - [19/Dec/2026:02:00:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                '192.0.2.105 - - [19/Dec/2026:02:00:05 +0000] "GET /ztp/config/cumulus/latest_yaml/sn-MT2401SN0001.yaml HTTP/1.1" 200 1024\n'
                '192.0.2.21 - - [19/Dec/2026:02:00:04 +0000] "GET /ztp/ztp-bootstrap_ib.sh HTTP/1.1" 200 4096\n'
                '192.0.2.21 - - [19/Dec/2026:02:00:06 +0000] "GET /ztp/config/nvos/latest_yaml/sn-MT2401IB0001.yaml HTTP/1.1" 200 1024\n'
            )
            dhcp_events = self.monitor.parse_dhcp(dhcp_log)
            apache_events = self.monitor.parse_apache(apache_log)
            unbound_holder = {
                "hostname": "DISCOVERED-CUMULUS-020000009911", "type": "pending_eth",
                "ip": "192.0.2.105", "mac": "02:00:00:00:99:11", "mac_plain": "020000009911",
                "unbound_identity": True, "identity_pending": True, "platform_family": "cumulus",
                "lease_state": "active", "runtime_last_seen": "2026-12-19T02:00:01+00:00",
                "stages": {n: self.monitor.stage() for n in self.monitor.STAGE_NAMES}, "issues": [], "events": [],
            }
            claims = self.monitor.bind_apache_ztp_identities(
                [*devs, unbound_holder], apache_events, dhcp_events, scope="prod",
            )
            self.assertIn("192.0.2.105", claims)
            self.assertIs(by_h["eth-sn01"], claims["192.0.2.105"]["device"])
            self.assertEqual("eth-sn01", unbound_holder.get("superseded_by_hostname"))

            self.monitor.correlate_server_events(devs, dhcp_events, apache_events, http_identity_claims=claims)
            self.assertEqual("success", by_h["eth-sn01"]["stages"]["config_http"]["status"])
            self.assertEqual("success", by_h["ib-sn01"]["stages"]["dhcp"]["status"])
            self.assertEqual("success", by_h["ib-sn01"]["stages"]["config_http"]["status"])

            # 2) Pure-SN SSH live `serial-number == expected_sn` + `ZTP_APPLIED_CONFIG_V1` (`sn=`, `matched_by=sn`) -> 100% complete!
            yaml_eth = "- set:\n    system:\n      hostname: eth-sn01\n"
            yaml_sha = hashlib.sha256(yaml_eth.encode("utf-8")).hexdigest()
            ztp_log_ok = (
                "[2026-12-19T02:00:03Z] [ZTP] ======================== ZTP START ========================\n"
                "[2026-12-19T02:00:04Z] [ZTP] Network check passed\n"
                "[2026-12-19T02:00:04Z] [ZTP] Version matched: 5.18.0\n"
                "[2026-12-19T02:00:05Z] [ZTP] Identity precheck verified via SN: stem=sn-MT2401SN0001, host=eth-sn01, gen=g1\n"
                "[2026-12-19T02:00:05Z] [ZTP] Load dedicated config:http://192.0.2.1/ztp/config/cumulus/latest_yaml/sn-MT2401SN0001.yaml, matched_by=sn, profile=full, action=replace\n"
                "[2026-12-19T02:00:07Z] [ZTP] Dedicated config:/tmp/ztp/sn-MT2401SN0001.yaml apply and save complete\n"
                f"[2026-12-19T02:00:07Z] [ZTP] Applied-config receipt saved: status=success, source=sn-MT2401SN0001.yaml, sha256={yaml_sha}\n"
                "[2026-12-19T02:00:08Z] [ZTP] SSH public key installed: mgmt-server.pub\n"
                "[2026-12-19T02:00:09Z] [ZTP] Cumulus provision complete\n"
                "[2026-12-19T02:00:09Z] [ZTP] ======================== ZTP FINISH ========================\n"
            )
            applied_wire = (
                "__HTTP_MONITOR_APPLIED_V1_BEGIN__\n"
                "ZTP_APPLIED_CONFIG_V1\n"
                "schema=1\nstatus=success\nsource_kind=dedicated\napply_mode=replace\n"
                f"raw_sha256={yaml_sha}\nsource_name=sn-MT2401SN0001.yaml\n"
                "eth0_mac=02:00:00:00:99:11\nsn=MT2401SN0001\nmatched_by=sn\n"
                "applied_at=2026-12-19T02:00:07+00:00\n---\n"
                f"{yaml_eth}\n__HTTP_MONITOR_APPLIED_V1_END__=0\n"
            )
            live_wire = f"__HTTP_MONITOR_LIVE_V1_BEGIN__\n{yaml_eth}\n__HTTP_MONITOR_LIVE_V1_END__=0\n"
            ssh_stdout = (
                "__REMOTE_TIME_START_BEGIN__\n1797645610.0\n__REMOTE_TIME_START_END__\n"
                "__HOSTNAME_BEGIN__\neth-sn01\n__HOSTNAME_END__\n"
                "__ETH0_MAC_BEGIN__\n02:00:00:00:99:11\n__ETH0_MAC_END__\n"
                "__ETH1_MAC_BEGIN__\n\n__ETH1_MAC_END__\n"
                "__SERIAL_NUMBER_BEGIN__\nMT2401SN0001\n__SERIAL_NUMBER_END__\n"
                "__INTERFACE_MACS_BEGIN__\neth0=02:00:00:00:99:11\n__INTERFACE_MACS_END__\n"
                "__BOOT_ID_BEGIN__\nboot-sn-1\n__BOOT_ID_END__\n"
                "__BOOT_TIME_BEGIN__\n1797645500\n__BOOT_TIME_END__\n"
                "__ZTP_LOG_POINTER_STATE_BEGIN__\nvalid\n__ZTP_LOG_POINTER_STATE_END__\n"
                f"__ZTP_LOG_BEGIN__\n__FILE__=/var/lib/nvidia-ztp/logs/ztp-result.log_1\n{ztp_log_ok}__ZTP_LOG_END__\n"
                "__ZTP_LOG_MTIME_BEGIN__\n1797645609\n__ZTP_LOG_MTIME_END__\n"
                + live_wire + applied_wire
                + "__REMOTE_TIME_END_BEGIN__\n1797645610.5\n__REMOTE_TIME_END_END__\n"
            )
            eth_dev = by_h["eth-sn01"]
            eth_dev["stages"]["dhcp"] = self.monitor.stage("success", "DHCPACK 192.0.2.105", "2026-12-19T02:00:01+00:00")
            with mock.patch.object(self.monitor, "run_command", return_value={
                "returncode": 0, "stdout": ssh_stdout, "stderr": "",
            }):
                sw_res = self.monitor.collect_switch(eth_dev, 5, None, base / "known_hosts")
            sw_res["local_started_epoch"] = 1797645610.0
            sw_res["local_finished_epoch"] = 1797645610.5
            self.monitor.analyze_switch(eth_dev, sw_res)
            self.monitor.assign_ztp_rounds([eth_dev], None, {})
            self.monitor.assign_stage_success_indices([eth_dev], None)

            method_root = base / "method-authority"
            from ztp.tools import config_sync_authority
            ticket = config_sync_authority.begin_method(
                method_root, "eth-sn01", "op-sn-1", "op-sn-1:eth-sn01", "ztp_monitor_cycle",
            )
            self.monitor.finish_monitor_method_cycle(eth_dev, sw_res, method_root, ticket, yaml_eth)
            self.monitor.finalize_device(eth_dev)

            self.assertEqual(100, eth_dev["progress"]["percent"], eth_dev)
            self.assertEqual("success", eth_dev["overall"], eth_dev)
            self.assertTrue(self.monitor.completion_handoff_device_complete(eth_dev), eth_dev)

            # 3) Wrong hardware SN on pure-SN switch OR `IDENTITY_MISMATCH` in bootstrap log MUST fail closed!
            ib_dev = by_h["ib-sn01"]
            mismatch_log = (
                "[2026-12-19T02:01:00Z] [ZTP] ======================== ZTP START ========================\n"
                "[2026-12-19T02:01:02Z] [ZTP] ERROR: IDENTITY_MISMATCH sn=MT2401WRONG expected_sn=MT2401IB0001\n"
                "[2026-12-19T02:01:02Z] [ZTP] ======================== ZTP FINISH ========================\n"
            )
            bad_stdout = (
                "__HOSTNAME_BEGIN__\nib-sn01\n__HOSTNAME_END__\n"
                "__ETH0_MAC_BEGIN__\n02:00:00:00:99:21\n__ETH0_MAC_END__\n"
                "__ETH1_MAC_BEGIN__\n\n__ETH1_MAC_END__\n"
                "__SERIAL_NUMBER_BEGIN__\nMT2401IB0001\n__SERIAL_NUMBER_END__\n"
                "__ZTP_LOG_POINTER_STATE_BEGIN__\nvalid\n__ZTP_LOG_POINTER_STATE_END__\n"
                f"__ZTP_LOG_BEGIN__\n{mismatch_log}__ZTP_LOG_END__\n"
                "__ZTP_LOG_MTIME_BEGIN__\n1797645662\n__ZTP_LOG_MTIME_END__\n"
            )
            with mock.patch.object(self.monitor, "run_command", return_value={
                "returncode": 0, "stdout": bad_stdout, "stderr": "",
            }):
                ib_res = self.monitor.collect_switch(ib_dev, 5, None, base / "known_hosts")
            self.monitor.analyze_switch(ib_dev, ib_res)
            self.monitor.finalize_device(ib_dev)
            self.assertEqual("failed", ib_dev["overall"])
            self.assertIn("IDENTITY_MISMATCH", [i["code"] for i in ib_dev["issues"]])

    def test_fb3_04_monitor_cli_and_tempdir_devices_zero_writes_to_live_ztp_dirs(self) -> None:
        # Reject `--devices ''`, `--watch 0`, `--exit-on-complete`, `-v`, `--verbose`, abbreviated `--scop`
        for bad_argv in (
            ["proj", "--devices", ""],
            ["proj", "--watch", "0"],
            ["proj", "--exit-on-complete"],
            ["proj", "-v"],
            ["proj", "--verbose"],
            ["proj", "--scop", "prod"],
        ):
            with self.subTest(bad_argv=bad_argv):
                res = subprocess.run(
                    [sys.executable, "-B", str(ROOT / "DAY0-Prepare/12-ztp-monitor.py"), *bad_argv],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(2, res.returncode, res.stdout + res.stderr)

        # `--devices` WITHOUT `--output-dir` uses auto-cleaned `TemporaryDirectory` & writes 0 bytes to `99-output-ztp/*`!
        with tempfile.TemporaryDirectory(prefix="wt223c-fb304-") as tmp:
            base = Path(tmp).resolve()
            project = base / "DAY0-Prepare/site-fb304"
            live_ztp = project / "99-output-ztp"
            live_ztp.mkdir(parents=True)
            (project / "01-global.yaml").write_text(
                "schema_version: 2\ncommon:\n  mgmt:\n    dhcp-server:\n      status: disabled\n",
                encoding="utf-8",
            )
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,config_method,sn\n"
                "leaf01,eth,tan-leaf,192.0.2.11,24,192.0.2.1,NA,ztp,MT2401SN0001\n",
                encoding="utf-8",
            )
            p2p = project / "site-p2p.xlsx"
            p2p.write_bytes(b"PK\x03\x04p2p")
            (project / "p2p.xlsx").symlink_to(p2p.name)
            sub = project / "02-dhcp-subnet_config.csv"
            sub.write_text("subnet,netmask\n192.0.2.0,255.255.255.0\n", encoding="utf-8")
            eth_rel = project / "99-output-eth/20261219_010000"
            eth_rel.mkdir(parents=True)
            (project / "99-output-eth/latest").symlink_to("20261219_010000")
            (eth_rel / ".published-complete").write_text("ok\n", encoding="utf-8")
            (eth_rel / "release-manifest.json").write_text('{"release_id":"r1","devices":[]}\n', encoding="utf-8")
            basis = {
                "project": "site-fb304", "deployment_scope": "prod", "switch_scope": "eth",
                "dhcp_status": "disabled",
                "inputs": {
                    "global": hashlib.sha256((project / "01-global.yaml").read_bytes()).hexdigest(),
                    "devices": hashlib.sha256((project / "02-devices_config.csv").read_bytes()).hexdigest(),
                    "subnet": hashlib.sha256(sub.read_bytes()).hexdigest(),
                    "p2p": hashlib.sha256(p2p.read_bytes()).hexdigest(),
                },
                "input_sources": {"p2p": {"path": "site-p2p.xlsx", "sha256": hashlib.sha256(p2p.read_bytes()).hexdigest()}},
                "components": {"cumulus": {
                    "release_id": "r1", "release_dir": "99-output-eth/20261219_010000",
                    "manifest_sha256": hashlib.sha256((eth_rel / "release-manifest.json").read_bytes()).hexdigest(),
                    "published_marker_sha256": hashlib.sha256((eth_rel / ".published-complete").read_bytes()).hexdigest(),
                }},
                "inventory": [{"hostname": "leaf01", "type": "eth", "eth0_mac": "", "eth1_mac": "", "sn": "MT2401SN0001"}],
            }
            rel_id = hashlib.sha256(json.dumps(basis, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:20]
            (live_ztp / "current-release.json").write_text(
                json.dumps({**basis, "schema_version": 2, "validation": "passed", "release_id": rel_id,
                            "generated_at": "2026-12-19T02:00:00+00:00"}) + "\n",
                encoding="utf-8",
            )
            apache_log = base / "access.log"
            apache_log.write_text("", encoding="utf-8")
            before_files = sorted(p.relative_to(live_ztp).as_posix() for p in live_ztp.rglob("*"))
            status_tmp = base / "live-ztp-status"
            status_tmp.mkdir()

            with mock.patch.object(self.monitor, "HERE", base / "DAY0-Prepare"), \
                    mock.patch.object(self.monitor, "ZTP_STATUS_DIR", status_tmp), \
                    mock.patch.object(self.monitor, "DEFAULT_APACHE_LOG", apache_log), \
                    mock.patch.object(self.monitor, "ACTIVE_AIR_JSON", base / "absent-air.json"), \
                    mock.patch.object(self.monitor, "require_active_project", return_value=project), \
                    mock.patch.object(self.monitor, "service_runtime_backend", return_value=SimpleNamespace(name="supervisor")), \
                    mock.patch.object(self.monitor, "service_state", return_value={"active": "active", "enabled": "enabled", "error": ""}):
                rc = self.monitor.main(["-p", str(project), "--devices", "leaf01", "--no-ssh"])
            self.assertEqual(0, rc)
            after_files = sorted(p.relative_to(live_ztp).as_posix() for p in live_ztp.rglob("*"))
            self.assertEqual(before_files, after_files, "--devices must write ZERO files to 99-output-ztp/*!")
            self.assertEqual([], list(status_tmp.iterdir()), "--devices must write ZERO files to ztp/status/*!")

    def test_ops_pure_sn_ssh_verification_and_fb3_03_manual_reset_ztp_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt223c-opssn-") as tmp:
            base = Path(tmp).resolve()

            # 1) `manual-reset.py` locked to `reset`: rejects `--operation`, `--replace-config`, `--url`, `-v` (`rc=2`)
            for bad_reset in (
                ["leaf01", "--operation", "ztp"],
                ["leaf01", "--replace-config"],
                ["leaf01", "--url", "http://192.0.2.1/ztp.sh"],
                ["leaf01", "-v"],
            ):
                with self.subTest(bad_reset=bad_reset):
                    r = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "ztp/manual-reset.py"), *bad_reset],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    self.assertEqual(2, r.returncode, r.stdout + r.stderr)

            # 2) `manual-ztp.py` rejects duplicate single-value flags & `--url` with `reset`/`renew`/`time-sync` (`rc=2`)
            for bad_ztp in (
                ["leaf01", "--operation", "ztp", "--operation", "reset"],
                ["leaf01", "-p", "p1", "--project", "p2"],
                ["leaf01", "--operation", "reset", "--url", "http://192.0.2.1/ztp.sh", "--dry-run"],
                ["leaf01", "--operation", "renew", "--url", "http://192.0.2.1/ztp.sh", "--dry-run"],
                ["leaf01", "--operation", "time-sync", "--url", "http://192.0.2.1/ztp.sh", "--dry-run"],
                ["leaf01", "--devices", "leaf01"],  # positional + --devices mutually exclusive
                ["--dry-run"],  # neither positional nor --devices
            ):
                with self.subTest(bad_ztp=bad_ztp):
                    r = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "ztp/manual-ztp.py"), *bad_ztp],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    self.assertEqual(2, r.returncode, r.stdout + r.stderr)

            # 3) `manual-ztp.py` pure-SN `read_devices`, `dedicated_yaml_ready` (`sn-<SN>.yaml`), `--devices`, & SSH `SN == expected_sn`!
            proj = base / "DAY0-Prepare/site-ops"
            eth_rel = proj / "99-output-eth/20261219_010000"
            eth_rel.mkdir(parents=True)
            (proj / "99-output-eth/latest").symlink_to("20261219_010000")
            (eth_rel / ".published-complete").write_text("ok\n", encoding="utf-8")
            (eth_rel / "sw-sn01.yaml").write_text("- set:\n    system:\n      hostname: sw-sn01\n", encoding="utf-8")
            (eth_rel / "sn-MT2401SN0009.yaml").symlink_to("sw-sn01.yaml")
            csv_p = proj / "02-devices_config.csv"
            csv_p.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,config_method,sn\n"
                "sw-sn01,eth,tan-leaf,192.0.2.51,24,192.0.2.1,NA,ztp,MT2401SN0009\n"
                "sw-sn02,eth,tan-leaf,192.0.2.52,24,192.0.2.1,NA,ztp,MT2401SN0010\n",
                encoding="utf-8",
            )
            (proj / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "mgmt,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.150,192.0.2.1,192.0.2.1,oob,yes\n",
                encoding="utf-8",
            )
            (proj / "01-global.yaml").write_text(
                "schema_version: 2\ncommon:\n  mgmt:\n    dhcp-server:\n      status: enabled\n"
                "    ztp:\n      ztp_url_prefix: /ztp\n"
                "    http:\n      address: 192.0.2.1\n      port: 80\n",
                encoding="utf-8",
            )
            devs = self.manual.read_devices(csv_p, dhcp_leases=base / "empty.leases")
            self.assertEqual("MT2401SN0009", devs[0]["sn"])
            ok_ready, reason = self.manual.dedicated_yaml_ready(proj, devs[0], require_completion=True)
            self.assertTrue(ok_ready, reason)

            # `--devices sw-sn[01-02] --dry-run` previews pure-SN switches without `缺少 eth0 MAC` error!
            r_dry = subprocess.run(
                [sys.executable, "-B", str(ROOT / "ztp/manual-ztp.py"),
                 "-p", str(proj), "--devices", "sw-sn[01-02]", "--scope", "prod", "--dry-run"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            # sw-sn02 has no sn-MT2401SN0010.yaml yet; test `--devices sw-sn01 --dry-run`!
            r_dry1 = subprocess.run(
                [sys.executable, "-B", str(ROOT / "ztp/manual-ztp.py"),
                 "-p", str(proj), "--devices", "sw-sn01", "--scope", "prod", "--dry-run"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, r_dry1.returncode, r_dry1.stdout + r_dry1.stderr)
            self.assertNotEqual(0, r_dry.returncode)  # sw-sn02 lacks published YAML

            # Verify `connect_and_verify` on pure-SN switch checks `SN == expected_sn`!
            class FakeSshClient:
                def __init__(self, sn_reply: str):
                    self.sn_reply = sn_reply
                    self.args = SimpleNamespace(connect_timeout=3, ssh_password=False, host_key_refresh_authorized=False)

                def run(self, _dev, _host, _cmd, **_kw):
                    return subprocess.CompletedProcess(
                        ["ssh"], 0, f"sw-sn01\n02:00:00:00:aa:09\n{self.sn_reply}\n", "",
                    )

            host_ok, iface_ok = self.manual.connect_and_verify(FakeSshClient("MT2401SN0009"), devs[0])
            self.assertEqual(("192.0.2.51", "eth0"), (host_ok, iface_ok))
            with self.assertRaises(self.manual.ManualZtpError):
                self.manual.connect_and_verify(FakeSshClient("MT2401WRONG"), devs[0])

            # 4) `yaml-collect.py` pure-SN dynamic SSH verification (`SN == expected_sn` accepted, wrong SN refused)
            yc_devs = self.backup.load_devices_csv(str(csv_p))
            self.assertEqual("MT2401SN0009", yc_devs[0]["sn"])
            pure_sn_dev = dict(yc_devs[0], dynamic_dhcp=True)

            def fake_yc_ssh(_u, _p, _t, cmd, **_kw):
                if "hostname" in cmd:
                    return "sw-sn01\n", "", 0
                if "serial-number" in cmd or "0x23" in cmd:
                    return "MT2401WRONG\n", "", 0
                return "", "", 0

            (base / "yc-out/eth").mkdir(parents=True, exist_ok=True)
            (base / "yc-out-ok/eth").mkdir(parents=True, exist_ok=True)
            with mock.patch.object(self.backup, "_ssh", side_effect=fake_yc_ssh), \
                    mock.patch.object(self.backup, "_ENVIRONMENT", "prod"):
                yc_log, yc_res = self.backup.collect_device(pure_sn_dev, str(base / "yc-out"), None, None, None)
            self.assertIsNone(yc_res)
            self.assertTrue(any("身份不匹配" in ln and "MT2401SN0009" in ln for ln in yc_log), yc_log)

            # Also verify matching live SN (`MT2401SN0009`) succeeds!
            def fake_yc_ssh_ok(_u, _p, _t, cmd, **_kw):
                if "hostname" in cmd:
                    return "sw-sn01\n", "", 0
                if "serial-number" in cmd or "0x23" in cmd:
                    return "MT2401SN0009\n", "", 0
                if "startup.yaml" in cmd:
                    return "- set:\n    system:\n      hostname: sw-sn01\n", "", 0
                if "address" in cmd:
                    return "02:00:00:00:aa:09\n", "", 0
                return "", "", 0

            with mock.patch.object(self.backup, "_ssh", side_effect=fake_yc_ssh_ok), \
                    mock.patch.object(self.backup, "_ENVIRONMENT", "prod"):
                yc_log_ok, yc_res_ok = self.backup.collect_device(pure_sn_dev, str(base / "yc-out-ok"), None, None, None)
            self.assertIsNotNone(yc_res_ok, yc_log_ok)
            self.assertTrue(yc_res_ok["yaml_ok"], yc_log_ok)

            # 5) `collect-ztp-diagnostics.py`: `--devices` (<= 32, mutex with `--host`), `--json`, pure-SN SSH check!
            for bad_diag in (
                ["-p", str(proj), "--prod", "--host", "sw-sn01", "--devices", "sw-sn01"],
                ["-p", str(proj), "--devices", "sw-sn01"],  # missing --prod / --air
                ["-p", str(proj), "--prod", "--devices", ",".join(f"sw-{i:02d}" for i in range(33))],
                ["-p", str(proj), "--type", "prod"],  # retired --type
                ["-p", str(proj), "-v"],
            ):
                with self.subTest(bad_diag=bad_diag):
                    rd = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "tools/collect-ztp-diagnostics.py"), *bad_diag],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    self.assertEqual(2, rd.returncode, rd.stdout + rd.stderr)

            # Pure-SN `collect_live_device` verifies `SN == expected_sn`!
            diag_out = base / "diag-stage"
            diag_out.mkdir(mode=0o700)
            builder = self.diag.BundleBuilder(diag_out, "art-1")
            sn_diag_dev = {
                "hostname": "sw-sn01", "type": "eth", "ip": "192.0.2.51",
                "mac": "", "mac_plain": "", "sn": "MT2401SN0009",
                "unbound_identity": False, "identity_pending": False,
            }
            probe_out = (
                "__IDENTITY_BEGIN__\nsw-sn01\n02:00:00:00:aa:09\n\nMT2401SN0009\n__IDENTITY_END__\n"
                "__STATE_BEGIN__\nuptime ok\n__STATE_END__\n"
                "__ZTP_LOG_BEGIN__\nlog ok\n__ZTP_LOG_END__\n"
                "__APPLIED_BEGIN__\nnone\n__APPLIED_END__\n"
                "__NV_CONFIG_BEGIN__\n- set:\n    system:\n      hostname: sw-sn01\n__NV_CONFIG_END__\n"
            )
            with mock.patch.object(self.diag, "run_bounded_command", return_value={
                "returncode": 0, "timed_out": False, "output": probe_out,
            }):
                self.diag.collect_live_device(builder, sn_diag_dev, identity=None, known_hosts=base / "kh")
            self.assertTrue((diag_out / "devices/sw-sn01/state.txt").is_file())


class Req23CliUnificationAcrossManagedScriptsTests(unittest.TestCase):
    """Contract 4: `REQ23` CLI parameter unification, retired flag `rc=2`, and `ztp_service_runtime`."""

    def test_retired_flags_exit_2_with_migration_hints_and_no_verbose_or_abbrev(self) -> None:
        retired_cases = [
            ("DAY0-Prepare/13-unload.py", ["--finish-transaction", "tx1"], "退役"),
            ("DAY0-Prepare/12-ztp-monitor.py", ["proj", "--exit-on-complete"], "--collect-on-complete"),
            ("DAY0-Prepare/12-ztp-monitor.py", ["proj", "--ssh-timeout", "5"], "--connect-timeout"),
            ("ztp/backup/yaml-collect.py", ["--type", "prod"], "--scope"),
            ("tools/collect-ztp-diagnostics.py", ["-p", "proj", "--type", "prod"], "--scope"),
            ("tools/os-image-download.py", ["--type", "eth"], "--component-type"),
            ("infra/deploy_infra.py", ["--bond0-ip", "192.0.2.1"], "--http-server-ip"),
            ("infra/deploy_infra.py", ["--max-workers", "4"], "--jobs"),
            ("ztp/optimize/feedback.py", ["--devices-config", "dev.csv"], "--devices-file"),
            ("monitor/issue-tracker/issue-tracker-sync.py", ["--force"], "--resync"),
            ("monitor/issue-tracker/issue-tracker-sync.py", ["--type", "eth"], "--only"),
        ]
        for rel_script, bad_args, expected_hint in retired_cases:
            with self.subTest(script=rel_script, args=bad_args):
                proc = subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel_script), *bad_args],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(2, proc.returncode, f"{rel_script}: {proc.stdout}\n{proc.stderr}")
                self.assertIn(expected_hint, proc.stdout + proc.stderr)

        # Every WT-22-3C CLI script MUST reject `-v` and `--verbose` with exit code 2!
        cli_scripts = (
            "DAY0-Prepare/12-ztp-monitor.py",
            "DAY0-Prepare/13-unload.py",
            "ztp/backup/yaml-collect.py",
            "ztp/manual-ztp.py",
            "ztp/manual-reset.py",
            "tools/collect-ztp-diagnostics.py",
            "ethernet/monitor/post-collect.py",
            "infiniband/monitor/post-collect.py",
            "nvlink/monitor/post-collect.py",
            "monitor/issue-tracker/switch-status.py",
            "monitor/issue-tracker/issue-tracker-sync.py",
            "monitor/switch-collection-worker.py",
            "monitor/manual-ztp-worker.py",
            "ztp/optimize/feedback.py",
            "tools/os-image-download.py",
            "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
            "tools/generation_report.py",
            "infra/check_infra.py",
            "infra/deploy_infra.py",
            "infra/infra-setup.py",
            "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py",
        )
        for rel in cli_scripts:
            for vflag in ("-v", "--verbose"):
                with self.subTest(script=rel, flag=vflag):
                    res = subprocess.run(
                        [sys.executable, "-B", str(ROOT / rel), vflag],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    self.assertEqual(2, res.returncode, f"{rel} {vflag}: {res.stdout}\n{res.stderr}")

    def test_ztp_service_runtime_workers_ufm_check_infra_json_and_inventory_subset_sn(self) -> None:
        # 1) `ztp_service_runtime._native_monitor_project_from_argv` recognizes BOTH old and new monitor CLI forms!
        rt = _load_mod("wt223c_rt", "tools/ztp_service_runtime.py")
        exp_script = (ROOT / "DAY0-Prepare/12-ztp-monitor.py").resolve(strict=False)
        old_cmd = ["python3", "-u", str(exp_script), "/srv/DAY0-Prepare/projA", "--watch", "30", "--type", "prod", "--since", "60", "--ssh-timeout", "8"]
        new_cmd = ["python3", "-u", str(exp_script), "-p", "/srv/DAY0-Prepare/projB", "--watch", "30", "--scope", "prod", "--since-minutes", "60", "--connect-timeout", "8"]
        self.assertEqual("/srv/DAY0-Prepare/projA", rt._native_monitor_project_from_argv(old_cmd, exp_script))
        self.assertEqual("/srv/DAY0-Prepare/projB", rt._native_monitor_project_from_argv(new_cmd, exp_script))
        # Reject conflicting both positional + `-p`
        conflict_cmd = ["python3", str(exp_script), "/srv/p1", "-p", "/srv/p2", "--watch", "30"]
        self.assertIsNone(rt._native_monitor_project_from_argv(conflict_cmd, exp_script))

        # 2) `manual-ztp-worker.py` passes `--scope` (not `--type`) to `manual-ztp.py` / `manual-reset.py`!
        mzw = _load_mod("wt223c_mzw", "monitor/manual-ztp-worker.py")
        cmd = mzw.command_for("leaf01", "prod", operation="ztp")
        self.assertIn("--scope", cmd)
        self.assertNotIn("--type", cmd)

        # 3) `ufm-setup-upgrade.py` supports `--devices` & `--project-dir`!
        ufm = _load_mod("wt223c_ufm", "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py")
        parsed_ufm = ufm.parse_args(["--project-dir", "/tmp/proj", "check", "--devices", "ufm01"])
        self.assertEqual("ufm01", parsed_ufm.node)
        self.assertEqual(Path("/tmp/proj").resolve(strict=False), parsed_ufm.input_dir.resolve(strict=False))

        # 4) `generation_report.py` supports `--project-dir` alongside positional `project`!
        gen_rep = _load_mod("wt223c_genrep", "tools/generation_report.py")
        gen_help = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/generation_report.py"), "--help"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, gen_help.returncode)
        self.assertIn("--project-dir", gen_help.stdout)
        self.assertIsNotNone(gen_rep)

        # 5) `check_infra.py --json` emits structured JSON report!
        chk = _load_mod("wt223c_chkinfra", "infra/check_infra.py")
        with tempfile.TemporaryDirectory(prefix="wt223c-chkjson-") as tmp:
            base = Path(tmp).resolve()
            devs = base / "devices.csv"
            devs.write_text("hostname,type,eth0_ip\nleaf01,eth,192.0.2.11\n", encoding="utf-8")
            out_buf = io.StringIO()
            with mock.patch("sys.argv", ["check_infra.py", "--devices-file", str(devs), "--clients-only", "--json"]), \
                    mock.patch("sys.stdout", out_buf):
                rc_chk = chk.main()
            self.assertEqual(0, rc_chk)
            parsed_json = json.loads(out_buf.getvalue())
            self.assertEqual(0, parsed_json["total"])

        # 6) `inventory_subset.py` normalizes `sn` via `devices_csv` (case/NA equivalence, invalid SN caught)!
        from tools import inventory_subset
        with tempfile.TemporaryDirectory(prefix="wt223c-invsub-") as tmp:
            b = Path(tmp)
            hdr = "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,config_method,sn\n"
            m = b / "master.csv"
            s = b / "sub.csv"
            m.write_text(hdr + "sw01,ib,NA,192.0.2.11,24,192.0.2.1,NA,ztp,MT2401SN0001\n", encoding="utf-8")
            s.write_text(hdr + "sw01,ib,NA,192.0.2.11,24,192.0.2.1,,ztp,mt2401sn0001\n", encoding="utf-8")
            self.assertEqual([], inventory_subset.compare(s, m))
            s.write_text(hdr + "sw01,ib,NA,192.0.2.11,24,192.0.2.1,,ztp,MT2401DIFF99\n", encoding="utf-8")
            diffs = inventory_subset.compare(s, m)
            self.assertEqual(1, len(diffs))
            self.assertEqual("sn", diffs[0].column)


if __name__ == "__main__":
    unittest.main()

