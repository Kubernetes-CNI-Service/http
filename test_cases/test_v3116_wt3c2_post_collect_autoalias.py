#!/usr/bin/env python3
"""WT-3C2 Direct, Workflow & Scenario Tests (v3.1.11 §5.2/§9.2/§10/§12, v3.1.12 §1.3, v3.1.15 BUG-05).

Covers:
1. `monitor/tools/alias_extractor.py` (`AUTOALIAS` per Owner `Y2`):
   - Deterministic alias extraction strictly from complete (non-partial) real ETH/IB collection snapshots
     via `ztp.tools.p2p_standardize` and `tools.device_identity` without `candidate -> verified` guessing.
   - Manual section bytes preserved 100% intact (`manual_sha256` unchanged) with manual-wins priority.
   - Zero disk writes when active key-value mappings are unchanged.
   - Zero background invocations of `b-xlsx_to_dot.py` or `p2p-to-validation.py`.
2. Completion Point B across `{ethernet,infiniband,nvlink}/monitor/post-collect.py`:
   - Per-network single-instance analysis lock coalescing pending triggers to newest qualified round
     (no FIFO backlog) plus post-unlock re-check across the unlock boundary so trailing triggers never drop.
   - Coherent Point B staging and atomic `latest-b.json` + `<stem>.b-receipt.json` publication under
     `<project>/99-output-monitor/<network>/<type>-status/` (`eth-status/`, `ib-status/`, `nvl-status/`,
     mode `0750`) with `tools/collection_archive.py` retention rotation.
   - IB `post-collect.py` invoking `<HTTP_ROOT>/infiniband/monitor/analyze-tool` with `.12 §1.3` flags
     (`--payload-json`, `--collected-epoch`, `--device-aliases`, `--location-json`) and publishing
     `"schema": "ib-post-collect-b-v1"`; preserving prior `latest-b.json` on payload failure (`ND-012-004`).
   - `location.json` SHA-256 validation (`read_location_json`): valid passed through, missing falls back
     to `"Core"` with summary log note, stale/mismatched SHA refused (`rc=2`).
   - ETH missing DOT or failed LLDP analysis still publishes qualified round device facts marked
     `verified_state="unverified"` without masquerading stale topology as current (`ND-011-007`);
     corrupt/unqualified archive fails closed (`rc=2`).
   - `BUG-05`: underscore UFM node names in `ARCHIVE_NAME` and explicit subprocess timeouts (`rc=2`).
   - New `nvlink/monitor/post-collect.py`: clean `--help` with zero side effects, Point B staging in
     `nvl-status/` (`0750`), `switch-status.py --type nvl`, `generate-monitor-html.py` refresh, and rotation.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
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
import unittest
from unittest import mock

import openpyxl
import xlsxwriter

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import device_identity  # noqa: E402
from ztp.tools import p2p_standardize  # noqa: E402


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _write_eth_info_text(
    hostname: str,
    peers: list[tuple[str, str, str, str]],
    *,
    health: str = "OK",
) -> str:
    """Build realistic `sw-info.sh` ETH switch output with fixed-width `nv show interface` table."""
    lines = [
        "====================================================",
        f"Device:       {hostname}",
        "Switch Type:  ETH (SN5600)",
        "Collect Time: 2026-12-17 02:00:00",
        "====================================================",
        "",
        "####################################################",
        "# Execute Command: nv show system health",
        "####################################################",
        f"System Status: {health}",
        "",
        "####################################################",
        "# Execute Command: nv show platform inventory",
        "####################################################",
        "Component  HW Version  Model    Serial        State  Type",
        "---------  ----------  -------  ------------  -----  ----",
        "PSU1       A3          PWR-01   SNPSU000001   ok     psu ",
        "FAN1       A1          FAN-01   SNFAN000001   ok     fan ",
        "",
        "####################################################",
        "# Execute Command: nv show platform environment temperature",
        "####################################################",
        "Sensor  Cur Temp  Crit Temp  Max Temp  Min Temp  State",
        "------  --------  ---------  --------  --------  -----",
        "ASIC    42.0      105.0      95.0      0.0       ok   ",
        "",
        "####################################################",
        "# Execute Command: nv show interface",
        "####################################################",
        (
            f"{'Interface':<12}  {'Admin Status':<12}  {'Oper Status':<11}  "
            f"{'Speed':<8}  {'MTU':<6}  {'Type':<8}  {'Remote Host':<28}  "
            f"{'Remote Port':<16}  {'Summary':<16}"
        ),
        (
            f"{'-' * 12}  {'-' * 12}  {'-' * 11}  "
            f"{'-' * 8}  {'-' * 6}  {'-' * 8}  {'-' * 28}  "
            f"{'-' * 16}  {'-' * 16}"
        ),
    ]
    for iface, oper, remote_host, remote_port in peers:
        lines.append(
            f"{iface:<12}  {'up':<12}  {oper:<11}  "
            f"{'400G':<8}  {'9216':<6}  {'swp':<8}  {remote_host:<28}  "
            f"{remote_port:<16}  {'':<16}"
        )
    lines.extend([
        "",
        "####################################################",
        "# Execute Command: uptime -p",
        "####################################################",
        "up 10 days, 2 hours",
        "",
        "====================================================",
        "# Collect complete",
        "====================================================",
    ])
    return "\n".join(lines) + "\n"


def _write_nvlink_info_text(hostname: str, *, health: str = "OK") -> str:
    return "\n".join([
        "====================================================",
        f"Device:       {hostname}",
        "Switch Type:  NVLINK (MNV3400)",
        "Collect Time: 2026-12-17 03:00:00",
        "====================================================",
        "",
        "####################################################",
        "# Execute Command: nv show system health",
        "####################################################",
        f"System Status: {health}",
        "",
        "####################################################",
        "# Execute Command: nv show platform inventory",
        "####################################################",
        "Component  HW Version  Model    Serial        State  Type",
        "---------  ----------  -------  ------------  -----  ----",
        "PSU1       A3          PWR-NV   SNNVPSU0001   ok     psu ",
        "FAN1       A1          FAN-NV   SNNVFAN0001   ok     fan ",
        "",
        "####################################################",
        "# Execute Command: nv show platform environment temperature",
        "####################################################",
        "Sensor  Cur Temp  Crit Temp  Max Temp  Min Temp  State",
        "------  --------  ---------  --------  --------  -----",
        "ASIC    45.0      105.0      95.0      0.0       ok   ",
        "",
        "####################################################",
        "# Execute Command: nv show interface",
        "####################################################",
        "Interface  Admin Status  Oper Status  Speed  MTU   Type  Remote Host  Remote Port  Summary",
        "---------  ------------  -----------  -----  ----  ----  -----------  -----------  -------",
        "acp1       up            up           800G   9216  nvl   tray01       gpu1         ok     ",
        "",
        "====================================================",
        "# Collect complete",
        "====================================================",
    ]) + "\n"


def _make_tar_gz(archive_path: Path, members: dict[str, bytes], *, mtime: int = 1797472800) -> Path:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz") as tf:
        for name, payload in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = mtime
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return archive_path


def _make_p2p_workbook(
    path: Path,
    *,
    eth_links: list[tuple[str, str, str, str]] | None = None,
    ib_links: list[tuple[str, str, str, str]] | None = None,
    basicdata_rows: list[tuple[str, str]] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    default_ws = wb.active
    created_any = False
    if eth_links:
        ws = default_ws if not created_any else wb.create_sheet("TAN-Links")
        ws.title = "TAN-Links"
        created_any = True
        ws.append(["Source", "", "Dest", ""])
        ws.append(["Name", "Port", "Name", "Port"])
        for row in eth_links:
            ws.append(list(row))
    if ib_links:
        ws = default_ws if not created_any else wb.create_sheet("CL links")
        ws.title = "CL links"
        created_any = True
        ws.append(["Name", "Port", "Name", "Port"])
        for row in ib_links:
            ws.append(list(row))
    if basicdata_rows is not None:
        ws = default_ws if not created_any else wb.create_sheet("BasicData")
        ws.title = "BasicData"
        created_any = True
        ws.append(["SU/POD", "Hostname"])
        for loc, dev in basicdata_rows:
            ws.append([loc, dev])
    if not created_any:
        default_ws.title = "TAN-Links"
        default_ws.append(["Name", "Port", "Name", "Port"])
    wb.save(path)
    wb.close()
    return path


def _make_ibdiagnet_tgz(path: Path, net_dump_lines: list[str]) -> Path:
    net_dump_bytes = ("\n".join(net_dump_lines) + "\n").encode("utf-8")
    return _make_tar_gz(path, {"ibdiagnet2/ibdiagnet2.net_dump": net_dump_bytes})


class AutoAliasExtractorDirectTests(unittest.TestCase):
    """Direct tests for `monitor/tools/alias_extractor.py` (`.11 §12`, Owner `Y2`)."""

    def setUp(self) -> None:
        tmp_base = Path(os.environ.get("TMPDIR", "/tmp"))
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3c2-autoalias-", dir=tmp_base)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_deterministic_eth_extraction_preserves_manual_bytes_and_zero_write_idempotency(self) -> None:
        from monitor.tools import alias_extractor

        project = self.root / "project"
        project.mkdir()
        p2p_path = _make_p2p_workbook(
            project / "site.xlsx",
            eth_links=[
                ("leaf01", "swp1", "gpu-node01", "eth0"),
                ("leaf01", "swp2", "gpu-node02", "eth0"),
                ("leaf01", "swp3", "gpu-node03", "eth0"),
            ],
        )
        (project / "p2p.xlsx").symlink_to(p2p_path.name)
        devices_csv = project / "02-devices_config.csv"
        devices_csv.write_text(
            "hostname,type,eth0_ip\nleaf01,eth,192.0.2.11\n",
            encoding="utf-8",
        )

        # Manual section includes UTF-8 BOM, comment, blank line, and explicit manual override for gpu-node03.
        manual_bytes = (
            b"\xef\xbb\xbf# Operator-curated aliases (do not touch!)\r\n"
            b"\r\n"
            b"P2P Device Name,Alias\r\n"
            b"gpu-node03,MANUAL-GPU-03\r\n"
        )
        aliases_file = project / "04-device-aliases.csv"
        aliases_file.write_bytes(manual_bytes)
        expected_manual_sha = _sha256_bytes(manual_bytes)

        # Complete non-partial ETH snapshot: sees SITE01-gpu-node01 and SITE01-gpu-node03; gpu-node02 uncollected.
        archive = _make_tar_gz(
            project / "99-output-monitor/ethernet/eth-info/20261217-0200-prod.tar.gz",
            {
                "collection.json": json.dumps({
                    "schema_version": 1,
                    "environment": "prod",
                    "collector": "cron.sh",
                    "collected_at": "2026-12-17T02:00:00+00:00",
                    "device_count": 1,
                }).encode("utf-8"),
                "leaf01.info": _write_eth_info_text(
                    "leaf01",
                    [
                        ("swp1", "up", "SITE01-gpu-node01", "eth0"),
                        ("swp2", "down", "", ""),
                        ("swp3", "up", "SITE01-gpu-node03", "eth0"),
                    ],
                ).encode("utf-8"),
            },
        )

        with mock.patch.object(
            subprocess, "run", side_effect=AssertionError("alias_extractor must never spawn converters")
        ), mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("alias_extractor must never spawn background jobs")
        ):
            res1 = alias_extractor.extract_auto_aliases(
                aliases_path=aliases_file,
                snapshot_path=archive,
                network="eth",
                p2p_path=project / "p2p.xlsx",
                devices_csv_path=devices_csv,
            )

        self.assertTrue(res1.updated)
        self.assertFalse(res1.skipped_partial)
        self.assertTrue(res1.all_verified)
        self.assertEqual((("gpu-node01", "SITE01-gpu-node01"),), res1.auto_pairs)

        written_bytes = aliases_file.read_bytes()
        self.assertTrue(
            written_bytes.startswith(manual_bytes),
            "manual prefix bytes before # --- AUTO-GENERATED-ALIASES --- must remain 100% intact",
        )
        parsed = device_identity.read_device_aliases(aliases_file, allow_missing=False)
        self.assertEqual(expected_manual_sha, parsed.manual_sha256)
        self.assertEqual((), parsed.diagnostics)
        # Manual wins on gpu-node03; gpu-node01 comes from auto; gpu-node02 was NOT guessed!
        self.assertEqual(frozenset({"manual-gpu-03"}), parsed.canonical_to_aliases.get("gpu-node03"))
        self.assertEqual(frozenset({"site01-gpu-node01"}), parsed.canonical_to_aliases.get("gpu-node01"))
        self.assertNotIn("gpu-node02", parsed.canonical_to_aliases)

        # Second run with identical key-value pairs -> ZERO disk writes!
        stat_before = aliases_file.stat()
        res2 = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=archive,
            network="eth",
            p2p_path=project / "p2p.xlsx",
            devices_csv_path=devices_csv,
        )
        stat_after = aliases_file.stat()
        self.assertFalse(res2.updated)
        self.assertEqual(
            (stat_before.st_ino, stat_before.st_mtime_ns, written_bytes),
            (stat_after.st_ino, stat_after.st_mtime_ns, aliases_file.read_bytes()),
        )

    def test_partial_snapshots_are_skipped_with_zero_writes(self) -> None:
        from monitor.tools import alias_extractor

        project = self.root / "project-partial"
        project.mkdir()
        p2p_path = _make_p2p_workbook(
            project / "site.xlsx",
            eth_links=[("leaf01", "swp1", "gpu-node01", "eth0")],
            ib_links=[("ib-leaf01", "sw1p1", "ib-srv01", "mlx5_0")],
        )
        aliases_file = project / "04-device-aliases.csv"

        # 1) Partial ETH archive (`failed_count: 1` in collection.json)
        partial_eth = _make_tar_gz(
            project / "20261217-0205-prod.tar.gz",
            {
                "collection.json": json.dumps({
                    "schema_version": 1,
                    "environment": "prod",
                    "device_count": 1,
                    "failed_count": 1,
                    "failed_devices": ["leaf02"],
                }).encode("utf-8"),
                "leaf01.info": _write_eth_info_text(
                    "leaf01", [("swp1", "up", "SITE01-gpu-node01", "eth0")]
                ).encode("utf-8"),
            },
        )
        eth_res = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=partial_eth,
            network="eth",
            p2p_path=p2p_path,
        )
        self.assertTrue(eth_res.skipped_partial)
        self.assertFalse(eth_res.updated)
        self.assertFalse(aliases_file.exists())

        # 2) Partial IB UFM archive (`rc=124` + timeout reason in `.done`)
        run_id = "20261217-0210-prod-0123456789abcdef"
        partial_ib = _make_ibdiagnet_tgz(
            project / f"{run_id}_ufm01_ibdiagnet2.tgz",
            [
                '"MF0;ib-leaf01:MQM9700/U1", Mellanox, 0x0200000000000001, LID 1',
                "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
                'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 100 : RS : NO-RTR : 0x0200000000000099 : 1 : 10 : "SITE01-ib-srv01 mlx5_0"',
            ],
        )
        partial_done = project / f"{run_id}_ufm01_ibdiagnet2.done"
        partial_done.write_text(
            f"result=ok\nkind=ibdiagnet\nrun_id={run_id}\nrc=124\n"
            "reason=ibdiagnet timed out after 900s; partial output\n",
            encoding="utf-8",
        )
        ib_res = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=partial_ib,
            done_path=partial_done,
            network="ib",
            p2p_path=p2p_path,
        )
        self.assertTrue(ib_res.skipped_partial)
        self.assertFalse(ib_res.updated)
        self.assertFalse(aliases_file.exists())

    def test_complete_ib_snapshot_preserves_other_network_auto_aliases_and_ignores_factory_hca(self) -> None:
        from monitor.tools import alias_extractor

        project = self.root / "project-dual"
        project.mkdir()
        p2p_path = _make_p2p_workbook(
            project / "dual.xlsx",
            eth_links=[("leaf01", "swp1", "gpu-node01", "eth0")],
            ib_links=[
                ("ib-leaf01", "sw1p1", "ib-srv01", "mlx5_0"),
                ("ib-leaf01", "sw1p2", "ib-srv02", "mlx5_0"),
            ],
        )
        aliases_file = project / "04-device-aliases.csv"

        eth_archive = _make_tar_gz(
            project / "20261217-0200-prod.tar.gz",
            {
                "leaf01.info": _write_eth_info_text(
                    "leaf01", [("swp1", "up", "SITE01-gpu-node01", "eth0")]
                ).encode("utf-8"),
            },
        )
        r_eth = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=eth_archive,
            network="eth",
            p2p_path=p2p_path,
        )
        self.assertTrue(r_eth.updated)

        run_id = "20261217-0215-prod-0123456789abcdef"
        ib_archive = _make_ibdiagnet_tgz(
            project / f"{run_id}_ufm_01_ibdiagnet2.tgz",
            [
                '"MF0;ib-leaf01:MQM9700/U1", Mellanox, 0x0200000000000001, LID 1',
                "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
                'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 100 : RS : NO-RTR : 0x0200000000000099 : 1 : 10 : "BJ01-POD2-ib-srv01 mlx5_0"',
                'sw1p2 : 2 : ACT : LINK UP : 5 : 4x : 100 : RS : NO-RTR : 0x0200000000000098 : 1 : 11 : "MT4131 ConnectX8   Mellanox Technologies"',
            ],
        )
        done_path = project / f"{run_id}_ufm_01_ibdiagnet2.done"
        done_path.write_text(
            f"result=ok\nkind=ibdiagnet\nrun_id={run_id}\nrc=0\nreason=\nhostname=ufm_01\n",
            encoding="utf-8",
        )
        r_ib = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=ib_archive,
            done_path=done_path,
            network="ib",
            p2p_path=p2p_path,
        )
        self.assertTrue(r_ib.updated)
        self.assertTrue(r_ib.all_verified)
        snap = device_identity.read_device_aliases(aliases_file, allow_missing=False)
        self.assertEqual((), snap.diagnostics)
        self.assertEqual(frozenset({"site01-gpu-node01"}), snap.canonical_to_aliases.get("gpu-node01"))
        self.assertEqual(frozenset({"bj01-pod2-ib-srv01"}), snap.canonical_to_aliases.get("ib-srv01"))
        self.assertNotIn("ib-srv02", snap.canonical_to_aliases)

    def test_ambiguous_prefix_match_refuses_guess_and_marks_all_verified_false(self) -> None:
        from monitor.tools import alias_extractor

        project = self.root / "project-ambig"
        project.mkdir()
        p2p_path = _make_p2p_workbook(
            project / "ambig.xlsx",
            eth_links=[
                ("leaf01", "swp1", "SITE01-srv-alpha01", "eth0"),
                ("leaf01", "swp2", "SITE02-srv-alpha01", "eth0"),
            ],
        )
        aliases_file = project / "04-device-aliases.csv"
        eth_archive = _make_tar_gz(
            project / "20261217-0220-prod.tar.gz",
            {
                "leaf01.info": _write_eth_info_text(
                    "leaf01", [("swp1", "up", "srv-alpha01", "eth0")]
                ).encode("utf-8"),
            },
        )
        res = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_file,
            snapshot_path=eth_archive,
            network="eth",
            p2p_path=p2p_path,
        )
        self.assertFalse(res.updated)
        self.assertFalse(res.all_verified)
        self.assertTrue(any("ambiguous" in d.casefold() for d in res.diagnostics), res.diagnostics)
        self.assertFalse(aliases_file.exists())


class CoalescingLockAndUnlockBoundaryTests(unittest.TestCase):
    """Scenario tests for single-instance lock & newest-wins coalescing (`ND-011-006`)."""

    def setUp(self) -> None:
        tmp_base = Path(os.environ.get("TMPDIR", "/tmp"))
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3c2-lock-", dir=tmp_base)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_coalesces_pending_rounds_to_newest_and_catches_trailing_trigger_across_unlock(self) -> None:
        import fcntl
        eth_post = _load_script_module(
            "wt3c2_eth_post_lock_test", ROOT / "ethernet/monitor/post-collect.py"
        )
        status_dir = self.root / "99-output-monitor/ethernet/eth-status"
        status_dir.mkdir(parents=True, mode=0o750)

        processed: list[str] = []

        # Hold .post-collect.lock externally to simulate delayed Round B1 running.
        lock_file = status_dir / ".post-collect.lock"
        held_fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(lambda: os.close(held_fd))
        fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        # While B1 holds the lock, enqueue A2, A3, and stale A0:
        # None may block; A3 must win over A2, and stale A0 must NOT overwrite A3!
        for round_key, archive_name in (
            ("20261217-0102", "20261217-0102-prod.tar.gz"),
            ("20261217-0103", "20261217-0103-prod.tar.gz"),
            ("20261217-0100", "20261217-0100-prod.tar.gz"),
        ):
            acquired = eth_post.submit_or_coalesce_round(
                status_dir,
                {
                    "round_key": round_key,
                    "archive": str(self.root / archive_name),
                    "environment": "prod",
                },
                runner=lambda payload: (processed.append(payload["round_key"]) or 0),
                spawn_background=False,
            )
            self.assertEqual(0, acquired)
        self.assertEqual([], processed, "while lock is held, pending triggers only coalesce")

        # Release B1's external lock and drain: ONLY A3 must run, PLUS inject A4 right
        # at the unlock boundary (after empty check, before flock(LOCK_UN)) to prove A4 is NOT lost!
        fcntl.flock(held_fd, fcntl.LOCK_UN)
        injected_trailing = {"done": False}

        def before_unlock_hook() -> None:
            if not injected_trailing["done"]:
                injected_trailing["done"] = True
                eth_post.write_pending_round(
                    status_dir,
                    {
                        "round_key": "20261217-0104",
                        "archive": str(self.root / "20261217-0104-prod.tar.gz"),
                        "environment": "prod",
                    },
                )

        rc = eth_post.drain_pending_rounds(
            status_dir,
            runner=lambda payload: (processed.append(payload["round_key"]) or 0),
            _before_unlock_hook=before_unlock_hook,
        )
        self.assertEqual(0, rc)
        self.assertEqual(
            ["20261217-0103", "20261217-0104"],
            processed,
            "A2/A0 coalesced into newest A3 (no FIFO backlog), and trailing A4 across unlock was caught!",
        )


class IbPostCollectPointBAndBug05Tests(unittest.TestCase):
    """Direct & workflow tests for `infiniband/monitor/post-collect.py` (`.12 §1.3`, `.11 §5.2`, `BUG-05`)."""

    V3112_FAKE_ANALYZER = r"""#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import sys

parser = argparse.ArgumentParser()
group = parser.add_mutually_exclusive_group(required=True)
group.add_argument("--ibdiagnet")
group.add_argument("--iblinkinfo")
parser.add_argument("--p2p", required=True)
parser.add_argument("--output", required=True)
parser.add_argument("--payload-json")
parser.add_argument("--collected-epoch", type=float)
parser.add_argument("--device-aliases")
parser.add_argument("--location-json")
parser.add_argument("--port-profiles")
args = parser.parse_args()

def ident(p):
    real = os.path.realpath(p)
    return {
        "path": os.path.abspath(p),
        "resolved_path": real,
        "kind": "file",
        "sha256": hashlib.sha256(open(real, "rb").read()).hexdigest(),
    }

actual = args.ibdiagnet or args.iblinkinfo
with open(os.environ["WT3C2_IB_ANALYZER_LOG"], "a", encoding="utf-8") as logf:
    logf.write(json.dumps({
        "argv": sys.argv[1:],
        "payload_json": args.payload_json,
        "collected_epoch": args.collected_epoch,
        "device_aliases": args.device_aliases,
        "location_json": args.location_json,
    }) + "\n")

mode = os.environ.get("WT3C2_IB_ANALYZER_MODE", "ok")
if mode == "rc1":
    sys.exit(1)

with open(args.output, "wb") as outf:
    outf.write(b"PK\x03\x04 synthetic ib report workbook")
prov = {
    "schema": "ib-report-provenance-v1",
    "report": ident(args.output),
    "cvt": ident(args.p2p),
    "actual": ident(actual),
}
with open(args.output + ".provenance.json", "w", encoding="utf-8") as pf:
    json.dump(prov, pf)

if args.payload_json:
    if mode == "missing_payload":
        pass
    elif mode == "nan_payload":
        with open(args.payload_json, "w", encoding="utf-8") as jf:
            jf.write('[{"circuit_id": "abc", "temp": NaN}]')
    elif mode == "dup_circuit":
        with open(args.payload_json, "w", encoding="utf-8") as jf:
            json.dump([
                {"circuit_id": "0" * 32, "status": "Pass"},
                {"circuit_id": "0" * 32, "status": "Fail"},
            ], jf)
    else:
        with open(args.payload_json, "w", encoding="utf-8") as jf:
            json.dump([
                {
                    "circuit_id": "a" * 32,
                    "protocol": "ib",
                    "status": "Pass",
                    "healthy": True,
                    "a_endpoint": {"node": "ib-leaf01", "port": "sw1p1", "last_update": args.collected_epoch},
                    "z_endpoint": {"node": "ib-srv01", "port": "mlx5_0", "last_update": args.collected_epoch},
                }
            ], jf)
"""

    def setUp(self) -> None:
        tmp_base = Path(os.environ.get("TMPDIR", "/tmp"))
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3c2-ibpost-", dir=tmp_base)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

        self.ib_mon = self.root / "infiniband/monitor"
        self.ib_mon.mkdir(parents=True)
        shutil.copy2(ROOT / "infiniband/monitor/post-collect.py", self.ib_mon / "post-collect.py")

        for rel in (
            "tools/device_identity.py",
            "tools/collection_archive.py",
            "tools/log_rotation.py",
            "tools/project_contract.py",
            "tools/project_pointer.py",
            "tools/p2p_project_rules.py",
            "ztp/tools/topology_rules.py",
            "ztp/tools/ib_topology_provenance.py",
            "ztp/tools/p2p_standardize.py",
            "monitor/tools/alias_extractor.py",
        ):
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        analyzer_target = self.root / "tools/ibdiagnet-analyze-tool/analyze.py"
        analyzer_target.parent.mkdir(parents=True, exist_ok=True)
        analyzer_target.write_text(self.V3112_FAKE_ANALYZER, encoding="utf-8")
        analyzer_target.chmod(0o755)
        (self.ib_mon / "analyze-tool").symlink_to("../../tools/ibdiagnet-analyze-tool/analyze.py")

        self.project = self.root / "DAY0-Prepare/site-ib"
        self.output_p2p = self.project / "99-output-p2p"
        self.ufm_dir = self.project / "99-output-monitor/infiniband/ufm-ibdiagnet"
        self.ib_status_dir = self.project / "99-output-monitor/infiniband/ib-status"
        self.output_p2p.mkdir(parents=True)
        self.ufm_dir.mkdir(parents=True)
        (self.ib_mon / "99-output-p2p").symlink_to(self.output_p2p)
        (self.ib_mon / "ufm-ibdiagnet").symlink_to(self.ufm_dir)

        self.p2p_real = _make_p2p_workbook(
            self.project / "fabric-main.xlsx",
            ib_links=[("ib-leaf01", "sw1p1", "ib-srv01", "mlx5_0")],
            basicdata_rows=[("SU2", "ib-leaf01")],
        )
        (self.project / "p2p.xlsx").symlink_to(self.p2p_real.name)
        self.cvt = self.output_p2p / "fabric-main-cvt.xlsx"
        self.cvt.write_bytes(b"PK\x03\x04 synthetic cvt")
        self.cvt_sidecar = Path(f"{self.cvt}.provenance.json")
        self.cvt_sidecar.write_text(
            json.dumps({
                "schema": "ib-cvt-provenance-v1",
                "cvt_sha256": _sha256_file(self.cvt),
            }),
            encoding="utf-8",
        )
        loc_payload = p2p_standardize.extract_basicdata_locations(self.p2p_real)
        self.loc_json = self.output_p2p / "fabric-main-location.json"
        p2p_standardize.write_location_json(self.loc_json, loc_payload)

        self.log_jsonl = self.root / "ib-analyzer-calls.jsonl"

    def _make_run_archive(self, run_id: str, node: str = "ufm_01") -> tuple[Path, Path]:
        archive = _make_ibdiagnet_tgz(
            self.ufm_dir / f"{run_id}_{node}_ibdiagnet2.tgz",
            [
                '"MF0;ib-leaf01:MQM9700/U1", Mellanox, 0x0200000000000001, LID 1',
                "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description",
                'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 100 : RS : NO-RTR : 0x0200000000000099 : 1 : 10 : "SITE01-ib-srv01 mlx5_0"',
            ],
        )
        done = self.ufm_dir / f"{run_id}_{node}_ibdiagnet2.done"
        done.write_text(
            f"result=ok\nkind=ibdiagnet\nrun_id={run_id}\nrc=0\nreason=\nhostname={node}.example.test\n",
            encoding="utf-8",
        )
        return archive, done

    def _run_ib_post(self, *extra_args: str, mode: str = "ok") -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "WT3C2_IB_ANALYZER_LOG": str(self.log_jsonl),
            "WT3C2_IB_ANALYZER_MODE": mode,
        }
        return subprocess.run(
            [sys.executable, "-B", str(self.ib_mon / "post-collect.py"), *extra_args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_ib_post_collect_publishes_ib_post_collect_b_v1_with_underscore_node_and_rotation(self) -> None:
        # Seed a yesterday dated receipt in ib-status to prove collection_archive.py rotation runs!
        self.ib_status_dir.mkdir(parents=True, mode=0o750)
        now_utc = datetime.now(timezone.utc)
        today_ymd = now_utc.strftime("%Y%m%d")
        yday = (now_utc - timedelta(days=1)).strftime("%Y%m%d")
        old_b_receipt = self.ib_status_dir / f"{yday}-0100-prod-0000000000000001_ufm_01.b-receipt.json"
        old_b_receipt.write_text('{"schema": "ib-post-collect-b-v1"}\n', encoding="utf-8")

        run_id = f"{today_ymd}-0200-prod-0123456789abcdef"
        expected_epoch = datetime.strptime(f"{today_ymd}-0200", "%Y%m%d-%H%M").replace(tzinfo=timezone.utc).timestamp()
        archive, done = self._make_run_archive(run_id, node="ufm_01")
        completed = self._run_ib_post("--archive", str(archive))
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)

        # Verify managed entrypoint `infiniband/monitor/analyze-tool` and `.12 §1.3` CLI flags!
        call = json.loads(self.log_jsonl.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(expected_epoch, call["collected_epoch"])
        self.assertEqual(str(self.loc_json.resolve()), call["location_json"])
        # Auto-alias extracted SITE01-ib-srv01 -> 04-device-aliases.csv created & passed!
        aliases_csv = self.project / "04-device-aliases.csv"
        self.assertTrue(aliases_csv.is_file())
        self.assertEqual(str(aliases_csv.resolve()), call["device_aliases"])

        # Verify ib-status mode 0750 and `latest-b.json` exact `.12 §1.3` schema!
        self.assertEqual(0o750, stat.S_IMODE(self.ib_status_dir.stat().st_mode))
        latest_b_path = self.ib_status_dir / "latest-b.json"
        self.assertTrue(latest_b_path.is_file())
        latest_b = json.loads(latest_b_path.read_text(encoding="utf-8"))
        self.assertEqual("ib-post-collect-b-v1", latest_b["schema"])
        self.assertEqual(_sha256_bytes(str(self.project.resolve()).encode("utf-8")), latest_b["project_key"])
        self.assertEqual("prod", latest_b["environment"])
        self.assertEqual(run_id, latest_b["run_id"])
        self.assertEqual("ufm_01", latest_b["node"])
        self.assertEqual("ibdiagnet", latest_b["kind"])
        self.assertFalse(latest_b["degraded"])
        self.assertEqual(expected_epoch, latest_b["collected_epoch"])
        self.assertEqual({"rc": "0", "reason": "", "hostname": "ufm_01.example.test"}, latest_b["collector"])
        self.assertEqual({"name": done.name, "sha256": _sha256_file(done)}, latest_b["done"])
        self.assertEqual(
            {"path": str(archive.resolve()), "name": archive.name, "sha256": _sha256_file(archive)},
            latest_b["input"],
        )
        self.assertEqual(
            {
                "path": str(self.cvt.resolve()),
                "name": self.cvt.name,
                "sha256": _sha256_file(self.cvt),
                "provenance_sha256": _sha256_file(self.cvt_sidecar),
            },
            latest_b["cvt"],
        )
        self.assertEqual(
            {
                "path": str(aliases_csv.resolve()),
                "sha256": _sha256_file(aliases_csv),
                "all_verified": True,
            },
            latest_b["aliases"],
        )
        payload_file = self.ib_status_dir / f"{run_id}_ufm_01-ib-cvt.json"
        self.assertTrue(payload_file.is_file())
        self.assertEqual(
            {
                "path": str(payload_file.resolve()),
                "name": payload_file.name,
                "sha256": _sha256_file(payload_file),
            },
            latest_b["payload"],
        )
        per_run_b = self.ib_status_dir / f"{run_id}_ufm_01.b-receipt.json"
        self.assertTrue(per_run_b.is_file())
        self.assertEqual(latest_b, json.loads(per_run_b.read_text(encoding="utf-8")))

        # Verify yesterday's dated file in ib-status was bundled by collection_archive.py!
        self.assertTrue((self.ib_status_dir / f"{yday}-daily.tar.gz").is_file())
        self.assertFalse(old_b_receipt.exists())

    def test_ib_payload_json_failures_preserve_prior_latest_b_json(self) -> None:
        """ND-012-004: payload missing, NaN, or duplicate circuit_id must fail closed and preserve old B-group."""
        r1, _ = self._make_run_archive("20261217-0200-prod-0000000000000001")
        ok = self._run_ib_post("--archive", str(r1), mode="ok")
        self.assertEqual(0, ok.returncode, ok.stdout + ok.stderr)
        latest_b_path = self.ib_status_dir / "latest-b.json"
        prior_bytes = latest_b_path.read_bytes()

        for idx, bad_mode in enumerate(("missing_payload", "nan_payload", "dup_circuit"), start=2):
            with self.subTest(bad_mode=bad_mode):
                bad_archive, _ = self._make_run_archive(f"20261217-020{idx}-prod-000000000000000{idx}")
                failed = self._run_ib_post("--archive", str(bad_archive), mode=bad_mode)
                self.assertEqual(2, failed.returncode, failed.stdout + failed.stderr)
                self.assertEqual(prior_bytes, latest_b_path.read_bytes())
                self.assertEqual([], list(self.ib_status_dir.glob("*.tmp")))

    def test_ib_location_json_missing_fallback_and_stale_sha_refusal(self) -> None:
        # 1) Missing location.json on legacy project -> fallback to Core with summary note, omits --location-json
        self.loc_json.unlink()
        r1, _ = self._make_run_archive("20261217-0210-prod-0000000000000010")
        ok = self._run_ib_post("--archive", str(r1))
        self.assertEqual(0, ok.returncode, ok.stdout + ok.stderr)
        self.assertIn("Core", ok.stdout)
        call = json.loads(self.log_jsonl.read_text(encoding="utf-8").splitlines()[-1])
        self.assertIsNone(call["location_json"])
        prior_b = (self.ib_status_dir / "latest-b.json").read_bytes()

        # 2) Stale/mismatched P2P SHA-256 in location.json -> MUST fail closed (`rc=2`)!
        p2p_standardize.write_location_json(
            self.loc_json,
            {
                "schema": p2p_standardize.LOCATION_JSON_SCHEMA,
                "schema_version": 1,
                "source_p2p": {"path": str(self.p2p_real), "sha256": "f" * 64},
                "sheet_name": "BasicData",
                "status": "loaded",
                "locations": {"ib-leaf01": "SU2"},
                "scoped_locations": {},
                "diagnostics": [],
            },
        )
        r2, _ = self._make_run_archive("20261217-0215-prod-0000000000000011")
        refused = self._run_ib_post("--archive", str(r2))
        self.assertEqual(2, refused.returncode, refused.stdout + refused.stderr)
        self.assertIn("location", (refused.stdout + refused.stderr).casefold())
        self.assertEqual(prior_b, (self.ib_status_dir / "latest-b.json").read_bytes())

    def test_ib_subprocess_timeout_is_caught_cleanly_with_rc_2(self) -> None:
        ib_post = _load_script_module("wt3c2_ib_timeout_mod", self.ib_mon / "post-collect.py")
        r1, _ = self._make_run_archive("20261217-0220-prod-0000000000000020")
        buf = io.StringIO()
        with mock.patch.object(
            ib_post.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["analyze-tool"], timeout=600),
        ), mock.patch("sys.stdout", buf):
            rc = ib_post.main(["--archive", str(r1)])
        self.assertEqual(2, rc)
        self.assertIn("timed out", buf.getvalue().casefold())


class EthPostCollectUnverifiedAndDualOutputWorkflowTests(unittest.TestCase):
    """Workflow tests for `ethernet/monitor/post-collect.py` (`ND-011-007`, `ND-011-008`, `BUG-05`)."""

    def setUp(self) -> None:
        tmp_base = Path(os.environ.get("TMPDIR", "/tmp"))
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3c2-ethpost-", dir=tmp_base)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

        # Stage real production tree slice (real post-collect, real analyze_lldp, real build_report,
        # real switch-status, real generate-monitor-html, real alias_extractor, real collection_archive).
        for rel in (
            "ethernet/monitor/post-collect.py",
            "tools/lldp-analyze-tool/analyze_lldp.py",
            "tools/lldp-analyze-tool/build_report.py",
            "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
            "monitor/generate-monitor-html.py",
            "monitor/templates/monitor_app.js",
            "monitor/templates/monitor_shell.html",
            "monitor/templates/monitor_styles.css",
            "monitor/templates/topology_viewer.html",
            "monitor/issue-tracker/switch-status.py",
            "monitor/tools/dot_to_html.py",
            "monitor/tools/domain_bundle_store.py",
            "monitor/tools/health_classifier.py",
            "monitor/tools/nvue_json_normalizer.py",
            "monitor/tools/legacy_projection_adapter.py",
            "monitor/tools/link_id_ledger.py",
            "monitor/tools/switch_status_xlsx.py",
            "monitor/tools/alias_extractor.py",
            "monitor/tools/issue_tracker_activity_source.py",
            "ztp/tools/dynamic_air_inventory.py",
            "ztp/tools/config_sync_authority.py",
            "ztp/tools/topology_rules.py",
            "ztp/tools/ib_topology_provenance.py",
            "ztp/tools/p2p_standardize.py",
            "tools/project_contract.py",
            "tools/project_pointer.py",
            "tools/p2p_project_rules.py",
            "tools/device_identity.py",
            "tools/exec_trace.py",
            "tools/log_rotation.py",
            "tools/deployment_lock.py",
            "tools/ztp_service_runtime.py",
            "tools/collection_archive.py",
            "tools/operator_identity.py",
            "tools/cli_args.py",
            "tools/devices_csv.py",
            "tools/project_loader.py",
            "tools/topology_miswire_attribution.py",
        ):
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        (self.root / "ethernet/monitor/analyze-tool").symlink_to(
            "../../tools/lldp-analyze-tool/analyze_lldp.py"
        )

        self.project = self.root / "DAY0-Prepare/site-eth"
        self.output_p2p = self.project / "99-output-p2p"
        self.eth_info_dir = self.project / "99-output-monitor/ethernet/eth-info"
        self.eth_status_dir = self.project / "99-output-monitor/ethernet/eth-status"
        (self.project / "p2p-rules").mkdir(parents=True)
        self.output_p2p.mkdir(parents=True)
        self.eth_info_dir.mkdir(parents=True)

        (self.root / "DAY0-Prepare/activate-project").symlink_to(self.project.name)
        (self.project / "01-global.yaml").write_text("common:\n  mgmt: {}\n", encoding="utf-8")
        (self.project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip\n"
            "leaf01,eth,tan-leaf,192.0.2.11\n"
            "leaf02,eth,tan-leaf,192.0.2.12\n",
            encoding="utf-8",
        )
        (self.project / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n", encoding="utf-8"
        )
        p2p_book = _make_p2p_workbook(
            self.project / "eth-plan.xlsx",
            eth_links=[("leaf01", "swp1", "leaf02", "swp1")],
            basicdata_rows=[("SU1", "leaf01"), ("SU1", "leaf02")],
        )
        (self.project / "p2p.xlsx").symlink_to(p2p_book.name)
        loc_payload = p2p_standardize.extract_basicdata_locations(p2p_book)
        self.loc_json = self.output_p2p / "eth-plan-location.json"
        p2p_standardize.write_location_json(self.loc_json, loc_payload)

        # Setup-style links in monitor/ and ethernet/monitor/ and cumulus P2P
        (self.root / "monitor/01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
        (self.root / "monitor/02-devices_config.csv").symlink_to(
            "../DAY0-Prepare/activate-project/02-devices_config.csv"
        )
        (self.root / "monitor/99-output-p2p").symlink_to("../DAY0-Prepare/activate-project/99-output-p2p")
        (self.root / "monitor/99-output-monitor").symlink_to(
            "../DAY0-Prepare/activate-project/99-output-monitor"
        )
        (self.root / "monitor/ethernet").symlink_to(
            "../DAY0-Prepare/activate-project/99-output-monitor/ethernet"
        )
        (self.root / "ethernet/monitor/99-output-p2p").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-p2p"
        )
        (self.root / "ethernet/monitor/eth-info").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/ethernet/eth-info"
        )
        (self.root / "ethernet/monitor/eth-status").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/ethernet/eth-status"
        )
        (self.root / "ethernet/monitor/04-device-aliases.csv").symlink_to(
            "../../DAY0-Prepare/activate-project/04-device-aliases.csv"
        )
        cumulus_p2p = self.root / "ztp/config/cumulus/template/P2P"
        cumulus_p2p.mkdir(parents=True)
        (cumulus_p2p / "01-inventory.log").symlink_to(
            "../../../../../DAY0-Prepare/activate-project/p2p-rules/01-inventory.log"
        )

    def _make_eth_archive(self, stem: str, *, collected_at: str = "2026-12-17T02:00:00+00:00") -> Path:
        return _make_tar_gz(
            self.eth_info_dir / f"{stem}.tar.gz",
            {
                "collection.json": json.dumps({
                    "schema_version": 1,
                    "environment": "prod",
                    "collector": "cron.sh",
                    "collected_at": collected_at,
                    "device_count": 2,
                }).encode("utf-8"),
                "leaf01.info": _write_eth_info_text(
                    "leaf01", [("swp1", "up", "leaf02", "swp1")]
                ).encode("utf-8"),
                "leaf02.info": _write_eth_info_text(
                    "leaf02", [("swp1", "up", "leaf01", "swp1")]
                ).encode("utf-8"),
            },
        )

    def _run_eth_post(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(self.root / "ethernet/monitor/post-collect.py"), *args],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def test_eth_missing_dot_publishes_unverified_device_facts_and_corrupt_archive_fails(self) -> None:
        """ND-011-007: missing DOT publishes unverified round facts & refreshes HTML without claiming old report."""
        stale_report = self.output_p2p / "20260101-0000-prod-ethernet-topology-validation.xlsx"
        stale_bytes = b"PK\x03\x04 old stale report"
        stale_report.write_bytes(stale_bytes)

        archive = self._make_eth_archive("20261217-0200-prod")
        # Pass --no-p2p-convert so generate-monitor-html does not synthesize a new DOT on the fly.
        res = self._run_eth_post("--archive", str(archive), "--environment", "prod", "--no-p2p-convert")
        self.assertEqual(0, res.returncode, res.stdout + res.stderr)

        self.assertEqual(0o750, stat.S_IMODE(self.eth_status_dir.stat().st_mode))
        latest_b = json.loads((self.eth_status_dir / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual("eth-post-collect-b-v1", latest_b["schema"])
        self.assertEqual("unverified", latest_b["verified_state"])
        self.assertFalse(latest_b["topology_verified"])
        self.assertIsNone(latest_b["report"], "stale report must never masquerade as current round")
        self.assertIsNone(latest_b["payload"])
        self.assertEqual(["leaf01", "leaf02"], latest_b["devices"])
        self.assertEqual(stale_bytes, stale_report.read_bytes())

        html_path = self.root / "monitor/monitor.html"
        self.assertTrue(html_path.is_file())
        html_text = html_path.read_text(encoding="utf-8")
        self.assertIn("leaf01", html_text)
        self.assertIn("leaf02", html_text)

        # Corrupt archive arm of ND-011-007: must fail closed (`rc=2`) and preserve `latest-b.json`!
        prior_b_bytes = (self.eth_status_dir / "latest-b.json").read_bytes()
        corrupt = self.eth_info_dir / "20261217-0205-prod.tar.gz"
        corrupt.write_bytes(b"corrupt truncated bytes")
        bad = self._run_eth_post("--archive", str(corrupt), "--environment", "prod", "--no-p2p-convert")
        self.assertEqual(2, bad.returncode, bad.stdout + bad.stderr)
        self.assertEqual(prior_b_bytes, (self.eth_status_dir / "latest-b.json").read_bytes())

    def test_eth_dual_output_single_analysis_and_dedup_key_advances_on_new_round(self) -> None:
        """ND-011-008: single LLDP analysis emits both XLSX and wire eth-lldpq.json; t2 advances timestamp."""
        dot_path = self.output_p2p / "eth-plan-lldpq.dot"
        dot_path.write_text('"leaf01":"swp1" -- "leaf02":"swp1"\n', encoding="utf-8")

        a1 = self._make_eth_archive("20261217-0210-prod", collected_at="2026-12-17T02:10:00+00:00")
        r1 = self._run_eth_post("--archive", str(a1), "--environment", "prod", "--no-p2p-convert")
        self.assertEqual(0, r1.returncode, r1.stdout + r1.stderr)
        b1 = json.loads((self.eth_status_dir / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual("verified", b1["verified_state"])
        self.assertTrue(b1["topology_verified"])
        self.assertIsNotNone(b1["report"])
        self.assertIsNotNone(b1["payload"])

        wire1 = json.loads(Path(b1["payload"]["path"]).read_text(encoding="utf-8"))
        self.assertEqual("lldp_results", wire1["domain"])
        self.assertEqual(1, wire1["row_count"])
        self.assertNotIn("SU/POD", wire1["rows"][0])
        self.assertNotIn("Expected_DstDevice_Alias", wire1["rows"][0])
        self.assertEqual("SUCCESS", wire1["rows"][0]["status"])

        # Round t2 with identical link content -> new archive SHA & advanced timestamp!
        a2 = self._make_eth_archive("20261217-0220-prod", collected_at="2026-12-17T02:20:00+00:00")
        r2 = self._run_eth_post("--archive", str(a2), "--environment", "prod", "--no-p2p-convert")
        self.assertEqual(0, r2.returncode, r2.stdout + r2.stderr)
        b2 = json.loads((self.eth_status_dir / "latest-b.json").read_text(encoding="utf-8"))
        wire2 = json.loads(Path(b2["payload"]["path"]).read_text(encoding="utf-8"))
        self.assertGreater(wire2["generated_at"], wire1["generated_at"])
        self.assertNotEqual(b1["dedup_key"], b2["dedup_key"])

        # Repeating exact same t2 archive -> identical dedup_key tuple!
        r2_repeat = self._run_eth_post("--archive", str(a2), "--environment", "prod", "--no-p2p-convert")
        self.assertEqual(0, r2_repeat.returncode, r2_repeat.stdout + r2_repeat.stderr)
        b2_repeat = json.loads((self.eth_status_dir / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual(b2["dedup_key"], b2_repeat["dedup_key"])


class NvlinkPostCollectWorkflowTests(unittest.TestCase):
    """Direct & workflow tests for `nvlink/monitor/post-collect.py`."""

    def setUp(self) -> None:
        tmp_base = Path(os.environ.get("TMPDIR", "/tmp"))
        self._tmp = tempfile.TemporaryDirectory(prefix="wt3c2-nvlpost-", dir=tmp_base)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_nvlink_help_exits_zero_without_side_effects(self) -> None:
        empty_cwd = self.root / "clean-cwd"
        empty_cwd.mkdir(mode=0o700)
        res = subprocess.run(
            [sys.executable, "-B", str(ROOT / "nvlink/monitor/post-collect.py"), "--help"],
            cwd=empty_cwd,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, res.returncode, res.stderr)
        self.assertIn("usage:", res.stdout.casefold())
        self.assertEqual([], list(empty_cwd.iterdir()))

    def test_nvlink_post_collect_publishes_nvl_status_runs_switch_status_page_and_rotation(self) -> None:
        for rel in (
            "nvlink/monitor/post-collect.py",
            "monitor/generate-monitor-html.py",
            "monitor/templates/monitor_app.js",
            "monitor/templates/monitor_shell.html",
            "monitor/templates/monitor_styles.css",
            "monitor/templates/topology_viewer.html",
            "monitor/issue-tracker/switch-status.py",
            "monitor/tools/dot_to_html.py",
            "monitor/tools/domain_bundle_store.py",
            "monitor/tools/health_classifier.py",
            "monitor/tools/nvue_json_normalizer.py",
            "monitor/tools/legacy_projection_adapter.py",
            "monitor/tools/link_id_ledger.py",
            "monitor/tools/switch_status_xlsx.py",
            "ztp/tools/dynamic_air_inventory.py",
            "ztp/tools/config_sync_authority.py",
            "ztp/tools/topology_rules.py",
            "ztp/tools/ib_topology_provenance.py",
            "tools/project_contract.py",
            "tools/project_pointer.py",
            "tools/device_identity.py",
            "tools/exec_trace.py",
            "tools/log_rotation.py",
            "tools/deployment_lock.py",
            "tools/ztp_service_runtime.py",
            "tools/collection_archive.py",
            "tools/operator_identity.py",
            "tools/cli_args.py",
            "tools/devices_csv.py",
            "tools/project_loader.py",
            "tools/topology_miswire_attribution.py",
        ):
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        project = self.root / "DAY0-Prepare/site-nvl"
        nvsw_info_dir = project / "99-output-monitor/nvlink/nvsw-info"
        nvsw_link_dir = project / "99-output-monitor/nvlink/nvsw-link"
        nvl_status_dir = project / "99-output-monitor/nvlink/nvl-status"
        output_p2p = project / "99-output-p2p"
        nvsw_info_dir.mkdir(parents=True)
        nvsw_link_dir.mkdir(parents=True)
        nvl_status_dir.mkdir(parents=True, mode=0o750)
        output_p2p.mkdir(parents=True)

        (self.root / "DAY0-Prepare/activate-project").symlink_to(project.name)
        (project / "01-global.yaml").write_text("common:\n  mgmt: {}\n", encoding="utf-8")
        (project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip\n"
            "pod1-nvsw01,nvl,NA,192.0.2.51\n"
            "pod1-nvsw02,nvl,NA,192.0.2.52\n",
            encoding="utf-8",
        )

        (self.root / "monitor/01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
        (self.root / "monitor/02-devices_config.csv").symlink_to(
            "../DAY0-Prepare/activate-project/02-devices_config.csv"
        )
        (self.root / "monitor/99-output-p2p").symlink_to("../DAY0-Prepare/activate-project/99-output-p2p")
        (self.root / "monitor/99-output-monitor").symlink_to(
            "../DAY0-Prepare/activate-project/99-output-monitor"
        )
        (self.root / "monitor/nvlink").symlink_to(
            "../DAY0-Prepare/activate-project/99-output-monitor/nvlink"
        )
        (self.root / "nvlink/monitor/99-output-p2p").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-p2p"
        )
        (self.root / "nvlink/monitor/nvsw-info").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/nvlink/nvsw-info"
        )
        (self.root / "nvlink/monitor/nvsw-link").symlink_to(
            "../../DAY0-Prepare/activate-project/99-output-monitor/nvlink/nvsw-link"
        )

        # Yesterday dated receipt in nvl-status to test collection_archive.py rotation
        now_utc = datetime.now(timezone.utc)
        today_ymd = now_utc.strftime("%Y%m%d")
        yday = (now_utc - timedelta(days=1)).strftime("%Y%m%d")
        old_nvl_receipt = nvl_status_dir / f"{yday}-0100.b-receipt.json"
        old_nvl_receipt.write_text('{"schema": "nvl-post-collect-b-v1"}\n', encoding="utf-8")

        # Today's NVLink archive (pod1-nvsw01 healthy, pod1-nvsw02 PSU fail so switch-status emits a row!)
        bad_nvsw02 = _write_nvlink_info_text("pod1-nvsw02").replace(
            "PSU1       A3          PWR-NV   SNNVPSU0001   ok     psu ",
            "PSU1       A3          PWR-NV   SNNVPSU0001   fail   psu ",
        )
        info_archive = _make_tar_gz(
            nvsw_info_dir / f"{today_ymd}-0300.tar.gz",
            {
                "pod1-nvsw01.info": _write_nvlink_info_text("pod1-nvsw01").encode("utf-8"),
                "pod1-nvsw02.info": bad_nvsw02.encode("utf-8"),
            },
        )
        link_csv = nvsw_link_dir / f"{today_ymd}-0300.csv"
        link_csv.write_text("Device,Port,Peer,PeerPort\npod1-nvsw01,acp1,tray01,gpu1\n", encoding="utf-8")

        completed = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "nvlink/monitor/post-collect.py"),
                "--archive",
                str(info_archive),
                "--link-csv",
                str(link_csv),
                "--no-p2p-convert",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertEqual(0o750, stat.S_IMODE(nvl_status_dir.stat().st_mode))

        latest_b = json.loads((nvl_status_dir / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual("nvl-post-collect-b-v1", latest_b["schema"])
        self.assertEqual(["pod1-nvsw01", "pod1-nvsw02"], latest_b["devices"])
        self.assertEqual(2, latest_b["device_count"])
        self.assertIsNotNone(latest_b["switch_status"])

        sw_status_file = project / "99-output-monitor/nvlink/issue-tracker/nvl-switch-status.json"
        self.assertTrue(sw_status_file.is_file())
        sw_doc = json.loads(sw_status_file.read_text(encoding="utf-8"))
        self.assertEqual(1, sw_doc["with_problems"])
        self.assertEqual(1, len(sw_doc["rows"]))
        self.assertEqual("pod1-nvsw02", sw_doc["rows"][0]["Host Name"])

        self.assertTrue((self.root / "monitor/monitor.html").is_file())
        self.assertTrue((nvl_status_dir / f"{yday}-daily.tar.gz").is_file())
        self.assertFalse(old_nvl_receipt.exists())

        # Corrupt NVLink archive must fail closed (rc=2) and preserve prior latest-b.json!
        prior_b_bytes = (nvl_status_dir / "latest-b.json").read_bytes()
        corrupt_archive = nvsw_info_dir / "20261217-0305.tar.gz"
        corrupt_archive.write_bytes(b"corrupt truncated nvlink archive")
        bad_res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.root / "nvlink/monitor/post-collect.py"),
                "--archive",
                str(corrupt_archive),
                "--no-p2p-convert",
            ],
            cwd=self.root,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(2, bad_res.returncode, bad_res.stdout + bad_res.stderr)
        self.assertEqual(prior_b_bytes, (nvl_status_dir / "latest-b.json").read_bytes())

    def test_eth_and_nvlink_subprocess_timeouts_are_caught_cleanly_with_rc_2(self) -> None:
        eth_post = _load_script_module("wt3c2_eth_timeout_mod", ROOT / "ethernet/monitor/post-collect.py")
        nvl_post = _load_script_module("wt3c2_nvl_timeout_mod", ROOT / "nvlink/monitor/post-collect.py")

        nvl_proj = self.root / "nvl-timeout-proj"
        (nvl_proj / "99-output-monitor/nvlink/nvsw-info").mkdir(parents=True)
        nvl_archive = _make_tar_gz(
            nvl_proj / "99-output-monitor/nvlink/nvsw-info/20261217-0310.tar.gz",
            {"pod1-nvsw01.info": _write_nvlink_info_text("pod1-nvsw01").encode("utf-8")},
        )
        fake_html = self.root / "fake-generate-html.py"
        fake_html.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        buf = io.StringIO()
        with mock.patch.object(nvl_post, "OUTPUT_DIR", nvl_proj / "99-output-p2p"), mock.patch.object(
            nvl_post, "STATUS_LINK", nvl_proj / "99-output-monitor/nvlink/nvsw-status"
        ), mock.patch.object(
            nvl_post, "NVSW_STATUS_LINK", nvl_proj / "99-output-monitor/nvlink/nvsw-status"
        ), mock.patch.object(
            nvl_post, "LEGACY_STATUS_LINK", nvl_proj / "99-output-monitor/nvlink/nvl-status"
        ), mock.patch.object(nvl_post, "HTML_GENERATOR", fake_html), mock.patch.object(
            nvl_post.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["generate-monitor-html.py"], timeout=600),
        ), mock.patch("sys.stdout", buf):
            rc_nvl = nvl_post.main(["--archive", str(nvl_archive), "--project-dir", str(nvl_proj)])
        self.assertEqual(2, rc_nvl)
        self.assertIn("timed out", buf.getvalue().casefold())

        eth_out = self.root / "eth-p2p"
        eth_out.mkdir()
        (eth_out / "plan-lldpq.dot").write_text('"leaf01":"swp1" -- "leaf02":"swp1"\n', encoding="utf-8")
        fake_analyzer = self.root / "fake-analyze.py"
        fake_analyzer.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        eth_bad = self.root / "20261217-0315-prod.tar.gz"
        eth_bad.write_bytes(b"synthetic")
        buf_eth = io.StringIO()
        with mock.patch.object(eth_post, "OUTPUT_DIR", eth_out), mock.patch.object(
            eth_post, "ANALYZER", fake_analyzer
        ), mock.patch.object(
            eth_post, "HTML_GENERATOR", fake_html
        ), mock.patch.object(
            eth_post.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["analyze-tool"], timeout=600),
        ), mock.patch("sys.stdout", buf_eth):
            rc_eth = eth_post.main(["--archive", str(eth_bad), "--environment", "prod"])
        self.assertEqual(2, rc_eth)
        self.assertIn("timed out", buf_eth.getvalue().casefold())


if __name__ == "__main__":
    unittest.main()
