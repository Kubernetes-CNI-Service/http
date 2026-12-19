#!/usr/bin/env python3
"""v3.1.16 WT-2B2 direct and workflow contracts.

Covers:
- .13 §4.2 Risk D: explicit snapshot binding of 90-c2 generated directories
  in DAY0-Prepare/11-load.py (never guessing by st_mtime_ns).
- .13 §4.2 I-021/F12 & .11 §8.1: p2p/ source binding, sync-code selected P2P
  original-byte staging & receipt commit, tar-for-upload --p2p-file hint, and
  retirement of obsolete ib-tool-Jie exclude in sync-code.py.
- .14 §5 C130: fchmod before fsync on all 5 remaining 11-load.py writers.
- .14 §6.1 F25: exact 1-based physical CSV start line numbers in load_device_types.
- .14 §6.3 Risk B: --checksum on project and project-links rsync jobs in sync-code.py.
- .15 §6.2 C179: whois closure across dependencies.json, infra-setup, and offline packagers.
- .15 §6.2 C180: O_NONBLOCK FIFO protection and 0600->0644 public-key mode convergence.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]
LOAD_PATH = ROOT / "DAY0-Prepare/11-load.py"
SYNC_PATH = ROOT / "tools/sync-code.py"
UPLOAD_PATH = ROOT / "tools/tar-for-upload.py"
PKG_SHARED_PATH = ROOT / "tools/package-shared-artifacts.py"
DEPLOY_SHARED_PATH = ROOT / "tools/deploy-shared-artifacts.py"
INFRA_SETUP_PY_PATH = ROOT / "infra/infra-setup.py"
DEPS_SCRIPT_PATH = ROOT / "infra/deps.py"
DEPS_TABLE_PATH = ROOT / "infra/dependencies.json"
SSH_KEYS_PATH = ROOT / "tools/ssh_key_preparation.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


LOAD = _load_module("wt2b2_load", LOAD_PATH)
INFRA_SETUP = _load_module("wt2b2_infra_setup", INFRA_SETUP_PY_PATH)
SSH_KEYS = _load_module("wt2b2_ssh_keys", SSH_KEYS_PATH)


def _public_key_line(seed: int, comment: str = "operator@desk.example") -> bytes:
    def field(raw: bytes) -> bytes:
        return struct.pack(">I", len(raw)) + raw

    blob = field(b"ssh-ed25519") + field(bytes([seed]) * 32)
    encoded = base64.b64encode(blob)
    return b"ssh-ed25519 " + encoded + b" " + comment.encode("ascii") + b"\n"


def _write_xlsx(path: Path, *, media_bytes: bytes | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", "<workbook/>")
        if media_bytes is not None:
            archive.writestr("xl/media/image1.png", media_bytes)
    return path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RiskDExplicitGeneratedDirectoryTests(unittest.TestCase):
    """Verify Risk D: 11-load binds exact 90-c2 output directories without mtime guessing."""

    def test_newest_directory_ignores_future_mtime_historical_dirs(self) -> None:
        pattern = re.compile(r"\d{8}_\d{6}")
        with tempfile.TemporaryDirectory(prefix="wt2b2-riskd-direct-") as tmp:
            root = Path(tmp).resolve()
            stale_future = root / "20991231_235959"
            stale_future.mkdir()
            future_ns = 4_102_444_799_000_000_000
            os.utime(stale_future, ns=(future_ns, future_ns))

            before = LOAD._snapshot_generated_directories(root, pattern)
            self.assertIn("20991231_235959", before)

            created = root / "20261217_120000"
            created.mkdir()
            older_ns = 1_700_000_000_000_000_000
            os.utime(created, ns=(older_ns, older_ns))

            # Symlinks matching the timestamp pattern must never be treated as output dirs.
            outside = root / "outside-dir"
            outside.mkdir()
            (root / "20261217_130000").symlink_to(outside)

            selected = LOAD.newest_directory(root, pattern, before_entries=before)
            self.assertEqual(created, selected)

    def test_newest_directory_rejects_zero_or_multiple_new_directories(self) -> None:
        pattern = re.compile(r"\d{8}_\d{6}")
        with tempfile.TemporaryDirectory(prefix="wt2b2-riskd-bounds-") as tmp:
            root = Path(tmp).resolve()
            existing = root / "20261216_090000"
            existing.mkdir()
            before = LOAD._snapshot_generated_directories(root, pattern)

            # 0 newly created directories -> None (caller raises LoadError).
            self.assertIsNone(
                LOAD.newest_directory(root, pattern, before_entries=before)
            )

            # 2 newly created directories -> fail closed with LoadError.
            first = root / "20261217_100000"
            second = root / "20261217_100001"
            first.mkdir()
            second.mkdir()
            with self.assertRaisesRegex(LOAD.LoadError, "多个候选输出目录"):
                LOAD.newest_directory(root, pattern, before_entries=before)

            # Replacing an existing directory name with a fresh inode is recognized.
            second.rmdir()
            first.rmdir()
            shutil.rmtree(existing)
            existing.mkdir()
            self.assertEqual(
                existing,
                LOAD.newest_directory(root, pattern, before_entries=before),
            )

    def test_generate_configs_binds_created_eth_and_nvos_dirs_and_forwards_derived_csv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2b2-riskd-workflow-") as tmp:
            root = Path(tmp).resolve()
            ztp = root / "ztp"
            eth_out = ztp / "config/cumulus/template/99-output"
            nvos_out = ztp / "config/nvos/template/99-output-ib_nvl"
            dhcp_dir = ztp / "config/isc-dhcp-server"
            cumulus_p2p = ztp / "config/cumulus/template/P2P"
            nvos_p2p = ztp / "config/nvos/template/P2P"
            for directory in (eth_out, nvos_out, dhcp_dir, cumulus_p2p, nvos_p2p):
                directory.mkdir(parents=True, exist_ok=True)

            # Plant historical directories with year-2099 mtime that old max(st_mtime_ns) would pick.
            future_ns = 4_102_444_799_000_000_000
            stale_eth = eth_out / "20991231_235959"
            stale_eth.mkdir()
            stale_eth_ver = eth_out / f".20991231_235959_with_desc.version.{'f' * 32}"
            stale_eth_ver.mkdir()
            (eth_out / "20991231_235959_with_desc_current").symlink_to(stale_eth_ver.name)
            os.utime(stale_eth, ns=(future_ns, future_ns))

            for suffix in ("ib", "nvl"):
                stale_nvos = nvos_out / f"20991231_235959-{suffix}"
                stale_nvos.mkdir()
                os.utime(stale_nvos, ns=(future_ns, future_ns))

            # Set up AIR p2p-air.json + customer CSV so derived --csv forwarding is exercised.
            project = root / "project"
            project.mkdir()
            customer_csv = project / "02-devices_config.csv"
            csv_bytes = (
                "hostname,sn,eth0_mac,eth1_mac,eth0_ip,netmask,gateway,type,template,"
                "uplinks,downlinks,vrr_mac,config_method\n"
                "leaf01,NA,02:00:00:10:00:01,02:00:00:10:00:02,192.0.2.11,255.255.255.0,"
                "192.0.2.1,eth,leaf.j2,NA,NA,NA,ztp\n"
            ).encode("utf-8")
            customer_csv.write_bytes(csv_bytes)
            (dhcp_dir / "02-devices_config.csv").symlink_to(customer_csv)
            (dhcp_dir / "p2p-air.json").write_text('{"nodes":{}}\n', encoding="utf-8")
            private_inv_dir = project / ".load-inventory-test"
            private_inv_dir.mkdir(mode=0o700)

            recorded_commands: list[tuple[str, ...]] = []
            expected_eth_ver = eth_out / f".20261217_100000_with_desc.version.{'a' * 32}"
            expected_eth_ptr = eth_out / "20261217_100000_with_desc_current"
            expected_ib = nvos_out / "20261217_100000-ib"
            expected_nvl = nvos_out / "20261217_100000-nvl"

            def fake_run(command, *, cwd=None, dry_run=False, **_kwargs):
                argv = tuple(str(item) for item in command)
                recorded_commands.append(argv)
                if len(argv) >= 2 and argv[1] == "c1-generate_dhcp.py":
                    out_idx = argv.index("--inventory-output") + 1
                    Path(argv[out_idx]).write_bytes(csv_bytes)
                elif len(argv) >= 2 and argv[1] == "90-c2-generate_configs.py":
                    branch = argv[argv.index("--branch") + 1]
                    if branch == "eth":
                        new_eth = eth_out / "20261217_100000"
                        new_eth.mkdir()
                        expected_eth_ver.mkdir()
                        expected_eth_ptr.symlink_to(expected_eth_ver.name)
                    elif branch == "ib":
                        expected_ib.mkdir()
                        expected_nvl.mkdir()

            with mock.patch.object(LOAD, "ZTP_DIR", ztp), mock.patch.object(
                LOAD, "run", side_effect=fake_run,
            ), mock.patch.object(
                LOAD, "_device_types_after_dhcp",
                return_value=frozenset({"eth", "ib", "nvl"}),
            ):
                derived = LOAD.generate_configs(
                    frozenset({"eth", "ib", "nvl"}),
                    install_dhcp=False,
                    dhcp_enabled=False,
                    deployment_scope="all",
                    switch_scope="all",
                    source_identities={"devices": _sha256_bytes(csv_bytes)},
                    inventory_directory=private_inv_dir,
                )

            self.assertIsNotNone(derived)
            derived_csv = str(private_inv_dir / "02-devices_config.csv")
            eth_c2 = [cmd for cmd in recorded_commands if cmd[1] == "90-c2-generate_configs.py" and "eth" in cmd]
            self.assertEqual(1, len(eth_c2))
            self.assertIn("--csv", eth_c2[0])
            self.assertEqual(derived_csv, eth_c2[0][eth_c2[0].index("--csv") + 1])

            d_calls = [cmd for cmd in recorded_commands if cmd[1] == "d-hostname2mac.py"]
            self.assertEqual(2, len(d_calls))
            self.assertEqual(str(expected_eth_ptr), d_calls[0][-1])
            self.assertIn(derived_csv, d_calls[0])
            self.assertEqual((str(expected_ib), str(expected_nvl)), d_calls[1][-2:])

            # Next run where 90-c2 produces NO new directory must fail closed (not pick stale/previous).
            def noop_run(command, **_kwargs):
                recorded_commands.append(tuple(str(x) for x in command))

            recorded_commands.clear()
            with mock.patch.object(LOAD, "ZTP_DIR", ztp), mock.patch.object(
                LOAD, "run", side_effect=noop_run,
            ), mock.patch.object(
                LOAD, "_device_types_after_dhcp", return_value=frozenset({"eth"}),
            ):
                with self.assertRaisesRegex(LOAD.LoadError, "没有找到输出目录"):
                    LOAD.generate_configs(
                        frozenset({"eth"}),
                        install_dhcp=False,
                        dhcp_enabled=False,
                        deployment_scope="prod",
                        switch_scope="eth",
                    )
            self.assertFalse(any(cmd[1] == "d-hostname2mac.py" for cmd in recorded_commands))


class P2PSelectionAndSyncTransferWorkflowTests(unittest.TestCase):
    """Verify .13 §4.2 I-021/F12 and .11 §8.1 across sync-code, tar-for-upload, and 11-load."""



    def test_generate_configs_publishes_p2p_location_json_bound_to_p2p_sha256(self) -> None:
        """Verify .11 §5.2 item 4: generate_configs publishes <p2p_stem>-location.json bound to P2P SHA-256."""
        import openpyxl

        with tempfile.TemporaryDirectory(prefix="wt2b2-p2p-location-") as tmp:
            root = Path(tmp).resolve()
            ztp = root / "ztp"
            eth_out = ztp / "config/cumulus/template/99-output"
            dhcp_dir = ztp / "config/isc-dhcp-server"
            cumulus_p2p = ztp / "config/cumulus/template/P2P"
            for directory in (eth_out, dhcp_dir, cumulus_p2p):
                directory.mkdir(parents=True, exist_ok=True)

            project = root / "site-project"
            (project / "p2p").mkdir(parents=True)
            wb_path = project / "p2p" / "Site P2P_v2.0.xlsx"
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "BasicData"
            ws.append(["SU/POD", "Name", "Notes"])
            ws.append(["SU02", "leaf01.eth.example.", "leading zero stripped"])
            ws.append([])
            ws.append(["Floor", "Hostname", "POD / SU"])
            ws.append(["2F", "P2P-IB-SW01", "01"])
            wb.save(wb_path)
            wb.close()
            (project / "p2p.xlsx").symlink_to(f"p2p/{wb_path.name}")
            expected_p2p_sha = _sha256_bytes(wb_path.read_bytes())

            devices_csv = project / "02-devices_config.csv"
            csv_bytes = (
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "leaf01.eth.example.,eth,leaf,192.0.2.11,24,192.0.2.1,02:00:00:10:00:01\n"
                "ib-sw01.ib.example,ib,NA,198.51.100.11,24,198.51.100.1,02:00:00:20:00:01\n"
            ).encode("utf-8")
            devices_csv.write_bytes(csv_bytes)
            (project / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\n"
                "ib-sw01,P2P-IB-SW01\n",
                encoding="utf-8",
            )

            expected_eth_ver = eth_out / f".20261217_110000_with_desc.version.{'b' * 32}"
            expected_eth_ptr = eth_out / "20261217_110000_with_desc_current"

            def fake_run(command, **_kwargs):
                argv = tuple(str(item) for item in command)
                if len(argv) >= 2 and argv[1] == "90-c2-generate_configs.py":
                    (eth_out / "20261217_110000").mkdir(exist_ok=True)
                    expected_eth_ver.mkdir(exist_ok=True)
                    if not expected_eth_ptr.is_symlink():
                        expected_eth_ptr.symlink_to(expected_eth_ver.name)

            loc_path = project / "99-output-p2p" / "Site P2P_v2.0-location.json"

            # dry_run=True must NOT publish location.json
            with mock.patch.object(LOAD, "ZTP_DIR", ztp), mock.patch.object(
                LOAD, "run", side_effect=fake_run,
            ), mock.patch.object(
                LOAD, "_device_types_after_dhcp", return_value=frozenset({"eth"}),
            ):
                LOAD.generate_configs(
                    frozenset({"eth"}),
                    install_dhcp=False,
                    dry_run=True,
                    dhcp_enabled=False,
                    selected_project=project,
                    deployment_scope="prod",
                    switch_scope="eth",
                    source_identities={"p2p": expected_p2p_sha},
                )
            self.assertFalse(loc_path.exists())

            # Real non-dry-run publishes <p2p_stem>-location.json with mode 0644 and exact SHA-256
            old_umask = os.umask(0o077)
            try:
                with mock.patch.object(LOAD, "ZTP_DIR", ztp), mock.patch.object(
                    LOAD, "run", side_effect=fake_run,
                ), mock.patch.object(
                    LOAD, "_device_types_after_dhcp", return_value=frozenset({"eth"}),
                ):
                    LOAD.generate_configs(
                        frozenset({"eth"}),
                        install_dhcp=False,
                        dry_run=False,
                        dhcp_enabled=False,
                        selected_project=project,
                        deployment_scope="prod",
                        switch_scope="eth",
                        source_identities={"p2p": expected_p2p_sha},
                    )
            finally:
                os.umask(old_umask)

            self.assertTrue(loc_path.is_file())
            self.assertEqual(0o644, stat.S_IMODE(loc_path.lstat().st_mode))
            doc = json.loads(loc_path.read_text(encoding="utf-8"))
            self.assertEqual("p2p-device-locations-v1", doc["schema"])
            self.assertEqual(1, doc["schema_version"])
            self.assertEqual("loaded", doc["status"])
            self.assertEqual(expected_p2p_sha, doc["source_p2p"]["sha256"])
            self.assertEqual({"ib-sw01": "POD1", "leaf01": "SU2"}, doc["locations"])
            self.assertEqual(
                {"eth:leaf01": "SU2", "ib:ib-sw01": "POD1"},
                doc["scoped_locations"],
            )

            # Mismatched expected P2P SHA-256 must fail closed with LoadError
            def fake_run_second(command, **_kwargs):
                argv = tuple(str(item) for item in command)
                if len(argv) >= 2 and argv[1] == "90-c2-generate_configs.py":
                    ver2 = eth_out / f".20261217_110001_with_desc.version.{'c' * 32}"
                    ptr2 = eth_out / "20261217_110001_with_desc_current"
                    (eth_out / "20261217_110001").mkdir(exist_ok=True)
                    ver2.mkdir(exist_ok=True)
                    if not ptr2.is_symlink():
                        ptr2.symlink_to(ver2.name)

            with mock.patch.object(LOAD, "ZTP_DIR", ztp), mock.patch.object(
                LOAD, "run", side_effect=fake_run_second,
            ), mock.patch.object(
                LOAD, "_device_types_after_dhcp", return_value=frozenset({"eth"}),
            ):
                with self.assertRaisesRegex(LOAD.LoadError, "P2P"):
                    LOAD.generate_configs(
                        frozenset({"eth"}),
                        install_dhcp=False,
                        dry_run=False,
                        dhcp_enabled=False,
                        selected_project=project,
                        deployment_scope="prod",
                        switch_scope="eth",
                        source_identities={"p2p": "0" * 64},
                    )


class LoadC130AndF25ContractTests(unittest.TestCase):
    """Verify .14 §5 C130 (fchmod before fsync) and .14 §6.1 F25 (physical CSV start lines)."""

    def _record_fd_ops(self):
        events: list[tuple[str, int, int | None]] = []
        real_fchmod = os.fchmod
        real_fsync = os.fsync
        real_chmod = os.chmod

        def traced_fchmod(fd: int, mode: int) -> None:
            events.append(("fchmod", fd, stat.S_IMODE(mode)))
            return real_fchmod(fd, mode)

        def traced_fsync(fd: int) -> None:
            events.append(("fsync", fd, None))
            return real_fsync(fd)

        def forbidden_chmod(*_args, **_kwargs) -> None:
            raise AssertionError("C130 violation: path-based os.chmod called after write")

        return events, (
            mock.patch.object(LOAD.os, "fchmod", side_effect=traced_fchmod),
            mock.patch.object(LOAD.os, "fsync", side_effect=traced_fsync),
            mock.patch.object(LOAD.os, "chmod", side_effect=forbidden_chmod),
        )

    @staticmethod
    def _assert_fchmod_precedes_fsync(
        testcase: unittest.TestCase,
        events: list[tuple[str, int, int | None]],
        expected_modes: set[int],
    ) -> None:
        seen_modes: set[int] = set()
        by_fd: dict[int, list[tuple[str, int | None]]] = {}
        for op, fd, mode in events:
            by_fd.setdefault(fd, []).append((op, mode))
            if op == "fchmod" and mode is not None:
                seen_modes.add(mode)
        for fd, ops in by_fd.items():
            names = [op for op, _ in ops]
            if "fchmod" in names and "fsync" in names:
                testcase.assertLess(
                    names.index("fchmod"),
                    names.index("fsync"),
                    f"fd={fd} fsync ran before fchmod: {ops}",
                )
        testcase.assertTrue(expected_modes.issubset(seen_modes), (expected_modes, seen_modes))

    def test_c130_all_five_load_writers_fchmod_before_fsync(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2b2-c130-") as tmp:
            root = Path(tmp).resolve()
            old_umask = os.umask(0o077)
            try:
                # 1) publish_imported_output
                out_root = root / "cumulus-99-output"
                out_root.mkdir()
                snapshot = LOAD.ImportedConfigSnapshot(
                    source_name="20261217_120000",
                    files=(("leaf01.yaml", b"- set:\n    system:\n      hostname: leaf01\n"),),
                    digest="a" * 64,
                    member_identities=(),
                )
                events, patches = self._record_fd_ops()
                with patches[0], patches[1], patches[2]:
                    published_dir = LOAD.publish_imported_output(
                        snapshot, out_root, "20261217_120000",
                    )
                self._assert_fchmod_precedes_fsync(self, events, {0o644, 0o755})
                self.assertEqual(0o755, stat.S_IMODE(published_dir.lstat().st_mode))
                self.assertEqual(
                    0o644,
                    stat.S_IMODE((published_dir / "leaf01.yaml").lstat().st_mode),
                )

                # 2) _write_ztp_prefix_marker & 3) restore_ztp_prefix_publication
                marker_path = root / "ztp/.ztp-prefix-marker.json"
                ztp_dir = root / "ztp"
                ztp_dir.mkdir(exist_ok=True)
                events, patches = self._record_fd_ops()
                with mock.patch.object(LOAD, "ZTP_DIR", ztp_dir), mock.patch.object(
                    LOAD, "ZTP_PREFIX_MARKER", marker_path,
                ), patches[0], patches[1], patches[2]:
                    LOAD._write_ztp_prefix_marker("/ztp-site", root / "ztp-site")
                self._assert_fchmod_precedes_fsync(self, events, {0o644})
                self.assertEqual(0o644, stat.S_IMODE(marker_path.lstat().st_mode))

                prefix_snap = LOAD.ZtpPrefixPublicationSnapshot(
                    marker=b'{"restored":true}\n', links={},
                )
                events, patches = self._record_fd_ops()
                with mock.patch.object(LOAD, "ZTP_DIR", ztp_dir), mock.patch.object(
                    LOAD, "ZTP_PREFIX_MARKER", marker_path,
                ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                        patches[0], patches[1], patches[2]:
                    LOAD.restore_ztp_prefix_publication(prefix_snap)
                self._assert_fchmod_precedes_fsync(self, events, {0o644})
                self.assertEqual(0o644, stat.S_IMODE(marker_path.lstat().st_mode))

                # 4) render_ztp_runtime (bootstrap 0o755 + ztp.json 0o644)
                templates = ztp_dir / "templates"
                templates.mkdir(exist_ok=True)
                shutil.copyfile(
                    ROOT / "ztp/templates/ztp-bootstrap.sh",
                    templates / "ztp-bootstrap.sh",
                )
                shutil.copyfile(
                    ROOT / "ztp/templates/ztp.json",
                    templates / "ztp.json",
                )
                pubkey = root / "laptop.pub"
                pubkey.write_bytes(_public_key_line(21))
                pubkey.chmod(0o644)
                settings = mock.Mock(
                    boot_ips=("192.0.2.10",),
                    ztp_ips={"prod_oob": ("192.0.2.10",)},
                    ztp_enabled=True,
                    versions={"eth": "5.16.4"},
                    http_address="192.0.2.10",
                    http_port=80,
                    ztp_prefix="",
                )
                events, patches = self._record_fd_ops()
                with mock.patch.object(LOAD, "ZTP_DIR", ztp_dir), mock.patch.object(
                    LOAD, "HTTP_ROOT", root,
                ), redirect_stdout(io.StringIO()), patches[0], patches[1], patches[2]:
                    LOAD.render_ztp_runtime(
                        settings, (pubkey,), frozenset({"eth", "ib"}),
                        upgrade_enabled=True, dry_run=False,
                    )
                self._assert_fchmod_precedes_fsync(self, events, {0o755, 0o644})
                self.assertEqual(
                    0o755,
                    stat.S_IMODE((ztp_dir / "ztp-bootstrap_oob.sh").lstat().st_mode),
                )
                self.assertEqual(
                    0o644,
                    stat.S_IMODE((ztp_dir / "ztp.json").lstat().st_mode),
                )

                # 5) prepare_current_release
                project = root / "project"
                project.mkdir()
                digest = "a" * 64
                parent_doc = {
                    "schema_version": 2,
                    "release_id": "b" * 20,
                    "validation": "passed",
                    "dhcp_status": "disabled",
                    "inputs": {
                        "global": digest,
                        "devices": digest,
                        "subnet": digest,
                        "p2p": digest,
                    },
                    "input_paths": {
                        "global": "01-global.yaml",
                        "devices": "02-devices_config.csv",
                        "subnet": "02-dhcp-subnet_config.csv",
                        "p2p": "Site P2P_v1.0.xlsx",
                    },
                    "components": {},
                }
                events, patches = self._record_fd_ops()
                with patches[0], patches[1], patches[2]:
                    prepared = LOAD.prepare_current_release(project, parent_doc)
                try:
                    self._assert_fchmod_precedes_fsync(self, events, {0o644})
                    self.assertEqual(
                        0o644, stat.S_IMODE(prepared.temporary.lstat().st_mode),
                    )
                finally:
                    prepared.temporary.unlink(missing_ok=True)
            finally:
                os.umask(old_umask)

    def test_f25_load_device_types_reports_exact_physical_start_line(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2b2-f25-csv-") as tmp:
            csv_path = Path(tmp) / "02-devices_config.csv"
            # Line 1: header
            # Lines 2-4: valid row 1 with a 3-line quoted bgp_ports cell
            # Line 5: blank line
            # Line 6: bad row 2 with invalid eth0_ip -> MUST report line 6 (not line 3 or 4)
            csv_text = (
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
                "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,config_method\n"
                "leaf01,eth,leaf.j2,192.0.2.11,255.255.255.0,192.0.2.1,02:00:00:10:00:01,"
                "NA,NA,NA,02:00:00:10:00:02,198.51.100.1/32,"
                "65001,\"swp49\nswp50\nswp51\",NA,NA,NA,NA,NA,ztp\n"
                "\n"
                "leaf02,eth,leaf.j2,999.999.999.999,255.255.255.0,192.0.2.1,02:00:00:10:00:03,"
                "NA,NA,NA,02:00:00:10:00:04,198.51.100.2/32,"
                "65002,NA,NA,NA,NA,NA,NA,ztp\n"
            )
            csv_path.write_text(csv_text, encoding="utf-8")
            with self.assertRaises(LOAD.LoadError) as ctx:
                LOAD.load_device_types(csv_path, schema_version=2)
            self.assertIn("第 6 行", str(ctx.exception))




class WhoisClosureAndSshPubkeyConvergenceTests(unittest.TestCase):
    """Verify .15 §6.2 C179 (whois closure), C180 (pubkey 0644 & O_NONBLOCK), and empty DHCP hosts."""


    def test_c180_converges_matching_0600_pubkey_to_0644_and_rejects_unsafe_leaves(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2b2-c180-mode-") as tmp:
            root = Path(tmp).resolve()
            project = root / "project"
            project.mkdir(mode=0o700)
            source = root / "id_ed25519.pub"
            key = _public_key_line(77, "operator@laptop.example")
            source.write_bytes(key)
            source.chmod(0o644)

            target = project / "laptop.pub"
            target.write_bytes(key)
            target.chmod(0o600)
            before_stat = target.lstat()

            out = io.StringIO()
            with redirect_stdout(out):
                SSH_KEYS.prepare_project_public_key(project, "laptop.pub", source)
            after_stat = target.lstat()
            self.assertEqual(0o644, stat.S_IMODE(after_stat.st_mode))
            self.assertEqual(
                (before_stat.st_dev, before_stat.st_ino),
                (after_stat.st_dev, after_stat.st_ino),
            )
            self.assertEqual(key, target.read_bytes())

            # Second run on already-0644 matching key is a clean no-op.
            with redirect_stdout(io.StringIO()):
                SSH_KEYS.prepare_project_public_key(project, "laptop.pub", source)
            self.assertEqual(0o644, stat.S_IMODE(target.lstat().st_mode))

            # Abnormal mode (e.g. 0666 or 0640) must fail closed.
            for bad_mode in (0o666, 0o640, 0o755):
                target.chmod(bad_mode)
                with self.assertRaises(SSH_KEYS.SshKeyPreparationError):
                    SSH_KEYS.prepare_project_public_key(project, "laptop.pub", source)
            target.chmod(0o644)

            # Hard-linked leaf (st_nlink > 1) must fail closed.
            extra_link = root / "hardlink.pub"
            os.link(target, extra_link)
            try:
                with self.assertRaises(SSH_KEYS.SshKeyPreparationError):
                    SSH_KEYS.prepare_project_public_key(project, "laptop.pub", source)
            finally:
                extra_link.unlink()

    def test_c180_nonblock_prevents_fifo_hang_in_read_public_and_read_project_leaf(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2b2-c180-fifo-") as tmp:
            root = Path(tmp).resolve()
            fifo = root / "fifo.pub"
            os.mkfifo(fifo, 0o600)

            with self.assertRaises(SSH_KEYS.SshKeyPreparationError):
                SSH_KEYS._read_public(fifo)

            # Simulate TOCTOU replacement of regular file by FIFO right before os.open!
            raced = root / "raced.pub"
            raced.write_bytes(_public_key_line(88))
            real_open = os.open

            def swap_to_fifo_on_open(path, flags, *args, **kwargs):
                if isinstance(path, (str, os.PathLike)) and Path(path) == raced:
                    self.assertTrue(
                        bool(flags & os.O_NONBLOCK),
                        "_read_public must pass os.O_NONBLOCK to prevent FIFO hang",
                    )
                    raced.unlink()
                    os.mkfifo(raced, 0o600)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(SSH_KEYS.os, "open", side_effect=swap_to_fifo_on_open):
                with self.assertRaises(SSH_KEYS.SshKeyPreparationError):
                    SSH_KEYS._read_public(raced)

            # Same check for _read_project_leaf(directory_fd, name).
            project = root / "project"
            project.mkdir(mode=0o700)
            leaf = project / "laptop.pub"
            leaf.write_bytes(_public_key_line(89))
            dir_fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY)
            try:
                def swap_leaf_to_fifo_on_open(path, flags, *args, **kwargs):
                    if path == "laptop.pub":
                        self.assertTrue(
                            bool(flags & os.O_NONBLOCK),
                            "_read_project_leaf must pass os.O_NONBLOCK to prevent FIFO hang",
                        )
                        leaf.unlink()
                        os.mkfifo(leaf, 0o600)
                    return real_open(path, flags, *args, **kwargs)

                with mock.patch.object(SSH_KEYS.os, "open", side_effect=swap_leaf_to_fifo_on_open):
                    with self.assertRaises(SSH_KEYS.SshKeyPreparationError):
                        SSH_KEYS._read_project_leaf(dir_fd, "laptop.pub")
            finally:
                os.close(dir_fd)

    def test_empty_dhcp_hosts_admitted_only_with_matching_child_and_parent_receipts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt2b2-dhcp-empty-") as tmp:
            root = Path(tmp).resolve()
            dhcp_dir = root / "dhcp"
            etc_dhcp = root / "etc-dhcp"
            dhcp_dir.mkdir()
            etc_dhcp.mkdir()

            conf_bytes = (
                b'include "/etc/dhcp/dhcpd_eth.hosts";\n'
                b'include "/etc/dhcp/dhcpd_ib.hosts";\n'
                b'include "/etc/dhcp/dhcpd_nvl.hosts";\n'
            )
            eth_bytes = (
                b"host leaf01 {\n"
                b"  hardware ethernet 02:00:00:10:00:01;\n"
                b"  fixed-address 192.0.2.11;\n"
                b"}\n"
            )
            (dhcp_dir / "dhcpd.conf").write_bytes(conf_bytes)
            (dhcp_dir / "dhcpd_eth.hosts").write_bytes(eth_bytes)
            (dhcp_dir / "dhcpd_ib.hosts").write_bytes(b"")
            (dhcp_dir / "dhcpd_nvl.hosts").write_bytes(b"")

            manifest = {
                "schema_version": 1,
                "release_id": "20261217_120000",
                "deployment_scope": "air",
                "switch_scope": "eth",
                "counts": {
                    "host_declarations_by_family": {"eth": 1, "ib": 0, "nvl": 0},
                },
                "outputs": {
                    "dhcpd.conf": {"sha256": _sha256_bytes(conf_bytes)},
                    "dhcpd_eth.hosts": {"sha256": _sha256_bytes(eth_bytes)},
                    "dhcpd_ib.hosts": {"sha256": _sha256_bytes(b"")},
                    "dhcpd_nvl.hosts": {"sha256": _sha256_bytes(b"")},
                },
            }
            manifest_path = dhcp_dir / "dhcp-release-manifest.json"
            manifest_bytes = (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8")
            manifest_path.write_bytes(manifest_bytes)
            manifest_sha = _sha256_bytes(manifest_bytes)

            parent_tmp = root / "parent-candidate.json"
            parent_doc = {
                "schema_version": 2,
                "validation": "passed",
                "dhcp_status": "enabled",
                "release_id": "c" * 20,
                "deployment_scope": "air",
                "switch_scope": "eth",
                "components": {"dhcp": {"manifest_sha256": manifest_sha}},
            }
            parent_tmp.write_text(json.dumps(parent_doc), encoding="utf-8")
            candidate = mock.Mock(
                committed=False,
                directory_synced=False,
                dhcp_source_dir=dhcp_dir,
                temporary=parent_tmp,
                release_id="c" * 20,
            )

            mappings = {
                dhcp_dir / name: etc_dhcp / name
                for name in (
                    "dhcpd.conf",
                    "dhcpd_eth.hosts",
                    "dhcpd_ib.hosts",
                    "dhcpd_nvl.hosts",
                )
            }
            with mock.patch.object(LOAD, "dhcp_file_mappings", return_value=mappings), \
                    mock.patch.object(LOAD, "run") as runner, \
                    redirect_stdout(io.StringIO()):
                LOAD.mount_and_test_dhcp(dry_run=True, parent_candidate=candidate)
            self.assertEqual(5, runner.call_count)

            # Tampered child count (claims ib=1 while dhcpd_ib.hosts is 0 bytes) must fail closed.
            bad_manifest = dict(
                manifest,
                counts={"host_declarations_by_family": {"eth": 1, "ib": 1, "nvl": 0}},
            )
            manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")
            with self.assertRaises(LOAD.LoadError):
                LOAD.validate_dhcp_output_sources(mappings)


if __name__ == "__main__":
    unittest.main()
