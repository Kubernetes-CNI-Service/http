#!/usr/bin/env python3
"""Tests for DAG-Batch 2 :: WT-2B1 (v3.1.11/v3.1.13/v3.1.14 + Owner 2026-12-17 directives).

Covers:
1. v3.1.13 §2 DAY0 template empty-placeholder retirement (preserving Q-170 7 seeds),
   verbatim 01-global.yaml sync, --check-template, no-empty .bin, scoped schema.
2. v3.1.13 §4.1 I-021/F12 p2p/ 1-level candidate selector, setup symlink, upload binding.
3. v3.1.14 §4 F20 _validate_subnet_csv physical start lines, ZTP cross-checks, cross-row pool placement.
4. v3.1.14 §5.6 C130 _write_manifest fchmod(0o644) before fsync.
5. v3.1.14 §6.1/6.2 F25 _iter_csv_rows_with_start_line, uncapped project inputs, archival download.
6. v3.1.11 §2/§8.1 analyze-tool symlinks, ANALYZER_OUTPUT_SPECS retirement, ib-tool-Jie cleanup.
7. Owner 2026-12-17 14:39: public tree audit IPv4 removal & common.mgmt.http.address single/list IPv4s.
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
import csv
import io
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
import zipfile

import yaml

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = load_script("wt2b1_project_contract", ROOT / "tools/project_contract.py")
PACKAGE = load_script("wt2b1_package_common", ROOT / "tools/_package_common.py")
DOWNLOAD = load_script("wt2b1_tar_for_download", ROOT / "tools/tar-for-download.py")
SETUP = load_script("wt2b1_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
UNSETUP = load_script("wt2b1_unsetup", ROOT / "DAY0-Prepare/02-unsetup.py")
LOAD = load_script("wt2b1_load", ROOT / "DAY0-Prepare/11-load.py")
DHCP = load_script("wt2b1_dhcp", ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
MANUAL = load_script("wt2b1_manual", ROOT / "ztp/manual-ztp.py")
ACTIVATE = load_script("wt2b1_activate", ROOT / "infra/docker/activate.py")
AUDIT = load_script("wt2b1_audit", ROOT / "test_cases/audit_public_tree.py")


def make_xlsx(path: Path, *, mtime_ns: int = 1_700_000_000_000_000_000) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/workbook.xml", "<workbook/>")
    os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


class TemplateCleanupAndNoEmptyBinTests(unittest.TestCase):
    """v3.1.13 §2: template placeholder retirement, Q-170 seed preservation, and no-empty .bin."""

    RETIRED_PLACEHOLDERS = (
        "cumulus-linux-5.16.4-mlx-amd64.bin",
        "cumulus-linux-5.16.4-mlx-vx.bin",
        "nvosv25-02-7002amd64.bin",
        "nvosv25-02-8008amd64.bin",
        "p2p.xlsx",
        "p2p/README.txt",
    )
    Q170_SEEDS = (
        "p2p-rules/01-inventory.log",
        "p2p-rules/02-port-mapping.log",
        "p2p-rules/03-splitter.log",
        "p2p-rules/air-template-no-oob.json",
        "p2p-rules/air-template.json",
        "p2p-rules/cvt-template.xlsx",
        "p2p-rules/lldpq-template.dot",
    )

    def test_retired_placeholders_gone_and_q170_seeds_intact(self):
        template = ROOT / "DAY0-Prepare/template"
        for rel in self.RETIRED_PLACEHOLDERS:
            with self.subTest(retired=rel):
                self.assertFalse(os.path.lexists(template / rel))
        self.assertFalse(os.path.lexists(template / "p2p"))
        for seed in self.Q170_SEEDS:
            with self.subTest(seed=seed):
                p = template / seed
                self.assertTrue(p.is_file() and not p.is_symlink())
                self.assertGreater(p.stat().st_size, 0)
        for kept in (
            "01-global.yaml",
            "02-devices_config.csv",
            "02-dhcp-subnet_config.csv",
            ".management-pubkeys",
            "laptop.pub",
            "mgmt-server.pub",
            "README.txt",
        ):
            self.assertTrue((template / kept).is_file(), kept)
        self.assertTrue((template / "ib.csv").is_symlink())

    def test_check_template_succeeds_with_p2p_xlsx_classified_as_prepared(self):
        report = SETUP.check_template()
        self.assertNotIn("p2p.xlsx", report["required"])
        self.assertIn("p2p.xlsx", report["prepared"])
        self.assertFalse(report["prepared"]["p2p.xlsx"])
        self.assertTrue(all(report["required"].values()), report["required"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = SETUP._print_template_check()
        self.assertEqual(0, rc, buf.getvalue())

    def test_initialize_project_from_template_skips_p2p_dir_bins_and_p2p_xlsx(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_tmpl = base / "template"
            (fake_tmpl / "p2p").mkdir(parents=True)
            (fake_tmpl / "p2p/README.txt").write_text("legacy\n", encoding="utf-8")
            (fake_tmpl / "cumulus-linux-5.16.4-mlx-amd64.bin").write_bytes(b"")
            (fake_tmpl / "p2p.xlsx").write_bytes(b"")
            (fake_tmpl / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
            (fake_tmpl / "laptop.pub").write_bytes(b"")
            proj = base / "proj"
            proj.mkdir()
            with mock.patch.multiple(
                SETUP, TEMPLATE_DIR=str(fake_tmpl), _DRY_RUN=False, _LINK_ERRORS=0,
            ), redirect_stdout(io.StringIO()):
                SETUP._initialize_project_from_template(str(proj))
                self.assertEqual(0, SETUP._LINK_ERRORS)
            self.assertTrue((proj / "01-global.yaml").is_file())
            self.assertFalse(os.path.lexists(proj / "p2p"))
            self.assertFalse(os.path.lexists(proj / "cumulus-linux-5.16.4-mlx-amd64.bin"))
            self.assertFalse(os.path.lexists(proj / "p2p.xlsx"))
            self.assertFalse(os.path.lexists(proj / "laptop.pub"))

    def test_shared_image_pairs_and_process_bin_files_skip_empty_bins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            img = root / "image"
            ztp = root / "ztp"
            img.mkdir()
            ztp.mkdir()
            empty_bin = img / "cumulus-linux-5.16.4-mlx-amd64.bin"
            empty_bin.write_bytes(b"")
            real_bin = img / "nvos-amd64-25.03.2008.bin"
            real_bin.write_bytes(b"non-empty-nvos-image")
            with mock.patch.multiple(
                SETUP, IMAGE_DIR=str(img), ZTP=str(ztp),
                _NO_UPGRADE=False, _DRY_RUN=False, _LINK_ERRORS=0,
            ):
                pairs = SETUP._shared_image_pairs()
                self.assertEqual(1, len(pairs))
                self.assertTrue(pairs[0][0].endswith("nvos/nvos-amd64-25.03.2008.bin"))
                out = io.StringIO()
                with redirect_stdout(out):
                    SETUP._process_bin_files()
                self.assertIn("共享镜像为空，跳过发布：image/cumulus-linux-5.16.4-mlx-amd64.bin", out.getvalue())
                self.assertFalse(os.path.lexists(ztp / "image/cumulus/cumulus-linux-5.16.4-mlx-amd64.bin"))
                self.assertTrue((ztp / "image/nvos/nvos-amd64-25.03.2008.bin").is_symlink())

    def test_validate_project_requires_global_yaml_even_with_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            (proj / "02-devices_config.csv").write_text("hostname,eth0_ip\n", encoding="utf-8")
            (proj / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n",
                encoding="utf-8",
            )
            with mock.patch.object(
                SETUP, "_require_r22_subnet_input", return_value=(False, False, ("tok",))
            ), mock.patch.object(
                SETUP, "_r22_subnet_source_fingerprint", return_value=("tok",)
            ), mock.patch.multiple(
                SETUP, _FORCE=True, _DRY_RUN=False, _AUTO_YES=True,
            ), redirect_stdout(io.StringIO()):
                self.assertFalse(SETUP._validate_project(str(proj), expected_r22_source=("tok",)))
            # Standalone _validate_eth_csv without 01-global.yaml retains v1 compatibility.
            errs, _warns = SETUP._validate_eth_csv(str(proj / "02-devices_config.csv"))
            self.assertFalse(any("01-global.yaml" in e for e in errs), errs)


class P2PSubdirectorySelectorTests(unittest.TestCase):
    """v3.1.13 §4.1: I-021/F12 p2p/ 1-level candidate pool, priority, and setup/upload binding."""

    def test_candidate_pool_scans_root_and_one_level_p2p_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp).resolve() / "proj"
            proj.mkdir()
            c_root = make_xlsx(proj / "Fabric_P2P_v1.0.xlsx")
            c_sub = make_xlsx(proj / "p2p/Fabric_P2P_v2.0.xlsx")
            make_xlsx(proj / "p2p/deep/Fabric_P2P_v99.0.xlsx")
            make_xlsx(proj / "p2p/~$Fabric_P2P_v99.0.xlsx")
            (proj / "p2p/Empty_P2P_v99.0.xlsx").write_bytes(b"")
            make_xlsx(proj / "ip_assignment_v99.0.xlsx")
            self.assertEqual((c_root, c_sub), PACKAGE.project_p2p_candidates(proj))
            self.assertEqual(c_sub, PACKAGE.newest_project_p2p(proj))
            self.assertEqual(c_sub, PACKAGE.select_project_p2p_source(proj))

    def test_broken_or_non_directory_p2p_fails_closed_without_root_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp).resolve() / "proj"
            proj.mkdir()
            make_xlsx(proj / "Fabric_P2P_v1.0.xlsx")
            (proj / "p2p").symlink_to(proj / "missing-external-p2p")
            with self.assertRaisesRegex(PACKAGE.P2PSelectionError, "p2p/"):
                PACKAGE.project_p2p_candidates(proj)
            with self.assertRaisesRegex(PACKAGE.P2PSelectionError, "p2p/"):
                PACKAGE.select_project_p2p_source(proj)
            (proj / "p2p").unlink()
            (proj / "p2p").write_text("not a dir\n", encoding="utf-8")
            with self.assertRaisesRegex(PACKAGE.P2PSelectionError, "p2p/"):
                PACKAGE.project_p2p_candidates(proj)

    def test_three_tier_priority_explicit_then_user_link_then_auto_newest(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            ext_p2p = base / "external-p2p"
            ext_p2p.mkdir()
            proj = base / "proj"
            proj.mkdir()
            (proj / "p2p").symlink_to(ext_p2p)
            v1_sub = make_xlsx(proj / "p2p/Customer_Workbook.xlsx")
            v2_sub = make_xlsx(proj / "p2p/Fabric_P2P_v2.0.xlsx")
            v3_root = make_xlsx(proj / "Fabric_P2P_v3.0.xlsx")

            # Tier 3: auto picks v3_root
            self.assertEqual(v3_root, PACKAGE.select_project_p2p_source(proj))

            # Tier 2: user link p2p.xlsx -> p2p/Fabric_P2P_v2.0.xlsx beats v3_root
            (proj / "p2p.xlsx").symlink_to("p2p/Fabric_P2P_v2.0.xlsx")
            self.assertEqual(v2_sub, PACKAGE.select_project_p2p_source(proj))

            # Tier 1: explicit p2p/Customer_Workbook.xlsx beats user link (no 'p2p' in name needed)
            self.assertEqual(
                v1_sub,
                PACKAGE.select_project_p2p_source(proj, "p2p/Customer_Workbook.xlsx"),
            )

            # Reject unsafe explicit paths
            for bad in (
                "",
                "/abs/Customer.xlsx",
                "../Customer.xlsx",
                "p2p/../Fabric_P2P_v3.0.xlsx",
                "p2p/sub/Customer.xlsx",
                "p2p\\Customer_Workbook.xlsx",
                "p2p.xlsx",
            ):
                with self.subTest(bad=bad), self.assertRaises(PACKAGE.P2PSelectionError):
                    PACKAGE.select_project_p2p_source(proj, bad)

    def test_setup_creates_relative_p2p_subdir_link_and_upload_binds_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            ext_p2p = base / "ext"
            ext_p2p.mkdir()
            make_xlsx(ext_p2p / "Site_P2P_v10.0.xlsx")
            proj = base / "proj"
            proj.mkdir()
            (proj / "p2p").symlink_to(ext_p2p)
            make_xlsx(proj / "Site_P2P_v2.0.xlsx")

            with mock.patch.multiple(
                SETUP, _P2P_FILE=None, _DRY_RUN=False,
            ), redirect_stdout(io.StringIO()):
                selected = SETUP._select_p2p_source(str(proj), plan_only=True)
                SETUP._check_p2p_source_identity(str(proj))
                linked = SETUP._ensure_project_p2p_link(str(proj), selected)
            self.assertIsNotNone(linked)
            self.assertEqual("p2p/Site_P2P_v10.0.xlsx", os.readlink(proj / "p2p.xlsx"))
            self.assertEqual(["Site_P2P_v10.0.xlsx"], sorted(os.listdir(ext_p2p)))
            self.assertEqual(
                proj / "p2p/Site_P2P_v10.0.xlsx",
                PACKAGE.select_upload_p2p(proj),
            )

            # Mutating external symlink target after snapshot must fail _check_p2p_source_identity
            other_ext = base / "ext2"
            other_ext.mkdir()
            make_xlsx(other_ext / "Site_P2P_v10.0.xlsx")
            (proj / "p2p").unlink()
            (proj / "p2p").symlink_to(other_ext)
            with self.assertRaises(PACKAGE.P2PSelectionError):
                SETUP._check_p2p_source_identity(str(proj))


class SubnetF20AndCsvF25AndC130Tests(unittest.TestCase):
    """v3.1.14 §4 F20, §5.6 C130, and §6.1/6.2 F25."""

    SUBNET_HEADER = (
        "shared_network,subnet,netmask,range_start,range_end,routers,"
        "ztp_service_ip,cumulus_profile,nvos_ztp\n"
    )

    def test_subnet_csv_reports_physical_start_line_and_ztp_cross_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "02-dhcp-subnet_config.csv"
            # Multiline shared_network cell spans lines 2-3, blank line 4, bad row starts on physical line 5!
            p.write_text(
                self.SUBNET_HEADER
                + '"oob\n_net",192.0.2.0,255.255.255.0,192.0.2.50,192.0.2.99,192.0.2.1,,none,no\n'
                + "\n"
                + "ib_net,198.51.100.0,255.255.255.0,198.51.100.50,198.51.100.99,198.51.100.1,198.51.100.10,oob,no\n",
                encoding="utf-8",
            )
            errs, _ = SETUP._validate_subnet_csv(str(p), dhcp_enabled=True, ztp_enabled=False)
            self.assertTrue(
                any("行5" in e and "全局 ZTP disabled" in e for e in errs),
                errs,
            )

            # Global ZTP enabled with zero active ZTP rows
            p.write_text(
                self.SUBNET_HEADER
                + "oob_net,192.0.2.0,255.255.255.0,192.0.2.50,192.0.2.99,192.0.2.1,,none,no\n",
                encoding="utf-8",
            )
            errs, _ = SETUP._validate_subnet_csv(str(p), dhcp_enabled=True, ztp_enabled=True)
            self.assertTrue(
                any("全局 ZTP enabled 但没有启用 ZTP 的 endpoint 行" in e for e in errs),
                errs,
            )
            # Same CSV is valid when both DHCP and ZTP are disabled
            errs_off, _ = SETUP._validate_subnet_csv(str(p), dhcp_enabled=False, ztp_enabled=False)
            self.assertEqual([], errs_off)

            # Cross-row ztp_service_ip falling into another row's dynamic pool
            p.write_text(
                self.SUBNET_HEADER
                + "oob_a,192.0.2.0,255.255.255.0,192.0.2.50,192.0.2.99,192.0.2.1,198.51.100.60,oob,no\n"
                + "oob_b,198.51.100.0,255.255.255.0,198.51.100.50,198.51.100.99,198.51.100.1,,none,no\n",
                encoding="utf-8",
            )
            errs_pool, _ = SETUP._validate_subnet_csv(str(p), dhcp_enabled=True, ztp_enabled=True)
            self.assertTrue(
                any("198.51.100.60" in e and "落入动态 range" in e for e in errs_pool),
                errs_pool,
            )

    def test_devices_csv_multiline_cell_preserves_physical_start_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            shutil.copy2(ROOT / "DAY0-Prepare/template/01-global.yaml", d / "01-global.yaml")
            header = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(
                encoding="utf-8-sig"
            ).splitlines()[0]
            cols = header.split(",")
            row1 = [""] * len(cols)
            row1[0] = "sw01"
            row1[1] = "eth"
            row1[2] = "oob\nleaf"  # spans physical lines 2 and 3!
            row1[3] = "192.0.2.11"
            row1[4] = "24"
            row1[5] = "192.0.2.1"
            row1[6] = "02:00:00:00:00:01"

            row2 = [""] * len(cols)
            row2[0] = "sw02"
            row2[1] = "bad_type"  # starts on physical line 4!
            row2[3] = "192.0.2.12"
            row2[4] = "24"
            row2[5] = "192.0.2.1"
            row2[6] = "02:00:00:00:00:02"

            csv_path = d / "02-devices_config.csv"
            with csv_path.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(cols)
                writer.writerow(row1)
                writer.writerow(row2)
            errs, _ = SETUP._validate_eth_csv(str(csv_path))
            self.assertTrue(any("行4 [sw02] type 无效" in e for e in errs), errs)

    def test_c130_write_manifest_fchmods_0644_before_fsync(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ztp = root / "ztp"
            ztp.mkdir()
            manifest = ztp / ".setup_manifest"
            events: list[str] = []
            real_fchmod = os.fchmod
            real_fsync = os.fsync

            def spy_fchmod(fd, mode):
                events.append(f"fchmod:{oct(mode)}")
                return real_fchmod(fd, mode)

            def spy_fsync(fd):
                events.append("fsync")
                return real_fsync(fd)

            with mock.patch.multiple(
                SETUP, HTTP_BASE=str(root), ZTP=str(ztp), MANIFEST_FILE=str(manifest),
            ), mock.patch.object(SETUP.os, "fchmod", side_effect=spy_fchmod), \
                    mock.patch.object(SETUP.os, "fsync", side_effect=spy_fsync), \
                    redirect_stdout(io.StringIO()):
                SETUP._write_manifest(str(root / "DAY0-Prepare/proj"))
            self.assertEqual(["fchmod:0o644", "fsync"], events)
            self.assertEqual(0o644, stat.S_IMODE(manifest.stat().st_mode))

    def test_uncapped_project_inputs_exceeding_misc_max_file_size_succeed_in_create_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            from test_cases import test_upload_package_contract as upload_contract
            workspace, day0, project = (
                upload_contract.UploadPackageContractTests._minimal_package_workspace(base)
            )
            # Write a >1.5 MiB devices CSV and linked ib.csv while max_file_size_mib=1!
            big_csv = "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n" + (
                "sw0001,eth,oob-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:01\n" * 26000
            )
            self.assertGreater(len(big_csv.encode("utf-8")), 1024 * 1024)
            (project / "02-devices_config.csv").write_text(big_csv, encoding="utf-8")
            ext_ib = base / "external-ib.csv"
            ext_ib.write_text(big_csv, encoding="utf-8")
            if os.path.lexists(project / "ib.csv"):
                (project / "ib.csv").unlink()
            (project / "ib.csv").symlink_to(ext_ib)
            out = base / "upload-big-input.tar.gz"
            args = upload_contract.UploadPackageContractTests._r22_package_args(project, out)
            args.max_file_size_mib = 1
            with mock.patch.multiple(
                PACKAGE, ROOT=workspace, DAY0=day0,
                MANIFEST=workspace / "ztp/.setup_manifest",
                TOOLS_DIR=workspace / "tools",
                write_deployment_source_manifest=upload_contract.UploadPackageContractTests._stable_source_manifest,
            ), redirect_stdout(io.StringIO()):
                PACKAGE.create_package(args, day0_all=False, artifact_kind="upload")
            self.assertTrue(out.is_file())

    def test_archival_download_supports_incomplete_historical_projects_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            day0 = root / "DAY0-Prepare"
            hist = day0 / "2025-historical-incomplete"
            hist.mkdir(parents=True)
            (hist / "01-global.yaml").write_text("schema_version: 1\n", encoding="utf-8")
            (hist / "notes.txt").write_text("archived field notes\n", encoding="utf-8")
            out = root / "hist-download.tar.gz"

            with mock.patch.multiple(DOWNLOAD.package_core, ROOT=root, DAY0=day0):
                self.assertEqual([hist], DOWNLOAD.package_core.archive_project_directories())
                self.assertEqual(
                    ("02-devices_config.csv", "02-dhcp-subnet_config.csv"),
                    DOWNLOAD.package_core.missing_archive_project_core(hist),
                )
                args = DOWNLOAD.parse_args(["--all-day0", "-o", str(out)])
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    DOWNLOAD.create_day0_archive(args)
                self.assertIn("[NON-DEPLOYABLE]", stdout.getvalue())
                self.assertIn("02-devices_config.csv", stdout.getvalue())
                with tarfile.open(out, "r:gz") as tf:
                    names = set(tf.getnames())
                self.assertIn("DAY0-Prepare/2025-historical-incomplete/01-global.yaml", names)
                self.assertNotIn(
                    "infra/docker/deployment-source-manifest.json", names,
                )

                # Dangling or non-regular symlinked core file in historical project must fail closed;
                # valid R-014/R-016 non-empty regular file input links remain supported.
                (hist / "02-devices_config.csv").symlink_to("missing-devices.csv")
                with self.assertRaisesRegex(ValueError, "not a regular file"):
                    DOWNLOAD.package_core.missing_archive_project_core(hist)
                (hist / "02-devices_config.csv").unlink()
                (hist / "empty.csv").write_bytes(b"")
                (hist / "02-devices_config.csv").symlink_to("empty.csv")
                with self.assertRaisesRegex(ValueError, "not a regular file"):
                    DOWNLOAD.package_core.missing_archive_project_core(hist)
                (hist / "02-devices_config.csv").unlink()
                (hist / "02-devices_config.csv").symlink_to("notes.txt")
                self.assertEqual(
                    ("02-dhcp-subnet_config.csv",),
                    DOWNLOAD.package_core.missing_archive_project_core(hist),
                )


class AnalyzerLinksAndJieCleanupTests(unittest.TestCase):
    """v3.1.11 §2 & §8.1: analyze-tool symlinks, ANALYZER_OUTPUT_SPECS, and ib-tool-Jie cleanup."""

    def test_canonical_analyze_tool_symlinks_and_retired_template_links(self):
        eth_link = ROOT / "ethernet/monitor/analyze-tool"
        ib_link = ROOT / "infiniband/monitor/analyze-tool"
        self.assertTrue(eth_link.is_symlink())
        self.assertEqual("../../tools/lldp-analyze-tool/analyze_lldp.py", os.readlink(eth_link))
        self.assertEqual((ROOT / "tools/lldp-analyze-tool/analyze_lldp.py").resolve(), eth_link.resolve(strict=True))

        self.assertTrue(ib_link.is_symlink())
        self.assertEqual("../../tools/ibdiagnet-analyze-tool/analyze.py", os.readlink(ib_link))
        self.assertEqual((ROOT / "tools/ibdiagnet-analyze-tool/analyze.py").resolve(), ib_link.resolve(strict=True))

        self.assertFalse(os.path.lexists(ROOT / "nvlink/monitor/analyze-tool"))
        self.assertFalse(os.path.lexists(ROOT / "ztp/config/cumulus/template/P2P/lldp-analyze-tool"))
        self.assertFalse(os.path.lexists(ROOT / "ztp/config/nvos/template/P2P/ibdiagnet-analyze-tool"))

    def test_tools_output_links_moved_to_retired_setup_links_and_jie_removed(self):
        self.assertEqual((("monitor/99-output-p2p", "99-output-p2p"),), CONTRACT.ANALYZER_OUTPUT_SPECS)
        for retired in (
            "tools/lldp-analyze-tool/99-output-p2p",
            "tools/lldp-analyze-tool/99-output-monitor",
            "tools/ibdiagnet-analyze-tool/99-output-p2p",
        ):
            self.assertIn(retired, CONTRACT.RETIRED_SETUP_LINKS)
            self.assertNotIn(retired, {row.path for row in CONTRACT.SETUP_LINK_SPECS})

        self.assertNotIn("ib-tool-Jie", CONTRACT.ANALYSIS_TOOL_NAMES)
        self.assertNotIn("tools/ib-tool-Jie", CONTRACT.IMAGE_HOST_STATE_SUBTREES)
        self.assertNotIn("ib-tool-Jie/", CONTRACT.rsync_excludes())
        pkg_text = (ROOT / "tools/_package_common.py").read_text(encoding="utf-8")
        self.assertNotIn("ib-tool-Jie", pkg_text)

        # Verify unsetup discovers and removes leftover tools/*/99-output-* retired links
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for retired in (
                "tools/lldp-analyze-tool/99-output-p2p",
                "tools/lldp-analyze-tool/99-output-monitor",
                "tools/ibdiagnet-analyze-tool/99-output-p2p",
            ):
                p = root / retired
                p.parent.mkdir(parents=True, exist_ok=True)
                p.symlink_to("../../DAY0-Prepare/activate-project/99-output-p2p")
            with mock.patch.multiple(UNSETUP, HTTP_BASE=str(root), ZTP=str(root / "ztp")):
                found = {os.path.relpath(item, root) for item in UNSETUP._known_workspace_links()}
            self.assertEqual(
                {
                    "tools/lldp-analyze-tool/99-output-p2p",
                    "tools/lldp-analyze-tool/99-output-monitor",
                    "tools/ibdiagnet-analyze-tool/99-output-p2p",
                },
                found,
            )


class OwnerDirectivesHttpAddressAndPublicAuditTests(unittest.TestCase):
    """Owner 2026-12-17 14:39: verbatim 01-global.yaml, single/list http.address, and IPv4 audit removal."""

    def test_template_global_yaml_has_list_http_address_and_passes_public_audit(self):
        rel = "DAY0-Prepare/template/01-global.yaml"
        raw = (ROOT / rel).read_bytes()
        expected_master = Path("/Users/joeyyang/Desktop/http-v3.1/DAY0-Prepare/template/01-global.yaml")
        if expected_master.is_file():
            self.assertEqual(expected_master.read_bytes(), raw)
        doc = yaml.safe_load(raw.decode("utf-8"))
        self.assertEqual(
            ["203.0.113.80", "198.51.100.80"],
            doc["common"]["mgmt"]["http"]["address"],
        )
        self.assertIsNone(AUDIT.field_path_finding(rel))
        self.assertIsNone(AUDIT.sensitive_path_finding(rel))
        self.assertEqual([], AUDIT.inspect_regular_data(rel, raw))

    def test_http_address_single_and_list_supported_across_all_readers(self):
        ep_single = CONTRACT.validate_service_endpoint(
            "203.0.113.80", 8080, field="common.mgmt.http.address",
        )
        self.assertEqual("203.0.113.80", ep_single.host)
        self.assertEqual(("203.0.113.80",), ep_single.addresses)

        ep_list = CONTRACT.validate_service_endpoint(
            ["203.0.113.80", "198.51.100.80"], 8080, field="common.mgmt.http.address",
        )
        self.assertEqual("203.0.113.80", ep_list.host)
        self.assertEqual(("203.0.113.80", "198.51.100.80"), ep_list.addresses)
        self.assertEqual(
            ("203.0.113.80", "198.51.100.80"),
            tuple(item.host for item in CONTRACT.validate_service_endpoints(
                ["203.0.113.80", "198.51.100.80"], 8080,
            )),
        )
        self.assertEqual(
            ("198.51.100.80", "203.0.113.80"),
            CONTRACT.merge_http_listener_addresses((), ["203.0.113.80", "198.51.100.80"]),
        )

        # Single-endpoint non-HTTP fields STILL reject list values!
        with self.assertRaises(ValueError):
            CONTRACT.validate_service_endpoint(["203.0.113.80"], field="service endpoint")

        # Invalid list shapes for common.mgmt.http.address fail closed!
        for bad_list in (
            [],
            ["203.0.113.80", "203.0.113.80"],
            ["203.0.113.80", "127.0.0.1"],
            ["203.0.113.80", "not-an-ip"],
            [["203.0.113.80"]],
            [True],
        ):
            with self.subTest(bad_list=bad_list), self.assertRaises(ValueError):
                CONTRACT.validate_service_endpoint(bad_list, field="common.mgmt.http.address")

        # Real template 01-global.yaml passes setup, load_global, DHCP, manual-ztp, and Docker activate!
        global_path = ROOT / "DAY0-Prepare/template/01-global.yaml"
        errs, _warns = SETUP._validate_global_yaml(str(global_path))
        self.assertEqual([], errs)
        settings = LOAD.load_global(global_path)
        self.assertEqual("203.0.113.80", settings.http_address)
        self.assertEqual(8080, settings.http_port)
        self.assertEqual(("/ztp", 80, "203.0.113.80")[:1], DHCP.load_project_global(global_path)[:1])
        self.assertEqual("203.0.113.80", DHCP.load_project_global(global_path)[3])
        self.assertEqual(("/ztp", 8080, "203.0.113.80"), MANUAL.global_ztp_http_policy(global_path))


if __name__ == "__main__":
    unittest.main()
