#!/usr/bin/env python3
"""v3.1.22 MK-22A1 micro-kernel direct & workflow contract tests.

Covers:
1. REQ25 + REQ24: `tools/devices_csv.py` (`REGISTERED_EXTENSION_COLUMNS`, SN normalization &
   uniqueness, `parse_device_csv_layout` integration, short-row padding, `source_metadata`
   delimiter-shift guard, `read_columns`, and `python3 -m tools.devices_csv` CLI).
2. REQ19 / ARCH-A2: `tools/project_loader.py` (`PROJECT_FILES_LINK_DIRS` 15-dir Apache
   non-overlap proof, 3-tier `resolve_project_dir` with cross-project mismatch fence,
   read-only `load_project_context`, `.gitignore` & `_package_common.py` `**/project-files`).
3. REQ23: `tools/cli_args.py` (pure stdlib single-source parameter dictionary, `create_parser`
   `allow_abbrev=False`, 19+ `add_*` helpers, `reject_retired_flag` exit 2 migration hints).
4. P1 / P10 / REQ26 foundation contracts: `tools/device_identity.py` (2-col & 3-col
   `04-device-aliases.csv` with `FB2-09` invalid-header `ValueError`), `tools/project_contract.py`
   (`yaml-file`, `fabricstudio_web_url`, `issue-tracker` `google_proxy`/`instance`/URL->ID,
   `common.mgmt.bcm`, `normalize_host_port_label`, 5-input `compute_eth_validation_provenance`),
   `infra/requirements-issue-tracker-engine.txt`, and `passlib==1.7.4` in `infra/dependencies.json`.
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))


def _stdlib_only_imports(path: Path, allowed_local: set[str]) -> set[str]:
    stdlib = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names) | {
        "__future__", "argparse", "collections", "contextlib", " copy", "copy", "csv",
        "dataclasses", "errno", "fnmatch", "functools", "hashlib", "io", "ipaddress",
        "json", "os", "pathlib", "posixpath", "re", "stat", "sys", "types", "typing",
        "urllib",
    }
    bad: set[str] = set()
    tree = ast.parse(path.read_bytes(), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib and top not in allowed_local:
                    bad.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                if node.module and node.module.split(".", 1)[0] not in allowed_local:
                    bad.add(node.module)
            elif node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib and top not in allowed_local:
                    bad.add(top)
    return bad


def _v2_base_header(vlan_groups: int = 1, evpn_groups: int = 1) -> list[str]:
    base = [
        "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
        "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
    ]
    vlan = ["vlan_id", "svi_ip", "netmask", "vlan_ports"] * vlan_groups
    fixed = [
        "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac",
        "peerlink_ports", "vrl",
    ]
    evpn = [
        "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
        "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
    ] * evpn_groups
    return base + vlan + fixed + evpn


class DevicesCsvAndSnContractTests(unittest.TestCase):
    """REQ25 + REQ24: tools/devices_csv.py, SN rules, and parse_device_csv_layout."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk22a1-devcsv-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_devices_csv_is_pure_stdlib_and_registers_config_method_and_sn(self) -> None:
        from tools import devices_csv

        self.assertEqual(
            set(),
            _stdlib_only_imports(ROOT / "tools/devices_csv.py", {"device_identity", "cli_args", "tools"}),
        )
        self.assertEqual(("config_method", "sn"), tuple(devices_csv.REGISTERED_EXTENSION_COLUMNS))
        self.assertTrue(devices_csv.REGISTERED_EXTENSION_COLUMNS["sn"].globally_unique)
        self.assertFalse(devices_csv.REGISTERED_EXTENSION_COLUMNS["config_method"].globally_unique)

    def test_sn_normalization_rejects_placeholders_mac_shapes_and_duplicates(self) -> None:
        from tools import device_identity, devices_csv

        self.assertEqual("", device_identity.normalize_sn(""))
        self.assertEqual("", device_identity.normalize_sn("  na  "))
        self.assertEqual("", device_identity.normalize_sn("N/A"))
        self.assertEqual("", device_identity.normalize_sn("-"))
        self.assertEqual("MT2412XZ00A1", device_identity.normalize_sn("  mt2412xz00a1 "))
        self.assertEqual("SN_IB-9901", device_identity.validate_serial_number("sn_ib-9901"))

        for bad_sn in (
            "NONE", "none", "TBD", "tbd", "NULL", "null", "UNKNOWN", "unknown",
            "DEFAULT", "PLACEHOLDER", "UNSPECIFIED", "0000", "00000000", "----", "____",
            "AB3", "A" * 33, "SN WITH SPACE", "SN/01",
            "02:00:00:00:00:01", "02-00-00-00:00-01", "02-00-00-00-00-01",
            "0200.0000.0001", "0200-0000-0001", "020000000001", "aabbccddeeff",
        ):
            with self.subTest(bad_sn=bad_sn), self.assertRaises(ValueError):
                device_identity.normalize_sn(bad_sn)
        with self.assertRaises(ValueError):
            device_identity.normalize_sn("NA", allow_empty=False)

        dup_csv = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,sn\n"
            "leaf-01,eth,oob-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,,,,,,mt2400dup01\n"
            "ib-01,ib,NA,192.0.2.21,24,192.0.2.1,,,,,,,MT2400DUP01\n"
        )
        with self.assertRaisesRegex(ValueError, "MT2400DUP01"):
            devices_csv.read_columns(dup_csv)

    def test_layout_strips_extensions_rejects_bad_headers_and_guards_metadata_shift(self) -> None:
        from tools import devices_csv, project_contract

        bare = _v2_base_header(vlan_groups=1, evpn_groups=1)
        meta = list(project_contract.DEVICE_SOURCE_METADATA_COLUMNS)

        for ext in (["sn"], ["config_method", "sn"], ["sn", "config_method"]):
            for tail in ([], meta):
                header = bare + ext + tail
                layout = project_contract.parse_device_csv_layout(header, 2)
                self.assertEqual((12,), layout.vlan_group_starts)
                self.assertEqual((23,), layout.evpn_group_starts)
                self.assertEqual(len(bare) + len(ext), layout.metadata_start)
                self.assertEqual(header.index("sn"), layout.sn_index)

        for bad_header in (
            bare + [""],
            bare + ["sn", "sn"],
            bare + ["config_method", "sn", "config_method"],
            ["sn"] + bare,
            bare[:14] + ["sn"] + bare[14:],
            bare + ["unknown_ext_col"],
            bare + meta + ["sn"],
        ):
            with self.subTest(bad_header=bad_header[-3:]), self.assertRaises(ValueError):
                project_contract.parse_device_csv_layout(bad_header, 2)

        # Source-metadata 3-col delimiter-shift safety: omitting an intermediate comma
        # when source_yaml_* columns are at the tail MUST fail closed, never shifting into `sn`!
        header_with_meta = bare + ["sn"] + meta
        shifted_row = ["leaf-01", "eth", "oob-leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11"]
        # Deliberately 1 column short (omitted comma before sn), placing base64 token at sn index:
        shifted_row += [""] * (len(bare) - len(shifted_row))
        shifted_row += ["Z3ppcA==", "a" * 64, "b" * 64]
        self.assertEqual(len(header_with_meta) - 1, len(shifted_row))
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(header_with_meta)
        writer.writerow(shifted_row)
        with self.assertRaisesRegex(ValueError, "source_yaml|source metadata|列数"):
            devices_csv.read_columns(buf.getvalue(), schema_version=2)

        # Declarative registry extensibility: adding 1 spec to a custom registry works automatically
        from types import MappingProxyType
        ext_reg = MappingProxyType({
            **devices_csv.REGISTERED_EXTENSION_COLUMNS,
            "rack_slot": devices_csv.ExtensionColumnSpec(
                name="rack_slot",
                default="U01",
                globally_unique=True,
                normalizer=lambda raw, _dt: str(raw or "").strip().upper() or "U01",
            ),
        })
        ext_csv = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,sn,rack_slot\n"
            "leaf-01,eth,oob-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,,,,,,MT2500EXT001,u12\n"
        )
        ext_rows = devices_csv.read_columns(ext_csv, registry=ext_reg)
        self.assertEqual("U12", ext_rows[0]["rack_slot"])
        self.assertEqual("U12", ext_rows[0].rack_slot)

    def test_read_columns_disambiguates_netmasks_pads_short_rows_and_computes_identity(self) -> None:
        from tools import devices_csv

        header = _v2_base_header(vlan_groups=2, evpn_groups=1) + ["config_method", "sn"]
        r_both = [""] * len(header)
        r_both[:12] = [
            "leaf-01", "eth", "oob-leaf", "192.0.2.11", "24", "192.0.2.1",
            "02-00-00-00-00-11", "198.51.100.11", "25", "198.51.100.1",
            "02:00:00:00:00:12", "203.0.113.11",
        ]
        r_both[12:16] = ["110", "192.0.2.129", "26", "swp1"]
        r_both[27:36] = ["vrf_prod", "1001", "4001", "192.0.2.200", "2001", "210", "198.51.100.129", "27", "swp2"]
        r_both[-2:] = ["ztp", "mt2501eth001"]

        r_sn_only = [""] * len(header)
        r_sn_only[:7] = ["ib-01", "ib", "NA", "192.0.2.21", "24", "192.0.2.1", "NA"]
        r_sn_only[-2:] = ["ztp", "mt2501ib0001"]

        r_pending = [""] * len(header)
        r_pending[:7] = ["nvl-01", "nvl", "NA", "192.0.2.31", "24", "192.0.2.1", ""]
        r_pending[-2:] = ["ztp", "NA"]

        # 7-col server_ufm short row omitting all trailing commas!
        r_ufm_short = ["ufm-01", "server_ufm", "NA", "192.0.2.41", "28", "192.0.2.1", "02:00:00:00:00:41"]

        csv_file = self.workdir / "02-devices_config.csv"
        with csv_file.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            for row in (r_both, r_sn_only, r_pending, r_ufm_short):
                w.writerow(row)

        rows = devices_csv.read_columns(csv_file)
        self.assertEqual(4, len(rows))
        by_host = {r["hostname"]: r for r in rows}

        leaf = by_host["leaf-01"]
        self.assertEqual("24", leaf.eth0_netmask)
        self.assertEqual("25", leaf["eth1_netmask"])
        self.assertEqual("02:00:00:00:00:11", leaf.eth0_mac)
        self.assertEqual("MT2501ETH001", leaf.sn)
        self.assertTrue(leaf.has_ztp_identity)
        self.assertEqual("mac+sn", leaf.identity_mode)
        self.assertEqual(1, len(leaf.vlan_groups))
        self.assertEqual("26", leaf.vlan_groups[0]["netmask"])
        self.assertEqual(1, len(leaf.evpn_groups))
        self.assertEqual("27", leaf.evpn_groups[0]["netmask"])

        self.assertEqual((True, "sn", "MT2501IB0001"), (by_host["ib-01"].has_ztp_identity, by_host["ib-01"].identity_mode, by_host["ib-01"].sn))
        self.assertEqual((False, "pending", ""), (by_host["nvl-01"].has_ztp_identity, by_host["nvl-01"].identity_mode, by_host["nvl-01"].sn))
        self.assertEqual((True, "mac", "28", ""), (by_host["ufm-01"].has_ztp_identity, by_host["ufm-01"].identity_mode, by_host["ufm-01"].eth0_netmask, by_host["ufm-01"].config_method))

        ib_only = devices_csv.read_columns(
            csv_file,
            columns=("hostname", "type", "eth0_ip", "eth0_netmask", "sn", "identity_mode"),
            types=("ib", "server_ufm"),
        )
        self.assertEqual(["ib-01", "ufm-01"], [r["hostname"] for r in ib_only])
        self.assertEqual(("hostname", "type", "eth0_ip", "eth0_netmask", "sn", "identity_mode"), tuple(ib_only[0].keys()))

        with self.assertRaisesRegex(ValueError, "eth0_netmask"):
            devices_csv.read_columns(csv_file, columns=("hostname", "netmask"))

        # CLI verification: --help zero side effects, tsv & json, allow_abbrev=False, no -v/--verbose
        help_res = subprocess.run(
            [sys.executable, "-m", "tools.devices_csv", "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, help_res.returncode, help_res.stderr)
        self.assertIn("usage:", help_res.stdout.casefold())
        self.assertNotIn("--verbose", help_res.stdout)

        tsv_res = subprocess.run(
            [
                sys.executable, "-m", "tools.devices_csv",
                "--file", str(csv_file),
                "--columns", "hostname,sn,identity_mode",
                "--types", "eth,ib",
                "--format", "tsv",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, tsv_res.returncode, tsv_res.stderr)
        self.assertEqual(
            ["leaf-01\tMT2501ETH001\tmac+sn", "ib-01\tMT2501IB0001\tsn"],
            tsv_res.stdout.strip().splitlines(),
        )

        json_res = subprocess.run(
            [
                sys.executable, "-m", "tools.devices_csv",
                "--file", str(csv_file),
                "--columns", "hostname,eth0_netmask,has_ztp_identity",
                "--types", "server_ufm",
                "--format", "json",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, json_res.returncode, json_res.stderr)
        self.assertEqual(
            [{"hostname": "ufm-01", "eth0_netmask": "28", "has_ztp_identity": True}],
            json.loads(json_res.stdout),
        )

        for bad_cli in (["--fil", str(csv_file)], ["-v", "--file", str(csv_file)]):
            bad_res = subprocess.run(
                [sys.executable, "-m", "tools.devices_csv", *bad_cli],
                cwd=ROOT, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(2, bad_res.returncode)


class ProjectLoaderAndBoundaryTests(unittest.TestCase):
    """REQ19 / ARCH-A2: tools/project_loader.py, Apache non-overlap, .gitignore & _package_common.py."""

    EXPECTED_16_DIRS = (
        "tools",
        "infra",
        "monitor/issue-tracker",
        "ethernet/monitor",
        "spectrumX/monitor",
        "infiniband/monitor",
        "nvlink/monitor",
        "infiniband/bringup",
        "infiniband/bringup/xdr-initial-setup",
        "infiniband/bringup/xdr-upgrade",
        "infiniband/bringup/ufm-setup-upgrade",
        "nvlink/bringup",
        "nvlink/bringup/initial-setup",
        "nvlink/bringup/upgrade",
        "nvlink/bringup/nmx-setup",
        "ztp/backup",
    )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk22a1-loader-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_project_files_link_dirs_exact_16_and_disjoint_from_apache_aliases(self) -> None:
        from infra.apache import boundary
        from tools import project_contract, project_loader

        self.assertEqual(self.EXPECTED_16_DIRS, project_loader.PROJECT_FILES_LINK_DIRS)
        self.assertEqual(self.EXPECTED_16_DIRS, project_contract.PROJECT_FILES_LINK_DIRS)
        self.assertEqual(16, len(project_loader.PROJECT_FILES_LINK_DIRS))

        fake_http_root = "/srv/http-ztp"
        for ztp_prefix in ("/ztp", "/custom/ztp-pub"):
            entries = boundary.published_alias_entries(fake_http_root, ztp_url_prefix=ztp_prefix)
            published_rel_paths: set[str] = set()
            for directive, _url, target in entries:
                if directive == "Alias" and target.startswith(fake_http_root + "/"):
                    rel = target[len(fake_http_root) + 1:].rstrip("/")
                    published_rel_paths.add(rel)
            self.assertTrue(published_rel_paths)
            for link_dir in project_loader.PROJECT_FILES_LINK_DIRS:
                for pub_rel in published_rel_paths:
                    self.assertNotEqual(link_dir, pub_rel)
                    self.assertFalse(
                        link_dir.startswith(pub_rel + "/"),
                        f"{link_dir} resides inside Apache-published Alias {pub_rel}",
                    )

    def test_gitignore_and_package_common_exclude_project_files_links(self) -> None:
        from tools import _package_common, project_contract, project_loader

        gitignore_lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("**/project-files", gitignore_lines)
        for link_dir in project_loader.PROJECT_FILES_LINK_DIRS:
            candidate = f"{link_dir}/project-files"
            proc = subprocess.run(
                ["git", "--no-optional-locks", "check-ignore", "--no-index", "--quiet", "--", candidate],
                cwd=ROOT, capture_output=True, check=False,
            )
            self.assertEqual(0, proc.returncode, f"{candidate} must be ignored by .gitignore")
            self.assertIsNotNone(project_contract.transfer_exclude_reason(candidate))

        self.assertIn("**/project-files", project_contract.rsync_excludes())

        # Verify PackageFilter rejects **/project-files symlinks
        proj = self.root / "DAY0-Prepare/site-demo"
        proj.mkdir(parents=True)
        (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (proj / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
        (self.root / "tools").mkdir(parents=True)
        (self.root / "tools/project-files").symlink_to("../DAY0-Prepare/site-demo")
        with mock.patch.multiple(_package_common, ROOT=self.root, DAY0=self.root / "DAY0-Prepare"):
            managed = _package_common.setup_managed_links()
            self.assertIn("tools/project-files", managed)
            pf = _package_common.PackageFilter(
                proj,
                self.root / "out.tar.gz",
                include_images=False,
                include_apps=False,
                include_firmware=False,
                max_file_size=50 * 1024 * 1024,
                day0_all=False,
                artifact_kind="download",
            )
            ti = tarfile.TarInfo("./tools/project-files")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "../DAY0-Prepare/site-demo"
            self.assertIsNone(pf(ti))

    def _populate_project(self, proj: Path, host_prefix: str = "sw") -> None:
        proj.mkdir(parents=True, exist_ok=True)
        (proj / "01-global.yaml").write_bytes((ROOT / "DAY0-Prepare/template/01-global.yaml").read_bytes())
        (proj / "02-dhcp-subnet_config.csv").write_bytes(
            (ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv").read_bytes()
        )
        header = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0]
        cols = header.split(",")
        r1 = [""] * len(cols)
        for col_name, col_val in (
            ("hostname", f"{host_prefix}-eth01"),
            ("type", "eth"),
            ("template", "oob-leaf"),
            ("eth0_ip", "192.0.2.11"),
            ("eth0_gw", "192.0.2.1"),
            ("eth0_mac", "02:00:00:00:00:11"),
            ("sn", f"MT2500{host_prefix.upper()}01"),
        ):
            r1[cols.index(col_name)] = col_val
        r1[cols.index("eth0_ip") + 1] = "24"
        ufm_width = cols.index("eth0_mac") + 1
        r2 = [""] * ufm_width
        for col_name, col_val in (
            ("hostname", f"{host_prefix}-ufm01"),
            ("type", "server_ufm"),
            ("template", "NA"),
            ("eth0_ip", "198.51.100.21"),
            ("eth0_gw", "198.51.100.1"),
            ("eth0_mac", "02:00:00:00:00:21"),
        ):
            r2[cols.index(col_name)] = col_val
        r2[cols.index("eth0_ip") + 1] = "24"
        with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            w.writerow(r1)
            w.writerow(r2)
        (proj / "ib.csv").symlink_to("02-devices_config.csv")
        (proj / "04-device-aliases.csv").write_text(
            f"P2P Device Name,Alias,Generator Name\nP2P-{host_prefix}-01,{host_prefix}-eth01,gen-{host_prefix}-01\n",
            encoding="utf-8",
        )

    def test_resolve_project_dir_3_tiers_and_cross_project_mismatch_fence(self) -> None:
        from tools import project_loader

        day0 = self.root / "DAY0-Prepare"
        proj_a = day0 / "proj-alpha"
        proj_b = day0 / "proj-beta"
        self._populate_project(proj_a, "alpha")
        self._populate_project(proj_b, "beta")
        (day0 / "template").mkdir(parents=True)

        script_dir = self.root / "infiniband/bringup/nmx-setup"
        script_dir.mkdir(parents=True)
        caller = script_dir / "nmx-setup.py"
        caller.write_text("# stub\n", encoding="utf-8")

        # No active project and no project-files -> fails closed
        with self.assertRaises(project_loader.ProjectResolutionError):
            project_loader.resolve_project_dir(caller_file=caller, http_root=self.root)

        # Tier 1: explicit cli_project works by name and by path even without activate-project
        self.assertEqual(proj_b, project_loader.resolve_project_dir("proj-beta", caller_file=caller, http_root=self.root))
        self.assertEqual(proj_a, project_loader.resolve_project_dir(str(proj_a), caller_file=caller, http_root=self.root))
        with self.assertRaises(project_loader.ProjectResolutionError):
            project_loader.resolve_project_dir("template", caller_file=caller, http_root=self.root)

        # Tier 3: fallback activate-project when caller has no project-files
        pointer = day0 / "activate-project"
        pointer.symlink_to("proj-alpha")
        self.assertEqual(proj_a, project_loader.resolve_project_dir(caller_file=caller, http_root=self.root))

        # Tier 2: caller sibling project-files matching activate-project -> succeeds
        pf_link = script_dir / "project-files"
        pf_link.symlink_to(project_loader.project_files_link_target("infiniband/bringup/nmx-setup"))
        self.assertEqual(proj_a, project_loader.resolve_project_dir(caller_file=caller, http_root=self.root))

        # Cross-project mismatch between caller project-files and activate-project MUST fail closed!
        pf_link.unlink()
        pf_link.symlink_to("../../../DAY0-Prepare/proj-beta")
        with self.assertRaisesRegex(project_loader.ProjectResolutionError, "proj-beta.*proj-alpha|proj-alpha.*proj-beta|不一致|mismatch"):
            project_loader.resolve_project_dir(caller_file=caller, http_root=self.root)

        # Explicit cli_project still overrides cleanly without consulting broken links
        self.assertEqual(proj_b, project_loader.resolve_project_dir("proj-beta", caller_file=caller, http_root=self.root))

    def test_ufm_login_fqdn_and_short_alias_resolve_to_one_planned_host(self) -> None:
        from tools import project_loader

        proj = self.root / "DAY0-Prepare/proj-ufm"
        self._populate_project(proj, "ctx")
        devices = proj / "02-devices_config.csv"
        devices.write_text(devices.read_text().replace("ctx-ufm01", "ufm01.lab.example"), encoding="utf-8")
        aliases = proj / "04-device-aliases.csv"
        rows = ("Source,P2P Device Name,Alias,Generator Name\n"
                "bcm,ufm-01,ufm01.lab.example,\nufm,ufm-01,ufm01,\n")
        aliases.write_text(rows, encoding="utf-8")
        ctx = project_loader.load_project_context(proj, http_root=self.root)
        self.assertFalse(ctx.aliases.diagnostics)
        self.assertEqual("ufm01.lab.example", ctx.get_device("ufm01").hostname)
        for alias in ("ufm01.lab.example", "ufm01"):
            self.assertEqual("ufm-01", ctx.aliases.alias_to_canonical[alias])
        # An alias of an independent inventory switch is still a conflict.
        aliases.write_text(rows + "manual,other,ctx-eth01,\n", encoding="utf-8")
        bad = project_loader.load_project_context(proj, http_root=self.root)
        self.assertIn("alias_claimed_by_multiple_devices", {d.reason for d in bad.aliases.diagnostics})

    def test_load_project_context_readonly_short_rows_ib_subset_and_aliases(self) -> None:
        from tools import project_loader

        proj = self.root / "DAY0-Prepare/proj-ctx"
        self._populate_project(proj, "ctx")
        ctx = project_loader.load_project_context(proj, http_root=self.root)

        self.assertEqual(proj, ctx.project_dir)
        self.assertEqual(2, ctx.global_cfg["schema_version"])
        self.assertEqual(2, len(ctx.devices))
        self.assertIn("ctx-eth01", ctx.devices_by_host)
        self.assertIn("ctx-ufm01", ctx.devices_by_host)
        self.assertEqual(1, len(ctx.devices_by_family["eth"]))
        self.assertEqual(1, len(ctx.devices_by_family["ib"]))
        self.assertEqual((), ctx.devices_by_family["nvl"])
        self.assertEqual(3, len(ctx.subnets))
        self.assertEqual("p2p-ctx-01", ctx.aliases.generator_to_canonical.get("gen-ctx-01"))

        with self.assertRaises(TypeError):
            ctx.global_cfg["mutated"] = 1  # type: ignore[index]
        with self.assertRaises(TypeError):
            ctx.devices_by_host["mutated"] = None  # type: ignore[index]

        # Drift in independent ib.csv fails closed
        (proj / "ib.csv").unlink()
        header = (proj / "02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0]
        drift_row = ["ctx-ufm01", "server_ufm", "NA", "198.51.100.99", "24", "198.51.100.1", "02:00:00:00:00:21"]
        (proj / "ib.csv").write_text(header + "\n" + ",".join(drift_row) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "ib.csv"):
            project_loader.load_project_context(proj, http_root=self.root)


class CliArgsSingleSourceTests(unittest.TestCase):
    """REQ23: tools/cli_args.py stdlib dictionary, 19+ add_* helpers, and retired flag hints."""

    def test_cli_args_pure_stdlib_all_helpers_and_retired_flag_rejection(self) -> None:
        from tools import cli_args

        self.assertEqual(set(), _stdlib_only_imports(ROOT / "tools/cli_args.py", set()))
        with self.assertRaises(ValueError):
            cli_args.create_parser(prog="bad.py", allow_abbrev=True)

        parser = cli_args.create_parser(prog="demo-tool.py", description="Demo unified CLI")
        with self.assertRaises(ValueError):
            parser.add_argument("-v", "--verbose", action="store_true")

        cli_args.add_project_arg(parser)
        cli_args.add_expect_project_arg(parser)
        cli_args.add_project_dir_arg(parser)
        cli_args.add_deployment_scope_arg(parser)
        cli_args.add_ztp_monitor_scope_arg(parser)
        cli_args.add_scope_arg(parser, choices=("prod", "air"), default="prod")
        cli_args.add_device_type_arg(parser, choices=("ib", "server_ufm"))
        cli_args.add_component_type_arg(parser, choices=("os", "bios", "cpld"))
        cli_args.add_devices_arg(parser)
        cli_args.add_devices_file_arg(parser)
        cli_args.add_inventory_rules_arg(parser)
        cli_args.add_jobs_arg(parser, default=8)
        cli_args.add_connect_timeout_arg(parser, default=10)
        cli_args.add_since_minutes_arg(parser, default=60)
        cli_args.add_monitor_interval_arg(parser, default=30)
        cli_args.add_yes_arg(parser)
        cli_args.add_output_dir_arg(parser)
        cli_args.add_output_file_arg(parser)
        cli_args.add_json_arg(parser)
        cli_args.reject_retired_flag(parser, "--type", replacement="--scope")
        cli_args.reject_retired_flag(parser, ("-v", "--verbose"), replacement=None)
        cli_args.reject_retired_flag(parser, "--force", replacement="--allow-unhealthy")

        help_text = parser.format_help()
        for expected_flag in (
            "--project", "--expect-project", "--project-dir", "--deployment-scope",
            "--ztp-monitor-scope", "--scope", "--device-type", "--component-type",
            "--devices", "--devices-file", "--inventory-rules", "--jobs",
            "--connect-timeout", "--since-minutes", "--monitor-interval",
            "--yes", "--output-dir", "--output", "--json",
        ):
            self.assertIn(expected_flag, help_text)

        parsed = parser.parse_args([
            "-p", "site-a", "--deployment-scope", "air", "--scope", "prod",
            "--device-type", "server_ufm", "--devices", "sw[01-04]", "--jobs", "16",
            "-y", "--json", "-o", "/tmp/out.json",
        ])
        self.assertEqual("site-a", parsed.project)
        self.assertEqual("air", parsed.deployment_scope)
        self.assertEqual("prod", parsed.scope)
        self.assertEqual("server_ufm", parsed.device_type)
        self.assertEqual("sw[01-04]", parsed.devices)
        self.assertEqual(16, parsed.jobs)
        self.assertTrue(parsed.yes)
        self.assertTrue(parsed.json)
        self.assertEqual("/tmp/out.json", parsed.output)

        # Abbreviated flags, empty --devices, and retired flags all exit 2 cleanly
        for argv, hint in (
            (["--proj", "site-a"], None),
            (["--devices", "   "], None),
            (["--jobs", "0"], None),
            (["--type", "prod"], "--scope"),
            (["--type=air"], "--scope"),
            (["-v"], "verbose"),
            (["--force"], "--allow-unhealthy"),
        ):
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr), self.assertRaises(SystemExit) as ctx:
                parser.parse_args(argv)
            self.assertEqual(2, ctx.exception.code, argv)
            if hint is not None:
                self.assertIn(hint, stderr.getvalue().casefold() if hint == "verbose" else stderr.getvalue())


class GlobalContractsAliasesDepsAndProvenanceTests(unittest.TestCase):
    """P1 / P10 / REQ26 contracts in device_identity, project_contract, dependencies.json & template."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mk22a1-contracts-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_device_aliases_2col_3col_generator_name_and_fb2_09_invalid_header(self) -> None:
        from tools import device_identity

        csv_3col = (
            "P2P Device Name,Alias,Generator Name\n"
            "P2P-LEAF-01,eth-leaf-01,fs-leaf-01\n"
            "eth-leaf-02,eth-leaf-02,fs-leaf-02\n"
            "P2P-LEAF-03,eth-leaf-03\n"
            "# --- AUTO-GENERATED-ALIASES ---\n"
            "P2P Device Name,Alias\n"
            "P2P-SRV-01,host-srv-01\n"
        )
        alias_path = self.workdir / "04-device-aliases.csv"
        alias_path.write_text(csv_3col, encoding="utf-8")
        snap = device_identity.read_device_aliases(alias_path)
        self.assertEqual("loaded", snap.state)
        self.assertEqual(3, snap.header_columns)
        self.assertEqual("p2p-leaf-01", snap.alias_to_canonical["eth-leaf-01"])
        self.assertEqual("p2p-leaf-03", snap.alias_to_canonical["eth-leaf-03"])
        self.assertEqual("p2p-srv-01", snap.alias_to_canonical["host-srv-01"])
        self.assertEqual("p2p-leaf-01", snap.generator_to_canonical["fs-leaf-01"])
        self.assertEqual("eth-leaf-02", snap.generator_to_canonical["fs-leaf-02"])

        csv_hosts = ["eth-leaf-01.site.invalid", "eth-leaf-02.site.invalid", "eth-spine-01"]
        self.assertEqual("eth-spine-01", device_identity.resolve_generator_name("eth-spine-01", csv_hosts, snap))
        self.assertEqual("eth-leaf-01.site.invalid", device_identity.resolve_generator_name("fs-leaf-01", csv_hosts, snap))
        self.assertEqual("eth-leaf-02.site.invalid", device_identity.resolve_generator_name("fs-leaf-02", csv_hosts, snap))

        # FB2-09: corrupt / missing header raises clear ValueError in read_device_aliases!
        for bad_alias in (
            "P2P Device Name,Alias,WrongThirdCol\nsw01,a01,x\n",
            "sw01,alias01\n",
        ):
            alias_path.write_text(bad_alias, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "04-device-aliases.csv|header"):
                device_identity.read_device_aliases(alias_path)

    def test_global_yaml_p1_p10_req26_schemas_and_url_spreadsheet_extraction(self) -> None:
        from tools import project_contract

        # 1) yaml-file across {eth, spx, ib, nvl}
        doc = {
            "schema_version": 2,
            "switches": [
                {"eth": {"version": "5.16.4", "yaml-file": {
                    "source": "fabricstudio",
                    "input": "fabricstudio/eth-inventory.xlsx",
                    "site": "site01",
                    "cluster_config": "fabricstudio/cluster.yaml",
                    "group_contract": "fabricstudio/inventory.ini",
                }}},
                {"spx": {"version": "5.19.0", "yaml-file": {
                    "source": "fabricstudio",
                    "input": "fabricstudio/spx.yaml",
                    "planes": [0, 1],
                }}},
                {"ib": {"version": "25-03-2008", "yaml-file": {"source": "external", "dir": "import-configs/ib"}}},
                {"nvl": {"version": "25.02.4347"}},
            ],
        }
        policies = project_contract.normalize_switch_yaml_file_policy(doc)
        self.assertEqual("fabricstudio", policies["eth"]["source"])
        self.assertEqual("site01", policies["eth"]["site"])
        self.assertEqual((0, 1), policies["spx"]["planes"])
        self.assertEqual("import-configs/ib", policies["ib"]["dir"])
        self.assertEqual("built-in", policies["nvl"]["source"])

        for bad_family, bad_yf in (
            ("ib", {"source": "fabricstudio"}),
            ("nvl", {"source": "fabricstudio"}),
            ("eth", {"source": "built-in", "dir": "import-configs/eth"}),
            ("eth", {"source": "fabricstudio", "planes": [0]}),
            ("spx", {"source": "fabricstudio", "site": "site01"}),
            ("eth", {"source": "external", "dir": "../escape"}),
        ):
            with self.subTest(family=bad_family, yf=bad_yf), self.assertRaises(ValueError):
                project_contract.normalize_yaml_file_block(bad_family, bad_yf)

        # 2) common.mgmt.http.fabricstudio_web_url
        self.assertEqual(
            "https://203.0.113.80:8443",
            project_contract.validate_fabricstudio_web_url("https://203.0.113.80:8443"),
        )
        for bad_url in (
            "https://localhost:8443",
            "http://127.0.0.1:8080",
            "https://user:secret@203.0.113.80:8443",
            "ftp://203.0.113.80",
            "",
        ):
            with self.subTest(bad_url=bad_url), self.assertRaises(ValueError):
                project_contract.validate_fabricstudio_web_url(bad_url)

        # 3) common.mgmt.issue-tracker URL -> spreadsheet_id + google_proxy + instance
        sheet_url = "https://docs.google.com/spreadsheets/d/1A9IOa3jNXqDfh4B3cllI5q18f9FwMx8U4xQE2gIffO0/edit?gid=552996974#gid=552996974"
        it_doc = {
            "schema_version": 2,
            "common": {"mgmt": {"issue-tracker": {
                "status": "enabled",
                "spreadsheet_id": sheet_url,
                "google_proxy": "socks5h://proxyuser:proxypass@192.0.2.100:1080",
                "instance": "pod1",
            }}},
        }
        norm_it = project_contract.normalize_issue_tracker_policy(it_doc)
        self.assertEqual("1A9IOa3jNXqDfh4B3cllI5q18f9FwMx8U4xQE2gIffO0", norm_it["spreadsheet_id"])
        self.assertEqual("socks5h://proxyuser:proxypass@192.0.2.100:1080", norm_it["google_proxy"])
        self.assertEqual("pod1", norm_it["instance"])
        self.assertEqual(
            "socks5h://***@192.0.2.100:1080",
            project_contract.redact_proxy_url(norm_it["google_proxy"]),
        )
        for bad_it in (
            {"status": "enabled", "spreadsheet_id": "http://docs.google.com/spreadsheets/d/" + "A" * 25},
            {"status": "enabled", "spreadsheet_id": "https://evil.example.invalid/spreadsheets/d/" + "A" * 25},
            {"status": "enabled", "spreadsheet_id": "A" * 22, "google_proxy": "ftp://192.0.2.100:21"},
            {"status": "enabled", "spreadsheet_id": "A" * 22, "instance": "=CMD()"},
        ):
            with self.subTest(bad_it=bad_it), self.assertRaises(ValueError):
                project_contract.normalize_issue_tracker_policy({"schema_version": 2, "common": {"mgmt": {"issue-tracker": bad_it}}})

        # 4) common.mgmt.bcm
        self.assertEqual("absent", project_contract.normalize_bcm_policy({"schema_version": 2})["presence"])
        bcm_doc = {
            "schema_version": 2,
            "common": {"mgmt": {"bcm": {
                "status": "enabled",
                "endpoint": "https://198.51.100.10:8081",
                "verify_tls": "bcm-ca.pem",
            }}},
        }
        bcm = project_contract.normalize_bcm_policy(bcm_doc)
        self.assertEqual("enabled", bcm["status"])
        self.assertEqual("bcm-admin.pem", bcm["cert"])
        self.assertEqual("bcm-admin.key", bcm["key"])
        self.assertEqual("bcm-ca.pem", bcm["verify_tls"])
        for bad_bcm in (
            {"status": "enabled"},
            {"status": "enabled", "endpoint": "http://198.51.100.10:8081"},
            {"status": "enabled", "endpoint": "https://localhost:8081"},
            {"status": "enabled", "endpoint": "https://198.51.100.10:8081", "key": "../secret.key"},
        ):
            with self.subTest(bad_bcm=bad_bcm), self.assertRaises(ValueError):
                project_contract.normalize_bcm_policy({"schema_version": 2, "common": {"mgmt": {"bcm": bad_bcm}}})

    def test_5input_provenance_tracks_host_interfaces_absence_create_update_delete(self) -> None:
        from tools import project_contract

        proj = self.workdir / "proj-prov"
        rules = proj / "p2p-rules"
        rules.mkdir(parents=True)
        archive = self.workdir / "20261219-0100-prod.tar.gz"
        archive.write_bytes(b"archive-v1")
        dot = self.workdir / "site-lldpq.dot"
        dot.write_bytes(b"graph G {}")
        (proj / "p2p.xlsx").write_bytes(b"p2p-v1")
        (rules / "01-inventory.log").write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        (rules / "02-port-mapping.log").write_text("[Eth-SW]\nmgmt,eth0\n", encoding="utf-8")

        # 1) Both aliases & host_interfaces absent -> zero error, deterministic digest
        p_absent = project_contract.compute_eth_validation_provenance(
            archive=archive, dot=dot, project_dir=proj,
        )
        self.assertEqual("missing", p_absent["inputs"]["host_interfaces"]["state"])
        self.assertEqual("missing", p_absent["inputs"]["device_aliases"]["state"])

        # 2) Create 04-host-interfaces.csv -> digest changes
        hi_csv = proj / "04-host-interfaces.csv"
        hi_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,gpu-01,MT2500GPU001,rf0,02:00:00:00:09:01,192.0.2.91,,2026-12-19T00:00:00Z\n",
            encoding="utf-8",
        )
        p_created = project_contract.compute_eth_validation_provenance(
            archive=archive, dot=dot, project_dir=proj,
        )
        self.assertEqual("present", p_created["inputs"]["host_interfaces"]["state"])
        self.assertNotEqual(p_absent["provenance_sha256"], p_created["provenance_sha256"])

        # 3) Re-run with identical inputs -> exact same digest
        p_same = project_contract.compute_eth_validation_provenance(
            archive=archive, dot=dot, project_dir=proj,
        )
        self.assertEqual(p_created["provenance_sha256"], p_same["provenance_sha256"])

        # 4) Update 1 line in 04-host-interfaces.csv -> digest changes
        hi_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,gpu-01,MT2500GPU002,rf0,02:00:00:00:09:02,192.0.2.91,,2026-12-19T01:00:00Z\n",
            encoding="utf-8",
        )
        p_updated = project_contract.compute_eth_validation_provenance(
            archive=archive, dot=dot, project_dir=proj,
        )
        self.assertNotEqual(p_created["provenance_sha256"], p_updated["provenance_sha256"])

        # 5) Update 1 port-mapping rule -> digest changes
        (rules / "02-port-mapping.log").write_text("[Eth-SW]\nmgmt,eth0\nBMC,rf0\n", encoding="utf-8")
        p_rule_changed = project_contract.compute_eth_validation_provenance(
            archive=archive, dot=dot, project_dir=proj,
        )
        self.assertNotEqual(p_updated["provenance_sha256"], p_rule_changed["provenance_sha256"])

        # 6) Delete 04-host-interfaces.csv -> transitions back to missing state cleanly
        hi_csv.unlink()
        p_deleted = project_contract.compute_eth_validation_provenance(
            archive=archive, dot=dot, project_dir=proj,
        )
        self.assertEqual("missing", p_deleted["inputs"]["host_interfaces"]["state"])
        self.assertNotEqual(p_rule_changed["provenance_sha256"], p_deleted["provenance_sha256"])

    def test_engine_reqs_copy_passlib_dep_and_template_host_port_defaults(self) -> None:
        from tools import project_contract

        dst_reqs = ROOT / "infra/requirements-issue-tracker-engine.txt"
        self.assertTrue(dst_reqs.is_file())
        self.assertGreater(dst_reqs.stat().st_size, 1024)

        deps = json.loads((ROOT / "infra/dependencies.json").read_text(encoding="ascii"))
        self.assertEqual("1.7.4", deps["python_distributions"]["passlib"]["version"])
        self.assertEqual(["passlib"], deps["python_distributions"]["passlib"]["import_names"])

        tmpl_header = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
        self.assertIn("sn", tmpl_header)
        self.assertEqual("sn", tmpl_header[1])
        self.assertEqual("rf0", project_contract.normalize_host_port_label("BMC"))
        self.assertEqual("rf0", project_contract.normalize_host_port_label("ipmi"))
        self.assertEqual("eth0", project_contract.normalize_host_port_label("mgmt"))


if __name__ == "__main__":
    unittest.main()
