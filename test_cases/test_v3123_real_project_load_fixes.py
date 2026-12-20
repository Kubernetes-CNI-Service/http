#!/usr/bin/env python3
"""v3.1.23 real-project load/setup/lifecycle/splitter contract & workflow tests (`RP-FIX-A`).

Covers:
1. `DAY0-Prepare/01-a-setup.py` (`--validate` & `_print_next_steps`):
   - Out-of-subnet `nvl`/`ib` switches emit `[WARN]` (`transit_dynamic`) with `error_count == 0`,
     while out-of-subnet Cumulus switches (`eth`/`eth_spx`/`spx`/`air`) remain `[ERROR]`.
   - Unified per-environment (`prod` vs `air`) `seen_macs` tracking flags same-row
     `eth1_mac == eth0_mac` and cross-row `eth1_mac` collisions as `[ERROR]`.
   - `type in {"eth", "eth_spx", "spx", "air"}` with `template=NA`/empty flagged as `[ERROR]`.
   - `yaml-file.source == "built-in"` missing/`NA` `lo_ip` on templates requiring `lo_ip`
     (`oob-leaf`, `border`, `tan-leaf`, `tan-spine`, etc.) flagged as `[ERROR]` in both
     `01-a-setup.py --validate` AND `90-c2-generate_configs.py`, whereas `oobofoob-leaf`
     allows `lo_ip=NA`.
   - `03-air-topology-policy.json` `location_prefix_regex` stripped during P2P-vs-CSV cross-check
     so rack-prefixed names (`a05-oob-pod3-leaf05`) match CSV `short_key` (`oob-pod3-leaf05`).
   - `_print_next_steps` prints `"以下文件需要填入本项目的实际配置信息"` ONLY when files still
     match `template/` or contain placeholder markers, NOT on populated customer projects.
2. `DAY0-Prepare/11-load.py`:
   - `--diff` sandbox copies `tools` & `ztp/tools` with `symlinks=True` ignoring `project-files`
     and `__pycache__`/`*.pyc`, and fast-paths `< 1s` when `current-release.json` inputs match.
   - `--diff` ignores dynamically synthesized `type == "air"` baseline inventory entries not
     managed in raw `02-devices_config.csv` (while still reporting removed manual `air` rows).
   - Multi-IP `common.mgmt.http.address` list preserved on `GlobalSettings.http_addresses` and
     returned by `settings.http_listener_ips` (with `.http_address` keeping primary IP).
   - IB/NVL-only projects (`0` Cumulus switches + `dhcp-server: disabled` + `ztp: disabled`)
     skip Cumulus `b-xlsx_to_dot.py` and run `p2p-to-validation.py` + NVOS generation cleanly.
3. `tools/device_lifecycle.py`:
   - Unselected-device removal check ignores synthesized `type == "air"` entries absent from
     raw `02-devices_config.csv` / baseline raw CSV snapshot.
   - `_next_step_command` emits `python3 infiniband/bringup/bringup.py --devices <host> --project-dir DAY0-Prepare/<proj> --plan`,
     validated directly against `bringup.py`'s real CLI parser.
   - `run_replace_device(..., as_json=True)` / `--json` prints `{"ok": false, "error": "..."}` to
     `stdout` before returning `1` on `DeviceLifecycleError`.
4. `ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py` & `90-c2-generate_configs.py`:
   - `p2p-rules/03-splitter.log` (`explicit_exact` & `explicit_default`) wired into
     `b-xlsx_to_dot.py` splitter profile generation and `_splitter_source_hashes`.
   - Uncabled spare ports with explicit full power-of-2 subport ranges (`s0-1` -> `1to2`,
     `s0-3` -> `1to4`, `s0-7` -> `1to8`) infer breakout cleanly across `b-xlsx_to_dot.py`,
     `90-c2-generate_configs.py`, and `11-load.py` provenance, while ambiguous single-lane
     `swp9s0` without P2P/`03-splitter.log` still fails closed.
"""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import openpyxl
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools"), str(ROOT / "infra")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_cases.module_loader import load_script  # noqa: E402
from tools import project_contract  # noqa: E402


def _owned_temp_root() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir()).resolve()
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    return base


def _public_key_line(seed: int, comment: str) -> str:
    def _part(raw: bytes) -> bytes:
        return struct.pack(">I", len(raw)) + raw

    blob = _part(b"ssh-ed25519") + _part(bytes([seed]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + f" {comment}\n"


def _build_global_doc(
    *,
    dhcp_enabled: bool = True,
    ztp_enabled: bool = True,
    http_address: object = "198.51.100.200",
    eth_yaml_source: str = "built-in",
) -> dict[str, object]:
    doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
    doc["common"]["mgmt"]["dhcp-server"]["status"] = "enabled" if dhcp_enabled else "disabled"
    doc["common"]["mgmt"]["ztp"]["status"] = "enabled" if ztp_enabled else "disabled"
    doc["common"]["mgmt"]["http"]["address"] = http_address
    for item in doc["switches"]:
        if "eth" in item:
            item["eth"]["version"] = "5.18.1"
            item["eth"]["yaml-file"] = {"source": eth_yaml_source}
            item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$rpfixa$safe-eth-hash"
            item["eth"].pop("vrl", None)
        elif "ib" in item:
            item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$rpfixa$safe-ib-hash"
        elif "nvl" in item:
            item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$rpfixa$safe-nvl-hash"
    return doc


def _template_csv_header() -> list[str]:
    return (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")


def _make_csv_row(header: list[str], **fields: str) -> list[str]:
    row = ["NA"] * len(header)
    eth0_nm = fields.pop("eth0_netmask", "24")
    eth1_nm = fields.pop("eth1_netmask", "NA")
    row[header.index("eth0_ip") + 1] = eth0_nm
    row[header.index("eth1_ip") + 1] = eth1_nm
    if "vrl" in header and "vrl" not in fields:
        row[header.index("vrl")] = "false"
    if "config_method" in header and "config_method" not in fields:
        row[header.index("config_method")] = ""
    if "sn" in header and "sn" not in fields:
        row[header.index("sn")] = ""
    for k, v in fields.items():
        row[header.index(k)] = v
    return row


def _write_p2p_workbook(path: Path, sheets: dict[str, list[tuple[str, str, str, str]]]) -> None:
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for title, edges in sheets.items():
        ws = wb.create_sheet(title)
        ws.append(["Source", None, "Dest", None])
        ws.append(["name", "port", "name", "port"])
        for edge in edges:
            ws.append(list(edge))
    wb.save(path)
    wb.close()


class SetupValidateRealProjectAlignmentTests(unittest.TestCase):
    """Item 1: `01-a-setup.py` `--validate`, `90-c2` `lo_ip` gate, `location_prefix_regex`, `_print_next_steps`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.setup = load_script("rpfixa_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
        cls.c2 = load_script("rpfixa_c2", ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixa-setup-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http = self.base / "http"
        self.day0 = self.http / "DAY0-Prepare"
        shutil.copytree(ROOT / "DAY0-Prepare/template", self.day0 / "template", symlinks=True)
        (self.http / "ztp/config/cumulus/template").mkdir(parents=True, exist_ok=True)
        (self.http / "ztp/config/cumulus/template/03-templates-j2").symlink_to(
            ROOT / "ztp/config/cumulus/template/03-templates-j2"
        )
        (self.http / "image").mkdir(parents=True, exist_ok=True)

    def _seed_validate_proj(
        self,
        name: str,
        rows: list[list[str]],
        *,
        p2p_sheets: dict[str, list[tuple[str, str, str, str]]] | None = None,
        policy_doc: dict[str, object] | None = None,
        eth_yaml_source: str = "built-in",
    ) -> Path:
        proj = self.day0 / name
        proj.mkdir(parents=True, exist_ok=True)
        gdoc = _build_global_doc(eth_yaml_source=eth_yaml_source)
        (proj / "01-global.yaml").write_text(yaml.safe_dump(gdoc, sort_keys=False), encoding="utf-8")
        (proj / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "oob-net,198.51.100.0,255.255.255.0,198.51.100.101,198.51.100.120,198.51.100.254,198.51.100.200,oob,yes\n",
            encoding="utf-8",
        )
        hdr = _template_csv_header()
        with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(hdr)
            w.writerows(rows)
        if not os.path.lexists(proj / "ib.csv"):
            (proj / "ib.csv").symlink_to("02-devices_config.csv")
        (proj / "laptop.pub").write_text(_public_key_line(11, "op@rpfixa"), encoding="ascii")
        shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules", dirs_exist_ok=True)
        if policy_doc is not None:
            (proj / "03-air-topology-policy.json").write_text(
                json.dumps(policy_doc, indent=2) + "\n", encoding="utf-8"
            )
        sheets = p2p_sheets or {"OOB_Links": [("oob-leaf-01", "swp1", "server-01", "eno1")]}
        _write_p2p_workbook(proj / "p2p.xlsx", sheets)
        return proj

    def _run_validate_json(self, proj_name: str) -> tuple[int, dict[str, object]]:
        out = io.StringIO()
        with mock.patch.multiple(
            self.setup,
            HERE=str(self.day0),
            HTTP_BASE=str(self.http),
            TEMPLATE_DIR=str(self.day0 / "template"),
            ZTP=str(self.http / "ztp"),
            IMAGE_DIR=str(self.http / "image"),
        ), redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = self.setup.main(["--validate", proj_name, "--json"])
        return rc, json.loads(out.getvalue())

    def test_transit_dynamic_nvl_and_ib_emit_warn_while_eth_out_of_subnet_stays_error(self) -> None:
        hdr = _template_csv_header()
        r_eth_ok = _make_csv_row(
            hdr,
            hostname="oob-leaf-01",
            type="eth",
            template="oob-leaf",
            eth0_ip="198.51.100.11",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:01:11",
            lo_ip="203.0.113.11",
            bgp_asn="65001",
            bgp_ports="swp49",
        )
        r_nvl_transit = _make_csv_row(
            hdr,
            hostname="gb300-r01-nvsw01",
            type="nvl",
            template="NA",
            eth0_ip="10.43.240.51",
            eth0_gw="10.43.240.126",
            eth0_mac="02:00:00:00:02:51",
        )
        r_ib_transit = _make_csv_row(
            hdr,
            hostname="ib-spine-01",
            type="ib",
            template="NA",
            eth0_ip="172.20.1.1",
            eth0_gw="172.20.1.254",
            eth0_mac="02:00:00:00:03:01",
        )
        self._seed_validate_proj(
            "site-transit-ok",
            [r_eth_ok, r_nvl_transit, r_ib_transit],
            p2p_sheets={
                "OOB_Links": [("oob-leaf-01", "swp1", "ib-spine-01", "eth0")],
                "IB_Links": [("ib-spine-01", "1/1/1", "gpu-01", "mlx5_0")],
                "NVL_Links": [("gb300-r01-nvsw01", "swp1", "gpu-01", "nvlink1")],
            },
        )
        rc, doc = self._run_validate_json("site-transit-ok")
        self.assertEqual(0, rc, doc)
        self.assertTrue(doc["ok"], doc)
        self.assertEqual(0, doc["error_count"], doc["errors"])
        warns_joined = "\n".join(doc["warnings"])
        self.assertIn("transit_dynamic", warns_joined)
        self.assertIn("gb300-r01-nvsw01", warns_joined)
        self.assertIn("ib-spine-01", warns_joined)

        # Out-of-subnet Cumulus eth switch MUST still be an [ERROR]!
        r_eth_bad = _make_csv_row(
            hdr,
            hostname="oob-leaf-02",
            type="eth",
            template="oob-leaf",
            eth0_ip="192.168.99.22",
            eth0_gw="192.168.99.1",
            eth0_mac="02:00:00:00:01:22",
            lo_ip="203.0.113.22",
            bgp_asn="65001",
            bgp_ports="swp49",
        )
        self._seed_validate_proj("site-eth-out", [r_eth_bad])
        rc_bad, doc_bad = self._run_validate_json("site-eth-out")
        self.assertEqual(1, rc_bad)
        self.assertFalse(doc_bad["ok"])
        self.assertIn("192.168.99.22", "\n".join(doc_bad["errors"]))

    def test_duplicate_eth1_mac_same_row_and_cross_row_per_env_flagged_as_error(self) -> None:
        hdr = _template_csv_header()
        # 1) Same-row eth1_mac == eth0_mac (real customer bug in sharonai-b300-new!)
        r_same = _make_csv_row(
            hdr,
            hostname="ib-leaf-109",
            type="ib",
            template="NA",
            eth0_ip="198.51.100.11",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:ED:E2:31",
            eth1_ip="198.51.100.12",
            eth1_netmask="24",
            eth1_gw="198.51.100.254",
            eth1_mac="02:00:00:ed:e2:31",
        )
        # 2) Cross-row duplicate eth1_mac
        r_a = _make_csv_row(
            hdr,
            hostname="ib-leaf-110",
            type="ib",
            template="NA",
            eth0_ip="198.51.100.13",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:10:01",
            eth1_ip="198.51.100.14",
            eth1_netmask="24",
            eth1_gw="198.51.100.254",
            eth1_mac="02:00:00:00:10:99",
        )
        r_b = _make_csv_row(
            hdr,
            hostname="ib-leaf-111",
            type="ib",
            template="NA",
            eth0_ip="198.51.100.15",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:11:01",
            eth1_ip="198.51.100.16",
            eth1_netmask="24",
            eth1_gw="198.51.100.254",
            eth1_mac="02:00:00:00:10:99",
        )
        self._seed_validate_proj(
            "site-dup-eth1",
            [r_same, r_a, r_b],
            p2p_sheets={"IB_Links": [("ib-leaf-109", "1/1/1", "ib-leaf-110", "1/1/1")]},
        )
        rc, doc = self._run_validate_json("site-dup-eth1")
        self.assertEqual(1, rc)
        errs_joined = "\n".join(doc["errors"])
        self.assertIn("ib-leaf-109", errs_joined)
        self.assertIn("eth1_mac", errs_joined)
        self.assertIn("ib-leaf-111", errs_joined)

    def test_missing_cumulus_template_and_builtin_lo_ip_caught_in_validate_and_90_c2(self) -> None:
        hdr = _template_csv_header()
        # 1) eth/eth_spx/spx/air with template=NA -> [ERROR]
        r_no_tmpl = _make_csv_row(
            hdr,
            hostname="oob-leaf-notmpl",
            type="eth",
            template="NA",
            eth0_ip="198.51.100.11",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:21:01",
            lo_ip="203.0.113.11",
        )
        # 2) built-in oob-leaf with lo_ip=NA -> [ERROR]
        r_missing_lo = _make_csv_row(
            hdr,
            hostname="oob-leaf-nolo",
            type="eth",
            template="oob-leaf",
            eth0_ip="198.51.100.12",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:21:02",
            lo_ip="NA",
            bgp_asn="65001",
            bgp_ports="swp49",
        )
        # 3) built-in oobofoob-leaf with lo_ip=NA -> ALLOWED!
        r_oobofoob_ok = _make_csv_row(
            hdr,
            hostname="oobofoob-leaf-01",
            type="eth",
            template="oobofoob-leaf",
            eth0_ip="198.51.100.13",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:21:03",
            lo_ip="NA",
            vlan_id="10",
            vlan_ports="swp1-4",
        )
        proj = self._seed_validate_proj(
            "site-tmpl-lo",
            [r_no_tmpl, r_missing_lo, r_oobofoob_ok],
            p2p_sheets={"OOB_Links": [("oobofoob-leaf-01", "swp1", "server-01", "eno1")]},
        )
        rc, doc = self._run_validate_json("site-tmpl-lo")
        self.assertEqual(1, rc)
        errs_text = "\n".join(doc["errors"])
        self.assertIn("oob-leaf-notmpl", errs_text)
        self.assertIn("template", errs_text)
        self.assertIn("oob-leaf-nolo", errs_text)
        self.assertIn("lo_ip", errs_text)
        self.assertNotIn("oobofoob-leaf-01", errs_text)

        # Verify oobofoob-leaf alone with lo_ip=NA passes --validate with 0 errors!
        self._seed_validate_proj(
            "site-oobofoob-clean",
            [r_oobofoob_ok],
            p2p_sheets={"OOB_Links": [("oobofoob-leaf-01", "swp1", "server-01", "eno1")]},
        )
        rc_ok, doc_ok = self._run_validate_json("site-oobofoob-clean")
        self.assertEqual(0, rc_ok, doc_ok["errors"])

        # Verify 90-c2-generate_configs.py ALSO fails cleanly with ValueError / [ERROR] (not ScannerError!)
        env = self.c2.build_env()
        with self.assertRaisesRegex(ValueError, "lo_ip"):
            self.c2.render(
                env,
                {"bridge": {"domain": {"br_default": {"stp": {"priority": 4096}}}}, "system": {}, "vrf": {"default": {"router": {"bfd": {"profile": {}}}}}},
                "oob-leaf-nolo",
                {
                    "hostname": "oob-leaf-nolo",
                    "template": "oob-leaf",
                    "eth0_ip": "198.51.100.12/24",
                    "eth0_gw": "198.51.100.254",
                    "has_eth1": False,
                    "lo_ip": "",
                    "bgp_asn": 65001,
                    "bgp_neighbors": ["swp49"],
                    "vrfs": [],
                    "bond_groups": [],
                },
            )

        # Also test _generate_devices_yaml() rejecting missing lo_ip on oob-leaf before writing 91-devices.yaml:
        csv_only_nolo = self.base / "only-nolo.csv"
        with csv_only_nolo.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(hdr)
            w.writerow(r_missing_lo)
        devices_91 = self.base / "91-devices.yaml"
        out_c2 = io.StringIO()
        with mock.patch.multiple(
            self.c2,
            _CSV_FILE=str(csv_only_nolo),
            _GLOBAL_FILE=str(proj / "01-global.yaml"),
            DEVICES_FILE=str(devices_91),
        ), mock.patch.object(self.c2, "_refresh_cumulus_defaults_from_global"), redirect_stdout(out_c2):
            with self.assertRaises(SystemExit) as cm:
                self.c2._generate_devices_yaml()
        self.assertEqual(1, cm.exception.code)
        self.assertIn("oob-leaf-nolo", out_c2.getvalue())
        self.assertIn("lo_ip", out_c2.getvalue())
        self.assertFalse(devices_91.exists())

    def test_location_prefix_regex_in_air_policy_eliminates_false_p2p_csv_mismatch_warnings(self) -> None:
        hdr = _template_csv_header()
        r_eth = _make_csv_row(
            hdr,
            hostname="oob-pod3-leaf05",
            type="eth",
            template="oob-leaf",
            eth0_ip="198.51.100.15",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:35:05",
            lo_ip="203.0.113.35",
            bgp_asn="65001",
            bgp_ports="swp49",
        )
        r_ib = _make_csv_row(
            hdr,
            hostname="ib-pod3rail1-leaf03",
            type="ib",
            template="NA",
            eth0_ip="198.51.100.25",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:35:25",
        )
        for idx, pol in enumerate(
            (
                {
                    "mini_sampling": {
                        "location_prefix_regex": r"^[A-Za-z]\d{2}-(?P<logical>.+)$",
                        "unknown_role_action": "keep",
                        "roles": [],
                    }
                },
                {"location_prefix_regex": r"^[a-z]\d+-"},
            ),
            start=1,
        ):
            with self.subTest(policy_idx=idx):
                self._seed_validate_proj(
                    f"site-loc-{idx}",
                    [r_eth, r_ib],
                    p2p_sheets={
                        "OOB_Links": [("a05-oob-pod3-leaf05", "swp1", "a14-ib-pod3rail1-leaf03", "eth0")],
                        "IB_Links": [("a14-ib-pod3rail1-leaf03", "1/1/1", "gpu-node-01", "mlx5_0")],
                    },
                    policy_doc=pol,
                )
                rc, doc = self._run_validate_json(f"site-loc-{idx}")
                self.assertEqual(0, rc, doc)
                warns_joined = "\n".join(doc["warnings"])
                self.assertNotIn("未在 02-devices_config.csv 登记", warns_joined)
                self.assertNotIn("未出现在 P2P 拓扑", warns_joined)

    def test_print_next_steps_only_warns_on_template_or_placeholder_files(self) -> None:
        # 1) Unmodified copy of template/ -> prints "以下文件需要填入本项目的实际配置信息"
        fresh_proj = self.day0 / "site-fresh"
        shutil.copytree(self.day0 / "template", fresh_proj, symlinks=True)
        out_fresh = io.StringIO()
        with mock.patch.multiple(self.setup, TEMPLATE_DIR=str(self.day0 / "template"), _P2P_SOURCE=None), redirect_stdout(
            out_fresh
        ):
            self.setup._print_next_steps(str(fresh_proj))
        self.assertIn("以下文件需要填入本项目的实际配置信息", out_fresh.getvalue())

        # 2) Populated customer project -> does NOT print "以下文件需要填入本项目的实际配置信息"
        hdr = _template_csv_header()
        r_eth = _make_csv_row(
            hdr,
            hostname="oob-leaf-01",
            type="eth",
            template="oob-leaf",
            eth0_ip="172.16.10.11",
            eth0_gw="172.16.10.254",
            eth0_mac="02:00:00:00:44:11",
            lo_ip="172.16.20.11",
            bgp_asn="65001",
            bgp_ports="swp49",
        )
        pop_proj = self._seed_validate_proj("site-populated", [r_eth])
        (pop_proj / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "cust-oob,172.16.10.0,255.255.255.0,172.16.10.101,172.16.10.120,172.16.10.254,172.16.10.200,oob,yes\n",
            encoding="utf-8",
        )
        out_pop = io.StringIO()
        with mock.patch.multiple(
            self.setup,
            TEMPLATE_DIR=str(self.day0 / "template"),
            _P2P_SOURCE=str(pop_proj / "p2p.xlsx"),
        ), redirect_stdout(out_pop):
            self.setup._print_next_steps(str(pop_proj))
        self.assertNotIn("以下文件需要填入本项目的实际配置信息", out_pop.getvalue())


class LoadDiffMultiHttpAndIbOnlyWorkflowTests(unittest.TestCase):
    """Item 2: `11-load.py` `--diff` speed/accuracy, multi-IP `http.address`, IB-only `b-xlsx_to_dot` skip."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.load = load_script("rpfixa_load", ROOT / "DAY0-Prepare/11-load.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixa-load-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_multi_ip_http_address_preserved_in_global_settings_and_apache_listeners(self) -> None:
        gpath = self.root / "01-global.yaml"
        gdoc = _build_global_doc(http_address=["10.43.41.220", "10.43.55.220"])
        gpath.write_text(yaml.safe_dump(gdoc, sort_keys=False), encoding="utf-8")

        settings = self.load.load_global(gpath, global_data=gdoc)
        self.assertEqual("10.43.41.220", settings.http_address)
        self.assertEqual(("10.43.41.220", "10.43.55.220"), settings.http_addresses)
        self.assertEqual(("10.43.41.220", "10.43.55.220"), settings.http_listener_ips)

        listener_txt = self.load.render_native_apache_listener_config(
            settings.http_listener_ips, port=settings.http_port, http_root=Path("/var/www/html"),
        )
        self.assertIn("10.43.41.220", listener_txt)
        self.assertIn("10.43.55.220", listener_txt)

    def test_ib_only_disabled_dhcp_ztp_project_skips_cumulus_b_xlsx_to_dot(self) -> None:
        proj = self.root / "DAY0-Prepare/site-ib-only"
        proj.mkdir(parents=True)
        gdoc = _build_global_doc(dhcp_enabled=False, ztp_enabled=False, http_address="172.26.253.200")
        (proj / "01-global.yaml").write_text(yaml.safe_dump(gdoc, sort_keys=False), encoding="utf-8")

        ztp_dir = self.root / "ztp"
        ib_out = ztp_dir / "config/nvos/template/99-output-ib_nvl/20261221_010000-ib"
        (ztp_dir / "config/nvos/template/P2P").mkdir(parents=True)
        (ztp_dir / "config/cumulus/template/P2P").mkdir(parents=True)

        recorded: list[list[str]] = []

        def fake_run(cmd, **_kw):
            argv = [str(x) for x in cmd]
            recorded.append(argv)
            if "90-c2-generate_configs.py" in argv and "ib" in argv:
                ib_out.mkdir(parents=True, exist_ok=True)

        with mock.patch.object(self.load, "ZTP_DIR", ztp_dir), mock.patch.object(
            self.load, "run", side_effect=fake_run,
        ), mock.patch.object(
            self.load, "_device_types_after_dhcp", return_value=frozenset({"ib", "eth_jump", "server_ufm"}),
        ):
            self.load.generate_configs(
                frozenset({"ib", "eth_jump", "server_ufm"}),
                install_dhcp=False,
                dhcp_enabled=False,
                selected_project=proj,
                deployment_scope="all",
                switch_scope="all",
                source_identities={"p2p": "a" * 64},
            )

        scripts = [Path(c[1]).name for c in recorded if len(c) > 1]
        self.assertNotIn("b-xlsx_to_dot.py", scripts, recorded)
        self.assertIn("p2p-to-validation.py", scripts, recorded)
        self.assertIn("90-c2-generate_configs.py", scripts, recorded)

    def test_diff_avoids_project_files_symlink_dereference_fastpaths_unchanged_and_ignores_synthesized_air(self) -> None:
        http_root = self.root / "http"
        day0 = http_root / "DAY0-Prepare"
        proj = day0 / "site-fast-diff"
        (proj / "99-output-ztp").mkdir(parents=True)
        (proj / "p2p-rules").mkdir(parents=True)
        shutil.copytree(ROOT / "DAY0-Prepare/template", day0 / "template", symlinks=True)
        shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules", dirs_exist_ok=True)
        (day0 / "activate-project").symlink_to("site-fast-diff")

        # Create real tools & ztp/tools directories containing `project-files -> heavy_dir` symlink!
        heavy_dir = self.root / "heavy-project-files"
        heavy_dir.mkdir()
        for i in range(50):
            (heavy_dir / f"heavy-{i:04d}.yaml").write_text("x: 1\n", encoding="utf-8")

        shutil.copytree(ROOT / "tools", http_root / "tools", symlinks=True, ignore=shutil.ignore_patterns("project-files"))
        (http_root / "tools/project-files").symlink_to(heavy_dir)
        (http_root / "ztp").mkdir(parents=True, exist_ok=True)
        shutil.copytree(ROOT / "ztp/tools", http_root / "ztp/tools", symlinks=True, ignore=shutil.ignore_patterns("project-files"))
        (http_root / "ztp/tools/project-files").symlink_to(heavy_dir)
        for rel_link in (
            "ztp/config/cumulus",
            "ztp/config/nvos",
            "ztp/config/isc-dhcp-server",
        ):
            dst = http_root / rel_link
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.symlink_to(ROOT / rel_link)

        gdoc = _build_global_doc()
        global_bytes = yaml.safe_dump(gdoc, sort_keys=False).encode("utf-8")
        (proj / "01-global.yaml").write_bytes(global_bytes)
        subnet_bytes = (ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv").read_bytes()
        (proj / "02-dhcp-subnet_config.csv").write_bytes(subnet_bytes)
        hdr = _template_csv_header()
        r_eth = _make_csv_row(
            hdr,
            hostname="oob-leaf-01",
            type="eth",
            template="oob-leaf",
            eth0_ip="198.51.100.11",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:51:11",
            lo_ip="203.0.113.51",
            bgp_asn="65001",
            bgp_ports="swp49",
        )
        r_static_air = _make_csv_row(
            hdr,
            hostname="AIR-oob-leaf-01",
            type="air",
            template="oob-leaf",
            eth0_ip="198.51.100.11",
            eth0_gw="198.51.100.254",
            eth0_mac="02:aa:bb:cc:dd:01",
        )
        with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(hdr)
            w.writerow(r_eth)
            w.writerow(r_static_air)
        devices_bytes = (proj / "02-devices_config.csv").read_bytes()
        _write_p2p_workbook(proj / "Site_P2P.xlsx", {"OOB_Links": [("oob-leaf-01", "swp1", "srv-01", "eno1")]})
        (proj / "p2p.xlsx").symlink_to("Site_P2P.xlsx")
        p2p_bytes = (proj / "Site_P2P.xlsx").read_bytes()
        (proj / "laptop.pub").write_text(_public_key_line(51, "op@fastdiff"), encoding="ascii")

        # 1) Verify _render_candidate_yamls_readonly NEVER dereferences tools/project-files!
        inspected_sbx_files: list[list[str]] = []
        orig_rmtree = shutil.rmtree

        def spy_rmtree(p, *a, **kw):
            sbx = Path(p)
            if sbx.name.startswith("http-load-diff-"):
                inspected_sbx_files.append(
                    [f.relative_to(sbx).as_posix() for f in sbx.rglob("heavy-*.yaml")]
                )
            return orig_rmtree(p, *a, **kw)

        with mock.patch.multiple(
            self.load,
            HTTP_ROOT=http_root,
            HERE=day0,
            ZTP_DIR=http_root / "ztp",
            TEMPLATE_DIR=day0 / "template",
        ), mock.patch.object(shutil, "rmtree", side_effect=spy_rmtree):
            rendered = self.load._render_candidate_yamls_readonly(
                proj, deployment_scope="prod", switch_scope="eth",
            )
        self.assertIn("oob-leaf-01", rendered)
        self.assertEqual([[]], inspected_sbx_files, "tools/project-files must NEVER be copied/dereferenced into diff sandbox")

        # 2) Seed current-release.json WITH dynamically synthesized `AIR-FGT-FW` (not in frozen inputs/devices!)
        #    AND `AIR-oob-leaf-01` (which IS in frozen inputs/devices) + matching input hashes:
        rel_id = "f" * 20
        gen_inputs = proj / "99-output-ztp/generations" / rel_id / "inputs"
        gen_inputs.mkdir(parents=True)
        (gen_inputs / "devices").write_bytes(devices_bytes)
        (gen_inputs / "global").write_bytes(global_bytes)
        dom = project_contract.compute_global_yaml_domain_hashes(gdoc)
        rel_doc = {
            "schema_version": 2,
            "project": proj.name,
            "release_id": rel_id,
            "deployment_scope": "all",
            "switch_scope": "all",
            "dhcp_status": "enabled",
            "validation": "passed",
            "ztp_delivery_sha256": dom["ztp_delivery_sha256"],
            "independent_ops_sha256": dom["independent_ops_sha256"],
            "inputs": {
                "global": hashlib.sha256(global_bytes).hexdigest(),
                "devices": hashlib.sha256(devices_bytes).hexdigest(),
                "subnet": hashlib.sha256(subnet_bytes).hexdigest(),
                "p2p": hashlib.sha256(p2p_bytes).hexdigest(),
            },
            "generated_inputs": {
                "effective_devices": {"path": ".load-inventory-xyz/02-devices_config.csv", "sha256": "1" * 64}
            },
            "components": {},
            "inventory": [
                {"hostname": "oob-leaf-01", "type": "eth", "eth0_mac": "02:00:00:00:51:11", "eth1_mac": None, "identity_state": "identified"},
                {"hostname": "AIR-oob-leaf-01", "type": "air", "eth0_mac": "02:aa:bb:cc:dd:01", "eth1_mac": None, "identity_state": "identified"},
                {"hostname": "AIR-FGT-FW", "type": "air", "eth0_mac": "02:aa:bb:cc:dd:99", "eth1_mac": None, "identity_state": "identified"},
            ],
        }
        (proj / "99-output-ztp/current-release.json").write_text(json.dumps(rel_doc, indent=2), encoding="utf-8")

        # Unchanged inputs -> fast-path skips subprocess YAML rendering inside _render_candidate_yamls_readonly and reports removed_devices == [] in < 1s!
        t0 = time.monotonic()
        with mock.patch.multiple(
            self.load,
            HTTP_ROOT=http_root,
            HERE=day0,
            ZTP_DIR=http_root / "ztp",
            TEMPLATE_DIR=day0 / "template",
        ), mock.patch.object(
            self.load,
            "_run_subprocess",
            side_effect=AssertionError("unchanged inputs must fast-path without spawning P2P/C2 subprocesses"),
        ):
            diff_unchanged = self.load.run_load_diff(
                proj, SimpleNamespace(deployment_scope="all", switch_scope="all", p2p_file=None, p2p_legacy_columns=False, prod=False, air=False)
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.0)
        self.assertEqual([], diff_unchanged["removed_devices"])
        self.assertEqual([], diff_unchanged["added_devices"])

        # Removing static `AIR-oob-leaf-01` from CSV STILL reports `AIR-oob-leaf-01` as removed while ignoring `AIR-FGT-FW`!
        with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(hdr)
            w.writerow(r_eth)
        with mock.patch.multiple(
            self.load,
            HTTP_ROOT=http_root,
            HERE=day0,
            ZTP_DIR=http_root / "ztp",
            TEMPLATE_DIR=day0 / "template",
        ), mock.patch.object(self.load, "_render_candidate_yamls_readonly", return_value={}):
            diff_rem = self.load.run_load_diff(
                proj, SimpleNamespace(deployment_scope="all", switch_scope="all", p2p_file=None, p2p_legacy_columns=False, prod=False, air=False)
            )
        self.assertEqual(["AIR-oob-leaf-01"], [d["hostname"] for d in diff_rem["removed_devices"]])


class DeviceLifecycleAirBringupAndJsonErrorWorkflowTests(unittest.TestCase):
    """Item 3: `tools/device_lifecycle.py` synthesized `AIR-*`, `bringup.py --project-dir`, and `--json` errors."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.lifecycle = load_script("rpfixa_lifecycle", ROOT / "tools/device_lifecycle.py")
        cls.bringup = load_script("rpfixa_bringup", ROOT / "infiniband/bringup/bringup.py")

    def test_synthesized_air_ignored_bringup_next_command_parses_and_json_error_emits_stdout_json(self) -> None:
        from test_cases.test_v3123_device_replace_rma import DeviceReplaceFixtureBase

        helper = DeviceReplaceFixtureBase("run")
        helper.setUp()
        try:
            rows = [
                {
                    "hostname": "ib-leaf-01",
                    "type": "ib",
                    "eth0_ip": "198.51.100.21",
                    "eth0_gw": "198.51.100.254",
                    "eth0_mac": "02:00:00:00:02:01",
                    "sn": "MT2501IBOLD1",
                },
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "template": "oob-leaf",
                    "eth0_ip": "192.0.2.11",
                    "eth0_mac": "02:00:00:00:01:01",
                },
            ]
            helper._seed_release(rows)
            # Inject synthesized `AIR-eth-leaf-01` into `current-release.json["inventory"]` ONLY (not in 02-devices_config.csv!)
            rel_path = helper.proj / "99-output-ztp/current-release.json"
            rel_doc = json.loads(rel_path.read_text(encoding="utf-8"))
            rel_doc["inventory"].append(
                {
                    "hostname": "AIR-eth-leaf-01",
                    "type": "air",
                    "eth0_mac": "02:aa:bb:cc:01:01",
                    "eth1_mac": None,
                    "identity_state": "managed",
                    "identity_source": "devices_config",
                }
            )
            rel_path.write_text(json.dumps(rel_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            # Replace `ib-leaf-01` -> succeeds without complaining about synthesized `AIR-eth-leaf-01`!
            helper._write_csv(
                [
                    {
                        **rows[0],
                        "eth0_mac": "02:00:00:00:02:99",
                        "sn": "MT2501IBNEW9",
                    },
                    rows[1],
                ]
            )
            out_ok = io.StringIO()
            with redirect_stdout(out_ok):
                rc_ok = self.lifecycle.run_replace_device(
                    devices="ib-leaf-01",
                    project=helper.proj,
                    plan_only=True,
                    as_json=True,
                    operator_known_hosts=helper.operator_kh,
                )
            self.assertEqual(0, rc_ok, out_ok.getvalue())
            plan_doc = json.loads(out_ok.getvalue())
            next_cmd = plan_doc["devices"][0]["next_command"]
            self.assertIn("--project-dir", next_cmd)
            self.assertNotIn(" -p ", next_cmd)
            self.assertEqual(
                f"python3 infiniband/bringup/bringup.py --devices ib-leaf-01 --project-dir DAY0-Prepare/{helper.proj.name} --plan",
                next_cmd,
            )
            # Parse `next_command` with real `infiniband/bringup/bringup.py` parser!
            parsed_bringup = self.bringup.build_parser().parse_args(shlex.split(next_cmd)[2:])
            self.assertEqual("ib-leaf-01", parsed_bringup.devices)
            self.assertEqual(f"DAY0-Prepare/{helper.proj.name}", parsed_bringup.project_dir)
            self.assertTrue(parsed_bringup.plan)

            # Now trigger `DeviceLifecycleError` with `as_json=True` (`--json`): stdout MUST be `{"ok": false, "error": ...}` and rc == 1!
            out_err = io.StringIO()
            err_err = io.StringIO()
            with redirect_stdout(out_err), redirect_stderr(err_err):
                rc_err = self.lifecycle.run_replace_device(
                    devices="ib-leaf-01",
                    project=helper.proj,
                    plan_only=True,
                    as_json=True,
                    expected_input_digest="0" * 64,
                )
            self.assertEqual(1, rc_err)
            err_payload = json.loads(out_err.getvalue())
            self.assertIs(False, err_payload["ok"])
            self.assertIn("expected", err_payload["error"].casefold())
        finally:
            helper.tearDown()
            helper.doCleanups()


class SplitterRulesAndUnambiguousBreakoutWorkflowTests(unittest.TestCase):
    """Item 4: `03-splitter.log` & unambiguous subport range breakout across `b-xlsx_to_dot.py`, `90-c2`, and `11-load.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.p2p = load_script("rpfixa_p2p", ROOT / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py")
        cls.c2 = load_script("rpfixa_c2_split", ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixa-split-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_03_splitter_log_exact_default_source_hashes_and_uncabled_subport_range_workflow(self) -> None:
        from test_cases.test_xlsx_zero_row_fail_closed import invoke_main, prepare_runtime

        def wb_writer(path: Path) -> None:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "TAN Links"
            ws.append(["Source", None, "Dest", None])
            ws.append(["name", "port", "name", "port"])
            # TAN-CP-Leaf01: swp1 cabled 1/1/1 (`1to4`), swp2 uncabled in P2P (`bond1-2s0-3` in CSV!)
            ws.append(["TAN-CP-Leaf01", "1/1/1", "srv-01", "eno1"])
            # TAN-HPS-Leaf01: swp15 single lane 15/1/1 overridden to `1to8` by 03-splitter.log exact,
            #                 swp20 single lane 20/1/1 set to `1to4` by 03-splitter.log device `*` default,
            #                 swp3-4 uncabled in P2P (`swp3-4s0-3` in CSV, no 03-splitter.log match on TAN-CP-Leaf01!)
            ws.append(["TAN-HPS-Leaf01", "15/1/1", "srv-02", "eno1"])
            ws.append(["TAN-HPS-Leaf01", "20/1/1", "srv-03", "eno1"])
            wb.save(path)
            wb.close()

        paths = prepare_runtime(self.root, wb_writer, project_name="site-split")
        proj = paths["devices"].parent
        rules = proj / "p2p-rules"
        for fname in ("01-inventory.log", "02-port-mapping.log"):
            (rules / fname).write_bytes((ROOT / "DAY0-Prepare/template/p2p-rules" / fname).read_bytes())

        splitter_log = rules / "03-splitter.log"
        splitter_log.write_text(
            "# splitter rules\n"
            "EXAMPLE-UNUSED-SW,15,1to4\n"
            "TAN-HPS-Leaf01,*,1to4\n"
            "TAN-HPS-Leaf01,15,1to8\n",
            encoding="utf-8",
        )
        (paths["p2p_dir"] / "03-splitter.log").symlink_to(splitter_log)

        hdr = _template_csv_header()
        r_cp = _make_csv_row(
            hdr,
            hostname="TAN-CP-Leaf01",
            type="eth_spx",
            template="tan-cp-leaf",
            eth0_ip="198.51.100.11",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:61:01",
            lo_ip="203.0.113.61/32",
            bgp_asn="65091",
            bgp_ports="swp41s0-1",
            bond_ports="bond1-2s0-3",
            bond_type="evpn",
            bond_mac="02:38:39:FF:01:9A",
        )
        evpn1_start = hdr.index("evpn_vrf")
        r_cp[evpn1_start : evpn1_start + 9] = [
            "inband", "4002", "4002", "NA", "400100", "100", "192.0.2.121", "25", "bond1-2s0-3",
        ]

        r_hps = _make_csv_row(
            hdr,
            hostname="TAN-HPS-Leaf01",
            type="eth_spx",
            template="tan-hps-leaf",
            eth0_ip="198.51.100.12",
            eth0_gw="198.51.100.254",
            eth0_mac="02:00:00:00:61:02",
            lo_ip="203.0.113.62/32",
            bgp_asn="65081",
            bgp_ports="swp15s0/swp20s0",
        )
        r_hps[evpn1_start : evpn1_start + 9] = [
            "inband", "4002", "4002", "NA", "400105", "105", "192.0.2.101", "25", "swp1-2s0-3",
        ]

        with paths["devices"].open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(hdr)
            w.writerow(r_cp)
            w.writerow(r_hps)

        # 1) _splitter_source_hashes includes 03-splitter.log and _write_splitter_profiles guards mid-flight edits!
        hashes = self.p2p._splitter_source_hashes(
            proj / "p2p.xlsx", paths["inventory"], paths["port_map"],
        )
        self.assertIn("splitter_sha256", hashes)
        self.assertEqual(hashlib.sha256(splitter_log.read_bytes()).hexdigest(), hashes["splitter_sha256"])

        # 2) Run real b-xlsx_to_dot.py entrypoint:
        caught, stdout, stderr = invoke_main(paths, ["-y", "--deployment-scope", "prod"])
        self.assertTrue(caught is None or (isinstance(caught, SystemExit) and caught.code == 0), (caught, stdout, stderr))

        sidecar = paths["output"] / "rack-links-splitter-profiles.json"
        sdoc = json.loads(sidecar.read_text(encoding="utf-8"))
        prof_map = {(e["device"], e["parent"]): e["profile"] for e in sdoc["profiles"]}
        self.assertNotIn("example-unused-sw", {e["device"] for e in sdoc["profiles"]})
        # TAN-CP-Leaf01: swp1 cabled `1to4`, swp2 uncabled `s0-3` -> `1to4`, swp41 uncabled `s0-1` -> `1to2`!
        self.assertEqual("1to4", prof_map[("tan-cp-leaf01", "swp1")])
        self.assertEqual("1to4", prof_map[("tan-cp-leaf01", "swp2")])
        self.assertEqual("1to2", prof_map[("tan-cp-leaf01", "swp41")])
        # TAN-HPS-Leaf01: swp15 exact `1to8`, swp20 `*` default `1to4`, swp1-2 `*` default `1to4`!
        self.assertEqual("1to8", prof_map[("tan-hps-leaf01", "swp15")])
        self.assertEqual("1to4", prof_map[("tan-hps-leaf01", "swp20")])
        self.assertEqual("1to4", prof_map[("tan-hps-leaf01", "swp1")])
        self.assertEqual("1to4", prof_map[("tan-hps-leaf01", "swp2")])

        # 3) Run 90-c2-generate_configs.py (_generate_devices_yaml + generate_all) consuming this sidecar!
        gdoc = _build_global_doc()
        gfile = proj / "01-global.yaml"
        gfile.write_text(yaml.safe_dump(gdoc, sort_keys=False), encoding="utf-8")
        devices_91 = self.root / "91-devices.yaml"
        gen_out = self.root / "99-output/20261221_010000"
        with mock.patch.multiple(
            self.c2,
            _CSV_FILE=str(paths["devices"]),
            _GLOBAL_FILE=str(gfile),
            DEVICES_FILE=str(devices_91),
            P2P_INPUT_DIR=str(paths["p2p_dir"]),
            P2P_OUTPUT_DIR=str(paths["output"]),
            OUTPUT_DIR=str(gen_out),
        ), mock.patch.object(self.c2, "_refresh_cumulus_defaults_from_global"), redirect_stdout(io.StringIO()):
            self.c2._generate_devices_yaml()
            self.c2.generate_all()

        cp_yaml = yaml.safe_load((gen_out / "TAN-CP-Leaf01.yaml").read_text(encoding="utf-8"))
        cp_ifaces = cp_yaml[0]["set"]["interface"]
        self.assertEqual({"4x": {"lanes-per-port": "2"}}, cp_ifaces["swp1"]["link"]["breakout"])
        self.assertEqual({"4x": {"lanes-per-port": "2"}}, cp_ifaces["swp2"]["link"]["breakout"])
        self.assertEqual({"2x": {"lanes-per-port": "4"}}, cp_ifaces["swp41"]["link"]["breakout"])

        hps_yaml = yaml.safe_load((gen_out / "TAN-HPS-Leaf01.yaml").read_text(encoding="utf-8"))
        hps_ifaces = hps_yaml[0]["set"]["interface"]
        self.assertEqual({"8x": {"lanes-per-port": "1"}}, hps_ifaces["swp15"]["link"]["breakout"])
        self.assertEqual({"4x": {"lanes-per-port": "2"}}, hps_ifaces["swp20"]["link"]["breakout"])

        # 4) Ambiguous single-lane `swp9s0` with empty `splitter_profiles={}` STILL fails closed!
        from test_cases.test_splitter_profile_breakout import device_for_ports

        with self.assertRaisesRegex(ValueError, "splitter profile missing/invalid for swp9"):
            self.c2.preprocess_device(device_for_ports("EXAMPLE-OOB-CORE01", ["swp9s0"], {}))


if __name__ == "__main__":
    unittest.main()
