#!/usr/bin/env python3
"""WT-22-1E (v3.1.22 #06 + #07): REQ18 miswire attribution, REQ26 host link validation & BUG-14 tests.

Covers:
1. BUG-14 across 3 files:
   - `tools/lldp-analyze-tool/analyze_lldp.py`: header-name column mapping in `parse_interface_table`
   - `monitor/tools/dot_to_html.py`: quote-safe comment stripping + `eth1` / `mgmt` management ports
   - `tools/ibdiagnet-analyze-tool/lib/parsers/iblinkinfo.py`: non-hardcoded single/dual/quad/structured cage ports
2. REQ26 `tools/bcm-device-sync.py` & `04-host-interfaces.csv`:
   - `cli_args.py` strict CLI (`allow_abbrev=False`, no `-v/--verbose`, `--help` zero side effects)
   - Offline `--from-file` (BCM REST v2 JSON, BCM terminal log capture, CSV) + online mTLS SSLContext
   - 8-col schema, `00:00:00:00:00:00` / `0.0.0.0` normalization, `bond*` IP-only rule, empty-shell skip
   - Idempotent first-seen `timestamp`, zero-rewrite invariant (`mtime` & `sha256` preserved), `source=manual` untouched
3. REQ26 Switch<->Host FDB/ARP/Bond Link Validation in `analyze_lldp.py` & `build_report.py`:
   - Absent `04-host-interfaces.csv` zero-error operation; unverified host ports -> `Unconfirmed_Links`
   - `BMC->rf0`, `ipmi->rf0`, `mgmt->eth0`, `02-port-mapping.log`, cross-port host alias sharing
   - Strict FDB filtering (`permanent`/`self`/`local`/`vxlan*`/`peerlink*`/`br_default`/`eth0`/`lo` excluded)
   - 2-hop `CSV bond0.ip <-> switch all-VRF ARP <-> local FDB` random OS `bond0` MAC resolution
   - Local swp/bond FDB for static, LACP and LACP bypass, no Partner MAC requirement or peer `extern_learn` borrow,
     and no per-wire confirmation from a shared multi-member MAC.
   - 5-input `compute_eth_validation_provenance` digest in `.xlsx` custom properties & `--payload-json`
4. REQ18 Topology Miswire Auto-Attribution (`tools/topology_miswire_attribution.py` -> ETH & IB):
   - `Swap`, `Spare-Shift`, `Splitter-Flip`, and one-sided/partial cautious verification hints
   - Trailing `Fix_Group` & `Suggested_Action` columns on `Miswired_Links` and `Missing_Links` in ETH & IB `.xlsx`
   - IB scripts `-v`/`--verbose` retirement (`rc=2`) & `allow_abbrev=False`
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import openpyxl
import pandas as pd
import xlsxwriter


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BCM_SYNC_SCRIPT = ROOT / "tools" / "bcm-device-sync.py"
ATTRIBUTION_MOD = ROOT / "tools" / "topology_miswire_attribution.py"
ETH_ANALYZER = ROOT / "tools" / "lldp-analyze-tool" / "analyze_lldp.py"
ETH_BUILDER = ROOT / "tools" / "lldp-analyze-tool" / "build_report.py"
IB_ANALYZER = ROOT / "tools" / "ibdiagnet-analyze-tool" / "analyze.py"
IB_VALIDATOR = ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "validate_ib_topology.py"
IB_LINKINFO = ROOT / "tools" / "ibdiagnet-analyze-tool" / "lib" / "parsers" / "iblinkinfo.py"
DOT_TO_HTML = ROOT / "monitor" / "tools" / "dot_to_html.py"
IB_SCRIPTS_NO_VERBOSE = (
    ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "check_ib_link_errors.py",
    ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "parse_ib_partition_config.py",
    ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "parse_ib_smdb.py",
    ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "parse_m_keys.py",
    ROOT / "tools" / "ibdiagnet-analyze-tool" / "scripts" / "show_ib_inventory.py",
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _read_xlsx_sheet(path: Path, sheet_name: str) -> list[list[str]]:
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        ws = wb[sheet_name]
        return [
            ["" if cell is None else str(cell) for cell in row]
            for row in ws.iter_rows(values_only=True)
        ]
    finally:
        wb.close()


def _make_info_file(
    interfaces: list[tuple[str, str, str, str]],
    *,
    extra_sections: list[tuple[str, str]] | None = None,
    extra_col_before_remote: bool = False,
) -> bytes:
    """Build synthetic switch `.info` bytes with `nv show interface` and optional L2/L3 sections."""
    if extra_col_before_remote:
        headers = (
            "Interface", "Admin Status", "Oper Status", "Speed", "MTU",
            "Type", "Zone", "Remote Host", "Remote Port", "Summary",
        )
        widths = (16, 14, 14, 10, 8, 10, 12, 24, 18, 12)
        make_vals = lambda p, op, rh, rp: (p, "up", op, "100G", "9216", "swp", "zone1", rh, rp, "-")
    else:
        headers = (
            "Interface", "Admin Status", "Oper Status", "Speed", "MTU",
            "Type", "Remote Host", "Remote Port", "Summary",
        )
        host_width = max([24] + [len(host) + 2 for _, _, host, _ in interfaces])
        widths = (16, 14, 14, 10, 8, 10, host_width, 18, 12)
        make_vals = lambda p, op, rh, rp: (p, "up", op, "100G", "9216", "swp", rh, rp, "-")

    fmt_row = lambda cols: "".join(str(c).ljust(w) for c, w in zip(cols, widths))
    chunks = [
        "# Execute Command: nv show interface\n",
        fmt_row(headers) + "\n",
        fmt_row(tuple("-" * (w - 1) for w in widths)) + "\n",
    ]
    for port, oper, rhost, rport in interfaces:
        chunks.append(fmt_row(make_vals(port, oper, rhost, rport)) + "\n")

    for cmd, body in (extra_sections or []):
        chunks.append(f"\n# Execute Command: {cmd}\n{body}\n")
    return "".join(chunks).encode("utf-8")


def _write_tar_gz(path: Path, members: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 1766100000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


class Bug14ParserHardeningTests(unittest.TestCase):
    """BUG-14 fixes across `analyze_lldp.py`, `dot_to_html.py`, and `iblinkinfo.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1e-bug14-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_analyze_lldp_maps_nv_show_interface_columns_by_header_name(self) -> None:
        analyzer = _load_module("wt22_1e_lldp_bug14", ETH_ANALYZER)
        # Insert `Zone` (`zone1`) before `Remote Host`: old hardcoded index 6 read `zone1` as Remote Host!
        raw = _make_info_file(
            [("swp7", "up", "leaf03", "swp9")],
            extra_col_before_remote=True,
        ).decode("utf-8")
        states = analyzer.parse_interface_table(raw)
        self.assertIn("swp7", states)
        self.assertEqual("up", states["swp7"].oper)
        self.assertEqual("leaf03", states["swp7"].remote_host)
        self.assertEqual("swp9", states["swp7"].remote_port)

        # Compact 5-column layout (reordered Remote Port before Remote Host, no Speed/MTU/Type)
        compact = (
            "# Execute Command: nv show interface\n"
            "Interface       Oper Status   Admin Status  Remote Port       Remote Host\n"
            "--------------  ------------  ------------  ----------------  --------------------\n"
            "swp1            up            up            enP22s22f0np0     gpu-node-01\n"
        )
        compact_states = analyzer.parse_interface_table(compact)
        self.assertEqual("gpu-node-01", compact_states["swp1"].remote_host)
        self.assertEqual("enP22s22f0np0", compact_states["swp1"].remote_port)
        self.assertEqual("up", compact_states["swp1"].oper)

        # Missing required Remote Host header fails closed
        missing_col = (
            "# Execute Command: nv show interface\n"
            "Interface       Admin Status  Oper Status   Speed\n"
            "--------------  ------------  ------------  --------\n"
            "swp1            up            up            100G\n"
        )
        with self.assertRaisesRegex(ValueError, "Remote Host|column"):
            analyzer.parse_interface_table(missing_col)

    def test_dot_to_html_preserves_quoted_comment_tokens_and_classifies_eth1_mgmt(self) -> None:
        dot_mod = _load_module("wt22_1e_dot_bug14", DOT_TO_HTML)
        dot_file = self.workdir / "quoted-lldpq.dot"
        dot_file.write_text(
            '/* Outer block comment with "ignored":"edge" */\n'
            'graph "topo" {\n'
            '  // Full line comment\n'
            '  "a#2":"eth1" -- "http://oob.example.invalid:8080/sw1":"swp1" // inline C++ comment\n'
            '  "rack/*1*/srv":"mgmt" -- "oob-leaf01":"swp2" # trailing hash comment\n'
            '  "compute-01":"enp1s0" -- "spx-leaf01":"swp3"\n'
            '}\n',
            encoding="utf-8",
        )
        nodes, edges = dot_mod.parse_dot(dot_file)
        node_ids = {n["id"] for n in nodes}
        self.assertIn("a#2", node_ids)
        self.assertIn("http://oob.example.invalid:8080/sw1", node_ids)
        self.assertIn("rack/*1*/srv", node_ids)
        self.assertEqual(3, len(edges))

        by_pair = {frozenset((e["source"], e["target"])): e for e in edges}
        eth1_edge = by_pair[frozenset(("a#2", "http://oob.example.invalid:8080/sw1"))]
        mgmt_edge = by_pair[frozenset(("rack/*1*/srv", "oob-leaf01"))]
        data_edge = by_pair[frozenset(("compute-01", "spx-leaf01"))]

        self.assertTrue(eth1_edge["is_management"])
        self.assertTrue(mgmt_edge["is_management"])
        self.assertFalse(data_edge["is_management"])

    def test_iblinkinfo_supports_single_dual_quad_and_structured_switch_cages(self) -> None:
        sys.path.insert(0, str(ROOT / "tools" / "ibdiagnet-analyze-tool"))
        iblinkinfo = _load_module("wt22_1e_iblinkinfo_bug14", IB_LINKINFO)

        # 1) Direct unit checks across cage geometries & structured port tokens
        self.assertEqual("sw3p1", iblinkinfo.ib_port_to_switch_port(3, ports_per_cage=1))
        self.assertEqual("sw3p1", iblinkinfo.ib_port_to_switch_port(3, switch_description="MF0;ib-qm87:QM8700/U1"))
        self.assertEqual("sw2p1", iblinkinfo.ib_port_to_switch_port(3, switch_description="MF0;ib-qm97:MQM9700/U1"))
        self.assertEqual("sw1p3", iblinkinfo.ib_port_to_switch_port(3, ports_per_cage=4))
        self.assertEqual("sw2p1", iblinkinfo.ib_port_to_switch_port(5, ports_per_cage=4))
        self.assertEqual("sw17p2", iblinkinfo.ib_port_to_switch_port("sw17p2pl4"))
        self.assertEqual("sw5p3", iblinkinfo.ib_port_to_switch_port("1/5/3"))

        # 2) Full log parsing mixing QM8700 single-port cages, Q3400 structured labels, and bracketed labels
        log_path = self.workdir / "mixed_iblinkinfo.log"
        log_path.write_text(
            "Switch: 0x0001 MF0;ndr-qm8700-sw01:QM8700/U1:\n"
            '  11   3[  ] ==( 4X 100 Gbps Active / LinkUp )==>  21   1[  ] "srv-01 mlx5_0"\n'
            '  11   4[sw4p1] ==( 4X 100 Gbps Active / LinkUp )==>  12   3[  ] "MF0;ndr-qm8700-sw02:QM8700/U1"\n'
            "Switch: 0x0002 MF0;ndr-qm8700-sw02:QM8700/U1:\n"
            '  12   3[  ] ==( 4X 100 Gbps Active / LinkUp )==>  11   4[sw4p1] "MF0;ndr-qm8700-sw01:QM8700/U1"\n'
            "Switch: 0x0003 MF0;xdr-q3400-sw01:Q3400_RA/U1:\n"
            '  13   sw17p2[  ] ==( 1X 212.5 Gbps Active/ LinkUp)==>  31   ibB3D0F0HCA0p1s3[  ] "gpu-01 mlx5_2" ( )\n',
            encoding="utf-8",
        )
        df = iblinkinfo.parse_iblinkinfo(log_path)
        rows = df.to_dict("records")
        self.assertEqual(4, len(rows))
        # QM8700 port 3 -> sw3p1 (NOT sw2p1!)
        self.assertEqual(("ndr-qm8700-sw01", "sw3p1", "srv-01", "mlx5_0"),
                         (rows[0]["SrcDevice"], rows[0]["SrcPort"], rows[0]["DstDevice"], rows[0]["DstPort"]))
        # QM8700 port 4 -> QM8700 dst port 3 -> sw3p1!
        self.assertEqual(("sw4p1", "sw3p1"), (rows[1]["SrcPort"], rows[1]["DstPort"]))
        # Q3400 structured label sw17p2 preserved directly!
        self.assertEqual(("xdr-q3400-sw01", "sw17p2", "gpu-01", "mlx5_2"),
                         (rows[3]["SrcDevice"], rows[3]["SrcPort"], rows[3]["DstDevice"], rows[3]["DstPort"]))


class BcmDeviceSyncTests(unittest.TestCase):
    """REQ26 `tools/bcm-device-sync.py` & `04-host-interfaces.csv` idempotency, mTLS & CLI contracts."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1e-bcm-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.project = self.workdir / "DAY0-Prepare" / "2099-example-site"
        (self.project / "p2p-rules").mkdir(parents=True)
        (self.project / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    bcm:\n"
            "      status: enabled\n"
            "      endpoint: 'https://198.51.100.10:8081'\n"
            "      cert: bcm-admin.pem\n"
            "      key: bcm-admin.key\n"
            "      verify_tls: false\n",
            encoding="utf-8",
        )
        (self.project / "bcm-admin.pem").write_text("synthetic-client-cert-placeholder\n", encoding="utf-8")
        (self.project / "bcm-admin.key").write_text("synthetic-client-key-placeholder\n", encoding="utf-8")
        os.chmod(self.project / "bcm-admin.key", 0o600)

    def test_cli_contracts_help_zero_side_effects_no_abbrev_and_no_verbose(self) -> None:
        self.assertTrue(os.access(BCM_SYNC_SCRIPT, os.X_OK), "bcm-device-sync.py must be chmod 755")
        empty_cwd = self.workdir / "empty-cwd"
        empty_cwd.mkdir()
        help_proc = subprocess.run(
            [sys.executable, "-B", str(BCM_SYNC_SCRIPT), "--help"],
            cwd=empty_cwd, capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, help_proc.returncode, help_proc.stderr)
        self.assertIn("usage:", help_proc.stdout.casefold())
        self.assertNotIn("--verbose", help_proc.stdout)
        self.assertEqual([], list(empty_cwd.iterdir()))

        for bad_argv in (
            ["-v"],
            ["--verbose"],
            ["--proj", str(self.project)],
            ["--project", "site-a", "--project-dir", str(self.project)],
        ):
            bad_proc = subprocess.run(
                [sys.executable, "-B", str(BCM_SYNC_SCRIPT), *bad_argv],
                cwd=empty_cwd, capture_output=True, text=True, check=False,
            )
            self.assertEqual(2, bad_proc.returncode, f"expected rc=2 for {bad_argv}: {bad_proc.stderr}")

    def test_from_file_session_log_and_idempotent_timestamp_zero_rewrite_and_manual_preservation(self) -> None:
        # Pre-seed 04-host-interfaces.csv with a short-row manual CPU entry (missing trailing commas!)
        host_csv = self.project / "04-host-interfaces.csv"
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "manual,cpu-mgmt-01,SNCPU001,eth0,02:00:00:aa:00:01,192.0.2.50\n",
            encoding="utf-8",
        )

        # Synthetic BCM session capture log mirroring real `bcm device.log`:
        # prompt lines + disabled error JSON + final valid {"data": [...], "success": true}prompt$
        bcm_payload = {
            "data": [
                {
                    "baseType": "Device",
                    "childType": "PhysicalNode",
                    "hostname": "gpu-su01-01",
                    "serialNumber": "SNGPU0001",
                    "interfaces": [
                        {
                            "childType": "NetworkBmcInterface",
                            "name": "rf0",
                            "mac": "02:00:00:01:00:11",
                            "ip": "198.51.100.101",
                        },
                        {
                            "childType": "NetworkBondInterface",
                            "name": "bond0",
                            "mac": "00:00:00:00:00:00",
                            "ip": "203.0.113.101",
                            "interfaces": ["enP22s22f0np0", "enP22s22f1np1"],
                        },
                        {
                            "childType": "NetworkPhysicalInterface",
                            "name": "enP22s22f0np0",
                            "mac": "02:00:00:01:00:12",
                            "ip": "0.0.0.0",
                        },
                        {
                            "childType": "NetworkPhysicalInterface",
                            "name": "enP22s22f1np1",
                            "mac": "02:00:00:01:00:13",
                            "ip": "0.0.0.0",
                        },
                    ],
                },
                {
                    "baseType": "Device",
                    "childType": "PowerShelf",
                    "hostname": "psu-rack01-1a",
                    "serialNumber": "",
                    "interfaces": [
                        {
                            "childType": "NetworkPhysicalInterface",
                            "name": "eth0",
                            "mac": "02:00:00:02:00:01",
                            "ip": "198.51.100.201",
                        }
                    ],
                },
                {
                    # Unprovisioned empty shell: 00:00:00:00:00:00 MACs + 0.0.0.0 IPs -> skipped!
                    "baseType": "Device",
                    "childType": "PhysicalNode",
                    "hostname": "gpu-unprov-99",
                    "serialNumber": "",
                    "interfaces": [
                        {
                            "childType": "NetworkBmcInterface",
                            "name": "rf0",
                            "mac": "00:00:00:00:00:00",
                            "ip": "198.51.100.199",
                        },
                        {
                            "childType": "NetworkPhysicalInterface",
                            "name": "enP22s22f0np0",
                            "mac": "00:00:00:00:00:00",
                            "ip": "0.0.0.0",
                        },
                        {
                            "childType": "NetworkBondInterface",
                            "name": "bond0",
                            "mac": "00:00:00:00:00:00",
                            "ip": "0.0.0.0",
                            "interfaces": ["enP22s22f0np0"],
                        },
                    ],
                },
            ],
            "success": True,
            "total": 3,
        }
        session_log = self.workdir / "bcm_session.log"
        session_log.write_text(
            "operator@ztp:~$ curl -k https://198.51.100.10:8081/rest/v2/entities/Device\n"
            '{"error":"REST v2 is disabled","success":false}operator@ztp:~$ \n'
            + json.dumps(bcm_payload, separators=(",", ":"))
            + "operator@ztp:~$ \n",
            encoding="utf-8",
        )

        # 1) Dry-run leaves disk untouched
        before_dry = host_csv.read_bytes()
        dry_proc = subprocess.run(
            [
                sys.executable, "-B", str(BCM_SYNC_SCRIPT),
                "--project-dir", str(self.project),
                "--from-file", str(session_log),
                "--dry-run", "--json",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, dry_proc.returncode, dry_proc.stderr)
        self.assertEqual(before_dry, host_csv.read_bytes())
        dry_doc = json.loads(dry_proc.stdout)
        self.assertFalse(dry_doc["wrote_file"])
        self.assertEqual(5, dry_doc["added"])
        self.assertEqual(1, dry_doc["manual_preserved"])

        # 2) First real sync at t1
        bcm_mod = _load_module("wt22_1e_bcm_mod", BCM_SYNC_SCRIPT)
        out1 = io.StringIO()
        with mock.patch.object(bcm_mod, "_utc_now_iso", return_value="2026-12-19T01:00:00Z"), redirect_stdout(out1):
            rc1 = bcm_mod.main([
                "--project-dir", str(self.project),
                "--from-file", str(session_log),
                "--json",
            ])
        self.assertEqual(0, rc1)
        doc1 = json.loads(out1.getvalue())
        self.assertTrue(doc1["wrote_file"])

        lines1 = host_csv.read_text(encoding="utf-8").splitlines()
        self.assertEqual("source,hostname,sn,interface,mac,ip,bond_master,timestamp", lines1[0])
        rows1 = {
            (r.split(",")[0], r.split(",")[1], r.split(",")[3]): r.split(",")
            for r in lines1[1:]
        }
        # Manual row preserved 100%, unprovisioned empty shell skipped!
        self.assertIn(("manual", "cpu-mgmt-01", "eth0"), rows1)
        self.assertEqual("192.0.2.50", rows1[("manual", "cpu-mgmt-01", "eth0")][5])
        self.assertNotIn(("bcm", "gpu-unprov-99", "rf0"), rows1)
        self.assertNotIn(("bcm", "gpu-unprov-99", "enP22s22f0np0"), rows1)
        self.assertNotIn(("bcm", "gpu-unprov-99", "bond0"), rows1)
        # Bond0 kept with empty MAC & non-empty IP; slaves linked to bond_master=bond0
        self.assertEqual(["bcm", "gpu-su01-01", "SNGPU0001", "bond0", "", "203.0.113.101", "", "2026-12-19T01:00:00Z"],
                         rows1[("bcm", "gpu-su01-01", "bond0")])
        self.assertEqual("bond0", rows1[("bcm", "gpu-su01-01", "enP22s22f0np0")][6])

        # 3) Second sync at t2 with ZERO attribute changes: MUST NOT touch file mtime, inode, or sha256!
        os.utime(host_csv, (1700000123, 1700000123))
        stat_before = host_csv.stat()
        sha_before = hashlib.sha256(host_csv.read_bytes()).hexdigest()
        out2 = io.StringIO()
        with mock.patch.object(bcm_mod, "_utc_now_iso", return_value="2026-12-19T02:00:00Z"), redirect_stdout(out2):
            rc2 = bcm_mod.main([
                "--project-dir", str(self.project),
                "--from-file", str(session_log),
                "--json",
            ])
        self.assertEqual(0, rc2)
        doc2 = json.loads(out2.getvalue())
        self.assertFalse(doc2["wrote_file"])
        self.assertEqual(0, doc2["added"] + doc2["updated"] + doc2["removed"])
        stat_after = host_csv.stat()
        self.assertEqual(stat_before.st_ino, stat_after.st_ino)
        self.assertEqual(stat_before.st_mtime_ns, stat_after.st_mtime_ns)
        self.assertEqual(sha_before, hashlib.sha256(host_csv.read_bytes()).hexdigest())

        # 4) Third sync at t3: RMA replaces ONLY gpu-su01-01 rf0 MAC & SN -> only updated rows get t3!
        bcm_payload["data"][0]["interfaces"][0]["mac"] = "02:00:00:01:99:99"
        rma_json = self.workdir / "bcm_rma.json"
        rma_json.write_text(json.dumps(bcm_payload), encoding="utf-8")
        out3 = io.StringIO()
        with mock.patch.object(bcm_mod, "_utc_now_iso", return_value="2026-12-19T03:00:00Z"), redirect_stdout(out3):
            rc3 = bcm_mod.main([
                "--project-dir", str(self.project),
                "--from-file", str(rma_json),
                "--json",
            ])
        self.assertEqual(0, rc3)
        doc3 = json.loads(out3.getvalue())
        self.assertTrue(doc3["wrote_file"])
        self.assertEqual(1, doc3["updated"])
        rows3 = {
            (r.split(",")[0], r.split(",")[1], r.split(",")[3]): r.split(",")
            for r in host_csv.read_text(encoding="utf-8").splitlines()[1:]
        }
        # Updated rf0 gets new t3 timestamp; unchanged psu-rack01-1a & enP22s22f0np0 keep original t1!
        self.assertEqual("2026-12-19T03:00:00Z", rows3[("bcm", "gpu-su01-01", "rf0")][7])
        self.assertEqual("02:00:00:01:99:99", rows3[("bcm", "gpu-su01-01", "rf0")][4])
        self.assertEqual("2026-12-19T01:00:00Z", rows3[("bcm", "gpu-su01-01", "enP22s22f0np0")][7])
        self.assertEqual("2026-12-19T01:00:00Z", rows3[("bcm", "psu-rack01-1a", "eth0")][7])
        self.assertIn(("manual", "cpu-mgmt-01", "eth0"), rows3)

    def test_online_mtls_fetch_and_rest_v2_disabled_diagnostic(self) -> None:
        bcm_mod = _load_module("wt22_1e_bcm_online", BCM_SYNC_SCRIPT)
        mock_ctx = mock.MagicMock(spec=ssl.SSLContext)

        class _FakeResp(io.BytesIO):
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): pass

        disabled_body = b'{"error":"REST v2 is disabled","success":false}'
        with mock.patch.object(bcm_mod, "_build_bcm_ssl_context", return_value=mock_ctx), \
                mock.patch("urllib.request.urlopen", return_value=_FakeResp(disabled_body)):
            err = io.StringIO()
            with redirect_stderr(err):
                rc = bcm_mod.main(["--project-dir", str(self.project)])
            self.assertNotEqual(0, rc)
            self.assertIn("RestV2Enabled=1", err.getvalue())

        ok_body = json.dumps({
            "success": True,
            "data": [{
                "baseType": "Device",
                "childType": "PowerShelf",
                "hostname": "psu-online-01",
                "serialNumber": "SNPSU01",
                "interfaces": [{"childType": "NetworkPhysicalInterface", "name": "eth0", "mac": "02:00:00:55:00:01", "ip": "198.51.100.55"}],
            }],
        }).encode("utf-8")
        with mock.patch.object(bcm_mod, "_build_bcm_ssl_context", return_value=mock_ctx) as spy_ctx, \
                mock.patch("urllib.request.urlopen", return_value=_FakeResp(ok_body)) as spy_open, \
                redirect_stdout(io.StringIO()):
            rc_ok = bcm_mod.main(["--project-dir", str(self.project)])
        self.assertEqual(0, rc_ok)
        spy_ctx.assert_called_once()
        req_arg = spy_open.call_args[0][0]
        self.assertEqual("https://198.51.100.10:8081/rest/v2/entities/Device", req_arg.full_url)
        csv_text = (self.project / "04-host-interfaces.csv").read_text(encoding="utf-8")
        self.assertIn("bcm,psu-online-01,SNPSU01,eth0,02:00:00:55:00:01,198.51.100.55,", csv_text)


class HostLinkValidationTests(unittest.TestCase):
    """REQ26 Switch<->Host FDB/ARP/Bond Link Validation & 5-input provenance in `analyze_lldp.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1e-hostval-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.project = self.workdir / "DAY0-Prepare" / "2099-host-site"
        self.rules = self.project / "p2p-rules"
        self.out_p2p = self.project / "99-output-p2p"
        self.rules.mkdir(parents=True)
        self.out_p2p.mkdir(parents=True)
        (self.project / "p2p.xlsx").write_bytes(b"synthetic-p2p-bytes")
        (self.rules / "01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n\n[GB300-GPU]\nP2P-GPU-*\ngpu-*\n\n[PSU]\npsu-*\n",
            encoding="utf-8",
        )
        (self.rules / "02-port-mapping.log").write_text(
            "[Eth-SW]\n1to1#,swp#\n\n[GB300-GPU]\nBF-P1,enP22s22f0np0\nBF-P2,enP22s22f1np1\n",
            encoding="utf-8",
        )

    def test_absent_host_csv_routes_non_lldp_host_ports_to_unconfirmed_and_5input_provenance_updates(self) -> None:
        dot = self.out_p2p / "site-lldpq.dot"
        dot.write_text(
            '"leaf01":"swp1" -- "P2P-GPU-01":"BMC"\n'
            '"leaf01":"swp2" -- "psu-01":"mgmt"\n',
            encoding="utf-8",
        )
        ip_link = (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master mgmt state UP\n"
            "10: swp1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
            "11: swp2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
        )
        fdb_txt = (
            "02:00:00:aa:01:01 dev swp1 vlan 10 master br_default\n"
            "02:00:00:aa:02:01 dev swp2 vlan 10 master br_default\n"
            "02:00:00:ff:ff:01 dev swp1 permanent\n"
            "02:00:00:ff:ff:02 dev swp1 self\n"
            "02:00:00:ff:ff:03 dev swp1 local\n"
            "02:00:00:ff:ff:04 dev vxlan48 dst 198.51.100.9\n"
        )
        archive = self.workdir / "20261219-0100-prod.tar.gz"
        _write_tar_gz(
            archive,
            {
                "leaf01.info": _make_info_file(
                    [("swp1", "up", "", ""), ("swp2", "up", "", "")],
                    extra_sections=[
                        ("ip -d link show", ip_link),
                        ("bridge fdb show", fdb_txt),
                    ],
                )
            },
        )
        payload1 = self.workdir / "payload1.json"

        # 1) Run WITHOUT 04-host-interfaces.csv -> zero error, both non-LLDP host ports go to Unconfirmed_Links!
        p1 = subprocess.run(
            [
                sys.executable, "-B", str(ETH_ANALYZER),
                "--archive", str(archive),
                "--dot", str(dot),
                "--project-dir", str(self.project),
                "--output-dir", str(self.out_p2p),
                "--payload-json", str(payload1),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, p1.returncode, p1.stdout + p1.stderr)
        report = self.out_p2p / "20261219-0100-prod-ethernet-topology-validation.xlsx"
        miswired1 = _read_xlsx_sheet(report, "Miswired_Links")
        undefined1 = _read_xlsx_sheet(report, "Unconfirmed_Links")
        self.assertEqual(1, len(miswired1), "non-LLDP host ports must NOT be in Miswired_Links")
        self.assertEqual(3, len(undefined1), "header + 2 pending non-LLDP host ports in Unconfirmed_Links")
        doc1 = json.loads(payload1.read_text(encoding="utf-8"))
        prov1 = doc1["provenance"]["provenance_sha256"]
        self.assertEqual("missing", doc1["provenance"]["inputs"]["host_interfaces"]["state"])

        # 2) Materialize 04-device-aliases.csv + 04-host-interfaces.csv (short manual row!) -> transitions to Loose_Matching_Links!
        (self.project / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\nP2P-GPU-01,bcm-gpu-01\n",
            encoding="utf-8",
        )
        (self.project / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,bcm-gpu-01,SN01,rf0,02:00:00:aa:01:01,198.51.100.11,,2026-12-19T00:00:00Z\n"
            "manual,psu-01,,eth0,02:00:00:aa:02:01\n",
            encoding="utf-8",
        )
        payload2 = self.workdir / "payload2.json"
        p2 = subprocess.run(
            [
                sys.executable, "-B", str(ETH_ANALYZER),
                "--archive", str(archive),
                "--dot", str(dot),
                "--project-dir", str(self.project),
                "--output-dir", str(self.out_p2p),
                "--payload-json", str(payload2),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, p2.returncode, p2.stdout + p2.stderr)
        matching2 = _read_xlsx_sheet(report, "Matching_Links")
        loose_matching2 = _read_xlsx_sheet(report, "Loose_Matching_Links")
        undefined2 = _read_xlsx_sheet(report, "Unconfirmed_Links")
        self.assertEqual(1, len(matching2))
        self.assertEqual(3, len(loose_matching2))
        self.assertEqual(1, len(undefined2))
        self.assertEqual(1, len(_read_xlsx_sheet(report, "Undefined_Links")))
        self.assertEqual("ID", matching2[0][0])
        self.assertEqual("ID", loose_matching2[0][0])
        self.assertEqual("CONFIRMED_HOST_MAC", loose_matching2[1][loose_matching2[0].index("Status")])
        self.assertEqual("CONFIRMED_HOST_MAC", loose_matching2[2][loose_matching2[0].index("Status")])
        doc2 = json.loads(payload2.read_text(encoding="utf-8"))
        self.assertNotEqual(prov1, doc2["provenance"]["provenance_sha256"])
        self.assertEqual("present", doc2["provenance"]["inputs"]["host_interfaces"]["state"])

    def test_same_source_duplicate_macs_never_enter_eth_lookup_or_loose_report(self) -> None:
        analyzer = _load_module("eth_duplicate_registry", ETH_ANALYZER)
        host_csv = self.project / "04-host-interfaces.csv"
        raw = (
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
            "bcm,gpu-01,,rf0,02:00:00:11:22:01,192.0.2.11,,,\n"
            "bcm,gpu-02,,rf0,02:00:00:11:22:01,192.0.2.12,,,\n"
            "bcm,gpu-01,,eth0,02:00:00:11:22:03,,,,\n"
            "ufm,gpu-01,,mlx5_0,,,,,0x4813890300111111\n"
            "ufm,gpu-02,,mlx5_0,,,,,0x4813890300222222\n"
        )
        host_csv.write_text(raw, encoding="utf-8")
        registry, warnings = analyzer.load_host_interfaces_index(host_csv)
        self.assertEqual([("gpu-01", "eth0")], [(r.hostname, r.interface) for r in registry.entries])
        self.assertEqual({"02:00:00:11:22:03"}, set(registry.by_mac))
        self.assertFalse(registry.by_ip)
        self.assertEqual(1, len(warnings))
        self.assertIn("gpu-02:rf0", warnings[0])
        self.assertEqual(hashlib.sha256(raw.encode()).hexdigest(), registry.sha256)
        dot = self.out_p2p / "duplicate-lldpq.dot"
        dot.write_text(
            '"leaf01":"swp1" -- "gpu-01":"BMC"\n'
            '"leaf01":"swp2" -- "gpu-02":"BMC"\n'
            '"leaf01":"swp3" -- "gpu-01":"eth0"\n',
            encoding="utf-8",
        )
        archive = self.workdir / "20261229-0100-prod.tar.gz"
        _write_tar_gz(archive, {"leaf01.info": _make_info_file(
            [(f"swp{i}", "up", "", "") for i in range(1, 4)],
            extra_sections=[
                ("bridge fdb show", "02:00:00:11:22:01 dev swp1 master br_default\n"
                                    "02:00:00:11:22:02 dev swp2 master br_default\n"
                                    "02:00:00:11:22:03 dev swp3 master br_default\n"),
                ("ip -j neigh show", '[{"dst":"192.0.2.12","lladdr":"02:00:00:11:22:02","state":["REACHABLE"]}]'),
            ],
        )})
        proc = subprocess.run(
            [sys.executable, "-B", str(ETH_ANALYZER), "--archive", str(archive), "--dot", str(dot),
             "--project-dir", str(self.project), "--output-dir", str(self.out_p2p)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        for token in ("[WARN]", "source=bcm", "gpu-01:rf0", "gpu-02:rf0"):
            self.assertIn(token, proc.stderr)
        report = self.out_p2p / "20261229-0100-prod-ethernet-topology-validation.xlsx"
        loose = _read_xlsx_sheet(report, "Loose_Matching_Links")
        pending = _read_xlsx_sheet(report, "Unconfirmed_Links")
        self.assertEqual(["swp3"], [r[loose[0].index("Interface A")] for r in loose[1:]])
        self.assertEqual({"swp1", "swp2"}, {r[pending[0].index("Interface A")] for r in pending[1:]})
        for row in pending[1:]:
            self.assertIn("duplicate", row[pending[0].index("Detail")].lower())
        self.assertEqual(raw, host_csv.read_text(encoding="utf-8"))
        host_csv.write_text(raw + "manual,gpu-03,,eth0,02:00:00:11:22:01,,,,\n", encoding="utf-8")
        registry, _ = analyzer.load_host_interfaces_index(host_csv)
        self.assertEqual(["gpu-03"], [r.hostname for r in registry.by_mac["02:00:00:11:22:01"]])

    def test_dynamic_nvl_eth0_and_bf3_bmc_need_independent_local_evidence(self) -> None:
        a = _load_module("eth_nvl_and_bf3", ETH_ANALYZER)
        host_csv = self.project / "04-host-interfaces.csv"
        raw = (
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,nvlsw-01,,eth0,02:00:00:11:11:01,192.0.2.90,,\n"
            "bcm,gpu-01,,enP22s22f0np0,02:00:00:22:00:f0,,bond0,\n"
            "bcm,gpu-01,,enP22s22f1np1,02:00:00:22:00:f1,,bond0,\n"
        )
        host_csv.write_text(raw, encoding="utf-8")
        registry, warnings = a.load_host_interfaces_index(host_csv)
        self.assertFalse(warnings)
        nv_mac, derived = "02:00:00:11:11:01", "02:00:00:22:01:15"
        dyn = "192-0-2-1.s6-nico-site-1.local"
        l2 = a.SwitchL2State(
            port_to_bond={"swp1": "bond1"}, bond_to_slaves={"bond1": ["swp1"]},
            fdb_by_ifname={"bond1": [a.FdbRecord(nv_mac, "bond1")]},
            arp_ip_to_macs={"192.0.2.1": {nv_mac}},
        )

        def check(peer, port, remote="", remote_port=""):
            return a.analyze_link(
                a.ExpectedLink(a.Endpoint("leaf01", "swp1"), a.Endpoint(peer, port), 1),
                {"leaf01": {"swp1": a.InterfaceState("swp1", "up", "up", "1G", "swp", remote, remote_port)}},
                {"leaf01"}, inventory_patterns={"NVL-SW": ["nvlsw-*"], "GB300-GPU": ["gpu-*"]},
                inventory_order=["NVL-SW", "GB300-GPU"], host_index=registry, switch_l2_states={"leaf01": l2},
            )

        self.assertEqual("CONFIRMED_HOST_MAC", check("nvlsw-01", "eth0", dyn, "eth0").status)
        self.assertEqual("CONFIRMED_HOST_MAC", check("nvlsw-01", "eth0", "other", "eth0").status)
        for device, remote, port in (("nvlsw-02", dyn, "eth0"),
                                     ("nvlsw-01", dyn, "eth1"), ("nvlsw-01", dyn.replace("-1.", "-2.", 1), "eth0")):
            self.assertEqual("SW_LLDP_PRESENT", check(device, "eth0", remote, port).status)
        l2.bond_to_slaves["bond1"].append("swp2")
        self.assertEqual("SW_LLDP_PRESENT", check("nvlsw-01", "eth0", dyn, "eth0").status)
        l2.bond_to_slaves["bond1"].pop()
        l2.fdb_by_ifname["bond1"] = [a.FdbRecord(nv_mac, "bond1", extern_learn=True)]
        self.assertEqual("SW_LLDP_PRESENT", check("nvlsw-01", "eth0", dyn, "eth0").status)

        l2 = a.SwitchL2State(fdb_by_ifname={"swp1": [a.FdbRecord(derived, "swp1")]})
        result = check("gpu-01", "BF3-BMC")
        self.assertEqual("CONFIRMED_HOST_MAC", result.status)
        for token in (derived, "0x25", "0x24"):
            self.assertIn(token, result.detail)
        self.assertNotIn(derived, registry.by_mac)
        self.assertEqual("NO_LLDP", check("gpu-01", "LOM").status)
        self.assertEqual("NO_LLDP", check("gpu-02", "BF3-BMC").status)
        l2.fdb_by_ifname["swp1"].append(a.FdbRecord("02:00:00:22:01:16", "swp1"))
        self.assertEqual("NO_LLDP", check("gpu-01", "BF3-BMC").status)
        l2.fdb_by_ifname["swp1"].pop()
        self.assertEqual(raw, host_csv.read_text(encoding="utf-8"))
        for changed in (raw.replace("22:00:f1", "22:00:f2"), raw.rsplit("bcm,", 1)[0],
                        raw + "bcm,gpu-01,,BF3-BMC,02:00:00:22:01:20,,,\n",
                        raw + "bcm,gpu-02,,eth0,02:00:00:22:00:f0,,,\n"):
            host_csv.write_text(changed, encoding="utf-8")
            registry, _ = a.load_host_interfaces_index(host_csv)
            self.assertEqual("NO_LLDP", check("gpu-01", "BF3-BMC").status)

    def test_archive_to_loose_rows_preserves_nvl_neighbor_and_bf3_derivation(self) -> None:
        with (self.rules / "01-inventory.log").open("a", encoding="utf-8") as inventory:
            inventory.write("\n[NVL-SW]\nnvlsw-*\n")
        dot = self.out_p2p / "identity-lldpq.dot"
        dot.write_text('"leaf01":"swp1" -- "nvlsw-01":"eth0"\n'
                       '"leaf01":"swp2" -- "gpu-01":"BF3-BMC"\n'
                       '"leaf01":"swp3" -- "gpu-02":"BF3-BMC"\n'
                       '"leaf01":"swp4" -- "host-04":"eth0"\n'
                       '"leaf01":"swp5" -- "host-05":"eth0"\n', encoding="utf-8")
        host_csv = self.project / "04-host-interfaces.csv"
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,nvlsw-01,,eth0,02:00:00:11:11:01,192.0.2.90,,\n"
            "bcm,gpu-01,,enP22s22f0np0,02:00:00:22:00:68,,bond0,\n"
            "bcm,gpu-01,,enP22s22f1np1,02:00:00:22:00:69,,bond0,\n"
            "bcm,host-04,,eth0,02:00:00:11:11:04,,,\n"
            "bcm,host-05,,eth0,02:00:00:11:11:05,,,\n", encoding="utf-8")
        original = host_csv.read_bytes()
        from tools.project_contract import compute_eth_validation_provenance
        prov = compute_eth_validation_provenance(project_dir=self.project, archive_sha256="a" * 64, dot=dot)
        self.assertEqual("v3.1.28-six-categories", prov["inputs"]["p2p_rules"]["validation_rules_version"])
        archive = self.workdir / "20261229-0215-prod.tar.gz"
        remote = "10-0-0-1.s1-nico-site-2.local"
        info = _make_info_file(
            [("swp1", "up", remote, "eth0"), ("swp2", "up", "", ""), ("swp3", "up", "", ""),
             ("swp4", "up", "host-04", "02:00:00:11:11:04"), ("swp5", "up", "test-002", "02:00:00:11:11:05")],
            extra_sections=[
                ("ip -d link show", "10: swp1: <UP> mtu 9216 master bond1 state UP\n"
                 "11: bond1: <MASTER,UP> mtu 9216 master br_default state UP\n    bond mode balance-xor\n"),
                ("bridge fdb show", "02:00:00:11:11:01 dev bond1 master br_default\n"
                 "02:00:00:22:00:8d dev swp2 master br_default\n"
                 "02:00:00:22:00:8f dev swp3 master br_default\n"),
                ("ip -j neigh show", '[{"dst":"10.0.0.1","lladdr":"02:00:00:11:11:01","state":["REACHABLE"]}]'),
            ],
        )
        _write_tar_gz(archive, {"leaf01.info": info})
        proc = subprocess.run(
            [sys.executable, "-B", str(ETH_ANALYZER), "--archive", str(archive), "--dot", str(dot),
             "--project-dir", str(self.project), "--output-dir", str(self.out_p2p)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        report = self.out_p2p / "20261229-0215-prod-ethernet-topology-validation.xlsx"
        rows = _read_xlsx_sheet(report, "Loose_Matching_Links")
        by_port = {r[rows[0].index("Interface A")]: r for r in rows[1:]}
        self.assertEqual({"swp1", "swp2", "swp4"}, set(by_port))
        self.assertIn("02:00:00:11:11:04", by_port["swp4"])
        self.assertIn("test-002", str(_read_xlsx_sheet(report, "Miswired_Links")))
        self.assertIn(remote, by_port["swp1"])
        self.assertIn("0x25", by_port["swp2"][rows[0].index("Detail")])
        self.assertEqual(original, host_csv.read_bytes())

    def test_exact_named_port_precedes_mac_and_test_peers_are_strict_only(self) -> None:
        a = _load_module("eth_host_port_policy", ETH_ANALYZER)
        csv_path = self.project / "04-host-interfaces.csv"
        mac, other = "02:00:00:00:01:01", "02:00:00:00:01:02"
        csv_path.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            f"bcm,gpu-01,,eth0,{mac},,,\nbcm,gpu-02,,eth0,{other},,,\n", encoding="utf-8")
        aliases = {"gpu-01": frozenset({"node-a"}), "gpu-02": frozenset({"node-b"})}
        registry, _ = a.load_host_interfaces_index(csv_path, aliases=aliases)
        def check(name, port, learned=mac, target="gpu-01"):
            return a.analyze_link(
                a.ExpectedLink(a.Endpoint("leaf01", "swp1"), a.Endpoint(target, "eth0"), 1),
                {"leaf01": {"swp1": a.InterfaceState("swp1", "up", "up", "1G", "swp", name, port)}},
                {"leaf01"}, aliases, host_index=registry,
                inventory_patterns={"server": ["gpu-*"]}, inventory_order=["server"],
                switch_l2_states={"leaf01": a.SwitchL2State(
                    fdb_by_ifname={"swp1": [a.FdbRecord(learned, "swp1")] if learned else []})},
            ).status
        for peer in ("gpu-01", "node-a"):
            self.assertEqual("CONFIRMED_SW_SIDE", check(peer, "eth0", other))
            self.assertEqual("SW_LLDP_PRESENT", check(peer, "eth8"))
            self.assertEqual("CONFIRMED_HOST_MAC", check(peer, mac, ""))
            self.assertEqual("CONFIRMED_HOST_MAC", check(peer, ""))
            self.assertEqual("WRONG_HOST_MAC", check(peer, other))
            self.assertEqual("NO_LLDP", check(peer, "", ""))
        for peer in ("local", "scott", "scout", "localhost", "localhost.localdomain", "ubuntu",
                     "192-0-2-1-node", "192.0.2.2-node", "unknown-image", ""):
            for port in ("", mac):
                self.assertEqual("CONFIRMED_HOST_MAC", check(peer, port), (peer, port))
            self.assertEqual("CONFIRMED_HOST_MAC", check(peer, "eth0"), peer)
        for peer in ("node-b", "gpu-02", "gpu-22", "test-001", "test-002", "test-003", "test003",
                     "test-001.site"):
            for port in ("", mac, "eth0"):
                self.assertEqual("SW_LLDP_PRESENT", check(peer, port), (peer, port))
        self.assertEqual("CONFIRMED_SW_SIDE", check("test-001", "eth0", target="test-001"))
        self.assertEqual("SW_LLDP_PRESENT", check("test-001", mac, target="test-001"))

    def test_ufm_mgmt_and_8303_require_separate_local_evidence(self):
        a = _load_module("ufm_mgmt_8303", ETH_ANALYZER)
        path = self.project / "04-host-interfaces.csv"
        rows = "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
        for phase in ("legacy", "bmc"):
            for n in (1, 2):
                interface, suffix = ("eno8303", "01") if phase == "legacy" else ("mgmt", "fe")
                rows += f"ufm,ufm-0{n},,{interface},02:00:00:00:0{n}:{suffix},,,2026-12-22T09:19:00Z,\n"
            path.write_text(rows)
            idx, warnings = a.load_host_interfaces_index(path)
            self.assertFalse(warnings)
            for n, bond in ((1, "bond7"), (2, "bond15")):
                for port, where, suffix in (("8303", bond, "01"), ("mgmt", "swp1", "fe")):
                    state = a.SwitchL2State(port_to_bond={"swp1": bond}, bond_to_slaves={bond: ["swp1"]})
                    state.fdb_by_ifname[where] = [a.FdbRecord(f"02:00:00:00:0{n}:{suffix}", where)]
                    result = a._evaluate_sw_other_without_lldp(
                        a.Endpoint("leaf01", "swp1"), a.Endpoint(f"ufm-0{n}", port), snapshot_key="leaf01",
                        aliases=None, peer_role="ufm", port_mapping_rules={"ufm": {"8303": "eno8303"}},
                        host_index=idx, switch_l2_states={"leaf01": state}, arp_mac_map={})
                    expected = "NO_LLDP" if phase == "legacy" and port == "mgmt" else "CONFIRMED_HOST_MAC"
                    self.assertEqual(expected, result[0], (phase, n, port, result))

    def test_host_mac_uses_local_fdb_independently_of_lacp_negotiation(self) -> None:
        analyzer = _load_module("eth_fdb_no_partner", ETH_ANALYZER)
        host_csv = self.project / "04-host-interfaces.csv"
        host_csv.write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,gpu-01,,rf0,02:00:00:00:01:01,,,2026-12-22T09:19:00Z\n"
            "bcm,gpu-02,,rf0,02:00:00:00:02:01,,,2026-12-22T09:19:00Z\n",
            encoding="utf-8",
        )
        registry, warnings = analyzer.load_host_interfaces_index(host_csv)
        self.assertFalse(warnings)
        expected, other = "02:00:00:00:01:01", "02:00:00:00:02:01"
        for mode, partner, learned_on, learned, remote, status in (
            ("802.3ad", "", "bond9", expected, False, "CONFIRMED_HOST_MAC"),
            ("802.3ad", "", "swp1", expected, False, "CONFIRMED_HOST_MAC"),
            ("balance-xor", "", "swp1", expected, False, "CONFIRMED_HOST_MAC"),
            ("balance-xor", "", "bond9", expected, False, "CONFIRMED_HOST_MAC"),
            ("802.3ad", other, "bond9", expected, False, "CONFIRMED_HOST_MAC"),
            ("802.3ad", expected, "bond9", other, False, "WRONG_HOST_MAC"),
            ("802.3ad", expected, "bond9", expected, True, "NO_LLDP"),
            ("802.3ad", expected, "bond9", "", False, "NO_LLDP"),
            ("802.3ad", "", "bond8", expected, False, "NO_LLDP"),
        ):
            with self.subTest(mode=mode, partner=partner, interface=learned_on, mac=learned, remote=remote):
                state = analyzer.SwitchL2State(
                    port_to_bond={"swp1": "bond9"}, bond_to_slaves={"bond9": ["swp1"]},
                    bond_modes={"bond9": mode},
                )
                if partner:
                    member = analyzer.BondSlaveDetail("swp1", mii_status="up", partner_mac=partner)
                    state.bonding_proc["bond9"] = analyzer.BondProcInfo("bond9", slaves={"swp1": member})
                if learned:
                    state.fdb_by_ifname[learned_on] = [
                        analyzer.FdbRecord(learned, learned_on, extern_learn=remote)
                    ]
                result = analyzer._evaluate_sw_other_without_lldp(
                    analyzer.Endpoint("leaf01", "swp1"), analyzer.Endpoint("gpu-01", "BMC"),
                    snapshot_key="leaf01", aliases=None, peer_role="GB300-GPU", port_mapping_rules={},
                    host_index=registry, switch_l2_states={"leaf01": state}, arp_mac_map={},
                )
                self.assertEqual(status, result[0], result)
                if status == "CONFIRMED_HOST_MAC":
                    self.assertEqual(("gpu-01", "rf0", "per_port"), result[2:])
                if learned_on == "bond9" and learned == expected and not remote:
                    state.bond_to_slaves["bond9"].append("swp2")
                    group_result = analyzer._evaluate_sw_other_without_lldp(
                        analyzer.Endpoint("leaf01", "swp1"), analyzer.Endpoint("gpu-01", "BMC"),
                        snapshot_key="leaf01", aliases=None, peer_role="GB300-GPU", port_mapping_rules={},
                        host_index=registry, switch_l2_states={"leaf01": state}, arp_mac_map={},
                    )
                    self.assertEqual("CONFIRMED_HOST_MAC", group_result[0], group_result)
                    self.assertEqual(("gpu-01", "rf0", "group_only"), group_result[2:])

    def test_three_bond_modes_arp_random_bond0_mac_and_evidence_separation(self) -> None:
        """Verify Local FDB across static, LACP and bypass ports including split and shared bonds."""
        dot = self.out_p2p / "bonds-lldpq.dot"
        dot.write_text(
            # 1) leaf01:swp1 -> LACP MLAG bond1 (up, aggregated, ARP random bond0 MAC -> Matching!)
            '"leaf01":"swp1" -- "gpu-01":"BF-P1"\n'
            # 2) leaf01:swp2 -> LACP MLAG bond2 (up, unaggregated 00:00:..:00, only peer extern_learn MAC -> MUST stay Unconfirmed!)
            '"leaf01":"swp2" -- "gpu-02":"BF-P1"\n'
            # 3) leaf01:swp3 & swp4 -> LACP localbond bond10 (swp3 local expected MAC, swp4 local rogue MAC)
            '"leaf01":"swp3" -- "gpu-03":"BF-P1"\n'
            '"leaf01":"swp4" -- "gpu-03":"BF-P2"\n'
            # 4) leaf01:swp5 -> single-member static bond15 (local FDB MAC -> Matching!)
            '"leaf01":"swp5" -- "psu-05":"eth0"\n'
            # 5) leaf01:swp6 & swp7 -> bond20 learns the exact P1 MAC, not P2. Sharing host bond0 must not confirm P2.
            '"leaf01":"swp6" -- "gpu-06":"BF-P1"\n'
            '"leaf01":"swp7" -- "gpu-06":"BF-P2"\n'
            # The switch reports a single bypass member, churned, without any Partner MAC.
            '"leaf01":"swp8" -- "gpu-08":"BMC"\n',
            encoding="utf-8",
        )
        (self.project / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            # gpu-01: bond0 has IP 203.0.113.11 and empty MAC; OS assigned random MAC 02:00:00:99:01:aa learned via switch ARP!
            "bcm,gpu-01,SN1,bond0,,203.0.113.11,,2026-12-19T00:00:00Z\n"
            "bcm,gpu-01,SN1,enP22s22f0np0,02:00:00:11:01:01,,bond0,2026-12-19T00:00:00Z\n"
            # gpu-02: MAC 02:00:00:11:02:01 only appears as extern_learn on bond2 while swp2 is unaggregated
            "bcm,gpu-02,SN2,enP22s22f0np0,02:00:00:11:02:01,,,2026-12-19T00:00:00Z\n"
            # gpu-03 & rogue gpu-99 for LACP localbond split-bond test
            "bcm,gpu-03,SN3,bond0,,203.0.113.13,,2026-12-19T00:00:00Z\n"
            "bcm,gpu-03,SN3,enP22s22f0np0,02:00:00:11:03:01,,bond0,2026-12-19T00:00:00Z\n"
            "bcm,gpu-03,SN3,enP22s22f1np1,02:00:00:11:03:02,,bond0,2026-12-19T00:00:00Z\n"
            "bcm,gpu-99,SN99,enP22s22f0np0,02:00:00:11:99:01,,,2026-12-19T00:00:00Z\n"
            # psu-05 for single-member static bond15
            "bcm,psu-05,SN5,eth0,02:00:00:11:05:01,198.51.100.55,,2026-12-19T00:00:00Z\n"
            "bcm,gpu-08,SN8,rf0,02:00:00:11:08:01,,,2026-12-19T00:00:00Z\n"
            # gpu-06 for multi-member static bond20
            "bcm,gpu-06,SN6,enP22s22f0np0,02:00:00:11:06:01,,bond0,2026-12-19T00:00:00Z\n"
            "bcm,gpu-06,SN6,enP22s22f1np1,02:00:00:11:06:02,,bond0,2026-12-19T00:00:00Z\n",
            encoding="utf-8",
        )

        ip_link = (
            "10: swp1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond1 state UP\n"
            "11: swp2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond2 state UP\n"
            "12: swp3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond10 state UP\n"
            "13: swp4: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond10 state UP\n"
            "14: swp5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond15 state UP\n"
            "15: swp6: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond20 state UP\n"
            "16: swp7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216 master bond20 state UP\n"
            "17: swp8: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master bond9 state UP\n"
            "30: bond1: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
            "    bond mode 802.3ad miimon 100\n"
            "31: bond2: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
            "    bond mode 802.3ad miimon 100\n"
            "32: bond10: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
            "    bond mode 802.3ad miimon 100\n"
            "33: bond15: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
            "    bond mode balance-xor miimon 100\n"
            "34: bond20: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 9216 master br_default state UP\n"
            "    bond mode balance-xor miimon 100\n"
        )
        bonding_proc = (
            "==> /proc/net/bonding/bond9 <==\n"
            "Bonding Mode: IEEE 802.3ad Dynamic link aggregation\n"
            "Slave Interface: swp8\n"
            "MII Status: up\n"
            "Partner Churn State: churned\n"
            "==> /proc/net/bonding/bond1 <==\n"
            "Bonding Mode: IEEE 802.3ad Dynamic link aggregation\n"
            "802.3ad info\n"
            "Aggregator ID: 1\n"
            "Partner Mac Address: 02:00:00:99:01:aa\n"
            "Slave Interface: swp1\n"
            "MII Status: up\n"
            "Aggregator ID: 1\n"
            "details partner lacp pdu:\n"
            "    system mac address: 02:00:00:99:01:aa\n"
            "\n"
            "==> /proc/net/bonding/bond2 <==\n"
            "Bonding Mode: IEEE 802.3ad Dynamic link aggregation\n"
            "802.3ad info\n"
            "Aggregator ID: 1\n"
            "Partner Mac Address: 00:00:00:00:00:00\n"
            "Slave Interface: swp2\n"
            "MII Status: up\n"
            "Aggregator ID: 2\n"
            "Partner Mac Address: 00:00:00:00:00:00\n"
            "\n"
            "==> /proc/net/bonding/bond10 <==\n"
            "Bonding Mode: IEEE 802.3ad Dynamic link aggregation\n"
            "802.3ad info\n"
            "Aggregator ID: 1\n"
            "Partner Mac Address: 02:00:00:11:03:01\n"
            "Slave Interface: swp3\n"
            "MII Status: up\n"
            "Aggregator ID: 1\n"
            "Partner Mac Address: 02:00:00:11:03:01\n"
            "Slave Interface: swp4\n"
            "MII Status: up\n"
            "Aggregator ID: 2\n"
            "Partner Mac Address: 02:00:00:11:99:01\n"
            "\n"
            "==> /proc/net/bonding/bond15 <==\n"
            "Bonding Mode: load balancing (xor)\n"
            "Slave Interface: swp5\n"
            "MII Status: up\n"
            "\n"
            "==> /proc/net/bonding/bond20 <==\n"
            "Bonding Mode: load balancing (xor)\n"
            "Slave Interface: swp6\n"
            "MII Status: up\n"
            "Slave Interface: swp7\n"
            "MII Status: up\n"
        )
        fdb_json = json.dumps([
            {"mac": "02:00:00:11:08:01", "ifname": "bond9", "master": "br_default"},
            {"mac": "02:00:00:11:03:01", "ifname": "swp3", "master": "br_default"},
            {"mac": "02:00:00:11:99:01", "ifname": "swp4", "master": "br_default"},
            {"mac": "02:00:00:99:01:aa", "ifname": "bond1", "vlan": 100, "master": "br_default", "flags": []},
            {"mac": "02:00:00:11:02:01", "ifname": "bond2", "vlan": 100, "master": "br_default", "flags": ["extern_learn"]},
            {"mac": "02:00:00:11:03:01", "ifname": "bond10", "vlan": 100, "master": "br_default", "flags": []},
            {"mac": "02:00:00:11:05:01", "ifname": "bond15", "vlan": 100, "master": "br_default", "flags": []},
            {"mac": "02:00:00:11:06:01", "ifname": "bond20", "vlan": 100, "master": "br_default", "flags": []},
        ])
        neigh_json = json.dumps([
            {"dst": "203.0.113.11", "dev": "vlan100", "lladdr": "02:00:00:99:01:aa", "state": ["REACHABLE"]},
        ])

        archive = self.workdir / "20261219-0200-prod.tar.gz"
        _write_tar_gz(
            archive,
            {
                "leaf01.info": _make_info_file(
                    [(f"swp{i}", "up", "", "") for i in range(1, 9)],
                    extra_sections=[
                        ("ip -d link show", ip_link),
                        ("head -n -0 /proc/net/bonding/*", bonding_proc),
                        ("bridge -j fdb show", fdb_json),
                        ("ip -j neigh show", neigh_json),
                    ],
                )
            },
        )
        proc = subprocess.run(
            [
                sys.executable, "-B", str(ETH_ANALYZER),
                "--archive", str(archive),
                "--dot", str(dot),
                "--project-dir", str(self.project),
                "--output-dir", str(self.out_p2p),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        report = self.out_p2p / "20261219-0200-prod-ethernet-topology-validation.xlsx"
        matching = _read_xlsx_sheet(report, "Matching_Links")
        loose_matching = _read_xlsx_sheet(report, "Loose_Matching_Links")
        miswired = _read_xlsx_sheet(report, "Miswired_Links")
        undefined = _read_xlsx_sheet(report, "Unconfirmed_Links")

        match_if_idx = matching[0].index("Interface A")
        loose_if_idx = loose_matching[0].index("Interface A")
        loose_st_idx = loose_matching[0].index("Status")
        mis_if_idx = miswired[0].index("Interface A")
        mis_st_idx = miswired[0].index("Status")
        undef_if_idx = undefined[0].index("Interface A")
        undef_det_idx = undefined[0].index("Detail")

        match_ports = {r[match_if_idx]: r for r in matching[1:]}
        loose_ports = {r[loose_if_idx]: r for r in loose_matching[1:]}
        mis_ports = {r[mis_if_idx]: r for r in miswired[1:]}
        undef_ports = {r[undef_if_idx]: r for r in undefined[1:]}

        # ARP + local FDB, physical member, static bond and LACP bypass all qualify.
        self.assertEqual(set(), set(match_ports))
        self.assertEqual({"swp1", "swp3", "swp5", "swp6", "swp8"}, set(loose_ports))
        for p_loose in ("swp1", "swp3", "swp5", "swp6", "swp8"):
            self.assertEqual("CONFIRMED_HOST_MAC", loose_ports[p_loose][loose_st_idx])
        self.assertIn("bond9", loose_ports["swp8"][loose_matching[0].index("Detail")])
        self.assertIn("gpu-08:rf0", loose_ports["swp8"][loose_matching[0].index("Detail")])
        # An incorrect MAC on swp4 overrides shared MACs on its bond.
        self.assertEqual({"swp4"}, set(mis_ports))
        self.assertEqual("WRONG_HOST_MAC", mis_ports["swp4"][mis_st_idx])
        # The group learned P1's MAC. It cannot identify P2, even if both belong to host bond0.
        self.assertIn("bond20", loose_ports["swp6"][loose_matching[0].index("Detail")])
        self.assertIn("gpu-06:enP22s22f0np0", loose_ports["swp6"][loose_matching[0].index("Detail")])
        self.assertEqual({"swp2", "swp7"}, set(undef_ports))
        self.assertIn("bond20", undef_ports["swp7"][undef_det_idx])
        self.assertIn("lacks the expected interface MAC", undef_ports["swp7"][undef_det_idx])


class MiswireAttributionWorkflowTests(unittest.TestCase):
    """REQ18 Swap, Spare-Shift, Splitter-Flip & partial-evidence attribution across ETH & IB."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-1e-req18-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_eth_xlsx_and_json_emit_swap_spare_shift_splitter_flip_and_partial_hint(self) -> None:
        dot = self.workdir / "eth-lldpq.dot"
        dot.write_text(
            # 1) Swap: leaf01:swp1 <-> leaf01:swp2
            '"leaf01":"swp1" -- "srv-01":"eth0"\n'
            '"leaf01":"swp2" -- "srv-02":"eth0"\n'
            # 2) Splitter-Flip: same switch cage swp10 (swp10s0 & swp10s1) flipped on server side
            '"leaf01":"swp10s0" -- "srv-10":"enP1s0np0"\n'
            '"leaf01":"swp10s1" -- "srv-11":"enP1s0np0"\n'
            # 3) Spare-Shift: leaf01:swp20 is DOWN, expected srv-20:eth0 is plugged into spare swp99!
            '"leaf01":"swp20" -- "srv-20":"eth0"\n'
            # 4) One-sided partial swap candidate: swp30 sees srv-31:eth0, while swp31 is DOWN!
            '"leaf01":"swp30" -- "srv-30":"eth0"\n'
            '"leaf01":"swp31" -- "srv-31":"eth0"\n',
            encoding="utf-8",
        )
        inv = self.workdir / "01-inventory.log"
        inv.write_text("[Eth-SW]\nleaf*\n", encoding="utf-8")
        archive = self.workdir / "20261219-0300-prod.tar.gz"
        _write_tar_gz(
            archive,
            {
                "leaf01.info": _make_info_file([
                    ("swp1", "up", "srv-02", "eth0"),
                    ("swp2", "up", "srv-01", "eth0"),
                    ("swp10s0", "up", "srv-11", "enP1s0np0"),
                    ("swp10s1", "up", "srv-10", "enP1s0np0"),
                    ("swp20", "down", "", ""),
                    ("swp99", "up", "srv-20", "eth0"),
                    ("swp30", "up", "srv-31", "eth0"),
                    ("swp31", "down", "", ""),
                ]),
            },
        )
        out_dir = self.workdir / "eth-reports"
        payload_json = self.workdir / "eth-lldpq.json"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(ETH_ANALYZER),
                "--dot", str(dot),
                "--archive", str(archive),
                "--inventory-rules", str(inv),
                "--output-dir", str(out_dir),
                "--payload-json", str(payload_json),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        report = out_dir / "20261219-0300-prod-ethernet-topology-validation.xlsx"
        matching = _read_xlsx_sheet(report, "Matching_Links")
        miswired = _read_xlsx_sheet(report, "Miswired_Links")
        missing = _read_xlsx_sheet(report, "Down_Links")

        # Matching_Links has ID at col 0 & Source Ref at -1 (17 cols); Miswired & Down_Links end with Fix_Group, Suggested_Action, Source Ref!
        self.assertEqual(17, len(matching[0]))
        self.assertEqual("ID", matching[0][0])
        self.assertEqual("Source Ref", matching[0][-1])
        self.assertEqual(["Fix_Group", "Suggested_Action", "Source Ref"], miswired[0][-3:])
        self.assertEqual(["Fix_Group", "Suggested_Action", "Source Ref"], missing[0][-3:])

        mis_if_idx = miswired[0].index("Interface A")
        mis_fg_idx = miswired[0].index("Fix_Group")
        mis_sa_idx = miswired[0].index("Suggested_Action")
        miss_if_idx = missing[0].index("Interface A")
        miss_fg_idx = missing[0].index("Fix_Group")
        miss_sa_idx = missing[0].index("Suggested_Action")

        mis_by_port = {r[mis_if_idx]: r for r in miswired[1:]}
        miss_by_port = {r[miss_if_idx]: r for r in missing[1:]}

        # Swap on swp1 & swp2 shares non-empty FIX-XX
        self.assertTrue(mis_by_port["swp1"][mis_fg_idx].startswith("FIX-"))
        self.assertEqual(mis_by_port["swp1"][mis_fg_idx], mis_by_port["swp2"][mis_fg_idx])
        self.assertIn("Swap", mis_by_port["swp1"][mis_sa_idx])
        self.assertIn("swp1", mis_by_port["swp1"][mis_sa_idx])
        self.assertIn("swp2", mis_by_port["swp1"][mis_sa_idx])

        # Splitter-Flip on swp10s0 & swp10s1 shares non-empty FIX-XX and warns not to unplug switch cage
        self.assertTrue(mis_by_port["swp10s0"][mis_fg_idx].startswith("FIX-"))
        self.assertEqual(mis_by_port["swp10s0"][mis_fg_idx], mis_by_port["swp10s1"][mis_fg_idx])
        self.assertNotEqual(mis_by_port["swp1"][mis_fg_idx], mis_by_port["swp10s0"][mis_fg_idx])
        self.assertIn("Splitter-Flip", mis_by_port["swp10s0"][mis_sa_idx])
        self.assertIn("do NOT unplug", mis_by_port["swp10s0"][mis_sa_idx])

        # Spare-Shift on Missing swp20 points to spare port swp99!
        self.assertTrue(miss_by_port["swp20"][miss_fg_idx].startswith("FIX-"))
        self.assertIn("Spare-Shift", miss_by_port["swp20"][miss_sa_idx])
        self.assertIn("swp99", miss_by_port["swp20"][miss_sa_idx])
        self.assertIn("swp20", miss_by_port["swp20"][miss_sa_idx])

        # Partial one-sided candidate on swp30 MUST NOT get definitive FIX-XX swap order!
        self.assertEqual("", mis_by_port["swp30"][mis_fg_idx])
        self.assertIn("[Verify On-Site]", mis_by_port["swp30"][mis_sa_idx])
        self.assertNotIn("restores both links", mis_by_port["swp30"][mis_sa_idx])

        # Wire JSON preserves lldp_results schema and carries miswire_attribution metadata
        wire = json.loads(payload_json.read_text(encoding="utf-8"))
        self.assertEqual("lldp_results", wire["domain"])
        self.assertIn("miswire_attribution", wire)
        self.assertEqual(1, wire["miswire_attribution"]["counts"]["swap"])
        self.assertEqual(1, wire["miswire_attribution"]["counts"]["splitter_flip"])
        self.assertEqual(1, wire["miswire_attribution"]["counts"]["spare_shift"])

    def test_ib_xlsx_and_cvt_json_emit_swap_spare_shift_and_splitter_flip(self) -> None:
        cvt_path = self.workdir / "plan.xlsx"
        wb = xlsxwriter.Workbook(str(cvt_path))
        ws_nodes = wb.add_worksheet("Nodes")
        ws_nodes.write_row(0, 0, ["NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"])
        for r_i, n_row in enumerate([
            ["ib-leaf01", "Switch", "Q3400_RA", "", "Yes"],
            ["gpu-01", "Host", "GB300", "", "No"],
            ["gpu-02", "Host", "GB300", "", "No"],
            ["gpu-10", "Host", "GB300", "", "No"],
            ["gpu-11", "Host", "GB300", "", "No"],
            ["gpu-20", "Host", "GB300", "", "No"],
        ], start=1):
            ws_nodes.write_row(r_i, 0, n_row)

        ws_links = wb.add_worksheet("Links")
        ws_links.write_row(0, 0, ["Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"])
        for r_i, l_row in enumerate([
            # Swap across distinct switch cages sw1p1 <-> sw2p1
            ["IB", "ib-leaf01", "sw1p1", "gpu-01", "mlx5_0", "Links!2"],
            ["IB", "ib-leaf01", "sw2p1", "gpu-02", "mlx5_0", "Links!3"],
            # Splitter-Flip within same twin-port cage sw5 (sw5p1 & sw5p2)
            ["IB", "ib-leaf01", "sw5p1", "gpu-10", "mlx5_0", "Links!4"],
            ["IB", "ib-leaf01", "sw5p2", "gpu-11", "mlx5_0", "Links!5"],
            # Spare-Shift: sw8p1 missing, actual gpu-20:mlx5_0 plugged into spare sw9p1!
            ["IB", "ib-leaf01", "sw8p1", "gpu-20", "mlx5_0", "Links!6"],
        ], start=1):
            ws_links.write_row(r_i, 0, l_row)
        wb.close()

        iblink_log = self.workdir / "iblinkinfo_sample.log"
        iblink_log.write_text(
            "Switch: 0x1001 MF0;ib-leaf01:Q3400_RA/U1:\n"
            '  10  sw1p1[  ] ==( 4X 200 Gbps Active / LinkUp )==>  21  1[  ] "gpu-02 mlx5_0"\n'
            '  10  sw2p1[  ] ==( 4X 200 Gbps Active / LinkUp )==>  22  1[  ] "gpu-01 mlx5_0"\n'
            '  10  sw5p1[  ] ==( 4X 200 Gbps Active / LinkUp )==>  23  1[  ] "gpu-11 mlx5_0"\n'
            '  10  sw5p2[  ] ==( 4X 200 Gbps Active / LinkUp )==>  24  1[  ] "gpu-10 mlx5_0"\n'
            '  10  sw9p1[  ] ==( 4X 200 Gbps Active / LinkUp )==>  25  1[  ] "gpu-20 mlx5_0"\n',
            encoding="utf-8",
        )
        out_xlsx = self.workdir / "ib-report.xlsx"
        out_json = self.workdir / "ib-cvt.json"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(IB_ANALYZER),
                "--iblinkinfo", str(iblink_log),
                "--p2p", str(cvt_path),
                "--output", str(out_xlsx),
                "--payload-json", str(out_json),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        miswired = _read_xlsx_sheet(out_xlsx, "Miswired_Links")
        missing = _read_xlsx_sheet(out_xlsx, "Down_Links")
        self.assertEqual(["Fix_Group", "Suggested_Action", "Source-Ref"], miswired[0][-3:])
        self.assertEqual(["Fix_Group", "Suggested_Action", "Source-Ref"], missing[0][-3:])

        sp_idx = miswired[0].index("SrcPort")
        mis_fg_idx = miswired[0].index("Fix_Group")
        mis_sa_idx = miswired[0].index("Suggested_Action")
        mis_by_port = {r[sp_idx]: r for r in miswired[1:]}
        miss_sp_idx = missing[0].index("SrcPort")
        miss_fg_idx = missing[0].index("Fix_Group")
        miss_sa_idx = missing[0].index("Suggested_Action")
        miss_by_port = {r[miss_sp_idx]: r for r in missing[1:]}

        # Swap on sw1p1 & sw2p1
        self.assertTrue(mis_by_port["sw1p1"][mis_fg_idx].startswith("FIX-"))
        self.assertEqual(mis_by_port["sw1p1"][mis_fg_idx], mis_by_port["sw2p1"][mis_fg_idx])
        self.assertIn("Swap", mis_by_port["sw1p1"][mis_sa_idx])

        # Splitter-Flip on sw5p1 & sw5p2
        self.assertTrue(mis_by_port["sw5p1"][mis_fg_idx].startswith("FIX-"))
        self.assertEqual(mis_by_port["sw5p1"][mis_fg_idx], mis_by_port["sw5p2"][mis_fg_idx])
        self.assertIn("Splitter-Flip", mis_by_port["sw5p1"][mis_sa_idx])
        self.assertIn("do NOT unplug", mis_by_port["sw5p1"][mis_sa_idx])

        # Spare-Shift on sw8p1 -> spare sw9p1
        self.assertTrue(miss_by_port["sw8p1"][miss_fg_idx].startswith("FIX-"))
        self.assertIn("Spare-Shift", miss_by_port["sw8p1"][miss_sa_idx])
        self.assertIn("sw9p1", miss_by_port["sw8p1"][miss_sa_idx])

        circuits = json.loads(out_json.read_text(encoding="utf-8"))
        by_port = {c["a_endpoint"]["port"]: c for c in circuits}
        self.assertTrue(str(by_port["sw1p1"].get("fix_group") or "").startswith("FIX-"))
        self.assertEqual("swap", by_port["sw1p1"].get("miswire_pattern"))
        self.assertEqual("splitter_flip", by_port["sw5p1"].get("miswire_pattern"))
        self.assertEqual("spare_shift", by_port["sw8p1"].get("miswire_pattern"))

    def test_ib_scripts_retire_verbose_flag_and_disallow_abbreviations(self) -> None:
        for script in IB_SCRIPTS_NO_VERBOSE:
            with self.subTest(script=script.name):
                h_res = subprocess.run(
                    [sys.executable, "-B", str(script), "--help"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, h_res.returncode, h_res.stderr)
                self.assertNotIn("--verbose", h_res.stdout)
                for flag in ("-v", "--verbose"):
                    v_res = subprocess.run(
                        [sys.executable, "-B", str(script), flag],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(2, v_res.returncode, f"{script.name} {flag}: {v_res.stderr}")


if __name__ == "__main__":
    unittest.main()
