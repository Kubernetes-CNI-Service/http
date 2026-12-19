"""Tests for v3.1.16 WT-1E: BUG-01/BUG-02 IB parsers, BUG-05 sw-link.sh, BUG-07 ztp-bootstrap.sh, and H3 ib-tool-Jie retirement."""

from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

from test_cases.test_ib_analysis_domain import IBDIAGNET_ROOT, isolated_tool_imports


ROOT = Path(__file__).resolve().parents[1]
SW_LINK = ROOT / "ethernet/monitor/sw-link.sh"
ZTP_BOOTSTRAP = ROOT / "ztp/templates/ztp-bootstrap.sh"


def _make_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o700)


def _setup_sw_link_world(
    root: Path,
    system_type: str,
    interfaces_output: str,
    ports: tuple[str, ...],
    *,
    hostname: str = "sw01.example.invalid",
) -> tuple[dict[str, str], Path]:
    bin_dir = root / "bin"
    tmp_dir = root / "tmp"
    home_dir = root / "home"
    for folder in (bin_dir, tmp_dir, home_dir):
        folder.mkdir(mode=0o700, exist_ok=True)

    commands: dict[str, str] = {
        "show platform": f"system-type  {system_type}\n",
        "show interface": interfaces_output,
    }
    for port in ports:
        commands[f"show interface {port} link phy health"] = (
            "effective-ber 1E-13\neffective-errors 5\n"
        )
        commands[f"show interface {port} link phy-detail"] = (
            "effective-ber 2E-13\neffective-errors 7\n"
        )
        commands[f"show interface {port}"] = (
            "carrier-transitions 11\noper-status-last-change 2026-02-03 04:05:06\n"
        )
        commands[f"show interface {port} counter"] = (
            "link\n  carrier-down-count 13\n\nDrop Counters\n"
            " Counter Receive Transmit\n ------- ------- --------\n qp1-drops 17 19\n\n"
            "Qos Port Statistics\n Counter Receive Transmit\n"
            " ECN Marked Packets n/a 23\n Pause Frames 29 31\n"
        )
        commands[f"show interface {port} link counters"] = (
            "link-downed 37\nqp1-drops 41\n"
        )

    cmd_json = root / "commands.json"
    cmd_json.write_text(json.dumps(commands), encoding="utf-8")
    cmd_log = root / "commands.jsonl"

    nv_py = bin_dir / "nv_stub.py"
    nv_py.write_text(
        "import json, os, sys\n"
        "with open(os.environ['WT1E_NV_DATA'], encoding='utf-8') as fh:\n"
        "    table = json.load(fh)\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['WT1E_NV_LOG'], 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(args) + '\\n')\n"
        "key = ' '.join(args)\n"
        "if key in table:\n"
        "    sys.stdout.write(table[key])\n"
        "    sys.exit(0)\n"
        "sys.stderr.write('unexpected nv command: ' + key + '\\n')\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    interpreter = shlex.quote(str(Path(sys.executable).resolve(strict=True)))
    _make_exec(
        bin_dir / "nv",
        f"#!/bin/sh\nexec {interpreter} {shlex.quote(str(nv_py))} \"$@\"\n",
    )
    _make_exec(bin_dir / "hostname", f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(hostname)}\n")

    env = {
        key: os.environ[key]
        for key in ("USER", "LOGNAME", "HTTP_TEST_OWNED_ROOT")
        if key in os.environ
    }
    env.update(
        HOME=str(home_dir),
        TMPDIR=str(tmp_dir),
        PATH=f"{bin_dir}:/usr/bin:/bin",
        LANG="C",
        LC_ALL="C",
        WT1E_HOSTNAME=hostname,
        WT1E_NV_DATA=str(cmd_json),
        WT1E_NV_LOG=str(cmd_log),
        PYTHONPYCACHEPREFIX=str(root / "pyc"),
    )
    return env, cmd_log


class NetDumpDynamicColumnTests(unittest.TestCase):
    def test_inserted_columns_and_colons_in_neighbor_description_do_not_shift_fields(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            net_dump = load("lib.parsers.net_dump")
            path = Path(folder) / "ibdiagnet2.net_dump"
            path.write_text(
                '"MF0;ib-leaf01.example.invalid:MQM9700/U1", Mellanox, 0x0200000000000001, LID 10\n'
                "# : IB# : Sta : PhysSta : ExtraA : MTU : LWA : LSA : FEC mode : Retran : "
                "Neighbor Guid : N# : NLID : ExtraB : Neighbor Description\n"
                "sw1p1 : 1 : ACT : LINK UP : IGN1 : 5 : 4x : 200 : RS_544 : NO-RTR : "
                '0x0200000000000002 : 2 : 20 : IGN2 : "MF0;ib-spine01.example.invalid:MQM9700/U2"\n'
                "sw1p2 : 2 : ACT : LINK UP : IGN3 : 5 : 4x : 200 : RS_544 : NO-RTR : "
                '0x0200000000000003 : 1 : 30 : IGN4 : "gpu01.example.invalid:rack02:u04 mlx5_0"\n',
                encoding="utf-8",
            )
            df = net_dump.parse_links(path)
            self.assertEqual(2, len(df))
            first = df.iloc[0]
            self.assertEqual("sw1p1", first["phys_port"])
            self.assertEqual(1, first["ib_port"])
            self.assertEqual("ACT", first["sta"])
            self.assertEqual("LINK UP", first["phys_sta"])
            self.assertEqual("5", first["mtu"])
            self.assertEqual("4x", first["lwa"])
            self.assertEqual("200", first["lsa"])
            self.assertEqual("RS_544", first["fec_mode"])
            self.assertEqual("NO-RTR", first["retran"])
            self.assertEqual("0x0200000000000002", first["neighbor_guid"])
            self.assertEqual("2", first["neighbor_phys_port"])
            self.assertEqual(20, first["neighbor_lid"])
            self.assertEqual(
                "MF0;ib-spine01.example.invalid:MQM9700/U2",
                first["neighbor_desc"],
            )
            self.assertEqual(
                "gpu01.example.invalid:rack02:u04 mlx5_0",
                df.iloc[1]["neighbor_desc"],
            )

    def test_missing_required_column_raises_value_error_with_column_names(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            net_dump = load("lib.parsers.net_dump")
            path = Path(folder) / "ibdiagnet2.net_dump"
            path.write_text(
                '"MF0;ib-leaf01.example.invalid:MQM9700/U1", Mellanox, 0x0200000000000001, LID 10\n'
                "# : IB# : Sta : PhysSta : MTU : LWA : LSA : Neighbor Guid : N# : NLID : Neighbor Description\n"
                'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : 0x0200000000000002 : 1 : 20 : "host mlx5_0"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                net_dump.parse_links(path)
            message = str(ctx.exception)
            self.assertIn("fec mode", message)
            self.assertIn("retran", message)


class NetDumpExtDynamicColumnTests(unittest.TestCase):
    def test_inserted_columns_both_conn_lid_headers_and_colon_in_node_desc(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            net_ext = load("lib.parsers.net_dump_ext")
            for conn_col in ("Conn LID (#)", "Conn LID"):
                with self.subTest(conn_col=conn_col):
                    path = Path(folder) / "ibdiagnet2.net_dump_ext"
                    path.write_text(
                        "# ibdiagnet2 extended dump\n"
                        f"Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : {conn_col} : "
                        "ExtraPreFec : FEC mode : RTR : Raw BER : Effective BER : Symbol BER : "
                        "Symbol Err : Effective Err : ExtraPreDesc : Node Desc\n"
                        "SW : sw1p1 : 1 : 0x0200000000000001 : 10 (0xa) : ACT : LINK UP : 4x : 200 : "
                        "20 (0x14) : EXTRA_A : RS_544 : NO-RTR : 1e-11 : 2e-13 : 3e-14 : 4 : 5 : EXTRA_B : "
                        '"MF0;ib-leaf01.example.invalid:MQM9700/U1"\n',
                        encoding="utf-8",
                    )
                    df = net_ext.parse_links_ext(path)
                    self.assertEqual(1, len(df))
                    row = df.iloc[0]
                    self.assertEqual("SW", row["ty"])
                    self.assertEqual("sw1p1", row["phys_port"])
                    self.assertEqual(1, row["ib_port"])
                    self.assertEqual(10, row["lid"])
                    self.assertEqual(20, row["conn_lid"])
                    self.assertEqual("RS_544", row["fec_mode"])
                    self.assertEqual("NO-RTR", row["rtr"])
                    self.assertAlmostEqual(1e-11, row["raw_ber"])
                    self.assertAlmostEqual(2e-13, row["eff_ber"])
                    self.assertAlmostEqual(3e-14, row["sym_ber"])
                    self.assertAlmostEqual(4.0, row["sym_err"])
                    self.assertAlmostEqual(5.0, row["eff_err"])
                    self.assertEqual(
                        "MF0;ib-leaf01.example.invalid:MQM9700/U1",
                        row["node_desc"],
                    )

    def test_missing_required_ext_column_raises_value_error(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            net_ext = load("lib.parsers.net_dump_ext")
            missing_ber = Path(folder) / "missing_ber.net_dump_ext"
            missing_ber.write_text(
                "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
                "FEC mode : RTR : Raw BER : Symbol BER : Symbol Err : Effective Err : Node Desc\n"
                'SW : sw1p1 : 1 : 0x0200000000000001 : 10 : ACT : UP : 4x : 200 : 20 : RS : NO : 1e-12 : 1e-14 : 0 : 0 : "sw"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "effective ber"):
                net_ext.parse_links_ext(missing_ber)

            missing_conn = Path(folder) / "missing_conn.net_dump_ext"
            missing_conn.write_text(
                "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : "
                "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc\n"
                'SW : sw1p1 : 1 : 0x0200000000000001 : 10 : ACT : UP : 4x : 200 : RS : NO : 1e-12 : 1e-13 : 1e-14 : 0 : 0 : "sw"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"conn lid"):
                net_ext.parse_links_ext(missing_conn)


class IbLinkInfoAndDbCsvBug02Tests(unittest.TestCase):
    def test_iblinkinfo_parses_non_empty_brackets_and_non_mf0_switch_lids(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            iblinkinfo = load("lib.parsers.iblinkinfo")
            log_path = Path(folder) / "iblinkinfo.log"
            log_path.write_text(
                "Switch: 0x0200000000000001 MF0;ib-leaf01.example.invalid:MQM9700/U1:\n"
                ' 10 1[  1] ==( 4X 200 Gbps Active / LinkUp )==> 20 3[ext] "custom-spine01.example.invalid"\n'
                ' 10 2[  2] ==( 4X 200 Gbps Active / LinkUp )==> 30 1[  1] "gpu01.example.invalid mlx5_0"\n'
                "Switch: 0x0200000000000002 custom-spine01.example.invalid:\n"
                ' 20 3[ext] ==( 4X 200 Gbps Active / LinkUp )==> 10 1[  1] "MF0;ib-leaf01.example.invalid:MQM9700/U1"\n'
                "CA: gpu01.example.invalid mlx5_0:\n"
                "      0x0200000000000003     30    1[  1] ==( 4X 200 Gbps Active / LinkUp )==>     10    2[  2] \"MF0;ib-leaf01.example.invalid:MQM9700/U1\"\n",
                encoding="utf-8",
            )
            df = iblinkinfo.parse_iblinkinfo(log_path)
            self.assertEqual(3, len(df))

            to_custom_sw = df.iloc[0]
            self.assertEqual("sw1p1", to_custom_sw["SrcPort"])
            self.assertEqual(20, to_custom_sw["DstLID"])
            self.assertEqual("switch", to_custom_sw["DstType"])
            self.assertEqual("custom-spine01.example.invalid", to_custom_sw["DstDevice"])
            self.assertEqual("sw2p1", to_custom_sw["DstPort"])

            to_host = df.iloc[1]
            self.assertEqual("sw1p2", to_host["SrcPort"])
            self.assertEqual(30, to_host["DstLID"])
            self.assertEqual("host", to_host["DstType"])
            self.assertEqual("gpu01.example.invalid", to_host["DstDevice"])
            self.assertEqual("mlx5_0", to_host["DstPort"])

    def test_db_csv_invalidates_cache_when_same_path_mtime_or_size_changes(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            db_csv = load("lib.parsers.db_csv")
            path = Path(folder) / "ibdiagnet2.db_csv"
            path.write_text(
                "START_NODES\nNodeGUID,NodeDesc\n0x0200000000000001,alpha\nEND_NODES\n",
                encoding="utf-8",
            )
            first = db_csv.extract_section("NODES", path)
            self.assertEqual(["alpha"], first["NodeDesc"].tolist())

            # Same byte length ("alpha" -> "bravo"), bumped mtime_ns.
            st_before = path.stat()
            path.write_text(
                "START_NODES\nNodeGUID,NodeDesc\n0x0200000000000001,bravo\nEND_NODES\n",
                encoding="utf-8",
            )
            os.utime(path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns + 1_000_000))
            second = db_csv.extract_section("NODES", path)
            self.assertEqual(["bravo"], second["NodeDesc"].tolist())

            # Different size at same mtime_ns.
            st_mid = path.stat()
            path.write_text(
                "START_NODES\nNodeGUID,NodeDesc\n0x0200000000000001,charlie-extended\nEND_NODES\n"
                "START_EXTRA\nK\n1\nEND_EXTRA\n",
                encoding="utf-8",
            )
            os.utime(path, ns=(st_mid.st_atime_ns, st_mid.st_mtime_ns))
            third = db_csv.extract_section("NODES", path)
            self.assertEqual(["charlie-extended"], third["NodeDesc"].tolist())
            self.assertIn("EXTRA", db_csv.list_sections(path))

    def test_db_csv_corrupt_section_prints_warn_to_stderr(self):
        with tempfile.TemporaryDirectory() as folder, isolated_tool_imports(IBDIAGNET_ROOT) as load:
            db_csv = load("lib.parsers.db_csv")
            path = Path(folder) / "ibdiagnet2.db_csv"
            path.write_text(
                'START_PM_INFO\nNodeGUID,PortNumber\n"0x0200000000000001,1\nEND_PM_INFO\n',
                encoding="utf-8",
            )
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                result = db_csv.extract_section("PM_INFO", path)
            self.assertTrue(result.empty)
            err_text = err_buf.getvalue()
            self.assertIn("[WARN] failed to parse db_csv section PM_INFO in ", err_text)
            self.assertIn(str(path), err_text)


class SwLinkBug05CollectorTests(unittest.TestCase):
    def test_msn5600_spx_down_port_empty_remote_host_never_shifts_summary(self):
        table = (
            "Interface  Admin Status  Oper Status  Speed  MTU   Type      Remote Host                Remote Port  Summary\n"
            "---------  ------------  -----------  -----  ----  --------  -------------------------  -----------  ---------------------------\n"
            "lo         n/a           up                  65536 loopback                                          IP Address: 127.0.0.1/8\n"
            "eth0       up            up           1G     1500  eth       oob-tor01.example.invalid  swp1         IP Address: 192.0.2.10/24\n"
            "swp1       up            up           400G   9216  swp       unsplit.example.invalid    swp1         Master: br_default(UP)\n"
            "swp1s0     up            up           400G   9216  swp       spine01.example.invalid    swp2s0       Master: br_default(UP)\n"
            "swp2s0     up            down         400G   9216  swp                                               Master: br_default(DD)\n"
            "swp3s0     up            down                9216  swp                                               IPv4 Address: 192.0.2.2/31\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env, _ = _setup_sw_link_world(
                root,
                "MSN5600",
                table,
                ("swp1s0", "swp2s0", "swp3s0"),
            )
            proc = subprocess.run(
                ["/bin/bash", str(SW_LINK)],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
            link_file = root / "monitor" / f"{env['WT1E_HOSTNAME']}.link"
            with link_file.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(["swp1s0", "swp2s0", "swp3s0"], [r["Interface"] for r in rows])
            self.assertEqual(
                ("up", "spine01.example.invalid", "swp2s0"),
                (rows[0]["Oper-Status"], rows[0]["Peer"], rows[0]["Peer-Interface"]),
            )
            self.assertEqual(
                ("down", "", ""),
                (rows[1]["Oper-Status"], rows[1]["Peer"], rows[1]["Peer-Interface"]),
            )
            self.assertEqual(
                ("down", "", ""),
                (rows[2]["Oper-Status"], rows[2]["Peer"], rows[2]["Peer-Interface"]),
            )

    def test_mqm9700_ib_collects_split_subports_p1_through_p4(self):
        table = (
            "Interface  State  Speed  MTU   Type  Logical  Physical\n"
            "---------  -----  -----  ----  ----  -------  --------\n"
            "eth0       up     1G     1500  eth   Active   LinkUp\n"
            "sw1p1      up     200G   4096  ib    Active   LinkUp\n"
            "sw1p2      up     200G   4096  ib    Active   LinkUp\n"
            "sw1p3      up     200G   4096  ib    Active   LinkUp\n"
            "sw1p4      down   200G   4096  ib    Down     Polling\n"
            "sw1p5      up     200G   4096  ib    Active   LinkUp\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env, _ = _setup_sw_link_world(
                root,
                "MQM9700",
                table,
                ("sw1p1", "sw1p2", "sw1p3", "sw1p4"),
            )
            proc = subprocess.run(
                ["/bin/bash", str(SW_LINK)],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
            link_file = root / "monitor" / f"{env['WT1E_HOSTNAME']}.link"
            with link_file.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(
                [("sw1p1", "up"), ("sw1p2", "up"), ("sw1p3", "up"), ("sw1p4", "down")],
                [(r["Interface"], r["State"]) for r in rows],
            )

    def test_mnv_nvlink_excludes_eth0_whose_peer_contains_nvl(self):
        fixed_table = (
            "Interface  State  Speed  MTU    Type      Remote Host               Summary\n"
            "---------  -----  -----  -----  --------  ------------------------  -------\n"
            "lo         up     0      65536  loopback                            local\n"
            "eth0       up     1G     1500   eth       nvl-mgmt.example.invalid  oob\n"
            "acp1       up     400G   256    nvl                                 LinkUp\n"
            "acp2       down   400G   256    nvl                                 Polling\n"
        )
        ws_table = (
            "eth0 up 1G 1500 eth nvl-mgmt.example.invalid swp1\n"
            "acp1 up 400G 256 nvl Active LinkUp\n"
        )
        for label, table, expected in (
            ("fixed", fixed_table, [("acp1", "up"), ("acp2", "down")]),
            ("ws", ws_table, [("acp1", "up")]),
        ):
            with self.subTest(mode=label), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                env, cmd_log = _setup_sw_link_world(
                    root,
                    "MNV3400",
                    table,
                    ("acp1", "acp2"),
                )
                proc = subprocess.run(
                    ["/bin/bash", str(SW_LINK)],
                    cwd=root,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
                link_file = root / "monitor" / f"{env['WT1E_HOSTNAME']}.link"
                with link_file.open(newline="", encoding="utf-8") as stream:
                    rows = list(csv.DictReader(stream))
                self.assertEqual(expected, [(r["Interface"], r["State"]) for r in rows])
                calls = [json.loads(line) for line in cmd_log.read_text(encoding="utf-8").splitlines()]
                self.assertFalse(any("eth0" in call for call in calls))


class ZtpBootstrapBug07Tests(unittest.TestCase):
    def test_prod_name_falls_back_to_nv_show_platform_when_syseeprom_empty_or_unknown(self):
        source = ZTP_BOOTSTRAP.read_text(encoding="utf-8")
        m = re.search(
            r"(?ms)^# 设备型号\n(.*?)^#==================== 全局公共配置 ====================",
            source,
        )
        self.assertIsNotNone(m)
        snippet = m.group(1)

        for label, syseeprom_script, nv_script, expected in (
            (
                "syseeprom-has-product",
                "printf 'Product Name   0x21   6   MSN5600\\n'\n",
                "printf 'system-type  SHOULD_NOT_USE\\n'\n",
                "MSN5600",
            ),
            (
                "syseeprom-unknown-fallback-nv",
                "exit 1\n",
                "printf '  system-type          MQM9700\\n'\n",
                "MQM9700",
            ),
            (
                "syseeprom-empty-output-fallback-nv",
                "true\n",
                "printf '  system-type          MNV3400\\n'\n",
                "MNV3400",
            ),
            (
                "syseeprom-explicit-unknown-fallback-nv",
                "printf 'Product Name   0x21   7   unknown\\n'\n",
                "printf '  system-type          MNV3400\\n'\n",
                "MNV3400",
            ),
            (
                "both-unavailable",
                "exit 1\n",
                "exit 1\n",
                "unknown",
            ),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as folder:
                bin_dir = Path(folder) / "bin"
                bin_dir.mkdir(mode=0o700)
                _make_exec(bin_dir / "decode-syseeprom", "#!/bin/sh\n" + syseeprom_script)
                _make_exec(bin_dir / "nv", "#!/bin/sh\n" + nv_script)
                proc = subprocess.run(
                    ["/bin/bash", "-c", "set -euo pipefail\n" + snippet + '\nprintf "%s\\n" "$PROD_NAME"\n'],
                    env={"PATH": f"{bin_dir}:/usr/bin:/bin", "LC_ALL": "C"},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(0, proc.returncode, proc.stderr)
                self.assertEqual(expected, proc.stdout.strip())

    def test_msn_mqm_and_mnv_prefixes_route_to_cumulus_ib_and_nvlink_branches(self):
        source = ZTP_BOOTSTRAP.read_text(encoding="utf-8")
        # Verify list_routes() includes WT-2C's `direct default` route probe order.
        self.assertIn("printf '%s\\n' direct default\n", source)

        start = source.index("# 根据设备型号不同执行不同的ztp流程")
        branch_block = source[start:]
        # Replace in-branch hardware reads and helper installs for hermetic Bash 3.2 execution.
        branch_block = (
            branch_block.replace(
                "IMG_VER=$(grep '^IMAGE_RELEASE=' /etc/image-release | awk -F'=' '{print $2}')",
                'IMG_VER="0.0.0"',
            )
            .replace(
                "RUN_VER=$(grep '^DISTRIB_RELEASE=' /etc/lsb-release | awk -F'=' '{print $2}')",
                'RUN_VER="0.0.0"',
            )
            .replace(
                "ETH0_RAW_MAC=$(cat /sys/class/net/eth0/address)",
                'ETH0_RAW_MAC="02:00:00:00:00:01"',
            )
        )

        preamble = """#!/bin/bash
set -euo pipefail
EthVX="VX*"
EthSW="SN*"
IBSW="Q*"
NVLSW="N*"
ZTP_SERVER="http://192.0.2.1"
ZTP_URL_PREFIX="/ztp"
TARGET_CL_VER="0.0.0"
ZTP_UPGRADE_ENABLED="false"
REPLACE_MODE_HEX='7265706c6163650a'
PATCH_MODE_HEX_1='70617463'
PATCH_MODE_HEX_2='680a'
PATCH_MODE_HEX="${PATCH_MODE_HEX_1}${PATCH_MODE_HEX_2}"
FAILED_CFG_PATH=""
DEV_SN=""
ZTP_MATCHED_BY="default"
ZTP_SELECTED_STEM=""
log() { printf '%s\\n' "$*" >> "$TEST_LOG"; }
verify_device_identity_precheck() { ZTP_MATCHED_BY="default"; ZTP_SELECTED_STEM=""; return 0; }
verify_ztp_identity_precheck() { verify_device_identity_precheck "$@"; }
verify_post_download_release_and_digest() { return 0; }
begin_applied_config_attempt() { return 0; }
prefetch_config_candidate() { printf 'default: true\\n' > "$2"; return 0; }
ztp_config_curl() { return 1; }
fetch_required_device_config() { return 44; }
persist_applied_receipt() { printf 'receipt:%s:%s\\n' "$3" "$5" >> "$TEST_LOG"; }
persist_failed_config() { :; }
install_ssh_pubkeys() { printf 'pubkeys:%s\\n' "$1" >> "$TEST_LOG"; }
install_manual_ztp_helper() { :; }
install_applied_config_helper() { :; }
install_time_sync_helper() { :; }
nv() { printf 'nv:%s\\n' "$*" >> "$TEST_LOG"; }
"""
        for prod_name, expected_markers in (
            (
                "MSN5600",
                (
                    "Physical Ethernet Switch:MSN5600",
                    "Cumulus provision complete",
                    "receipt:default:default_0.0.0.yaml",
                ),
            ),
            (
                "MQM9700",
                (
                    "Detected Product Name: MQM9700",
                    "NVOS provision complete",
                    "receipt:default:default_ib.yaml",
                ),
            ),
            (
                "MNV3400",
                (
                    "Detected Product Name: MNV3400",
                    "NVOS provision complete",
                    "receipt:default:default_nvl.yaml",
                ),
            ),
        ):
            with self.subTest(prod_name=prod_name), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                tmp_dir = root / "tmp"
                tmp_dir.mkdir(mode=0o700)
                test_log = root / "ztp.log"
                script = root / "run_branch.sh"
                _make_exec(
                    script,
                    preamble
                    + f'TMP_DIR={shlex.quote(str(tmp_dir))}\n'
                    + f'PROD_NAME={shlex.quote(prod_name)}\n'
                    + branch_block,
                )
                proc = subprocess.run(
                    ["/bin/bash", str(script)],
                    cwd=root,
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TEST_LOG": str(test_log)},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
                logged = test_log.read_text(encoding="utf-8")
                self.assertNotIn("Unknown model:", logged)
                for marker in expected_markers:
                    self.assertIn(marker, logged)


class RetireIbToolJieContractTests(unittest.TestCase):
    def test_ib_tool_jie_tree_bridge_and_ignore_entries_are_retired(self):
        self.assertFalse(os.path.lexists(ROOT / "tools/ib-tool-Jie"))
        self.assertFalse(os.path.lexists(ROOT / "ztp/config/nvos/template/P2P/ib-tool-Jie"))
        self.assertFalse(os.path.lexists(ROOT / "infra/docker"))
        for relative in (
            ".gitignore",
            ".dockerignore",
            "Dockerfile",
            "infra/dependencies.json",
        ):
            with self.subTest(relative=relative):
                text = (ROOT / relative).read_text(encoding="utf-8")
                self.assertNotIn("ib-tool-Jie", text)


if __name__ == "__main__":
    unittest.main()
