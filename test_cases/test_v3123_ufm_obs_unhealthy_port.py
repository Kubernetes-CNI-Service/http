#!/usr/bin/env python3
"""WT-23-1E2 (`v3.1.23` `OBS-1` + `FB10-D1` + `FB10-N6`) direct & workflow tests.

Covers:
1. `OBS-1` + `FB10-D1` UFM `unhealthy_ports.json` archive parsing & normalization:
   - Envelope dict (`schema_version: 1, status, records`) and raw UFM list `[...]`
     with `obs-manifest.json` endpoint status (`complete` / `incomplete` / `failed` /
     `unavailable`), strict JSON safety (rejecting duplicate keys, `NaN`, truncated /
     paginated payloads), and legacy archive compatibility (`—` on IB, `未采集` on UFM).
   - 64-bit GUID (`0x%016x`) & NVOS switch port (`swNpM` from `1/12/1`, `1/12/1/2`,
     `12/1`, `sw12p1`, and 1-based IB port number) normalization; `ASIC*` + `SYSTEM`
     GUID extraction from `nv show ib device` and `ibstat`.
   - `FB10-D1` 26-record fixture (`4 switch, 7 host, 15 Unknown`, `12` qualified / `14`
     unresolved) + both-ends-unhealthy link + `guid_conflict` / `multi_host_match`
     preserving `UnhealthyNodeType` independently of `unresolved` count.
2. `Switch Status` `Unhealthy Port` column (`UFM` & `IB` tables) and strict zero-`PKey` scope:
   - UFM Active Master: green `0` ONLY when `complete` + sufficient identity + `0` records;
     `26 (4 sw / 7 host / 15 unknown)` + expandable 10-column detail table; `采集异常` / `未采集`
     on `incomplete`/`failed`/missing; `— (Standby)` on Standby UFM.
   - IB Switches: `—` on legacy archive; `采集异常` on `incomplete`/`failed`; green `0` on
     `complete` 0 hits; red `N (sw)` on self switch port unhealthy (including both-ends);
     amber `N (peer-host)` / `N (peer-unknown)` on peer-only hits while preserving `OK`
     switch `Health` and `ok` bucket; IB column picker checked by default + `localStorage`
     toggle in real Node v24.
3. `IB Link` (`pfx == "ibl"`) isomorphic `Unhealthy Port (<count>)` filter button & CSV export:
   - `data-unhealthy="1"`, compact `UFM-Unhealthy` badge + tooltip (`Condition`, `State`,
     `StatusTime`, self vs peer), `MONITOR_LINK_META["ibl"]["problem_counts"]["unhealthy"]`,
     real Node v24 filter union/toggle/`sessionStorage` (`network-monitor:link-ui:ibl`)/collapse
     decoupling, flat CSV `UFM_Unhealthy` & `UFM_Condition` columns, and count agreement
     with `Switch Status`.
4. `FB10-N6` paired `switch-status` generation mismatch (`G2 != G1`) & rollback-error warning:
   - `_load_status_slice` and full `generate-monitor-html.py` surface explicit non-empty
     desync banner (`历史与问题状态不同步，请执行拓扑/状态重算`) while keeping the page usable
     and retaining recompute/refresh controls.
"""

from __future__ import annotations

import copy
import csv
from datetime import datetime, timedelta
from html.parser import HTMLParser
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
TEMPLATES_DIR = ROOT / "monitor/templates"
SEP = "#" * 52


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        candidate = Path(raw)
        if candidate.is_dir():
            return candidate
    return None


def _require_node_v24() -> str:
    candidates = [
        shutil.which("node"),
        "/tmp/v3122-node-bin/node",
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            ver = subprocess.run(
                [cand, "--version"], capture_output=True, text=True, timeout=10, check=True
            ).stdout.strip()
            major = int(ver.lstrip("v").split(".", 1)[0])
            if major >= 20:
                return cand
    raise AssertionError("Node.js runtime (>= v20, expected v24) is required — zero skipped JS tests allowed!")


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


def _load_page_module(name: str = "v3123_ufm_obs_page"):
    spec = importlib.util.spec_from_file_location(name, PAGE_SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {PAGE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = mod
    sys.path.insert(0, str(PAGE_SCRIPT.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(mod)
    finally:
        sys.path[:] = saved_path
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    mod.LOG_FILE = Path(os.devnull)
    return mod


def _write_tar_gz(
    path: Path,
    members: dict[str, str],
    *,
    batch_prefix: str = "20261219-1200",
    mtime: int = 1766145600,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            arcname = f"{batch_prefix}/{name}" if batch_prefix else name
            info = tarfile.TarInfo(name=arcname)
            info.size = len(raw)
            info.mtime = mtime
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    os.utime(path, (mtime, mtime))


def _extract_js_json_const(html_text: str, const_name: str) -> object:
    match = re.search(rf"^const {re.escape(const_name)} = (.+);$", html_text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError(f"missing JS constant {const_name} in rendered HTML")
    return json.loads(match.group(1))


def _extract_js_function_lines(js_text: str, func_header_prefix: str) -> str:
    """Extract a complete top-level JS function strictly on full newline boundaries (EVO-013)."""
    lines = js_text.splitlines(keepends=True)
    start_idx = None
    for idx, line in enumerate(lines):
        if line.startswith(func_header_prefix):
            start_idx = idx
            break
    if start_idx is None:
        raise AssertionError(f"missing JS function starting with {func_header_prefix!r}")
    for end_idx in range(start_idx + 1, len(lines)):
        if lines[end_idx] in ("}\n", "}"):
            return "".join(lines[start_idx : end_idx + 1])
    raise AssertionError(f"unterminated JS function starting with {func_header_prefix!r}")


class _DomNode:
    def __init__(self, tag: str, attrs: dict[str, str], parent=None) -> None:
        self.tag, self.attrs, self.parent, self.children = tag, attrs, parent, []

    def classes(self) -> list[str]:
        return (self.attrs.get("class") or "").split()

    def text(self) -> str:
        return "".join(c if isinstance(c, str) else c.text() for c in self.children)

    def iter(self):
        for c in self.children:
            if isinstance(c, _DomNode):
                yield c
                yield from c.iter()

    def find_all(self, tag: str | None = None, cls: str | None = None, **attrs):
        return [
            n
            for n in self.iter()
            if (tag is None or n.tag == tag)
            and (cls is None or cls in n.classes())
            and all(n.attrs.get(k.replace("_", "-")) == v for k, v in attrs.items())
        ]


class _DomParser(HTMLParser):
    _VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _DomNode("#root", {})
        self.cur = self.root

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _DomNode(tag, {k: (v or "") for k, v in attrs}, self.cur)
        self.cur.children.append(node)
        if tag not in self._VOID:
            self.cur = node

    def handle_endtag(self, tag: str) -> None:
        node = self.cur
        while node is not self.root and node.tag != tag:
            node = node.parent
        if node is not self.root:
            self.cur = node.parent

    def handle_data(self, data: str) -> None:
        self.cur.children.append(data)


def _parse_dom(html_text: str) -> _DomNode:
    parser = _DomParser()
    parser.feed(html_text)
    parser.close()
    return parser.root


def _ufm_info_text(hostname: str, serial: str = "UFM-SN-01", service_state: str = "active") -> str:
    return (
        f"Device: {hostname}\nServer Type: UFM\nCollect Time: 2026-12-19 12:00:00\n"
        + _cmd_section("hostname", hostname)
        + _cmd_section("dmidecode -s system-manufacturer", "NVIDIA")
        + _cmd_section("dmidecode -s system-product-name", "UFM-Appliance")
        + _cmd_section("dmidecode -s system-serial-number", serial)
        + _cmd_section("cat /etc/ufm-release", 'UFM_APPLIANCE="2.6.1-5"')
        + _cmd_section("systemctl is-active ufm-enterprise", service_state)
    )


def _ufm_ha_text(master: str = "ufm01", standby: str = "ufm02") -> str:
    return _cmd_section(
        "ufm_ha_cluster status",
        f"2 nodes configured\n"
        f"Current DC: {master} (version 2.1.2) - partition with quorum\n"
        f"Online: [ {master} {standby} ]\n"
        f"Masters: [ {master} ]\n"
        f"Slaves: [ {standby} ]\n"
        f"  ufm-enterprise (systemd:ufm-enterprise): Started {master}\n"
        f"  corosync: active\n"
        f"  pacemaker: active\n"
        f"  pcsd: active\n"
        f"  DRBD_CONNECTIVITY: [Connected]\n"
        f"  DISK_STATE: [UpToDate]\n"
        f"  PEER_DISK_STATE: [UpToDate]\n"
        f"  VIRTUAL_IP: [192.0.2.50]\n",
    ) + _cmd_section("ufm_enterprise_sanity.sh", "Sanity tests completed successfully")


def _ib_sw_info_text(
    hostname: str,
    *,
    serial: str,
    asic1_guid: str,
    sys_guid: str = "",
    health: str = "OK",
    ports: tuple[str, ...] = ("sw1p1", "sw12p1"),
) -> str:
    sys_row_guid = sys_guid or asic1_guid
    ib_dev_table = (
        "Device  Type      IB Subnet           GUID                     LID\n"
        "------  --------  ------------------  -----------------------  ---\n"
        f"ASIC1   Quantum3  infiniband-default  {asic1_guid:<23}  10 \n"
        f"SYSTEM                                {sys_row_guid:<23}     \n"
    )
    if_lines = "\n".join(f"{p} up 800G 4096 ib Active LinkUp" for p in ports)
    return (
        f"Switch Type: IB (QM3400)\nCollect Time: 2026-12-19 12:00:00\n"
        + _cmd_section("nv show platform", f"serial-number  {serial}\nsystem-type  QM3400")
        + _cmd_section("nv show system version", "product-release  25.03.1014")
        + _cmd_section("nv show system health", f"status  {health}")
        + _cmd_section("nv show ib device", ib_dev_table)
        + _cmd_section("nv show interface", if_lines)
    )


def _build_d1_26_records() -> list[dict[str, object]]:
    """Independent D1 26-record fixture (`4 switch, 7 host, 15 Unknown`; `12` qualified / `14` unresolved)."""
    records: list[dict[str, object]] = []
    # 4 switch records (qualified: 4) — includes both-ends-unhealthy link between ib-spine01:1/1/1 and ib-leaf01:1/12/1!
    sw_specs = [
        ("0x0200000000000101", "ib-spine01", "1/1/1", 1, "0x0200000000000201", "ib-leaf01", "1/12/1", 23, ["HIGH_BER"]),
        ("0x0200000000000201", "ib-leaf01", "1/12/1", 23, "0x0200000000000101", "ib-spine01", "1/1/1", 1, ["SYMBOL_BER"]),
        ("0x0200000000000201", "ib-leaf01", "1/14/2", 28, "0x0200000000000102", "ib-spine02", "1/2/1", 3, ["UNRESPONSIVE"]),
        ("0x0200000000000102", "ib-spine02", "1/3/2", 6, "0x0200000000000204", "ib-leaf04", "1/8/1", 15, ["LINK_DOWN"]),
    ]
    for u_guid, u_node, u_lbl, u_num, p_guid, p_node, p_lbl, p_num, conds in sw_specs:
        records.append({
            "UnhealthyGUID": u_guid,
            "UnhealthyNode": u_node,
            "UnhealthyNodeType": "switch",
            "UnhealthyPort": u_lbl,
            "UnhealthyPortLabel": u_lbl,
            "UnhealthyPortNumber": u_num,
            "PeerGUID": p_guid,
            "PeerNode": p_node,
            "PeerNodeType": "switch",
            "PeerPort": p_lbl,
            "PeerPortLabel": p_lbl,
            "PeerPortNumber": p_num,
            "Condition": conds,
            "State": "BAD",
            "StatusTime": "Sat Dec 19 12:00:00 2026",
        })

    # 7 host records (qualified: 7) — 3 hitting ib-leaf02, 4 hitting ib-leaf04
    for idx in range(1, 8):
        peer_sw = "ib-leaf02" if idx <= 3 else "ib-leaf04"
        peer_guid = "0x0200000000000202" if idx <= 3 else "0x0200000000000204"
        cage = idx if idx <= 3 else idx + 10
        records.append({
            "UnhealthyGUID": f"0x020000000000900{idx}",
            "UnhealthyNode": f"gpu-node0{idx} HCA-1",
            "UnhealthyNodeType": "host",
            "UnhealthyPort": "1",
            "UnhealthyPortLabel": "mlx5_0/1",
            "UnhealthyPortNumber": 1,
            "PeerGUID": peer_guid,
            "PeerNode": peer_sw,
            "PeerNodeType": "switch",
            "PeerPort": f"1/{cage}/1",
            "PeerPortLabel": f"1/{cage}/1",
            "PeerPortNumber": (cage - 1) * 2 + 1,
            "Condition": ["HIGH_BER"] if idx % 2 == 1 else ["REBOOT"],
            "State": "BAD",
            "StatusTime": "Sat Dec 19 12:00:05 2026",
        })

    # 15 Unknown records:
    # - 1 Unknown record HAS valid local+peer GUIDs & port numbers -> qualified (#12 total), peer hitting ib-leaf03!
    # - 14 Unknown records have missing/zero UnhealthyGUID ("0x0" / "Unknown") -> unresolved (14 total)!
    #   Demonstrates FB10-D1: Unknown node type (15) != unresolved count (14)!
    records.append({
        "UnhealthyGUID": "0x020000000000f001",
        "UnhealthyNode": "mystery-endpoint-01",
        "UnhealthyNodeType": "Unknown",
        "UnhealthyPort": "1",
        "UnhealthyPortNumber": 1,
        "PeerGUID": "0x0200000000000203",
        "PeerNode": "ib-leaf03",
        "PeerNodeType": "switch",
        "PeerPort": "1/5/1",
        "PeerPortLabel": "1/5/1",
        "PeerPortNumber": 9,
        "Condition": ["LINK_FLAP"],
        "State": "Info",
        "StatusTime": "Sat Dec 19 12:00:10 2026",
    })
    for u_idx in range(2, 16):
        records.append({
            "UnhealthyGUID": "0x0" if u_idx % 2 == 0 else "Unknown",
            "UnhealthyNode": f"unresolved-port-{u_idx:02d}",
            "UnhealthyNodeType": "Unknown",
            "UnhealthyPort": "N/A",
            "UnhealthyPortNumber": 0,
            "PeerGUID": "0x0200000000000299",
            "PeerNode": "unmapped- peer",
            "PeerNodeType": "switch",
            "PeerPort": f"Port {u_idx}",
            "PeerPortNumber": u_idx,
            "Condition": ["UNRESPONSIVE"],
            "State": "Info",
            "StatusTime": "Sat Dec 19 12:00:15 2026",
        })
    return records


class UfmObsUnhealthyPortDirectTests(unittest.TestCase):
    """Direct contracts for GUID/port normalization, `ufm-obs/` snapshot loader, and `Switch Status` rendering."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_page_module("v3123_direct_page")

    def _row_cells_by_key(self, row_html: str, family: str = "ib") -> dict[str, _DomNode]:
        dom = _parse_dom(row_html)
        trs = dom.find_all("tr", cls="lst-row")
        self.assertEqual(1, len(trs))
        tds = [ch for ch in trs[0].children if getattr(ch, "tag", None) == "td"]
        specs = self.page.SWITCH_FAMILY_COLUMNS[family]
        self.assertEqual(len(specs), len(tds))
        return {str(col["key"]): tds[idx] for idx, col in enumerate(specs)}

    def test_guid_and_port_normalization_and_ib_switch_guid_extraction(self) -> None:
        norm_guid = self.page.normalize_ib_guid
        self.assertEqual("0x0000000000001005", norm_guid("0x1005"))
        self.assertEqual("0x0202020202020680", norm_guid("02:02:02:02:02:02:06:80"))
        self.assertEqual("0x02020202020206a0", norm_guid("0X02020202020206A0"))
        self.assertEqual("0x0200000000000201", norm_guid("0200:0000:0000:0201"))
        for bad in (None, "", "0", "0x0", "0x0000000000000000", "00:00:00:00:00:00:00:00", "Unknown", "N/A", "-", "0xZZZZ"):
            with self.subTest(bad_guid=bad):
                self.assertEqual("", norm_guid(bad))

        norm_port = self.page.normalize_ufm_switch_port
        self.assertEqual(("1/12/1", "sw12p1"), norm_port("1/12/1"))
        self.assertEqual(("1/12/1/2", "sw12p2"), norm_port("1/12/1/2"))
        self.assertEqual(("12/1", "sw12p1"), norm_port("12/1"))
        self.assertEqual(("sw5p2", "sw5p2"), norm_port("SW5P2"))
        self.assertEqual(("Port 23", "sw12p1"), norm_port("Port 23", port_number=23, switch_model="QM3400"))
        self.assertEqual(("Port 23", "sw23p1"), norm_port("Port 23", port_number=23, switch_model="QM8700"))

        # SYSTEM row in `nv show ib device` AND `ibstat` GUIDs must be captured in `ib_guids`
        # without altering `ib_devices` ASIC-only list!
        info_txt = _ib_sw_info_text(
            "ib-leaf01",
            serial="SN-IB01",
            asic1_guid="02:00:00:00:00:00:02:80",
            sys_guid="02:00:00:00:00:00:02:01",
        ) + _cmd_section("ibstat", "CA 'mlx5_0'\n\tNode GUID: 0x02000000000002ff\n")
        sw = self.page.parse_info_file("ib-leaf01", info_txt, family="IB")
        self.assertEqual(1, len(sw["ib_devices"]))
        self.assertIn("0x0200000000000280", sw["ib_guids"])
        self.assertIn("0x0200000000000201", sw["ib_guids"])
        self.assertIn("0x02000000000002ff", sw["ib_guids"])

    def test_ufm_obs_loader_distinguishes_complete_empty_incomplete_failed_unavailable_and_legacy(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            base = Path(tmp).resolve()

            # 1) Legacy archive without ufm-obs/
            legacy_tar = base / "legacy/20261219-1000.tar.gz"
            _write_tar_gz(legacy_tar, {"ufm01.info": _ufm_info_text("ufm01")}, batch_prefix="20261219-1000")
            snap_legacy = self.page.load_ufm_obs_unhealthy_ports(legacy_tar)
            self.assertFalse(snap_legacy["present"])
            self.assertEqual("legacy_absent", snap_legacy["status"])

            # 2) Complete envelope with 0 records (both nested `<stamp>/ufm-obs/...` and top-level `ufm-obs/...`)
            zero_tar = base / "zero/20261219-1100.tar.gz"
            _write_tar_gz(
                zero_tar,
                {
                    "ufm01.info": _ufm_info_text("ufm01"),
                    "ufm-obs/unhealthy_ports.json": json.dumps({"schema_version": 1, "status": "complete", "records": []}),
                },
                batch_prefix="",
            )
            snap_zero = self.page.load_ufm_obs_unhealthy_ports(zero_tar)
            self.assertTrue(snap_zero["present"])
            self.assertEqual("complete", snap_zero["status"])
            self.assertEqual([], snap_zero["records"])

            # 3) Raw empty UFM list `[]` + obs-manifest `failed` -> MUST be `failed`, NEVER `complete` 0!
            raw_fail_tar = base / "raw_fail/20261219-1110.tar.gz"
            _write_tar_gz(
                raw_fail_tar,
                {
                    "ufm-obs/unhealthy_ports.json": "[]",
                    "ufm-obs/obs-manifest.json": json.dumps({
                        "schema_version": 1,
                        "endpoints": {"unhealthy_ports": {"status": "failed", "error": "HTTP 502"}},
                    }),
                },
            )
            snap_raw_fail = self.page.load_ufm_obs_unhealthy_ports(raw_fail_tar)
            self.assertEqual("failed", snap_raw_fail["status"])

            # 4) Truncated / duplicate-key / NaN / paginated JSON -> `incomplete` or `failed`, NEVER green 0!
            for idx, bad_json in enumerate((
                '{"schema_version": 1, "status": "complete", "records": [',
                '{"schema_version": 1, "status": "complete", "status": "complete", "records": []}',
                '{"schema_version": 1, "status": "complete", "records": [], "latency": NaN}',
                json.dumps({"schema_version": 1, "status": "complete", "truncated": True, "records": []}),
            )):
                bad_tar = base / f"bad_{idx}/20261219-1120.tar.gz"
                _write_tar_gz(bad_tar, {"ufm-obs/unhealthy_ports.json": bad_json})
                snap_bad = self.page.load_ufm_obs_unhealthy_ports(bad_tar)
                with self.subTest(bad_idx=idx):
                    self.assertIn(snap_bad["status"], {"incomplete", "failed"})

            # 5) Unavailable endpoint in obs-manifest
            unavail_tar = base / "unavail/20261219-1130.tar.gz"
            _write_tar_gz(
                unavail_tar,
                {
                    "ufm-obs/obs-manifest.json": json.dumps({
                        "schema_version": 1,
                        "endpoints": {"unhealthy_ports": {"status": "unavailable"}},
                    }),
                },
            )
            snap_unavail = self.page.load_ufm_obs_unhealthy_ports(unavail_tar)
            self.assertEqual("unavailable", snap_unavail["status"])

    def test_switch_status_ufm_and_ib_columns_states_and_strict_zero_pkey_scope(self) -> None:
        # Verify IB family column spec includes `unhealthy_port` checked by default (`fixed=False, default=True`)
        ib_col_map = {c["key"]: c for c in self.page.SWITCH_FAMILY_COLUMNS["ib"]}
        self.assertIn("unhealthy_port", ib_col_map)
        self.assertEqual("Unhealthy Port", ib_col_map["unhealthy_port"]["label"])
        self.assertFalse(ib_col_map["unhealthy_port"]["fixed"])
        self.assertTrue(ib_col_map["unhealthy_port"]["default"])
        self.assertNotIn("unhealthy_port", {c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS["eth"]})
        self.assertNotIn("unhealthy_port", {c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS["nvl"]})

        # Strict Scope: ZERO PKey column, tab, or button anywhere!
        for fam, cols in self.page.SWITCH_FAMILY_COLUMNS.items():
            for col in cols:
                self.assertNotIn("pkey", str(col["key"]).casefold())
                self.assertNotIn("pkey", str(col["label"]).casefold())
        for pfx, cats in self.page.LINK_PROBLEM_CATEGORIES.items():
            for k, lbl in cats:
                self.assertNotIn("pkey", k.casefold())
                self.assertNotIn("pkey", lbl.casefold())

        def make_cluster():
            ufm1 = self.page.parse_ufm_info_file("ufm01", _ufm_info_text("ufm01", "UFM-SN-01"))
            ufm2 = self.page.parse_ufm_info_file("ufm02", _ufm_info_text("ufm02", "UFM-SN-02", "inactive"))
            self.page.apply_ufm_ha_status([ufm1, ufm2], _ufm_ha_text("ufm01", "ufm02"))
            sw_leaf1 = self.page.parse_info_file(
                "ib-leaf01", _ib_sw_info_text("ib-leaf01", serial="SN-L1", asic1_guid="02:00:00:00:00:00:02:01"), family="IB"
            )
            sw_leaf2 = self.page.parse_info_file(
                "ib-leaf02", _ib_sw_info_text("ib-leaf02", serial="SN-L2", asic1_guid="02:00:00:00:00:00:02:02"), family="IB"
            )
            return [ufm1, ufm2], [sw_leaf1, sw_leaf2]

        # Case A: Legacy archive (`legacy_absent`) -> UFM Active = `未采集`, Standby = `— (Standby)`, IB = `—`
        ufms, ibs = make_cluster()
        self.page.correlate_ufm_unhealthy_ports(
            {"present": False, "status": "legacy_absent", "records": []}, ufm_servers=ufms, ib_switches=ibs
        )
        self.assertEqual("未采集", self._row_cells_by_key(self.page.render_sw_list_row(ufms[0], "ib"))["unhealthy_port"].text().strip())
        self.assertEqual("— (Standby)", self._row_cells_by_key(self.page.render_sw_list_row(ufms[1], "ib"))["unhealthy_port"].text().strip())
        self.assertEqual("—", self._row_cells_by_key(self.page.render_sw_list_row(ibs[0], "ib"))["unhealthy_port"].text().strip())

        # Case B: `incomplete` / `failed` -> UFM Active = `采集异常` (NEVER 0!), Standby = `— (Standby)`, IB = `采集异常`
        for bad_st in ("incomplete", "failed"):
            ufms, ibs = make_cluster()
            self.page.correlate_ufm_unhealthy_ports(
                {"present": True, "status": bad_st, "records": [], "error": "timeout"}, ufm_servers=ufms, ib_switches=ibs
            )
            u1_cell = self._row_cells_by_key(self.page.render_sw_list_row(ufms[0], "ib"))["unhealthy_port"]
            u2_cell = self._row_cells_by_key(self.page.render_sw_list_row(ufms[1], "ib"))["unhealthy_port"]
            ib_cell = self._row_cells_by_key(self.page.render_sw_list_row(ibs[0], "ib"))["unhealthy_port"]
            self.assertEqual("采集异常", u1_cell.text().strip())
            self.assertNotEqual("0", u1_cell.text().strip())
            self.assertEqual("— (Standby)", u2_cell.text().strip())
            self.assertEqual("采集异常", ib_cell.text().strip())

        # Case C: `complete` + `0` records + sufficient identity -> green `0` on Active UFM and IB switches; Standby `— (Standby)`
        ufms, ibs = make_cluster()
        self.page.correlate_ufm_unhealthy_ports(
            {"present": True, "status": "complete", "records": []}, ufm_servers=ufms, ib_switches=ibs
        )
        u1_ok = self._row_cells_by_key(self.page.render_sw_list_row(ufms[0], "ib"))["unhealthy_port"]
        u2_ok = self._row_cells_by_key(self.page.render_sw_list_row(ufms[1], "ib"))["unhealthy_port"]
        ib_ok = self._row_cells_by_key(self.page.render_sw_list_row(ibs[0], "ib"))["unhealthy_port"]
        self.assertEqual("0", u1_ok.text().strip())
        self.assertTrue(u1_ok.find_all("span", cls="unh-ok"))
        self.assertEqual("— (Standby)", u2_ok.text().strip())
        self.assertEqual("0", ib_ok.text().strip())
        self.assertTrue(ib_ok.find_all("span", cls="unh-ok"))

        # Case D: `complete` + `0` records BUT GUID conflict between two IB switches (`identity_sufficient == False`) -> NEVER green 0!
        ufms_conf, ibs_conf = make_cluster()
        ibs_conf[1]["ib_guids"] = list(ibs_conf[0]["ib_guids"])  # Duplicate GUID conflict!
        corr_conf = self.page.correlate_ufm_unhealthy_ports(
            {"present": True, "status": "complete", "records": []}, ufm_servers=ufms_conf, ib_switches=ibs_conf
        )
        self.assertFalse(corr_conf["identity_sufficient"])
        self.assertNotEqual("0", self._row_cells_by_key(self.page.render_sw_list_row(ufms_conf[0], "ib"))["unhealthy_port"].text().strip())
        self.assertNotEqual("0", self._row_cells_by_key(self.page.render_sw_list_row(ibs_conf[0], "ib"))["unhealthy_port"].text().strip())

    def test_fb10_d1_26_records_4sw_7host_15unknown_both_ends_and_peer_only_preserves_ib_ok(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            ufm_tar = Path(tmp).resolve() / "20261219-1200.tar.gz"
            raw_26 = _build_d1_26_records()
            _write_tar_gz(
                ufm_tar,
                {
                    "ufm01.info": _ufm_info_text("ufm01", "UFM-SN-01"),
                    "ufm02.info": _ufm_info_text("ufm02", "UFM-SN-02", "inactive"),
                    "ufm01.ha": _ufm_ha_text("ufm01", "ufm02"),
                    "ufm-obs/unhealthy_ports.json": json.dumps(raw_26),
                    "ufm-obs/obs-manifest.json": json.dumps({
                        "schema_version": 1,
                        "endpoints": {"unhealthy_ports": {"status": "complete"}},
                    }),
                },
            )
            obs_snap = self.page.load_ufm_obs_unhealthy_ports(ufm_tar)
            self.assertEqual("complete", obs_snap["status"])
            self.assertEqual(26, len(obs_snap["records"]))

            ufm1 = self.page.parse_ufm_info_file("ufm01", _ufm_info_text("ufm01", "UFM-SN-01"))
            ufm2 = self.page.parse_ufm_info_file("ufm02", _ufm_info_text("ufm02", "UFM-SN-02", "inactive"))
            self.page.apply_ufm_ha_status([ufm1, ufm2], _ufm_ha_text("ufm01", "ufm02"))

            ib_switches = [
                self.page.parse_info_file("ib-spine01", _ib_sw_info_text("ib-spine01", serial="SN-S1", asic1_guid="02:00:00:00:00:00:01:01"), family="IB"),
                self.page.parse_info_file("ib-spine02", _ib_sw_info_text("ib-spine02", serial="SN-S2", asic1_guid="02:00:00:00:00:00:01:02"), family="IB"),
                self.page.parse_info_file("ib-leaf01", _ib_sw_info_text("ib-leaf01", serial="SN-L1", asic1_guid="02:00:00:00:00:00:02:01"), family="IB"),
                self.page.parse_info_file("ib-leaf02", _ib_sw_info_text("ib-leaf02", serial="SN-L2", asic1_guid="02:00:00:00:00:00:02:02"), family="IB"),
                self.page.parse_info_file("ib-leaf03", _ib_sw_info_text("ib-leaf03", serial="SN-L3", asic1_guid="02:00:00:00:00:00:02:03"), family="IB"),
                self.page.parse_info_file("ib-leaf04", _ib_sw_info_text("ib-leaf04", serial="SN-L4", asic1_guid="02:00:00:00:00:00:02:04"), family="IB"),
                self.page.parse_info_file("ib-leaf05", _ib_sw_info_text("ib-leaf05", serial="SN-L5", asic1_guid="02:00:00:00:00:00:02:05"), family="IB"),
            ]
            corr = self.page.correlate_ufm_unhealthy_ports(obs_snap, ufm_servers=[ufm1, ufm2], ib_switches=ib_switches)

            # Verify FB10-D1 three dimensions & Unknown != unresolved!
            self.assertEqual(26, corr["total_records"])
            self.assertEqual({"switch": 4, "host": 7, "unknown": 15}, corr["by_node_type"])
            self.assertEqual(12, corr["qualified_records"])
            self.assertEqual(14, corr["unresolved_records"])
            self.assertGreaterEqual(corr["dedup_unhealthy_ports"], 12)
            self.assertEqual(14, corr["resolved_link_ports"])  # 1(spine01)+2(spine02)+2(leaf01)+3(leaf02)+1(leaf03)+5(leaf04)=14

            # 1) UFM Active Master badge & 10-column expandable detail table
            before_ufm1 = copy.deepcopy(ufm1)
            u1_row_html = self.page.render_sw_list_row(ufm1, "ib")
            self.assertEqual(before_ufm1, ufm1, "render_sw_list_row must never mutate device dict")
            u1_cell = self._row_cells_by_key(u1_row_html)["unhealthy_port"]
            u1_badge = u1_cell.find_all("span", cls="unh-badge")[0]
            self.assertEqual("26 (4 sw / 7 host / 15 unknown)", u1_badge.text().strip())
            detail_tbl = u1_cell.find_all("table", cls="unh-detail-tbl")[0]
            hdrs = [th.text().strip() for th in detail_tbl.find_all("th")]
            self.assertEqual(
                [
                    "UnhealthyNode", "UnhealthyNodeType", "Port",
                    "PeerNode", "PeerNodeType", "PeerPort",
                    "Condition", "State", "IdentityStatus", "StatusTime",
                ],
                hdrs,
            )
            body_rows = detail_tbl.find_all("tbody")[0].find_all("tr")
            self.assertEqual(26, len(body_rows))

            # 2) IB switches:
            by_host = {sw["hostname"]: sw for sw in ib_switches}

            # ib-leaf01 has 2 self switch ports (`1/12/1` both-ends-unhealthy + `1/14/2`) -> red `2 (sw)` (NOT double-counted!)
            leaf1_cells = self._row_cells_by_key(self.page.render_sw_list_row(by_host["ib-leaf01"], "ib"))
            leaf1_badge = leaf1_cells["unhealthy_port"].find_all("span", cls="unh-badge")[0]
            self.assertEqual("2 (sw)", leaf1_badge.text().strip())
            self.assertIn("unh-sw", leaf1_badge.classes())
            self.assertIn("1/12/1", leaf1_cells["unhealthy_port"].text())
            self.assertIn("SYMBOL_BER", leaf1_cells["unhealthy_port"].text())

            # ib-spine01 (other end of both-ends-unhealthy link `1/1/1`) -> red `1 (sw)`
            spine1_badge = self._row_cells_by_key(self.page.render_sw_list_row(by_host["ib-spine01"], "ib"))["unhealthy_port"].find_all("span", cls="unh-badge")[0]
            self.assertEqual("1 (sw)", spine1_badge.text().strip())
            self.assertIn("unh-sw", spine1_badge.classes())

            # ib-leaf02 has ONLY 3 peer HCA hits -> amber `3 (peer-host)` while Health stays `OK` (`ok` bucket)!
            leaf2_row_dom = _parse_dom(self.page.render_sw_list_row(by_host["ib-leaf02"], "ib")).find_all("tr")[0]
            self.assertEqual("ok", leaf2_row_dom.attrs.get("data-bucket"))
            leaf2_cells = self._row_cells_by_key(self.page.render_sw_list_row(by_host["ib-leaf02"], "ib"))
            leaf2_badge = leaf2_cells["unhealthy_port"].find_all("span", cls="unh-badge")[0]
            self.assertEqual("3 (peer-host)", leaf2_badge.text().strip())
            self.assertIn("unh-peer", leaf2_badge.classes())
            self.assertEqual("OK", leaf2_cells["health"].text().strip())

            # ib-leaf03 has ONLY 1 peer Unknown hit -> amber `1 (peer-unknown)` while Health stays `OK` (`ok` bucket)!
            leaf3_row_dom = _parse_dom(self.page.render_sw_list_row(by_host["ib-leaf03"], "ib")).find_all("tr")[0]
            self.assertEqual("ok", leaf3_row_dom.attrs.get("data-bucket"))
            leaf3_cells = self._row_cells_by_key(self.page.render_sw_list_row(by_host["ib-leaf03"], "ib"))
            leaf3_badge = leaf3_cells["unhealthy_port"].find_all("span", cls="unh-badge")[0]
            self.assertEqual("1 (peer-unknown)", leaf3_badge.text().strip())
            self.assertIn("unh-peer", leaf3_badge.classes())
            self.assertEqual("OK", leaf3_cells["health"].text().strip())

            # ib-leaf05 has 0 hits on complete snapshot -> green `0`!
            leaf5_cells = self._row_cells_by_key(self.page.render_sw_list_row(by_host["ib-leaf05"], "ib"))
            self.assertEqual("0", leaf5_cells["unhealthy_port"].text().strip())
            self.assertTrue(leaf5_cells["unhealthy_port"].find_all("span", cls="unh-ok"))

            # Verify full HTML also contains zero `PKey` UI elements
            stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
            full_html = self.page.build_html(
                {}, "", 0, "", "20261219-1200.tar.gz", len(ib_switches) + 2, {}, [ufm1, ufm2, *ib_switches],
                "", "", stats, None, 0,
                "", "", stats, None, 0,
                "", "", 0, [],
                "", "", stats, None, 0,
                {}, {}, {}, {},
                {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
            )
            full_dom = _parse_dom(full_html)
            for th in full_dom.find_all("th"):
                self.assertNotIn("pkey", th.text().casefold())
            for tab_btn in full_dom.find_all("button", cls="tab"):
                self.assertNotIn("pkey", tab_btn.text().casefold())


class IbLinkAndColumnPickerNodeV24WorkflowTests(unittest.TestCase):
    """Real Node v24 execution of `monitor_app.js` IB column picker & `IB Link` `Unhealthy Port` filter/CSV."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_page_module("v3123_node_page")
        cls.node_bin = _require_node_v24()

    def test_ib_column_picker_default_checked_localstorage_toggle_and_detail_expand_in_node_v24(self) -> None:
        app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
        fn_sources = "\n".join(
            _extract_js_function_lines(app_js, prefix)
            for prefix in (
                "function storageGet(",
                "function storageSet(",
                "function toggleUnhealthyDetail(",
                "function defaultFamilyVisibleSet(",
                "function loadFamilyVisibleColumns(",
                "function saveFamilyVisibleColumns(",
                "function applyFamilyColumns(",
                "function toggleSwitchColumn(",
                "function resetSwitchColumns(",
            )
        )
        fam_cols_json = json.dumps({k: list(v) for k, v in self.page.SWITCH_FAMILY_COLUMNS.items()})
        driver = f"""
const store = new Map();
global.window = {{
  localStorage: {{
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  }},
}};
global.document = {{ querySelectorAll: () => [], getElementById: () => null, addEventListener: () => {{}} }};
const SWITCH_FAMILY_COLUMNS = {fam_cols_json};
const SWITCH_COLS_KEY_PREFIX = 'network-monitor:switch-cols:';
{fn_sources}

const pickerIb = {{ dataset: {{ family: 'ib' }} }};
const defaultIb = Array.from(loadFamilyVisibleColumns('ib'));
const defaultEth = Array.from(loadFamilyVisibleColumns('eth'));
toggleSwitchColumn({{ checked: false, dataset: {{ col: 'unhealthy_port' }}, closest: () => pickerIb }});
const afterHideIb = Array.from(loadFamilyVisibleColumns('ib'));
const storedIbRaw = store.get('network-monitor:switch-cols:ib');
const ethUnchanged = store.get('network-monitor:switch-cols:eth') ?? null;
resetSwitchColumns({{ closest: () => pickerIb }});
const afterResetIb = Array.from(loadFamilyVisibleColumns('ib'));

const detailEl = {{ hidden: true }};
const attrs = {{ 'aria-expanded': 'false' }};
const toggleBtn = {{
  parentElement: {{ querySelector: sel => sel === '.unh-detail' ? detailEl : null }},
  setAttribute: (k, v) => {{ attrs[k] = v; }},
}};
toggleUnhealthyDetail(toggleBtn);
const expandedOpen = !detailEl.hidden && attrs['aria-expanded'] === 'true';
toggleUnhealthyDetail(toggleBtn);
const expandedClosed = detailEl.hidden && attrs['aria-expanded'] === 'false';

console.log(JSON.stringify({{
  defaultIb, defaultEth, afterHideIb, storedIbRaw, ethUnchanged, afterResetIb, expandedOpen, expandedClosed
}}));
"""
        res = json.loads(
            subprocess.run([self.node_bin, "-e", driver], capture_output=True, text=True, timeout=20, check=True).stdout
        )
        self.assertIn("unhealthy_port", res["defaultIb"], "Unhealthy Port must be checked by default on IB")
        self.assertNotIn("unhealthy_port", res["defaultEth"], "ETH does not have Unhealthy Port column")
        self.assertNotIn("unhealthy_port", res["afterHideIb"], "Unhealthy Port can be unchecked on IB")
        self.assertIsNotNone(res["storedIbRaw"])
        self.assertIsNone(res["ethUnchanged"], "IB column picker localStorage is isolated from ETH")
        self.assertIn("unhealthy_port", res["afterResetIb"], "恢复默认 re-enables Unhealthy Port")
        self.assertTrue(res["expandedOpen"])
        self.assertTrue(res["expandedClosed"])

    def test_ib_link_unhealthy_port_button_node_v24_filter_session_csv_and_switch_status_agreement(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            base = Path(tmp).resolve()
            mon = base / "monitor"
            for sub in (
                mon,
                mon / "ethernet/eth-info",
                mon / "ethernet/spx-link",
                mon / "infiniband/ib-info",
                mon / "infiniband/ib-link",
                mon / "infiniband/ufm-info",
                mon / "nvlink/nvsw-info",
                mon / "nvlink/nvsw-link",
                mon / "99-output-p2p",
                mon / "ztp-status",
            ):
                sub.mkdir(parents=True, exist_ok=True)

            (mon / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            csv_text = (
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "ib-spine01,ib,NA,192.0.2.21,02:00:00:00:02:01\n"
                "ib-leaf01,ib,NA,192.0.2.22,02:00:00:00:02:02\n"
                "ib-leaf02,ib,NA,192.0.2.23,02:00:00:00:02:03\n"
                "ufm01,server_ufm,NA,192.0.2.31,02:00:00:00:03:01\n"
                "ufm02,server_ufm,NA,192.0.2.32,02:00:00:00:03:02\n"
            )
            (mon / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")

            _write_tar_gz(
                mon / "infiniband/ib-info/20261219-1200.tar.gz",
                {
                    "ib-spine01.info": _ib_sw_info_text(
                        "ib-spine01", serial="SN-S1", asic1_guid="02:00:00:00:00:00:01:01", ports=("sw1p1", "sw1p2")
                    ),
                    "ib-leaf01.info": _ib_sw_info_text(
                        "ib-leaf01", serial="SN-L1", asic1_guid="02:00:00:00:00:00:02:01", ports=("sw12p1", "sw12p2")
                    ),
                    "ib-leaf02.info": _ib_sw_info_text(
                        "ib-leaf02", serial="SN-L2", asic1_guid="02:00:00:00:00:00:02:02", ports=("sw5p1", "sw5p2")
                    ),
                },
            )
            # UFM unhealthy_ports:
            # 1 & 2) Both ends unhealthy on ib-spine01:1/1/1 <-> ib-leaf01:1/12/1 (2 records, 2 distinct switch ports!)
            # 3) Peer HCA gpu-node01 unhealthy on ib-leaf02:1/5/1 (port stays `up` with normal BER, ONLY unhealthy!)
            ufm_envelope = {
                "schema_version": 1,
                "status": "complete",
                "records": [
                    {
                        "unhealthy_guid": "0x0200000000000101",
                        "unhealthy_node": "ib-spine01",
                        "unhealthy_node_type": "switch",
                        "unhealthy_port": "1/1/1",
                        "peer_guid": "0x0200000000000201",
                        "peer_node": "ib-leaf01",
                        "peer_node_type": "switch",
                        "peer_port": "1/12/1",
                        "conditions": ["HIGH_BER"],
                        "state": "BAD",
                        "status_time": "2026-12-19 11:58:00",
                        "identity_status": "resolved",
                    },
                    {
                        "unhealthy_guid": "0x0200000000000201",
                        "unhealthy_node": "ib-leaf01",
                        "unhealthy_node_type": "switch",
                        "unhealthy_port": "1/12/1",
                        "peer_guid": "0x0200000000000101",
                        "peer_node": "ib-spine01",
                        "peer_node_type": "switch",
                        "peer_port": "1/1/1",
                        "conditions": ["SYMBOL_BER"],
                        "state": "BAD",
                        "status_time": "2026-12-19 11:58:05",
                        "identity_status": "resolved",
                    },
                    {
                        "unhealthy_guid": "0x0200000000009001",
                        "unhealthy_node": "gpu-node01 HCA-1",
                        "unhealthy_node_type": "host",
                        "unhealthy_port": "mlx5_0/1",
                        "peer_guid": "0x0200000000000202",
                        "peer_node": "ib-leaf02",
                        "peer_node_type": "switch",
                        "peer_port": "1/5/1",
                        "conditions": ["EXCESSIVE_ERRORS"],
                        "state": "BAD",
                        "status_time": "2026-12-19 11:59:00",
                        "identity_status": "resolved",
                    },
                ],
            }
            _write_tar_gz(
                mon / "infiniband/ufm-info/20261219-1200.tar.gz",
                {
                    "ufm01.info": _ufm_info_text("ufm01", "UFM-SN-01"),
                    "ufm02.info": _ufm_info_text("ufm02", "UFM-SN-02", "inactive"),
                    "ufm01.ha": _ufm_ha_text("ufm01", "ufm02"),
                    "ufm-obs/unhealthy_ports.json": json.dumps(ufm_envelope),
                },
            )

            # IB Link CSV:
            # - ib-spine01: sw1p1 (up, self+peer unhealthy!), sw1p2 (up, healthy)
            # - ib-leaf01:  sw12p1 (up, self+peer unhealthy!), sw12p2 (down -> Down problem only)
            # - ib-leaf02:  sw5p1 (up, peer-host unhealthy ONLY!), sw5p2 (up, healthy)
            (mon / "infiniband/ib-link/20261219-1200.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
                "ib-spine01,sw1p1,1E-254,0,0,0,0,up\n"
                "ib-spine01,sw1p2,1E-254,0,0,0,0,up\n"
                "ib-leaf01,sw12p1,1E-254,0,0,0,0,up\n"
                "ib-leaf01,sw12p2,1E-254,0,0,0,0,down\n"
                "ib-leaf02,sw5p1,1E-254,0,0,0,0,up\n"
                "ib-leaf02,sw5p2,1E-254,0,0,0,0,up\n",
                encoding="utf-8",
            )

            with mock.patch.multiple(
                self.page,
                BASE_DIR=mon,
                GLOBAL_FILE=mon / "01-global.yaml",
                DEVICES_CSV=mon / "02-devices_config.csv",
                ETH_LOG=mon / "02-devices_config.csv",
                IB_LOG=mon / "02-devices_config.csv",
                NV_LOG=mon / "02-devices_config.csv",
                ETH_MON_DIR=mon / "ethernet",
                ETH_INFO_DIR=mon / "ethernet/eth-info",
                SPX_LINK_DIR=mon / "ethernet/spx-link",
                IB_MON_DIR=mon / "infiniband",
                IB_INFO_DIR=mon / "infiniband/ib-info",
                IBL_LINK_DIR=mon / "infiniband/ib-link",
                UFM_INFO_DIR=mon / "infiniband/ufm-info",
                NV_MON_DIR=mon / "nvlink",
                NV_INFO_DIR=mon / "nvlink/nvsw-info",
                NVL_LINK_DIR=mon / "nvlink/nvsw-link",
                P2P_OUTPUT_DIR=mon / "99-output-p2p",
                ZTP_STATUS_DIR=mon / "ztp-status",
                OUTPUT=mon / "monitor.html",
                LOG_FILE=mon / "generate-monitor.log",
                GENERATION_LOCK=mon / ".generate-monitor-html.lock",
            ):
                self.page.main("prod", convert_p2p=False)

            html = (mon / "monitor.html").read_text(encoding="utf-8")
            dom = _parse_dom(html)

            # 1) Toolbar button `Unhealthy Port (3)` exists ONLY on `#ibl-toolbar`
            ibl_panel = html.split('id="panel-ibl"', 1)[1].split('id="panel-nvl"', 1)[0]
            spx_panel = html.split('id="panel-spx"', 1)[1].split('id="panel-ibl"', 1)[0]
            nvl_panel = html.split('id="panel-nvl"', 1)[1].split('id="panel-ztp"', 1)[0]
            self.assertIn('id="ibl-prob-unhealthy"', ibl_panel)
            self.assertIn("Unhealthy Port (3)", ibl_panel)
            self.assertNotIn("prob-unhealthy", spx_panel)
            self.assertNotIn("prob-unhealthy", nvl_panel)

            # 2) Consistent count agreement between Switch Status (1 sw + 1 sw + 1 peer-host = 3 switch ports) & IB Link (3)
            link_meta = _extract_js_json_const(html, "MONITOR_LINK_META")
            ibl_meta = link_meta["ibl"]
            self.assertEqual(3, ibl_meta["problem_counts"]["unhealthy"])
            self.assertEqual(1, ibl_meta["problem_counts"]["down"])
            self.assertEqual(4, ibl_meta["problem_union_count"])  # 3 unhealthy + 1 down

            sw_rows = {r.attrs.get("data-hostname"): r for r in dom.find_all("tr", cls="lst-row")}
            self.assertIn("3 (2 sw / 1 host / 0 unknown)", sw_rows["ufm01"].text())
            self.assertIn("— (Standby)", sw_rows["ufm02"].text())
            self.assertIn("1 (sw)", sw_rows["ib-spine01"].text())
            self.assertIn("1 (sw)", sw_rows["ib-leaf01"].text())
            self.assertIn("1 (peer-host)", sw_rows["ib-leaf02"].text())
            self.assertEqual("ok", sw_rows["ib-leaf02"].attrs.get("data-bucket"))

            # 3) IB Link rows carry `data-unhealthy="1"` + compact `UFM-Unhealthy` badge + tooltip
            ibl_tbody = [n for n in dom.find_all("tbody") if n.attrs.get("id") == "ibl-tbody"][0]
            port_rows = {
                (r.attrs.get("data-dev"), r.attrs.get("data-port")): r
                for r in ibl_tbody.find_all("tr")
                if r.attrs.get("data-port")
            }
            for hit_key, exp_cond, exp_role in (
                (("ib-spine01", "sw1p1"), "HIGH_BER", "self"),
                (("ib-leaf01", "sw12p1"), "SYMBOL_BER", "self"),
                (("ib-leaf02", "sw5p1"), "EXCESSIVE_ERRORS", "peer"),
            ):
                tr = port_rows[hit_key]
                self.assertEqual("1", tr.attrs.get("data-unhealthy"))
                self.assertIn("unhealthy", (tr.attrs.get("data-problems") or "").split())
                badges = tr.find_all("span", cls="ufm-unhealthy-tag")
                self.assertEqual(1, len(badges))
                self.assertEqual("UFM-Unhealthy", badges[0].text().strip())
                tip = badges[0].attrs.get("title", "")
                self.assertIn(exp_cond, tip)
                self.assertIn("BAD", tip)
                self.assertIn("2026-12-19", tip)
                self.assertIn(exp_role, tip.casefold())

            self.assertNotEqual("1", port_rows[("ib-leaf02", "sw5p2")].attrs.get("data-unhealthy"))

            # 4) Execute REAL `monitor_app.js` `makeCtx('ibl')` in Node v24 on the rendered `ibl_meta`!
            app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
            js_fns = "\n".join(
                _extract_js_function_lines(app_js, p)
                for p in ("function sessionGet(", "function sessionSet(", "function makeCtx(")
            )
            row_specs = [
                {
                    "dev": r.attrs.get("data-dev"),
                    "port": r.attrs.get("data-port"),
                    "problems": r.attrs.get("data-problems", ""),
                    "unhealthy": r.attrs.get("data-unhealthy", "0"),
                }
                for r in ibl_tbody.find_all("tr")
                if r.attrs.get("data-port")
            ]
            node_driver = f"""
const sessionStore = new Map();
global.window = {{
  sessionStorage: {{
    getItem: k => sessionStore.has(k) ? sessionStore.get(k) : null,
    setItem: (k, v) => sessionStore.set(k, String(v)),
  }},
}};
global.CSS = {{ escape: s => s }};
const downloads = [];
global.Blob = class Blob {{ constructor(parts) {{ this.text = parts.join(''); }} }};
global.URL = {{ createObjectURL: blob => blob.text }};
{js_fns}

function makeClassList(initial = []) {{
  const s = new Set(initial.filter(Boolean));
  return {{
    add: (...c) => c.forEach(x => s.add(x)),
    remove: (...c) => c.forEach(x => s.delete(x)),
    toggle: (c, force) => {{
      if (force === undefined) {{ if (s.has(c)) {{ s.delete(c); return false; }} s.add(c); return true; }}
      if (force) s.add(c); else s.delete(c); return force;
    }},
    contains: c => s.has(c),
    toString: () => Array.from(s).join(' '),
  }};
}}
const byId = {{}};
function mkEl(id, cls = [], dataset = {{}}) {{
  const cl = makeClassList(cls);
  const attrs = {{}};
  const listeners = {{}};
  const el = {{
    id, dataset: {{...dataset}}, value: '', innerHTML: '', textContent: '',
    get className() {{ return cl.toString(); }},
    classList: cl,
    setAttribute: (k, v) => {{ attrs[k] = v; }},
    getAttribute: k => attrs[k],
    addEventListener: (ev, fn) => {{ (listeners[ev] ||= []).push(fn); }},
    click: () => {{ (listeners.click || []).forEach(fn => fn()); }},
    querySelector: () => null,
    querySelectorAll: () => [],
  }};
  if (id) byId[id] = el;
  return el;
}}

mkEl('ibl-search');
const showSel = mkEl('ibl-show-sel'); showSel.value = 'problems';
const rowInfo = mkEl('ibl-row-info');
['down', 'ber', 'signal', 'flap', 'temp', 'unhealthy'].forEach(k =>
  mkEl('ibl-prob-' + k, ['down-btn', 'prob-btn', 'active'], {{prob: k}})
);
const envRow = mkEl('', ['link-env'], {{environment: 'production'}});
const devs = ['ib-leaf01', 'ib-leaf02', 'ib-spine01'];
const grps = devs.map(d => {{
  const g = mkEl('', ['grp'], {{environment: 'production', dev: d, portCount: '2'}});
  const b = mkEl('', ['grp-no-issue-badge', 'hidden']);
  g.querySelector = sel => sel === '.grp-no-issue-badge' ? b : null;
  return g;
}});
const dataRows = {json.dumps(row_specs)}.map((spec, idx) => mkEl('', [], {{
  environment: 'production', dev: spec.dev, port: spec.port,
  origIdx: String(idx), problems: spec.problems, unhealthy: spec.unhealthy,
}}));

const tbody = mkEl('ibl-tbody');
tbody.querySelectorAll = sel => {{
  if (sel === 'tr:not(.grp):not(.link-env)') return dataRows;
  if (sel === 'tr.grp') return grps;
  if (sel === 'tr.link-env') return [envRow];
  return [];
}};
global.document = {{
  getElementById: id => byId[id] || null,
  querySelector: () => null,
  querySelectorAll: sel => {{
    if (sel === '#ibl-tbody tr.grp') return grps;
    const m = sel.match(/^#ibl-tbody tr\\[data-dev="([^"]+)"\\]:not\\(\\.grp\\)$/);
    if (m) return dataRows.filter(r => r.dataset.dev === m[1]);
    return [];
  }},
  createElement: () => ({{ click() {{ downloads.push({{name: this.download, body: this.href}}); }} }}),
  body: {{ appendChild() {{}}, removeChild() {{}} }},
}};
const MONITOR_LINK_META = {json.dumps({"ibl": ibl_meta})};

const ibl = makeCtx('ibl');
const spx = makeCtx('spx');
ibl.initCollapse();
ibl.restoreSessionState();
ibl.applyFilters();

const visPorts = () => dataRows.filter(r => !r.classList.contains('hidden')).map(r => r.dataset.dev + ':' + r.dataset.port);
const defaultVis = visPorts();
const defaultBtnActive = byId['ibl-prob-unhealthy'].classList.contains('active');

// Collapse ib-leaf02 group -> only grp-hidden toggled, filter hidden & count untouched!
grps[1].click();
const leaf2Port1 = dataRows.find(r => r.dataset.dev === 'ib-leaf02' && r.dataset.port === 'sw5p1');
const collapseDecoupled = leaf2Port1.classList.contains('grp-hidden') && !leaf2Port1.classList.contains('hidden');

// Toggle Unhealthy Port OFF -> only the 1 `down` port (`ib-leaf01:sw12p2`) stays visible!
ibl.toggleProblem('unhealthy');
const afterToggleOffVis = visPorts();
const btnOff = !byId['ibl-prob-unhealthy'].classList.contains('active');
const savedSession = JSON.parse(sessionStore.get('network-monitor:link-ui:ibl'));
const spxIsolated = sessionStore.get('network-monitor:link-ui:spx') ?? null;

// Fresh context restores toggled-off state from sessionStorage!
const iblReloaded = makeCtx('ibl');
iblReloaded.restoreSessionState();
iblReloaded.applyFilters();
const restoredVis = visPorts();

// Toggle back ON & export both All CSV and Problem CSV
iblReloaded.toggleProblem('unhealthy');
const afterToggleOnVis = visPorts();
iblReloaded.downloadCsv(false);
iblReloaded.downloadCsv(true);

console.log(JSON.stringify({{
  defaultVis, defaultBtnActive, collapseDecoupled,
  afterToggleOffVis, btnOff, savedSession, spxIsolated,
  restoredVis, afterToggleOnVis,
  csvAll: downloads[0].body, csvProb: downloads[1].body,
}}));
"""
            res = json.loads(
                subprocess.run(
                    [self.node_bin, "-e", node_driver], capture_output=True, text=True, timeout=20, check=True
                ).stdout
            )
            self.assertTrue(res["defaultBtnActive"])
            self.assertEqual(
                sorted(["ib-spine01:sw1p1", "ib-leaf01:sw12p1", "ib-leaf01:sw12p2", "ib-leaf02:sw5p1"]),
                sorted(res["defaultVis"]),
            )
            self.assertTrue(res["collapseDecoupled"])
            self.assertTrue(res["btnOff"])
            self.assertEqual(["ib-leaf01:sw12p2"], res["afterToggleOffVis"])
            self.assertNotIn("unhealthy", res["savedSession"]["probs"])
            self.assertIsNone(res["spxIsolated"])
            self.assertEqual(["ib-leaf01:sw12p2"], res["restoredVis"])
            self.assertEqual(sorted(res["defaultVis"]), sorted(res["afterToggleOnVis"]))

            all_csv_rows = list(csv.reader(io.StringIO(res["csvAll"])))
            prob_csv_rows = list(csv.reader(io.StringIO(res["csvProb"])))
            self.assertEqual(res["csvAll"], self.page.export_link_csv_text(ibl_meta, problems_only=False))
            self.assertEqual(res["csvProb"], self.page.export_link_csv_text(ibl_meta, problems_only=True))
            hdr = all_csv_rows[0]
            self.assertIn("UFM_Unhealthy", hdr)
            self.assertIn("UFM_Condition", hdr)
            unh_idx = hdr.index("UFM_Unhealthy")
            cond_idx = hdr.index("UFM_Condition")
            self.assertEqual(7, len(all_csv_rows))   # 1 header + 6 ports
            self.assertEqual(5, len(prob_csv_rows))  # 1 header + 4 problem ports (3 unhealthy + 1 down)
            by_dev_port = {(r[0], r[3]): r for r in all_csv_rows[1:]}
            self.assertEqual("1", by_dev_port[("ib-leaf02", "sw5p1")][unh_idx])
            self.assertIn("EXCESSIVE_ERRORS", by_dev_port[("ib-leaf02", "sw5p1")][cond_idx])
            self.assertEqual("1", by_dev_port[("ib-leaf01", "sw12p1")][unh_idx])
            self.assertIn("HIGH_BER", by_dev_port[("ib-leaf01", "sw12p1")][cond_idx])
            self.assertIn("SYMBOL_BER", by_dev_port[("ib-leaf01", "sw12p1")][cond_idx])
            self.assertEqual("0", by_dev_port[("ib-leaf02", "sw5p2")][unh_idx])
            self.assertEqual("", by_dev_port[("ib-leaf02", "sw5p2")][cond_idx])


class Fb10N6PairedGenerationMismatchTests(unittest.TestCase):
    """`FB10-N6` contracts for paired `switch-status` `G2 != G1` generation mismatch & rollback error."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_page_module("v3123_n6_page")

    def test_fb10_n6_double_fault_g2_g1_mismatch_surfaces_explicit_desync_banner_and_keeps_page_usable(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            project = Path(tmp).resolve() / "proj-n6"
            mon = project / "monitor"
            out = project / "99-output-monitor"
            for sub in (
                mon,
                out / "ethernet/eth-status",
                out / "ethernet/issue-tracker",
                out / "infiniband/ib-status",
                out / "infiniband/issue-tracker",
                project / "99-output-p2p",
                project / "ztp-status",
            ):
                sub.mkdir(parents=True, exist_ok=True)

            (project / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            inv_path = project / "02-devices_config.csv"
            inv_path.write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "tan-leaf01,eth,tan-leaf,192.0.2.11,02:00:00:00:01:01\n"
                "ib-leaf01,ib,NA,192.0.2.21,02:00:00:00:02:01\n",
                encoding="utf-8",
            )

            ok_eth_snap = self.page.parse_info_file(
                "tan-leaf01",
                "Switch Type: ETH (SN5600)\nCollect Time: 2026-12-19 12:00:00\n"
                + _cmd_section("nv show platform", "serial-number  SN-ETH01\nsystem-type  SN5600")
                + _cmd_section("nv show system health", "status  OK"),
                family="ETH",
            )

            def make_hist_doc(kind: str, net: str, host: str, gen: str, archive: str) -> dict:
                return {
                    "schema": "switch-device-history-v1",
                    "bundle_generation": gen,
                    "project": "proj-n6",
                    "network": net,
                    "network_domain": kind,
                    "device_type": kind,
                    "environment": "prod",
                    "generated_at": "2026-12-19T12:00:00Z",
                    "source": {
                        "archive": archive,
                        "collected_at_utc": "2026-12-19T12:00:00Z",
                        "attempt_at_utc": "2026-12-19T12:00:00Z",
                        "planned": True,
                    },
                    "devices": [
                        {
                            "project": "proj-n6",
                            "network": net,
                            "device_type": kind,
                            "environment": "prod",
                            "hostname": host,
                            "short_key": host,
                            "availability_state": "Online",
                            "collected": True,
                            "carried": False,
                            "first_success_at": "2026-12-19T11:00:00Z",
                            "last_success_at": "2026-12-19T12:00:00Z",
                            "last_known_snapshot": {**ok_eth_snap, "hostname": host, "sw_type": kind.upper()},
                            "current_attempt": {"timestamp": "2026-12-19T12:00:00Z", "status": "success", "failure_reason": None},
                            "physical_identity": {"serial": "SN-01", "mgmt_mac": "02:00:00:00:01:01"},
                        }
                    ],
                }

            def make_issue_doc(kind: str, net: str, gen: str) -> dict:
                return {
                    "schema": "switch-status-v1",
                    "bundle_generation": gen,
                    "project": "proj-n6",
                    "network": net,
                    "device_type": kind,
                    "rows": [],
                }

            eth_hist_file = out / "ethernet/eth-status/eth-device-status.json"
            eth_issue_file = out / "ethernet/issue-tracker/eth-switch-status.json"

            # 1) Coherent G1/G1 pair -> zero error!
            eth_hist_file.write_text(json.dumps(make_hist_doc("eth", "ethernet", "tan-leaf01", "G1", "G1.tar.gz")), encoding="utf-8")
            eth_issue_file.write_text(json.dumps(make_issue_doc("eth", "ethernet", "G1")), encoding="utf-8")
            items_ok, src_ok, err_ok = self.page._load_status_slice(
                eth_hist_file,
                kind="eth",
                environment="production",
                inventory_path=inv_path,
                log_tag="ETH-PRODUCTION",
                status_dir_label="eth-status",
            )
            self.assertEqual("", err_ok)
            self.assertEqual("G1.tar.gz", src_ok)
            self.assertEqual(1, len(items_ok))

            # 2) FB10-N6 synthetic double-fault: history advanced to G2 (`G2.tar.gz`), issue-tracker stuck at G1!
            eth_hist_file.write_text(json.dumps(make_hist_doc("eth", "ethernet", "tan-leaf01", "G2", "G2.tar.gz")), encoding="utf-8")
            items_torn, src_torn, err_torn = self.page._load_status_slice(
                eth_hist_file,
                kind="eth",
                environment="production",
                inventory_path=inv_path,
                log_tag="ETH-PRODUCTION",
                status_dir_label="eth-status",
            )
            self.assertTrue(err_torn, "G2/G1 mismatch MUST produce non-empty error HTML")
            self.assertIn("历史与问题状态不同步，请执行拓扑/状态重算", err_torn)
            self.assertIn("G2", err_torn)
            self.assertIn("G1", err_torn)
            self.assertEqual(1, len(items_torn), "page remains usable with device list preserved")

            # 3) Also inject unpaired / rollback-error on IB (`G2` history with missing `ib-switch-status.json`)
            ib_hist_file = out / "infiniband/ib-status/ib-device-status.json"
            ib_hist_file.write_text(
                json.dumps({**make_hist_doc("ib", "infiniband", "ib-leaf01", "G2-IB", "G2-ib.tar.gz"), "rollback_error": True}),
                encoding="utf-8",
            )

            with mock.patch.multiple(
                self.page,
                BASE_DIR=mon,
                GLOBAL_FILE=project / "01-global.yaml",
                DEVICES_CSV=inv_path,
                ETH_LOG=inv_path,
                IB_LOG=inv_path,
                NV_LOG=inv_path,
                ETH_MON_DIR=out / "ethernet",
                ETH_INFO_DIR=out / "ethernet/eth-info",
                SPX_LINK_DIR=out / "ethernet/spx-link",
                IB_MON_DIR=out / "infiniband",
                IB_INFO_DIR=out / "infiniband/ib-info",
                IBL_LINK_DIR=out / "infiniband/ib-link",
                UFM_INFO_DIR=out / "infiniband/ufm-info",
                NV_MON_DIR=out / "nvlink",
                NV_INFO_DIR=out / "nvlink/nvsw-info",
                NVL_LINK_DIR=out / "nvlink/nvsw-link",
                P2P_OUTPUT_DIR=project / "99-output-p2p",
                ZTP_STATUS_DIR=project / "ztp-status",
                OUTPUT=mon / "monitor.html",
                LOG_FILE=mon / "generate-monitor.log",
                GENERATION_LOCK=mon / ".generate-monitor-html.lock",
            ):
                self.page.main("prod", convert_p2p=False)

            rendered_html = (mon / "monitor.html").read_text(encoding="utf-8")
            dom = _parse_dom(rendered_html)
            banners = dom.find_all("div", cls="status-desync-banner")
            self.assertGreaterEqual(len(banners), 2, "both ETH G2/G1 and IB unpaired rollback error must render banners")
            self.assertIn("历史与问题状态不同步，请执行拓扑/状态重算", banners[0].text())
            # Recompute / collection entry remains intact and usable on the page!
            self.assertTrue(dom.find_all("button", id="switch-collect-button"))
            self.assertIn("switch-status.py", banners[0].text())


if __name__ == "__main__":
    unittest.main()
