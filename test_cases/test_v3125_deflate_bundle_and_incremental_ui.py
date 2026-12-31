#!/usr/bin/env python3
r"""Independent direct & workflow tests for v3.1.25 WT-25-1D (`generate-monitor-html.py` & bundle boundary).

Covers:
1. `GenerateMonitorHtmlBundleAndUnifiedColumnsTests`:
   - Line-count governance gate: `len(monitor/generate-monitor-html.py) <= 8200` and 4 static templates;
   - Full 9-domain pure-data `MonitorDomainBundle v1` (`MDB1` `deflate-raw`), `summary.json` (`<= 8,192 B` raw,
     `gzip <= 2,048 B`), `data/<dom>-<sha16>.bin`, and `<script type="application/x-mdb1-base64" id="bundle-<dom>">`
     `bundle_generation_id` & `content_sha256` parity;
   - Large-scale 4K cluster synthetic snapshot (`>= 32,000` ports + `5,000` validation rows) producing
     self-contained `monitor.html <= 8,388,608 B` (`8.0 MiB`) with zero external links and empty inline
     `__MONITOR_LINK_META__[dom]["export_rows"]`;
   - `R25-32`: SPX `Peer` & `Peer-Interface` exclusion (`50 -> 48` columns) while keeping historical CSV bytes intact;
   - `R25-01..04, R25-11`: `health_classifier.py` single authoritative classification (invalid BER `"bad"/"NaN"`,
     missing online BER, native optical `warning/alarm`, 32-bit wrap `+1` vs verified boot `RESET` vs `"N/C"`,
     `GOOD_UNUSED_DOWN` static error suppression, `REASON_UNPLANNED_UNKNOWN`, bidirectional cell-tone `<=>`
     `severity in {1, 2}` equivalence, `594 = 304 + 290` NVLink `due_but_missing` `UNVERIFIED` device conservation
     with `0` missing in `Good`, `1` planned / `0` snapshots / `0` ports conservation, `Record_Type` Attention CSV,
     and invalid `ber-threshold` `config_warnings[]` banner);
   - `R25-33, R25-35, OCP-25-03, OCP-25-04`: ETH (`19`-col) & IB (`17`-col) unified single-table validation,
     fixed 5-category order (`Matching, Loose_Matching, Miswired, Down, Undefined` + `Unchecked` & independent
     `Plane_Faulty_Links`), `Down_Links / Missing_Links` dual-read, unconditional default collapse across
     `0, 1, 999, 1000, 1001` rows, `Loose Match (N)` chip excluded from red fault counts, and `scout` raw
     placeholder preservation in `Actual_DstDevice`.
2. `VerifiedSha256CacheInvalidationTests`:
   - Verified `content_sha256` L1/L2 caching (`0700` private dir) and deterministic invalidation on
     same-filename + same-byte-length + same-`mtime` content replacement, `01-global.yaml` threshold change,
     `04-device-aliases.csv` change, `04-host-interfaces.csv` (`guid` / `mac`) change, and `state_inputs` updates.
3. `ApacheBoundaryAndGenerationParityTests`:
   - `infra/apache/boundary.py` exact `/monitor/data/(summary\.json|[a-z0-9_]+-[0-9a-f]{16}\.bin)` whitelist vs
     dotfile/lock/journal denial;
   - `DAY0-Prepare/01-a-setup.py` & `02-unsetup.py` `activation_epoch` progression, `.bin` purge, `"unbound"`
     transition, and late-worker zero-write fencing;
   - `tools/http-doctor.py` (100% read-only) & `tools/tar-for-download.py` `bundle_generation_id` parity checks.
"""

from __future__ import annotations

import base64
import csv
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
from html.parser import HTMLParser
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
import sys
for _rel in ("", "tools", "monitor/tools", "DAY0-Prepare"):
    _cand = str((ROOT / _rel).resolve()) if _rel else str(ROOT)
    if _cand not in sys.path:
        sys.path.insert(0, _cand)

from infra.apache import boundary as apache_boundary  # noqa: E402
from monitor.tools import domain_bundle_store as dbs  # noqa: E402
from monitor.tools import health_classifier as hc  # noqa: E402

PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
TEMPLATES_DIR = ROOT / "monitor/templates"


def _temp_root_dir() -> Path:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp"
    p = Path(raw).resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _load_script_module(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {path}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(module_name)
    saved_path = list(sys.path)
    sys.modules[module_name] = mod
    sys.path.insert(0, str(path.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(mod)
    finally:
        sys.path[:] = saved_path
        if prev is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = prev
    return mod


PAGE_MOD = _load_script_module("v3125_wt25_1d_page", PAGE_SCRIPT)
HTTP_DOCTOR = _load_script_module("v3125_wt25_1d_doctor", ROOT / "tools/http-doctor.py")
TAR_DOWNLOAD = _load_script_module("v3125_wt25_1d_tar", ROOT / "tools/tar-for-download.py")
SETUP_MOD = _load_script_module("v3125_wt25_1d_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
UNSETUP_MOD = _load_script_module("v3125_wt25_1d_unsetup", ROOT / "DAY0-Prepare/02-unsetup.py")


def _write_tar_gz(path: Path, members: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(raw)
            info.mtime = 1_766_500_000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))


def _write_minimal_xlsx(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    def _col_letters(idx: int) -> str:
        out = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            out = chr(65 + rem) + out
        return out

    from xml.sax.saxutils import escape as xml_escape

    wb_sheets = []
    wb_rels = []
    sheet_xmls: dict[str, str] = {}
    for s_idx, (s_name, rows) in enumerate(sheets, 1):
        wb_sheets.append(f'<sheet name="{xml_escape(s_name)}" sheetId="{s_idx}" r:id="rId{s_idx}"/>')
        wb_rels.append(
            f'<Relationship Id="rId{s_idx}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{s_idx}.xml"/>'
        )
        row_xmls = []
        for r_idx, row in enumerate(rows, 1):
            c_xmls = []
            for c_idx, val in enumerate(row):
                ref = f"{_col_letters(c_idx)}{r_idx}"
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    c_xmls.append(f'<c r="{ref}"><v>{val}</v></c>')
                else:
                    c_xmls.append(
                        f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">'
                        f"{xml_escape(str(val))}</t></is></c>"
                    )
            row_xmls.append(f'<row r="{r_idx}">{"".join(c_xmls)}</row>')
        sheet_xmls[f"xl/worksheets/sheet{s_idx}.xml"] = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(row_xmls)}</sheetData></worksheet>'
        )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(
                f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                for i in range(1, len(sheets) + 1)
            )
            + "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>',
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f'<sheets>{"".join(wb_sheets)}</sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'{"".join(wb_rels)}</Relationships>',
        )
        for name, xml_body in sheet_xmls.items():
            zf.writestr(name, xml_body)


class _ExternalUrlInspector(HTMLParser):
    """Detect any external URL references (`http://`, `https://`, `//`) on HTML asset tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.external_urls: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for k, v in attrs:
            if k in {"src", "href"} and v:
                s = v.strip()
                if s.startswith(("http://", "https://", "//")):
                    self.external_urls.append((tag, k, s))


def _setup_full_9domain_workspace(base: Path, *, project_name: str = "site-v3125") -> tuple[Path, Path, Path]:
    http_root = base / "http-root"
    mon_dir = http_root / "monitor"
    proj_dir = http_root / "DAY0-Prepare" / project_name
    out_mon = proj_dir / "99-output-monitor"
    p2p_out = proj_dir / "99-output-p2p"

    (mon_dir / "templates").mkdir(parents=True)
    (mon_dir / "tools").mkdir(parents=True)
    for tpl in ("monitor_styles.css", "monitor_app.js", "monitor_shell.html", "topology_viewer.html"):
        shutil.copy2(TEMPLATES_DIR / tpl, mon_dir / "templates" / tpl)
    (mon_dir / "generate-monitor-html.py").symlink_to(PAGE_SCRIPT)
    for tool_py in ("dot_to_html.py", "domain_bundle_store.py", "health_classifier.py", "link_id_ledger.py", "switch_status_xlsx.py"):
        (mon_dir / "tools" / tool_py).symlink_to(ROOT / "monitor/tools" / tool_py)

    for d in (
        out_mon / "ethernet/eth-info",
        out_mon / "ethernet/eth_spx-link",
        out_mon / "infiniband/ib-info",
        out_mon / "infiniband/ib-link",
        out_mon / "infiniband/ufm-info",
        out_mon / "nvlink/nvsw-info",
        out_mon / "nvlink/nvsw-link",
        p2p_out,
        proj_dir / "99-output-ztp/prod",
        proj_dir / "99-output-bringup",
        http_root / "infiniband/monitor",
    ):
        d.mkdir(parents=True, exist_ok=True)

    (proj_dir / "01-global.yaml").write_text(
        "common:\n  mgmt:\n    timezone: UTC\n  switch:\n    ber-threshold: 1.5e-12\n",
        encoding="utf-8",
    )
    (proj_dir / "02-devices_config.csv").write_text(
        "hostname,type,eth0_ip,eth0_mac,template\n"
        "oob-sw01,eth,10.0.0.11,aa:bb:cc:00:00:01,oob\n"
        "spx-leaf01,eth_spx,10.0.0.12,aa:bb:cc:00:00:02,spx\n"
        "ib-spine01,ib,10.0.0.21,aa:bb:cc:00:00:21,ib\n"
        "nvl-r01rack01-sw01,nvl,10.0.0.31,aa:bb:cc:00:00:31,nvl\n"
        "nvl-r01rack01-sw02,nvl,10.0.0.32,aa:bb:cc:00:00:32,nvl\n",
        encoding="utf-8",
    )
    (proj_dir / "04-device-aliases.csv").write_text(
        "Source,P2P Device Name,Alias\np2p,gpu-node01,R01-GPU01\n",
        encoding="utf-8",
    )
    (proj_dir / "04-host-interfaces.csv").write_text(
        "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
        "oem,gpu-node01,SN01,lom,aa:bb:cc:dd:ee:01,10.1.0.1,,2026-12-25T00:00:00Z,\n"
        "ufm,gpu-node01,SN01,mlx5_0,,,,2026-12-25T00:00:00Z,0x0002c90300aabb01\n",
        encoding="utf-8",
    )

    # Wire monitor symlinks to project outputs:
    (mon_dir / "01-global.yaml").symlink_to(proj_dir / "01-global.yaml")
    (mon_dir / "02-devices_config.csv").symlink_to(proj_dir / "02-devices_config.csv")
    (http_root / "infiniband/monitor/ib.csv").symlink_to(proj_dir / "02-devices_config.csv")
    (mon_dir / "ethernet").symlink_to(out_mon / "ethernet")
    (mon_dir / "infiniband").symlink_to(out_mon / "infiniband")
    (mon_dir / "nvlink").symlink_to(out_mon / "nvlink")
    (mon_dir / "99-output-p2p").symlink_to(p2p_out)
    (mon_dir / "ztp-status").symlink_to(proj_dir / "99-output-ztp")

    # Populate ZTP, Bringup, Switch .info, Link CSVs, Validation XLSX, and Diagram HTML:
    (proj_dir / "99-output-ztp/prod/report.json").write_text(
        json.dumps({
            "project": project_name,
            "scope": "prod",
            "generated_at": "2026-12-25T01:00:00Z",
            "release_id": "rel-1",
            "release_generated_at": "2026-12-25T00:00:00Z",
            "devices": [
                {
                    "hostname": "oob-sw01",
                    "type": "eth",
                    "ip": "10.0.0.11",
                    "mac": "aa:bb:cc:00:00:01",
                    "overall": "success",
                    "ztp_round": 1,
                    "progress": {"done": 9, "total": 9, "percent": 100},
                    "stages": {"complete": {"status": "success", "success_index": 1, "timestamp": "2026-12-25T01:00:00Z"}},
                }
            ],
        }),
        encoding="utf-8",
    )
    (proj_dir / "99-output-bringup/device-state.json").write_text(
        json.dumps({
            "schema_version": 1,
            "config_mode": "patch",
            "updated_at": "2026-12-25T01:05:00Z",
            "devices": {},
        }),
        encoding="utf-8",
    )
    sep = "#" * 52
    info_body = (
        f"Switch Type: ETH (SN5600)\nCollect Time: 2026-12-25 01:00:00\n"
        f"\n{sep}\n# Execute Command: nv show platform\n{sep}\nsystem-type  SN5600\nserial-number  SN-ETH-1\n"
        f"\n{sep}\n# Execute Command: nv show system health\n{sep}\nstatus  OK\n"
        f"\n{sep}\n# Execute Command: uptime -p\n{sep}\nup 5 days, 2 hours\n"
    )
    _write_tar_gz(out_mon / "ethernet/eth-info/20261225-0100-prod.tar.gz", {"oob-sw01.info": info_body, "spx-leaf01.info": info_body})
    _write_tar_gz(out_mon / "infiniband/ib-info/20261225-0100.tar.gz", {"ib-spine01.info": info_body.replace("ETH", "IB")})
    _write_tar_gz(out_mon / "nvlink/nvsw-info/20261225-0100.tar.gz", {"nvl-r01rack01-sw01.info": info_body.replace("ETH", "NVLINK")})

    (out_mon / "ethernet/eth_spx-link/20261225-0100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
        "spx-leaf01,swp1s0,1E-254,0,0,2026-12-25,01:00:00.935,0,0,0,up,gpu-node01,eth0\n",
        encoding="utf-8",
    )
    (out_mon / "infiniband/ib-link/20261225-0100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
        "ib-spine01,sw1p1,1E-254,0,0,0,0,up\n",
        encoding="utf-8",
    )
    # Only 1 of 2 planned NVLink switches in CSV -> 1 measured + 1 due_but_missing UNVERIFIED!
    (out_mon / "nvlink/nvsw-link/20261225-0100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State\n"
        "nvl-r01rack01-sw01,acp1,1E-254,0,0,0,up\n",
        encoding="utf-8",
    )

    eth_hdrs = [
        "ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
        "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
        "A Remote Host", "A Remote Port", "B Oper", "B Remote Host", "B Remote Port",
        "Detail", "Fix_Group", "Suggested_Action", "Source Ref",
    ]
    _write_minimal_xlsx(
        p2p_out / "20261225-0100-prod-ethernet-topology-validation.xlsx",
        [
            ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"], ["Generated UTC", "2026-12-25 01:00:00"]]),
            ("Matching_Links", [eth_hdrs, ["100001", "SU1", "SW-SW", "CONFIRMED_BOTH_SIDE", "oob-sw01", "swp1", "up", "spx-leaf01", "", "swp48", "spx-leaf01", "swp48", "up", "oob-sw01", "swp1", "ok", "", "", "DOT:1"]]),
            ("Loose_Matching_Links", [eth_hdrs, ["100002", "SU1", "SW-HOST", "LOOSE_HOST_MAC", "oob-sw01", "swp2", "up", "gpu-node01", "R01-GPU01", "lom", "scout", "eth0", "", "", "", "LOOSE_HOST_MAC(oem:aa:bb:cc:dd:ee:01->lom)", "", "", "DOT:2"]]),
            ("Miswired_Links", [eth_hdrs, ["100003", "SU1", "SW-HOST", "FAIL", "oob-sw01", "swp3", "up", "gpu-node02", "", "lom", "scout", "eth9", "", "", "", "WRONG_PORT", "FIX-01", "Check cable", "DOT:3"]]),
            ("Down_Links", [eth_hdrs, ["100004", "SU1", "SW-HOST", "DOWN", "oob-sw01", "swp4", "down", "gpu-node03", "", "lom", "", "", "", "", "", "CONFIRMED_DOWN", "", "Check optics", "DOT:4"]]),
            ("Undefined_Links", [["ID", "SU/POD", "Device", "Interface", "Oper Status", "LLDP Remote Host", "LLDP Remote Port", "Detail"], ["100005", "SU1", "oob-sw01", "swp9", "up", "rogue01", "eth0", "unplanned"]]),
        ],
    )
    ib_hdrs = [
        "ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort",
        "Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort_Alias", "Expected_DstPort",
        "Actual_DstDevice", "Actual_DstPort", "Actual_DstGUID", "Reason", "Fix_Group", "Suggested_Action", "Source-Ref",
    ]
    _write_minimal_xlsx(
        p2p_out / "20261225-0100-infiniband-topology-validation.xlsx",
        [
            ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"], ["Generated UTC", "2026-12-25 01:00:00"]]),
            ("Matching_Links", [["ID", "SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort", "DstDevice", "DstDevice_Alias", "DstPort_Alias", "DstPort", "Source-Ref"], ["200001", "SU1", "ib-spine01", "P1", "sw1p1", "ib-leaf01", "", "P1", "sw1p1", "IB!1"]]),
            ("Loose_Matching_Links", [ib_hdrs, ["200002", "SU1", "ib-spine01", "P2", "sw1p2", "gpu-node01", "R01-GPU01", "IB0", "mlx5_0", "scout", "1", "0x0002c90300aabb01", "LOOSE_HCA_PORT_GUID", "", "", "IB!2"]]),
            ("Miswired_Links", [ib_hdrs]),
            ("Down_Links", [ib_hdrs, ["200003", "SU1", "ib-spine01", "P3", "sw1p3", "ib-leaf02", "", "P3", "sw1p3", "", "", "", "DOWN", "FIX-IB1", "Reseat", "IB!3"]]),
            ("Undefined_Links", [["ID", "SU/POD", "SrcDevice", "SrcPort", "DstDevice", "DstPort", "Status", "Reason"], ["200004", "SU1", "ib-spine01", "sw1p4", "scout", "1", "PENDING_HOST_OS", "missing guid"], ["200004", "SU1", "scout", "1", "ib-spine01", "sw1p4", "PENDING_HOST_OS", "missing guid"]]),
            ("Plane_Faulty_Links", [["SrcDevice", "SrcPort", "DstDevice", "DstPort", "Detail"], ["ib-spine01", "sw2p1pl1", "ib-leaf01", "sw2p1pl1", "plane1 down"], ["ib-leaf01", "sw2p1pl1", "ib-spine01", "sw2p1pl1", "plane1 down"]]),
        ],
    )
    (p2p_out / "demo-lldpq.html").write_text("<!doctype html><html><body>diagram</body></html>\n", encoding="utf-8")
    (p2p_out / "demo-air.html").write_text("<!doctype html><html><body>air diagram</body></html>\n", encoding="utf-8")
    return http_root, mon_dir, proj_dir


class GenerateMonitorHtmlBundleAndUnifiedColumnsTests(unittest.TestCase):
    """Direct & workflow tests for `generate-monitor-html.py` <= 8,200 lines, 9-domain MDB1, R25-01..04/11/32/33/35."""

    def test_generate_monitor_html_line_count_under_8200_and_templates_intact(self) -> None:
        line_count = len(PAGE_SCRIPT.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(
            line_count,
            8200,
            f"monitor/generate-monitor-html.py must be <= 8,200 lines, got {line_count}",
        )
        tpl_files = sorted(p.name for p in TEMPLATES_DIR.iterdir() if not p.name.startswith("."))
        self.assertEqual(
            ["monitor_app.js", "monitor_shell.html", "monitor_styles.css", "topology_viewer.html"],
            tpl_files,
        )

    def test_full_9_domain_summary_mdb1_bins_generation_parity_and_r25_32_33_35(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt25-1d-9dom-", dir=_temp_root_dir()) as td:
            _http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td))
            spx_csv_path = proj_dir / "99-output-monitor/ethernet/eth_spx-link/20261225-0100.csv"
            spx_csv_before = spx_csv_path.read_bytes()

            staged_page = _load_script_module("wt25_1d_run_page", mon_dir / "generate-monitor-html.py")
            staged_page.main("all", convert_p2p=False)

            # Historical SPX CSV file on disk MUST remain byte-for-byte untouched (`R25-32`):
            self.assertEqual(spx_csv_before, spx_csv_path.read_bytes())

            summary_path = mon_dir / "data/summary.json"
            html_path = mon_dir / "monitor.html"
            self.assertTrue(summary_path.is_file())
            self.assertTrue(html_path.is_file())

            summary_raw = summary_path.read_bytes()
            self.assertLessEqual(len(summary_raw), 8192)
            self.assertLessEqual(len(gzip.compress(summary_raw, compresslevel=6)), 2048)

            summary_doc = json.loads(summary_raw.decode("utf-8"))
            self.assertEqual(set(dbs.CANONICAL_DOMAINS), set(summary_doc["domains"].keys()))
            for dom in dbs.CANONICAL_DOMAINS:
                self.assertEqual("ready", summary_doc["domains"][dom]["state"], dom)

            # Verify generation parity across summary.json, monitor.html, and all 9 `.bin` files:
            parity = dbs.inspect_bundle_generation_parity(mon_dir)
            self.assertEqual("OK", parity["status"], parity)
            self.assertEqual("synced", parity["parity_state"])

            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn(f'<meta name="monitor-bundle-generation" content="{summary_doc["bundle_generation_id"]}">', html_text)

            # Verify `<script type="application/x-mdb1-base64" id="bundle-<dom>">` matches every `.bin`:
            script_matches = {
                m.group(1): (m.group(2), m.group(3))
                for m in re.finditer(
                    r'<script type="application/x-mdb1-base64" id="bundle-([a-z0-9_]+)" '
                    r'data-encoding="mdb1-deflate-raw-base64" data-content-sha256="([0-9a-f]{64})">'
                    r"([^<]+)</script>",
                    html_text,
                )
            }
            self.assertEqual(set(dbs.CANONICAL_DOMAINS), set(script_matches.keys()))
            for dom in dbs.CANONICAL_DOMAINS:
                d_info = summary_doc["domains"][dom]
                bin_bytes = (mon_dir / d_info["bundle"]).read_bytes()
                emb_sha, emb_b64 = script_matches[dom]
                self.assertEqual(d_info["content_sha256"], emb_sha)
                self.assertEqual(bin_bytes, base64.b64decode(emb_b64))
                decoded_bundle = dbs.decode_mdb1_bundle(bin_bytes, expected_content_sha256=emb_sha)
                self.assertEqual(dom, decoded_bundle["domain"])

            # Verify R25-32 + R26-11 inside SPX, IBL, and NVL bundles:
            # SPX: 50 export columns (PN & FW after Transceiver Temp; zero Peer / Peer-Interface)
            spx_bundle = dbs.decode_mdb1_bundle((mon_dir / summary_doc["domains"]["spx"]["bundle"]).read_bytes())
            spx_exp_hdrs = spx_bundle["headers"]["export_headers"]
            time_idx = spx_bundle["headers"]["cong_headers"].index("Time")
            time_value = spx_bundle["ports"]["cong_cols_s"][0][time_idx]
            self.assertEqual("01:00:00.935", spx_bundle["strings"][time_value])
            self.assertEqual(50, len(spx_exp_hdrs))
            self.assertEqual(
                ["Hostname", "Transceiver Temp", "PN", "FW", "Interface", "Oper-Status", "Signal"],
                spx_exp_hdrs[:7],
            )
            self.assertNotIn("Peer", spx_exp_hdrs)
            self.assertNotIn("Peer-Interface", spx_exp_hdrs)
            self.assertIn("PFC-Send", spx_exp_hdrs)

            # IBL: 42 export columns (PN & FW after Transceiver Temp)
            ibl_bundle = dbs.decode_mdb1_bundle((mon_dir / summary_doc["domains"]["ibl"]["bundle"]).read_bytes())
            ibl_exp_hdrs = ibl_bundle["headers"]["export_headers"]
            self.assertEqual(42, len(ibl_exp_hdrs))
            self.assertEqual(
                ["Hostname", "Transceiver Temp", "PN", "FW", "Interface", "State", "Signal"],
                ibl_exp_hdrs[:7],
            )

            # NVL: 29 export columns (NO Transceiver Temp, NO PN, NO FW!)
            nvl_bundle_hdr_chk = dbs.decode_mdb1_bundle((mon_dir / summary_doc["domains"]["nvl"]["bundle"]).read_bytes())
            nvl_exp_hdrs = nvl_bundle_hdr_chk["headers"]["export_headers"]
            self.assertEqual(29, len(nvl_exp_hdrs))
            self.assertEqual(["Hostname", "Interface", "State", "Signal"], nvl_exp_hdrs[:4])
            self.assertNotIn("Transceiver Temp", nvl_exp_hdrs)
            self.assertNotIn("PN", nvl_exp_hdrs)
            self.assertNotIn("FW", nvl_exp_hdrs)

            # Verify NVLink missing device conservation: 2 planned, 1 measured (Good), 1 due_but_missing UNVERIFIED (0 in Good)!
            nvl_dom = summary_doc["domains"]["nvl"]
            self.assertEqual(0, nvl_dom["attention"])
            self.assertEqual(1, nvl_dom["unverified"])
            self.assertEqual(1, nvl_dom["good"])
            nvl_bundle = dbs.decode_mdb1_bundle((mon_dir / nvl_dom["bundle"]).read_bytes())
            self.assertEqual(2, nvl_bundle["devices"]["count"])
            self.assertEqual(1, nvl_bundle["ports"]["count"])  # Zero fake port rows!
            self.assertEqual([1], nvl_bundle["unverified_dev_indices"])
            self.assertEqual([0], nvl_bundle["good_dev_indices"])

            # Verify ETH (19 cols) & IB (17 cols) validation bundles + Loose_Matching `scout` preservation + IB denominators:
            eth_val_bundle = dbs.decode_mdb1_bundle((mon_dir / summary_doc["domains"]["eth_val"]["bundle"]).read_bytes())
            ib_val_bundle = dbs.decode_mdb1_bundle((mon_dir / summary_doc["domains"]["ib_val"]["bundle"]).read_bytes())
            self.assertEqual(list(dbs.ETH_UNIFIED_VALIDATION_HEADERS), eth_val_bundle["headers"])
            self.assertEqual(19, len(eth_val_bundle["headers"]))
            self.assertEqual(list(dbs.IB_UNIFIED_VALIDATION_HEADERS), ib_val_bundle["headers"])
            self.assertEqual(17, len(ib_val_bundle["headers"]))

            # Loose_Matching row in ETH & IB bundles MUST keep `scout` in Actual_DstDevice and NOT count in red `attention`!
            self.assertEqual(1, summary_doc["domains"]["eth_val"]["loose"])
            self.assertEqual(3, summary_doc["domains"]["eth_val"]["attention"])  # Miswired(1) + Down(1) + Undefined(1); Loose excluded!
            eth_strings = eth_val_bundle["strings"]
            eth_act_idx = eth_val_bundle["headers"].index("Actual_DstDevice")
            eth_exp_idx = eth_val_bundle["headers"].index("Expected_DstDevice")
            eth_cat_idx = eth_val_bundle["headers"].index("Category")
            eth_loose_cells = [
                [eth_strings[i] for i in row_s]
                for row_s in eth_val_bundle["rows"]["cells_s"]
                if eth_strings[row_s[eth_cat_idx]] == "Loose_Matching"
            ][0]
            self.assertEqual("gpu-node01", eth_loose_cells[eth_exp_idx])
            self.assertEqual("scout", eth_loose_cells[eth_act_idx])

            # IB denominators: 5 total rows (Matching 1 + Loose 1 + Down 1 + Undefined 2 rows sharing ID 200004 -> 4 unique IDs;
            # non-matching rows = 3, non-matching unique IDs = 2; Plane_Faulty = 1 unique undirected link from 2 directional rows):
            ib_sum = summary_doc["domains"]["ib_val"]
            self.assertEqual(5, ib_sum["table_rows"])
            self.assertEqual(4, ib_sum["unique_links"])
            self.assertEqual(3, ib_sum["attention"])
            self.assertEqual(2, ib_sum["non_matching_unique_links"])
            self.assertEqual(1, ib_sum["plane_faulty_links"])
            self.assertEqual(2, ib_sum["plane_faulty_rows"])

    def test_large_scale_32k_ports_and_6k_validation_rows_stay_under_8mib_with_zero_external_urls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt25-1d-scale-", dir=_temp_root_dir()) as td:
            _http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td), project_name="scale-4k")
            out_mon = proj_dir / "99-output-monitor"
            p2p_out = proj_dir / "99-output-p2p"

            # SharonAI-scale 594 planned NVLink switches (304 measured * 72 ports = 21,888 ports + 290 missing) + 12,000 IB ports:
            inv_lines = ["hostname,type,eth0_ip,eth0_mac,template", "oob-sw01,eth,10.0.0.11,aa:bb:cc:00:00:01,oob"]
            for i in range(1, 595):
                inv_lines.append(f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d},nvl,10.10.{i // 250}.{i % 250 + 1},,nvl")
            for i in range(1, 151):
                inv_lines.append(f"ib-leaf{i:03d},ib,10.20.0.{i},,ib")
            (proj_dir / "02-devices_config.csv").write_text("\n".join(inv_lines) + "\n", encoding="utf-8")

            nvl_rows = ["Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State"]
            for i in range(1, 305):
                hn = f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d}"
                for p in range(1, 73):
                    st = "down" if (i <= 2 and p == 1) else "up"
                    nvl_rows.append(f"{hn},acp{p},1.5E-254,0,0,0,{st}")
            (out_mon / "nvlink/nvsw-link/20261225-0100.csv").write_text("\n".join(nvl_rows) + "\n", encoding="utf-8")

            ib_rows = ["Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State"]
            for i in range(1, 151):
                hn = f"ib-leaf{i:03d}"
                for p in range(1, 81):
                    ib_rows.append(f"{hn},sw{p}p1,1.2E-254,0,0,0,0,up")
            (out_mon / "infiniband/ib-link/20261225-0100.csv").write_text("\n".join(ib_rows) + "\n", encoding="utf-8")

            # 6,000 ETH validation rows (4,000 Matching + 1,200 Loose_Matching + 800 Down):
            eth_hdrs = [
                "ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
                "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
                "A Remote Host", "A Remote Port", "B Oper", "B Remote Host", "B Remote Port",
                "Detail", "Fix_Group", "Suggested_Action", "Source Ref",
            ]
            m_rows = [eth_hdrs] + [
                [str(100000 + k), f"SU{(k % 8) + 1}", "SW-HOST", "CONFIRMED_HOST_MAC", f"tor-{k % 64:02d}", f"swp{(k % 48) + 1}", "up", f"node-{k:04d}", f"R{(k % 32) + 1}-N{k:04d}", "eth0", f"node-{k:04d}", "eth0", "", "", "", "ok", "", "", f"P2P!{k}"]
                for k in range(1, 4001)
            ]
            l_rows = [eth_hdrs] + [
                [str(110000 + k), f"SU{(k % 8) + 1}", "SW-HOST", "LOOSE_HOST_MAC", f"oob-{k % 32:02d}", f"swp{(k % 48) + 1}", "up", f"node-{k:04d}", "", "lom", "scout", "eth0", "", "", "", "LOOSE_HOST_MAC", "", "", f"OOB!{k}"]
                for k in range(1, 1201)
            ]
            d_rows = [eth_hdrs] + [
                [str(120000 + k), f"SU{(k % 8) + 1}", "SW-HOST", "DOWN", f"oob-{k % 32:02d}", f"swp{(k % 48) + 1}", "down", f"node-{k:04d}", "", "rf0", "", "", "", "", "", "CONFIRMED_DOWN", "", "Check cable", f"BMC!{k}"]
                for k in range(1, 801)
            ]
            _write_minimal_xlsx(
                p2p_out / "20261225-0100-prod-ethernet-topology-validation.xlsx",
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    ("Matching_Links", m_rows),
                    ("Loose_Matching_Links", l_rows),
                    ("Miswired_Links", [eth_hdrs]),
                    ("Down_Links", d_rows),
                    ("Undefined_Links", [["ID", "SU/POD", "Device", "Interface"]]),
                ],
            )

            staged_page = _load_script_module("wt25_1d_scale_page", mon_dir / "generate-monitor-html.py")
            staged_page.main("prod", convert_p2p=False)

            html_bytes = (mon_dir / "monitor.html").read_bytes()
            self.assertLessEqual(len(html_bytes), dbs.MAX_SELF_CONTAINED_HTML_BYTES)

            html_text = html_bytes.decode("utf-8")
            inspector = _ExternalUrlInspector()
            inspector.feed(html_text)
            self.assertEqual([], inspector.external_urls)

            # Inline __MONITOR_LINK_META__ MUST have empty `export_rows`, and >200-row tbodies have zero static `<tr><td>` bloat!
            m_meta = re.search(r"const MONITOR_LINK_META = (\{.*?\});\n", html_text)
            self.assertIsNotNone(m_meta)
            parsed_meta = json.loads(m_meta.group(1))  # type: ignore[union-attr]
            for dom in ("spx", "ibl", "nvl"):
                self.assertEqual([], parsed_meta[dom]["export_rows"])
            self.assertNotIn('class="deferred-rows"', html_text)
            self.assertIn('data-deferred-bundle="1"', html_text)

            # Check SharonAI 594 = 304 measured (302 Good + 2 Attention) + 290 UNVERIFIED conservation:
            sum_doc = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(2, sum_doc["domains"]["nvl"]["attention"])
            self.assertEqual(290, sum_doc["domains"]["nvl"]["unverified"])
            self.assertEqual(302, sum_doc["domains"]["nvl"]["good"])

    def test_health_classifier_integration_truth_cases_unverified_conservation_and_config_warnings(self) -> None:
        t_cur = datetime(2026, 12, 25, 12, 0)
        t_prev = t_cur - timedelta(minutes=30)
        hdrs = ["Hostname", "Interface", "Effective-BER", "Effective-Error", "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State"]

        prev_data = {
            ("ib-sw01", "sw1p1"): ["ib-sw01", "sw1p1", "1E-254", "4294967295", "0", "0", "0", "up"],  # 32-bit wrap -> +1
            ("ib-sw01", "sw1p2"): ["ib-sw01", "sw1p2", "1E-254", "5", "0", "0", "0", "up"],           # unverified 5 -> 2 -> N/C
            ("ib-sw01", "sw1p3"): ["ib-sw01", "sw1p3", "1E-254", "50", "0", "0", "0", "down"],        # Unused + down static error 50->50 -> GOOD_UNUSED_DOWN
            ("ib-sw02", "sw1p1"): ["ib-sw02", "sw1p1", "1E-254", "5", "0", "0", "0", "up"],           # verified boot in window 5 -> 2 -> RESET(2)
        }
        cur_data = {
            ("ib-sw01", "sw1p1"): ["ib-sw01", "sw1p1", "1E-254", "0", "0", "0", "0", "up"],           # 32-bit wrap -> +1
            ("ib-sw01", "sw1p2"): ["ib-sw01", "sw1p2", "1E-254", "2", "0", "0", "0", "up"],           # unverified 5 -> 2 -> N/C
            ("ib-sw01", "sw1p3"): ["ib-sw01", "sw1p3", "1E-254", "50", "0", "0", "0", "down"],        # Unused + down -> GOOD_UNUSED_DOWN
            ("ib-sw01", "sw1p4"): ["ib-sw01", "sw1p4", "bad", "0", "0", "0", "0", "up"],              # invalid BER
            ("ib-sw01", "sw1p5"): ["ib-sw01", "sw1p5", "", "0", "0", "0", "0", "up"],                 # missing online BER
            ("ib-sw01", "sw1p6"): ["ib-sw01", "sw1p6", "1E-254", "0", "0", "0", "0", ""],             # Unused + unknown -> REASON_UNPLANNED_UNKNOWN
            ("ib-sw01", "sw1p7"): ["ib-sw01", "sw1p7", "1E-254", "0", "0", "0", "0", "up"],           # native optical alarm (-2.01 == -2.01)
            ("ib-sw02", "sw1p1"): ["ib-sw02", "sw1p1", "1E-254", "2", "0", "0", "0", "up"],           # verified boot in window -> RESET(2)
        }
        # Planned ports on ib-sw01: sw1p1, sw1p2, sw1p4, sw1p5, sw1p7 (so sw1p3 & sw1p6 are Unused!)
        planned = {"ib-sw01": {"sw1p1", "sw1p2", "sw1p4", "sw1p5", "sw1p7"}, "ib-sw02": {"sw1p1"}}
        signals = {
            "ib-sw01": {
                "sw1p7": {
                    "present": True,
                    "optical": True,
                    "channels": [
                        {
                            "channel": 1,
                            "lane": "CH3",
                            "direction": "rx",
                            "power_dbm": -2.01,
                            "thresholds_dbm": {"low_alarm": -2.01},
                            "native_flags": {"alarm": True, "warning": False},
                        }
                    ],
                }
            }
        }
        # ib-sw02 rebooted 10 minutes before t_cur (inside (t_prev, t_cur]); ib-sw01 has 10d uptime (same boot cycle):
        uptimes = {
            "ib-sw01": {"uptime_seconds": 864000, "observed_at_epoch": t_cur.timestamp()},
            "ib-sw02": {"uptime_seconds": 600, "observed_at_epoch": t_cur.timestamp()},
        }
        warnings_out: list[dict[str, str]] = []
        meta: dict[str, object] = {}
        _th, tb, _st, _hist = PAGE_MOD.build_link_content(
            [(t_cur, Path("cur.csv"), cur_data), (t_prev, Path("prev.csv"), prev_data)],
            hdrs,
            cur_data,
            t_cur,
            [1],
            PAGE_MOD.IBL_WATCH_FIELDS,
            show_transceiver_temp=True,
            transceiver_signals=signals,
            domain="ibl",
            meta_out=meta,
            planned_port_map=planned,
            switch_uptimes=uptimes,
            expected_inventory_hosts=["ib-sw01", "ib-sw02", "ib-sw03-missing"],
            ber_threshold="not-a-valid-ber",
            config_warnings=warnings_out,
        )
        self.assertEqual(1, len(warnings_out))
        self.assertEqual("common.switch.ber-threshold", warnings_out[0]["field"])

        by_key = {(r["dev_idx"], r["port"]): r for r in meta["bundle_port_records"]}  # type: ignore[union-attr]
        # sw1p1: 32-bit wraparound -> +1, REASON_ERR_DELTA, severity=1
        self.assertTrue(by_key[(0, "sw1p1")]["reason_bits"] & hc.REASON_ERR_DELTA)
        self.assertIn("+1", by_key[(0, "sw1p1")]["delta_cols"])
        # sw1p2: unverified decrease -> N/C, REASON_COUNTER_UNCOMPARABLE, severity=1
        self.assertTrue(by_key[(0, "sw1p2")]["reason_bits"] & hc.REASON_COUNTER_UNCOMPARABLE)
        self.assertIn("N/C", by_key[(0, "sw1p2")]["delta_cols"])
        # sw1p3: Unused + confirmed down + static old error 50->50 -> GOOD_UNUSED_DOWN (severity=0, reason_bits=0, tone_bits=0)!
        self.assertEqual(0, by_key[(0, "sw1p3")]["severity"])
        self.assertEqual(0, by_key[(0, "sw1p3")]["reason_bits"])
        self.assertEqual(0, by_key[(0, "sw1p3")]["tone_bits"])
        # sw1p4: invalid BER -> REASON_INVALID_BER, severity=1
        self.assertTrue(by_key[(0, "sw1p4")]["reason_bits"] & hc.REASON_INVALID_BER)
        # sw1p5: missing online BER -> REASON_BER_MISSING_ONLINE, severity=1
        self.assertTrue(by_key[(0, "sw1p5")]["reason_bits"] & hc.REASON_BER_MISSING_ONLINE)
        # sw1p6: Unused + unknown state -> REASON_UNPLANNED_UNKNOWN (NOT REASON_UNPLANNED_UP!)
        self.assertTrue(by_key[(0, "sw1p6")]["reason_bits"] & hc.REASON_UNPLANNED_UNKNOWN)
        self.assertFalse(by_key[(0, "sw1p6")]["reason_bits"] & hc.REASON_UNPLANNED_UP)
        # sw1p7: native optical alarm -> REASON_NATIVE_OPTICAL_ALARM, severity=2
        self.assertEqual(2, by_key[(0, "sw1p7")]["severity"])
        self.assertTrue(by_key[(0, "sw1p7")]["reason_bits"] & hc.REASON_NATIVE_OPTICAL_ALARM)
        self.assertIn("rx:CH3:alarm:-2.01/-2.01", by_key[(0, "sw1p7")]["optical_evidence"])
        # ib-sw02 sw1p1: verified window boot -> RESET(2)
        self.assertIn("RESET(2)", by_key[(1, "sw1p1")]["delta_cols"])

        # Bidirectional cell-tone <-> severity in {1, 2} invariant across all rendered port rows:
        for pr in meta["bundle_port_records"]:  # type: ignore[union-attr]
            sev = pr["severity"]
            tb_bits = pr["tone_bits"]
            self.assertEqual(sev in (1, 2), tb_bits > 0, pr)

        # Missing device `ib-sw03-missing` recorded in `unverified_devices` and `Record_Type` Attention CSV:
        unv_hosts = [u["hostname"] for u in meta["unverified_devices"]]  # type: ignore[union-attr]
        self.assertIn("ib-sw03-missing", unv_hosts)
        attn_csv = PAGE_MOD.export_link_attention_csv_text(meta)
        self.assertTrue(attn_csv.startswith("\ufeff"))
        parsed_attn = list(csv.DictReader(io.StringIO(attn_csv.lstrip("\ufeff"))))
        rec_types = {(r["Record_Type"], r["Hostname"], r["Interface"]) for r in parsed_attn}
        self.assertIn(("device_unverified", "ib-sw03-missing", "-"), rec_types)
        self.assertIn(("port_attention", "ib-sw01", "sw1p7"), rec_types)
        self.assertNotIn(("port_attention", "ib-sw01", "sw1p3"), rec_types)  # GOOD_UNUSED_DOWN excluded!

        # R25-04: 1 planned switch, 0 snapshots, 0 ports -> 0 port attention, 1 unverified device, 0 Good!
        with tempfile.TemporaryDirectory(prefix="wt25-1d-0snap-", dir=_temp_root_dir()) as td0, mock.patch.object(
            PAGE_MOD, "LOG_FILE", Path(td0) / "generate-monitor.log"
        ):
            _, _, _, _, snap_c, meta0 = PAGE_MOD._load_link_domain_section(
                Path(td0) / "empty-nvl-link",
                domain="nvl",
                log_tag="NVL",
                empty_dir_label="nvsw-link/",
                max_snaps=10,
                diff_hours=[1],
                watch_fields=PAGE_MOD.NVL_WATCH_FIELDS,
                show_transceiver_temp=False,
                expected_inventory_hosts=["nvl-planned-01"],
            )
            self.assertEqual(0, snap_c)
            assert meta0 is not None
            self.assertEqual(0, meta0["attention_port_count"])
            self.assertEqual(1, meta0["unverified_device_count"])
            self.assertEqual(0, meta0["good_device_count"])
            csv0 = list(csv.DictReader(io.StringIO(PAGE_MOD.export_link_attention_csv_text(meta0).lstrip("\ufeff"))))
            self.assertEqual(1, len(csv0))
            self.assertEqual("device_unverified", csv0[0]["Record_Type"])
            self.assertEqual("nvl-planned-01", csv0[0]["Hostname"])

    def test_validation_unconditional_default_collapse_across_0_1_999_1000_1001_rows(self) -> None:
        hdrs = ["ID", "SU/POD", "SrcDevice", "SrcPort", "DstDevice", "DstPort", "Source-Ref"]
        for count in (0, 1, 999, 1000, 1001):
            with self.subTest(matching_rows=count):
                topo = {
                    "path": None,
                    "source": "test.xlsx",
                    "generated": "2026-12-25 00:00",
                    "result": "PASS",
                    "counts": {"Matching": count, "Loose_Matching": count, "Miswired": 0, "Down": 0, "Undefined": 0},
                    "sections": [
                        {"label": "Matching", "sheet": "Matching_Links", "headers": hdrs, "rows": [[str(200000 + i), "SU1", "ib-s1", f"sw1p{i+1}", "ib-l1", "sw1p1", "IB!1"] for i in range(count)]},
                        {"label": "Loose_Matching", "sheet": "Loose_Matching_Links", "headers": ["ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort", "Actual_DstDevice", "Actual_DstPort", "Reason", "Source-Ref"], "rows": [[str(210000 + i), "SU1", "ib-s1", f"sw2p{i+1}", "gpu01", "mlx5_0", "scout", "1", "LOOSE", "IB!2"] for i in range(count)]},
                        {"label": "Miswired", "sheet": "Miswired_Links", "headers": hdrs, "rows": []},
                        {"label": "Down", "sheet": "Down_Links", "headers": hdrs, "rows": []},
                        {"label": "Undefined", "sheet": "Undefined_Links", "headers": hdrs, "rows": []},
                    ],
                }
                # Test with high static_row_cap so even 1001 rows emit category bars for collapse verification:
                tables_html, _ = dbs.render_unified_topology_tables(
                    topo,
                    "itop-topo",
                    network="ib",
                    row_env_fn=PAGE_MOD.topology_row_environment,
                    row_sort_key_fn=PAGE_MOD.air_first_row_key,
                    ascii_fn=PAGE_MOD._ascii_ui,
                    static_row_cap=5000,
                )
                if count > 0:
                    self.assertRegex(tables_html, r'<tr class="lst-cat topo-cat-row collapsed" data-category="matching"')
                    self.assertRegex(tables_html, r'<tr class="lst-cat topo-cat-row collapsed" data-category="loose_matching"')
                    self.assertRegex(tables_html, r'<tr class="lst-cat topo-cat-row" data-category="miswired"')
                    self.assertRegex(tables_html, r'<tr class="lst-cat topo-cat-row" data-category="down"')


class VerifiedSha256CacheInvalidationTests(unittest.TestCase):
    """Verify L1/L2 `content_sha256` caching & invalidation under same-name/same-size/same-mtime replacements."""

    @staticmethod
    def _overwrite_preserving_size_and_mtime(path: Path, old_sub: bytes, new_sub: bytes) -> None:
        assert len(old_sub) == len(new_sub), "replacement must preserve exact byte size"
        st = path.stat()
        raw = path.read_bytes()
        assert old_sub in raw, f"{old_sub!r} not found in {path}"
        updated = raw.replace(old_sub, new_sub, 1)
        assert len(updated) == len(raw)
        path.write_bytes(updated)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        st_after = path.stat()
        assert st_after.st_size == st.st_size and st_after.st_mtime_ns == st.st_mtime_ns

    def test_same_size_same_mtime_content_changes_and_state_inputs_invalidate_l1_l2_caches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt25-1d-cache-", dir=_temp_root_dir()) as td:
            _http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td), project_name="cache-proj")
            staged_page = _load_script_module("wt25_1d_cache_page", mon_dir / "generate-monitor-html.py")

            # 1) Cold generation populates L1/L2 `.html-cache` (`0700` dir):
            staged_page.main("all", convert_p2p=False)
            cache_dir = proj_dir / "99-output-monitor/.html-cache/all"
            self.assertTrue(cache_dir.is_dir())
            self.assertEqual(0o700, cache_dir.stat().st_mode & 0o777)
            sum1 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))

            # 2) Unchanged warm run hits all 9 domain L2 caches & keeps identical domain `content_sha256`s:
            staged_page.main("all", convert_p2p=False)
            sum2 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            for dom in dbs.CANONICAL_DOMAINS:
                self.assertEqual(sum1["domains"][dom]["content_sha256"], sum2["domains"][dom]["content_sha256"], dom)
            log_txt = (mon_dir / "generate-monitor.log").read_text(encoding="utf-8")
            self.assertIn("cache_hits=ztp,bringup,switch_status,spx,ibl,nvl,spx_link,eth_val,ib_val,spx_val,topology", log_txt)

            # 3) Overwrite IB Link CSV with SAME filename, SAME byte size, and SAME `st_mtime_ns` (`up` -> `dn`? Use `1E-254` -> `9E-012` same 6 bytes!):
            ib_csv = proj_dir / "99-output-monitor/infiniband/ib-link/20261225-0100.csv"
            self._overwrite_preserving_size_and_mtime(ib_csv, b"1E-254", b"9E-012")
            staged_page.main("all", convert_p2p=False)
            sum3 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertNotEqual(sum2["domains"]["ibl"]["content_sha256"], sum3["domains"]["ibl"]["content_sha256"])
            self.assertEqual(1, sum3["domains"]["ibl"]["attention"])
            # Unrelated SPX link bundle hash stayed identical!
            self.assertEqual(sum2["domains"]["spx"]["content_sha256"], sum3["domains"]["spx"]["content_sha256"])

            # 4) Single IB GUID edit in `04-host-interfaces.csv` (same size & mtime) invalidates validation lineage:
            host_if_csv = proj_dir / "04-host-interfaces.csv"
            self._overwrite_preserving_size_and_mtime(host_if_csv, b"0x0002c90300aabb01", b"0x0002c90300aabb99")
            staged_page.main("all", convert_p2p=False)
            sum4 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertNotEqual(
                sum3["state_inputs"]["topology_plan"]["snapshot_sha256"],
                sum4["state_inputs"]["topology_plan"]["snapshot_sha256"],
            )
            self.assertNotEqual(sum3["content_sha256"], sum4["content_sha256"])

            # 5) Invalid `ber-threshold` in `01-global.yaml` populates `summary.config_warnings` & `#monitor-config-warnings`:
            (proj_dir / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    timezone: UTC\n  switch:\n    ber-threshold: INVALID_BER_CFG\n",
                encoding="utf-8",
            )
            staged_page.main("all", convert_p2p=False)
            sum5 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(1, len(sum5["config_warnings"]))
            self.assertIn("INVALID_BER_CFG", sum5["config_warnings"][0]["raw_value"])
            html5 = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            self.assertIn('id="monitor-config-warnings"', html5)


class ApacheBoundaryAndGenerationParityTests(unittest.TestCase):
    """Verify Apache `/monitor/data/` regex, `01-a-setup / 02-unsetup` `activation_epoch`, `http-doctor` & `tar-for-download`."""

    def test_apache_boundary_allows_only_summary_and_sha16_bins_and_blocks_private_state(self) -> None:
        uri_re = re.compile(apache_boundary.MONITOR_DATA_URI_REGEX)
        for allowed_uri in (
            "/monitor/data/summary.json",
            "/monitor/data/nvl-9f84c210e3b48172.bin",
            "/monitor/data/switch_status-0123456789abcdef.bin",
            "/monitor/data/eth_val-abcdef0123456789.bin",
        ):
            self.assertIsNotNone(uri_re.fullmatch(allowed_uri), allowed_uri)

        for blocked_uri in (
            "/monitor/data/",
            "/monitor/data/summary.json.tmp",
            "/monitor/data/.summary.json.tmp",
            "/monitor/data/nvl-9f84c210.bin",
            "/monitor/data/NVL-9f84c210e3b48172.bin",
            "/monitor/data/../../etc/passwd",
            "/monitor/.summary-publish.lock",
            "/monitor/.publish-journal.json",
            "/monitor/.bundle-generations.json",
        ):
            self.assertIsNone(uri_re.fullmatch(blocked_uri), blocked_uri)

        conf = apache_boundary.render_apache_public_boundary("/opt/http-v3.1")
        self.assertIn('AliasMatch "^/monitor/data/(summary\\.json|[a-z0-9_]+-[0-9a-f]{16}\\.bin)$"', conf)
        self.assertIn('\\.summary-publish\\.lock|\\.publish-journal\\.json|\\.bundle-generations\\.json', conf)
        self.assertIn('Require expr "%{REQUEST_METHOD} in { \'GET\', \'HEAD\' }"', conf)

    def test_setup_unsetup_activation_epoch_progression_and_doctor_tar_parity_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt25-1d-epoch-", dir=_temp_root_dir()) as td:
            http_root, mon_dir, proj_a = _setup_full_9domain_workspace(Path(td), project_name="proj-alpha")
            proj_b = http_root / "DAY0-Prepare/proj-beta"
            proj_b.mkdir(parents=True)

            # 1) `01-a-setup._advance_monitor_publication_identity` initializes epoch=1 for proj-alpha:
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(proj_a))
            id1 = dbs.read_active_identity(mon_dir)
            assert id1 is not None
            self.assertEqual(("proj-alpha", "prod", 1, "active"), (id1.project, id1.scope, id1.activation_epoch, id1.state))

            # Generate full 9-domain bundles for proj-alpha at epoch=1:
            staged_page = _load_script_module("wt25_1d_ep_page", mon_dir / "generate-monitor-html.py")
            staged_page.main("prod", convert_p2p=False)
            bins_epoch1 = sorted(p.name for p in (mon_dir / "data").glob("*.bin"))
            self.assertGreaterEqual(len(bins_epoch1), 6)

            # `http-doctor._inspect_monitor_bundle_parity` is 100% read-only & reports OK:
            snap_before_doc = {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()}
            doc_ok = HTTP_DOCTOR._inspect_monitor_bundle_parity(http_root)
            snap_after_doc = {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()}
            self.assertEqual(snap_before_doc, snap_after_doc)
            self.assertEqual("OK", doc_ok["status"])
            self.assertEqual("synced", doc_ok["parity_state"])

            # `tar-for-download._collect_runtime_tree_files` collects `summary.json`, `monitor.html` & all `.bin`s cleanly:
            notes: dict[str, list[dict[str, str]]] = {"unreadable_paths": [], "skipped_special": []}
            collected = dict((arc, data) for arc, data, _m in TAR_DOWNLOAD._collect_runtime_tree_files(http_root, notes))
            self.assertIn("runtime-tree/monitor/data/summary.json", collected)
            self.assertIn("runtime-tree/monitor/monitor.html", collected)
            for bname in bins_epoch1:
                self.assertIn(f"runtime-tree/monitor/data/{bname}", collected)

            # Corrupt `bundle_generation_id` in `monitor.html` -> both `http-doctor` and `tar-for-download` fail closed!
            orig_html = (mon_dir / "monitor.html").read_bytes()
            tampered_html = orig_html.replace(b'content="00000001-', b'content="00000001-99999999-', 1)
            (mon_dir / "monitor.html").write_bytes(tampered_html)
            doc_bad = HTTP_DOCTOR._inspect_monitor_bundle_parity(http_root)
            self.assertEqual("ERROR", doc_bad["status"])
            self.assertEqual("generation_mismatch", doc_bad["parity_state"])
            self.assertIn("generate-monitor-html.py --no-p2p-convert", str(doc_bad["recovery_command"]))
            with self.assertRaisesRegex(ValueError, "校验未通过|不一致"):
                TAR_DOWNLOAD._collect_runtime_tree_files(http_root, notes)
            (mon_dir / "monitor.html").write_bytes(orig_html)

            # 2) Switch to `proj-beta` via `01-a-setup` -> advances `activation_epoch` to 2 & purges old `proj-alpha` `.bin`s!
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(proj_b))
            id2 = dbs.read_active_identity(mon_dir)
            assert id2 is not None
            self.assertEqual(("proj-beta", "prod", 2, "active"), (id2.project, id2.scope, id2.activation_epoch, id2.state))
            self.assertEqual([], list((mon_dir / "data").glob("*.bin")))

            # Late stale task bound to `id1` (`proj-alpha`, epoch=1) writes ZERO bytes!
            snap_ep2 = {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()}
            late = dbs.publish_domain_updates_locked(
                mon_dir,
                project_dir=proj_a,
                bound_identity=id1,
                owned_sources={"link": {"attempt_seq": 9, "published_seq": 9, "effective_observed_seq": 9, "status": "ok"}},
            )
            self.assertEqual("discarded_inactive_identity", late.outcome)
            self.assertEqual(snap_ep2, {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()})

            # 3) `02-unsetup._unbind_monitor_publication_identity` advances `activation_epoch` to 3 with `state="unbound"`:
            with mock.patch.multiple(UNSETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False):
                UNSETUP_MOD._unbind_monitor_publication_identity(None)
            id3 = dbs.read_active_identity(mon_dir)
            assert id3 is not None
            self.assertEqual((None, None, 3, "unbound"), (id3.project, id3.scope, id3.activation_epoch, id3.state))
            sum_unbound = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual("unbound", sum_unbound["state"])
            for dom in dbs.CANONICAL_DOMAINS:
                self.assertEqual("not_applicable", sum_unbound["domains"][dom]["state"])


class CodexR27R28WorkflowRegressionTests(unittest.TestCase):
    """End-to-end workflow regression tests for all 6 Codex R27/R28 data & cache defects."""

    def test_r28_p0_1_and_3a_3b_3c_multi_csv_missing_sw08_594_unique_devices_and_cross_tab_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="r28-p0-1-594-", dir=_temp_root_dir()) as td:
            _http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td), project_name="sharon-r28")
            out_mon = proj_dir / "99-output-monitor"
            p2p_out = proj_dir / "99-output-p2p"

            # Inventory: 153 non-link ETH + 1 SPX + 2 UFM + 1 IB + 594 planned NVLink switches:
            inv_lines = ["hostname,type,eth0_ip,eth0_mac,template"]
            for i in range(1, 154):
                inv_lines.append(f"oob-eth-{i:03d},eth,10.1.0.{i},,oob")
            inv_lines.append("spx-leaf01,eth_spx,10.1.1.1,aa:bb:cc:00:00:02,spx")
            inv_lines.append("ufm-srv01,server_ufm,10.1.2.1,,")
            inv_lines.append("ufm-srv02,server_ufm,10.1.2.2,,")
            inv_lines.append("ib-spine01,ib,10.1.3.1,aa:bb:cc:00:00:21,ib")
            for i in range(1, 595):
                inv_lines.append(f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d},nvl,10.10.{i // 250}.{i % 250 + 1},,nvl")
            (proj_dir / "02-devices_config.csv").write_text("\n".join(inv_lines) + "\n", encoding="utf-8")

            sep = "#" * 52
            ok_info = (
                f"Switch Type: ETH (SN5600)\nCollect Time: 2026-12-25 08:21:00\n"
                f"\n{sep}\n# Execute Command: nv show platform\n{sep}\nsystem-type  SN5600\n"
                f"\n{sep}\n# Execute Command: nv show system health\n{sep}\nstatus  OK\n"
                f"\n{sep}\n# Execute Command: uptime -p\n{sep}\nup 10 days, 1 hour\n"
            )
            # ETH: `oob-eth-153` was online in 07:23 tar, then missing in subset 08:21 tar (`planned_devices=["oob-eth-153"]`) -> confirmed `Offline`!
            eth_members_0723 = {f"oob-eth-{i:03d}.info": ok_info for i in range(1, 154)}
            eth_members_0723["spx-leaf01.info"] = ok_info
            _write_tar_gz(out_mon / "ethernet/eth-info/20261225-0723-prod.tar.gz", eth_members_0723)
            _write_tar_gz(
                out_mon / "ethernet/eth-info/20261225-0821-prod.tar.gz",
                {
                    "collection.json": json.dumps({
                        "environment": "prod", "subset": True,
                        "planned_devices": ["oob-eth-153"],
                        "failed_devices": [{"hostname": "oob-eth-153", "reason": "SSH timeout"}],
                    }),
                },
            )
            _write_tar_gz(
                out_mon / "infiniband/ufm-info/20261225-0821.tar.gz",
                {
                    "ufm-srv01.info": f"Hostname: ufm-srv01\n{sep}\n# Execute Command: ufmstatus\n{sep}\nufm_health is running\n",
                    "ufm-srv02.info": f"Hostname: ufm-srv02\n{sep}\n# Execute Command: ufmstatus\n{sep}\nufm_health is running\n",
                },
            )
            # NVLink `.info` archive has ONLY 304 switches -> 290 switches are never-collected `MISSING`!
            _write_tar_gz(
                out_mon / "nvlink/nvsw-info/20261225-0821.tar.gz",
                {f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d}.info": ok_info.replace("ETH", "NVLINK") for i in range(1, 305)},
            )

            # Remove baseline 0100.csv and write `05:53`, `07:23` (304 switches; `sw008` has 144 ports, others 4 ports = 1,356 ports)
            # and latest `08:21` (303 switches; `sw008` missing -> 1,212 valid ports, ZERO fake red ports!):
            (out_mon / "nvlink/nvsw-link/20261225-0100.csv").unlink()
            nvl_hdr = "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State"
            rows_hist = [nvl_hdr]
            rows_0821 = [nvl_hdr]
            for i in range(1, 305):
                hn = f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d}"
                p_total = 144 if i == 8 else 4
                for p in range(1, p_total + 1):
                    rows_hist.append(f"{hn},acp{p},1.5E-254,0,0,0,up")
                    if i != 8:
                        err_now = "3" if (i == 1 and p == 1) else "0"  # Alive counter delta from history still works!
                        rows_0821.append(f"{hn},acp{p},1.5E-254,{err_now},0,0,up")
            for snap_name in ("20261225-0553.csv", "20261225-0723.csv"):
                (out_mon / "nvlink/nvsw-link" / snap_name).write_text("\n".join(rows_hist) + "\n", encoding="utf-8")
            (out_mon / "nvlink/nvsw-link/20261225-0821.csv").write_text("\n".join(rows_0821) + "\n", encoding="utf-8")

            # ETH validation workbook: 30 `MISSING_INTERFACE` rows + 5 confirmed `DOWN` rows:
            eth_hdrs = [
                "ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
                "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
                "A Remote Host", "A Remote Port", "B Oper", "B Remote Host", "B Remote Port",
                "Detail", "Fix_Group", "Suggested_Action", "Source Ref",
            ]
            eth_down_rows = [eth_hdrs]
            for k in range(1, 31):
                eth_down_rows.append([str(300000 + k), "SU1", "SW-HOST", "MISSING_INTERFACE", "oob-eth-001", f"swp{k}", "-", f"srv-{k:02d}", "", "eth0", "", "", "", "", "", "MISSING_INTERFACE", "", "", f"DOT:{k}"])
            for k in range(1, 6):
                eth_down_rows.append([str(310000 + k), "SU1", "SW-HOST", "DOWN", "oob-eth-002", f"swp{k}", "down", f"srv-dn-{k:02d}", "", "eth0", "", "", "", "", "", "CONFIRMED_DOWN", "", "Check cable", f"DOT:D{k}"])
            _write_minimal_xlsx(
                p2p_out / "20261225-0821-prod-ethernet-topology-validation.xlsx",
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"], ["Generated UTC", "2026-12-25 08:21:00"]]),
                    ("Matching_Links", [eth_hdrs]),
                    ("Loose_Matching_Links", [eth_hdrs]),
                    ("Miswired_Links", [eth_hdrs]),
                    ("Down_Links", eth_down_rows),
                    ("Undefined_Links", [["ID", "SU/POD", "Device", "Interface"]]),
                ],
            )

            staged_page = _load_script_module("r28_p0_1_page", mon_dir / "generate-monitor-html.py")
            staged_page.main("prod", convert_p2p=False)

            sum_doc = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            nvl_bundle = dbs.decode_mdb1_bundle((mon_dir / sum_doc["domains"]["nvl"]["bundle"]).read_bytes())
            sw_bundle = dbs.decode_mdb1_bundle((mon_dir / sum_doc["domains"]["switch_status"]["bundle"]).read_bytes())
            eth_val_bundle = dbs.decode_mdb1_bundle((mon_dir / sum_doc["domains"]["eth_val"]["bundle"]).read_bytes())

            # 1) Codex R28 P0 #1: Exact 594 NVLink devices (NEVER 595!), `sw008` appears ONCE as zero-port UNVERIFIED,
            #    exact 1,212 ports from `08:21` (ZERO fake 144 red `DOWN` ports!), while `sw001:acp1` counter delta `+3` works!
            nvl_strs = nvl_bundle["strings"]
            nvl_hosts = [nvl_strs[i] for i in nvl_bundle["devices"]["hostname_s"]]
            self.assertEqual(594, nvl_bundle["devices"]["count"])
            self.assertEqual(594, len(set(nvl_hosts)))
            self.assertEqual(1, nvl_hosts.count("nvl-r01rack01-sw008"))
            self.assertEqual(1212, nvl_bundle["ports"]["count"])
            self.assertEqual(0, nvl_bundle["summary"]["problem_ports"])
            self.assertEqual(1, nvl_bundle["summary"]["warning_ports"])  # Only sw001:acp1 (+3 err delta)!
            self.assertEqual(291, sum_doc["domains"]["nvl"]["unverified"])  # 290 never-seen + 1 missing sw008
            sw008_idx = nvl_hosts.index("nvl-r01rack01-sw008")
            self.assertEqual("due_but_missing", nvl_strs[nvl_bundle["devices"]["disposition_s"][sw008_idx]])
            self.assertEqual(0, nvl_bundle["devices"]["port_count"][sw008_idx])
            self.assertEqual(hc.SEVERITY_UNVERIFIED, nvl_bundle["devices"]["verdict"][sw008_idx])

            # Direct `build_link_content` + `Attention CSV` check on `05:53, 07:23, 08:21`:
            _, _, nvl_stats_direct, _, _, nvl_meta_direct = staged_page._load_link_domain_section(
                out_mon / "nvlink/nvsw-link",
                domain="nvl", log_tag="NVL-DIRECT", empty_dir_label="nvsw-link/",
                max_snaps=10, diff_hours=[1, 4], watch_fields=staged_page.NVL_WATCH_FIELDS,
                show_transceiver_temp=False,
                expected_inventory_hosts=[f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d}" for i in range(1, 595)],
            )
            self.assertEqual(144, nvl_stats_direct["removed"])
            assert nvl_meta_direct is not None
            attn_rows_nvl = list(csv.DictReader(io.StringIO(staged_page.export_link_attention_csv_text(nvl_meta_direct).lstrip("\ufeff"))))
            sw008_attn = [r for r in attn_rows_nvl if r["Hostname"] == "nvl-r01rack01-sw008"]
            self.assertEqual(1, len(sw008_attn))
            self.assertEqual(("device_unverified", "-"), (sw008_attn[0]["Record_Type"], sw008_attn[0]["Interface"]))

            # 2) Codex R28 P1 #3a: All 290 never-collected `MISSING` NVLink switches in `switch_status` have `verdict == 3` (`P1`),
            #    while confirmed `Offline` `oob-eth-153` has `verdict == 2` (`P2 Problem`)!
            sw_strs = sw_bundle["strings"]
            sw_verdict_by_host = {
                sw_strs[h_i]: (v, sw_strs[r_i])
                for h_i, v, r_i in zip(sw_bundle["devices"]["hostname_s"], sw_bundle["devices"]["verdict"], sw_bundle["devices"]["priority_rule_s"])
            }
            for i in range(305, 595):
                hn_miss = f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d}"
                self.assertEqual((hc.SEVERITY_UNVERIFIED, "P1"), sw_verdict_by_host[hn_miss], hn_miss)
            self.assertEqual((hc.SEVERITY_PROBLEM, "P2"), sw_verdict_by_host["oob-eth-153"])

            # 3) Codex R28 P1 #3b: `switch_status.summary.measured_ports` == exact `spx(1) + ibl(1) + nvl(1212) == 1214` (ZERO +155 inflation!):
            self.assertEqual(1 + 1 + 1212, sw_bundle["summary"]["measured_ports"])

            # 4) Codex R28 P1 #3c: ETH validation `30` `MISSING_INTERFACE` rows -> `severity == 3`, `5` `DOWN` rows -> `severity == 2`:
            eth_sevs = eth_val_bundle["rows"]["severity"]
            self.assertEqual(30, sum(1 for s in eth_sevs if s == hc.SEVERITY_UNVERIFIED))
            self.assertEqual(5, sum(1 for s in eth_sevs if s == hc.SEVERITY_PROBLEM))

            # 5) Codex R27 §4.3: Offline partial NVLink -> `last_success_at is None`, `observed_at == "2026-12-25 08:21:00"`:
            self.assertEqual("2026-12-25 08:21:00", sum_doc["domains"]["nvl"]["observed_at"])
            self.assertIsNone(sum_doc["sources"]["link"]["last_success_at"])

    def test_r28_p0_2_cvt_dot_plan_toggle_100pct_cold_equivalence_and_mdb1_cache_short_circuit(self) -> None:
        from ztp.tools import ib_topology_provenance as ib_prov

        with tempfile.TemporaryDirectory(prefix="r28-p0-2-plan-", dir=_temp_root_dir()) as td:
            http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td), project_name="plan-toggle")
            out_mon = proj_dir / "99-output-monitor"
            p2p_out = proj_dir / "99-output-p2p"

            # Activate project pointer so `load_planned_ports` verifies symlinked `99-output-p2p` & `p2p.xlsx` natively:
            (http_root / "DAY0-Prepare/activate-project").symlink_to("plan-toggle")
            (http_root / "ethernet/monitor").mkdir(parents=True, exist_ok=True)

            # IB Link CSV: `sw1p1` up (planned), `sw1p2` down (unplanned -> DOWN without CVT, GOOD_UNUSED_DOWN with CVT),
            #              `sw1p3` up (unplanned -> GOOD_UP without CVT, REASON_UNPLANNED_UP with CVT)
            (out_mon / "infiniband/ib-link/20261225-0100.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
                "ib-spine01,sw1p1,1E-254,0,0,0,0,up\n"
                "ib-spine01,sw1p2,1E-254,0,0,0,0,down\n"
                "ib-spine01,sw1p3,1E-254,0,0,0,0,up\n",
                encoding="utf-8",
            )
            # SPX Link CSV: `swp1s0` up (planned), `swp2s0` down (unplanned), `swp3s0` up (unplanned)
            (out_mon / "ethernet/eth_spx-link/20261225-0100.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                "spx-leaf01,swp1s0,1E-254,0,0,2026-12-25,01:00:00,0,0,0,up,gpu-node01,eth0\n"
                "spx-leaf01,swp2s0,1E-254,0,0,2026-12-25,01:00:00,0,0,0,down,gpu-node01,eth1\n"
                "spx-leaf01,swp3s0,1E-254,0,0,2026-12-25,01:00:00,0,0,0,up,gpu-node01,eth2\n",
                encoding="utf-8",
            )

            staged_page = _load_script_module("r28_p0_2_page", mon_dir / "generate-monitor-html.py")
            staged_page.P2P_INPUT_LINK = proj_dir / "p2p.xlsx"
            staged_page.HTTP_ROOT = http_root

            def _snapshot_domains() -> dict[str, dict[str, object]]:
                sdoc = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
                return {
                    dom: dbs.decode_mdb1_bundle((mon_dir / sdoc["domains"][dom]["bundle"]).read_bytes())
                    for dom in ("ibl", "spx", "switch_status")
                }

            def _install_cvt_and_dot_plans() -> tuple[Path, Path]:
                p2p_book = proj_dir / "p2p.xlsx"
                _write_minimal_xlsx(p2p_book, [("Summary", [["A", "B"]])])
                rules_dir = proj_dir / "p2p-rules"
                rules_dir.mkdir(exist_ok=True)
                inv_rule = rules_dir / "01-inventory.log"
                pm_rule = rules_dir / "02-port-mapping.log"
                sp_rule = rules_dir / "03-splitter.csv"
                conv_py = rules_dir / "converter.py"
                tr_py = rules_dir / "topology_rules.py"
                cvt_tpl = rules_dir / "cvt_template.xlsx"
                inv_rule.write_text("[Eth-SW]\nspx-*\n", encoding="utf-8")
                pm_rule.write_text("# port map\n", encoding="utf-8")
                sp_rule.write_text("model,ports\n", encoding="utf-8")
                conv_py.write_text("# conv\n", encoding="utf-8")
                tr_py.write_text("# rules\n", encoding="utf-8")
                _write_minimal_xlsx(cvt_tpl, [("Links", [["Protocol"]])])

                cvt_file = p2p_out / "p2p-cvt.xlsx"
                _write_minimal_xlsx(
                    cvt_file,
                    [(
                        "Links",
                        [
                            ["Protocol", "SrcDevice", "SrcPort", "C3", "C4", "C5", "DstDevice", "DstPort"],
                            ["IB", "ib-spine01", "sw1p1", "", "", "", "gpu-node01", "mlx5_0"],
                        ],
                    )],
                )
                ib_prov.write_cvt_provenance(
                    cvt_file,
                    {
                        "p2p": p2p_book, "inventory": inv_rule, "port_map": pm_rule,
                        "splitter": sp_rule, "converter": conv_py, "topology_rules": tr_py,
                        "cvt_template": cvt_tpl,
                    },
                    fresh=True,
                )

                dot_file = p2p_out / "p2p-lldpq.dot"
                dot_file.write_text('"spx-leaf01":"swp1s0" -- "gpu-node01":"eth0"\n', encoding="utf-8")
                (p2p_out / "p2p-splitter-profiles.json").write_text(
                    json.dumps({
                        "schema_version": 1,
                        "source_workbook": "p2p.xlsx",
                        "profiles": [],
                        "lldpq_sha256": hashlib.sha256(dot_file.read_bytes()).hexdigest(),
                        "workbook_sha256": hashlib.sha256(p2p_book.read_bytes()).hexdigest(),
                        "inventory_sha256": hashlib.sha256(inv_rule.read_bytes()).hexdigest(),
                        "port_mapping_sha256": hashlib.sha256(pm_rule.read_bytes()).hexdigest(),
                    }),
                    encoding="utf-8",
                )
                return cvt_file, dot_file

            # Phase A (No CVT/DOT plan): cold run -> `sw1p2` & `swp2s0` are red DOWN (severity=2), `sw1p3` & `swp3s0` are GOOD_UP (severity=0)
            staged_page.main("prod", convert_p2p=False)
            no_plan_cold = _snapshot_domains()
            self.assertEqual([0, 2, 0], no_plan_cold["ibl"]["ports"]["severity"])
            self.assertEqual([0, 2, 0], no_plan_cold["spx"]["ports"]["severity"])
            sum_phase_a = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(1, sum_phase_a["sources"]["link"]["attempt_seq"])

            # Verify TRUE L1/L2 MDB1 short-circuit on warm unchanged run: zero calls to `build_link_content` or `encode_mdb1_bundle`!
            with (
                mock.patch.object(staged_page, "build_link_content", wraps=staged_page.build_link_content) as spy_build_link,
                mock.patch.object(dbs, "encode_mdb1_bundle", wraps=dbs.encode_mdb1_bundle) as spy_encode_mdb1,
            ):
                staged_page.main("prod", convert_p2p=False)
                self.assertEqual(0, spy_build_link.call_count, "warm L2 link cache hit must short-circuit before build_link_content")
                self.assertEqual(0, spy_encode_mdb1.call_count, "warm L2 domain hit must reuse pre-encoded MDB1 without recompressing")
            log_text = (mon_dir / "generate-monitor.log").read_text(encoding="utf-8")
            self.assertRegex(log_text, r"lock_wait=\d+ms lock_hold=\d+ms publish_total=\d+ms")

            # Phase B (Restore CVT + DOT plans WITHOUT changing Link CSVs):
            # Warm cache MUST invalidate `ibl`, `spx`, and `switch_status` and match a fresh cacheless cold run 100%!
            cvt_path, dot_path = _install_cvt_and_dot_plans()
            staged_page.main("prod", convert_p2p=False)
            with_plan_warm = _snapshot_domains()
            # With plan: `sw1p2`/`swp2s0` (Unused+down) -> GOOD_UNUSED_DOWN (0); `sw1p3`/`swp3s0` (Unused+up) -> REASON_UNPLANNED_UP (1)!
            self.assertEqual([0, 0, 1], with_plan_warm["ibl"]["ports"]["severity"])
            self.assertEqual([0, 0, 1], with_plan_warm["spx"]["ports"]["severity"])
            sum_phase_b = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            # Underlying Link CSVs did NOT run a new collection round -> `attempt_seq` stays 1!
            self.assertEqual(1, sum_phase_b["sources"]["link"]["attempt_seq"])

            # Compare `with_plan_warm` against a brand-new cold cacheless build:
            shutil.rmtree(out_mon / ".html-cache", ignore_errors=True)
            staged_page.main("prod", convert_p2p=False)
            with_plan_cold = _snapshot_domains()
            self.assertEqual(with_plan_cold, with_plan_warm)

            # Phase C (Remove CVT + DOT plans again while `.html-cache` is warm):
            # Warm cache MUST revert 100% port-for-port to `no_plan_cold`!
            cvt_path.unlink()
            dot_path.unlink()
            staged_page.main("prod", convert_p2p=False)
            removed_plan_warm = _snapshot_domains()
            self.assertEqual(no_plan_cold, removed_plan_warm)

            # Verify every single Link cache dependency input produces a distinct deterministic digest:
            base_kw = dict(
                domain="ibl", scope="prod", snapshot_lineage_sha256="1" * 64,
                diff_hours=[1, 4], watch_fields=["Effective-Error"], show_transceiver_temp=True,
                planned_port_map=None, expected_inventory_hosts=["ib-spine01"],
                transceiver_temps={"ib-spine01": {"sw1p1": (42.0, 75.0)}},
                transceiver_signals={"ib-spine01": {"sw1p1": {"present": True}}},
                unhealthy_ports_by_host={}, switch_uptimes={"ib-spine01": "5d"}, ber_threshold="1.5E-12",
            )
            base_dig, base_av, _ = dbs.compute_link_dependency_digest(**base_kw)  # type: ignore[arg-type]
            self.assertFalse(base_av)
            # A warm section can contain rendered cells as well as raw port data.
            with mock.patch.object(dbs, "LINK_RENDER_VERSION", dbs.LINK_RENDER_VERSION + 1):
                updated_html, _, _ = dbs.compute_link_dependency_digest(**base_kw)  # type: ignore[arg-type]
            self.assertNotEqual(base_dig, updated_html)
            for mut_name, mut_override in (
                ("empty_plan_avail_true", {"planned_port_map": {}}),
                ("active_plan", {"planned_port_map": {"ib-spine01": {"sw1p1"}}}),
                ("expected_inventory", {"expected_inventory_hosts": ["ib-spine01", "ib-spine02"]}),
                ("transceiver_temps", {"transceiver_temps": {"ib-spine01": {"sw1p1": (78.0, 75.0)}}}),
                ("transceiver_signals", {"transceiver_signals": {"ib-spine01": {"sw1p1": {"present": False}}}}),
                ("unhealthy_ports", {"unhealthy_ports_by_host": {"ib-spine01": {"sw1p1": {"has_self": True}}}}),
                ("switch_uptimes", {"switch_uptimes": {"ib-spine01": "10m"}}),
                ("ber_threshold", {"ber_threshold": "1E-10"}),
            ):
                with self.subTest(dep_mutation=mut_name):
                    m_dig, _, _ = dbs.compute_link_dependency_digest(**{**base_kw, **mut_override})  # type: ignore[arg-type]
                    self.assertNotEqual(base_dig, m_dig, mut_name)

    def test_r29_02_static_switch_status_verdict_matches_device_rollup_and_dual_env_same_hostname(self) -> None:
        """Codex R29 `29-02`: static `tr.lst-row` `data-verdict` & `data-is-good` match `switch_status` bundle 100%."""
        with tempfile.TemporaryDirectory(prefix="r29-02-parity-", dir=_temp_root_dir()) as td:
            _http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td), project_name="r29-proj")
            out_mon = proj_dir / "99-output-monitor"
            (proj_dir / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac,template\n"
                "air-leaf01,air,10.0.0.11,aa:bb:cc:00:01:01,oob-leaf\n"
                "mgmt-leaf001,eth_spx,10.0.1.12,aa:bb:cc:00:01:03,spx-leaf\n"
                "oob-good01,eth,10.0.1.13,aa:bb:cc:00:01:04,oob-leaf\n"
                "ib-leaf01,ib,10.0.2.11,aa:bb:cc:00:02:01,ib-leaf\n"
                "nvlsw-r01rack01-sw01,nvl,10.0.3.11,,nvl\n",
                encoding="utf-8",
            )
            sep = "#" * 52
            ok_info = (
                f"Switch Type: ETH (SN5600)\nCollect Time: 2026-12-27 09:00:00\n"
                f"\n{sep}\n# Execute Command: nv show platform\n{sep}\nsystem-type  SN5600\n"
                f"\n{sep}\n# Execute Command: nv show system health\n{sep}\nstatus  OK\n"
            )
            _write_tar_gz(out_mon / "ethernet/eth-info/20261227-0900-air.tar.gz", {"air-leaf01.info": ok_info})
            _write_tar_gz(
                out_mon / "ethernet/eth-info/20261227-0900-prod.tar.gz",
                {"mgmt-leaf001.info": ok_info, "oob-good01.info": ok_info},
            )
            _write_tar_gz(out_mon / "infiniband/ib-info/20261227-0900.tar.gz", {"ib-leaf01.info": ok_info.replace("ETH", "IB")})
            (out_mon / "ethernet/eth_spx-link/20261225-0100.csv").unlink()
            (out_mon / "infiniband/ib-link/20261225-0100.csv").unlink()
            # Production `mgmt-leaf001` has a DOWN SPX link port. Device columns remain OK.
            # `ib-leaf01` has no link ports but a complete device sample.
            # `nvlsw-r01rack01-sw01` is MISSING -> Unverified (verdict=3, is_good=0);
            # `air-leaf01` & `oob-good01` are ordinary non-link Good switches -> Good (verdict=0, is_good=1)!
            (out_mon / "ethernet/eth_spx-link/20261227-0900.csv").write_text(
                "Hostname,Interface,Oper-Status,Effective-BER,Effective-Error,Carrier-Transitions\n"
                "mgmt-leaf001,swp1,down,1.5E-254,0,0\n",
                encoding="utf-8",
            )
            staged_page = _load_script_module("r29_02_page", mon_dir / "generate-monitor-html.py")
            staged_page.main("all", convert_p2p=False)

            html_txt = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            trs = re.findall(r'<tr class="lst-row[^"]*" ([^>]+)>', html_txt)
            by_env_host: dict[tuple[str, str], dict[str, str]] = {}
            for attr_s in trs:
                at = dict(re.findall(r'([a-z-]+)="([^"]*)"', attr_s))
                by_env_host[(at.get("data-env", ""), at.get("data-hostname", ""))] = at

            self.assertEqual(("0", "1"), (by_env_host[("air", "air-leaf01")]["data-verdict"], by_env_host[("air", "air-leaf01")]["data-is-good"]))
            self.assertEqual(("0", "1"), (by_env_host[("production", "mgmt-leaf001")]["data-verdict"], by_env_host[("production", "mgmt-leaf001")]["data-is-good"]))
            self.assertEqual(("0", "1"), (by_env_host[("production", "oob-good01")]["data-verdict"], by_env_host[("production", "oob-good01")]["data-is-good"]))
            self.assertEqual(("0", "1"), (by_env_host[("production", "ib-leaf01")]["data-verdict"], by_env_host[("production", "ib-leaf01")]["data-is-good"]))
            self.assertEqual(("3", "0"), (by_env_host[("production", "nvlsw-r01rack01-sw01")]["data-verdict"], by_env_host[("production", "nvlsw-r01rack01-sw01")]["data-is-good"]))

            # Also verify dual-environment same-hostname (`dup-sw01` in both `air` and `production`) keeps independent DeviceRollup verdicts:
            sw_air = dict(staged_page.parse_info_file("dup-sw01", ok_info, family="ETH"), sw_type="ETH", csv_type="air", environment="air", template="oob-leaf")
            sw_prod = dict(staged_page.parse_info_file("dup-sw01", ok_info, family="ETH"), sw_type="ETH", csv_type="eth_spx", environment="production", template="spx-leaf")
            sw_prod["ntp_sync"] = False  # Only the production device has a column warning.
            dup_ldr = hc.rollup_device_health(
                hostname="dup-sw01", disposition="ok", dev_qual_bits=0, link_applicable=True,
                online=True, raw_health="OK", measured_ports=4, problem_ports=1, warning_ports=0, good_up_ports=3,
            )
            empty_st = {"changed": 0, "new": 0, "removed": 0, "same": 0}
            empty_tp = {"path": None, "source": "-", "generated": "-", "result": "NO DATA", "summary": {}, "sections": [], "counts": {}}
            empty_dg = {"path": None, "source": "-", "href": "", "modified": "-"}
            dual_html = staged_page.build_html(
                {}, "eth", 2, "", "", 0, {"air": [sw_air], "production": [sw_prod]}, [],
                "<tr><th>H</th></tr>", "", empty_st, None, 1,
                "<tr><th>H</th></tr>", "", empty_st, None, 0,
                "", "", 0, [], "<tr><th>H</th></tr>", "", empty_st, None, 0,
                empty_tp, empty_tp, empty_dg, empty_dg, {"available": False, "counts": {}, "devices": []},
                link_meta={"spx": {"device_rollups": [dup_ldr], "export_headers": [], "problem_counts": {}}},
            )
            dual_trs = [dict(re.findall(r'([a-z-]+)="([^"]*)"', a)) for a in re.findall(r'<tr class="lst-row[^"]*" ([^>]+)>', re.search(r'<tbody id="lst-body">(.*?)</tbody>', dual_html, re.S).group(1))]
            dual_map = {(d["data-env"], d["data-hostname"]): d for d in dual_trs}
            self.assertEqual(("0", "1"), (dual_map[("air", "dup-sw01")]["data-verdict"], dual_map[("air", "dup-sw01")]["data-is-good"]))
            self.assertEqual(("1", "0"), (dual_map[("production", "dup-sw01")]["data-verdict"], dual_map[("production", "dup-sw01")]["data-is-good"]))

    def test_r26_11_and_r26_01_transceiver_pn_fw_end_to_end_907_switch_static_td_budget_and_xlsx_ranges(self) -> None:
        """Verify R26-11 (PN/FW parsing, breakout mapping, CMIS exclusion, legacy status JSON backfill, cache digest),
        R26-01 (907-switch static `<td> <= 3,000` while <=200-switch fixtures emit full static `#lst-body`),
        and Switch Status XLSX multi-range helpers."""
        from monitor.tools import switch_status_xlsx as sw_xlsx

        # 1) Direct unit tests for `parse_transceiver_pn_and_fw` and `transceiver_module_for_interface`:
        xcvr_sample = (
            "swp1:\n"
            "  status                    : Inserted\n"
            "  vendor-rev                : A2\n"
            "  vendor-pn                 : MMS4X00-NM-T\n"
            "  part-number               : FALLBACK-PN\n"
            "  revision-compliance       : Rev. 5.1\n"
            "swp2:\n"
            "  status                    : Inserted\n"
            "  vendor-pn                 : N/A\n"
            "  part-number               : 980-9IAH1-00XM00\n"
            "  vendor-rev                : B2\n"
            "  fw-version                : 46.150.55\n"
            "  revision-compliance       : Rev. 5.1\n"
            "swp3:\n"
            "  status                    : Inserted\n"
            "  revision-compliance       : Rev. 5.1\n"
            "swp4:\n"
            "  status                    : Absent\n"
            "  vendor-pn                 : GHOST-PN\n"
            "  fw-version                : 1.2.3\n"
            "fnm1:\n"
            "  status                    : Inserted\n"
            "  vendor-pn                 : MMS4X00-NM-T\n"
            "  vendor-rev                : A2\n"
            "  fw-version                : 2.129.0\n"
        )
        parsed_pf = PAGE_MOD.parse_transceiver_pn_and_fw(xcvr_sample)
        self.assertEqual(("MMS4X00-NM-T", "A2"), parsed_pf["swp1"])
        self.assertEqual(("980-9IAH1-00XM00", "46.150.55"), parsed_pf["swp2"])
        self.assertEqual(("-", "-"), parsed_pf["swp3"])  # NEVER "Rev. 5.1"!
        self.assertEqual(("-", "-"), parsed_pf["swp4"])  # Absent -> ("-", "-")
        self.assertEqual(("MMS4X00-NM-T", "2.129.0"), parsed_pf["fnm1"])

        self.assertEqual("swp1", PAGE_MOD.transceiver_module_for_interface("swp1s0"))
        self.assertEqual("sw1", PAGE_MOD.transceiver_module_for_interface("sw1p2"))
        self.assertEqual("acp1", PAGE_MOD.transceiver_module_for_interface("acp1"))
        self.assertEqual("fnm1", PAGE_MOD.transceiver_module_for_interface("fnm1"))

        # 2) End-to-end 907-switch workflow with ETH/IB transceiver PN/FW + legacy status JSON archive backfill:
        with tempfile.TemporaryDirectory(prefix="r26-1b-907-", dir=_temp_root_dir()) as td:
            _http_root, mon_dir, proj_dir = _setup_full_9domain_workspace(Path(td), project_name="sharon-907")
            out_mon = proj_dir / "99-output-monitor"

            # 907 planned switches: 207 ETH (1 SPX + 206 OOB) + 106 IB (2 UFM + 104 IB) + 594 NVLink = 907 total!
            inv_lines = ["hostname,type,eth0_ip,eth0_mac,template", "spx-leaf01,eth_spx,10.0.0.12,aa:bb:cc:00:00:02,spx-leaf"]
            for i in range(1, 207):
                inv_lines.append(f"oob-leaf{i:03d},eth,10.1.{i // 250}.{(i % 250) + 1},,oob-leaf")
            inv_lines.append("ufm-srv01,server_ufm,10.2.0.1,,")
            inv_lines.append("ufm-srv02,server_ufm,10.2.0.2,,")
            inv_lines.append("ib-spine01,ib,10.3.0.1,aa:bb:cc:00:00:21,ib-spine")
            for i in range(2, 105):
                inv_lines.append(f"ib-leaf{i:03d},ib,10.3.1.{i},,ib-leaf")
            for i in range(1, 595):
                inv_lines.append(f"nvl-r01rack{(i - 1) // 18 + 1:02d}-sw{i:03d},nvl,10.10.{i // 250}.{(i % 250) + 1},,nvl")
            (proj_dir / "02-devices_config.csv").write_text("\n".join(inv_lines) + "\n", encoding="utf-8")

            sep = "#" * 52
            spx_info = (
                f"Switch Type: ETH (SN5610)\nCollect Time: 2026-12-28 02:00:00\n"
                f"\n{sep}\n# Execute Command: nv show platform\n{sep}\nsystem-type  SN5610\nserial-number  SN-SPX-01\n"
                f"\n{sep}\n# Execute Command: nv show system health\n{sep}\nstatus  OK\n"
                f"\n{sep}\n# Execute Command: nv show platform transceiver detail\n{sep}\n{xcvr_sample}"
            )
            ib_info_txt = (
                f"Switch Type: IB (Q3400_RA)\nCollect Time: 2026-12-28 02:00:00\n"
                f"\n{sep}\n# Execute Command: nv show platform\n{sep}\nsystem-type  Q3400_RA\nserial-number  SN-IB-01\n"
                f"\n{sep}\n# Execute Command: nv show system health\n{sep}\nstatus  OK\n"
                f"\n{sep}\n# Execute Command: nv show platform transceiver detail\n{sep}\n"
                "sw1:\n  status: Inserted\n  vendor-pn: 980-9IAH1-00XM00\n  vendor-rev: A2\n  fw-version: 130.13.0\n"
                "sw2:\n  status: Absent\n"
            )
            _write_tar_gz(
                out_mon / "infiniband/ufm-info/20261228-0200.tar.gz",
                {f"ufm-srv{n:02d}.info": f"Hostname: ufm-srv{n:02d}\n{sep}\n# Execute Command: ufmstatus\n{sep}\nufm_health is running\n"
                 for n in (1, 2)},
            )
            _write_tar_gz(out_mon / "ethernet/eth-info/20261228-0200-prod.tar.gz", {"spx-leaf01.info": spx_info})
            _write_tar_gz(out_mon / "infiniband/ib-info/20261228-0200.tar.gz", {"ib-spine01.info": ib_info_txt})
            (out_mon / "ethernet/eth-info/20261225-0100-prod.tar.gz").unlink()
            (out_mon / "infiniband/ib-info/20261225-0100.tar.gz").unlink()

            (out_mon / "ethernet/eth_spx-link/20261225-0100.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                "spx-leaf01,swp1s0,1E-254,0,0,2026-12-28,02:00:00,0,0,0,up,gpu01,eth0\n"
                "spx-leaf01,swp2s0,1E-254,0,0,2026-12-28,02:00:00,0,0,0,up,gpu02,eth0\n"
                "spx-leaf01,swp3s0,1E-254,0,0,2026-12-28,02:00:00,0,0,0,up,gpu03,eth0\n"
                "spx-leaf01,swp9s0,1E-254,0,0,2026-12-28,02:00:00,0,0,0,down,gpu09,eth0\n",
                encoding="utf-8",
            )
            (out_mon / "infiniband/ib-link/20261225-0100.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
                "ib-spine01,sw1p1,1E-254,0,0,0,0,up\n"
                "ib-spine01,sw2p1,1E-254,0,0,0,0,down\n",
                encoding="utf-8",
            )

            staged_page = _load_script_module("r26_1b_907_page", mon_dir / "generate-monitor-html.py")
            staged_page.main("prod", convert_p2p=False)

            html_907 = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            # R26-01: Static `<td>` count in 907-switch `monitor.html` MUST be strictly <= 3,000!
            static_td_count = len(re.findall(r"<td\b", html_907))
            self.assertLessEqual(static_td_count, 3000, f"expected <= 3000 static <td>s, got {static_td_count}")
            lst_body_m = re.search(r'<tbody id="lst-body">([\s\S]*?)</tbody>', html_907)
            self.assertIsNotNone(lst_body_m)
            self.assertEqual("", lst_body_m.group(1).strip())  # type: ignore[union-attr]

            # Verify SPX, IBL, NVL `thead` sort indices (`0=Hostname, 1=Transceiver Temp, 2=PN, 3=FW, 4=Interface` for SPX/IBL; `0=Hostname, 1=Interface` for NVL):
            for dom_id in ("spx", "ibl"):
                th_m = re.search(rf'<table id="{dom_id}-tbl"[\s\S]*?<thead>([\s\S]*?)</thead>', html_907)
                self.assertIsNotNone(th_m)
                th_txt = th_m.group(1)  # type: ignore[union-attr]
                self.assertIn('data-sort-kind="number" aria-sort="none" onclick="srt(this,1)" title="Sort within each device">Transceiver Temp</th>', th_txt)
                self.assertIn('data-sort-kind="text" aria-sort="none" onclick="srt(this,2)" title="Sort within each device">PN</th>', th_txt)
                self.assertIn('data-sort-kind="text" aria-sort="none" onclick="srt(this,3)" title="Sort within each device">FW</th>', th_txt)
                self.assertIn('onclick="srt(this,4)" title="Sort within each device">Interface</th>', th_txt)
            nvl_th_m = re.search(r'<table id="nvl-tbl"[\s\S]*?<thead>([\s\S]*?)</thead>', html_907)
            self.assertIsNotNone(nvl_th_m)
            nvl_th_txt = nvl_th_m.group(1)  # type: ignore[union-attr]
            self.assertNotIn("Transceiver Temp", nvl_th_txt)
            self.assertNotIn(">PN<", nvl_th_txt)
            self.assertNotIn(">FW<", nvl_th_txt)
            self.assertIn('onclick="srt(this,1)" title="Sort within each device">Interface</th>', nvl_th_txt)

            # Verify MDB1 `switch_status` has all 907 rows, and `spx`/`ibl`/`nvl` intern `pn_s` & `fw_s` accurately:
            sdoc = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            sw_b = dbs.decode_mdb1_bundle((mon_dir / sdoc["domains"]["switch_status"]["bundle"]).read_bytes())
            self.assertEqual(907, sw_b["devices"]["count"])
            self.assertEqual(907, len(sw_b["table_rows_s"]))

            spx_b = dbs.decode_mdb1_bundle((mon_dir / sdoc["domains"]["spx"]["bundle"]).read_bytes())
            spx_s = spx_b["strings"]
            spx_ports = {
                spx_s[p_i]: (spx_s[pn_i], spx_s[fw_i])
                for p_i, pn_i, fw_i in zip(spx_b["ports"]["port_s"], spx_b["ports"]["pn_s"], spx_b["ports"]["fw_s"])
            }
            self.assertEqual(("MMS4X00-NM-T", "A2"), spx_ports["swp1s0"])
            self.assertEqual(("980-9IAH1-00XM00", "46.150.55"), spx_ports["swp2s0"])
            self.assertEqual(("-", "-"), spx_ports["swp3s0"])
            self.assertEqual(("-", "-"), spx_ports["swp9s0"])

            ibl_b = dbs.decode_mdb1_bundle((mon_dir / sdoc["domains"]["ibl"]["bundle"]).read_bytes())
            ibl_s = ibl_b["strings"]
            ibl_ports = {
                ibl_s[p_i]: (ibl_s[pn_i], ibl_s[fw_i])
                for p_i, pn_i, fw_i in zip(ibl_b["ports"]["port_s"], ibl_b["ports"]["pn_s"], ibl_b["ports"]["fw_s"])
            }
            self.assertEqual(("980-9IAH1-00XM00", "130.13.0"), ibl_ports["sw1p1"])
            self.assertEqual(("-", "-"), ibl_ports["sw2p1"])

            nvl_b = dbs.decode_mdb1_bundle((mon_dir / sdoc["domains"]["nvl"]["bundle"]).read_bytes())
            nvl_s = nvl_b["strings"]
            self.assertEqual([("-", "-")], [(nvl_s[pn_i], nvl_s[fw_i]) for pn_i, fw_i in zip(nvl_b["ports"]["pn_s"], nvl_b["ports"]["fw_s"])])

            # 3) Verify `compute_link_dependency_digest` invalidates on `transceiver_pn_fw` mutation:
            dig1, _, _ = dbs.compute_link_dependency_digest(
                domain="spx", scope="prod", snapshot_lineage_sha256="a" * 64,
                diff_hours=[1], watch_fields=["Effective-Error"], show_transceiver_temp=True,
                planned_port_map=None, expected_inventory_hosts=["spx-leaf01"],
                transceiver_temps={}, transceiver_signals={}, unhealthy_ports_by_host={},
                switch_uptimes={}, ber_threshold="1.5E-12",
                transceiver_pn_fw={"spx-leaf01": {"swp1": ("MMS4X00-NM-T", "A2")}},
            )
            dig2, _, _ = dbs.compute_link_dependency_digest(
                domain="spx", scope="prod", snapshot_lineage_sha256="a" * 64,
                diff_hours=[1], watch_fields=["Effective-Error"], show_transceiver_temp=True,
                planned_port_map=None, expected_inventory_hosts=["spx-leaf01"],
                transceiver_temps={}, transceiver_signals={}, unhealthy_ports_by_host={},
                switch_uptimes={}, ber_threshold="1.5E-12",
                transceiver_pn_fw={"spx-leaf01": {"swp1": ("MMS4X00-NM-T", "B2")}},
            )
            self.assertNotEqual(dig1, dig2)

            # 4) Verify `switch_status_xlsx` multi-range filenames and row filtering (`all`, `attention`, `filtered`):
            self.assertEqual("switch-status-prod-20261228-0200.xlsx", sw_xlsx.build_switch_xlsx_filename("prod", "20261228-0200"))
            self.assertEqual("switch-status-prod-attention-20261228-0200.xlsx", sw_xlsx.build_switch_xlsx_filename("prod", "20261228-0200", export_range="attention"))
            self.assertEqual("switch-status-prod-filtered-20261228-0200.xlsx", sw_xlsx.build_switch_xlsx_filename("prod", "20261228-0200", export_range="filtered"))
            sw_rows_plain = [[sw_b["strings"][c] for c in r] for r in sw_b["table_rows_s"]]
            attn_xlsx_rows = sw_xlsx.filter_switch_xlsx_rows_by_range(
                sw_rows_plain, is_good_flags=sw_b["devices"]["is_switch_all_good"], export_range="attention",
            )
            all_xlsx_rows = sw_xlsx.filter_switch_xlsx_rows_by_range(
                sw_rows_plain, is_good_flags=sw_b["devices"]["is_switch_all_good"], export_range="all",
            )
            self.assertEqual(907, len(all_xlsx_rows))
            self.assertEqual(sum(1 for g in sw_b["devices"]["is_switch_all_good"] if not g), len(attn_xlsx_rows))


if __name__ == "__main__":
    unittest.main()
