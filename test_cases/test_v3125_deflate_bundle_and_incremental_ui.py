#!/usr/bin/env python3
"""Independent direct & workflow tests for v3.1.25 WT-25-1D (`generate-monitor-html.py` & bundle boundary).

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
        out_mon / "ethernet/spx-link",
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

    (out_mon / "ethernet/spx-link/20261225-0100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
        "spx-leaf01,swp1s0,1E-254,0,0,2026-12-25,01:00:00,0,0,0,up,gpu-node01,eth0\n",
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
            spx_csv_path = proj_dir / "99-output-monitor/ethernet/spx-link/20261225-0100.csv"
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

            # Verify R25-32 inside SPX bundle: 48 export columns, zero Peer / Peer-Interface!
            spx_bundle = dbs.decode_mdb1_bundle((mon_dir / summary_doc["domains"]["spx"]["bundle"]).read_bytes())
            spx_exp_hdrs = spx_bundle["headers"]["export_headers"]
            self.assertEqual(48, len(spx_exp_hdrs))
            self.assertNotIn("Peer", spx_exp_hdrs)
            self.assertNotIn("Peer-Interface", spx_exp_hdrs)
            self.assertIn("PFC-Send", spx_exp_hdrs)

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
        with tempfile.TemporaryDirectory(prefix="wt25-1d-0snap-", dir=_temp_root_dir()) as td0:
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
            self.assertIn("cache_hits=ztp,bringup,switch_status,spx,ibl,nvl,eth_val,ib_val,topology", log_txt)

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


if __name__ == "__main__":
    unittest.main()
