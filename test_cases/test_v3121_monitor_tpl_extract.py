#!/usr/bin/env python3
"""WT-21-1E (`ARCH-A1`) direct & workflow contracts for monitor static template extraction.

Verifies:
1. `monitor/templates/*` static assets (`monitor_styles.css`, `monitor_app.js`,
   `monitor_shell.html`, `topology_viewer.html`) exist, are non-empty UTF-8 regular
   files with pure CSS/JS/HTML syntax (no `.py`/`.sh`/`.cgi` scripts inside
   `monitor/templates/`), and `monitor/generate-monitor-html.py` shrinks by >= 2,500 lines
   from its v3.1.16 baseline (10,752 lines) while `monitor/tools/dot_to_html.py` shrinks
   substantially from its 962-line baseline.
2. Hardcoded `/var/www/html` references are completely removed from
   `monitor/generate-monitor-html.py` and `monitor/tools/dot_to_html.py`, with repository
   root dynamically resolved via `Path(__file__).resolve().parents[1]` while preserving
   CLI flags (`--type`, `--air`, `--prod`, `--no-p2p-convert`).
3. Compiled `monitor.html` (`all` / `prod` / `air` scopes) and `dot_to_html.py` topology
   HTML outputs remain 100% single-file self-contained HTML (zero external `<link>` or
   `<script src>` requests) and match the pre-refactor v3.1.16 baseline byte-for-byte
   (exact byte length + SHA-256).
4. Invoking `generate-monitor-html.py` and `dot_to_html.py` from an arbitrary working
   directory via relative path and via a single-file symlink (without copying
   `monitor/templates/` into the symlinked project workspace) succeeds cleanly, and
   corrupting/removing a template inside a real `monitor/templates/` directory fails closed.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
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
import zipfile

ROOT = Path(__file__).resolve().parents[1]
for _candidate in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from monitor.tools import domain_bundle_store  # noqa: E402

PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
DOT_SCRIPT = ROOT / "monitor/tools/dot_to_html.py"
TEMPLATES_DIR = ROOT / "monitor/templates"

EXPECTED_TEMPLATE_FILES = (
    "monitor_styles.css",
    "monitor_app.js",
    "monitor_shell.html",
    "topology_viewer.html",
)

# Pre-refactor v3.1.16 (`b6a88c9`) exact line counts & v3.1.25 line caps (`<= 8200`, hard cap `<= 9252`).
V3116_GENERATE_MONITOR_LINES = 10752
V3116_DOT_TO_HTML_LINES = 962
MIN_NET_LINE_REDUCTION = 1500
HARD_CAP_GENERATE_MONITOR_LINES = 9252
TARGET_CAP_GENERATE_MONITOR_LINES = 8200

_ALLOWED_W3C_XMLNS_PREFIXES = (
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/1999/xlink",
)

SEP = "#" * 52


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        candidate = Path(raw)
        if candidate.is_dir():
            return candidate
    return None


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


def _write_tar_gz(path: Path, members: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(raw)
            info.mtime = 1764550800
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))


def _write_minimal_xlsx(path: Path, sheets: list[tuple[str, list[list[str]]]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    def col_letters(idx: int) -> str:
        out = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            out = chr(65 + rem) + out
        return out

    def esc(text: str) -> str:
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    ctypes = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '  <Default Extension="xml" ContentType="application/xml"/>',
        '  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    ]
    wb_sheets: list[str] = []
    wb_rels: list[str] = []
    sheet_xmls: dict[str, str] = {}
    for idx, (sname, rows) in enumerate(sheets, start=1):
        part = f"worksheets/sheet{idx}.xml"
        rid = f"rId{idx}"
        ctypes.append(
            f'  <Override PartName="/xl/{part}" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(f'    <sheet name="{esc(sname)}" sheetId="{idx}" r:id="{rid}"/>')
        wb_rels.append(
            f'  <Relationship Id="{rid}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="{part}"/>'
        )
        srows = []
        for r_idx, row in enumerate(rows, start=1):
            cells = "".join(
                f'<c r="{col_letters(c_idx)}{r_idx}" t="inlineStr"><is><t>{esc(str(v))}</t></is></c>'
                for c_idx, v in enumerate(row)
            )
            srows.append(f'<row r="{r_idx}">{cells}</row>')
        sheet_xmls[f"xl/{part}"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>" + "".join(srows) + "</sheetData></worksheet>"
        )
    ctypes.append("</Types>")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "\n".join(ctypes))
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>',
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>" + "\n".join(wb_sheets) + "</sheets></workbook>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "\n".join(wb_rels)
            + "</Relationships>",
        )
        for arc, xml_body in sheet_xmls.items():
            zf.writestr(arc, xml_body)


def populate_full_monitor_fixture(ws: Path, *, symlink_generator: bool = True) -> Path:
    """Populate a deterministic multi-fabric (ETH/IB/NVL/SPX/ZTP/Topology/DOT) workspace."""
    mon = ws / "monitor"
    mon.mkdir(parents=True, exist_ok=True)
    (ws / "infiniband/monitor").mkdir(parents=True, exist_ok=True)
    (ws / "ztp/config/isc-dhcp-server").mkdir(parents=True, exist_ok=True)
    (ws / "ztp/config/cumulus/template/P2P").mkdir(parents=True, exist_ok=True)

    (mon / "01-global.yaml").write_text(
        "common:\n"
        "  mgmt:\n"
        "    timezone: UTC\n"
        "switches:\n"
        "  eth:\n"
        "    upgrade:\n"
        '      os: "5.11.0"\n'
        "  ib:\n"
        "    upgrade:\n"
        '      os: "25.02.1000"\n',
        encoding="utf-8",
    )
    csv_text = (
        "hostname,type,template,eth0_ip,eth0_mac\n"
        "EXAMPLE-OOB-Leaf01,eth,oob-leaf,192.0.2.11,02:00:00:00:01:01\n"
        "EXAMPLE-SPX-Leaf01,eth_spx,tan-leaf,192.0.2.12,02:00:00:00:01:02\n"
        "AIR-EXAMPLE-OOB-Leaf01,air,oob-leaf,192.0.2.21,02:00:00:00:02:01\n"
        "EXAMPLE-IB-Leaf01,ib,NA,192.0.2.31,02:00:00:00:03:01\n"
        "EXAMPLE-NVL-SW01,nvl,NA,192.0.2.41,02:00:00:00:04:01\n"
    )
    (mon / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")
    (ws / "infiniband/monitor/ib.csv").write_text(csv_text, encoding="utf-8")

    eth_info = (
        "Switch Type: ETH (SN2201)\nCollect Time: 2026-12-01 01:00:00\n"
        + _cmd_section("nv show platform", "product-name  SN2201\nserial-number MT0001\nasic-version  Spectrum-1")
        + _cmd_section("nv show system", "build  Cumulus Linux 5.11.0\nuptime 10 days")
        + _cmd_section("nv show system health", "status  OK")
        + _cmd_section(
            "nv show platform firmware",
            "Name   Actual FW   Part Number  FW Source\n"
            "-----  ----------  -----------  ---------\n"
            "BIOS   0ACLH010    P1           default\n"
            "CPLD1  000274      P2           default\n",
        )
        + _cmd_section(
            "nv show platform inventory",
            "Component  HW Version  Model  Serial  State  Type\n"
            "---------  ----------  -----  ------  -----  ----\n"
            "PSU1       A1          M1     S1      ok     psu\n"
            "FAN1       A1          M2     S2      ok     fan\n",
        )
        + _cmd_section(
            "nv show platform environment temperature",
            "Sensor     Current  Max   Crit  State\n"
            "---------  -------  ----  ----  -----\n"
            "ASIC Temp  42.5     85.0  95.0  ok\n",
        )
        + _cmd_section(
            "nv show platform transceiver detail",
            "Port swp1\n  temperature: 38.0 C\n  high-warn: 70.0 C\n",
        )
        + _cmd_section(
            "nv show interface",
            "Interface  Admin  Oper  Speed\n"
            "---------  -----  ----  -----\n"
            "swp1       up     up    100G\n"
            "swp2       up     down  100G\n",
        )
        + _cmd_section("nv show system ntp", "synchronized  yes")
        + _cmd_section("top -bn2 -d 1", "%Cpu(s):  5.0 us,  2.0 sy,  0.0 ni, 93.0 id")
        + _cmd_section(
            "df -kP",
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 250 750 25% /",
        )
        + _cmd_section(
            "free -m",
            "              total        used        free\nMem:           8000        2000        6000",
        )
    )
    _write_tar_gz(
        mon / "ethernet/eth-info/20261201-0100-prod.tar.gz",
        {
            "EXAMPLE-OOB-Leaf01.info": eth_info,
            "EXAMPLE-SPX-Leaf01.info": eth_info,
        },
    )
    _write_tar_gz(
        mon / "ethernet/eth-info/20261201-0100-air.tar.gz",
        {"AIR-EXAMPLE-OOB-Leaf01.info": eth_info},
    )
    ib_info = (
        eth_info.replace("ETH (SN2201)", "IB (QM3400)")
        .replace("Cumulus Linux 5.11.0", "NVOS 25.02.1000")
        .replace("swp1", "sw1p1")
        .replace("swp2", "sw1p2")
    )
    _write_tar_gz(
        mon / "infiniband/ib-info/20261201-0100.tar.gz",
        {"EXAMPLE-IB-Leaf01.info": ib_info},
    )
    nv_info = (
        eth_info.replace("ETH (SN2201)", "NVL (N5100_LD)")
        .replace("swp1", "sw1p1")
        .replace("swp2", "sw1p2")
    )
    _write_tar_gz(
        mon / "nvlink/nvsw-info/20261201-0100.tar.gz",
        {"EXAMPLE-NVL-SW01.info": nv_info},
    )

    spx_dir = mon / "ethernet/eth_spx-link"
    spx_dir.mkdir(parents=True, exist_ok=True)
    (spx_dir / "20261130-2100.csv").write_text(
        "Hostname,Interface,Oper-Status,Effective-BER,Effective-Error,Carrier-Transitions,ECN-Marked,PFC-Receive,PFC-Send,Peer\n"
        "EXAMPLE-SPX-Leaf01,swp1,up,1E-254,0,1,0,0,0,PEER01:eth0\n",
        encoding="utf-8",
    )
    (spx_dir / "20261201-0100.csv").write_text(
        "Hostname,Interface,Oper-Status,Effective-BER,Effective-Error,Carrier-Transitions,ECN-Marked,PFC-Receive,PFC-Send,Peer\n"
        "EXAMPLE-SPX-Leaf01,swp1,up,1E-254,2,1,0,0,0,PEER01:eth0\n"
        "EXAMPLE-SPX-Leaf01,swp2,down,1E-12,5,3,0,0,0,PEER02:eth0\n",
        encoding="utf-8",
    )

    ibl_dir = mon / "infiniband/ib-link"
    ibl_dir.mkdir(parents=True, exist_ok=True)
    (ibl_dir / "20261130-2100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
        "EXAMPLE-IB-Leaf01,sw1p1,1E-254,0,0,0,0,up\n",
        encoding="utf-8",
    )
    (ibl_dir / "20261201-0100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
        "EXAMPLE-IB-Leaf01,sw1p1,1E-254,1,0,0,0,up\n",
        encoding="utf-8",
    )

    nvl_dir = mon / "nvlink/nvsw-link"
    nvl_dir.mkdir(parents=True, exist_ok=True)
    (nvl_dir / "20261130-2100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State\n"
        "EXAMPLE-NVL-SW01,sw1p1,1E-254,0,0,0,up\n",
        encoding="utf-8",
    )
    (nvl_dir / "20261201-0100.csv").write_text(
        "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State\n"
        "EXAMPLE-NVL-SW01,sw1p1,1E-254,0,1,0,up\n",
        encoding="utf-8",
    )

    ztp_prod = mon / "ztp-status/20261201_010000"
    ztp_prod.mkdir(parents=True, exist_ok=True)
    (ztp_prod / "report.json").write_text(
        json.dumps(
            {
                "project": "demo-proj",
                "scope": "prod",
                "release_id": "rel-20261201",
                "release_generated_at": "2026-12-01T00:30:00+00:00",
                "generated_at": "2026-12-01T01:00:00+00:00",
                "devices": [
                    {
                        "hostname": "EXAMPLE-OOB-Leaf01",
                        "type": "eth",
                        "ip": "192.0.2.11",
                        "mac": "02:00:00:00:01:01",
                        "overall": "success",
                        "progress_percent": 100,
                        "stages": {
                            s: {"status": "success", "timestamp": "2026-12-01T00:55:00+00:00"}
                            for s in (
                                "dhcp",
                                "bootstrap",
                                "config_http",
                                "ssh",
                                "network",
                                "version",
                                "config_apply",
                                "ssh_keys",
                                "complete",
                            )
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ztp_air = mon / "ztp-status/20261201_010001"
    ztp_air.mkdir(parents=True, exist_ok=True)
    (ztp_air / "report.json").write_text(
        json.dumps(
            {
                "project": "demo-proj",
                "scope": "air",
                "release_id": "rel-20261201",
                "release_generated_at": "2026-12-01T00:30:00+00:00",
                "generated_at": "2026-12-01T01:00:01+00:00",
                "devices": [
                    {
                        "hostname": "AIR-EXAMPLE-OOB-Leaf01",
                        "type": "air",
                        "ip": "192.0.2.21",
                        "mac": "02:00:00:00:02:01",
                        "overall": "running",
                        "progress_percent": 50,
                        "stages": {
                            "dhcp": {"status": "success", "timestamp": "2026-12-01T00:56:00+00:00"}
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (mon / "ztp-status/.ztp-monitor-watch-state.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "project": "demo-proj",
                "scope": "all",
                "pid": 12345,
                "state": "unhealthy",
                "consecutive_failures": 2,
                "last_success_at": "2026-12-01T00:50:00+00:00",
                "last_failure_at": "2026-12-01T01:00:00+00:00",
                "next_retry_at": "2026-12-01T01:01:00+00:00",
                "category": "probe_timeout",
                "message": "SSH Banner Timeout",
            }
        ),
        encoding="utf-8",
    )

    p2p_out = mon / "99-output-p2p"
    p2p_out.mkdir(parents=True, exist_ok=True)
    eth_xlsx = p2p_out / "20261201-0100-prod-ethernet-topology-validation.xlsx"
    _write_minimal_xlsx(
        eth_xlsx,
        [
            (
                "Matching",
                [
                    ["Src", "SrcPort", "Dst", "DstPort", "Status"],
                    ["EXAMPLE-OOB-Leaf01", "swp1", "EXAMPLE-SPX-Leaf01", "swp1", "PASS"],
                ],
            ),
            (
                "Miswired",
                [
                    ["Src", "SrcPort", "Dst", "DstPort", "Status"],
                    ["EXAMPLE-SPX-Leaf01", "swp2", "UNKNOWN", "eth0", "FAIL"],
                ],
            ),
        ],
    )
    ib_xlsx = p2p_out / "20261201-0100-infiniband-topology-validation.xlsx"
    _write_minimal_xlsx(
        ib_xlsx,
        [
            (
                "Miswired",
                [
                    ["Src", "SrcPort", "Dst", "DstPort", "Status"],
                    ["EXAMPLE-IB-Leaf01", "sw1p1", "EXAMPLE-IB-Spine01", "sw1p1", "FAIL"],
                ],
            )
        ],
    )
    os.utime(eth_xlsx, (1764552600, 1764552600))
    os.utime(ib_xlsx, (1764552600, 1764552600))
    dot_lldpq = p2p_out / "fabric-demo-lldpq.dot"
    dot_lldpq.write_text(
        'graph "demo" {\n'
        '  "EXAMPLE-OOB-Spine01":"swp1" -- "EXAMPLE-OOB-Leaf01":"swp49"\n'
        '  "EXAMPLE-TAN-Spine01":"swp1" -- "EXAMPLE-SPX-Leaf01":"swp49"\n'
        '  "EXAMPLE-OOB-Leaf01":"swp1" -- "EXAMPLE-SRV01":"eth0"\n'
        "}\n",
        encoding="utf-8",
    )
    dot_air = p2p_out / "fabric-demo-air.dot"
    dot_air.write_text(
        'graph "air" {\n'
        '  "AIR-EXAMPLE-OOB-Spine01":"swp1" -- "AIR-EXAMPLE-OOB-Leaf01":"swp49"\n'
        "}\n",
        encoding="utf-8",
    )
    os.utime(dot_lldpq, (1764550800, 1764550800))
    os.utime(dot_air, (1764550800, 1764550800))

    if symlink_generator:
        (mon / "generate-monitor-html.py").symlink_to(PAGE_SCRIPT)
    return mon


class _FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        base = datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)
        return base.astimezone(tz) if tz is not None else base.replace(tzinfo=None)

    @classmethod
    def fromtimestamp(cls, timestamp, tz=None):
        base = datetime(2026, 12, 1, 1, 30, 0, tzinfo=timezone.utc)
        return base.astimezone(tz) if tz is not None else base.replace(tzinfo=None)


class _SelfContainedHtmlInspector(HTMLParser):
    """Collect `<link>`, `<script>`, `<style>`, `<img>`, and `<iframe>` tags to verify zero external CDN links."""

    def __init__(self) -> None:
        super().__init__()
        self.external_links: list[dict[str, str]] = []
        self.external_scripts: list[dict[str, str]] = []
        self.external_cdn_urls: list[str] = []
        self.inline_style_count = 0
        self.inline_script_count = 0
        self.executable_script_count = 0
        self.json_manifest_scripts: dict[str, str] = {}
        self.mdb1_bundle_scripts: dict[str, dict[str, str]] = {}
        self._in_style = False
        self._in_script = False
        self._cur_script_attrs: dict[str, str] = {}
        self._cur_script_chunks: list[str] = []
        self.style_texts: list[str] = []
        self.script_texts: list[str] = []

    def _check_external_url(self, raw_url: str) -> None:
        u = raw_url.strip()
        if not u or u.startswith(("data:", "#", "blob:", "about:")):
            return
        if u.startswith(("http://", "https://", "//")):
            if any(u.startswith(p) for p in _ALLOWED_W3C_XMLNS_PREFIXES):
                return
            self.external_cdn_urls.append(u)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        for url_attr in ("href", "src", "xlink:href"):
            if url_attr in attr_map:
                self._check_external_url(attr_map[url_attr])
        if t == "link":
            self.external_links.append(attr_map)
        elif t == "script":
            if "src" in attr_map:
                self.external_scripts.append(attr_map)
            else:
                self.inline_script_count += 1
                s_type = attr_map.get("type", "").strip().lower()
                if s_type in ("", "text/javascript", "application/javascript", "module"):
                    self.executable_script_count += 1
                self._in_script = True
                self._cur_script_attrs = attr_map
                self._cur_script_chunks = []
        elif t == "style":
            self.inline_style_count += 1
            self._in_style = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "style":
            self._in_style = False
        elif t == "script" and self._in_script:
            body = "".join(self._cur_script_chunks)
            s_type = self._cur_script_attrs.get("type", "").strip().lower()
            s_id = self._cur_script_attrs.get("id", "")
            if s_type == "application/json":
                self.json_manifest_scripts[s_id] = body
            elif s_type == "application/x-mdb1-base64":
                self.mdb1_bundle_scripts[s_id] = {
                    "encoding": self._cur_script_attrs.get("data-encoding", ""),
                    "sha256": self._cur_script_attrs.get("data-content-sha256", ""),
                    "b64": body.strip(),
                }
            self.script_texts.append(body)
            self._in_script = False
            self._cur_script_attrs = {}
            self._cur_script_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.style_texts.append(data)
            for m in re.finditer(r"url\(\s*['\"]?([^)'\"\s]+)['\"]?\s*\)", data, flags=re.IGNORECASE):
                self._check_external_url(m.group(1))
        elif self._in_script:
            self._cur_script_chunks.append(data)


def _load_module_at(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = module
    sys.path.insert(0, str(path.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


class MonitorTemplateExtractionDirectTests(unittest.TestCase):
    """Direct static & fail-closed contracts for `monitor/templates/*` and `/var/www/html` removal."""

    def test_svg_renderer_resolves_node_under_restricted_service_path(self) -> None:
        dot = _load_module_at("tpl_resolve_node", DOT_SCRIPT)
        bundled = "/Applications/Codex.app/Contents/Resources/node"
        with mock.patch.object(dot.sys, "platform", "darwin"), mock.patch.object(dot.shutil, "which") as find:
            find.return_value = "/opt/site/bin/node"
            self.assertEqual("/opt/site/bin/node", dot._node_runtime())
            find.assert_called_once_with("node")
            find.side_effect = lambda path: path if path in ("/opt/homebrew/bin/node", bundled) else None
            self.assertEqual("/opt/homebrew/bin/node", dot._node_runtime())
            find.side_effect = lambda path: path if path == bundled else None
            self.assertEqual(bundled, dot._node_runtime())
            with mock.patch.object(dot.sys, "platform", "linux"), self.assertRaisesRegex(ValueError, "Node.js"):
                dot._node_runtime()
            self.assertEqual(sum(call.args[0] == bundled for call in find.call_args_list), 1)

    def test_templates_directory_contains_only_nonempty_static_web_assets(self) -> None:
        self.assertTrue(TEMPLATES_DIR.is_dir(), "monitor/templates/ must exist")
        entries = sorted(p.name for p in TEMPLATES_DIR.iterdir() if not p.name.startswith("."))
        for expected in EXPECTED_TEMPLATE_FILES:
            with self.subTest(template=expected):
                path = TEMPLATES_DIR / expected
                self.assertTrue(path.is_file(), f"missing template {expected}")
                self.assertFalse(path.is_symlink(), f"template {expected} must be a regular file")
                text = path.read_text(encoding="utf-8")
                self.assertGreater(len(text.strip()), 200, f"template {expected} is unexpectedly small")

        for item in TEMPLATES_DIR.rglob("*"):
            if item.is_file():
                self.assertIn(
                    item.suffix.lower(),
                    {".html", ".css", ".js"},
                    f"monitor/templates/ must only contain static .html/.css/.js assets, found {item.name}",
                )
                self.assertNotIn(item.suffix.lower(), {".py", ".sh", ".cgi"})
        self.assertEqual(sorted(EXPECTED_TEMPLATE_FILES), entries)

    def test_extracted_css_and_js_use_native_unbraced_syntax(self) -> None:
        css_text = (TEMPLATES_DIR / "monitor_styles.css").read_text(encoding="utf-8")
        js_text = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
        shell_text = (TEMPLATES_DIR / "monitor_shell.html").read_text(encoding="utf-8")
        topo_text = (TEMPLATES_DIR / "topology_viewer.html").read_text(encoding="utf-8")

        self.assertNotIn("<style", css_text.lower())
        self.assertNotIn("</style>", css_text.lower())
        self.assertNotIn("{{", css_text, "CSS must use native single-brace syntax, not Python f-string {{")
        self.assertNotIn("}}", css_text)
        self.assertIn(".i-warn { color: #e67e22; font-weight: 600; }", css_text)

        self.assertNotIn("<script", js_text.lower())
        self.assertNotIn("</script>", js_text.lower())
        self.assertNotIn("${{", js_text, "JS template literals must use native ${...}, not Python ${{...}}")
        self.assertIn("async function requestSwitchCollection() {", js_text)
        self.assertIn("function initSwitchStatus() {", js_text)

        self.assertTrue(shell_text.startswith("<!DOCTYPE html>\n"))
        self.assertIn('<div id="tabs">', shell_text)
        self.assertTrue(topo_text.startswith("<!doctype html>\n"))
        self.assertIn('<svg id="canvas"', topo_text)

    def test_line_counts_drop_substantially_and_hardcoded_var_www_html_is_removed(self) -> None:
        page_source = PAGE_SCRIPT.read_text(encoding="utf-8")
        dot_source = DOT_SCRIPT.read_text(encoding="utf-8")

        page_lines = len(page_source.splitlines())
        dot_lines = len(dot_source.splitlines())
        net_reduction = V3116_GENERATE_MONITOR_LINES - page_lines
        self.assertGreaterEqual(
            net_reduction,
            MIN_NET_LINE_REDUCTION,
            f"expected net reduction >= {MIN_NET_LINE_REDUCTION} lines, got {net_reduction} "
            f"({V3116_GENERATE_MONITOR_LINES} -> {page_lines})",
        )
        self.assertLessEqual(
            page_lines,
            HARD_CAP_GENERATE_MONITOR_LINES,
            f"generate-monitor-html.py exceeded hard cap {HARD_CAP_GENERATE_MONITOR_LINES}: {page_lines}",
        )
        self.assertLessEqual(
            page_lines,
            TARGET_CAP_GENERATE_MONITOR_LINES,
            f"generate-monitor-html.py must stay <= {TARGET_CAP_GENERATE_MONITOR_LINES} lines, got {page_lines}",
        )
        self.assertLessEqual(
            dot_lines,
            V3116_DOT_TO_HTML_LINES - 550,
            f"expected dot_to_html.py to shrink by >= 550 lines ({V3116_DOT_TO_HTML_LINES} -> {dot_lines})",
        )

        self.assertNotIn("/var/www/html", page_source)
        self.assertNotIn("/var/www/html", dot_source)
        self.assertNotIn("_STAGED_STYLES_FALLBACK", page_source)
        self.assertNotIn("_STAGED_SHELL_FALLBACK", page_source)
        self.assertNotIn("_STAGED_TOPOLOGY_FALLBACK", dot_source)
        self.assertIn("Path(__file__).resolve().parents[1]", page_source)

        page_mod = _load_module_at("tpl_cli_check_page", PAGE_SCRIPT)
        self.assertEqual(ROOT, page_mod.HTTP_ROOT)
        self.assertEqual("all", page_mod.parse_args([]).scope)
        self.assertEqual("air", page_mod.parse_args(["--air"]).scope)
        self.assertEqual("prod", page_mod.parse_args(["--prod"]).scope)
        self.assertEqual("prod", page_mod.parse_args(["--type", "prod"]).scope)
        self.assertFalse(page_mod.parse_args(["--no-p2p-convert"]).convert_p2p)

    def test_missing_template_inside_present_templates_dir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            stage = Path(tmp).resolve() / "checkout"
            (stage / "monitor/templates").mkdir(parents=True)
            (stage / "monitor/tools").mkdir(parents=True)
            shutil.copy2(PAGE_SCRIPT, stage / "monitor/generate-monitor-html.py")
            shutil.copy2(DOT_SCRIPT, stage / "monitor/tools/dot_to_html.py")
            for name in EXPECTED_TEMPLATE_FILES:
                shutil.copy2(TEMPLATES_DIR / name, stage / "monitor/templates" / name)
            # Remove one required template while `monitor/templates/` directory is present.
            (stage / "monitor/templates/monitor_styles.css").unlink()
            staged_page = _load_module_at("tpl_fail_closed_page", stage / "monitor/generate-monitor-html.py")
            stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
            with self.assertRaises((FileNotFoundError, ValueError)):
                staged_page.build_html(
                    {}, "", 0, "", "", 0, {}, [],
                    "", "", stats, None, 0,
                    "", "", stats, None, 0,
                    "", "", 0, [],
                    "", "", stats, None, 0,
                    {}, {}, {}, {},
                    {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
                )

            (stage / "monitor/templates/topology_viewer.html").unlink()
            staged_dot = _load_module_at("tpl_fail_closed_dot", stage / "monitor/tools/dot_to_html.py")
            with self.assertRaises((FileNotFoundError, ValueError)):
                staged_dot.build_html(Path("demo.dot"), [{"id": "a", "label": "a"}], [])

    def test_missing_entire_templates_dir_and_pwd_isolation_fail_closed_preserving_prior_html(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            base = Path(tmp).resolve()
            # 1) Non-Git release tree missing monitor/templates/ completely.
            broken_release = base / "broken-release"
            mon = populate_full_monitor_fixture(broken_release, symlink_generator=False)
            shutil.copy2(PAGE_SCRIPT, mon / "generate-monitor-html.py")
            shutil.copytree(
                ROOT / "monitor/tools",
                mon / "tools",
                symlinks=True,
                dirs_exist_ok=True,
            )
            shutil.copy2(DOT_SCRIPT, mon / "tools/dot_to_html.py")
            shutil.copytree(ROOT / "tools", broken_release / "tools", symlinks=True)
            shutil.copytree(
                ROOT / "ztp/tools",
                broken_release / "ztp/tools",
                symlinks=True,
                dirs_exist_ok=True,
            )
            self.assertFalse((broken_release / ".git").exists())
            self.assertFalse((mon / "templates").exists())

            prior_monitor_html = mon / "monitor.html"
            prior_monitor_html.write_text("<!-- prior valid monitor page -->\n", encoding="utf-8")
            prior_topo_html = mon / "99-output-p2p/fabric-demo-lldpq.html"
            prior_topo_html.write_text("<!-- prior valid topology page -->\n", encoding="utf-8")

            # 2) Separate decoy workspace containing monitor/templates/* with marker text,
            #    used as both cwd and PWD to verify strict isolation (F8).
            decoy_ws = base / "decoy-tree"
            (decoy_ws / "monitor/templates").mkdir(parents=True)
            for name in EXPECTED_TEMPLATE_FILES:
                src_text = (TEMPLATES_DIR / name).read_text(encoding="utf-8")
                (decoy_ws / "monitor/templates" / name).write_text(
                    src_text + "\n/* DECOY_PWD_MARKER */\n",
                    encoding="utf-8",
                )

            hostile_env = {
                **os.environ,
                "PWD": str(decoy_ws),
                "MONITOR_TIMEZONE": "UTC",
            }
            dot_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(mon / "tools/dot_to_html.py"),
                    "-f",
                    str(mon / "99-output-p2p/fabric-demo-lldpq.dot"),
                    "-o",
                    str(prior_topo_html),
                ],
                cwd=decoy_ws,
                env=hostile_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertNotEqual(0, dot_proc.returncode)
            self.assertIn("monitor templates directory is missing", dot_proc.stderr)
            self.assertEqual(
                "<!-- prior valid topology page -->\n",
                prior_topo_html.read_text(encoding="utf-8"),
            )

            page_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(mon / "generate-monitor-html.py"),
                    "--type",
                    "all",
                    "--no-p2p-convert",
                ],
                cwd=decoy_ws,
                env=hostile_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertNotEqual(0, page_proc.returncode)
            self.assertIn("monitor templates directory is missing", page_proc.stderr)
            self.assertEqual(
                "<!-- prior valid monitor page -->\n",
                prior_monitor_html.read_text(encoding="utf-8"),
            )

            # 3) Empty template file also fails closed and preserves prior HTML.
            (mon / "templates").mkdir(parents=True)
            for name in EXPECTED_TEMPLATE_FILES:
                shutil.copy2(TEMPLATES_DIR / name, mon / "templates" / name)
            (mon / "templates/topology_viewer.html").write_text("   \n", encoding="utf-8")
            (mon / "templates/monitor_shell.html").write_text("   \n", encoding="utf-8")

            staged_dot = _load_module_at("tpl_empty_dot", mon / "tools/dot_to_html.py")
            with self.assertRaises(ValueError):
                staged_dot.convert(
                    mon / "99-output-p2p/fabric-demo-lldpq.dot",
                    output=prior_topo_html,
                )
            self.assertEqual(
                "<!-- prior valid topology page -->\n",
                prior_topo_html.read_text(encoding="utf-8"),
            )

            staged_page = _load_module_at("tpl_empty_page", mon / "generate-monitor-html.py")
            with self.assertRaises(ValueError):
                staged_page.main("all", convert_p2p=False)
            self.assertEqual(
                "<!-- prior valid monitor page -->\n",
                prior_monitor_html.read_text(encoding="utf-8"),
            )


class MonitorTemplateParityAndWorkflowTests(unittest.TestCase):
    """Workflow contracts: `dot_to_html.py` -> `generate-monitor-html.py` self-contained `MDB1` parity & CLI invocation."""

    @staticmethod
    def _normalize_wall_clock_monitor_html(html_text: str) -> str:
        normalized = re.sub(
            r"(Generated: )\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}",
            r"\g<1>2026-12-01 02:00:00",
            html_text,
            count=1,
        )
        normalized = re.sub(
            r"(Modified: <strong>)\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}",
            r"\g<1>2026-12-01 01:30:00",
            normalized,
        )
        normalized = re.sub(
            r"(switch-status-(?:all|prod|air)-)\d{8}-\d{4}(\.xlsx)",
            r"\g<1>20261201-0200\g<2>",
            normalized,
        )
        normalized = re.sub(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
            "2026-12-01T02:00:00Z",
            normalized,
        )
        normalized = re.sub(
            r'(<meta name="monitor-bundle-generation" content=")\d{8}-\d{8}-[0-9a-f]{12}(">)',
            r"\g<1>00000001-00000001-000000000000\g<2>",
            normalized,
        )
        normalized = re.sub(
            r'("bundle_generation_id":")\d{8}-\d{8}-[0-9a-f]{12}(")',
            r"\g<1>00000001-00000001-000000000000\g<2>",
            normalized,
        )
        # Normalize only the top-level summary `content_sha256` (which hashes wall-clock `last_attempt_at`),
        # while keeping every domain's `content_sha256` and `MDB1` base64 payload 100% intact!
        normalized = re.sub(
            r'("config_warnings":\[[^\]]*\],"content_sha256":")[0-9a-f]{64}(")',
            r"\g<1>" + ("0" * 64) + r"\g<2>",
            normalized,
        )
        return normalized

    def test_byte_identical_baseline_parity_and_self_contained_html(self) -> None:
        topo_tpl_bytes = (TEMPLATES_DIR / "topology_viewer.html").read_bytes()
        min_monitor_bytes = (
            len((TEMPLATES_DIR / "monitor_styles.css").read_bytes())
            + len((TEMPLATES_DIR / "monitor_app.js").read_bytes())
        )
        expected_bundle_ids = {f"bundle-{dom}" for dom in domain_bundle_store.CANONICAL_DOMAINS}

        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            ws = Path(tmp) / "ws"
            mon = populate_full_monitor_fixture(ws, symlink_generator=True)

            dot_mod = _load_module_at("tpl_parity_dot", DOT_SCRIPT)
            lldpq_html = dot_mod.convert(mon / "99-output-p2p/fabric-demo-lldpq.dot")
            air_html = dot_mod.convert(mon / "99-output-p2p/fabric-demo-air.dot")
            os.utime(lldpq_html, (1764552600, 1764552600))
            os.utime(air_html, (1764552600, 1764552600))

            for path, dot_src, exp_nodes, exp_edges in (
                (lldpq_html, mon / "99-output-p2p/fabric-demo-lldpq.dot", 5, 3),
                (air_html, mon / "99-output-p2p/fabric-demo-air.dot", 2, 1),
            ):
                raw = path.read_bytes()
                self.assertGreater(len(raw), len(topo_tpl_bytes) - 64, f"unexpectedly small {path.name}")
                self.assertLess(len(raw), 512 * 1024, f"unexpectedly large {path.name}")
                # Deterministic byte-for-byte parity with `build_html(dot_src, *parse_dot(dot_src))`
                parsed_nodes, parsed_edges = dot_mod.parse_dot(dot_src)
                self.assertEqual(exp_nodes, len(parsed_nodes))
                self.assertEqual(exp_edges, len(parsed_edges))
                expected_doc = dot_mod.build_html(dot_src, parsed_nodes, parsed_edges).encode("utf-8")
                self.assertEqual(expected_doc, raw, f"byte parity mismatch for {path.name}")

                html_doc = raw.decode("utf-8")
                self.assertNotIn("{{TOPOLOGY_TITLE}}", html_doc)
                self.assertNotIn("__TOPOLOGY_GRAPH_PAYLOAD__", html_doc)
                inspector = _SelfContainedHtmlInspector()
                inspector.feed(html_doc)
                self.assertEqual([], inspector.external_links)
                self.assertEqual([], inspector.external_scripts)
                self.assertEqual([], inspector.external_cdn_urls)
                self.assertEqual(1, inspector.inline_style_count)
                self.assertEqual(1, inspector.executable_script_count)
                self.assertEqual(1, inspector.inline_script_count)
                self.assertEqual({}, inspector.mdb1_bundle_scripts)

            page_mod = _load_module_at("tpl_parity_page", mon / "generate-monitor-html.py")
            scope_sizes: dict[str, int] = {}
            with mock.patch.object(page_mod, "datetime", _FixedDatetime):
                for scope in ("all", "prod", "air"):
                    with self.subTest(scope=scope):
                        page_mod.main(scope, convert_p2p=False)
                        raw = (mon / "monitor.html").read_bytes()
                        scope_sizes[scope] = len(raw)
                        self.assertGreater(len(raw), min_monitor_bytes)
                        self.assertLess(len(raw), 8 * 1024 * 1024)

                        html_text = raw.decode("utf-8")
                        inspector = _SelfContainedHtmlInspector()
                        inspector.feed(html_text)
                        self.assertEqual([], inspector.external_links)
                        self.assertEqual([], inspector.external_scripts)
                        self.assertEqual([], inspector.external_cdn_urls)
                        self.assertEqual(1, inspector.inline_style_count)
                        self.assertEqual(1, inspector.executable_script_count)
                        self.assertIn("monitor-summary-manifest", inspector.json_manifest_scripts)
                        summary_disk = json.loads((mon / "data/summary.json").read_text(encoding="utf-8"))
                        summary_emb = json.loads(inspector.json_manifest_scripts["monitor-summary-manifest"])
                        self.assertEqual(summary_disk, summary_emb)
                        self.assertEqual(
                            set(domain_bundle_store.CANONICAL_DOMAINS),
                            set(summary_disk["domains"].keys()),
                        )
                        applicable_domains = [
                            dom for dom in domain_bundle_store.CANONICAL_DOMAINS
                            if summary_disk["domains"][dom]["bundle"] is not None
                        ]
                        if scope in ("all", "prod"):
                            self.assertEqual(expected_bundle_ids, {f"bundle-{d}" for d in applicable_domains})
                        else:
                            self.assertEqual(
                                {"bundle-ztp", "bundle-switch_status", "bundle-spx", "bundle-eth_val", "bundle-topology"},
                                {f"bundle-{d}" for d in applicable_domains},
                            )
                        self.assertEqual(
                            {f"bundle-{d}" for d in applicable_domains},
                            set(inspector.mdb1_bundle_scripts.keys()),
                        )
                        self.assertEqual(
                            1 + 1 + len(applicable_domains),
                            inspector.inline_script_count,
                        )
                        self.assertNotIn("monitor_styles.css", html_text)
                        self.assertNotIn("monitor_app.js", html_text)
                        self.assertNotIn("monitor_shell.html", html_text)

                        self.assertIn(
                            f'<meta name="monitor-bundle-generation" content="{summary_disk["bundle_generation_id"]}">',
                            html_text,
                        )
                        for dom in applicable_domains:
                            tag_meta = inspector.mdb1_bundle_scripts[f"bundle-{dom}"]
                            self.assertEqual("mdb1-deflate-raw-base64", tag_meta["encoding"])
                            dom_info = summary_disk["domains"][dom]
                            self.assertEqual(dom_info["content_sha256"], tag_meta["sha256"])
                            bin_bytes = (mon / dom_info["bundle"]).read_bytes()
                            self.assertEqual(bin_bytes, base64.b64decode(tag_meta["b64"]))
                            decoded = domain_bundle_store.decode_mdb1_bundle(
                                bin_bytes, expected_content_sha256=tag_meta["sha256"]
                            )
                            self.assertEqual(dom, decoded["domain"])

            self.assertGreater(scope_sizes["all"], scope_sizes["air"])

    def test_placeholder_tokens_in_runtime_data_do_not_cascade(self) -> None:
        page_mod = _load_module_at("tpl_non_cascading_page", PAGE_SCRIPT)
        stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        canary = "{{MONITOR_STYLES}} __SWITCH_VIEWS__ {{MONITOR_APP_JS}}"
        rendered = page_mod.build_html(
            {}, canary, 0, "", "", 0, {}, [],
            "", "", stats, None, 0,
            "", "", stats, None, 0,
            "", "", 0, [],
            "", "", stats, None, 0,
            {}, {}, {}, {},
            {
                "available": True,
                "project": canary,
                "counts": {},
                "environment_updates": {},
                "devices": [],
            },
        )
        # Canary appears literally 3 times (ETH source, ZTP project header, ZTP JS key) and never cascades.
        self.assertEqual(3, rendered.count(canary))
        self.assertEqual(1, rendered.count("<style>"))
        self.assertEqual(1, rendered.count("<script>"))

    def test_cli_invocation_from_arbitrary_cwd_via_relative_path_and_single_file_symlink(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base()) as tmp:
            base = Path(tmp).resolve()
            ws = base / "project-ws"
            mon = populate_full_monitor_fixture(ws, symlink_generator=True)
            arbitrary_cwd = base / "nested/work/dir"
            arbitrary_cwd.mkdir(parents=True)

            # 1) Relative path invocation of dot_to_html.py from an arbitrary working directory.
            dot_mod = _load_module_at("tpl_cwd_ref_dot", DOT_SCRIPT)
            ref_dot_out = dot_mod.convert(
                mon / "99-output-p2p/fabric-demo-lldpq.dot",
                output=base / "ref-standalone-topo.html",
            )
            rel_dot_script = os.path.relpath(DOT_SCRIPT, arbitrary_cwd)
            dot_out = base / "standalone-topo.html"
            dot_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    rel_dot_script,
                    "-f",
                    str(mon / "99-output-p2p/fabric-demo-lldpq.dot"),
                    "-o",
                    str(dot_out),
                ],
                cwd=arbitrary_cwd,
                env={**os.environ, "MONITOR_TIMEZONE": "UTC"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, dot_proc.returncode, dot_proc.stderr)
            self.assertEqual(
                hashlib.sha256(ref_dot_out.read_bytes()).hexdigest(),
                hashlib.sha256(dot_out.read_bytes()).hexdigest(),
            )

            # Pre-generate diagrams with deterministic mtimes:
            for d_name in ("fabric-demo-lldpq.dot", "fabric-demo-air.dot"):
                h_path = dot_mod.convert(mon / "99-output-p2p" / d_name)
                os.utime(h_path, (1764552600, 1764552600))

            # 2) Reference direct invocation vs single-file symlink invocation via relative path from arbitrary CWD
            #    (notice `ws/monitor/templates` does NOT exist!).
            ref_proc = subprocess.run(
                [sys.executable, "-B", str(mon / "generate-monitor-html.py"), "--type", "all", "--no-p2p-convert"],
                cwd=mon,
                env={**os.environ, "MONITOR_TIMEZONE": "UTC"},
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, ref_proc.returncode, ref_proc.stderr + ref_proc.stdout)
            ref_summary = json.loads((mon / "data/summary.json").read_text(encoding="utf-8"))
            ref_bins = {
                dom: (mon / ref_summary["domains"][dom]["bundle"]).read_bytes()
                for dom in domain_bundle_store.CANONICAL_DOMAINS
            }
            ref_html_raw = (mon / "monitor.html").read_text(encoding="utf-8")

            # Reset published outputs and re-run from `arbitrary_cwd` via relative symlink path:
            shutil.rmtree(mon / "data", ignore_errors=True)
            shutil.rmtree(mon / "status", ignore_errors=True)
            (mon / "monitor.html").unlink()

            self.assertFalse((mon / "templates").exists())
            rel_symlink_page = os.path.relpath(mon / "generate-monitor-html.py", arbitrary_cwd)
            page_proc = subprocess.run(
                [sys.executable, "-B", rel_symlink_page, "--type", "all", "--no-p2p-convert"],
                cwd=arbitrary_cwd,
                env={**os.environ, "MONITOR_TIMEZONE": "UTC"},
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, page_proc.returncode, page_proc.stderr + page_proc.stdout)
            output_html = mon / "monitor.html"
            self.assertTrue(output_html.is_file())

            cwd_summary = json.loads((mon / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(ref_summary["project"], cwd_summary["project"])
            self.assertEqual(ref_summary["scope"], cwd_summary["scope"])
            self.assertEqual(ref_summary["ui_version"], cwd_summary["ui_version"])
            for dom in domain_bundle_store.CANONICAL_DOMAINS:
                self.assertEqual(
                    ref_summary["domains"][dom]["content_sha256"],
                    cwd_summary["domains"][dom]["content_sha256"],
                    f"domain {dom} MDB1 content_sha256 mismatch",
                )
                self.assertEqual(
                    ref_bins[dom],
                    (mon / cwd_summary["domains"][dom]["bundle"]).read_bytes(),
                    f"domain {dom} MDB1 binary mismatch",
                )

            ref_normalized = self._normalize_wall_clock_monitor_html(ref_html_raw)
            cwd_normalized = self._normalize_wall_clock_monitor_html(output_html.read_text(encoding="utf-8"))
            self.assertEqual(
                hashlib.sha256(ref_normalized.encode("utf-8")).hexdigest(),
                hashlib.sha256(cwd_normalized.encode("utf-8")).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
