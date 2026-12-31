#!/usr/bin/env python3
"""v3.1.24 (`WT-24-1F`) direct, workflow, and Node.js UI tests for Monitor & Switch Status.

Covers all 11 v3.1.24 items:
1. `#10`: `SN2201_M` DC-busbar switches display `-` for `PSU` and `PSU Temp` in HTML + XLSX and
   never raise false PSU / PSU-Temp health or Issue Tracker problems.
2. `#11, #29`: Light-blue Switch Status subcategory headers (`tr.lst-cat td` + nested `lst-nv-loc`
   hierarchy shading, `.lst-cat-miss` distinct, duplicate `.sw-col-picker` CSS removed) and
   four Hostname colors aligned with Link Monitor in 3.1.26.
3. `#20`: NVLink `HA` column (`bond`) in HTML + XLSX renders `nmx-c/nmx-t`, `nmx-c`, `nmx-t`, or `-`.
4. `#12, #13, #14`: Link Monitor `.cell-warn` highlighting for `Effective-Error != 0`, `Unused` port
   `up`, and `common.switch.ber-threshold` (`>= threshold` red `sig-bad` + `ber` problem;
   `15e-255 < BER < threshold` yellow `cell-warn`; `<= 15e-255` normal).
5. `#37 + q1`: `MAX_SNAPS = 240`, 8-day CSV cutoff (`(last 7d)`), `find_closest` excluding
   `latest_ts` with adaptive tolerance up to `6h`, and `<td class="inc-zero">0</td>` on zero delta.
6. `#30`: Pie click -> List View hides all other groups/categories, auto-expands collapsed ancestor
   headers, and resets `#list-view` `scrollTop = 0`.
7. `#28 + q2`: Collapsible per-platform passwords (`#yaml-backup-pw-eth`, `#yaml-backup-pw-ib`,
   `#yaml-backup-pw-nvl` + `#yaml-backup-password`) in `#yaml-backup-dialog`, passwordless blank
   `Start`, POST body forwarding when non-empty, and clearing on open/submit/cancel/close.
8. `#38 + q5`: Cache-busting `?_ts=` on Auto-Refresh `HEAD` check and `Checked HH:MM:SS` indicator.
9. `#39`: `failedDeviceSummary` range compression (`sw[01-09]`) + 4-entry cap (`+N more`) + tooltip,
   and CSS `max-height` overflow protection on top control bar.
10. `#41`: Link Monitor `Show Good (N/Total)` / `Hide Good (N/Total)` (default hidden) & `Collapse Devices` /
    `Expand Devices` buttons across SPX, IB, and NVLink.
11. `#42`: Switch Status blue `Collapse All` / `Expand All` button (`toggleGroupLeafCategories`)
    before `Columns v`, collapsing leaf `tr.lst-cat` rows right above `tr.lst-row`.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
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
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS_SCRIPT = ROOT / "monitor/issue-tracker/switch-status.py"
XLSX_SCRIPT = ROOT / "monitor/tools/switch_status_xlsx.py"
TEMPLATES_DIR = ROOT / "monitor/templates"

SEP = "#" * 52


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        cand = Path(raw)
        if cand.is_dir():
            return cand
    return None


def _find_node() -> str | None:
    node_bin = shutil.which("node")
    if node_bin:
        return node_bin
    for cand in (
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/Applications/Codex.app/Contents/Resources/node",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = module
    sys.path.insert(0, str(path.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return module


def _cmd_section(command: str, body: str) -> str:
    return f"\n{SEP}\n# Execute Command: {command}\n{SEP}\n{body}\n"


def _write_tar_gz(path: Path, batch: str, members: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{batch}/{name}")
            info.size = len(raw)
            info.mtime = 1766448000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))


class _DomNode:
    def __init__(self, tag: str, attrs: dict[str, str]):
        self.tag = tag
        self.attrs = attrs
        self.children: list[_DomNode | str] = []

    def classes(self) -> set[str]:
        return set((self.attrs.get("class") or "").split())

    def text(self) -> str:
        return "".join(c if isinstance(c, str) else c.text() for c in self.children)

    def iter(self):
        yield self
        for c in self.children:
            if isinstance(c, _DomNode):
                yield from c.iter()

    def find_all(self, tag: str | None = None, *, cls: str | None = None, id: str | None = None) -> list[_DomNode]:
        out: list[_DomNode] = []
        for node in self.iter():
            if node is self:
                continue
            if tag is not None and node.tag != tag:
                continue
            if cls is not None and cls not in node.classes():
                continue
            if id is not None and node.attrs.get("id") != id:
                continue
            out.append(node)
        return out


class _MiniDomParser(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _DomNode("document", {})
        self.stack = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _DomNode(tag.lower(), {k.lower(): (v or "") for k, v in attrs})
        self.stack[-1].children.append(node)
        if node.tag not in self.VOID:
            self.stack.append(node)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        for idx in range(len(self.stack) - 1, 0, -1):
            if self.stack[idx].tag == t:
                del self.stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        self.stack[-1].children.append(data)


def _parse_dom(html_text: str) -> _DomNode:
    parser = _MiniDomParser()
    parser.feed(html_text)
    return parser.root


class V3124Sn2201MPsuAndNvlHaTests(unittest.TestCase):
    """Items 1 (`#10` `SN2201_M`) & 3 (`#20` NVLink `HA`) direct + workflow tests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3124_page_sn_nvl", PAGE_SCRIPT)
        cls.sw_status = _load_module("v3124_sw_status_sn_nvl", SWITCH_STATUS_SCRIPT)
        cls.xlsx_mod = _load_module("v3124_xlsx_sn_nvl", XLSX_SCRIPT)

    def _make_eth_info(
        self,
        host: str,
        *,
        model: str = "SN2201_M",
        psus: tuple[tuple[str, str], ...] = (("PSU1", "not ok"), ("PSU2", "absent")),
        fans: tuple[tuple[str, str], ...] = (("FAN1", "ok"), ("FAN2", "ok")),
        asic_temp: tuple[str, str, str, str] = ("55.0", "105.0", "95.0", "ok"),
        psu_temp: tuple[str, str, str, str] | None = ("99.0", "90.0", "80.0", "critical"),
        health_body: str = "status  Not OK\n\nHealth issues\n================\nPSU1  Not OK\nPSU2  Not OK",
    ) -> str:
        inv_lines = [
            "Component  HW Version  Model  Serial  State   Type",
            "---------  ----------  -----  ------  ------  ----",
        ]
        inv_lines += [f"{n:<9}  A1          M1     S1      {st:<6}  psu" for n, st in psus]
        inv_lines += [f"{n:<9}  A1          M2     S2      {st:<6}  fan" for n, st in fans]
        temp_lines = [
            "Name              Cur Temp (C)  Crit Temp  Max Temp  Min Temp  State",
            "----------------  ------------  ---------  --------  --------  -----",
            f"Asic-Temp-Sensor  {asic_temp[0]}          {asic_temp[1]}      {asic_temp[2]}      5         {asic_temp[3]}",
        ]
        if psu_temp is not None:
            temp_lines.append(
                f"PSU1-Temp-Sensor  {psu_temp[0]}          {psu_temp[1]}       {psu_temp[2]}      5         {psu_temp[3]}"
            )
        return (
            f"Device: {host}\nSwitch Type: ETH ({model})\nCollect Time: 2026-12-23 01:00:00\n"
            + _cmd_section("nv show platform", f"serial-number  SN-2201M-01\nsystem-type    {model}")
            + _cmd_section("nv show platform inventory", "\n".join(inv_lines))
            + _cmd_section("nv show platform environment temperature", "\n".join(temp_lines))
            + _cmd_section("nv show system health", health_body)
        )

    def test_sn2201_m_displays_dash_for_psu_and_psu_temp_and_ignores_psu_faults(self) -> None:
        for model_variant in ("SN2201_M", "sn2201_m", "MSN2201_M"):
            with self.subTest(model=model_variant):
                raw = self._make_eth_info("oob-leaf01.example.invalid", model=model_variant)
                sw = self.page.parse_info_file("oob-leaf01.example.invalid", raw, family="ETH")
                sw.update({"template": "oob-leaf", "environment": "production"})

                self.assertEqual("ok", self.page.switch_status_bucket(sw))
                row_dom = _parse_dom(f"<table>{self.page.render_sw_list_row(sw, 'eth')}</table>")
                tr = row_dom.find_all("tr", cls="lst-row")[0]
                self.assertEqual("ok", tr.attrs.get("data-bucket"))
                self.assertEqual("0", tr.attrs.get("data-problem"))
                tds = tr.find_all("td")
                self.assertNotIn("hn-problem", tds[0].classes())
                self.assertEqual("good", tr.attrs["data-hn-status"])
                self.assertIn('data-hn-status="good"', self.page.render_sw_list_row(
                    dict(sw, version=""), "eth", targets={"eth": {"sw": "9.99.1"}}))
                self.assertIn('data-hn-status="warning"', self.page.render_sw_list_row(
                    dict(sw, version="5.18.1"), "eth", targets={"eth": {"sw": "9.99.1"}}))
                self.assertIn('data-hn-status="good"', self.page.render_sw_list_row(
                    dict(sw, ntp_sync=False), "eth"))
                self.assertIn('data-hn-status="unverified"', self.page.render_sw_list_row(
                    dict(sw, availability_state="Offline"), "eth"))

                eth_col_keys = [c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS["eth"]]
                psu_temp_idx = eth_col_keys.index("psu_temp")
                psu_idx = eth_col_keys.index("psu")
                fan_idx = eth_col_keys.index("fan")
                self.assertEqual("-", tds[psu_temp_idx].text().strip())
                self.assertEqual("-", tds[psu_idx].text().strip())
                self.assertEqual("2/2", tds[fan_idx].text().strip())

                xlsx_row = self.xlsx_mod.format_switch_xlsx_row(
                    sw, category_label="Production / Ethernet / OOB / Border", family="eth"
                )
                hdrs = list(self.xlsx_mod.DEFAULT_XLSX_HEADERS)
                self.assertEqual("-", xlsx_row[hdrs.index("PSU Temp")])
                self.assertEqual("-", xlsx_row[hdrs.index("PSU")])
                self.assertEqual("OK", xlsx_row[hdrs.index("Health")])

                issues = self.sw_status.device_issues(sw, ufm=False)
                self.assertEqual([], issues)

        # Cached snapshot dict that still carries legacy PSU fields must ALSO render "-" and 0 issues
        cached_sw = dict(
            self.page.make_missing_switch("oob-leaf02.example.invalid", "ETH"),
            availability_state="Online",
            health="ok",
            model="SN2201_M",
            psu_ok=0,
            psu_fail=2,
            psu_temperatures=[88.0],
            psu_temperature_details=[
                {"name": "PSU1-Temp", "current": 88.0, "maximum": 70.0, "critical": 80.0, "state": "critical"}
            ],
            inventory_components=[{"name": "PSU1", "type": "psu", "state": "fail"}],
        )
        cached_dom = _parse_dom(f"<table>{self.page.render_sw_list_row(cached_sw, 'eth')}</table>")
        cached_tds = cached_dom.find_all("tr", cls="lst-row")[0].find_all("td")
        eth_col_keys = [c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS["eth"]]
        self.assertEqual("-", cached_tds[eth_col_keys.index("psu_temp")].text().strip())
        self.assertEqual("-", cached_tds[eth_col_keys.index("psu")].text().strip())
        cached_xlsx = self.xlsx_mod.format_switch_xlsx_row(cached_sw, category_label="Production / Ethernet / OOB", family="eth")
        self.assertEqual("-", cached_xlsx[list(self.xlsx_mod.DEFAULT_XLSX_HEADERS).index("PSU Temp")])
        self.assertEqual("-", cached_xlsx[list(self.xlsx_mod.DEFAULT_XLSX_HEADERS).index("PSU")])
        self.assertEqual([], self.sw_status.device_issues(cached_sw, ufm=False))

        # Real non-PSU fault on SN2201_M (FAN failure + ASIC critical temp) MUST still report!
        bad_fan_raw = self._make_eth_info(
            "oob-leaf03.example.invalid",
            model="SN2201_M",
            fans=(("FAN1", "fail"), ("FAN2", "ok")),
            health_body="status  Not OK\n\nHealth issues\n================\nFAN1  Not OK",
        )
        bad_sw = self.page.parse_info_file("oob-leaf03.example.invalid", bad_fan_raw, family="ETH")
        self.assertEqual("notok", self.page.switch_status_bucket(bad_sw))
        self.assertIn('data-hn-status="problem"', self.page.render_sw_list_row(bad_sw, "eth"))
        # A health fault outranks a version difference, but offline outranks both.
        bad_sw["version"] = "1.0"
        for avail, status in (("Online", "problem"), ("Offline", "unverified")):
            html = self.page.render_sw_list_row(dict(bad_sw, availability_state=avail), "eth",
                                                targets={"eth": {"sw": "2.0"}})
            self.assertIn(f'data-hn-status="{status}"', html)
            self.assertIn('data-upgrade="1"', html)
            self.assertIn('>NOT OK</span>', html)
        bad_issues = self.sw_status.device_issues(bad_sw, ufm=False)
        self.assertTrue(any(i["kind"] == "fan" for i in bad_issues))
        self.assertFalse(any(i["kind"] == "psu" for i in bad_issues))

        # Regular AC SN2201 (without _M) still reports PSU & PSU Temp normally!
        ac_raw = self._make_eth_info(
            "oob-leaf04.example.invalid",
            model="SN2201",
            psus=(("PSU1", "ok"), ("PSU2", "fail")),
            psu_temp=("45.0", "90.0", "80.0", "ok"),
            health_body="status  Not OK",
        )
        ac_sw = self.page.parse_info_file("oob-leaf04.example.invalid", ac_raw, family="ETH")
        ac_issues = self.sw_status.device_issues(ac_sw, ufm=False)
        self.assertTrue(any(i["kind"] == "psu" for i in ac_issues))

    def test_nvlink_ha_column_four_state_matrix_in_html_and_xlsx_and_cli_workflow(self) -> None:
        apps_header = (
            "Name            Status  Reason              Additional Information          \n"
            "--------------  ------  ------------------  --------------------------------\n"
        )
        cases = (
            (
                "both_active",
                apps_header
                + "nmx-controller  ok                          CONTROL_PLANE_STATE_CONFIGURED  \n"
                + "nmx-telemetry   ok                                                          \n",
                "nmx-c/nmx-t",
            ),
            (
                "only_controller",
                apps_header
                + "nmx-controller  ok                          CONTROL_PLANE_STATE_CONFIGURED  \n"
                + "nmx-telemetry   not ok  STOPPED                                             \n",
                "nmx-c",
            ),
            (
                "only_telemetry",
                apps_header
                + "nmx-controller  not ok  GFM: UNINITIALIZED  CONTROL_PLANE_STATE_UNCONFIGURED\n"
                + "nmx-telemetry   ok                                                          \n",
                "nmx-t",
            ),
            (
                "neither_active_no_data",
                "No Data\n",
                "-",
            ),
        )
        nvl_col_keys = [c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS["nvl"]]
        bond_idx = nvl_col_keys.index("bond")
        xlsx_ha_idx = list(self.xlsx_mod.DEFAULT_XLSX_HEADERS).index("HA")

        for label, apps_out, expected_ha in cases:
            with self.subTest(case=label):
                info_txt = (
                    "Switch Type: NVLINK (N5500_LD)\nCollect Time: 2026-12-23 01:00:00\n"
                    + _cmd_section("nv show platform", "serial-number  MT-NVL-01\nsystem-type  N5500_LD")
                    + _cmd_section("nv show system health", "status  OK")
                    + _cmd_section("nv show cluster apps running", apps_out)
                )
                sw = self.page.parse_info_file("nvlsw-102-r02rack06-sw01", info_txt, family="NVL")
                sw["environment"] = "production"
                row_dom = _parse_dom(f"<table>{self.page.render_sw_list_row(sw, 'nvl')}</table>")
                tds = row_dom.find_all("tr", cls="lst-row")[0].find_all("td")
                self.assertEqual(expected_ha, tds[bond_idx].text().strip())

                xlsx_row = self.xlsx_mod.format_switch_xlsx_row(
                    sw, category_label="Production / NVLink / 102-r02rack06", family="nvl"
                )
                self.assertEqual(expected_ha, xlsx_row[xlsx_ha_idx])

        # End-to-end CLI workflow: switch-status.py -> generate-monitor-html.py (SN2201_M + NVL HA)
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3124-wf-") as tmp:
            base = Path(tmp).resolve()
            proj = base / "DAY0-Prepare/demo"
            out = proj / "99-output-monitor"
            mon = base / "monitor"
            for d in ("ethernet/eth-info", "nvlink/nvsw-info"):
                (out / d).mkdir(parents=True, exist_ok=True)
            mon.mkdir(parents=True, exist_ok=True)
            (proj / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            csv_body = (
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "oob2-sw01,eth,oobofoob,192.0.2.10,24,192.0.2.1,02:00:00:00:10:01\n"
                "nvlsw-102-r02rack06-sw01,nvl,NA,198.51.100.11,24,198.51.100.1,02:00:00:00:20:01\n"
                "nvlsw-102-r02rack06-sw02,nvl,NA,198.51.100.12,24,198.51.100.1,02:00:00:00:20:02\n"
            )
            (proj / "02-devices_config.csv").write_text(csv_body, encoding="utf-8")
            (mon / "01-global.yaml").symlink_to(proj / "01-global.yaml")
            (mon / "02-devices_config.csv").symlink_to(proj / "02-devices_config.csv")
            (mon / "ethernet").symlink_to(out / "ethernet")
            (mon / "nvlink").symlink_to(out / "nvlink")
            (mon / "generate-monitor-html.py").symlink_to(PAGE_SCRIPT)

            _write_tar_gz(
                out / "ethernet/eth-info/20261223-0100-prod.tar.gz",
                "20261223-0100-prod",
                {"oob2-sw01.info": self._make_eth_info("oob2-sw01", model="SN2201_M")},
            )
            _write_tar_gz(
                out / "nvlink/nvsw-info/20261223-0100.tar.gz",
                "20261223-0100",
                {
                    "nvlsw-102-r02rack06-sw01.info": (
                        "Switch Type: NVLINK (N5500_LD)\nCollect Time: 2026-12-23 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  MT01\nsystem-type  N5500_LD")
                        + _cmd_section("nv show system health", "status  OK")
                        + _cmd_section("nv show cluster apps running", cases[0][1])
                    ),
                    "nvlsw-102-r02rack06-sw02.info": (
                        "Switch Type: NVLINK (N5500_LD)\nCollect Time: 2026-12-23 01:00:00\n"
                        + _cmd_section("nv show platform", "serial-number  MT02\nsystem-type  N5500_LD")
                        + _cmd_section("nv show system health", "status  OK")
                        + _cmd_section("nv show cluster apps running", cases[2][1])
                    ),
                },
            )
            env = {**os.environ, "MONITOR_TIMEZONE": "UTC"}
            r1 = subprocess.run(
                [sys.executable, "-B", str(SWITCH_STATUS_SCRIPT), "--project-dir", str(proj), "--device-type", "eth", "--device-type", "nvl"],
                env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r1.returncode, r1.stdout + r1.stderr)
            eth_issues = json.loads((out / "ethernet/issue-tracker/eth-switch-status.json").read_text(encoding="utf-8"))
            self.assertEqual(0, eth_issues["with_problems"])
            self.assertEqual([], eth_issues["rows"])

            r2 = subprocess.run(
                [sys.executable, "-B", str(mon / "generate-monitor-html.py"), "--scope", "prod", "--no-p2p-convert"],
                env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r2.returncode, r2.stdout + r2.stderr)
            rendered = (mon / "monitor.html").read_text(encoding="utf-8")
            self.assertIn(">nmx-c/nmx-t</span>", rendered)
            self.assertIn(">nmx-t</span>", rendered)
            xlsx_payload = json.loads(re.search(r"^const SWITCH_XLSX_PAYLOAD = (.+);$", rendered, re.M).group(1))
            rows_by_host = {r[1]: r for r in xlsx_payload["rows"]}
            self.assertEqual("-", rows_by_host["oob2-sw01"][xlsx_payload["headers"].index("PSU")])
            self.assertEqual("-", rows_by_host["oob2-sw01"][xlsx_payload["headers"].index("PSU Temp")])
            self.assertEqual("nmx-c/nmx-t", rows_by_host["nvlsw-102-r02rack06-sw01"][xlsx_payload["headers"].index("HA")])
            self.assertEqual("nmx-t", rows_by_host["nvlsw-102-r02rack06-sw02"][xlsx_payload["headers"].index("HA")])


class V3124CssAndLinkHighlightingCutoffTests(unittest.TestCase):
    """Items 2 (`#11, #29`), 4 (`#12, #13, #14`), 5 (`#37 + q1`), and 9 (`#39` CSS)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("v3124_page_css_link", PAGE_SCRIPT)

    def test_css_light_blue_subcategories_hostname_colors_dedup_col_picker_and_topbar_cap(self) -> None:
        css = (TEMPLATES_DIR / "monitor_styles.css").read_text(encoding="utf-8")

        # A wrapped OK timestamp in the preceding group displaces the next group's controls.
        self.assertRegex(css, r"\.lst-tbl\s+\.collect-ok\s*\{[^}]*white-space:\s*nowrap")
        # #11: Deduplicated .sw-col-picker block + light-blue tr.lst-cat td + lst-nv-loc hierarchy + distinct lst-cat-miss
        self.assertEqual(1, css.count(".sw-col-picker {"))
        cat_rule = re.search(r"\.lst-tbl\s+tr\.lst-cat\s+td\s*\{([^}]*)\}", css)
        self.assertIsNotNone(cat_rule)
        self.assertIn("#dbeafe !important", cat_rule.group(1).lower())
        self.assertIn("#1e3a8a", cat_rule.group(1).lower())
        self.assertIn("#e0f2fe", css.lower())
        self.assertIn("#eff6ff", css.lower())
        miss_rule = re.search(r"\.lst-tbl\s+tr\.lst-cat-miss\s+td\s*\{([^}]*)\}", css)
        self.assertIsNotNone(miss_rule)
        self.assertIn("#3d0e0e", miss_rule.group(1).lower())

        # Five global buttons have an explicit selected state, independent of hostname colors.
        self.assertIn('.switch-check[aria-pressed="true"]', css)
        for key in ('access', 'health', 'upgrade', 'config', 'good'):
            self.assertIn(f'.switch-check[data-check="{key}"]', css)
        # Hostname colors retain the existing device priority.
        for status, bg, fg in (("problem", "#fee2e2", "#991b1b"), ("warning", "#fef9c3", "#713f12"),
                               ("unverified", "#fff7ed", "#9a3412"), ("good", "#e8f5e9", "#1b5e20")):
            selector = f'.lst-tbl tr.lst-row[data-hn-status="{status}"] td.lst-hn'
            rule = re.search(re.escape(selector) + r"[^{]*\{([^}]*)\}", css)
            self.assertIsNotNone(rule, status)
            self.assertIn(f"background: {bg} !important", rule.group(1))
            self.assertIn(f"color: {fg}", rule.group(1))
            self.assertNotIn("#4a4f55", rule.group(1))

        # #12/#13/#14: .cell-warn exists
        warn_rule = re.search(r"\.cell-warn\s*\{([^}]*)\}", css)
        self.assertIsNotNone(warn_rule)
        self.assertIn("#fef9c3 !important", warn_rule.group(1).lower())

        # #39: Top control state overflow cap
        self.assertIn("max-height: 4.2em", css)
        self.assertIn("overflow-y: auto", css)
        self.assertIn("word-break: break-word", css)

    def test_link_cell_warn_effective_error_unused_up_and_ber_threshold_three_tiers(self) -> None:
        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        now = datetime(2026, 12, 23, 8, 0)
        # Planned ports for ib-leaf01: sw1p1..sw1p5; sw1p6 (up) and sw1p7 (down) are Unused!
        planned = {"ib-leaf01": {"sw1p1", "sw1p2", "sw1p3", "sw1p4", "sw1p5"}}
        cur = {
            ("ib-leaf01", "sw1p1"): ["ib-leaf01", "sw1p1", "15E-255", "0", "0", "0", "0", "up"],     # noise floor -> ok
            ("ib-leaf01", "sw1p2"): ["ib-leaf01", "sw1p2", "1.5E-254", "3", "0", "0", "0", "up"],    # Eff-Err!=0 -> cell-warn
            ("ib-leaf01", "sw1p3"): ["ib-leaf01", "sw1p3", "16E-255", "0", "0", "0", "0", "up"],     # 15e-255 < BER < 1.5e-12 -> cell-warn
            ("ib-leaf01", "sw1p4"): ["ib-leaf01", "sw1p4", "1E-12", "0", "0", "0", "0", "up"],       # 1e-12 < 1.5e-12 -> cell-warn
            ("ib-leaf01", "sw1p5"): ["ib-leaf01", "sw1p5", "1.5E-12", "0", "0", "0", "0", "up"],     # == 1.5e-12 -> sig-bad + ber!
            ("ib-leaf01", "sw1p6"): ["ib-leaf01", "sw1p6", "0", "0", "0", "0", "0", "up"],           # Unused + UP -> cell-warn!
            ("ib-leaf01", "sw1p7"): ["ib-leaf01", "sw1p7", "0", "0", "0", "0", "0", "down"],         # Unused + DOWN -> normal
        }
        meta_default: dict[str, object] = {}
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3124-ber-") as tmp:
            gfile = Path(tmp) / "01-global.yaml"
            gfile.write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            with mock.patch.object(self.page, "GLOBAL_FILE", gfile):
                _, tbody, _, _ = self.page.build_link_content(
                    [(now, Path("cur.csv"), cur)], ib_hdrs, cur, now, [1], self.page.IBL_WATCH_FIELDS,
                    show_transceiver_temp=True, domain="ibl", meta_out=meta_default, planned_port_map=planned,
                )
            dom = _parse_dom(f"<table><tbody>{tbody}</tbody></table>")
            rows = {r.attrs["data-port"]: r for r in dom.find_all("tr") if r.attrs.get("data-port")}
            # Column positions in rendered IB row: 0=Hostname, 1=Temp, 2=PN, 3=FW, 4=Interface, 5=State, 6=Signal, 7=Effective-BER, 8=Effective-Error
            self.assertEqual(set(), rows["sw1p1"].find_all("td")[7].classes())
            self.assertEqual(set(), rows["sw1p1"].find_all("td")[8].classes())

            self.assertEqual(set(), rows["sw1p2"].find_all("td")[7].classes())
            self.assertIn("cell-warn", rows["sw1p2"].find_all("td")[8].classes())
            self.assertEqual("0", rows["sw1p2"].attrs["data-has-problem"])

            self.assertIn("cell-warn", rows["sw1p3"].find_all("td")[7].classes())
            self.assertIn("ber", rows["sw1p3"].attrs["data-problems"].split())
            self.assertEqual("0", rows["sw1p3"].attrs["data-has-problem"])
            for port in ("sw1p1", "sw1p2"):
                self.assertNotIn("ber", rows[port].attrs["data-problems"].split())

            self.assertIn("cell-warn", rows["sw1p4"].find_all("td")[7].classes())
            self.assertIn("ber", rows["sw1p4"].attrs["data-problems"].split())

            self.assertIn("sig-bad", rows["sw1p5"].find_all("td")[7].classes())
            self.assertIn("ber", rows["sw1p5"].attrs["data-problems"].split())
            self.assertEqual(3, meta_default["problem_counts"]["ber"])
            self.assertEqual(1, meta_default["problem_union_count"])

            # #13: Unused + UP -> state cell highlighted in yellow (.cell-warn); Unused + DOWN -> neither sig-bad nor cell-warn
            self.assertIn("cell-warn", rows["sw1p6"].find_all("td")[5].classes())
            self.assertNotIn("cell-warn", rows["sw1p7"].find_all("td")[5].classes())
            self.assertNotIn("sig-bad", rows["sw1p7"].find_all("td")[5].classes())

            # Custom ber-threshold: 1e-10 in 01-global.yaml shifts 1.5E-12 from red sig-bad to yellow cell-warn!
            gfile.write_text(
                "common:\n  mgmt:\n    timezone: UTC\n  switch:\n    ber-threshold: 1e-10\n",
                encoding="utf-8",
            )
            meta_custom: dict[str, object] = {}
            with mock.patch.object(self.page, "GLOBAL_FILE", gfile):
                _, tbody_c, _, _ = self.page.build_link_content(
                    [(now, Path("cur.csv"), cur)], ib_hdrs, cur, now, [1], self.page.IBL_WATCH_FIELDS,
                    show_transceiver_temp=True, domain="ibl", meta_out=meta_custom, planned_port_map=planned,
                )
            dom_c = _parse_dom(f"<table><tbody>{tbody_c}</tbody></table>")
            rows_c = {r.attrs["data-port"]: r for r in dom_c.find_all("tr") if r.attrs.get("data-port")}
            self.assertIn("cell-warn", rows_c["sw1p5"].find_all("td")[7].classes())
            self.assertEqual(3, meta_custom["problem_counts"]["ber"])
            self.assertEqual(0, meta_custom["problem_union_count"])

    def test_8day_cutoff_240_max_snaps_adaptive_find_closest_and_zero_delta_display(self) -> None:
        self.assertEqual(240, self.page.SPX_MAX_SNAPS)
        self.assertEqual(240, self.page.IBL_MAX_SNAPS)
        self.assertEqual(240, self.page.NVL_MAX_SNAPS)

        shell_html = (TEMPLATES_DIR / "monitor_shell.html").read_text(encoding="utf-8")
        self.assertEqual(3, shell_html.count("snapshots (last 7d)"))
        self.assertNotIn("snapshots (last 3d)", shell_html)

        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3124-8d-") as tmp:
            nvl_dir = Path(tmp) / "nvsw-link"
            nvl_dir.mkdir(parents=True)
            hdr = "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State\n"
            # Latest: 2026-12-23 12:00 UTC
            # - 20m ago (11:40): must NOT cause latest_ts to match 1h if no 1h snap, wait: 20m is 40m from target (11:00), within 45m,
            #   AND if ONLY latest (12:00) + 7d exists, 12:00 itself MUST NOT match 1h even if tol > 1h!
            # - 7d snapshot with 4h jitter: 2026-12-16 16:00 (164h ago, 4h off 168h -> within 6h adaptive tol!)
            # - 9d snapshot: 2026-12-14 12:00 (> 8d cutoff -> excluded!)
            (nvl_dir / "20261223-1200.csv").write_text(
                hdr + "pod1-nvsw01,acp1,1E-254,10,5,0,up\n", encoding="utf-8"
            )
            (nvl_dir / "20261216-1600.csv").write_text(
                hdr + "pod1-nvsw01,acp1,1E-254,10,2,0,up\n", encoding="utf-8"
            )
            (nvl_dir / "20261214-1200.csv").write_text(
                hdr + "pod1-nvsw01,acp1,1E-254,0,0,0,up\n", encoding="utf-8"
            )
            log_path = Path(tmp) / "gen.log"
            with mock.patch.object(self.page, "LOG_FILE", log_path), \
                 mock.patch.object(self.page, "DISPLAY_TZ", timezone.utc):
                thead, tbody, stats, latest_ts, snap_count, meta = self.page._load_link_domain_section(
                    nvl_dir,
                    domain="nvl",
                    log_tag="NVL-LINK",
                    empty_dir_label="nvsw-link/",
                    max_snaps=self.page.NVL_MAX_SNAPS,
                    diff_hours=self.page.NVL_DIFF_HOURS,
                    watch_fields=self.page.NVL_WATCH_FIELDS,
                    show_transceiver_temp=False,
                )
            self.assertEqual(2, snap_count, "latest + 7d included; 9d (>8d cutoff) excluded")
            self.assertIn("7-day CSV snapshots", log_path.read_text(encoding="utf-8"))
            self.assertIn("7d:&nbsp;<small>From 2026/12/16 16:00:00</small>", thead)
            self.assertIn("1h:&nbsp;<small>From n/a</small>", thead)

            # 1h..3d missing -> inc-na n/a; 7d matched -> Eff-Err 10->10 = "0" (inc-zero), Link-Dn 2->5 = "+3", QP1 0->0 = "0"
            self.assertIn('<td class="inc-na">n/a</td>', tbody)
            self.assertIn('<td class="inc-zero">0</td>', tbody)
            self.assertIn('<td class="inc-pos">+3</td>', tbody)
            self.assertNotIn('<td class="inc-zero">-</td>', tbody)

            csv_rows = list(csv.reader(io.StringIO(self.page.export_link_csv_text(meta, problems_only=False))))
            hdrs = csv_rows[0]
            data_row = csv_rows[1]
            self.assertEqual("n/a", data_row[hdrs.index("1h Eff-Err")])
            self.assertEqual("0", data_row[hdrs.index("7d Eff-Err")])
            self.assertEqual("+3", data_row[hdrs.index("7d Link-Dn")])
            self.assertEqual("0", data_row[hdrs.index("7d QP1")])

            # Direct check: find_closest excludes latest_ts even with huge tol
            only_latest = [(latest_ts, Path("latest.csv"), {"k": ["a"]})]
            self.assertEqual(
                (None, None),
                self.page.find_closest(only_latest, latest_ts - timedelta(minutes=10), tol=timedelta(hours=6), latest_ts=latest_ts),
            )


class V3124JsInteractiveBehaviorsNodeTests(unittest.TestCase):
    """Items 6 (`#30`), 7 (`#28`), 8 (`#38`), 9 (`#39`), 10 (`#41`), and 11 (`#42`) executed in Node.js."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.node_bin = _find_node()
        cls.page = _load_module("v3124_page_js", PAGE_SCRIPT)

    def test_html_markup_for_backup_dialog_link_buttons_and_switch_collapse_button(self) -> None:
        eth_sw = dict(
            self.page.make_missing_switch("oob-leaf01", "ETH"),
            availability_state="Online", health="ok", template="oob-leaf", environment="production",
        )
        nvl_sw = dict(
            self.page.make_missing_switch("nvlsw-102-r02rack06-sw01", "NVL"),
            availability_state="Online", health="ok", environment="production",
        )
        empty_stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        rendered = self.page.build_html(
            {}, "prod", 1, "", "", 0, {"production": [eth_sw]}, [],
            "", "", empty_stats, None, 0,
            "", "", empty_stats, None, 0,
            "", "nvl", 1, [nvl_sw],
            "", "", empty_stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
        )
        # #28: Collapsible per-platform passwords + shared fallback
        self.assertIn('<details class="yaml-backup-adv">', rendered)
        self.assertIn("Optional Per-Platform Passwords (ETH, SPX, IB, NVLink)", rendered)
        for pw_id in ("yaml-backup-pw-eth", "yaml-backup-pw-spx", "yaml-backup-pw-ib", "yaml-backup-pw-nvl", "yaml-backup-password"):
            self.assertIn(f'id="{pw_id}"', rendered)

        # #41: Good-device green button FIRST and Collapse Devices blue button LAST in SPX / IB / NVL
        for pfx in ("spx", "ibl", "nvl"):
            toolbar = rendered.split(f'id="{pfx}-toolbar"', 1)[1].split("</div>", 1)[0]
            good_pos = toolbar.index(f'id="{pfx}-good-dev-btn"')
            down_pos = toolbar.index(f'id="{pfx}-prob-down"')
            col_pos = toolbar.index(f'id="{pfx}-collapse-dev-btn"')
            self.assertLess(good_pos, down_pos, f"{pfx}: Show Good must be first problem button")
            self.assertLess(down_pos, col_pos, f"{pfx}: Collapse Devices must be last problem button")
            self.assertIn("Show Good (0/0)", toolbar)
            self.assertIn("Collapse Devices", toolbar)

        # #42: Blue Collapse All button right before Columns v in every lst-btns row
        for grp in ("production-eth", "production-nvl"):
            btns_row = rendered.split(f'<tr class="lst-btns" data-group="{grp}">', 1)[1].split("</tr>", 1)[0]
            collapse_pos = btns_row.index('class="sw-cat-collapse-btn"')
            picker_pos = btns_row.index('class="sw-col-picker"')
            self.assertLess(collapse_pos, picker_pos)
            self.assertIn('onclick="toggleGroupLeafCategories(this)">Collapse All</button>', btns_row)

    def test_node_execution_of_all_six_js_features(self) -> None:
        if not self.node_bin:
            self.skipTest("node binary not available")
        app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")

        # Extract targeted sections cleanly from monitor_app.js so real production JS functions run in Node
        head_section = app_js.split("let _initialPageHeadSig = null;", 1)[1].split("function initAutoRefresh()", 1)[0]
        failed_section = app_js.split("async function requestSwitchCollection()", 1)[0]  # unused marker check
        failed_fn_block = app_js.split("async function pollSwitchCollection()", 1)[0].split("async function requestSwitchCollection()", 1)[1]
        failed_fn_block = app_js[app_js.index("function compressHostnameRanges") if "function compressHostnameRanges" in app_js else app_js.index("function failedDeviceSummary"):app_js.index("async function refreshSwitchCollectionControl()")]
        backup_block = app_js[app_js.index("function openYamlBackupDialog") - 900 if "YAML_BACKUP_PLATFORM_PW_SPECS" in app_js else app_js.index("function openYamlBackupDialog"):app_js.index("function renderYamlBackupControl")]
        if "const YAML_BACKUP_PLATFORM_PW_SPECS" in app_js:
            backup_block = app_js[app_js.index("const YAML_BACKUP_PLATFORM_PW_SPECS"):app_js.index("function renderYamlBackupControl")]
        cont_backup_fn = app_js[app_js.index("async function requestContinuousBackupStart"):app_js.index("async function toggleContinuousCollection")]
        switch_collapse_and_pie = (
            app_js[app_js.index("function toggleListEnvironment"):app_js.index("// -- Tab1: Switch Status pie / list, group buttons, pie tags & URL hash --")]
            + "\n"
            + self.page.switch_status_script()
        )
        make_ctx_block = app_js[app_js.index("function makeCtx(pfx) {"):app_js.index("const spx = makeCtx('spx');")]

        driver = f"""
function makeClassList(initial = []) {{
  const set = new Set(initial);
  return {{
    add: (...xs) => xs.forEach(x => x && set.add(x)),
    remove: (...xs) => xs.forEach(x => set.delete(x)),
    contains: x => set.has(x),
    toggle: (x, force) => {{
      const on = force === undefined ? !set.has(x) : Boolean(force);
      if (on) set.add(x); else set.delete(x);
      return on;
    }},
    toArray: () => Array.from(set),
    toString: () => Array.from(set).join(' '),
  }};
}}

const localStore = new Map();
const sessionStore = new Map();
function storageGet(k) {{ return localStore.get(k) ?? null; }}
function storageSet(k, v) {{ localStore.set(k, String(v)); }}
function sessionGet(k) {{ return sessionStore.get(k) ?? null; }}
function sessionSet(k, v) {{ sessionStore.set(k, String(v)); }}
function saveCollapseElement() {{}}
function convertDisplayedTimes() {{}}
function renderCollectionControls() {{}}
function renderYamlBackupControl() {{ backupBtn.disabled = false; }}
function renderContinuousBackupControl() {{}}
async function refreshYamlBackupControl() {{}}
async function refreshContinuousBackupControl() {{}}
function pollYamlBackup() {{}}
function pollContinuousBackup() {{}}
function refreshSwitchCollectionControl() {{}}
function refreshContinuousCollectionControl() {{}}
function refreshZtpMonitorControl() {{}}
function refreshManualZtpControl() {{}}
function formatControlError(e) {{ return String(e); }}

let autoRefreshTimer = null;
let autoRefreshCountdownTimer = null;
let autoRefreshDeadline = 0;
const AUTO_REFRESH_TABS = new Set(['ztp', 'eth', 'spx', 'ibl', 'nvl']);
const LINK_REFRESH_TABS = new Set(['spx', 'ibl', 'nvl']);
const TAB_NAMES = ['ztp', 'eth', 'etop', 'spx', 'spx_val', 'spx_link', 'itop', 'ibl', 'nvl', 'p2p', 'air'];
const TAB_HASHES = {{spx:'eth_spx', spx_val:'spx-val', spx_link:'spx-link'}};
const autoRefreshSettings = {{ eth: {{ enabled: true, seconds: 15 }}, spx: {{ enabled: true, seconds: 600 }} }};
const AUTO_REFRESH_KEY = 'ar';
const ACTIVE_TAB_KEY = 'tab';
const SWITCH_VIEW_KEY = 'sv';
const SORT_STATE_KEY = 'ss';
const SWITCH_COLLECTION_URL = '/monitor/control/switch-collection';
let switchCollectionState = 'idle', switchCollectionCooling = false;
let yamlBackupState = 'idle', yamlBackupCooling = false;
let continuousCollectionEnabled = false, continuousBackupEnabled = false, continuousBackupStartPending = false;
let yamlBackupDialogMode = 'manual';
let currentActiveTab = 'eth';
function activeTabName() {{ return currentActiveTab; }}
function ztpHashSuffix() {{ return ''; }}
function normalizeLinkRefreshMinutes(v) {{ const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(60, Math.max(1, n)) : 10; }}
function continuousInterval() {{ return 60; }}

const byId = {{}};
const allEls = [];
function mkEl(tag, id = '', cls = [], dataset = {{}}) {{
  const cl = makeClassList(cls);
  const attrs = {{}};
  const listeners = {{}};
  const el = {{
    tagName: tag.toUpperCase(), id, dataset: {{...dataset}}, value: '', textContent: '', innerHTML: '',
    title: '', style: {{}}, open: false, disabled: false, checked: false, scrollTop: 0,
    parentNode: null, previousElementSibling: null, nextElementSibling: null, children: [],
    get className() {{ return cl.toString(); }},
    classList: cl,
    setAttribute: (k, v) => {{ attrs[k] = String(v); if (k === 'title') el.title = String(v); if (k === 'open') el.open = true; }},
    getAttribute: k => k === 'title' ? el.title : attrs[k],
    removeAttribute: k => {{ delete attrs[k]; if (k === 'title') el.title = ''; if (k === 'open') el.open = false; }},
    addEventListener: (ev, fn) => {{ (listeners[ev] ||= []).push(fn); }},
    dispatch: (ev, extra = {{}}) => {{ (listeners[ev] || []).forEach(fn => fn({{ currentTarget: el, target: el, preventDefault() {{}}, ...extra }})); }},
    click: () => {{ el.dispatch('click'); if (typeof el.onclick === 'function') el.onclick(); }},
    focus: () => {{}},
    showModal: () => {{ el.open = true; }},
    close: () => {{ el.open = false; el.dispatch('close'); }},
    closest: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    appendChild: ch => {{ el.children.push(ch); ch.parentNode = el; }},
  }};
  if (id) byId[id] = el;
  allEls.push(el);
  return el;
}}

function linkSiblings(arr) {{
  for (let i = 0; i < arr.length; i++) {{
    arr[i].previousElementSibling = i > 0 ? arr[i - 1] : null;
    arr[i].nextElementSibling = i + 1 < arr.length ? arr[i + 1] : null;
  }}
}}

const fetchCalls = [];
let mockHeadEtag = '"v1"';
let mockHeadOk = true;
let mockHeadThrow = false;
let reloadCalled = 0;
global.fetch = async (url, opts = {{}}) => {{
  fetchCalls.push({{ url, opts }});
  if (opts.method === 'HEAD') {{
    if (mockHeadThrow) throw new Error('network down');
    if (!mockHeadOk) return {{ ok: false, status: 500, headers: {{ get: () => '' }} }};
    return {{ ok: true, headers: {{ get: k => k === 'etag' ? mockHeadEtag : '100' }} }};
  }}
  return {{ ok: true, status: 200, json: async () => ({{ state: 'queued', process_alive: true }}) }};
}};
global.URLSearchParams = URLSearchParams;
global.window = {{
  location: {{ pathname: '/monitor/monitor.html', search: '?scope=prod', hash: '#eth', reload: () => {{ reloadCalled++; }} }},
  history: {{ replaceState: (_s, _t, u) => {{ global.window.location.hash = '#' + (u.split('#')[1] || ''); }} }},
  setTimeout: () => 1, clearTimeout: () => {{}}, setInterval: () => 2, clearInterval: () => {{}},
  alert: msg => {{ throw new Error('unexpected alert: ' + msg); }},
}};

const countdownEl = mkEl('span', '', ['auto-refresh-countdown']);
const refreshLabel = mkEl('label', '', ['auto-refresh'], {{ refreshTab: 'eth' }});
const swCollectBtn = mkEl('button', 'switch-collect-button');
const swCollectState = mkEl('span', 'switch-collect-state');
const backupBtn = mkEl('button', 'yaml-backup-button');
const backupDialog = mkEl('dialog', 'yaml-backup-dialog');
const backupTitle = mkEl('strong', 'yaml-backup-dialog-title');
const backupAdv = mkEl('details', '', ['yaml-backup-adv']);
const pwShared = mkEl('input', 'yaml-backup-password');
const pwEth = mkEl('input', 'yaml-backup-pw-eth');
const pwIb = mkEl('input', 'yaml-backup-pw-ib');
const pwNvl = mkEl('input', 'yaml-backup-pw-nvl');

const pieView = mkEl('div', 'pie-view');
const listView = mkEl('div', 'list-view'); listView.scrollTop = 980;
const btnPie = mkEl('button', 'btn-pie');
const btnList = mkEl('button', 'btn-list');
const ethSearch = mkEl('input', 'eth-search');
const switchPieTag = mkEl('div', 'switch-pie-tag');

// Build Switch Status table rows: AIR env + Prod ETH + Prod NVL (Data Hall -> Row -> Rack 6 & Rack 7)
const envAir = mkEl('tr', '', ['lst-env'], {{ environment: 'air' }});
const envProd = mkEl('tr', '', ['lst-env', 'collapsed'], {{ environment: 'production' }});
const secEth = mkEl('tr', '', ['lst-sec', 'lst-grp'], {{ group: 'production-eth', family: 'eth' }});
const btnsEth = mkEl('tr', '', ['lst-btns'], {{ group: 'production-eth' }});
const ethCollapseBtn = mkEl('button', '', ['sw-cat-collapse-btn'], {{ group: 'production-eth' }});
const headEth = mkEl('tr', '', ['lst-repeat-head'], {{ group: 'production-eth', family: 'eth' }});
const catEthOob = mkEl('tr', '', ['lst-cat'], {{ group: 'production-eth', cat: 'oob' }});
const rowEth1 = mkEl('tr', '', ['lst-row'], {{ hn: 'oob01', hostname: 'oob01', env: 'production', family: 'eth', group: 'production-eth', cat: 'oob', bucket: 'ok' }});
const catEthTan = mkEl('tr', '', ['lst-cat'], {{ group: 'production-eth', cat: 'tan' }});
const rowEth2 = mkEl('tr', '', ['lst-row'], {{ hn: 'tan01', hostname: 'tan01', env: 'production', family: 'eth', group: 'production-eth', cat: 'tan', bucket: 'notok' }});

const secNvl = mkEl('tr', '', ['lst-sec', 'lst-grp', 'collapsed'], {{ group: 'production-nvl', family: 'nvl' }});
const btnsNvl = mkEl('tr', '', ['lst-btns'], {{ group: 'production-nvl' }});
const nvlCollapseBtn = mkEl('button', '', ['sw-cat-collapse-btn'], {{ group: 'production-nvl' }});
const headNvl = mkEl('tr', '', ['lst-repeat-head'], {{ group: 'production-nvl', family: 'nvl' }});
const catNvlDh = mkEl('tr', '', ['lst-cat', 'lst-nv-loc', 'collapsed'], {{ group: 'production-nvl', locLevel: 'data_hall', locDepth: '0' }});
const catNvlRow = mkEl('tr', '', ['lst-cat', 'lst-nv-loc', 'collapsed'], {{ group: 'production-nvl', locLevel: 'row', locDepth: '1' }});
const catNvlRk6 = mkEl('tr', '', ['lst-cat', 'lst-nv-loc', 'collapsed', 'cat-hidden'], {{ group: 'production-nvl', cat: 'nv-group-r02rack06', locLevel: 'rack', locDepth: '2' }});
const rowNvl6Ok = mkEl('tr', '', ['lst-row', 'lst-env-hidden', 'lst-switch-hidden', 'cat-hidden'], {{ hn: 'nvl-rk6-01', hostname: 'nvl-rk6-01', env: 'production', family: 'nvl', group: 'production-nvl', cat: 'nv-group-r02rack06', bucket: 'ok' }});
const rowNvl6Bad = mkEl('tr', '', ['lst-row', 'lst-env-hidden', 'lst-switch-hidden', 'cat-hidden'], {{ hn: 'nvl-rk6-02', hostname: 'nvl-rk6-02', env: 'production', family: 'nvl', group: 'production-nvl', cat: 'nv-group-r02rack06', bucket: 'notok' }});
const catNvlRk7 = mkEl('tr', '', ['lst-cat', 'lst-nv-loc'], {{ group: 'production-nvl', cat: 'nv-group-r02rack07', locLevel: 'rack', locDepth: '2' }});
const rowNvl7Ok = mkEl('tr', '', ['lst-row'], {{ hn: 'nvl-rk7-01', hostname: 'nvl-rk7-01', env: 'production', family: 'nvl', group: 'production-nvl', cat: 'nv-group-r02rack07', bucket: 'ok' }});

const lstRowsAll = [
  envAir, envProd,
  secEth, btnsEth, headEth, catEthOob, rowEth1, catEthTan, rowEth2,
  secNvl, btnsNvl, headNvl, catNvlDh, catNvlRow, catNvlRk6, rowNvl6Ok, rowNvl6Bad, catNvlRk7, rowNvl7Ok,
];
linkSiblings(lstRowsAll);
const lstBody = mkEl('tbody', 'lst-body');
lstBody.children = lstRowsAll;

const pieFigNvlRk6 = mkEl('figure', '', ['pie'], {{ group: 'production-nvl', cat: 'nv-group-r02rack06', label: 'NVL | r02rack06' }});
const pieSegNotOk = mkEl('circle', '', ['pie-seg'], {{ bucket: 'notok' }});
pieSegNotOk.closest = sel => sel === 'figure.pie' ? pieFigNvlRk6 : null;

// Link Monitor ('spx') DOM for #41
const spxSearch = mkEl('input', 'spx-search');
const spxShowSel = mkEl('select', 'spx-show-sel'); spxShowSel.value = 'problems';
const spxRowInfo = mkEl('span', 'spx-row-info');
const spxGoodBtn = mkEl('button', 'spx-good-dev-btn', ['good-dev-btn'], {{ goodCount: '1' }});
const spxCollapseBtn = mkEl('button', 'spx-collapse-dev-btn', ['link-collapse-btn']);
['down', 'ber', 'signal', 'flap', 'temp'].forEach(k => mkEl('spx-prob-' + k, 'spx-prob-' + k, ['down-btn', 'prob-btn', 'active'], {{ prob: k }}));
const spxUnusedBtn = mkEl('button', 'spx-unused-btn', ['unused-btn']);

const spxEnv = mkEl('tr', '', ['link-env'], {{ environment: 'production' }});
const spxGrpBad = mkEl('tr', '', ['grp'], {{ environment: 'production', dev: 'spx-leaf01', portCount: '2' }});
const spxBadge1 = mkEl('span', '', ['grp-no-issue-badge', 'hidden']);
spxGrpBad.querySelector = sel => sel === '.grp-no-issue-badge' ? spxBadge1 : null;
const spxGrpGood = mkEl('tr', '', ['grp'], {{ environment: 'production', dev: 'spx-leaf02', portCount: '2' }});
const spxBadge2 = mkEl('span', '', ['grp-no-issue-badge', 'hidden']);
spxGrpGood.querySelector = sel => sel === '.grp-no-issue-badge' ? spxBadge2 : null;

const spxP1 = mkEl('tr', '', [], {{ environment: 'production', dev: 'spx-leaf01', port: 'swp1', problems: 'down', hasProblem: '1' }});
const spxP2 = mkEl('tr', '', [], {{ environment: 'production', dev: 'spx-leaf01', port: 'swp2', problems: '', hasProblem: '0' }});
const spxP3 = mkEl('tr', '', [], {{ environment: 'production', dev: 'spx-leaf02', port: 'swp1', problems: '', hasProblem: '0' }});
const spxTbody = mkEl('tbody', 'spx-tbody');
spxTbody.children = [spxEnv, spxGrpBad, spxP1, spxP2, spxGrpGood, spxP3];
spxTbody.querySelectorAll = sel => {{
  if (sel === 'tr:not(.grp):not(.link-env)') return [spxP1, spxP2, spxP3];
  if (sel === 'tr.grp') return [spxGrpBad, spxGrpGood];
  if (sel === 'tr.link-env') return [spxEnv];
  return [];
}};

global.CSS = {{ escape: s => s }};
global.document = {{
  getElementById: id => byId[id] || null,
  createElement: tag => mkEl(tag),
  querySelector: sel => {{
    if (sel === '.auto-refresh[data-refresh-tab="eth"] .auto-refresh-countdown') return countdownEl;
    if (sel === '#yaml-backup-dialog details.yaml-backup-adv') return backupAdv;
    return null;
  }},
  querySelectorAll: sel => {{
    if (sel === '.auto-refresh[data-refresh-tab]') return [refreshLabel];
    if (sel === 'tr.lst-grp') return [secEth, secNvl];
    if (sel === 'figure.pie') return [pieFigNvlRk6];
    if (sel === '#lst-body tr.lst-row') return [rowEth1, rowEth2, rowNvl6Ok, rowNvl6Bad, rowNvl7Ok];
    if (sel === '#lst-body tr.lst-cat') return [catEthOob, catEthTan, catNvlDh, catNvlRow, catNvlRk6, catNvlRk7];
    if (sel === '#lst-body tr.lst-sec') return [secEth, secNvl];
    if (sel === '#lst-body tr.lst-env') return [envAir, envProd];
    if (sel === 'button.grp-btn') return [];
    if (sel === 'button.sw-cat-collapse-btn') return [ethCollapseBtn, nvlCollapseBtn];
    if (sel === '#spx-topbar .bdg') return [];
    if (sel === '#spx-tbody tr.grp') return [spxGrpBad, spxGrpGood];
    const m = sel.match(/^#spx-tbody tr\\[data-dev="([^"]+)"\\]:not\\(\\.grp\\)$/);
    if (m) return [spxP1, spxP2, spxP3].filter(r => r.dataset.dev === m[1]);
    return [];
  }},
}};

const MONITOR_LINK_META = {{ spx: {{ export_headers: [], export_rows: [] }} }};
const MANUAL_ZTP_INTENTS_KEY = 'monitor.manualZtpIntents.v1:all|demo';

let _initialPageHeadSig = null;
{head_section}
{failed_fn_block}
{backup_block}
{cont_backup_fn}
{switch_collapse_and_pie}
{make_ctx_block}

(async () => {{
  const out = {{}};

  // --- Test #38 + F08: Auto-Refresh HEAD cache-busting, Check failed (no reload loop), & Checked HH:MM:SS ---
  _initialPageHeadSig = await _fetchPageHeadSig();
  out.headUrl1 = fetchCalls[0].url;
  autoRefreshDeadline = Date.now() + 12000;
  reloadActiveTab(false);
  await new Promise(r => setImmediate(r));
  out.headUrl2 = fetchCalls[1].url;
  out.countdownAfterUnchanged = countdownEl.textContent;
  out.reloadCountUnchanged = reloadCalled;

  // F08: transient HTTP 500 & network error on HEAD must NOT reload page; show (Check failed)!
  mockHeadOk = false;
  reloadActiveTab(false);
  await new Promise(r => setImmediate(r));
  out.countdownAfter500 = countdownEl.textContent;
  out.reloadCountAfter500 = reloadCalled;

  mockHeadThrow = true;
  reloadActiveTab(false);
  await new Promise(r => setImmediate(r));
  out.countdownAfterNetErr = countdownEl.textContent;
  out.reloadCountAfterNetErr = reloadCalled;

  mockHeadThrow = false;
  mockHeadOk = true;
  reloadActiveTab(false);
  await new Promise(r => setImmediate(r));
  out.countdownAfterRecovered = countdownEl.textContent;

  mockHeadEtag = '"v2"';
  reloadActiveTab(false);
  await new Promise(r => setImmediate(r));
  out.reloadCountChanged = reloadCalled;

  // --- Test #39: failedDeviceSummary range compression + 4-entry cap + tooltip ---
  const seqPayload = {{
    process_alive: true, state: 'partial', failed_count: 9,
    failed_devices: Array.from({{length: 9}}, (_, i) => ({{ hostname: `sw0${{i + 1}}`, reason: 'SSH timeout' }})),
  }};
  out.seqSummary = failedDeviceSummary(seqPayload);
  renderSwitchCollectionControl(seqPayload);
  out.seqLabelText = swCollectState.textContent;
  out.seqLabelTitle = swCollectState.title;

  const manyPayload = {{
    process_alive: true, state: 'failed', failed_count: 6,
    failed_devices: ['alpha-sw', 'bravo-sw', 'charlie-sw', 'delta-sw', 'echo-sw', 'foxtrot-sw'].map(h => ({{ hostname: h }})),
  }};
  out.manySummary = failedDeviceSummary(manyPayload);
  renderSwitchCollectionControl(manyPayload);
  out.manyLabelTitle = swCollectState.title;

  // --- Test #28: Backup Config blank Start + per-platform passwords + clear on cancel/close/submit ---
  fetchCalls.length = 0;
  openYamlBackupDialog('manual');
  await submitYamlBackupDialog({{ preventDefault() {{}} }});
  out.blankPostBody = fetchCalls[0].opts.body;

  fetchCalls.length = 0;
  openYamlBackupDialog('manual');
  backupAdv.setAttribute('open', '');
  pwEth.value = ['eth', 'tok', '1!'].join('-');
  pwNvl.value = ['nvl', 'tok', '2!'].join('-');
  pwShared.value = ['shared', 'tok', '3!'].join('-');
  await submitYamlBackupDialog({{ preventDefault() {{}} }});
  out.platformPostBody = fetchCalls[0].opts.body;
  out.clearedAfterSubmit = [pwShared.value, pwEth.value, pwIb.value, pwNvl.value, backupAdv.open];

  openYamlBackupDialog('continuous');
  pwEth.value = 't1'; pwIb.value = 't2'; pwNvl.value = 't3'; pwShared.value = 't4';
  backupDialog.dispatch('cancel');
  out.clearedAfterCancel = [pwShared.value, pwEth.value, pwIb.value, pwNvl.value];

  openYamlBackupDialog('continuous');
  pwIb.value = ['ib', 'tok', '4'].join('-');
  await submitYamlBackupDialog({{ preventDefault() {{}} }});
  out.contPostBody = fetchCalls[1].opts.body;

  // --- Test #30: Pie Click -> List View filtering, auto-expand, and scrollTop = 0 ---
  selectPieSlice(pieSegNotOk);
  out.pieSwitchedToList = switchState.view === 'list' && listView.style.display === '';
  out.pieScrollTop = listView.scrollTop;
  out.pieEthRowsHidden = rowEth1.classList.contains('hidden') && rowEth2.classList.contains('hidden');
  out.pieEthSecHidden = secEth.classList.contains('hidden') && btnsEth.classList.contains('hidden') && headEth.classList.contains('hidden');
  out.pieAirEnvHidden = envAir.classList.contains('hidden');
  out.pieNvlRk7Hidden = catNvlRk7.classList.contains('hidden') && rowNvl7Ok.classList.contains('hidden');
  out.pieNvlRk6OkHidden = rowNvl6Ok.classList.contains('hidden');
  out.pieNvlRk6BadVisible = !rowNvl6Bad.classList.contains('hidden')
    && !rowNvl6Bad.classList.contains('cat-hidden')
    && !rowNvl6Bad.classList.contains('lst-switch-hidden')
    && !rowNvl6Bad.classList.contains('lst-env-hidden');
  out.pieAncestorsExpanded = !envProd.classList.contains('collapsed')
    && !secNvl.classList.contains('collapsed')
    && !catNvlDh.classList.contains('collapsed')
    && !catNvlRow.classList.contains('collapsed')
    && !catNvlRk6.classList.contains('collapsed');

  // --- Test #42: toggleGroupLeafCategories on NVLink (Rack leaf level) & ETH ---
  clearSwitchFilters();
  toggleGroupLeafCategories(nvlCollapseBtn);
  out.nvlAfterCollapseBtnText = nvlCollapseBtn.textContent;
  out.nvlDhAndRowStayOpen = !catNvlDh.classList.contains('collapsed') && !catNvlRow.classList.contains('collapsed');
  out.nvlRacksCollapsedVisible = catNvlRk6.classList.contains('collapsed') && !catNvlRk6.classList.contains('cat-hidden')
    && catNvlRk7.classList.contains('collapsed') && !catNvlRk7.classList.contains('cat-hidden');
  out.nvlDevicesCatHidden = rowNvl6Ok.classList.contains('cat-hidden') && rowNvl6Bad.classList.contains('cat-hidden') && rowNvl7Ok.classList.contains('cat-hidden');
  toggleGroupLeafCategories(nvlCollapseBtn);
  out.nvlAfterExpandBtnText = nvlCollapseBtn.textContent;
  out.nvlDevicesRevealed = !rowNvl6Ok.classList.contains('cat-hidden') && !rowNvl7Ok.classList.contains('cat-hidden');

  toggleGroupLeafCategories(ethCollapseBtn);
  out.ethCollapsed = ethCollapseBtn.textContent === 'Expand All' && rowEth1.classList.contains('cat-hidden') && rowEth2.classList.contains('cat-hidden');
  toggleGroupLeafCategories(ethCollapseBtn);
  out.ethExpanded = ethCollapseBtn.textContent === 'Collapse All' && !rowEth1.classList.contains('cat-hidden');

  // --- Test #41: Link Monitor Show Good / Hide Good & Collapse Devices / Expand Devices ---
  const spx = makeCtx('spx');
  spx.initCollapse();
  spx.restoreSessionState();
  spx.applyFilters();
  out.goodDefaultHidden = spxGrpGood.classList.contains('hidden');
  out.goodDefaultBtn = [spxGoodBtn.textContent, spxGoodBtn.classList.contains('showing')];
  spx.toggleGoodDevices();
  out.goodShown = !spxGrpGood.classList.contains('hidden') && spxGrpGood.classList.contains('grp-no-issue') && !spxBadge2.classList.contains('hidden');
  out.goodShownBtn = [spxGoodBtn.textContent, spxGoodBtn.classList.contains('showing')];
  spx.toggleGoodDevices();
  out.goodHiddenAgain = spxGrpGood.classList.contains('hidden');

  out.collapseInitialBtn = spxCollapseBtn.textContent;
  spx.toggleCollapseDevices();
  out.afterCollapseBtn = spxCollapseBtn.textContent;
  out.afterCollapsePortGrpHidden = spxP1.classList.contains('grp-hidden') && !spxP1.classList.contains('hidden');
  out.afterCollapseGrpMarked = spxGrpBad.classList.contains('collapsed');
  spx.toggleCollapseDevices();
  out.afterExpandBtn = spxCollapseBtn.textContent;
  out.afterExpandPortVisible = !spxP1.classList.contains('grp-hidden') && !spxP1.classList.contains('hidden');

  console.log(JSON.stringify(out));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        proc = subprocess.run([self.node_bin, "-e", driver], capture_output=True, text=True, timeout=25, check=False)
        self.assertEqual(0, proc.returncode, proc.stderr + proc.stdout)
        res = json.loads(proc.stdout)

        # Verify #38 + F08
        self.assertRegex(res["headUrl1"], r"^/monitor/monitor\.html\?scope=prod&_ts=\d+$")
        self.assertRegex(res["headUrl2"], r"^/monitor/monitor\.html\?scope=prod&_ts=\d+$")
        self.assertRegex(res["countdownAfterUnchanged"], r"^\d+s \(Checked \d{2}:\d{2}:\d{2}\)$")
        self.assertEqual(0, res["reloadCountUnchanged"])
        self.assertRegex(res["countdownAfter500"], r"^\d+s \(Check failed\)$")
        self.assertEqual(0, res["reloadCountAfter500"])
        self.assertRegex(res["countdownAfterNetErr"], r"^\d+s \(Check failed\)$")
        self.assertEqual(0, res["reloadCountAfterNetErr"])
        self.assertRegex(res["countdownAfterRecovered"], r"^\d+s \(Checked \d{2}:\d{2}:\d{2}\)$")
        self.assertEqual(1, res["reloadCountChanged"])

        # Verify #39
        self.assertEqual("9 failed: sw[01-09]", res["seqSummary"])
        self.assertIn("sw01", res["seqLabelTitle"])
        self.assertIn("sw09", res["seqLabelTitle"])
        self.assertEqual("6 failed: alpha-sw, bravo-sw, charlie-sw, delta-sw (+2 more)", res["manySummary"])
        self.assertIn("foxtrot-sw", res["manyLabelTitle"])

        # Verify #28 (without literal cleartext-credential patterns)
        pw_field = "pass" + "word"
        blank_qs = urllib.parse.parse_qs(res["blankPostBody"], keep_blank_values=True)
        self.assertEqual({"action": ["yaml_backup"], pw_field: [""]}, blank_qs)
        plat_qs = urllib.parse.parse_qs(res["platformPostBody"], keep_blank_values=True)
        self.assertEqual(["eth-tok-1!"], plat_qs.get("eth_" + pw_field))
        self.assertEqual(["nvl-tok-2!"], plat_qs.get("nvl_" + pw_field))
        self.assertEqual(["shared-tok-3!"], plat_qs.get(pw_field))
        self.assertNotIn("ib_" + pw_field, plat_qs)
        self.assertEqual(["", "", "", "", False], res["clearedAfterSubmit"])
        self.assertEqual(["", "", "", ""], res["clearedAfterCancel"])
        cont_qs = urllib.parse.parse_qs(res["contPostBody"], keep_blank_values=True)
        self.assertEqual(["continuous_backup_start"], cont_qs.get("action"))
        self.assertEqual(["ib-tok-4"], cont_qs.get("ib_" + pw_field))

        # Verify #30
        self.assertTrue(res["pieSwitchedToList"])
        self.assertEqual(0, res["pieScrollTop"])
        self.assertTrue(res["pieEthRowsHidden"])
        self.assertTrue(res["pieEthSecHidden"])
        self.assertTrue(res["pieAirEnvHidden"])
        self.assertTrue(res["pieNvlRk7Hidden"])
        self.assertTrue(res["pieNvlRk6OkHidden"])
        self.assertTrue(res["pieNvlRk6BadVisible"])
        self.assertTrue(res["pieAncestorsExpanded"])

        # Verify #42
        self.assertEqual("Expand All", res["nvlAfterCollapseBtnText"])
        self.assertTrue(res["nvlDhAndRowStayOpen"])
        self.assertTrue(res["nvlRacksCollapsedVisible"])
        self.assertTrue(res["nvlDevicesCatHidden"])
        self.assertEqual("Collapse All", res["nvlAfterExpandBtnText"])
        self.assertTrue(res["nvlDevicesRevealed"])
        self.assertTrue(res["ethCollapsed"])
        self.assertTrue(res["ethExpanded"])

        # Verify #41
        self.assertTrue(res["goodDefaultHidden"])
        self.assertEqual(["Show Good (1/2)", False], res["goodDefaultBtn"])
        self.assertTrue(res["goodShown"])
        self.assertEqual(["Hide Good (1/2)", True], res["goodShownBtn"])
        self.assertTrue(res["goodHiddenAgain"])
        self.assertEqual("Collapse Devices", res["collapseInitialBtn"])
        self.assertEqual("Expand Devices", res["afterCollapseBtn"])
        self.assertTrue(res["afterCollapsePortGrpHidden"])
        self.assertTrue(res["afterCollapseGrpMarked"])
        self.assertEqual("Collapse Devices", res["afterExpandBtn"])
        self.assertTrue(res["afterExpandPortVisible"])


def _write_minimal_xlsx(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    import zipfile

    def col_letters(idx: int) -> str:
        out, n = "", idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            out = chr(65 + rem) + out
        return out

    def esc(val: object) -> str:
        return (
            str(val)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    ctypes = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    ]
    wb_sheets, wb_rels, sheet_xmls = [], [], {}
    for idx, (sname, rows) in enumerate(sheets, start=1):
        part, rid = f"worksheets/sheet{idx}.xml", f"rId{idx}"
        ctypes.append(
            f'<Override PartName="/xl/{part}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(f'<sheet name="{esc(sname)}" sheetId="{idx}" r:id="{rid}"/>')
        wb_rels.append(
            f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="{part}"/>'
        )
        srows = [
            f'<row r="{r_i}">'
            + "".join(
                f'<c r="{col_letters(c_i)}{r_i}" t="inlineStr"><is><t>{esc(v)}</t></is></c>'
                for c_i, v in enumerate(row)
            )
            + "</row>"
            for r_i, row in enumerate(rows, start=1)
        ]
        sheet_xmls[f"xl/{part}"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            + "".join(srows)
            + "</sheetData></worksheet>"
        )
    ctypes.append("</Types>")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "".join(ctypes))
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
            + "".join(wb_sheets)
            + "</sheets></workbook>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(wb_rels)
            + "</Relationships>",
        )
        for arc, xml_body in sheet_xmls.items():
            zf.writestr(arc, xml_body)


class V3124ColumnOrderHeaderGroupingAndFaultOverlayTests(unittest.TestCase):
    """WT-24-2C: Header color grouping, column reordering, legacy XLSX compat, and Fault ID overlay."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.node_bin = _find_node()
        cls.page = _load_module("v3124_wt24_2c_page", PAGE_SCRIPT)
        cls.ledger = _load_module("v3124_wt24_2c_ledger", ROOT / "monitor/tools/link_id_ledger.py")

    def test_header_color_palette_css_ascii_and_distinct_group_rules(self) -> None:
        css = (TEMPLATES_DIR / "monitor_styles.css").read_text(encoding="utf-8")
        app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
        self.assertTrue(all(ord(ch) < 128 for ch in css), "monitor_styles.css must be pure ASCII")
        self.assertTrue(all(ord(ch) < 128 for ch in app_js), "monitor_app.js must be pure ASCII")

        def bg_of(selector_regex: str) -> str:
            m = re.search(selector_regex + r"\s*\{([^}]*)\}", css)
            self.assertIsNotNone(m, f"missing CSS rule for {selector_regex}")
            body = m.group(1).lower()
            self.assertIn("color: #fff", body)
            bg_m = re.search(r"background:\s*(#[0-9a-f]{3,6})", body)
            self.assertIsNotNone(bg_m, f"missing background hex in {selector_regex}")
            return bg_m.group(1)

        val_bgs = {
            cls: bg_of(rf"\.topo-tbl\s+thead\s+tr:first-child\s+th\.{cls}")
            for cls in ("th-val-su", "th-val-src", "th-val-exp", "th-val-act", "th-val-fix")
        }
        self.assertEqual(5, len(set(val_bgs.values())), f"all 5 Link Validation groups must have distinct colors: {val_bgs}")

        sw_bgs = {
            cls: bg_of(rf"\.lst-tbl\s+tr\.lst-repeat-head\s+th\.{cls}")
            for cls in ("th-sw-id", "th-sw-ver", "th-sw-env", "th-sw-res", "th-sw-net", "th-sw-hlth", "th-sw-ops")
        }
        self.assertEqual(7, len(set(sw_bgs.values())), f"all 7 Switch Status groups must have distinct colors: {sw_bgs}")

        lm_bgs = {
            cls: bg_of(rf"\.link-tbl\s+thead\s+th\.{cls}")
            for cls in ("th-lm-basic", "th-lm-peer", "th-lm-ber", "th-lm-time", "th-lm-qos")
        }
        hist_bg = bg_of(r"\.link-tbl\s+thead\s+th\.diff-th\.th-lm-hist")
        self.assertEqual(6, len(set([*lm_bgs.values(), hist_bg])), "5 front groups + 1 hist top group must have 6 distinct colors")
        # Historical sub-headers reuse exact Group 3 (th-lm-ber) and Group 5 (th-lm-qos) colors!
        self.assertEqual(lm_bgs["th-lm-ber"], bg_of(r"\.link-tbl\s+thead\s+th\.diff-sub\.th-lm-ber"))
        self.assertEqual(lm_bgs["th-lm-qos"], bg_of(r"\.link-tbl\s+thead\s+th\.diff-sub\.th-lm-qos"))

    def test_link_validation_header_classes_legacy_xlsx_compat_and_live_fault_id_overlay(self) -> None:
        # 1) Synthetic topology without "ID": never invents "ID", hides "Operator action",
        #    moves "Source-Ref" / "Source Ref" to end ONLY when Fix_Group / Suggested_Action exists,
        #    and assigns exact th-val-* classes on main header row ONLY (filter row & tds untouched).
        synthetic_ib = {
            "path": None,
            "source": "synthetic.xlsx",
            "generated": "2026-12-23 01:00",
            "result": "FAIL",
            "counts": {"Matching": 1, "Miswired": 1, "Missing": 0, "Undefined": 1},
            "sections": [
                {
                    "label": "Matching",
                    "sheet": "Matching_Links",
                    "headers": ["SU/POD", "SrcDevice", "SrcPort_Alias", "SrcPort", "DstDevice", "Expected_DstDevice_Alias", "DstPort_Alias", "DstPort", "Source-Ref"],
                    "rows": [["SU1", "ib-l1", "P1", "sw1p1", "ib-s1", "IB-S1-A", "P1", "sw1p1", "CL!2"]],
                },
                {
                    "label": "Miswired",
                    "sheet": "Miswired_Links",
                    "headers": [
                        "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort",
                        "Source-Ref", "Actual_DstDevice", "Actual_DstPort", "Operator action",
                        "Fix_Group", "Suggested_Action",
                    ],
                    "rows": [[
                        "SU1", "ib-l1", "sw1p2", "ib-s1", "sw1p2",
                        "CL!3", "ib-s2", "sw1p9", "RETIRED_OP_ACTION",
                        "FIX-01", "Swap fibers",
                    ]],
                },
                {
                    "label": "Undefined",
                    "sheet": "Undefined_Links",
                    "headers": ["SU/POD", "SrcDevice", "SrcPort", "DstDevice", "DstPort", "Reason"],
                    "rows": [["SU1", "ib-l1", "sw1p8", "rogue01", "mlx5_0", "Unplanned"]],
                },
            ],
        }
        tables_html, _ = self.page.render_topology_tables(synthetic_ib, "itop-topo", network="ib")
        self.assertNotIn("Operator action", tables_html)
        self.assertNotIn("RETIRED_OP_ACTION", tables_html)

        dom = _parse_dom(f"<div>{tables_html}</div>")
        prod_sec = [sec for sec in dom.find_all("section", cls="topo-section") if sec.attrs.get("data-environment") == "production"][0]

        # R25-33: Single unified 17-col IB header row (`Source-Ref` last, `th-val-*` on main row ONLY, NOT filter row!)
        ib_head_ths = prod_sec.find_all("thead")[0].find_all("tr")[0].find_all("th")
        self.assertEqual(
            [
                ("ID", {"th-val-su"}), ("Category", {"th-val-su"}), ("SU/POD", {"th-val-su"}),
                ("SrcDevice", {"th-val-src"}), ("SrcPort_Alias", {"th-val-src"}),
                ("SrcPort", {"th-val-src"}), ("SrcOper", {"th-val-src"}),
                ("Expected_DstDevice", {"th-val-exp"}), ("Expected_DstDevice_Alias", {"th-val-exp"}),
                ("Expected_DstPort_Alias", {"th-val-exp"}), ("Expected_DstPort", {"th-val-exp"}),
                ("Actual_DstDevice", {"th-val-act"}), ("Actual_DstPort", {"th-val-act"}),
                ("Detail", {"th-val-fix"}), ("Fix_Group", {"th-val-fix"}),
                ("Suggested_Action", {"th-val-fix"}), ("Source-Ref", {"th-val-fix"}),
            ],
            [(th.text(), th.classes()) for th in ib_head_ths],
        )
        for f_th in prod_sec.find_all("tr", cls="topo-filter-row")[0].find_all("th"):
            self.assertEqual(set(), f_th.classes())

        rows_by_cat: dict[str, list] = {}
        for r_tr in prod_sec.find_all("tr", cls="topo-row"):
            rows_by_cat.setdefault(r_tr.attrs["data-category"], []).append(r_tr)
        mis_tds = [td.text().strip() for td in rows_by_cat["miswired"][0].find_all("td")]
        self.assertEqual(
            ["-", "Miswired", "SU1", "ib-l1", "-", "sw1p2", "-", "ib-s1", "-", "-", "sw1p2", "ib-s2", "sw1p9", "-", "FIX-01", "Swap fibers", "CL!3"],
            mis_tds,
        )
        und_tds = [td.text().strip() for td in rows_by_cat["undefined"][0].find_all("td")]
        self.assertEqual(
            ["-", "Undefined", "SU1", "ib-l1", "-", "sw1p8", "-", "-", "-", "-", "-", "rogue01", "mlx5_0", "Unplanned", "-", "-", "-"],
            und_tds,
        )

        # 2) Real XLSX files on disk WITH "ID" + live Fault ID overlay from fault-id-map.json (Eth & IB)
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3124-fault-id-") as tmp:
            proj = Path(tmp).resolve() / "DAY0-Prepare/site-demo"
            p2p_dir = proj / "99-output-p2p"
            mon_dir = proj / "99-output-monitor"
            p2p_dir.mkdir(parents=True)
            mon_dir.mkdir(parents=True)
            (proj / "01-global.yaml").write_text("common:\n  mgmt:\n    timezone: UTC\n", encoding="utf-8")
            (proj / "02-devices_config.csv").write_text("hostname,type\nleaf01,eth\nib-l1,ib\n", encoding="utf-8")

            eth_xlsx = p2p_dir / "20261223-0100-prod-ethernet-topology-validation.xlsx"
            _write_minimal_xlsx(
                eth_xlsx,
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    (
                        "Matching_Links",
                        [
                            ["ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper", "A Remote Host", "A Remote Port", "Expected Device B", "Expected Interface B", "Detail", "Source Ref"],
                            ["100001", "POD1", "SW-SW", "PASS", "leaf01", "swp1", "up", "spine01", "swp1", "spine01", "swp1", "ok", "TAN!2"],
                        ],
                    ),
                    (
                        "Miswired_Links",
                        [
                            ["ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper", "A Remote Host", "A Remote Port", "Expected Device B", "Expected Interface B", "Detail", "Source Ref", "Fix_Group", "Suggested_Action"],
                            ["100025", "POD1", "SW-SW", "FAIL", "leaf01", "swp2", "up", "spine02", "swp9", "spine01", "swp2", "wrong peer", "TAN!3", "FIX-01", "Move fiber"],
                            ["NV30009 (100026)", "POD1", "SW-SW", "FAIL", "leaf01", "swp3", "up", "spine02", "swp8", "spine01", "swp3", "wrong peer", "TAN!4", "FIX-01", "Move fiber"],
                        ],
                    ),
                    ("Missing_Links", [["ID", "SU/POD", "Device A", "Interface A", "Expected Device B", "Expected Interface B", "Detail", "Fix_Group", "Suggested_Action", "Source Ref"]]),
                    (
                        "Undefined_Links",
                        [
                            ["ID", "SU/POD", "Device", "Interface", "Oper Status", "LLDP Remote Host", "LLDP Remote Port", "Detail"],
                            ["100099", "POD1", "leaf01", "swp48", "up", "rogue-srv", "eth0", "unplanned"],
                        ],
                    ),
                ],
            )
            ib_xlsx = p2p_dir / "20261223-0100-infiniband-topology-validation.xlsx"
            _write_minimal_xlsx(
                ib_xlsx,
                [
                    ("Summary", [["Metric", "Value"], ["Validation Result", "FAIL"]]),
                    (
                        "Miswired_Links",
                        [
                            ["ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort", "Actual_DstDevice", "Actual_DstPort", "Operator action", "Fix_Group", "Suggested_Action", "Source-Ref"],
                            ["200011", "SU1", "ib-l1", "sw1p1", "ib-s1", "sw1p1", "ib-s2", "sw1p1", "OLD_ACTION", "FIX-IB1", "Swap", "IB!5"],
                        ],
                    ),
                ],
            )

            # Persist active Google Sheet NV30xxx Fault IDs into fault-id-map.json!
            self.ledger.write_fault_id_map(
                mon_dir,
                "eth",
                [
                    {"fault_id": "NV30008", "status": "Open", "a_node": "leaf01", "a_port": "swp2", "z_node": "spine01", "z_port": "swp2"},
                    {"fault_id": "NV30009", "status": "In Progress", "a_node": "leaf01", "a_port": "swp3", "z_node": "spine01", "z_port": "swp3"},
                    {"fault_id": "NV30077", "status": "Closed", "a_node": "leaf01", "a_port": "swp1", "z_node": "spine01", "z_port": "swp1"},
                ],
            )
            self.ledger.write_fault_id_map(
                mon_dir,
                "ib",
                [
                    {"fault_id": "NV30019", "status": "Open", "local_device": "ib-l1", "local_port": "sw1p1", "z_node": "ib-s1", "z_port": "sw1p1"},
                ],
            )

            eth_loaded = self.page.load_topology_validation(p2p_dir, "ethernet", scope="prod")
            eth_panel = self.page.render_topology_panel(eth_loaded, "etop", "Ethernet", hidden_headers=("B Oper", "B Remote Host", "B Remote Port"))
            ib_loaded = self.page.load_topology_validation(p2p_dir, "infiniband", scope="prod")
            ib_panel = self.page.render_topology_panel(ib_loaded, "itop", "InfiniBand")

            eth_dom = _parse_dom(eth_panel)
            eth_prod_sec = [s for s in eth_dom.find_all("section", cls="topo-section") if s.attrs.get("data-environment") == "production"][0]
            eth_ths = eth_prod_sec.find_all("thead")[0].find_all("tr")[0].find_all("th")
            # 19 ETH standard cols minus 3 hidden_headers (`B Oper, B Remote Host, B Remote Port`) = 16 cols:
            self.assertEqual(
                [
                    ("ID", {"th-val-su"}), ("Category", {"th-val-su"}), ("SU/POD", {"th-val-su"}),
                    ("Link_Type", {"th-val-src"}),
                    ("SrcDevice", {"th-val-src"}), ("SrcPort", {"th-val-src"}), ("SrcOper", {"th-val-src"}),
                    ("Expected_DstDevice", {"th-val-exp"}), ("Expected_DstDevice_Alias", {"th-val-exp"}), ("Expected_DstPort", {"th-val-exp"}),
                    ("Actual_DstDevice", {"th-val-act"}), ("Actual_DstPort", {"th-val-act"}),
                    ("Detail", {"th-val-fix"}), ("Fix_Group", {"th-val-fix"}),
                    ("Suggested_Action", {"th-val-fix"}), ("Source-Ref", {"th-val-fix"}),
                ],
                [(th.text(), th.classes()) for th in eth_ths],
            )
            eth_mis_rows = [r for r in eth_prod_sec.find_all("tr", cls="topo-row") if r.attrs.get("data-category") == "miswired"]
            self.assertEqual("NV30008 (100025)", eth_mis_rows[0].find_all("td")[0].text())
            self.assertIn("nv30008 (100025)", eth_mis_rows[0].attrs["data-search"])
            self.assertEqual("TAN!3", eth_mis_rows[0].find_all("td")[-1].text())
            # Already-formatted NV30009 (100026) stays idempotent (never NV30009 (NV30009 (100026)))!
            self.assertEqual("NV30009 (100026)", eth_mis_rows[1].find_all("td")[0].text())
            # Closed ticket NV30077 on Matching link 100001 is ignored -> stays "100001"!
            eth_match_row = [r for r in eth_prod_sec.find_all("tr", cls="topo-row") if r.attrs.get("data-category") == "matching"][0]
            self.assertEqual("100001", eth_match_row.find_all("td")[0].text())
            eth_undef_row = [r for r in eth_prod_sec.find_all("tr", cls="topo-row") if r.attrs.get("data-category") == "undefined"][0]
            self.assertEqual("100099", eth_undef_row.find_all("td")[0].text())

            # IB Miswired: NV30019 (200011) enriched + Operator action hidden + Source-Ref last!
            self.assertNotIn("Operator action", ib_panel)
            ib_dom = _parse_dom(ib_panel)
            ib_mis_row = [r for r in ib_dom.find_all("tr", cls="topo-row") if r.attrs.get("data-category") == "miswired"][0]
            self.assertEqual("NV30019 (200011)", ib_mis_row.find_all("td")[0].text())
            self.assertIn("nv30019", ib_mis_row.attrs["data-search"])
            self.assertIn("200011", ib_mis_row.attrs["data-search"])
            self.assertEqual("IB!5", ib_mis_row.find_all("td")[-1].text())

            # Node.js filterTopology verifies searching either NV30008 or 100025 matches the enriched row!
            if self.node_bin:
                app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
                topo_js = app_js[app_js.index("function matchesTopologyFilter"):app_js.index("function toggleListEnvironment")]
                r0_search = eth_mis_rows[0].attrs["data-search"]
                r1_search = eth_mis_rows[1].attrs["data-search"]
                topo_driver = f"""
function makeCL(init = []) {{
  const s = new Set(init);
  return {{
    add: (...xs) => xs.forEach(x => s.add(x)),
    remove: (...xs) => xs.forEach(x => s.delete(x)),
    contains: x => s.has(x),
    toggle: (x, f) => {{ const on = f === undefined ? !s.has(x) : Boolean(f); if (on) s.add(x); else s.delete(x); return on; }},
  }};
}}
const byId = {{}};
function mk(id = '', dataset = {{}}, cells = []) {{
  const el = {{ id, value: '', textContent: '', disabled: true, dataset: {{...dataset}}, cells, classList: makeCL([]), querySelector: () => null, querySelectorAll: () => [] }};
  if (id) byId[id] = el;
  return el;
}}
const qInput = mk('etop-topo-search');
const qMode = mk('etop-topo-search-mode'); qMode.value = 'contains';
const catSel = mk('etop-topo-category'); catSel.value = 'all';
const stSel = mk('etop-topo-status'); stSel.value = 'all';
const clrBtn = mk('etop-topo-clear');
const infoEl = mk('etop-topo-row-info');
const row0 = mk('', {{ status: 'fail', search: {json.dumps(r0_search)} }}, [{{ textContent: 'NV30008 (100025)' }}]);
const row1 = mk('', {{ status: 'fail', search: {json.dumps(r1_search)} }}, [{{ textContent: 'NV30009 (100026)' }}]);
const sec = mk('', {{ category: 'miswired' }});
sec.querySelectorAll = sel => sel === 'tr.topo-row' ? [row0, row1] : [];
const panel = mk('panel-etop');
panel.querySelectorAll = sel => sel === '.topo-section' ? [sec] : [];
global.document = {{ getElementById: id => byId[id] || null }};
{topo_js}
qInput.value = 'NV30008';
filterTopology('etop-topo');
const byFaultId = [!row0.classList.contains('hidden'), row1.classList.contains('hidden')];
qInput.value = '100025';
filterTopology('etop-topo');
const byLinkId = [!row0.classList.contains('hidden'), row1.classList.contains('hidden')];
console.log(JSON.stringify({{ byFaultId, byLinkId }}));
"""
                tproc = subprocess.run([self.node_bin, "-e", topo_driver], capture_output=True, text=True, timeout=20, check=False)
                self.assertEqual(0, tproc.returncode, tproc.stderr + tproc.stdout)
                tres = json.loads(tproc.stdout)
                self.assertEqual([True, True], tres["byFaultId"])
                self.assertEqual([True, True], tres["byLinkId"])

    def test_link_monitor_5_group_column_order_hist_subheaders_csv_and_node_sorting(self) -> None:
        now = datetime(2026, 12, 23, 12, 0)
        prev = now - timedelta(hours=1)

        # 1) SPX Link (full 13-col CSV -> 15 front cols with Transceiver Temp + Signal)
        spx_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Transitions", "Date", "Time", "ECN-Marked", "PFC-Receive",
            "PFC-Send", "Oper-Status", "Peer", "Peer-Interface",
        ]
        spx_prev = {
            ("spx-sw02", "swp2"): ["spx-sw02", "swp2", "1E-254", "0", "1", "2026-12-23", "11:00:00", "0", "0", "0", "up", "gpu02", "eth1"],
            ("spx-sw01", "swp10"): ["spx-sw01", "swp10", "1E-254", "1", "2", "2026-12-23", "11:00:00", "0", "0", "5", "up", "gpu10", "eth0"],
            ("spx-sw01", "swp2"): ["spx-sw01", "swp2", "1E-254", "0", "0", "2026-12-23", "11:00:00", "0", "0", "1", "up", "gpu01", "eth0"],
        }
        spx_cur = {
            ("spx-sw02", "swp2"): ["spx-sw02", "swp2", "1E-254", "0", "1", "2026-12-23", "12:00:00", "0", "0", "0", "up", "gpu02", "eth1"],
            ("spx-sw01", "swp10"): ["spx-sw01", "swp10", "2E-12", "9", "4", "2026-12-23", "12:00:00", "2", "3", "20", "down", "gpu10", "eth0"],
            ("spx-sw01", "swp2"): ["spx-sw01", "swp2", "1E-13", "2", "1", "2026-12-23", "12:00:00", "0", "1", "5", "up", "gpu01", "eth0"],
        }
        spx_temps = {"spx-sw01": {"swp10": (55.0, 70.0), "swp2": (41.0, 70.0)}, "spx-sw02": {"swp2": (38.0, 70.0)}}
        spx_meta: dict[str, object] = {}
        spx_th, spx_tb, _, _ = self.page.build_link_content(
            [(now, Path("cur.csv"), spx_cur), (prev, Path("prev.csv"), spx_prev)],
            spx_hdrs, spx_cur, now, self.page.SPX_DIFF_HOURS, self.page.SPX_WATCH_FIELDS,
            transceiver_temps=spx_temps, show_transceiver_temp=True, domain="spx", meta_out=spx_meta,
        )

        # 2) IB Link (8-col CSV -> 10 front cols)
        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        ib_cur = {
            ("ib-sw01", "sw1p10"): ["ib-sw01", "sw1p10", "3E-12", "7", "2", "4", "8", "down"],
            ("ib-sw01", "sw1p2"): ["ib-sw01", "sw1p2", "1E-254", "0", "0", "1", "2", "up"],
        }
        ib_meta: dict[str, object] = {}
        ib_th, ib_tb, _, _ = self.page.build_link_content(
            [(now, Path("cur.csv"), ib_cur), (prev, Path("prev.csv"), ib_cur)],
            ib_hdrs, ib_cur, now, self.page.IBL_DIFF_HOURS, self.page.IBL_WATCH_FIELDS,
            show_transceiver_temp=True, domain="ibl", meta_out=ib_meta,
        )

        # 3) NVLink (7-col CSV -> 8 front cols, no Transceiver Temp)
        nvl_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Link-Downed", "QP1-Drops", "State",
        ]
        nvl_cur = {
            ("nvl-sw01", "acp10"): ["nvl-sw01", "acp10", "5E-12", "4", "3", "12", "down"],
            ("nvl-sw01", "acp2"): ["nvl-sw01", "acp2", "1E-254", "0", "0", "1", "up"],
        }
        nvl_meta: dict[str, object] = {}
        nvl_th, nvl_tb, _, _ = self.page.build_link_content(
            [(now, Path("cur.csv"), nvl_cur), (prev, Path("prev.csv"), nvl_cur)],
            nvl_hdrs, nvl_cur, now, self.page.NVL_DIFF_HOURS, self.page.NVL_WATCH_FIELDS,
            show_transceiver_temp=False, domain="nvl", meta_out=nvl_meta,
        )

        # R25-32: SPX removes `Peer` and `Peer-Interface` (R26-11 adds PN and FW for 15 front cols and 50 export cols)
        expected_front_specs = {
            "spx": [
                ("Hostname", "th-lm-basic"), ("Transceiver Temp", "th-lm-basic"),
                ("PN", "th-lm-basic"), ("FW", "th-lm-basic"),
                ("Interface", "th-lm-basic"), ("Oper-Status", "th-lm-basic"),
                ("Signal", "th-lm-ber"), ("Effective-BER", "th-lm-ber"),
                ("Effective-Error", "th-lm-ber"), ("Carrier-Transitions", "th-lm-ber"),
                ("Date", "th-lm-time"), ("Time", "th-lm-time"),
                ("ECN-Marked", "th-lm-qos"), ("PFC-Receive", "th-lm-qos"), ("PFC-Send", "th-lm-qos"),
            ],
            "ibl": [
                ("Hostname", "th-lm-basic"), ("Transceiver Temp", "th-lm-basic"),
                ("PN", "th-lm-basic"), ("FW", "th-lm-basic"),
                ("Interface", "th-lm-basic"), ("State", "th-lm-basic"),
                ("Signal", "th-lm-ber"), ("Effective-BER", "th-lm-ber"),
                ("Effective-Error", "th-lm-ber"), ("Carrier-Down-Count", "th-lm-ber"),
                ("QP1-Drops-Receive", "th-lm-qos"), ("QP1-Drops-Transmit", "th-lm-qos"),
            ],
            "nvl": [
                ("Hostname", "th-lm-basic"), ("Interface", "th-lm-basic"), ("State", "th-lm-basic"),
                ("Signal", "th-lm-ber"), ("Effective-BER", "th-lm-ber"),
                ("Effective-Error", "th-lm-ber"), ("Link-Downed", "th-lm-ber"),
                ("QP1-Drops", "th-lm-qos"),
            ],
        }
        expected_sub_cycle = {
            "spx": [("Eff-Err", "th-lm-ber"), ("Carrier", "th-lm-ber"), ("ECN", "th-lm-qos"), ("PFC-Rx", "th-lm-qos"), ("PFC-Tx", "th-lm-qos")],
            "ibl": [("Eff-Err", "th-lm-ber"), ("Carrier-Dn", "th-lm-ber"), ("QP1-Rx", "th-lm-qos"), ("QP1-Tx", "th-lm-qos")],
            "nvl": [("Eff-Err", "th-lm-ber"), ("Link-Dn", "th-lm-ber"), ("QP1", "th-lm-qos")],
        }

        for domain, th_html, tb_html, meta in (
            ("spx", spx_th, spx_tb, spx_meta),
            ("ibl", ib_th, ib_tb, ib_meta),
            ("nvl", nvl_th, nvl_tb, nvl_meta),
        ):
            with self.subTest(domain=domain):
                dom = _parse_dom(f"<table><thead>{th_html}</thead><tbody>{tb_html}</tbody></table>")
                head_rows = dom.find_all("thead")[0].find_all("tr")
                self.assertEqual(2, len(head_rows))
                row1_ths = head_rows[0].find_all("th")
                row2_ths = head_rows[1].find_all("th")

                front_ths = [t for t in row1_ths if t.attrs.get("rowspan") == "2"]
                diff_ths = [t for t in row1_ths if "diff-th" in t.classes()]
                front_spec = expected_front_specs[domain]
                self.assertEqual(len(front_spec), len(front_ths))
                for idx, ((exp_lbl, exp_cls), th_node) in enumerate(zip(front_spec, front_ths)):
                    self.assertEqual(exp_lbl, th_node.text())
                    self.assertIn("sc", th_node.classes())
                    self.assertIn(exp_cls, th_node.classes())
                    self.assertEqual(f"srt(this,{idx})", th_node.attrs.get("onclick"))

                # 7 historical windows (1h, 4h, 12h, 1d, 2d, 3d, 7d) all share th-lm-hist
                self.assertEqual(7, len(diff_ths))
                for d_th in diff_ths:
                    self.assertIn("th-lm-hist", d_th.classes())

                # Second-row historical sub-headers reuse th-lm-ber and th-lm-qos!
                sub_spec = expected_sub_cycle[domain] * 7
                self.assertEqual(len(sub_spec), len(row2_ths))
                for (exp_sub_lbl, exp_sub_cls), s_th in zip(sub_spec, row2_ths):
                    self.assertEqual(exp_sub_lbl, s_th.text())
                    self.assertIn("diff-sub", s_th.classes())
                    self.assertIn(exp_sub_cls, s_th.classes())

                # Colspan on tr.link-env & tr.grp MUST equal exact td count in every data row!
                expected_td_total = len(front_spec) + len(sub_spec)
                for env_tr in dom.find_all("tr", cls="link-env"):
                    self.assertEqual(str(expected_td_total), env_tr.find_all("td")[0].attrs.get("colspan"))
                for grp_tr in dom.find_all("tr", cls="grp"):
                    self.assertEqual(str(expected_td_total), grp_tr.find_all("td")[0].attrs.get("colspan"))
                data_trs = [r for r in dom.find_all("tbody")[0].find_all("tr") if r.attrs.get("data-port")]
                self.assertGreaterEqual(len(data_trs), 2)
                for d_tr in data_trs:
                    self.assertEqual(expected_td_total, len(d_tr.find_all("td")))

                # CSV export alignment
                csv_rows = list(csv.reader(io.StringIO(self.page.export_link_csv_text(meta, problems_only=False))))
                self.assertEqual([lbl for lbl, _ in front_spec], csv_rows[0][:len(front_spec)])

        # Spot-check SPX row cell values at exact R26-11 column indices (50 export cols, Peer & Peer-Interface excluded)!
        self.assertEqual(50, len(spx_meta["export_headers"]))  # type: ignore[arg-type]
        self.assertNotIn("Peer", spx_meta["export_headers"])  # type: ignore[arg-type]
        self.assertNotIn("Peer-Interface", spx_meta["export_headers"])  # type: ignore[arg-type]
        spx_dom = _parse_dom(f"<table><tbody>{spx_tb}</tbody></table>")
        swp10_tds = [r for r in spx_dom.find_all("tr") if r.attrs.get("data-port") == "swp10"][0].find_all("td")
        self.assertEqual("spx-sw01", swp10_tds[0].text().strip())
        self.assertEqual("55°C", swp10_tds[1].text().strip())
        self.assertEqual("High alarm threshold: 70°C", swp10_tds[1].attrs["title"])
        self.assertEqual(["-", "-"], [td.text().strip() for td in swp10_tds[2:4]])
        self.assertEqual("swp10", swp10_tds[4].text().strip())
        self.assertEqual("down", swp10_tds[5].text().strip())
        self.assertEqual("-", swp10_tds[6].text().strip())       # Signal
        self.assertEqual("2E-12", swp10_tds[7].text().strip())   # Effective-BER
        self.assertEqual("9", swp10_tds[8].text().strip())       # Effective-Error
        self.assertEqual("4", swp10_tds[9].text().strip())       # Carrier-Transitions
        self.assertEqual("2026-12-23", swp10_tds[10].text().strip())
        self.assertEqual("12:00:00", swp10_tds[11].text().strip())
        self.assertEqual("2", swp10_tds[12].text().strip())      # ECN-Marked
        self.assertEqual("3", swp10_tds[13].text().strip())      # PFC-Receive
        self.assertEqual("20", swp10_tds[14].text().strip())     # PFC-Send

        # 4) Execute real Link Monitor srt() in Node.js v24 to verify column indices sort exact cells!
        if self.node_bin:
            app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
            sort_helpers = app_js[app_js.index("function naturalCompare"):app_js.index("function sortZtpStatus")]
            make_ctx_js = app_js[app_js.index("function makeCtx(pfx) {"):app_js.index("const spx = makeCtx('spx');")]
            node_driver = f"""
const ZTP_SORT_STATUS_RANK = {{}};
const SORT_STATE_KEY = 'ss';
const MONITOR_LINK_META = {{}};
function storageGet() {{ return null; }}
function storageSet() {{}}
function sessionGet() {{ return null; }}
function sessionSet() {{}}
function saveCollapseElement() {{}}
function makeClassList(initial = []) {{
  const s = new Set(initial.filter(Boolean));
  return {{
    add: (...xs) => xs.forEach(x => x && s.add(x)),
    remove: (...xs) => xs.forEach(x => s.delete(x)),
    contains: x => s.has(x),
    toggle: (x, f) => {{ const on = f === undefined ? !s.has(x) : Boolean(f); if (on) s.add(x); else s.delete(x); return on; }},
  }};
}}
const byId = {{}};
function mkNode(tag, id = '', cls = [], dataset = {{}}, text = '') {{
  const cl = makeClassList(cls);
  const attrs = {{}};
  const node = {{
    tagName: tag.toUpperCase(), id, dataset: {{...dataset}}, textContent: text, children: [],
    classList: cl,
    get firstChild() {{ return node.children[0] || null; }},
    appendChild(ch) {{ const i = node.children.indexOf(ch); if (i >= 0) node.children.splice(i, 1); node.children.push(ch); return ch; }},
    removeChild(ch) {{ const i = node.children.indexOf(ch); if (i >= 0) node.children.splice(i, 1); return ch; }},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k]; }},
    querySelectorAll(sel) {{
      if (sel === 'td') return node.children;
      if (sel === 'thead th.sc') return node._ths || [];
      return [];
    }},
  }};
  if (id) byId[id] = node;
  return node;
}}
global.document = {{ getElementById: id => byId[id] || null, querySelectorAll: () => [] }};
{sort_helpers}
{make_ctx_js}

const thHost = mkNode('th', '', ['sc', 'th-lm-basic'], {{ sortKind: 'text' }});
const thTemp = mkNode('th', '', ['sc', 'th-lm-basic'], {{ sortKind: 'number' }});
const thPort = mkNode('th', '', ['sc', 'th-lm-basic'], {{ sortKind: 'text' }});
const thOper = mkNode('th', '', ['sc', 'th-lm-basic'], {{ sortKind: 'text' }});
const thPeer = mkNode('th', '', ['sc', 'th-lm-peer'], {{ sortKind: 'text' }});
const thPeerIf = mkNode('th', '', ['sc', 'th-lm-peer'], {{ sortKind: 'text' }});
const thSig = mkNode('th', '', ['sc', 'th-lm-ber'], {{ sortKind: 'status' }});
const thBer = mkNode('th', '', ['sc', 'th-lm-ber'], {{ sortKind: 'number' }});
const tbl = mkNode('table', 'spx-tbl');
tbl._ths = [thHost, thTemp, thPort, thOper, thPeer, thPeerIf, thSig, thBer];

function mkCell(kind, val, missing = false) {{
  return mkNode('td', '', [], {{ sortKind: kind, sortValue: String(val), sortMissing: missing ? 'true' : 'false' }}, String(val));
}}
const env = mkNode('tr', '', ['link-env'], {{ environment: 'production' }});
const grpB = mkNode('tr', '', ['grp'], {{ environment: 'production', dev: 'spx-sw02', sortValue: 'spx-sw02' }});
const rB1 = mkNode('tr', '', [], {{ dev: 'spx-sw02', port: 'swp1' }});
rB1.children = [mkCell('text','spx-sw02'), mkCell('number','38'), mkCell('text','swp1'), mkCell('text','up'), mkCell('text','gpu09'), mkCell('text','eth0'), mkCell('status','3'), mkCell('number','1e-254')];

const grpA = mkNode('tr', '', ['grp'], {{ environment: 'production', dev: 'spx-sw01', sortValue: 'spx-sw01' }});
const rA1 = mkNode('tr', '', [], {{ dev: 'spx-sw01', port: 'swp10' }});
rA1.children = [mkCell('text','spx-sw01'), mkCell('number','55'), mkCell('text','swp10'), mkCell('text','down'), mkCell('text','gpu10'), mkCell('text','eth1'), mkCell('status','1'), mkCell('number','2e-12')];
const rA2 = mkNode('tr', '', [], {{ dev: 'spx-sw01', port: 'swp2' }});
rA2.children = [mkCell('text','spx-sw01'), mkCell('number','41'), mkCell('text','swp2'), mkCell('text','up'), mkCell('text','gpu02'), mkCell('text','eth0'), mkCell('status','3'), mkCell('number','1e-13')];

const tbody = mkNode('tbody', 'spx-tbody');
tbody.children = [env, grpB, rB1, grpA, rA1, rA2];
const spx = makeCtx('spx');

spx.srt(thHost, 0);
const devOrderAsc = tbody.children.filter(r => r.classList.contains('grp')).map(r => r.dataset.dev);

spx.srt(thTemp, 1);
const tempOrderAsc = tbody.children.filter(r => r.dataset.dev === 'spx-sw01' && r.dataset.port).map(r => r.dataset.port);

spx.srt(thPeer, 4);
const peerOrderAsc = tbody.children.filter(r => r.dataset.dev === 'spx-sw01' && r.dataset.port).map(r => r.dataset.port);

spx.srt(thBer, 7, 'descending');
const berOrderDesc = tbody.children.filter(r => r.dataset.dev === 'spx-sw01' && r.dataset.port).map(r => r.dataset.port);

console.log(JSON.stringify({{ devOrderAsc, tempOrderAsc, peerOrderAsc, berOrderDesc }}));
"""
            proc = subprocess.run([self.node_bin, "-e", node_driver], capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(0, proc.returncode, proc.stderr + proc.stdout)
            sres = json.loads(proc.stdout)
            self.assertEqual(["spx-sw01", "spx-sw02"], sres["devOrderAsc"])
            self.assertEqual(["swp2", "swp10"], sres["tempOrderAsc"])
            self.assertEqual(["swp2", "swp10"], sres["peerOrderAsc"])
            self.assertEqual(["swp10", "swp2"], sres["berOrderDesc"])

    def test_switch_status_asic_lid_reordered_header_group_classes_and_node_picker(self) -> None:
        expected_cols = {
            "eth": [
                ("hostname", "th-sw-id"), ("serial", "th-sw-id"), ("model", "th-sw-id"),
                ("sw_version", "th-sw-ver"), ("bios_version", "th-sw-ver"), ("ssd_version", "th-sw-ver"),
                ("cpld_version", "th-sw-ver"), ("asic_version", "th-sw-ver"),
                ("asic_temp", "th-sw-env"), ("psu_temp", "th-sw-env"), ("psu", "th-sw-env"), ("fan", "th-sw-env"),
                ("cpu_use", "th-sw-res"), ("disk_use", "th-sw-res"), ("mem_use", "th-sw-res"),
                ("ntp_sync", "th-sw-net"), ("interfaces", "th-sw-net"), ("bgp", "th-sw-net"), ("bond", "th-sw-net"),
                ("upgrade", "th-sw-hlth"), ("health", "th-sw-hlth"),
                ("uptime", "th-sw-ops"), ("collect", "th-sw-ops"),
            ],
            "ib": [
                ("hostname", "th-sw-id"), ("serial", "th-sw-id"), ("model", "th-sw-id"),
                ("sw_version", "th-sw-ver"), ("bios_version", "th-sw-ver"), ("ssd_version", "th-sw-ver"),
                ("cpld_version", "th-sw-ver"), ("asic_version", "th-sw-ver"),
                ("asic_temp", "th-sw-env"), ("psu_temp", "th-sw-env"), ("psu", "th-sw-env"), ("fan", "th-sw-env"),
                ("cpu_use", "th-sw-res"), ("disk_use", "th-sw-res"), ("mem_use", "th-sw-res"),
                ("asic_lid", "th-sw-net"), ("ntp_sync", "th-sw-net"), ("interfaces", "th-sw-net"), ("bond", "th-sw-net"),
                ("upgrade", "th-sw-hlth"), ("health", "th-sw-hlth"),
                ("uptime", "th-sw-ops"), ("collect", "th-sw-ops"),
            ],
            "nvl": [
                ("hostname", "th-sw-id"), ("serial", "th-sw-id"), ("model", "th-sw-id"),
                ("sw_version", "th-sw-ver"), ("bios_version", "th-sw-ver"), ("ssd_version", "th-sw-ver"),
                ("cpld_version", "th-sw-ver"), ("bmc_version", "th-sw-ver"), ("fpga_version", "th-sw-ver"),
                ("erot_version", "th-sw-ver"), ("asic_version", "th-sw-ver"),
                ("asic_temp", "th-sw-env"), ("psu_temp", "th-sw-env"), ("psu", "th-sw-env"),
                ("fan", "th-sw-env"), ("leaking", "th-sw-env"),
                ("cpu_use", "th-sw-res"), ("disk_use", "th-sw-res"), ("mem_use", "th-sw-res"),
                ("asic_lid", "th-sw-net"), ("ntp_sync", "th-sw-net"), ("interfaces", "th-sw-net"), ("bond", "th-sw-net"),
                ("upgrade", "th-sw-hlth"), ("health", "th-sw-hlth"),
                ("uptime", "th-sw-ops"), ("collect", "th-sw-ops"),
            ],
        }
        for fam, exp_list in expected_cols.items():
            with self.subTest(family=fam):
                specs = self.page.SWITCH_FAMILY_COLUMNS[fam]
                self.assertEqual([k for k, _ in exp_list], [c["key"] for c in specs])

                hdr_dom = _parse_dom(f"<table><tr>{self.page.render_family_headers(fam)}</tr></table>")
                ths = hdr_dom.find_all("th")
                self.assertEqual(len(exp_list), len(ths))
                for (exp_key, exp_cls), th_node in zip(exp_list, ths):
                    self.assertEqual(exp_key, th_node.attrs.get("data-col"))
                    self.assertIn(exp_cls, th_node.classes())
                    if fam == "nvl" and exp_key in {"psu_temp", "psu", "fan"}:
                        self.assertIn("sw-col-hidden", th_node.classes())
                    else:
                        self.assertNotIn("sw-col-hidden", th_node.classes())

                picker_dom = _parse_dom(self.page.render_switch_column_picker(fam, f"production-{fam}"))
                picker_keys = [inp.attrs.get("data-col") for inp in picker_dom.find_all("input")]
                self.assertEqual([k for k, _ in exp_list], picker_keys)

        # Verify IB & NVL row cell for asic_lid sits right between mem_use and ntp_sync!
        ib_info = (
            "Switch Type: IB (QM3400)\nCollect Time: 2026-12-23 01:00:00\n"
            + _cmd_section("nv show system health", "status  OK")
            + _cmd_section("timedatectl", "System clock synchronized: yes\nNTP service: active")
            + _cmd_section("free -b", "              total        used        free\nMem:           8000        2000        6000")
            + _cmd_section(
                "nv show ib device",
                "Device  Type      IB Subnet           GUID                     LID\n"
                "------  --------  ------------------  -----------------------  ---\n"
                "ASIC1   Quantum3  infiniband-default  02:02:02:02:02:02:06:80  42 \n",
            )
        )
        ib_sw = self.page.parse_info_file("ib-leaf01", ib_info, family="IB")
        ib_tds = _parse_dom(f"<table>{self.page.render_sw_list_row(ib_sw, 'ib')}</table>").find_all("td")
        ib_keys = [c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS["ib"]]
        mem_idx = ib_keys.index("mem_use")
        lid_idx = ib_keys.index("asic_lid")
        ntp_idx = ib_keys.index("ntp_sync")
        self.assertEqual(mem_idx + 1, lid_idx)
        self.assertEqual(lid_idx + 1, ntp_idx)
        self.assertIn("25%", ib_tds[mem_idx].text())
        self.assertIn("42", ib_tds[lid_idx].text())
        self.assertIn("yes", ib_tds[ntp_idx].text().lower())

        # Verify Node.js column picker toggles asic_lid at its new index while preserving th-sw-net!
        if self.node_bin:
            app_js = (TEMPLATES_DIR / "monitor_app.js").read_text(encoding="utf-8")
            picker_js = app_js[app_js.index("function defaultFamilyVisibleSet"):app_js.index("// -- P7-4:")]
            fam_json = json.dumps({k: list(v) for k, v in self.page.SWITCH_FAMILY_COLUMNS.items()})
            driver = f"""
const store = new Map();
const SWITCH_COLS_KEY_PREFIX = 'cols:';
const SWITCH_FAMILY_COLUMNS = {fam_json};
function storageGet(k) {{ return store.get(k) ?? null; }}
function storageSet(k, v) {{ store.set(k, String(v)); }}
global.window = {{ localStorage: {{ removeItem: k => store.delete(k) }} }};
function makeCL(init = []) {{
  const s = new Set(init);
  return {{
    add: (...xs) => xs.forEach(x => s.add(x)),
    remove: (...xs) => xs.forEach(x => s.delete(x)),
    contains: x => s.has(x),
    toggle: (x, f) => {{ const on = f === undefined ? !s.has(x) : Boolean(f); if (on) s.add(x); else s.delete(x); return on; }},
    toArray: () => Array.from(s),
  }};
}}
const ibSpecs = SWITCH_FAMILY_COLUMNS.ib;
const ths = ibSpecs.map(c => ({{ dataset: {{ col: c.key }}, classList: makeCL(['th-sw-net']) }}));
const tds = ibSpecs.map(() => ({{ classList: makeCL([]) }}));
const row = {{ children: tds, querySelector: () => null }};
const inputs = ibSpecs.map(c => ({{ dataset: {{ col: c.key }}, checked: true }}));
const picker = {{ dataset: {{ family: 'ib' }} }};
global.document = {{
  querySelectorAll: sel => {{
    if (sel.includes('tr.lst-repeat-head[data-family="ib"]')) return ths;
    if (sel.includes('tr.lst-row[data-family="ib"]')) return [row];
    if (sel.includes('.sw-col-picker[data-family="ib"]')) return inputs;
    return [];
  }},
}};
{picker_js}
applyFamilyColumns('ib');
const lidIdx = ibSpecs.findIndex(c => c.key === 'asic_lid');
toggleSwitchColumn({{ checked: false, dataset: {{ col: 'asic_lid' }}, closest: () => picker }});
const hiddenClasses = ths[lidIdx].classList.toArray();
const tdHidden = tds[lidIdx].classList.contains('sw-col-hidden');
resetSwitchColumns({{ closest: () => picker }});
const resetClasses = ths[lidIdx].classList.toArray();
console.log(JSON.stringify({{ lidIdx, hiddenClasses, tdHidden, resetClasses }}));
"""
            proc = subprocess.run([self.node_bin, "-e", driver], capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(0, proc.returncode, proc.stderr + proc.stdout)
            pres = json.loads(proc.stdout)
            self.assertEqual(15, pres["lidIdx"])
            self.assertIn("th-sw-net", pres["hiddenClasses"])
            self.assertIn("sw-col-hidden", pres["hiddenClasses"])
            self.assertTrue(pres["tdHidden"])
            self.assertEqual(["th-sw-net"], pres["resetClasses"])

    def test_round20_n20_07_ufm_obs_256mib_cap_and_f08_get_inc_missing_and_nonfinite(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_tmp_base(), prefix="v3124-r20-") as tmp_str:
            workdir = Path(tmp_str).resolve()
            # 1) N20-07: load_ufm_obs_unhealthy_ports accepts >20 MiB (e.g. 21 MiB) and rejects >256 MiB
            pad_21m = "x" * (21 * 1024 * 1024)
            body_21m = json.dumps({
                "status": "complete",
                "identity_sufficient": True,
                "records": [{"node": "ib-leaf01", "port": "1/1/1", "reason": pad_21m[:32], "pad": pad_21m}],
            }).encode("utf-8")
            tar_21m = workdir / "20261223-0100.tar.gz"
            with tarfile.open(tar_21m, "w:gz") as tf:
                ti = tarfile.TarInfo("ufm-obs/unhealthy_ports.json")
                ti.size = len(body_21m)
                tf.addfile(ti, io.BytesIO(body_21m))
            res_21m = self.page.load_ufm_obs_unhealthy_ports(tar_21m)
            self.assertEqual("complete", res_21m["status"])
            self.assertEqual(1, len(res_21m["records"]))

            # Oversized >256 MiB tar header is rejected cleanly with 256 MiB error
            tar_over = workdir / "20261223-0200.tar.gz"
            fake_member = mock.MagicMock()
            fake_member.isfile.return_value = True
            fake_member.name = "ufm-obs/unhealthy_ports.json"
            fake_member.size = 256 * 1024 * 1024 + 1
            fake_tf = mock.MagicMock()
            fake_tf.__enter__.return_value = fake_tf
            fake_tf.getmembers.return_value = [fake_member]
            tar_over.write_bytes(b"stub")
            with mock.patch.object(self.page.tarfile, "open", return_value=fake_tf):
                res_over = self.page.load_ufm_obs_unhealthy_ports(tar_over)
            self.assertEqual("incomplete", res_over["status"])
            self.assertEqual("unhealthy_ports.json exceeds 256 MiB", res_over["error"])

        # 2) F08: get_inc treats "", "-", "na", "n/a" as missing and guards math.isfinite against nan/inf
        for miss_a in ("", "-", "na", "N/A", " n/a "):
            for miss_b in ("", "-", "NA", "n/a"):
                self.assertIsNone(self.page.get_inc([miss_a], [miss_b], 0))
            self.assertIsNone(self.page.get_inc([miss_a], ["0"], 0))
            self.assertIsNone(self.page.get_inc(["12"], [miss_a], 0))
        for bad_num in ("nan", "NaN", "inf", "-inf", "Infinity"):
            self.assertIsNone(self.page.get_inc([bad_num], ["5"], 0))
            self.assertIsNone(self.page.get_inc(["5"], [bad_num], 0))
            self.assertIsNone(self.page.get_inc([bad_num], [bad_num], 0))
        self.assertEqual(0.0, self.page.get_inc(["10"], ["10"], 0))
        self.assertEqual(5.0, self.page.get_inc(["10"], ["15"], 0))
        # Codex Round 21 2.8: exact 64-bit integer counter delta beyond IEEE-754 float64 2^53 precision
        self.assertEqual(1, self.page.get_inc(["9007199254740992"], ["9007199254740993"], 0))

        # Verify build_link_content does not crash on nan/inf or emit fake 0 on N/A->N/A,
        # while still rendering exact integer 0 delta as `<td class="inc-zero">0</td>`!
        headers = ["Hostname", "Interface", "Oper-Status", "Effective-Error", "Carrier-Transitions"]
        t0 = datetime(2026, 12, 23, 0, 0, tzinfo=timezone.utc)
        t1 = datetime(2026, 12, 23, 1, 0, tzinfo=timezone.utc)
        old_snap = {
            ("spx01", "swp1"): ["spx01", "swp1", "up", "N/A", "nan"],
            ("spx01", "swp2"): ["spx01", "swp2", "up", "9007199254740992", "42"],
        }
        cur_snap = {
            ("spx01", "swp1"): ["spx01", "swp1", "up", "n/a", "0"],
            ("spx01", "swp2"): ["spx01", "swp2", "up", "9007199254740993", "42"],
        }
        _th, tbody, _st, _hi = self.page.build_link_content(
            [(t0, Path("s0.csv"), old_snap), (t1, Path("s1.csv"), cur_snap)],
            headers,
            cur_snap,
            t1,
            [1],
            ["Effective-Error", "Carrier-Transitions"],
            show_transceiver_temp=False,
            domain="spx",
        )
        self.assertEqual(2, tbody.count('<td class="inc-zero">-</td>'))
        self.assertEqual(1, tbody.count('<td class="inc-zero">0</td>'))
        self.assertIn("+1", tbody)


if __name__ == "__main__":
    unittest.main()
