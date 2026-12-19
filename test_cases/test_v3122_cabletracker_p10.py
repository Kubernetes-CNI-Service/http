#!/usr/bin/env python3
"""v3.1.22 P10 / REQ10: cabletracker-v3.0 3-Sheet Sync, ETH&IB Switch Writer, Shadow Gate & cre.json.

Covers all 5 authoritative contracts of `02-实施指导-v3.1.22.md` §4.1 #2 (`WT-22-2B`):
1. Vendored `cabletracker-v3.0` (`cabletracker_runner.py` SHA-256 `35afc63efbb8...`,
   `mapping_v4.json` `fa8ec80d39c6...`) byte parity, `engine.lock.json`, and strict
   allowlist staging from both directory and `.tar.gz` in `update-engine.py`.
2. 3-Sheet Sync (`ETH Cabling`, `IB Cabling`, `ETH&IB Switch` 21 cols):
   - Dual template import sheet resolution (`LLDPQ_Import`/`LLDPQ_Import_GS`,
     `CVT_Import_GMI`/`CVT_Import_GS`);
   - Bidirectionally-confirmed `REQ18` hints in `remediation_action` while preserving
     `connection_health` / `report` prefixes and suppressing one-sided cautious hints;
   - Forbidden out-of-scope CableTracker flags blocked fail-closed (`FB2-10`);
   - `ETH&IB Switch` incremental writer: `(Fabric, Host Name)` matching, `NV1xxxx`
     allocation from max occupied number, `CVT`-only auto-close, duplicate active-row
     ambiguity warning without false closure, and strict non-touch of Col 5 (`RU`
     `VLOOKUP`), Col 9 (`Model` `VLOOKUP`), and operator columns (`NVEX Case ID`,
     `Owner`, `Action Description`, `P-Status`, `Replacement *`, `Remark *`).
3. `format_precheck.py` shadow gate: 5-sheet boundary, rejection of writes to the 12
   other sheets, narrow trailing `["Cabling Result", "Cabling Reason"]` header exemption
   on legacy 63/64-column `*_Import` sheets, and `ETH&IB Switch` formula/operator guard.
4. `REQ16` `--devices` subset/partial archive online-sync rejection + `REQ26` 5-input
   `eth-validation-provenance-v2` deduplication (`04-host-interfaces.csv` & `p2p-rules/*`).
5. `cre.json` 11-key Service Account validation (`0600`, `nlink==1`, no symlink),
   Google Sheet URL -> ID extraction, `google_proxy` (`socks5h://`) redaction,
   `instance` support, and `REQ23` CLI (`-p/--project`, `--project-dir`, `--resync`,
   hidden `--force` compat, `allow_abbrev=False`, no `-v/--verbose`).
"""

from __future__ import annotations

from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.issue_tracker_template import TEMPLATE  # noqa: E402
from test_cases.test_issue_tracker_sync import SHADOW_CHILD  # noqa: E402

SYNC_SCRIPT = ROOT / "monitor/issue-tracker/issue-tracker-sync.py"
PRECHECK_SCRIPT = ROOT / "monitor/issue-tracker/format_precheck.py"
UPDATE_SCRIPT = ROOT / "monitor/issue-tracker/update-engine.py"
ENGINE_DIR = ROOT / "monitor/issue-tracker/cabletracker"
RUNNER_PATH = ENGINE_DIR / "cabletracker_runner.py"
MAPPING_PATH = ENGINE_DIR / "mapping_v4.json"
LOCK_PATH = ROOT / "monitor/issue-tracker/engine.lock.json"
ANALYZER_SCRIPT = ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"

EXPECTED_V30_RUNNER_SHA256 = "35afc63efbb8ce2de31f7e4a010c5679e3df6dba80a5291e0b75656572de430e"
EXPECTED_MAPPING_V4_SHA256 = "fa8ec80d39c6a968b74059cd79978fef5bee6ec823dd4a6b2321191acd4300f7"
SPREADSHEET_ID = "1" + "C" * 43
SYNTHETIC_SECRET = "synthetic-private-key-material-do-not-print"
PROXY_SECRET = "TopSecretProxyPass99"

FORBIDDEN_EXTRA_ENGINE_NAMES = (
    "Dockerfile",
    "docker-compose.yaml",
    "docker-compose.instances.yaml",
    "refresh_cvt_sum.py",
    "run_multi_instances.sh",
    "instances.example.json",
    "instances_local.json",
    ".env",
    ".env.example",
    ".env.instances.example",
    "tmp.json",
    "tests",
)

FORBIDDEN_FLAGS = (
    "--refresh-cvt-sum",
    "--refresh-cabling-sum",
    "--enable-cabling-events",
    "--refresh-agent-status",
    "--enable-bcm",
    "--ai-recommendations",
)


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_tar_gz(path: Path, members: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    return path


def _synthetic_11key_sa_dict(**overrides) -> dict[str, object]:
    base: dict[str, object] = {
        "type": "service_account",
        "project_id": "synthetic-tracker-project",
        "private_key_id": "0123456789abcdef0123456789abcdef01234567",
        "private_key": SYNTHETIC_SECRET,
        "client_email": "tracker-bot@synthetic-tracker-project.iam.gserviceaccount.com",
        "client_id": "100000000000000000001",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
        "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/tracker-bot",
        "universe_domain": "googleapis.com",
    }
    base.update(overrides)
    return base


def _build_v3_template_document() -> dict[str, dict[str, list[str]]]:
    """Construct the 17-sheet `Tracker_template_v3` header-only structure."""
    doc = copy.deepcopy(TEMPLATE)
    cvt_gs = doc.pop("CVT_Import_GS")
    doc.pop("CVT_Import", None)
    lldpq_gs = doc.pop("LLDPQ_Import_GS")
    doc["CVT_Import_GMI"] = {
        "title": list(cvt_gs["title"]),
        "headers": list(cvt_gs["headers"]) + ["Cabling Result", "Cabling Reason"],
    }
    doc["LLDPQ_Import"] = {
        "title": list(lldpq_gs["title"]),
        "headers": list(lldpq_gs["headers"]) + ["Cabling Result", "Cabling Reason"],
    }
    doc["CVT_SUM"]["headers"][0] = "Instance"
    doc["BCM_status"]["headers"][-1] = "Instance"
    doc["Inventory"]["headers"] = list(doc["Inventory"]["headers"]) + ["Instance"]
    doc["Cabling_SUM"] = {
        "title": ["Updated at: 2026-10-23 21:21:00"],
        "headers": ["Point Time", "Instance", "Type", "A-SU", "Link Type", "Total", "Pass", "Open"],
    }
    doc["_Cabling_SUM_ChartData"] = {
        "title": [],
        "headers": ["A-SU", "Host", "Switch"],
    }
    return doc


def _nv_show_interface_bytes(rows: list[tuple[str, str, str, str]]) -> bytes:
    widths = (16, 16, 16, 12, 12, 12, 22, 16, 12)
    headers = ("Interface", "Admin Status", "Oper Status", "Speed", "MTU", "Type", "Remote Host", "Remote Port", "Other")
    fmt = lambda items: "".join(str(x).ljust(w) for x, w in zip(items, widths))
    out = ["# Execute Command: nv show interface", fmt(headers), fmt("-" * (w - 1) for w in widths)]
    for port, oper, rhost, rport in rows:
        out.append(fmt((port, "up", oper, "100G", "9216", "swp", rhost or "-", rport or "-", "-")))
    return ("\n".join(out) + "\n").encode("utf-8")


class RecordingMutableSheets:
    """In-memory Google Sheets double recording every write range and preserving unaddressed cells/formulas."""

    def __init__(self, sheets_data: dict[str, list[list[str]]]):
        self._precheck = _load_mod("p10_parse_range_helper", PRECHECK_SCRIPT)
        self.sheets: dict[str, list[list[str]]] = {k: [list(r) for r in v] for k, v in sheets_data.items()}
        self.row_limits: dict[str, int] = {k: max(10, len(v) + 2) for k, v in sheets_data.items()}
        self.col_limits: dict[str, int] = {k: 26 for k in sheets_data}
        self.value_writes: list[tuple[str, list[list[object]]]] = []
        self.batch_requests: list[dict] = []

    def spreadsheets(self):
        return self

    def values(self):
        return self

    def _req(self, payload):
        class _R:
            def execute(self_inner):
                return copy.deepcopy(payload)
        return _R()

    def _resolve_title(self, raw: str) -> str:
        for t in self.sheets:
            if t.casefold() == raw.casefold():
                return t
        raise KeyError(f"unknown sheet {raw!r}")

    def get(self, spreadsheetId=None, range=None, **kwargs):
        if range is None:
            return self._req({
                "properties": {"title": "synthetic-v3"},
                "sheets": [
                    {
                        "properties": {
                            "title": title,
                            "sheetId": idx + 1,
                            "gridProperties": {"rowCount": self.row_limits[title], "columnCount": self.col_limits[title]},
                        }
                    }
                    for idx, title in enumerate(self.sheets)
                ],
            })
        return self._req({"range": range, "values": self._read_slice(range)})

    def batchGet(self, spreadsheetId=None, ranges=(), **kwargs):
        return self._req({"valueRanges": [{"range": r, "values": self._read_slice(r)} for r in ranges]})

    def _read_slice(self, text: str) -> list[list[str]]:
        sh, r1, r2, c1, c2 = self._precheck.parse_range(text)
        title = self._resolve_title(sh)
        rows = self.sheets[title][(r1 or 1) - 1 : r2]
        sliced = [list(row[(c1 or 1) - 1 : c2]) for row in rows]
        while sliced and not any(str(x).strip() for x in sliced[-1]):
            sliced.pop()
        return sliced

    def _apply_range_write(self, text: str, vals: list[list[object]]) -> None:
        self.value_writes.append((text, copy.deepcopy(vals)))
        sh, r1, _r2, c1, _c2 = self._precheck.parse_range(text)
        title = self._resolve_title(sh)
        start_r = (r1 or 1) - 1
        start_c = (c1 or 1) - 1
        grid = self.sheets[title]
        for dr, row_vals in enumerate(vals):
            rr = start_r + dr
            while len(grid) <= rr:
                grid.append([])
            for dc, cell_val in enumerate(row_vals):
                cc = start_c + dc
                while len(grid[rr]) <= cc:
                    grid[rr].append("")
                grid[rr][cc] = "" if cell_val is None else str(cell_val)

    def update(self, spreadsheetId=None, range=None, body=None, **kwargs):
        self._apply_range_write(range, (body or {}).get("values", []))
        return self._req({"updatedRange": range})

    def batchUpdate(self, spreadsheetId=None, body=None, **kwargs):
        body = body or {}
        if "requests" in body:
            for req in body["requests"]:
                self.batch_requests.append(copy.deepcopy(req))
                if "appendDimension" in req:
                    spec = req["appendDimension"]
                    sid = spec["sheetId"]
                    title = list(self.sheets)[sid - 1]
                    if spec["dimension"] == "ROWS":
                        self.row_limits[title] += int(spec["length"])
                    elif spec["dimension"] == "COLUMNS":
                        self.col_limits[title] += int(spec["length"])
            return self._req({"replies": []})
        for item in body.get("data", []):
            self._apply_range_write(item["range"], item.get("values", []))
        return self._req({"totalUpdatedRanges": len(body.get("data", []))})


class EngineLockAndUpdateTests(unittest.TestCase):
    """Item 1: exact `cabletracker-v3.0` byte parity and allowlist-only `.tar.gz` staging."""

    def test_locked_v30_engine_digests_and_zero_extra_files(self) -> None:
        self.assertEqual(EXPECTED_V30_RUNNER_SHA256, _sha256_bytes(RUNNER_PATH.read_bytes()))
        self.assertEqual(9500, len(RUNNER_PATH.read_text(encoding="utf-8").splitlines()))
        self.assertEqual(EXPECTED_MAPPING_V4_SHA256, _sha256_bytes(MAPPING_PATH.read_bytes()))

        lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
        self.assertEqual(EXPECTED_V30_RUNNER_SHA256, lock["files"]["cabletracker_runner.py"])
        self.assertEqual(EXPECTED_MAPPING_V4_SHA256, lock["files"]["mapping_v4.json"])
        self.assertNotIn("/Users/", lock["source"])

        updater = _load_mod("p10_update_engine_check", UPDATE_SCRIPT)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(0, updater.main(["--check"]))

        for forbidden in FORBIDDEN_EXTRA_ENGINE_NAMES:
            self.assertFalse((ENGINE_DIR / forbidden).exists(), forbidden)
            self.assertFalse((ROOT / "monitor/issue-tracker" / forbidden).exists(), forbidden)

    def test_update_engine_stages_only_sync_files_from_tarball(self) -> None:
        updater = _load_mod("p10_update_engine_tar", UPDATE_SCRIPT)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            live = base / "live"
            tar_file = base / "cabletracker-v3.0.tar.gz"
            tar_members = {
                f"cabletracker-v3.0/{rel}": (ENGINE_DIR / rel).read_bytes()
                for rel in updater.SYNC_FILES
            }
            # Inject forbidden upstream files inside the archive; none may ever be copied!
            tar_members["cabletracker-v3.0/Dockerfile"] = b"FROM python:3.12\n"
            tar_members["cabletracker-v3.0/refresh_cvt_sum.py"] = b"print('sum')\n"
            tar_members["cabletracker-v3.0/.env.example"] = b"FOO=BAR\n"
            tar_members["cabletracker-v3.0/tests/test_x.py"] = b"pass\n"
            _write_tar_gz(tar_file, tar_members)

            stub_py = base / "stub_py.py"
            stub_py.write_text(
                "import runpy, sys, types\n"
                "for n in ('openai', 'httpx'):\n"
                "    try: __import__(n)\n"
                "    except ImportError:\n"
                "        m = types.ModuleType(n); m.OpenAI = m.Client = object; sys.modules[n] = m\n"
                "s = sys.argv[1]; sys.argv = sys.argv[1:]; runpy.run_path(s, run_name='__main__')\n",
                encoding="utf-8",
            )
            launcher = base / "py-launch.sh"
            launcher.write_text(f"#!/bin/sh\nexec {sys.executable} -B {stub_py} \"$@\"\n", encoding="utf-8")
            launcher.chmod(0o755)
            lock_out = base / "engine.lock.json"

            with mock.patch.multiple(updater, BASE=base, ENGINE_DIR=live, LOCK=lock_out, HTTP_ROOT=base):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = updater.main(["--from", str(tar_file), "--engine-python", str(launcher)])
                self.assertEqual(0, rc, buf.getvalue())

            for rel in updater.SYNC_FILES:
                self.assertEqual((ENGINE_DIR / rel).read_bytes(), (live / rel).read_bytes())
            for forbidden in FORBIDDEN_EXTRA_ENGINE_NAMES:
                self.assertFalse((live / forbidden).exists(), forbidden)
            lock_doc = json.loads(lock_out.read_text(encoding="utf-8"))
            self.assertEqual("cabletracker-v3.0", lock_doc["source"])


class FormatPrecheckV3Tests(unittest.TestCase):
    """Item 3: 5-sheet boundary, v3.0 dual template shadow check, and narrow audit-header exemption."""

    def setUp(self) -> None:
        self.precheck = _load_mod("p10_format_precheck", PRECHECK_SCRIPT)
        self.sync = _load_mod("p10_sync_for_precheck", SYNC_SCRIPT)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)

    def _run_shadow(self, domain_name: str, document: dict) -> dict:
        cfg = self.sync.default_config(SPREADSHEET_ID)
        if domain_name == "eth":
            src = self.work / "eth-lldpq.json"
            src.write_text(json.dumps({
                "schema_version": 1, "domain": "lldp_results", "collection_status": "complete",
                "generated_at": 1788178680.0, "row_count": 1,
                "rows": [{"status": "FAILED", "local_device": "leaf-a", "local_port": "swp1",
                          "expected_device": "leaf-z", "expected_port": "swp2",
                          "actual_device": None, "actual_port": None, "port_status": "down",
                          "connection_health": "Link Down: down"}],
            }), encoding="utf-8")
        else:
            src = self.work / "ib-cvt.json"
            src.write_text(json.dumps([{
                "circuit_id": "cid-1", "status": "Fail", "protocol": "ib",
                "a_endpoint": {"node": "ib-sw1", "display_port": "1/1", "port_status": "down",
                               "report": "Media Unplugged", "remediation_action": "", "last_update": 1788178680.0},
                "z_endpoint": {"node": "ib-sw2", "display_port": "1/1", "port_status": "down",
                               "report": "Media Unplugged", "remediation_action": ""},
            }]), encoding="utf-8")
        cmd = self.sync.engine_command(sys.executable, cfg, cfg.domains[domain_name], src, Path("@KEY@"))
        scen = self.work / f"scen-{domain_name}.json"
        scen.write_text(json.dumps({"work": str(self.work), "command": cmd[2:], "document": document}), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "-c", SHADOW_CHILD, str(ROOT), str(scen)],
            capture_output=True, text=True, timeout=180, check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stderr[-3000:])
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_shadow_passes_both_v3_17sheet_template_and_legacy_gs_template(self) -> None:
        v3_doc = _build_v3_template_document()
        eth_v3 = self._run_shadow("eth", copy.deepcopy(v3_doc))
        self.assertTrue(eth_v3["ok"], eth_v3)
        self.assertEqual("preparation leaves the format unchanged", eth_v3.get("verdict"))
        self.assertEqual("LLDPQ_Import", eth_v3.get("resolved_import_sheet"))

        ib_v3 = self._run_shadow("ib", copy.deepcopy(v3_doc))
        self.assertTrue(ib_v3["ok"], ib_v3)
        self.assertEqual("preparation leaves the format unchanged", ib_v3.get("verdict"))
        self.assertEqual("CVT_Import_GMI", ib_v3.get("resolved_import_sheet"))

        # Legacy 63/64-column `_GS` template passes via narrow trailing `["Cabling Result", "Cabling Reason"]` exemption
        eth_leg = self._run_shadow("eth", copy.deepcopy(TEMPLATE))
        self.assertTrue(eth_leg["ok"], eth_leg)
        self.assertEqual(["'LLDPQ_Import_GS' A1 timestamp", "'ETH Cabling' A1 timestamp"], eth_leg["allowed"])
        ib_leg = self._run_shadow("ib", copy.deepcopy(TEMPLATE))
        self.assertTrue(ib_leg["ok"], ib_leg)

    def test_non_target_sheets_header_mutations_and_switch_formula_writes_are_refused(self) -> None:
        v3_doc = _build_v3_template_document()
        sheets_id = {title: idx + 1 for idx, title in enumerate(v3_doc)}
        doc = self.precheck.Document(
            sheets_id,
            lambda t: v3_doc[t]["title"][0] if v3_doc[t]["title"] else (v3_doc[t]["headers"][0] if v3_doc[t]["headers"] else ""),
            lambda t: list(v3_doc[t]["headers"]),
        )
        # Configuring any of the 12 non-target sheets as a data sheet must fail closed
        for non_target in ("GPU Server", "CVT_SUM", "Cabling_SUM", "Cabling_Events", "Agent_status", "BCM_status", "Whitelist", "Inventory"):
            with self.assertRaises(self.precheck.FormatChange):
                self.precheck.Policy(doc, [non_target])

        # ETH&IB Switch: Row 1/2, Col 5 (RU), Col 9 (Model), Col 13 (NVEX), Cols 15..21 (Owner..Remark) all refused!
        sw_policy = self.precheck.Policy(doc, ["ETH&IB Switch"])
        self.assertEqual(2, doc.header_row("ETH&IB Switch"))
        self.assertEqual("data", sw_policy.judge_range("'ETH&IB Switch'!A3:D3", [["NV10002", "2026-12-19", "CVT", "R01"]]))
        self.assertEqual("data", sw_policy.judge_range("'ETH&IB Switch'!F3:H3", [["eth-sw01", "192.0.2.10", "SN1"]]))
        self.assertEqual("data", sw_policy.judge_range("'ETH&IB Switch'!J3:L3", [["OOB", "High", "PSU1 down"]]))
        self.assertEqual("data", sw_policy.judge_range("'ETH&IB Switch'!N3", [["New"]]))
        for forbidden_range in (
            "'ETH&IB Switch'!A1",
            "'ETH&IB Switch'!A2:U2",
            "'ETH&IB Switch'!A3:U3",
            "'ETH&IB Switch'!E3",
            "'ETH&IB Switch'!I3",
            "'ETH&IB Switch'!M3",
            "'ETH&IB Switch'!O3:U3",
        ):
            with self.subTest(range=forbidden_range), self.assertRaises(self.precheck.FormatChange):
                sw_policy.judge_range(forbidden_range, [["x"]])

        # Snapshot comparison: narrow legacy 63->65 / 64->66 append is allowed; rename/mid-insert/extra col refused!
        leg_hdr = list(TEMPLATE["CVT_Import_GS"]["headers"])
        before = {"worksheets": ["CVT_Import_GS"], "headers": {"CVT_Import_GS": [["Imported at:"], leg_hdr]}}
        after_ok = {"worksheets": ["CVT_Import_GS"], "headers": {"CVT_Import_GS": [["Imported at:"], leg_hdr + ["Cabling Result", "Cabling Reason"]]}}
        self.assertEqual([], self.precheck.snapshot_changes(before, after_ok))

        renamed = list(leg_hdr)
        renamed[0] = "Renamed ID"
        after_renamed = {"worksheets": ["CVT_Import_GS"], "headers": {"CVT_Import_GS": [["Imported at:"], renamed + ["Cabling Result", "Cabling Reason"]]}}
        self.assertEqual(["header rows of 'CVT_Import_GS' changed"], self.precheck.snapshot_changes(before, after_renamed))

        mid_insert = leg_hdr[:5] + ["Injected"] + leg_hdr[5:] + ["Cabling Result", "Cabling Reason"]
        after_mid = {"worksheets": ["CVT_Import_GS"], "headers": {"CVT_Import_GS": [["Imported at:"], mid_insert]}}
        self.assertEqual(["header rows of 'CVT_Import_GS' changed"], self.precheck.snapshot_changes(before, after_mid))


class EthIbSwitchIncrementalWriterTests(unittest.TestCase):
    """Item 2: `ETH&IB Switch` 21-column incremental writer preserving `RU`/`Model` formulas & operator cols."""

    def setUp(self) -> None:
        self.sync = _load_mod("p10_sync_switch_writer", SYNC_SCRIPT)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = Path(self.tmp.name) / "DAY0-Prepare/site-sw"
        (self.project / "99-output-p2p").mkdir(parents=True)
        (self.project / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip\n"
            "oob-sw01,eth,192.0.2.11\n"
            "oob-sw02,eth,192.0.2.12\n"
            "dup-sw01,eth,192.0.2.13\n"
            "manual-sw01,eth,192.0.2.14\n"
            "ib-sw01,ib,192.0.2.21\n"
            "nvl-sw01,nvl,192.0.2.31\n",
            encoding="utf-8",
        )

    def _switch_status_doc(self, kind: str, network: str, rows: list[dict], expected: int = 4) -> dict:
        return {
            "schema": "switch-status-v1",
            "bundle_generation": f"2026-12-19T08:00:00Z:{kind}",
            "sheet": "ETH&IB Switch",
            "device_type": kind,
            "network": network,
            "generated_at": "2026-12-19T08:00:00Z",
            "source": {"archive": "20261219-0800-prod.tar.gz", "collected_at_utc": "2026-12-19T08:00:00Z", "planned": False},
            "expected": expected,
            "collected": expected,
            "with_problems": len(rows),
            "carried": 0,
            "columns": list(TEMPLATE["ETH&IB Switch"]["headers"]),
            "formula_columns": ["RU", "Model"],
            "rows": rows,
            "devices": [],
        }

    def test_incremental_switch_sync_preserves_formulas_operator_cols_and_handles_ambiguity(self) -> None:
        hdr = list(TEMPLATE["ETH&IB Switch"]["headers"])
        ru_formula_r4 = '=IFNA(VLOOKUP(F4,Inventory!C:K,9,False),"")'
        model_formula_r4 = '=IFNA(VLOOKUP(F4,Inventory!C:K,5,False),"")'
        ru_formula_r9 = '=IFNA(VLOOKUP(F9,Inventory!C:K,9,False),"")'
        model_formula_r9 = '=IFNA(VLOOKUP(F9,Inventory!C:K,5,False),"")'

        initial_rows = [
            ["NVIDIA - ETH and IB Issue Tracker"],
            hdr,
            # Row 3: historical Closed ticket NV10005
            ["NV10005", "2026-12-01", "test-user", "R01", "=VLOOKUP_R3_RU", "old-node", "192.0.2.99", "SN0", "=VLOOKUP_R3_MOD", "OOB", "Low", "Old", "", "Closed", "", "", "", "", "", "", ""],
            # Row 4: active CVT ticket for oob-sw01 with operator edits & VLOOKUP formulas (will resolve -> Closed!)
            ["NV10008", "2026-12-18", "CVT", "R01", ru_formula_r4, "oob-sw01", "192.0.2.11", "SN-OOB1", model_formula_r4, "OOB", "High", "PSU1: not ok", "NVEX-88", "In Progress", "alice", "Ordered PSU", "Awaiting Part", "SN-REPL-1", "02:00:00:00:00:88", "partner-remark", "nv-remark"],
            # Row 5: active manual non-CVT ticket for manual-sw01 (healthy in CVT, MUST NOT auto-close!)
            ["NV10009", "2026-12-18", "NVIS", "R01", "=RU5", "manual-sw01", "192.0.2.14", "SN-M1", "=MOD5", "OOB", "Medium", "Cable check", "", "New", "bob", "", "", "", "", "", ""],
            # Rows 6 & 7: ambiguous duplicate active CVT rows for dup-sw01 (healthy now -> warn & skip auto-close!)
            ["NV10010", "2026-12-18", "CVT", "R02", "=RU6", "dup-sw01", "192.0.2.13", "SN-D1", "=MOD6", "OOB", "High", "Fan fault", "", "New", "", "", "", "", "", "", ""],
            ["NV10011", "2026-12-18", "CVT", "R02", "=RU7", "dup-sw01", "192.0.2.13", "SN-D1", "=MOD7", "OOB", "High", "Fan fault dup", "", "New", "", "", "", "", "", "", ""],
            # Row 8: active IB CVT ticket for ib-sw01 (MUST NOT close during `--only eth`!)
            ["NV10012", "2026-12-18", "CVT", "R03", "=RU8", "ib-sw01", "192.0.2.21", "SN-IB1", "=MOD8", "Compute", "High", "Temp high", "", "In Progress", "carol", "Checking airflow", "In Progress", "", "", "", ""],
            # Row 9 & 10: pre-allocated template slots (like Tracker_template_v3.xlsx!) with VLOOKUP formulas!
            ["NV10013", "", "", "", ru_formula_r9, "", "", "", model_formula_r9, "", "", "", "", "", "", "", "", "", "", "", ""],
            ["NV10014", "", "", "", "=RU10", "", "", "", "=MOD10", "", "", "", "", "", "", "", "", "", "", "", ""],
        ]
        v3_base = {title: ([v["title"]] if v["title"] else []) + [list(v["headers"])] for title, v in _build_v3_template_document().items()}
        v3_base["ETH&IB Switch"] = initial_rows
        sheets = RecordingMutableSheets(v3_base)

        # Write eth-switch-status.json: oob-sw01 & dup-sw01 resolved; oob-sw02 has a NEW fault!
        eth_sw_file = self.project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json"
        eth_sw_file.parent.mkdir(parents=True, exist_ok=True)
        eth_sw_file.write_text(json.dumps(self._switch_status_doc("eth", "ethernet", [{
            "Submit Date": "2026-12-19",
            "Submitor": "CVT",
            "Rack": "R01",
            "Host Name": "oob-sw02",
            "OOB IP": "192.0.2.12",
            "SN": "SN-OOB2",
            "Fabric": "OOB",
            "Priority": "Critical",
            "Issue Description": "ASIC temp 95C >= Crit 90C",
            "Status": "New",
        }])), encoding="utf-8")

        logs: list[str] = []
        stats = self.sync.sync_eth_ib_switch_sheet(
            project=self.project,
            spreadsheet_id=SPREADSHEET_ID,
            kinds=("eth",),
            service=sheets,
            log=logs.append,
        )
        self.assertEqual(1, stats["opened"])
        self.assertEqual(1, stats["closed"])
        self.assertEqual(1, stats["ambiguous_skipped"])
        self.assertTrue(any("dup-sw01" in m and "WARNING" in m for m in logs), logs)

        # Every single write range MUST NOT touch Col E (5), Col I (9), Col M (13), or Cols O..U (15..21)!
        precheck = _load_mod("p10_precheck_verify_ranges", PRECHECK_SCRIPT)
        for rng, _vals in sheets.value_writes:
            sh, r1, _r2, c1, c2 = precheck.parse_range(rng)
            self.assertEqual("ETH&IB Switch", sh)
            self.assertGreaterEqual(r1, 3)
            written_cols = set(range(c1, (c2 or c1) + 1))
            self.assertTrue(written_cols.isdisjoint({5, 9, 13, 15, 16, 17, 18, 19, 20, 21}), f"Forbidden col in {rng}")

        updated_grid = sheets.sheets["ETH&IB Switch"]
        # Row 4 (oob-sw01, index 3): closed, formulas & ALL operator columns preserved!
        r4 = updated_grid[3]
        self.assertEqual("Closed", r4[13])
        self.assertEqual(ru_formula_r4, r4[4])
        self.assertEqual(model_formula_r4, r4[8])
        self.assertEqual(["NVEX-88", "Closed", "alice", "Ordered PSU", "Awaiting Part", "SN-REPL-1", "02:00:00:00:00:88", "partner-remark", "nv-remark"], r4[12:21])

        # Row 5 (manual-sw01, index 4): Submitor=NVIS stays New!
        self.assertEqual("New", updated_grid[4][13])
        # Rows 6 & 7 (dup-sw01, indices 5 & 6): ambiguous duplicates stay New!
        self.assertEqual(("New", "New"), (updated_grid[5][13], updated_grid[6][13]))
        # Row 8 (ib-sw01, index 7): IB switch stays In Progress during `--only eth`!
        self.assertEqual("In Progress", updated_grid[7][13])

        # Row 9 (oob-sw02 new fault, index 8): allocated NV10013 (max occupied 10012 + 1), Status=New, VLOOKUP formulas intact!
        r9 = updated_grid[8]
        self.assertEqual(["NV10013", "2026-12-19", "CVT", "R01"], r9[0:4])
        self.assertEqual(ru_formula_r9, r9[4])
        self.assertEqual(["oob-sw02", "192.0.2.12", "SN-OOB2"], r9[5:8])
        self.assertEqual(model_formula_r9, r9[8])
        self.assertEqual(["OOB", "Critical", "ASIC temp 95C >= Crit 90C"], r9[9:12])
        self.assertEqual("New", r9[13])

        # Simulate operator updating Row 9 (`In Progress`, `Owner="dave"`, `Action Description="Cleaning filter"`),
        # then Round 2 updates oob-sw02 Issue Description -> updates in place without creating NV10014 or wiping operator fields!
        updated_grid[8][13] = "In Progress"
        updated_grid[8][14] = "dave"
        updated_grid[8][15] = "Cleaning filter"
        eth_sw_file.write_text(json.dumps(self._switch_status_doc("eth", "ethernet", [{
            "Submit Date": "2026-12-19",
            "Submitor": "CVT",
            "Rack": "R01",
            "Host Name": "oob-sw02",
            "OOB IP": "192.0.2.12",
            "SN": "SN-OOB2",
            "Fabric": "OOB",
            "Priority": "High",
            "Issue Description": "ASIC temp 86C >= Max 85C",
            "Status": "New",
        }])), encoding="utf-8")
        stats_r2 = self.sync.sync_eth_ib_switch_sheet(
            project=self.project, spreadsheet_id=SPREADSHEET_ID, kinds=("eth",), service=sheets, log=logs.append,
        )
        self.assertEqual((0, 1, 0), (stats_r2["opened"], stats_r2["updated"], stats_r2["closed"]))
        r9_after = sheets.sheets["ETH&IB Switch"][8]
        self.assertEqual("NV10013", r9_after[0])
        self.assertEqual(ru_formula_r9, r9_after[4])
        self.assertEqual(model_formula_r9, r9_after[8])
        self.assertEqual(["OOB", "High", "ASIC temp 86C >= Max 85C"], r9_after[9:12])
        self.assertEqual("In Progress", r9_after[13])
        self.assertEqual("dave", r9_after[14])
        self.assertEqual("Cleaning filter", r9_after[15])


class CablingRemediationForbiddenFlagsAndSubsetProvenanceTests(unittest.TestCase):
    """Items 2, 4, 5: REQ18 remediation_action, FB2-10 forbidden flags, REQ16 subset guard, REQ26 5-input dedup, cre.json & CLI."""

    def setUp(self) -> None:
        self.sync = _load_mod("p10_sync_main_suite", SYNC_SCRIPT)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.http_root = self.base / "http"
        self.project = self.http_root / "DAY0-Prepare/site-p10"
        (self.project / "99-output-p2p").mkdir(parents=True)
        (self.project / "99-output-monitor").mkdir(parents=True)
        (self.project / "p2p-rules").mkdir(parents=True)
        (self.project / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf-*\n[Server]\ngpu-*\n", encoding="utf-8")
        (self.project / "p2p-rules/02-port-mapping.log").write_text("eth0,eth0\n", encoding="utf-8")
        (self.project / "02-devices_config.csv").write_text("hostname,type,eth0_ip\nleaf-a,eth,192.0.2.10\nleaf-b,eth,192.0.2.11\n", encoding="utf-8")
        (self.project / "02-dhcp-subnet_config.csv").write_text("subnet,netmask\n192.0.2.0,255.255.255.0\n", encoding="utf-8")
        (self.project / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    issue-tracker:\n"
            "      status: enabled\n"
            f"      spreadsheet_id: https://docs.google.com/spreadsheets/d/{SPREADSHEET_ID}/edit#gid=0\n"
            f"      google_proxy: socks5h://proxyop:{PROXY_SECRET}@198.51.100.10:1080\n"
            "      instance: GMI_Pod1\n",
            encoding="utf-8",
        )
        self.cre_path = self.project / "cre.json"
        self.cre_path.write_text(json.dumps(_synthetic_11key_sa_dict()), encoding="utf-8")
        self.cre_path.chmod(0o600)

        # Fake runner & fake precheck for offline deterministic workflow execution
        self.calls_file = self.base / "runner-calls.jsonl"
        fake_runner = self.base / "fake_runner.py"
        fake_runner.write_text(
            "import json, sys\nfrom pathlib import Path\n"
            f"Path({str(self.calls_file)!r}).open('a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n",
            encoding="utf-8",
        )
        fake_gate = self.base / "fake_precheck.py"
        fake_gate.write_text(
            "import json, sys\nfrom pathlib import Path\n"
            "if '--compare-snapshot' in sys.argv:\n"
            "    print(json.dumps({'ok': True, 'changes': []})); raise SystemExit(0)\n"
            "if '--snapshot' in sys.argv:\n"
            "    Path(sys.argv[sys.argv.index('--snapshot') + 1]).write_text('{}', encoding='utf-8')\n"
            "print(json.dumps({'ok': True, 'verdict': 'preparation leaves the format unchanged', 'resolved_import_sheet': 'LLDPQ_Import'}))\n",
            encoding="utf-8",
        )
        p1 = mock.patch.object(self.sync, "RUNNER", fake_runner)
        p2 = mock.patch.object(self.sync, "FORMAT_PRECHECK", fake_gate)
        p3 = mock.patch.object(self.sync, "HTTP_ROOT", self.http_root)
        for p in (p1, p2, p3):
            p.start()
            self.addCleanup(p.stop)

    def _calls(self) -> list[list[str]]:
        if not self.calls_file.is_file():
            return []
        return [json.loads(ln) for ln in self.calls_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def _run_sync(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.sync.main(list(argv))
        return rc, out.getvalue()

    def test_req18_bidirectional_remediation_action_eth_and_ib_preserve_prefixes(self) -> None:
        # 1) ETH real `analyze_lldp.py` -> `issue-tracker-sync.py --convert-only`:
        #    swp1/swp2 form a bidirectional Swap (`FIX-01`), while swp3 has a one-sided unconfirmed peer!
        (self.project / "99-output-p2p/plan-lldpq.dot").write_text(
            '"leaf-a":"swp1" -- "leaf-b":"swp1"\n'
            '"leaf-a":"swp2" -- "leaf-b":"swp2"\n'
            '"leaf-a":"swp3" -- "leaf-c":"swp3"\n',
            encoding="utf-8",
        )
        _write_tar_gz(self.project / "99-output-monitor/ethernet/eth-info/20261219-0800-prod.tar.gz", {
            "leaf-a.info": _nv_show_interface_bytes([
                ("swp1", "up", "leaf-b", "swp2"),
                ("swp2", "up", "leaf-b", "swp1"),
                ("swp3", "up", "leaf-b", "swp1"),
            ]),
            "leaf-b.info": _nv_show_interface_bytes([
                ("swp1", "up", "leaf-a", "swp2"),
                ("swp2", "up", "leaf-a", "swp1"),
            ]),
        })
        rc, txt = self._run_sync("--project-dir", str(self.project), "--only", "eth", "--convert-only")
        self.assertEqual(0, rc, txt)
        eth_doc = json.loads((self.project / "99-output-monitor/ethernet/issue-tracker/eth-lldpq.json").read_text(encoding="utf-8"))
        by_port = {(r["local_device"], r["local_port"]): r for r in eth_doc["rows"]}

        for port in ("swp1", "swp2"):
            row = by_port[("leaf-a", port)]
            self.assertTrue(row["connection_health"].startswith("port mismatch:"), row)
            self.assertEqual("FIX-01", row.get("fix_group"))
            self.assertIn("[FIX-01]", row.get("remediation_action", ""))
        # One-sided / cautious row MUST NOT push unconfirmed `remediation_action` online!
        cautious_row = by_port[("leaf-a", "swp3")]
        self.assertTrue(cautious_row["connection_health"].startswith("wrong device:"))
        self.assertNotIn("remediation_action", cautious_row)

        # 2) IB projection: bidirectionally-confirmed `fix_group` populates `a_endpoint.remediation_action`
        #    while preserving `a_endpoint.report` prefix; cautious_hint (empty fix_group) does not!
        projected_ib = self.sync._validate_ib_cvt_circuits([
            {
                "circuit_id": "ib-swap-1", "status": "Fail", "protocol": "ib",
                "fix_group": "FIX-01", "suggested_action": "[Swap 两口对调] 对调 sw1p1 与 sw1p2", "miswire_pattern": "swap",
                "a_endpoint": {"node": "ib-sw1", "display_port": "1/1", "report": "Wrong-port", "remediation_action": ""},
                "z_endpoint": {"node": "ib-sw2", "display_port": "1/2", "report": "Wrong-port", "remediation_action": ""},
            },
            {
                "circuit_id": "ib-cautious-2", "status": "Fail", "protocol": "ib",
                "fix_group": "", "suggested_action": "[待现场核实] 单边观测", "miswire_pattern": "cautious_hint",
                "a_endpoint": {"node": "ib-sw1", "display_port": "1/3", "report": "Wrong-port", "remediation_action": ""},
                "z_endpoint": {"node": "ib-sw3", "display_port": "1/3", "report": None, "remediation_action": ""},
            },
        ])
        self.assertEqual("Wrong-port", projected_ib[0]["a_endpoint"]["report"])
        self.assertEqual("[FIX-01] [Swap 两口对调] 对调 sw1p1 与 sw1p2", projected_ib[0]["a_endpoint"]["remediation_action"])
        self.assertEqual("", projected_ib[1]["a_endpoint"]["remediation_action"])

    def test_fb2_10_forbidden_flags_cre_json_security_proxy_redaction_and_req23_cli(self) -> None:
        # 1) All 6 forbidden CableTracker flags fail closed (exit 2) on CLI & engine command gate
        for bad_flag in FORBIDDEN_FLAGS:
            with self.subTest(flag=bad_flag):
                err = io.StringIO()
                with mock.patch("sys.stderr", err), self.assertRaises(SystemExit) as cm:
                    self.sync.parse_args([bad_flag])
                self.assertEqual(2, cm.exception.code)
                with self.assertRaises(self.sync.SyncError):
                    self.sync.assert_allowed_engine_command(["--operation", "both", bad_flag])

        # 2) REQ23 CLI: `-v` / `--verbose` and abbreviated `--conv` rejected (exit 2); `-p` & `--resync` & hidden `--force` work
        for bad_cli in (["-v"], ["--verbose"], ["--conv"]):
            with self.subTest(cli=bad_cli):
                with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as cm:
                    self.sync.parse_args(bad_cli)
                self.assertEqual(2, cm.exception.code)

        parsed_resync = self.sync.parse_args(["-p", "site-p10", "--resync"])
        self.assertTrue(parsed_resync.resync)
        parsed_force = self.sync.parse_args(["--project-dir", str(self.project), "--force"])
        self.assertTrue(parsed_force.resync)

        # 3) `cre.json` strict validation: 11-key accepted; hardlink (`nlink == 2`), bad mode, extra key refused without leaking secret
        self.sync.check_credentials(self.cre_path)
        hardlink = self.project / "cre-hardlink.json"
        os.link(self.cre_path, hardlink)
        try:
            with self.assertRaises(self.sync.SyncError) as cm_hl:
                self.sync.check_credentials(self.cre_path)
            self.assertNotIn(SYNTHETIC_SECRET, str(cm_hl.exception))
        finally:
            hardlink.unlink()

        bad_extra = self.project / "cre-extra.json"
        bad_extra.write_text(json.dumps(_synthetic_11key_sa_dict(unexpected_field="bad")), encoding="utf-8")
        bad_extra.chmod(0o600)
        with self.assertRaises(self.sync.SyncError) as cm_ex:
            self.sync.check_credentials(bad_extra)
        self.assertNotIn(SYNTHETIC_SECRET, str(cm_ex.exception))

        # 4) URL -> spreadsheet_id, `google_proxy` redaction, and `instance` wiring
        cfg, cred_name = self.sync.load_global_config(self.project)
        self.assertEqual((SPREADSHEET_ID, "cre.json", "GMI_Pod1"), (cfg.spreadsheet_id, cred_name, cfg.instance))
        self.assertIn(PROXY_SECRET, cfg.google_proxy)

        # 5) Safe zero-side-effect `--help` across all 4 issue-tracker entrypoints (`test_all_script_entrypoints` contract)
        with tempfile.TemporaryDirectory() as help_cwd:
            for script in (SYNC_SCRIPT, PRECHECK_SCRIPT, UPDATE_SCRIPT):
                proc = subprocess.run(
                    [sys.executable, "-B", str(script), "--help"],
                    cwd=help_cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(0, proc.returncode, f"{script.name}: {proc.stderr}")
                self.assertIn("usage:", proc.stdout.casefold())
                self.assertEqual([], list(Path(help_cwd).iterdir()))
            # Pinned cabletracker_runner.py --help (with stubs if openai/httpx absent in minimal interpreter)
            stub_help = subprocess.run(
                [
                    sys.executable, "-B", "-c",
                    "import runpy, sys, types\n"
                    "for n in ('openai', 'httpx'):\n"
                    "    try: __import__(n)\n"
                    "    except ImportError:\n"
                    "        m = types.ModuleType(n); m.OpenAI = m.Client = object; sys.modules[n] = m\n"
                    f"sys.argv = [{str(RUNNER_PATH)!r}, '--help']\n"
                    f"runpy.run_path({str(RUNNER_PATH)!r}, run_name='__main__')\n",
                ],
                cwd=help_cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, stub_help.returncode, stub_help.stderr)
            self.assertIn("usage:", stub_help.stdout.casefold())

    def test_req16_subset_archive_rejected_and_req26_5input_provenance_dedup(self) -> None:
        (self.project / "99-output-p2p/plan-lldpq.dot").write_text('"leaf-a":"swp1" -- "gpu-01":"eth0"\n', encoding="utf-8")
        eth_dir = self.project / "99-output-monitor/ethernet/eth-info"

        # 1) REQ16: `--devices` subset archive (`subset: true`) MUST be rejected (rc=2, 0 engine calls)!
        sub_arch = _write_tar_gz(eth_dir / "20261219-0900-prod.tar.gz", {
            "collection.json": json.dumps({"subset": True, "partial": False, "planned_devices": ["leaf-a"]}).encode("utf-8"),
            "leaf-a.info": _nv_show_interface_bytes([("swp1", "up", "", "")]),
        })
        rc_sub, out_sub = self._run_sync("--project-dir", str(self.project), "--only", "eth")
        self.assertEqual(2, rc_sub, out_sub)
        self.assertIn("subset", out_sub.casefold())
        self.assertEqual([], self._calls())
        sub_arch.unlink()

        # 2) Full archive + REQ26 5-input provenance deduplication + proxy redaction + project-files resolution!
        (self.http_root / "DAY0-Prepare/activate-project").symlink_to("site-p10")
        (self.http_root / "monitor/issue-tracker").mkdir(parents=True, exist_ok=True)
        (self.http_root / "monitor/issue-tracker/project-files").symlink_to("../../DAY0-Prepare/activate-project")
        (self.http_root / "monitor/99-output-monitor").parent.mkdir(parents=True, exist_ok=True)
        (self.http_root / "monitor/99-output-monitor").symlink_to(self.project / "99-output-monitor")

        _write_tar_gz(eth_dir / "20261219-0905-prod.tar.gz", {
            "collection.json": json.dumps({"subset": False, "partial": False, "failed_count": 0}).encode("utf-8"),
            "leaf-a.info": _nv_show_interface_bytes([("swp1", "up", "", "")]),
        })
        # Run 1 (zero CLI project flags — resolves via `project-files`!): syncs once, redacts proxy credentials!
        rc1, out1 = self._run_sync("--only", "eth")
        self.assertEqual(0, rc1, out1)
        self.assertEqual(1, len(self._calls()))
        self.assertIn("--google-proxy", self._calls()[0])
        self.assertIn("--instance", self._calls()[0])
        self.assertIn("GMI_Pod1", self._calls()[0])
        self.assertEqual("LLDPQ_Import", self._calls()[0][self._calls()[0].index("--cvt-sheet") + 1])
        sync_log = (self.project / "99-output-monitor/issue-tracker-sync.log").read_text(encoding="utf-8")
        self.assertNotIn(PROXY_SECRET, out1 + sync_log)
        self.assertNotIn(SYNTHETIC_SECRET, out1 + sync_log)

        # Run 2 (identical 5 inputs): skipped!
        rc2, out2 = self._run_sync("--only", "eth")
        self.assertEqual(0, rc2, out2)
        self.assertIn("already synced", out2)
        self.assertEqual(1, len(self._calls()))

        # Run 3: add 1 line to `04-host-interfaces.csv` -> triggers EXACTLY 1 re-sync, then Run 4 skips!
        (self.project / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            "bcm,gpu-01,SN-GPU1,eth0,02:00:00:00:01:01,192.0.2.50,,2026-12-19T09:05:00Z\n",
            encoding="utf-8",
        )
        rc3, out3 = self._run_sync("--only", "eth")
        self.assertEqual(0, rc3, out3)
        self.assertEqual(2, len(self._calls()))
        rc4, out4 = self._run_sync("--only", "eth")
        self.assertEqual(0, rc4, out4)
        self.assertIn("already synced", out4)
        self.assertEqual(2, len(self._calls()))

        # Run 5: modify 1 line in `p2p-rules/02-port-mapping.log` -> triggers EXACTLY 1 re-sync, then Run 6 skips!
        (self.project / "p2p-rules/02-port-mapping.log").write_text("eth0,eth0\nBMC,rf0\n", encoding="utf-8")
        rc5, out5 = self._run_sync("--only", "eth")
        self.assertEqual(0, rc5, out5)
        self.assertEqual(3, len(self._calls()))
        rc6, out6 = self._run_sync("--only", "eth")
        self.assertEqual(0, rc6, out6)
        self.assertIn("already synced", out6)
        self.assertEqual(3, len(self._calls()))


if __name__ == "__main__":
    unittest.main()
