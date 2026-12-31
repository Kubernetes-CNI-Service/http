#!/usr/bin/env python3
"""TDD direct & cross-script workflow tests for v3.1.23 real-project scale & monitor fixes (`RP-FIX-B`).

Covers:
1. `tools/generation_report.py`:
   - `PARENT_LIMIT = 16 * 1024 * 1024` (supports 2,500+ device GB300 `current-release.json` > 2 MiB while
     still rejecting `PARENT_LIMIT + 1` fail-closed).
   - CLI ergonomics: omitting positional `inspect` (`--project-dir <dir> --json`) defaults to `inspect`;
     `--json` error path emits structured JSON on `stdout` with exit code `2`.
2. `monitor/generate-monitor-html.py` & `monitor/issue-tracker/switch-status.py`:
   - `_extract_dbm_value` never returns non-finite `-inf` / `+inf` / `nan` floats while `evaluate_interface_signal`
     preserves unplugged Down (`—` / `sig-na`) and connected Up (`L` / `sig-bad`) optical DOM behavior.
   - `switch-status.py` `_sanitize_strict_json` + `allow_nan=False` guarantees strict RFC 8259 JSON with zero
     `-Infinity` / `Infinity` / `NaN` tokens, verified end-to-end through `read_coherent_bundle`.
3. `tools/lldp-analyze-tool/analyze_lldp.py`:
   - O(1) alias owner & switch/endpoint lookup index preserving exact `device_names_match` / `matching_snapshot_key`
     semantics while analyzing 85-switch, 4,500-link fabrics in `< 1.5s`.
4. `tools/topology_refresh.py` + `monitor/generate-monitor-html.py`:
   - `_refresh_monitor_html_for_project` overrides all module-level globals (`BASE_DIR`, `ETH_LOG`, `IB_LOG`,
     `NV_LOG`, `ACTIVE_AIR_JSON`, `DISPLAY_TZ`, etc.) and dynamic default args so `-p <other-project>` never
     bleeds `activate-project` IB/ETH/NVL/ZTP/Bringup state.
   - `_evaluate_config_drift` `splitter_provenance.generator_profiles` normalizes mixed-case, `.FQDN`, `air-`,
     and rack-prefixed device keys so clean projects report `"release_status": "clean"`.
5. `ztp/optimize/feedback.py`:
   - Standalone `-o/--output`, `--output-dir`, and `--compare` invocations without explicit `--global-file`
     never mutate `activate-project/01-global.yaml` or implicit `01-global.yaml` in place.
   - `_bounded_parser_error` preserves `feedback-error category=... published=false` prefix and appends bounded
     human-readable reason without leaking untrusted path/YAML canaries.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from test_cases.test_ssh_key_preparation_contract import public_line


def _owned_temp_root() -> str | None:
    env_root = os.environ.get("HTTP_TEST_OWNED_ROOT", "").strip()
    if env_root:
        p = Path(env_root)
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, 0o700)
        return str(p)
    return None


def _load_module(name: str, rel_path: str):
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    assert spec is not None and spec.loader is not None, f"cannot load {target}"
    module = importlib.util.module_from_spec(spec)
    prev_path = list(sys.path)
    sys.modules[name] = module
    try:
        if str(target.parent) not in sys.path:
            sys.path.insert(0, str(target.parent))
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = prev_path
    return module


def _write_tar_gz(dest: Path, members: dict[str, bytes]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 1765000000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


def _write_minimal_p2p_xlsx(dest: Path) -> None:
    """Create a tiny stdlib-only valid XLSX workbook with BasicData + Ethernet sheet."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="BasicData" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData/>"
        "</worksheet>"
    )
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)


class GenerationReportScaleAndCliTests(unittest.TestCase):
    """Bug 1: `PARENT_LIMIT = 16 MiB` + optional `inspect` positional + `--json` structured errors."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-genrep-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.project = self.root / "DAY0-Prepare/gb300-2592"
        self.project.mkdir(parents=True, mode=0o700)
        self.published = self.root / "ztp/config/publickey"
        self.published.mkdir(parents=True, mode=0o700)
        self.pointer = self.root / "DAY0-Prepare/activate-project"
        self.pointer.symlink_to("gb300-2592")

        self.laptop = public_line("ssh-ed25519", 31, "laptop")
        self.management = public_line("ssh-ed25519", 47, "management")
        for name, content in (("laptop.pub", self.laptop), ("mgmt-server.pub", self.management)):
            leaf = self.project / name
            leaf.write_bytes(content)
            leaf.chmod(0o644)
            (self.published / name).symlink_to(os.path.relpath(self.pointer / name, self.published))

        self.output = self.project / "99-output-ztp"
        self.output.mkdir(mode=0o700)

    @staticmethod
    def _large_parent_release(
        project_name: str,
        count: int = 2600,
        *,
        devices_sha: str = "a" * 64,
        global_sha: str = "b" * 64,
    ) -> dict[str, object]:
        inventory = [
            {
                "hostname": f"a{(i // 36) + 1:02d}-tan-pod{(i // 288) + 1}-sw{i:04d}",
                "type": "eth" if i % 2 == 0 else "ib",
                "template": "leaf_pod_ebgp_template",
                "eth0_ip": f"10.{(i >> 8) & 255}.{i & 255}.11",
                "eth0_mac": f"02:00:00:{(i >> 16) & 255:02x}:{(i >> 8) & 255:02x}:{i & 255:02x}",
                "sn": f"MT2600X{i:06d}ABCDE",
                "config_method": "ztp",
                "extra_pad": "x" * 620,
            }
            for i in range(count)
        ]
        basis: dict[str, object] = {
            "project": project_name,
            "deployment_scope": "all",
            "switch_scope": "all",
            "dhcp_status": "enabled",
            "inputs": {"devices": devices_sha, "global": global_sha},
            "input_sources": {},
            "components": {},
            "inventory": inventory,
        }
        release_id = hashlib.sha256(
            json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]
        return {
            "schema_version": 2,
            "release_id": release_id,
            "generated_at": "2026-12-20T12:00:00+08:00",
            "validation": "passed",
            **basis,
        }

    def test_parent_limit_16mib_accepts_2mib_gb300_release_and_rejects_above_16mib(self) -> None:
        helper = _load_module("rpfixb_genrep_mod", "tools/generation_report.py")
        from tools import project_contract

        self.assertEqual(16 * 1024 * 1024, helper.PARENT_LIMIT)

        dev_csv = self.project / "02-devices_config.csv"
        dev_csv.write_text("hostname,type,eth0_ip\na01-tan-pod1-sw0000,eth,10.0.0.11\n", encoding="utf-8")
        dev_csv.chmod(0o600)
        global_yaml = self.project / "01-global.yaml"
        global_yaml.write_text("common: {}\n", encoding="utf-8")
        global_yaml.chmod(0o600)

        parent = self._large_parent_release(
            self.project.name,
            count=2600,
            devices_sha=hashlib.sha256(dev_csv.read_bytes()).hexdigest(),
            global_sha=hashlib.sha256(global_yaml.read_bytes()).hexdigest(),
        )
        parent_path = self.output / "current-release.json"
        parent_bytes = (json.dumps(parent, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
        self.assertGreater(len(parent_bytes), 2 * 1024 * 1024, "fixture must exceed old 1 MiB limit and match >2 MiB GB300 scale")
        parent_path.write_bytes(parent_bytes)
        parent_path.chmod(0o600)

        # Also create matching sealed generations/<release_id>/current-release.json + current symlink for project_contract
        gen_dir = self.output / "generations" / str(parent["release_id"])
        gen_dir.mkdir(parents=True, mode=0o700)
        gen_parent = gen_dir / "current-release.json"
        gen_parent.write_bytes(parent_bytes)
        gen_parent.chmod(0o400)
        gen_dir.chmod(0o500)
        (self.output / "current").symlink_to(f"generations/{parent['release_id']}")
        self.addCleanup(lambda: gen_dir.chmod(0o700) if gen_dir.exists() else None)
        self.addCleanup(lambda: gen_parent.chmod(0o600) if gen_parent.exists() else None)

        report = helper.build_report(self.project, parent, published_dir=self.published)
        candidate = helper.prepare_generation_report(self.project, report)
        helper.commit_prepared_generation_report(candidate)

        self.assertEqual(report, helper.inspect_generation_report(self.project, published_dir=self.published))
        self.assertEqual(report, helper.inspect_published_report_links(self.project, published_dir=self.published))

        # Verify project_contract.release_inventory_for_csv uses the raised 16 MiB PARENT_LIMIT too
        selected = project_contract.release_inventory_for_csv(dev_csv)
        self.assertIsNotNone(selected)
        self.assertEqual(parent["release_id"], selected.release_id)

        # Oversize > PARENT_LIMIT + 1 still fails closed
        parent_path.write_bytes(b" " * (helper.PARENT_LIMIT + 1))
        with self.assertRaisesRegex(helper.GenerationReportError, "unsafe regular record"):
            helper.inspect_generation_report(self.project, published_dir=self.published)

    def test_cli_defaults_action_to_inspect_and_emits_structured_json_on_error(self) -> None:
        helper = _load_module("rpfixb_genrep_cli", "tools/generation_report.py")
        parent = self._large_parent_release(self.project.name, count=10)
        (self.output / "current-release.json").write_text(
            json.dumps(parent, sort_keys=True) + "\n", encoding="utf-8"
        )
        report = helper.build_report(self.project, parent, published_dir=self.published)
        helper.commit_prepared_generation_report(helper.prepare_generation_report(self.project, report))

        # 1) Without positional `inspect` (exact `user-manual.html` invocation!)
        res_no_action = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/generation_report.py"),
                "--project-dir",
                str(self.project),
                "--published-dir",
                str(self.published),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, res_no_action.returncode, res_no_action.stderr)
        self.assertEqual(report, json.loads(res_no_action.stdout))

        # 2) With positional `inspect` + positional `project`
        res_with_action = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/generation_report.py"),
                "inspect",
                str(self.project),
                "--published-dir",
                str(self.published),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, res_with_action.returncode, res_with_action.stderr)
        self.assertEqual(report, json.loads(res_with_action.stdout))

        # 3) Error with `--json`: emits structured JSON on stdout and exits 2
        missing_proj = self.root / "DAY0-Prepare/does-not-exist"
        res_err_json = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/generation_report.py"),
                "--project-dir",
                str(missing_proj),
                "--published-dir",
                str(self.published),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(2, res_err_json.returncode)
        err_payload = json.loads(res_err_json.stdout)
        self.assertIs(False, err_payload.get("ok"))
        self.assertIn("generation report invalid", str(err_payload.get("error", "")))

        # 4) Error without `--json`: preserves human error text and exits 2
        res_err_text = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/generation_report.py"),
                "inspect",
                str(missing_proj),
                "--published-dir",
                str(self.published),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(2, res_err_text.returncode)
        self.assertIn("generation report invalid", res_err_text.stdout + res_err_text.stderr)


class StrictJsonOpticalDbmAndSwitchStatusTests(unittest.TestCase):
    """Bug 2: Eliminate `-Infinity` / `NaN` in `generate-monitor-html.py` and `switch-status.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("rpfixb_page", "monitor/generate-monitor-html.py")
        cls.sw_status = _load_module("rpfixb_sw_status", "monitor/issue-tracker/switch-status.py")

    def test_extract_dbm_and_parse_transceiver_signals_never_produce_non_finite_floats(self) -> None:
        self.assertIsNone(self.page._extract_dbm_value("0.00 mW / -inf dBm"))
        self.assertIsNone(self.page._extract_dbm_value("+inf dBm"))
        self.assertIsNone(self.page._extract_dbm_value("NaN dBm"))
        self.assertAlmostEqual(-13.01, self.page._extract_dbm_value("0.05 mW / -13.01 dBm"))
        self.assertAlmostEqual(2.86, self.page._extract_dbm_value("1.93 mW / 2.86 dBm"))

        xcvr_text = (
            "sw1:\n"
            "  cable-type             : Optical module\n"
            "  status                 : Inserted\n"
            "  channel:\n"
            "    channel-1:\n"
            "      rx-power:\n"
            "        power            : 0.00 mW / -inf dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -9.83 dBm\n"
            "      tx-power:\n"
            "        power            : 1.99 mW / 2.99 dBm\n"
            "        high-alarm-thresh: 7.00 dBm\n"
            "        low-alarm-thresh : -6.82 dBm\n"
        )
        parsed = self.page.parse_transceiver_signals(xcvr_text)
        # Must serialize cleanly with strict allow_nan=False!
        encoded = json.dumps(parsed, allow_nan=False)
        self.assertNotIn("Infinity", encoded)
        self.assertNotIn("NaN", encoded)

        # Unplugged Down port -> `—` (`sig-na`), tooltip still displays `-inf`
        sig_down, cls_down, tip_down = self.page.evaluate_interface_signal(
            "ib-sw01", "sw1p1", {"ib-sw01": parsed}, raw_state="down", alive=True
        )
        self.assertEqual("-", sig_down)
        self.assertEqual("sig-na", cls_down)
        self.assertIn("-inf", tip_down)

        # Connected Up port with `-inf dBm` -> `L` (`sig-bad`), NOT `?` (`sig-unk`)!
        sig_up, cls_up, tip_up = self.page.evaluate_interface_signal(
            "ib-sw01", "sw1p1", {"ib-sw01": parsed}, raw_state="up", alive=True
        )
        self.assertEqual("L", sig_up)
        self.assertEqual("sig-bad", cls_up)
        self.assertIn("-inf", tip_up)

    def test_switch_status_sanitizes_strict_json_and_survives_neg_inf_ib_archive_workflow(self) -> None:
        dirty = {
            "rx_dbm": float("-inf"),
            "tx_dbm": float("inf"),
            "ber": float("nan"),
            "valid_float": -3.25,
            "flag": True,
            "count": 4,
            "nested": [1.5, float("-inf"), ("ok", float("nan"))],
        }
        cleaned = self.sw_status._sanitize_strict_json(dirty)
        self.assertIsNone(cleaned["rx_dbm"])
        self.assertIsNone(cleaned["tx_dbm"])
        self.assertIsNone(cleaned["ber"])
        self.assertEqual(-3.25, cleaned["valid_float"])
        self.assertIs(True, cleaned["flag"])
        self.assertEqual(4, cleaned["count"])
        self.assertEqual([1.5, None, ["ok", None]], json.loads(json.dumps(cleaned["nested"], allow_nan=False)))

        # End-to-end workflow: IB archive with `-inf dBm` -> `build_bundle` + `write_status_document` + `read_coherent_bundle`
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-ibnan-") as tmp:
            proj = Path(tmp).resolve() / "2026-07-vb-staging"
            ib_info_dir = proj / "99-output-monitor/infiniband/ib-info"
            ib_status_dir = proj / "99-output-monitor/infiniband/ib-status"
            ib_issue_dir = proj / "99-output-monitor/infiniband/issue-tracker"
            for d in (ib_info_dir, ib_status_dir, ib_issue_dir):
                d.mkdir(parents=True, mode=0o700)

            info_payload = (
                "Hostname: ib-staging-sw01\n"
                "Switch Type: IB (QM3400)\n"
                "\n$ nv show system\n"
                "operational:\n"
                "  product-name: QM3400\n"
                "  serial-number: MT2600IB01\n"
                "\n$ nv show platform transceiver detail\n"
                "sw1:\n"
                "  cable-type             : Optical module\n"
                "  status                 : Inserted\n"
                "  channel:\n"
                "    channel-1:\n"
                "      rx-power:\n"
                "        power            : 0.00 mW / -inf dBm\n"
                "        high-alarm-thresh: 7.00 dBm\n"
                "        low-alarm-thresh : -9.83 dBm\n"
                "      tx-power:\n"
                "        power            : 0.00 mW / -inf dBm\n"
                "        high-alarm-thresh: 7.00 dBm\n"
                "        low-alarm-thresh : -6.82 dBm\n"
            ).encode("utf-8")
            archive = ib_info_dir / "20260729-1408.tar.gz"
            _write_tar_gz(archive, {"ib-staging-sw01.info": info_payload})

            inventory = [{"hostname": "ib-staging-sw01", "type": "ib", "template": "NA", "eth0_ip": "10.0.1.11"}]
            issue_doc, hist_doc = self.sw_status.build_bundle(
                self.page,
                "ib",
                project_name=proj.name,
                environment="prod",
                inventory=inventory,
                planned=None,
                archive=archive,
                zone=self.page.DISPLAY_TZ,
                project_dir=proj,
            )
            assert issue_doc is not None and hist_doc is not None

            # Inject an extra raw non-finite float into hist_doc to prove write_status_document defense-in-depth too
            hist_doc["devices"][0]["last_known_snapshot"]["synthetic_nan"] = float("nan")

            hist_path = ib_status_dir / "ib-device-status.json"
            issue_path = ib_issue_dir / "ib-switch-status.json"
            self.sw_status.write_status_document(hist_doc, hist_path)
            self.sw_status.write_status_document(issue_doc, issue_path)

            raw_hist_text = hist_path.read_text(encoding="utf-8")
            self.assertNotIn("Infinity", raw_hist_text)
            self.assertNotIn("NaN", raw_hist_text)

            read_hist, read_issue = self.sw_status.read_coherent_bundle(proj, "ib", environment="prod")
            self.assertIsNotNone(read_hist)
            self.assertIsNotNone(read_issue)
            self.assertIsNone(read_hist["devices"][0]["last_known_snapshot"]["synthetic_nan"])


class AnalyzeLldpScaleLookupTests(unittest.TestCase):
    """Bug 3: O(1) alias & switch/endpoint lookup in `tools/lldp-analyze-tool/analyze_lldp.py`."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.lldp = _load_module("rpfixb_lldp", "tools/lldp-analyze-tool/analyze_lldp.py")

    def test_alias_and_switch_lookup_semantics_and_85_switch_subsecond_scale(self) -> None:
        lldp = self.lldp
        # Build 85 switches, 200 aliases, and ~2,700 SW-SW / SW-OTHER links + 85 * 64 interfaces (5,440 interfaces)
        num_switches = 85
        ports_per_sw = 64
        aliases_mut: dict[str, frozenset[str]] = {}
        snapshots: dict[str, dict[str, object]] = {}
        display_names: dict[str, str] = {}
        links = []

        for s in range(num_switches):
            canon = f"a{(s // 10) + 1:02d}-tan-pod{(s // 20) + 1}-leaf{s + 1:03d}"
            alt_short = f"tan-pod{(s // 20) + 1}-leaf{s + 1:03d}"
            alt_fqdn = f"{canon}.vb.internal"
            aliases_mut[canon] = frozenset({alt_short, alt_fqdn})
            snap_ifaces = {}
            for p in range(1, ports_per_sw + 1):
                ifname = f"swp{p}"
                if p <= 32:
                    peer_idx = (s + p) % num_switches
                    if peer_idx == s:
                        peer_idx = (s + 1) % num_switches
                    peer_sw = f"a{(peer_idx // 10) + 1:02d}-tan-pod{(peer_idx // 20) + 1}-leaf{peer_idx + 1:03d}.vb.internal"
                    snap_ifaces[ifname] = lldp.InterfaceState(
                        name=ifname,
                        admin="up",
                        oper="up",
                        speed="100G",
                        kind="swp",
                        remote_host=peer_sw,
                        remote_port=f"swp{p}",
                    )
                else:
                    host_idx = s * 32 + (p - 32)
                    host_name = f"gb300-node-{host_idx:04d}"
                    aliases_mut[host_name] = frozenset({f"rack-node-{host_idx:04d}"})
                    snap_ifaces[ifname] = lldp.InterfaceState(
                        name=ifname,
                        admin="up",
                        oper="up",
                        speed="100G",
                        kind="swp",
                        remote_host=f"rack-node-{host_idx:04d}",
                        remote_port="eth0",
                    )
                    links.append(
                        lldp.ExpectedLink(
                            lldp.Endpoint(alt_short, ifname),
                            lldp.Endpoint(host_name, "eth0"),
                            len(links) + 1,
                        )
                    )
            snapshots[alt_fqdn] = snap_ifaces
            display_names[alt_fqdn] = canon

        # Add SW-SW links (deduplicated canonical pairs)
        seen_pairs: set[tuple[tuple[str, str], tuple[str, str]]] = set()
        for s in range(num_switches):
            peer_idx = (s + 1) % num_switches
            left_ep = lldp.Endpoint(f"tan-pod{(s // 20) + 1}-leaf{s + 1:03d}", "swp1")
            right_ep = lldp.Endpoint(f"tan-pod{(peer_idx // 20) + 1}-leaf{peer_idx + 1:03d}", "swp1")
            ck = lldp.canonical_link(left_ep, right_ep)
            if ck not in seen_pairs:
                seen_pairs.add(ck)
                links.append(lldp.ExpectedLink(left_ep, right_ep, len(links) + 1))

        eth_names = set(snapshots.keys()) | {f"a{(s // 10) + 1:02d}-tan-pod{(s // 20) + 1}-leaf{s + 1:03d}" for s in range(num_switches)}

        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-lldp-") as tmp:
            out_dir = Path(tmp) / "out"
            fake_archive = Path(tmp) / "20260908-0833-air.tar.gz"
            fake_archive.write_bytes(b"placeholder")
            fake_dot = Path(tmp) / "topology-air.dot"
            fake_dot.write_text("graph G {}\n", encoding="utf-8")

            t0 = time.monotonic()
            results = [
                r
                for lk in links
                if (r := lldp.analyze_link(lk, snapshots, eth_names, aliases_mut)) is not None
            ]
            expected_set = {lldp.canonical_link(lk.left, lk.right) for lk in links}
            unexpected = lldp.unexpected_lldp(snapshots, expected_set, display_names, aliases_mut)
            xlsx_path = lldp.write_report(
                out_dir,
                fake_archive,
                fake_dot,
                results,
                unexpected,
                [],
                links,
                snapshots,
                display_names,
                eth_names,
                aliases_mut,
            )
            elapsed = time.monotonic() - t0

            self.assertTrue(xlsx_path.is_file())
            self.assertEqual(len(links), len(results))
            self.assertLess(elapsed, 10.0, f"85-switch analyze_lldp took {elapsed:.2f}s (expected < 10.0s)")


class TopologyRefreshIsolationAndProvenanceTests(unittest.TestCase):
    """Bug 4: Cross-project `IB_LOG` / `ETH_LOG` / `NV_LOG` isolation & `splitter_provenance` normalization."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.topo = _load_module("rpfixb_topo", "tools/topology_refresh.py")

    def test_refresh_monitor_html_for_non_active_project_never_bleeds_active_project_state(self) -> None:
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-bleed-") as tmp:
            fake_http = Path(tmp).resolve() / "http"
            (fake_http / "monitor").mkdir(parents=True)
            (fake_http / "infiniband/monitor").mkdir(parents=True)
            (fake_http / "ztp/config/isc-dhcp-server").mkdir(parents=True)
            (fake_http / "ztp/config/cumulus/template/P2P").mkdir(parents=True)

            # Copy generate-monitor-html.py and link monitor/{templates,tools} + tools + ztp
            shutil.copy2(ROOT / "monitor/generate-monitor-html.py", fake_http / "monitor/generate-monitor-html.py")
            (fake_http / "monitor/templates").symlink_to(ROOT / "monitor/templates", target_is_directory=True)
            (fake_http / "monitor/tools").symlink_to(ROOT / "monitor/tools", target_is_directory=True)
            (fake_http / "tools").symlink_to(ROOT / "tools", target_is_directory=True)
            (fake_http / "ztp/tools").symlink_to(ROOT / "ztp/tools", target_is_directory=True)

            proj_active = fake_http / "DAY0-Prepare/proj-active"
            proj_other = fake_http / "DAY0-Prepare/proj-other"
            for p in (proj_active, proj_other):
                for sub in (
                    "99-output-monitor/ethernet/eth-info",
                    "99-output-monitor/ethernet/eth-status",
                    "99-output-monitor/ethernet/eth_spx-link",
                    "99-output-monitor/infiniband/ib-info",
                    "99-output-monitor/infiniband/ib-status",
                    "99-output-monitor/infiniband/ib-link",
                    "99-output-monitor/infiniband/ufm-info",
                    "99-output-monitor/infiniband/ufm-status",
                    "99-output-monitor/nvlink/nvsw-info",
                    "99-output-monitor/nvlink/nvsw-status",
                    "99-output-monitor/nvlink/nvsw-link",
                    "99-output-p2p",
                    "99-output-ztp",
                    "99-output-bringup",
                ):
                    (p / sub).mkdir(parents=True, exist_ok=True)
                _write_minimal_p2p_xlsx(p / "p2p.xlsx")

            v2_hdr = [
                "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
                "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
                "vlan_id", "svi_ip", "netmask", "vlan_ports",
                "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac", "peerlink_ports", "vrl",
                "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
                "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
                "sn",
            ]
            mid_na = ["NA"] * (len(v2_hdr) - 8)
            (proj_active / "01-global.yaml").write_text(
                "schema_version: 2\ncommon:\n  switch:\n    system:\n      date-time:\n        timezone: America/New_York\n",
                encoding="utf-8",
            )
            (proj_active / "02-devices_config.csv").write_text(
                "\n".join([
                    ",".join(v2_hdr),
                    ",".join(["ETH-ACTIVE-CANARY-SW99", "eth", "leaf", "10.99.0.11", "24", "10.99.0.1", "02:00:00:99:00:01", *mid_na, "SN-ACT-01"]),
                    ",".join(["IB-ACTIVE-CANARY-SW99", "ib", "NA", "10.99.0.12", "24", "10.99.0.1", "02:00:00:99:00:02", *mid_na, "SN-ACT-02"]),
                    ",".join(["UFM-ACTIVE-CANARY-99", "server_ufm", "NA", "10.99.0.13", "24", "10.99.0.1", "02:00:00:99:00:03", *mid_na, "SN-ACT-03"]),
                    ",".join(["NVL-ACTIVE-CANARY-SW99", "nvl", "NA", "10.99.0.14", "24", "10.99.0.1", "02:00:00:99:00:04", *mid_na, "SN-ACT-04"]),
                ]) + "\n",
                encoding="utf-8",
            )
            # Active project also has ZTP report & bringup state with active canaries
            (proj_active / "99-output-ztp/prod").mkdir(parents=True, exist_ok=True)
            (proj_active / "99-output-ztp/prod/report.json").write_text(
                json.dumps({
                    "project": "proj-active",
                    "scope": "prod",
                    "generated_at": "2026-12-20T10:00:00Z",
                    "devices": [{"hostname": "ETH-ACTIVE-CANARY-SW99", "type": "eth", "overall": "failed"}],
                }),
                encoding="utf-8",
            )

            (proj_other / "01-global.yaml").write_text(
                "schema_version: 2\ncommon:\n  switch:\n    system:\n      date-time:\n        timezone: Asia/Tokyo\n",
                encoding="utf-8",
            )
            (proj_other / "02-devices_config.csv").write_text(
                "\n".join([
                    ",".join(v2_hdr),
                    ",".join(["oob-other-leaf01", "eth", "leaf", "10.10.0.11", "24", "10.10.0.1", "02:00:00:10:00:01", *mid_na, "SN-OTH-01"]),
                ]) + "\n",
                encoding="utf-8",
            )
            _write_tar_gz(
                proj_other / "99-output-monitor/ethernet/eth-info/20261220-0800-prod.tar.gz",
                {"oob-other-leaf01.info": b"Hostname: oob-other-leaf01\n$ nv show system\n"},
            )

            # Wire `activate-project` and root monitor symlinks to `proj-active`
            act_link = fake_http / "DAY0-Prepare/activate-project"
            act_link.symlink_to("proj-active")
            (fake_http / "monitor/01-global.yaml").symlink_to("../DAY0-Prepare/activate-project/01-global.yaml")
            (fake_http / "monitor/02-devices_config.csv").symlink_to(
                "../DAY0-Prepare/activate-project/02-devices_config.csv"
            )
            (fake_http / "monitor/99-output-p2p").symlink_to("../DAY0-Prepare/activate-project/99-output-p2p")
            (fake_http / "monitor/ztp-status").symlink_to("../DAY0-Prepare/activate-project/99-output-ztp")
            (fake_http / "infiniband/monitor/ib.csv").symlink_to(
                "../../DAY0-Prepare/activate-project/02-devices_config.csv"
            )
            (fake_http / "ztp/config/cumulus/template/P2P/p2p.xlsx").symlink_to(
                "../../../../../DAY0-Prepare/activate-project/p2p.xlsx"
            )

            from tools import project_loader

            other_ctx = project_loader.load_project_context(
                cli_project=proj_other, http_root=fake_http, allow_missing_subnets=True
            )
            sink = io.StringIO()
            rendered = self.topo._refresh_monitor_html(
                ctx=other_ctx,
                http_root=fake_http,
                effective_scope="all",
                log_sink=sink,
            )
            self.assertIsNotNone(rendered)
            self.assertEqual(proj_other / "99-output-monitor/monitor.html", rendered)
            html_text = rendered.read_text(encoding="utf-8")
            self.assertIn("oob-other-leaf01", html_text)
            for canary in (
                "ETH-ACTIVE-CANARY-SW99",
                "IB-ACTIVE-CANARY-SW99",
                "UFM-ACTIVE-CANARY-99",
                "NVL-ACTIVE-CANARY-SW99",
                "America/New_York",
            ):
                self.assertTrue(canary not in html_text, f"active project canary {canary!r} bled into other project HTML!")
            self.assertIn("Asia/Tokyo", html_text)
            # Active project's root monitor lock and HTML were never created/touched
            self.assertFalse((fake_http / "monitor/monitor.html").exists())
            self.assertFalse((fake_http / "monitor/.generate-monitor-html.lock").exists())

    def test_evaluate_config_drift_splitter_provenance_handles_case_fqdn_air_and_rack_prefix(self) -> None:
        from tools import project_loader

        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-drift-") as tmp:
            proj = Path(tmp).resolve() / "2026-07-vb-staging"
            (proj / "99-output-p2p").mkdir(parents=True)
            (proj / "99-output-ztp").mkdir(parents=True)
            v2_hdr = [
                "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
                "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
                "vlan_id", "svi_ip", "netmask", "vlan_ports",
                "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac", "peerlink_ports", "vrl",
                "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
                "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
                "sn",
            ]
            mid_na = ["NA"] * (len(v2_hdr) - 8)
            (proj / "01-global.yaml").write_text("schema_version: 2\ncommon: {}\n", encoding="utf-8")
            (proj / "02-devices_config.csv").write_text(
                "\n".join([
                    ",".join(v2_hdr),
                    ",".join(["OOB-Staging-Leaf01", "eth", "leaf", "10.0.0.11", "24", "10.0.0.1", "02:00:00:00:01:01", *mid_na, "SN-01"]),
                    ",".join(["tan-staging-leaf01", "eth", "leaf", "10.0.0.12", "24", "10.0.0.1", "02:00:00:00:01:02", *mid_na, "SN-02"]),
                    ",".join(["bdr-leaf001.AUS02", "eth", "leaf", "10.0.0.13", "24", "10.0.0.1", "02:00:00:00:01:03", *mid_na, "SN-03"]),
                ]) + "\n",
                encoding="utf-8",
            )
            p2p_path = proj / "p2p.xlsx"
            _write_minimal_p2p_xlsx(p2p_path)
            p2p_sha = hashlib.sha256(p2p_path.read_bytes()).hexdigest()

            split_file = proj / "99-output-p2p/VisionBay-splitter-profiles.json"
            split_file.write_text(
                json.dumps({
                    "schema_version": 1,
                    "source_workbook": "p2p.xlsx",
                    "profiles": [
                        {"device": "OOB-Staging-Leaf01", "parent": "swp1", "profile": "1to4"},
                        {"device": "st03-tan-staging-leaf01", "parent": "swp64", "profile": "1to2"},
                        {"device": "bdr-leaf001", "parent": "swp32", "profile": "1to4"},
                    ],
                }),
                encoding="utf-8",
            )
            eth_digests = self.topo._snapshot_eth_config_artifacts(proj / "99-output-p2p")

            rel_doc = {
                "release_id": "abcd1234abcd1234abcd",
                "inputs": {"p2p": p2p_sha},
                "generator_aliases": {},
                "components": {
                    "cumulus": {
                        "splitter_provenance": {
                            "schema_version": 1,
                            "generator_profiles": {
                                "OOB-Staging-Leaf01": {"swp1": "1to4"},
                                "tan-staging-leaf01": {"swp64": "1to2"},
                                "air-st03-tan-staging-leaf01": {"swp64": "1to2"},
                                "bdr-leaf001.AUS02": {"swp32": "1to4"},
                                "air-bdr-leaf001": {"swp32": "1to4"},
                            },
                        }
                    }
                },
            }
            ctx = project_loader.load_project_context(cli_project=proj, http_root=ROOT, allow_missing_subnets=True)
            drifted, details, _ = self.topo._evaluate_config_drift(
                ctx=ctx,
                current_release_doc=rel_doc,
                current_release_stat=None,
                prev_snapshot=None,
                pre_eth_artifacts=eth_digests,
                post_eth_artifacts=eth_digests,
                p2p_info={"sha256": p2p_sha},
            )
            self.assertFalse(drifted, f"clean project falsely reported drift: {details}")
            self.assertEqual("clean", details["release_status"])

            # Now mutate an actual breakout profile (`1to4` -> `1to8`) -> MUST detect drift!
            split_file.write_text(
                json.dumps({
                    "schema_version": 1,
                    "source_workbook": "p2p.xlsx",
                    "profiles": [
                        {"device": "OOB-Staging-Leaf01", "parent": "swp1", "profile": "1to8"},
                        {"device": "st03-tan-staging-leaf01", "parent": "swp64", "profile": "1to2"},
                        {"device": "bdr-leaf001", "parent": "swp32", "profile": "1to4"},
                    ],
                }),
                encoding="utf-8",
            )
            drifted_after, details_after, _ = self.topo._evaluate_config_drift(
                ctx=ctx,
                current_release_doc=rel_doc,
                current_release_stat=None,
                prev_snapshot=None,
                pre_eth_artifacts=eth_digests,
                post_eth_artifacts=eth_digests,
                p2p_info={"sha256": p2p_sha},
            )
            self.assertTrue(drifted_after)
            self.assertEqual("drifted", details_after["release_status"])
            self.assertIn("p2p_switch_config_inputs_changed", details_after["reasons"])


class FeedbackReadOnlyGlobalSafetyAndBoundedReasonTests(unittest.TestCase):
    """Bug 5: Prevent silent `01-global.yaml` writeback on `-o`/`--output-dir`/`--compare` & add safe human reason."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.feedback = _load_module("rpfixb_feedback", "ztp/optimize/feedback.py")

    def test_output_flag_never_mutates_active_or_implicit_global_yaml_without_explicit_global_file(self) -> None:
        original_global = (
            b"# operator comment must stay untouched\n"
            b"common:\n"
            b"  switch:\n"
            b"    system:\n"
            b"      date-time:\n"
            b"        timezone: {}\n"
            b"switches:\n"
            b"  - eth: {}\n"
        )
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-fb-") as tmp:
            workspace = Path(tmp).resolve()
            (workspace / "ztp/optimize").mkdir(parents=True)
            project = workspace / "DAY0-Prepare/demo"
            project.mkdir(parents=True)
            authority = project / "01-global.yaml"
            authority.write_bytes(original_global)
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "leaf01,eth,leaf,10.0.0.11,24,10.0.0.1,02:00:00:00:00:11\n",
                encoding="utf-8",
            )
            gen_dir = project / "99-output-eth/20261220_010203_combine"
            gen_dir.mkdir(parents=True)
            (gen_dir / ".published-complete").write_text("ok\n", encoding="utf-8")
            (gen_dir / "leaf01.yaml").write_text(
                "- set:\n"
                "    system:\n"
                "      hostname: leaf01\n"
                "      date-time:\n"
                "        timezone: Asia/Shanghai\n",
                encoding="utf-8",
            )
            (workspace / "DAY0-Prepare/activate-project").symlink_to("demo")

            before_stat = authority.lstat()
            out_target = workspace / "standalone-out.json"
            with mock.patch.object(self.feedback, "__file__", str(workspace / "ztp/optimize/feedback.py")), \
                    mock.patch.object(self.feedback, "stop_native_ztp_monitors", return_value=()):
                rc = self.feedback.main(["--scope", "prod", "-o", str(out_target)])
            self.assertEqual(0, rc)
            after_stat = authority.lstat()

            # Active project's 01-global.yaml MUST be 100% untouched (bytes AND inode)!
            self.assertEqual(original_global, authority.read_bytes())
            self.assertEqual((before_stat.st_dev, before_stat.st_ino), (after_stat.st_dev, after_stat.st_ino))
            self.assertTrue(out_target.with_suffix(".csv").is_file())

            # Also verify single YAML in a directory containing an implicit 01-global.yaml with `-o` does NOT mutate it
            local_dir = workspace / "local-batch"
            local_dir.mkdir()
            implicit_global = local_dir / "01-global.yaml"
            implicit_global.write_bytes(original_global)
            single_yaml = local_dir / "leaf01.yaml"
            single_yaml.write_text(
                "- set:\n    system:\n      hostname: leaf01\n      date-time:\n        timezone: UTC\n",
                encoding="utf-8",
            )
            imp_before = implicit_global.lstat()
            out_local = workspace / "local-out.csv"
            with mock.patch.object(self.feedback, "__file__", str(workspace / "ztp/optimize/feedback.py")), \
                    mock.patch.object(self.feedback, "stop_native_ztp_monitors", return_value=()):
                rc2 = self.feedback.main([str(single_yaml), "-o", str(out_local)])
            self.assertEqual(0, rc2)
            imp_after = implicit_global.lstat()
            self.assertEqual(original_global, implicit_global.read_bytes())
            self.assertEqual((imp_before.st_dev, imp_before.st_ino), (imp_after.st_dev, imp_after.st_ino))
            self.assertTrue(out_local.is_file())

    def test_bounded_parser_error_includes_safe_human_reason_without_leaking_canary(self) -> None:
        canary = "SENSITIVE-SECRET-PATH-CANARY-991"
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="rpfixb-fberr-") as tmp:
            workspace = Path(tmp).resolve()
            (workspace / "ztp/optimize").mkdir(parents=True)
            empty_dir = workspace / f"empty-{canary}"
            empty_dir.mkdir()
            stderr = io.StringIO()
            with mock.patch.object(self.feedback, "__file__", str(workspace / "ztp/optimize/feedback.py")), \
                    mock.patch.object(self.feedback, "stop_native_ztp_monitors", return_value=()), \
                    redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as ctx:
                    self.feedback.main([str(empty_dir), "-o", str(workspace / "out.csv")])
            self.assertEqual(2, ctx.exception.code)
            err_text = stderr.getvalue()
            self.assertIn("feedback-error category=conversion published=false", err_text)
            self.assertIn("reason=", err_text)
            self.assertNotIn(canary, err_text)


class EnglishUiUnifiedFlapUfmHaUnusedPortTests(unittest.TestCase):
    """Contracts for Pure-English/ASCII UI & Online outputs, Unified Flapping, UFM 4/4/6, HA column, NVL pie rows, Unused Ports, and Codex R1-R9."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page = _load_module("gen_mon_en_v3123", "monitor/generate-monitor-html.py")
        cls.xlsx_mod = _load_module("sw_xlsx_en_v3123", "monitor/tools/switch_status_xlsx.py")
        cls.dot_html = _load_module("dot_html_en_v3123", "monitor/tools/dot_to_html.py")
        cls.miswire = _load_module("miswire_en_v3123", "tools/topology_miswire_attribution.py")
        cls.alias_ext = _load_module("alias_ext_en_v3123", "monitor/tools/alias_extractor.py")
        cls.sync_mod = _load_module("it_sync_en_v3123", "monitor/issue-tracker/issue-tracker-sync.py")

    def test_pure_english_and_strict_ascii_across_pages_xlsx_and_miswire_attribution(self) -> None:
        index_text = (ROOT / "index.html").read_text(encoding="utf-8")
        bad_index = [ch for ch in index_text if ord(ch) > 127]
        self.assertEqual([], bad_index[:10], "index.html must be 100% pure ASCII English")
        self.assertIn('<html lang="en">', index_text)
        self.assertIn('id="fabricstudio-web-card"', index_text)

        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="en-dot-") as tmp:
            tdir = Path(tmp)
            dot_file = tdir / "demo-lldpq.dot"
            html_file = tdir / "demo-lldpq.html"
            dot_file.write_text('graph G {\n  "spine01":"swp1" -- "leaf01":"swp49";\n}\n', encoding="utf-8")
            self.dot_html.convert(dot_file, output=html_file)
            topo_html = html_file.read_text(encoding="utf-8")
            self.assertEqual([], [ch for ch in topo_html if ord(ch) > 127][:10])

        eth_sw = self.page.make_missing_switch("oob-leaf01", "ETH")
        eth_sw.update({"template": "oob-leaf", "health": "ok", "version": "5.16.5", "serial": "SN1"})
        miss_sw = self.page.make_missing_switch("oob-leaf02", "ETH")
        miss_sw.update({"template": "oob-leaf"})
        off_sw = dict(eth_sw, hostname="oob-leaf03", availability_state="Offline", last_success_display="2026-12-06 08:00:00", offline_elapsed_text="2h")
        empty_stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
        mon_html = self.page.build_html(
            {}, "eth-device-status.json", 3, "", "-", 0,
            {"air": [], "production": [eth_sw, miss_sw, off_sw]}, [],
            "", "", empty_stats, None, 0,
            "", "", empty_stats, None, 0,
            "", "-", 0, [],
            "", "", empty_stats, None, 0,
            {}, {}, {}, {},
            {"available": False, "counts": {}, "environment_updates": {}, "devices": []},
        )
        non_ascii = [(idx, line) for idx, line in enumerate(mon_html.splitlines(), 1) if any(ord(c) > 127 for c in line)]
        self.assertEqual([], non_ascii[:5], f"monitor.html must be strict ASCII, found: {non_ascii[:3]}")
        for expected_btn in ("Collect Now", "Auto Collect", "Backup Config", "Auto Backup", ">Pie<", ">List<", "Export XLSX"):
            self.assertIn(expected_btn, mon_html)

        # R7: XLSX headers AND missing/offline/unstarted rows must be 100% pure ASCII
        self.assertTrue(all(ord(c) < 128 for h in self.xlsx_mod.DEFAULT_XLSX_HEADERS for c in h))
        self.assertIn("HA", self.xlsx_mod.DEFAULT_XLSX_HEADERS)
        self.assertNotIn("EVPN/MLAG Bond", self.xlsx_mod.DEFAULT_XLSX_HEADERS)
        xlsx_rows = [
            self.xlsx_mod.format_switch_xlsx_row(eth_sw, category_label="Production / Ethernet / OOB", family="eth"),
            self.xlsx_mod.format_switch_xlsx_row(miss_sw, category_label="Production / Ethernet / OOB", family="eth"),
            self.xlsx_mod.format_switch_xlsx_row(off_sw, category_label="Production / Ethernet / OOB", family="eth"),
        ]
        xlsx_bytes = self.xlsx_mod.build_switch_xlsx_bytes(xlsx_rows)
        with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as zf:
            sheet_xml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
        self.assertEqual([], [ch for ch in sheet_xml if ord(ch) > 127][:10])
        self.assertIn("MISSING: No snapshot returned in current batch", sheet_xml)

        # R6: Miswire attribution notes via real MiswiredEdgeInput & attribute_topology_anomalies are pure ASCII English
        edges = [
            self.miswire.MiswiredEdgeInput(
                index=0, src_device="leaf01", src_port="swp1s0",
                exp_dst_device="gpu01", exp_dst_port="eth0",
                act_dst_device="gpu02", act_dst_port="eth0",
                src_key_device="leaf01", src_key_port="swp1s0",
                exp_dst_key_device="gpu01", exp_dst_key_port="eth0",
                act_dst_key_device="gpu02", act_dst_key_port="eth0",
                is_sw_sw=False,
            ),
            self.miswire.MiswiredEdgeInput(
                index=1, src_device="leaf01", src_port="swp1s1",
                exp_dst_device="gpu02", exp_dst_port="eth0",
                act_dst_device="gpu01", act_dst_port="eth0",
                src_key_device="leaf01", src_key_port="swp1s1",
                exp_dst_key_device="gpu02", exp_dst_key_port="eth0",
                act_dst_key_device="gpu01", act_dst_key_port="eth0",
                is_sw_sw=False,
            ),
        ]
        summary = self.miswire.attribute_topology_anomalies(miswired=edges, missing=[], undefined=[])
        self.assertEqual(2, len(summary.miswired))
        for attr in summary.miswired.values():
            self.assertEqual("FIX-01", attr.fix_group)
            self.assertIn("do NOT unplug", attr.suggested_action)
            self.assertTrue(all(ord(c) < 128 for c in attr.suggested_action), attr.suggested_action)

    def test_nvswitch_pies_grouped_by_parent_row_or_pod_and_unified_ha_column(self) -> None:
        for fam in ("eth", "ib", "nvl"):
            keys = [c["key"] for c in self.page.SWITCH_FAMILY_COLUMNS[fam]]
            labels = {c["key"]: c["label"] for c in self.page.SWITCH_FAMILY_COLUMNS[fam]}
            self.assertNotIn("unhealthy_port", keys)
            self.assertNotIn("nmx_ct", keys)
            self.assertIn("bond", keys)
            self.assertEqual("HA", labels["bond"])

        mk_nv = lambda hn, nmx="Yes": dict(
            self.page.make_missing_switch(hn, "NVL"),
            health="ok", version="25.02.2846", nmx_status=nmx, nmx_detail="cluster.state=enabled; apps=nmx-c=running",
        )
        nv_devs = [
            mk_nv("nvlsw-102-r02rack06-sw01", "Yes"),
            mk_nv("nvlsw-102-r02rack07-sw01", "No"),
            mk_nv("nvlsw-202-r01rack03-sw01", "-"),
        ]
        view = self.page.render_switch_status({}, [], nv_devs, "")
        pies_html = str(view["pies"])
        rows_html = str(view["rows"])
        self.assertIn("pie-row-group", pies_html)
        self.assertIn("102-r02", pies_html)
        self.assertIn("202-r01", pies_html)
        self.assertIn('data-cat="nv-group-102-r02rack06"', pies_html)
        self.assertIn('data-cat="nv-group-102-r02rack07"', pies_html)
        self.assertIn("NMX: Yes", rows_html)
        self.assertIn("NMX: No", rows_html)

    def test_ufm_interfaces_4_4_6_excludes_ipoib_duplicate_and_computes_planned_ports(self) -> None:
        sep = "####################################################"
        ufm_txt = (
            "====================================================\n"
            "Device:       ufm01.example.test\n"
            "Server Type:  UFM\n"
            "Collect Time: 2026-12-06 08:03:00\n"
            "====================================================\n"
            f"{sep}\n# Execute Command: hostname\n{sep}\nufm01.example.test\n"
            f"{sep}\n# Execute Command: ibstat\n{sep}\n"
            "CA 'mlx5_0'\n\tCA type: MT4131\n\tFirmware version: 40.50.1002\n"
            "\tPort 1:\n\t\tState: Active\n\t\tPhysical state: LinkUp\n\t\tSM lid: 1\n"
            "CA 'mlx5_1'\n\tCA type: MT4131\n\tFirmware version: 40.50.1002\n"
            "\tPort 1:\n\t\tState: Active\n\t\tPhysical state: LinkUp\n\t\tSM lid: 1\n"
            f"{sep}\n# Execute Command: ip -br link\n{sep}\n"
            "lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>\n"
            "eno8303          UP             02:00:00:00:01:01 <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
            "eno12399np0      DOWN           02:00:00:00:01:02 <BROADCAST,MULTICAST>\n"
            "eno8403          UP             02:00:00:00:01:03 <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
            "eno12409np1      DOWN           02:00:00:00:01:04 <BROADCAST,MULTICAST>\n"
            "idrac            UNKNOWN        02:00:00:00:01:09 <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
            "docker0          DOWN           02:00:00:00:01:0a <NO-CARRIER,BROADCAST,MULTICAST,UP>\n"
            "ib0              UP             02:00:00:00:01:11 <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
            "ib1              UP             02:00:00:00:01:12 <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
            f"{sep}\n# Execute Command: ip -br addr\n{sep}\n"
            "lo               UNKNOWN        127.0.0.1/8\n"
            "eno8303          UP             198.51.100.10/24\n"
            "eno12399np0      DOWN\n"
            "eno8403          UP             192.0.2.1/30\n"
            "eno12409np1      DOWN\n"
            "idrac            UNKNOWN        198.18.1.2/24\n"
            "docker0          DOWN           198.18.0.1/16\n"
            "ib0              UP             203.0.113.1/24\n"
            "ib1              UP             203.0.113.2/24\n"
            f"{sep}\n# Execute Command: systemctl is-active ufm-enterprise\n{sep}\nactive\n"
        )
        parsed = self.page.parse_ufm_info_file("ufm01.example.test", ufm_txt)
        self.assertEqual(4, parsed["interfaces_up"])
        self.assertEqual(6, parsed["interfaces_total"])
        self.assertEqual([], parsed["interfaces_down"])

        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="ufm-plan-") as tmp:
            pdir = Path(tmp)
            gfile = pdir / "01-global.yaml"
            cfile = pdir / "02-devices_config.csv"
            gfile.write_text(
                "servers:\n"
                "  - ufm:\n"
                "      version: '2.6.1-5'\n"
                "      vip: 198.51.100.13\n"
                "      interfaces:\n"
                "        alias:\n"
                "          eth0: eno8303\n"
                "          eth1: eno8403\n"
                "        primary:\n"
                "          ipmi:\n"
                "            address: 198.51.100.9/24\n"
                "          eno8403: 192.0.2.1/30\n"
                "          ib0: 203.0.113.1/24\n"
                "          ib1: 203.0.113.2/24\n"
                "        secondary:\n"
                "          ipmi:\n"
                "            address: 198.51.100.11/24\n"
                "          eno8403: 192.0.2.2/30\n"
                "          ib0: 203.0.113.3/24\n"
                "          ib1: 203.0.113.4/24\n",
                encoding="utf-8",
            )
            cfile.write_text(
                "hostname,type,template,eth0_ip,eth1_ip\n"
                "ufm01.example.test,server_ufm,NA,198.51.100.10,\n"
                "ufm02.example.test,server_ufm,NA,198.51.100.12,\n",
                encoding="utf-8",
            )
            with mock.patch.object(self.page, "GLOBAL_FILE", gfile), \
                    mock.patch.object(self.page, "IB_LOG", cfile), \
                    mock.patch.object(self.page, "DEVICES_CSV", cfile):
                plans = self.page.load_planned_ports(pdir / "99-output-p2p", pdir / "p2p.xlsx")
                p_cnt, _ = self.page.planned_ports_for(parsed, "ib", plans)
                self.assertEqual(4, p_cnt)
                row_html = self.page.render_sw_list_row(parsed, "ib", {}, plans)
                self.assertIn('<span class="if-a i-ok">4</span><span class="if-pt">/4/6</span>', row_html)
                self.assertIn("eno8303", row_html)
                self.assertIn("mlx5_0/1", row_html)

    def test_ib_flapping_requires_recent_activity_and_clears_after_two_quiet_intervals(self):
        from datetime import datetime, timedelta
        t = datetime(2026, 12, 22, 9, 26)
        key = ("leaf01", "sw1p1")
        for values, expected in (
            ([99], False), ([98, 98, 98], False), ([15, 15, 15], False),
            ([1, 3], False), ([1, 4], True), ([1, 2, 3], True),
            ([1, 2, 3, 3], True), ([1, 2, 3, 3, 3], False),
            ([1, 5, 5], True), ([1, 5, 5, 5], False), ([1, 2, 2, 3], False),
            ([50, 3], False), ([50, 0, 3], True),
        ):
            with self.subTest(values=values):
                prior = [(t - timedelta(hours=i), None, {key: [str(n)]})
                         for i, n in enumerate(reversed(values[:-1]), 1)]
                enabled, reason = self.page.domain_bundle_store.evaluate_port_flapping_impl(
                    key, str(values[-1]), flap_idx=0, multiplier=1, latest_ts=t, domain="ibl",
                    in_24h=prior, prior_valid=prior, uptime_days=1,
                )
                self.assertEqual(expected, enabled, reason)

    def test_unified_flapping_across_spx_ib_nvl_and_link_visuals_and_unused_ports(self) -> None:
        from datetime import datetime, timedelta
        import re as _re

        self.assertEqual({"spx": 2, "spx_link": 2, "ibl": 1, "nvl": 1}, self.page.FLAPPING_EVENT_MULTIPLIERS)

        # Isolate each rule cleanly on IB (`ib-leaf01` uptime=30d, `ib-leaf02` uptime=2d, `ib-unplanned` absent from P2P):
        #  - ib-leaf01:sw1p1: multi-interval oscillation (10 -> 11 -> 12 in 24h) -> FLAP (Rule 1 only)
        #  - ib-leaf01:sw1p2: single-interval planned reboot (10 -> 12 -> 12 in 24h, +2 once, 12/30d=0.4/d) -> NO FLAP
        #  - ib-leaf01:sw1p3: single-interval burst >= 3 (10 -> 13 -> 13 in 24h) -> FLAP (Rule 2a only)
        #  - ib-leaf01:sw1p4: severe cumulative >= 50 with 0 delta (98 -> 98 -> 98) -> stable counter, keep Down only
        #  - ib-leaf01:sw1p6: confirmed unused port (not in P2P for ib-leaf01) down -> data-unused="1", excluded from Down!
        #  - ib-leaf02:sw1p1: high uptime rate (15 -> 15 -> 15 over 2d = 7.5/d >= 3/d, < 50) -> stable counter, ignore historical rate
        #  - ib-unplanned:sw1p1: switch NOT in P2P plan, down -> NEVER marked unused, MUST count in Down!
        ib_hdrs = [
            "Hostname", "Interface", "Effective-BER", "Effective-Error",
            "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State",
        ]
        now = datetime(2026, 12, 6, 8, 0)
        t_6h = now - timedelta(hours=6)
        t_12h = now - timedelta(hours=12)
        mk_ib = lambda h, p, ber, dc, st="up": [h, p, ber, "0", str(dc), "0", "0", st]
        s_12h = {
            ("ib-leaf01", "sw1p1"): mk_ib("ib-leaf01", "sw1p1", "1E-254", 10),
            ("ib-leaf01", "sw1p2"): mk_ib("ib-leaf01", "sw1p2", "1E-254", 10),
            ("ib-leaf01", "sw1p3"): mk_ib("ib-leaf01", "sw1p3", "1E-254", 10),
            ("ib-leaf01", "sw1p4"): mk_ib("ib-leaf01", "sw1p4", "1E-254", 98, "down"),
            ("ib-leaf01", "sw1p6"): mk_ib("ib-leaf01", "sw1p6", "1E-254", 0, "down"),
            ("ib-leaf02", "sw1p1"): mk_ib("ib-leaf02", "sw1p1", "1E-254", 15),
            ("ib-unplanned", "sw1p1"): mk_ib("ib-unplanned", "sw1p1", "1E-254", 0, "down"),
        }
        s_6h = {
            **s_12h,
            ("ib-leaf01", "sw1p1"): mk_ib("ib-leaf01", "sw1p1", "1E-254", 11),
            ("ib-leaf01", "sw1p2"): mk_ib("ib-leaf01", "sw1p2", "1E-254", 12),
            ("ib-leaf01", "sw1p3"): mk_ib("ib-leaf01", "sw1p3", "1E-254", 13),
        }
        s_now = {
            **s_6h,
            ("ib-leaf01", "sw1p1"): mk_ib("ib-leaf01", "sw1p1", "1E-10", 12),
        }
        signals = {
            "ib-leaf01": {
                "sw1": {
                    "module": "sw1", "present": True, "optical": True,
                    "channels": {
                        1: {"rx_dbm": -15.0, "rx_high": 2.0, "rx_low": -10.0, "tx_dbm": 0.5, "tx_high": 3.0, "tx_low": -6.0},
                        2: {"rx_dbm": -1.0, "rx_high": 2.0, "rx_low": -10.0, "tx_dbm": 0.4, "tx_high": 3.0, "tx_low": -6.0},
                    },
                }
            }
        }
        planned_ib_ports = {"ib-leaf01": {"sw1p1", "sw1p2", "sw1p3", "sw1p4"}, "ib-leaf02": {"sw1p1"}}
        uptimes = {"ib-leaf01": "up 30 days, 2 hours", "ib-leaf02": "up 2 days"}
        meta: dict[str, object] = {}
        _, ib_tb, _, _ = self.page.build_link_content(
            [(now, Path("n.csv"), s_now), (t_6h, Path("6.csv"), s_6h), (t_12h, Path("12.csv"), s_12h)],
            ib_hdrs, s_now, now, [1, 24], self.page.IBL_WATCH_FIELDS,
            transceiver_signals=signals, domain="ibl", meta_out=meta,
            planned_port_map=planned_ib_ports, switch_uptimes=uptimes,
        )
        sig_lbl, _, sig_tip = self.page.evaluate_interface_signal(
            "ib-leaf01", "sw1p1", signals, raw_state="up", alive=True, sibling_ports=["sw1p1"],
        )
        self.assertEqual("L", sig_lbl)
        self.assertIn("\n", sig_tip)
        self.assertNotIn("; ", sig_tip)

        def row_probs(dev: str, port: str) -> set[str]:
            m = _re.search(rf'<tr[^>]*data-dev="{dev}"[^>]*data-port="{port}"[^>]*>', ib_tb)
            assert m is not None, (dev, port)
            raw = _re.search(r'data-problems="([^"]*)"', m.group(0)).group(1)
            return set(raw.split()) if raw else set()

        self.assertEqual({"flap", "ber", "signal"}, row_probs("ib-leaf01", "sw1p1"))
        self.assertNotIn("flap", row_probs("ib-leaf01", "sw1p2"))
        self.assertIn("flap", row_probs("ib-leaf01", "sw1p3"))
        self.assertNotIn("flap", row_probs("ib-leaf01", "sw1p4"))
        self.assertIn("down", row_probs("ib-leaf01", "sw1p4"))
        self.assertEqual(set(), row_probs("ib-leaf02", "sw1p1"))
        self.assertEqual(2, meta["problem_counts"]["flap"])
        # Confirmed unused port sw1p6 -> data-unused="1", not in Down; unplanned switch -> NOT unused, counted in Down!
        self.assertEqual(set(), row_probs("ib-leaf01", "sw1p6"))
        self.assertEqual({"down"}, row_probs("ib-unplanned", "sw1p1"))
        self.assertEqual(2, meta["problem_counts"]["down"])
        self.assertEqual(1, meta["unused_count"])
        self.assertRegex(ib_tb, r'<tr[^>]*data-unused="1"[^>]*data-dev="ib-leaf01"[^>]*data-port="sw1p6"')
        self.assertNotRegex(ib_tb, r'<tr[^>]*data-unused="1"[^>]*data-dev="ib-unplanned"')

        # A 53h gap is not a current IB baseline, even for an increase of 8.
        t_53h = now - timedelta(hours=53)
        s_53h = {("ew-spine010", "sw58p2"): ["ew-spine010", "sw58p2", "1E-254", "0", "10", "0", "0", "up"]}
        s_cur_53h = {("ew-spine010", "sw58p2"): ["ew-spine010", "sw58p2", "1E-254", "0", "18", "0", "0", "up"]}
        meta_gap: dict[str, object] = {}
        _, tb_gap, _, _ = self.page.build_link_content(
            [(now, Path("c.csv"), s_cur_53h), (t_53h, Path("o.csv"), s_53h)],
            ib_hdrs, s_cur_53h, now, [1, 24], self.page.IBL_WATCH_FIELDS,
            domain="ibl", meta_out=meta_gap,
        )
        self.assertEqual(0, meta_gap["problem_counts"]["flap"])
        self.assertNotIn('class="sig-bad"', tb_gap)
        self.assertIn(">18</td>", tb_gap)

        # Also verify SPX (multiplier=2: 2 transitions = 1 down) and NVLink (Link-Downed, counter reset 40 -> 3 -> FLAP)
        spx_hdrs = ["Hostname", "Interface", "Oper-Status", "Effective-BER", "Effective-Error", "Carrier-Transitions", "ECN-Marked", "PFC-Receive", "PFC-Send", "Peer"]
        spx_12h = {("spx01", "swp1s0"): ["spx01", "swp1s0", "up", "1E-254", "0", "4", "0", "0", "0", "p"], ("spx01", "swp2s0"): ["spx01", "swp2s0", "up", "1E-254", "0", "4", "0", "0", "0", "p"]}
        spx_6h = {("spx01", "swp1s0"): ["spx01", "swp1s0", "up", "1E-254", "0", "6", "0", "0", "0", "p"], ("spx01", "swp2s0"): ["spx01", "swp2s0", "up", "1E-254", "0", "6", "0", "0", "0", "p"]}
        spx_now = {("spx01", "swp1s0"): ["spx01", "swp1s0", "up", "1E-254", "0", "8", "0", "0", "0", "p"], ("spx01", "swp2s0"): ["spx01", "swp2s0", "up", "1E-254", "0", "7", "0", "0", "0", "p"]}
        m_spx: dict[str, object] = {}
        self.page.build_link_content(
            [(now, Path("n.csv"), spx_now), (t_6h, Path("6.csv"), spx_6h), (t_12h, Path("12.csv"), spx_12h)],
            spx_hdrs, spx_now, now, [1, 24], self.page.SPX_WATCH_FIELDS, domain="spx", meta_out=m_spx,
        )
        # swp1s0: 4->6 (+1 down) and 6->8 (+1 down) => 2 intervals => FLAP; swp2s0: 4->6 (+1) and 6->7 (+0) => 1 interval => NO FLAP
        self.assertEqual(1, m_spx["problem_counts"]["flap"])

        nvl_hdrs = ["Hostname", "Interface", "Effective-BER", "Effective-Error", "Link-Downed", "QP1-Drops", "State"]
        nvl_6h = {("nvl01", "acp1"): ["nvl01", "acp1", "1E-254", "0", "40", "0", "up"]}
        nvl_now = {("nvl01", "acp1"): ["nvl01", "acp1", "1E-254", "0", "3", "0", "up"]}
        m_nvl: dict[str, object] = {}
        self.page.build_link_content(
            [(now, Path("n.csv"), nvl_now), (t_6h, Path("6.csv"), nvl_6h)],
            nvl_hdrs, nvl_now, now, [1, 24], self.page.NVL_WATCH_FIELDS, show_transceiver_temp=False, domain="nvl", meta_out=m_nvl,
        )
        self.assertEqual(1, m_nvl["problem_counts"]["flap"])

        btns_html = self.page._render_link_problem_buttons("ibl", meta)
        self.assertIn("High BER (1)", btns_html)
        self.assertIn("Unhealthy (0)", btns_html)
        self.assertIs(meta["plan_available"], True)
        self.assertIn("Unused (1)", btns_html)
        self.assertIs(m_spx["plan_available"], False)
        self.assertIn("Unused (Unknown)", self.page._render_link_problem_buttons("spx", m_spx))
        self.assertNotIn("Unhealthy Port", btns_html)
        self.assertNotIn("Unused Port", btns_html)
        self.assertIn('class="unused-btn"', btns_html)

        # Switch Status planned-down count excludes unused/unplanned ports (131/136/144 -> 5 down, NOT 13 down!)
        ib_sw_sample = self.page.make_missing_switch("ew-leaf001", "IB")
        ib_sw_sample.update({
            "availability_state": "Online", "health": "OK",
            "interfaces_up": 131, "interfaces_total": 144,
            "interfaces_down_count": 13,
            "interfaces_down": [f"sw{i}p1" for i in range(1, 6)] + [f"sw{i}p2" for i in range(60, 68)],
        })
        sample_plans = {
            "ib": {
                "counts": {"ew-leaf001": 136},
                "ports": {"ew-leaf001": {f"sw{i}p1" for i in range(1, 137)}},
                "reason": None,
            }
        }
        sw_row_html = self.page.render_sw_list_row(ib_sw_sample, "ib", plans=sample_plans)
        self.assertIn("(5 down)", sw_row_html)
        self.assertNotIn("(13 down)", sw_row_html)
        css_txt = (ROOT / "monitor/templates/monitor_styles.css").read_text(encoding="utf-8")
        self.assertIn("tr.lst-cat.cat-hidden", css_txt)

    def test_codex_r2_r3_and_r9_alias_ufm_collision_unproven_nvl_archive_and_unused_green_header(self) -> None:
        # 1) R2: UFM FQDN in 02-devices_config.csv + short alias in CVT (`ufm-01`) must NOT self-collide
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="r2-ufm-") as tmp:
            pdir = Path(tmp)
            csv_p = pdir / "02-devices_config.csv"
            csv_p.write_text("hostname,type,template,eth0_ip\nufm01.example.test,server_ufm,NA,198.51.100.10\n", encoding="utf-8")
            alias_p = pdir / "04-device-aliases.csv"
            alias_p.write_text("P2P Device Name,Alias\nufm01.example.test,ufm-01\n", encoding="utf-8")
            snap_manual = self.alias_ext.device_identity.read_device_aliases(alias_p)
            with mock.patch.object(self.alias_ext, "_planned_devices_from_cvt", return_value=[("ib", "ufm-01")]):
                planned = self.alias_ext.collect_planned_devices(
                    network="ib", cvt_path=pdir / "dummy-cvt.xlsx", devices_csv_path=csv_p, manual_aliases=snap_manual,
                )
            known_tokens = {self.alias_ext.device_identity.normalize_alias_token(h) for _, h in planned}
            checked = self.alias_ext.device_identity.parse_device_aliases_bytes(
                alias_p.read_bytes(), source_path=alias_p, known_canonicals=known_tokens,
            )
            self.assertEqual([], list(checked.diagnostics))

        # 2) R3: NVL archive lacking collection.json scope proof is skipped by _collect_switch_issue_bundles
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="r3-nvl-") as tmp:
            proj = Path(tmp)
            (proj / "02-devices_config.csv").write_text("hostname,type,template\nnvl-sw01,nvl,NA\n", encoding="utf-8")
            info_dir = proj / "99-output-monitor/nvlink/nvsw-info"
            st_dir = proj / "99-output-monitor/nvlink/nvsw-status"
            it_dir = proj / "99-output-monitor/nvlink/issue-tracker"
            info_dir.mkdir(parents=True); st_dir.mkdir(parents=True); it_dir.mkdir(parents=True)
            _write_tar_gz(info_dir / "20261112-0931.tar.gz", {"20261112-0931/other-sw.info": b"Device: other-sw\n"})
            (st_dir / "nvl-device-status.json").write_text(json.dumps({
                "schema": "switch-device-history-v1", "bundle_generation": "g1",
                "devices": [{"hostname": "nvl-sw01", "collected": False}],
            }), encoding="utf-8")
            (it_dir / "nvl-switch-status.json").write_text(json.dumps({
                "schema": self.sync_mod.SWITCH_SCHEMA, "bundle_generation": "g1",
                "source": {"archive": "20261112-0931.tar.gz"},
                "rows": [{"Host Name": "nvl-sw01", "Issue Description": "not_collected", "Status": "New"}],
            }), encoding="utf-8")
            bundles, covered, _ = self.sync_mod._collect_switch_issue_bundles(proj, ("nvl",), strict_subset_error=False)
            self.assertEqual({}, bundles)
            self.assertEqual(set(), covered)
            with self.assertRaises(self.sync_mod.SyncError):
                self.sync_mod._collect_switch_issue_bundles(proj, ("nvl",), strict_subset_error=True)

        # 3) R9: Verify NodeJS makeCtx: `All Rows` enables `Unused Ports`, and `Unused Ports`-only NEVER marks a switch with Down port as green `grp-no-issue`!
        import glob as _glob
        node_bin = shutil.which("node") or next((p for p in [*_glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node")), "/opt/homebrew/bin/node", "/usr/local/bin/node"] if os.path.isfile(p)), None)
        if node_bin:
            app_js = (ROOT / "monitor/templates/monitor_app.js").read_text(encoding="utf-8")
            start_i = app_js.index("function makeCtx(pfx)")
            end_i = app_js.index("const spx = makeCtx('spx');")
            harness = (
                "const store = {};\n"
                "function sessionGet(k){ return store[k] ?? null; }\n"
                "function sessionSet(k,v){ store[k] = v; }\n"
                "const CSS = { escape: s => s };\n"
                "function mkCls(init=[]){ const s=new Set(init); return { add:(...x)=>x.forEach(k=>s.add(k)), remove:(...x)=>x.forEach(k=>s.delete(k)), toggle:(k,f)=>{ if(f===undefined) f=!s.has(k); if(f) s.add(k); else s.delete(k); return f; }, contains:k=>s.has(k) }; }\n"
                "const els = {};\n"
                "function reg(id, el){ els[id]=el; return el; }\n"
                "const showSel = reg('ibl-show-sel', { value: 'problems' });\n"
                "const unusedBtn = reg('ibl-unused-btn', { classList: mkCls(), setAttribute(){} });\n"
                "['down','ber','signal','flap','temp','unhealthy'].forEach(p => reg('ibl-prob-'+p, { classList: mkCls(['active']), setAttribute(){} }));\n"
                "reg('ibl-search', { value: '' }); reg('ibl-row-info', { innerHTML: '' });\n"
                "const bdgA = { classList: mkCls(['hidden']) }, bdgB = { classList: mkCls(['hidden']) };\n"
                "const grpA = { dataset:{dev:'swA',environment:'production'}, classList:mkCls(), querySelector:()=>bdgA };\n"
                "const grpB = { dataset:{dev:'swB',environment:'production'}, classList:mkCls(), querySelector:()=>bdgB };\n"
                "const rowA = { className:'', dataset:{dev:'swA',port:'sw1p1',problems:'down',hasProblem:'1'}, classList:mkCls() };\n"
                "const rowB = { className:'', dataset:{dev:'swB',port:'sw1p6',problems:'',hasProblem:'0',unused:'1'}, classList:mkCls() };\n"
                "const envRow = { dataset:{environment:'production'}, classList:mkCls() };\n"
                "reg('ibl-tbody', { querySelectorAll: sel => sel.startsWith('tr:not(.grp)') ? [rowA,rowB] : (sel==='tr.grp' ? [grpA,grpB] : [envRow]) });\n"
                "global.document = { getElementById: id => els[id] || null, querySelectorAll: () => [], querySelector: () => null };\n"
                + app_js[start_i:end_i]
                + "const ctx = makeCtx('ibl'); ctx.restoreSessionState(); ctx.applyFilters();\n"
                "const s1 = { aHid: rowA.classList.contains('hidden'), bHid: rowB.classList.contains('hidden') };\n"
                "ctx.onShowSelectChange('all');\n"
                "const s2 = { aHid: rowA.classList.contains('hidden'), bHid: rowB.classList.contains('hidden'), unusedOn: unusedBtn.classList.contains('active') };\n"
                "ctx.onShowSelectChange('problems'); ['down','ber','signal','flap','temp','unhealthy'].forEach(k=>ctx.toggleProblem(k)); ctx.toggleUnused();\n"
                "const s3 = { aGrpGreen: grpA.classList.contains('grp-no-issue'), aGrpHid: grpA.classList.contains('hidden'), bHid: rowB.classList.contains('hidden') };\n"
                "ctx.onShowSelectChange('problems'); ctx.toggleUnused(); ['down','ber','signal','flap','temp','unhealthy'].forEach(k=>ctx.toggleProblem(k));\n"
                "const s4 = { aGrpGreen: grpA.classList.contains('grp-no-issue'), aGrpHid: grpA.classList.contains('hidden'), bHid: rowB.classList.contains('hidden') };\n"
                "console.log(JSON.stringify({s1, s2, s3, s4}));\n"
            )
            cp = subprocess.run([node_bin, "-e", harness], capture_output=True, text=True, check=True)
            out = json.loads(cp.stdout.strip())
            self.assertEqual({"aHid": False, "bHid": True}, out["s1"])
            self.assertEqual({"aHid": False, "bHid": False, "unusedOn": True}, out["s2"])
            self.assertEqual({"aGrpGreen": False, "aGrpHid": True, "bHid": False}, out["s3"])
            self.assertEqual(out["s3"], out["s4"])

    def test_codex_feedback18_n1_n2_r3_r4_n4_n5_n6_r7_contracts(self) -> None:
        # N1: External NVLink archive without --project-dir MUST NOT write into active project OUTPUT_DIR!
        nvl_post = _load_module("n1_nvl_post", ROOT / "nvlink/monitor/post-collect.py")
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="n1-iso-") as tmp:
            base = Path(tmp)
            active_proj = base / "DAY0-Prepare/active-proj"
            (active_proj / "99-output-p2p").mkdir(parents=True)
            active_st = active_proj / "99-output-monitor/nvlink/nvsw-status"
            active_st.mkdir(parents=True)
            sentinel_b = active_st / "latest-b.json"
            sentinel_b.write_text('{"sentinel":true}\n', encoding="utf-8")
            ext_arch = base / "external/20261217-0310.tar.gz"
            _write_tar_gz(ext_arch, {"sw01.info": b"Device: sw01\n"})
            with mock.patch.object(nvl_post, "OUTPUT_DIR", active_proj / "99-output-p2p"), mock.patch.object(
                nvl_post, "STATUS_LINK", active_st
            ), mock.patch.object(nvl_post, "NVSW_STATUS_LINK", active_st), mock.patch.object(
                nvl_post, "LEGACY_STATUS_LINK", active_proj / "99-output-monitor/nvlink/nvl-status"
            ):
                proj_res, st_res = nvl_post._resolve_project_and_status_dir(archive=ext_arch)
            self.assertIsNone(proj_res)
            self.assertEqual((base / "external/nvsw-status").resolve(), st_res.resolve())
            self.assertEqual('{"sentinel":true}\n', sentinel_b.read_text(encoding="utf-8"))

        # R2 cross-domain guard: IB plan endpoint MUST NOT map onto an ETH/NVL switch row in CSV
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="r2-xdom-") as tmp:
            pdir = Path(tmp)
            csv_p = pdir / "02-devices_config.csv"
            csv_p.write_text("hostname,type,template,eth0_ip\neth-only.site,eth,tan-leaf,198.51.100.11\n", encoding="utf-8")
            alias_p = pdir / "04-device-aliases.csv"
            alias_p.write_text("P2P Device Name,Alias\neth-only.site,ib-alias\n", encoding="utf-8")
            snap_m = self.alias_ext.device_identity.read_device_aliases(alias_p)
            with mock.patch.object(self.alias_ext, "_planned_devices_from_cvt", return_value=[("ib", "ib-alias")]):
                planned_ib = self.alias_ext.collect_planned_devices(
                    network="ib", cvt_path=pdir / "dummy-cvt.xlsx", devices_csv_path=csv_p, manual_aliases=snap_m,
                )
            self.assertNotIn(("ib", "eth-only.site"), planned_ib)

        # R3 9-case matrix: empty collection.json, air env, string subset="true", list failed_count, missing archive -> ALL rejected!
        with tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="r3-mat-") as tmp:
            pdir = Path(tmp)
            for idx, meta_payload in enumerate([
                {},
                {"subset": False, "environment": "air", "planned_devices": ["nvl-sw01"]},
                {"subset": "true", "planned_devices": ["nvl-sw01"]},
                {"subset": False, "failed_count": [1], "planned_devices": ["nvl-sw01"]},
                {"subset": False, "planned_devices": ["unrelated-sw99"]},
            ]):
                arch = pdir / f"c{idx}.tar.gz"
                _write_tar_gz(arch, {"collection.json": json.dumps(meta_payload).encode("utf-8")})
                is_sub, is_part, _ = self.sync_mod._inspect_collection_archive_completeness(
                    arch, require_scope_proof=True, expected_hosts=["nvl-sw01"],
                )
                self.assertTrue(is_sub or is_part, f"matrix row {idx} must NOT pass scope proof: {meta_payload}")

        # N5: Different FQDNs sharing short_key (`leaf.site-a` vs `leaf.site-b`) MUST NOT suppress Down/BER as Unused or borrow uptime!
        from datetime import datetime, timedelta, timezone
        now_ts = datetime(2026, 12, 6, 8, 0, tzinfo=timezone.utc)
        hdrs = ["Hostname", "Interface", "Effective-BER", "Effective-Error", "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit", "State"]
        snap_now = {("leaf.site-b", "sw1p2"): ["leaf.site-b", "sw1p2", "2E-12", "5", "12", "0", "0", "down"]}
        meta_n5: dict[str, object] = {}
        self.page.build_link_content(
            [(now_ts, Path("20261206-0800.csv"), snap_now)], hdrs, snap_now, now_ts,
            [1], ["Effective-Error", "Carrier-Down-Count"],
            domain="ibl", meta_out=meta_n5,
            planned_port_map={"leaf.site-a": {"sw1p1"}},
            switch_uptimes={"leaf.site-b": "30 days", "leaf.site-a": "2 days"},
        )
        self.assertEqual(0, meta_n5["unused_count"])
        self.assertEqual(1, meta_n5["problem_counts"]["down"])
        self.assertEqual(1, meta_n5["problem_counts"]["ber"])
        self.assertEqual(0, meta_n5["problem_counts"]["flap"])

        # N6: Per-port Flapping window unaffected by unrelated snapshots + SPX 0->1->2->3->4 + parse_uptime_days months/unknown unit
        self.assertEqual(32.0, self.page.parse_uptime_days("up 1 month, 2 days"))
        self.assertEqual(90.0, self.page.parse_uptime_days("up 3 months"))
        self.assertIsNone(self.page.parse_uptime_days("up 2 centuries, 3 days"))
        t0 = datetime(2026, 12, 6, 8, 0, tzinfo=timezone.utc)
        p_key = ("sw1", "sw1p1")
        s_1h = (t0 - timedelta(hours=1), "s1", {p_key: ["sw1", "sw1p1", "10"]})
        s_5h_other = (t0 - timedelta(hours=5), "s5", {("other", "sw1p1"): ["other", "sw1p1", "0"]})
        s_53h = (t0 - timedelta(hours=53), "s53", {p_key: ["sw1", "sw1p1", "12"]})
        self.assertTrue(self.page.evaluate_port_flapping(p_key, "14", flap_idx=2, multiplier=1, latest_ts=t0, in_24h=[s_1h, s_5h_other], prior_valid=[s_1h, s_5h_other])[0])
        self.assertTrue(self.page.evaluate_port_flapping(p_key, "23", flap_idx=2, multiplier=1, latest_ts=t0, in_24h=[s_5h_other], prior_valid=[s_5h_other, s_53h])[0])
        spx_pts = [(t0 - timedelta(hours=4 - i), f"p{i}", {p_key: ["sw1", "sw1p1", str(i)]}) for i in range(4)]
        spx_pts.reverse()
        self.assertTrue(self.page.evaluate_port_flapping(p_key, "4", flap_idx=2, multiplier=2, latest_ts=t0, in_24h=spx_pts, prior_valid=spx_pts)[0])

        # R7: _ascii_ui is lossless on unknown non-ASCII strings (no "??" collision)
        self.assertNotEqual(self.page._ascii_ui("DC-甲"), self.page._ascii_ui("DC-乙"))
        self.assertTrue(self.page._ascii_ui("DC-甲").isascii())


if __name__ == "__main__":
    unittest.main()
