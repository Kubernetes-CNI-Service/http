#!/usr/bin/env python3
"""Direct and workflow tests for v3.1.23 WT-23-1E1 (`OBS-1` + `FB10-D1`).

Covers:
1. `tools/ufm_rest_snapshot.py` CLI governance (`cli_args`, `allow_abbrev=False`,
   no `-v/--verbose`, `--help` zero side effects) for `normalize-dir` and `summarize`.
2. Strict JSON & HTTP integrity gates: duplicate JSON keys, `NaN`/`Infinity`,
   oversize payloads (`>16 MiB` JSON, `>32 MiB` CSV, `>256 KiB` log tail),
   truncated `Content-Length`, HTML login/error pages, HTTP != 200, and
   undeclared pagination/truncation keys (`next_page`, `truncated`, `has_more`).
3. Valid empty `[]` (`status="complete"`, `green_zero_eligible=True`) vs
   `incomplete`/`failed`/identity-conflict (`green_zero_eligible=False`).
4. `FB10-D1` 3-metric schema (`4 switch, 7 host, 15 Unknown`), raw `UnhealthyNodeType` /
   `PeerNodeType` preservation, all 5 `identity_status` values, and undirected link
   deduplication when both ends of a link are simultaneously unhealthy.
5. Telemetry CSV (`9001`/`9002`) header/newline validation & `unavailable` graceful handling,
   plus `256 KiB` log-tail credential/hash scrubbing.
6. End-to-end workflow: `infiniband/monitor/ufm-info.sh` (Active master vs Standby skip) +
   `monitor/collector-cron.py` (`EVO-012` lazy `exec_trace` periodic hook + `ufm-obs/*`
   normalized and packaged into `infiniband/monitor/ufm-info/<YYYYMMDD-HHMM>.tar.gz`).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SNAPSHOT_PY = ROOT / "tools/ufm_rest_snapshot.py"
UFM_INFO_SH = ROOT / "infiniband/monitor/ufm-info.sh"
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
CRON_SH = ROOT / "ethernet/monitor/cron.sh"


def _load_snapshot_mod():
    spec = importlib.util.spec_from_file_location("v3123_ufm_rest_snapshot", SNAPSHOT_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_exec(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _write_raw_http(
    raw_dir: Path,
    name: str,
    body: bytes,
    *,
    http_code: int = 200,
    curl_rc: int = 0,
    content_type: str = "application/json",
    content_length: int | None = None,
) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{name}.body").write_bytes(body)
    hdr_lines = [f"HTTP/1.1 {http_code} {'OK' if http_code == 200 else 'ERR'}", f"Content-Type: {content_type}"]
    if content_length is not None:
        hdr_lines.append(f"Content-Length: {content_length}")
    (raw_dir / f"{name}.headers").write_text("\r\n".join(hdr_lines) + "\r\n\r\n", encoding="utf-8")
    (raw_dir / f"{name}.meta").write_text(
        f"http_code={http_code}\ncurl_rc={curl_rc}\nurl=http://127.0.0.1:8000/{name}\n",
        encoding="utf-8",
    )


def _build_d1_26_records(*, overlap_links: int = 0) -> list[dict[str, object]]:
    """Build the canonical FB10-D1 `4 switch, 7 host, 15 Unknown` raw UFM payload."""
    rows: list[dict[str, object]] = []
    # 4 switch records: first `overlap_links` peer directly with host[0..overlap_links-1]
    for idx in range(4):
        sw_guid = f"02000000000001{idx + 1:02x}"
        sw_port = str(10 + idx)
        peer_guid = f"02000000000002{idx + 1:02x}" if idx < overlap_links else f"02000000000009{idx + 1:02x}"
        peer_type = "host" if idx < overlap_links else "switch"
        rows.append(
            {
                "UnhealthyGUID": sw_guid,
                "UnhealthyNode": f"ib-leaf-{idx + 1:02d}",
                "UnhealthyNodeType": "switch",
                "UnhealthyPort": f"Port {sw_port}",
                "PeerGUID": peer_guid,
                "PeerNode": f"gpu-node-{idx + 1:02d}" if idx < overlap_links else f"ib-spine-{idx + 1:02d}",
                "PeerNodeType": peer_type,
                "PeerPort": "1",
                "BadConditions": ["SymbolError", "LinkDowned"] if idx == 0 else "HighBER",
                "State": "Unhealthy",
                "StatusTime": "2026-12-19 10:00:00",
            }
        )
    # 7 host records: first `overlap_links` are the opposite ends of switch[0..overlap_links-1]
    for idx in range(7):
        h_guid = f"02000000000002{idx + 1:02x}"
        peer_sw_guid = f"02000000000001{idx + 1:02x}" if idx < overlap_links else f"02000000000003{idx + 1:02x}"
        peer_sw_port = str(10 + idx) if idx < overlap_links else str(20 + idx)
        rows.append(
            {
                "UnhealthyGUID": f"0x{h_guid}",
                "UnhealthyNode": f"gpu-node-{idx + 1:02d} HCA-1",
                "UnhealthyNodeType": "host",
                "UnhealthyPort": 1,
                "PeerGUID": peer_sw_guid,
                "PeerNode": f"ib-leaf-{idx + 1:02d}",
                "PeerNodeType": "switch",
                "PeerPort": peer_sw_port,
                "BadConditions": ["LinkDowned"],
                "State": "Unhealthy",
                "StatusTime": "2026-12-19 10:01:00",
            }
        )
    # 15 Unknown records (preserving raw UnhealthyNodeType="Unknown" even when PeerNodeType="switch")
    for idx in range(15):
        u_guid = "0000000000000000" if idx == 14 else f"02000000000004{idx + 1:02x}"
        rows.append(
            {
                "UnhealthyGUID": u_guid,
                "UnhealthyNode": "UNKNOWN" if idx == 14 else f"uninit-hca-{idx + 1:02d}",
                "UnhealthyNodeType": "Unknown",
                "UnhealthyPort": str(idx + 1),
                "PeerGUID": f"02000000000005{idx + 1:02x}",
                "PeerNode": f"ib-leaf-u{idx + 1:02d}",
                "PeerNodeType": "switch",
                "PeerPort": str(30 + idx),
                "BadConditions": "Disconnected",
                "State": "Unhealthy",
                "StatusTime": "2026-12-19 10:02:00",
            }
        )
    return rows


class UfmRestSnapshotDirectTests(unittest.TestCase):
    """Direct tests for `tools/ufm_rest_snapshot.py` CLI, strict integrity checks, and `FB10-D1`."""

    def test_cli_governance_help_zero_side_effects_and_strict_flags(self) -> None:
        self.assertTrue(SNAPSHOT_PY.is_file(), "tools/ufm_rest_snapshot.py must exist")
        self.assertTrue(os.access(SNAPSHOT_PY, os.X_OK), "tools/ufm_rest_snapshot.py must be mode 0755")

        with tempfile.TemporaryDirectory(prefix="v3123-ufm-cli-") as td:
            scratch = Path(td).resolve()
            trace_guard = scratch / "must-not-exist-trace"
            env = {
                "PATH": "/usr/bin:/bin",
                "LC_ALL": "C",
                "HTTP_TRACE": "verbose",
                "HTTP_TRACE_NO_PROJECT_DIR": str(trace_guard),
            }
            for help_argv in (["--help"], ["normalize-dir", "--help"], ["summarize", "--help"]):
                res = subprocess.run(
                    [sys.executable, "-B", str(SNAPSHOT_PY), *help_argv],
                    cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(0, res.returncode, f"{help_argv}: {res.stderr}")
                self.assertIn("usage:", res.stdout.casefold())
            self.assertEqual([], list(scratch.iterdir()), "--help must have zero filesystem/trace side effects")

            for rejected in (["-v"], ["--verbose"], ["normalize-dir", "--input-d", "x", "--output-dir", "y"]):
                bad = subprocess.run(
                    [sys.executable, "-B", str(SNAPSHOT_PY), *rejected],
                    cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(2, bad.returncode, f"expected exit 2 for {rejected}: {bad.stderr}")

    def test_six_endpoints_telemetry_and_log_scrubbing_normalization(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3123-ufm-norm-") as td:
            base = Path(td).resolve()
            raw_dir = base / "raw"
            out_dir = base / "norm"

            _write_raw_http(raw_dir, "ufm_version", b'{"ufm_release_version": "6.17.1-2"}')
            _write_raw_http(raw_dir, "alarms", b'[{"alarm_id": 101, "guid": "200000000000aa", "severity": "Critical"}]')
            _write_raw_http(raw_dir, "events", b'[{"id": 5, "object_name": "0x00200000000000bb", "name": "SymbolError"}]')
            _write_raw_http(raw_dir, "unhealthy_ports", b"[]")
            _write_raw_http(
                raw_dir,
                "unhealthy_devices",
                b'[{"GUID": "200000000000cc", "name": "ib-sw99", "type": "switch", "Condition": "HighTemp, FanFail"}]',
            )
            _write_raw_http(
                raw_dir,
                "pkeys",
                b'{"0x7FFF": {"ip_over_ib": true, "guids": [{"guid": "20000000000011", "port": "Port 2"}]},'
                b' "0x1": {"ip_over_ib": false, "guids": []}}',
            )
            csv_payload = b"timestamp,Node_GUID,Port_Number,SymbolErrorCounter\n1700000000,0x0200000000000011,1,0\n"
            _write_raw_http(
                raw_dir, "telemetry_primary", csv_payload,
                content_type="text/csv", content_length=len(csv_payload),
            )
            # Secondary telemetry port 9002 disabled/unreachable (curl_rc=7): must record status="unavailable"
            _write_raw_http(raw_dir, "telemetry_secondary", b"", http_code=0, curl_rc=7, content_type="")

            # Log tails with secrets, bearer tokens, URL userinfo, PEM block, and crypt hash
            logs_in = raw_dir / "logs"
            logs_in.mkdir(parents=True)
            dyn_secret = "S3cr3t" + "Pass99!"
            dyn_token = "MyRest" + "BearerTok123456"
            dyn_hash = "$" + "6$rounds=5000$saltsalt$" + "HashedSecretPayload1234567890"
            pem_begin = "-----" + "BEGIN RSA PRIVATE KEY-----"
            pem_end = "-----" + "END RSA PRIVATE KEY-----"
            (logs_in / "ufm.log").write_text(
                f"2026-12-19 INFO login password={dyn_secret} Authorization: Bearer {dyn_token}\n"
                f"url=https://admin:{dyn_secret}@192.0.2.10/ufmRest\n",
                encoding="utf-8",
            )
            (logs_in / "opensm.log").write_text("OpenSM SUBNET UP\n", encoding="utf-8")
            (logs_in / "event.log").write_text(f"shadow={dyn_hash}\n", encoding="utf-8")
            (logs_in / "ufmhealth.log").write_text(f"{pem_begin}\nMIIBogIBAAJBAL\n{pem_end}\n", encoding="utf-8")

            res = subprocess.run(
                [
                    sys.executable, "-B", str(SNAPSHOT_PY),
                    "normalize-dir", "--input-dir", str(raw_dir), "--output-dir", str(out_dir), "--json",
                ],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=20, check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            cli_out = json.loads(res.stdout)
            self.assertEqual("complete", cli_out["endpoints"]["unhealthy_ports"]["status"])

            manifest = json.loads((out_dir / "obs-manifest.json").read_text(encoding="utf-8"))
            for ep in ("ufm_version", "alarms", "events", "unhealthy_ports", "unhealthy_devices", "pkeys"):
                self.assertEqual("complete", manifest["endpoints"][ep]["status"], ep)
                self.assertTrue((out_dir / f"{ep}.json").is_file(), ep)

            self.assertEqual("complete", manifest["telemetry"]["telemetry_primary"]["status"])
            self.assertTrue((out_dir / "telemetry_primary.csv").is_file())
            self.assertEqual("unavailable", manifest["telemetry"]["telemetry_secondary"]["status"])
            self.assertFalse((out_dir / "telemetry_secondary.csv").exists())

            up_doc = json.loads((out_dir / "unhealthy_ports.json").read_text(encoding="utf-8"))
            self.assertEqual("complete", up_doc["status"])
            self.assertEqual(0, up_doc["total_records"])
            self.assertTrue(up_doc["green_zero_eligible"])

            pkeys_doc = json.loads((out_dir / "pkeys.json").read_text(encoding="utf-8"))
            self.assertIn("0x7fff", pkeys_doc["pkeys"])
            self.assertIn("0x0001", pkeys_doc["pkeys"])
            self.assertEqual("0x0020000000000011", pkeys_doc["pkeys"]["0x7fff"]["guids"][0]["guid"])
            self.assertEqual("2", pkeys_doc["pkeys"]["0x7fff"]["guids"][0]["port"])

            udev_doc = json.loads((out_dir / "unhealthy_devices.json").read_text(encoding="utf-8"))
            self.assertEqual("0x00200000000000cc", udev_doc["records"][0]["guid"])
            self.assertEqual(["HighTemp", "FanFail"], udev_doc["records"][0]["conditions"])

            combined_logs = "".join(
                (out_dir / "logs" / name).read_text(encoding="utf-8")
                for name in ("ufm.log", "opensm.log", "event.log", "ufmhealth.log")
            )
            self.assertNotIn(dyn_secret, combined_logs)
            self.assertNotIn(dyn_token, combined_logs)
            self.assertNotIn("HashedSecretPayload1234567890", combined_logs)
            self.assertNotIn("MIIBogIBAAJBAL", combined_logs)
            self.assertIn("OpenSM SUBNET UP", combined_logs)

    def test_strict_json_http_csv_and_size_rejections_never_claim_green_zero(self) -> None:
        mod = _load_snapshot_mod()
        bad_cases: list[tuple[str, bytes, dict[str, object], str]] = [
            ("dup_key", b'[{"UnhealthyGUID": "0x1", "UnhealthyGUID": "0x2"}]', {}, "failed"),
            ("nan_const", b'[{"UnhealthyGUID": "0x1", "metric": NaN}]', {}, "failed"),
            ("inf_const", b'[{"UnhealthyGUID": "0x1", "metric": Infinity}]', {}, "failed"),
            ("truncated_cl", b"[]", {"content_length": 64}, "incomplete"),
            ("html_login", b"<!DOCTYPE html><html><body>UFM Login</body></html>", {"content_type": "text/html"}, "failed"),
            ("http_500", b"[]", {"http_code": 500}, "failed"),
            ("curl_timeout", b"", {"http_code": 0, "curl_rc": 28}, "incomplete"),
            ("paginated_next", b'{"records": [], "next_page": "/page/2"}', {}, "incomplete"),
            ("paginated_trunc", b'{"data": [], "truncated": true}', {}, "incomplete"),
            ("paginated_more", b'{"items": [], "has_more": true}', {}, "incomplete"),
        ]
        with tempfile.TemporaryDirectory(prefix="v3123-ufm-strict-") as td:
            base = Path(td).resolve()
            for idx, (label, payload, kw, expected_status) in enumerate(bad_cases):
                with self.subTest(case=label):
                    rdir = base / f"in-{idx}"
                    odir = base / f"out-{idx}"
                    _write_raw_http(rdir, "unhealthy_ports", payload, **kw)  # type: ignore[arg-type]
                    mod.normalize_obs_dir(rdir, odir)
                    doc = json.loads((odir / "unhealthy_ports.json").read_text(encoding="utf-8"))
                    self.assertEqual(expected_status, doc["status"], doc)
                    self.assertFalse(doc["green_zero_eligible"], f"{label} must NEVER be green_zero_eligible")

            # Oversize checks: >16 MiB REST JSON, >32 MiB CSV, >256 KiB log tail, and unterminated CSV
            st_over, _, rsn = mod.loads_strict_json(b"[" + b" " * (mod.MAX_REST_JSON_BYTES + 4) + b"]")
            self.assertEqual("incomplete", st_over)
            self.assertIn("large", str(rsn))

            rdir_csv = base / "csv-bad"
            odir_csv = base / "csv-bad-out"
            _write_raw_http(rdir_csv, "telemetry_primary", b"col1,col2\n1,2", content_type="text/csv")
            (rdir_csv / "logs").mkdir(parents=True)
            (rdir_csv / "logs/ufm.log").write_bytes(b"A" * (mod.MAX_LOG_TAIL_BYTES + 10))
            manifest = mod.normalize_obs_dir(rdir_csv, odir_csv)
            self.assertEqual("incomplete", manifest["telemetry"]["telemetry_primary"]["status"])
            self.assertFalse((odir_csv / "telemetry_primary.csv").exists())
            self.assertEqual("incomplete", manifest["logs"]["ufm.log"]["status"])
            self.assertFalse((odir_csv / "logs/ufm.log").exists())

    def test_fb10_d1_4_switch_7_host_15_unknown_both_ends_and_identity_statuses(self) -> None:
        mod = _load_snapshot_mod()
        with tempfile.TemporaryDirectory(prefix="v3123-ufm-d1-") as td:
            base = Path(td).resolve()

            # 1) Disjoint links: 4 switch + 7 host + 15 Unknown -> resolved_link_ports = 11
            r1, o1 = base / "r1", base / "o1"
            _write_raw_http(r1, "unhealthy_ports", json.dumps(_build_d1_26_records(overlap_links=0)).encode("utf-8"))
            mod.normalize_obs_dir(r1, o1)
            d1 = json.loads((o1 / "unhealthy_ports.json").read_text(encoding="utf-8"))
            self.assertEqual("complete", d1["status"])
            self.assertEqual(26, d1["total_records"])
            self.assertEqual(26, d1["dedup_unhealthy_ports"])
            self.assertEqual(4, d1["self_switch_ports"])
            self.assertEqual(7, d1["peer_host_ports"])
            self.assertEqual(11, d1["resolved_link_ports"])
            self.assertEqual(15, d1["unknown_or_unresolved_records"])
            self.assertFalse(d1["green_zero_eligible"])
            # Verify raw UnhealthyNodeType="Unknown" and PeerNodeType="switch" preserved!
            unknown_recs = [r for r in d1["records"] if r["unhealthy_node_type"] == "Unknown"]
            self.assertEqual(15, len(unknown_recs))
            self.assertTrue(all(r["peer_node_type"] == "switch" for r in unknown_recs))
            statuses = {r["identity_status"] for r in unknown_recs}
            self.assertEqual({"unknown_type", "unresolved_guid"}, statuses)

            # 2) Both-ends-simultaneously-unhealthy (2 switch<->host links overlap): resolved_link_ports = 9 (NOT 11!)
            r2, o2 = base / "r2", base / "o2"
            _write_raw_http(r2, "unhealthy_ports", json.dumps(_build_d1_26_records(overlap_links=2)).encode("utf-8"))
            mod.normalize_obs_dir(r2, o2)
            d2 = json.loads((o2 / "unhealthy_ports.json").read_text(encoding="utf-8"))
            self.assertEqual(26, d2["total_records"])
            self.assertEqual(4, d2["self_switch_ports"])
            self.assertEqual(7, d2["peer_host_ports"])
            self.assertEqual(9, d2["resolved_link_ports"], "undirected links with both ends unhealthy must not double count")
            self.assertEqual(15, d2["unknown_or_unresolved_records"])

            # Verify CLI `summarize --file <unhealthy_ports.json> --json`
            sum_cli = subprocess.run(
                [sys.executable, "-B", str(SNAPSHOT_PY), "summarize", "--file", str(o2 / "unhealthy_ports.json"), "--json"],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15, check=False,
            )
            self.assertEqual(0, sum_cli.returncode, sum_cli.stderr)
            self.assertEqual(9, json.loads(sum_cli.stdout)["resolved_link_ports"])

            # 3) Identity conflict & multi_host_match checks on summarize_unhealthy_ports (including empty [] guard)
            empty_complete = {"schema_version": 1, "status": "complete", "records": []}
            ok_zero = mod.summarize_unhealthy_ports(
                empty_complete,
                device_guid_index={"0x0200000000000101": "ib-leaf-01"},
                device_name_index={"ib-leaf-01": "0x0200000000000101"},
            )
            self.assertTrue(ok_zero["green_zero_eligible"])

            conflict_zero = mod.summarize_unhealthy_ports(
                empty_complete,
                device_guid_index={"0x0200000000000101": ["ib-leaf-01", "ib-leaf-02"]},
            )
            self.assertFalse(conflict_zero["green_zero_eligible"], "index conflict must block green_zero_eligible even on []")

            multi_zero = mod.summarize_unhealthy_ports(
                empty_complete,
                device_name_index={"gpu-ambiguous": ["gpu-node-01", "gpu-node-02"]},
            )
            self.assertFalse(multi_zero["green_zero_eligible"], "multi_host_match index must block green_zero_eligible")

            conflict_recs = mod.summarize_unhealthy_ports(
                {
                    "schema_version": 1,
                    "status": "complete",
                    "records": [
                        {
                            "unhealthy_guid": "0x0200000000000101",
                            "unhealthy_node": "ib-leaf-01",
                            "unhealthy_node_type": "switch",
                            "unhealthy_port": "1",
                            "peer_guid": "0x0200000000000201",
                            "peer_node": "gpu-01",
                            "peer_node_type": "host",
                            "peer_port": "1",
                            "conditions": ["SymbolError"],
                            "state": "Unhealthy",
                            "status_time": "2026-12-19 10:00:00",
                        },
                        {
                            "unhealthy_guid": "0x0200000000000299",
                            "unhealthy_node": "gpu-dup",
                            "unhealthy_node_type": "host",
                            "unhealthy_port": "1",
                            "peer_guid": "",
                            "peer_node": "",
                            "peer_node_type": "Unknown",
                            "peer_port": "",
                            "conditions": ["LinkDowned"],
                            "state": "Unhealthy",
                            "status_time": "2026-12-19 10:00:00",
                        },
                    ],
                },
                device_guid_index={
                    "0x0200000000000101": "ib-leaf-OTHER",
                    "0x0200000000000299": "gpu-dup",
                },
                device_name_index={
                    "ib-leaf-01": "ib-leaf-01",
                    "gpu-dup": ["gpu-dup-a", "gpu-dup-b"],
                },
            )
            rec_statuses = [r["identity_status"] for r in conflict_recs["records"]]
            self.assertEqual(["guid_conflict", "multi_host_match"], rec_statuses)
            self.assertEqual(2, conflict_recs["unknown_or_unresolved_records"])


class UfmObsCollectorWorkflowTests(unittest.TestCase):
    """Workflow tests: `ufm-info.sh` + `collector-cron.py` packaging `ufm-obs/*` + `EVO-012` trace."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v3123-ufm-wf-")
        self.base = Path(self._tmp.name).resolve()

        rest_payloads = {
            "/ufmRest/app/ufm_version": b'{"ufm_release_version": "6.17.0-5"}',
            "/ufmRest/app/alarms": b"[]",
            "/ufmRest/app/events": b'[{"id": 1, "name": "PortDown"}]',
            "/ufmRest/app/unhealthy_ports": json.dumps(_build_d1_26_records(overlap_links=1)).encode("utf-8"),
            "/ufmRest/app/unhealthy_devices": b"[]",
            "/ufmRest/resources/pkeys?guids_data=true&port_info=true": b'{"0x7fff": {"ip_over_ib": true, "guids": []}}',
        }
        telem_csv = b"timestamp,Node_GUID,Port_Number\n1700000001,0x0200000000000101,10\n"
        self.seen_auth_headers: list[str] = []
        seen_headers = self.seen_auth_headers

        class _RestHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                seen_headers.append(self.headers.get("X-Remote-User", ""))
                body = rest_payloads.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        class _TelemHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/csv")
                self.send_header("Content-Length", str(len(telem_csv)))
                self.end_headers()
                self.wfile.write(telem_csv)

            def log_message(self, *_args: object) -> None:
                pass

        self.rest_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RestHandler)
        self.telem_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TelemHandler)
        self.rest_thread = threading.Thread(target=self.rest_srv.serve_forever, daemon=True)
        self.telem_thread = threading.Thread(target=self.telem_srv.serve_forever, daemon=True)
        self.rest_thread.start()
        self.telem_thread.start()

        # Reserve closed port for secondary telemetry (9002 disabled/unreachable simulation)
        closed_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TelemHandler)
        self.closed_port = closed_srv.server_address[1]
        closed_srv.server_close()

    def tearDown(self) -> None:
        self.rest_srv.shutdown()
        self.rest_srv.server_close()
        self.telem_srv.shutdown()
        self.telem_srv.server_close()
        self._tmp.cleanup()

    def test_ufm_info_active_vs_standby_and_collector_cron_packages_normalized_ufm_obs(self) -> None:
        root = self.base / "repo"
        bin_dir = self.base / "bin"
        ufm_bin = self.base / "ufm-bin"
        bin_dir.mkdir(parents=True)
        ufm_bin.mkdir(parents=True)

        for rel in (
            "monitor/collector-cron.py",
            "ethernet/monitor/cron.sh",
            "infiniband/monitor/ufm-info.sh",
            "infiniband/monitor/ufm-ibdiagnet.sh",
            "tools/ufm_rest_snapshot.py",
            "tools/exec_trace.py",
            "tools/cli_args.py",
            "tools/devices_csv.py",
            "tools/device_identity.py",
            "tools/hostname_ranges.py",
            "tools/project_contract.py",
            "tools/project_pointer.py",
            "tools/collection_archive.py",
            "tools/log_rotation.py",
        ):
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)

        coll_src = (root / "monitor/collector-cron.py").read_text(encoding="utf-8")
        coll_src = coll_src.replace("DEFAULT_RETRIEVE_FIRST_WAIT = 15", "DEFAULT_RETRIEVE_FIRST_WAIT = 1")
        coll_src = coll_src.replace("DEFAULT_RETRIEVE_POLL = 10", "DEFAULT_RETRIEVE_POLL = 1")
        _write_exec(root / "monitor/collector-cron.py", coll_src)

        ib_mon = root / "infiniband/monitor"
        (ib_mon / "cron.sh").symlink_to("../../ethernet/monitor/cron.sh")
        _write_exec(root / "monitor/generate-monitor-html.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")

        proj = root / "DAY0-Prepare/site"
        ufm_out = proj / "99-output-monitor/infiniband/ufm-info"
        ufm_out.mkdir(parents=True)
        (proj / "99-output-p2p").mkdir(parents=True)
        (root / "DAY0-Prepare/activate-project").symlink_to("site")

        (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
        (proj / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "ufm01,server_ufm,NA,198.51.100.31,24,198.51.100.254,02:00:00:00:aa:01\n"
            "ufm02,server_ufm,NA,198.51.100.32,24,198.51.100.254,02:00:00:00:aa:02\n",
            encoding="utf-8",
        )
        key_file = self.base / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_file)], check=True)
        (root / "infiniband/publickey").mkdir(parents=True)
        shutil.copy2(key_file.with_suffix(".pub"), root / "infiniband/publickey/mgmt-server.pub")
        (ib_mon / "ib.csv").symlink_to(proj / "02-devices_config.csv")
        (ib_mon / "01-global.yaml").symlink_to(proj / "01-global.yaml")
        (ib_mon / "ufm-info").symlink_to(ufm_out)

        # Fake UFM node commands: ufm01 is Active master (`systemctl is-active ufm-enterprise` -> `active`),
        # ufm02 is Standby (`inactive`).
        for cmd_name, script_body in (
            ("hostname", 'echo "$FAKE_HOSTNAME"'),
            ("dmidecode", "echo NVIDIA"),
            ("uname", "echo 6.8.0"),
            ("lsblk", 'echo "NAME MODEL SERIAL REV SIZE TYPE"'),
            ("ibstat", "echo \"CA 'mlx5_0'\""),
            ("ipmitool", "echo ok"),
            ("top", 'echo "%Cpu(s): 1.0 us"'),
            ("df", 'echo "Filesystem Type 1024-blocks Used Available Capacity Mounted on"'),
            ("free", 'echo "Mem: 100 10 90"'),
            ("timedatectl", 'echo "System clock synchronized: yes"'),
            ("ip", 'echo "eno1 UP $FAKE_MAC <BROADCAST,UP>"'),
            ("systemctl", 'if [ "$1 $2" = "is-active ufm-enterprise" ]; then echo "$FAKE_UFM_STATE"; else echo "ufm"; fi'),
            ("uptime", 'echo "up 2 days"'),
        ):
            _write_exec(ufm_bin / cmd_name, f"#!/bin/sh\n{script_body}\n")

        log_dir = self.base / "ufm-logs"
        log_dir.mkdir(parents=True)
        leaked_pw = "UfmLog" + "SecretPw77!"
        (log_dir / "ufm.log").write_text(f"UFM startup password={leaked_pw}\n", encoding="utf-8")
        (log_dir / "opensm.log").write_text("X" * 300_000 + "\nTAIL_MARKER_OPENSM\n", encoding="utf-8")
        (log_dir / "event.log").write_text("event port_down\n", encoding="utf-8")
        (log_dir / "ufmhealth.log").write_text("health check ok\n", encoding="utf-8")

        rest_port = self.rest_srv.server_address[1]
        telem_port = self.telem_srv.server_address[1]
        hosts_root = self.base / "hosts"
        sysfs_empty = self.base / "sysfs-empty"
        sysfs_empty.mkdir()

        remote_stub = (
            f"#!{sys.executable}\n"
            "import glob, os, shutil, subprocess, sys\n"
            "words = sys.argv[1:]\n"
            "if os.path.basename(sys.argv[0]) == 'ssh':\n"
            "    target = next(w for w in words if '@' in w and not w.startswith('-'))\n"
            "    ip = target.split('@', 1)[1]\n"
            "    cmd = words[-1]\n"
            f"    hdir = os.path.join({str(hosts_root)!r}, ip, 'root')\n"
            "    os.makedirs(hdir + '/.ssh', exist_ok=True)\n"
            "    os.makedirs(hdir + '/tmp', exist_ok=True)\n"
            "    is_active = (ip == '198.51.100.31')\n"
            "    mac_val = '02:00:00:00:aa:01' if is_active else '02:00:00:00:aa:02'\n"
            "    os.makedirs(hdir + '/sys/class/net/eno1', exist_ok=True)\n"
            "    open(hdir + '/sys/class/net/eno1/address', 'w').write(mac_val + '\\n')\n"
            "    env = dict(\n"
            "        os.environ,\n"
            "        HOME=hdir,\n"
            "        TMPDIR=hdir + '/tmp',\n"
            f"        PATH={str(ufm_bin)!r} + ':' + os.environ.get('PATH', '/usr/bin:/bin'),\n"
            "        FAKE_HOSTNAME='ufm01' if is_active else 'ufm02',\n"
            "        FAKE_MAC=mac_val,\n"
            "        FAKE_UFM_STATE='active' if is_active else 'inactive',\n"
            f"        UFM_INFO_IB_SYSFS={str(sysfs_empty)!r},\n"
            f"        UFM_REST_BASE_URL='http://127.0.0.1:{rest_port}',\n"
            f"        UFM_TELEMETRY_PRIMARY_URL='http://127.0.0.1:{telem_port}/csv/metrics',\n"
            f"        UFM_TELEMETRY_SECONDARY_URL='http://127.0.0.1:{self.closed_port}/csv/metrics',\n"
            f"        UFM_LOG_DIR={str(log_dir)!r},\n"
            "    )\n"
            "    cmd = cmd.replace('/root', hdir).replace('/sys/class/net', hdir + '/sys/class/net')\n"
            "    sys.exit(subprocess.call(['/bin/bash', '-c', cmd], cwd=hdir, env=env))\n"
            "src, dst = words[-2], words[-1]\n"
            "if '@' in src:\n"
            "    ip, rpath = src.split('@', 1)[1].split(':', 1)\n"
            f"    hdir = os.path.join({str(hosts_root)!r}, ip, 'root')\n"
            "    pat = os.path.join(hdir, rpath) if not rpath.startswith('/') else rpath.replace('/root', hdir)\n"
            "    matches = sorted(glob.glob(pat))\n"
            "    if not matches:\n"
            "        sys.exit(1)\n"
            "    shutil.copy2(matches[0], dst)\n"
            "else:\n"
            "    ip, rpath = dst.split('@', 1)[1].split(':', 1)\n"
            f"    hdir = os.path.join({str(hosts_root)!r}, ip, 'root')\n"
            "    local_dst = os.path.join(hdir, rpath) if not rpath.startswith('/') else rpath.replace('/root', hdir)\n"
            "    os.makedirs(local_dst if rpath.endswith('/') else os.path.dirname(local_dst), exist_ok=True)\n"
            "    shutil.copy2(src, os.path.join(local_dst, os.path.basename(src)) if rpath.endswith('/') else local_dst)\n"
        )
        for tool in ("ssh", "scp"):
            _write_exec(bin_dir / tool, remote_stub)

        env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "TMPDIR": str(self.base),
            "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
            "HTTP_TRACE": "light",
        }
        run = subprocess.run(
            ["/bin/bash", str(ib_mon / "cron.sh")],
            cwd=root, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertIn("admin", self.seen_auth_headers, run.stdout + run.stderr)

        # Standby ufm02 must NOT have created monitor/ufm-obs on its remote host dir!
        self.assertTrue((hosts_root / "198.51.100.31/root/monitor/ufm-obs").is_dir())
        self.assertFalse((hosts_root / "198.51.100.32/root/monitor/ufm-obs").exists())

        archives = sorted(ufm_out.glob("*.tar.gz"))
        self.assertEqual(1, len(archives), run.stdout)
        with tarfile.open(archives[0], "r:gz") as tf:
            by_rel = {
                "/".join(m.name.split("/")[1:]): tf.extractfile(m).read()
                for m in tf.getmembers()
                if m.isfile() and "/" in m.name
            }

        for expected_member in (
            "ufm01.info",
            "ufm02.info",
            "ufm-obs/obs-manifest.json",
            "ufm-obs/ufm_version.json",
            "ufm-obs/alarms.json",
            "ufm-obs/events.json",
            "ufm-obs/unhealthy_ports.json",
            "ufm-obs/unhealthy_devices.json",
            "ufm-obs/pkeys.json",
            "ufm-obs/telemetry_primary.csv",
            "ufm-obs/logs/ufm.log",
            "ufm-obs/logs/opensm.log",
            "ufm-obs/logs/event.log",
            "ufm-obs/logs/ufmhealth.log",
        ):
            self.assertIn(expected_member, by_rel, sorted(by_rel))

        manifest = json.loads(by_rel["ufm-obs/obs-manifest.json"].decode("utf-8"))
        self.assertEqual("complete", manifest["telemetry"]["telemetry_primary"]["status"])
        self.assertEqual("unavailable", manifest["telemetry"]["telemetry_secondary"]["status"])

        up_doc = json.loads(by_rel["ufm-obs/unhealthy_ports.json"].decode("utf-8"))
        self.assertEqual(26, up_doc["total_records"])
        self.assertEqual(4, up_doc["self_switch_ports"])
        self.assertEqual(7, up_doc["peer_host_ports"])
        self.assertEqual(10, up_doc["resolved_link_ports"])
        self.assertEqual(15, up_doc["unknown_or_unresolved_records"])

        # Bounded 256 KiB tail & secret scrubbing verified inside archive
        self.assertLessEqual(len(by_rel["ufm-obs/logs/opensm.log"]), 262_144)
        self.assertIn(b"TAIL_MARKER_OPENSM", by_rel["ufm-obs/logs/opensm.log"])
        self.assertNotIn(leaked_pw.encode("utf-8"), by_rel["ufm-obs/logs/ufm.log"])

        # Periodic trace session created under DAY0-Prepare/site/99-output-trace/periodic/
        periodic_dirs = list((proj / "99-output-trace/periodic").iterdir())
        self.assertEqual(1, len(periodic_dirs))
        self.assertTrue((periodic_dirs[0] / "session.json").is_file())

        # EVO-012: isolated copy of collector-cron.py without tools/exec_trace.py or ufm_rest_snapshot.py
        iso = self.base / "iso-collector"
        iso.mkdir()
        shutil.copy2(COLLECTOR_PY, iso / "collector-cron.py")
        iso_help = subprocess.run(
            [sys.executable, "-I", "-B", str(iso / "collector-cron.py"), "--help"],
            cwd=iso, env={"PATH": "/usr/bin:/bin", "HTTP_TRACE": "verbose"},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, iso_help.returncode, iso_help.stderr)


if __name__ == "__main__":
    unittest.main()
