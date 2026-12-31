#!/usr/bin/env python3
"""Independent Node + Python tests for v3.1.25 WT-25-1E frontend templates (`R25-02..14, 21, 23, 32, 33, 35`).

Verifies:
1. `TemplateSyntaxPlaceholderAndPaletteTests`:
   - Exact 4 template files in `monitor/templates/`, 100% placeholder pairing with `generate-monitor-html.py`,
     and `node --check` zero syntax errors on rendered `monitor.html` & `topology_viewer.html` scripts;
   - `monitor_styles.css` 6-group semantic header palette (`--th-g1-identity` .. `--th-g6-temporal` scoped to
     header `th` only, never `tbody td`), light-blue `tr.lst-cat`, and `tr.grp` status stripes.
2. `DeflateRawDualDecoderAndFirstPaintTests`:
   - Pure JS RFC 1951 `inflateRaw` (stored `BTYPE=00`, fixed Huffman `BTYPE=01`, dynamic Huffman `BTYPE=10`)
     vs Web `DecompressionStream('deflate-raw')` vs Python `zlib` byte-for-byte identity;
   - Fail-closed `decodeMdb1Bytes` validation on 16B `MDB1` header, `raw_utf8_len <= 134217728`, CRC32,
     SHA-256, and trailing bytes;
   - First-paint embedded `<script type="application/x-mdb1-base64" id="bundle-<dom>">` local decode with
     `0` `.bin` HTTP requests across all 9 tabs online and `0` total requests in `file://` offline mode.
3. `RemainingBudgetVirtualViewportAndExportTests`:
   - `VirtualTableController` (`MAX_TOTAL_PAGE_TDS = 8000`): 40 wide columns across `199 / 200 / 201 / 1200` rows,
     switching all 9 tabs, and batch `Expand Groups` strictly keeping `document.querySelectorAll('td').length <= 8000`;
   - Full-dataset deterministic sort (`AIR` first, natural port `swp1 < swp2 < swp10`, missing `"-"` last) before
     slicing: row `1`, row `201`, and `last` row match DOM-decoupled CSV export with `Record_Type` in
     `{"port_attention", "device_unverified"}`, UTF-8 BOM, formula-injection `'` escaping, SPX `48` cols without
     `Peer / Peer-Interface`, and Validation `Loose Match` total + `scout` raw placeholder preservation;
   - `deriveDisplayPlan(bundle, viewState)` click-order independence, `[Reveal Matched Good]` search penetration,
     and `monitor_view_v25:<project>:<scope>:<tab>` `sessionStorage` isolation + hidden-attention banner.
4. `RefreshCoordinatorAndSecurityPurgeTests`:
   - Same-value new round `0` `.bin` downloads, `404` fresh `summary.json` refetch + new `.bin` verification,
     and `401 / 403` / principal change / `(project, scope, activation_epoch)` change (`"unbound"` included)
     immediate `AbortController.abort()` + complete DOM / decoded `MDB1` / search / export cache purge;
   - Unified Switch Status `Auto` dialog (`Device`, `Link 20..360m`, `Config` RAM passwords cleared before `fetch`,
     `202 pending_verification` non-forged status re-read, `Stop`, `Clear Passwords`, `Cancel` zero-request).
"""

from __future__ import annotations

import base64
import csv
import glob
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import unittest
from unittest import mock
import zlib

ROOT = Path(__file__).resolve().parents[1]
for _rel in ("", "tools", "monitor/tools", "DAY0-Prepare"):
    _cand = str((ROOT / _rel).resolve()) if _rel else str(ROOT)
    if _cand not in sys.path:
        sys.path.insert(0, _cand)

from monitor.tools import domain_bundle_store as dbs  # noqa: E402
from monitor.tools import health_classifier as hc  # noqa: E402

TEMPLATES_DIR = ROOT / "monitor/templates"
PAGE_SCRIPT = ROOT / "monitor/generate-monitor-html.py"
DOT_SCRIPT = ROOT / "monitor/tools/dot_to_html.py"


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    saved_path = list(sys.path)
    sys.modules[name] = mod
    sys.path.insert(0, str(path.parent))
    try:
        with mock.patch.dict(os.environ, {"MONITOR_TIMEZONE": "UTC"}):
            spec.loader.exec_module(mod)
    finally:
        sys.path[:] = saved_path
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return mod


PAGE_MOD = _load_script_module("v3125_wt25_1e_page", PAGE_SCRIPT)
DOT_MOD = _load_script_module("v3125_wt25_1e_dot", DOT_SCRIPT)


def _find_node() -> str:
    candidates = [
        shutil.which("node"),
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/Applications/Codex.app/Contents/Resources/node",
        "/Applications/Grok Build.app/Contents/Resources/app/resources/helpers/node",
        "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node",
        *glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node")),
        *glob.glob("/Applications/*.app/Contents/Resources/**/node", recursive=True),
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise AssertionError("Node.js runtime is required for WT-25-1E frontend execution tests")


NODE_BIN = _find_node()


def _extract_last_script(html_text: str) -> str:
    matches = list(re.finditer(r"<script(?:\s+[^>]*)?>(.*?)</script>", html_text, re.S))
    if not matches:
        raise AssertionError("no <script> tag found in rendered HTML")
    return matches[-1].group(1)


def _pack_custom_mdb1(payload_obj: dict[str, object], *, mode: str = "dynamic") -> tuple[bytes, str, bytes]:
    raw_utf8 = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sha_hex = hashlib.sha256(raw_utf8).hexdigest()
    crc = zlib.crc32(raw_utf8) & 0xFFFFFFFF
    if mode == "stored":
        comp = zlib.compressobj(level=0, method=zlib.DEFLATED, wbits=-15)
    elif mode == "fixed":
        comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15, strategy=zlib.Z_FIXED)
    else:
        comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    deflated = comp.compress(raw_utf8) + comp.flush()
    header = struct.pack(">4sBBHII", b"MDB1", 1, 0, 0, len(raw_utf8), crc)
    return header + deflated, sha_hex, raw_utf8


def _build_40col_link_bundle(
    port_row_count: int,
    *,
    domain: str = "spx",
    project: str = "proj-v25",
    scope: str = "prod",
    include_missing_dev: bool = True,
) -> dict[str, object]:
    """Build a canonical 40-column Link `MonitorDomainBundle v1` with AIR + Prod, natural ports & formula strings."""
    # 40 front columns total: Hostname, Transceiver Temp, Interface, Oper-Status, Signal, Effective-BER,
    # Effective-Error, Carrier-Transitions (8 core) + 32 congestion/metric columns = 40 columns!
    extra_cong_headers = [f"Metric-Col-{i:02d}" for i in range(1, 33)]
    front_headers = [
        "Hostname",
        "Transceiver Temp",
        "Interface",
        "Oper-Status",
        "Signal",
        "Effective-BER",
        "Effective-Error",
        "Carrier-Transitions",
        *extra_cong_headers,
    ]
    assert len(front_headers) == 40
    export_headers = list(front_headers)

    dev_Specs = [
        ("air-leaf01", "air", "AIR-R1"),
        ("prod-leaf01", "production", "SU1-R1"),
        ("prod-leaf02", "production", "SU1-R2"),
        ("nvl-good-sw09", "production", "SU1-R9"),
    ]
    ports_per_active_dev: list[list[dict[str, object]]] = [[], [], [], []]

    port_cycle = ["swp10", "swp2", "swp1", "swp20", "swp3"]
    for idx in range(port_row_count):
        if idx == port_row_count - 1 and port_row_count >= 4:
            # Put one healthy port on nvl-good-sw09 so it is a 100% Good device hidden by default!
            d_i = 3
            p_name = "swp1"
            sev = hc.SEVERITY_GOOD
            rb = 0
            tb = 0
            is_unused = False
            oper = "up"
            opt_ev = ""
            m_val = "0"
        else:
            d_i = idx % 3
            p_base = port_cycle[idx % len(port_cycle)]
            p_name = f"{p_base}s{idx // len(port_cycle) + 1}"
            if idx % 5 == 0:
                sev = hc.SEVERITY_WARNING
                rb = hc.REASON_BER_WARN | hc.REASON_ERR_NONZERO
                tb = hc.encode_tone_bits(rb)
                is_unused = False
                oper = "up"
                opt_ev = "=SUM(1,2)" if idx == 0 else "rx:1:warn:-9.5/-9.0"
                m_val = "+cmd" if idx == 0 else str(idx)
            elif idx % 7 == 0:
                sev = hc.SEVERITY_GOOD
                rb = 0
                tb = 0
                is_unused = True
                oper = "down"
                opt_ev = ""
                m_val = "0"
            else:
                sev = hc.SEVERITY_PROBLEM
                rb = hc.REASON_DOWN | (hc.REASON_FLAP if idx % 2 == 0 else 0)
                tb = hc.encode_tone_bits(rb)
                is_unused = False
                oper = "down"
                opt_ev = "@formula" if idx == 1 else ""
                m_val = "-evil" if idx == 1 else ("-" if idx % 3 == 0 else str(idx))

        ports_per_active_dev[d_i].append({
            "orig_idx": idx,
            "port": p_name,
            "oper": oper,
            "is_unused": is_unused,
            "signal": "N" if sev != hc.SEVERITY_PROBLEM else "L",
            "optical_evidence": opt_ev,
            "ber": "2.5E-13" if (rb & hc.REASON_BER_WARN) else "1.0E-254",
            "ber_state": hc.BER_STATE_WARN if (rb & hc.REASON_BER_WARN) else hc.BER_STATE_OK,
            "err": "5" if (rb & hc.REASON_ERR_NONZERO) else "0",
            "flap": "4" if (rb & hc.REASON_FLAP) else "0",
            "temp": "42C",
            "obs_override": "",
            "cong_cols": [m_val if c_i == 0 else f"v{c_i}" for c_i in range(len(extra_cong_headers))],
            "delta_cols": [],
            "ufm_unhealthy": False,
            "ufm_cond": "",
            "severity": sev,
            "reason_bits": rb,
            "tone_bits": tb,
            "is_new": (idx % 4 == 0),
        })

    bundle_devs: list[dict[str, object]] = []
    bundle_ports: list[dict[str, object]] = []
    offset = 0
    for d_idx, (hn, env, rack) in enumerate(dev_Specs):
        plist = ports_per_active_dev[d_idx]
        if not plist:
            continue
        real_dev_idx = len(bundle_devs)
        prob_n = sum(1 for p in plist if p["severity"] == hc.SEVERITY_PROBLEM)
        warn_n = sum(1 for p in plist if p["severity"] == hc.SEVERITY_WARNING)
        good_up_n = sum(1 for p in plist if p["severity"] == hc.SEVERITY_GOOD and not p["is_unused"])
        unused_dn_n = sum(1 for p in plist if p["severity"] == hc.SEVERITY_GOOD and p["is_unused"])
        vd = hc.SEVERITY_PROBLEM if prob_n > 0 else (hc.SEVERITY_WARNING if warn_n > 0 else hc.SEVERITY_GOOD)
        for p in plist:
            p["dev_idx"] = real_dev_idx
            bundle_ports.append(p)
        bundle_devs.append({
            "hostname": hn,
            "environment": env,
            "su_rack": rack,
            "uptime": "12d",
            "disposition": "ok",
            "dev_qual_bits": 0,
            "verdict": vd,
            "problem_ports": prob_n,
            "warning_ports": warn_n,
            "good_up_ports": good_up_n,
            "unused_down_ports": unused_dn_n,
            "port_offset": offset,
            "port_count": len(plist),
            "link_group_all_good": (prob_n == 0 and warn_n == 0 and len(plist) > 0),
        })
        offset += len(plist)

    if include_missing_dev:
        bundle_devs.append({
            "hostname": "prod-missing-sw99",
            "environment": "production",
            "su_rack": "SU9-R9",
            "uptime": "-",
            "disposition": "due_but_missing",
            "dev_qual_bits": hc.DEV_QUAL_UNVERIFIED_ZERO_PORT,
            "verdict": hc.SEVERITY_UNVERIFIED,
            "problem_ports": 0,
            "warning_ports": 0,
            "good_up_ports": 0,
            "unused_down_ports": 0,
            "port_offset": offset,
            "port_count": 0,
            "link_group_all_good": False,
        })

    meta = {
        "front_headers": front_headers,
        "cong_headers": extra_cong_headers,
        "diff_headers": [],
        "export_headers": export_headers,
        "bundle_device_records": bundle_devs,
        "bundle_port_records": bundle_ports,
        "inventory_match": {
            "verified": True,
            "matched_csv_devices": len(bundle_devs) - (1 if include_missing_dev else 0),
            "planned_devices": len(bundle_devs),
        },
    }
    bundle_obj, _ = dbs.build_link_domain_bundle_v1(domain, meta, project=project, scope=scope)
    return bundle_obj


def _build_full_9domain_artifacts(project: str = "proj-v25", scope: str = "prod", epoch: int = 2):
    """Build 9 valid `MonitorDomainBundle v1` objects, `.bin` bytes, `summary.json`, and self-contained HTML."""
    spx_48_cong = [f"QOS-{i:02d}" for i in range(1, 41)]
    spx_front = [
        "Hostname", "Transceiver Temp", "Interface", "Oper-Status",
        "Signal", "Effective-BER", "Effective-Error", "Carrier-Transitions",
        *spx_48_cong,
    ]
    assert len(spx_front) == 48  # R25-32: 48 cols, NO Peer / Peer-Interface!
    spx_meta = {
        "front_headers": spx_front,
        "cong_headers": spx_48_cong,
        "diff_headers": [],
        "export_headers": list(spx_front),
        "bundle_device_records": [{
            "hostname": "spx-leaf01", "environment": "production", "su_rack": "R1", "uptime": "5d",
            "disposition": "ok", "dev_qual_bits": 0, "verdict": hc.SEVERITY_PROBLEM,
            "problem_ports": 1, "warning_ports": 0, "good_up_ports": 0, "unused_down_ports": 0,
            "port_offset": 0, "port_count": 1, "link_group_all_good": False,
        }],
        "bundle_port_records": [{
            "dev_idx": 0, "orig_idx": 0, "port": "swp1", "oper": "down", "is_unused": False,
            "signal": "L", "optical_evidence": "", "ber": "-", "ber_state": hc.BER_STATE_MISSING,
            "err": "0", "flap": "2", "temp": "39C", "obs_override": "",
            "cong_cols": ["0"] * 40, "delta_cols": [], "ufm_unhealthy": False, "ufm_cond": "",
            "severity": hc.SEVERITY_PROBLEM, "reason_bits": hc.REASON_DOWN,
            "tone_bits": hc.encode_tone_bits(hc.REASON_DOWN), "is_new": True,
        }],
        "inventory_match": {"verified": True, "matched_csv_devices": 1, "planned_devices": 1},
    }
    spx_b, spx_m = dbs.build_link_domain_bundle_v1("spx", spx_meta, project=project, scope=scope)
    ibl_b = _build_40col_link_bundle(12, domain="ibl", project=project, scope=scope)
    nvl_b = _build_40col_link_bundle(16, domain="nvl", project=project, scope=scope)

    eth_topo = {
        "path": "eth.xlsx", "source": "eth.xlsx", "generated": "2026-12-25 01:00", "result": "FAIL",
        "counts": {"Matching": 2, "Loose_Matching": 1, "Miswired": 1, "Down": 1, "Undefined": 1},
        "sections": [
            {"label": "Matching", "sheet": "Matching_Links", "headers": ["ID", "SU/POD", "Device A", "Interface A", "A Oper", "Expected Device B", "Expected Interface B", "A Remote Host", "A Remote Port", "Source-Ref"], "rows": [["100001", "SU1", "eth-l1", "swp1", "up", "srv01", "eth0", "srv01", "eth0", "P2P!1"], ["100002", "SU1", "eth-l1", "swp2", "up", "srv02", "eth0", "srv02", "eth0", "P2P!2"]]},
            {"label": "Loose_Matching", "sheet": "Loose_Matching_Links", "headers": ["ID", "SU/POD", "Device A", "Interface A", "A Oper", "Expected Device B", "Expected Interface B", "A Remote Host", "A Remote Port", "Detail", "Source-Ref"], "rows": [["100003", "SU1", "eth-l1", "swp3", "up", "gpu-node01", "eth0", "scout", "eth0", "CONFIRMED_HOST_MAC aa:bb:cc:dd:ee:01", "P2P!3"]]},
            {"label": "Miswired", "sheet": "Miswired_Links", "headers": ["ID", "SU/POD", "Device A", "Interface A", "A Oper", "Expected Device B", "Expected Interface B", "A Remote Host", "A Remote Port", "Detail", "Fix_Group", "Suggested_Action", "Source-Ref"], "rows": [["100004", "SU1", "eth-l1", "swp4", "up", "gpu-node02", "eth0", "wrong-host", "eth1", "Peer mismatch", "FG-1", "Swap cable", "P2P!4"]]},
            {"label": "Down", "sheet": "Down_Links", "headers": ["ID", "SU/POD", "Device A", "Interface A", "A Oper", "Expected Device B", "Expected Interface B", "Detail", "Source-Ref"], "rows": [["100005", "SU1", "eth-l1", "swp5", "down", "gpu-node03", "eth0", "CONFIRMED_DOWN", "P2P!5"]]},
            {"label": "Undefined", "sheet": "Undefined_Links", "headers": ["ID", "SU/POD", "Device A", "Interface A", "A Oper", "A Remote Host", "A Remote Port", "Detail", "Source-Ref"], "rows": [["100006", "SU1", "eth-l1", "swp6", "up", "rogue-box", "eth0", "Unplanned neighbor", "P2P!6"]]},
        ],
    }
    eth_val_b, _ = dbs.build_validation_domain_bundle_v1(
        "eth_val", eth_topo, project=project, scope=scope, network="eth",
        row_env_fn=PAGE_MOD.topology_row_environment, row_sort_key_fn=PAGE_MOD.air_first_row_key, ascii_fn=PAGE_MOD._ascii_ui,
    )
    ib_topo = {
        "path": "ib.xlsx", "source": "ib.xlsx", "generated": "2026-12-25 01:00", "result": "FAIL",
        "counts": {"Matching": 1, "Loose_Matching": 1, "Miswired": 1, "Down": 0, "Undefined": 0},
        "sections": [
            {"label": "Matching", "sheet": "Matching_Links", "headers": ["ID", "SU/POD", "SrcDevice", "SrcPort", "DstDevice", "DstPort", "Source-Ref"], "rows": [["200001", "SU1", "ib-s1", "sw1p1", "ib-l1", "sw1p1", "IB!1"]]},
            {"label": "Loose_Matching", "sheet": "Loose_Matching_Links", "headers": ["ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort", "Actual_DstDevice", "Actual_DstPort", "Detail", "Source-Ref"], "rows": [["200002", "SU1", "ib-l1", "sw1p2", "gpu-ib01", "mlx5_0", "scout", "1", "PortGUID 0x0002c90300aabb01", "IB!2"]]},
            {"label": "Miswired", "sheet": "Miswired_Links", "headers": ["ID", "SU/POD", "SrcDevice", "SrcPort", "Expected_DstDevice", "Expected_DstPort", "Actual_DstDevice", "Actual_DstPort", "Detail", "Source-Ref"], "rows": [["200003", "SU1", "ib-l1", "sw1p3", "gpu-ib02", "mlx5_0", "gpu-ib09", "mlx5_1", "Wrong HCA", "IB!3"]]},
        ],
    }
    ib_val_b, _ = dbs.build_validation_domain_bundle_v1(
        "ib_val", ib_topo, project=project, scope=scope, network="ib",
        row_env_fn=PAGE_MOD.topology_row_environment, row_sort_key_fn=PAGE_MOD.air_first_row_key, ascii_fn=PAGE_MOD._ascii_ui,
    )
    dr_sw = hc.rollup_device_health(
        hostname="oob-sw01", disposition="ok", dev_qual_bits=0, link_applicable=False,
        online=True, raw_health="Not OK", upgrade_needed=False, unhealthy_ports=0,
    )
    sw_b, _ = dbs.build_switch_status_domain_bundle_v1(
        [["Production", "ETH", "OOB", "oob-sw01", "SN1", "SN2201", "5.9", "Not OK"]],
        ["Environment", "Network", "Role", "Hostname", "SN", "Model", "OS", "Health"],
        [dr_sw], project=project, scope=scope,
    )
    ztp_b, _ = dbs.build_ztp_domain_bundle_v1(
        {"available": True, "counts": {"failed": 1, "success": 1}, "devices": [
            {"hostname": "oob-sw01", "type": "eth", "ip": "10.0.0.11", "mac": "aa:bb:cc:00:00:01", "overall": "failed", "progress": {"percent": 40}},
            {"hostname": "oob-sw02", "type": "eth", "ip": "10.0.0.12", "mac": "aa:bb:cc:00:00:02", "overall": "success", "progress": {"percent": 100}},
        ]},
        project=project, scope=scope,
    )
    bu_b, _ = dbs.build_bringup_domain_bundle_v1({"available": True, "families": {}}, project=project, scope=scope)
    topo_b, _ = dbs.build_topology_diagram_domain_bundle_v1(
        {"path": "eth.html", "href": "99-output-p2p/eth.html", "source": "eth.html"},
        {"path": None, "href": "", "source": "(No Data)"},
        project=project, scope=scope, anomaly_nodes=["eth-l1"], unverified_nodes=["prod-missing-sw99"], healthy_nodes_count=4,
    )

    bundles = {
        "ztp": ztp_b, "bringup": bu_b, "switch_status": sw_b,
        "spx": spx_b, "ibl": ibl_b, "nvl": nvl_b,
        "spx_link": _build_40col_link_bundle(6, domain="spx_link", project=project, scope=scope),
        "spx_val": dbs.build_validation_domain_bundle_v1(
            "spx_val", {}, project=project, scope=scope, network="spx",
            row_env_fn=PAGE_MOD.topology_row_environment, row_sort_key_fn=PAGE_MOD.air_first_row_key,
            ascii_fn=PAGE_MOD._ascii_ui)[0],
        "eth_val": eth_val_b, "ib_val": ib_val_b, "topology": topo_b,
    }
    bins: dict[str, bytes] = {}
    shas: dict[str, str] = {}
    script_tags: dict[str, str] = {}
    domains_summary: dict[str, dict[str, object]] = {}
    for dom, b_obj in bundles.items():
        raw_b, sha = dbs.canonicalize_domain_bundle(b_obj)
        mdb1_bytes = dbs.encode_mdb1_bundle(raw_b)
        bins[dom] = mdb1_bytes
        shas[dom] = sha
        b64 = base64.b64encode(mdb1_bytes).decode("ascii")
        script_tags[dom] = (
            f'<script type="application/x-mdb1-base64" id="bundle-{dom}" '
            f'data-encoding="mdb1-deflate-raw-base64" data-content-sha256="{sha}">{b64}</script>'
        )
        domains_summary[dom] = {
            "state": "ready",
            "content_sha256": sha,
            "bundle": f"data/{dom}-{sha[:16]}.bin",
            "observed_at": "2026-12-25 01:00:00",
            "bound_seq": {dep: 1 for dep in dbs.DOMAIN_SOURCE_DEPENDENCIES[dom]},
            "effective_observed_seq": {dep: 1 for dep in dbs.DOMAIN_SOURCE_DEPENDENCIES[dom]},
            "sync_pending": False,
            "attention": 1,
            "unverified": 1 if dom == "nvl" else 0,
            "good": 1,
            **({"loose": 1} if dom in {"eth_val", "ib_val"} else {}),
        }

    summary_doc = {
        "schema_version": 1,
        "state": "active",
        "project": project,
        "scope": scope,
        "activation_epoch": epoch,
        "bundle_generation_id": f"{epoch:08d}-00000001-abcdef012345",
        "model_version": dbs.BUNDLE_MODEL_VERSION,
        "ui_version": "sha256:" + ("a" * 64),
        "content_sha256": "b" * 64,
        "published_at": "2026-12-25T01:00:00Z",
        "config_warnings": [],
        "sources": {
            "device": {"published_seq": 1, "effective_observed_seq": 1, "attempt_seq": 1, "last_attempt_at": "2026-12-25T01:00:00Z", "last_success_at": "2026-12-25T01:00:00Z", "status": "ok", "content_sha256": "1" * 64},
            "link": {"published_seq": 1, "effective_observed_seq": 1, "attempt_seq": 1, "last_attempt_at": "2026-12-25T01:00:00Z", "last_success_at": "2026-12-25T01:00:00Z", "status": "ok", "content_sha256": "2" * 64},
            "config": {"published_seq": 1, "effective_observed_seq": 1, "attempt_seq": 1, "last_attempt_at": "2026-12-25T01:00:00Z", "last_success_at": "2026-12-25T01:00:00Z", "status": "ok", "receipt_sha256": "3" * 64, "collector": "yaml-collect.py:startup.yaml"},
            "ufm_slow": {"published_seq": 1, "effective_observed_seq": 1, "attempt_seq": 1, "bound_link_seq": 1, "last_attempt_at": "2026-12-25T01:00:00Z", "last_success_at": "2026-12-25T01:00:00Z", "status": "ok", "content_sha256": "4" * 64},
        },
        "state_inputs": {
            "ztp": {"input_sha256": "5" * 64, "updated_at": "2026-12-25T01:00:00Z"},
            "bringup": {"input_sha256": "6" * 64, "updated_at": "2026-12-25T01:00:00Z"},
            "topology_plan": {"snapshot_sha256": "7" * 64, "updated_at": "2026-12-25T01:00:00Z"},
        },
        "domains": domains_summary,
    }
    summary_doc["content_sha256"] = dbs.compute_summary_content_sha256(summary_doc)

    empty_stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
    spx_ths = "".join(
        f'<th class="sc th-lm-basic" data-sort-kind="text" aria-sort="none" onclick="srt(this,{i})">{h}</th>'
        for i, h in enumerate(spx_front)
    )
    ibl_ths = "".join(
        f'<th class="sc th-lm-basic" data-sort-kind="text" aria-sort="none" onclick="srt(this,{i})">{h}</th>'
        for i, h in enumerate(ibl_b["headers"]["front_headers"])
    )
    base_html = PAGE_MOD.build_html(
        {}, "prod", 1, "", "", 0, {}, [],
        f"<tr>{spx_ths}</tr>", "", empty_stats, None, 1,
        f"<tr>{ibl_ths}</tr>", "", empty_stats, None, 1,
        "", "", 0, [],
        f"<tr>{ibl_ths}</tr>", "", empty_stats, None, 1,
        eth_topo, ib_topo,
        {"path": "eth.html", "href": "99-output-p2p/eth.html", "source": "eth.html", "modified": "2026-12-25 01:00"},
        {},
        {"available": True, "project": project, "counts": {"failed": 1, "success": 1}, "environment_updates": {}, "devices": []},
    )
    injected_html = dbs.inject_bundles_into_shell_html(base_html, summary_doc, script_tags)
    return bundles, bins, shas, summary_doc, injected_html


def _node_dom_prelude() -> str:
    """Minimal deterministic DOM + Web API harness to execute the full rendered `monitor_app.js` in Node."""
    return r"""
function makeClassList(initial = []) {
  const set = new Set(initial.filter(Boolean));
  return {
    add: (...xs) => xs.forEach(x => x && set.add(x)),
    remove: (...xs) => xs.forEach(x => set.delete(x)),
    contains: x => set.has(x),
    toggle: (x, force) => {
      const on = force === undefined ? !set.has(x) : Boolean(force);
      if (on) set.add(x); else set.delete(x);
      return on;
    },
    toString: () => Array.from(set).join(' '),
    [Symbol.iterator]: () => set[Symbol.iterator](),
  };
}

class MiniElement {
  constructor(tag, id = '', classes = [], attrs = {}) {
    this.tagName = String(tag || 'DIV').toUpperCase();
    this.nodeType = 1;
    this.id = id || '';
    this.classList = makeClassList(classes);
    this.dataset = {};
    this.attributes = {};
    this.style = { removeProperty: k => { delete this.style[k]; } };
    this.children = [];
    this.parentNode = null;
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.open = false;
    this.hidden = false;
    this.title = '';
    this.scrollTop = 0;
    this.clientHeight = 720;
    this._text = '';
    this._html = '';
    this._listeners = {};
    for (const [k, v] of Object.entries(attrs)) this.setAttribute(k, v);
    if (this.id) byId.set(this.id, this);
  }
  get parentElement() { return this.parentNode; }
  get firstChild() { return this.children[0] || null; }
  get previousElementSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx > 0 ? this.parentNode.children[idx - 1] : null;
  }
  get nextElementSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx >= 0 && idx + 1 < this.parentNode.children.length ? this.parentNode.children[idx + 1] : null;
  }
  get cells() { return this.children.filter(c => c.tagName === 'TD' || c.tagName === 'TH'); }
  get rows() {
    if (this.tagName === 'TABLE') {
      const out = [];
      this.children.forEach(c => {
        if (c.tagName === 'THEAD' || c.tagName === 'TBODY') out.push(...c.rows);
        else if (c.tagName === 'TR') out.push(c);
      });
      return out;
    }
    return this.children.filter(c => c.tagName === 'TR');
  }
  get tHead() { return this.children.find(c => c.tagName === 'THEAD') || null; }
  get tBodies() { return this.children.filter(c => c.tagName === 'TBODY'); }
  get className() { return this.classList.toString(); }
  set className(v) { this.classList = makeClassList(String(v || '').split(/\s+/)); }
  get textContent() {
    if (this.children.length) return this.children.map(c => c.textContent).join('');
    return this._text;
  }
  set textContent(v) {
    this.children.forEach(c => { c.parentNode = null; });
    this.children = [];
    this._text = String(v ?? '');
    this._html = this._text;
  }
  get innerHTML() { return this._html; }
  set innerHTML(htmlStr) {
    this.children.forEach(c => { c.parentNode = null; });
    this.children = [];
    const s = String(htmlStr ?? '');
    this._html = s;
    this._text = s.replace(/<[^>]*>/g, '');
    if (!s.trim()) return;
    // Parse lightweight `<tr>` / `<td>` / `<th>` / `<button>` / `<span>` structures for accurate `td` counts!
    if (this.tagName === 'TBODY' || this.tagName === 'THEAD' || this.tagName === 'TR') {
      const rowRe = /<tr\b([^>]*)>([\s\S]*?)<\/tr>/gi;
      let rm;
      if (this.tagName !== 'TR' && /<tr\b/i.test(s)) {
        while ((rm = rowRe.exec(s)) !== null) {
          const tr = _elFromAttrs('TR', rm[1]);
          _populateCellsIntoRow(tr, rm[2]);
          this.appendChild(tr);
        }
        return;
      }
      if (this.tagName === 'TR') {
        _populateCellsIntoRow(this, s);
        return;
      }
    }
    // v26 filter notices contain sibling span text and an actionable button.
    if (this.tagName === 'DIV' && s.startsWith('<span>')) {
      const span = new MiniElement('SPAN');
      span.textContent = s.slice(6, s.indexOf('</span>'));
      this.appendChild(span);
    }
    const btnRe = /<button\b([^>]*)>([\s\S]*?)<\/button>/gi;
    let bm;
    while ((bm = btnRe.exec(s)) !== null) {
      const b = _elFromAttrs('BUTTON', bm[1]);
      b._text = bm[2].replace(/<[^>]*>/g, '');
      if (b.attributes.onclick === 'toggleSwitchCheck(this)') {
        b.onclick = () => global.toggleSwitchCheck(b);
      }
      this.appendChild(b);
    }
  }
  setAttribute(k, v) {
    const val = String(v);
    this.attributes[k] = val;
    if (k === 'id') { this.id = val; if (val) byId.set(val, this); }
    else if (k === 'class') { this.className = val; }
    else if (k === 'title') { this.title = val; }
    else if (k === 'open') { this.open = true; }
    else if (k === 'disabled') { this.disabled = true; }
    else if (k === 'checked') { this.checked = true; }
    else if (k === 'value') { this.value = val; }
    else if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = val;
    }
  }
  getAttribute(k) {
    if (k === 'id') return this.id || null;
    if (k === 'class') return this.className || null;
    if (k === 'title') return this.title || null;
    if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      if (camel in this.dataset) return this.dataset[camel];
    }
    return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
  }
  removeAttribute(k) {
    delete this.attributes[k];
    if (k === 'open') this.open = false;
    if (k === 'disabled') this.disabled = false;
    if (k === 'title') this.title = '';
    if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      delete this.dataset[camel];
    }
  }
  appendChild(child) {
    if (!child) return child;
    if (child.tagName === 'FRAGMENT') {
      child.children.slice().forEach(c => this.appendChild(c));
      child.children = [];
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.children.push(child);
    if (child.id) byId.set(child.id, child);
    return child;
  }
  append(...nodes) { nodes.forEach(n => { if (typeof n === 'object') this.appendChild(n); }); }
  removeChild(child) {
    const i = this.children.indexOf(child);
    if (i >= 0) { this.children.splice(i, 1); child.parentNode = null; }
    return child;
  }
  replaceChildren(...nodes) {
    this.children.forEach(c => { c.parentNode = null; });
    this.children = [];
    this._text = '';
    this._html = '';
    nodes.forEach(n => this.appendChild(n));
  }
  addEventListener(ev, fn) { (this._listeners[ev] ||= []).push(fn); }
  removeEventListener(ev, fn) {
    if (this._listeners[ev]) this._listeners[ev] = this._listeners[ev].filter(f => f !== fn);
  }
  dispatchEvent(evObj) {
    const type = typeof evObj === 'string' ? evObj : evObj.type;
    const e = typeof evObj === 'string' ? { type, target: this, currentTarget: this, preventDefault() {}, stopPropagation() {} } : { target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...evObj };
    (this._listeners[type] || []).slice().forEach(fn => fn(e));
  }
  click() {
    if (this.disabled) return;
    if (this.tagName === 'INPUT' && this.attributes.type === 'checkbox') this.checked = !this.checked;
    this.dispatchEvent('click');
    if (typeof this.onclick === 'function') this.onclick({ target: this, currentTarget: this, preventDefault() {}, stopPropagation() {} });
  }
  focus() { document.activeElement = this; }
  showModal() { this.open = true; }
  close() { this.open = false; this.dispatchEvent('close'); }
  getBoundingClientRect() { return { width: 120, height: 28, left: 0, top: 0 }; }
  matches(sel) { return _matchesSelectorChain(this, sel); }
  closest(sel) {
    let cur = this;
    while (cur) { if (cur.matches && cur.matches(sel)) return cur; cur = cur.parentNode; }
    return null;
  }
  querySelectorAll(sel) {
    const out = [];
    const scopeSel = sel.startsWith(':scope > ') ? sel.slice(9).trim() : null;
    if (scopeSel) {
      this.children.forEach(c => { if (_matchesSelectorChain(c, scopeSel)) out.push(c); });
      return out;
    }
    const visit = node => {
      for (const ch of node.children) {
        if (_matchesSelectorChain(ch, sel)) out.push(ch);
        visit(ch);
      }
    };
    visit(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

function _unescapeHtml(s) {
  return String(s || '')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function _elFromAttrs(tag, rawAttrs) {
  const el = new MiniElement(tag);
  const attrRe = /([a-zA-Z0-9_:-]+)(?:="([^"]*)"|='([^']*)')?/g;
  let m;
  while ((m = attrRe.exec(rawAttrs || '')) !== null) {
    const k = m[1];
    const v = m[2] !== undefined ? _unescapeHtml(m[2]) : (m[3] !== undefined ? _unescapeHtml(m[3]) : '');
    el.setAttribute(k, v);
  }
  return el;
}

function _populateCellsIntoRow(tr, inner) {
  const cellRe = /<(td|th)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  let cm;
  while ((cm = cellRe.exec(inner || '')) !== null) {
    const cell = _elFromAttrs(cm[1].toUpperCase(), cm[2]);
    cell._html = cm[3];
    cell._text = _unescapeHtml(cm[3].replace(/<[^>]*>/g, ''));
    if (/<button\b/i.test(cm[3])) {
      // v26 filter notices contain sibling span text and an actionable button.
    if (this.tagName === 'DIV' && s.startsWith('<span>')) {
      const span = new MiniElement('SPAN');
      span.textContent = s.slice(6, s.indexOf('</span>'));
      this.appendChild(span);
    }
    const btnRe = /<button\b([^>]*)>([\s\S]*?)<\/button>/gi;
      let bm;
      while ((bm = btnRe.exec(cm[3])) !== null) {
        const b = _elFromAttrs('BUTTON', bm[1]);
        b._text = _unescapeHtml(bm[2].replace(/<[^>]*>/g, ''));
        if (b.attributes.onclick === 'selectGroupButton(this)') {
          b.onclick = () => global.selectGroupButton(b);
        }
        cell.appendChild(b);
      }
    }
    tr.appendChild(cell);
  }
}

function _matchesSingleSimple(el, token) {
  if (!token || token === '*') return true;
  let rem = token;
  // Handle :not(...)
  const notParts = [];
  rem = rem.replace(/:not\(([^)]+)\)/g, (_, inner) => { notParts.push(inner); return ''; });
  if (notParts.some(np => _matchesSingleSimple(el, np))) return false;
  rem = rem.replace(/:first-child/g, () => (el.parentNode && el.parentNode.children[0] === el ? '' : '__FAIL__'));
  rem = rem.replace(/:last-child/g, () => (el.parentNode && el.parentNode.children[el.parentNode.children.length - 1] === el ? '' : '__FAIL__'));
  if (rem.includes('__FAIL__')) return false;

  const attrMatches = [];
  rem = rem.replace(/\[([a-zA-Z0-9_:-]+)(?:="([^"]*)")?\]/g, (_, k, v) => {
    attrMatches.push([k, v]);
    return '';
  });
  for (const [ak, av] of attrMatches) {
    const got = el.getAttribute(ak);
    if (got === null) return false;
    if (av !== undefined && got !== av) return false;
  }
  const idMatch = rem.match(/#([a-zA-Z0-9_-]+)/);
  if (idMatch && el.id !== idMatch[1]) return false;
  rem = rem.replace(/#[a-zA-Z0-9_-]+/g, '');

  const clsMatches = rem.match(/\.[a-zA-Z0-9_-]+/g) || [];
  for (const cm of clsMatches) {
    if (!el.classList.contains(cm.slice(1))) return false;
  }
  rem = rem.replace(/\.[a-zA-Z0-9_-]+/g, '').trim();
  if (rem && el.tagName !== rem.toUpperCase()) return false;
  return true;
}

function _matchesSelectorChain(el, selectorList) {
  const groups = String(selectorList).split(',').map(s => s.trim()).filter(Boolean);
  return groups.some(grp => {
    const tokens = grp.replace(/\s*>\s*/g, ' > ').trim().split(/\s+/);
    let cur = el;
    let idx = tokens.length - 1;
    if (!_matchesSingleSimple(cur, tokens[idx])) return false;
    idx--;
    while (idx >= 0) {
      if (tokens[idx] === '>') {
        idx--;
        cur = cur.parentNode;
        if (!cur || !_matchesSingleSimple(cur, tokens[idx])) return false;
        idx--;
      } else {
        const want = tokens[idx];
        cur = cur.parentNode;
        while (cur && !_matchesSingleSimple(cur, want)) cur = cur.parentNode;
        if (!cur) return false;
        idx--;
      }
    }
    return true;
  });
}

const byId = new Map();
const localMap = new Map();
const sessionMap = new Map();
const downloadedBlobs = [];
let reloadCount = 0;

const docRoot = new MiniElement('HTML');
const headEl = new MiniElement('HEAD');
const bodyEl = new MiniElement('BODY');
docRoot.appendChild(headEl);
docRoot.appendChild(bodyEl);

global.NodeFilter = { SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2 };
global.CSS = { escape: s => String(s) };
global.Blob = class FakeBlob {
  constructor(parts, opts = {}) {
    this.textContent = (parts || []).map(p => typeof p === 'string' ? p : new TextDecoder().decode(p)).join('');
    this.type = opts.type || '';
  }
};
global.URL.createObjectURL = blob => {
  downloadedBlobs.push(blob);
  return 'blob:test-' + downloadedBlobs.length;
};
global.URL.revokeObjectURL = () => {};

const makeStorage = store => ({
  getItem: k => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => { store.set(String(k), String(v)); },
  removeItem: k => { store.delete(String(k)); },
  clear: () => { store.clear(); },
  keys: () => Array.from(store.keys()),
});

global.localStorage = makeStorage(localMap);
global.sessionStorage = makeStorage(sessionMap);

global.document = {
  body: bodyEl,
  head: headEl,
  documentElement: docRoot,
  activeElement: null,
  getElementById: id => byId.get(id) || null,
  createElement: tag => new MiniElement(tag),
  createDocumentFragment: () => new MiniElement('FRAGMENT'),
  createTreeWalker: () => ({ nextNode: () => null, currentNode: null }),
  querySelectorAll: sel => docRoot.querySelectorAll(sel),
  querySelector: sel => docRoot.querySelector(sel),
  addEventListener: (ev, fn) => docRoot.addEventListener(ev, fn),
};

global.window = global;
global.window.location = {
  protocol: 'http:',
  hostname: '192.0.2.10',
  pathname: '/monitor/monitor.html',
  search: '',
  hash: '#spx',
  href: 'http://192.0.2.10/monitor/monitor.html#spx',
  reload: () => { reloadCount += 1; },
};
global.window.history = {
  replaceState: (_s, _t, url) => {
    const hIdx = String(url).indexOf('#');
    global.window.location.hash = hIdx >= 0 ? String(url).slice(hIdx) : '';
  },
};
global.window.setTimeout = () => 1;
global.window.clearTimeout = () => {};
global.window.setInterval = () => 2;
global.window.clearInterval = () => {};
global.window.requestAnimationFrame = fn => { fn(); return 1; };
global.window.alert = msg => { global._lastAlert = String(msg); };
global.window.confirm = () => true;

function mountRenderedHtmlSkeleton(htmlText) {
  const metaMatch = htmlText.match(/<meta\s+name="monitor-bundle-generation"\s+content="([^"]*)"/);
  if (metaMatch) {
    headEl.appendChild(new MiniElement('META', '', [], { name: 'monitor-bundle-generation', content: metaMatch[1] }));
  }
  const topbar = new MiniElement('DIV', 'topbar');
  topbar.appendChild(new MiniElement('H1'));
  topbar.appendChild(new MiniElement('SPAN', 'monitor-generated', ['meta']));
  topbar.appendChild(new MiniElement('SPAN', 'monitor-refresh-banner', ['monitor-refresh-banner', 'hidden']));
  bodyEl.appendChild(topbar);

  const tabs = new MiniElement('DIV', 'tabs');
  ['ztp','eth','etop','spx','spx_val','spx_link','itop','ibl','nvl','p2p','air'].forEach(t => {
    const b = new MiniElement('BUTTON', '', ['tab'], { 'data-tab': t });
    b.onclick = () => global.switchTab(t);
    tabs.appendChild(b);
  });
  bodyEl.appendChild(tabs);

  // Panel ETH (Switch Status + Auto dialog + YAML backup dialog)
  const pEth = new MiniElement('DIV', 'panel-eth', ['panel']);
  const ethTb = new MiniElement('DIV', 'eth-toolbar');
  ethTb.appendChild(new MiniElement('BUTTON', 'switch-collect-button'));
  ethTb.appendChild(new MiniElement('SPAN', 'switch-collect-state'));
  ethTb.appendChild(new MiniElement('BUTTON', 'yaml-backup-button'));
  ethTb.appendChild(new MiniElement('SPAN', 'yaml-backup-state'));
  ethTb.appendChild(new MiniElement('BUTTON', 'auto-schedule-button'));
  ethTb.appendChild(new MiniElement('SPAN', 'auto-schedule-state'));
  const btnPie = new MiniElement('BUTTON', 'btn-pie', ['vtbtn', 'active']);
  btnPie.onclick = () => global.setView('pie');
  const btnList = new MiniElement('BUTTON', 'btn-list', ['vtbtn']);
  btnList.onclick = () => global.setView('list');
  ethTb.appendChild(btnPie);
  ethTb.appendChild(btnList);
  pEth.appendChild(ethTb);
  pEth.appendChild(new MiniElement('DIV', 'pie-view'));
  const lv = new MiniElement('DIV', 'list-view');
  const swCtrls = new MiniElement('DIV', 'switch-list-controls');
  swCtrls.appendChild(new MiniElement('INPUT', 'eth-search'));
  const swClr = new MiniElement('BUTTON', 'switch-clear');
  swClr.onclick = () => global.clearSwitchFilters();
  swCtrls.appendChild(swClr);
  lv.appendChild(swCtrls);
  lv.appendChild(new MiniElement('DIV', 'switch-pie-tag'));
  const lstTbl = new MiniElement('TABLE', '', ['lst-tbl']);
  const lstBody = new MiniElement('TBODY', 'lst-body');
  const lstMatch = htmlText.match(/<tbody id="lst-body">([\s\S]*?)<\/tbody>/);
  if (lstMatch && lstMatch[1].trim()) {
    lstBody.innerHTML = lstMatch[1];
  }
  lstTbl.appendChild(lstBody);
  lv.appendChild(lstTbl);
  pEth.appendChild(lv);

  for (const id of ['switch-task-progress','backup-task-progress']) {
    if (htmlText.includes('id="'+id+'"')) pEth.appendChild(new MiniElement('DETAILS',id));
  }
  const ybDlg = new MiniElement('DIALOG', 'yaml-backup-dialog', ['yaml-backup-dialog']);
  ybDlg.appendChild(new MiniElement('STRONG', 'yaml-backup-dialog-title'));
  ['yaml-backup-password', 'yaml-backup-pw-eth', 'yaml-backup-pw-spx', 'yaml-backup-pw-ib', 'yaml-backup-pw-nvl'].forEach(id => {
    ybDlg.appendChild(new MiniElement('INPUT', id, [], { type: 'password', maxlength: '256' }));
  });
  pEth.appendChild(ybDlg);

  const autoDlg = new MiniElement('DIALOG', 'auto-schedule-dialog', ['auto-schedule-dialog']);
  autoDlg.appendChild(new MiniElement('DIV', 'auto-schedule-migration-notices', ['hidden']));
  autoDlg.appendChild(new MiniElement('DIV', 'auto-schedule-feedback', ['hidden']));
  ['device', 'link', 'config'].forEach(cat => {
    autoDlg.appendChild(new MiniElement('INPUT', 'auto-cat-' + cat, [], { type: 'checkbox', 'data-auto-cat': cat }));
    autoDlg.appendChild(new MiniElement('INPUT', 'auto-interval-' + cat, [], {
      type: 'number',
      min: cat === 'link' ? '20' : '1',
      max: cat === 'link' ? '360' : '24',
      value: cat === 'link' ? '30' : (cat === 'config' ? '12' : '1'),
    }));
    autoDlg.appendChild(new MiniElement('SPAN', 'auto-status-' + cat));
  });
  const autoDetails = new MiniElement('DETAILS', 'auto-config-passwords-details', ['yaml-backup-adv']);
  ['eth', 'spx', 'ib', 'nvl'].forEach(plat => {
    autoDetails.appendChild(new MiniElement('INPUT', 'auto-pw-' + plat, [], { type: 'password', maxlength: '256' }));
    autoDetails.appendChild(new MiniElement('SPAN', 'auto-cred-status-' + plat));
  });
  autoDlg.appendChild(autoDetails);
  autoDlg.appendChild(new MiniElement('BUTTON', 'auto-cancel-btn', [], { type: 'button' }));
  autoDlg.appendChild(new MiniElement('BUTTON', 'auto-clear-pw-btn', [], { type: 'button' }));
  autoDlg.appendChild(new MiniElement('BUTTON', 'auto-stop-btn', [], { type: 'button' }));
  autoDlg.appendChild(new MiniElement('BUTTON', 'auto-apply-btn', [], { type: 'submit' }));
  pEth.appendChild(autoDlg);
  bodyEl.appendChild(pEth);

  // Panels SPX / IBL / NVL
  ['spx', 'spx_link', 'ibl', 'nvl'].forEach(pfx => {
    const p = new MiniElement('DIV', 'panel-' + pfx, ['panel']);
    const top = new MiniElement('DIV', pfx + '-topbar', ['link-topbar']);
    const meta = new MiniElement('SPAN', '', ['link-meta']);
    meta._text = 'Latest Snapshot: 2026-12-25 01:00';
    top.appendChild(meta);
    p.appendChild(top);
    const tb = new MiniElement('DIV', pfx + '-toolbar', ['link-toolbar']);
    tb.appendChild(new MiniElement('INPUT', pfx + '-search', ['link-search']));
    const sel = new MiniElement('SELECT', pfx + '-show-sel');
    sel.value = 'problems';
    tb.appendChild(sel);
    tb.appendChild(new MiniElement('BUTTON', pfx + '-good-dev-btn', ['good-dev-btn'], { 'data-good-count': '0' }));
    ['down', 'ber', 'signal', 'flap', 'temp', 'unhealthy'].forEach(k => {
      tb.appendChild(new MiniElement('BUTTON', pfx + '-prob-' + k, ['down-btn', 'prob-btn', 'active'], { 'data-prob': k }));
    });
    tb.appendChild(new MiniElement('BUTTON', pfx + '-unused-btn', ['unused-btn']));
    tb.appendChild(new MiniElement('BUTTON', pfx + '-collapse-dev-btn', ['link-collapse-btn']));
    tb.appendChild(new MiniElement('SPAN', pfx + '-snap-note', ['link-snap-note']));
    tb.appendChild(new MiniElement('SPAN', pfx + '-row-info', ['row-info']));
    p.appendChild(tb);
    const wrap = new MiniElement('DIV', pfx + '-wrap', ['link-wrap']);
    const tbl = new MiniElement('TABLE', pfx + '-tbl', ['link-tbl']);
    const thead = new MiniElement('THEAD');
    const thMatch = htmlText.match(new RegExp('<table id="' + pfx + '-tbl"[^>]*>\\s*<thead>([\\s\\S]*?)<\\/thead>'));
    if (thMatch) thead.innerHTML = thMatch[1];
    tbl.appendChild(thead);
    tbl.appendChild(new MiniElement('TBODY', pfx + '-tbody'));
    wrap.appendChild(tbl);
    p.appendChild(wrap);
    bodyEl.appendChild(p);
  });

  // Panel ZTP
  const pZtp = new MiniElement('DIV', 'panel-ztp', ['panel']);
  const ztpTb = new MiniElement('DIV', '', ['ztp-toolbar']);
  ztpTb.appendChild(new MiniElement('INPUT', 'ztp-search'));
  pZtp.appendChild(ztpTb);
  pZtp.appendChild(new MiniElement('DIV', 'ztp-status-tags'));
  const ztpTbl = new MiniElement('TABLE', 'ztp-tbl', ['ztp-tbl']);
  const ztpThead = new MiniElement('THEAD');
  const ztpTr = new MiniElement('TR');
  for (let c = 0; c < 18; c++) {
    const th = new MiniElement('TH', '', c < 17 ? ['ztp-sortable'] : [], c < 17 ? { 'data-sort-kind': c === 2 ? 'ip' : (c === 16 ? 'status' : 'text'), onclick: `sortZtpStatus(${c},'${c === 2 ? 'ip' : (c === 16 ? 'status' : 'text')}')` } : {});
    ztpTr.appendChild(th);
  }
  ztpThead.appendChild(ztpTr);
  ztpTbl.appendChild(ztpThead);
  ztpTbl.appendChild(new MiniElement('TBODY', 'ztp-tbody'));
  pZtp.appendChild(ztpTbl);
  bodyEl.appendChild(pZtp);

  // Panels ETOP / ITOP
  [['etop', 'eth_val', 'eth'], ['spx_val', 'spx_val', 'spx'], ['itop', 'ib_val', 'ib']].forEach(([pname, bdom, net]) => {
    const p = new MiniElement('DIV', 'panel-' + pname, ['panel', 'topo-panel']);
    const pfx = pname + '-topo';
    const sum = new MiniElement('DIV', '', ['topo-summary']);
    for (const key of ['report','generated','collection','downloads']) {
      sum.appendChild(new MiniElement('SPAN', pname+'-'+key));
    }
    sum.appendChild(new MiniElement('SPAN', '', ['topo-count', 'topo-matching'], { 'data-total': 'matching' }));
    sum.appendChild(new MiniElement('SPAN', '', ['topo-count', 'topo-loose-chip'], { 'data-total': 'loose_matching' }));
    p.appendChild(sum);
    const tb = new MiniElement('DIV', '', ['topo-toolbar']);
    const sm = new MiniElement('SELECT', pfx + '-search-mode'); sm.value = 'contains'; tb.appendChild(sm);
    tb.appendChild(new MiniElement('INPUT', pfx + '-search', ['link-search']));
    const catSel = new MiniElement('SELECT', pfx + '-category'); catSel.value = 'all'; tb.appendChild(catSel);
    const stSel = new MiniElement('SELECT', pfx + '-status'); stSel.value = 'all'; tb.appendChild(stSel);
    tb.appendChild(new MiniElement('BUTTON', pfx + '-clear', ['topo-clear-btn']));
    tb.appendChild(new MiniElement('SPAN', pfx + '-row-info', ['row-info']));
    p.appendChild(tb);
    const content = new MiniElement('DIV', '', ['topo-content']);
    const sec = new MiniElement('SECTION', '', ['topo-section', 'topo-unified-section'], { 'data-environment': 'production', 'data-unified-table': '1' });
    const wrap = new MiniElement('DIV', '', ['topo-table-wrap']);
    const tbl = new MiniElement('TABLE', '', ['topo-tbl'], { 'data-network': net });
    tbl.appendChild(new MiniElement('THEAD'));
    tbl.appendChild(new MiniElement('TBODY', '', [], { 'data-bundle-domain': bdom, 'data-environment': 'production' }));
    wrap.appendChild(tbl);
    sec.appendChild(wrap);
    content.appendChild(sec);
    p.appendChild(content);
    bodyEl.appendChild(p);
  });

  // Panels P2P / AIR
  ['p2p', 'air'].forEach(d => {
    const p = new MiniElement('DIV', 'panel-' + d, ['panel', 'p2p-panel']);
    p.appendChild(new MiniElement('DIV', '', ['p2p-frame-wrap']));
    bodyEl.appendChild(p);
  });

  // Mount embedded summary manifest & bundle-<dom> <script> tags
  const sumMatch = htmlText.match(/<script type="application\/json" id="monitor-summary-manifest">([\s\S]*?)<\/script>/);
  if (sumMatch) {
    const sEl = new MiniElement('SCRIPT', 'monitor-summary-manifest', [], { type: 'application/json' });
    sEl._text = sumMatch[1].replace(/<\\\//g, '</');
    bodyEl.appendChild(sEl);
  }
  const bundleRe = /<script type="application\/x-mdb1-base64" id="(bundle-[a-z0-9_]+)" data-encoding="mdb1-deflate-raw-base64" data-content-sha256="([0-9a-f]{64})">([^<]*)<\/script>/g;
  let bm;
  while ((bm = bundleRe.exec(htmlText)) !== null) {
    const bEl = new MiniElement('SCRIPT', bm[1], [], {
      type: 'application/x-mdb1-base64',
      'data-encoding': 'mdb1-deflate-raw-base64',
      'data-content-sha256': bm[2],
    });
    bEl._text = bm[3];
    bodyEl.appendChild(bEl);
  }
}
"""


def _run_node_json(script_body: str, *, timeout: int = 30) -> dict[str, object]:
    proc = subprocess.run(
        [NODE_BIN, "-"],
        input=script_body,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Node execution failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        raise AssertionError(f"Node returned empty stdout; stderr:\n{proc.stderr}")
    return json.loads(lines[-1])


class TemplateSyntaxPlaceholderAndPaletteTests(unittest.TestCase):
    def test_exact_four_templates_zero_unreplaced_placeholders_and_node_check(self) -> None:
        files = sorted(p.name for p in TEMPLATES_DIR.iterdir() if p.is_file())
        self.assertEqual(
            ["monitor_app.js", "monitor_shell.html", "monitor_styles.css", "topology_viewer.html"],
            files,
        )
        _bundles, _bins, _shas, _sum, rendered_html = _build_full_9domain_artifacts()
        self.assertEqual([], re.findall(r"\{\{[A-Z0-9_]+\}\}", rendered_html))
        self.assertEqual([], re.findall(r"__(?:TPL|SWITCH|MONITOR|BRINGUP)_[A-Z0-9_]+__", rendered_html))

        app_script = _extract_last_script(rendered_html)
        proc_app = subprocess.run(
            [NODE_BIN, "--check"],
            input=app_script,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, proc_app.returncode, proc_app.stderr)

        topo_html = DOT_MOD.build_html(
            Path("demo.dot"),
            [{"id": "leaf01", "label": "leaf01"}, {"id": "spine01", "label": "spine01"}],
            [{
                "id": "link-1", "source": "leaf01", "target": "spine01", "count": 1,
                "is_eth0": False, "is_bmc": False, "is_management": False,
                "source_label": "swp1", "target_label": "swp1",
                "links": [{"source_port": "swp1", "target_port": "swp1"}],
            }],
        )
        topo_script = _extract_last_script(topo_html)
        proc_topo = subprocess.run(
            [NODE_BIN, "--check"],
            input=topo_script,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, proc_topo.returncode, proc_topo.stderr)
        self.assertIn("applyMonitorTopologyAnomalies", topo_html)
        self.assertNotRegex(topo_html, r"https?://(?!www\.w3\.org/2000/svg)")

    def test_six_group_semantic_header_palette_scoped_strictly_to_headers(self) -> None:
        css_text = (TEMPLATES_DIR / "monitor_styles.css").read_text(encoding="utf-8")
        for var_name in (
            "--th-g1-identity",
            "--th-g2-peer",
            "--th-g3-health",
            "--th-g4-resource",
            "--th-g5-congestion",
            "--th-g6-temporal",
        ):
            self.assertIn(var_name, css_text)
        # Ensure `--th-g1..g6` variables are NEVER applied to `tbody` or `td` selectors:
        for rule_match in re.finditer(r"([^{}]+)\{([^{}]*var\(--th-g[1-6]-[^{}]*)\}", css_text):
            selector_group = rule_match.group(1).strip()
            for sel in selector_group.split(","):
                s = sel.strip()
                self.assertNotIn("tbody", s.lower(), f"palette leaked into tbody: {s}")
                self.assertTrue(
                    "th" in s.lower(),
                    f"--th-g* rule must target header `th`, got selector: {s}",
                )
        # Light-blue category bar `tr.lst-cat` and left-striped `tr.grp`:
        self.assertIn("#dbeafe", css_text)
        self.assertIn("tr.grp", css_text)
        self.assertIn(".topo-loose-chip", css_text)


class DeflateRawDualDecoderAndFirstPaintTests(unittest.TestCase):
    def test_inflate_raw_stored_fixed_dynamic_parity_and_mdb1_fail_closed(self) -> None:
        _bundles, _bins, _shas, _sum, rendered_html = _build_full_9domain_artifacts()
        app_script = _extract_last_script(rendered_html)

        sample_bundle = _build_40col_link_bundle(65, domain="spx")
        stored_mdb1, stored_sha, stored_raw = _pack_custom_mdb1(sample_bundle, mode="stored")
        fixed_mdb1, fixed_sha, fixed_raw = _pack_custom_mdb1(sample_bundle, mode="fixed")
        dyn_mdb1, dyn_sha, dyn_raw = _pack_custom_mdb1(sample_bundle, mode="dynamic")
        assert stored_raw == fixed_raw == dyn_raw

        # Build corrupt streams for fail-closed checks:
        bad_magic = b"NOPE" + dyn_mdb1[4:]
        bad_ver = dyn_mdb1[:4] + bytes([2]) + dyn_mdb1[5:]
        bad_flags = dyn_mdb1[:5] + bytes([1]) + dyn_mdb1[6:]
        bad_res = dyn_mdb1[:6] + b"\x00\x01" + dyn_mdb1[8:]
        too_big = struct.pack(">4sBBHII", b"MDB1", 1, 0, 0, 134_217_729, 0) + dyn_mdb1[16:]
        bad_len = struct.pack(">4sBBHII", b"MDB1", 1, 0, 0, len(dyn_raw) + 5, zlib.crc32(dyn_raw) & 0xFFFFFFFF) + dyn_mdb1[16:]
        bad_crc = struct.pack(">4sBBHII", b"MDB1", 1, 0, 0, len(dyn_raw), (zlib.crc32(dyn_raw) ^ 0xFF) & 0xFFFFFFFF) + dyn_mdb1[16:]
        trailing_garbage = dyn_mdb1 + b"\x99\x88"

        driver = f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(rendered_html)};
mountRenderedHtmlSkeleton(HTML_TEXT);
global.fetch = async () => ({{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => ({{ process_alive: false }}) }});
{app_script}

(async () => {{
  const cases = {{
    stored: [Buffer.from({json.dumps(base64.b64encode(stored_mdb1).decode('ascii'))}, 'base64'), {json.dumps(stored_sha)}],
    fixed:  [Buffer.from({json.dumps(base64.b64encode(fixed_mdb1).decode('ascii'))}, 'base64'), {json.dumps(fixed_sha)}],
    dyn:    [Buffer.from({json.dumps(base64.b64encode(dyn_mdb1).decode('ascii'))}, 'base64'), {json.dumps(dyn_sha)}],
  }};
  const results = {{}};
  for (const [name, [buf, sha]] of Object.entries(cases)) {{
    const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    const rawInflated = inflateRaw(u8.subarray(16), {len(dyn_raw)});
    const syncObj = decodeMdb1BytesSync(u8, sha);
    const asyncStreamObj = await decodeMdb1Bytes(u8, sha, {{ forcePureJs: false }});
    const asyncPureObj = await decodeMdb1Bytes(u8, sha, {{ forcePureJs: true }});
    results[name] = {{
      inflatedSha: sha256HexSync(rawInflated),
      inflatedLen: rawInflated.byteLength,
      syncPorts: syncObj.ports.count,
      streamMatch: JSON.stringify(syncObj) === JSON.stringify(asyncStreamObj),
      pureMatch: JSON.stringify(syncObj) === JSON.stringify(asyncPureObj),
    }};
  }}

  const badInputs = {{
    badMagic: Buffer.from({json.dumps(base64.b64encode(bad_magic).decode('ascii'))}, 'base64'),
    badVer: Buffer.from({json.dumps(base64.b64encode(bad_ver).decode('ascii'))}, 'base64'),
    badFlags: Buffer.from({json.dumps(base64.b64encode(bad_flags).decode('ascii'))}, 'base64'),
    badRes: Buffer.from({json.dumps(base64.b64encode(bad_res).decode('ascii'))}, 'base64'),
    tooBig: Buffer.from({json.dumps(base64.b64encode(too_big).decode('ascii'))}, 'base64'),
    badLen: Buffer.from({json.dumps(base64.b64encode(bad_len).decode('ascii'))}, 'base64'),
    badCrc: Buffer.from({json.dumps(base64.b64encode(bad_crc).decode('ascii'))}, 'base64'),
    trailing: Buffer.from({json.dumps(base64.b64encode(trailing_garbage).decode('ascii'))}, 'base64'),
  }};
  const rejected = {{}};
  for (const [k, b] of Object.entries(badInputs)) {{
    const u8 = new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
    let syncThrew = false, asyncThrew = false;
    try {{ decodeMdb1BytesSync(u8, {json.dumps(dyn_sha)}); }} catch (_e) {{ syncThrew = true; }}
    try {{ await decodeMdb1Bytes(u8, {json.dumps(dyn_sha)}); }} catch (_e) {{ asyncThrew = true; }}
    rejected[k] = syncThrew && asyncThrew;
  }}
  let badShaThrew = false;
  try {{ await decodeMdb1Bytes(new Uint8Array(cases.dyn[0]), '0'.repeat(64)); }} catch (_e) {{ badShaThrew = true; }}
  rejected.badSha = badShaThrew;

  console.log(JSON.stringify({{ results, rejected }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)
        for mode in ("stored", "fixed", "dyn"):
            self.assertEqual(dyn_sha, out["results"][mode]["inflatedSha"], mode)
            self.assertEqual(len(dyn_raw), out["results"][mode]["inflatedLen"], mode)
            self.assertEqual(65, out["results"][mode]["syncPorts"], mode)
            self.assertTrue(out["results"][mode]["streamMatch"], mode)
            self.assertTrue(out["results"][mode]["pureMatch"], mode)
        for bad_key, was_rejected in out["rejected"].items():
            self.assertTrue(was_rejected, f"corrupt MDB1 case {bad_key} must fail closed")

    def test_first_paint_embedded_bundles_make_zero_bin_requests_online_and_offline(self) -> None:
        _bundles, _bins, _shas, summary_doc, rendered_html = _build_full_9domain_artifacts()
        app_script = _extract_last_script(rendered_html)

        driver = f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(rendered_html)};
const SUMMARY_DOC = {json.dumps(summary_doc)};
mountRenderedHtmlSkeleton(HTML_TEXT);

const fetchUrls = [];
global.fetch = async (url, _opts = {{}}) => {{
  const u = String(url);
  fetchUrls.push(u);
  if (u.includes('summary.json')) {{
    return {{
      ok: true, status: 200,
      headers: {{ get: k => k.toLowerCase() === 'x-authenticated-principal' ? 'nvis' : null }},
      json: async () => SUMMARY_DOC,
    }};
  }}
  if (u.endsWith('.bin')) {{
    throw new Error('Unexpected .bin fetch during first-paint: ' + u);
  }}
  return {{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => ({{ process_alive: false }}) }};
}};

{app_script}

(async () => {{
  await RefreshCoordinator.pollSummaryNow();
  for (const tab of ['ztp', 'eth', 'etop', 'spx', 'itop', 'ibl', 'nvl', 'p2p', 'air']) {{
    switchTab(tab);
    await RefreshCoordinator.ensureActiveTabHydrated();
  }}
  const binFetches = fetchUrls.filter(u => u.includes('.bin'));
  console.log(JSON.stringify({{
    binFetchCount: binFetches.length,
    decodedDomainCount: RefreshCoordinator.debugState().cachedDomains.length,
  }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        online_out = _run_node_json(driver)
        self.assertEqual(0, online_out["binFetchCount"])
        self.assertGreaterEqual(online_out["decodedDomainCount"], 6)

        # Also verify `file:` offline mode makes ZERO total HTTP fetches!
        offline_driver = f"""
{_node_dom_prelude()}
global.window.location.protocol = 'file:';
global.window.location.href = 'file:///tmp/monitor.html#nvl';
global.window.location.hash = '#nvl';
const HTML_TEXT = {json.dumps(rendered_html)};
mountRenderedHtmlSkeleton(HTML_TEXT);
const offlineFetches = [];
global.fetch = async (url) => {{ offlineFetches.push(String(url)); throw new Error('offline must not fetch: ' + url); }};
{app_script}
(async () => {{
  for (const tab of ['ztp', 'eth', 'etop', 'spx', 'itop', 'ibl', 'nvl', 'p2p', 'air']) {{
    switchTab(tab);
    await RefreshCoordinator.ensureActiveTabHydrated();
  }}
  console.log(JSON.stringify({{
    totalFetches: offlineFetches.length,
    offlineBadgePresent: Boolean(document.getElementById('monitor-offline-badge')),
  }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        off_out = _run_node_json(offline_driver)
        self.assertEqual(0, off_out["totalFetches"])
        self.assertTrue(off_out["offlineBadgePresent"])


class RemainingBudgetVirtualViewportAndExportTests(unittest.TestCase):
    def test_late_auto_response_keeps_link_table_within_page_budget(self) -> None:
        _, _, _, summary, html = _build_full_9domain_artifacts()
        bundle = _build_40col_link_bundle(201, domain="ibl")
        out = _run_node_json(f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(html)};
const SUMMARY_DOC = {json.dumps(summary)};
mountRenderedHtmlSkeleton(HTML_TEXT);
global.window.location.protocol='file:';
{_extract_last_script(html)}
// One other summary row is already mounted when IB Link renders.
const staticTable=document.createElement('table'), staticRow=document.createElement('tr');
staticTable.appendChild(staticRow);
for (let i=0;i<28;i++) staticRow.appendChild(document.createElement('td'));
document.body.appendChild(staticTable);
RefreshCoordinator.injectDecodedBundleForTest('ibl','f'.repeat(64),{json.dumps(bundle)});
switchTab('ibl');
ibl.onShowSelectChange('all');
ibl.expandAllGroups();
const before=document.querySelectorAll('td').length;
renderAutoScheduleControl({{process_alive:true,categories:{{}}}});
const after=document.querySelectorAll('td').length;
console.log(JSON.stringify({{before,after}}));process.exit(0);
""")
        self.assertGreater(out["before"], 7900)
        self.assertEqual(out["before"] + 9, out["after"])
        self.assertLessEqual(out["after"], 8000)

    def test_40col_199_200_201_1200_rows_9tabs_expand_stay_under_8000_tds_and_match_csv(self) -> None:
        _bundles, _bins, _shas, summary_doc, rendered_html = _build_full_9domain_artifacts()
        app_script = _extract_last_script(rendered_html)

        b199 = _build_40col_link_bundle(199, domain="ibl")
        b200 = _build_40col_link_bundle(200, domain="ibl")
        b201 = _build_40col_link_bundle(201, domain="ibl")
        b1200 = _build_40col_link_bundle(1200, domain="nvl")

        driver = f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(rendered_html)};
const SUMMARY_DOC = {json.dumps(summary_doc)};
mountRenderedHtmlSkeleton(HTML_TEXT);
global.fetch = async () => ({{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => ({{ process_alive: false }}) }});
{app_script}

(async () => {{
  const tdPeaks = {{}};
  const checkTdCap = label => {{
    const cnt = document.querySelectorAll('td').length;
    tdPeaks[label] = Math.max(tdPeaks[label] || 0, cnt);
    if (cnt > 8000) throw new Error(`TD cap exceeded at ${{label}}: ${{cnt}} > 8000`);
    return cnt;
  }};

  // Test 40-wide columns with 199, 200, 201, and 1200 rows:
  const bundlesBySize = {{
    r199: JSON.parse({json.dumps(json.dumps(b199))}),
    r200: JSON.parse({json.dumps(json.dumps(b200))}),
    r201: JSON.parse({json.dumps(json.dumps(b201))}),
    r1200: JSON.parse({json.dumps(json.dumps(b1200))}),
  }};
  const boundaryChecks = {{}};

  for (const [tag, bObj] of Object.entries(bundlesBySize)) {{
    const dom = bObj.domain;
    RefreshCoordinator.injectDecodedBundleForTest(dom, 'f'.repeat(64), bObj);
    switchTab(dom);
    const ctx = dom === 'ibl' ? ibl : nvl;
    // Show ALL ports (including Good & Unused) and expand all groups:
    ctx.onShowSelectChange('all');
    ctx.expandAllGroups();
    checkTdCap(tag + '_top');

    // Scroll to middle (around row 201) and bottom:
    const wrap = document.getElementById(dom + '-wrap');
    wrap.scrollTop = 200 * 28;
    wrap.dispatchEvent('scroll');
    checkTdCap(tag + '_mid');
    wrap.scrollTop = 2000 * 28;
    wrap.dispatchEvent('scroll');
    checkTdCap(tag + '_bottom');

    // Switch back to default Attention view and verify row 1, row 201 (when >=201), and last row vs Attention CSV:
    ctx.resetToAttention();
    checkTdCap(tag + '_attention');
    const plan = ctx.getDisplayPlan();
    const csvText = ctx.buildAttentionCsvText();
    boundaryChecks[tag] = {{
      planCount: plan.matchedPorts.length,
      firstKey: plan.matchedPorts[0]?.entityKey || null,
      row201Key: plan.matchedPorts[200]?.entityKey || null,
      lastKey: plan.matchedPorts[plan.matchedPorts.length - 1]?.entityKey || null,
      csvText,
    }};
  }}

  // Traverse all 9 tabs back and forth while large bundles are loaded:
  for (const t of ['ztp', 'eth', 'etop', 'spx', 'itop', 'ibl', 'nvl', 'p2p', 'air', 'nvl', 'etop', 'ibl']) {{
    switchTab(t);
    await RefreshCoordinator.ensureActiveTabHydrated();
    checkTdCap('tab_' + t);
  }}

  // SPX R25-32 check + Validation Loose Match total & scout raw placeholder CSV check:
  switchTab('spx');
  await RefreshCoordinator.ensureActiveTabHydrated();
  const spxAllCsv = spx.buildExportCsvText('all');
  const spxAttnCsv = spx.buildAttentionCsvText();

  switchTab('etop');
  await RefreshCoordinator.ensureActiveTabHydrated();
  const etopDefaultPlan = getTopologyDisplayPlan('etop-topo');
  // Search 'scout' while Loose Match is hidden -> should report hiddenLooseHitCount === 1 and show Reveal banner:
  document.getElementById('etop-topo-search').value = 'scout';
  filterTopology('etop-topo');
  const etopScoutHiddenPlan = getTopologyDisplayPlan('etop-topo');
  const etopRevealBanner = document.getElementById('etop-topo-hidden-hit-banner')?.textContent || '';
  document.getElementById('etop-topo-search').value = '';
  // The category row opens the group. Totals are still for the entire report.
  const looseTotal = document.querySelector('#panel-etop .topo-loose-chip');
  const totalDuringSearch = looseTotal.textContent;
  const looseRow = new MiniElement('TR', '', ['lst-cat'], {{'data-category':'loose_matching', 'aria-expanded':'false'}});
  document.querySelector('#panel-etop tbody').appendChild(looseRow);
  toggleTopologyCategory(looseRow);
  const etopWithLoosePlan = getTopologyDisplayPlan('etop-topo');
  const etopLooseCsv = buildTopologyCsvText('etop-topo', 'loose');
  const etopAttnCsv = buildTopologyCsvText('etop-topo', 'attention');

  console.log(JSON.stringify({{
    tdPeaks,
    boundaryChecks,
    spxAllCsv,
    spxAttnCsv,
    etopDefaultCats: etopDefaultPlan.matchedRows.map(r => r.categorySlug),
    etopScoutHiddenHits: etopScoutHiddenPlan.hiddenLooseHitCount,
    etopRevealBanner,
    looseTotals: [totalDuringSearch, looseTotal.textContent, looseTotal.getAttribute('aria-pressed')],
    etopWithLooseCats: etopWithLoosePlan.matchedRows.map(r => r.categorySlug),
    etopLooseCsv,
    etopAttnCsv,
  }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)

        self.assertEqual(["Loose Match 1", "Loose Match 1", None], out["looseTotals"])
        for step_name, td_cnt in out["tdPeaks"].items():
            self.assertLessEqual(td_cnt, 8000, f"{step_name} exceeded 8000 TDs: {td_cnt}")

        # Verify AIR is sorted before Production, natural port order holds (`swp1s... < swp2s... < swp10s...`),
        # and row 1, row 201 (in r1200), and last row match `Record_Type` Attention CSV 100%!
        r1200_info = out["boundaryChecks"]["r1200"]
        self.assertTrue(r1200_info["firstKey"].startswith("air|air-leaf01|swp1s"), r1200_info["firstKey"])
        csv_text = r1200_info["csvText"]
        self.assertTrue(csv_text.startswith("\ufeff"))
        parsed_rows = list(csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff"))))
        port_rows = [r for r in parsed_rows if r["Record_Type"] == "port_attention"]
        unv_rows = [r for r in parsed_rows if r["Record_Type"] == "device_unverified"]
        self.assertEqual(r1200_info["planCount"], len(port_rows))
        self.assertEqual(1, len(unv_rows))
        self.assertEqual("prod-missing-sw99", unv_rows[0]["Hostname"])
        self.assertEqual("-", unv_rows[0]["Interface"])

        def _row_key(r: dict[str, str]) -> str:
            env = "air" if r["Hostname"].startswith("air-") else "production"
            return f"{env}|{r['Hostname']}|{r['Interface']}"

        self.assertEqual(r1200_info["firstKey"], _row_key(port_rows[0]))
        self.assertEqual(r1200_info["row201Key"], _row_key(port_rows[200]))
        self.assertEqual(r1200_info["lastKey"], _row_key(port_rows[-1]))

        # Verify formula injection neutralization (`=SUM(1,2)` -> `'=SUM(1,2)`, `+cmd` -> `'+cmd`, `-evil` -> `'-evil`, `@formula` -> `'@formula`, while lone `"-"` stays `"-"`):
        all_cells_flat = [val for r in parsed_rows for val in r.values()]
        self.assertIn("'=SUM(1,2)", all_cells_flat)
        self.assertIn("'+cmd", all_cells_flat)
        self.assertIn("'-evil", all_cells_flat)
        self.assertIn("'@formula", all_cells_flat)
        self.assertNotIn("'-", all_cells_flat)

        # Verify SPX CSV has 48 business cols and ZERO Peer / Peer-Interface (`R25-32`):
        spx_reader = csv.reader(io.StringIO(out["spxAllCsv"].lstrip("\ufeff")))
        spx_hdrs = next(spx_reader)
        self.assertEqual(48, len(spx_hdrs))
        self.assertNotIn("Peer", spx_hdrs)
        self.assertNotIn("Peer-Interface", spx_hdrs)

        # Verify ETH Link Validation default categories exclude Matching & Loose_Matching, search penetrates Loose, and CSV keeps `scout`:
        self.assertEqual(["miswired", "down", "undefined"], out["etopDefaultCats"])
        self.assertEqual(1, out["etopScoutHiddenHits"])
        self.assertIn("Reveal Matched Good", out["etopRevealBanner"])
        self.assertEqual(["loose_matching", "miswired", "down", "undefined"], out["etopWithLooseCats"])

        loose_rows = list(csv.DictReader(io.StringIO(out["etopLooseCsv"].lstrip("\ufeff"))))
        self.assertEqual(1, len(loose_rows))
        self.assertEqual("gpu-node01", loose_rows[0]["Expected_DstDevice"])
        self.assertEqual("scout", loose_rows[0]["Actual_DstDevice"])

        attn_val_rows = list(csv.DictReader(io.StringIO(out["etopAttnCsv"].lstrip("\ufeff"))))
        self.assertEqual(["Miswired", "Down", "Undefined"], [r["Category"] for r in attn_val_rows])

    def test_derive_display_plan_order_independence_hidden_good_penetration_and_session_isolation(self) -> None:
        _bundles, _bins, _shas, summary_doc, rendered_html = _build_full_9domain_artifacts()
        app_script = _extract_last_script(rendered_html)
        b_test = _build_40col_link_bundle(60, domain="nvl")

        driver = f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(rendered_html)};
const SUMMARY_DOC = {json.dumps(summary_doc)};
mountRenderedHtmlSkeleton(HTML_TEXT);
global.fetch = async () => ({{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => ({{ process_alive: false }}) }});
{app_script}

(async () => {{
  const bObj = {json.dumps(b_test)};
  RefreshCoordinator.injectDecodedBundleForTest('nvl', 'e'.repeat(64), bObj);
  switchTab('nvl');

  // Permutation A: toggle 'down' OFF -> toggleUnused ON -> toggleGoodDevices ON -> toggle 'flap' OFF
  nvl.resetToAttention();
  nvl.toggleProblem('down');
  nvl.toggleUnused();
  nvl.toggleGoodDevices();
  nvl.toggleProblem('flap');
  const planA = nvl.getDisplayPlan().matchedPorts.map(p => p.entityKey);

  // Permutation B: reverse order! toggle 'flap' OFF -> toggleGoodDevices ON -> toggleUnused ON -> toggle 'down' OFF
  nvl.resetToAttention();
  nvl.toggleProblem('flap');
  nvl.toggleGoodDevices();
  nvl.toggleUnused();
  nvl.toggleProblem('down');
  const planB = nvl.getDisplayPlan().matchedPorts.map(p => p.entityKey);

  // Permutation C: extra redundant toggles in between ending at exact same chip set!
  nvl.resetToAttention();
  nvl.toggleGoodDevices();
  nvl.toggleProblem('ber');
  nvl.toggleUnused();
  nvl.toggleProblem('down');
  nvl.toggleProblem('ber'); // back ON
  nvl.toggleProblem('flap');
  const planC = nvl.getDisplayPlan().matchedPorts.map(p => p.entityKey);

  // Custom filter hiding `down` & `flap` problems must show amber hidden-attention warning banner:
  const customWarnBanner = document.getElementById('nvl-custom-filter-banner')?.textContent || '';

  // Search penetration for healthy device `nvl-good-sw09` when Good is hidden:
  nvl.resetToAttention();
  document.getElementById('nvl-search').value = 'nvl-good-sw09';
  nvl.applyFilters();
  const planHiddenGood = nvl.getDisplayPlan();
  const revealActionHtml = document.getElementById('nvl-hidden-good-banner')?.innerHTML || '';
  const revealBannerText = document.getElementById('nvl-hidden-good-banner')?.textContent || '';
  nvl.revealMatchedGood();
  const planAfterReveal = nvl.getDisplayPlan();

  const sessionKeys = sessionStorage.keys();
  console.log(JSON.stringify({{
    equalAB: JSON.stringify(planA) === JSON.stringify(planB),
    equalAC: JSON.stringify(planA) === JSON.stringify(planC),
    planLen: planA.length,
    customWarnBanner,
    attentionHitsBeforeReveal: planHiddenGood.matchedPorts.length,
    hiddenGoodHits: planHiddenGood.hiddenGoodHitCount,
    revealAction: revealActionHtml,
    revealBannerText,
    shownAfterReveal: planAfterReveal.matchedPorts.length,
    sessionKeys,
  }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)
        self.assertTrue(out["equalAB"])
        self.assertTrue(out["equalAC"])
        self.assertGreater(out["planLen"], 0)
        self.assertIn("Hiding", out["customWarnBanner"])
        self.assertEqual(0, out["attentionHitsBeforeReveal"])
        self.assertEqual(1, out["hiddenGoodHits"])
        self.assertIn("Reveal Matched Good", out["revealBannerText"])
        self.assertIn('onclick="nvl.revealMatchedGood()"', out["revealAction"])
        self.assertEqual(1, out["shownAfterReveal"])
        self.assertTrue(
            any(k == "monitor_view_v25:proj-v25:prod:nvl" for k in out["sessionKeys"]),
            out["sessionKeys"],
        )


class RefreshCoordinatorAndSecurityPurgeTests(unittest.TestCase):
    def test_v26_empty_domain_and_revocation_cannot_restore_exports(self) -> None:
        _b, _bins, _shas, summary, html = _build_full_9domain_artifacts()
        script = _node_dom_prelude() + "\nconst HTML_TEXT = " + json.dumps(html) + ";\n"
        script += "mountRenderedHtmlSkeleton(HTML_TEXT);\nlet nextDoc=" + json.dumps(summary) + ";\n"
        script += """
let principal = 'operator-a', hits = 0;
global.fetch = async (url, opts) => {
  if (String(url).includes('summary.json')) {
    hits++;
    return {ok:true,status:200,headers:{get:()=>principal},json:async()=>nextDoc};
  }
  return {ok:true,status:200,json:async()=>({process_alive:false})};
};
""" + _extract_last_script(html) + """
(async () => {
  switchTab('spx');
  await RefreshCoordinator.pollSummaryNow();
  const loaded = !!RefreshCoordinator.getBundle('spx');
  nextDoc = JSON.parse(JSON.stringify(nextDoc));
  nextDoc.domains.spx = {state:'empty',content_sha256:null,bundle:null};
  await RefreshCoordinator.pollSummaryNow();
  switchTab('ibl');
  switchTab('spx');
  const empty = !RefreshCoordinator.getBundle('spx');
  const downloads = [spx, ibl, nvl].every(c =>
    [c.downloadAttentionCsv, c.downloadFilteredCsv, c.downloadCsv].every(fn => typeof fn === 'function'));
  principal = 'operator-b';
  await RefreshCoordinator.pollSummaryNow();
  const stopAt = hits;
  await RefreshCoordinator.pollSummaryNow();
  console.log(JSON.stringify({loaded,empty,downloads,
    halted:RefreshCoordinator.debugState().authHalted,
    noFurtherPoll:hits===stopAt, noExport:!SWITCH_XLSX_PAYLOAD?.rows?.length,
    noData:RefreshCoordinator.debugState().cachedDomains.length===0}));
})().catch(e=>{console.error(e);process.exit(1);});
"""
        result = _run_node_json(script)
        for key in ("loaded", "empty", "downloads", "halted", "noFurtherPoll", "noExport", "noData"):
            self.assertTrue(result[key], (key, result))

    def test_same_value_zero_download_404_refetch_and_401_403_project_switch_full_purge(self) -> None:
        _bundles, bins, shas, summary_doc, rendered_html = _build_full_9domain_artifacts()
        app_script = _extract_last_script(rendered_html)

        # Build updated SPX bundle v2 and v3 (for 404 -> refetch test):
        spx_v2_obj = _build_40col_link_bundle(6, domain="spx", include_missing_dev=False)
        _raw_v2, spx_v2_sha = dbs.canonicalize_domain_bundle(spx_v2_obj)
        spx_v2_bin = dbs.encode_mdb1_bundle(_raw_v2)
        spx_v3_obj = _build_40col_link_bundle(9, domain="spx", include_missing_dev=False)
        _raw_v3, spx_v3_sha = dbs.canonicalize_domain_bundle(spx_v3_obj)
        spx_v3_bin = dbs.encode_mdb1_bundle(_raw_v3)

        sum_same_val = json.loads(json.dumps(summary_doc))
        sum_same_val["sources"]["link"]["published_seq"] = 2
        sum_same_val["sources"]["link"]["attempt_seq"] = 2
        sum_same_val["sources"]["link"]["last_success_at"] = "2026-12-25T01:30:00Z"
        sum_same_val["domains"]["spx"]["observed_at"] = "2026-12-25 01:30:00"
        sum_same_val["content_sha256"] = dbs.compute_summary_content_sha256(sum_same_val)

        sum_v2 = json.loads(json.dumps(sum_same_val))
        sum_v2["domains"]["spx"]["content_sha256"] = spx_v2_sha
        sum_v2["domains"]["spx"]["bundle"] = f"data/spx-{spx_v2_sha[:16]}.bin"
        sum_v2["content_sha256"] = dbs.compute_summary_content_sha256(sum_v2)

        sum_v3 = json.loads(json.dumps(sum_v2))
        sum_v3["domains"]["spx"]["content_sha256"] = spx_v3_sha
        sum_v3["domains"]["spx"]["bundle"] = f"data/spx-{spx_v3_sha[:16]}.bin"
        sum_v3["content_sha256"] = dbs.compute_summary_content_sha256(sum_v3)

        sum_unbound = json.loads(json.dumps(summary_doc))
        sum_unbound["state"] = "unbound"
        sum_unbound["project"] = None
        sum_unbound["scope"] = None
        sum_unbound["activation_epoch"] = 9
        for d in sum_unbound["domains"].values():
            d["state"] = "empty"
            d["content_sha256"] = None
            d["bundle"] = None
        sum_unbound["content_sha256"] = dbs.compute_summary_content_sha256(sum_unbound)

        driver = f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(rendered_html)};
mountRenderedHtmlSkeleton(HTML_TEXT);

let currentSummary = {json.dumps(summary_doc)};
let summaryHttpStatus = 200;
let currentPrincipal = 'nvis';
const binPayloads = {{
  {json.dumps(f"data/spx-{spx_v3_sha[:16]}.bin")}: Buffer.from({json.dumps(base64.b64encode(spx_v3_bin).decode('ascii'))}, 'base64'),
}};
const bin404Set = new Set([{json.dumps(f"data/spx-{spx_v2_sha[:16]}.bin")}]);
let on404SwitchSummaryTo = null;
const binRequests = [];
let abortedSignals = 0;
let hangPendingSignal = null;

global.fetch = async (url, opts = {{}}) => {{
  const u = String(url);
  if (opts.signal) {{
    opts.signal.addEventListener('abort', () => {{ abortedSignals += 1; }});
  }}
  if (hangPendingSignal && u.includes('pending-slow.bin')) {{
    return await new Promise((_resolve, reject) => {{
      opts.signal?.addEventListener('abort', () => reject(new Error('AbortError')));
    }});
  }}
  if (u.includes('summary.json')) {{
    if (summaryHttpStatus !== 200) {{
      return {{ ok: false, status: summaryHttpStatus, headers: {{ get: () => null }}, json: async () => ({{}}) }};
    }}
    return {{
      ok: true, status: 200,
      headers: {{ get: k => k.toLowerCase() === 'x-authenticated-principal' ? currentPrincipal : null }},
      json: async () => currentSummary,
    }};
  }}
  if (u.includes('.bin')) {{
    binRequests.push(u);
    const clean = u.split('?')[0].replace(/^\\/monitor\\//, '');
    if (bin404Set.has(clean)) {{
      if (on404SwitchSummaryTo) currentSummary = on404SwitchSummaryTo;
      return {{ ok: false, status: 404, headers: {{ get: () => null }} }};
    }}
    const buf = binPayloads[clean];
    if (!buf) return {{ ok: false, status: 404, headers: {{ get: () => null }} }};
    return {{
      ok: true, status: 200,
      headers: {{ get: k => k.toLowerCase() === 'x-authenticated-principal' ? currentPrincipal : null }},
      arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
    }};
  }}
  return {{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => ({{ process_alive: false }}) }};
}};

{app_script}

(async () => {{
  switchTab('spx');
  await RefreshCoordinator.pollSummaryNow();
  await RefreshCoordinator.ensureActiveTabHydrated();
  const initialBins = binRequests.length;

  // 1) Same-value new round (`content_sha256` unchanged, `observed_at` & `published_seq` advance):
  currentSummary = {json.dumps(sum_same_val)};
  await RefreshCoordinator.pollSummaryNow();
  const afterSameValBins = binRequests.length;
  const metaTextAfterSameVal = document.querySelector('#spx-topbar .link-meta')?.textContent || '';

  // 2) Active SPX `content_sha256` changes to v2, which returns 404 (N-2 evicted), triggering fresh summary v3 + v3.bin!
  currentSummary = {json.dumps(sum_v2)};
  on404SwitchSummaryTo = {json.dumps(sum_v3)};
  await RefreshCoordinator.pollSummaryNow();
  const binsAfter404Recovery = binRequests.slice();
  const spxPortsAfter404 = spx.getDisplayPlan().totalPorts;

  // 3) Start an in-flight request, then trigger project switch (`state == "unbound"`, `activation_epoch: 9`):
  const inFlightCtrl = RefreshCoordinator.registerInFlightControllerForTest();
  let inFlightAbortedOnUnbound = false;
  inFlightCtrl.signal.addEventListener('abort', () => {{ inFlightAbortedOnUnbound = true; }});
  currentSummary = {json.dumps(sum_unbound)};
  await RefreshCoordinator.pollSummaryNow();
  const afterUnbound = {{
    inFlightAborted: inFlightAbortedOnUnbound,
    liveTds: document.querySelectorAll('td').length,
    cachedDomains: RefreshCoordinator.debugState().cachedDomains.length,
    searchCacheSize: RefreshCoordinator.debugState().searchCacheSize,
    exportCacheSize: RefreshCoordinator.debugState().exportCacheSize,
    embeddedPayloadsRemaining: document.querySelectorAll('script[type="application/x-mdb1-base64"]').filter(s => s.textContent.trim().length > 0).length,
  }};

  // 4) Re-seed a bundle, register another in-flight controller, then return HTTP 401 -> immediate abort + total purge + zero reload!
  RefreshCoordinator.injectDecodedBundleForTest('spx', {json.dumps(spx_v3_sha)}, {json.dumps(spx_v3_obj)});
  switchTab('spx');
  const inFlightCtrl401 = RefreshCoordinator.registerInFlightControllerForTest();
  let inFlightAbortedOn401 = false;
  inFlightCtrl401.signal.addEventListener('abort', () => {{ inFlightAbortedOn401 = true; }});
  summaryHttpStatus = 401;
  await RefreshCoordinator.pollSummaryNow();
  const after401 = {{
    inFlightAborted: inFlightAbortedOn401,
    liveTds: document.querySelectorAll('td').length,
    cachedDomains: RefreshCoordinator.debugState().cachedDomains.length,
    searchCacheSize: RefreshCoordinator.debugState().searchCacheSize,
    exportCacheSize: RefreshCoordinator.debugState().exportCacheSize,
    authHalted: RefreshCoordinator.debugState().authHalted,
    reloadCount,
  }};

  console.log(JSON.stringify({{
    initialBins,
    afterSameValBins,
    metaTextAfterSameVal,
    binsAfter404Recovery,
    spxPortsAfter404,
    afterUnbound,
    after401,
  }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)
        self.assertEqual(0, out["initialBins"])
        self.assertEqual(0, out["afterSameValBins"])
        self.assertIn("01:30", out["metaTextAfterSameVal"])
        self.assertEqual(2, len(out["binsAfter404Recovery"]))
        self.assertTrue(out["binsAfter404Recovery"][0].endswith(f"spx-{spx_v2_sha[:16]}.bin"))
        self.assertTrue(out["binsAfter404Recovery"][1].endswith(f"spx-{spx_v3_sha[:16]}.bin"))
        self.assertEqual(9, out["spxPortsAfter404"])

        self.assertTrue(out["afterUnbound"]["inFlightAborted"])
        self.assertEqual(0, out["afterUnbound"]["liveTds"])
        self.assertEqual(0, out["afterUnbound"]["cachedDomains"])
        self.assertEqual(0, out["afterUnbound"]["searchCacheSize"])
        self.assertEqual(0, out["afterUnbound"]["exportCacheSize"])
        self.assertEqual(0, out["afterUnbound"]["embeddedPayloadsRemaining"])

        self.assertTrue(out["after401"]["inFlightAborted"])
        self.assertEqual(0, out["after401"]["liveTds"])
        self.assertEqual(0, out["after401"]["cachedDomains"])
        self.assertEqual(0, out["after401"]["searchCacheSize"])
        self.assertEqual(0, out["after401"]["exportCacheSize"])
        self.assertTrue(out["after401"]["authHalted"])
        self.assertEqual(0, out["after401"]["reloadCount"])

    def test_auto_schedule_dialog_bounds_password_zeroing_before_fetch_and_202_pending_verification(self) -> None:
        _bundles, _bins, _shas, summary_doc, rendered_html = _build_full_9domain_artifacts()
        app_script = _extract_last_script(rendered_html)

        driver = f"""
{_node_dom_prelude()}
const HTML_TEXT = {json.dumps(rendered_html)};
mountRenderedHtmlSkeleton(HTML_TEXT);

const postCalls = [];
let getAutoCalls = 0;
let nextPostStatus = 202;
let nextPostBody = {{ confirmed: false, pending_verification: true, request_id: 'req-1' }};
let pwValuesObservedDuringFetch = null;

const autoGetPayload = {{
  schema_version: 1,
  project: 'proj-v25',
  scope: 'prod',
  activation_epoch: 2,
  schedule_version: 5,
  process_alive: true,
  migration_notices: ['Legacy 30m collection kept Paused; review Auto schedule.'],
  categories: {{
    device: {{ category: 'device', unit: 'hours', min_interval: 1, max_interval: 24, saved_interval: 2, enabled: true, status: 'Scheduled' }},
    link: {{ category: 'link', unit: 'minutes', min_interval: 20, max_interval: 360, saved_interval: 30, enabled: false, status: 'Paused' }},
    config: {{
      category: 'config', unit: 'hours', min_interval: 1, max_interval: 24, saved_interval: 12, enabled: false, status: 'Paused',
      credentials: {{
        eth: {{ has_password: true, credential_version: 2, auth_halted: false, halt_reason: null }},
        ib:  {{ has_password: false, credential_version: 0, auth_halted: false, halt_reason: null }},
        nvl: {{ has_password: true, credential_version: 1, auth_halted: true, halt_reason: 'sudo_authentication_failed' }},
      }},
    }},
  }},
}};

global.fetch = async (url, opts = {{}}) => {{
  const u = String(url);
  if (u.includes('view=auto_schedule')) {{
    getAutoCalls += 1;
    return {{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => autoGetPayload }};
  }}
  if (opts.method === 'POST' && u.includes('switch-collection')) {{
    pwValuesObservedDuringFetch = ['eth', 'ib', 'nvl'].map(p => document.getElementById('auto-pw-' + p).value);
    postCalls.push({{ url: u, headers: opts.headers, body: JSON.parse(opts.body) }});
    return {{ ok: nextPostStatus >= 200 && nextPostStatus < 300, status: nextPostStatus, headers: {{ get: () => null }}, json: async () => nextPostBody }};
  }}
  return {{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => ({{ process_alive: true, state: 'idle' }}) }};
}};

{app_script}

(async () => {{
  await refreshAutoScheduleControl();
  openAutoScheduleDialog();
  await new Promise(r => setImmediate(r));

  const initialUnchecked = ['device', 'link', 'config'].every(c => !document.getElementById('auto-cat-' + c).checked);
  const migNotice = document.getElementById('auto-schedule-migration-notices').textContent;
  const credEth = document.getElementById('auto-cred-status-eth').textContent;
  const credNvl = document.getElementById('auto-cred-status-nvl').textContent;

  // Reject Link = 19 (< 20):
  document.getElementById('auto-cat-link').checked = true;
  document.getElementById('auto-interval-link').value = '19';
  await submitAutoScheduleDialog({{ preventDefault() {{}} }});
  const postsAfterInvalid19 = postCalls.length;

  // Accept Link = 30 + Config = 12 with passwords; verify DOM password inputs are '' DURING fetch & 202 triggers GET re-read without faking Scheduled:
  document.getElementById('auto-interval-link').value = '30';
  document.getElementById('auto-cat-config').checked = true;
  document.getElementById('auto-interval-config').value = '12';
  document.getElementById('auto-pw-eth').value = ['eth', 'ram', 'pw'].join('-');
  document.getElementById('auto-pw-nvl').value = ['nvl', 'ram', 'pw'].join('-');
  const getsBefore202 = getAutoCalls;
  await submitAutoScheduleDialog({{ preventDefault() {{}} }});
  const getsAfter202 = getAutoCalls;
  const feedbackAfter202 = document.getElementById('auto-schedule-feedback').textContent;
  const linkStatusAfter202 = document.getElementById('auto-status-link').textContent;

  // Stop only Link (even if unchecked Device has invalid draft '999'):
  nextPostStatus = 200;
  nextPostBody = {{ confirmed: true, schedule_version: 6 }};
  document.getElementById('auto-cat-config').checked = false;
  document.getElementById('auto-interval-device').value = '999';
  await stopAutoScheduleSelected();

  // Cancel makes ZERO network requests and clears typed password:
  const postsBeforeCancel = postCalls.length;
  document.getElementById('auto-pw-ib').value = 'temp-secret';
  closeAutoScheduleDialog();
  const ibPwAfterCancel = document.getElementById('auto-pw-ib').value;
  const postsAfterCancel = postCalls.length;

  console.log(JSON.stringify({{
    initialUnchecked,
    migNotice,
    credEth,
    credNvl,
    postsAfterInvalid19,
    pwValuesObservedDuringFetch,
    applyBody: postCalls[0]?.body,
    getsDeltaOn202: getsAfter202 - getsBefore202,
    feedbackAfter202,
    linkStatusAfter202,
    stopBody: postCalls[1]?.body,
    ibPwAfterCancel,
    cancelZeroPosts: postsAfterCancel === postsBeforeCancel,
  }}));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)
        self.assertTrue(out["initialUnchecked"])
        self.assertIn("Legacy 30m", out["migNotice"])
        self.assertIn("Password in memory", out["credEth"])
        self.assertIn("Auth halted", out["credNvl"])
        self.assertEqual(0, out["postsAfterInvalid19"])
        self.assertEqual(["", "", ""], out["pwValuesObservedDuringFetch"])

        apply_body = out["applyBody"]
        self.assertEqual("auto_schedule_apply", apply_body["action"])
        self.assertEqual(["link", "config"], apply_body["selected_categories"])
        self.assertEqual({"link": 30, "config": 12}, apply_body["intervals"])
        self.assertEqual("proj-v25", apply_body["expected_project"])
        self.assertEqual("prod", apply_body["expected_scope"])
        self.assertEqual(2, apply_body["expected_activation_epoch"])
        self.assertEqual(5, apply_body["expected_schedule_version"])
        self.assertTrue(apply_body["request_id"])
        self.assertEqual("eth-ram-pw", apply_body["eth_password"])
        self.assertEqual("nvl-ram-pw", apply_body["nvl_password"])
        self.assertNotIn("ib_password", apply_body)

        self.assertGreaterEqual(out["getsDeltaOn202"], 1)
        self.assertIn("Pending backend confirmation", out["feedbackAfter202"])
        self.assertEqual("Paused", out["linkStatusAfter202"])  # Not forged to Scheduled!

        stop_body = out["stopBody"]
        self.assertEqual("auto_schedule_stop", stop_body["action"])
        self.assertEqual(["link"], stop_body["selected_categories"])
        self.assertNotIn("intervals", stop_body)
        self.assertEqual("", out["ibPwAfterCancel"])
        self.assertTrue(out["cancelZeroPosts"])


class CodexR29FullPageClickBudgetSwitchStatusAndPollTests(unittest.TestCase):
    """Codex R29 (`29-01`, `29-02`, `29-04`): 907-switch full-HTML click/scroll, Switch Status 433/907, & lazy/500 poll."""

    def test_r29_01_and_02_offline_907_switches_pure_click_five_tables_scroll_last_row_and_433_907_list(self) -> None:
        """Open full HTML with 907 Switch Status rows (>17,500 static tds) on `file:#ztp` and click tabs WITHOUT helpers."""
        bundles, bins, shas, summary_doc, base_html = _build_full_9domain_artifacts()

        # Build a realistic 3,500-row `eth_val` bundle (> 60,000 cells!) to prove Topology Validation virtual scrolling
        # reaches the exact 3,500th row without truncating via `break`, and a 600-port `nvl` bundle:
        eth_hdrs = [
            "ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
            "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
            "A Remote Host", "A Remote Port", "B Oper", "B Remote Host", "B Remote Port",
            "Detail", "Fix_Group", "Suggested_Action", "Source-Ref",
        ]
        miswired_rows = [
            [str(200000 + i), f"SU{(i % 8) + 1}", "SW-HOST", "SW_LLDP_PRESENT", f"oob-leaf-{i % 40:03d}", f"swp{(i % 48) + 1}", "up", f"gpu-{i:04d}", "", "eth0", "rogue", "eth9", "", "", "", f"row-{i:04d}", "", "", f"P2P!{i}"]
            for i in range(1, 3501)
        ]
        large_eth_topo = {
            "path": "eth.xlsx", "source": "eth.xlsx", "generated": "2026-12-27 01:00", "result": "FAIL",
            "counts": {"Matching": 10, "Loose_Matching": 5, "Miswired": 3500, "Down": 0, "Undefined": 0},
            "sections": [
                {"label": "Matching", "sheet": "Matching_Links", "headers": eth_hdrs, "rows": []},
                {"label": "Loose_Matching", "sheet": "Loose_Matching_Links", "headers": eth_hdrs, "rows": []},
                {"label": "Miswired", "sheet": "Miswired_Links", "headers": eth_hdrs, "rows": miswired_rows},
                {"label": "Down", "sheet": "Down_Links", "headers": eth_hdrs, "rows": []},
                {"label": "Undefined", "sheet": "Undefined_Links", "headers": eth_hdrs, "rows": []},
            ],
        }
        eth_val_b, _ = dbs.build_validation_domain_bundle_v1(
            "eth_val", large_eth_topo, network="eth", project="proj-v25", scope="prod",
            row_env_fn=lambda _r: "production", row_sort_key_fn=lambda r, _h: str(r[0]), ascii_fn=str,
        )
        nvl_large_b = _build_40col_link_bundle(600, domain="nvl", project="proj-v25", scope="prod")

        # Build a 907-device `switch_status` bundle & matching 907 static `tr.lst-row` rows (19 tds each = 17,233 tds!):
        #   - 124 Problem (2 hardware notok + 122 link-fault switches where hardware bucket='ok', e.g. mgmt-leaf001/002)
        #   - 10 Warning (bucket='ok', warning_ports > 0)
        #   - 299 Unverified (290 NVLink MISSING + 9 zero-port IB/SPX)
        #   - 474 Good (bucket='ok', verdict=0, is_switch_all_good=1)
        sw_rollups: list[hc.DeviceRollup] = []
        static_tr_parts: list[str] = [
            '<tr class="lst-env" data-environment="production"><td colspan="27">Production (907)</td></tr>',
            '<tr class="lst-sec lst-grp" data-group="production-eth" data-family="eth"><td colspan="27">Production / ETH (907)</td></tr>',
            '<tr class="lst-btns" data-group="production-eth"><td colspan="27">'
            '<button type="button" class="grp-btn grp-warn" data-group="production-eth" data-button="all" onclick="selectGroupButton(this)">All</button>'
            '<button type="button" class="grp-btn grp-warn" data-group="production-eth" data-button="device" onclick="selectGroupButton(this)">Device Check</button>'
            '</td></tr>',
            '<tr class="lst-cat" data-group="production-eth" data-cat="eth-leaf"><td colspan="27">Leaf (907)</td></tr>',
        ]
        filler_18_tds = "".join("<td>-</td>" for _ in range(18))
        for idx in range(907):
            if idx == 0:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = "mgmt-leaf001", "ok", 2, 0, "OK", "ok", 48, True
            elif idx == 1:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = "mgmt-leaf002", "ok", 1, 0, "OK", "ok", 48, True
            elif idx < 4:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = f"hw-bad-{idx:03d}", "notok", 0, 0, "NOT OK", "ok", 0, False
            elif idx < 124:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = f"link-prob-{idx:03d}", "ok", 1, 0, "OK", "ok", 64, True
            elif idx < 134:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = f"link-warn-{idx:03d}", "ok", 0, 2, "OK", "ok", 64, True
            elif idx < 424:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = f"nvl-miss-{idx:03d}", "offline", 0, 0, "MISSING", "due_but_missing", 0, True
            elif idx < 433:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = f"unv-zero-{idx:03d}", "ok", 0, 0, "OK", "ok", 0, True
            else:
                hn, bkt, prob_p, warn_p, raw_h, disp, m_ports, link_app = f"good-sw-{idx:03d}", "ok", 0, 0, "OK", "ok", 0, False
            dr = hc.rollup_device_health(
                hostname=hn, disposition=disp, dev_qual_bits=0, link_applicable=link_app,
                online=True, raw_health=raw_h, measured_ports=m_ports, problem_ports=prob_p, warning_ports=warn_p,
                good_up_ports=(m_ports - prob_p - warn_p) if m_ports else 0,
            )
            sw_rollups.append(dr)
            avail = "MISSING" if disp == "due_but_missing" else "Online"
            static_tr_parts.append(
                f'<tr class="lst-row" data-hn="{hn}" data-hostname="{hn}" data-availability="{avail}" '
                f'data-env="production" data-family="eth" data-group="production-eth" data-cat="eth-leaf" '
                f'data-bucket="{bkt}" data-verdict="{dr.verdict}" data-disposition="{dr.disposition}" '
                f'data-is-good="{int(dr.is_switch_all_good)}" data-upgrade="0" data-problem="{int(bkt != "ok")}">'
                f'<td class="lst-hn">{hn}</td>{filler_18_tds}</tr>'
            )

        sw_b, _ = dbs.build_switch_status_domain_bundle_v1([], ["Hostname"], sw_rollups, project="proj-v25", scope="prod")
        for dom_k, b_new in (("eth_val", eth_val_b), ("nvl", nvl_large_b), ("switch_status", sw_b)):
            b_bytes, b_sha, _ = _pack_custom_mdb1(b_new)
            bins[dom_k], shas[dom_k] = b_bytes, b_sha
            summary_doc["domains"][dom_k]["content_sha256"] = b_sha
            summary_doc["domains"][dom_k]["bundle"] = f"data/{dom_k}-{b_sha[:16]}.bin"

        summary_doc["content_sha256"] = dbs.compute_summary_content_sha256(summary_doc)
        script_tags = {
            dom: (
                f'<script type="application/x-mdb1-base64" id="bundle-{dom}" '
                f'data-encoding="mdb1-deflate-raw-base64" data-content-sha256="{shas[dom]}">'
                f'{base64.b64encode(bins[dom]).decode("ascii")}</script>'
            )
            for dom in dbs.CANONICAL_DOMAINS
        }
        clean_shell = re.sub(r'<meta\s+name="monitor-bundle-generation"[^>]*>\s*', '', base_html)
        clean_shell = re.sub(r'<script type="application/(?:json|x-mdb1-base64)"[^>]*>[\s\S]*?</script>\s*', '', clean_shell)
        html_with_907 = re.sub(r'<tbody id="lst-body">[\s\S]*?</tbody>', '<tbody id="lst-body">' + "".join(static_tr_parts) + "</tbody>", clean_shell, count=1)
        full_html = dbs.inject_bundles_into_shell_html(html_with_907, summary_doc, script_tags)
        app_js = _extract_last_script(full_html)

        driver = f"""
{_node_dom_prelude()}
const HTML_DOC = {json.dumps(full_html)};
global.window.location.protocol = 'file:';
global.window.location.hash = '#ztp';
global.window.location.href = 'file:///tmp/monitor.html#ztp';
global.fetch = async () => {{ throw new Error('offline file: must never fetch'); }};
mountRenderedHtmlSkeleton(HTML_DOC);
const rawCountBeforeBoot = document.querySelectorAll('td').length;
{app_js}

(async () => {{
  const res = {{ rawCountBeforeBoot }};
  // 1) Initial #ztp state: #lst-body (17,233+ tds) MUST be detached to 0 live tds!
  res.ztpInitialTds = document.querySelectorAll('td').length;
  res.ztpInitialLstRows = document.getElementById('lst-body').children.length;

  // 2) Click Switch Status -> List using ONLY real .click() (NO helper calls!):
  const tabBtns = document.querySelectorAll('button.tab');
  tabBtns[TAB_NAMES.indexOf('eth')].click();
  res.ethPieTds = document.querySelectorAll('td').length;
  document.getElementById('btn-list').click();
  const matched433 = getSwitchMatchedRows().map(r => r.dataset.hostname);
  res.ethListDefaultCount = matched433.length;
  res.ethListDefaultTds = document.querySelectorAll('td').length;
  res.hasMgmt001 = matched433.includes('mgmt-leaf001');
  res.hasMgmt002 = matched433.includes('mgmt-leaf002');
  res.hasAnyGoodInDefault = matched433.some(h => h.startsWith('good-sw-'));

  // Global All Good filters to 474. The group All view still visits all 907 rows.
  document.getElementById('switch-good-btn').click();
  res.goodOnly = getSwitchMatchedRows().length;
  document.getElementById('switch-good-btn').click();
  res.afterGood = getSwitchMatchedRows().length;
  _switchQueryAll('#lst-body button.grp-btn[data-button="all"]')[0].click();
  res.ethListExpandedCount = getSwitchMatchedRows().length;
  res.ethListExpandedTds = document.querySelectorAll('td').length;
  const lv = document.getElementById('list-view');
  lv.scrollTop = 1000000;
  lv.dispatchEvent('scroll');
  res.ethListBottomTds = document.querySelectorAll('td').length;
  const botLstRows = document.getElementById('lst-body').querySelectorAll('tr.lst-row');
  res.ethListLastRenderedHost = botLstRows[botLstRows.length - 1]?.dataset?.hostname || '';
  _switchQueryAll('#lst-body button.grp-btn[data-button="all"]')[0].click();
  res.ethListCollapsedBackCount = getSwitchMatchedRows().length;
  // Filter near a group header in the middle of the virtualized list.
  lv.scrollTop = 3600;
  lv.dispatchEvent('scroll');
  const leadingHeight = () => document.getElementById('lst-body').innerHTML.match(/^<tr class="virtual-spacer-top[^>]*><td [^>]*height:([0-9]+)px/)?.[1] || '';
  res.beforeNarrowing = leadingHeight();

  // Device Check includes two hardware faults and 290 missing devices, excluding link-only alerts.
  const chkBtn = _switchQueryAll('#lst-body button.grp-btn[data-button="device"]')[0];
  chkBtn.click();
  res.deviceCheckCount = getSwitchMatchedRows().length;
  res.afterNarrowing = leadingHeight();
  document.getElementById('switch-clear').click();

  // 3) Click all 5 Link & Validation tabs via pure button.tab.click() (ZERO ensureActiveTabHydrated calls!):
  res.tabs = {{}};
  for (const t of ['nvl', 'ibl', 'spx', 'etop', 'itop']) {{
    tabBtns[TAB_NAMES.indexOf(t)].click();
    const panel = document.getElementById('panel-' + t);
    const rowsTop = panel.querySelectorAll('tbody tr:not(.virtual-spacer-top):not(.virtual-spacer-bottom)');
    const tdsTop = document.querySelectorAll('td').length;
    const wrap = document.getElementById(t + '-wrap') || panel.querySelector('.topo-table-wrap');
    if (wrap) {{
      wrap.scrollTop = 10000000;
      wrap.dispatchEvent('scroll');
    }}
    const rowsBot = panel.querySelectorAll('tbody tr:not(.virtual-spacer-top):not(.virtual-spacer-bottom)');
    const tdsBot = document.querySelectorAll('td').length;
    const lastTr = rowsBot[rowsBot.length - 1];
    res.tabs[t] = {{
      rowsTop: rowsTop.length,
      tdsTop,
      rowsBot: rowsBot.length,
      tdsBot,
      lastText: lastTr ? lastTr.textContent : '',
    }};
  }}
  console.log(JSON.stringify(res));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)
        self.assertGreater(out["rawCountBeforeBoot"], 17000)
        self.assertLessEqual(out["ztpInitialTds"], 100)
        self.assertEqual(0, out["ztpInitialLstRows"])
        self.assertEqual(433, out["ethListDefaultCount"])
        self.assertLessEqual(out["ethListDefaultTds"], 8000)
        self.assertTrue(out["hasMgmt001"])
        self.assertTrue(out["hasMgmt002"])
        self.assertFalse(out["hasAnyGoodInDefault"])
        self.assertEqual(474, out["goodOnly"])
        self.assertEqual(433, out["afterGood"])
        self.assertEqual(907, out["ethListExpandedCount"])
        self.assertLessEqual(out["ethListExpandedTds"], 8000)
        self.assertLessEqual(out["ethListBottomTds"], 8000)
        self.assertEqual("good-sw-906", out["ethListLastRenderedHost"])
        self.assertEqual(433, out["ethListCollapsedBackCount"])
        self.assertEqual(292, out["deviceCheckCount"])
        self.assertTrue(out["beforeNarrowing"])
        self.assertEqual(out["beforeNarrowing"], out["afterNarrowing"])

        for tab_name in ("nvl", "ibl", "spx", "etop", "itop"):
            t_info = out["tabs"][tab_name]
            self.assertGreater(t_info["rowsTop"], 0, f"{tab_name} rendered 0 rows on pure tab click!")
            self.assertLessEqual(t_info["tdsTop"], 8000, f"{tab_name} exceeded 8,000 td budget at top!")
            self.assertGreater(t_info["rowsBot"], 0, f"{tab_name} rendered 0 rows at bottom scroll!")
            self.assertLessEqual(t_info["tdsBot"], 8000, f"{tab_name} exceeded 8,000 td budget at bottom!")
        # Verify 3,500-row `etop` scrolled all the way to the final 3,500th row (`row-3500` / `203500`)!
        self.assertIn("row-3500", out["tabs"]["etop"]["lastText"])

    def test_r29_04_online_poll_lazy_background_s5_http_500_honesty_and_live_switch_status_remount(self) -> None:
        """Verify Codex R29 `29-04`: background domains stay lazy, HTTP 500/degraded returns false, & switch_status live-updates."""
        bundles, bins, shas, summary_doc, full_html = _build_full_9domain_artifacts()
        app_js = _extract_last_script(full_html)

        # Build v2 bundles for `nvl` (background), `ibl` (active), and `switch_status`:
        nvl_v2 = _build_40col_link_bundle(20, domain="nvl", project="proj-v25", scope="prod")
        nvl_v2_bin, nvl_v2_sha, _ = _pack_custom_mdb1(nvl_v2)

        ibl_v2 = _build_40col_link_bundle(24, domain="ibl", project="proj-v25", scope="prod")
        ibl_v2_bin, ibl_v2_sha, _ = _pack_custom_mdb1(ibl_v2)

        sw_v2_rollups = [
            hc.rollup_device_health(
                hostname="spx-leaf01", disposition="ok", dev_qual_bits=0, link_applicable=True,
                online=True, raw_health="OK", measured_ports=4, problem_ports=2, warning_ports=0, good_up_ports=2,
            )
        ]
        sw_v2, _ = dbs.build_switch_status_domain_bundle_v1([["spx-leaf01"]], ["Hostname"], sw_v2_rollups, project="proj-v25", scope="prod")
        sw_v2_bin, sw_v2_sha, _ = _pack_custom_mdb1(sw_v2)

        sum_bg_change = json.loads(json.dumps(summary_doc))
        sum_bg_change["domains"]["nvl"]["content_sha256"] = nvl_v2_sha
        sum_bg_change["domains"]["nvl"]["bundle"] = f"data/nvl-{nvl_v2_sha[:16]}.bin"

        sum_ibl_change = json.loads(json.dumps(sum_bg_change))
        sum_ibl_change["domains"]["ibl"]["content_sha256"] = ibl_v2_sha
        sum_ibl_change["domains"]["ibl"]["bundle"] = f"data/ibl-{ibl_v2_sha[:16]}.bin"

        sum_ibl_degraded = json.loads(json.dumps(sum_ibl_change))
        sum_ibl_degraded["domains"]["ibl"]["state"] = "error"

        sum_sw_change = json.loads(json.dumps(sum_ibl_change))
        sum_sw_change["domains"]["switch_status"]["content_sha256"] = sw_v2_sha
        sum_sw_change["domains"]["switch_status"]["bundle"] = f"data/switch_status-{sw_v2_sha[:16]}.bin"

        html_sw1 = re.sub(
            r'<tbody id="lst-body">[\s\S]*?</tbody>',
            '<tbody id="lst-body">'
            '<tr class="lst-env" data-environment="production"><td colspan="27">Production (1)</td></tr>'
            '<tr class="lst-sec lst-grp" data-group="production-eth" data-family="eth"><td colspan="27">ETH (1)</td></tr>'
            '<tr class="lst-cat" data-group="production-eth" data-cat="eth-leaf"><td colspan="27">Leaf (1)</td></tr>'
            '<tr class="lst-row" data-hn="spx-leaf01" data-hostname="spx-leaf01" data-env="production" data-family="eth" data-group="production-eth" data-cat="eth-leaf" data-bucket="ok" data-verdict="0" data-is-good="1"><td>spx-leaf01</td></tr>'
            '</tbody>',
            full_html,
            count=1,
        )

        driver = f"""
{_node_dom_prelude()}
const HTML_DOC = {json.dumps(html_sw1)};
const SUM_BG = {json.dumps(sum_bg_change)};
const SUM_IBL = {json.dumps(sum_ibl_change)};
const SUM_DEG = {json.dumps(sum_ibl_degraded)};
const SUM_SW = {json.dumps(sum_sw_change)};
const NVL_V2_B64 = {json.dumps(base64.b64encode(nvl_v2_bin).decode("ascii"))};
const IBL_V2_B64 = {json.dumps(base64.b64encode(ibl_v2_bin).decode("ascii"))};
const SW_V2_B64 = {json.dumps(base64.b64encode(sw_v2_bin).decode("ascii"))};

let curSummary = SUM_BG;
let binMode = 'ok';
const fetchedUrls = [];

global.window.location.protocol = 'http:';
global.window.location.hash = '#nvl';
global.window.location.href = 'http://192.0.2.10/monitor/monitor.html#nvl';
global.fetch = async (url) => {{
  fetchedUrls.push(String(url));
  if (String(url).includes('summary.json')) {{
    return {{ ok: true, status: 200, headers: {{ get: () => null }}, json: async () => curSummary }};
  }}
  if (binMode === '500') {{
    return {{ ok: false, status: 500, headers: {{ get: () => null }} }};
  }}
  if (binMode === 'throw') {{
    throw new Error('network down');
  }}
  const b64 = String(url).includes('nvl-') ? NVL_V2_B64 : (String(url).includes('ibl-') ? IBL_V2_B64 : SW_V2_B64);
  const raw = Buffer.from(b64, 'base64');
  return {{
    ok: true, status: 200, headers: {{ get: () => null }},
    arrayBuffer: async () => raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength),
  }};
}};

mountRenderedHtmlSkeleton(HTML_DOC);
document.getElementById('panel-nvl').classList.add('active');
{app_js}

(async () => {{
  const res = {{}};
  // First visit `nvl` (hydrates v1), then switch to `ibl` (hydrates v1):
  switchTab('ibl');
  fetchedUrls.length = 0;

  // 1) Poll while on `ibl`, ONLY background `nvl` changed -> 0 `.bin` fetches!
  curSummary = SUM_BG;
  res.bgPollOk = await RefreshCoordinator.pollSummaryNow();
  res.bgPollFetches = fetchedUrls.slice();
  res.nvlMarkedStale = RefreshCoordinator.isDomainStale('nvl');

  // 2) Active `ibl` changes, but `.bin` returns HTTP 500 -> pollSummaryNow MUST return false & keep v1!
  fetchedUrls.length = 0;
  curSummary = SUM_IBL;
  binMode = '500';
  res.ibl500Ok = await RefreshCoordinator.pollSummaryNow();
  res.iblPortsDuring500 = RefreshCoordinator.getBundle('ibl')?.ports?.count;
  res.bannerAfter500 = document.getElementById('monitor-refresh-banner').textContent;

  // 3) Network throw via `reloadActiveTab(false)` -> sets `_lastAutoRefreshCheckFailed = true` & does NOT crash!
  binMode = 'throw';
  reloadActiveTab(false);
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  res.checkFailedAfterThrow = _lastAutoRefreshCheckFailed;

  // 4) Recover `binMode = 'ok'` -> `pollSummaryNow()` installs `ibl` v2 (24 ports) and clears banner!
  binMode = 'ok';
  res.iblRecoverOk = await RefreshCoordinator.pollSummaryNow();
  res.iblPortsAfterRecover = RefreshCoordinator.getBundle('ibl')?.ports?.count;
  res.bannerAfterRecover = document.getElementById('monitor-refresh-banner').textContent;

  // 5) Active domain becomes non-ready (`state='error'`) -> returns false & retains last valid bundle!
  curSummary = SUM_DEG;
  res.degradedOk = await RefreshCoordinator.pollSummaryNow();
  res.iblPortsRetainedOnDegraded = RefreshCoordinator.getBundle('ibl')?.ports?.count;

  // 6) Switch to `nvl` -> now lazily fetches `nvl` v2 (20 ports)!
  curSummary = SUM_IBL;
  fetchedUrls.length = 0;
  switchTab('nvl');
  await RefreshCoordinator.ensureActiveTabHydrated();
  res.nvlLazyPorts = RefreshCoordinator.getBundle('nvl')?.ports?.count;
  res.nvlLazyFetchedBin = fetchedUrls.some(u => u.includes('nvl-'));

  // 7) Switch to `eth` (`List` view: `spx-leaf01` starts Good=hidden -> 0 visible), then poll `SUM_SW` flipping it to Problem -> 1 visible!
  switchTab('eth');
  setView('list');
  res.swMatchedBefore = getSwitchMatchedRows().length;
  curSummary = SUM_SW;
  res.swPollOk = await RefreshCoordinator.pollSummaryNow();
  res.swMatchedAfter = getSwitchMatchedRows().length;

  console.log(JSON.stringify(res));
}})().catch(err => {{ console.error(err); process.exit(1); }});
"""
        out = _run_node_json(driver)
        self.assertTrue(out["bgPollOk"])
        self.assertEqual(["data/summary.json"], out["bgPollFetches"])
        self.assertTrue(out["nvlMarkedStale"])

        self.assertFalse(out["ibl500Ok"])
        self.assertEqual(12, out["iblPortsDuring500"])
        self.assertIn("retaining last valid snapshot", out["bannerAfter500"])
        self.assertTrue(out["checkFailedAfterThrow"])

        self.assertTrue(out["iblRecoverOk"])
        self.assertEqual(24, out["iblPortsAfterRecover"])
        self.assertEqual("", out["bannerAfterRecover"])

        self.assertFalse(out["degradedOk"])
        self.assertEqual(24, out["iblPortsRetainedOnDegraded"])

        self.assertEqual(20, out["nvlLazyPorts"])
        self.assertTrue(out["nvlLazyFetchedBin"])

        self.assertEqual(0, out["swMatchedBefore"])
        self.assertTrue(out["swPollOk"])
        self.assertEqual(1, out["swMatchedAfter"])


if __name__ == "__main__":
    unittest.main()
