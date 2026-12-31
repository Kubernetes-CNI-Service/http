#!/usr/bin/env python3
"""WT-25-1F (`v3.1.25`) joint multi-frequency workflow, 5-slot category matrix, and shared-lock parity tests.

Covers:
1. `FiveSlotCategoryMatrixWorkflowTests`:
   - Exercises `--category device`, `--category link`, and `--category all` end-to-end across
     pure ETH (`type=eth`), ETH+SPX (`type=eth` + `type=eth_spx`), IB (`type=ib` + `server_ufm`),
     NVLink (`type=nvl`), and AIR (`type=air`) topologies via `monitor/collector-cron.py` ->
     `cron.sh` -> `sw-info.sh` / `sw-link.sh` / `ufm-info.sh` -> `collection_v2_emitter.py`.
   - Verifies ordinary ETH runs ONLY in `device` (never contacted in `link`), `link` runs ONLY
     SPX/IB/NVL, `device`-only emits zero fake `.link` files/directories, and
     `auto_schedule_contract.validate_v2_category_roles` passes on both emitter and
     `switch-collection-worker.py` consumer sides (including cross-round digest non-borrowing).
2. `Joint1000And1030MultiFreqWorkflowTests` (`T0..T8`):
   - Drives the multi-frequency timeline (`10:00` Device+Link, `10:30` Link + `ufm_slow`,
     `T3` `10:32` Link paused while `ufm_slow` still running ->
     `inspect_auto_worker_busy_and_credentials` reports `busy`, `T5` `Stop` clears pending
     `ufm_slow` and re-`Apply` binds `bound_link_seq == 3`, `T8` 4th round partial success
     records `published_seq == 3` and `effective_observed_seq == 4` while surfacing round-4
     new warning & unverified device without regressing mixed domains).
3. `SharedLockCrossProjectAndEndToEndHtmlWorkflowTests`:
   - Runs `01-a-setup.py` -> `generate-monitor-html.py` -> `02-unsetup.py` across projects,
     verifying `activation_epoch` increments, shared `.summary-publish.lock` stale-epoch fencing,
     `summary.json` & `monitor.html` shared `bundle_generation_id`, and `http-doctor.py` +
     `tar-for-download.py` bundle parity validation.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import csv
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
for _candidate in (ROOT, ROOT / "tools", ROOT / "monitor/tools"):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from monitor.tools import (  # noqa: E402
    auto_schedule_contract as asc,
    collection_v2_emitter as v2_emitter,
    domain_bundle_store as dbs,
    health_classifier as hc,
)


def _owned_tmp_base() -> Path | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR")
    if raw:
        cand = Path(raw)
        if cand.is_dir():
            return cand
    return None


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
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


WORKER_MOD = _load_script_module("v3125_wt25_1f_worker", ROOT / "monitor/switch-collection-worker.py")
SETUP_MOD = _load_script_module("v3125_wt25_1f_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
UNSETUP_MOD = _load_script_module("v3125_wt25_1f_unsetup", ROOT / "DAY0-Prepare/02-unsetup.py")
HTTP_DOCTOR_MOD = _load_script_module("v3125_wt25_1f_doctor", ROOT / "tools/http-doctor.py")
TAR_DOWNLOAD_MOD = _load_script_module("v3125_wt25_1f_tar", ROOT / "tools/tar-for-download.py")

SEP = "#" * 52


def _write_exec(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _write_tar_gz(path: Path, members: dict[str, str], *, mtime: int = 1766656800) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, content in sorted(members.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(raw)
            info.mtime = mtime
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    os.utime(path, (mtime, mtime))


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
            str(text)
            .replace("&", "&amp;")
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
                f'<c r="{col_letters(c_idx)}{r_idx}" t="inlineStr"><is><t>{esc(v)}</t></is></c>'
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


def _cycle_identity(project_key: str, scope: str, sequence: int) -> dict[str, object]:
    body: dict[str, object] = {
        "project_key": project_key,
        "run_token": f"12345678123442348123{sequence:012x}",
        "scope": scope,
        "sequence": sequence,
        "source": "switch_collection",
    }
    body["cycle_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return body


def _stage_collector_repo(base: Path) -> tuple[Path, Path]:
    root = base / "repo"
    bin_dir = base / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    for rel in (
        "monitor/collector-cron.py",
        "monitor/switch-collection-worker.py",
        "monitor/tools/auto_schedule_contract.py",
        "monitor/tools/collection_v2_emitter.py",
        "monitor/tools/collection_ufm_run_binding.py",
        "monitor/tools/issue_tracker_activity_source.py",
        "monitor/tools/switch_collection_gate.py",
        "ethernet/monitor/cron.sh",
        "ethernet/monitor/bcm-info.sh",
        "spectrumX/monitor/minerva-info.sh",
        "ethernet/monitor/sw-info.sh",
        "ethernet/monitor/sw-link.sh",
        "infiniband/monitor/ufm-info.sh",
        "infiniband/monitor/ufm-ibdiagnet.sh",
        "ztp/tools/dynamic_air_inventory.py",
        "ztp/tools/dhcp_runtime_inventory.py",
        "ztp/tools/environment_probe.py",
        "tools/cli_args.py",
        "tools/devices_csv.py",
        "tools/device_identity.py",
        "tools/hostname_ranges.py",
        "tools/credentials_fd.py",
        "tools/operator_identity.py",
        "tools/project_contract.py",
        "tools/project_pointer.py",
        "tools/bringup_state.py",
        "tools/collection_archive.py",
        "tools/log_rotation.py",
    ):
        src = ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    for area in ("spectrumX", "infiniband", "nvlink"):
        mon = root / area / "monitor"
        mon.mkdir(parents=True, exist_ok=True)
        for name in ("cron.sh", "sw-info.sh", "sw-link.sh"):
            link = mon / name
            if not os.path.lexists(link):
                link.symlink_to(f"../../ethernet/monitor/{name}")

    key_base = base / "mgmt-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wt25-1f-test", "-f", str(key_base)],
        check=True,
        capture_output=True,
    )
    pub_bytes = key_base.with_suffix(".pub").read_bytes()
    for area in ("ethernet", "spectrumX", "infiniband", "nvlink"):
        pk = root / area / "publickey"
        pk.mkdir(parents=True, exist_ok=True)
        (pk / "mgmt-server.pub").write_bytes(pub_bytes)

    _write_exec(root / "monitor/generate-monitor-html.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
    for area in ("ethernet", "spectrumX", "infiniband", "nvlink"):
        _write_exec(root / area / "monitor/post-collect.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
    _write_exec(root / "monitor/issue-tracker/switch-status.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
    _write_exec(root / "monitor/issue-tracker/issue-tracker-sync.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
    (root / "ztp/config/isc-dhcp-server").mkdir(parents=True, exist_ok=True)
    (root / "ztp/config/isc-dhcp-server/p2p-air.json").write_text('{"nodes":{}}\n', encoding="utf-8")

    _write_exec(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")
    _write_exec(
        bin_dir / "ssh",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "args = sys.argv[1:]\n"
        "target = next((a for a in args if '@' in a and not a.startswith('-')), '')\n"
        "host = target.split('@', 1)[1] if '@' in target else ''\n"
        "cmd = args[-1] if args else ''\n"
        "p = os.environ.get('FAKE_SSH_LOG')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps({'host': host, 'cmd': cmd}) + '\\n')\n"
        "for kind in ('minerva', 'bcm'):\n"
        "    if f'/{kind}-info.sh' in cmd:\n"
        "        assert target.startswith('root@') and 'cmha' not in cmd\n"
        "        print(f'Device: {kind}01\\nServer Type: {kind}\\nSeq: {os.environ[\"FAKE_COLLECT_SEQ\"]}\\n# Collect complete'); sys.exit(0)\n"
        "if 'system-type' in cmd:\n    print('SN5600'); sys.exit(0)\n"
        "if 'ls ' in cmd and '.ufm-obs.tgz' in cmd:\n    sys.exit(1)\n"
        "sys.exit(0)\n",
    )
    _write_exec(
        bin_dir / "scp",
        f"#!{sys.executable}\nimport os, pathlib, sys\n"
        "src, dst = sys.argv[-2], sys.argv[-1]\n"
        "seq = os.environ.get('FAKE_COLLECT_SEQ', '1')\n"
        "if ':' not in dst:\n"
        "    dp = pathlib.Path(dst)\n"
        "    dp.parent.mkdir(parents=True, exist_ok=True)\n"
        "    if dst.endswith('.info'):\n"
        "        mac = os.environ.get('FAKE_UFM_MAC', '02:00:00:00:aa:01')\n"
        "        dp.write_text(f'Device: {dp.stem}\\nSeq: {seq}\\neth0 {mac}\\n# Collect complete\\n', encoding='utf-8')\n"
        "    elif dst.endswith('.link'):\n"
        "        dp.write_text(f'Hostname,Interface,Oper-Status\\n{dp.stem},swp{seq}s0,up\\n', encoding='utf-8')\n"
        "    elif dst.endswith('.ha'):\n"
        "        dp.write_text(f'Role: Master\\nSeq: {seq}\\n', encoding='utf-8')\n"
        "sys.exit(0)\n",
    )
    _write_exec(bin_dir / "ssh-keygen", "#!/bin/sh\nexit 0\n")
    _write_exec(bin_dir / "ssh-keyscan", "#!/bin/sh\nexit 0\n")
    return root, bin_dir


def _setup_monitor_project_workspace(
    http_root: Path,
    *,
    project_name: str,
    inventory_csv: str,
) -> tuple[Path, Path]:
    mon_dir = http_root / "monitor"
    proj_dir = http_root / "DAY0-Prepare" / project_name
    out_mon = proj_dir / "99-output-monitor"
    p2p_out = proj_dir / "99-output-p2p"

    for sub in (
        mon_dir / "data",
        mon_dir / "status",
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
        sub.mkdir(parents=True, exist_ok=True)

    # Ensure repo code/templates exist under staged `http_root`:
    if not (mon_dir / "templates").exists():
        shutil.copytree(ROOT / "monitor/templates", mon_dir / "templates")
    if not (mon_dir / "tools").exists():
        shutil.copytree(ROOT / "monitor/tools", mon_dir / "tools", symlinks=True)
    if not (http_root / "tools").exists():
        shutil.copytree(ROOT / "tools", http_root / "tools", symlinks=True)
    if not (http_root / "ztp/tools").exists():
        shutil.copytree(ROOT / "ztp/tools", http_root / "ztp/tools", symlinks=True)
    if not (mon_dir / "generate-monitor-html.py").exists():
        shutil.copy2(ROOT / "monitor/generate-monitor-html.py", mon_dir / "generate-monitor-html.py")

    (proj_dir / "01-global.yaml").write_text(
        "common:\n  mgmt:\n    timezone: UTC\n  switch:\n    ber-threshold: 1.5e-12\n",
        encoding="utf-8",
    )
    (proj_dir / "02-devices_config.csv").write_text(inventory_csv, encoding="utf-8")
    (proj_dir / "04-device-aliases.csv").write_text(
        "Source,P2P Device Name,Alias\np2p,gpu-node01,R01-GPU01\n",
        encoding="utf-8",
    )
    (proj_dir / "04-host-interfaces.csv").write_text(
        "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
        "oem,gpu-node01,SN01,lom,aa:bb:cc:dd:ee:01,10.1.0.1,,2026-12-25T00:00:00Z,\n",
        encoding="utf-8",
    )
    (proj_dir / "99-output-ztp/prod/report.json").write_text(
        json.dumps(
            {
                "project": project_name,
                "scope": "prod",
                "generated_at": "2026-12-25T10:00:00Z",
                "release_id": f"rel-{project_name}",
                "release_generated_at": "2026-12-25T09:50:00Z",
                "devices": [],
            }
        ),
        encoding="utf-8",
    )
    (proj_dir / "99-output-bringup/device-state.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "config_mode": "patch",
                "updated_at": "2026-12-25T10:00:00Z",
                "devices": {},
            }
        ),
        encoding="utf-8",
    )
    return mon_dir, proj_dir


def _rebind_monitor_symlinks_to_project(http_root: Path, proj_dir: Path) -> None:
    mon_dir = http_root / "monitor"
    out_mon = proj_dir / "99-output-monitor"
    act_ptr = http_root / "DAY0-Prepare/activate-project"
    if os.path.lexists(act_ptr):
        act_ptr.unlink()
    act_ptr.symlink_to(proj_dir.name)

    for link_path, target in (
        (mon_dir / "01-global.yaml", proj_dir / "01-global.yaml"),
        (mon_dir / "02-devices_config.csv", proj_dir / "02-devices_config.csv"),
        (http_root / "infiniband/monitor/ib.csv", proj_dir / "02-devices_config.csv"),
        (mon_dir / "ethernet", out_mon / "ethernet"),
        (mon_dir / "infiniband", out_mon / "infiniband"),
        (mon_dir / "nvlink", out_mon / "nvlink"),
        (mon_dir / "99-output-p2p", proj_dir / "99-output-p2p"),
        (mon_dir / "ztp-status", proj_dir / "99-output-ztp"),
    ):
        if os.path.lexists(link_path):
            link_path.unlink()
        link_path.symlink_to(target)


def _decode_embedded_bundles_from_html(html_text: str) -> dict[str, dict[str, object]]:
    out: dict[str, dict[str, object]] = {}
    for m in re.finditer(
        r'<script type="application/x-mdb1-base64" id="bundle-([a-z0-9_]+)" '
        r'data-encoding="mdb1-deflate-raw-base64" data-content-sha256="([0-9a-f]{64})">'
        r"([^<]+)</script>",
        html_text,
    ):
        dom, sha_hex, b64_payload = m.group(1), m.group(2), m.group(3)
        out[dom] = dbs.decode_mdb1_bundle(base64.b64decode(b64_payload), expected_content_sha256=sha_hex)
    return out


class FiveSlotCategoryMatrixWorkflowTests(unittest.TestCase):
    """Exercise `device`, `link`, and `all` across pure ETH, ETH+SPX, IB, NVLink, and AIR topologies."""

    def _make_worker_context(
        self,
        root: Path,
        *,
        slot: str,
        csv_bytes: bytes,
        sequence: int,
        category: str,
    ) -> tuple[Path, Path]:
        scope = slot.split("/", 1)[1]
        proj_key = hashlib.sha256(str(root / "DAY0-Prepare/site").encode("utf-8")).hexdigest()
        ident = _cycle_identity(proj_key, scope=scope, sequence=sequence)
        leaf = (
            root
            / "monitor/status/collection-cycles"
            / str(ident["project_key"])
            / scope
            / "switch_collection/artifacts"
            / f"{sequence:020d}"
        )
        sidecar = leaf / slot.replace("/", "-")
        inv_path = leaf / "inputs" / f"{slot.replace('/', '-')}.csv"
        inv_path.parent.mkdir(parents=True, exist_ok=True)
        inv_path.write_bytes(csv_bytes)
        rows = list(csv.DictReader(io.StringIO(csv_bytes.decode("utf-8"))))
        area = slot.split("/", 1)[0]
        plan: dict[str, list[str]] = {
            "eth": [],
            "spx": [],
            "ib": [],
            "nv": [],
            "dynamic_identities": [],
            "ufm": [],
        }
        if area == "spx" or any(r["type"] == "server_bcm" for r in rows):
            plan.update(spx_switches=[], minerva=[], bcm=[])
        for r in rows:
            h = r["hostname"].strip()
            t = r["type"].strip().lower()
            ip = r["eth0_ip"].strip()
            ep = f"{h}|{ip}"
            if t in {"server_minerva", "server_bcm"}:
                plan[t.split("_")[1]].append(ep)
            elif area == "ethernet":
                if scope == "air" and t == "air":
                    plan["eth"].append(ep)
                elif scope != "air" and t in {"eth", "eth_spx"}:
                    plan["eth"].append(ep)
                    if t == "eth_spx":
                        plan["spx"].append(ep)
            elif area == "spx" and t in {"spx", "spx_leaf", "spx_spine"}:
                plan["spx_switches"].append(ep)
            elif area == "infiniband":
                if t == "ib":
                    plan["ib"].append(ep)
                elif t == "server_ufm":
                    plan["ufm"].append(ep)
            elif area == "nvlink" and t == "nvl":
                plan["nv"].append(ep)
        ctx: dict[str, object] = {
            "identity": ident,
            "source_slot": slot,
            "category": category,
            "artifacts": {
                "evidence": str(sidecar / "evidence-manifest.json"),
                "envelope": str(sidecar / "identity-envelope.json"),
                "input_inventory": str(inv_path),
            },
            "input_inventory_sha256": hashlib.sha256(csv_bytes).hexdigest(),
            "target_plan": plan,
            "target_plan_sha256": hashlib.sha256(v2_emitter.canonical(plan)).hexdigest(),
            "air_dynamic_rows": [],
            "prod_runtime_rows": [],
            "runtime_input_hashes": {},
        }
        ctx_file = root / f"ctx-{sequence}.json"
        ctx_file.write_bytes(v2_emitter.canonical(ctx))
        return ctx_file, sidecar

    def test_five_topologies_across_device_link_and_all_with_emitter_and_worker_role_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt25-1f-5slot-", dir=_owned_tmp_base()) as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_repo(base)
            project = root / "DAY0-Prepare/site"
            (project / "99-output-p2p").mkdir(parents=True)
            (project / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
            (project / "99-output-monitor/infiniband/ufm-ibdiagnet").mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site")
            (project / "01-global.yaml").write_text("schema_version: 2\nservers: []\n", encoding="utf-8")

            csv_path = project / "02-devices_config.csv"
            csv_path.write_text("hostname,type,eth0_ip,eth0_mac\n", encoding="utf-8")
            (root / "ethernet/monitor/eth.csv").symlink_to(csv_path)
            (root / "spectrumX/monitor/spx.csv").symlink_to(csv_path)
            for network, kind in (("ethernet", "bcm"), ("spectrumX", "minerva")):
                (root / network / "monitor" / f"{kind}.csv").symlink_to(csv_path)
                (root / network / "monitor" / f"{kind}-info").mkdir()
            (root / "infiniband/monitor/ib.csv").symlink_to(csv_path)
            (root / "infiniband/monitor/01-global.yaml").symlink_to(project / "01-global.yaml")
            (root / "infiniband/monitor/ufm-info").symlink_to(project / "99-output-monitor/infiniband/ufm-info")
            (root / "infiniband/monitor/ufm-ibdiagnet").symlink_to(project / "99-output-monitor/infiniband/ufm-ibdiagnet")
            (root / "nvlink/monitor/nvsw.csv").symlink_to(csv_path)

            home_dir = base / "home"
            home_dir.mkdir(mode=0o700)
            ssh_log = base / "ssh.jsonl"
            (base / "empty.leases").write_text("", encoding="utf-8")
            (base / "empty.dhcp.log").write_text("", encoding="utf-8")
            env_base = {
                **os.environ,
                "HOME": str(home_dir),
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
                "HTTP_COLLECTOR_NO_SLEEP": "1",
                "FAKE_SSH_LOG": str(ssh_log),
                "DHCP_LEASES_FILE": str(base / "empty.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "empty.dhcp.log"),
            }

            topologies = (
                {
                    "name": "pure_eth",
                    "network": "ethernet",
                    "slot": "ethernet/prod",
                    "extra_cli": ["--scope", "prod"],
                    "link_dir": root / "ethernet/monitor/eth_spx-link",
                    "has_link_targets": False,
                    "csv": (
                        "hostname,type,eth0_ip,eth0_mac\n"
                        "eth-oob01,eth,192.0.2.10,02:00:00:00:00:10\n"
                    ),
                    "expected_device_ips": {"192.0.2.10"},
                    "expected_link_ips": set(),
                },
                {
                    "name": "eth_spx",
                    "network": "ethernet",
                    "slot": "ethernet/prod",
                    "extra_cli": ["--scope", "prod"],
                    "link_dir": root / "ethernet/monitor/eth_spx-link",
                    "has_link_targets": True,
                    "csv": (
                        "hostname,type,eth0_ip,eth0_mac\n"
                        "eth-oob01,eth,192.0.2.10,02:00:00:00:00:10\n"
                        "spx-leaf01,eth_spx,192.0.2.11,02:00:00:00:00:11\n"
                    ),
                    "expected_device_ips": {"192.0.2.10", "192.0.2.11"},
                    "expected_link_ips": {"192.0.2.11"},
                },
                {
                    "name": "bcm_only",
                    "network": "ethernet",
                    "slot": "ethernet/prod",
                    "extra_cli": ["--scope", "prod"],
                    "link_dir": root / "ethernet/monitor/eth_spx-link",
                    "has_link_targets": False,
                    "csv": "hostname,type,eth0_ip,eth0_mac\nbcm01,server_bcm,192.0.2.15,\n",
                    "expected_device_ips": {"192.0.2.15"},
                    "expected_link_ips": set(),
                },
                {
                    "name": "minerva_only",
                    "network": "spx",
                    "slot": "spx/prod",
                    "extra_cli": ["--scope", "prod"],
                    "link_dir": root / "spectrumX/monitor/spx-link",
                    "has_link_targets": False,
                    "csv": "hostname,type,eth0_ip,eth0_mac\nminerva01,server_minerva,192.0.2.16,\n",
                    "expected_device_ips": {"192.0.2.16"},
                    "expected_link_ips": set(),
                },
                {
                    "name": "independent_spx",
                    "network": "spx",
                    "slot": "spx/prod",
                    "extra_cli": ["--scope", "prod"],
                    "link_dir": root / "spectrumX/monitor/spx-link",
                    "has_link_targets": True,
                    "csv": (
                        "hostname,type,eth0_ip,eth0_mac\n"
                        "fabric-leaf01,spx_spine,192.0.2.12,02:00:00:00:00:12\n"
                        "fabric-spine01,spx_leaf,192.0.2.13,02:00:00:00:00:13\n"
                        "fabric-sw03,spx,192.0.2.14,02:00:00:00:00:14\n"
                        "minerva01,server_minerva,192.0.2.16,\n"
                    ),
                    "expected_device_ips": {"192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.16"},
                    "expected_link_ips": {"192.0.2.12", "192.0.2.13", "192.0.2.14"},
                },
                {
                    "name": "ib",
                    "network": "infiniband",
                    "slot": "infiniband/prod",
                    "extra_cli": [],
                    "link_dir": root / "infiniband/monitor/ib-link",
                    "has_link_targets": True,
                    "csv": (
                        "hostname,type,eth0_ip,eth0_mac\n"
                        "ib-sw01,ib,192.0.2.21,02:00:00:00:00:21\n"
                        "ufm01,server_ufm,198.51.100.31,02:00:00:00:aa:01\n"
                    ),
                    "expected_device_ips": {"192.0.2.21"},
                    "expected_link_ips": {"192.0.2.21", "198.51.100.31"},
                    "expected_all_ips": {"192.0.2.21", "198.51.100.31"},
                },
                {
                    "name": "nvlink",
                    "network": "nvlink",
                    "slot": "nvlink/prod",
                    "extra_cli": [],
                    "link_dir": root / "nvlink/monitor/nvsw-link",
                    "has_link_targets": True,
                    "csv": (
                        "hostname,type,eth0_ip,eth0_mac\n"
                        "nvl-sw01,nvl,192.0.2.41,02:00:00:00:00:41\n"
                    ),
                    "expected_device_ips": {"192.0.2.41"},
                    "expected_link_ips": {"192.0.2.41"},
                },
                {
                    "name": "air",
                    "network": "ethernet",
                    "slot": "ethernet/air",
                    "extra_cli": ["--air"],
                    "link_dir": root / "ethernet/monitor/eth_spx-link",
                    "has_link_targets": False,
                    "csv": (
                        "hostname,type,eth0_ip,eth0_mac\n"
                        "air-leaf01,air,192.0.2.50,02:00:00:00:00:50\n"
                    ),
                    "expected_device_ips": {"192.0.2.50"},
                    "expected_link_ips": set(),
                },
            )

            seen_hashes_by_slot: dict[str, set[str]] = {}
            seq = 0
            for topo in topologies:
                slot = str(topo["slot"])
                link_dir: Path = topo["link_dir"]  # type: ignore[assignment]
                has_link = bool(topo["has_link_targets"])
                csv_raw = str(topo["csv"]).encode("utf-8")
                csv_path.write_bytes(csv_raw)

                # Run `device` first (must NEVER create link_dir or fake `.link` files!), then `link`, then `all`:
                shutil.rmtree(link_dir, ignore_errors=True)
                for cat in ("device", "link", "all"):
                    seq += 1
                    fake_epoch = 1766650000 + seq * 300
                    ssh_log.unlink(missing_ok=True)
                    ctx_file, sidecar = self._make_worker_context(
                        root,
                        slot=slot,
                        csv_bytes=csv_raw,
                        sequence=seq,
                        category=cat,
                    )
                    ctx_fd = os.open(ctx_file, os.O_RDONLY)
                    try:
                        proc = subprocess.run(
                            [
                                sys.executable,
                                "-B",
                                str(root / "monitor/collector-cron.py"),
                                "--network",
                                str(topo["network"]),
                                "--category",
                                cat,
                                "--worker-context-fd",
                                str(ctx_fd),
                                *topo["extra_cli"],  # type: ignore[misc]
                            ],
                            cwd=root,
                            env={
                                **env_base,
                                "FAKE_UTC_EPOCH": str(fake_epoch),
                                "FAKE_COLLECT_SEQ": str(seq),
                            },
                            pass_fds=(ctx_fd,),
                            capture_output=True,
                            text=True,
                            timeout=45,
                            check=False,
                        )
                    finally:
                        os.close(ctx_fd)

                    with self.subTest(topology=topo["name"], category=cat):
                        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
                        ev = json.loads((sidecar / "evidence-manifest.json").read_text(encoding="utf-8"))
                        ctx_out = json.loads((sidecar / "context.json").read_text(encoding="utf-8"))
                        self.assertEqual(cat, ev["category"])
                        self.assertEqual(cat, ctx_out["category"])
                        self.assertEqual(ev["category_target_plan"], ctx_out["category_target_plan"])

                        ssh_records = (
                            [json.loads(ln) for ln in ssh_log.read_text(encoding="utf-8").splitlines()]
                            if ssh_log.exists()
                            else []
                        )
                        contacted = {rec["host"] for rec in ssh_records}

                        if topo["name"] == "independent_spx":
                            self.assertIn("[SPX] done", proc.stdout + proc.stderr)
                            self.assertNotIn("[ETH] done", proc.stdout + proc.stderr)
                        if cat == "device":
                            self.assertFalse(
                                link_dir.exists(),
                                f"{topo['name']} device-only run must emit zero fake .link files/dirs",
                            )
                            self.assertFalse(any("sw-link.sh" in rec["cmd"] for rec in ssh_records))
                            self.assertEqual(topo["expected_device_ips"], contacted)
                            exp_states = ["present", "not_applicable", "not_applicable"]
                        elif cat == "link":
                            self.assertEqual(
                                topo["expected_link_ips"],
                                contacted,
                                f"{topo['name']} link run must only contact SPX/IB/NVL targets",
                            )
                            self.assertFalse(any("sw-info.sh" in rec["cmd"] for rec in ssh_records))
                            if has_link:
                                self.assertTrue(any("sw-link.sh" in rec["cmd"] for rec in ssh_records))
                                exp_states = ["not_applicable", "present", "present"]
                            else:
                                self.assertEqual("not_applicable", ev["category_target_plan"]["state"])
                                self.assertFalse(link_dir.exists())
                                exp_states = ["not_applicable", "not_applicable", "not_applicable"]
                        else:  # cat == "all"
                            self.assertEqual(topo.get("expected_all_ips", topo["expected_device_ips"]), contacted)
                            # Ordinary ETH (`192.0.2.10`) and AIR (`192.0.2.50`) must NEVER run sw-link.sh even in `all`!
                            link_hosts = {rec["host"] for rec in ssh_records if "sw-link.sh" in rec["cmd"]}
                            self.assertNotIn("192.0.2.10", link_hosts)
                            self.assertNotIn("192.0.2.50", link_hosts)
                            if has_link:
                                exp_states = ["present", "present", "present"]
                            else:
                                self.assertFalse(link_dir.exists())
                                exp_states = ["present", "not_applicable", "not_applicable"]

                        self.assertEqual(exp_states, [r["state"] for r in ev["roles"]])

                        # Validate v2 roles on BOTH shared producer contract AND worker consumer gate:
                        prev_hashes = seen_hashes_by_slot.setdefault(slot, set())
                        emitter_validated = asc.validate_v2_category_roles(
                            ev["roles"],
                            category=cat,
                            slot=slot,
                            has_link_targets=has_link,
                            http_root=root,
                            previous_artifact_hashes=prev_hashes,
                        )
                        worker_validated = WORKER_MOD.validate_consumed_v2_roles(
                            ev["roles"],
                            category=cat,
                            slot=slot,
                            has_link_targets=has_link,
                            http_root=root,
                            previous_artifact_hashes=prev_hashes,
                        )
                        self.assertEqual(emitter_validated, worker_validated)
                        for role_item in worker_validated:
                            if role_item["sha256"] is not None:
                                prev_hashes.add(str(role_item["sha256"]))

    def test_ufm_slow_collector_category_and_nvlink_sw_link_json_fast_batch_mode(self) -> None:
        """Codex R27 §三.3 & §四.1: Verify `collector-cron.py --category ufm_slow` closed loop & `sw-link.sh --json-fast` NVLink batch mode."""
        with tempfile.TemporaryDirectory(prefix="wt25-1f-ufmslow-fast-", dir=_owned_tmp_base()) as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_repo(base)

            # 1) CLI `--help` & `validate_v2_category_roles` support `ufm_slow`:
            help_proc = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--help"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, help_proc.returncode, help_proc.stderr)
            self.assertIn("ufm_slow", help_proc.stdout)
            na_roles = [
                {"role": r, "state": "not_applicable", "relative_path": None, "sha256": None, "size_bytes": None}
                for r in ("info_archive", "link_archive", "link_csv")
            ]
            self.assertEqual(
                ["not_applicable", "not_applicable", "not_applicable"],
                [r["state"] for r in asc.validate_v2_category_roles(na_roles, category="ufm_slow", slot="infiniband/prod", has_link_targets=False)],
            )

            # 2) Real `collector-cron.py --network infiniband --prod --category ufm_slow` closed loop:
            project = root / "DAY0-Prepare/site"
            p2p_dir = project / "99-output-p2p"
            ibdiag_dir = project / "99-output-monitor/infiniband/ufm-ibdiagnet"
            ufminfo_dir = project / "99-output-monitor/infiniband/ufm-info"
            p2p_dir.mkdir(parents=True)
            ibdiag_dir.mkdir(parents=True)
            ufminfo_dir.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site")
            (project / "01-global.yaml").write_text(
                "schema_version: 2\nservers:\n  - ufm:\n      vip: 198.51.100.30\n",
                encoding="utf-8",
            )
            csv_path = project / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,type,eth0_ip,eth0_mac,sn\n"
                "ib-sw01,ib,192.0.2.21,02:00:00:00:00:21,SN_IB_01\n"
                "ufm01,server_ufm,198.51.100.31,02:00:00:00:aa:01,SN_UFM_01\n"
                "ufm02,server_ufm,198.51.100.32,02:00:00:00:aa:02,SN_UFM_02\n",
                encoding="utf-8",
            )
            (root / "infiniband/monitor/ib.csv").symlink_to(csv_path)
            (root / "infiniband/monitor/01-global.yaml").symlink_to(project / "01-global.yaml")
            (root / "infiniband/monitor/ufm-info").symlink_to(ufminfo_dir)
            (root / "infiniband/monitor/ufm-ibdiagnet").symlink_to(ibdiag_dir)
            (root / "infiniband/monitor/99-output-p2p").symlink_to(p2p_dir)

            # Fake IB `post-collect.py` writes topology validation `.xlsx` + `.receipt.json`:
            _write_exec(
                root / "infiniband/monitor/post-collect.py",
                f"#!{sys.executable}\n"
                "import pathlib, sys\n"
                "arch = pathlib.Path(sys.argv[sys.argv.index('--archive') + 1])\n"
                "base_prefix = arch.name.rsplit('_', 1)[0]\n"
                "stem = f'{base_prefix}-ibdiagnet-topology-validation'\n"
                "out = pathlib.Path(__file__).resolve().parent / '99-output-p2p'\n"
                "(out / f'{stem}.xlsx').write_bytes(b'PK-fake-ib-xlsx')\n"
                "(out / f'{stem}.receipt.json').write_text('{\"status\":\"ok\"}\\n', encoding='utf-8')\n"
                "sys.exit(0)\n",
            )

            # Build fake `ibdiagnet` archive with non-empty `ibdiagnet2.net_dump`:
            fake_ibdiag_tar = base / "fake-ibdiag.tar.gz"
            _write_tar_gz(fake_ibdiag_tar, {"ibdiagnet2/ibdiagnet2.net_dump": "Switch 24 \"S-0001\"\n"})
            tar_bytes = fake_ibdiag_tar.read_bytes()
            tar_sha = hashlib.sha256(tar_bytes).hexdigest()
            tar_sz = len(tar_bytes)

            ssh_log = base / "ufm-slow-ssh.jsonl"
            run_id_holder = base / "last_run_id.txt"
            _write_exec(
                bin_dir / "ssh",
                f"#!{sys.executable}\n"
                "import json, os, pathlib, re, sys\n"
                "args = sys.argv[1:]\n"
                "target = next((a for a in args if '@' in a and not a.startswith('-')), '')\n"
                "host = target.split('@', 1)[1] if '@' in target else ''\n"
                "cmd = args[-1] if args else ''\n"
                f"open({str(ssh_log)!r}, 'a', encoding='utf-8').write(json.dumps({{'host': host, 'cmd': cmd}}) + '\\n')\n"
                "if os.environ.get('FAKE_UFM_FAIL') == '1' and 'ufm-ibdiagnet.sh' in cmd:\n"
                "    sys.exit(1)\n"
                "m = re.search(r'ufm-ibdiagnet\\.sh\\s+([A-Za-z0-9._-]+)', cmd)\n"
                "if m:\n"
                f"    pathlib.Path({str(run_id_holder)!r}).write_text(m.group(1), encoding='utf-8')\n"
                "if cmd.startswith('cat ') and cmd.endswith('.done'):\n"
                f"    rid = pathlib.Path({str(run_id_holder)!r}).read_text(encoding='utf-8').strip()\n"
                f"    print(f'result=ok\\nkind=ibdiagnet\\nrun_id={{rid}}\\nartifact=ibdiagnet2_{{rid}}.tgz\\nsha256={tar_sha}\\nsize={tar_sz}\\nrc=0')\n"
                "    sys.exit(0)\n"
                "if host in ('198.51.100.30', '198.51.100.31'):\n"
                "    print('vip_hostname=ufm01\\nvip_short_hostname=ufm01\\nvip_serial=SN_UFM_01\\neth0 UP 02:00:00:00:aa:01')\n"
                "elif host == '198.51.100.32':\n"
                "    print('vip_hostname=ufm02\\nvip_short_hostname=ufm02\\nvip_serial=SN_UFM_02\\neth0 UP 02:00:00:00:aa:02')\n"
                "sys.exit(0)\n",
            )
            _write_exec(
                bin_dir / "scp",
                f"#!{sys.executable}\n"
                "import pathlib, shutil, sys\n"
                "src, dst = sys.argv[-2], sys.argv[-1]\n"
                "if ':' not in dst:\n"
                "    dp = pathlib.Path(dst)\n"
                "    dp.parent.mkdir(parents=True, exist_ok=True)\n"
                f"    shutil.copy2({str(fake_ibdiag_tar)!r}, dp)\n"
                "sys.exit(0)\n",
            )

            home_dir = base / "home"
            home_dir.mkdir(mode=0o700)
            slow_env = {
                **os.environ,
                "HOME": str(home_dir),
                "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
                "HTTP_COLLECTOR_UFM_IBDIAG_FIRST_WAIT": "0",
                "HTTP_COLLECTOR_UFM_IBDIAG_POLL": "1",
                "HTTP_COLLECTOR_UFM_IBDIAG_WAIT": "5",
                "HTTP_UFM_SLOW_BOUND_LINK_SEQ": "7",
                "HTTP_UFM_SLOW_ATTEMPT_SEQ": "2",
            }
            res_slow = subprocess.run(
                [
                    sys.executable, "-B", str(root / "monitor/collector-cron.py"),
                    "--network", "infiniband", "--prod", "--category", "ufm_slow",
                ],
                cwd=root / "infiniband/monitor",
                env=slow_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, res_slow.returncode, res_slow.stdout + res_slow.stderr)
            slow_marker_line = next(
                (ln for ln in res_slow.stdout.splitlines() if ln.startswith("[HTTP_ZTP_TASK_RESULT] ")),
                "",
            )
            self.assertTrue(bool(slow_marker_line), res_slow.stdout)
            slow_marker_doc = json.loads(slow_marker_line[len("[HTTP_ZTP_TASK_RESULT] "):])
            self.assertEqual((7, 2, 2, 2, 0, "ok"), (
                slow_marker_doc["bound_link_seq"],
                slow_marker_doc["attempt_seq"],
                slow_marker_doc["planned"],
                slow_marker_doc["succeeded"],
                slow_marker_doc["failed_count"],
                slow_marker_doc["ufm_run_status"],
            ))
            consumer_st, consumer_err = WORKER_MOD._execute_single_ufm_slow_attempt(
                "prod",
                timeout=30,
                lock_wait=0,
                bound_link_seq=7,
                attempt_seq=2,
                runner_override=lambda *_a, **_k: res_slow,
            )
            self.assertEqual("success", consumer_st, consumer_err)
            ssh_entries = [json.loads(ln) for ln in ssh_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            contacted_ips = {e["host"] for e in ssh_entries if e["host"]}
            # Must ONLY contact UFM HA nodes + VIP; NEVER IB switch `192.0.2.21` and NEVER `ufm-info.sh`!
            self.assertNotIn("192.0.2.21", contacted_ips)
            self.assertFalse(any("ufm-info.sh" in e["cmd"] for e in ssh_entries))
            self.assertTrue(any("ufm-ibdiagnet.sh" in e["cmd"] for e in ssh_entries), res_slow.stdout + res_slow.stderr)
            run_records = list(ibdiag_dir.glob("*.ufm-run.json"))
            self.assertEqual(1, len(run_records))
            rec_doc = json.loads(run_records[0].read_text(encoding="utf-8"))
            self.assertEqual("ok", rec_doc["outcome"])
            self.assertEqual("ok", rec_doc["analysis"])

            # Failure in `ufm-ibdiagnet.sh` returns non-zero (`rc == 1`) in `--category ufm_slow`:
            res_slow_fail = subprocess.run(
                [
                    sys.executable, "-B", str(root / "monitor/collector-cron.py"),
                    "--network", "infiniband", "--prod", "--category", "ufm_slow",
                ],
                cwd=root / "infiniband/monitor",
                env={**slow_env, "FAKE_UFM_FAIL": "1"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(1, res_slow_fail.returncode)

            # 3) `ethernet/monitor/sw-link.sh` on NVLink: default per-port vs `--json-fast` batch JSON mode:
            nvl_bin = base / "nvl-bin"
            nvl_bin.mkdir()
            nv_log = base / "nv-cmds.log"
            _write_exec(nvl_bin / "hostname", "#!/bin/sh\necho nvl-sw01\n")
            _write_exec(
                nvl_bin / "nv",
                f"#!{sys.executable}\n"
                "import json, pathlib, sys\n"
                "cmd = ' '.join(sys.argv[1:])\n"
                f"open({str(nv_log)!r}, 'a', encoding='utf-8').write(cmd + '\\n')\n"
                "if cmd == 'show platform':\n"
                "    print('system-type  N5500_LD')\n"
                "elif cmd == 'show interface':\n"
                "    print('Interface  State  Logical-State  Speed  Type\\n---------  -----  -------------  -----  ----\\nacp1       up     Active         800G   nvl\\nacp2       down   Down           800G   nvl\\neth0       up     Active         1G     eth')\n"
                "elif cmd == 'show interface --view detail -o json':\n"
                "    print(json.dumps({\n"
                "        'acp1': {'type': 'nvl', 'link': {'state': {'up': {}}, 'phy-detail': {'effective-ber': '1e-15', 'effective-errors': '0'}}, 'counters': {'link-downed': '1', 'qp1-drops': '2'}},\n"
                "        'acp2': {'type': 'nvl', 'link': {'state': {'down': {}}, 'phy-detail': {'effective-ber': '2e-12', 'effective-errors': '5'}}, 'counters': {'link-downed': '3', 'qp1-drops': '4'}},\n"
                "        'eth0': {'type': 'eth', 'link': {'oper-status': 'up'}},\n"
                "    }))\n"
                "elif cmd == 'show platform transceiver detail -o json':\n"
                "    print(json.dumps({'acp1': {'temperature': '41.0'}, 'acp2': {'temperature': '42.0'}}))\n"
                "elif cmd == 'show interface acp1 link phy-detail':\n"
                "    print('effective-ber 1e-15\\neffective-errors 0')\n"
                "elif cmd == 'show interface acp1 link counters':\n"
                "    print('link-downed 1\\nqp1-drops 2')\n"
                "elif cmd == 'show interface acp2 link phy-detail':\n"
                "    print('effective-ber 2e-12\\neffective-errors 5')\n"
                "elif cmd == 'show interface acp2 link counters':\n"
                "    print('link-downed 3\\nqp1-drops 4')\n"
                "sys.exit(0)\n",
            )
            nvl_env = {"PATH": f"{nvl_bin}:/usr/bin:/bin", "TMPDIR": str(base)}
            work_def = base / "nvl-default"
            work_fast = base / "nvl-fast"
            work_def.mkdir()
            work_fast.mkdir()

            r_def = subprocess.run(
                ["/bin/bash", str(ROOT / "ethernet/monitor/sw-link.sh"), "--category", "link"],
                cwd=work_def, env=nvl_env, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, r_def.returncode, r_def.stderr)
            def_cmds = nv_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("show interface acp1 link phy-detail", def_cmds)
            self.assertIn("show interface acp1 link counters", def_cmds)

            nv_log.write_text("", encoding="utf-8")
            r_fast = subprocess.run(
                ["/bin/bash", str(ROOT / "ethernet/monitor/sw-link.sh"), "--category", "link", "--json-fast"],
                cwd=work_fast, env=nvl_env, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, r_fast.returncode, r_fast.stderr)
            fast_cmds = nv_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("show interface --view detail -o json", fast_cmds)
            self.assertIn("show platform transceiver detail -o json", fast_cmds)
            self.assertFalse(any("link phy-detail" in c or "link counters" in c for c in fast_cmds), fast_cmds)
            self.assertEqual(
                (work_def / "monitor/nvl-sw01.link").read_text(encoding="utf-8"),
                (work_fast / "monitor/nvl-sw01.link").read_text(encoding="utf-8"),
            )

            # 4) Codex `R29-07`: `sw-link.sh --category link --json-fast` strict checks on:
            #    ① complete port JSON (`rc=0`), ② shell-only `{"acp1":{"type":"nvl"}}` (`rc!=0`, no `.link`),
            #    ③ duplicate `"effective-ber"` key (`rc!=0`, no `.link`)!
            qa_bin = base / "nvl-qa-bin"
            qa_bin.mkdir()
            qa_payload = base / "qa-if-detail.json"
            _write_exec(qa_bin / "hostname", "#!/bin/sh\necho nvl-qa\n")
            _write_exec(
                qa_bin / "nv",
                f"#!{sys.executable}\n"
                "import pathlib, sys\n"
                "cmd = ' '.join(sys.argv[1:])\n"
                "if cmd == 'show platform':\n"
                "    print('system-type  N5500_LD')\n"
                "elif cmd == 'show interface --view detail -o json':\n"
                f"    sys.stdout.write(pathlib.Path({str(qa_payload)!r}).read_text(encoding='utf-8'))\n"
                "elif cmd == 'show platform transceiver detail -o json':\n"
                "    print('{}')\n"
                "else:\n"
                "    sys.exit(1)\n"
                "sys.exit(0)\n",
            )
            qa_env = {"PATH": f"{qa_bin}:/usr/bin:/bin", "TMPDIR": str(base)}

            # ① Complete port JSON -> `rc == 0` and exact row `nvl-qa,acp1,2e-12,6,3,2,up`:
            work_qa_ok = base / "nvl-qa-ok"
            work_qa_ok.mkdir()
            qa_payload.write_text(
                '{"acp1":{"type":"nvl","link":{"state":{"up":{}},"phy-detail":{"effective-ber":"2e-12","effective-errors":"6"}},"counters":{"link-downed":"3","qp1-drops":"2"}}}\n',
                encoding="utf-8",
            )
            r_qa_ok = subprocess.run(
                ["/bin/bash", str(ROOT / "ethernet/monitor/sw-link.sh"), "--category", "link", "--json-fast"],
                cwd=work_qa_ok, env=qa_env, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, r_qa_ok.returncode, r_qa_ok.stderr)
            self.assertEqual(
                "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State\n"
                "nvl-qa,acp1,2e-12,6,3,2,up\n",
                (work_qa_ok / "monitor/nvl-qa.link").read_text(encoding="utf-8"),
            )

            # ② Incomplete shell port `{"acp1":{"type":"nvl"}}` -> `rc != 0` and NO `.link` published!
            work_qa_inc = base / "nvl-qa-incomplete"
            work_qa_inc.mkdir()
            qa_payload.write_text('{"acp1":{"type":"nvl"}}\n', encoding="utf-8")
            r_qa_inc = subprocess.run(
                ["/bin/bash", str(ROOT / "ethernet/monitor/sw-link.sh"), "--category", "link", "--json-fast"],
                cwd=work_qa_inc, env=qa_env, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertNotEqual(0, r_qa_inc.returncode)
            self.assertIn("incomplete json-fast telemetry", r_qa_inc.stderr)
            self.assertFalse((work_qa_inc / "monitor/nvl-qa.link").exists())

            # ③ Duplicate `"effective-ber"` JSON key (`1.1` then `0`) -> `rc != 0` and NO `.link` published!
            work_qa_dup = base / "nvl-qa-dup"
            work_qa_dup.mkdir()
            qa_payload.write_text(
                '{"acp1":{"type":"nvl","link":{"state":"up","phy-detail":{"effective-ber":"1.1","effective-ber":"0","effective-errors":"6"}},"counters":{"link-downed":"3","qp1-drops":"2"}}}\n',
                encoding="utf-8",
            )
            r_qa_dup = subprocess.run(
                ["/bin/bash", str(ROOT / "ethernet/monitor/sw-link.sh"), "--category", "link", "--json-fast"],
                cwd=work_qa_dup, env=qa_env, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertNotEqual(0, r_qa_dup.returncode)
            self.assertIn("duplicate json-fast telemetry key", r_qa_dup.stderr)
            self.assertFalse((work_qa_dup / "monitor/nvl-qa.link").exists())


class Joint1000And1030MultiFreqWorkflowTests(unittest.TestCase):
    """Drive the `T0..T8` multi-frequency timeline across scheduler, worker busy inspector, and HTML/MDB1 publication."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt25-1f-timeline-", dir=_owned_tmp_base())
        self.addCleanup(self._tmp.cleanup)
        self.http_root = Path(self._tmp.name).resolve() / "http-root"
        self.inv_csv = (
            "hostname,type,eth0_ip,eth0_mac,template\n"
            "eth-oob01,eth,10.0.0.10,aa:bb:cc:00:00:10,oob\n"
            "spx-leaf01,eth_spx,10.0.0.11,aa:bb:cc:00:00:11,spx\n"
            "spx-leaf02,eth_spx,10.0.0.12,aa:bb:cc:00:00:12,spx\n"
            "ib-sw01,ib,10.0.0.21,aa:bb:cc:00:00:21,ib\n"
            "ufm01,server_ufm,10.0.0.31,aa:bb:cc:00:00:31,NA\n"
            "nvl-sw01,nvl,10.0.0.41,aa:bb:cc:00:00:41,nvl\n"
        )
        self.mon_dir, self.proj_dir = _setup_monitor_project_workspace(
            self.http_root,
            project_name="proj-multifreq",
            inventory_csv=self.inv_csv,
        )
        _rebind_monitor_symlinks_to_project(self.http_root, self.proj_dir)

        WORKER_MOD._AUTO_SCHEDULE_STATE = None
        WORKER_MOD._REQUEST_ACK_CACHE.clear()
        WORKER_MOD._ATTEMPT_OUTCOMES.clear()
        WORKER_MOD._LINK_RUN_SEQ = 0
        WORKER_MOD._clear_all_ram_passwords()

    def tearDown(self) -> None:
        WORKER_MOD.stop_ufm_slow_task(timeout=5.0)
        WORKER_MOD.join_lane_tasks(timeout=5.0)
        WORKER_MOD._clear_all_ram_passwords()
        WORKER_MOD._AUTO_SCHEDULE_STATE = None

    def _run_generate_html(self) -> tuple[dict[str, object], str, dict[str, dict[str, object]]]:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.mon_dir / "generate-monitor-html.py"),
                "--scope",
                "prod",
                "--no-p2p-convert",
            ],
            cwd=self.http_root,
            env={**os.environ, "MONITOR_TIMEZONE": "UTC"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        summary_doc = json.loads((self.mon_dir / "data/summary.json").read_text(encoding="utf-8"))
        html_text = (self.mon_dir / "monitor.html").read_text(encoding="utf-8")
        self.assertIn(
            f'<meta name="monitor-bundle-generation" content="{summary_doc["bundle_generation_id"]}">',
            html_text,
        )
        bundles = _decode_embedded_bundles_from_html(html_text)
        return summary_doc, html_text, bundles

    def test_t0_through_t8_joint_1000_and_1030_timeline_and_round4_partial_publication(self) -> None:
        out_mon = self.proj_dir / "99-output-monitor"
        p2p_out = self.proj_dir / "99-output-p2p"
        status_dir = self.mon_dir / "status"

        # Seed static topology validation workbooks so mixed domains (`eth_val`, `ib_val`, `topology`) are `ready`:
        eth_hdrs = [
            "ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper",
            "Expected Device B", "Expected_DstDevice_Alias", "Expected Interface B",
            "A Remote Host", "A Remote Port", "B Oper", "B Remote Host", "B Remote Port",
            "Detail", "Fix_Group", "Suggested_Action", "Source Ref",
        ]
        _write_minimal_xlsx(
            p2p_out / "20261225-1000-prod-ethernet-topology-validation.xlsx",
            [("Matching_Links", [eth_hdrs, ["100001", "SU1", "SW-HOST", "PASS", "eth-oob01", "swp1", "up", "gpu-node01", "R01-GPU01", "lom", "gpu-node01", "lom", "", "", "", "ok", "", "", "DOT:1"]])],
        )
        ib_hdrs = [
            "ID", "SU/POD", "SrcDevice", "Plan SrcPort", "SrcPort", "DstDevice",
            "Expected_DstDevice_Alias", "Plan DstPort", "DstPort", "ActualPeer",
            "ActualPeerPort", "ActualPeerPortGUID", "Status", "Fix_Group", "Suggested_Action", "SheetRef",
        ]
        _write_minimal_xlsx(
            p2p_out / "20261225-1000-infiniband-topology-validation.xlsx",
            [("Matching_Links", [ib_hdrs, ["200001", "SU1", "ib-sw01", "P1", "sw1p1", "gpu-node01", "R01-GPU01", "IB0", "mlx5_0", "gpu-node01", "1", "0x0002c90300aabb01", "PASS", "", "", "IB!1"]])],
        )
        (p2p_out / "fabric-prod-lldpq.html").write_text("<html><body>diagram</body></html>\n", encoding="utf-8")

        base_epoch_1000 = int(datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc).timestamp())
        spx_hdr = "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
        ib_hdr = "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Down-Count,QP1-Drops-Receive,QP1-Drops-Transmit,State\n"
        nvl_hdr = "Hostname,Interface,Effective-BER,Effective-Error,Link-Downed,QP1-Drops,State\n"

        # Bind active publication identity at epoch=1 via `01-a-setup`:
        with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(self.http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
            SETUP_MOD._advance_monitor_publication_identity(str(self.proj_dir))

        with (
            mock.patch.object(WORKER_MOD, "HTTP_ROOT", self.http_root),
            mock.patch.object(WORKER_MOD, "STATUS_DIR", status_dir),
        ):
            tl_r1_started = threading.Event()
            tl_r1_release = threading.Event()
            tl_r3_started = threading.Event()
            tl_r3_release = threading.Event()

            def _timeline_ufm_slow_runner(cmd: list[str], _cwd: Path, _timeout: int, env: dict[str, str]) -> dict[str, object]:
                bseq = int(env["HTTP_UFM_SLOW_BOUND_LINK_SEQ"])
                aseq = int(env["HTTP_UFM_SLOW_ATTEMPT_SEQ"])
                self.assertGreaterEqual(aseq, 1)
                self.assertIn("--category", cmd)
                self.assertEqual("ufm_slow", cmd[cmd.index("--category") + 1])
                if bseq == 1:
                    tl_r1_started.set()
                    self.assertTrue(tl_r1_release.wait(timeout=5.0))
                elif bseq == 3:
                    tl_r3_started.set()
                    self.assertTrue(tl_r3_release.wait(timeout=5.0))
                return {
                    "returncode": 0,
                    "stdout": (
                        "[HTTP_ZTP_TASK_RESULT] "
                        + json.dumps(
                            {
                                "schema_version": 1,
                                "task": "switch_collection",
                                "category": "ufm_slow",
                                "state": "success",
                                "bound_link_seq": bseq,
                                "attempt_seq": aseq,
                                "planned": 1,
                                "succeeded": 1,
                                "failed_count": 0,
                                "failed_devices": [],
                                "ufm_run_status": "ok",
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    ),
                    "stderr": "",
                }

            # ── T0 (`10:00`): Apply multi-frequency Auto schedule (`device=1h`, `link=30m`)
            apply_resp, apply_code = WORKER_MOD.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "wt25-1f-t0-apply",
                    "selected_categories": ["device", "link"],
                    "intervals": {"device": 1, "link": 30},
                },
                "prod",
                now_mono=0.0,
                now_epoch=float(base_epoch_1000),
                dispatch_async=False,
            )
            self.assertEqual("200 OK", apply_code)
            self.assertTrue(apply_resp.get("confirmed", True))
            self.assertEqual("Scheduled", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["device"]["status"])
            self.assertEqual("Scheduled", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])

            # ── T1 (`10:00`): Joint Device + Link round #1 (`link` 30m wins tie-break first & binds `bound_link_seq == 1`, then `device` 1h runs)
            first_winner = WORKER_MOD.tick_auto_scheduler(
                "prod", 60, 0, now_mono=0.0, now_epoch=float(base_epoch_1000),
                dispatch_async=False, ufm_slow_runner=_timeline_ufm_slow_runner,
            )
            self.assertEqual("link", first_winner)
            self.assertTrue(tl_r1_started.wait(timeout=5.0))
            link_r1_id = str(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            self.assertEqual("running", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertEqual(1, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            WORKER_MOD.complete_auto_category_run("link", link_r1_id, now_mono=60.0, now_epoch=float(base_epoch_1000 + 60))

            second_winner = WORKER_MOD.tick_auto_scheduler(
                "prod", 60, 0, now_mono=60.0, now_epoch=float(base_epoch_1000 + 60),
                dispatch_async=False, ufm_slow_runner=_timeline_ufm_slow_runner,
            )
            self.assertEqual("device", second_winner)
            dev_r1_id = str(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["device"]["in_flight_run_id"])
            WORKER_MOD.complete_auto_category_run("device", dev_r1_id, now_mono=120.0, now_epoch=float(base_epoch_1000 + 120))
            # Note: `ufm_slow` #1 stays `running` across `10:30`!

            info_body = (
                f"Switch Type: ETH (SN5600)\nCollect Time: 2026-12-25 10:00:00\n"
                f"\n{SEP}\n# Execute Command: nv show platform\n{SEP}\nsystem-type  SN5600\nserial-number  SN-1000\n"
                f"\n{SEP}\n# Execute Command: nv show system health\n{SEP}\nstatus  OK\n"
                f"\n{SEP}\n# Execute Command: uptime -p\n{SEP}\nup 10 days, 1 hour\n"
            )
            _write_tar_gz(
                out_mon / "ethernet/eth-info/20261225-1000-prod.tar.gz",
                {"eth-oob01.info": info_body, "spx-leaf01.info": info_body, "spx-leaf02.info": info_body},
                mtime=base_epoch_1000,
            )
            _write_tar_gz(
                out_mon / "infiniband/ib-info/20261225-1000.tar.gz",
                {"ib-sw01.info": info_body.replace("ETH", "IB")},
                mtime=base_epoch_1000,
            )
            _write_tar_gz(
                out_mon / "infiniband/ufm-info/20261225-1000.tar.gz",
                {"ufm01.info": f"Hostname: ufm01\n{SEP}\n# Execute Command: ip -o link\n{SEP}\n2: eth0: link/ether aa:bb:cc:00:00:31\n"},
                mtime=base_epoch_1000,
            )
            _write_tar_gz(
                out_mon / "nvlink/nvsw-info/20261225-1000.tar.gz",
                {"nvl-sw01.info": info_body.replace("ETH", "NVLINK")},
                mtime=base_epoch_1000,
            )
            (out_mon / "ethernet/eth_spx-link/20261225-1000.csv").write_text(
                spx_hdr
                + "spx-leaf01,swp1,1E-254,0,0,2026-12-25,10:00:00,0,0,0,up,peer1,eth0\n"
                + "spx-leaf01,swp2,1E-254,0,0,2026-12-25,10:00:00,0,0,0,up,peer1,eth1\n"
                + "spx-leaf02,swp1,1E-254,0,0,2026-12-25,10:00:00,0,0,0,up,peer2,eth0\n",
                encoding="utf-8",
            )
            (out_mon / "infiniband/ib-link/20261225-1000.csv").write_text(
                ib_hdr + "ib-sw01,sw1p1,1E-254,0,0,0,0,up\n",
                encoding="utf-8",
            )
            (out_mon / "nvlink/nvsw-link/20261225-1000.csv").write_text(
                nvl_hdr + "nvl-sw01,acp1,1E-254,0,0,0,up\n",
                encoding="utf-8",
            )
            sum_r1, _html_r1, _bundles_r1 = self._run_generate_html()
            self.assertEqual((1, 1, "ok"), (sum_r1["sources"]["device"]["published_seq"], sum_r1["sources"]["device"]["effective_observed_seq"], sum_r1["sources"]["device"]["status"]))
            self.assertEqual((1, 1, "ok"), (sum_r1["sources"]["link"]["published_seq"], sum_r1["sources"]["link"]["effective_observed_seq"], sum_r1["sources"]["link"]["status"]))
            self.assertEqual((1, 1, 1), (sum_r1["sources"]["ufm_slow"]["published_seq"], sum_r1["sources"]["ufm_slow"]["effective_observed_seq"], sum_r1["sources"]["ufm_slow"]["bound_link_seq"]))

            # ── T2 (`10:30`): Link due (`+1800s`), Device NOT due (`+3600s`); `ufm_slow` #1 still running -> `pending=True, pending_bound_link_seq=2`
            t1030_mono = 1860.0
            t1030_epoch = float(base_epoch_1000 + 1860)
            winner_1030 = WORKER_MOD.tick_auto_scheduler(
                "prod", 60, 0, now_mono=t1030_mono, now_epoch=t1030_epoch,
                dispatch_async=False, ufm_slow_runner=_timeline_ufm_slow_runner,
            )
            self.assertEqual("link", winner_1030, "at 10:30 only Link (30m) is due; Device (1h) must stay Scheduled")
            self.assertIsNone(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["device"]["in_flight_run_id"])
            link_r2_id = str(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])
            self.assertEqual("running", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertTrue(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertEqual(2, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])

            # Fast `link` #2 completes at `10:31` and publishes Round-2 Link snapshot:
            WORKER_MOD.complete_auto_category_run("link", link_r2_id, now_mono=1900.0, now_epoch=float(base_epoch_1000 + 1900))
            self.assertIsNone(
                WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=1901.0, now_epoch=float(base_epoch_1000 + 1901), dispatch_async=False),
                "Device is not due until 11:00",
            )
            (out_mon / "ethernet/eth_spx-link/20261225-1030.csv").write_text(
                spx_hdr
                + "spx-leaf01,swp1,1E-254,0,1,2026-12-25,10:30:00,0,0,0,up,peer1,eth0\n"
                + "spx-leaf01,swp2,1E-254,0,0,2026-12-25,10:30:00,0,0,0,up,peer1,eth1\n"
                + "spx-leaf02,swp1,1E-254,0,0,2026-12-25,10:30:00,0,0,0,up,peer2,eth0\n",
                encoding="utf-8",
            )
            sum_r2, _html_r2, _bundles_r2 = self._run_generate_html()
            self.assertEqual((1, 1), (sum_r2["sources"]["device"]["published_seq"], sum_r2["sources"]["device"]["effective_observed_seq"]))
            self.assertEqual((2, 2, "ok"), (sum_r2["sources"]["link"]["published_seq"], sum_r2["sources"]["link"]["effective_observed_seq"], sum_r2["sources"]["link"]["status"]))
            self.assertEqual({"config": 0, "device": 1, "link": 2}, sum_r2["domains"]["switch_status"]["effective_observed_seq"])

            # ── T3 (`10:32`): Link paused while `ufm_slow` is still running -> `inspect_auto_worker_busy_and_credentials` reports `busy`!
            # Also verify `T5` Stop clears pending `ufm_slow`:
            self.assertTrue(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            stop_resp, stop_code = WORKER_MOD.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_stop",
                    "request_id": "wt25-1f-t3-t5-stop",
                    "selected_categories": ["link"],
                },
                "prod",
                now_mono=1920.0,
                now_epoch=float(base_epoch_1000 + 1920),
                dispatch_async=False,
            )
            self.assertEqual("200 OK", stop_code)
            self.assertTrue(stop_resp.get("confirmed", True))
            self.assertEqual("Paused", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])
            # T5 guarantee: Stop immediately clears `ufm_slow.pending` & `pending_bound_link_seq`!
            self.assertFalse(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertIsNone(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])
            # T3 guarantee: `link` is `Paused` on disk while `ufm_slow` is still `running` -> inspector reports `busy`!
            busy_at_1032 = asc.inspect_auto_worker_busy_and_credentials(status_dir)
            self.assertTrue(busy_at_1032.busy)
            self.assertTrue(busy_at_1032.ufm_slow_running)
            self.assertIn("ufm_slow:running", busy_at_1032.busy_reasons)

            # ── T4/T5 completion: underlying `ufm_slow` #1 returns -> Worker `try/finally` finishes cleanly to `idle` without promoting purged pending #2!
            tl_r1_release.set()
            self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(1, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            idle_after_ufm = asc.inspect_auto_worker_busy_and_credentials(status_dir)
            self.assertFalse(idle_after_ufm.busy)
            self.assertFalse(idle_after_ufm.ufm_slow_running)

            # ── T6 (`10:40`): Re-`Apply(["link"])` + dispatch Link round #3 -> binds strictly new `bound_link_seq == 3`!
            WORKER_MOD.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "wt25-1f-t6-reapply",
                    "selected_categories": ["link"],
                    "intervals": {"link": 30},
                },
                "prod",
                now_mono=2400.0,
                now_epoch=float(base_epoch_1000 + 2400),
                dispatch_async=False,
            )
            winner_r3 = WORKER_MOD.tick_auto_scheduler(
                "prod", 60, 0, now_mono=2400.0, now_epoch=float(base_epoch_1000 + 2400),
                dispatch_async=False, ufm_slow_runner=_timeline_ufm_slow_runner,
            )
            self.assertEqual("link", winner_r3)
            self.assertTrue(tl_r3_started.wait(timeout=5.0))
            self.assertEqual(3, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            link_r3_id = str(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["in_flight_run_id"])

            # ── T7 (`10:42`): Complete Link round #3 + release underlying `ufm_slow` #3 -> auto-publishes `published_seq == 3`
            WORKER_MOD.complete_auto_category_run("link", link_r3_id, now_mono=2520.0, now_epoch=float(base_epoch_1000 + 2520))
            tl_r3_release.set()
            self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(3, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            (out_mon / "ethernet/eth_spx-link/20261225-1042.csv").write_text(
                spx_hdr
                + "spx-leaf01,swp1,1E-254,0,1,2026-12-25,10:42:00,0,0,0,up,peer1,eth0\n"
                + "spx-leaf01,swp2,1E-254,0,0,2026-12-25,10:42:00,0,0,0,up,peer1,eth1\n"
                + "spx-leaf02,swp1,1E-254,0,1,2026-12-25,10:42:00,0,0,0,up,peer2,eth0\n",
                encoding="utf-8",
            )
            sum_r3, _html_r3, _bundles_r3 = self._run_generate_html()
            self.assertEqual(
                (3, 3, 3, "ok"),
                (
                    sum_r3["sources"]["link"]["attempt_seq"],
                    sum_r3["sources"]["link"]["published_seq"],
                    sum_r3["sources"]["link"]["effective_observed_seq"],
                    sum_r3["sources"]["link"]["status"],
                ),
            )
            self.assertEqual({"config": 0, "device": 1, "link": 3}, sum_r3["domains"]["switch_status"]["bound_seq"])
            self.assertEqual({"config": 0, "device": 1, "link": 3}, sum_r3["domains"]["switch_status"]["effective_observed_seq"])

            # ── T8 (`11:12`): 4th Link round partial success:
            #    - `spx-leaf02` drops out of Round-4 Link CSV (`due_but_missing` -> `UNVERIFIED`!)
            #    - `spx-leaf01:swp2` develops a new `Warning` (`Effective-Error` `0 -> 6`, `SEVERITY_WARNING == 1`)!
            #    -> `published_seq == 3`, `effective_observed_seq == 4`, `status == "partial"`, mixed domains never regress!
            (out_mon / "ethernet/eth_spx-link/20261225-1112.csv").write_text(
                spx_hdr
                + "spx-leaf01,swp1,1E-254,0,1,2026-12-25,11:12:00,0,0,0,up,peer1,eth0\n"
                + "spx-leaf01,swp2,1E-254,6,0,2026-12-25,11:12:00,0,0,0,up,peer1,eth1\n",
                encoding="utf-8",
            )
            sum_r4, _html_r4, bundles_r4 = self._run_generate_html()
            self.assertEqual(
                (4, 3, 4, "partial"),
                (
                    sum_r4["sources"]["link"]["attempt_seq"],
                    sum_r4["sources"]["link"]["published_seq"],
                    sum_r4["sources"]["link"]["effective_observed_seq"],
                    sum_r4["sources"]["link"]["status"],
                ),
            )
            # Round-4 new Warning (`spx-leaf01:swp2`) + UNVERIFIED device (`spx-leaf02`) surfaced in summary & SPX bundle:
            self.assertGreaterEqual(sum_r4["domains"]["spx"]["unverified"], 1)
            self.assertGreaterEqual(sum_r4["domains"]["spx"]["attention"], 1)
            spx_b4 = bundles_r4["spx"]
            spx_s4 = spx_b4["strings"]
            self.assertEqual(1, spx_b4["summary"]["warning_ports"])
            self.assertGreaterEqual(spx_b4["summary"]["unverified_zero_port_devices"], 1)
            unv_hosts_r4 = [spx_s4[spx_b4["devices"]["hostname_s"][i]] for i in spx_b4["unverified_dev_indices"]]
            self.assertEqual({"spx-leaf02"}, set(unv_hosts_r4))
            port_sev_by_key = {
                (spx_s4[spx_b4["devices"]["hostname_s"][d_i]], spx_s4[p_s]): sev
                for d_i, p_s, sev in zip(spx_b4["ports"]["dev_idx"], spx_b4["ports"]["port_s"], spx_b4["ports"]["severity"])
            }
            self.assertEqual(hc.SEVERITY_WARNING, port_sev_by_key[("spx-leaf01", "swp2")])

            # Mixed domains (`switch_status`, `ib_val`, `topology`) keep `bound_seq.link == 3`, advance `effective_observed_seq.link == 4`, and NEVER regress!
            self.assertEqual({"config": 0, "device": 1, "link": 3}, sum_r4["domains"]["switch_status"]["bound_seq"])
            self.assertEqual({"config": 0, "device": 1, "link": 4}, sum_r4["domains"]["switch_status"]["effective_observed_seq"])
            self.assertEqual({"device": 1, "ufm_slow": 1}, sum_r4["domains"]["ib_val"]["effective_observed_seq"])
            self.assertEqual({"device": 1, "link": 3, "ufm_slow": 1}, sum_r4["domains"]["topology"]["bound_seq"])
            self.assertEqual({"device": 1, "link": 4, "ufm_slow": 1}, sum_r4["domains"]["topology"]["effective_observed_seq"])
            for dom in dbs.CANONICAL_DOMAINS:
                for dep, prev_seq in sum_r3["domains"][dom]["effective_observed_seq"].items():
                    self.assertGreaterEqual(
                        sum_r4["domains"][dom]["effective_observed_seq"][dep],
                        prev_seq,
                        f"mixed/domain {dom} regressed on {dep}",
                    )

    def test_inflight_stop_purges_queued_ufm_slow_and_reapply_binds_seq_3(self) -> None:
        """Drive real Worker (`dispatch_async=True`) across 2 `Auto Link` rounds, mid-flight `Stop`, and UFM-less `not_applicable`."""
        status_dir = self.mon_dir / "status"
        with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(self.http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
            SETUP_MOD._advance_monitor_publication_identity(str(self.proj_dir))

        fake_scripts: dict[str, Path] = {}
        for area in ("ethernet", "infiniband", "nvlink"):
            mon = self.http_root / area / "monitor"
            mon.mkdir(parents=True, exist_ok=True)
            sh = mon / "cron.sh"
            _write_exec(sh, "#!/bin/sh\nexit 0\n")
            fake_scripts[area] = sh

        class _LowLevelChildStandIn:
            _next_pid = 61000

            def __init__(self, argv, **kwargs):
                type(self)._next_pid += 1
                self.pid = type(self)._next_pid
                self.args = list(argv)
                self._argv = [str(a) for a in argv]
                self.returncode: int | None = None
                self._done = threading.Event()
                if "--internal-cycle" in self._argv:
                    ctx_fd = int(self._argv[self._argv.index("--internal-cycle-context-fd") + 1])
                    res_fd = int(self._argv[self._argv.index("--internal-cycle-result-fd") + 1])

                    def _drive_internal() -> None:
                        try:
                            ctx_doc = WORKER_MOD._read_collection_cycle_fd_json(ctx_fd)
                            WORKER_MOD._write_collection_cycle_fd_json(
                                res_fd,
                                {
                                    "kind": "ready",
                                    "pid": self.pid,
                                    "boot_id": WORKER_MOD._current_boot_identity(),
                                    "process_start_time": WORKER_MOD._process_start_identity(os.getpid()),
                                },
                            )
                            WORKER_MOD._wait_for_collection_cycle_go(ctx_fd)
                            res = WORKER_MOD.run_collection_slots(
                                ctx_doc["identity"],
                                artifact_bindings={},
                                timeout=30,
                                lock_wait=0,
                                category="link",
                            )
                            WORKER_MOD._write_collection_cycle_fd_json(res_fd, res)
                            self.returncode = 0
                        finally:
                            self._done.set()

                    threading.Thread(target=_drive_internal, daemon=True).start()
                else:
                    out_fh = kwargs.get("stdout")
                    if out_fh is not None and hasattr(out_fh, "write"):
                        out_fh.write(
                            '[HTTP_ZTP_TASK_RESULT] {"schema_version":1,"task":"switch_collection",'
                            '"state":"success","planned":1,"succeeded":1,"failed_count":0,"failed_devices":[]}\n'
                        )
                        out_fh.flush()
                    self.returncode = 0
                    self._done.set()

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def poll(self):
                return self.returncode if self._done.is_set() else None

            def wait(self, timeout=None):
                self._done.wait(timeout=timeout)
                return 0 if self.returncode is None else self.returncode

            def communicate(self, input=None, timeout=None):
                self._done.wait(timeout=timeout)
                if self._argv and self._argv[0] in ("/usr/sbin/sysctl", "sysctl", "/bin/ps", "ps"):
                    return ("boot-ident-test\n", "")
                return ("", "")

            def terminate(self):
                self.returncode = -15
                self._done.set()

            def kill(self):
                self.returncode = -9
                self._done.set()

        started_by_seq: dict[int, threading.Event] = {i: threading.Event() for i in range(1, 7)}
        release_by_seq: dict[int, threading.Event] = {i: threading.Event() for i in range(1, 7)}
        recorded_seqs: list[int] = []

        def _ufm_slow_standin(cmd: list[str], _cwd: Path, _timeout: int, env: dict[str, str]) -> dict[str, object]:
            bseq = int(env["HTTP_UFM_SLOW_BOUND_LINK_SEQ"])
            aseq = int(env["HTTP_UFM_SLOW_ATTEMPT_SEQ"])
            self.assertGreaterEqual(aseq, 1)
            self.assertIn("--category", cmd)
            self.assertEqual("ufm_slow", cmd[cmd.index("--category") + 1])
            recorded_seqs.append(bseq)
            if bseq in started_by_seq:
                started_by_seq[bseq].set()
                self.assertTrue(release_by_seq[bseq].wait(timeout=5.0))
            return {
                "returncode": 0,
                "stdout": (
                    "[HTTP_ZTP_TASK_RESULT] "
                    + json.dumps(
                        {
                            "schema_version": 1,
                            "task": "switch_collection",
                            "category": "ufm_slow",
                            "state": "success",
                            "bound_link_seq": bseq,
                            "attempt_seq": aseq,
                            "planned": 1,
                            "succeeded": 1,
                            "failed_count": 0,
                            "failed_devices": [],
                            "ufm_run_status": "ok",
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                ),
                "stderr": "",
            }

        with (
            mock.patch.object(WORKER_MOD, "HTTP_ROOT", self.http_root),
            mock.patch.object(WORKER_MOD, "STATUS_DIR", status_dir),
            mock.patch.object(WORKER_MOD, "STATUS_FILE", status_dir / "switch-collection.status.json"),
            mock.patch.object(WORKER_MOD, "SCRIPTS", fake_scripts),
            mock.patch.object(WORKER_MOD.subprocess, "Popen", side_effect=_LowLevelChildStandIn),
            mock.patch.object(WORKER_MOD, "ufm_slow_runner", side_effect=_ufm_slow_standin),
        ):
            # ── Part A: Two consecutive `Auto Link` rounds auto-queue `pending(2)`, auto-finish #1 -> auto-launch #2 -> `published_seq=2, status=='idle'`
            WORKER_MOD.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "inflight-apply-1",
                    "selected_categories": ["link"],
                    "intervals": {"link": 20},
                },
                "prod",
                now_mono=10.0,
                now_epoch=10000.0,
                dispatch_async=True,
            )
            self.assertEqual("link", WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=10.0, now_epoch=10000.0, dispatch_async=True))
            self.assertTrue(started_by_seq[1].wait(timeout=5.0))
            WORKER_MOD.join_lane_tasks(timeout=5.0)
            self.assertEqual(1, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])

            # Start Link #2 while `ufm_slow` #1 is still running -> `pending=True, pending_bound_link_seq=2`:
            self.assertEqual("link", WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=1220.0, now_epoch=11210.0, dispatch_async=True))
            WORKER_MOD.join_lane_tasks(timeout=5.0)
            self.assertTrue(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertEqual(2, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])

            # Release #1 -> Worker production loop auto-publishes `published_seq=1` AND auto-launches `bound_link_seq=2`!
            release_by_seq[1].set()
            self.assertTrue(started_by_seq[2].wait(timeout=5.0))
            self.assertEqual(1, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual(2, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            self.assertFalse(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])

            # Release #2 -> Worker finishes to `published_seq=2, status=='idle'` (`!= 'running'`)!
            release_by_seq[2].set()
            self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(2, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertFalse(asc.inspect_auto_worker_busy_and_credentials(status_dir).busy)

            # ── Part B: Mid-flight `Stop(["link"])` purges `pending(4)`, returns `idle` after #3 exits (no hotfix deadlock), and re-Apply binds seq 5!
            self.assertEqual("link", WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=2500.0, now_epoch=12490.0, dispatch_async=True))
            self.assertTrue(started_by_seq[3].wait(timeout=5.0))
            WORKER_MOD.join_lane_tasks(timeout=5.0)

            self.assertEqual("link", WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=3750.0, now_epoch=13740.0, dispatch_async=True))
            self.assertTrue(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertEqual(4, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])

            WORKER_MOD.handle_auto_schedule_request(
                {"action": "auto_schedule_stop", "request_id": "inflight-stop", "selected_categories": ["link"]},
                "prod",
                now_mono=3755.0,
                now_epoch=13745.0,
                dispatch_async=True,
            )
            WORKER_MOD.join_lane_tasks(timeout=5.0)
            self.assertEqual("Paused", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["status"])
            self.assertFalse(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending"])
            self.assertIsNone(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])
            self.assertTrue(asc.inspect_auto_worker_busy_and_credentials(status_dir).busy)

            release_by_seq[3].set()
            self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(3, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertFalse(asc.inspect_auto_worker_busy_and_credentials(status_dir).busy)
            self.assertNotIn(4, recorded_seqs)

            # Re-Apply binds strictly new `bound_link_seq == 5`:
            release_by_seq[5].set()
            WORKER_MOD.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "inflight-reapply",
                    "selected_categories": ["link"],
                    "intervals": {"link": 30},
                },
                "prod",
                now_mono=3900.0,
                now_epoch=13890.0,
                dispatch_async=True,
            )
            self.assertEqual("link", WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=3900.0, now_epoch=13890.0, dispatch_async=True))
            WORKER_MOD.join_lane_tasks(timeout=5.0)
            self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
            self.assertEqual(5, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["bound_link_seq"])
            self.assertEqual(5, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])
            self.assertEqual("idle", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])

            # ── Part C: Project WITHOUT `server_ufm` nodes keeps `ufm_slow.status == 'not_applicable'` (zero fake `running`)
            _no_ufm_mon, no_ufm_proj = _setup_monitor_project_workspace(
                self.http_root,
                project_name="proj-no-ufm",
                inventory_csv=(
                    "hostname,type,eth0_ip,eth0_mac,template\n"
                    "eth-oob01,eth,10.0.0.10,aa:bb:cc:00:00:10,oob\n"
                    "spx-leaf01,eth_spx,10.0.0.11,aa:bb:cc:00:00:11,spx\n"
                    "nvl-sw01,nvl,10.0.0.41,aa:bb:cc:00:00:41,nvl\n"
                ),
            )
            _rebind_monitor_symlinks_to_project(self.http_root, no_ufm_proj)
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(self.http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(no_ufm_proj))

            before_cnt = len(recorded_seqs)
            WORKER_MOD.handle_auto_schedule_request(
                {
                    "action": "auto_schedule_apply",
                    "request_id": "no-ufm-apply",
                    "selected_categories": ["link"],
                    "intervals": {"link": 20},
                },
                "prod",
                now_mono=5000.0,
                now_epoch=15000.0,
                dispatch_async=True,
            )
            self.assertEqual("link", WORKER_MOD.tick_auto_scheduler("prod", 60, 0, now_mono=5000.0, now_epoch=15000.0, dispatch_async=True))
            WORKER_MOD.join_lane_tasks(timeout=5.0)
            self.assertEqual("not_applicable", WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["status"])
            self.assertEqual(0, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["attempt_seq"])
            self.assertEqual(before_cnt, len(recorded_seqs))
            self.assertFalse(asc.inspect_auto_worker_busy_and_credentials(status_dir).busy)


class SharedLockCrossProjectAndEndToEndHtmlWorkflowTests(unittest.TestCase):
    """Run `01-a-setup.py` -> `generate-monitor-html.py` -> `02-unsetup.py` with `http-doctor` & `tar-for-download` parity."""

    def test_setup_generate_html_cross_project_fencing_unsetup_and_doctor_tar_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt25-1f-sharedlock-", dir=_owned_tmp_base()) as td:
            http_root = Path(td).resolve() / "http-root"
            inv_alpha = (
                "hostname,type,eth0_ip,eth0_mac,template\n"
                "alpha-oob01,eth,10.10.0.11,aa:bb:cc:10:00:01,oob\n"
                "alpha-spx01,eth_spx,10.10.0.12,aa:bb:cc:10:00:02,spx\n"
            )
            inv_beta = (
                "hostname,type,eth0_ip,eth0_mac,template\n"
                "beta-oob01,eth,10.20.0.11,aa:bb:cc:20:00:01,oob\n"
                "beta-ib01,ib,10.20.0.21,aa:bb:cc:20:00:21,ib\n"
            )
            mon_dir, proj_alpha = _setup_monitor_project_workspace(
                http_root, project_name="proj-alpha", inventory_csv=inv_alpha
            )
            _, proj_beta = _setup_monitor_project_workspace(
                http_root, project_name="proj-beta", inventory_csv=inv_beta
            )

            info_a = (
                f"Switch Type: ETH (SN5600)\nCollect Time: 2026-12-25 10:00:00\n"
                f"\n{SEP}\n# Execute Command: nv show platform\n{SEP}\nsystem-type  SN5600\nserial-number  SN-A1\n"
                f"\n{SEP}\n# Execute Command: nv show system health\n{SEP}\nstatus  OK\n"
            )
            _write_tar_gz(
                proj_alpha / "99-output-monitor/ethernet/eth-info/20261225-1000-prod.tar.gz",
                {"alpha-oob01.info": info_a, "alpha-spx01.info": info_a},
            )
            (proj_alpha / "99-output-monitor/ethernet/eth_spx-link/20261225-1000.csv").write_text(
                "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                "alpha-spx01,swp1,1E-254,0,0,2026-12-25,10:00:00,0,0,0,up,hostA,eth0\n",
                encoding="utf-8",
            )
            _write_tar_gz(
                proj_beta / "99-output-monitor/ethernet/eth-info/20261225-1010-prod.tar.gz",
                {"beta-oob01.info": info_a.replace("SN-A1", "SN-B1")},
            )
            _write_tar_gz(
                proj_beta / "99-output-monitor/infiniband/ib-info/20261225-1010.tar.gz",
                {"beta-ib01.info": info_a.replace("ETH", "IB").replace("SN-A1", "SN-B2")},
            )

            # 1) `01-a-setup.py` activates `proj-alpha` -> `activation_epoch == 1`:
            _rebind_monitor_symlinks_to_project(http_root, proj_alpha)
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(proj_alpha))
            id_ep1 = dbs.read_active_identity(mon_dir)
            assert id_ep1 is not None
            self.assertEqual(("proj-alpha", "prod", 1, "active"), (id_ep1.project, id_ep1.scope, id_ep1.activation_epoch, id_ep1.state))

            # Run `generate-monitor-html.py` for `proj-alpha`:
            gen_a = subprocess.run(
                [sys.executable, "-B", str(mon_dir / "generate-monitor-html.py"), "--scope", "prod", "--no-p2p-convert"],
                cwd=http_root,
                env={**os.environ, "MONITOR_TIMEZONE": "UTC"},
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, gen_a.returncode, gen_a.stdout + gen_a.stderr)
            sum_ep1 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            html_ep1 = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            self.assertEqual(1, sum_ep1["activation_epoch"])
            self.assertTrue(str(sum_ep1["bundle_generation_id"]).startswith("00000001-00000001-"))
            self.assertIn(f'<meta name="monitor-bundle-generation" content="{sum_ep1["bundle_generation_id"]}">', html_ep1)
            alpha_bins = sorted(p.name for p in (mon_dir / "data").glob("*.bin"))
            self.assertGreaterEqual(len(alpha_bins), 6)

            # Validate parity via `http-doctor.py` (100% read-only) and `tar-for-download.py`:
            snap_before = {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()}
            doc_ep1 = HTTP_DOCTOR_MOD._inspect_monitor_bundle_parity(http_root)
            snap_after = {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()}
            self.assertEqual(snap_before, snap_after)
            self.assertEqual(("OK", "synced"), (doc_ep1["status"], doc_ep1["parity_state"]))

            notes_ep1: dict[str, list[dict[str, str]]] = {"unreadable_paths": [], "skipped_special": []}
            collected_ep1 = {arc: data for arc, data, _m in TAR_DOWNLOAD_MOD._collect_runtime_tree_files(http_root, notes_ep1)}
            self.assertIn("runtime-tree/monitor/data/summary.json", collected_ep1)
            self.assertIn("runtime-tree/monitor/monitor.html", collected_ep1)
            for bname in alpha_bins:
                self.assertIn(f"runtime-tree/monitor/data/{bname}", collected_ep1)

            # Tamper `monitor.html` generation meta -> both `http-doctor` and `tar-for-download` fail closed!
            orig_ep1_html = (mon_dir / "monitor.html").read_bytes()
            (mon_dir / "monitor.html").write_bytes(orig_ep1_html.replace(b'content="00000001-', b'content="00000001-99999999-', 1))
            doc_mismatch = HTTP_DOCTOR_MOD._inspect_monitor_bundle_parity(http_root)
            self.assertEqual(("ERROR", "generation_mismatch"), (doc_mismatch["status"], doc_mismatch["parity_state"]))
            with self.assertRaisesRegex(ValueError, "校验未通过|不一致"):
                TAR_DOWNLOAD_MOD._collect_runtime_tree_files(http_root, notes_ep1)
            (mon_dir / "monitor.html").write_bytes(orig_ep1_html)

            # 2) Switch active project to `proj-beta` via `01-a-setup.py` -> `activation_epoch == 2` & purges `proj-alpha` `.bin`s!
            _rebind_monitor_symlinks_to_project(http_root, proj_beta)
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(proj_beta))
            id_ep2 = dbs.read_active_identity(mon_dir)
            assert id_ep2 is not None
            self.assertEqual(("proj-beta", "prod", 2, "active"), (id_ep2.project, id_ep2.scope, id_ep2.activation_epoch, id_ep2.state))
            self.assertEqual([], list((mon_dir / "data").glob("*.bin")))

            # Late stale `proj-alpha` (`epoch == 1`) writer under `.summary-publish.lock` is fenced with zero disk mutation:
            snap_ep2_init = {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()}
            stale_outcome = dbs.publish_domain_updates_locked(
                mon_dir,
                project_dir=proj_alpha,
                bound_identity=id_ep1,
                owned_sources={"link": {"attempt_seq": 5, "published_seq": 5, "effective_observed_seq": 5, "status": "ok"}},
            )
            self.assertEqual("discarded_inactive_identity", stale_outcome.outcome)
            self.assertEqual(
                snap_ep2_init,
                {p.relative_to(mon_dir).as_posix(): p.read_bytes() for p in mon_dir.rglob("*") if p.is_file() and not p.is_symlink()},
            )

            # Run `generate-monitor-html.py` for `proj-beta` at `epoch == 2`:
            gen_b = subprocess.run(
                [sys.executable, "-B", str(mon_dir / "generate-monitor-html.py"), "--scope", "prod", "--no-p2p-convert"],
                cwd=http_root,
                env={**os.environ, "MONITOR_TIMEZONE": "UTC"},
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, gen_b.returncode, gen_b.stdout + gen_b.stderr)
            sum_ep2 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            html_ep2 = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            self.assertEqual("proj-beta", sum_ep2["project"])
            self.assertEqual(2, sum_ep2["activation_epoch"])
            self.assertTrue(str(sum_ep2["bundle_generation_id"]).startswith("00000002-00000001-"))
            self.assertIn(f'<meta name="monitor-bundle-generation" content="{sum_ep2["bundle_generation_id"]}">', html_ep2)
            self.assertEqual(("OK", "synced"), (HTTP_DOCTOR_MOD._inspect_monitor_bundle_parity(http_root)["status"], HTTP_DOCTOR_MOD._inspect_monitor_bundle_parity(http_root)["parity_state"]))

            # 3) Run `02-unsetup.py` -> `activation_epoch == 3`, `state == "unbound"`, `.bin`s purged, parity still valid!
            act_ptr = http_root / "DAY0-Prepare/activate-project"
            if os.path.lexists(act_ptr):
                act_ptr.unlink()
            with mock.patch.multiple(UNSETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False):
                UNSETUP_MOD._unbind_monitor_publication_identity(None)
            id_ep3 = dbs.read_active_identity(mon_dir)
            assert id_ep3 is not None
            self.assertEqual((None, None, 3, "unbound"), (id_ep3.project, id_ep3.scope, id_ep3.activation_epoch, id_ep3.state))
            self.assertEqual([], list((mon_dir / "data").glob("*.bin")))

            sum_ep3 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            html_ep3 = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            self.assertEqual("unbound", sum_ep3["state"])
            self.assertEqual(3, sum_ep3["activation_epoch"])
            self.assertIn(f'<meta name="monitor-bundle-generation" content="{sum_ep3["bundle_generation_id"]}">', html_ep3)

            doc_ep3 = HTTP_DOCTOR_MOD._inspect_monitor_bundle_parity(http_root)
            self.assertEqual(("OK", "synced"), (doc_ep3["status"], doc_ep3["parity_state"]))
            notes_ep3: dict[str, list[dict[str, str]]] = {"unreadable_paths": [], "skipped_special": []}
            collected_ep3 = {arc: data for arc, data, _m in TAR_DOWNLOAD_MOD._collect_runtime_tree_files(http_root, notes_ep3)}
            self.assertIn("runtime-tree/monitor/data/summary.json", collected_ep3)
            self.assertIn("runtime-tree/monitor/monitor.html", collected_ep3)


class R26MultiAutoZeroRecollectAndDuplicateMacWorkflowTests(unittest.TestCase):
    """`R26-08` & `R26-10` workflow regressions: real `ufm_slow` roundtrip, 3-Auto non-starvation, zero-recollect parity & duplicate-MAC safety."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cron_mod = _load_script_module("v3126_wf_cron", ROOT / "monitor/collector-cron.py")
        cls.topo_mod = _load_script_module("v3126_wf_topo_refresh", ROOT / "tools/topology_refresh.py")
        cls.lldp_mod = _load_script_module("v3126_wf_analyze_lldp", ROOT / "tools/lldp-analyze-tool/analyze_lldp.py")

    def tearDown(self) -> None:
        WORKER_MOD.stop_ufm_slow_task(timeout=5.0)
        WORKER_MOD.join_lane_tasks(timeout=5.0)
        WORKER_MOD._clear_all_ram_passwords()
        WORKER_MOD._AUTO_SCHEDULE_STATE = None
        WORKER_MOD._REQUEST_ACK_CACHE.clear()
        WORKER_MOD._ATTEMPT_OUTCOMES.clear()
        WORKER_MOD._LINK_RUN_SEQ = 0

    def _emit_from_real_collector_run(self, env: Mapping[str, str], *, planned: int = 2, run_status: str = "ok") -> subprocess.CompletedProcess[str]:
        dummy_cron = object.__new__(self.cron_mod.CollectorRun)
        dummy_cron.area = "infiniband"
        dummy_cron.ufm_planned = planned
        dummy_cron.ufm_candidates = ["ufm01", "ufm02"]
        dummy_cron.ufm_run_status = run_status
        dummy_cron.ufm_run_reason = ""
        dummy_cron.postprocess_status = "ok"
        dummy_cron.publication_status = "ok"
        dummy_cron.postprocess_errors = []
        dummy_cron.publication_errors = []
        dummy_cron.ufm_ib_analysis = "ok"
        dummy_cron.ufm_run_record_file = "record.json"
        dummy_cron.context_data = None
        dummy_cron.category_target_plan = {}
        dummy_cron.log = lambda *_a, **_k: None

        buf = io.StringIO()
        with mock.patch.dict(os.environ, dict(env), clear=True), contextlib.redirect_stdout(buf):
            rc = dummy_cron._emit_ufm_slow_completion_result(
                env_scope="prod",
                collection_failed=False,
                ufm_failed=False,
                ufm_keys_rejected=False,
            )
        return subprocess.CompletedProcess(["collector-cron.py"], rc, buf.getvalue(), "")

    def test_r26_08_and_r26_10_real_emitter_worker_roundtrip_and_simultaneous_three_auto_non_starvation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt26-1d-roundtrip-", dir=_owned_tmp_base()) as td:
            http_root = Path(td).resolve() / "http-root"
            inv_csv = (
                "hostname,type,eth0_ip,eth0_mac,template\n"
                "eth-oob01,eth,10.0.0.10,aa:bb:cc:00:00:10,oob\n"
                "spx-leaf01,eth_spx,10.0.0.11,aa:bb:cc:00:00:11,spx\n"
                "ib-sw01,ib,10.0.0.21,aa:bb:cc:00:00:21,ib\n"
                "ufm01,server_ufm,10.0.0.31,aa:bb:cc:00:00:31,ufm\n"
                "nvl-sw01,nvl,10.0.0.41,aa:bb:cc:00:00:41,nvl\n"
            )
            mon_dir, proj_dir = _setup_monitor_project_workspace(
                http_root, project_name="proj-r26", inventory_csv=inv_csv,
            )
            _rebind_monitor_symlinks_to_project(http_root, proj_dir)
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(proj_dir))

            status_dir = mon_dir / "status"
            with (
                mock.patch.object(WORKER_MOD, "HTTP_ROOT", http_root),
                mock.patch.object(WORKER_MOD, "STATUS_DIR", status_dir),
            ):
                # ── Part 1 (`R26-08` / `AG-06-UFM-SLOW-ROUNDTRIP`): Real emitter <-> strict consumer sequence & count roundtrip
                WORKER_MOD.initialize_auto_scheduler("prod", now_mono=0.0, now_epoch=1000.0)
                ufm_blk = WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]
                WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["enabled"] = True

                def _run_roundtrip_step(
                    runner_fn,
                    bseq: int,
                    aseq: int,
                ) -> tuple[bool, int, int]:
                    ufm_blk["status"] = "running"
                    ufm_blk["bound_link_seq"] = bseq
                    ufm_blk["attempt_seq"] = aseq
                    before_pub = int(ufm_blk["published_seq"])
                    res_st, err_msg = WORKER_MOD._execute_single_ufm_slow_attempt(
                        "prod",
                        timeout=60,
                        lock_wait=0,
                        bound_link_seq=bseq,
                        attempt_seq=aseq,
                        runner_override=runner_fn,
                    )
                    ok_bool = res_st is True or res_st == "success"
                    WORKER_MOD.complete_ufm_slow_run(
                        succeeded=ok_bool,
                        error_reason=None if ok_bool else (err_msg or "rejected"),
                    )
                    after_pub = int(ufm_blk["published_seq"])
                    return ok_bool, before_pub, after_pub

                r1_ok, r1_before, r1_after = _run_roundtrip_step(
                    lambda _cmd, _cwd, _t, env: self._emit_from_real_collector_run(env, planned=2, run_status="ok"),
                    8,
                    3,
                )
                self.assertEqual((True, 0, 8), (r1_ok, r1_before, r1_after))

                valid_rcpt = {
                    "schema_version": 1,
                    "task": "switch_collection",
                    "category": "ufm_slow",
                    "state": "success",
                    "planned": 2,
                    "succeeded": 2,
                    "failed_count": 0,
                    "ufm_run_status": "ok",
                    "bound_link_seq": 9,
                    "attempt_seq": 4,
                }
                nine_negatives = {
                    "empty_stdout": "",
                    "truncated_json": "[HTTP_ZTP_TASK_RESULT] {\n",
                    "wrong_bound_link_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "bound_link_seq": 8}) + "\n",
                    "wrong_attempt_seq": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "attempt_seq": 2}) + "\n",
                    "partial_failed_marked_success": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "succeeded": 1, "failed_count": 1}) + "\n",
                    "succeeded_gt_planned": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "succeeded": 3}) + "\n",
                    "zero_planned_nonzero_succeeded": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "planned": 0, "succeeded": 1}) + "\n",
                    "ufm_run_status_skipped": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "ufm_run_status": "skipped"}) + "\n",
                    "unknown_schema_version_99": "[HTTP_ZTP_TASK_RESULT] " + json.dumps({**valid_rcpt, "schema_version": 99}) + "\n",
                }
                for neg_key, bad_out in nine_negatives.items():
                    with self.subTest(negative=neg_key):
                        bad_ok, b_pub, a_pub = _run_roundtrip_step(
                            lambda *_a, _out=bad_out, **_k: subprocess.CompletedProcess(["cron"], 0, _out, ""),
                            9,
                            4,
                        )
                        self.assertFalse(bad_ok, f"{neg_key} was falsely accepted")
                        self.assertEqual((8, 8), (b_pub, a_pub), f"{neg_key} mutated published_seq")
                        self.assertEqual("failed", ufm_blk["status"])

                rec_ok, rec_before, rec_after = _run_roundtrip_step(
                    lambda _cmd, _cwd, _t, env: self._emit_from_real_collector_run(env, planned=2, run_status="ok"),
                    10,
                    5,
                )
                self.assertEqual((True, 8, 10), (rec_ok, rec_before, rec_after))
                self.assertEqual("idle", ufm_blk["status"])

                # ── Part 2 (`R26-10`): Simultaneous `Device + Link + Config` `Auto` non-starvation under shared lock
                WORKER_MOD._AUTO_SCHEDULE_STATE = None
                WORKER_MOD._LINK_RUN_SEQ = 0
                (status_dir / "auto-schedule.status.json").unlink(missing_ok=True)

                apply_payload, apply_code = WORKER_MOD.handle_auto_schedule_request(
                    {
                        "action": "auto_schedule_apply",
                        "request_id": "wf-r26-10-apply-all",
                        "selected_categories": ["device", "link", "config"],
                        "intervals": {"device": 1, "link": 20, "config": 2},
                        "passwords": {"eth": "EthBackupPw1", "ib": "IbBackupPw1", "nvl": "NvlBackupPw1"},
                    },
                    "prod",
                    now_mono=0.0,
                    now_epoch=20000.0,
                    dispatch_async=False,
                )
                self.assertEqual("200 OK", apply_code)
                self.assertTrue(apply_payload["confirmed"])

                real_ufm_runner = lambda _cmd, _cwd, _t, env: self._emit_from_real_collector_run(env, planned=2, run_status="ok")
                barrier = threading.Barrier(4)

                def _concurrent_tick(t_mono: float, t_epoch: float) -> str | None:
                    barrier.wait(timeout=5.0)
                    return WORKER_MOD.tick_auto_scheduler(
                        "prod",
                        60,
                        0,
                        now_mono=t_mono,
                        now_epoch=t_epoch,
                        dispatch_async=False,
                        ufm_slow_runner=real_ufm_runner,
                    )

                initial_winners: list[str] = []
                for idx, step_t in enumerate((0.0, 25.0, 50.0)):
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        step_res = [
                            f.result(timeout=5.0)
                            for f in [pool.submit(_concurrent_tick, step_t, 20000.0 + step_t) for _ in range(4)]
                        ]
                    dispatched = [w for w in step_res if w is not None]
                    self.assertEqual(1, len(dispatched), f"tick {idx}: {dispatched}")
                    cat = dispatched[0]
                    initial_winners.append(cat)
                    if cat == "link":
                        self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
                    rid = str(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"][cat]["in_flight_run_id"])
                    WORKER_MOD.complete_auto_category_run(cat, rid, now_mono=step_t + 15.0, now_epoch=20015.0 + step_t)

                self.assertEqual(["link", "device", "config"], initial_winners)
                self.assertEqual(1, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])

                # Advance to `t=7300` (> 2h) where all 3 categories are simultaneously due and `link` re-becomes due every round:
                contend_winners: list[str] = []
                cur_t = 7300.0
                for _ in range(4):
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        step_res = [
                            f.result(timeout=5.0)
                            for f in [pool.submit(_concurrent_tick, cur_t, 20000.0 + cur_t) for _ in range(4)]
                        ]
                    dispatched = [w for w in step_res if w is not None]
                    self.assertEqual(1, len(dispatched))
                    cat = dispatched[0]
                    contend_winners.append(cat)
                    if cat == "link":
                        self.assertTrue(WORKER_MOD.join_ufm_slow_task(timeout=5.0))
                    rid = str(WORKER_MOD._AUTO_SCHEDULE_STATE["categories"][cat]["in_flight_run_id"])
                    cur_t += 1260.0
                    WORKER_MOD.complete_auto_category_run(cat, rid, now_mono=cur_t, now_epoch=20000.0 + cur_t)

                self.assertEqual(["link", "link", "device", "config"], contend_winners)
                self.assertEqual(3, WORKER_MOD._AUTO_SCHEDULE_STATE["categories"]["link"]["ufm_slow"]["published_seq"])

    def test_r26_10_zero_recollect_multi_consumer_parity_and_duplicate_bmc_mac_input_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt26-1d-dupmac-", dir=_owned_tmp_base()) as td:
            base = Path(td).resolve()
            http_root = base / "http-root"
            trap_bin = base / "trap-bin"
            trap_bin.mkdir(parents=True)
            ssh_trap_marker = base / "unexpected-ssh-call.log"
            for tool_name in ("ssh", "scp"):
                _write_exec(
                    trap_bin / tool_name,
                    f"#!{sys.executable}\n"
                    "import pathlib, sys\n"
                    f"pathlib.Path({str(ssh_trap_marker)!r}).write_text(' '.join(sys.argv), encoding='utf-8')\n"
                    "sys.exit(99)\n",
                )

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
            inv_csv = "\n".join([
                ",".join(v2_hdr),
                ",".join(["eth-oob01", "eth", "oob", "10.10.0.11", "24", "10.10.0.1", "aa:bb:cc:10:00:01", *mid_na, "SN-OOB-01"]),
                ",".join(["spx-leaf01", "eth_spx", "spx", "10.10.0.12", "24", "10.10.0.1", "aa:bb:cc:10:00:02", *mid_na, "SN-SPX-01"]),
            ]) + "\n"
            mon_dir, proj_raw = _setup_monitor_project_workspace(
                http_root, project_name="proj-raw-conflict", inventory_csv=inv_csv,
            )
            _, proj_clean = _setup_monitor_project_workspace(
                http_root, project_name="proj-sanitized-copy", inventory_csv=inv_csv,
            )
            for proj in (proj_raw, proj_clean):
                (proj / "01-global.yaml").write_text(
                    "schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n  switch:\n    ber-threshold: 1.5e-12\n",
                    encoding="utf-8",
                )
                (proj / "04-device-aliases.csv").write_text(
                    "Source,P2P Device Name,Alias,Generator Name\np2p,gpu-node01,R01-GPU01,\n",
                    encoding="utf-8",
                )

            info_txt = (
                f"Switch Type: ETH (SN5600)\nCollect Time: 2026-12-28 10:00:00\n"
                f"\n{SEP}\n# Execute Command: nv show platform\n{SEP}\nsystem-type  SN5600\nserial-number  SN-R26\n"
                f"\n{SEP}\n# Execute Command: nv show system health\n{SEP}\nstatus  OK\n"
            )
            for proj in (proj_raw, proj_clean):
                _write_tar_gz(
                    proj / "99-output-monitor/ethernet/eth-info/20261228-1000-prod.tar.gz",
                    {"eth-oob01.info": info_txt, "spx-leaf01.info": info_txt},
                )
                (proj / "99-output-monitor/ethernet/eth_spx-link/20261228-1000.csv").write_text(
                    "Hostname,Interface,Effective-BER,Effective-Error,Carrier-Transitions,Date,Time,ECN-Marked,PFC-Receive,PFC-Send,Oper-Status,Peer,Peer-Interface\n"
                    "spx-leaf01,swp1,1E-254,0,0,2026-12-28,10:00:00,0,0,0,up,fixture-host-01,eth0\n",
                    encoding="utf-8",
                )

            # 1) State 1: Synthetic raw `04-host-interfaces.csv` (`fixture-host-01` & `fixture-host-02` duplicate BMC MAC `02:00:00:00:10:01`)
            #    R26-20: preserve raw bytes, warn and exclude both owners without blocking the project.
            raw_conflict_csv = (
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,fixture-host-01,SN197,rf0,02:00:00:00:10:01,192.0.2.197,,2026-12-28T00:00:00Z,\n"
                "bcm,fixture-host-02,SN1179,rf0,02:00:00:00:10:01,192.0.2.179,,2026-12-28T00:00:00Z,\n"
            )
            raw_conflict_csv += "bcm,fixture-host-03,SN180,rf0,02:00:00:00:10:03,192.0.2.180,,2026-12-28T00:00:00Z,\n"
            raw_hi_path = proj_raw / "04-host-interfaces.csv"
            raw_hi_path.write_text(raw_conflict_csv, encoding="utf-8")
            raw_before_bytes = raw_hi_path.read_bytes()
            raw_before_sha = hashlib.sha256(raw_before_bytes).hexdigest()

            no_recollect_env = {
                **os.environ,
                "PATH": f"{trap_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "MONITOR_TIMEZONE": "UTC",
            }
            refresh_conflict = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(http_root / "tools/topology_refresh.py"),
                    "-p",
                    str(proj_raw),
                    "--scope",
                    "prod",
                    "--json",
                ],
                cwd=http_root,
                env=no_recollect_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, refresh_conflict.returncode, refresh_conflict.stderr)
            report = json.loads(refresh_conflict.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(1, len(report["duplicate_mac_warnings"]))
            self.assertIn("[duplicate_host_mac]", report["duplicate_mac_warnings"][0])
            self.assertTrue(Path(report["topology_artifacts"]["active_topology_snapshot"]).is_file())
            combined_bad_out = refresh_conflict.stdout + "\n" + refresh_conflict.stderr
            self.assertIn("02:00:00:00:10:01", combined_bad_out)
            self.assertIn("fixture-host-01", combined_bad_out)
            self.assertIn("fixture-host-02", combined_bad_out)
            self.assertEqual(raw_before_bytes, raw_hi_path.read_bytes(), "customer raw 04-host-interfaces.csv must never be modified")
            self.assertEqual(raw_before_sha, hashlib.sha256(raw_hi_path.read_bytes()).hexdigest())
            self.assertFalse(ssh_trap_marker.exists())

            # `analyze_lldp.load_host_interfaces_index` excludes both conflicting entries, preserving independent evidence.
            hi_idx, _hi_warns = self.lldp_mod.load_host_interfaces_index(raw_hi_path)
            owners = {e.hostname for e in hi_idx.by_mac.get("02:00:00:00:10:01", ())}
            self.assertEqual(set(), owners)
            self.assertEqual({"02:00:00:00:10:01"}, hi_idx.excluded_macs)
            self.assertEqual({"fixture-host-01", "fixture-host-02"}, {h for h, _ in hi_idx.excluded_interfaces})
            self.assertNotIn("192.0.2.197", hi_idx.by_ip)
            self.assertNotIn("192.0.2.179", hi_idx.by_ip)
            self.assertEqual(["fixture-host-03"], [e.hostname for e in hi_idx.by_mac["02:00:00:00:10:03"]])
            self.assertTrue(any("[duplicate_host_mac]" in warning for warning in _hi_warns))

            # 2) State 2: Isolated sanitized copy (`proj-sanitized-copy`) resolves unique MACs and refreshes + publishes
            #    across `generate-monitor-html.py`, `http-doctor.py`, and `tar-for-download.py` with ZERO SSH re-collection!
            (proj_clean / "04-host-interfaces.csv").write_text(
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                "bcm,fixture-host-01,SN197,rf0,02:00:00:00:10:01,192.0.2.197,,2026-12-28T00:00:00Z,\n"
                "bcm,fixture-host-02,SN1179,rf0,02:00:00:00:10:02,192.0.2.179,,2026-12-28T00:00:00Z,\n",
                encoding="utf-8",
            )
            precheck_ok = self.topo_mod._validate_host_interfaces_precheck(proj_clean / "04-host-interfaces.csv")
            self.assertEqual("present", precheck_ok["state"])
            self.assertEqual(2, precheck_ok["row_count"])
            # Original project's `04-host-interfaces.csv` STILL untouched:
            self.assertEqual(raw_before_bytes, raw_hi_path.read_bytes())

            _rebind_monitor_symlinks_to_project(http_root, proj_clean)
            with mock.patch.multiple(SETUP_MOD, HTTP_BASE=str(http_root), _DRY_RUN=False, _IN_MAIN_CLI=True, _OPERATOR=None):
                SETUP_MOD._advance_monitor_publication_identity(str(proj_clean))

            gen_ok = subprocess.run(
                [sys.executable, "-B", str(mon_dir / "generate-monitor-html.py"), "--scope", "prod", "--no-p2p-convert"],
                cwd=http_root,
                env=no_recollect_env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, gen_ok.returncode, gen_ok.stdout + gen_ok.stderr)
            self.assertFalse(ssh_trap_marker.exists(), "consumers must never trigger SSH re-collection")

            sum_doc = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            html_txt = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            self.assertEqual("proj-sanitized-copy", sum_doc["project"])
            self.assertIn(f'<meta name="monitor-bundle-generation" content="{sum_doc["bundle_generation_id"]}">', html_txt)

            doctor_res = HTTP_DOCTOR_MOD._inspect_monitor_bundle_parity(http_root)
            self.assertEqual(("OK", "synced"), (doctor_res["status"], doctor_res["parity_state"]))
            tar_notes: dict[str, list[dict[str, str]]] = {"unreadable_paths": [], "skipped_special": []}
            tar_files = {arc: data for arc, data, _m in TAR_DOWNLOAD_MOD._collect_runtime_tree_files(http_root, tar_notes)}
            self.assertIn("runtime-tree/monitor/data/summary.json", tar_files)
            self.assertIn("runtime-tree/monitor/monitor.html", tar_files)
            self.assertFalse(ssh_trap_marker.exists())


if __name__ == "__main__":
    unittest.main()
