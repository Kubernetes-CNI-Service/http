#!/usr/bin/env python3
"""Direct and workflow tests for v3.1.25 Wave 1A (`WT-25-1A`: `R25-17`, `R25-18`, `R25-24`, `R25-35`).

Covers:
1. `ethernet/monitor/sw-info.sh` & `ethernet/monitor/sw-link.sh` (`R25-17` & `R25-35`):
   - Top-level `PATH` fallback (`${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`)
     preserving caller test-stub priority while resolving `/usr/sbin/bridge` & `/usr/sbin/lldpcli` under non-login SSH.
   - `sw-info.sh` `--category {all,device}` & `--json-fast`, unchanged `# Execute Command: nv config show` header,
     NVUE JSON dual-insurance (`nv show lldp -o json 2>/dev/null || true`,
     `nv show bridge domain br_default mac-table -o json 2>/dev/null || true` tolerating pure-L3 switches),
     and structured JSON device sections (including NVLink `leakage` & `cluster apps running`).
   - `sw-link.sh` `.link` CSV compatibility, lock/atomic rename preservation, and `SPX / IB / NVLink`-only gate.
2. `monitor/collector-cron.py` & `monitor/tools/collection_v2_emitter.py` (`R25-17` & `R25-18`):
   - `--category {all,device,link}` (default `"all"`, backward compatible):
     - `device`: runs `sw-info.sh` only, zero fake/empty `.link` archive or `.csv`, `v2` `link_archive` & `link_csv`
       marked `"not_applicable"` / `None`; ordinary `ETH` (`type == "eth"`) participates only in `Device`.
     - `link`: targets only `SPX / IB / NVLink` (+ IB UFM REST snapshot), `v2` `info_archive` marked
       `"not_applicable"` / `None`; pure ordinary `ETH` or `air` yields `0` targets & `"not_applicable"`.
     - `all`: full device + link collection without redundant per-batch SSH key probes or cross-round borrowing.
   - `collection_v2_emitter.py` writes top-level `"category"` & `"category_target_plan"` into `context.json` and
     `evidence-manifest.json`, enforcing `auto_schedule_contract.validate_v2_category_roles(...)` (rejecting 0-byte,
     empty tar, and borrowed stale artifacts).
   - Immutable SSH device count conservation (`594 / 304 / 290` frozen before post-processing), strict separation
     of `postprocess_status` vs `publication_status`, and zero `last_success_at` advancement on failed rounds.
   - Fail-closed Python interpreter identity gate (`Codex R24/R25`): zero `"python3"` fallback on `stat()/lstat()`
     `OSError` or ownership/permission/parent-chain failure.
3. `tools/helper-nv-verify.py` (`R25-24`):
   - `AGENTS.md` `helper-*` 3-rule compliance (`--help` zero side effects, stdlib-only imports, unreferenced).
   - `Phase P` (`--probe-batch`) timing strictly isolated from primary A/B comparison timing (`wall_s` / `elapsed_s`).
   - `evaluate_replaceability(...)` 4-gate check + `zero_only_sample=True` conservative qualification.
   - `verify_benchmark_archive_hygiene(work_dir, out_archive)` outside-`work_dir` check, exact 2-byte `0x1f8b` gzip
     magic interception on `.csv` members, `PK\x03\x04` & `ustar` interception, strict UTF-8, and `csv.reader`
     multiline quoted cell support.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import csv
from decimal import Decimal
import gzip
import hashlib
import importlib.machinery
import importlib.util
import inspect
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
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "monitor/tools"), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from monitor.tools import auto_schedule_contract as asc  # noqa: E402
from monitor.tools.switch_collection_gate import CollectionGate  # noqa: E402

SW_INFO_SH = ROOT / "ethernet/monitor/sw-info.sh"
SW_LINK_SH = ROOT / "ethernet/monitor/sw-link.sh"
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
EMITTER_PY = ROOT / "monitor/tools/collection_v2_emitter.py"
HELPER_NV_VERIFY_PY = ROOT / "tools/helper-nv-verify.py"


def _owned_temp_dir() -> str | None:
    raw = os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or ""
    if raw.strip():
        p = Path(raw.strip())
        p.mkdir(parents=True, exist_ok=True)
        return str(p)
    return None


def _load_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


def _write_exec(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _build_tar_gz_bytes(members: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, payload in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _cycle_identity(project_key: str | None = None, scope: str = "prod", sequence: int = 9) -> dict[str, object]:
    body: dict[str, object] = {
        "project_key": project_key or hashlib.sha256(b"/v3125-project").hexdigest(),
        "run_token": "12345678123442348123456789abcdef",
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
        "monitor/tools/auto_schedule_contract.py",
        "monitor/tools/collection_v2_emitter.py",
        "monitor/tools/collection_ufm_run_binding.py",
        "monitor/tools/issue_tracker_activity_source.py",
        "monitor/tools/switch_collection_gate.py",
        "ethernet/monitor/cron.sh",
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

    for area in ("infiniband", "nvlink"):
        mon = root / area / "monitor"
        mon.mkdir(parents=True, exist_ok=True)
        for name in ("cron.sh", "sw-info.sh", "sw-link.sh"):
            link = mon / name
            if not os.path.lexists(link):
                link.symlink_to(f"../../ethernet/monitor/{name}")

    key_base = base / "mgmt-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "v3125-test", "-f", str(key_base)],
        check=True,
        capture_output=True,
    )
    pub_bytes = key_base.with_suffix(".pub").read_bytes()
    for area in ("ethernet", "infiniband", "nvlink"):
        pk = root / area / "publickey"
        pk.mkdir(parents=True, exist_ok=True)
        (pk / "mgmt-server.pub").write_bytes(pub_bytes)

    _write_exec(
        root / "monitor/generate-monitor-html.py",
        f"#!{sys.executable}\nimport os, sys\n"
        "if os.environ.get('FAKE_HTML_FAIL') == '1':\n"
        "    print('html refresh boom', file=sys.stderr); sys.exit(1)\n"
        "sys.exit(0)\n",
    )
    for area in ("ethernet", "infiniband", "nvlink"):
        _write_exec(
            root / area / "monitor/post-collect.py",
            f"#!{sys.executable}\nimport os, sys\n"
            "if os.environ.get('FAKE_POST_FAIL') == '1':\n"
            "    print('post-collect boom', file=sys.stderr); sys.exit(1)\n"
            "sys.exit(0)\n",
        )
    _write_exec(
        root / "monitor/issue-tracker/switch-status.py",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "p = os.environ.get('FAKE_SW_STATUS_LOG')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n",
    )
    _write_exec(
        root / "monitor/issue-tracker/issue-tracker-sync.py",
        f"#!{sys.executable}\nimport sys\nsys.exit(0)\n",
    )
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
        "down = set(filter(None, os.environ.get('FAKE_SSH_DOWN', '').split(',')))\n"
        "if host in down:\n    print('Connection timed out', file=sys.stderr); sys.exit(255)\n"
        "if 'system-type' in cmd:\n"
        "    print('SN5600'); sys.exit(0)\n"
        "if 'ls ' in cmd and '.ufm-obs.tgz' in cmd:\n"
        "    sys.exit(1)\n"
        "sys.exit(0)\n",
    )
    _write_exec(
        bin_dir / "scp",
        f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
        "src, dst = sys.argv[-2], sys.argv[-1]\n"
        "p = os.environ.get('FAKE_SCP_LOG')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps({'src': src, 'dst': dst}) + '\\n')\n"
        "if ':' not in dst:\n"
        "    dp = pathlib.Path(dst)\n"
        "    dp.parent.mkdir(parents=True, exist_ok=True)\n"
        "    if dst.endswith('.info'):\n"
        "        mac = os.environ.get('FAKE_UFM_MAC', '02:00:00:00:aa:01')\n"
        "        dp.write_text(f'Device: {dp.stem}\\neth0 {mac}\\n# Collect complete\\n', encoding='utf-8')\n"
        "    elif dst.endswith('.link'):\n"
        "        dp.write_text('Hostname,Interface,Oper-Status\\n' + dp.stem + ',swp1s0,up\\n', encoding='utf-8')\n"
        "sys.exit(0)\n",
    )
    return root, bin_dir


class SwInfoAndSwLinkR25Tests(unittest.TestCase):
    """Contracts 1: `sw-info.sh` & `sw-link.sh` (`R25-17` & `R25-35`)."""

    def test_top_of_file_path_fallback_precedes_hostname_in_both_collectors(self) -> None:
        expected_export = 'export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"'
        for script in (SW_INFO_SH, SW_LINK_SH):
            text = script.read_text(encoding="utf-8")
            self.assertIn(expected_export, text, script.name)
            self.assertLess(
                text.index(expected_export),
                text.index("HOSTNAME=$(hostname)"),
                f"{script.name} must export sbin/bin fallback PATH before HOSTNAME=...",
            )

    def test_sw_info_path_fallback_nvue_json_dual_insurance_pure_l3_tolerance_and_nv_config_header(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3125-swinfo-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            caller_bin = base / "caller-bin"
            tmp_dir = base / "tmp"
            bond_dir = base / "bonding"
            caller_bin.mkdir()
            tmp_dir.mkdir()
            bond_dir.mkdir()

            seen_path_file = base / "seen-path.txt"
            _write_exec(caller_bin / "hostname", "#!/bin/sh\necho sw-eth-l3\n")
            _write_exec(
                caller_bin / "nv",
                "#!/bin/sh\n"
                f'printf "%s\\n" "$PATH" > "{seen_path_file}"\n'
                'case "$*" in\n'
                '  "show platform") echo "system-type  SN5600" ;;\n'
                '  "config show") printf -- "- header:\\n    model: SN5600\\n" ;;\n'
                '  "show lldp -o json") printf "{\\"interface\\":{\\"swp1\\":{\\"neighbor\\":\\"leaf02\\"}}}\\n" ;;\n'
                '  "show bridge domain br_default mac-table -o json")\n'
                '    echo "Error: bridge domain br_default does not exist on pure-L3 switch" >&2\n'
                '    exit 1 ;;\n'
                '  *"-o json") printf "{\\"cmd\\":\\"%s\\",\\"ok\\":true}\\n" "$*" ;;\n'
                '  *) printf "text:%s\\n" "$*" ;;\n'
                'esac\n',
            )
            _write_exec(
                caller_bin / "ip",
                "#!/bin/sh\n"
                'case "$*" in\n'
                '  "-o link show type vrf") printf "4: mgmt: <UP>\\n" ;;\n'
                '  "vrf list") printf "Name  Table\\n----  -----\\nmgmt  1001\\n" ;;\n'
                '  *) printf "[]\\n" ;;\n'
                'esac\n',
            )
            for cmd_name in ("bridge", "lldpcli", "clagctl", "timedatectl", "df", "free", "top", "uptime"):
                _write_exec(caller_bin / cmd_name, f"#!/bin/sh\nprintf '{cmd_name}:%s\\n' \"$*\"\n")

            # Run with stripped non-login SSH PATH lacking /usr/sbin and /sbin!
            work_eth = base / "work-eth"
            work_eth.mkdir()
            env = {
                "PATH": f"{caller_bin}:/usr/bin:/bin",
                "TMPDIR": str(tmp_dir),
                "PROC_NET_BONDING_DIR": str(bond_dir),
            }
            res = subprocess.run(
                ["/bin/bash", str(SW_INFO_SH), "--category", "device", "--json-fast"],
                cwd=work_eth,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertEqual([], list(tmp_dir.iterdir()), "lock must be cleaned up")

            # Caller stub dir stays FIRST in PATH while /usr/sbin & /sbin are appended as fallback!
            observed_path = seen_path_file.read_text(encoding="utf-8").strip()
            path_parts = observed_path.split(":")
            self.assertEqual(str(caller_bin), path_parts[0])
            self.assertIn("/usr/sbin", path_parts)
            self.assertIn("/sbin", path_parts)

            info_text = (work_eth / "monitor/sw-eth-l3.info").read_text(encoding="utf-8")
            self.assertIn("# Collect complete\n", info_text)
            headers = re.findall(r"^# Execute Command: (.*)$", info_text, re.M)

            # `# Execute Command: nv config show` MUST remain strictly unchanged!
            self.assertIn("nv config show", headers)
            self.assertNotIn("nv config show -o json", info_text)

            # NVUE JSON dual-insurance commands + existing bridge/lldpcli/ip JSON commands present!
            for required_cmd in (
                "bridge fdb show",
                "bridge -j fdb show",
                "lldpcli -f json show neighbors details",
                "ip -j -d link show",
                "ip -j neigh show",
                "nv show lldp -o json 2>/dev/null || true",
                "nv show bridge domain br_default mac-table -o json 2>/dev/null || true",
                "nv show platform -o json 2>/dev/null || true",
                "nv show system version -o json 2>/dev/null || true",
                "nv show system health -o json 2>/dev/null || true",
                "nv show platform environment temperature -o json 2>/dev/null || true",
            ):
                self.assertIn(required_cmd, headers)
            # stderr from missing br_default was redirected (`2>/dev/null || true`) without aborting!
            self.assertNotIn("Error: bridge domain br_default does not exist", info_text)

            # Verify NVLINK `--category all --json-fast` collects leakage + cluster apps running JSON!
            _write_exec(
                caller_bin / "nv",
                "#!/bin/sh\n"
                'if [ "$*" = "show platform" ]; then echo "system-type  N5500_LD"; else printf "{\\"ok\\":true}\\n"; fi\n',
            )
            work_nvl = base / "work-nvl"
            work_nvl.mkdir()
            res_nvl = subprocess.run(
                ["/bin/bash", str(SW_INFO_SH), "--category=all", "--json-fast"],
                cwd=work_nvl,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(0, res_nvl.returncode, res_nvl.stderr)
            nvl_headers = re.findall(
                r"^# Execute Command: (.*)$",
                (work_nvl / "monitor/sw-eth-l3.info").read_text(encoding="utf-8"),
                re.M,
            )
            self.assertIn("nv config show", nvl_headers)
            self.assertIn("nv show platform environment leakage -o json 2>/dev/null || true", nvl_headers)
            self.assertIn("nv show cluster apps running -o json 2>/dev/null || true", nvl_headers)

            # Invalid category rejected cleanly before touching monitor/ or lock!
            work_bad = base / "work-bad"
            work_bad.mkdir()
            res_bad = subprocess.run(
                ["/bin/bash", str(SW_INFO_SH), "--category", "link"],
                cwd=work_bad,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(2, res_bad.returncode)
            self.assertEqual([], list(work_bad.iterdir()))

    def test_sw_link_rejects_ordinary_vx_and_device_category_while_preserving_spx_csv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3125-swlink-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            bin_dir = base / "bin"
            tmp_dir = base / "tmp"
            bin_dir.mkdir()
            tmp_dir.mkdir()
            _write_exec(bin_dir / "hostname", "#!/bin/sh\necho sw-oob-vx\n")
            _write_exec(bin_dir / "nv", '#!/bin/sh\necho "system-type  VX"\n')

            env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "TMPDIR": str(tmp_dir)}
            work_vx = base / "work-vx"
            work_vx.mkdir()
            res_vx = subprocess.run(
                ["/bin/bash", str(SW_LINK_SH), "--category", "link"],
                cwd=work_vx,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(1, res_vx.returncode)
            self.assertIn("Device-only", res_vx.stderr)
            self.assertFalse((work_vx / "monitor/sw-oob-vx.link").exists())
            self.assertEqual([], list(tmp_dir.iterdir()))

            res_bad_cat = subprocess.run(
                ["/bin/bash", str(SW_LINK_SH), "--category", "device"],
                cwd=work_vx,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(2, res_bad_cat.returncode)


class CollectorCategoryAndV2EmitterR25Tests(unittest.TestCase):
    """Contracts 2: `collector-cron.py` & `collection_v2_emitter.py` `--category {all,device,link}` (`R25-17` & `R25-18`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.collector = _load_module("v3125_collector_mod", COLLECTOR_PY)
        cls.emitter = _load_module("v3125_emitter_mod", EMITTER_PY)

    def _make_worker_context(
        self,
        root: Path,
        *,
        slot: str,
        csv_bytes: bytes,
        sequence: int,
        category: str | None = None,
    ) -> tuple[Path, Path]:
        scope = slot.split("/", 1)[1]
        ident = _cycle_identity(scope=scope, sequence=sequence)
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
        for r in rows:
            h = r["hostname"].strip()
            t = r["type"].strip().lower()
            ip = r["eth0_ip"].strip()
            ep = f"{h}|{ip}"
            if area == "ethernet":
                if scope == "air" and t == "air":
                    plan["eth"].append(ep)
                elif scope != "air" and t in {"eth", "eth_spx", "spx"}:
                    plan["eth"].append(ep)
                    if t in {"eth_spx", "spx"}:
                        plan["spx"].append(ep)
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
            "artifacts": {
                "evidence": str(sidecar / "evidence-manifest.json"),
                "envelope": str(sidecar / "identity-envelope.json"),
                "input_inventory": str(inv_path),
            },
            "input_inventory_sha256": hashlib.sha256(csv_bytes).hexdigest(),
            "target_plan": plan,
            "target_plan_sha256": hashlib.sha256(self.emitter.canonical(plan)).hexdigest(),
            "air_dynamic_rows": [],
            "prod_runtime_rows": [],
            "runtime_input_hashes": {},
        }
        if category is not None:
            ctx["category"] = category
        ctx_file = root / f"ctx-{sequence}.json"
        ctx_file.write_bytes(self.emitter.canonical(ctx))
        return ctx_file, sidecar

    def test_category_device_link_all_ordinary_eth_only_device_and_zero_fake_link_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3125-cat-wf-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_repo(base)
            project = root / "DAY0-Prepare/site"
            (project / "99-output-p2p").mkdir(parents=True)
            (project / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
            (project / "99-output-monitor/infiniband/ufm-ibdiagnet").mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site")

            mixed_csv = (
                "hostname,type,eth0_ip,eth0_mac\n"
                "eth-oob01,eth,192.0.2.10,02:00:00:00:00:10\n"
                "spx-leaf01,eth_spx,192.0.2.11,02:00:00:00:00:11\n"
                "ib-sw01,ib,192.0.2.21,02:00:00:00:00:21\n"
                "ufm01,server_ufm,198.51.100.31,02:00:00:00:aa:01\n"
                "nvl-sw01,nvl,192.0.2.41,02:00:00:00:00:41\n"
            )
            (project / "02-devices_config.csv").write_text(mixed_csv, encoding="utf-8")
            (project / "01-global.yaml").write_text("schema_version: 2\nservers: []\n", encoding="utf-8")
            (root / "ethernet/monitor/eth.csv").symlink_to(project / "02-devices_config.csv")
            (root / "infiniband/monitor/ib.csv").symlink_to(project / "02-devices_config.csv")
            (root / "infiniband/monitor/01-global.yaml").symlink_to(project / "01-global.yaml")
            (root / "infiniband/monitor/ufm-info").symlink_to(project / "99-output-monitor/infiniband/ufm-info")
            (root / "infiniband/monitor/ufm-ibdiagnet").symlink_to(project / "99-output-monitor/infiniband/ufm-ibdiagnet")
            (root / "nvlink/monitor/nvsw.csv").symlink_to(project / "02-devices_config.csv")

            home_dir = base / "home"
            home_dir.mkdir(mode=0o700)
            ssh_log = base / "ssh.jsonl"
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
            (base / "empty.leases").write_text("", encoding="utf-8")
            (base / "empty.dhcp.log").write_text("", encoding="utf-8")

            def _run_with_worker_ctx(
                network: str,
                category: str,
                slot: str,
                seq: int,
                fake_epoch: int,
                csv_override: bytes | None = None,
                extra_cli: list[str] | None = None,
            ) -> tuple[subprocess.CompletedProcess[str], Path]:
                ctx_file, sidecar = self._make_worker_context(
                    root,
                    slot=slot,
                    csv_bytes=csv_override if csv_override is not None else mixed_csv.encode("utf-8"),
                    sequence=seq,
                    category=category,
                )
                ctx_fd = os.open(ctx_file, os.O_RDONLY)
                try:
                    cmd = [
                        sys.executable,
                        "-B",
                        str(root / "monitor/collector-cron.py"),
                        "--network",
                        network,
                        "--category",
                        category,
                        "--worker-context-fd",
                        str(ctx_fd),
                        *(extra_cli or []),
                    ]
                    res = subprocess.run(
                        cmd,
                        cwd=root,
                        env={**env_base, "FAKE_UTC_EPOCH": str(fake_epoch)},
                        pass_fds=(ctx_fd,),
                        capture_output=True,
                        text=True,
                        timeout=45,
                        check=False,
                    )
                finally:
                    os.close(ctx_fd)
                return res, sidecar

            # 1) `--category device` on ethernet/prod:
            #    Collects BOTH `eth-oob01` (ordinary eth) and `spx-leaf01`, creates ZERO `.link` tar/csv,
            #    and marks `link_archive` & `link_csv` as `"not_applicable"` / `None` in v2!
            ssh_log.unlink(missing_ok=True)
            r_dev, sidecar_dev = _run_with_worker_ctx(
                "ethernet", "device", "ethernet/prod", seq=1, fake_epoch=1766600100, extra_cli=["--scope", "prod"]
            )
            self.assertEqual(0, r_dev.returncode, r_dev.stdout + r_dev.stderr)
            self.assertFalse((root / "ethernet/monitor/eth_spx-link").exists(), "Device-only must NEVER create spx-link dir or fake .link")
            ev_dev = json.loads((sidecar_dev / "evidence-manifest.json").read_text(encoding="utf-8"))
            ctx_dev = json.loads((sidecar_dev / "context.json").read_text(encoding="utf-8"))
            self.assertEqual("device", ev_dev["category"])
            self.assertEqual("device", ctx_dev["category"])
            self.assertEqual(["eth-oob01", "spx-leaf01"], ev_dev["category_target_plan"]["planned_devices"])
            self.assertEqual(ev_dev["category_target_plan"], ctx_dev["category_target_plan"])
            self.assertEqual(
                ["present", "not_applicable", "not_applicable"],
                [r["state"] for r in ev_dev["roles"]],
            )
            self.assertIsNone(ev_dev["roles"][1]["relative_path"])
            self.assertIsNone(ev_dev["roles"][2]["relative_path"])

            # 2) `--category link` on ethernet/prod (mixed eth + eth_spx):
            #    Ordinary `eth-oob01` (192.0.2.10) MUST NOT be contacted! Only `spx-leaf01` (192.0.2.11) runs sw-link.sh!
            ssh_log.unlink(missing_ok=True)
            r_link_eth, sidecar_link_eth = _run_with_worker_ctx(
                "ethernet", "link", "ethernet/prod", seq=2, fake_epoch=1766600400, extra_cli=["--scope", "prod"]
            )
            self.assertEqual(0, r_link_eth.returncode, r_link_eth.stdout + r_link_eth.stderr)
            ssh_records = [json.loads(ln) for ln in ssh_log.read_text(encoding="utf-8").splitlines()]
            contacted_hosts = {rec["host"] for rec in ssh_records}
            self.assertEqual({"192.0.2.11"}, contacted_hosts, "ordinary ETH 192.0.2.10 must never be contacted in Link")
            self.assertTrue(any("sw-link.sh" in rec["cmd"] for rec in ssh_records))
            self.assertFalse(any("sw-info.sh" in rec["cmd"] for rec in ssh_records))
            ev_link_eth = json.loads((sidecar_link_eth / "evidence-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual("link", ev_link_eth["category"])
            self.assertEqual(["spx-leaf01"], ev_link_eth["category_target_plan"]["planned_devices"])
            self.assertEqual(
                ["not_applicable", "present", "present"],
                [r["state"] for r in ev_link_eth["roles"]],
            )
            self.assertIsNone(ev_link_eth["roles"][0]["relative_path"])

            # 3) `--category link` on IB (`ib-sw01` + `ufm01` REST/info snapshot) and NVLink (`nvl-sw01`):
            ssh_log.unlink(missing_ok=True)
            r_link_ib, sidecar_link_ib = _run_with_worker_ctx(
                "infiniband", "link", "infiniband/prod", seq=3, fake_epoch=1766600700
            )
            self.assertEqual(0, r_link_ib.returncode, r_link_ib.stdout + r_link_ib.stderr)
            ev_link_ib = json.loads((sidecar_link_ib / "evidence-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(["not_applicable", "present", "present"], [r["state"] for r in ev_link_ib["roles"]])
            self.assertEqual(["ib-sw01"], ev_link_ib["category_target_plan"]["planned_devices"])
            self.assertEqual(["ufm01"], ev_link_ib["category_target_plan"]["ufm_targets"])

            r_link_nvl, sidecar_link_nvl = _run_with_worker_ctx(
                "nvlink", "link", "nvlink/prod", seq=4, fake_epoch=1766601000
            )
            self.assertEqual(0, r_link_nvl.returncode, r_link_nvl.stdout + r_link_nvl.stderr)
            ev_link_nvl = json.loads((sidecar_link_nvl / "evidence-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(["not_applicable", "present", "present"], [r["state"] for r in ev_link_nvl["roles"]])

            # 4) `--category link` on pure ordinary ETH (`type=eth` only) AND on `ethernet/air`:
            #    0 Link targets, `category_target_plan.state == "not_applicable"`, all 3 roles `"not_applicable"`!
            pure_eth_csv = b"hostname,type,eth0_ip,eth0_mac\neth-oob01,eth,192.0.2.10,02:00:00:00:00:10\n"
            (project / "02-devices_config.csv").write_bytes(pure_eth_csv)
            ssh_log.unlink(missing_ok=True)
            r_link_pure_eth, sidecar_pure_eth = _run_with_worker_ctx(
                "ethernet", "link", "ethernet/prod", seq=5, fake_epoch=1766601300,
                csv_override=pure_eth_csv, extra_cli=["--scope", "prod"],
            )
            self.assertEqual(0, r_link_pure_eth.returncode, r_link_pure_eth.stdout + r_link_pure_eth.stderr)
            self.assertFalse(ssh_log.exists(), "0-target Link round must not SSH to ordinary ETH")
            ev_pure = json.loads((sidecar_pure_eth / "evidence-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(0, ev_pure["category_target_plan"]["planned_count"])
            self.assertEqual("not_applicable", ev_pure["category_target_plan"]["state"])
            self.assertEqual(["not_applicable"] * 3, [r["state"] for r in ev_pure["roles"]])

            air_csv = b"hostname,type,eth0_ip,eth0_mac\nair-leaf01,air,192.0.2.50,02:00:00:00:00:50\n"
            (project / "02-devices_config.csv").write_bytes(air_csv)
            r_link_air, sidecar_air = _run_with_worker_ctx(
                "ethernet", "link", "ethernet/air", seq=6, fake_epoch=1766601600,
                csv_override=air_csv, extra_cli=["--air"],
            )
            self.assertEqual(0, r_link_air.returncode, r_link_air.stdout + r_link_air.stderr)
            ev_air = json.loads((sidecar_air / "evidence-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(0, ev_air["category_target_plan"]["planned_count"])
            self.assertEqual("not_applicable", ev_air["category_target_plan"]["state"])
            self.assertEqual(["not_applicable"] * 3, [r["state"] for r in ev_air["roles"]])

            # 5) Default (`--category all`) single-batch SSH deduplication (`spx-leaf01` key-prepared ONCE, not twice):
            (project / "02-devices_config.csv").write_text(mixed_csv, encoding="utf-8")
            ssh_log.unlink(missing_ok=True)
            r_all, sidecar_all = _run_with_worker_ctx(
                "ethernet", "all", "ethernet/prod", seq=7, fake_epoch=1766601900, extra_cli=["--scope", "prod"]
            )
            self.assertEqual(0, r_all.returncode, r_all.stdout + r_all.stderr)
            ev_all = json.loads((sidecar_all / "evidence-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(["present", "present", "present"], [r["state"] for r in ev_all["roles"]])
            spx_key_probes = [
                json.loads(ln)
                for ln in ssh_log.read_text(encoding="utf-8").splitlines()
                if json.loads(ln)["host"] == "192.0.2.11" and "authorized_keys" in json.loads(ln)["cmd"]
            ]
            self.assertEqual(1, len(spx_key_probes), "same batch must not run duplicate SSH key probes on SPX device")

    def test_v2_emitter_rejects_zero_byte_empty_tar_and_borrowed_stale_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3125-v2-hygiene-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            csv_bytes = b"hostname,type,eth0_ip\nib-sw01,ib,192.0.2.21\n"
            ctx_file, _sidecar = self._make_worker_context(
                root, slot="infiniband/prod", csv_bytes=csv_bytes, sequence=11, category="all"
            )
            planned = root / "planned.txt"
            planned.write_text("ib-sw01\n", encoding="utf-8")
            legacy = root / "legacy.txt"
            legacy.write_text(
                self.emitter.PREFIX
                + json.dumps({
                    "schema_version": 1, "task": "switch_collection", "state": "success",
                    "planned": 1, "succeeded": 1, "failed_count": 0, "failed_devices": [],
                }, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )
            info_p = root / "infiniband/monitor/ib-info/20261225-0130.tar.gz"
            link_p = root / "infiniband/monitor/ib-link/20261225-0130.tar.gz"
            csv_p = root / "infiniband/monitor/ib-link/20261225-0130.csv"
            info_p.parent.mkdir(parents=True)
            link_p.parent.mkdir(parents=True)

            good_info_tgz = _build_tar_gz_bytes([("20261225-0130/ib-sw01.info", b"Device: ib-sw01\n# Collect complete\n")])
            good_link_tgz = _build_tar_gz_bytes([("20261225-0130/ib-sw01.link", b"Hostname,Interface,State\nib-sw01,sw1p1,up\n")])
            good_csv = b"Hostname,Interface,State\nib-sw01,sw1p1,up\n"

            # 1) 0-byte fake archive rejected!
            info_p.write_bytes(b"")
            link_p.write_bytes(good_link_tgz)
            csv_p.write_bytes(good_csv)
            args = argparse.Namespace(
                context_file=ctx_file, legacy_result_file=legacy, planned_file=planned,
                info=info_p, link=link_p, csv=csv_p, category="all",
            )
            with mock.patch.object(self.emitter, "ROOT", root):
                with self.assertRaisesRegex(ValueError, "0-byte"):
                    self.emitter.build_result(args)

            # 2) Empty tar.gz (valid gzip with 0 members) rejected!
            info_p.write_bytes(_build_tar_gz_bytes([]))
            with mock.patch.object(self.emitter, "ROOT", root):
                with self.assertRaisesRegex(ValueError, "empty tar"):
                    self.emitter.build_result(args)

            # 3) Cross-round borrowed digest (`previous_artifact_hashes`) & stale `run_window_epoch` rejected!
            info_p.write_bytes(good_info_tgz)
            ctx_doc = json.loads(ctx_file.read_text(encoding="utf-8"))
            ctx_doc["previous_artifact_hashes"] = [hashlib.sha256(good_info_tgz).hexdigest()]
            ctx_file.write_bytes(self.emitter.canonical(ctx_doc))
            with mock.patch.object(self.emitter, "ROOT", root):
                with self.assertRaisesRegex(ValueError, "borrowed"):
                    self.emitter.build_result(args)

            ctx_doc.pop("previous_artifact_hashes")
            now_ep = 1_766_600_000.0
            os.utime(info_p, (now_ep - 120.0, now_ep - 120.0))
            os.utime(link_p, (now_ep + 5.0, now_ep + 5.0))
            os.utime(csv_p, (now_ep + 5.0, now_ep + 5.0))
            ctx_doc["run_window_epoch"] = [now_ep, now_ep + 30.0]
            ctx_file.write_bytes(self.emitter.canonical(ctx_doc))
            with mock.patch.object(self.emitter, "ROOT", root):
                with self.assertRaisesRegex(ValueError, "outside run window"):
                    self.emitter.build_result(args)


class ImmutableCountsAndFailClosedInterpreterTests(unittest.TestCase):
    """Contracts 2b & 2c: Immutable 594/304/290 counts + Fail-Closed Python interpreter gate (`Codex R24/R25`)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.collector = _load_module("v3125_collector_guard_mod", COLLECTOR_PY)

    def test_postprocess_and_publication_failures_preserve_594_304_290_and_never_advance_last_success_at(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3125-counts-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            root, _bin = _stage_collector_repo(base)
            status_dir = base / "gate-status"
            status_dir.mkdir()

            # Seed initial last_success_at in CollectionGate at T0 = 1766590000.0
            t0 = 1_766_590_000.0
            with CollectionGate("/v3125-project", "prod", status_dir=status_dir, clock=lambda: t0) as g0:
                self.assertTrue(g0.decision.allowed)
                initial_success_at = g0.mark_success()

            planned_594 = [f"nvl-sw{i:03d}" for i in range(1, 595)]
            failures_290 = [(f"nvl-sw{i:03d}", "collection", "ssh timeout") for i in range(305, 595)]
            fake_tar = root / "nvlink/monitor/nvsw-info/20261225-0100.tar.gz"
            fake_tar.parent.mkdir(parents=True, exist_ok=True)
            fake_tar.write_bytes(_build_tar_gz_bytes([("nvl-sw001.info", b"Device: nvl-sw001\n# Collect complete\n")]))

            def _run_594(*, post_fail: bool, html_fail: bool) -> tuple[int, object, str]:
                runner = self.collector.CollectorRun(
                    self.collector.ParsedCollectorArgs(
                        entry_path=str(root / "nvlink/monitor/cron.sh"),
                        category="device",
                        category_explicit=True,
                    )
                )
                runner.cron_euid = 0
                runner.cron_collect_only = False
                runner.read_and_close_credentials_fd = lambda: None
                runner.enforce_operator_identity = lambda: None
                runner.install_periodic_trace = lambda: None
                runner.acquire_collection_lock = lambda: None
                runner.read_worker_context_and_preflight = lambda: None
                runner.prepare_static_inventory = lambda: True
                runner.detect_eth_environment = lambda: True
                runner.load_frozen_target_plan_if_present = lambda: True
                runner.apply_device_selector = lambda: None
                runner.apply_bringup_avoidance_if_standalone = lambda: False
                runner.maybe_emit_target_plan_and_exit = lambda: None
                runner.apply_category_filter = lambda: None

                def _seed() -> None:
                    runner.planned_devices = list(planned_594)
                    runner.nv_hosts = [f"{h}|192.0.2.99" for h in planned_594[:304]]
                    runner.device_failures = list(failures_290)

                runner.record_planned_devices = _seed
                runner.deploy_ssh_keys = lambda hosts, *_a, **_kw: (True, hosts)

                def _ok_nv_info() -> bool:
                    runner.nv_info_archive = str(fake_tar)
                    runner.info_archive = str(fake_tar)
                    return True

                runner.collect_nv_info = _ok_nv_info
                runner.switch_status = lambda *_a, **_kw: None
                runner._reclaim_status_dirs_to_project_owner = lambda: None
                runner.cleanup_data_dirs = lambda *_a: None
                runner.rotate_log = lambda *_a: None
                runner.cleanup_shared_reports = lambda *_a: None

                buf = io.StringIO()
                env_patch = {
                    "HTTP_TOPOLOGY_REFRESH_DEFER_HTML": "0",
                    "FAKE_POST_FAIL": "1" if post_fail else "0",
                    "FAKE_HTML_FAIL": "1" if html_fail else "0",
                }
                with mock.patch.dict(os.environ, env_patch, clear=False), contextlib.redirect_stdout(buf):
                    rc = runner.execute()
                return rc, runner, buf.getvalue()

            # Case A: `post-collect.py` fails while HTML refresh succeeds ->
            #         `postprocess_status == "failed"`, `publication_status == "ok"`, counts stay 594/304/290!
            with CollectionGate(
                "/v3125-project", "prod", status_dir=status_dir, enforce_cooldown=False, clock=lambda: t0 + 900
            ) as gate_a:
                self.assertTrue(gate_a.decision.allowed)
                rc_a, runner_a, out_a = _run_594(post_fail=True, html_fail=False)
                if rc_a == 0:
                    gate_a.mark_success()

            self.assertEqual(1, rc_a)
            summary_a = runner_a.build_run_outcome_summary()
            self.assertEqual("failed", summary_a["postprocess_status"])
            self.assertEqual("ok", summary_a["publication_status"])
            self.assertFalse(summary_a["advances_last_success_at"])
            self.assertEqual((594, 304, 290), (
                summary_a["frozen_device_counts"]["planned"],
                summary_a["frozen_device_counts"]["succeeded"],
                summary_a["frozen_device_counts"]["failed_count"],
            ))
            task_line_a = next(
                ln[len(self.collector.TASK_RESULT_PREFIX):]
                for ln in out_a.splitlines()
                if ln.startswith(self.collector.TASK_RESULT_PREFIX)
            )
            parsed_a = json.loads(task_line_a)
            self.assertEqual((594, 304, 290), (parsed_a["planned"], parsed_a["succeeded"], parsed_a["failed_count"]))

            # Case B: `post-collect.py` succeeds while `generate-monitor-html.py` fails ->
            #         `postprocess_status == "ok"`, `publication_status == "failed"`, counts stay 594/304/290!
            with CollectionGate(
                "/v3125-project", "prod", status_dir=status_dir, enforce_cooldown=False, clock=lambda: t0 + 1800
            ) as gate_b:
                rc_b, runner_b, out_b = _run_594(post_fail=False, html_fail=True)
                if rc_b == 0:
                    gate_b.mark_success()

            self.assertEqual(1, rc_b)
            summary_b = runner_b.build_run_outcome_summary()
            self.assertEqual("ok", summary_b["postprocess_status"])
            self.assertEqual("failed", summary_b["publication_status"])
            self.assertFalse(summary_b["advances_last_success_at"])
            self.assertEqual((594, 304, 290), (
                summary_b["frozen_device_counts"]["planned"],
                summary_b["frozen_device_counts"]["succeeded"],
                summary_b["frozen_device_counts"]["failed_count"],
            ))

            # Verify `last_success_at` in cooldown state did NOT advance after either failed round!
            state_doc = json.loads((status_dir / ".switch-collection-cooldown.json").read_text(encoding="utf-8"))
            for dom_rec in state_doc["successes"].values():
                self.assertEqual(initial_success_at, dom_rec["successful_at"])
                self.assertEqual(t0, dom_rec["successful_epoch"])

    def test_interpreter_identity_gate_fails_closed_with_zero_python3_fallback(self) -> None:
        # Static verification: neither `select_engine_python` nor `issue_tracker_sync` may contain a `"python3"` fallback!
        for fn in (self.collector.CollectorRun.select_engine_python, self.collector.CollectorRun.issue_tracker_sync):
            src = inspect.getsource(fn)
            # Strip comments/docstrings via AST constant check:
            tree = ast.parse(textwrap_dedent := "\n".join(line for line in src.splitlines())) if False else None
            self.assertNotIn('return "python3"', src)
            self.assertNotIn('engine_py = "python3"', src)
            self.assertNotIn("falling back to python3", src)
            self.assertNotIn("runs with python3", src)

        with tempfile.TemporaryDirectory(prefix="v3125-interp-", dir=_owned_temp_dir()) as td:
            root = Path(td).resolve()
            (root / "ethernet/monitor").mkdir(parents=True)
            _write_exec(root / "monitor/issue-tracker/issue-tracker-sync.py", "#!/usr/bin/env python3\n")
            proj = root / "DAY0-Prepare/site-op"
            proj.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site-op")

            op_home = root / "home/opuser"
            venv_py = _write_exec(op_home / ".venvs/http/cabletracker/bin/python", "#!/bin/sh\nexit 0\n")
            missing_container = str(root / "no-such-container-py")

            runner = self.collector.CollectorRun(
                self.collector.ParsedCollectorArgs(entry_path=str(root / "ethernet/monitor/cron.sh"))
            )
            spawned: list[list[str]] = []

            def _record_cmd(argv, **_kw):
                spawned.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")

            # 1) Valid trusted venv interpreter succeeds and returns exact path
            with mock.patch.dict(os.environ, {"HOME": str(op_home)}, clear=False):
                chosen = runner.select_engine_python(container_python=missing_container)
                self.assertEqual(str(venv_py), chosen)

            # 2) Group-writable (`0o775`) interpreter -> MUST raise InterpreterIdentityError (zero `python3` fallback!)
            venv_py.chmod(0o775)
            try:
                with (
                    mock.patch.dict(os.environ, {"HOME": str(op_home)}, clear=False),
                    mock.patch.object(self.collector, "_run_cmd", side_effect=_record_cmd),
                ):
                    with self.assertRaises(self.collector.InterpreterIdentityError):
                        runner.select_engine_python(container_python=missing_container)
                    with self.assertRaises(self.collector.InterpreterIdentityError):
                        runner.issue_tracker_sync("eth", container_python=missing_container)
                self.assertEqual([], spawned, "must abort fail-closed without spawning sync")
            finally:
                venv_py.chmod(0o755)

            # 3) Symlinked parent directory (`.venvs/http` -> elsewhere) -> MUST raise InterpreterIdentityError!
            real_http_dir = root / "elsewhere-http"
            shutil.move(str(op_home / ".venvs/http"), str(real_http_dir))
            (op_home / ".venvs/http").symlink_to(real_http_dir, target_is_directory=True)
            try:
                with mock.patch.dict(os.environ, {"HOME": str(op_home)}, clear=False):
                    with self.assertRaises(self.collector.InterpreterIdentityError):
                        runner.select_engine_python(container_python=missing_container)
            finally:
                (op_home / ".venvs/http").unlink()
                shutil.move(str(real_http_dir), str(op_home / ".venvs/http"))

            # 4) Untrusted owner UID (`9999`) -> MUST raise InterpreterIdentityError!
            orig_lstat = Path.lstat

            def _untrusted_uid_lstat(self_p: Path) -> os.stat_result:
                st = orig_lstat(self_p)
                if self_p == venv_py:
                    vals = list(st)
                    vals[4] = 9999
                    return os.stat_result(vals)
                return st

            with (
                mock.patch.dict(os.environ, {"HOME": str(op_home)}, clear=False),
                mock.patch.object(Path, "lstat", _untrusted_uid_lstat),
            ):
                with self.assertRaises(self.collector.InterpreterIdentityError):
                    runner.select_engine_python(container_python=missing_container)

            # 5) `lstat()` raising `OSError` inside `select_engine_python` OR `issue_tracker_sync` under `euid == 0` ->
            #    MUST raise InterpreterIdentityError (zero `"python3"` fallback!)
            def _oserror_lstat(self_p: Path) -> os.stat_result:
                if self_p == venv_py:
                    raise OSError(5, "Input/output error", str(self_p))
                return orig_lstat(self_p)

            with (
                mock.patch.dict(os.environ, {"HOME": str(op_home)}, clear=False),
                mock.patch.object(self.collector.os, "geteuid", return_value=0),
                mock.patch.object(Path, "lstat", _oserror_lstat),
                mock.patch.object(self.collector, "_run_cmd", side_effect=_record_cmd),
            ):
                with self.assertRaises(self.collector.InterpreterIdentityError):
                    runner.select_engine_python(container_python=missing_container)
                with mock.patch.object(runner, "select_engine_python", return_value=str(venv_py)):
                    with self.assertRaises(self.collector.InterpreterIdentityError):
                        runner.issue_tracker_sync("eth", container_python=missing_container)
            self.assertEqual([], spawned)

    def test_r26_08_emit_ufm_slow_completion_result_carries_bound_and_attempt_seq(self) -> None:
        """`R26-08`: `CollectorRun._emit_ufm_slow_completion_result` parses integer `bound_link_seq` & `attempt_seq` from env."""
        with tempfile.TemporaryDirectory(prefix="v3126-ufm-emit-", dir=_owned_temp_dir()) as td:
            sidecar_dir = Path(td).resolve() / "sidecar"
            ev_path = sidecar_dir / "evidence-manifest.json"
            env_path = sidecar_dir / "identity-envelope.json"

            def _make_dummy_cron(*, planned: int = 2, run_status: str = "ok") -> object:
                dummy = object.__new__(self.collector.CollectorRun)
                dummy.area = "infiniband"
                dummy.ufm_planned = planned
                dummy.ufm_candidates = ["ufm01", "ufm02"]
                dummy.ufm_run_status = run_status
                dummy.ufm_run_reason = ""
                dummy.postprocess_status = "ok"
                dummy.publication_status = "ok"
                dummy.postprocess_errors = []
                dummy.publication_errors = []
                dummy.ufm_ib_analysis = "ok"
                dummy.ufm_run_record_file = "record.json"
                dummy.context_data = {
                    "identity": _cycle_identity(sequence=8),
                    "artifacts": {"evidence": str(ev_path), "envelope": str(env_path)},
                }
                dummy.category_target_plan = {"ufm_targets": ["ufm01", "ufm02"]}
                dummy.log = lambda *_a, **_k: None
                return dummy

            # 1) Valid integer env vars -> emitted as exact Python `int` (not `str` or `bool`) in stdout & v2 sidecars
            buf_ok = io.StringIO()
            dummy_ok = _make_dummy_cron(planned=2, run_status="ok")
            with (
                mock.patch.dict(
                    os.environ,
                    {"HTTP_UFM_SLOW_BOUND_LINK_SEQ": "8", "HTTP_UFM_SLOW_ATTEMPT_SEQ": "3"},
                    clear=False,
                ),
                contextlib.redirect_stdout(buf_ok),
            ):
                rc_ok = dummy_ok._emit_ufm_slow_completion_result(
                    env_scope="prod", collection_failed=False, ufm_failed=False, ufm_keys_rejected=False,
                )
            self.assertEqual(0, rc_ok)
            line_ok = next(
                ln[len(self.collector.TASK_RESULT_PREFIX):]
                for ln in buf_ok.getvalue().splitlines()
                if ln.startswith(self.collector.TASK_RESULT_PREFIX)
            )
            doc_ok = json.loads(line_ok)
            self.assertIs(int, type(doc_ok["bound_link_seq"]))
            self.assertIs(int, type(doc_ok["attempt_seq"]))
            self.assertEqual(8, doc_ok["bound_link_seq"])
            self.assertEqual(3, doc_ok["attempt_seq"])
            self.assertEqual((1, "switch_collection", "ufm_slow", "success", 2, 2, 0, "ok"), (
                doc_ok["schema_version"],
                doc_ok["task"],
                doc_ok["category"],
                doc_ok["state"],
                doc_ok["planned"],
                doc_ok["succeeded"],
                doc_ok["failed_count"],
                doc_ok["ufm_run_status"],
            ))
            ev_doc = json.loads(ev_path.read_text(encoding="utf-8"))
            self.assertEqual((8, 3), (ev_doc["bound_link_seq"], ev_doc["attempt_seq"]))

            # 2) Absent or invalid env strings -> `None` (never crashes, never emits raw garbage strings)
            for bad_env in (
                {},
                {"HTTP_UFM_SLOW_BOUND_LINK_SEQ": "", "HTTP_UFM_SLOW_ATTEMPT_SEQ": "   "},
                {"HTTP_UFM_SLOW_BOUND_LINK_SEQ": "abc", "HTTP_UFM_SLOW_ATTEMPT_SEQ": "3.5"},
                {"HTTP_UFM_SLOW_BOUND_LINK_SEQ": "true", "HTTP_UFM_SLOW_ATTEMPT_SEQ": "1_0"},
            ):
                clean_env = {
                    k: v for k, v in os.environ.items()
                    if k not in {"HTTP_UFM_SLOW_BOUND_LINK_SEQ", "HTTP_UFM_SLOW_ATTEMPT_SEQ"}
                }
                clean_env.update(bad_env)
                buf_bad = io.StringIO()
                with mock.patch.dict(os.environ, clean_env, clear=True), contextlib.redirect_stdout(buf_bad):
                    rc_bad = _make_dummy_cron()._emit_ufm_slow_completion_result(
                        env_scope="prod", collection_failed=False, ufm_failed=False, ufm_keys_rejected=False,
                    )
                self.assertEqual(0, rc_bad)
                doc_bad = json.loads(
                    next(
                        ln[len(self.collector.TASK_RESULT_PREFIX):]
                        for ln in buf_bad.getvalue().splitlines()
                        if ln.startswith(self.collector.TASK_RESULT_PREFIX)
                    )
                )
                self.assertIsNone(doc_bad["bound_link_seq"], bad_env)
                self.assertIsNone(doc_bad["attempt_seq"], bad_env)

            # 3) Failed run preserves integer `bound_link_seq` & `attempt_seq` while emitting `state="failed"` & `rc=1`
            buf_fail = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {"HTTP_UFM_SLOW_BOUND_LINK_SEQ": " 11 ", "HTTP_UFM_SLOW_ATTEMPT_SEQ": " 4 "},
                    clear=False,
                ),
                contextlib.redirect_stdout(buf_fail),
            ):
                rc_fail = _make_dummy_cron(planned=2, run_status="failed")._emit_ufm_slow_completion_result(
                    env_scope="prod", collection_failed=False, ufm_failed=True, ufm_keys_rejected=False,
                )
            self.assertEqual(1, rc_fail)
            doc_fail = json.loads(
                next(
                    ln[len(self.collector.TASK_RESULT_PREFIX):]
                    for ln in buf_fail.getvalue().splitlines()
                    if ln.startswith(self.collector.TASK_RESULT_PREFIX)
                )
            )
            self.assertEqual((11, 4, "failed", 2, 0, 2, "failed"), (
                doc_fail["bound_link_seq"],
                doc_fail["attempt_seq"],
                doc_fail["state"],
                doc_fail["planned"],
                doc_fail["succeeded"],
                doc_fail["failed_count"],
                doc_fail["ufm_run_status"],
            ))


class HelperNvVerifyR25Tests(unittest.TestCase):
    """Contract 3: `tools/helper-nv-verify.py` (`R25-24` Phase P isolation, 4-gate replaceability, archive hygiene)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.nv_verify = _load_module("v3125_helper_nv_verify", HELPER_NV_VERIFY_PY)

    def test_helper_three_rules_safe_help_and_stdlib_only_imports(self) -> None:
        tree = ast.parse(HELPER_NV_VERIFY_PY.read_text(encoding="utf-8"))
        stdlib_names = set(getattr(sys, "stdlib_module_names", ())) | {
            "__future__", "argparse", "ast", "collections", "concurrent", "copy",
            "csv", "datetime", "decimal", "hashlib", "inspect", "io", "ipaddress",
            "itertools", "json", "os", "pathlib", "re", "runpy", "shlex",
            "statistics", "subprocess", "sys", "tarfile", "tempfile", "threading",
            "time", "zipfile", "yaml",
        }
        # R26-22: only the two read-only path resolvers may come from the shared tools library.
        pointer = HELPER_NV_VERIFY_PY.with_name("project_pointer.py")
        shared = ast.parse(pointer.read_text(encoding="utf-8"))
        for node in ast.walk(shared):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name, {"hashlib", "json", "os", "re", "stat"})
            elif isinstance(node, ast.ImportFrom):
                self.assertIn(node.module, {"__future__", "pathlib"})
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {"write_bytes", "write_text", "mkdir", "unlink", "touch", "rename"})
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".", 1)[0], stdlib_names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "tools.project_pointer":
                    self.assertEqual(0, node.level)
                    for alias in node.names:
                        self.assertIn(alias.name, {"tools_project_directory", "tools_output_directory"})
                else:
                    self.assertIn(node.module.split(".", 1)[0], stdlib_names)

        with tempfile.TemporaryDirectory(prefix="v3125-nvhelp-", dir=_owned_temp_dir()) as scratch:
            res = subprocess.run(
                [sys.executable, "-B", str(HELPER_NV_VERIFY_PY), "--help"],
                cwd=scratch,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "LANG": "C"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertIn("usage:", res.stdout.casefold())
            self.assertEqual([], list(Path(scratch).iterdir()))

    def test_phase_p_probe_batch_timing_strictly_isolated_from_two_round_ab_compare(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3125-phasep-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            csv_file = base / "02-devices_config.csv"
            csv_file.write_text("hostname,type,eth0_ip\nib-leaf01,ib,192.0.2.21\n", encoding="utf-8")
            rows, skipped = self.nv_verify.inventory(csv_file, "cumulus", "admin")
            probe_cmds = {pcmd for _lbl, pcmd, _pfmt in self.nv_verify.PROBE_BATCH_CMDS["ib"]}
            call_order: list[tuple[str, str]] = []

            def _mock_ssh(argv, **_kw):
                if "-O" in argv and "exit" in argv:
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                rcmd = argv[-1]
                if rcmd in probe_cmds:
                    call_order.append(("P", rcmd))
                    time.sleep(0.05)
                    return subprocess.CompletedProcess(argv, 1, b"", b"probe error\n")
                call_order.append(("json" if rcmd.endswith("-o json") else "text", rcmd))
                if rcmd == "nv show interface --view detail -o json":
                    body = {"sw1p1": {"link": {"state": {"up": {}}, "logical-state": "Active"}}}
                    return subprocess.CompletedProcess(argv, 0, json.dumps(body).encode("utf-8"), b"")
                if rcmd.endswith("-o json"):
                    return subprocess.CompletedProcess(argv, 0, b'{"status":"ok"}', b"")
                if rcmd == "nv show interface":
                    txt = "Interface  State  Logical-State\n---------  -----  -------------\nsw1p1      up     Active\n"
                    return subprocess.CompletedProcess(argv, 0, txt.encode("utf-8"), b"")
                return subprocess.CompletedProcess(argv, 0, b"effective-ber 1e-15\neffective-errors 0\ncarrier-down-count 0\nqp1-drops 0 0\n", b"")

            out_dir = base / "bench-out"
            args = SimpleNamespace(
                mode="compare", jobs=1, timeout=10, delay=0.0, rounds=2,
                skip_config=True, probe_batch=True, allow_non_nv_probes=False,
                input_sha256="12345678" * 8, out=out_dir,
            )
            with mock.patch.object(self.nv_verify.subprocess, "run", side_effect=_mock_ssh):
                rc = self.nv_verify.run_csv(rows, skipped, args)
            self.assertEqual(0, rc)

            run_dir = next(out_dir.glob("benchmark-*"))
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(4, len(report["phases"]))
            self.assertEqual(2, len(report["probe_phases"]))

            # Primary legacy & candidate `wall_s` must NEVER include the 2x50ms Phase P sleep!
            for ph in report["phases"]:
                self.assertLess(ph["wall_s"], 0.05, ph)
            for p_ph in report["probe_phases"]:
                self.assertEqual("P", p_ph["phase"])
                self.assertGreaterEqual(p_ph["probe_wall_s"], 0.09, p_ph)
                self.assertEqual("failed", p_ph["probe_status"])

    def test_evaluate_replaceability_four_gates_and_zero_only_sample_qualification(self) -> None:
        ev = self.nv_verify.evaluate_replaceability

        # 1) All 4 gates satisfied + non-zero counter observed -> replaceable=True, zero_only_sample=False
        ok_nonzero = ev(
            comparable_ports=64,
            baseline_platform="SN5600",
            candidate_platform="SN5600",
            baseline_os_version="5.11.0",
            candidate_os_version="5.11.0",
            probe_rc=0,
            stderr="",
            missing_positions=0,
            within_tolerance=True,
            max_observed_delta=Decimal("0"),
            tolerance=Decimal("0"),
            counter_samples=[{"effective_errors": 0, "pfc_rx": 12}],
        )
        self.assertIs(True, ok_nonzero["replaceable"])
        self.assertIs(False, ok_nonzero["zero_only_sample"])
        self.assertIs(True, ok_nonzero["nonzero_error_alert_verified"])
        self.assertEqual([], ok_nonzero["failed_gates"])

        # 2) All 4 gates satisfied + ALL-ZERO counters -> replaceable=True, zero_only_sample=True,
        #    nonzero_error_alert_verified=False!
        ok_zero_only = ev(
            comparable_ports=64,
            platform="QM9700",
            os_version="25.03.1015",
            probe_rc=0,
            stderr="",
            missing_positions=0,
            within_tolerance=True,
            counter_samples=[{"effective_errors": "0", "qp1_drops_rx": "0", "qp1_drops_tx": "0"}],
        )
        self.assertIs(True, ok_zero_only["replaceable"])
        self.assertIs(True, ok_zero_only["zero_only_sample"])
        self.assertIs(False, ok_zero_only["nonzero_error_alert_verified"])

        # 3) Each of the 4 gates fails independently -> replaceable=False!
        self.assertIs(False, ev(comparable_ports=0, platform="SN5600", os_version="5.11", probe_rc=0, stderr="", missing_positions=0)["replaceable"])
        self.assertIs(False, ev(
            comparable_ports=32, baseline_platform="SN5600", candidate_platform="SN5600",
            baseline_os_version="5.11.0", candidate_os_version="5.12.0", probe_rc=0, stderr="", missing_positions=0,
        )["replaceable"])
        self.assertIs(False, ev(comparable_ports=32, platform="SN5600", os_version="5.11", probe_rc=1, stderr="", missing_positions=0)["replaceable"])
        self.assertIs(False, ev(comparable_ports=32, platform="SN5600", os_version="5.11", probe_rc=0, stderr="warn: partial\n", missing_positions=0)["replaceable"])
        self.assertIs(False, ev(comparable_ports=32, platform="SN5600", os_version="5.11", probe_rc=0, stderr="", missing_positions=1)["replaceable"])
        self.assertIs(False, ev(
            comparable_ports=32, platform="SN5600", os_version="5.11", probe_rc=0, stderr="",
            missing_positions=0, max_observed_delta=Decimal("5"), tolerance=Decimal("2"),
        )["replaceable"])

    def test_verify_benchmark_archive_hygiene_intercepts_1f8b_gzip_zip_ustar_bad_utf8_and_allows_multiline_csv(self) -> None:
        check = self.nv_verify.verify_benchmark_archive_hygiene
        with tempfile.TemporaryDirectory(prefix="v3125-hygiene-", dir=_owned_temp_dir()) as td:
            base = Path(td).resolve()
            work_dir = base / "work"
            work_dir.mkdir()

            # Valid CSV with quoted multiline cell (physical lines > logical records, RFC-4180 compliant!)
            valid_multiline_csv = (
                'Hostname,Command,Note\n'
                'sw-01,"nv show interface\n--view detail","multi-line\ncell, with comma"\n'
                'sw-02,nv show platform,clean\n'
            ).encode("utf-8")
            good_archive = base / "bench-good.tar.gz"
            good_archive.write_bytes(_build_tar_gz_bytes([
                ("bench/multiline.csv", valid_multiline_csv),
                ("bench/notes.txt", b"plain text note\n"),
            ]))
            res_ok = check(work_dir, good_archive)
            self.assertIs(True, res_ok["ok"])
            self.assertEqual(1, res_ok["csv_members_checked"])
            self.assertEqual(2, res_ok["records_by_member"]["bench/multiline.csv"])

            # 1) Archive inside `work_dir` MUST be rejected!
            inside_archive = work_dir / "nested.tar.gz"
            inside_archive.write_bytes(good_archive.read_bytes())
            with self.assertRaisesRegex(ValueError, "inside work_dir"):
                check(work_dir, inside_archive)
            inside_archive.unlink()

            # 2) Gzip stream (`0x1f 0x8b` exact 2-byte magic!) masquerading as `.csv` MUST be intercepted 100%!
            for fake_gzip_csv in (
                gzip.compress(b"Hostname,Port\nsw01,swp1\n"),
                b"\x1f\x8bcustom-two-byte-gzip-header-stream",
            ):
                bad_gz = base / "bad-gz-csv.tar.gz"
                bad_gz.write_bytes(_build_tar_gz_bytes([("bench/disguised.csv", fake_gzip_csv)]))
                with self.assertRaisesRegex(ValueError, "0x1f8b"):
                    check(work_dir, bad_gz)

            # 3) ZIP (`PK\x03\x04`) stream masquerading as `.csv` MUST be intercepted!
            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w") as zf:
                zf.writestr("inner.txt", "hello")
            bad_pk = base / "bad-pk-csv.tar.gz"
            bad_pk.write_bytes(_build_tar_gz_bytes([("bench/disguised_zip.csv", zip_buf.getvalue())]))
            with self.assertRaisesRegex(ValueError, "PK magic"):
                check(work_dir, bad_pk)

            # 4) POSIX `ustar` tar stream masquerading as `.csv` MUST be intercepted!
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                ti = tarfile.TarInfo("inner.csv")
                payload = b"a,b\n1,2\n"
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            bad_ustar = base / "bad-ustar-csv.tar.gz"
            bad_ustar.write_bytes(_build_tar_gz_bytes([("bench/disguised_tar.csv", tar_buf.getvalue())]))
            with self.assertRaisesRegex(ValueError, "ustar"):
                check(work_dir, bad_ustar)

            # 5) Invalid UTF-8 & ragged CSV record width MUST be intercepted!
            bad_utf8 = base / "bad-utf8.tar.gz"
            bad_utf8.write_bytes(_build_tar_gz_bytes([("bench/bad_utf8.csv", b"a,b\n\xff\xfe,2\n")]))
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                check(work_dir, bad_utf8)

            bad_ragged = base / "bad-ragged.tar.gz"
            bad_ragged.write_bytes(_build_tar_gz_bytes([("bench/ragged.csv", b"a,b,c\n1,2\n")]))
            with self.assertRaisesRegex(ValueError, "columns"):
                check(work_dir, bad_ragged)


if __name__ == "__main__":
    unittest.main()
