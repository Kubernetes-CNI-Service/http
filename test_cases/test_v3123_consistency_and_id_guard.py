#!/usr/bin/env python3
"""Tests for v3.1.23 WT-23-1I (`COL-ID-GUARD` + `AUDIT-23-CONSISTENCY`)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))


def _load_mod(name: str, rel_path: str):
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_tar_gz(target: Path, members: dict[str, bytes]) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, "w:gz") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 1797649200
            tf.addfile(ti, io.BytesIO(data))
    return target


class ColIdGuardSwitchAndUfmTests(unittest.TestCase):
    """`COL-ID-GUARD` (`P1-1`) + `P2-5c`: 3-tier `MAC / SN / Hostname` gate across switches & UFM."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.collector = _load_mod("wt231i_collector_mod", "monitor/collector-cron.py")

    def test_load_inventory_sns_column_independent_and_switch_3tier_ssh_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt231i-sw-gate-") as td:
            base = Path(td).resolve()
            csv_reordered = base / "reordered.csv"
            csv_reordered.write_text(
                "hostname,sn,type,template,eth0_ip,eth0_mac\n"
                "sw-mac-only,,eth,leaf,192.0.2.11,02:00:00:aa:00:11\n"
                "sw-sn-only,mt2600sn01,ib,NA,192.0.2.12,NA\n"
                "sw-dual,mt2600sn02,nvl,NA,192.0.2.13,02:00:00:aa:00:13\n"
                "sw-host-only,,eth,leaf,192.0.2.14,\n",
                encoding="utf-8",
            )
            sns = self.collector.load_inventory_sns_dict(csv_reordered)
            self.assertEqual({"sw-sn-only": "MT2600SN01", "sw-dual": "MT2600SN02"}, sns)

            remote_state = base / "remote_state.json"
            bin_dir = base / "bin"
            fake_ssh = _write_exec(
                bin_dir / "ssh",
                f"#!{sys.executable}\n"
                "import json, os, pathlib, subprocess, sys\n"
                "st = json.loads(pathlib.Path(os.environ['WT231I_REMOTE_STATE']).read_text(encoding='utf-8'))\n"
                "args = sys.argv[1:]\n"
                "target = next(a for a in args if '@' in a and not a.startswith('-'))\n"
                "ip = target.split('@', 1)[1]\n"
                "cmd = args[-1]\n"
                "cfg = st[ip]\n"
                "rroot = pathlib.Path(os.environ['WT231I_BASE']) / 'rhosts' / ip\n"
                "(rroot / 'home/.ssh').mkdir(parents=True, exist_ok=True)\n"
                "(rroot / 'sys/class/net/eth0').mkdir(parents=True, exist_ok=True)\n"
                "(rroot / 'sys/class/net/eth0/address').write_text(cfg.get('mac', '') + '\\n', encoding='utf-8')\n"
                "dmi_file = rroot / 'dmi_serial'\n"
                "if 'dmi_serial' in cfg:\n"
                "    dmi_file.write_text(cfg['dmi_serial'] + '\\n', encoding='utf-8')\n"
                "elif dmi_file.exists():\n"
                "    dmi_file.unlink()\n"
                "rbin = rroot / 'bin'\n"
                "rbin.mkdir(parents=True, exist_ok=True)\n"
                "for tool, out in (\n"
                "    ('hostname', cfg.get('hostname', 'unknown')),\n"
                "    ('decode-syseeprom', cfg.get('syseeprom', '')),\n"
                "    ('nv', 'serial-number  ' + cfg['nv_sn'] if cfg.get('nv_sn') else ''),\n"
                "):\n"
                "    p = rbin / tool\n"
                "    p.write_text('#!/bin/sh\\nprintf \"%s\\\\n\" ' + repr(out) + '\\n', encoding='utf-8')\n"
                "    p.chmod(0o755)\n"
                "cmd = cmd.replace('/sys/class/net', str(rroot / 'sys/class/net'))\n"
                "env = dict(os.environ, HOME=str(rroot / 'home'), PATH=f\"{rbin}:/usr/bin:/bin\")\n"
                "if dmi_file.exists():\n"
                "    env['UFM_INFO_DMI_SERIAL'] = str(dmi_file)\n"
                "else:\n"
                "    env['UFM_INFO_DMI_SERIAL'] = str(rroot / 'no_dmi')\n"
                "sys.exit(subprocess.call(['/bin/bash', '-c', cmd], env=env))\n",
            )
            assert fake_ssh.is_file()

            parsed = self.collector.parse_collector_argv(["--network", "ethernet", "--scope", "prod"])
            runner = self.collector.CollectorRun(parsed)
            runner.ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"
            runner.inventory_macs = self.collector.load_inventory_macs_dict(csv_reordered)
            runner.inventory_sns = sns

            env_patch = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "WT231I_REMOTE_STATE": str(remote_state),
                "WT231I_BASE": str(base),
            }
            with mock.patch.dict(os.environ, env_patch):
                # 1) Populated MAC mismatch -> rejected (ETH0-MAC-MISMATCH)
                remote_state.write_text(json.dumps({
                    "192.0.2.11": {"hostname": "sw-mac-only", "mac": "02:00:00:ff:ff:ff"},
                }), encoding="utf-8")
                rc, prep, reason, logs = runner.prepare_ssh_host_resilient(
                    "sw-mac-only|192.0.2.11", "cumulus", str(base / "rem"), ()
                )
                self.assertEqual(11, rc)
                self.assertEqual("", prep)
                self.assertIn("[KEY][ETH0-MAC-MISMATCH][ERROR]", logs)

                # 2) Populated SN: placeholder DMI serial + wrong syseeprom -> rejected (SN-MISMATCH exit 44);
                #    placeholder DMI serial + matching nv show platform hardware -> passes!
                remote_state.write_text(json.dumps({
                    "192.0.2.12": {
                        "hostname": "renamed-ib-sw",
                        "mac": "02:00:00:99:99:99",
                        "dmi_serial": "To be filled by O.E.M.",
                        "syseeprom": "MT2600WRONG",
                    },
                }), encoding="utf-8")
                rc, _prep, reason, logs = runner.prepare_ssh_host_resilient(
                    "sw-sn-only|192.0.2.12", "admin", str(base / "rem"), ()
                )
                self.assertEqual(11, rc)
                self.assertEqual("hardware serial number identity mismatch", reason)
                self.assertIn(
                    "OUT:[KEY][SN-MISMATCH][ERROR] 192.0.2.12: expected=MT2600SN01, switch=MT2600WRONG; rejecting target",
                    logs,
                )

                remote_state.write_text(json.dumps({
                    "192.0.2.12": {
                        "hostname": "renamed-ib-sw",
                        "mac": "02:00:00:99:99:99",
                        "dmi_serial": "Default string",
                        "nv_sn": "mt2600sn01",
                    },
                }), encoding="utf-8")
                rc, prep, _reason, logs = runner.prepare_ssh_host_resilient(
                    "sw-sn-only|192.0.2.12", "admin", str(base / "rem"), ()
                )
                self.assertEqual(0, rc, logs)
                self.assertEqual("sw-sn-only|192.0.2.12", prep)

                # 3) Dual MAC+SN: BOTH must match!
                remote_state.write_text(json.dumps({
                    "192.0.2.13": {"hostname": "sw-dual", "mac": "02:00:00:aa:00:13", "dmi_serial": "MT2600OTHER"},
                }), encoding="utf-8")
                rc_bad_sn, *_ = runner.prepare_ssh_host_resilient(
                    "sw-dual|192.0.2.13", "admin", str(base / "rem"), ()
                )
                self.assertEqual(11, rc_bad_sn)

                remote_state.write_text(json.dumps({
                    "192.0.2.13": {"hostname": "sw-dual", "mac": "02:00:00:aa:99:99", "dmi_serial": "MT2600SN02"},
                }), encoding="utf-8")
                rc_bad_mac, *_ = runner.prepare_ssh_host_resilient(
                    "sw-dual|192.0.2.13", "admin", str(base / "rem"), ()
                )
                self.assertEqual(11, rc_bad_mac)

                remote_state.write_text(json.dumps({
                    "192.0.2.13": {"hostname": "sw-dual", "mac": "02:00:00:aa:00:13", "dmi_serial": "MT2600SN02"},
                }), encoding="utf-8")
                rc_dual_ok, prep_dual, *_ = runner.prepare_ssh_host_resilient(
                    "sw-dual|192.0.2.13", "admin", str(base / "rem"), ()
                )
                self.assertEqual(0, rc_dual_ok)
                self.assertEqual("sw-dual|192.0.2.13", prep_dual)

                # 4) Empty MAC + empty SN: hostname -s match passes, mismatch fails (exit 42)!
                remote_state.write_text(json.dumps({
                    "192.0.2.14": {"hostname": "wrong-host", "mac": "02:00:00:aa:00:14"},
                }), encoding="utf-8")
                rc_h_bad, _p, reason_h, logs_h = runner.prepare_ssh_host_resilient(
                    "sw-host-only|192.0.2.14", "cumulus", str(base / "rem"), ()
                )
                self.assertEqual(11, rc_h_bad)
                self.assertEqual("hostname identity mismatch", reason_h)
                self.assertIn("[KEY][HOSTNAME-MISMATCH][ERROR]", logs_h)

                remote_state.write_text(json.dumps({
                    "192.0.2.14": {"hostname": "sw-host-only.site.local", "mac": "02:00:00:aa:00:14"},
                }), encoding="utf-8")
                rc_h_ok, prep_h_ok, *_ = runner.prepare_ssh_host_resilient(
                    "sw-host-only.other.domain|192.0.2.14", "cumulus", str(base / "rem"), ()
                )
                self.assertEqual(0, rc_h_ok)
                self.assertEqual("sw-host-only.other.domain|192.0.2.14", prep_h_ok)

    def test_ufm_3tier_workflow_sn_only_dual_and_hostname_only_plus_nvl_planned_handoff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt231i-ufm-3tier-") as td:
            base = Path(td).resolve()
            repo = base / "repo"
            bin_dir = base / "bin"
            ufm_bin = base / "ufm-bin"
            bin_dir.mkdir(parents=True)
            ufm_bin.mkdir(parents=True)

            for rel in (
                "monitor/collector-cron.py",
                "ethernet/monitor/cron.sh",
                "infiniband/monitor/ufm-info.sh",
                "infiniband/monitor/ufm-ibdiagnet.sh",
                "tools/cli_args.py",
                "tools/devices_csv.py",
                "tools/device_identity.py",
                "tools/hostname_ranges.py",
                "tools/project_contract.py",
                "tools/project_pointer.py",
                "tools/collection_archive.py",
                "tools/log_rotation.py",
            ):
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            coll_txt = (repo / "monitor/collector-cron.py").read_text(encoding="utf-8")
            for orig, fast in (
                ("DEFAULT_RETRIEVE_FIRST_WAIT = 15", "DEFAULT_RETRIEVE_FIRST_WAIT = 0"),
                ("DEFAULT_RETRIEVE_POLL = 10", "DEFAULT_RETRIEVE_POLL = 1"),
                ("DEFAULT_UFM_IBDIAG_FIRST_WAIT = 300", "DEFAULT_UFM_IBDIAG_FIRST_WAIT = 0"),
                ("DEFAULT_UFM_IBDIAG_POLL = 30", "DEFAULT_UFM_IBDIAG_POLL = 1"),
            ):
                coll_txt = coll_txt.replace(orig, fast)
            _write_exec(repo / "monitor/collector-cron.py", coll_txt)

            for area in ("infiniband", "nvlink"):
                mon = repo / area / "monitor"
                mon.mkdir(parents=True, exist_ok=True)
                (mon / "cron.sh").symlink_to("../../ethernet/monitor/cron.sh")

            _write_exec(repo / "monitor/generate-monitor-html.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
            _write_exec(repo / "infiniband/monitor/post-collect.py", f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
            nvl_calls = base / "nvl_post_calls.jsonl"
            _write_exec(
                repo / "nvlink/monitor/post-collect.py",
                f"#!{sys.executable}\nimport json, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "planned_rows = []\n"
                "if '--planned' in args:\n"
                "    planned_rows = pathlib.Path(args[args.index('--planned') + 1]).read_text().splitlines()\n"
                f"open({str(nvl_calls)!r}, 'a').write(json.dumps({{'argv': args, 'planned': planned_rows}}) + '\\n')\n",
            )
            _write_exec(
                repo / "nvlink/monitor/sw-info.sh",
                "#!/bin/bash\ncd \"$(dirname \"$0\")\" || exit 1\n"
                "printf 'Device: %s\\n# Collect complete\\n' \"$(hostname)\" > \"$(hostname).info\"\n",
            )
            _write_exec(
                repo / "nvlink/monitor/sw-link.sh",
                "#!/bin/bash\ncd \"$(dirname \"$0\")\" || exit 1\n"
                "printf 'Hostname,Port\\n%s,acp1\\n' \"$(hostname)\" > \"$(hostname).link\"\n",
            )

            key_base = base / "key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_base)], check=True)
            for area in ("infiniband", "nvlink"):
                pk = repo / area / "publickey"
                pk.mkdir(parents=True, exist_ok=True)
                shutil.copy2(key_base.with_suffix(".pub"), pk / "mgmt-server.pub")

            proj = repo / "DAY0-Prepare/site"
            ufm_info_out = proj / "99-output-monitor/infiniband/ufm-info"
            ufm_ibd_out = proj / "99-output-monitor/infiniband/ufm-ibdiagnet"
            nvsw_info_out = proj / "99-output-monitor/nvlink/nvsw-info"
            nvsw_link_out = proj / "99-output-monitor/nvlink/nvsw-link"
            for d in (ufm_info_out, ufm_ibd_out, nvsw_info_out, nvsw_link_out, proj / "99-output-p2p"):
                d.mkdir(parents=True, exist_ok=True)
            (repo / "DAY0-Prepare/activate-project").symlink_to("site")
            (proj / "01-global.yaml").write_text(
                "schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n"
                "servers:\n  - ufm:\n      vip: \"198.51.100.39\"\n",
                encoding="utf-8",
            )

            ib_mon = repo / "infiniband/monitor"
            (ib_mon / "ib.csv").symlink_to(proj / "02-devices_config.csv")
            (ib_mon / "01-global.yaml").symlink_to(proj / "01-global.yaml")
            (ib_mon / "ufm-info").symlink_to(ufm_info_out)
            (ib_mon / "ufm-ibdiagnet").symlink_to(ufm_ibd_out)
            (ib_mon / "99-output-p2p").symlink_to(proj / "99-output-p2p")

            nvl_mon = repo / "nvlink/monitor"
            (nvl_mon / "nvsw.csv").symlink_to(proj / "02-devices_config.csv")
            (nvl_mon / "nvsw-info").symlink_to(nvsw_info_out)
            (nvl_mon / "nvsw-link").symlink_to(nvsw_link_out)
            (nvl_mon / "99-output-p2p").symlink_to(proj / "99-output-p2p")

            opensm_bin = base / "opensm/bin"
            _write_exec(
                opensm_bin / "ibdiagnet",
                "#!/bin/sh\nmkdir -p \"$UFM_HOST_OUT\"\n"
                "printf 'net dump\\n' > \"$UFM_HOST_OUT/ibdiagnet2.net_dump\"\nexit 0\n",
            )
            for cmd_name, body in (
                ("hostname", 'echo "$FAKE_HOSTNAME"'),
                ("dmidecode", 'echo "$FAKE_SN"'),
                ("uname", "echo 6.8.0"),
                ("lsblk", 'echo "NAME MODEL SERIAL REV SIZE TYPE"'),
                ("ibstat", "echo \"CA 'mlx5_0'\""),
                ("ipmitool", "echo ok"),
                ("top", 'echo "%Cpu(s): 1.0 us"'),
                ("df", 'echo "Filesystem Type 1024-blocks Used Available Capacity Mounted on"'),
                ("free", 'echo "Mem: 100 10 90"'),
                ("timedatectl", 'echo "System clock synchronized: yes"'),
                ("ip", 'echo "eno1 UP $FAKE_MAC <BROADCAST,UP>"'),
                ("systemctl", "echo inactive"),
                ("ufm_ha_cluster", 'echo "Online: [ ufm01 ufm02 ]"'),
                ("ufm_enterprise_sanity.sh", 'echo "Sanity tests completed successfully!"'),
                ("uptime", 'echo "up 1 day"'),
            ):
                _write_exec(ufm_bin / cmd_name, f"#!/bin/sh\n{body}\n")

            state_json = base / "ufm_state.json"
            hosts_root = base / "hosts"
            sysfs_empty = base / "sysfs-empty"
            sysfs_empty.mkdir()

            remote_stub = (
                f"#!{sys.executable}\n"
                "import glob, json, os, pathlib, shutil, subprocess, sys\n"
                f"st = json.loads(pathlib.Path({str(state_json)!r}).read_text(encoding='utf-8'))\n"
                "words = sys.argv[1:]\n"
                "def resolve_ip(raw_ip):\n"
                "    return st.get('vip', {}).get(raw_ip, raw_ip)\n"
                "if os.path.basename(sys.argv[0]) == 'ssh':\n"
                "    target = next(w for w in words if '@' in w and not w.startswith('-'))\n"
                "    ip = resolve_ip(target.split('@', 1)[1])\n"
                "    cfg = st['nodes'][ip]\n"
                "    cmd = words[-1]\n"
                f"    hroot = pathlib.Path({str(hosts_root)!r}) / ip\n"
                "    for sub in ('root/.ssh', 'home/admin/.ssh', 'tmp', 'host_out', 'sys/class/net/eth0'):\n"
                "        (hroot / sub).mkdir(parents=True, exist_ok=True)\n"
                "    (hroot / 'sys/class/net/eth0/address').write_text(cfg['mac'] + '\\n', encoding='utf-8')\n"
                "    dmi = hroot / 'product_serial'\n"
                "    dmi.write_text(cfg.get('sn', '') + '\\n', encoding='utf-8')\n"
                "    sys_no_docker = ':'.join(p for p in os.environ.get('PATH', '/usr/bin:/bin').split(':') if p and not os.path.exists(os.path.join(p, 'docker')))\n"
                "    env = dict(\n"
                "        os.environ,\n"
                "        HOME=str(hroot / 'root'),\n"
                "        TMPDIR=str(hroot / 'tmp'),\n"
                f"        PATH={str(ufm_bin)!r} + ':' + sys_no_docker,\n"
                "        FAKE_HOSTNAME=cfg['hostname'],\n"
                "        FAKE_MAC=cfg['mac'],\n"
                "        FAKE_SN=cfg.get('sn', ''),\n"
                "        UFM_INFO_DMI_SERIAL=str(dmi),\n"
                f"        UFM_INFO_IB_SYSFS={str(sysfs_empty)!r},\n"
                f"        UFM_OPENSM={str(base / 'opensm')!r},\n"
                "        UFM_HOST_OUT=str(hroot / 'host_out'),\n"
                "        UFM_OBS_ROLE='standby',\n"
                "    )\n"
                "    cmd = cmd.replace('/home/admin', str(hroot / 'home/admin')).replace('/root', str(hroot / 'root')).replace('/sys/class/net', str(hroot / 'sys/class/net'))\n"
                "    sys.exit(subprocess.call(['/bin/bash', '-c', cmd], cwd=str(hroot / 'root'), env=env))\n"
                "src, dst = words[-2], words[-1]\n"
                "if '@' in src:\n"
                "    raw_ip, rpath = src.split('@', 1)[1].split(':', 1)\n"
                "    ip = resolve_ip(raw_ip)\n"
                f"    hroot = pathlib.Path({str(hosts_root)!r}) / ip\n"
                "    pat = rpath.replace('/home/admin', str(hroot / 'home/admin')).replace('/root', str(hroot / 'root'))\n"
                "    matches = sorted(glob.glob(pat))\n"
                "    if not matches:\n        sys.exit(1)\n"
                "    shutil.copy2(matches[0], dst)\n"
                "else:\n"
                "    raw_ip, rpath = dst.split('@', 1)[1].split(':', 1)\n"
                "    ip = resolve_ip(raw_ip)\n"
                f"    hroot = pathlib.Path({str(hosts_root)!r}) / ip\n"
                "    ldst = rpath.replace('/home/admin', str(hroot / 'home/admin')).replace('/root', str(hroot / 'root'))\n"
                "    os.makedirs(ldst if rpath.endswith('/') else os.path.dirname(ldst), exist_ok=True)\n"
                "    shutil.copy2(src, os.path.join(ldst, os.path.basename(src)) if rpath.endswith('/') else ldst)\n"
            )
            for tname in ("ssh", "scp"):
                _write_exec(bin_dir / tname, remote_stub)

            run_env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
            }

            def _clean_ufm_outputs() -> None:
                shutil.rmtree(hosts_root, ignore_errors=True)
                for out_d in (ufm_info_out, ufm_ibd_out):
                    for item in out_d.iterdir():
                        if item.is_dir():
                            shutil.rmtree(item)
                        else:
                            item.unlink()

            # Case A: ufm01 has SN-only (empty eth0_mac!), ufm02 has empty MAC + empty SN (hostname-only)!
            #         VIP is held by ufm01 (matched via SN!) -> ufm-info, ufm-ha, ufm-ibdiagnet ALL succeed!
            (proj / "02-devices_config.csv").write_text(
                "hostname,sn,type,template,eth0_ip,eth0_mac\n"
                "ufm01.site.local,UFMSN0001,server_ufm,NA,198.51.100.31,NA\n"
                "ufm02.site.local,,server_ufm,NA,198.51.100.32,\n"
                "nvl-sw01,,nvl,NA,198.51.100.41,\n"
                "nvl-sw02,,nvl,NA,198.51.100.42,\n",
                encoding="utf-8",
            )
            state_json.write_text(json.dumps({
                "vip": {"198.51.100.39": "198.51.100.31"},
                "nodes": {
                    "198.51.100.31": {"hostname": "other-os-name", "mac": "02:00:00:00:bb:01", "sn": "ufmsn0001"},
                    "198.51.100.32": {"hostname": "ufm02.cluster.internal", "mac": "02:00:00:00:bb:02", "sn": ""},
                    "198.51.100.41": {"hostname": "nvl-sw01", "mac": "02:00:00:00:cc:01", "sn": ""},
                    "198.51.100.42": {"hostname": "nvl-sw02", "mac": "02:00:00:00:cc:02", "sn": ""},
                },
            }), encoding="utf-8")
            r_ok = subprocess.run(
                [sys.executable, "-B", str(repo / "monitor/collector-cron.py"), "--network", "infiniband"],
                cwd=repo, env=run_env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_ok.returncode, r_ok.stdout + r_ok.stderr)
            self.assertIn("cron finish ==========", r_ok.stdout)
            ufm_tars = sorted(ufm_info_out.glob("*.tar.gz"))
            self.assertEqual(1, len(ufm_tars))
            with tarfile.open(ufm_tars[0], "r:gz") as tf:
                names = {Path(m.name).name for m in tf.getmembers() if m.isfile()}
            self.assertEqual({"ufm01.site.local.info", "ufm02.site.local.info", "ufm01.site.local.ha"}, names)
            ibd_tars = sorted(ufm_ibd_out.glob("*_ufm01_ibdiagnet2.tgz"))
            self.assertEqual(1, len(ibd_tars), r_ok.stdout)

            # Also flip VIP to ufm02 (empty MAC + empty SN -> VIP matched by hostname short_key!)
            _clean_ufm_outputs()
            state_json.write_text(json.dumps({
                "vip": {"198.51.100.39": "198.51.100.32"},
                "nodes": {
                    "198.51.100.31": {"hostname": "other-os-name", "mac": "02:00:00:00:bb:01", "sn": "UFMSN0001"},
                    "198.51.100.32": {"hostname": "ufm02.cluster.internal", "mac": "02:00:00:00:bb:02", "sn": ""},
                },
            }), encoding="utf-8")
            r_vip_h = subprocess.run(
                [sys.executable, "-B", str(repo / "monitor/collector-cron.py"), "--network", "infiniband"],
                cwd=repo, env=run_env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_vip_h.returncode, r_vip_h.stdout + r_vip_h.stderr)
            self.assertIn("cron finish ==========", r_vip_h.stdout)
            self.assertEqual(1, len(list(ufm_ibd_out.glob("*_ufm02_ibdiagnet2.tgz"))))

            # Case B: VIP intruder fails SN/hostname verification -> rejected with MAC/SN/hostname 不符!
            _clean_ufm_outputs()
            state_json.write_text(json.dumps({
                "vip": {"198.51.100.39": "198.51.100.99"},
                "nodes": {
                    "198.51.100.31": {"hostname": "ufm01", "mac": "02:00:00:00:bb:01", "sn": "UFMSN0001"},
                    "198.51.100.32": {"hostname": "ufm02", "mac": "02:00:00:00:bb:02", "sn": ""},
                    "198.51.100.99": {"hostname": "rogue-host", "mac": "02:00:00:00:ff:99", "sn": "ROGUESN99"},
                },
            }), encoding="utf-8")
            r_bad_vip = subprocess.run(
                [sys.executable, "-B", str(repo / "monitor/collector-cron.py"), "--network", "infiniband"],
                cwd=repo, env=run_env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_bad_vip.returncode)
            self.assertIn("管理口 MAC 不符，或 SN/hostname 不符", r_bad_vip.stdout)
            self.assertEqual([], list(ufm_ibd_out.glob("*_ibdiagnet2.tgz")))

            # Case B2: Dual MAC+SN on UFM -> rejected when MAC matches but SN mismatches, accepted when both match!
            _clean_ufm_outputs()
            (proj / "02-devices_config.csv").write_text(
                "hostname,sn,type,template,eth0_ip,eth0_mac\n"
                "ufm01.site.local,UFMSN0001,server_ufm,NA,198.51.100.31,02:00:00:00:bb:01\n"
                "nvl-sw01,,nvl,NA,198.51.100.41,\n"
                "nvl-sw02,,nvl,NA,198.51.100.42,\n",
                encoding="utf-8",
            )
            state_json.write_text(json.dumps({
                "vip": {"198.51.100.39": "198.51.100.31"},
                "nodes": {
                    "198.51.100.31": {"hostname": "ufm01", "mac": "02:00:00:00:bb:01", "sn": "UFMSN9999"},
                },
            }), encoding="utf-8")
            r_dual_bad = subprocess.run(
                [sys.executable, "-B", str(repo / "monitor/collector-cron.py"), "--network", "infiniband"],
                cwd=repo, env=run_env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_dual_bad.returncode)
            self.assertEqual([], list(ufm_info_out.glob("*.tar.gz")))
            self.assertIn("[KEY][SN-MISMATCH][ERROR]", r_dual_bad.stderr + r_dual_bad.stdout)

            _clean_ufm_outputs()
            state_json.write_text(json.dumps({
                "vip": {"198.51.100.39": "198.51.100.31"},
                "nodes": {
                    "198.51.100.31": {"hostname": "ufm01", "mac": "02:00:00:00:bb:01", "sn": "UFMSN0001"},
                },
            }), encoding="utf-8")
            r_dual_ok = subprocess.run(
                [sys.executable, "-B", str(repo / "monitor/collector-cron.py"), "--network", "infiniband"],
                cwd=repo, env=run_env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_dual_ok.returncode, r_dual_ok.stdout + r_dual_ok.stderr)
            self.assertEqual(1, len(list(ufm_info_out.glob("*.tar.gz"))))
            self.assertEqual(1, len(list(ufm_ibd_out.glob("*_ufm01_ibdiagnet2.tgz"))))

            # Case C (P2-5c): NVLink subset run forwards `--no-p2p-convert` and `--planned` to nvlink/monitor/post-collect.py!
            state_json.write_text(json.dumps({
                "vip": {},
                "nodes": {
                    "198.51.100.41": {"hostname": "nvl-sw01", "mac": "02:00:00:00:cc:01", "sn": ""},
                    "198.51.100.42": {"hostname": "nvl-sw02", "mac": "02:00:00:00:cc:02", "sn": ""},
                },
            }), encoding="utf-8")
            r_nvl = subprocess.run(
                [sys.executable, "-B", str(repo / "monitor/collector-cron.py"),
                 "--network", "nvlink", "--devices", "nvl-sw01"],
                cwd=repo, env=run_env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_nvl.returncode, r_nvl.stdout + r_nvl.stderr)
            nvl_rec = json.loads(nvl_calls.read_text(encoding="utf-8").splitlines()[0])
            self.assertIn("--no-p2p-convert", nvl_rec["argv"])
            self.assertIn("--planned", nvl_rec["argv"])
            self.assertEqual(["nvl-sw01"], nvl_rec["planned"])


class Audit23ConsistencyFixesTests(unittest.TestCase):
    """Disjoint `AUDIT-23-CONSISTENCY` (`P1-2..P1-5`, `P2-1`, `P2-3`, `P2-4`, `P2-5b`, `P2-6`) tests."""

    def test_p1_2_helper_prepare_eth_jump_dynamic_header_columns(self) -> None:
        helper_sh = ROOT / "infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh"
        with tempfile.TemporaryDirectory(prefix="wt231i-p1-2-") as td:
            base = Path(td).resolve()
            pub_dir = base / "publickey"
            pub_dir.mkdir()
            key_file = base / "id_ed25519"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_file)], check=True)
            shutil.copy2(key_file.with_suffix(".pub"), pub_dir / "op.pub")

            csv_file = base / "ib.csv"
            csv_file.write_bytes(
                b' "Hostname" , "SN" , "Type" , "Template" , "ETH0_IP" \r\n'
                b'ib-sw01,MT2600IB01,ib,NA,192.0.2.10\r\n'
                b'"oob-jump01","MT2600JMP1","ETH_JUMP","oob-leaf","192.0.2.77"\r\n'
            )
            ssh_log = base / "ssh_targets.log"
            bin_dir = base / "bin"
            _write_exec(bin_dir / "sshpass", "#!/bin/sh\nexit 0\n")
            _write_exec(
                bin_dir / "ssh",
                f"#!/bin/sh\nfor a in \"$@\"; do\n"
                f"  case \"$a\" in *@*) printf '%s\\n' \"$a\" >> {str(ssh_log)!r} ;; esac\n"
                f"done\nexit 0\n",
            )
            res = subprocess.run(
                ["/bin/bash", str(helper_sh), str(csv_file), str(pub_dir), "--keys-only"],
                cwd=base,
                env={**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"},
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(0, res.returncode, res.stdout + res.stderr)
            self.assertIn("[oob-jump01 192.0.2.77]", res.stdout)
            self.assertIn("[SUMMARY] targets=1 verified=1 incomplete=0", res.stdout)
            self.assertEqual({"cumulus@192.0.2.77"}, set(ssh_log.read_text(encoding="utf-8").splitlines()))

    def test_p1_3_etc_hosts_repeated_netmask_and_short_server_ufm_rows(self) -> None:
        from tools import etc_hosts

        raw = (
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,vlan_id,svi_ip,netmask,vlan_ports,config_method,sn\n"
            "leaf01.site.local,eth,tan-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,,,,,,10,10.0.0.1,24,swp1,ztp,MT2600ETH01\n"
            "ufm01.site.local,server_ufm,NA,192.0.2.31,24,192.0.2.1,02:00:00:00:aa:01\n"
        ).encode("utf-8")
        projected = etc_hosts.project_bound_master_rows(raw, hashlib.sha256(raw).hexdigest())
        self.assertEqual(
            (
                {"hostname": "leaf01.site.local", "eth0_ip": "192.0.2.11"},
                {"hostname": "ufm01.site.local", "eth0_ip": "192.0.2.31"},
            ),
            projected,
        )
        # Extra unheaded trailing cell must still fail closed!
        too_wide = b"hostname,type,eth0_ip\nleaf01,eth,192.0.2.11,EXTRA\n"
        self.assertIsNone(etc_hosts.project_bound_master_rows(too_wide, hashlib.sha256(too_wide).hexdigest()))

    def test_p1_4_nvsw_status_unity_and_legacy_nvl_status_fallback(self) -> None:
        nvl_post = _load_mod("wt231i_nvl_post_mod", "nvlink/monitor/post-collect.py")
        topo_ref = _load_mod("wt231i_topo_ref_mod", "tools/topology_refresh.py")
        self.assertEqual("nvsw-status", nvl_post.STATUS_LINK.name)

        with tempfile.TemporaryDirectory(prefix="wt231i-p1-4-") as td:
            proj = Path(td).resolve() / "DAY0-Prepare/site-nvl"
            (proj / "99-output-monitor/nvlink/nvsw-info").mkdir(parents=True)
            resolved_proj, status_dir = nvl_post._resolve_project_and_status_dir(explicit_project=proj)
            self.assertEqual(proj.resolve(), resolved_proj)
            self.assertEqual(proj.resolve() / "99-output-monitor/nvlink/nvsw-status", status_dir)
            self.assertFalse((proj / "99-output-monitor/nvlink/nvl-status").exists())

            # Legacy-only fallback read in topology_refresh._refresh_monitor_html:
            legacy_proj = Path(td).resolve() / "DAY0-Prepare/legacy-only"
            (legacy_proj / "99-output-monitor/nvlink/nvl-status").mkdir(parents=True)
            (legacy_proj / "99-output-p2p").mkdir(parents=True)
            (legacy_proj / "01-global.yaml").write_text("common:\n  mgmt: {}\n", encoding="utf-8")
            (legacy_proj / "02-devices_config.csv").write_text("hostname,type,eth0_ip\n", encoding="utf-8")
            captured: dict[str, object] = {}

            class _FakeHtmlMod:
                NV_STATUS_DIR = Path("/unset")

                @staticmethod
                def main(_scope: str, convert_p2p: bool = False) -> None:
                    captured["nv_status_dir"] = _FakeHtmlMod.NV_STATUS_DIR
                    (legacy_proj / "99-output-monitor/monitor.html").write_text("<html></html>", encoding="utf-8")

            fake_ctx = type("Ctx", (), {"project_dir": legacy_proj})()
            with mock.patch.object(topo_ref, "_load_script_module", return_value=_FakeHtmlMod), mock.patch.object(
                topo_ref.project_contract, "active_project_dir", return_value=None
            ):
                topo_ref._refresh_monitor_html(
                    ctx=fake_ctx, http_root=ROOT, effective_scope="prod", log_sink=io.StringIO()
                )
            self.assertEqual(legacy_proj / "99-output-monitor/nvlink/nvl-status", captured["nv_status_dir"])

    def test_p1_5_switch_status_matches_alias_mapped_ufm_snapshot(self) -> None:
        sw_status = _load_mod("wt231i_sw_status_mod", "monitor/issue-tracker/switch-status.py")
        with tempfile.TemporaryDirectory(prefix="wt231i-p1-5-") as td:
            proj = Path(td).resolve() / "site-alias"
            (proj / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
            (proj / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n", encoding="utf-8")
            (proj / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,eth0_mac\n"
                "ufm-01,server_ufm,NA,198.51.100.31,02:00:00:00:aa:01\n",
                encoding="utf-8",
            )
            (proj / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\n"
                "ufm01.aus02.example.test,ufm-01\n",
                encoding="utf-8",
            )
            ufm_snap = (
                "====================================================\n"
                "Device:       ufm01.aus02.example.test\n"
                "Server Type:  UFM\n"
                "Collect Time: 2026-12-19 10:00:00\n"
                "====================================================\n\n"
                "####################################################\n"
                "# Execute Command: hostname\n"
                "####################################################\n"
                "ufm01.aus02.example.test\n\n"
                "####################################################\n"
                "# Execute Command: dmidecode -s system-serial-number\n"
                "####################################################\n"
                "MT2600UFM01\n\n"
                "####################################################\n"
                "# Execute Command: cat /etc/ufm-release\n"
                "####################################################\n"
                "UFM_APPLIANCE=6.23.0-5\n\n"
                "####################################################\n"
                "# Execute Command: systemctl is-active ufm-enterprise\n"
                "####################################################\n"
                "active\n\n"
                "====================================================\n"
                "# Collect complete\n"
                "====================================================\n"
            ).encode("utf-8")
            arch = _make_tar_gz(
                proj / "99-output-monitor/infiniband/ufm-info/20261219-1000.tar.gz",
                {"ufm01.aus02.example.test.info": ufm_snap},
            )
            rc = sw_status.main([
                "--project-dir", str(proj),
                "--device-type", "ufm",
                "--archive", str(arch),
            ])
            self.assertEqual(0, rc)
            hist_doc = json.loads(
                (proj / "99-output-monitor/infiniband/ufm-status/ufm-device-status.json").read_text(encoding="utf-8")
            )
            self.assertEqual(1, len(hist_doc["devices"]))
            dev0 = hist_doc["devices"][0]
            self.assertEqual("ufm-01", dev0["hostname"])
            self.assertTrue(dev0["collected"], dev0)
            self.assertEqual("MT2600UFM01", dev0["physical_identity"]["serial"])

    def test_p2_1_http_doctor_ok_when_dhcp_and_ztp_disabled(self) -> None:
        doctor = _load_mod("wt231i_doctor_mod", "tools/http-doctor.py")
        with tempfile.TemporaryDirectory(prefix="wt231i-p2-1-") as td:
            base = Path(td).resolve()
            repo = base / "repo"
            (repo / "infra").mkdir(parents=True)
            shutil.copy2(ROOT / "infra/dependencies.json", repo / "infra/dependencies.json")
            proj = repo / "DAY0-Prepare/pure-mon"
            (proj / "99-output-ztp").mkdir(parents=True)
            (repo / "DAY0-Prepare/activate-project").symlink_to("pure-mon")

            g_txt = (
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    dhcp-server:\n"
                "      status: disabled\n"
                "    ztp:\n"
                "      status: disabled\n"
            )
            (proj / "01-global.yaml").write_text(g_txt, encoding="utf-8")
            (proj / "02-devices_config.csv").write_text("hostname,type,eth0_ip\nib-sw01,ib,192.0.2.10\n", encoding="utf-8")
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({
                    "release_id": "a" * 20,
                    "inputs": {
                        "global": hashlib.sha256(g_txt.encode("utf-8")).hexdigest(),
                        "devices": hashlib.sha256((proj / "02-devices_config.csv").read_bytes()).hexdigest(),
                    },
                }),
                encoding="utf-8",
            )

            def _fake_systemctl(cmd, **_kw):
                unit = cmd[-1]
                if unit == "apache2.service":
                    out = "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123\n"
                else:
                    out = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n"
                return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

            report = doctor.inspect_health(
                repo,
                state_root=base / "state",
                finish_state_root=base / "finish",
                legacy_web_root=base / "no-legacy",
                command_runner=_fake_systemctl,
                venv_roots=[base / "venvs"],
            )
            svc = report["services"]
            self.assertEqual("OK", svc["isc_dhcp_server"]["status"])
            self.assertIn("disabled by 01-global.yaml", svc["isc_dhcp_server"]["detail"])
            self.assertEqual("OK", svc["workers"]["ztp_monitor"]["status"])
            self.assertIn("disabled by 01-global.yaml", svc["workers"]["ztp_monitor"]["detail"])
            self.assertEqual("OK", svc["workers"]["manual_ztp_worker"]["status"])
            self.assertIn("disabled by 01-global.yaml", svc["workers"]["manual_ztp_worker"]["detail"])

    def test_p2_3_unload_preserves_stock_dhcpd_conf_when_dhcp_disabled(self) -> None:
        unload = _load_mod("wt231i_unload_mod", "DAY0-Prepare/13-unload.py")
        with tempfile.TemporaryDirectory(prefix="wt231i-p2-3-") as td:
            base = Path(td).resolve()
            proj = base / "DAY0-Prepare/pure-mon"
            (proj / "99-output-ztp").mkdir(parents=True)
            (proj / "01-global.yaml").write_text(
                "schema_version: 2\ncommon:\n  mgmt:\n    dhcp-server:\n      status: disabled\n",
                encoding="utf-8",
            )
            (proj / "99-output-ztp/current-release.json").write_text(
                json.dumps({"schema_version": 2, "dhcp_status": "disabled", "components": {}}),
                encoding="utf-8",
            )
            self.assertTrue(unload.project_dhcp_disabled(proj))

            fake_dhcpd = base / "etc-dhcp/dhcpd.conf"
            fake_dhcpd.parent.mkdir(parents=True)
            fake_dhcpd.write_text("# stock OS dhcpd.conf\n", encoding="utf-8")

            @mock.patch.object(unload, "HTTP_ROOT", base)
            @mock.patch.object(unload, "HERE", base / "DAY0-Prepare")
            @mock.patch.object(unload, "ZTP_DIR", base / "ztp")
            @mock.patch.object(unload, "resolve_project", return_value=proj)
            @mock.patch.object(unload.os, "geteuid", return_value=0)
            @mock.patch.object(unload, "service_runtime_backend", return_value=type("B", (), {"name": "supervisor", "is_active": lambda *_: False})())
            @mock.patch.object(unload, "deployment_lock")
            @mock.patch.object(unload, "unmanaged_dhcp_runtime_files", side_effect=AssertionError("must not inspect /etc/dhcp when disabled"))
            @mock.patch.object(unload, "remove_dhcp_runtime_files", side_effect=AssertionError("must not delete /etc/dhcp when disabled"))
            @mock.patch.object(unload, "remove_ztp_prefix_publication")
            @mock.patch.object(unload, "remove_project_links")
            def _run_unload(*_mocks) -> int:
                return unload.main(["-y"])

            self.assertEqual(0, _run_unload())
            self.assertEqual("# stock OS dhcpd.conf\n", fake_dhcpd.read_text(encoding="utf-8"))

    def test_p2_4_and_p2_5b_and_p2_6_p2p_converters_diag_sn_helper_and_ib_analyze(self) -> None:
        import openpyxl

        cvt_mod = _load_mod("wt231i_cvt_mod", "ztp/config/nvos/template/P2P/p2p-to-validation.py")
        dot_mod = _load_mod("wt231i_dot_mod", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py")
        diag_mod = _load_mod("wt231i_diag_mod", "tools/collect-ztp-diagnostics.py")
        hic_mod = _load_mod("wt231i_hic_mod", "tools/helper-info-collect.py")
        ib_an_mod = _load_mod("wt231i_ib_an_mod", "tools/ibdiagnet-analyze-tool/analyze.py")

        # 1) P2-5b: collect-ztp-diagnostics warns when sn_match is False even if hostname_match & mac_match are True!
        warnings_seen: list[str] = []

        class _FakeBuilder:
            def warn(self, msg: str) -> None:
                warnings_seen.append(msg)

            def write(self, *_a, **_kw) -> None:
                pass

            def write_json(self, *_a, **_kw) -> None:
                pass

        kh = Path(tempfile.mkstemp(prefix="wt231i-kh-")[1])
        try:
            probe_out = (
                "__IDENTITY_BEGIN__\nspx-01\n02:00:00:00:00:11\n\nMT2600WRONG\n__IDENTITY_END__\n"
                "__STATE_BEGIN__\nok\n__STATE_END__\n__ZTP_LOG_BEGIN__\n__ZTP_LOG_END__\n"
                "__APPLIED_BEGIN__\n__APPLIED_END__\n__NV_CONFIG_BEGIN__\n{}\n__NV_CONFIG_END__\n"
            )
            with mock.patch.object(
                diag_mod, "run_bounded_command", return_value={"returncode": 0, "timed_out": False, "output": probe_out}
            ):
                diag_mod.collect_live_device(
                    _FakeBuilder(),
                    {"hostname": "spx-01", "type": "spx", "ip": "192.0.2.11", "mac": "02:00:00:00:00:11", "sn": "MT2600EXPECT"},
                    identity=None,
                    known_hosts=kh,
                )
            self.assertTrue(any("no SSH candidate passed" in w for w in warnings_seen), warnings_seen)
        finally:
            kh.unlink(missing_ok=True)

        # 2) P2-5b: helper-info-collect.sh defines identity.sn with #@compare sn text
        _groups, items = hic_mod.load_items(ROOT / "tools/helper-info-collect.sh")
        sn_items = [it for it in items if it["group"] == "identity" and it["item"] == "sn"]
        self.assertEqual(1, len(sn_items))
        self.assertEqual(("sn", "text"), sn_items[0]["compare"])

        # 3) P2-4 + P2-6: p2p-to-validation.py & b-xlsx_to_dot.py alias resolution + ibdiagnet analyze.py auto-discovery
        with tempfile.TemporaryDirectory(prefix="wt231i-p2-4-") as td:
            base = Path(td).resolve()
            proj = base / "DAY0-Prepare/site-p2p"
            rules_dir = proj / "p2p-rules"
            out_p2p = proj / "99-output-p2p"
            rules_dir.mkdir(parents=True)
            out_p2p.mkdir(parents=True)
            for seed in (ROOT / "DAY0-Prepare/template/p2p-rules").iterdir():
                shutil.copy2(seed, rules_dir / seed.name)

            (rules_dir / "01-inventory.log").write_text(
                "[Eth-SW]\nleaf*\n[IB-SW]\nib-leaf*\n[UFM]\nufm0*\n",
                encoding="utf-8",
            )
            (rules_dir / "02-port-mapping.log").write_text(
                "[Eth-SW]\n1to1#,swp#\n[IB-SW]\n1to1#,1/#/1\n[UFM]\n1,mlx5_0/1\n",
                encoding="utf-8",
            )
            (proj / "01-global.yaml").write_text("common:\n  mgmt: {}\n", encoding="utf-8")
            (proj / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip\n"
                "leaf01,eth,tan-leaf,192.0.2.11\n"
                "leaf02,eth,tan-leaf,192.0.2.12\n"
                "ib-leaf01,ib,NA,192.0.2.21\n"
                "ufm01.aus02.example.test,server_ufm,NA,192.0.2.31\n"
                "ufm02.aus02.example.test,server_ufm,NA,192.0.2.32\n",
                encoding="utf-8",
            )
            (proj / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias\n"
                "ufm-01,ufm01.aus02.example.test\n"
                "ufm-02,ufm02.aus02.example.test\n"
                "eth-alias-leaf01,leaf01\n",
                encoding="utf-8",
            )

            wb = openpyxl.Workbook()
            ws_eth = wb.active
            ws_eth.title = "TAN-ETH"
            ws_eth.append(["Source Name", "Source Port", "Dest Name", "Dest Port"])
            ws_eth.append(["eth-alias-leaf01", "1", "leaf02", "1"])
            ws_ib = wb.create_sheet("CL-IB")
            ws_ib.append(["Source Name", "Source Port", "Dest Name", "Dest Port"])
            ws_ib.append(["ib-leaf01", "1", "ufm-01", "1"])
            ws_ib.append(["ib-leaf01", "2", "ufm-02", "1"])
            real_xlsx = proj / "fabric-v1.xlsx"
            wb.save(real_xlsx)
            (proj / "p2p.xlsx").symlink_to("fabric-v1.xlsx")

            # Test p2p-to-validation.py: zero false `not in 02-devices_config.csv` and zero `未归类`!
            stderr_cvt = io.StringIO()
            stdout_cvt = io.StringIO()
            cvt_out = base / "export-cvt.xlsx"
            ns = cvt_mod.parse_args([
                "--inventory-rules", str(rules_dir / "01-inventory.log"),
                "--port-map", str(rules_dir / "02-port-mapping.log"),
                "--splitter", str(rules_dir / "03-splitter.log"),
                "--devices-file", str(proj / "02-devices_config.csv"),
                "-o", str(cvt_out),
            ])
            with mock.patch.dict(os.environ, {"XLSX_TO_CSV_BASE_DIR": str(proj)}), mock.patch.object(
                cvt_mod, "source_paths" if False else "REPOSITORY_ROOT", base
            ), mock.patch("sys.stderr", stderr_cvt), mock.patch("sys.stdout", stdout_cvt):
                # Copy cvt-template.xlsx into proj so standalone runtime_dir() finds it
                shutil.copy2(rules_dir / "cvt-template.xlsx", proj / "cvt-template.xlsx")
                cvt_mod.convert(ns)
            self.assertNotIn("not in 02-devices_config.csv", stderr_cvt.getvalue())
            self.assertNotIn("未归类", stdout_cvt.getvalue())

            # Test b-xlsx_to_dot.py: `eth-alias-leaf01` classified as `Eth-SW` via 04-device-aliases.csv (zero `未归类`)!
            from tools.p2p_project_rules import read_project_port_map
            from tools.project_pointer import bound_project_workbook

            inv_before = (rules_dir / "01-inventory.log").read_bytes()
            pm = read_project_port_map(base, project=proj)
            wb_bind = bound_project_workbook(proj)
            dot_paths = dot_mod.required_input_paths(project_map=pm)
            stdout_dot = io.StringIO()
            with mock.patch("sys.stdout", stdout_dot):
                analysis = dot_mod.analyze_p2p_workbook(dot_paths, pm, wb_bind, update_hints=True)
            self.assertNotIn("未归类", stdout_dot.getvalue())
            self.assertEqual(inv_before, (rules_dir / "01-inventory.log").read_bytes())
            self.assertEqual("Eth-SW", dot_mod.get_device_type("eth-alias-leaf01", analysis[2], analysis[3]))

            # Test P2-6: ibdiagnet-analyze-tool/analyze.py:main() auto-discovers 04-device-aliases.csv & *-location.json!
            cvt_in_proj = out_p2p / "fabric-v1-cvt.xlsx"
            shutil.copy2(cvt_out, cvt_in_proj)
            loc_in_proj = out_p2p / "fabric-v1-location.json"
            loc_in_proj.write_text("{\"schema\": \"p2p-location-v1\"}\n", encoding="utf-8")
            snap_log = base / "sample_iblinkinfo.log"
            snap_log.write_text("Switch: 0x01 ib-leaf01:\n", encoding="utf-8")
            forwarded_seen: list[list[str]] = []
            with mock.patch.object(ib_an_mod, "validate_main", side_effect=lambda a: forwarded_seen.append(list(a))):
                ib_an_mod.main(["--iblinkinfo", str(snap_log), "--p2p", str(cvt_in_proj)])
            self.assertEqual(1, len(forwarded_seen))
            f_argv = forwarded_seen[0]
            self.assertIn("--device-aliases", f_argv)
            self.assertEqual(str((proj / "04-device-aliases.csv").resolve()), f_argv[f_argv.index("--device-aliases") + 1])
            self.assertIn("--location-json", f_argv)
            self.assertEqual(str(loc_in_proj.resolve()), f_argv[f_argv.index("--location-json") + 1])

    def test_p2p_dual_name_columns_prefer_primary_csv_hostnames_over_aliases(self) -> None:
        """Dual-column P2P sheets (`name` rack label + `hostname` canonical, or `old name` + `name`)
        must select canonical `02-devices_config.csv` columns without tying when `04-device-aliases.csv`
        maps every rack label to its canonical switch hostname."""
        import openpyxl
        from ztp.tools import p2p_standardize
        from tools import device_identity

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            csv_path = base / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
                "ns-leaf001.site.example.invalid,,eth,leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11\n"
                "ns-spine001.site.example.invalid,,eth,spine,192.0.2.12,24,192.0.2.1,02:00:00:00:00:12\n"
                "oob-leaf009.site.example.invalid,,eth,oob-leaf,192.0.2.13,24,192.0.2.1,02:00:00:00:00:13\n"
                "ew-leaf001.site.example.invalid,,ib,NA,192.0.2.21,24,192.0.2.1,02:00:00:00:00:21\n"
                "ew-spine001.site.example.invalid,,ib,NA,192.0.2.22,24,192.0.2.1,02:00:00:00:00:22\n",
                encoding="utf-8",
            )
            alias_path = base / "04-device-aliases.csv"
            alias_path.write_text(
                "P2P Device Name,Alias,Generator Name\n"
                "ns-leaf001.site.example.invalid,eth-102-01r05u31-gpu-lf-01,\n"
                "ns-spine001.site.example.invalid,eth-102-01r07u08-sp-01,\n"
                "oob-leaf009.site.example.invalid,oob-102-06r15u45-sw-lf-01,\n"
                "ew-leaf001.site.example.invalid,ibsw-102-01r05u08-lf-01,\n"
                "ew-spine001.site.example.invalid,ibsw-102-05r07u01-sp-01,\n",
                encoding="utf-8",
            )
            aliases = device_identity.read_device_aliases(alias_path)

            wb = openpyxl.Workbook()
            ws_tan = wb.active
            ws_tan.title = "TAN LF-SP"
            ws_tan.append([None, None, None, "Source", None, None, None, None, None, None, None, "Dest"])
            ws_tan.append(["Seq", "Bundle", "SEQ", "Room", "ROW", "rack", "U", "name", "Source hostname", "HCA/port", "Optic", "Room", "ROW", "rack", "U", "name", "Dest hostname", "port"])
            ws_tan.append([1, "B1", 1, "102", "01", "05", "31", "eth-102-01r05u31-gpu-lf-01", "ns-leaf001", "37/1", "NA", "102", "01", "07", "08", "eth-102-01r07u08-sp-01", "ns-spine001", "1/1"])

            ws_oob = wb.create_sheet("OOB Network-LF")
            ws_oob.append([None, None, None, "Source", None, None, None, None, None, None, None, "Dest"])
            ws_oob.append(["Seq", "Bundle", "SEQ", "Room", "ROW", "rack", "U", "old name", "name", "HCA/port", "Optic", "Room", "ROW", "rack", "U", "old name", "name", "port"])
            ws_oob.append([1, "B2", 1, "102", "01", "05", "08", "ibsw-102-01r05u08-lf-01", "ew-leaf001.site.example.invalid", "mgmt", "NA", "102", "06", "15", "45", "oob-102-06r15u45-sw-lf-01", "oob-leaf009", "1"])

            ws_ib = wb.create_sheet("EW CL-CS")
            ws_ib.append([None, None, None, "Source", None, None, None, None, None, None, "Dest"])
            ws_ib.append(["Seq", "Bundle", "SEQ", "Room", "ROW", "rack", "U", "old name", "name", "HCA/port", "Optic", "Room", "ROW", "rack", "U", "old name", "name", "port"])
            ws_ib.append([1, "B3", 1, "ibsw", "102", "01", "05", "ibsw-102-01r05u08-lf-01", "ew-leaf001", "37/1", "NA", "ibsw", "102", "05", "07", "ibsw-102-05r07u01-sp-01", "ew-spine001", "1/1"])

            xlsx_path = base / "p2p.xlsx"
            wb.save(xlsx_path)

            eth_model = p2p_standardize.standardize_p2p_workbook(
                xlsx_path, sheet_scope="eth", devices_csv_path=csv_path, aliases=aliases
            )
            self.assertEqual(2, len(eth_model.links))
            self.assertEqual(("ns-leaf001", "ns-spine001"), (eth_model.links[0].src_raw.raw_device, eth_model.links[0].dst_raw.raw_device))
            self.assertEqual(("ew-leaf001.site.example.invalid", "oob-leaf009"), (eth_model.links[1].src_raw.raw_device, eth_model.links[1].dst_raw.raw_device))

            ib_model = p2p_standardize.standardize_p2p_workbook(
                xlsx_path, sheet_scope="ib", devices_csv_path=csv_path, aliases=aliases
            )
            self.assertEqual(1, len(ib_model.links))
            self.assertEqual(("ew-leaf001", "ew-spine001"), (ib_model.links[0].src_raw.raw_device, ib_model.links[0].dst_raw.raw_device))


if __name__ == "__main__":
    unittest.main()
