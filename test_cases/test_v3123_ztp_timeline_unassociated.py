#!/usr/bin/env python3
"""Direct and multi-script workflow tests for `v3.1.23` `OBS-3` + `FB10-D3` + `DYN-2`:
- `ztp/config/isc-dhcp-server/c1-generate_dhcp.py` 6-option bounded safe fingerprint log contract
- `ztp/tools/ztp_event_timeline.py` 6-option decoder, legacy `Not recorded`, `(inode, offset)` cursor,
  dynamic IP reuse, late ACK re-association, `DYN-3` RMA `effective_at` cutoff & `unassociated_requests`
- `DAY0-Prepare/12-ztp-monitor.py` live watch hot-reload, timeline stages, `--json` & `exec_trace`
"""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_script(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return mod


def _isc_hex_from_bytes(payload: bytes, max_bytes: int = 128) -> str:
    """Independent reference implementation of ISC `binary-to-ascii(16, 8, ":", substring(..., 0, 128))`."""
    bounded = bytes(payload[:max_bytes])
    if not bounded:
        return "-"
    # Real ISC `binary-to-ascii(16, 8, ":", ...)` emits unpadded lowercase hex octets (e.g. `0:7`).
    return ":".join(f"{b:x}" for b in bounded)


def _sample_cumulus_yaml(hostname: str, ip_cidr: str, gw: str = "198.51.100.1") -> str:
    return (
        "- set:\n"
        "    system:\n"
        f"      hostname: {hostname}\n"
        "    interface:\n"
        "      eth0:\n"
        "        ipv4:\n"
        "          address:\n"
        f"            {ip_cidr}: {{}}\n"
        "          gateway:\n"
        f"            {gw}: {{}}\n"
        "        type: eth\n"
        "        vrf: mgmt\n"
    )


def _write_release_bundle(
    project: Path,
    *,
    devices_rows: list[tuple[str, str, str, str, str, str]],
    yaml_overrides: dict[str, str] | None = None,
    generated_at: str = "2026-12-19T10:00:00+00:00",
) -> dict[str, object]:
    """Create a complete schema-2 project + child release + `current-release.json` fixture."""
    yaml_overrides = yaml_overrides or {}
    (project / "99-output-ztp").mkdir(parents=True, exist_ok=True)
    (project / "p2p").mkdir(parents=True, exist_ok=True)

    global_path = project / "01-global.yaml"
    if not global_path.is_file():
        global_text = (
            "schema_version: 2\n"
            "common:\n"
            "  timezone: Etc/UTC\n"
            "  mgmt:\n"
            "    dhcp-server:\n"
            "      status: enabled\n"
            "    ztp:\n"
            "      status: enabled\n"
            "      ztp_url_prefix: /ztp\n"
        )
        global_path.write_text(global_text, encoding="utf-8")
    else:
        global_text = global_path.read_text(encoding="utf-8")

    subnet_path = project / "02-subnet_config.csv"
    if not subnet_path.is_file():
        subnet_path.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "mgmt_net,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.1,198.51.100.2,oob,yes\n",
            encoding="utf-8",
        )
    p2p_path = project / "p2p/p2p.xlsx"
    if not p2p_path.is_file():
        p2p_path.write_bytes(b"PK-placeholder-p2p")

    csv_lines = ["hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,config_method,sn"]
    for host, dtype, ip, mac, method, sn in devices_rows:
        csv_lines.append(
            f"{host},{dtype},{'tan-leaf' if dtype != 'ib' else 'NA'},{ip},24,198.51.100.1,"
            f"{mac or 'NA'},{method},{sn or 'NA'}"
        )
    csv_path = project / "02-devices_config.csv"
    csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

    stamp = re.sub(r"[^0-9]", "", generated_at)[:14] or "20261219100000"
    eth_rel_name = f"99-output-eth/{stamp}"
    eth_dir = project / eth_rel_name
    eth_dir.mkdir(parents=True, exist_ok=True)
    ib_rel_name = f"99-output-ib_nvl/{stamp}"
    ib_dir = project / ib_rel_name
    ib_dir.mkdir(parents=True, exist_ok=True)

    eth_manifest_devs = []
    ib_manifest_devs = []
    parent_inventory = []
    for host, dtype, ip, mac, method, sn in devices_rows:
        yaml_text = yaml_overrides.get(host) or _sample_cumulus_yaml(host, f"{ip}/24")
        yaml_bytes = yaml_text.encode("utf-8")
        yaml_sha = hashlib.sha256(yaml_bytes).hexdigest()
        target_dir = ib_dir if dtype in {"ib", "nvl"} else eth_dir
        (target_dir / f"{host}.yaml").write_bytes(yaml_bytes)
        os.chmod(target_dir / f"{host}.yaml", 0o644)

        norm_mac = mac.lower() if mac else ""
        norm_sn = sn.upper() if sn else ""
        child_entry = {
            "hostname": host,
            "type": dtype,
            "config": f"{host}.yaml",
            "config_sha256": yaml_sha,
            "eth0_mac": norm_mac or None,
            "sn": norm_sn or None,
        }
        if dtype in {"ib", "nvl"}:
            ib_manifest_devs.append(child_entry)
        else:
            eth_manifest_devs.append(child_entry)

        parent_inventory.append({
            "hostname": host,
            "type": dtype,
            "eth0_mac": norm_mac or None,
            "eth1_mac": None,
            **({"sn": norm_sn} if norm_sn else {}),
            "identity_state": "bound" if (norm_mac or norm_sn) else "identity_pending",
            "identity_source": "devices_config",
        })

    components: dict[str, object] = {
        "dhcp": {
            "release_id": f"dhcp-{stamp}",
            "manifest_sha256": hashlib.sha256(f"dhcp-{stamp}".encode("utf-8")).hexdigest(),
        }
    }
    for comp_name, out_root_name, rel_dir_str, comp_dir, comp_devs in (
        ("cumulus", "99-output-eth", eth_rel_name, eth_dir, eth_manifest_devs),
        ("nvos", "99-output-ib_nvl", ib_rel_name, ib_dir, ib_manifest_devs),
    ):
        if not comp_devs:
            continue
        comp_rel_id = hashlib.sha256(
            json.dumps(comp_devs, sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        manifest_doc = {
            "schema_version": 1,
            "release_id": comp_rel_id,
            "identity_pending": 0,
            "devices": comp_devs,
        }
        manifest_bytes = (json.dumps(manifest_doc, sort_keys=True) + "\n").encode("utf-8")
        marker_bytes = f"published {comp_rel_id}\n".encode("utf-8")
        (comp_dir / "release-manifest.json").write_bytes(manifest_bytes)
        (comp_dir / ".published-complete").write_bytes(marker_bytes)
        os.chmod(comp_dir / "release-manifest.json", 0o644)
        os.chmod(comp_dir / ".published-complete", 0o644)
        latest_link = project / out_root_name / "latest"
        if os.path.lexists(latest_link):
            latest_link.unlink()
        latest_link.symlink_to(comp_dir.name)
        components[comp_name] = {
            "release_id": comp_rel_id,
            "release_dir": rel_dir_str,
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "published_marker_sha256": hashlib.sha256(marker_bytes).hexdigest(),
        }

    inputs_map = {
        "global": hashlib.sha256(global_text.encode("utf-8")).hexdigest(),
        "devices": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
        "subnet": hashlib.sha256(subnet_path.read_bytes()).hexdigest(),
        "p2p": hashlib.sha256(p2p_path.read_bytes()).hexdigest(),
    }
    basis = {
        "project": project.name,
        "deployment_scope": "prod",
        "switch_scope": "all",
        "dhcp_status": "enabled",
        "inputs": inputs_map,
        "input_sources": {"p2p": {"path": "p2p/p2p.xlsx", "sha256": inputs_map["p2p"]}},
        "components": components,
        "inventory": parent_inventory,
    }
    release_id = hashlib.sha256(
        json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:20]
    parent_doc = {
        "schema_version": 2,
        "release_id": release_id,
        "generated_at": generated_at,
        "validation": "passed",
        **basis,
        "input_paths": {
            "global": "01-global.yaml",
            "devices": "02-devices_config.csv",
            "subnet": "02-subnet_config.csv",
            "p2p": "p2p/p2p.xlsx",
        },
    }
    rel_file = project / "99-output-ztp/current-release.json"
    tmp_rel = project / "99-output-ztp/.current-release.tmp"
    tmp_rel.write_text(json.dumps(parent_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp_rel, 0o644)
    os.replace(tmp_rel, rel_file)
    return parent_doc


def _make_complete_ssh_stdout(
    *,
    hostname: str,
    eth0_mac: str,
    sn: str,
    yaml_text: str,
    source_name: str,
    matched_by: str = "mac",
    boot_id: str = "boot-001",
    boot_epoch: int = 1766138400,
    log_prefix_ts: str = "2026-12-19T10:00",
    applied_at: str = "2026-12-19T10:00:07+00:00",
) -> str:
    yaml_sha = hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()
    ztp_log = (
        f"[{log_prefix_ts}:03Z] [ZTP] ======================== ZTP START ========================\n"
        f"[{log_prefix_ts}:04Z] [ZTP] Network check passed\n"
        f"[{log_prefix_ts}:04Z] [ZTP] Version matched: 5.16.4\n"
        f"[{log_prefix_ts}:05Z] [ZTP] Load dedicated config:http://198.51.100.2/ztp/config/cumulus/latest_yaml/{source_name}, matched_by={matched_by}, profile=full, action=replace\n"
        f"[{log_prefix_ts}:07Z] [ZTP] Dedicated config:/tmp/ztp/{source_name} apply and save complete\n"
        f"[{log_prefix_ts}:07Z] [ZTP] Applied-config receipt saved: status=success, source={source_name}, sha256={yaml_sha}\n"
        f"[{log_prefix_ts}:08Z] [ZTP] SSH public key installed: mgmt-server.pub\n"
        f"[{log_prefix_ts}:09Z] [ZTP] Cumulus provision complete\n"
        f"[{log_prefix_ts}:09Z] [ZTP] ======================== ZTP FINISH ========================\n"
    )
    applied_wire = (
        "__HTTP_MONITOR_APPLIED_V1_BEGIN__\n"
        "ZTP_APPLIED_CONFIG_V1\n"
        "schema=1\nstatus=success\nsource_kind=dedicated\napply_mode=replace\n"
        f"raw_sha256={yaml_sha}\nsource_name={source_name}\n"
        f"eth0_mac={eth0_mac}\nsn={sn}\nmatched_by={matched_by}\n"
        f"applied_at={applied_at}\n---\n"
        f"{yaml_text}\n__HTTP_MONITOR_APPLIED_V1_END__=0\n"
    )
    live_wire = f"__HTTP_MONITOR_LIVE_V1_BEGIN__\n{yaml_text}\n__HTTP_MONITOR_LIVE_V1_END__=0\n"
    return (
        f"__REMOTE_TIME_START_BEGIN__\n{boot_epoch + 100}.0\n__REMOTE_TIME_START_END__\n"
        f"__HOSTNAME_BEGIN__\n{hostname}\n__HOSTNAME_END__\n"
        f"__ETH0_MAC_BEGIN__\n{eth0_mac}\n__ETH0_MAC_END__\n"
        "__ETH1_MAC_BEGIN__\n\n__ETH1_MAC_END__\n"
        f"__SERIAL_NUMBER_BEGIN__\n{sn}\n__SERIAL_NUMBER_END__\n"
        f"__INTERFACE_MACS_BEGIN__\neth0={eth0_mac}\n__INTERFACE_MACS_END__\n"
        f"__BOOT_ID_BEGIN__\n{boot_id}\n__BOOT_ID_END__\n"
        f"__BOOT_TIME_BEGIN__\n{boot_epoch}\n__BOOT_TIME_END__\n"
        "__ZTP_LOG_POINTER_STATE_BEGIN__\nvalid\n__ZTP_LOG_POINTER_STATE_END__\n"
        f"__ZTP_LOG_BEGIN__\n__FILE__=/var/lib/nvidia-ztp/logs/ztp-result.log_1\n{ztp_log}__ZTP_LOG_END__\n"
        f"__ZTP_LOG_MTIME_BEGIN__\n{boot_epoch + 9}\n__ZTP_LOG_MTIME_END__\n"
        + live_wire
        + applied_wire
        + f"__REMOTE_TIME_END_BEGIN__\n{boot_epoch + 100}.5\n__REMOTE_TIME_END_END__\n"
    )


class V3123ZtpTimelineAndUnassociatedTests(unittest.TestCase):
    """End-to-end producer -> consumer contract & live monitor hot-reload tests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.dhcp_gen = _load_script(
            "v3123_dhcp_gen", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py"
        )
        cls.timeline = _load_script(
            "v3123_ztp_timeline", "ztp/tools/ztp_event_timeline.py"
        )
        cls.monitor = _load_script(
            "v3123_ztp_monitor", "DAY0-Prepare/12-ztp-monitor.py"
        )

    def test_fb10_d3_producer_dhcpd_conf_6_option_contract_and_legacy_not_recorded_decoder(self) -> None:
        """Producer `c1-generate_dhcp.py` emits bounded 128-byte hex for Options 12/43/60/61/77/93,
        and `ztp_event_timeline.py` decodes both full 6-option lines and legacy 3-option lines."""
        with tempfile.TemporaryDirectory(prefix="v3123-d3-prod-") as tmp:
            root = Path(tmp)
            sub_csv = root / "02-subnet_config.csv"
            sub_csv.write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "mgmt_net,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.1,198.51.100.2,oob,yes\n",
                encoding="utf-8",
            )
            subnets = self.dhcp_gen.load_subnet_csv(
                str(sub_csv), "/ztp", port=80, http_address="198.51.100.2", ztp_enabled=True,
            )
            conf_path = root / "dhcpd.conf"
            self.dhcp_gen.write_dhcpd_conf(str(conf_path), subnets)
            conf_text = conf_path.read_text(encoding="utf-8")

        # 1) Verify producer constants & Consumer exact alignment
        self.assertEqual("ZTP_DHCP_EVENT_V1", self.dhcp_gen.ZTP_DHCP_EVENT_CONTRACT)
        self.assertEqual(128, self.dhcp_gen.ZTP_DHCP_OPTION_MAX_BYTES)
        self.assertEqual(
            self.dhcp_gen.ZTP_DHCP_FINGERPRINT_FIELD_BY_CODE,
            self.timeline.ZTP_DHCP_FINGERPRINT_FIELD_BY_CODE,
        )
        expected_fields = {
            12: "host12_hex",
            43: "vendor43_hex",
            60: "vendor60_hex",
            61: "client61_hex",
            77: "user77_hex",
            93: "arch93_hex",
        }
        self.assertEqual(expected_fields, dict(self.dhcp_gen.ZTP_DHCP_FINGERPRINT_FIELD_BY_CODE))

        # 2) Verify generated `dhcpd.conf` declares Option 93 and bounds all 6 options to 128 bytes via binary-to-ascii
        self.assertIn("option client-architecture code 93 = string;", conf_text)
        for opt_name, field_key in (
            ("host-name", "host12_hex="),
            ("vendor-encapsulated-options", "vendor43_hex="),
            ("vendor-class-identifier", "vendor60_hex="),
            ("dhcp-client-identifier", "client61_hex="),
            ("user-class", "user77_hex="),
            ("client-architecture", "arch93_hex="),
        ):
            self.assertIn(field_key, conf_text)
            self.assertRegex(
                conf_text,
                rf"binary-to-ascii\(16,\s*8,\s*\":\",\s*substring\(\s*pick-first-value\(option\s+{re.escape(opt_name)},\s*\"\"\),\s*0,\s*128\)\)",
            )

        # 3) Construct a syslog line following the EXACT template extracted from `dhcpd.conf`:
        #    Include control chars (`\x1b[31m`, `\n`), credential token (`token=sec12345`),
        #    type-0 Option 61 (`\x00NVOS##QM9700##mt2401ib0099`), RFC 3004 length-prefixed Option 77,
        #    TLV Option 43, and ISC unpadded Option 93 (`0:7` for x86_64 EFI & `0:b` for arm64 EFI).
        opt12_raw = b"qm9700-leaf01\x1b[31m\n token=mySecretToken999 " + (b"X" * 160)
        opt43_raw = b"\x01\x06QM9700\x03\x0cMT2401IB0099"
        opt60_raw = b"NVIDIA-NVOS-25.02"
        opt61_raw = b"\x00NVOS##QM9700##mt2401ib0099"
        opt77_raw = bytes([8]) + b"NVOS-ZTP"
        opt93_x86 = b"\x00\x07"
        opt93_arm = b"\x00\x0b"

        full_line = (
            "2026-12-19T10:00:01+00:00 mgmt dhcpd[101]: "
            "ZTP_DHCP_EVENT_V1 event=packet msg=1 mac=2:0:0:0:9:a ip=- known=0 "
            f"host12_hex={_isc_hex_from_bytes(opt12_raw)} "
            f"vendor43_hex={_isc_hex_from_bytes(opt43_raw)} "
            f"vendor60_hex={_isc_hex_from_bytes(opt60_raw)} "
            f"client61_hex={_isc_hex_from_bytes(opt61_raw)} "
            f"user77_hex={_isc_hex_from_bytes(opt77_raw)} "
            f"arch93_hex={_isc_hex_from_bytes(opt93_x86)}"
        )
        parsed = self.timeline.parse_dhcp_log_line(full_line)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual("02:00:00:00:09:0a", parsed["mac"])
        self.assertEqual("MT2401IB0099", parsed["sn"])
        self.assertEqual("NVOS", parsed["vendor"])

        opts = parsed["options"]
        # Control chars escaped (`\x1b`, `\x0a`), bounded at <= 128 source bytes, and secret redacted!
        self.assertEqual("Received", opts["12"]["state"])
        self.assertEqual(128, opts["12"]["length"])
        self.assertNotIn("\x1b", opts["12"]["decoded"])
        self.assertNotIn("\n", opts["12"]["decoded"])
        self.assertIn("\\x1b", opts["12"]["decoded"])
        self.assertNotIn("mySecretToken999", opts["12"]["decoded"])
        self.assertIn("redacted", opts["12"]["decoded"].lower())

        self.assertIn("QM9700", opts["43"]["decoded"])
        self.assertEqual("NVIDIA-NVOS-25.02", opts["60"]["decoded"])
        self.assertEqual("MT2401IB0099", opts["61"]["sn"])
        self.assertIn("NVOS##QM9700##mt2401ib0099", opts["61"]["ascii"])
        self.assertIn("NVOS-ZTP", opts["77"]["decoded"])
        self.assertIn("x86_64 EFI", opts["93"]["decoded"])
        self.assertIn("00:07", opts["93"]["decoded"])

        # Verify arm64 EFI (`00:0b`)
        arm_opts = self.timeline.decode_dhcp_options({"arch93_hex": _isc_hex_from_bytes(opt93_arm)})
        self.assertIn("arm64 EFI", arm_opts["93"]["decoded"])
        self.assertIn("00:0b", arm_opts["93"]["decoded"])
        self.assertEqual("Not recorded", arm_opts["12"]["state"])
        self.assertEqual("Not recorded", arm_opts["12"]["decoded"])

        # 4) Legacy pre-v3.1.23 line with ONLY 60/61/77 (no 12/43/93) -> MUST NOT drop line,
        #    MUST set absent options 12/43/93 to `"Not recorded"` (never `""`!), and decode 60!
        legacy_line = (
            "2026-12-19T10:00:02+00:00 mgmt dhcpd[101]: "
            "ZTP_DHCP_EVENT_V1 event=packet msg=1 mac=02:00:00:00:00:21 ip=- known=1 "
            "vendor60_hex=43:75:6d:75:6c:75:73 client61_hex=- user77_hex=-"
        )
        legacy_parsed = self.timeline.parse_dhcp_log_line(legacy_line)
        self.assertIsNotNone(legacy_parsed)
        assert legacy_parsed is not None
        self.assertEqual("Cumulus", legacy_parsed["vendor"])
        self.assertEqual("Cumulus", legacy_parsed["options"]["60"]["decoded"])
        self.assertEqual("Not received", legacy_parsed["options"]["61"]["state"])
        self.assertEqual("Not received", legacy_parsed["options"]["77"]["state"])
        for absent_code in ("12", "43", "93"):
            self.assertEqual("Not recorded", legacy_parsed["options"][absent_code]["state"])
            self.assertEqual("Not recorded", legacy_parsed["options"][absent_code]["decoded"])

    def test_incremental_cursor_half_line_copytruncate_rotation_and_atomic_commit(self) -> None:
        """Verify `(inode, offset)` cursor handles partial half-lines without advancing offset,
        `copytruncate` (`size < offset`), `inode` rotation, and atomic persistence."""
        with tempfile.TemporaryDirectory(prefix="v3123-cursor-") as tmp:
            base = Path(tmp)
            project = base / "site-cursor"
            _write_release_bundle(
                project,
                devices_rows=[
                    ("sw-eth01", "eth", "198.51.100.11", "02:00:00:00:01:01", "ztp", "MT2401SN0101"),
                ],
            )
            dhcp_log = base / "dhcp.log"
            apache_log = base / "access.log"
            index_path = project / "99-output-ztp/ztp-timeline-index.json"

            line1 = (
                "2026-12-19T10:00:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=packet msg=1 mac=02:00:00:00:01:01 ip=- known=1 "
                "host12_hex=73:77:2d:65:74:68:30:31 vendor43_hex=- "
                "vendor60_hex=63:75:6d:75:6c:75:73 client61_hex=- user77_hex=- arch93_hex=0:7\n"
            )
            line2_part1 = (
                "2026-12-19T10:00:02+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=commit msg=5 mac=02:00:00:00:01:01 ip=198.51.100.11 "
            )
            line2_part2 = (
                "known=1 host12_hex=- vendor43_hex=- vendor60_hex=63:75:6d:75:6c:75:73 "
                "client61_hex=- user77_hex=- arch93_hex=- lease_state=active\n"
            )
            dhcp_log.write_bytes((line1 + line2_part1).encode("utf-8"))
            apache_log.write_text("", encoding="utf-8")

            # Poll 1: line1 is complete; line2_part1 has no trailing `\n` -> offset MUST stop at len(line1)!
            res1 = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            self.assertTrue(index_path.is_file())
            saved1 = json.loads(index_path.read_text(encoding="utf-8"))
            dhcp_key = str(dhcp_log.resolve(strict=False))
            self.assertEqual(len(line1.encode("utf-8")), saved1["cursors"][dhcp_key]["offset"])
            self.assertEqual(dhcp_log.stat().st_ino, saved1["cursors"][dhcp_key]["inode"])
            dev_tl_1 = res1["devices"]["sw-eth01"]
            self.assertEqual("dhcp_discover", dev_tl_1["latest_stage"])

            # Flush remainder of half-line -> Poll 2 consumes full line2 without duplicate line1!
            with dhcp_log.open("ab") as fh:
                fh.write(line2_part2.encode("utf-8"))
            res2 = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            saved2 = json.loads(index_path.read_text(encoding="utf-8"))
            self.assertEqual(
                len((line1 + line2_part1 + line2_part2).encode("utf-8")),
                saved2["cursors"][dhcp_key]["offset"],
            )
            self.assertEqual("dhcp_ack", res2["devices"]["sw-eth01"]["latest_stage"])
            self.assertEqual(2, len(res2["devices"]["sw-eth01"]["events"]))

            # Poll 3: `copytruncate` (`size < offset` on the SAME inode!)
            apache_boot = (
                '198.51.100.11 - - [19/Dec/2026:10:00:03 +0000] '
                '"GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                '198.51.100.11 - - [19/Dec/2026:10:00:04 +0000] '
                '"GET /ztp/config/cumulus/latest_yaml/020000000101.id HTTP/1.1" 200 256\n'
            )
            apache_log.write_text(apache_boot, encoding="utf-8")
            # First advance apache cursor to len(apache_boot)
            res3a = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            self.assertEqual("http_id", res3a["devices"]["sw-eth01"]["latest_stage"])

            # Truncate apache_log in-place (same inode, smaller size!) and write new YAML download line
            apache_yaml = (
                '198.51.100.11 - - [19/Dec/2026:10:00:05 +0000] '
                '"GET /ztp/config/cumulus/latest_yaml/020000000101.yaml HTTP/1.1" 200 1024\n'
            )
            with apache_log.open("r+", encoding="utf-8") as fh:
                fh.seek(0)
                fh.truncate(0)
                fh.write(apache_yaml)
            self.assertLess(apache_log.stat().st_size, len(apache_boot.encode("utf-8")))

            res3b = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            self.assertEqual("http_yaml", res3b["devices"]["sw-eth01"]["latest_stage"])
            apache_key = str(apache_log.resolve(strict=False))
            saved3b = json.loads(index_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(saved3b["cursors"][apache_key].get("copytruncate_resets", 0), 1)

            # Poll 4: Log rotation (rename `dhcp.log` -> `dhcp.log.1` with a late unread line, create new inode `dhcp.log`)
            unread_before_rotate = (
                "2026-12-19T10:00:06+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=packet msg=1 mac=02:00:00:00:ff:99 ip=- known=0 "
                "vendor60_hex=43:75:6d:75:6c:75:73 client61_hex=- user77_hex=-\n"
            )
            with dhcp_log.open("ab") as fh:
                fh.write(unread_before_rotate.encode("utf-8"))
            rotated_dhcp = base / "dhcp.log.1"
            os.replace(dhcp_log, rotated_dhcp)
            new_inode_line = (
                "2026-12-19T10:00:08+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=commit msg=5 mac=02:00:00:00:ff:88 ip=198.51.100.188 known=0 "
                "client61_hex=" + _isc_hex_from_bytes(b"NVOS##QM9700##MT2401UNREG88") + " lease_state=active\n"
            )
            dhcp_log.write_text(new_inode_line, encoding="utf-8")
            self.assertNotEqual(rotated_dhcp.stat().st_ino, dhcp_log.stat().st_ino)

            # Also verify atomic write: inject failure into `fs_atomic.atomic_write_json` -> disk index untouched!
            before_bytes = index_path.read_bytes()
            with mock.patch.object(
                self.timeline.fs_atomic,
                "atomic_write_json",
                side_effect=OSError("disk full during atomic commit"),
            ):
                with self.assertRaises(OSError):
                    self.timeline.sync_timeline_index(
                        project_dir=project,
                        dhcp_log_paths=[dhcp_log],
                        apache_log_path=apache_log,
                        index_path=index_path,
                    )
            self.assertEqual(before_bytes, index_path.read_bytes())

            # Now allow atomic commit -> BOTH the drained `.1` line and the new inode line are committed together!
            res4 = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            saved4 = json.loads(index_path.read_text(encoding="utf-8"))
            self.assertEqual(dhcp_log.stat().st_ino, saved4["cursors"][dhcp_key]["inode"])
            self.assertEqual(len(new_inode_line.encode("utf-8")), saved4["cursors"][dhcp_key]["offset"])
            unassoc_macs = {item["mac"] for item in res4["unassociated_requests"]}
            self.assertIn("02:00:00:00:ff:99", unassoc_macs)
            self.assertIn("02:00:00:00:ff:88", unassoc_macs)

    def test_dynamic_ip_reuse_late_ack_and_dyn3_rma_effective_at_cutoff(self) -> None:
        """Verify dynamic pool IP reuse between two pure-SN switches, late DHCP ACK re-association,
        and `DYN-3` RMA `effective_at` preventing old hardware's `GET .yaml`/`Applied` from crediting spare."""
        with tempfile.TemporaryDirectory(prefix="v3123-ipreuse-rma-") as tmp:
            base = Path(tmp)
            project = base / "site-rma"
            _write_release_bundle(
                project,
                devices_rows=[
                    ("sw-sn-a", "eth", "198.51.100.11", "", "ztp", "MT2401SNA001"),
                    ("sw-sn-b", "eth", "198.51.100.12", "", "ztp", "MT2401SNB002"),
                    ("sw-rma", "eth", "198.51.100.13", "02:00:00:00:02:99", "ztp", "MT2401NEW999"),
                ],
            )
            dhcp_log = base / "dhcp.log"
            apache_log = base / "access.log"
            index_path = project / "99-output-ztp/ztp-timeline-index.json"

            # Record `DYN-3` RMA journal + `device-replacements.json` for `sw-rma` at `10:10:00Z`
            rma_dir = project / "99-output-ztp/replaced-history/20261219T101000Z-sw-rma"
            rma_dir.mkdir(parents=True)
            (rma_dir / "replace-journal.json").write_text(
                json.dumps({
                    "schema_version": 1,
                    "hostname": "sw-rma",
                    "old_mac": "02:00:00:00:02:01",
                    "old_sn": "MT2401OLD001",
                    "new_mac": "02:00:00:00:02:99",
                    "new_sn": "MT2401NEW999",
                    "effective_at": "2026-12-19T10:10:00+00:00",
                    "status": "completed",
                }) + "\n",
                encoding="utf-8",
            )
            (project / "99-output-ztp/device-replacements.json").write_text(
                json.dumps({
                    "schema_version": 1,
                    "devices": {
                        "sw-rma": {
                            "old_mac": "02:00:00:00:02:01",
                            "old_sn": "MT2401OLD001",
                            "new_mac": "02:00:00:00:02:99",
                            "new_sn": "MT2401NEW999",
                            "effective_at": "2026-12-19T10:10:00+00:00",
                        }
                    },
                }) + "\n",
                encoding="utf-8",
            )

            # Step 1 (Late ACK scenario + pre-RMA old hardware traffic):
            # Apache sees `sw-sn-a` on pool IP `198.51.100.150` BEFORE DHCP log flushes `sw-sn-a`'s ACK,
            # AND pre-RMA (`10:05:00Z < 10:10:00Z`) events exist for `sw-rma`!
            dhcp_log.write_text(
                "2026-12-19T10:05:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                "event=commit msg=5 mac=02:00:00:00:02:01 ip=198.51.100.13 known=1 "
                "vendor60_hex=63:75:6d:75:6c:75:73 client61_hex=- user77_hex=- lease_state=active\n",
                encoding="utf-8",
            )
            apache_log.write_text(
                # Pre-RMA (`10:05:02..05 < 10:10:00`) on `198.51.100.13` -> MUST be ignored for new `sw-rma`!
                '198.51.100.13 - - [19/Dec/2026:10:05:02 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                '198.51.100.13 - - [19/Dec/2026:10:05:04 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000201.id HTTP/1.1" 200 256\n'
                '198.51.100.13 - - [19/Dec/2026:10:05:05 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000201.yaml HTTP/1.1" 200 1024\n'
                # `sw-sn-a` HTTP requests on dynamic pool IP `198.51.100.150` (DHCP ACK hasn't flushed yet!)
                '198.51.100.150 - - [19/Dec/2026:10:12:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                '198.51.100.150 - - [19/Dec/2026:10:12:04 +0000] "GET /ztp/config/cumulus/latest_yaml/sn-MT2401SNA001.id HTTP/1.1" 200 256\n'
                '198.51.100.150 - - [19/Dec/2026:10:12:05 +0000] "GET /ztp/config/cumulus/latest_yaml/sn-MT2401SNA001.yaml HTTP/1.1" 200 1024\n',
                encoding="utf-8",
            )

            res_step1 = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
                device_observations={
                    # Pre-RMA applied receipt (`10:05:07 < 10:10:00`) MUST NOT credit new `sw-rma`!
                    "sw-rma": {
                        "applied_at": "2026-12-19T10:05:07+00:00",
                        "applied_source": "020000000201.yaml",
                    }
                },
            )
            # `sw-rma` MUST have ZERO active post-RMA stages!
            self.assertEqual([], res_step1["devices"]["sw-rma"]["events"])
            self.assertEqual("waiting", res_step1["devices"]["sw-rma"]["latest_stage"])

            # Step 2: Late DHCP Discover + ACK for `sw-sn-a` (`10:12:01Z`) flushes, followed by release at `10:14:00Z`,
            # AND then `sw-sn-b` reuses the EXACT SAME dynamic IP `198.51.100.150` at `10:15:01Z`!
            with dhcp_log.open("a", encoding="utf-8") as fh:
                fh.write(
                    "2026-12-19T10:12:00+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                    "event=packet msg=1 mac=02:00:00:00:aa:01 ip=- known=0 "
                    "vendor60_hex=63:75:6d:75:6c:75:73 client61_hex=- user77_hex=-\n"
                    "2026-12-19T10:12:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                    "event=commit msg=5 mac=02:00:00:00:aa:01 ip=198.51.100.150 known=0 "
                    "vendor60_hex=63:75:6d:75:6c:75:73 client61_hex=- user77_hex=- lease_state=active\n"
                    "2026-12-19T10:14:00+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                    "event=release msg=7 mac=02:00:00:00:aa:01 ip=198.51.100.150 known=- "
                    "vendor60_hex=- client61_hex=- user77_hex=- lease_state=released\n"
                    "2026-12-19T10:15:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                    "event=commit msg=5 mac=02:00:00:00:bb:02 ip=198.51.100.150 known=0 "
                    "vendor60_hex=63:75:6d:75:6c:75:73 client61_hex=- user77_hex=- lease_state=active\n"
                )
            with apache_log.open("a", encoding="utf-8") as fh:
                fh.write(
                    # `sw-sn-b` only got as far as `GET ztp-bootstrap` + `GET sn-MT2401SNB002.id` (has NOT downloaded .yaml yet!)
                    '198.51.100.150 - - [19/Dec/2026:10:15:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                    '198.51.100.150 - - [19/Dec/2026:10:15:04 +0000] "GET /ztp/config/cumulus/latest_yaml/sn-MT2401SNB002.id HTTP/1.1" 200 256\n'
                )

            res_step2 = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
                device_observations={
                    "sw-sn-a": {
                        "applied_at": "2026-12-19T10:12:08+00:00",
                        "applied_source": "sn-MT2401SNA001.yaml",
                        "ssh_verified_at": "2026-12-19T10:12:15+00:00",
                    },
                },
            )
            tl_a = res_step2["devices"]["sw-sn-a"]
            tl_b = res_step2["devices"]["sw-sn-b"]

            # `sw-sn-a` stitched full 7-stage chain including late-arriving DHCP Discover + Ack!
            stages_a = [ev["stage"] for ev in tl_a["events"]]
            self.assertEqual(
                [
                    "dhcp_discover",
                    "dhcp_ack",
                    "http_bootstrap",
                    "http_id",
                    "http_yaml",
                    "applied_receipt",
                    "ssh_verified",
                ],
                stages_a,
            )
            self.assertEqual("ssh_verified", tl_a["latest_stage"])

            # `sw-sn-b` ONLY gets its own `10:15:*` epoch (`dhcp_ack -> http_bootstrap -> http_id`),
            # NEVER inheriting `sw-sn-a`'s earlier `http_yaml` on `198.51.100.150`!
            stages_b = [ev["stage"] for ev in tl_b["events"]]
            self.assertEqual(["dhcp_ack", "http_bootstrap", "http_id"], stages_b)
            self.assertEqual("http_id", tl_b["latest_stage"])

            # Step 3: Post-RMA (`10:20:00Z >= 10:10:00Z`) traffic for new `sw-rma` spare (`02:00:00:00:02:99`) IS credited!
            with dhcp_log.open("a", encoding="utf-8") as fh:
                fh.write(
                    "2026-12-19T10:20:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 "
                    "event=commit msg=5 mac=02:00:00:00:02:99 ip=198.51.100.13 known=1 "
                    "vendor60_hex=63:75:6d:75:6c:75:73 client61_hex=- user77_hex=- lease_state=active\n"
                )
            with apache_log.open("a", encoding="utf-8") as fh:
                fh.write(
                    '198.51.100.13 - - [19/Dec/2026:10:20:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                    '198.51.100.13 - - [19/Dec/2026:10:20:05 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000299.yaml HTTP/1.1" 200 1024\n'
                )
            res_step3 = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            tl_rma = res_step3["devices"]["sw-rma"]
            self.assertEqual("http_yaml", tl_rma["latest_stage"])
            for ev in tl_rma["events"]:
                self.assertGreaterEqual(ev["timestamp"], "2026-12-19T10:10:00+00:00")

    def test_unassociated_requests_classification_all_four_reasons_and_cli_contract(self) -> None:
        """Verify `unassociated_requests` classifies `unregistered_sn`, `unregistered_mac`,
        `identity_conflict`, and `subnet_mismatch` accurately, and CLI honors `cli_args` contract."""
        with tempfile.TemporaryDirectory(prefix="v3123-unassoc-") as tmp:
            base = Path(tmp)
            project = base / "site-unassoc"
            _write_release_bundle(
                project,
                devices_rows=[
                    ("sw-dual", "eth", "198.51.100.11", "02:00:00:00:00:11", "ztp", "MT2401DUAL11"),
                ],
            )
            dhcp_log = base / "dhcp.log"
            apache_log = base / "access.log"
            index_path = project / "99-output-ztp/ztp-timeline-index.json"

            # 1) `unregistered_sn`: NVOS switch reporting Option 61 `NVOS##QM9700##MT2401UNREG01`
            c61_unreg = _isc_hex_from_bytes(b"NVOS##QM9700##MT2401UNREG01")
            # 2) `unregistered_mac`: Cumulus switch with unknown MAC `02:00:00:00:99:22` (no SN)
            v60_cumulus = _isc_hex_from_bytes(b"cumulus-linux")
            # 3) `identity_conflict`: Known MAC `02:00:00:00:00:11` (`sw-dual`) reporting WRONG SN `MT2401WRONG99`!
            c61_conflict = _isc_hex_from_bytes(b"NVOS##SN5600##MT2401WRONG99")
            # 4) `subnet_mismatch`: Request from `10.250.99.44` outside configured `198.51.100.0/24` subnet!
            v60_onie = _isc_hex_from_bytes(b"onie_vendor:x86_64-nvidia")

            dhcp_log.write_text(
                f"2026-12-19T11:00:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=commit msg=5 "
                f"mac=02:00:00:00:99:01 ip=198.51.100.161 known=0 client61_hex={c61_unreg} lease_state=active\n"
                f"2026-12-19T11:00:02+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=packet msg=1 "
                f"mac=02:00:00:00:99:22 ip=- known=0 vendor60_hex={v60_cumulus} client61_hex=- user77_hex=-\n"
                f"2026-12-19T11:00:03+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=commit msg=5 "
                f"mac=02:00:00:00:99:22 ip=198.51.100.162 known=0 vendor60_hex={v60_cumulus} lease_state=active\n"
                f"2026-12-19T11:00:04+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=packet msg=1 "
                f"mac=02:00:00:00:00:11 ip=- known=1 vendor60_hex={v60_cumulus} client61_hex={c61_conflict}\n"
                f"2026-12-19T11:00:05+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=packet msg=1 "
                f"mac=02:00:00:00:99:44 ip=10.250.99.44 known=0 vendor60_hex={v60_onie}\n",
                encoding="utf-8",
            )
            apache_log.write_text(
                '198.51.100.161 - - [19/Dec/2026:11:00:02 +0000] '
                '"GET /ztp/config/nvos/latest_yaml/sn-MT2401UNREG01.yaml HTTP/1.1" 404 128\n',
                encoding="utf-8",
            )

            res = self.timeline.sync_timeline_index(
                project_dir=project,
                dhcp_log_paths=[dhcp_log],
                apache_log_path=apache_log,
                index_path=index_path,
            )
            # `sw-dual` MUST NOT be credited by the identity_conflict packet!
            self.assertEqual([], res["devices"]["sw-dual"]["events"])

            by_mac = {item["mac"]: item for item in res["unassociated_requests"]}
            self.assertEqual("unregistered_sn", by_mac["02:00:00:00:99:01"]["reason"])
            self.assertEqual("MT2401UNREG01", by_mac["02:00:00:00:99:01"]["sn"])
            self.assertEqual("NVOS", by_mac["02:00:00:00:99:01"]["vendor"])
            self.assertEqual(2, by_mac["02:00:00:00:99:01"]["hit_count"])

            self.assertEqual("unregistered_mac", by_mac["02:00:00:00:99:22"]["reason"])
            self.assertEqual("Cumulus", by_mac["02:00:00:00:99:22"]["vendor"])
            self.assertEqual(2, by_mac["02:00:00:00:99:22"]["hit_count"])

            self.assertEqual("identity_conflict", by_mac["02:00:00:00:00:11"]["reason"])
            self.assertEqual("MT2401WRONG99", by_mac["02:00:00:00:00:11"]["sn"])

            self.assertEqual("subnet_mismatch", by_mac["02:00:00:00:99:44"]["reason"])
            self.assertEqual("ONIE", by_mac["02:00:00:00:99:44"]["vendor"])
            self.assertEqual("10.250.99.44", by_mac["02:00:00:00:99:44"]["ip"])

            # Verify CLI `--help` zero side-effect, `-v/--verbose` exit 2, and `--json` output
            timeline_script = ROOT / "ztp/tools/ztp_event_timeline.py"
            nonexistent_idx = base / "must-not-exist-index.json"
            help_proc = subprocess.run(
                [sys.executable, "-B", str(timeline_script), "--index-file", str(nonexistent_idx), "--help"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, help_proc.returncode, help_proc.stderr)
            self.assertFalse(nonexistent_idx.exists())

            for bad_flag in ("-v", "--verbose", "--proj"):
                bad_proc = subprocess.run(
                    [sys.executable, "-B", str(timeline_script), bad_flag],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(2, bad_proc.returncode, f"{bad_flag}: {bad_proc.stderr}")

            json_proc = subprocess.run(
                [
                    sys.executable, "-B", str(timeline_script),
                    "--project-dir", str(project),
                    "--dhcp-log", str(dhcp_log),
                    "--apache-log", str(apache_log),
                    "--index-file", str(index_path),
                    "--json",
                ],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, json_proc.returncode, json_proc.stderr)
            cli_doc = json.loads(json_proc.stdout)
            self.assertEqual(4, len(cli_doc["unassociated_requests"]))

    def test_12_ztp_monitor_live_watch_hot_reload_and_json_timeline_unassociated_output(self) -> None:
        """Verify `12-ztp-monitor.py`:
        1) Live `--watch` hot-reloads on `current-release.json` + `02-devices_config.csv` update without
           restarting: unchanged completed switch keeps `ztp_round` & `overall=success`, RMA-replaced
           switch resets to active monitoring (zero ghost old-hardware completion), newly added switch enters;
        2) `--json` + `report.json` + `render_markdown` expose per-device timeline & `unassociated_requests`;
        3) `exec_trace` hooks cleanly on non-help runs and `--help` stays zero side-effect."""
        from project_contract import pointer_link_target

        with tempfile.TemporaryDirectory(prefix="v3123-mon-hotreload-") as tmp:
            base = Path(tmp).resolve()
            day0 = base / "DAY0-Prepare"
            project = day0 / "site-live"
            output_root = project / "99-output-ztp"
            output_root.mkdir(parents=True)
            os.chmod(project, 0o700)
            os.chmod(output_root, 0o700)

            # Generation 1: `sw-keep` (completed in round 2!) and `sw-replace` (completed on OLD hardware!)
            yaml_keep = _sample_cumulus_yaml("sw-keep", "198.51.100.11/24")
            yaml_rep_old = _sample_cumulus_yaml("sw-replace", "198.51.100.12/24")
            rel1 = _write_release_bundle(
                project,
                devices_rows=[
                    ("sw-keep", "eth", "198.51.100.11", "02:00:00:00:00:11", "ztp", "MT2401KEEP11"),
                    ("sw-replace", "eth", "198.51.100.12", "02:00:00:00:00:12", "ztp", "MT2401OLD012"),
                ],
                yaml_overrides={"sw-keep": yaml_keep, "sw-replace": yaml_rep_old},
                generated_at="2026-12-19T10:00:00+00:00",
            )

            # Set up active project pointers for live `--watch`
            (day0 / "activate-project").symlink_to("site-live")
            active_inventory = base / "ztp/config/isc-dhcp-server/02-devices_config.csv"
            active_inventory.parent.mkdir(parents=True)
            active_inventory.symlink_to(
                pointer_link_target("ztp/config/isc-dhcp-server/02-devices_config.csv", "02-devices_config.csv")
            )
            runtime_air = base / "ztp/config/isc-dhcp-server/p2p-air.json"
            runtime_air.symlink_to(
                pointer_link_target("ztp/config/isc-dhcp-server/p2p-air.json", "99-output-p2p/p2p-air.json")
            )
            status_link = base / "ztp/status"
            status_link.symlink_to(pointer_link_target("ztp/status", "99-output-ztp"))
            setup_manifest = base / "ztp/.setup_manifest"
            setup_manifest.write_text(
                f"# setup manifest — proj: {project.resolve()}\n{active_inventory}\n{status_link}\n",
                encoding="utf-8",
            )

            apache_log = base / "apache-access.log"
            dhcp_log = base / "dhcp-events.log"
            leases_file = base / "dhcpd.leases"
            leases_file.write_text("", encoding="utf-8")

            c61_unreg = _isc_hex_from_bytes(b"NVOS##QM9700##MT2401ROGUE77")
            dhcp_log.write_text(
                "2026-12-19T10:00:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=commit msg=5 "
                "mac=02:00:00:00:00:11 ip=198.51.100.11 known=1 vendor60_hex=63:75:6d:75:6c:75:73 lease_state=active\n"
                "2026-12-19T10:00:01+00:00 dhcpd DHCPACK on 198.51.100.11 to 02:00:00:00:00:11 via eth0\n"
                "2026-12-19T10:00:01+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=commit msg=5 "
                "mac=02:00:00:00:00:12 ip=198.51.100.12 known=1 vendor60_hex=63:75:6d:75:6c:75:73 lease_state=active\n"
                "2026-12-19T10:00:01+00:00 dhcpd DHCPACK on 198.51.100.12 to 02:00:00:00:00:12 via eth0\n"
                f"2026-12-19T10:00:02+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=commit msg=5 "
                f"mac=02:00:00:00:99:77 ip=198.51.100.177 known=0 client61_hex={c61_unreg} lease_state=active\n",
                encoding="utf-8",
            )
            apache_log.write_text(
                '198.51.100.11 - - [19/Dec/2026:10:00:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                '198.51.100.11 - - [19/Dec/2026:10:00:04 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000011.id HTTP/1.1" 200 256\n'
                '198.51.100.11 - - [19/Dec/2026:10:00:05 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000011.yaml HTTP/1.1" 200 1024\n'
                '198.51.100.12 - - [19/Dec/2026:10:00:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                '198.51.100.12 - - [19/Dec/2026:10:00:04 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000012.id HTTP/1.1" 200 256\n'
                '198.51.100.12 - - [19/Dec/2026:10:00:05 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000012.yaml HTTP/1.1" 200 1024\n',
                encoding="utf-8",
            )

            ssh_keep_round1 = _make_complete_ssh_stdout(
                hostname="sw-keep",
                eth0_mac="02:00:00:00:00:11",
                sn="MT2401KEEP11",
                yaml_text=yaml_keep,
                source_name="020000000011.yaml",
                boot_id="boot-keep-1",
            )
            ssh_keep_round2 = _make_complete_ssh_stdout(
                hostname="sw-keep",
                eth0_mac="02:00:00:00:00:11",
                sn="MT2401KEEP11",
                yaml_text=yaml_keep,
                source_name="020000000011.yaml",
                boot_id="boot-keep-2",
                boot_epoch=1766138880,
                log_prefix_ts="2026-12-19T10:08",
                applied_at="2026-12-19T10:08:07+00:00",
            )
            ssh_rep_old = _make_complete_ssh_stdout(
                hostname="sw-replace",
                eth0_mac="02:00:00:00:00:12",
                sn="MT2401OLD012",
                yaml_text=yaml_rep_old,
                source_name="020000000012.yaml",
                boot_id="boot-rep-old",
            )

            phase = {"cycle": 0}

            def fake_run_command(command, timeout=20, env=None):
                cmd_str = " ".join(str(x) for x in command)
                if "198.51.100.11" in cmd_str:
                    out = ssh_keep_round1 if phase["cycle"] == 1 else ssh_keep_round2
                    return {"returncode": 0, "stdout": out, "stderr": ""}
                if "198.51.100.12" in cmd_str and phase["cycle"] in {1, 2}:
                    return {"returncode": 0, "stdout": ssh_rep_old, "stderr": ""}
                return {"returncode": 255, "stdout": "", "stderr": "ssh: connect to host timed out"}

            def fake_collect_dhcp(since_minutes, fixture=None, *, runtime_backend=None):
                return self.monitor.read_tail(dhcp_log)

            captured_reports: list[dict[str, object]] = []
            rel2_holder: dict[str, object] = {}

            def on_sleep(_seconds):
                current_rep = json.loads((output_root / "latest/report.json").read_text(encoding="utf-8"))
                captured_reports.append(current_rep)
                if phase["cycle"] == 1:
                    # Cycle 2: `sw-keep` reboots into ZTP round 2 (`10:08:01Z`..`10:08:09Z`) and completes!
                    with apache_log.open("a", encoding="utf-8") as fh:
                        fh.write(
                            '198.51.100.11 - - [19/Dec/2026:10:08:03 +0000] "GET /ztp/ztp-bootstrap_oob.sh HTTP/1.1" 200 4096\n'
                            '198.51.100.11 - - [19/Dec/2026:10:08:05 +0000] "GET /ztp/config/cumulus/latest_yaml/020000000011.yaml HTTP/1.1" 200 1024\n'
                        )
                    with dhcp_log.open("a", encoding="utf-8") as fh:
                        fh.write(
                            "2026-12-19T10:08:01+00:00 dhcpd DHCPDISCOVER from 02:00:00:00:00:11 via eth0\n"
                            "2026-12-19T10:08:02+00:00 dhcpd ZTP_DHCP_EVENT_V1 event=commit msg=5 "
                            "mac=02:00:00:00:00:11 ip=198.51.100.11 known=1 vendor60_hex=63:75:6d:75:6c:75:73 lease_state=active\n"
                            "2026-12-19T10:08:02+00:00 dhcpd DHCPACK on 198.51.100.11 to 02:00:00:00:00:11 via eth0\n"
                        )
                    return
                if phase["cycle"] == 2:
                    # Hot-reload before Cycle 3!
                    # - `sw-keep` unchanged `(eth0_mac, sn)` and identical `yaml_keep` -> MUST preserve `ztp_round=2` & `success`!
                    # - `sw-replace` RMA replaced (`02:00:00:00:00:12` -> `02:00:00:00:00:92`, `MT2401OLD012` -> `MT2401NEW092`)!
                    # - `sw-added` newly added pure-SN switch (`MT2401ADD003`)!
                    (output_root / "device-replacements.json").write_text(
                        json.dumps({
                            "schema_version": 1,
                            "devices": {
                                "sw-replace": {
                                    "old_mac": "02:00:00:00:00:12",
                                    "old_sn": "MT2401OLD012",
                                    "new_mac": "02:00:00:00:00:92",
                                    "new_sn": "MT2401NEW092",
                                    "effective_at": "2026-12-19T10:15:00+00:00",
                                }
                            },
                        }) + "\n",
                        encoding="utf-8",
                    )
                    rel2_holder["doc"] = _write_release_bundle(
                        project,
                        devices_rows=[
                            ("sw-keep", "eth", "198.51.100.11", "02:00:00:00:00:11", "ztp", "MT2401KEEP11"),
                            ("sw-replace", "eth", "198.51.100.12", "02:00:00:00:00:92", "ztp", "MT2401NEW092"),
                            ("sw-added", "eth", "198.51.100.13", "", "ztp", "MT2401ADD003"),
                        ],
                        yaml_overrides={"sw-keep": yaml_keep, "sw-replace": yaml_rep_old},
                        generated_at="2026-12-19T10:15:00+00:00",
                    )
                    return
                raise KeyboardInterrupt

            orig_monitor_once = self.monitor.monitor_once

            def counting_monitor_once(m_args, m_proj):
                phase["cycle"] += 1
                return orig_monitor_once(m_args, m_proj)

            with mock.patch.multiple(
                self.monitor,
                HERE=day0,
                HTTP_ROOT=base,
                SETUP_MANIFEST=setup_manifest,
                ACTIVE_INVENTORY=active_inventory,
                ACTIVE_AIR_JSON=runtime_air,
                ZTP_STATUS_DIR=status_link,
                DEFAULT_APACHE_LOG=apache_log,
                DEFAULT_DHCP_LEASES=leases_file,
                collect_dhcp=fake_collect_dhcp,
                run_command=fake_run_command,
                service_state=mock.Mock(return_value={"active": "active", "enabled": "enabled", "error": ""}),
                controlled_sleep=on_sleep,
                log=mock.Mock(),
            ), mock.patch.object(self.monitor, "monitor_once", side_effect=counting_monitor_once), \
                    mock.patch.object(self.monitor.signal, "signal"):
                rc = self.monitor.main(["-p", str(project), "--watch", "5", "--scope", "prod"])

            # Stopped cleanly on KeyboardInterrupt after 3 live cycles without dying on hot-reload!
            self.assertEqual(130, rc)
            self.assertEqual(3, len(captured_reports))
            self.assertEqual(rel1["release_id"], captured_reports[1]["release_id"])
            self.assertEqual(rel2_holder["doc"]["release_id"], captured_reports[2]["release_id"])
            self.assertNotEqual(rel1["release_id"], captured_reports[2]["release_id"])

            rep2_by_h = {d["hostname"]: d for d in captured_reports[1]["devices"]}
            self.assertEqual(2, rep2_by_h["sw-keep"]["ztp_round"])
            self.assertEqual("success", rep2_by_h["sw-keep"]["overall"])
            self.assertEqual("success", rep2_by_h["sw-replace"]["overall"])

            rep3 = captured_reports[2]
            self.assertTrue(rep3["hot_reload"]["reloaded"])
            self.assertIn("sw-keep", rep3["hot_reload"]["unchanged_devices"])
            self.assertIn("sw-replace", rep3["hot_reload"]["identity_changed_devices"])
            self.assertIn("sw-added", rep3["hot_reload"]["added_devices"])

            rep3_by_h = {d["hostname"]: d for d in rep3["devices"] if not d.get("unbound_identity")}
            self.assertEqual({"sw-keep", "sw-replace", "sw-added"}, set(rep3_by_h))
            # Unchanged device preserved its completed status & `ztp_round == 2`!
            self.assertEqual(2, rep3_by_h["sw-keep"]["ztp_round"])
            self.assertEqual("success", rep3_by_h["sw-keep"]["overall"])
            self.assertEqual(100, rep3_by_h["sw-keep"]["progress"]["percent"])
            self.assertEqual("ssh_verified", rep3_by_h["sw-keep"]["timeline_latest_stage"])

            # RMA-replaced device reset to round 1 & NOT falsely marked complete by old hardware!
            self.assertEqual(1, rep3_by_h["sw-replace"]["ztp_round"])
            self.assertNotEqual("success", rep3_by_h["sw-replace"]["overall"])
            self.assertLess(rep3_by_h["sw-replace"]["progress"]["percent"], 100)
            self.assertEqual("waiting", rep3_by_h["sw-replace"]["timeline_latest_stage"])

            # Newly added pure-SN switch is actively monitored in round 1!
            self.assertEqual(1, rep3_by_h["sw-added"]["ztp_round"])
            self.assertEqual("MT2401ADD003", rep3_by_h["sw-added"]["sn"])

            # Unassociated queue & markdown rendering
            unassoc = rep3["unassociated_requests"]
            self.assertTrue(any(u["sn"] == "MT2401ROGUE77" and u["reason"] == "unregistered_sn" for u in unassoc))
            md_text = (output_root / "latest/report.md").read_text(encoding="utf-8")
            self.assertIn("MT2401ROGUE77", md_text)
            self.assertIn("unregistered_sn", md_text)

            # Now test `--json` one-shot output + `exec_trace` light session!
            offline_out = base / "offline-json-out"
            air_json = base / "p2p-air.json"
            air_json.write_text('{"schema_version": 1, "devices": []}\n', encoding="utf-8")
            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf), mock.patch.dict(
                os.environ, {"HTTP_TRACE": "light"}, clear=False
            ):
                import tools.exec_trace as exec_trace
                exec_trace.reset_trace_for_testing()
                try:
                    rc_json = self.monitor.main([
                        "-p", str(project),
                        "--offline", "--no-ssh",
                        "--apache-log", str(apache_log),
                        "--dhcp-log", str(dhcp_log),
                        "--dhcp-leases", str(leases_file),
                        "--air-json", str(air_json),
                        "--output-dir", str(offline_out),
                        "--scope", "prod",
                        "--json",
                    ])
                finally:
                    exec_trace.reset_trace_for_testing()
            self.assertEqual(0, rc_json)
            json_report = json.loads(stdout_buf.getvalue())
            self.assertEqual("site-live", json_report["project"])
            self.assertIn("unassociated_requests", json_report)
            self.assertIn("timeline", json_report)
            self.assertTrue(
                any(u["sn"] == "MT2401ROGUE77" for u in json_report["unassociated_requests"])
            )
            self.assertTrue((project / "99-output-trace/metrics-30d.jsonl").is_file())

    def test_hot_reload_config_digest_change_vs_identity_enrichment(self) -> None:
        """Verify `DYN-2` / `DYN-3` classification:
        - Same `(eth0_mac, sn)` + changed `target_config_sha256` -> `config_updated` (preserves `ztp_round`,
          refuses to copy stale `config_apply`/`complete` from the outdated YAML digest);
        - Same-switch Identity Enrichment (`SN_A` -> `MAC_A + SN_A` with same `target_config_sha256`) -> `unchanged`."""
        prev_enrich = {
            "hostname": "sw-enrich",
            "mac": "02:00:00:00:00:e1",
            "csv_mac": "",
            "sn": "MT2401ENRICH1",
            "csv_sn": "MT2401ENRICH1",
            "target_config_sha256": "a" * 64,
            "ztp_round": 2,
            "cycle_started_at": "2026-12-19T10:00:00+00:00",
            "stages": {
                n: self.monitor.stage("success", "ok", "2026-12-19T10:00:05+00:00", 2)
                for n in self.monitor.STAGE_NAMES
            },
        }
        cur_enrich = {
            "hostname": "sw-enrich",
            "type": "eth",
            "mac": "02:00:00:00:00:e1",
            "csv_mac": "02:00:00:00:00:e1",
            "sn": "MT2401ENRICH1",
            "csv_sn": "MT2401ENRICH1",
            "target_config_sha256": "a" * 64,
            "stages": {n: self.monitor.stage() for n in self.monitor.STAGE_NAMES},
            "issues": [],
            "events": [],
        }
        self.assertEqual("unchanged", self.monitor._classify_device_reload_change(cur_enrich, prev_enrich))

        cur_cfg_drift = {
            "hostname": "sw-enrich",
            "type": "eth",
            "mac": "02:00:00:00:00:e1",
            "csv_mac": "02:00:00:00:00:e1",
            "sn": "MT2401ENRICH1",
            "csv_sn": "MT2401ENRICH1",
            "target_config_sha256": "b" * 64,
            "stages": {n: self.monitor.stage() for n in self.monitor.STAGE_NAMES},
            "issues": [],
            "events": [],
        }
        self.assertEqual("config_updated", self.monitor._classify_device_reload_change(cur_cfg_drift, prev_enrich))

        prev_report = {
            "generated_at": "2026-12-19T10:01:00+00:00",
            "devices": [prev_enrich],
        }
        self.monitor.assign_ztp_rounds([cur_cfg_drift], prev_report, {})
        self.monitor.assign_stage_success_indices([cur_cfg_drift], prev_report)
        self.assertEqual(2, cur_cfg_drift["ztp_round"])
        self.assertEqual("pending", cur_cfg_drift["stages"]["config_apply"]["status"])
        self.assertEqual(0, cur_cfg_drift["stages"]["config_apply"]["success_index"])
        self.assertEqual("pending", cur_cfg_drift["stages"]["complete"]["status"])
        self.assertEqual(0, cur_cfg_drift["stages"]["complete"]["success_index"])

    def test_evo_012_fail_open_and_help_zero_side_effect(self) -> None:
        """Verify `--help` creates zero trace artifacts and `12-ztp-monitor.py` / `ztp_event_timeline.py`
        fail open cleanly when `tools.exec_trace` is unavailable (`EVO-012`)."""
        with tempfile.TemporaryDirectory(prefix="v3123-evo012-") as tmp:
            trace_dir = Path(tmp) / "must-not-exist-trace"
            env = {
                **os.environ,
                "HTTP_TRACE": "verbose",
                "HTTP_TRACE_NO_PROJECT_DIR": str(trace_dir),
            }
            for rel in ("DAY0-Prepare/12-ztp-monitor.py", "ztp/tools/ztp_event_timeline.py"):
                proc = subprocess.run(
                    [sys.executable, "-B", str(ROOT / rel), "--help"],
                    env=env, capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(0, proc.returncode, proc.stderr)
                self.assertFalse(trace_dir.exists(), f"--help created trace_dir for {rel}")

            # Simulate missing `tools.exec_trace` -> `_install_exec_trace_lazy` must fail open without raising!
            with mock.patch("importlib.import_module", side_effect=ModuleNotFoundError("No module named 'tools.exec_trace'")):
                self.monitor._install_exec_trace_lazy(["12-ztp-monitor.py", "--scope", "prod"])
                self.timeline._install_exec_trace_lazy(["ztp_event_timeline.py", "--json"])

    def test_timeline_devices_range_selector_and_apache_url_credential_redaction(self) -> None:
        """Verify `--devices sw[01-02]` range selection via `hostname_ranges` and Apache URL token redaction."""
        with tempfile.TemporaryDirectory(prefix="v3123-sel-redact-") as tmp:
            base = Path(tmp)
            project = base / "site-sel"
            _write_release_bundle(
                project,
                devices_rows=[
                    ("sw01", "eth", "198.51.100.11", "02:00:00:00:01:01", "ztp", "MT2401SEL001"),
                    ("sw02", "eth", "198.51.100.12", "02:00:00:00:01:02", "ztp", "MT2401SEL002"),
                    ("sw03", "eth", "198.51.100.13", "02:00:00:00:01:03", "ztp", "MT2401SEL003"),
                ],
            )
            apache_log = base / "access.log"
            apache_log.write_text(
                '198.51.100.11 - - [19/Dec/2026:12:00:01 +0000] '
                '"GET /ztp/ztp-bootstrap_oob.sh?token=superSecretQueryToken99 HTTP/1.1" 200 4096\n',
                encoding="utf-8",
            )
            res = self.timeline.sync_timeline_index(
                project_dir=project,
                apache_log_path=apache_log,
                devices_selector="sw[01-02]",
                persist=False,
            )
            self.assertEqual({"sw01", "sw02"}, set(res["devices"]))
            detail = res["devices"]["sw01"]["events"][0]["detail"]
            self.assertNotIn("superSecretQueryToken99", detail)
            self.assertIn("<redacted:secret>", detail)


if __name__ == "__main__":
    unittest.main()
