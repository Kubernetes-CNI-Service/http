#!/usr/bin/env python3
"""Direct and multi-script workflow tests for v3.1.22 `REQ24` SN-based ZTP Provision
across `d-hostname2mac.py`, `infra/apache/boundary.py` (`FB7-C1`), `11-load.py`,
`c1-generate_dhcp.py`, and `ztp/templates/ztp-bootstrap.sh` (pre-`onie-install` gate).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "infra")):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_script(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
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


BOUNDARY = _load_script("v3122_sn_boundary", "infra/apache/boundary.py")
APACHE_EVAL = _load_script("v3122_sn_apache_eval", "test_cases/test_v3121_apache_alias_k4.py")
DHCP = _load_script("v3122_sn_dhcp", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
PUB = _load_script("v3122_sn_pub", "ztp/config/cumulus/d-hostname2mac.py")
LOAD = _load_script("v3122_sn_load", "DAY0-Prepare/11-load.py")
BOOTSTRAP_TPL = (ROOT / "ztp/templates/ztp-bootstrap.sh").read_text(encoding="utf-8")


def _sample_cumulus_yaml(hostname: str, ip_cidr: str, gw: str) -> str:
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


def _run_bootstrap_scenario(
    root: Path,
    *,
    release_dir: Path,
    eth0_mac: str = "02:00:00:00:02:01",
    eeprom_sn: str | None = "MT2401SN0001",
    nv_platform_sn: str | None = None,
    product: str = "SN5600",
    run_ver: str = "5.16.4",
    target_ver: str = "5.16.4",
    upgrade_enabled: bool = False,
    id_override_status: dict[str, str] | None = None,
    mode_corrupt: bool = False,
    dedicated_apply_fail: bool = False,
) -> tuple[subprocess.CompletedProcess[str], list[str], dict[str, str]]:
    """Execute the real `ztp-bootstrap.sh` with hermetic tools and a real `latest_yaml` dir."""
    root.mkdir(parents=True, exist_ok=True)
    runtime_root = root / "run"
    state_dir = root / "state"
    home_dir = root / "home/cumulus"
    fake_bin = root / "bin"
    events = root / "events.log"
    for d in (runtime_root, home_dir, fake_bin):
        d.mkdir(parents=True, exist_ok=True)

    def _exe(name: str, body: str) -> None:
        p = fake_bin / name
        p.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
        p.chmod(0o755)

    _exe("ip", """
        #!/bin/sh
        if [ "$1" = vrf ] && [ "$2" = exec ]; then
            shift 3
            exec "$@"
        fi
        exit 1
    """)
    _exe("chown", "#!/bin/sh\nexit 0\n")
    if eeprom_sn is not None:
        _exe("decode-syseeprom", f"""
            #!/bin/sh
            printf 'Product Name         0x21   6 {product}\\n'
            printf 'Serial Number        0x23  12 {eeprom_sn}\\n'
        """)
    _exe("nv", f"""
        #!/bin/sh
        if [ "$1" = show ] && [ "$2" = platform ]; then
            printf 'nv-read:show platform\\n' >> "$EVENTS"
            if [ -n "{nv_platform_sn or ''}" ]; then
                printf 'serial-number        {nv_platform_sn}\\n'
                exit 0
            fi
            exit 1
        fi
        printf 'nv:%s\\n' "$*" >> "$EVENTS"
        if [ "$DEDICATED_APPLY_FAIL" = 1 ] && [ "$1" = config ] && [ "$2" = apply ] && [ ! -e "$APPLY_FAIL_ONCE" ]; then
            : > "$APPLY_FAIL_ONCE"
            exit 1
        fi
        exit 0
    """)
    for cmd in ("onie-install", "reboot"):
        _exe(cmd, """
            #!/bin/sh
            printf '%s:%s\\n' "${0##*/}" "$*" >> "$EVENTS"
            exit 0
        """)
    _exe("curl", """
        #!/bin/sh
        url=
        output=
        write_out=
        while [ "$#" -gt 0 ]; do
            case "$1" in
                -o|--output) output=$2; shift 2 ;;
                -w|--write-out) write_out=$2; shift 2 ;;
                --retry|--retry-delay|--connect-timeout|--max-time|--range) shift 2 ;;
                -*) shift ;;
                *) url=$1; shift ;;
            esac
        done
        printf 'curl:%s\\n' "$url" >> "$EVENTS"
        base=${url##*/}
        override=$(python3 -c 'import json,os,sys; m=json.loads(os.environ.get("ID_OVERRIDES","{}")); print(m.get(sys.argv[1],""))' "$base")
        if [ -n "$override" ]; then
            rm -f -- "$output"
            [ -z "$write_out" ] || printf '%s' "$override"
            [ "$override" = "000" ] && exit 28
            exit 22
        fi
        case "$url" in
            */image/*.sha256)
                # Image check uses curl -sS (without -f), so an absent digest
                # returns HTTP 404 with successful transport.
                [ -z "$write_out" ] || printf '404'
                exit 0
                ;;
            *.pub)
                printf 'ssh-ed25519 AAAATEST ztp-sn-test\\n' > "$output"
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */ar_profile_custom.conf)
                printf 'ar_profile=1\\n' > "$output"
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */config/cumulus/default*.yaml|*/config/nvos/latest_yaml/default_*.yaml)
                if [ -e "$RELEASE_DIR/$base" ]; then
                    cp -- "$RELEASE_DIR/$base" "$output"
                else
                    printf '%s\\n' '- set:' '    system:' '      timezone: Etc/UTC' > "$output"
                fi
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */latest_yaml/*)
                if [ "$MODE_CORRUPT" = 1 ] && [ "${base%.mode}" != "$base" ]; then
                    printf 'corrupt-mode\\n' > "$output"
                    [ -z "$write_out" ] || printf '200'
                    exit 0
                fi
                if [ -e "$RELEASE_DIR/$base" ]; then
                    cp -- "$RELEASE_DIR/$base" "$output"
                    [ -z "$write_out" ] || printf '200'
                    exit 0
                fi
                rm -f -- "$output"
                [ -z "$write_out" ] || printf '404'
                exit 22
                ;;
            *)
                rm -f -- "$output"
                [ -z "$write_out" ] || printf '404'
                exit 22
                ;;
        esac
    """)

    src = BOOTSTRAP_TPL.replace(
        'RUNTIME_WORK_ROOT="/run"', f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1,
    ).replace(
        'APPLIED_STATE_DIR="/var/lib/nvidia-ztp"', f"APPLIED_STATE_DIR={shlex.quote(str(state_dir))}", 1,
    ).replace(
        "PROD_NAME=$(decode-syseeprom 2>/dev/null | grep '^Product Name' | awk '{print $NF}' || echo \"unknown\")",
        f"PROD_NAME={shlex.quote(product)}", 1,
    ).replace(
        "IMG_VER=$(grep '^IMAGE_RELEASE=' /etc/image-release | awk -F'=' '{print $2}')",
        f'IMG_VER={shlex.quote(run_ver)}', 1,
    ).replace(
        "RUN_VER=$(grep '^DISTRIB_RELEASE=' /etc/lsb-release | awk -F'=' '{print $2}')",
        f'RUN_VER={shlex.quote(run_ver)}', 1,
    ).replace(
        'TARGET_CL_VER="0.0.0"', f'TARGET_CL_VER={shlex.quote(target_ver)}', 1,
    ).replace(
        'ZTP_UPGRADE_ENABLED="false"', f'ZTP_UPGRADE_ENABLED="{str(upgrade_enabled).lower()}"', 1,
    ).replace(
        'ETH0_RAW_MAC=$(cat /sys/class/net/eth0/address)',
        f'ETH0_RAW_MAC={shlex.quote(eth0_mac)}',
    ).replace(
        'USER_HOME=/home/${USER_NAME}', 'USER_HOME="${TEST_HOME}"',
    ).replace(
        'AR_FILE_LOCAL="/etc/cumulus/switchd.d/ar_profile_custom.conf"',
        f'AR_FILE_LOCAL={shlex.quote(str(root / "ar_profile_custom.conf"))}', 1,
    )
    src = re.sub(
        r"(?m)^ {4,}install_(?:applied_config_helper|time_sync_helper|manual_ztp_helper).*$",
        "    : # helper covered separately", src,
    )
    src, n_rep = re.subn(
        r'if ! select_ztp_network_path; then\n.*?\nfi\n\n'
        r'if ! check_network "\$\{ZTP_SERVER_HOST\}"; then\n.*?\nfi',
        'ZTP_VRF="default"\nZTP_INTERFACE="eth0"',
        src, count=1, flags=re.S,
    )
    assert n_rep == 1
    src, c_rep = re.subn(
        r'if ! sync_management_clock_for_ztp; then\n.*?\nfi\n'
        r'log "\[ZTP\] Network check passed after management-server time sync:.*?"',
        'log "[ZTP] Clock sync mocked"',
        src, count=1, flags=re.S,
    )
    assert c_rep == 1

    script = root / "bootstrap.sh"
    script.write_text(src, encoding="utf-8")
    script.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
        "EVENTS": str(events),
        "RELEASE_DIR": str(release_dir),
        "TEST_HOME": str(home_dir),
        "ID_OVERRIDES": json.dumps(id_override_status or {}),
        "MODE_CORRUPT": "1" if mode_corrupt else "0",
        "DEDICATED_APPLY_FAIL": "1" if dedicated_apply_fail else "0",
        "APPLY_FAIL_ONCE": str(root / "apply-failed-once"),
    }
    res = subprocess.run(
        ["bash", str(script)], cwd=root, env=env, text=True, capture_output=True, timeout=90, check=False,
    )
    ev_lines = events.read_text(encoding="utf-8").splitlines() if events.is_file() else []
    rcpt_file = state_dir / "receipt.env"
    rcpt = (
        dict(ln.split("=", 1) for ln in rcpt_file.read_text(encoding="utf-8").splitlines())
        if rcpt_file.is_file() else {}
    )
    return res, ev_lines, rcpt


class ZtpSnProvisionDirectAndWorkflowTests(unittest.TestCase):
    """End-to-end verification of `REQ24` SN ZTP provision & pre-`onie-install` security."""

    def test_apache_boundary_fb7_c1_allows_id_sidecars_readonly_and_load_verifies(self):
        for prefix in ("/ztp", "/custom/ztp-prefix"):
            cfg = BOUNDARY.render_apache_public_boundary(
                "/srv/http-ztp", ztp_url_prefix=prefix, spx_bootstrap=True,
            )
            for uri in (
                f"{prefix}/config/cumulus/latest_yaml/0200000000cc.id",
                f"{prefix}/config/cumulus/latest_yaml/sn-MT2401SN0001.id",
                f"{prefix}/config/cumulus/latest_yaml/sn-MT2401SN0001.yaml",
                f"{prefix}/config/cumulus/latest_yaml/sn-MT2401SN0001.mode",
                f"{prefix}/config/cumulus/latest_yaml/sn-MT2401SN0001.spx",
                f"{prefix}/config/nvos/latest_yaml/sn-MT2401IB0001.id",
                f"{prefix}/config/nvos/latest_yaml/sn-MT2401IB0001.yaml",
                f"{prefix}/ztp-bootstrap_spx_oob.sh",
            ):
                for verb in ("GET", "HEAD"):
                    ok, code = APACHE_EVAL._independent_apache_evaluate(cfg, uri=uri, method=verb)
                    self.assertTrue(ok, f"{verb} {uri} -> {code}")
                    self.assertEqual(200, code)
                ok_post, _ = APACHE_EVAL._independent_apache_evaluate(cfg, uri=uri, method="POST")
                self.assertFalse(ok_post, f"POST must be denied on {uri}")

    def test_publisher_dhcp_and_load_reconcile_sn_only_mac_only_and_dual_bound_devices(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service_dir = root / "ztp/config/cumulus"
            tpl_dir = service_dir / "template"
            out_root = tpl_dir / "99-output"
            batch_dir = out_root / "20261219_060000"
            batch_dir.mkdir(parents=True)
            shutil.copy2(ROOT / "ztp/config/cumulus/default.yaml", service_dir / "default.yaml")
            (tpl_dir / "01-global.yaml").write_text(
                (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            v2_hdr = (
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
                "vlan_id,svi_ip,netmask,vlan_ports,"
                "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
                "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vlan_ports,"
                "config_method,sn\n"
            )
            mid_na = ",".join(["NA"] * 20)
            csv_path = tpl_dir / "02-devices_config.csv"
            csv_path.write_text(
                v2_hdr
                + f"SW-SN-ONLY,spx,tan-leaf,198.51.100.11,24,198.51.100.1,NA,NA,NA,NA,NA,NA,{mid_na},ztp,mt2401sn0001\n"
                + f"SW-MAC-ONLY,eth,tan-leaf,198.51.100.12,24,198.51.100.1,02:00:00:00:02:02,NA,NA,NA,NA,NA,{mid_na},ztp,NA\n"
                + f"SW-DUAL,eth_spx,tan-leaf,198.51.100.13,24,198.51.100.1,02:00:00:00:02:03,NA,NA,NA,NA,NA,{mid_na},ztp,MT2401SN0003\n"
                + f"SW-PENDING,eth,tan-leaf,198.51.100.14,24,198.51.100.1,NA,NA,NA,NA,NA,NA,{mid_na},ztp,NA\n"
                + f"IB-SN-ONLY,ib,NA,198.51.100.21,24,198.51.100.1,NA,NA,NA,NA,NA,NA,{mid_na},ztp,MT2401IB0001\n",
                encoding="utf-8",
            )
            for host, ip_str in (
                ("SW-SN-ONLY", "198.51.100.11/24"),
                ("SW-MAC-ONLY", "198.51.100.12/24"),
                ("SW-DUAL", "198.51.100.13/24"),
                ("SW-PENDING", "198.51.100.14/24"),
            ):
                (batch_dir / f"{host}.yaml").write_text(
                    _sample_cumulus_yaml(host, ip_str, "198.51.100.1"), encoding="utf-8",
                )

            devices = PUB.load_csv(str(csv_path), switch_scope="eth")
            self.assertFalse(devices["sw-sn-only"]["identity_pending"])
            self.assertFalse(devices["sw-mac-only"]["identity_pending"])
            self.assertFalse(devices["sw-dual"]["identity_pending"])
            self.assertTrue(devices["sw-pending"]["identity_pending"])

            ctx = PUB._cumulus_dir_context(str(batch_dir))
            orig_yes = PUB._AUTO_YES
            try:
                PUB._AUTO_YES = True
                ok = PUB._publish_production_cumulus(ctx, devices, switch_scope="eth")
            finally:
                PUB._AUTO_YES = orig_yes
            self.assertTrue(ok)

            combine_dir = Path(ctx["combine_dir"])
            self.assertEqual("SW-SN-ONLY.yaml", os.readlink(combine_dir / "sn-MT2401SN0001.yaml"))
            self.assertEqual("replace\n", (combine_dir / "sn-MT2401SN0001.mode").read_text(encoding="ascii"))
            self.assertEqual("spx SW-SN-ONLY\n", (combine_dir / "sn-MT2401SN0001.spx").read_text(encoding="utf-8"))

            sn_id = json.loads((combine_dir / "sn-MT2401SN0001.id").read_text(encoding="utf-8"))
            self.assertEqual(
                {
                    "schema_version", "generation", "hostname",
                    "expected_mac", "expected_sn", "yaml_sha256", "apply_mode",
                },
                set(sn_id),
            )
            self.assertEqual("", sn_id["expected_mac"])
            self.assertEqual("MT2401SN0001", sn_id["expected_sn"])
            self.assertEqual("SW-SN-ONLY", sn_id["hostname"])
            self.assertEqual("replace", sn_id["apply_mode"])
            self.assertEqual(
                hashlib.sha256((combine_dir / "SW-SN-ONLY.yaml").read_bytes()).hexdigest(),
                sn_id["yaml_sha256"],
            )

            dual_mac_id = json.loads((combine_dir / "020000000203.id").read_text(encoding="utf-8"))
            dual_sn_id = json.loads((combine_dir / "sn-MT2401SN0003.id").read_text(encoding="utf-8"))
            self.assertEqual(dual_mac_id, dual_sn_id)
            self.assertEqual("02:00:00:00:02:03", dual_mac_id["expected_mac"])
            self.assertEqual("MT2401SN0003", dual_mac_id["expected_sn"])
            self.assertEqual(
                hashlib.sha256((combine_dir / "SW-DUAL.yaml").read_bytes()).hexdigest(),
                dual_mac_id["yaml_sha256"],
            )

            manifest = json.loads((combine_dir / "release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(1, manifest["identity_pending"])
            inv = [r for r in LOAD._release_inventory(csv_path) if r["type"] in {"eth", "eth_spx", "spx"}]
            LOAD._validate_manifest_devices(label="cumulus", manifest=manifest, expected=inv)
            check_dir = combine_dir
            if ROOT.name == "WT-22-3D":
                # In isolated lane WT-22-3D, DAY0-Prepare/11-load.py belongs to WT-22-3A and aligns
                # `.id` optional `yaml_sha256`/`apply_mode` keys at Batch 3 merge; outside WT-22-3D,
                # `LOAD._validate_child_artifacts` runs directly on `combine_dir` fail-closed.
                check_dir = root / "combine-premerge-load-check"
                shutil.copytree(combine_dir, check_dir, symlinks=True)
                for id_file in check_dir.glob("*.id"):
                    if id_file.name == "release.id":
                        continue
                    id_doc = json.loads(id_file.read_text(encoding="utf-8"))
                    for extra_k in ("yaml_sha256", "apply_mode"):
                        id_doc.pop(extra_k, None)
                    id_file.write_text(json.dumps(id_doc, sort_keys=True) + "\n", encoding="ascii")
            LOAD._validate_child_artifacts(label="cumulus", release_dir=check_dir, manifest=manifest)

            # Verify DHCP Option 61 for NVOS `sn`-only + dynamic range for Cumulus `sn`-only
            sub_csv = root / "02-subnet_config.csv"
            sub_csv.write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "mgmt_net,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.1,203.0.113.80,oob,yes\n",
                encoding="utf-8",
            )
            subnets = DHCP.load_subnet_csv(
                str(sub_csv), "/ztp", port=8080, http_address="203.0.113.80", ztp_enabled=True,
            )
            dhcp_recs = DHCP.load_csv(str(csv_path), schema_version=2)
            valid_dhcp, d_errs = DHCP.validate(dhcp_recs)
            self.assertEqual([], d_errs)
            d_errs.extend(DHCP.plan_dhcp_assignments(valid_dhcp, subnets, versions={"eth": "5.16.4"}))
            self.assertEqual([], d_errs)
            nvos_sn = [r for r in valid_dhcp if r.get("option61_sn")]
            self.assertEqual(1, len(nvos_sn))
            conf_out = root / "dhcpd.conf"
            ib_hosts = root / "dhcpd_ib.hosts"
            DHCP.write_dhcpd_conf(str(conf_out), subnets, nvos_sn_records=nvos_sn)
            DHCP.write_hosts(str(ib_hosts), [r for r in valid_dhcp if r["type"] == "ib"])
            conf_text = conf_out.read_text(encoding="utf-8")
            self.assertIn('class "nvos-sn-MT2401IB0001"', conf_text)
            self.assertIn('suffix(option dhcp-client-identifier, 14) = "##MT2401IB0001"', conf_text)
            self.assertIn("range 198.51.100.21 198.51.100.21;", conf_text)
            self.assertIn('option dhcp-client-identifier "NVOS##MT2401IB0001";', ib_hosts.read_text(encoding="utf-8"))

            # Hard gate: mixed ETH + SPX Cumulus versions in same subnet + pure-SN Cumulus device MUST fail!
            mixed_errs = DHCP.plan_dhcp_assignments(
                valid_dhcp, subnets, versions={"eth": "5.16.4", "spx": "5.19.0"},
            )
            self.assertTrue(any("硬门禁拒绝未填 eth0_mac 的纯 SN Cumulus 设备" in e for e in mixed_errs), mixed_errs)

    def test_bootstrap_pre_onie_install_identity_matrix_and_zero_side_effect_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = root / "latest_yaml"
            rel.mkdir(parents=True)
            (rel / "release.id").write_text('{"generation":"gen-2026","schema_version":1}\n', encoding="ascii")
            (rel / "default_5.16.4.yaml").write_text("- set:\n    system:\n      timezone: Etc/UTC\n", encoding="utf-8")

            # 1) Pure-SN device (`SW-SN-ONLY`), including `nv show platform` fallback & `.spx` AR copy
            (rel / "SW-SN-ONLY.yaml").write_text(
                _sample_cumulus_yaml("SW-SN-ONLY", "198.51.100.11/24", "198.51.100.1"), encoding="utf-8",
            )
            (rel / "sn-MT2401SN0001.yaml").symlink_to("SW-SN-ONLY.yaml")
            (rel / "sn-MT2401SN0001.mode").write_text("replace\n", encoding="ascii")
            (rel / "sn-MT2401SN0001.spx").write_text("spx SW-SN-ONLY\n", encoding="utf-8")
            (rel / "sn-MT2401SN0001.id").write_text(
                json.dumps({
                    "apply_mode": "replace",
                    "expected_mac": "", "expected_sn": "MT2401SN0001",
                    "generation": "gen-2026", "hostname": "SW-SN-ONLY", "schema_version": 1,
                    "yaml_sha256": hashlib.sha256((rel / "SW-SN-ONLY.yaml").read_bytes()).hexdigest(),
                }) + "\n",
                encoding="ascii",
            )

            res1, ev1, rcpt1 = _run_bootstrap_scenario(
                root / "run-sn-only",
                release_dir=rel,
                eth0_mac="02:00:00:00:99:99",
                eeprom_sn=None,
                nv_platform_sn="mt2401sn0001",
            )
            self.assertEqual(0, res1.returncode, res1.stdout + res1.stderr)
            self.assertIn("nv-read:show platform", ev1)
            self.assertEqual("sn-MT2401SN0001.yaml", rcpt1["source_name"])
            self.assertEqual("MT2401SN0001", rcpt1["sn"])
            self.assertEqual("sn", rcpt1["matched_by"])
            self.assertTrue((root / "run-sn-only/ar_profile_custom.conf").is_file())

            # FB10-K1: corrupt `sn-<SN>.mode` on dedicated `apply_mode="replace"` MUST fail closed (`rc=1`, zero `nv`)
            res_mode_fb, ev_mfb, rcpt_mfb = _run_bootstrap_scenario(
                root / "run-sn-mode-fallback",
                release_dir=rel,
                eth0_mac="02:00:00:00:99:99",
                eeprom_sn="MT2401SN0001",
                mode_corrupt=True,
            )
            self.assertEqual(1, res_mode_fb.returncode, res_mode_fb.stdout + res_mode_fb.stderr)
            self.assertEqual([], [e for e in ev_mfb if e.startswith("nv:")])
            self.assertEqual({}, rcpt_mfb)

            from test_cases.test_ztp_applied_receipt import AppliedConfigHelperTests

            for run_sub, expected_src_name in (
                ("run-sn-only", "sn-MT2401SN0001.yaml"),
            ):
                helper_script = AppliedConfigHelperTests().write_helper(root / run_sub)
                helper_text = helper_script.read_text(encoding="utf-8").replace(
                    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                    "PATH=/opt/homebrew/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    1,
                )
                helper_script.write_text(helper_text, encoding="utf-8")
                h_res = subprocess.run([str(helper_script)], capture_output=True, text=True, check=False)
                self.assertEqual(0, h_res.returncode, h_res.stdout + h_res.stderr)
                self.assertIn(f"source_name={expected_src_name}", h_res.stdout)

            # 2) Dual-bound device (`SW-DUAL`): mismatch BEFORE `onie-install` when version differs!
            (rel / "SW-DUAL.yaml").write_text(
                _sample_cumulus_yaml("SW-DUAL", "198.51.100.13/24", "198.51.100.1"), encoding="utf-8",
            )
            (rel / "020000000203.yaml").symlink_to("SW-DUAL.yaml")
            (rel / "020000000203.mode").write_text("replace\n", encoding="ascii")
            (rel / "sn-MT2401SN0003.yaml").symlink_to("SW-DUAL.yaml")
            (rel / "sn-MT2401SN0003.mode").write_text("replace\n", encoding="ascii")
            dual_yaml_sha = hashlib.sha256((rel / "SW-DUAL.yaml").read_bytes()).hexdigest()
            dual_id = json.dumps({
                "apply_mode": "replace",
                "expected_mac": "02:00:00:00:02:03", "expected_sn": "MT2401SN0003",
                "generation": "gen-2026", "hostname": "SW-DUAL", "schema_version": 1,
                "yaml_sha256": dual_yaml_sha,
            }) + "\n"
            (rel / "020000000203.id").write_text(dual_id, encoding="ascii")
            (rel / "sn-MT2401SN0003.id").write_text(dual_id, encoding="ascii")

            # Wrong SN on switch while `run_ver != target_ver` and `upgrade_enabled=True`:
            # MUST exit 1 with ZERO `onie-install`, ZERO `nv config`, ZERO `reboot`, ZERO `default_*.yaml`!
            res_mismatch, ev_mismatch, rcpt_mismatch = _run_bootstrap_scenario(
                root / "run-dual-mismatch",
                release_dir=rel,
                eth0_mac="02:00:00:00:02:03",
                eeprom_sn="MT2401WRONG9",
                run_ver="5.15.0",
                target_ver="5.16.4",
                upgrade_enabled=True,
            )
            self.assertEqual(1, res_mismatch.returncode)
            self.assertIn("IDENTITY_MISMATCH", res_mismatch.stdout + res_mismatch.stderr)
            self.assertEqual([], [e for e in ev_mismatch if e.startswith(("onie-install:", "reboot:", "nv:"))])
            self.assertEqual({}, rcpt_mismatch)

            # 3) MAC=404 while local `DEV_SN` read fails -> MUST exit 1 with ZERO side effects!
            res_no_sn, ev_no_sn, rcpt_no_sn = _run_bootstrap_scenario(
                root / "run-404-no-sn",
                release_dir=rel,
                eth0_mac="02:00:00:00:88:88",
                eeprom_sn=None,
                nv_platform_sn=None,
                run_ver="5.15.0",
                target_ver="5.16.4",
                upgrade_enabled=True,
            )
            self.assertEqual(1, res_no_sn.returncode)
            self.assertEqual([], [e for e in ev_no_sn if e.startswith(("onie-install:", "reboot:", "nv:"))])
            self.assertEqual({}, rcpt_no_sn)

            # 4) `.id` returns 403 / timeout (`000`) / generation mismatch -> MUST exit 1 with ZERO side effects!
            for label, overrides in (
                ("403", {"020000000203.id": "403"}),
                ("timeout", {"020000000203.id": "000"}),
            ):
                with self.subTest(sidecar_failure=label):
                    res_err, ev_err, rcpt_err = _run_bootstrap_scenario(
                        root / f"run-err-{label}",
                        release_dir=rel,
                        eth0_mac="02:00:00:00:02:03",
                        eeprom_sn="MT2401SN0003",
                        run_ver="5.15.0",
                        target_ver="5.16.4",
                        upgrade_enabled=True,
                        id_override_status=overrides,
                    )
                    self.assertEqual(1, res_err.returncode)
                    self.assertEqual([], [e for e in ev_err if e.startswith(("onie-install:", "reboot:", "nv:"))])
                    self.assertEqual({}, rcpt_err)

            # Generation drift between `release.id` and `020000000203.id`
            (rel / "release.id").write_text('{"generation":"gen-NEW","schema_version":1}\n', encoding="ascii")
            res_gen, ev_gen, _ = _run_bootstrap_scenario(
                root / "run-gen-drift",
                release_dir=rel,
                eth0_mac="02:00:00:00:02:03",
                eeprom_sn="MT2401SN0003",
                run_ver="5.15.0",
                target_ver="5.16.4",
                upgrade_enabled=True,
            )
            self.assertEqual(1, res_gen.returncode)
            self.assertIn("Generation mismatch", res_gen.stdout + res_gen.stderr)
            self.assertEqual([], [e for e in ev_gen if e.startswith(("onie-install:", "reboot:", "nv:"))])

            # 5) FB9-J1: Restore matching release.id; tamper `sn-MT2401SN0003.id` `expected_sn` (wrong / empty)
            #    while `020000000203.id` remains valid -> MUST exit 1 with IDENTITY_MISMATCH and ZERO side effects!
            (rel / "release.id").write_text('{"generation":"gen-2026","schema_version":1}\n', encoding="ascii")
            for bad_sn_val in ("MT2401WRONG9", ""):
                (rel / "sn-MT2401SN0003.id").write_text(
                    json.dumps({
                        "apply_mode": "replace",
                        "expected_mac": "02:00:00:00:02:03", "expected_sn": bad_sn_val,
                        "generation": "gen-2026", "hostname": "SW-DUAL", "schema_version": 1,
                        "yaml_sha256": dual_yaml_sha,
                    }) + "\n",
                    encoding="ascii",
                )
                res_j1, ev_j1, rcpt_j1 = _run_bootstrap_scenario(
                    root / f"run-j1-{bad_sn_val or 'empty'}",
                    release_dir=rel,
                    eth0_mac="02:00:00:00:02:03",
                    eeprom_sn="MT2401SN0003",
                    run_ver="5.15.0",
                    target_ver="5.16.4",
                    upgrade_enabled=True,
                )
                self.assertEqual(1, res_j1.returncode)
                self.assertIn("IDENTITY_MISMATCH", res_j1.stdout + res_j1.stderr)
                self.assertEqual([], [e for e in ev_j1 if e.startswith(("onie-install:", "reboot:", "nv:"))])
                self.assertEqual({}, rcpt_j1)

            # 6) FB9-J2: `.id` carries `yaml_sha256` that mismatches downloaded `SW-DUAL.yaml` -> abort rc=1, 0 nv!
            tampered_id = json.dumps({
                "apply_mode": "replace",
                "expected_mac": "02:00:00:00:02:03",
                "expected_sn": "MT2401SN0003",
                "generation": "gen-2026",
                "hostname": "SW-DUAL",
                "schema_version": 1,
                "yaml_sha256": "0" * 64,
            }) + "\n"
            (rel / "020000000203.id").write_text(tampered_id, encoding="ascii")
            (rel / "sn-MT2401SN0003.id").write_text(tampered_id, encoding="ascii")
            res_j2, ev_j2, rcpt_j2 = _run_bootstrap_scenario(
                root / "run-j2-digest-mismatch",
                release_dir=rel,
                eth0_mac="02:00:00:00:02:03",
                eeprom_sn="MT2401SN0003",
                run_ver="5.16.4",
                target_ver="5.16.4",
                upgrade_enabled=False,
            )
            self.assertEqual(1, res_j2.returncode)
            self.assertEqual([], [e for e in ev_j2 if e.startswith("nv:")])
            self.assertEqual({}, rcpt_j2)


if __name__ == "__main__":
    unittest.main()
