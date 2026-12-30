#!/usr/bin/env python3
"""Regression and workflow tests for v3.1.22 Batch 3 `WT-22-3D` (`FB8 + FB9` review hardening).

Covers:
1. `FB9-J1`: Dual-identity SN sidecar `expected_sn` / `expected_mac` cross-verification in
   `ztp-bootstrap.sh` before `onie-install`, plus `-v`/`--verbose` retirement on `d-hostname2mac.py`;
2. `FB9-J2`: Precheck-to-apply generation (`release.id`) and payload digest (`yaml_sha256` / `apply_mode`)
   binding across Cumulus and NVOS dedicated config download paths (RMA swap, ABA digest tamper,
   and benign concurrent `11-load` generation refresh);
3. `FB9-J3`: `tools/hotfix.py` post-`os.replace` parent `fsync` `EIO` rollback verification across all
   batch items, `rollback_failed` + `unrestored_targets` recording when rollback itself fails to sync,
   and `tools/http-doctor.py` surfacing of incomplete rollbacks;
4. `FB8/FB9-N1`: `tools/ibsw_device.py` 4-field `permit_image_uninstall` serialization and
   `upgrade-component.sh` unconditional pre-uninstall `nv show system image` verification
   (already-empty skip vs swapped/version-drifted/hold/incomplete-permit zero-uninstall abort);
5. `FB8-N2 + N3`: `bringup.py` precheck/execution thread exception capture, read-only `--plan` and
   P4 `"no"` cancellation preserving `device-state.json`, and `.manual-operation-locks` busy deferral
   vs permission/symlink fail-closed behavior;
6. `FB8/FB9-N4`: `bringup_family_ibsw.py::classify_upgrade_run` strict invocation directory, `plan.json`,
   requested component, and target version binding;
7. `FB8-N8`: `tools/bringup_state.py` fail-closed paired UFM primary resolution (`len(matched) == 1`).
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "infiniband/bringup")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from infiniband.bringup import bringup as bringup_cli  # noqa: E402
from tools import bringup_family_ibsw as ibsw_fam  # noqa: E402
from tools import bringup_state as bs  # noqa: E402
from test_cases import test_v3121_bios_auto_update as bios_test_mod  # noqa: E402
from test_cases import test_v3121_bringup_cli_workflow as bu_wf_mod  # noqa: E402
from test_cases import test_v3122_ztp_sn_provision as ztp_sn_mod  # noqa: E402
import ibsw_device  # noqa: E402
import ibsw_upgrade_contract as upg_contract  # noqa: E402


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


PUB = _load_script("fb8_pub_mod", "ztp/config/cumulus/d-hostname2mac.py")
HOTFIX = _load_script("fb8_hotfix_mod", "tools/hotfix.py")
DOCTOR = _load_script("fb8_doctor_mod", "tools/http-doctor.py")


def _nvos_yaml(hostname: str, ip_cidr: str, gw: str) -> str:
    return (
        "- header:\n"
        "    model: QM9700\n"
        "- set:\n"
        "    system:\n"
        f"      hostname: {hostname}\n"
        "    interface:\n"
        "      eth0:\n"
        "        ip:\n"
        "          address:\n"
        f"            {ip_cidr}: {{}}\n"
        "          gateway:\n"
        f"            {gw}: {{}}\n"
    )


def _run_j2_switch_bootstrap(
    work: Path,
    *,
    gen1_dir: Path,
    gen2_dir: Path,
    switch_on_yaml: str | None = None,
    aba_yaml_override: Path | None = None,
    product: str = "SN5600",
    eth0_mac: str = "02:00:00:00:02:03",
    eeprom_sn: str = "MT2401SN0003",
) -> tuple[subprocess.CompletedProcess[str], list[str], dict[str, str]]:
    """Run real `ztp-bootstrap.sh` against a 2-generation HTTP server shim."""
    work.mkdir(parents=True, exist_ok=True)
    runtime_root = work / "run"
    state_dir = work / "state"
    home_dir = work / "home"
    fake_bin = work / "bin"
    events = work / "events.log"
    active_link = work / "serving_gen"
    active_link.symlink_to(gen1_dir)
    for d in (runtime_root, home_dir, fake_bin):
        d.mkdir(parents=True, exist_ok=True)

    def _exe(name: str, body: str) -> None:
        p = fake_bin / name
        p.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
        p.chmod(0o755)

    _exe("ip", "#!/bin/sh\nif [ \"$1\" = vrf ] && [ \"$2\" = exec ]; then shift 3; exec \"$@\"; fi\nexit 1\n")
    _exe("chown", "#!/bin/sh\nexit 0\n")
    _exe(
        "decode-syseeprom",
        f"#!/bin/sh\nprintf 'Product Name         0x21   6 {product}\\nSerial Number        0x23  12 {eeprom_sn}\\n'\n",
    )
    _exe("nv", "#!/bin/sh\nprintf 'nv:%s\\n' \"$*\" >> \"$EVENTS\"\nexit 0\n")
    _exe("onie-install", "#!/bin/sh\nprintf 'onie-install:%s\\n' \"$*\" >> \"$EVENTS\"\nexit 0\n")
    _exe("reboot", "#!/bin/sh\nprintf 'reboot:%s\\n' \"$*\" >> \"$EVENTS\"\nexit 0\n")
    _exe(
        "curl",
        """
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
        base=${url##*/}
        if [ -n "$SWITCH_ON_YAML" ] && [ "$base" = "$SWITCH_ON_YAML" ] && [ ! -e "$SWITCHED_FLAG" ]; then
            : > "$SWITCHED_FLAG"
            ln -sfn -- "$GEN2_DIR" "$ACTIVE_GEN"
            printf 'switched:%s\\n' "$base" >> "$EVENTS"
        fi
        printf 'curl:%s\\n' "$url" >> "$EVENTS"
        case "$url" in
            *.pub)
                printf 'ssh-ed25519 AAAATEST ztp-j2\\n' > "$output"
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */config/cumulus/default*.yaml|*/config/nvos/latest_yaml/default_*.yaml)
                printf '%s\\n' '- set:' '    system:' '      timezone: Etc/UTC' > "$output"
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */latest_yaml/*)
                if [ -n "$ABA_YAML_FILE" ] && [ "$base" = "$SWITCH_ON_YAML" ]; then
                    cp -- "$ABA_YAML_FILE" "$output"
                    [ -z "$write_out" ] || printf '200'
                    exit 0
                fi
                if [ -e "$ACTIVE_GEN/$base" ]; then
                    cp -- "$ACTIVE_GEN/$base" "$output"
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
        """,
    )

    tpl = (ROOT / "ztp/templates/ztp-bootstrap.sh").read_text(encoding="utf-8")
    src = (
        tpl.replace('RUNTIME_WORK_ROOT="/run"', f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1)
        .replace('APPLIED_STATE_DIR="/var/lib/nvidia-ztp"', f"APPLIED_STATE_DIR={shlex.quote(str(state_dir))}", 1)
        .replace(
            "PROD_NAME=$(decode-syseeprom 2>/dev/null | grep '^Product Name' | awk '{print $NF}' || echo \"unknown\")",
            f"PROD_NAME={shlex.quote(product)}",
            1,
        )
        .replace("IMG_VER=$(grep '^IMAGE_RELEASE=' /etc/image-release | awk -F'=' '{print $2}')", 'IMG_VER="5.16.4"', 1)
        .replace("RUN_VER=$(grep '^DISTRIB_RELEASE=' /etc/lsb-release | awk -F'=' '{print $2}')", 'RUN_VER="5.16.4"', 1)
        .replace('TARGET_CL_VER="0.0.0"', 'TARGET_CL_VER="5.16.4"', 1)
        .replace('ETH0_RAW_MAC=$(cat /sys/class/net/eth0/address)', f"ETH0_RAW_MAC={shlex.quote(eth0_mac)}")
        .replace('USER_HOME=/home/${USER_NAME}', 'USER_HOME="${TEST_HOME}"')
        .replace(
            'AR_FILE_LOCAL="/etc/cumulus/switchd.d/ar_profile_custom.conf"',
            f"AR_FILE_LOCAL={shlex.quote(str(work / 'ar.conf'))}",
            1,
        )
    )
    src = re.sub(r"(?m)^ {4,}install_(?:applied_config_helper|time_sync_helper|manual_ztp_helper).*$", "    :", src)
    src, n1 = re.subn(
        r'if ! select_ztp_network_path; then\n.*?\nfi\n\nif ! check_network "\$\{ZTP_SERVER_HOST\}"; then\n.*?\nfi',
        'ZTP_VRF="default"\nZTP_INTERFACE="eth0"',
        src,
        count=1,
        flags=re.S,
    )
    src, n2 = re.subn(
        r'if ! sync_management_clock_for_ztp; then\n.*?\nfi\nlog "\[ZTP\] Network check passed after management-server time sync:.*?"',
        'log "[ZTP] Clock sync mocked"',
        src,
        count=1,
        flags=re.S,
    )
    assert n1 == 1 and n2 == 1
    script = work / "bootstrap.sh"
    script.write_text(src, encoding="utf-8")
    script.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
        "EVENTS": str(events),
        "ACTIVE_GEN": str(active_link),
        "GEN2_DIR": str(gen2_dir),
        "SWITCH_ON_YAML": switch_on_yaml or "",
        "SWITCHED_FLAG": str(work / "switched.flag"),
        "ABA_YAML_FILE": str(aba_yaml_override) if aba_yaml_override else "",
        "TEST_HOME": str(home_dir),
    }
    res = subprocess.run(["bash", str(script)], cwd=work, env=env, text=True, capture_output=True, timeout=90, check=False)
    ev = events.read_text(encoding="utf-8").splitlines() if events.is_file() else []
    rcpt_path = state_dir / "receipt.env"
    rcpt = dict(ln.split("=", 1) for ln in rcpt_path.read_text(encoding="utf-8").splitlines()) if rcpt_path.is_file() else {}
    return res, ev, rcpt


class Fb8Fb9ReviewHardeningTests(unittest.TestCase):
    """Independent regression coverage for `FB9-J1..J3` and `FB8/FB9-N1..N4, N8`."""

    def test_fb9_j1_dual_identity_sn_sidecar_contradictions_and_verbose_retired(self) -> None:
        d_script = ROOT / "ztp/config/cumulus/d-hostname2mac.py"
        with tempfile.TemporaryDirectory(prefix="fb9-j1-") as tmp:
            base = Path(tmp)
            # 1) d-hostname2mac.py --help has zero side effects; -v / --verbose / abbreviations exit 2!
            help_res = subprocess.run(
                [sys.executable, "-B", str(d_script), "--help"],
                cwd=base, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, help_res.returncode, help_res.stderr)
            self.assertNotIn("--verbose", help_res.stdout)
            self.assertEqual([], list(base.iterdir()))
            for bad_flag in ("-v", "--verbose", "--require-desc", "--type", "--force"):
                bad_res = subprocess.run(
                    [sys.executable, "-B", str(d_script), bad_flag],
                    cwd=base, capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(2, bad_res.returncode, f"{bad_flag} must exit 2: {bad_res.stdout} {bad_res.stderr}")

            # 2) Exact FB9-J1 4-row + missing-sn_exp_mac matrix before `onie-install`
            rel = base / "latest_yaml"
            rel.mkdir()
            (rel / "release.id").write_text('{"generation":"gen-2026","schema_version":1}\n', encoding="ascii")
            yaml_body = ztp_sn_mod._sample_cumulus_yaml("SW-DUAL", "198.51.100.13/24", "198.51.100.1")
            yaml_sha = hashlib.sha256(yaml_body.encode("utf-8")).hexdigest()
            (rel / "SW-DUAL.yaml").write_text(yaml_body, encoding="utf-8")
            (rel / "020000000203.yaml").symlink_to("SW-DUAL.yaml")
            (rel / "020000000203.mode").write_text("replace\n", encoding="ascii")
            (rel / "sn-MT2401SN0003.yaml").symlink_to("SW-DUAL.yaml")
            (rel / "sn-MT2401SN0003.mode").write_text("replace\n", encoding="ascii")
            valid_id = {
                "apply_mode": "replace",
                "expected_mac": "02:00:00:00:02:03",
                "expected_sn": "MT2401SN0003",
                "generation": "gen-2026",
                "hostname": "SW-DUAL",
                "schema_version": 1,
                "yaml_sha256": yaml_sha,
            }
            (rel / "020000000203.id").write_text(json.dumps(valid_id, sort_keys=True) + "\n", encoding="ascii")
            (rel / "sn-MT2401SN0003.id").write_text(json.dumps(valid_id, sort_keys=True) + "\n", encoding="ascii")

            ok_res, ok_ev, _ = ztp_sn_mod._run_bootstrap_scenario(
                base / "j1-ok", release_dir=rel, eth0_mac="02:00:00:00:02:03",
                eeprom_sn="MT2401SN0003", run_ver="5.15.0", target_ver="5.16.4", upgrade_enabled=True,
            )
            self.assertEqual(0, ok_res.returncode, ok_res.stdout + ok_res.stderr)
            self.assertEqual(
                ["curl:http://127.0.0.1/ztp/image/cumulus/cumulus-linux-5.16.4-mlx-amd64.bin.sha256"],
                [e for e in ok_ev if e.endswith(".sha256")],
            )
            self.assertIn("SHA256 absent", ok_res.stdout + ok_res.stderr)
            self.assertTrue(any(e.startswith("onie-install:") for e in ok_ev))

            for case_name, override in (
                ("wrong-host", {"hostname": "SW-OTHER"}),
                ("wrong-sn", {"expected_sn": "MT2401WRONG9"}),
                ("empty-sn", {"expected_sn": ""}),
                ("empty-mac-on-dual", {"expected_mac": ""}),
            ):
                with self.subTest(case=case_name):
                    bad_sn_id = {**valid_id, **override}
                    (rel / "sn-MT2401SN0003.id").write_text(json.dumps(bad_sn_id, sort_keys=True) + "\n", encoding="ascii")
                    res, ev, rcpt = ztp_sn_mod._run_bootstrap_scenario(
                        base / f"j1-{case_name}", release_dir=rel, eth0_mac="02:00:00:00:02:03",
                        eeprom_sn="MT2401SN0003", run_ver="5.15.0", target_ver="5.16.4", upgrade_enabled=True,
                    )
                    self.assertEqual(1, res.returncode, res.stdout + res.stderr)
                    self.assertIn("IDENTITY_MISMATCH", res.stdout + res.stderr)
                    self.assertFalse(any(e.endswith(".sha256") for e in ev))
                    self.assertEqual([], [e for e in ev if e.startswith(("onie-install:", "reboot:", "nv:"))])
                    self.assertEqual({}, rcpt)

    def test_fb9_j2_cross_generation_yaml_digest_binding_cumulus_and_nvos(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb9-j2-") as tmp:
            base = Path(tmp)
            # Verify d-hostname2mac.py _write_identity_sidecars emits yaml_sha256 for NVOS too
            nvos_dir = base / "nvos-pub"
            nvos_dir.mkdir()
            ib_yaml = _nvos_yaml("IB-DUAL", "198.51.100.21/24", "198.51.100.1")
            (nvos_dir / "IB-DUAL.yaml").write_text(ib_yaml, encoding="utf-8")
            (nvos_dir / "020000000203.yaml").symlink_to("IB-DUAL.yaml")
            (nvos_dir / "sn-MT2401SN0003.yaml").symlink_to("IB-DUAL.yaml")
            PUB._write_identity_sidecars(
                str(nvos_dir),
                {"ib-dual": {"hostname": "IB-DUAL", "dev_type": "ib", "eth0_mac": "02:00:00:00:02:03", "eth1_mac": "", "sn": "MT2401SN0003"}},
                {"ib-dual"},
                generation="20261219_120000-nvos",
                allowed_types={"ib"},
            )
            ib_id = json.loads((nvos_dir / "020000000203.id").read_text(encoding="utf-8"))
            self.assertEqual(hashlib.sha256(ib_yaml.encode("utf-8")).hexdigest(), ib_id["yaml_sha256"])

            def _make_gen_dir(path: Path, *, gen: str, host: str, sn: str, is_nvos: bool, ip_cidr: str = "198.51.100.13/24") -> Path:
                path.mkdir(parents=True, exist_ok=True)
                (path / "release.id").write_text(json.dumps({"generation": gen, "schema_version": 1}) + "\n", encoding="ascii")
                y_txt = _nvos_yaml(host, ip_cidr, "198.51.100.1") if is_nvos else ztp_sn_mod._sample_cumulus_yaml(host, ip_cidr, "198.51.100.1")
                y_sha = hashlib.sha256(y_txt.encode("utf-8")).hexdigest()
                (path / f"{host}.yaml").write_text(y_txt, encoding="utf-8")
                (path / "020000000203.yaml").symlink_to(f"{host}.yaml")
                (path / f"sn-{sn}.yaml").symlink_to(f"{host}.yaml")
                if not is_nvos:
                    (path / "020000000203.mode").write_text("replace\n", encoding="ascii")
                    (path / f"sn-{sn}.mode").write_text("replace\n", encoding="ascii")
                id_txt = json.dumps(
                    {
                        "apply_mode": "replace",
                        "expected_mac": "02:00:00:00:02:03",
                        "expected_sn": sn,
                        "generation": gen,
                        "hostname": host,
                        "schema_version": 1,
                        "yaml_sha256": y_sha,
                    },
                    sort_keys=True,
                ) + "\n"
                (path / "020000000203.id").write_text(id_txt, encoding="ascii")
                (path / f"sn-{sn}.id").write_text(id_txt, encoding="ascii")
                return path

            # 1) Cumulus & NVOS RMA swap mid-flight (`SW-DUAL` -> `SW-OTHER` with different SN) -> MUST abort rc=1, 0 nv calls!
            for fam, prod in (("cumulus", "SN5600"), ("nvos", "QM9700")):
                with self.subTest(family=fam):
                    g1 = _make_gen_dir(base / f"{fam}-g1", gen="gen-2026", host="SW-DUAL", sn="MT2401SN0003", is_nvos=(fam == "nvos"))
                    g2 = _make_gen_dir(base / f"{fam}-g2-rma", gen="gen-2027", host="SW-OTHER", sn="MT2401OTHER9", is_nvos=(fam == "nvos"))
                    res, ev, rcpt = _run_j2_switch_bootstrap(
                        base / f"run-{fam}-rma", gen1_dir=g1, gen2_dir=g2, switch_on_yaml="020000000203.yaml", product=prod,
                    )
                    self.assertEqual(1, res.returncode, res.stdout + res.stderr)
                    self.assertIn("switched:020000000203.yaml", ev)
                    self.assertEqual([], [e for e in ev if e.startswith("nv:")], ev)
                    self.assertEqual({}, rcpt)

            # 2) ABA digest mismatch (release.id stays gen-2026, but 020000000203.yaml bytes belong to SW-OTHER) -> abort rc=1!
            other_yaml = base / "aba-other.yaml"
            other_yaml.write_text(ztp_sn_mod._sample_cumulus_yaml("SW-OTHER", "198.51.100.99/24", "198.51.100.1"), encoding="utf-8")
            res_aba, ev_aba, rcpt_aba = _run_j2_switch_bootstrap(
                base / "run-cumulus-aba",
                gen1_dir=base / "cumulus-g1",
                gen2_dir=base / "cumulus-g1",
                switch_on_yaml="020000000203.yaml",
                aba_yaml_override=other_yaml,
            )
            self.assertEqual(1, res_aba.returncode, res_aba.stdout + res_aba.stderr)
            self.assertEqual([], [e for e in ev_aba if e.startswith("nv:")])
            self.assertEqual({}, rcpt_aba)

            # 3) Benign concurrent 11-load refresh (gen-2027 keeps SAME MAC + SN `SW-DUAL`, updated IP/YAML):
            #    re-runs precheck once, verifies new digest, and succeeds!
            g2_same = _make_gen_dir(
                base / "cumulus-g2-same", gen="gen-2027", host="SW-DUAL", sn="MT2401SN0003",
                is_nvos=False, ip_cidr="198.51.100.113/24",
            )
            res_benign, ev_benign, rcpt_benign = _run_j2_switch_bootstrap(
                base / "run-cumulus-benign", gen1_dir=base / "cumulus-g1", gen2_dir=g2_same, switch_on_yaml="020000000203.yaml",
            )
            self.assertEqual(0, res_benign.returncode, res_benign.stdout + res_benign.stderr)
            self.assertEqual("dedicated", rcpt_benign["source_kind"])
            self.assertEqual(
                hashlib.sha256((g2_same / "SW-DUAL.yaml").read_bytes()).hexdigest(),
                rcpt_benign["raw_sha256"],
            )

    def test_fb9_j3_hotfix_post_replace_fsync_failure_rollback_and_doctor_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb9-j3-") as tmp:
            base = Path(tmp)
            http_root = base / "http-ztp"
            state_root = base / "state"
            stage_dir = base / "stage"
            stage_dir.mkdir(parents=True)
            for rel, content in (
                ("ethernet/monitor/post-collect.py", b"#!/usr/bin/env python3\n# orig-1\n"),
                ("ztp/config/isc-dhcp-server/c1-generate_dhcp.py", b"#!/usr/bin/env python3\n# orig-2\n"),
                ("infra/dependencies.json", (ROOT / "infra/dependencies.json").read_bytes()),
            ):
                p = http_root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)
                if rel.endswith(".py"):
                    p.chmod(0o755)
            f1 = stage_dir / "f1.py"
            f2 = stage_dir / "f2.py"
            f1.write_bytes(b"#!/usr/bin/env python3\n# new-1\n")
            f2.write_bytes(b"#!/usr/bin/env python3\n# new-2\n")
            t1 = http_root / "ethernet/monitor/post-collect.py"
            t2 = http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py"
            orig1, orig2 = t1.read_bytes(), t2.read_bytes()

            real_fsync = os.fsync

            # Case 1 & 2: parent dir fsync fails right AFTER os.replace on first item (dir_fsync #1)
            # and on second/last item (dir_fsync #2) -> BOTH targets restored to orig bytes, state="rolled_back"!
            for target_dir_fsync_idx in (1, 2):
                with self.subTest(fail_parent_fsync_index=target_dir_fsync_idx):
                    shutil.rmtree(state_root, ignore_errors=True)
                    dir_fsync_calls = {"n": 0}

                    def inject_parent_fsync(fd: int) -> None:
                        st = os.fstat(fd)
                        if stat.S_ISDIR(st.st_mode):
                            # Filter to hotfix target parent dirs inside http_root
                            if st.st_ino in {t1.parent.stat().st_ino, t2.parent.stat().st_ino}:
                                dir_fsync_calls["n"] += 1
                                if dir_fsync_calls["n"] == target_dir_fsync_idx:
                                    raise OSError(errno.EIO, "simulated EIO on parent directory fsync after os.replace")
                        return real_fsync(fd)

                    with mock.patch("os.fsync", side_effect=inject_parent_fsync), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        rc = HOTFIX.main(
                            ["-y", f"{f1}:ethernet/monitor/post-collect.py", f"{f2}:ztp/config/isc-dhcp-server/c1-generate_dhcp.py"],
                            http_root=http_root, state_root=state_root,
                        )
                    self.assertEqual(1, rc)
                    self.assertEqual(orig1, t1.read_bytes())
                    self.assertEqual(orig2, t2.read_bytes())
                    self.assertEqual(0o755, stat.S_IMODE(t1.stat().st_mode))
                    self.assertEqual(0o755, stat.S_IMODE(t2.stat().st_mode))
                    ev_files = list((state_root / "hotfix-backup").glob("*/event.json"))
                    self.assertEqual(1, len(ev_files))
                    ev_doc = json.loads(ev_files[0].read_text(encoding="utf-8"))
                    self.assertEqual("rolled_back", ev_doc["state"])

            # Case 3: Swap fails on item #2 AND rollback's own parent fsync fails -> state="rollback_failed" + unrestored_targets + doctor ERROR!
            shutil.rmtree(state_root, ignore_errors=True)
            dir_fsync_seq = {"n": 0}

            def inject_swap_and_rollback_fsync(fd: int) -> None:
                st = os.fstat(fd)
                if stat.S_ISDIR(st.st_mode) and st.st_ino in {t1.parent.stat().st_ino, t2.parent.stat().st_ino}:
                    dir_fsync_seq["n"] += 1
                    if dir_fsync_seq["n"] in {2, 3}:
                        raise OSError(errno.EIO, "simulated EIO on swap #2 and rollback #1 parent fsync")
                return real_fsync(fd)

            with mock.patch("os.fsync", side_effect=inject_swap_and_rollback_fsync), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_fail = HOTFIX.main(
                    ["-y", f"{f1}:ethernet/monitor/post-collect.py", f"{f2}:ztp/config/isc-dhcp-server/c1-generate_dhcp.py"],
                    http_root=http_root, state_root=state_root,
                )
            self.assertEqual(1, rc_fail)
            ev_doc_bad = json.loads(next((state_root / "hotfix-backup").glob("*/event.json")).read_text(encoding="utf-8"))
            self.assertEqual("rollback_failed", ev_doc_bad["state"])
            self.assertIn("ztp/config/isc-dhcp-server/c1-generate_dhcp.py", ev_doc_bad["unrestored_targets"])

            doc_rep = DOCTOR.inspect_health(
                http_root,
                state_root=state_root,
                finish_state_root=base / "no-finish",
                legacy_web_root=base / "no-legacy",
                venv_roots=[base / "no-venvs"],
            )
            self.assertEqual("ERROR", doc_rep["overall_status"])
            self.assertEqual("ERROR", doc_rep["deployment"]["interrupted_hotfix"]["status"])
            self.assertEqual("rollback_failed", doc_rep["deployment"]["interrupted_hotfix"]["batches"][0]["state"])

    def test_fb8_fb9_n1_bios_auto_full_permit_and_pre_uninstall_drift_matrix(self) -> None:
        world = bios_test_mod.BiosWorkflowWorld(
            self,
            [
                ("sw01", "25.02.8008"),
                ("sw02", "25.02.8008"),
                ("sw03", "25.02.8008"),
                ("sw04", "25.02.8008"),
                ("sw05", "25.02.8008"),
                ("sw06", "25.02.8008"),
            ],
            ["auto_update: true", "sub_dir: firmware", "file: 0ACQF.cab", "version: '0ACQF_06.01.009'"],
        )
        initial_dual = (
            "Partition  Version          Status\n"
            "---------  ---------------  ------------\n"
            "1          nvos-25.02.8008  current next\n"
            "2          nvos-25.02.7002  standby\n"
        )
        for sw in world.switches.values():
            (sw.state / "system_image").write_text(initial_dual, encoding="utf-8")
            (sw.state / "bios_auto_offer").write_text("0ACQF_06.01.009\n", encoding="utf-8")

        recorded_permits: dict[str, list[object]] = {}
        real_upload = ibsw_device.upload_step

        def wrapped_upload(session, step, **kwargs):
            host = kwargs["hostname"]
            recorded_permits.setdefault(host, []).append(kwargs.get("permit_image_uninstall", False))
            st_dir = world.switches[host].state
            if host == "sw02":
                (st_dir / "system_image").write_text(
                    "Partition  Version          Status\n"
                    "---------  ---------------  ------------\n"
                    "1          nvos-25.02.8008  current next\n"
                    "2          empty            none\n",
                    encoding="utf-8",
                )
            elif host == "sw03":
                (st_dir / "system_image").write_text(
                    "Partition  Version          Status\n"
                    "---------  ---------------  ------------\n"
                    "1          nvos-25.02.7002  standby\n"
                    "2          nvos-25.02.8008  current next\n",
                    encoding="utf-8",
                )
            elif host == "sw04":
                (st_dir / "system_image").write_text(
                    "Partition  Version          Status\n"
                    "---------  ---------------  ------------\n"
                    "1          nvos-25.02.8008  current\n"
                    "2          nvos-25.02.7002  next\n",
                    encoding="utf-8",
                )
            elif host == "sw05":
                (st_dir / "system_image").write_text(
                    "Partition  Version          Status\n"
                    "---------  ---------------  ------------\n"
                    "1          nvos-25.02.8008  current next\n"
                    "2          nvos-25.02.7999  standby\n",
                    encoding="utf-8",
                )
            elif host == "sw06":
                (st_dir / "system_image").write_text(
                    "Partition  Version          Status\n"
                    "---------  ---------------  ------------\n"
                    "1          nvos-25.02.8008  current next\n"
                    "2          nvos-25.02.7002  standby\n"
                    "Rollback protection active\n",
                    encoding="utf-8",
                )
            return real_upload(session, step, **kwargs)

        with mock.patch.object(ibsw_device, "upload_step", side_effect=wrapped_upload):
            code, out = world.run("--bios", "--upgrade", "-y", "--skip-canary")
        self.assertEqual(3, code, out)

        expected_permit = {
            "current_slot": "1",
            "current_version": "nvos-25.02.8008",
            "target_slot": "2",
            "target_version": "nvos-25.02.7002",
        }
        for h in ("sw01", "sw02", "sw03", "sw04", "sw05", "sw06"):
            self.assertEqual([expected_permit], recorded_permits[h])

        report = json.loads((world.latest_run() / "run-report.json").read_text(encoding="utf-8"))
        by_host = {r["hostname"]: r for r in report["devices"]}
        self.assertEqual("UPGRADED", by_host["sw01"]["category"])
        self.assertIn("uninstall_system_image", world.actions("sw01"))
        self.assertIn("set_bios_auto_update_enabled", world.actions("sw01"))
        self.assertEqual("UPGRADED", by_host["sw02"]["category"])
        self.assertNotIn("uninstall_system_image", world.actions("sw02"))
        self.assertIn("set_bios_auto_update_enabled", world.actions("sw02"))

        for drifted_host in ("sw03", "sw04", "sw05", "sw06"):
            with self.subTest(drifted=drifted_host):
                self.assertEqual("FAILED", by_host[drifted_host]["category"])
                self.assertEqual("BIOS_AUTO_UNINSTALL_IMAGE", by_host[drifted_host]["reason"])
                self.assertEqual([], world.actions(drifted_host))

        # Incomplete permit (bare UNINSTALL_APPROVED without 4 fields) -> 0 nv calls, non-zero exit!
        policy = upg_contract.normalize_upgrade(
            bios_test_mod._global_doc({"auto_update": True, "version": "0ACQF_06.01.009"}),
            selected=("bios",), method="local",
        )
        dev = upg_contract.InventoryDevice("sw-inc", "192.0.2.99", "02:00:00:00:00:99")
        step = ibsw_device.render_step(policy, dev, component="bios", package_index=0, run_id="r-inc", switch_dir="/tmp")
        with tempfile.TemporaryDirectory(prefix="n1-inc-") as inc_tmp:
            sdir = Path(inc_tmp)
            (sdir / "step.sh").write_bytes(step.script)
            (sdir / "step.sh").chmod(0o700)
            (sdir / "uninstall-nonrunning-image.permit").write_bytes(b"UNINSTALL_APPROVED\n")
            nv_log = sdir / "nv.log"
            bin_d = sdir / "bin"
            bin_d.mkdir()
            (bin_d / "nv").write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {shlex.quote(str(nv_log))}\nexit 0\n", encoding="utf-8")
            (bin_d / "nv").chmod(0o755)
            p_inc = subprocess.run(
                ["/bin/bash", str(sdir / "step.sh")],
                cwd=sdir, env={"PATH": f"{bin_d}:/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=90, check=False,
            )
            self.assertNotEqual(0, p_inc.returncode)
            self.assertFalse(nv_log.exists())

    def test_fb8_n2_n3_bringup_precheck_exceptions_readonly_plan_cancel_and_manual_locks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb8-n2-n3-") as tmp:
            base = Path(tmp)
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text("{}", encoding="utf-8")
            calls_file.write_text("", encoding="utf-8")
            http_root = bu_wf_mod._setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-n2"
            bu_wf_mod._write_project_inputs(
                proj,
                ib_rows=[
                    "ib-leaf-01,ib,tpl,192.0.2.11,24,192.0.2.1,02:00:00:00:01:11",
                    "ib-leaf-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:01:12",
                ],
                include_upgrade_policy=False,
            )
            entry = http_root / "infiniband" / "bringup" / "bringup.py"
            open_fd = lambda: ibsw_fam.open_credentials_pipe({"ib_target_password": "secret-value", "switch_password": "secret-value"})

            # N2-a: Normal --plan and user "no" cancellation create ZERO device-state.json!
            rc_plan = bringup_cli.run_bringup(
                ["--project-dir", str(proj), "--plan", "--credentials-fd", str(open_fd())],
                entry_path=entry, http_root=http_root,
            )
            self.assertEqual(0, rc_plan)
            self.assertFalse(bs.device_state_path(proj).exists())

            with mock.patch("sys.stdin", io.StringIO("no\n")):
                rc_cancel = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--credentials-fd", str(open_fd())],
                    entry_path=entry, http_root=http_root,
                )
            self.assertEqual(2, rc_cancel)
            self.assertFalse(bs.device_state_path(proj).exists())

            # N2-b: Exception in p3-ib thread during --apply --yes -> non-zero rc, ZERO apply/collect calls, ZERO state write!
            calls_file.write_text("", encoding="utf-8")
            real_run_child = ibsw_fam.run_detached_child
            p3_boom_once = {"done": False}

            def fail_p3_once(*args, **kwargs):
                if not p3_boom_once["done"]:
                    p3_boom_once["done"] = True
                    raise OSError("simulated spawn failure in p3-ib")
                return real_run_child(*args, **kwargs)

            with mock.patch.object(ibsw_fam, "run_detached_child", side_effect=fail_p3_once):
                rc_boom = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(open_fd())],
                    entry_path=entry, http_root=http_root,
                )
            self.assertNotEqual(0, rc_boom)
            self.assertEqual("", calls_file.read_text(encoding="utf-8"))
            self.assertFalse(bs.device_state_path(proj).exists())

            # N3-a: Hold exclusive flock on ib-leaf-01.lock -> ONLY ib-leaf-02 receives apply & collect;
            #       also verify existing device-state.json stays byte-identical on subsequent --plan / "no"!
            lock_dir = proj / "99-output-ztp" / ".manual-operation-locks"
            lock_dir.mkdir(parents=True, exist_ok=True)
            lfd1 = os.open(lock_dir / "ib-leaf-01.lock", os.O_RDWR | os.O_CREAT, 0o600)
            lfd2 = os.open(lock_dir / "ib-leaf-02.lock", os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lfd1, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rc_partial = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(open_fd())],
                    entry_path=entry, http_root=http_root, short_retry_seconds=0.01,
                )
                self.assertEqual(1, rc_partial)
                calls = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
                apply_calls = [c for c in calls if c["script"] == "initial-setup" and "--apply" in c["argv"]]
                self.assertEqual(1, len(apply_calls))
                self.assertEqual("ib-leaf-02", apply_calls[0]["argv"][apply_calls[0]["argv"].index("--devices") + 1])
                col_calls = [c for c in calls if c["script"] == "cron.sh"]
                self.assertEqual(1, len(col_calls))
                self.assertEqual("ib-leaf-02", col_calls[0]["argv"][col_calls[0]["argv"].index("--devices") + 1])

                # N3-b: All ready hosts (ib-leaf-01 + ib-leaf-02) locked -> 0 initial-setup --apply child spawned!
                fcntl.flock(lfd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
                calls_file.write_text("", encoding="utf-8")
                rc_all_busy = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(open_fd())],
                    entry_path=entry, http_root=http_root, short_retry_seconds=0.01,
                )
                self.assertEqual(1, rc_all_busy)
                calls2 = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([], [c for c in calls2 if c["script"] == "initial-setup" and "--apply" in c["argv"]])
                self.assertEqual([], [c for c in calls2 if c["script"] == "cron.sh"])
            finally:
                for lfd in (lfd1, lfd2):
                    try:
                        fcntl.flock(lfd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(lfd)

            # Existing device-state.json MUST remain byte-identical across --plan and P4 "no" cancel!
            saved_bytes = bs.device_state_path(proj).read_bytes()
            self.assertEqual(
                0,
                bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--plan", "--credentials-fd", str(open_fd())],
                    entry_path=entry, http_root=http_root,
                ),
            )
            self.assertEqual(saved_bytes, bs.device_state_path(proj).read_bytes())
            with mock.patch("sys.stdin", io.StringIO("no\n")):
                self.assertEqual(
                    2,
                    bringup_cli.run_bringup(
                        ["--project-dir", str(proj), "--apply", "--credentials-fd", str(open_fd())],
                        entry_path=entry, http_root=http_root,
                    ),
                )
            self.assertEqual(saved_bytes, bs.device_state_path(proj).read_bytes())

            # N2-c: Execution thread (`e-ib`) unexpected exception -> non-zero rc, stage marked manual, 0 collect!
            calls_file.write_text("", encoding="utf-8")
            exec_boom = {"n": 0}

            def fail_on_exec_child(*args, **kwargs):
                exec_boom["n"] += 1
                if exec_boom["n"] == 2:
                    raise OSError("simulated execution thread spawn failure")
                return real_run_child(*args, **kwargs)

            with mock.patch.object(ibsw_fam, "run_detached_child", side_effect=fail_on_exec_child):
                rc_exec_err = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--credentials-fd", str(open_fd())],
                    entry_path=entry, http_root=http_root,
                )
            self.assertEqual(1, rc_exec_err)
            st_after_err = bs.load_device_state(proj)
            assert st_after_err is not None
            self.assertEqual("manual", st_after_err["devices"]["ib-leaf-01"]["stages"]["initial_setup"]["state"])
            calls_exec = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([], [c for c in calls_exec if c["script"] == "cron.sh"])

            # N3-c: Symlink inside .manual-operation-locks MUST fail closed (raise OSError), NOT skip as busy!
            (lock_dir / "ib-leaf-01.lock").unlink()
            (lock_dir / "ib-leaf-01.lock").symlink_to(base / "outside.lock")
            with self.assertRaises(OSError):
                with bringup_cli._hold_manual_operation_locks(proj, ["ib-leaf-01"]):
                    pass

    def test_fb8_fb9_n4_upgrade_report_invocation_and_component_binding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fb8-n4-") as tmp:
            base = Path(tmp)
            upg_root = base / "proj/99-output-ib_nvl/bringup/xdr-upgrade-logs"
            upg_root.mkdir(parents=True)
            outside_dir = base / "outside-run"
            outside_dir.mkdir()
            other_in_root = upg_root / "other-round-bios"
            other_in_root.mkdir()

            bios_report = {
                "family": "ib", "run_id": "r-other", "hold": None, "password_rejected_by": [],
                "devices": [{
                    "hostname": "ib-leaf-01", "category": "UPGRADED", "reason": "", "performed": [],
                    "components": [{"component": "bios", "current": "0ACQF_06.01.003", "target": "0ACQF_06.01.009", "result": "UPGRADED"}],
                }],
            }
            (outside_dir / "run-report.json").write_text(json.dumps(bios_report), encoding="utf-8")
            (other_in_root / "run-report.json").write_text(json.dumps(bios_report), encoding="utf-8")

            # 1) Console points outside upgrade_log_root (even with BIOS UPGRADED) -> REJECTED!
            clog_out = base / "c1.log"
            clog_out.write_text(f"[RUN] evidence: {outside_dir}\n", encoding="utf-8")
            b1 = ibsw_fam.classify_upgrade_run(
                requested_devices=["ib-leaf-01"], returncode=1, console_log=clog_out,
                upgrade_log_root=upg_root, apply=True, component="bios",
            )
            self.assertEqual(ibsw_fam.DISPOSITION_MANUAL, b1.outcomes["ib-leaf-01"].disposition)

            # 2) Console empty while upgrade_log_root has another newer BIOS report -> REJECTED!
            clog_empty = base / "c2.log"
            clog_empty.write_text("", encoding="utf-8")
            b2 = ibsw_fam.classify_upgrade_run(
                requested_devices=["ib-leaf-01"], returncode=1, console_log=clog_empty,
                upgrade_log_root=upg_root, apply=True, component="bios",
            )
            self.assertEqual(ibsw_fam.DISPOSITION_MANUAL, b2.outcomes["ib-leaf-01"].disposition)

            # 3) Pre-existing run_dir in excluded_run_dirs -> REJECTED even if echoed in console!
            clog_reused = base / "c3.log"
            clog_reused.write_text(f"[RUN] evidence: {other_in_root}\n", encoding="utf-8")
            b3 = ibsw_fam.classify_upgrade_run(
                requested_devices=["ib-leaf-01"], returncode=1, console_log=clog_reused,
                upgrade_log_root=upg_root, apply=True, component="bios",
                excluded_run_dirs={"other-round-bios"},
            )
            self.assertEqual(ibsw_fam.DISPOSITION_MANUAL, b3.outcomes["ib-leaf-01"].disposition)

            # 4) Bound run_dir inside upgrade_log_root, but OS-only components OR wrong target version -> REJECTED!
            bound_os = upg_root / "run-os-only"
            bound_os.mkdir()
            (bound_os / "run-report.json").write_text(
                json.dumps({
                    "family": "ib", "run_id": "run-os-only", "hold": None, "password_rejected_by": [],
                    "devices": [{
                        "hostname": "ib-leaf-01", "category": "UPGRADED", "reason": "", "performed": [],
                        "components": [{"component": "os", "current": "25.02.7002", "target": "25.02.8008", "result": "UPGRADED"}],
                    }],
                }),
                encoding="utf-8",
            )
            clog_os = base / "c4.log"
            clog_os.write_text(f"[RUN] evidence: {bound_os}\n", encoding="utf-8")
            b4 = ibsw_fam.classify_upgrade_run(
                requested_devices=["ib-leaf-01"], returncode=0, console_log=clog_os,
                upgrade_log_root=upg_root, apply=True, component="bios",
            )
            self.assertEqual(ibsw_fam.DISPOSITION_MANUAL, b4.outcomes["ib-leaf-01"].disposition)

            b4_ver = ibsw_fam.classify_upgrade_run(
                requested_devices=["ib-leaf-01"], returncode=0, console_log=clog_reused,
                upgrade_log_root=upg_root, apply=True, component="bios",
                expected_target_version="0ACQF_06.01.999",
            )
            self.assertEqual(ibsw_fam.DISPOSITION_MANUAL, b4_ver.outcomes["ib-leaf-01"].disposition)

            # 5) Bound multi-device partial failure (`returncode=3`): ib-leaf-01 finishes, ib-leaf-02 retryable!
            bound_partial = upg_root / "run-bios-partial"
            bound_partial.mkdir()
            (bound_partial / "plan.json").write_text(
                json.dumps({"run_id": "run-bios-partial", "mode": "upgrade", "selected": ["bios"]}),
                encoding="utf-8",
            )
            (bound_partial / "run-report.json").write_text(
                json.dumps({
                    "family": "ib", "run_id": "run-bios-partial", "hold": None, "password_rejected_by": [],
                    "devices": [
                        {
                            "hostname": "ib-leaf-01", "category": "UPGRADED", "reason": "", "performed": [],
                            "components": [{"component": "bios", "current": "0ACQF_06.01.003", "target": "0ACQF_06.01.009", "result": "UPGRADED"}],
                        },
                        {
                            "hostname": "ib-leaf-02", "category": "FAILED", "reason": "SSH_DROP", "performed": [],
                            "components": [{"component": "bios", "current": "0ACQF_06.01.003", "target": "0ACQF_06.01.009", "result": "FAILED"}],
                        },
                    ],
                }),
                encoding="utf-8",
            )
            clog_part = base / "c5.log"
            clog_part.write_text(f"[RUN] evidence: {bound_partial}\n", encoding="utf-8")
            b5 = ibsw_fam.classify_upgrade_run(
                requested_devices=["ib-leaf-01", "ib-leaf-02"], returncode=3, console_log=clog_part,
                upgrade_log_root=upg_root, apply=True, component="bios",
                expected_target_version="0ACQF_06.01.009",
            )
            self.assertEqual(ibsw_fam.DISPOSITION_FINISHED, b5.outcomes["ib-leaf-01"].disposition)
            self.assertEqual(ibsw_fam.DISPOSITION_RETRYABLE, b5.outcomes["ib-leaf-02"].disposition)

    def test_fb8_n8_ufm_ha_primary_role_resolution_fail_closed(self) -> None:
        # 0 matches and 2 matches (in both orders!) MUST raise DeviceStateError fail-closed!
        for ambiguous_pair in (
            ["ufm-node-a", "ufm-node-b"],
            ["pod-primary", "pod-ufm01"],
            ["pod-ufm01", "pod-primary"],
            ["rack1-ufm01.ib.local", "rack2-ufm01.ib.local"],
        ):
            with self.subTest(ambiguous_pair=ambiguous_pair):
                with self.assertRaises(bs.DeviceStateError):
                    bs.create_initial_device_state(ufm_devices=ambiguous_pair)

        # FQDN swapped orders both deterministically pick site-ufm01.ib.local!
        d1 = bs.create_initial_device_state(ufm_devices=["site-ufm02.ib.local", "site-ufm01.ib.local"])
        d2 = bs.create_initial_device_state(ufm_devices=["site-ufm01.ib.local", "site-ufm02.ib.local"])
        self.assertEqual({"mode": "ha", "primary": "site-ufm01.ib.local", "secondary": "site-ufm02.ib.local"}, d1["ufm_cluster"])
        self.assertEqual(d1["ufm_cluster"], d2["ufm_cluster"])

        # Explicit ufm_roles resolves unambiguous pair regardless of list order!
        d_exp = bs.create_initial_device_state(
            ufm_devices=["ufm-node-b", "ufm-node-a"],
            ufm_roles={"primary": "ufm-node-a", "secondary": "ufm-node-b"},
        )
        self.assertEqual("ufm-node-a", d_exp["ufm_cluster"]["primary"])
        self.assertEqual("ufm-node-b", d_exp["ufm_cluster"]["secondary"])


if __name__ == "__main__":
    unittest.main()
