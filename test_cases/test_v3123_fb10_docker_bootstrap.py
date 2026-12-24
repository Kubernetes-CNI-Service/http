#!/usr/bin/env python3
"""Direct and multi-script workflow tests for v3.1.23 `WT-23-1G` (`FB10` `K1` and `K4`..`K8`).

Covers:
1. `FB10-K1` (`ztp/templates/ztp-bootstrap.sh` + `d-hostname2mac.py` + `11-load.py` rendered bootstrap):
   Mandatory non-empty `yaml_sha256`, `release.id` generation anchor (precheck & post-download),
   self-key (`expected_mac` on `<mac>.id`, `expected_sn` on `sn-<SN>.id`), dual-key full agreement,
   and Cumulus `apply_mode` / `.mode` fail-closed contract (never downgrading dedicated config to
   `fallback_default` `detach`/`patch` on missing/corrupt/mismatched `.mode`), across both
   `SN5600` (Cumulus) and `QM9700` (NVOS), while preserving unpublished-device `default` fallback
   and complete-field mid-flight generation rotation 1-retry behavior.
2. `FB10-K4` (`Dockerfile`):
   Real `/bin/sh` and `/bin/bash` evaluation of the `Dockerfile` `passlib` version pin extraction
   against `infra/dependencies.json` (`passlib==1.7.4`), plus empty/failed extraction fail-closed gate.
3. `FB10-K5` (`host-tools/deploy.sh`):
   Parent-held `fcntl.flock` across the entire subcommand execution (never lost across `exec`),
   scoped lock binding `(DOCKER_HOST, CONTAINER_NAME)`, preserved caller TTY `stdin` on interactive
   confirmation (`pty.openpty()`), and post-confirmation container ID / project swap detection.
4. `FB10-K6` (`docker/entrypoint.py` + `docker/healthcheck.py` + `host-tools/deploy.sh`):
   Explicit `mode` (`active` vs `configured_only`) and `expected_services` derived from project config
   rather than surviving `RUNNING` processes (`apache2=FATAL` + `dhcpd=STOPPED` fails closed and
   blocks `docker-load-receipt.json`), plus bounded `STARTING` cold-start wait loop.
5. `FB10-K7` (`docker/entrypoint.py` + `host-tools/deploy.sh`):
   Pre-stop host/container archive validation (`-o` parent is regular file, insufficient disk space,
   broken external symlink fail BEFORE `stop-control-services`), verified post-stop Supervisor state
   (`rc=1` or still-`RUNNING` service fails closed without marking `active=false, services=[]` or
   `services_stopped_before_archive=true`), and O(1)-memory streaming tar manifest rewrite.
6. `FB10-K8` (`host-tools/deploy.sh` + `docker/entrypoint.py` + `docker/healthcheck.py` + `11-load.py`):
   Atomic `0600` `/var/lib/http-ztp/runtime-env.json` persistence of `worker_scope` and polling
   intervals across `up -> load(air, 17s) -> exec_service -> restart`, verified by `healthcheck.py`.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
from types import SimpleNamespace
from typing import Sequence
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.module_loader import load_script  # noqa: E402
from test_cases import test_v3122_generic_docker_deploy as docker_base_mod  # noqa: E402
from test_cases import test_v3122_ztp_sn_provision as ztp_sn_mod  # noqa: E402

DOCKERFILE_PATH = ROOT / "Dockerfile"
DEPLOY_SH_PATH = ROOT / "host-tools/deploy.sh"
ENTRYPOINT_PATH = ROOT / "docker/entrypoint.py"
HEALTHCHECK_PATH = ROOT / "docker/healthcheck.py"
BOOTSTRAP_TPL_PATH = ROOT / "ztp/templates/ztp-bootstrap.sh"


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


def _run_k1_bootstrap(
    work: Path,
    *,
    gen1_dir: Path,
    gen2_dir: Path | None = None,
    switch_on_yaml: str | None = None,
    product: str = "SN5600",
    eth0_mac: str = "02:00:00:00:02:03",
    eeprom_sn: str | None = "MT2401SN0003",
    run_ver: str = "5.16.4",
    target_ver: str = "5.16.4",
    upgrade_enabled: bool = False,
    template_source: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str], dict[str, str]]:
    """Execute real `ztp-bootstrap.sh` with hermetic tools (never touching `/dev/null`)."""
    work.mkdir(parents=True, exist_ok=True)
    runtime_root = work / "run"
    state_dir = work / "state"
    home_dir = work / "home"
    fake_bin = work / "bin"
    events = work / "events.log"
    active_link = work / "serving_gen"
    if active_link.is_symlink() or active_link.exists():
        active_link.unlink()
    active_link.symlink_to(gen1_dir)
    for d in (runtime_root, home_dir, fake_bin):
        d.mkdir(parents=True, exist_ok=True)

    def _exe(name: str, body: str) -> None:
        p = fake_bin / name
        p.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
        p.chmod(0o755)

    _exe("ip", '#!/bin/sh\nif [ "$1" = vrf ] && [ "$2" = exec ]; then shift 3; exec "$@"; fi\nexit 1\n')
    _exe("chown", "#!/bin/sh\nexit 0\n")
    if eeprom_sn is not None:
        _exe(
            "decode-syseeprom",
            f"#!/bin/sh\nprintf 'Product Name         0x21   6 {product}\\nSerial Number        0x23  12 {eeprom_sn}\\n'\n",
        )
    _exe("nv", '#!/bin/sh\nprintf "nv:%s\\n" "$*" >> "$EVENTS"\nexit 0\n')
    _exe("onie-install", '#!/bin/sh\nprintf "onie-install:%s\\n" "$*" >> "$EVENTS"\nexit 0\n')
    _exe("reboot", '#!/bin/sh\nprintf "reboot:%s\\n" "$*" >> "$EVENTS"\nexit 0\n')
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
        clean_out() {
            if [ -n "$output" ] && [ "$output" != "/dev/null" ] && [ -e "$output" ]; then
                python3 -c 'import pathlib, sys; pathlib.Path(sys.argv[1]).unlink(missing_ok=True)' "$output"
            fi
        }
        write_body() {
            if [ -n "$output" ] && [ "$output" != "/dev/null" ]; then
                cp -- "$1" "$output"
            fi
        }
        base=${url##*/}
        if [ -n "$SWITCH_ON_YAML" ] && [ "$base" = "$SWITCH_ON_YAML" ] && [ ! -e "$SWITCHED_FLAG" ]; then
            : > "$SWITCHED_FLAG"
            ln -sfn -- "$GEN2_DIR" "$ACTIVE_GEN"
            printf 'switched:%s\\n' "$base" >> "$EVENTS"
        fi
        printf 'curl:%s\\n' "$url" >> "$EVENTS"
        case "$url" in
            *.pub)
                if [ -n "$output" ] && [ "$output" != "/dev/null" ]; then
                    printf 'ssh-ed25519 AAAATEST ztp-k1\\n' > "$output"
                fi
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */config/cumulus/default*.yaml|*/config/nvos/latest_yaml/default_*.yaml)
                if [ -e "$ACTIVE_GEN/$base" ]; then
                    write_body "$ACTIVE_GEN/$base"
                elif [ -n "$output" ] && [ "$output" != "/dev/null" ]; then
                    printf '%s\\n' '- set:' '    system:' '      timezone: Etc/UTC' > "$output"
                fi
                [ -z "$write_out" ] || printf '200'
                exit 0
                ;;
            */latest_yaml/*)
                if [ -e "$ACTIVE_GEN/$base" ]; then
                    write_body "$ACTIVE_GEN/$base"
                    [ -z "$write_out" ] || printf '200'
                    exit 0
                fi
                clean_out
                [ -z "$write_out" ] || printf '404'
                exit 22
                ;;
            *)
                clean_out
                [ -z "$write_out" ] || printf '404'
                exit 22
                ;;
        esac
        """,
    )

    tpl = BOOTSTRAP_TPL_PATH.read_text(encoding="utf-8") if template_source is None else template_source
    src = (
        tpl.replace('RUNTIME_WORK_ROOT="/run"', f"RUNTIME_WORK_ROOT={shlex.quote(str(runtime_root))}", 1)
        .replace('APPLIED_STATE_DIR="/var/lib/nvidia-ztp"', f"APPLIED_STATE_DIR={shlex.quote(str(state_dir))}", 1)
        .replace(
            "PROD_NAME=$(decode-syseeprom 2>/dev/null | grep '^Product Name' | awk '{print $NF}' || echo \"unknown\")",
            f"PROD_NAME={shlex.quote(product)}",
            1,
        )
        .replace(
            "IMG_VER=$(grep '^IMAGE_RELEASE=' /etc/image-release | awk -F'=' '{print $2}')",
            f"IMG_VER={shlex.quote(run_ver)}",
            1,
        )
        .replace(
            "RUN_VER=$(grep '^DISTRIB_RELEASE=' /etc/lsb-release | awk -F'=' '{print $2}')",
            f"RUN_VER={shlex.quote(run_ver)}",
            1,
        )
        .replace('TARGET_CL_VER="0.0.0"', f"TARGET_CL_VER={shlex.quote(target_ver)}", 1)
        .replace('ZTP_UPGRADE_ENABLED="false"', f'ZTP_UPGRADE_ENABLED="{str(upgrade_enabled).lower()}"', 1)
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
        "GEN2_DIR": str(gen2_dir or gen1_dir),
        "SWITCH_ON_YAML": switch_on_yaml or "",
        "SWITCHED_FLAG": str(work / "switched.flag"),
        "TEST_HOME": str(home_dir),
    }
    res = subprocess.run(["bash", str(script)], cwd=work, env=env, text=True, capture_output=True, timeout=90, check=False)
    ev = events.read_text(encoding="utf-8").splitlines() if events.is_file() else []
    rcpt_path = state_dir / "receipt.env"
    rcpt = dict(ln.split("=", 1) for ln in rcpt_path.read_text(encoding="utf-8").splitlines()) if rcpt_path.is_file() else {}
    return res, ev, rcpt


class Fb10K1BootstrapStrictDigestAndAnchorTests(unittest.TestCase):
    """`FB10-K1` matrix across Cumulus (`SN5600`) and NVOS (`QM9700`)."""

    def _build_release_dir(
        self,
        path: Path,
        *,
        is_nvos: bool,
        gen: str = "g1",
        write_release_id: bool = True,
        yaml_host: str = "SW-DUAL",
        id_host: str = "SW-DUAL",
        mac: str = "02:00:00:00:02:03",
        sn: str = "MT2401SN0003",
        include_mac_files: bool = True,
        include_sn_files: bool = True,
        mac_id_overrides: dict[str, object] | None = None,
        sn_id_overrides: dict[str, object] | None = None,
        omit_keys: tuple[str, ...] = (),
        mode_content: str | None = "replace\n",
        ip_cidr: str = "198.51.100.13/24",
    ) -> tuple[Path, str]:
        shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True, exist_ok=True)
        if write_release_id:
            (path / "release.id").write_text(
                json.dumps({"generation": gen, "schema_version": 1}, sort_keys=True) + "\n",
                encoding="ascii",
            )
        yaml_text = (
            _nvos_yaml(yaml_host, ip_cidr, "198.51.100.1")
            if is_nvos
            else ztp_sn_mod._sample_cumulus_yaml(yaml_host, ip_cidr, "198.51.100.1")
        )
        yaml_sha = hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()
        (path / f"{id_host}.yaml").write_text(yaml_text, encoding="utf-8")
        mac_stem = mac.replace(":", "").lower()

        base_id: dict[str, object] = {
            "apply_mode": "replace",
            "expected_mac": mac if include_mac_files else "",
            "expected_sn": sn if include_sn_files else "",
            "generation": gen,
            "hostname": id_host,
            "schema_version": 1,
            "yaml_sha256": yaml_sha,
        }
        for k in omit_keys:
            base_id.pop(k, None)

        if include_mac_files:
            (path / f"{mac_stem}.yaml").symlink_to(f"{id_host}.yaml")
            if not is_nvos and mode_content is not None:
                (path / f"{mac_stem}.mode").write_text(mode_content, encoding="ascii")
            mac_doc = dict(base_id)
            if mac_id_overrides:
                for k, v in mac_id_overrides.items():
                    if v is None:
                        mac_doc.pop(k, None)
                    else:
                        mac_doc[k] = v
            (path / f"{mac_stem}.id").write_text(json.dumps(mac_doc, sort_keys=True) + "\n", encoding="ascii")

        if include_sn_files:
            (path / f"sn-{sn}.yaml").symlink_to(f"{id_host}.yaml")
            if not is_nvos and mode_content is not None:
                (path / f"sn-{sn}.mode").write_text(mode_content, encoding="ascii")
            sn_doc = dict(base_id)
            if sn_id_overrides:
                for k, v in sn_id_overrides.items():
                    if v is None:
                        sn_doc.pop(k, None)
                    else:
                        sn_doc[k] = v
            (path / f"sn-{sn}.id").write_text(json.dumps(sn_doc, sort_keys=True) + "\n", encoding="ascii")

        return path, yaml_sha

    def test_k1_matrix_cumulus_sn5600_and_nvos_qm9700(self) -> None:
        load_mod = load_script("fb10_k1_load", ROOT / "DAY0-Prepare/11-load.py")
        with tempfile.TemporaryDirectory(prefix="fb10-k1-") as tmp:
            base = Path(tmp)
            # Also render via real 11-load.py render_ztp_runtime to cover multi-script workflow!
            ztp_root = base / "rendered-ztp"
            (ztp_root / "templates").mkdir(parents=True)
            shutil.copy2(BOOTSTRAP_TPL_PATH, ztp_root / "templates/ztp-bootstrap.sh")
            shutil.copy2(ROOT / "ztp/templates/ztp.json", ztp_root / "templates/ztp.json")
            key_file = base / "op.pub"
            key_file.write_text("ssh-ed25519 AAAAK1WORKFLOW op\n", encoding="utf-8")
            settings = load_mod.GlobalSettings(
                dhcp_enabled=True,
                dhcp_package="isc-dhcp-server",
                http_enabled=True,
                http_package="apache2",
                http_root=base,
                http_address="198.51.100.80",
                ztp_enabled=True,
                ztp_prefix="/ztp",
                ztp_ips={"prod_oob": ("198.51.100.80",)},
                versions={"eth": "5.16.4", "ib": "25.02.4347"},
            )
            prev_ztp_dir = load_mod.ZTP_DIR
            try:
                load_mod.ZTP_DIR = ztp_root
                with mock.patch("builtins.print"):
                    load_mod.render_ztp_runtime(settings, (key_file,), frozenset({"eth", "ib"}))
            finally:
                load_mod.ZTP_DIR = prev_ztp_dir
            rendered_oob = (ztp_root / "ztp-bootstrap_oob.sh").read_text(encoding="utf-8")

            for fam, product in (("cumulus", "SN5600"), ("nvos", "QM9700")):
                is_nvos = fam == "nvos"
                # 1) Valid complete dual-identity + matching YAML -> rc=0, dedicated receipt
                ok_dir, ok_sha = self._build_release_dir(base / f"{fam}-ok", is_nvos=is_nvos)
                res_ok, ev_ok, rcpt_ok = _run_k1_bootstrap(
                    base / f"run-{fam}-ok", gen1_dir=ok_dir, product=product, template_source=rendered_oob
                )
                self.assertEqual(0, res_ok.returncode, res_ok.stdout + res_ok.stderr)
                self.assertNotIn("/dev/null", res_ok.stderr)
                self.assertEqual("dedicated", rcpt_ok.get("source_kind"))
                self.assertEqual(ok_sha, rcpt_ok.get("raw_sha256"))

                # 2) Complete `.id` for SW-DUAL, but YAML bytes swapped to SW-OTHER -> rc=1, zero nv, no receipt
                swapped_dir, _ = self._build_release_dir(
                    base / f"{fam}-swapped",
                    is_nvos=is_nvos,
                    yaml_host="SW-OTHER",
                    id_host="SW-DUAL",
                    mac_id_overrides={"yaml_sha256": ok_sha},
                    sn_id_overrides={"yaml_sha256": ok_sha},
                )
                res_sw, ev_sw, rcpt_sw = _run_k1_bootstrap(base / f"run-{fam}-swapped", gen1_dir=swapped_dir, product=product)
                self.assertEqual(1, res_sw.returncode)
                self.assertEqual([], [e for e in ev_sw if e.startswith(("nv:", "onie-install:", "reboot:"))])
                self.assertEqual({}, rcpt_sw)

                # 3) K1 Row 3: Missing `yaml_sha256` on BOTH `.id` files (and on pure-SN) -> MUST exit 1 before install/nv/receipt!
                no_sha_dir, _ = self._build_release_dir(
                    base / f"{fam}-no-sha",
                    is_nvos=is_nvos,
                    yaml_host="SW-OTHER",
                    id_host="SW-DUAL",
                    omit_keys=("yaml_sha256",),
                )
                for upg_mode, rver in ((False, "5.16.4"), (True, "5.15.0")):
                    if upg_mode and is_nvos:
                        continue
                    with self.subTest(family=fam, case="missing-yaml-sha256", upgrade=upg_mode):
                        res_ns, ev_ns, rcpt_ns = _run_k1_bootstrap(
                            base / f"run-{fam}-no-sha-{upg_mode}",
                            gen1_dir=no_sha_dir,
                            product=product,
                            run_ver=rver,
                            upgrade_enabled=upg_mode,
                        )
                        self.assertEqual(1, res_ns.returncode, res_ns.stdout + res_ns.stderr)
                        self.assertEqual([], [e for e in ev_ns if e.startswith(("nv:", "onie-install:", "reboot:"))])
                        self.assertEqual({}, rcpt_ns)

                no_sha_sn_dir, _ = self._build_release_dir(
                    base / f"{fam}-no-sha-sn-only",
                    is_nvos=is_nvos,
                    include_mac_files=False,
                    include_sn_files=True,
                    omit_keys=("yaml_sha256",),
                )
                res_nssn, ev_nssn, rcpt_nssn = _run_k1_bootstrap(
                    base / f"run-{fam}-no-sha-sn",
                    gen1_dir=no_sha_sn_dir,
                    product=product,
                    eth0_mac="02:00:00:00:99:99",
                )
                self.assertEqual(1, res_nssn.returncode)
                self.assertEqual([], [e for e in ev_nssn if e.startswith(("nv:", "onie-install:", "reboot:"))])
                self.assertEqual({}, rcpt_nssn)

                # 4) K1 Row 4: Both precheck and post-download `release.id` missing (404) on dedicated config -> rc=1!
                no_rel_dir, _ = self._build_release_dir(
                    base / f"{fam}-no-release-id",
                    is_nvos=is_nvos,
                    write_release_id=False,
                )
                res_nr, ev_nr, rcpt_nr = _run_k1_bootstrap(base / f"run-{fam}-no-rel", gen1_dir=no_rel_dir, product=product)
                self.assertEqual(1, res_nr.returncode, res_nr.stdout + res_nr.stderr)
                self.assertEqual([], [e for e in ev_nr if e.startswith(("nv:", "onie-install:", "reboot:"))])
                self.assertEqual({}, rcpt_nr)

                # 5) K1 Row 5: `<mac>.id` has empty `expected_mac: ""` while `sn-<SN>.id` has real MAC -> rc=1!
                empty_mac_dir, _ = self._build_release_dir(
                    base / f"{fam}-empty-mac-selfkey",
                    is_nvos=is_nvos,
                    mac_id_overrides={"expected_mac": ""},
                )
                res_em, ev_em, rcpt_em = _run_k1_bootstrap(base / f"run-{fam}-empty-mac", gen1_dir=empty_mac_dir, product=product)
                self.assertEqual(1, res_em.returncode, res_em.stdout + res_em.stderr)
                self.assertIn("IDENTITY_MISMATCH", res_em.stdout + res_em.stderr)
                self.assertEqual([], [e for e in ev_em if e.startswith(("nv:", "onie-install:", "reboot:"))])
                self.assertEqual({}, rcpt_em)

                # 6) Dual-bound SN sidecar declares expected_mac == ETH0_RAW_MAC, while `<mac>.id` is 404 -> rc=1!
                orphan_sn_dual_dir, _ = self._build_release_dir(
                    base / f"{fam}-orphan-sn-dual",
                    is_nvos=is_nvos,
                    include_mac_files=False,
                    include_sn_files=True,
                    sn_id_overrides={"expected_mac": "02:00:00:00:02:03"},
                )
                res_osd, ev_osd, rcpt_osd = _run_k1_bootstrap(
                    base / f"run-{fam}-orphan-sn-dual", gen1_dir=orphan_sn_dual_dir, product=product
                )
                self.assertEqual(1, res_osd.returncode)
                self.assertEqual([], [e for e in ev_osd if e.startswith(("nv:", "onie-install:", "reboot:"))])
                self.assertEqual({}, rcpt_osd)

                # 7) Legitimate unpublished device (NO `<mac>.*` and NO `sn-<SN>.*`, even without `release.id`) -> default patch works!
                unpub_dir = base / f"{fam}-unpublished"
                unpub_dir.mkdir(parents=True, exist_ok=True)
                res_def, ev_def, rcpt_def = _run_k1_bootstrap(
                    base / f"run-{fam}-unpublished",
                    gen1_dir=unpub_dir,
                    product=product,
                    eth0_mac="02:00:00:00:ee:ee",
                    eeprom_sn="MT2401UNPUB1",
                )
                self.assertEqual(0, res_def.returncode, res_def.stdout + res_def.stderr)
                self.assertEqual("default", rcpt_def.get("source_kind"))

                # 8) Complete-field mid-flight generation rotation (g1 -> g2 for same SW-DUAL) -> 1-retry rc=0!
                g2_dir, g2_sha = self._build_release_dir(
                    base / f"{fam}-g2",
                    is_nvos=is_nvos,
                    gen="g2",
                    ip_cidr="198.51.100.113/24",
                )
                res_rot, ev_rot, rcpt_rot = _run_k1_bootstrap(
                    base / f"run-{fam}-rotate",
                    gen1_dir=ok_dir,
                    gen2_dir=g2_dir,
                    switch_on_yaml="020000000203.yaml",
                    product=product,
                )
                self.assertEqual(0, res_rot.returncode, res_rot.stdout + res_rot.stderr)
                self.assertIn("switched:020000000203.yaml", ev_rot)
                self.assertEqual("dedicated", rcpt_rot.get("source_kind"))
                self.assertEqual(g2_sha, rcpt_rot.get("raw_sha256"))

            # 9) K1 Row 6 (Cumulus SN5600): `.id` promises `apply_mode: "replace"` while `.mode` is missing, corrupt,
            #    or disagrees (`patch\n`), OR `.id` omits `apply_mode` -> MUST exit 1 with ZERO `nv` (NO detach/patch)!
            for case_label, mode_val, omit_fields in (
                ("missing-mode", None, ()),
                ("corrupt-mode", "corrupt\n", ()),
                ("mismatch-mode", "patch\n", ()),
                ("missing-id-apply-mode", "replace\n", ("apply_mode",)),
            ):
                with self.subTest(cumulus_mode_case=case_label):
                    bad_mode_dir, _ = self._build_release_dir(
                        base / f"cumulus-{case_label}",
                        is_nvos=False,
                        mode_content=mode_val,
                        omit_keys=omit_fields,
                    )
                    res_bm, ev_bm, rcpt_bm = _run_k1_bootstrap(
                        base / f"run-cumulus-{case_label}",
                        gen1_dir=bad_mode_dir,
                        product="SN5600",
                    )
                    self.assertEqual(1, res_bm.returncode, res_bm.stdout + res_bm.stderr)
                    self.assertEqual([], [e for e in ev_bm if e.startswith("nv:")], ev_bm)
                    self.assertEqual({}, rcpt_bm)

            # 10) Pure-SN (`SW-SN-ONLY`) with complete `.id` (`yaml_sha256` + `apply_mode=replace`) + `.spx` -> rc=0,
            #     plus verified dedicated config whose `nv config apply` fails still records legitimate `fallback_default`!
            pure_sn_dir, pure_sn_sha = self._build_release_dir(
                base / "cumulus-pure-sn-ok",
                is_nvos=False,
                yaml_host="SW-SN-ONLY",
                id_host="SW-SN-ONLY",
                include_mac_files=False,
                include_sn_files=True,
                sn="MT2401SN0001",
            )
            (pure_sn_dir / "sn-MT2401SN0001.spx").write_text("spx SW-SN-ONLY\n", encoding="utf-8")
            (pure_sn_dir / "ar_profile_custom.conf").write_text("ar_profile=1\n", encoding="utf-8")
            res_psn, _ev_psn, rcpt_psn = ztp_sn_mod._run_bootstrap_scenario(
                base / "run-pure-sn-ok",
                release_dir=pure_sn_dir,
                eth0_mac="02:00:00:00:99:99",
                eeprom_sn=None,
                nv_platform_sn="mt2401sn0001",
            )
            self.assertEqual(0, res_psn.returncode, res_psn.stdout + res_psn.stderr)
            self.assertEqual("dedicated", rcpt_psn["source_kind"])
            self.assertEqual("sn", rcpt_psn["matched_by"])
            self.assertEqual(pure_sn_sha, rcpt_psn["raw_sha256"])

            res_nvue_fb, _ev_nfb, rcpt_nfb = ztp_sn_mod._run_bootstrap_scenario(
                base / "run-pure-sn-nvue-apply-fail",
                release_dir=pure_sn_dir,
                eth0_mac="02:00:00:00:99:99",
                eeprom_sn="MT2401SN0001",
                dedicated_apply_fail=True,
            )
            self.assertEqual(0, res_nvue_fb.returncode, res_nvue_fb.stdout + res_nvue_fb.stderr)
            self.assertEqual("fallback_default", rcpt_nfb["source_kind"])
            self.assertEqual(pure_sn_sha, rcpt_nfb["failed_raw_sha256"])


class Fb10K4DockerfilePasslibShellEvalTests(unittest.TestCase):
    """`FB10-K4` real `/bin/sh` & `/bin/bash` evaluation of Dockerfile `passlib` pin extraction."""

    def _extract_passlib_shell_snippet(self) -> str:
        raw = DOCKERFILE_PATH.read_text(encoding="utf-8")
        # Join backslash-continued lines just as Docker's Dockerfile parser does for `RUN`
        joined = re.sub(r"\\\r?\n\s*", " ", raw)
        run_lines = [ln for ln in joined.splitlines() if ln.startswith("RUN ") and "passlib" in ln]
        self.assertEqual(1, len(run_lines), "Expected exactly one RUN block installing passlib in Dockerfile")
        run_cmd = run_lines[0][len("RUN ") :]
        parts = [seg.strip() for seg in run_cmd.split("&&")]
        passlib_parts = [
            seg
            for seg in parts
            if "passlib" in seg
        ]
        self.assertTrue(passlib_parts, f"No passlib commands found in: {run_cmd}")
        return " && ".join(passlib_parts)

    def test_k4_passlib_dockerfile_command_evaluates_cleanly_in_sh_and_bash(self) -> None:
        snippet = self._extract_passlib_shell_snippet()
        deps_doc = json.loads((ROOT / "infra/dependencies.json").read_text(encoding="utf-8"))
        expected_ver = deps_doc["python_distributions"]["passlib"]["version"]
        self.assertEqual("1.7.4", expected_ver)
        # Confirm requirements-issue-tracker-engine.txt header references infra/dependencies.json cleanly
        req_engine = (ROOT / "infra/requirements-issue-tracker-engine.txt").read_text(encoding="utf-8")
        self.assertIn("infra/dependencies.json", req_engine)

        with tempfile.TemporaryDirectory(prefix="fb10-k4-") as tmp:
            base = Path(tmp)
            fake_srv = base / "srv/http-ztp/infra"
            fake_srv.mkdir(parents=True)
            shutil.copy2(ROOT / "infra/dependencies.json", fake_srv / "dependencies.json")

            fake_venv_bin = base / "opt/http-ztp/venv/bin"
            fake_venv_bin.mkdir(parents=True)
            recorded_pip = base / "pip-args.json"
            fake_py = fake_venv_bin / "python"
            fake_py.write_text(
                f"#!{sys.executable}\n"
                "import json, pathlib, sys\n"
                f"pathlib.Path({str(recorded_pip)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
                encoding="utf-8",
            )
            fake_py.chmod(0o755)

            rewritten = (
                snippet.replace("/srv/http-ztp", str(base / "srv/http-ztp"))
                .replace("/opt/http-ztp/venv/bin/python", str(fake_py))
            )

            for shell_bin in ("/bin/sh", "/bin/bash"):
                with self.subTest(shell=shell_bin):
                    recorded_pip.unlink(missing_ok=True)
                    res = subprocess.run(
                        [shell_bin, "-eu", "-c", rewritten],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(0, res.returncode, f"{shell_bin} failed: {res.stderr}")
                    self.assertEqual("", res.stderr)
                    self.assertTrue(recorded_pip.is_file(), f"pip was not invoked under {shell_bin}")
                    pip_argv = json.loads(recorded_pip.read_text(encoding="utf-8"))
                    self.assertIn(f"passlib=={expected_ver}", pip_argv)

            # Empty version string in dependencies.json MUST fail closed BEFORE invoking pip!
            bad_deps = dict(deps_doc)
            bad_dists = dict(bad_deps["python_distributions"])
            bad_dists["passlib"] = {"import_names": ["passlib"], "version": ""}
            bad_deps["python_distributions"] = bad_dists
            (fake_srv / "dependencies.json").write_text(json.dumps(bad_deps), encoding="utf-8")
            for shell_bin in ("/bin/sh", "/bin/bash"):
                recorded_pip.unlink(missing_ok=True)
                bad_res = subprocess.run(
                    [shell_bin, "-eu", "-c", rewritten],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertNotEqual(0, bad_res.returncode)
                self.assertFalse(recorded_pip.exists())


class Fb10K5K6K7K8DockerLifecycleAndRuntimeTests(unittest.TestCase):
    """`FB10` `K5`..`K8` direct and end-to-end `deploy.sh` + `entrypoint.py` + `healthcheck.py` tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fb10-docker-")
        self.base = Path(self._tmp.name).resolve()
        self.bin_dir = self.base / "bin"
        self.bin_dir.mkdir(parents=True)
        self.mock_state_file = self.base / "mock-docker-state.json"
        self.host_state_dir = self.base / "host-state"
        self.bundle_dir = self.base / "bundle"
        self.bundle_dir.mkdir(parents=True)
        self.image_id = "sha256:" + ("b2c3d4e5" * 8)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _install_stateful_docker(self) -> None:
        shim = self.bin_dir / "docker"
        shim_code = f"""#!{sys.executable}
import fcntl, json, os, shutil, subprocess, sys, time
from pathlib import Path

state_path = Path({str(self.mock_state_file)!r})
state_lock_path = state_path.with_suffix(".lock")
repo_root = Path({str(ROOT)!r})

def default_state():
    return {{
        "calls": [],
        "image_present": True,
        "image_id": {self.image_id!r},
        "container": None,
        "health_rc": 0,
        "stop_rc": 0,
        "verify_stopped_rc": 0,
        "services_stopped": False,
        "restart_gate_enter": "",
        "restart_gate_release": "",
    }}

def load_state():
    with open(state_lock_path, "a+", encoding="utf-8") as lk:
        fcntl.flock(lk.fileno(), fcntl.LOCK_SH)
        if state_path.is_file():
            return json.loads(state_path.read_text(encoding="utf-8"))
    return default_state()

def update_state(fn):
    with open(state_lock_path, "a+", encoding="utf-8") as lk:
        fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
        if state_path.is_file():
            st = json.loads(state_path.read_text(encoding="utf-8"))
        else:
            st = default_state()
        res = fn(st)
        state_path.write_text(json.dumps(st, indent=2) + "\\n", encoding="utf-8")
        return res

argv = sys.argv[1:]
state = update_state(lambda s: (s.setdefault("calls", []).append(argv), s)[1])
if not argv:
    sys.exit(1)

cmd = argv[0]
if cmd == "image" and len(argv) >= 2 and argv[1] == "inspect":
    print(state["image_id"])
    sys.exit(0)

if cmd == "inspect":
    c = state.get("container")
    if not c:
        sys.stderr.write("Error: No such object\\n")
        sys.exit(1)
    fmt = ""
    if "--format" in argv:
        fmt = argv[argv.index("--format") + 1]
    elif "-f" in argv:
        fmt = argv[argv.index("-f") + 1]
    if fmt == "{{{{.State.Running}}}}":
        print("true" if c["running"] else "false")
    elif fmt == "{{{{.Image}}}}":
        print(c["image_id"])
    elif "com.nvidia.http-ztp.managed" in fmt:
        print(c["labels"].get("com.nvidia.http-ztp.managed", ""))
    elif "com.nvidia.http-ztp.host-project-dir" in fmt:
        print(c["labels"].get("com.nvidia.http-ztp.host-project-dir", ""))
    elif "com.nvidia.http-ztp.project" in fmt:
        print(c["labels"].get("com.nvidia.http-ztp.project", ""))
    else:
        print(json.dumps([{{
            "Id": c.get("id", "cid-initial-1111"),
            "Name": "/" + c["name"],
            "Image": c["image_id"],
            "State": {{"Running": c["running"], "Status": "running" if c["running"] else "exited"}},
            "Config": {{"Labels": c["labels"], "Image": c.get("image", "http-ztp:ubuntu-24.04")}},
            "Mounts": [{{"Spec": m}} for m in c.get("mounts", [])],
        }}]))
    sys.exit(0)

if cmd == "run":
    mounts, labels, envs = [], {{}}, {{}}
    name = "http-ztp"
    image = argv[-1]
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("-v", "--volume") and i + 1 < len(argv):
            mounts.append(argv[i + 1]); i += 2; continue
        if tok in ("-e", "--env") and i + 1 < len(argv):
            k, _, v = argv[i + 1].partition("="); envs[k] = v; i += 2; continue
        if tok == "--label" and i + 1 < len(argv):
            k, _, v = argv[i + 1].partition("="); labels[k] = v; i += 2; continue
        if tok == "--name" and i + 1 < len(argv):
            name = argv[i + 1]; i += 2; continue
        i += 1
    def _set_run(s):
        s["container"] = {{
            "id": "cid-run-0001",
            "name": name,
            "running": True,
            "image": image,
            "image_id": s["image_id"],
            "mounts": mounts,
            "labels": labels,
            "envs": envs,
        }}
        s["services_stopped"] = False
    update_state(_set_run)
    print("cid-run-0001")
    sys.exit(0)

if cmd == "restart":
    enter_f = state.get("restart_gate_enter") or ""
    rel_f = state.get("restart_gate_release") or ""
    if enter_f:
        Path(enter_f).write_text("entered\\n", encoding="utf-8")
    if rel_f:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not Path(rel_f).exists():
            time.sleep(0.05)
    print("http-ztp")
    sys.exit(0)

if cmd == "rm":
    update_state(lambda s: s.__setitem__("container", None))
    print("http-ztp")
    sys.exit(0)

if cmd == "cp":
    src, dst = argv[1], argv[2]
    if ":" in src:
        _, cpath = src.split(":", 1)
        shutil.copy2(cpath, dst)
    sys.exit(0)

if cmd == "exec":
    c = state.get("container")
    if not c or not c["running"]:
        sys.exit(1)
    idx = 1
    while idx < len(argv):
        t = argv[idx]
        if t in ("-e", "--env", "-u", "--user", "-w", "--workdir"):
            idx += 2; continue
        if t.startswith("-"):
            idx += 1; continue
        break
    sub = argv[idx + 1:]
    joined = " ".join(sub)
    if "stop-control-services" in joined:
        rc = int(state.get("stop_rc", 0))
        if rc == 0:
            update_state(lambda s: s.__setitem__("services_stopped", True))
        else:
            sys.stderr.write("[ERROR] simulated stop-control-services failure\\n")
        sys.exit(rc)
    if "verify-stopped" in joined:
        rc = int(state.get("verify_stopped_rc", 0))
        if rc != 0:
            sys.stderr.write("[ERROR] control services still running\\n")
        sys.exit(rc)
    if "healthcheck.py" in joined:
        rc = int(state.get("health_rc", 0))
        if rc != 0:
            sys.stderr.write("[ERROR] unhealthy container\\n")
        else:
            print('{{"healthy": true}}')
        sys.exit(rc)
    sys.exit(0)

sys.exit(0)
"""
        shim.write_text(shim_code, encoding="utf-8")
        shim.chmod(0o755)

    def _base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "PATH": f"{self.bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(self.base),
            "LC_ALL": "C",
            "LANG": "C",
            "HTTP_ZTP_HOST_STATE_DIR": str(self.host_state_dir),
            "HTTP_ZTP_BUNDLE_ROOT": str(self.bundle_dir),
        }
        if extra:
            env.update(extra)
        return env

    def test_k5_parent_flock_exclusivity_pty_confirmation_and_post_confirm_swap(self) -> None:
        self._install_stateful_docker()
        proj = self.base / "projects/site-k5"
        docker_base_mod._write_minimal_project(proj)

        up_res = subprocess.run(
            ["bash", str(DEPLOY_SH_PATH), "up", "--project-dir", str(proj), "--no-upgrade"],
            cwd=self.base,
            env=self._base_env(),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(0, up_res.returncode, up_res.stderr)

        # 1) Hold first `deploy.sh restart` inside mock `docker restart` and prove `deploy.lock` stays locked!
        enter_flag = self.base / "restart-entered.flag"
        release_flag = self.base / "restart-release.flag"
        st_doc = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
        st_doc["restart_gate_enter"] = str(enter_flag)
        st_doc["restart_gate_release"] = str(release_flag)
        self.mock_state_file.write_text(json.dumps(st_doc), encoding="utf-8")

        first_proc = subprocess.Popen(
            ["bash", str(DEPLOY_SH_PATH), "restart", "--yes"],
            cwd=self.base,
            env=self._base_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not enter_flag.exists():
                time.sleep(0.05)
            self.assertTrue(enter_flag.exists(), "First deploy.sh did not enter restart")

            lock_file = self.host_state_dir / "deploy.lock"
            self.assertTrue(lock_file.is_file())
            probe_fd = os.open(lock_file, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(probe_fd)

            # Second concurrent `deploy.sh` with `HTTP_ZTP_LOCK_TIMEOUT=0` (and explicit default DOCKER_HOST)
            # MUST fail busy immediately on the SAME unified lock!
            busy_res = subprocess.run(
                ["bash", str(DEPLOY_SH_PATH), "down", "--yes"],
                cwd=self.base,
                env=self._base_env(
                    {
                        "HTTP_ZTP_LOCK_TIMEOUT": "0",
                        "DOCKER_HOST": "unix:///var/run/docker.sock",
                    }
                ),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(1, busy_res.returncode)
            self.assertIn("lock", busy_res.stderr.casefold())

            # Forged `HTTP_ZTP_HOST_LOCK_HELD=1` from caller env without real lock FD must NOT bypass the lock!
            forged_res = subprocess.run(
                ["bash", str(DEPLOY_SH_PATH), "down", "--yes"],
                cwd=self.base,
                env=self._base_env(
                    {
                        "HTTP_ZTP_HOST_LOCK_HELD": "1",
                        "HTTP_ZTP_LOCK_TIMEOUT": "0",
                    }
                ),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(1, forged_res.returncode)
        finally:
            release_flag.write_text("go\n", encoding="utf-8")
            out1, err1 = first_proc.communicate(timeout=15)
        self.assertEqual(0, first_proc.returncode, out1 + err1)

        # Clear restart gate
        st_doc = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
        st_doc["restart_gate_enter"] = ""
        st_doc["restart_gate_release"] = ""
        self.mock_state_file.write_text(json.dumps(st_doc), encoding="utf-8")

        # 2) Interactive caller `stdin` confirmation (`down` without `--yes`):
        #    Uses real PTY (`pty.openpty()`) when available, or real interactive pipe when macOS seatbelt blocks `/dev/ptmx`.
        def _run_interactive_confirm(
            args: list[str], reply: str, *, swap_cid_before_reply: str | None = None
        ) -> tuple[int, str]:
            try:
                master_fd, slave_fd = pty.openpty()
                use_pty = True
            except OSError:
                use_pty = False

            captured = bytearray()
            replied = False
            if use_pty:
                proc = subprocess.Popen(
                    ["bash", str(DEPLOY_SH_PATH), *args],
                    cwd=self.base,
                    env=self._base_env(),
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    close_fds=True,
                )
                os.close(slave_fd)
                read_fd, write_fd = master_fd, master_fd
            else:
                in_r, in_w = os.pipe()
                out_r, out_w = os.pipe()
                proc = subprocess.Popen(
                    ["bash", str(DEPLOY_SH_PATH), *args],
                    cwd=self.base,
                    env=self._base_env({"HTTP_ZTP_ASSUME_INTERACTIVE_STDIN": "1"}),
                    stdin=in_r,
                    stdout=out_w,
                    stderr=out_w,
                    close_fds=True,
                )
                os.close(in_r)
                os.close(out_w)
                read_fd, write_fd = out_r, in_w

            try:
                end_at = time.monotonic() + 15.0
                while time.monotonic() < end_at:
                    rlist, _, _ = select.select([read_fd], [], [], 0.1)
                    if rlist:
                        try:
                            chunk = os.read(read_fd, 4096)
                        except OSError as exc:
                            if exc.errno == errno.EIO:
                                break
                            raise
                        if not chunk:
                            break
                        captured.extend(chunk)
                        if not replied and b"[y/N]:" in captured:
                            if swap_cid_before_reply is not None:
                                cur = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
                                cur["container"]["id"] = swap_cid_before_reply
                                self.mock_state_file.write_text(json.dumps(cur), encoding="utf-8")
                            os.write(write_fd, reply.encode("utf-8"))
                            if not use_pty:
                                os.close(write_fd)
                                write_fd = -1
                            replied = True
                    elif proc.poll() is not None:
                        break
                proc.wait(timeout=10)
            finally:
                if write_fd >= 0 and write_fd != read_fd:
                    os.close(write_fd)
                os.close(read_fd)
            return proc.returncode, captured.decode("utf-8", errors="replace")

        rc_no, out_no = _run_interactive_confirm(["down"], "n\n")
        self.assertEqual(1, rc_no, out_no)
        self.assertIn("[y/N]:", out_no)
        self.assertIn("aborted by operator", out_no)
        self.assertNotIn("non-interactive session", out_no)
        self.assertIsNotNone(json.loads(self.mock_state_file.read_text(encoding="utf-8"))["container"])

        #    (b) Swap container ID at prompt before "y\n" -> post-confirm re-verify aborts with 0 `docker rm`!
        rc_swap, out_swap = _run_interactive_confirm(["down"], "y\n", swap_cid_before_reply="cid-swapped-9999")
        self.assertEqual(1, rc_swap, out_swap)
        self.assertIn("changed during confirmation", out_swap)
        self.assertIsNotNone(json.loads(self.mock_state_file.read_text(encoding="utf-8"))["container"])

        #    (c) "y\n" without swap -> prompts `[y/N]:`, removes container cleanly!
        rc_yes, out_yes = _run_interactive_confirm(["down"], "y\n")
        self.assertEqual(0, rc_yes, out_yes)
        self.assertIn("[y/N]:", out_yes)
        self.assertIsNone(json.loads(self.mock_state_file.read_text(encoding="utf-8"))["container"])

    def test_k6_expected_services_apache_fatal_configured_only_and_starting_wait(self) -> None:
        entrypoint_mod = load_script("fb10_k6_entrypoint", ENTRYPOINT_PATH)
        healthcheck_mod = load_script("fb10_k6_healthcheck", HEALTHCHECK_PATH)

        fake_root = self.base / "srv/http-ztp"
        (fake_root / "infra/apache").mkdir(parents=True)
        shutil.copy2(ROOT / "infra/apache/boundary.py", fake_root / "infra/apache/boundary.py")
        for cgi_name in (
            "ztp-monitor-control.cgi",
            "switch-collection-control.cgi",
            "manual-ztp-control.cgi",
        ):
            (fake_root / "monitor").mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "monitor" / cgi_name, fake_root / "monitor" / cgi_name)

        proj = fake_root / "DAY0-Prepare/site-k6"
        docker_base_mod._write_minimal_project(proj, ztp_prefix="/ztp")
        os.symlink("site-k6", fake_root / "DAY0-Prepare/activate-project")

        boundary_conf = self.base / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
        listeners_conf = self.base / "etc/apache2/conf-enabled/http-ztp-listeners.conf"
        cgi_dir = self.base / "usr/lib/cgi-bin"
        state_dir = self.base / "var/lib/http-ztp"

        # Exact FB10-K6 reproduction: rsyslog=RUNNING, logrotate=RUNNING, apache2=FATAL, dhcpd=STOPPED!
        def fatal_runner(cmd, **_kwargs):
            argv = [str(x) for x in cmd]
            if argv[:2] == ["supervisorctl", "status"]:
                out = (
                    "rsyslog                          RUNNING   pid 11, uptime 0:05:00\n"
                    "logrotate                        RUNNING   pid 12, uptime 0:05:00\n"
                    "apache2                          FATAL     Exited too quickly (process log may have details)\n"
                    "dhcpd                            STOPPED   Not started\n"
                    "ztp-monitor                      STOPPED   Not started\n"
                    "switch-collection                STOPPED   Not started\n"
                    "manual-ztp                       STOPPED   Not started\n"
                )
                return subprocess.CompletedProcess(argv, 3, out, "")
            if "control-auth.py" in argv[0]:
                if argv[1] == "status":
                    return subprocess.CompletedProcess(argv, 0, '{"factory_records_active":true,"valid":true}\n', "")
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (
            mock.patch.object(entrypoint_mod, "DEFAULT_BOUNDARY_CONF", boundary_conf),
            mock.patch.object(entrypoint_mod, "DEFAULT_LISTENERS_CONF", listeners_conf),
            mock.patch.object(entrypoint_mod, "DEFAULT_CGI_BIN_DIR", cgi_dir),
        ):
            rec = entrypoint_mod.record_active_runtime_state(
                http_root=fake_root,
                project_dir=proj,
                deployment_scope="prod",
                state_dir=state_dir,
                runner=fatal_runner,
            )
            self.assertEqual("active", rec["mode"])
            self.assertEqual(["apache2", "dhcpd"], rec["expected_services"])

            # Both require_active=True AND require_active=False MUST fail closed on apache2=FATAL!
            for req_act in (True, False):
                with self.assertRaisesRegex(healthcheck_mod.HealthCheckError, "apache2.*FATAL"):
                    healthcheck_mod.evaluate_container_health(
                        http_root=fake_root,
                        boundary_conf_path=boundary_conf,
                        state_dir=state_dir,
                        require_active=req_act,
                        runner=fatal_runner,
                    )

            # `configured_only` mode (when `--start-services` was not requested and no service is FATAL):
            def idle_runner(cmd, **_kwargs):
                argv = [str(x) for x in cmd]
                if argv[:2] == ["supervisorctl", "status"]:
                    out = (
                        "rsyslog                          RUNNING   pid 11, uptime 0:05:00\n"
                        "logrotate                        RUNNING   pid 12, uptime 0:05:00\n"
                        "apache2                          STOPPED   Not started\n"
                        "dhcpd                            STOPPED   Not started\n"
                    )
                    return subprocess.CompletedProcess(argv, 0, out, "")
                if "control-auth.py" in argv[0]:
                    if argv[1] == "status":
                        return subprocess.CompletedProcess(argv, 0, '{"valid":true}\n', "")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            cfg_rec = entrypoint_mod.record_active_runtime_state(
                http_root=fake_root,
                project_dir=proj,
                deployment_scope="prod",
                state_dir=state_dir,
                start_services=False,
                runner=idle_runner,
            )
            self.assertEqual("configured_only", cfg_rec["mode"])
            self.assertFalse(cfg_rec["active"])

            rep_idle = healthcheck_mod.evaluate_container_health(
                http_root=fake_root,
                boundary_conf_path=boundary_conf,
                state_dir=state_dir,
                require_active=False,
                runner=idle_runner,
            )
            self.assertTrue(rep_idle["healthy"])
            with self.assertRaisesRegex(healthcheck_mod.HealthCheckError, "configured_only|active runtime required"):
                healthcheck_mod.evaluate_container_health(
                    http_root=fake_root,
                    boundary_conf_path=boundary_conf,
                    state_dir=state_dir,
                    require_active=True,
                    runner=idle_runner,
                )

            # Bounded `STARTING` wait: transitions `STARTING -> RUNNING` succeeds; stuck `STARTING` times out!
            entrypoint_mod.record_active_runtime_state(
                http_root=fake_root,
                project_dir=proj,
                deployment_scope="prod",
                state_dir=state_dir,
                start_services=True,
                runner=idle_runner,
            )
            polls = {"n": 0}

            def starting_then_running_runner(cmd, **_kwargs):
                argv = [str(x) for x in cmd]
                if argv[:2] == ["supervisorctl", "status"]:
                    polls["n"] += 1
                    st_ap = "STARTING" if polls["n"] < 3 else "RUNNING"
                    out = (
                        "rsyslog                          RUNNING   pid 11, uptime 0:00:05\n"
                        "logrotate                        RUNNING   pid 12, uptime 0:00:05\n"
                        f"apache2                          {st_ap}   pid 21, uptime 0:00:01\n"
                        "dhcpd                            RUNNING   pid 22, uptime 0:00:02\n"
                    )
                    return subprocess.CompletedProcess(argv, 0, out, "")
                if "control-auth.py" in argv[0]:
                    if argv[1] == "status":
                        return subprocess.CompletedProcess(argv, 0, '{"valid":true}\n', "")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(healthcheck_mod, "_probe_tcp_endpoint", return_value=None):
                rep_warm = healthcheck_mod.evaluate_container_health(
                    http_root=fake_root,
                    boundary_conf_path=boundary_conf,
                    state_dir=state_dir,
                    require_active=True,
                    serving_only=True,
                    runner=starting_then_running_runner,
                    startup_wait_seconds=1.0,
                    poll_interval_seconds=0.02,
                )
            self.assertTrue(rep_warm["healthy"])
            self.assertGreaterEqual(polls["n"], 3)

            def stuck_starting_runner(cmd, **_kwargs):
                argv = [str(x) for x in cmd]
                if argv[:2] == ["supervisorctl", "status"]:
                    out = (
                        "rsyslog                          RUNNING   pid 11, uptime 0:00:05\n"
                        "logrotate                        RUNNING   pid 12, uptime 0:00:05\n"
                        "apache2                          STARTING  \n"
                        "dhcpd                            RUNNING   pid 22, uptime 0:00:02\n"
                    )
                    return subprocess.CompletedProcess(argv, 0, out, "")
                if "control-auth.py" in argv[0]:
                    if argv[1] == "status":
                        return subprocess.CompletedProcess(argv, 0, '{"valid":true}\n', "")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with self.assertRaisesRegex(healthcheck_mod.HealthCheckError, "STARTING"):
                healthcheck_mod.evaluate_container_health(
                    http_root=fake_root,
                    boundary_conf_path=boundary_conf,
                    state_dir=state_dir,
                    require_active=True,
                    serving_only=True,
                    runner=stuck_starting_runner,
                    startup_wait_seconds=0.1,
                    poll_interval_seconds=0.02,
                )

        # End-to-end `deploy.sh load --start-services` when container healthcheck fails (`apache2=FATAL`) -> NO receipt!
        self._install_stateful_docker()
        host_proj = self.base / "projects/site-k6-host"
        docker_base_mod._write_minimal_project(host_proj)
        subprocess.run(
            ["bash", str(DEPLOY_SH_PATH), "up", "--project-dir", str(host_proj), "--no-upgrade"],
            cwd=self.base,
            env=self._base_env(),
            check=True,
            capture_output=True,
            text=True,
        )
        st_doc = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
        st_doc["health_rc"] = 1
        self.mock_state_file.write_text(json.dumps(st_doc), encoding="utf-8")

        load_fail = subprocess.run(
            ["bash", str(DEPLOY_SH_PATH), "load", "--deployment-scope", "prod", "--no-upgrade", "--start-services"],
            cwd=self.base,
            env=self._base_env(),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(1, load_fail.returncode)
        self.assertFalse((self.host_state_dir / "docker-load-receipt.json").exists())

    def test_k7_archive_prestop_validation_and_stop_control_services_verification(self) -> None:
        entrypoint_mod = load_script("fb10_k7_entrypoint", ENTRYPOINT_PATH)
        state_dir = self.base / "k7-state"
        state_dir.mkdir(parents=True)
        (state_dir / "active-runtime.json").write_text(
            json.dumps(
                {
                    "active": True,
                    "mode": "active",
                    "project": "site-k7",
                    "services": ["apache2", "dhcpd"],
                    "expected_services": ["apache2", "dhcpd"],
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # 1) Inject 5x rc=1 into `stop_control_services`: MUST raise EntrypointError and NEVER mark active=False / services=[]!
        def fail_stop_runner(cmd, **_kwargs):
            argv = [str(x) for x in cmd]
            if argv[:2] == ["supervisorctl", "status"]:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "apache2 RUNNING pid 21, uptime 0:10:00\ndhcpd STOPPED Not started\n",
                    "",
                )
            return subprocess.CompletedProcess(argv, 1, "", "socket error")

        with self.assertRaises(entrypoint_mod.EntrypointError) as ctx:
            entrypoint_mod.stop_control_services(state_dir=state_dir, runner=fail_stop_runner)
        self.assertIn("apache2", str(ctx.exception))
        persisted_bad = json.loads((state_dir / "active-runtime.json").read_text(encoding="utf-8"))
        self.assertTrue(persisted_bad["active"])
        self.assertIn("apache2", persisted_bad["services"])
        self.assertTrue(persisted_bad.get("recovery_hint"))

        # 2) Already-STOPPED ("ERROR (not running)") with verified STOPPED status succeeds cleanly!
        def already_stopped_runner(cmd, **_kwargs):
            argv = [str(x) for x in cmd]
            if argv[:2] == ["supervisorctl", "stop"]:
                return subprocess.CompletedProcess(argv, 1, f"{argv[2]}: ERROR (not running)\n", "")
            if argv[:2] == ["supervisorctl", "status"]:
                return subprocess.CompletedProcess(
                    argv,
                    3,
                    "\n".join(f"{s} STOPPED Not started" for s in entrypoint_mod.SUPERVISOR_MANAGED_SERVICES) + "\n",
                    "",
                )
            return subprocess.CompletedProcess(argv, 0, "", "")

        entrypoint_mod.stop_control_services(state_dir=state_dir, runner=already_stopped_runner, verify_status=True)
        persisted_ok = json.loads((state_dir / "active-runtime.json").read_text(encoding="utf-8"))
        self.assertFalse(persisted_ok["active"])
        self.assertEqual([], persisted_ok["services"])
        self.assertTrue(persisted_ok["all_control_services_stopped"])

        # 3) End-to-end `deploy.sh archive --stop-services`:
        #    (a) `-o /path/where/parent/is/regular_file/out.tar.gz` fails BEFORE calling `stop-control-services`!
        self._install_stateful_docker()
        proj = self.base / "projects/site-k7"
        docker_base_mod._write_minimal_project(proj)
        subprocess.run(
            ["bash", str(DEPLOY_SH_PATH), "up", "--project-dir", str(proj), "--no-upgrade"],
            cwd=self.base,
            env=self._base_env(),
            check=True,
            capture_output=True,
            text=True,
        )

        regular_blocker = self.base / "not-a-directory"
        regular_blocker.write_text("blocker\n", encoding="utf-8")
        bad_out = regular_blocker / "sub/archive.tar.gz"
        res_parent_file = subprocess.run(
            ["bash", str(DEPLOY_SH_PATH), "archive", "--stop-services", "--yes", "-o", str(bad_out)],
            cwd=self.base,
            env=self._base_env(),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(1, res_parent_file.returncode)
        st_after_parent = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
        self.assertFalse(st_after_parent["services_stopped"], "Services MUST NOT be stopped when output parent is invalid!")
        self.assertFalse(
            any("stop-control-services" in " ".join(c) for c in st_after_parent["calls"]),
            st_after_parent["calls"],
        )

        #    (b) Insufficient host free disk space fails BEFORE calling `stop-control-services`!
        res_nospc = subprocess.run(
            [
                "bash",
                str(DEPLOY_SH_PATH),
                "archive",
                "--stop-services",
                "--yes",
                "-o",
                str(self.base / "backups/nospc.tar.gz"),
            ],
            cwd=self.base,
            env=self._base_env({"HTTP_ZTP_TEST_HOST_FREE_BYTES": "512"}),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(1, res_nospc.returncode)
        self.assertIn("space", res_nospc.stderr.casefold())
        st_after_nospc = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
        self.assertFalse(st_after_nospc["services_stopped"])

        #    (c) Broken external project input symlink fails BEFORE calling `stop-control-services`!
        os.symlink(self.base / "nonexistent-external.xlsx", proj / "p2p.xlsx")
        try:
            res_bad_sym = subprocess.run(
                [
                    "bash",
                    str(DEPLOY_SH_PATH),
                    "archive",
                    "--stop-services",
                    "--yes",
                    "-o",
                    str(self.base / "backups/badsym.tar.gz"),
                ],
                cwd=self.base,
                env=self._base_env(),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(1, res_bad_sym.returncode)
            st_after_sym = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
            self.assertFalse(st_after_sym["services_stopped"])
        finally:
            (proj / "p2p.xlsx").unlink(missing_ok=True)

        #    (d) Simulated `stop-control-services` rc=1 OR `verify-stopped` rc=1 fails closed without producing archive!
        for fail_field in ("stop_rc", "verify_stopped_rc"):
            st_cur = json.loads(self.mock_state_file.read_text(encoding="utf-8"))
            st_cur["stop_rc"] = 1 if fail_field == "stop_rc" else 0
            st_cur["verify_stopped_rc"] = 1 if fail_field == "verify_stopped_rc" else 0
            self.mock_state_file.write_text(json.dumps(st_cur), encoding="utf-8")
            cand_out = self.base / f"backups/fail-{fail_field}.tar.gz"
            res_stop_fail = subprocess.run(
                ["bash", str(DEPLOY_SH_PATH), "archive", "--stop-services", "--yes", "-o", str(cand_out)],
                cwd=self.base,
                env=self._base_env(),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(1, res_stop_fail.returncode)
            self.assertFalse(cand_out.exists())

        #    (e) Static check: deploy.sh streams tar members via `dst_tf.addfile(member, extracted)`, not `extracted.read()`!
        deploy_text = DEPLOY_SH_PATH.read_text(encoding="utf-8")
        self.assertNotIn("io.BytesIO(extracted.read())", deploy_text)
        self.assertIn("dst_tf.addfile(member, extracted)", deploy_text)

    def test_k8_runtime_env_persistence_across_load_exec_service_and_restart(self) -> None:
        entrypoint_mod = load_script("fb10_k8_entrypoint", ENTRYPOINT_PATH)
        healthcheck_mod = load_script("fb10_k8_healthcheck", HEALTHCHECK_PATH)
        load_mod = load_script("fb10_k8_load", ROOT / "DAY0-Prepare/11-load.py")

        fake_root = self.base / "srv/http-ztp"
        (fake_root / "infra/apache").mkdir(parents=True)
        shutil.copy2(ROOT / "infra/apache/boundary.py", fake_root / "infra/apache/boundary.py")
        for cgi_name in (
            "ztp-monitor-control.cgi",
            "switch-collection-control.cgi",
            "manual-ztp-control.cgi",
        ):
            (fake_root / "monitor").mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "monitor" / cgi_name, fake_root / "monitor" / cgi_name)

        proj = fake_root / "DAY0-Prepare/site-k8"
        docker_base_mod._write_minimal_project(proj)
        os.symlink("site-k8", fake_root / "DAY0-Prepare/activate-project")
        (proj / "99-output-ztp").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-ztp/current-release.json").write_text(
            json.dumps({"schema_version": 2, "release_id": "20261219_180000-k8"}) + "\n",
            encoding="utf-8",
        )

        state_dir = self.base / "var/lib/http-ztp"
        boundary_conf = self.base / "etc/apache2/conf-enabled/http-ztp-public-boundary.conf"
        listeners_conf = self.base / "etc/apache2/conf-enabled/http-ztp-listeners.conf"
        cgi_dir = self.base / "usr/lib/cgi-bin"

        with (
            mock.patch.object(entrypoint_mod, "DEFAULT_STATE_DIR", state_dir),
            mock.patch.object(entrypoint_mod, "DEFAULT_BOUNDARY_CONF", boundary_conf),
            mock.patch.object(entrypoint_mod, "DEFAULT_LISTENERS_CONF", listeners_conf),
            mock.patch.object(entrypoint_mod, "DEFAULT_CGI_BIN_DIR", cgi_dir),
        ):
            # 1) Container initially created with `prod` (default interval 30s)
            entrypoint_mod.ensure_initial_runtime_env(
                state_dir=state_dir,
                environ={
                    "HTTP_ZTP_PROJECT_NAME": "site-k8",
                    "HTTP_ZTP_DEPLOYMENT_SCOPE": "prod",
                    "HTTP_ZTP_SCOPE": "prod",
                },
            )
            init_env = json.loads((state_dir / "runtime-env.json").read_text(encoding="utf-8"))
            self.assertEqual("prod", init_env["worker_scope"])
            self.assertEqual(30, init_env["ztp_monitor_interval"])
            self.assertEqual(0o600, stat.S_IMODE((state_dir / "runtime-env.json").lstat().st_mode))

            # 2) `deploy.sh load` requests `air` and `17s` interval:
            rc_prep = entrypoint_mod.main(
                [
                    "--http-root",
                    str(fake_root),
                    "prepare-load",
                    "-p",
                    "site-k8",
                    "--deployment-scope",
                    "air",
                    "--ztp-monitor-scope",
                    "air",
                    "--monitor-interval",
                    "17",
                    "--start-services",
                    "--start-ztp-monitor",
                ]
            )
            self.assertEqual(0, rc_prep)

            # 3) `11-load.py::_start_supervisor_program` runs inside `docker exec -e HTTP_ZTP_SCOPE=air -e HTTP_ZTP_MONITOR_INTERVAL=17`
            started_supervisor_svcs: list[tuple[str, str]] = []

            class FakeSupBackend:
                name = "supervisor"

                @staticmethod
                def is_active(_svc: str) -> bool:
                    return False

                @staticmethod
                def start(svc: str) -> None:
                    started_supervisor_svcs.append(("start", svc))

            with mock.patch.dict(
                os.environ,
                {"HTTP_ZTP_SCOPE": "air", "HTTP_ZTP_MONITOR_INTERVAL": "17"},
            ):
                self.assertTrue(
                    load_mod._start_supervisor_program(
                        "ztp-monitor",
                        "air",
                        runtime_backend=FakeSupBackend(),
                        monitor_interval=17,
                    )
                )
                self.assertTrue(
                    load_mod._start_supervisor_program("switch-collection", "air", runtime_backend=FakeSupBackend())
                )
                self.assertTrue(
                    load_mod._start_supervisor_program("manual-ztp", "air", runtime_backend=FakeSupBackend())
                )
            self.assertEqual(
                [("start", "ztp-monitor"), ("start", "switch-collection"), ("start", "manual-ztp")],
                started_supervisor_svcs,
            )

            # 4) Supervisor PID 1 STILL has stale startup env (`HTTP_ZTP_SCOPE=prod`, no `HTTP_ZTP_MONITOR_INTERVAL`)!
            #    Capture `exec_service` argv for all 3 workers: MUST use `air` and `17` from `runtime-env.json`!
            class _ExecCaptured(Exception):
                def __init__(self, argv: Sequence[str]):
                    self.argv = tuple(argv)

            captured_by_svc: dict[str, tuple[str, ...]] = {}
            stale_sup_env = {"HTTP_ZTP_ROOT": str(fake_root), "HTTP_ZTP_SCOPE": "prod"}
            for svc in ("ztp-monitor", "switch-collection", "manual-ztp"):
                with (
                    mock.patch.dict(os.environ, stale_sup_env, clear=False),
                    mock.patch.dict(os.environ, {}, clear=False),
                ):
                    os.environ.pop("HTTP_ZTP_MONITOR_INTERVAL", None)
                    with (
                        mock.patch.object(entrypoint_mod.os, "chdir"),
                        mock.patch.object(
                            entrypoint_mod.os,
                            "execv",
                            side_effect=lambda _exe, av: (_ for _ in ()).throw(_ExecCaptured(av)),
                        ),
                    ):
                        try:
                            entrypoint_mod.exec_service(svc, http_root=fake_root, state_dir=state_dir)
                        except _ExecCaptured as cap:
                            captured_by_svc[svc] = cap.argv

            mon_argv = captured_by_svc["ztp-monitor"]
            self.assertEqual("17", mon_argv[mon_argv.index("--watch") + 1], mon_argv)
            self.assertEqual("air", mon_argv[mon_argv.index("--scope") + 1], mon_argv)
            sw_argv = captured_by_svc["switch-collection"]
            self.assertEqual("air", sw_argv[sw_argv.index("--scope") + 1], sw_argv)
            man_argv = captured_by_svc["manual-ztp"]
            self.assertEqual("air", man_argv[man_argv.index("--scope") + 1], man_argv)

            # 5) `post-load` binds `release_id` and records active workers + Apache/DHCP
            def all_running_runner(cmd, **_kwargs):
                argv = [str(x) for x in cmd]
                if argv[:2] == ["supervisorctl", "status"]:
                    out = (
                        "rsyslog                          RUNNING   pid 11, uptime 0:05:00\n"
                        "logrotate                        RUNNING   pid 12, uptime 0:05:00\n"
                        "apache2                          RUNNING   pid 21, uptime 0:05:00\n"
                        "dhcpd                            RUNNING   pid 22, uptime 0:05:00\n"
                        f"ztp-monitor                      RUNNING   pid {os.getpid()}, uptime 0:05:00\n"
                        f"switch-collection                RUNNING   pid {os.getpid()}, uptime 0:05:00\n"
                        f"manual-ztp                       RUNNING   pid {os.getpid()}, uptime 0:05:00\n"
                    )
                    return subprocess.CompletedProcess(argv, 0, out, "")
                if "control-auth.py" in argv[0]:
                    if argv[1] == "status":
                        return subprocess.CompletedProcess(argv, 0, '{"valid":true}\n', "")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(entrypoint_mod.subprocess, "run", side_effect=all_running_runner):
                rc_post = entrypoint_mod.main(
                    [
                        "--http-root",
                        str(fake_root),
                        "post-load",
                        "-p",
                        "site-k8",
                        "--deployment-scope",
                        "air",
                        "--ztp-monitor-scope",
                        "air",
                        "--monitor-interval",
                        "17",
                        "--start-services",
                        "--start-ztp-monitor",
                    ]
                )
            self.assertEqual(0, rc_post)
            saved_rt_env = json.loads((state_dir / "runtime-env.json").read_text(encoding="utf-8"))
            self.assertEqual("20261219_180000-k8", saved_rt_env["release_id"])

            # 6) Simulate `deploy.sh restart`: `ensure_initial_runtime_env` MUST NOT clobber `air`/`17` with stale `prod`!
            entrypoint_mod.ensure_initial_runtime_env(
                state_dir=state_dir,
                environ={
                    "HTTP_ZTP_PROJECT_NAME": "site-k8",
                    "HTTP_ZTP_DEPLOYMENT_SCOPE": "prod",
                    "HTTP_ZTP_SCOPE": "prod",
                },
            )
            after_restart_env = json.loads((state_dir / "runtime-env.json").read_text(encoding="utf-8"))
            self.assertEqual("air", after_restart_env["worker_scope"])
            self.assertEqual(17, after_restart_env["ztp_monitor_interval"])

            resumed_calls: list[list[str]] = []
            entrypoint_mod.resume_services(
                http_root=fake_root,
                state_dir=state_dir,
                runner=lambda cmd, **_kw: (resumed_calls.append([str(x) for x in cmd]), SimpleNamespace(returncode=0))[1],
            )
            for expected_svc in ("apache2", "dhcpd", "ztp-monitor", "switch-collection", "manual-ztp"):
                self.assertIn(["supervisorctl", "start", expected_svc], resumed_calls)

            # Re-exec `ztp-monitor` after restart still gets `air` and `17`!
            with (
                mock.patch.dict(os.environ, stale_sup_env, clear=False),
                mock.patch.object(entrypoint_mod.os, "chdir"),
                mock.patch.object(
                    entrypoint_mod.os,
                    "execv",
                    side_effect=lambda _exe, av: (_ for _ in ()).throw(_ExecCaptured(av)),
                ),
            ):
                os.environ.pop("HTTP_ZTP_MONITOR_INTERVAL", None)
                try:
                    entrypoint_mod.exec_service("ztp-monitor", http_root=fake_root, state_dir=state_dir)
                except _ExecCaptured as cap_after:
                    self.assertEqual("17", cap_after.argv[cap_after.argv.index("--watch") + 1])
                    self.assertEqual("air", cap_after.argv[cap_after.argv.index("--scope") + 1])

            # 7) Healthcheck passes when worker args match `runtime-env.json`, and fails closed if worker args drifted!
            with mock.patch.object(healthcheck_mod, "_probe_tcp_endpoint", return_value=None):
                ok_rep = healthcheck_mod.evaluate_container_health(
                    http_root=fake_root,
                    boundary_conf_path=boundary_conf,
                    state_dir=state_dir,
                    require_active=True,
                    serving_only=True,
                    runner=all_running_runner,
                )
            self.assertTrue(ok_rep["healthy"])

            # Tamper recorded worker argv to `prod` / `30` -> healthcheck MUST fail closed!
            (state_dir / "worker-ztp-monitor.json").write_text(
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "service": "ztp-monitor",
                        "argv": [
                            sys.executable,
                            "-u",
                            str(fake_root / "DAY0-Prepare/12-ztp-monitor.py"),
                            str(proj),
                            "--watch",
                            "30",
                            "--scope",
                            "prod",
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            with (
                mock.patch.object(healthcheck_mod, "_probe_tcp_endpoint", return_value=None),
                self.assertRaisesRegex(healthcheck_mod.HealthCheckError, "ztp-monitor.*(?:watch|scope)"),
            ):
                healthcheck_mod.evaluate_container_health(
                    http_root=fake_root,
                    boundary_conf_path=boundary_conf,
                    state_dir=state_dir,
                    require_active=True,
                    serving_only=True,
                    runner=all_running_runner,
                )


if __name__ == "__main__":
    unittest.main()
