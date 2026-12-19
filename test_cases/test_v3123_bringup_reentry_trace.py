#!/usr/bin/env python3
"""v3.1.23 WT-23-1D contract & workflow tests (`DYN-4` bringup state v2 + `ET-2` trace hooks).

Covers:
1. `DYN-4` (`tools/bringup_state.py` + `infiniband/bringup/bringup.py`):
   - `device-state.json` `schema_version: 2` (`bound_identity` with `mac | sn | mac+sn | ip_only`
     and `.22 FB8-N8` deterministic UFM primary/secondary role resolution; stage-level
     `completed_target_version`, `verified_component_evidence`, `recheck_required`);
   - Legacy `schema_version: 1` read compatibility, conservative `v1 -> v2` in-memory migration,
     and strict `--plan` / P4 `"no"` cancel zero-disk-write boundary (`v1` file untouched on disk,
     upgraded atomically to `v2` ONLY after confirmed `--apply` + preflight target compliance);
   - `identity_mode`-aware completeness: pure-SN (`eth0_mac == ""`, `sn != ""`) requires ONLY `sn`
     and NEVER triggers permanent `recheck_required` due to empty `eth0_mac`;
   - Smart Re-Entry Rule 1 (DOA/RMA hardware identity change): resets ONLY the replaced device
     to `ready` (cascading UFM HA peer's `ha` & `collect` to waiting-for-pair when a UFM node is
     replaced), keeping all other unchanged devices 100% `finished`;
   - Smart Re-Entry Rule 2 (Canary -> Fleet target version bump in `01-global.yaml` across `os`,
     `bios`, `cpld`, and UFM `upgrade`): resets ONLY the bumped stage to `ready` while keeping
     upstream `initial_setup` / `config` `finished` and marking downstream dependent stages
     `recheck_required: True`.
2. `ET-2` (`tools/project_loader.py` + `bringup.py` + 8 standalone CLI entrypoints):
   - `EVO-012` lazy fail-open `exec_trace` imports (zero `ImportError` when scripts are copied
     into isolated directories without `tools/exec_trace.py`, zero trace files on `--help`/`-h`,
     and zero unintended trace side effects inside `unittest` when trace is not enabled);
   - `project_loader` (`resolve_project_dir` / `load_project_context`) automatic entrypoint trace
     activation and standalone CLI (`bcm-device-sync.py`, `hotfix.py`, `tar-for-download.py`,
     `nmx-setup.py`, `infra-setup.py`, `initial-setup.py`, `upgrade.py`, `ufm-setup-upgrade.py`);
   - Real subprocess `HTTP_TRACE=light` workflow on `bringup.py --plan` propagating
     `HTTP_TRACE_SESSION_ID` to child scripts so parent `session.json` (`subprocesses` +
     `children`) and child `children/*.json` + `metrics-30d.jsonl` correlate under one session.
"""

from __future__ import annotations

import copy
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
BRINGUP_DIR = REPO_ROOT / "infiniband" / "bringup"
for _entry in (str(REPO_ROOT), str(TOOLS_DIR), str(BRINGUP_DIR)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from infiniband.bringup import bringup as bringup_cli  # noqa: E402
from test_cases import test_v3121_bringup_cli_workflow as bu_wf_mod  # noqa: E402
from tools import bringup_family_ibsw as ibsw_fam  # noqa: E402
from tools import bringup_state as bs  # noqa: E402
from tools import exec_trace  # noqa: E402
from tools import project_loader  # noqa: E402


CSV_V2_SN_HEADER = "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn\n"

STANDALONE_ENTRYPOINTS = (
    REPO_ROOT / "infiniband/bringup/bringup.py",
    REPO_ROOT / "infra/infra-setup.py",
    REPO_ROOT / "tools/hotfix.py",
    REPO_ROOT / "tools/tar-for-download.py",
    REPO_ROOT / "tools/bcm-device-sync.py",
    REPO_ROOT / "nvlink/bringup/nmx-setup/nmx-setup.py",
    REPO_ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py",
    REPO_ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py",
    REPO_ROOT / "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py",
)


def _expand_short_sn_row_to_v2_template(short_row: str, template_cols: list[str]) -> list[str]:
    """Expand an 8-col `hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,sn` row to full v2 template columns."""
    parts = [c.strip() for c in short_row.split(",")]
    while len(parts) < 8:
        parts.append("")
    full = [""] * len(template_cols)
    for col_name, col_val in (
        ("hostname", parts[0]),
        ("type", parts[1]),
        ("template", parts[2]),
        ("eth0_ip", parts[3]),
        ("eth0_gw", parts[5]),
        ("eth0_mac", parts[6]),
        ("sn", parts[7]),
    ):
        full[template_cols.index(col_name)] = col_val
    full[template_cols.index("eth0_ip") + 1] = parts[4]
    return full


def _write_project_with_sn_and_ufm(
    proj: Path,
    *,
    ib_rows: list[str],
    os_ver: str = "25.03.2008",
    bios_ver: str = "0ACQF_06.01.009",
    cpld_rev: str = "CPLD000123_REV0400",
    ufm_ver: str = "2.6.1-5",
) -> None:
    import csv

    proj.mkdir(parents=True, exist_ok=True)
    (proj / "p2p.xlsx").write_bytes(b"synthetic-p2p-v3123")
    tpl_header = (
        (REPO_ROOT / "DAY0-Prepare/template/02-devices_config.csv")
        .read_text(encoding="utf-8")
        .splitlines()[0]
        .split(",")
    )
    with (proj / "ib.csv").open("w", newline="", encoding="utf-8") as fh_ib:
        w_ib = csv.writer(fh_ib, lineterminator="\n")
        w_ib.writerow(tpl_header)
        for r in ib_rows:
            w_ib.writerow(_expand_short_sn_row_to_v2_template(r, tpl_header))

    with (proj / "02-devices_config.csv").open("w", newline="", encoding="utf-8") as fh_m:
        w_m = csv.writer(fh_m, lineterminator="\n")
        w_m.writerow(tpl_header)
        for r in ib_rows:
            w_m.writerow(_expand_short_sn_row_to_v2_template(r.replace(",eth_jump,", ",eth,"), tpl_header))

    (proj / "02-dhcp-subnet_config.csv").write_text(
        "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip\n"
        "oob,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.150,192.0.2.1,192.0.2.250\n",
        encoding="utf-8",
    )

    global_doc = {
        "schema_version": 2,
        "common": {
            "mgmt": {
                "http": {
                    "status": "enabled",
                    "address": "192.0.2.250",
                    "port": 80,
                    "http_root": str(proj.parents[1]),
                }
            }
        },
        "switches": [
            {
                "ib": {
                    "version": os_ver.replace(".", "-"),
                    "upgrade": {
                        "package_dir": str(proj),
                        "packages": {
                            "os": {
                                "sub_dir": "image",
                                "files": [{"file": f"nvos-{os_ver}.bin", "version": os_ver}],
                            },
                            "bios": {"auto_update": True, "version": bios_ver},
                            "cpld": {
                                "sub_dir": "firmware",
                                "burn": {"file": f"FUI1_BURN_{cpld_rev}.vme"},
                                "refresh": {"file": f"FUI1_REFRESH_{cpld_rev}.vme"},
                            },
                        },
                    },
                }
            }
        ],
        "servers": [
            {
                "ufm": {
                    "version": ufm_ver,
                    "vip": "192.0.2.60",
                    "interfaces": {
                        "alias": {"eth0": "eno8303"},
                        "primary": {
                            "ipmi": {"address": "192.0.2.64/24"},
                            "eno8403": "198.51.100.1/30",
                            "ib0": "203.0.113.1/24",
                        },
                        "secondary": {
                            "ipmi": {"address": "192.0.2.65/24"},
                            "eno8403": "198.51.100.2/30",
                            "ib0": "203.0.113.2/24",
                        },
                    },
                }
            }
        ],
    }
    (proj / "01-global.yaml").write_text(json.dumps(global_doc, indent=2) + "\n", encoding="utf-8")


class BringupStateV2SchemaAndMigrationTests(unittest.TestCase):
    """Direct contract tests for `tools/bringup_state.py` `schema_version: 2` and smart re-entry."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt23-1d-state-")
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name).resolve() / "DAY0-Prepare" / "site-v2"
        self.project.mkdir(parents=True, mode=0o700)

    def test_v2_initial_state_bound_identity_modes_and_fb8_n8_ufm_role_preservation(self) -> None:
        self.assertEqual(2, bs.STATE_SCHEMA_VERSION)

        # Preserve .22 FB8-N8: 0 or 2 primary-label matches in paired UFM MUST raise DeviceStateError!
        for ambiguous in (
            ["ufm-node-a", "ufm-node-b"],
            ["pod-primary", "pod-ufm01"],
            ["pod-ufm01", "pod-primary"],
        ):
            with self.subTest(ambiguous=ambiguous), self.assertRaises(bs.DeviceStateError):
                bs.create_initial_device_state(ufm_devices=ambiguous)

        doc = bs.create_initial_device_state(
            ib_devices=[
                {"hostname": "ib-sn-01", "eth0_mac": "", "sn": "mt2601ibsn01"},
                {"hostname": "ib-mac-02", "eth0_mac": "02-00-00-00-01-12", "sn": ""},
                {"hostname": "ib-dual-03", "eth0_mac": "02:00:00:00:01:13", "sn": "MT2601IBDU03"},
                "ib-iponly-04",
            ],
            ufm_devices=[
                {"hostname": "site-ufm02", "eth0_mac": "02:00:00:00:02:02", "sn": "MT2601UFM002"},
                {"hostname": "site-ufm01", "eth0_mac": "", "sn": "MT2601UFM001"},
            ],
            now="2026-12-19T10:00:00Z",
        )
        self.assertEqual(2, doc["schema_version"])
        devs = doc["devices"]

        self.assertEqual(
            {"identity_mode": "sn", "eth0_mac": "", "sn": "MT2601IBSN01", "ufm_role": None},
            devs["ib-sn-01"]["bound_identity"],
        )
        self.assertEqual(
            {"identity_mode": "mac", "eth0_mac": "02:00:00:00:01:12", "sn": "", "ufm_role": None},
            devs["ib-mac-02"]["bound_identity"],
        )
        self.assertEqual(
            {"identity_mode": "mac+sn", "eth0_mac": "02:00:00:00:01:13", "sn": "MT2601IBDU03", "ufm_role": None},
            devs["ib-dual-03"]["bound_identity"],
        )
        self.assertEqual(
            {"identity_mode": "ip_only", "eth0_mac": "", "sn": "", "ufm_role": None},
            devs["ib-iponly-04"]["bound_identity"],
        )
        self.assertEqual(
            {"identity_mode": "sn", "eth0_mac": "", "sn": "MT2601UFM001", "ufm_role": "primary"},
            devs["site-ufm01"]["bound_identity"],
        )
        self.assertEqual(
            {"identity_mode": "mac+sn", "eth0_mac": "02:00:00:00:02:02", "sn": "MT2601UFM002", "ufm_role": "secondary"},
            devs["site-ufm02"]["bound_identity"],
        )

        # Every IB and UFM stage carries completed_target_version, verified_component_evidence, recheck_required
        for host, entry in devs.items():
            for st_name, st in entry["stages"].items():
                self.assertIn("completed_target_version", st, f"{host}.{st_name}")
                self.assertIn("verified_component_evidence", st, f"{host}.{st_name}")
                self.assertIs(False, st["recheck_required"], f"{host}.{st_name}")

        # Single-node UFM sets bound_identity.ufm_role to None while keeping role="standalone"
        solo = bs.create_initial_device_state(
            ufm_devices=[{"hostname": "ufm-solo", "sn": "MT2601SOLO01"}],
            now="2026-12-19T10:00:00Z",
        )
        self.assertEqual("standalone", solo["devices"]["ufm-solo"]["role"])
        self.assertIsNone(solo["devices"]["ufm-solo"]["bound_identity"]["ufm_role"])
        self.assertEqual("sn", solo["devices"]["ufm-solo"]["bound_identity"]["identity_mode"])

    def test_v1_legacy_read_compat_and_pure_sn_completeness_without_false_recheck(self) -> None:
        v1_raw = {
            "schema_version": 1,
            "updated_at": "2026-12-18T12:00:00Z",
            "run_id": "20261218-120000",
            "config_mode": "patch",
            "ufm_cluster": {"mode": "single", "primary": "ufm-solo", "secondary": None},
            "devices": {
                "ib-sn-01": {
                    "family": "ib",
                    "in_scope": True,
                    "stages": {
                        s: {
                            "state": "finished",
                            "updated_at": "2026-12-18T12:00:00Z",
                            "reason": "done in v1",
                            "attempts": 0,
                            "next_at": None,
                            **({"mode": "patch"} if s == "initial_setup" else {}),
                        }
                        for s in bs.IB_STAGES
                    },
                },
                "ufm-solo": {
                    "family": "ufm",
                    "role": "standalone",
                    "in_scope": True,
                    "stages": {
                        s: {
                            "state": "finished",
                            "updated_at": "2026-12-18T12:00:00Z",
                            "reason": bs.SINGLE_NODE_HA_REASON if s == "ha" else "done in v1",
                            "attempts": 0,
                            "next_at": None,
                        }
                        for s in bs.UFM_STAGES
                    },
                },
            },
        }
        out_dir = self.project / "99-output-bringup"
        out_dir.mkdir(parents=True, mode=0o700)
        state_path = out_dir / "device-state.json"
        v1_bytes = (json.dumps(v1_raw, indent=2) + "\n").encode("utf-8")
        state_path.write_bytes(v1_bytes)
        os.chmod(state_path, 0o600)

        # 1) load_device_state succeeds on schema_version: 1 with zero disk write
        loaded = bs.load_device_state(self.project)
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(1, loaded["schema_version"])
        self.assertEqual(v1_bytes, state_path.read_bytes())

        # 2) In-memory v1 -> v2 migration marks finished v1 stages lacking bindings as recheck_required: True
        identities = {
            "ib-sn-01": {"eth0_mac": "", "sn": "MT2601IBSN01"},
            "ufm-solo": {"eth0_mac": "02:00:00:00:05:01", "sn": ""},
        }
        targets = {
            "os": "25.03.2008",
            "bios": "0ACQF_06.01.009",
            "cpld": None,
            "ufm_upgrade": "2.6.1-5",
        }
        migrated = bs.reconcile_for_rerun(
            loaded,
            config_mode="patch",
            device_identities=identities,
            target_versions=targets,
            now="2026-12-19T10:05:00Z",
        )
        self.assertEqual(2, migrated["schema_version"])
        self.assertEqual(v1_bytes, state_path.read_bytes(), "in-memory migration must NEVER touch v1 file on disk")
        self.assertEqual("sn", migrated["devices"]["ib-sn-01"]["bound_identity"]["identity_mode"])
        for s in bs.IB_STAGES:
            self.assertTrue(migrated["devices"]["ib-sn-01"]["stages"][s]["recheck_required"], s)
            self.assertEqual("finished", migrated["devices"]["ib-sn-01"]["stages"][s]["state"])
        self.assertFalse(bs.is_device_completed(migrated["devices"]["ib-sn-01"]))
        # Single-node UFM ha stage does not require hardware HA recheck
        self.assertFalse(migrated["devices"]["ufm-solo"]["stages"]["ha"]["recheck_required"])
        self.assertTrue(migrated["devices"]["ufm-solo"]["stages"]["config"]["recheck_required"])
        self.assertTrue(migrated["devices"]["ufm-solo"]["stages"]["upgrade"]["recheck_required"])

        # 3) After precheck/apply confirms compliance on pure-SN device (eth0_mac == ""),
        #    subsequent reruns MUST keep recheck_required == False (never false-triggering on empty MAC)!
        verified = copy.deepcopy(migrated)
        for s in bs.IB_STAGES:
            verified = bs.update_stage_state(
                verified,
                "ib-sn-01",
                s,
                "finished",
                mode="patch" if s == "initial_setup" else None,
                completed_target_version=targets.get(s),
                verified_component_evidence={"verified": True, "stage": s},
                recheck_required=False,
                now="2026-12-19T10:06:00Z",
            )
        for s in ("config", "upgrade", "collect"):
            verified = bs.update_stage_state(
                verified,
                "ufm-solo",
                s,
                "finished",
                completed_target_version=targets["ufm_upgrade"] if s == "upgrade" else None,
                verified_component_evidence={"verified": True, "stage": s},
                recheck_required=False,
                now="2026-12-19T10:06:00Z",
            )
        self.assertTrue(bs.is_device_completed(verified["devices"]["ib-sn-01"]))

        rerun_sn = bs.reconcile_for_rerun(
            verified,
            config_mode="patch",
            device_identities=identities,
            target_versions=targets,
            now="2026-12-19T10:10:00Z",
        )
        for s in bs.IB_STAGES:
            st_obj = rerun_sn["devices"]["ib-sn-01"]["stages"][s]
            self.assertEqual("finished", st_obj["state"], s)
            self.assertFalse(st_obj["recheck_required"], f"pure-SN stage {s} must NOT be recheck_required")
        self.assertTrue(bs.is_device_completed(rerun_sn["devices"]["ib-sn-01"]))

    def _build_completed_fleet_v2(self) -> tuple[dict[str, object], dict[str, dict[str, str]], dict[str, str]]:
        identities = {
            "ib-mac-01": {"eth0_mac": "02:00:00:00:01:01", "sn": ""},
            "ib-sn-02": {"eth0_mac": "", "sn": "MT2601IBSN02"},
            "ib-dual-03": {"eth0_mac": "02:00:00:00:01:03", "sn": "MT2601IBDU03"},
            "site-ufm01": {"eth0_mac": "02:00:00:00:02:01", "sn": "MT2601UFM001"},
            "site-ufm02": {"eth0_mac": "02:00:00:00:02:02", "sn": "MT2601UFM002"},
        }
        targets = {
            "os": "25.02.7002",
            "bios": "0ACQF_06.01.003",
            "cpld": "CPLD000123_REV0400",
            "ufm_upgrade": "2.6.1-5",
        }
        doc = bs.create_initial_device_state(
            ib_devices=[{"hostname": h, **identities[h]} for h in ("ib-mac-01", "ib-sn-02", "ib-dual-03")],
            ufm_devices=[{"hostname": h, **identities[h]} for h in ("site-ufm01", "site-ufm02")],
            now="2026-12-19T11:00:00Z",
        )
        for ib_h in ("ib-mac-01", "ib-sn-02", "ib-dual-03"):
            for s in bs.IB_STAGES:
                doc = bs.update_stage_state(
                    doc,
                    ib_h,
                    s,
                    "finished",
                    mode="patch" if s == "initial_setup" else None,
                    completed_target_version=targets.get(s),
                    verified_component_evidence={"script": "test", "stage": s, "result": "UPGRADED"},
                    now="2026-12-19T11:01:00Z",
                )
        for ufm_h in ("site-ufm01", "site-ufm02"):
            for s in ("config", "upgrade"):
                doc = bs.update_stage_state(
                    doc,
                    ufm_h,
                    s,
                    "finished",
                    completed_target_version=targets["ufm_upgrade"] if s == "upgrade" else None,
                    verified_component_evidence={"script": "ufm", "stage": s},
                    now="2026-12-19T11:02:00Z",
                )
        for ufm_h in ("site-ufm01", "site-ufm02"):
            for s in ("ha", "collect"):
                doc = bs.update_stage_state(
                    doc,
                    ufm_h,
                    s,
                    "finished",
                    verified_component_evidence={"script": "ufm", "stage": s},
                    now="2026-12-19T11:03:00Z",
                )
        return doc, identities, targets

    def test_smart_reentry_doa_rma_resets_single_device_and_cascades_ufm_ha_peer(self) -> None:
        doc, identities, targets = self._build_completed_fleet_v2()

        # 1) Pure-SN DOA/RMA swap on ib-sn-02 ONLY -> resets ib-sn-02, keeps all other 4 devices finished!
        rma_ib_ids = copy.deepcopy(identities)
        rma_ib_ids["ib-sn-02"] = {"eth0_mac": "", "sn": "MT2699RMASN2"}
        after_ib_rma = bs.reconcile_for_rerun(
            doc,
            config_mode="patch",
            device_identities=rma_ib_ids,
            target_versions=targets,
            now="2026-12-19T11:10:00Z",
        )
        self.assertEqual("MT2699RMASN2", after_ib_rma["devices"]["ib-sn-02"]["bound_identity"]["sn"])
        self.assertEqual(
            ["ready", "not-ready", "not-ready", "not-ready", "not-ready"],
            [after_ib_rma["devices"]["ib-sn-02"]["stages"][s]["state"] for s in bs.IB_STAGES],
        )
        self.assertIsNone(after_ib_rma["devices"]["ib-sn-02"]["stages"]["os"]["completed_target_version"])
        for untouched in ("ib-mac-01", "ib-dual-03", "site-ufm01", "site-ufm02"):
            self.assertTrue(bs.is_device_completed(after_ib_rma["devices"][untouched]), untouched)

        # 2) Same-device enrichment on ib-sn-02 (adding MAC while SN stays MT2601IBSN02) -> NOT RMA wipe!
        enriched_ids = copy.deepcopy(identities)
        enriched_ids["ib-sn-02"] = {"eth0_mac": "02:00:00:00:01:02", "sn": "MT2601IBSN02"}
        after_enrich = bs.reconcile_for_rerun(
            doc,
            config_mode="patch",
            device_identities=enriched_ids,
            target_versions=targets,
            now="2026-12-19T11:12:00Z",
        )
        self.assertEqual("finished", after_enrich["devices"]["ib-sn-02"]["stages"]["initial_setup"]["state"])
        self.assertTrue(after_enrich["devices"]["ib-sn-02"]["stages"]["initial_setup"]["recheck_required"])

        # 3) UFM HA secondary RMA replacement -> resets site-ufm02 AND cascades site-ufm01 ha & collect!
        rma_ufm_ids = copy.deepcopy(identities)
        rma_ufm_ids["site-ufm02"] = {"eth0_mac": "02:00:00:00:99:02", "sn": "MT2699UFM902"}
        after_ufm_rma = bs.reconcile_for_rerun(
            doc,
            config_mode="patch",
            device_identities=rma_ufm_ids,
            target_versions=targets,
            now="2026-12-19T11:15:00Z",
        )
        self.assertEqual(
            ["ready", "not-ready", "not-ready", "not-ready"],
            [after_ufm_rma["devices"]["site-ufm02"]["stages"][s]["state"] for s in bs.UFM_STAGES],
        )
        self.assertEqual("secondary", after_ufm_rma["devices"]["site-ufm02"]["bound_identity"]["ufm_role"])
        # Peer site-ufm01 keeps config & upgrade finished, while ha & collect return to waiting-for-pair!
        self.assertEqual("finished", after_ufm_rma["devices"]["site-ufm01"]["stages"]["config"]["state"])
        self.assertFalse(after_ufm_rma["devices"]["site-ufm01"]["stages"]["config"]["recheck_required"])
        self.assertEqual("finished", after_ufm_rma["devices"]["site-ufm01"]["stages"]["upgrade"]["state"])
        self.assertFalse(after_ufm_rma["devices"]["site-ufm01"]["stages"]["upgrade"]["recheck_required"])
        self.assertEqual("not-ready", after_ufm_rma["devices"]["site-ufm01"]["stages"]["ha"]["state"])
        self.assertEqual("not-ready", after_ufm_rma["devices"]["site-ufm01"]["stages"]["collect"]["state"])
        # All IB switches remain 100% finished
        for ib_h in ("ib-mac-01", "ib-sn-02", "ib-dual-03"):
            self.assertTrue(bs.is_device_completed(after_ufm_rma["devices"][ib_h]), ib_h)

    def test_smart_reentry_target_version_bump_os_bios_and_ufm_upgrade(self) -> None:
        doc, identities, targets = self._build_completed_fleet_v2()

        # Simulate canary ib-mac-01 already upgraded to 25.03.2008 while ib-sn-02 & ib-dual-03 are on 25.02.7002
        canary_doc = bs.update_stage_state(
            doc,
            "ib-mac-01",
            "os",
            "finished",
            completed_target_version="25.03.2008",
            verified_component_evidence={"script": "upgrade.py", "target": "25.03.2008"},
            now="2026-12-19T11:20:00Z",
        )

        # Case A: Bump OS target version to 25.03.2008
        os_bump_targets = {**targets, "os": "25.03.2008"}
        after_os_bump = bs.reconcile_for_rerun(
            canary_doc,
            config_mode="patch",
            device_identities=identities,
            target_versions=os_bump_targets,
            now="2026-12-19T11:25:00Z",
        )
        # Canary ib-mac-01 already matches 25.03.2008 -> stays 100% finished!
        self.assertTrue(bs.is_device_completed(after_os_bump["devices"]["ib-mac-01"]))
        # Fleet ib-sn-02 & ib-dual-03: initial_setup stays finished, os -> ready, bios/cpld/collect recheck_required!
        for h in ("ib-sn-02", "ib-dual-03"):
            st = after_os_bump["devices"][h]["stages"]
            self.assertEqual("finished", st["initial_setup"]["state"])
            self.assertFalse(st["initial_setup"]["recheck_required"])
            self.assertEqual("ready", st["os"]["state"])
            for ds in ("bios", "cpld", "collect"):
                self.assertEqual("not-ready", st[ds]["state"])
                self.assertTrue(st[ds]["recheck_required"], f"{h}.{ds}")

        # Case B: Bump ONLY BIOS target version (0ACQF_06.01.003 -> 0ACQF_06.01.009)
        bios_bump_targets = {**targets, "bios": "0ACQF_06.01.009"}
        after_bios_bump = bs.reconcile_for_rerun(
            doc,
            config_mode="patch",
            device_identities=identities,
            target_versions=bios_bump_targets,
            now="2026-12-19T11:30:00Z",
        )
        for h in ("ib-mac-01", "ib-sn-02", "ib-dual-03"):
            st = after_bios_bump["devices"][h]["stages"]
            self.assertEqual("finished", st["initial_setup"]["state"])
            self.assertFalse(st["initial_setup"]["recheck_required"])
            self.assertEqual("finished", st["os"]["state"])
            self.assertFalse(st["os"]["recheck_required"])
            self.assertEqual("ready", st["bios"]["state"])
            self.assertEqual("not-ready", st["collect"]["state"])
            self.assertTrue(st["collect"]["recheck_required"])

        # Case C: Bump UFM target version (2.6.1-5 -> 2.6.1-8)
        ufm_bump_targets = {**targets, "ufm_upgrade": "2.6.1-8"}
        after_ufm_bump = bs.reconcile_for_rerun(
            doc,
            config_mode="patch",
            device_identities=identities,
            target_versions=ufm_bump_targets,
            now="2026-12-19T11:35:00Z",
        )
        for ufm_h in ("site-ufm01", "site-ufm02"):
            st = after_ufm_bump["devices"][ufm_h]["stages"]
            self.assertEqual("finished", st["config"]["state"])
            self.assertFalse(st["config"]["recheck_required"])
            self.assertEqual("ready", st["upgrade"]["state"])
            self.assertEqual("not-ready", st["ha"]["state"])
            self.assertTrue(st["ha"]["recheck_required"])
            self.assertEqual("not-ready", st["collect"]["state"])
            self.assertTrue(st["collect"]["recheck_required"])


class BringupV2EndToEndWorkflowTests(unittest.TestCase):
    """Multi-script workflow tests for `bringup.py` + `bringup_state.py` `v1->v2` & smart re-entry."""

    def _open_creds(self) -> int:
        return ibsw_fam.open_credentials_pipe(
            {
                "ib_target_password": "secret-value",
                "switch_password": "secret-value",
                "ufm_root_password": "secret-value",
            }
        )

    def test_v1_device_state_plan_cancel_zero_disk_write_and_apply_atomic_v2_upgrade(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt23-1d-v1mig-") as tmp:
            base = Path(tmp).resolve()
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text(
                json.dumps(
                    {
                        "initial_setup": {
                            "Check": {
                                "ib-sn-01": {
                                    "outcome": "ALREADY_CONFIGURED",
                                    "category": "CHECKED_EXISTING_CONFIGURATION",
                                    "verified_complete": True,
                                    "needs_change": False,
                                },
                                "ib-dual-02": {
                                    "outcome": "ALREADY_CONFIGURED",
                                    "category": "CHECKED_EXISTING_CONFIGURATION",
                                    "verified_complete": True,
                                    "needs_change": False,
                                },
                            }
                        },
                        "upgrade": {
                            "plan": {
                                "ib-sn-01": {"category": "AT_TARGET"},
                                "ib-dual-02": {"category": "AT_TARGET"},
                            }
                        },
                        "ufm": {
                            "check": {
                                "ha_outcome": "SKIPPED",
                                "site-ufm01": {"status": "COMPLIANT", "cfg_status": "DONE", "upg_status": "DONE"},
                                "site-ufm02": {"status": "COMPLIANT", "cfg_status": "DONE", "upg_status": "DONE"},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            http_root = bu_wf_mod._setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-v1"
            _write_project_with_sn_and_ufm(
                proj,
                ib_rows=[
                    "ib-sn-01,ib,tpl,192.0.2.11,24,192.0.2.1,,MT2601IBSN01",
                    "ib-dual-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:01:12,MT2601IBDU02",
                    "site-ufm01,server_ufm,tpl,192.0.2.31,24,192.0.2.1,02:00:00:00:02:01,MT2601UFM001",
                    "site-ufm02,server_ufm,tpl,192.0.2.32,24,192.0.2.1,02:00:00:00:02:02,MT2601UFM002",
                ],
            )
            entry = http_root / "infiniband" / "bringup" / "bringup.py"

            # Seed legacy schema_version: 1 device-state.json on disk
            v1_doc = {
                "schema_version": 1,
                "updated_at": "2026-12-18T08:00:00Z",
                "run_id": "20261218-080000",
                "config_mode": "patch",
                "ufm_cluster": {"mode": "ha", "primary": "site-ufm01", "secondary": "site-ufm02"},
                "devices": {
                    **{
                        h: {
                            "family": "ib",
                            "in_scope": True,
                            "stages": {
                                s: {
                                    "state": "finished",
                                    "updated_at": "2026-12-18T08:00:00Z",
                                    "reason": "v1 done",
                                    "attempts": 0,
                                    "next_at": None,
                                    **({"mode": "patch"} if s == "initial_setup" else {}),
                                }
                                for s in bs.IB_STAGES
                            },
                        }
                        for h in ("ib-sn-01", "ib-dual-02")
                    },
                    **{
                        uh: {
                            "family": "ufm",
                            "role": urole,
                            "in_scope": True,
                            "stages": {
                                s: {
                                    "state": "finished",
                                    "updated_at": "2026-12-18T08:00:00Z",
                                    "reason": "v1 done",
                                    "attempts": 0,
                                    "next_at": None,
                                }
                                for s in bs.UFM_STAGES
                            },
                        }
                        for uh, urole in (("site-ufm01", "primary"), ("site-ufm02", "secondary"))
                    },
                },
            }
            state_path = bs.device_state_path(proj)
            state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            v1_bytes = (json.dumps(v1_doc, indent=2) + "\n").encode("utf-8")
            state_path.write_bytes(v1_bytes)
            os.chmod(state_path, 0o600)
            st_before = state_path.lstat()

            # 1) --plan MUST succeed and NEVER rewrite v1 device-state.json on disk!
            plan_out = io.StringIO()
            with mock.patch("sys.stdout", plan_out):
                rc_plan = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--plan", "--json", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                )
            self.assertEqual(0, rc_plan)
            self.assertEqual(v1_bytes, state_path.read_bytes())
            self.assertEqual(st_before.st_ino, state_path.lstat().st_ino)
            self.assertEqual(st_before.st_mtime_ns, state_path.lstat().st_mtime_ns)
            plan_json = json.loads(plan_out.getvalue())
            self.assertEqual("sn", plan_json["devices"]["ib-sn-01"]["bound_identity"]["identity_mode"])

            # 2) --apply cancelled with "no" MUST ALSO leave v1 device-state.json untouched on disk!
            with mock.patch("sys.stdin", io.StringIO("no\n")), mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                rc_cancel = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                )
            self.assertEqual(2, rc_cancel)
            self.assertEqual(v1_bytes, state_path.read_bytes())

            # 3) Confirmed --apply --yes verifies target compliance via read-only prechecks (0 write flags)
            #    and atomically upgrades device-state.json to schema_version: 2 with recheck_required: False!
            calls_file.write_text("", encoding="utf-8")
            with mock.patch("sys.stdout", io.StringIO()):
                rc_apply = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--json", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                )
            self.assertEqual(0, rc_apply)
            apply_calls = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
            for c in apply_calls:
                self.assertNotIn("--apply", c["argv"], f"compliant v1->v2 migration must not re-apply: {c}")
                self.assertNotIn("--upgrade", c["argv"], f"compliant v1->v2 migration must not re-flash: {c}")

            persisted_v2 = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(2, persisted_v2["schema_version"])
            self.assertEqual(
                {"identity_mode": "sn", "eth0_mac": "", "sn": "MT2601IBSN01", "ufm_role": None},
                persisted_v2["devices"]["ib-sn-01"]["bound_identity"],
            )
            for h, dev in persisted_v2["devices"].items():
                for sname, sinfo in dev["stages"].items():
                    self.assertEqual("finished", sinfo["state"], f"{h}.{sname}")
                    self.assertFalse(sinfo["recheck_required"], f"{h}.{sname}")
                    self.assertIsNotNone(sinfo["verified_component_evidence"], f"{h}.{sname}")
            self.assertEqual("25.03.2008", persisted_v2["devices"]["ib-sn-01"]["stages"]["os"]["completed_target_version"])
            self.assertEqual("2.6.1-5", persisted_v2["devices"]["site-ufm01"]["stages"]["upgrade"]["completed_target_version"])

            # 4) Second --apply --yes on pure-SN v2 device spawns ZERO child scripts (not permanently recheck_required)!
            calls_file.write_text("", encoding="utf-8")
            with mock.patch("sys.stdout", io.StringIO()):
                rc_noop = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--json", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                )
            self.assertEqual(0, rc_noop)
            self.assertEqual("", calls_file.read_text(encoding="utf-8"))

    def test_workflow_doa_rma_and_target_version_bump_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt23-1d-smart-wf-") as tmp:
            base = Path(tmp).resolve()
            beh_file = base / "behavior.json"
            calls_file = base / "calls.jsonl"
            beh_file.write_text(json.dumps({"ufm_pair": ["site-ufm01", "site-ufm02"]}), encoding="utf-8")
            calls_file.write_text("", encoding="utf-8")
            http_root = bu_wf_mod._setup_synthetic_http_tree(base, behavior_file=beh_file, calls_jsonl=calls_file)
            proj = http_root / "DAY0-Prepare" / "proj-fleet"
            entry = http_root / "infiniband" / "bringup" / "bringup.py"

            # Initial fleet deployment at os=25.02.7002, bios=0ACQF_06.01.003, ufm=2.6.1-5
            _write_project_with_sn_and_ufm(
                proj,
                ib_rows=[
                    "ib-01,ib,tpl,192.0.2.11,24,192.0.2.1,,MT2601IBSN01",
                    "ib-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:01:12,MT2601IBDU02",
                    "site-ufm01,server_ufm,tpl,192.0.2.31,24,192.0.2.1,02:00:00:00:02:01,MT2601UFM001",
                    "site-ufm02,server_ufm,tpl,192.0.2.32,24,192.0.2.1,02:00:00:00:02:02,MT2601UFM002",
                ],
                os_ver="25.02.7002",
                bios_ver="0ACQF_06.01.003",
                ufm_ver="2.6.1-5",
            )
            beh_file.write_text(
                json.dumps(
                    {
                        "ufm_pair": ["site-ufm01", "site-ufm02"],
                        "upgrade": {
                            "os": {
                                h: {"category": "UPGRADED", "components": [{"component": "os", "current": "25.01.0001", "target": "25.02.7002", "result": "UPGRADED"}]}
                                for h in ("ib-01", "ib-02")
                            },
                            "bios": {
                                h: {"category": "UPGRADED", "components": [{"component": "bios", "current": "0ACQF_06.01.001", "target": "0ACQF_06.01.003", "result": "UPGRADED"}]}
                                for h in ("ib-01", "ib-02")
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            clock = [1_766_300_000.0]
            with mock.patch("sys.stdout", io.StringIO()):
                rc0 = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--json", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                    clock_fn=lambda: clock[0],
                )
            self.assertEqual(0, rc0)

            # Phase 1: DOA/RMA replace ib-02 (new MAC+SN) and site-ufm02 (new SN); ib-01 & site-ufm01 unchanged!
            clock[0] += 60.0
            _write_project_with_sn_and_ufm(
                proj,
                ib_rows=[
                    "ib-01,ib,tpl,192.0.2.11,24,192.0.2.1,,MT2601IBSN01",
                    "ib-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:99:12,MT2699RMA002",
                    "site-ufm01,server_ufm,tpl,192.0.2.31,24,192.0.2.1,02:00:00:00:02:01,MT2601UFM001",
                    "site-ufm02,server_ufm,tpl,192.0.2.32,24,192.0.2.1,02:00:00:00:02:02,MT2699UFM902",
                ],
                os_ver="25.02.7002",
                bios_ver="0ACQF_06.01.003",
                ufm_ver="2.6.1-5",
            )
            calls_file.write_text("", encoding="utf-8")
            with mock.patch("sys.stdout", io.StringIO()):
                rc_rma = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--json", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                    clock_fn=lambda: clock[0],
                )
            self.assertEqual(0, rc_rma)
            rma_calls = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
            for c in rma_calls:
                if c["script"] in {"initial-setup", "upgrade"}:
                    self.assertEqual("ib-02", c["argv"][c["argv"].index("--devices") + 1], c)
                elif c["script"] == "ufm:config-upgrade":
                    self.assertEqual("site-ufm02", c["argv"][c["argv"].index("--node") + 1], c)
            self.assertTrue(any(c["script"] == "ufm:ha-setup" for c in rma_calls))

            # Phase 2: Bump 01-global.yaml OS -> 25.03.2008 and UFM -> 2.6.1-8!
            # Suppose ib-01 hardware already has 25.03.2008 (AT_TARGET in plan), while ib-02 needs OS upgrade.
            clock[0] += 60.0
            _write_project_with_sn_and_ufm(
                proj,
                ib_rows=[
                    "ib-01,ib,tpl,192.0.2.11,24,192.0.2.1,,MT2601IBSN01",
                    "ib-02,ib,tpl,192.0.2.12,24,192.0.2.1,02:00:00:00:99:12,MT2699RMA002",
                    "site-ufm01,server_ufm,tpl,192.0.2.31,24,192.0.2.1,02:00:00:00:02:01,MT2601UFM001",
                    "site-ufm02,server_ufm,tpl,192.0.2.32,24,192.0.2.1,02:00:00:00:02:02,MT2699UFM902",
                ],
                os_ver="25.03.2008",
                bios_ver="0ACQF_06.01.003",
                ufm_ver="2.6.1-8",
            )
            beh_file.write_text(
                json.dumps(
                    {
                        "ufm_pair": ["site-ufm01", "site-ufm02"],
                        "upgrade": {
                            "plan": {
                                "ib-01": {
                                    "category": "AT_TARGET",
                                    "components": [
                                        {"component": "os", "current": "25.03.2008", "target": "25.03.2008", "result": "AT_TARGET"},
                                        {"component": "bios", "current": "0ACQF_06.01.003", "target": "0ACQF_06.01.003", "result": "AT_TARGET"},
                                        {"component": "cpld", "current": "CPLD000123_REV0400", "target": "CPLD000123_REV0400", "result": "AT_TARGET"},
                                    ],
                                },
                                "ib-02": {
                                    "category": "READY",
                                    "components": [
                                        {"component": "os", "current": "25.02.7002", "target": "25.03.2008", "result": "NEED_UPGRADE"},
                                        {"component": "bios", "current": "0ACQF_06.01.003", "target": "0ACQF_06.01.003", "result": "AT_TARGET"},
                                        {"component": "cpld", "current": "CPLD000123_REV0400", "target": "CPLD000123_REV0400", "result": "AT_TARGET"},
                                    ],
                                },
                            },
                            "os": {
                                "ib-02": {
                                    "category": "UPGRADED",
                                    "components": [{"component": "os", "current": "25.02.7002", "target": "25.03.2008", "result": "UPGRADED"}],
                                }
                            },
                            "bios": {
                                "ib-02": {
                                    "category": "AT_TARGET",
                                    "components": [{"component": "bios", "current": "0ACQF_06.01.003", "target": "0ACQF_06.01.003", "result": "AT_TARGET"}],
                                }
                            },
                            "cpld": {
                                "ib-02": {
                                    "category": "AT_TARGET",
                                    "components": [{"component": "cpld", "current": "CPLD000123_REV0400", "target": "CPLD000123_REV0400", "result": "AT_TARGET"}],
                                }
                            },
                        },
                        "ufm": {
                            "check": {
                                "ha_outcome": "OK",
                                "site-ufm01": {"status": "COMPLIANT", "cfg_status": "DONE", "upg_status": "WOULD_CHANGE"},
                                "site-ufm02": {"status": "COMPLIANT", "cfg_status": "DONE", "upg_status": "WOULD_CHANGE"},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            calls_file.write_text("", encoding="utf-8")
            with mock.patch("sys.stdout", io.StringIO()):
                rc_bump = bringup_cli.run_bringup(
                    ["--project-dir", str(proj), "--apply", "--yes", "--json", "--credentials-fd", str(self._open_creds())],
                    entry_path=entry,
                    http_root=http_root,
                    clock_fn=lambda: clock[0],
                )
            self.assertEqual(0, rc_bump)
            bump_calls = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
            # Upstream initial-setup MUST NEVER re-run on version bump!
            self.assertEqual([], [c for c in bump_calls if c["script"] == "initial-setup"], bump_calls)
            # ib-01 passed in P3 --plan -> only ib-02 ran upgrade --upgrade!
            upg_apply_calls = [c for c in bump_calls if c["script"] == "upgrade" and "--upgrade" in c["argv"]]
            self.assertTrue(upg_apply_calls)
            for uc in upg_apply_calls:
                self.assertEqual("ib-02", uc["argv"][uc["argv"].index("--devices") + 1], uc)

            final_doc = bs.load_device_state(proj)
            assert final_doc is not None
            for h in ("ib-01", "ib-02"):
                self.assertEqual("25.03.2008", final_doc["devices"][h]["stages"]["os"]["completed_target_version"])
                self.assertTrue(bs.is_device_completed(final_doc["devices"][h]))
            for uh in ("site-ufm01", "site-ufm02"):
                self.assertEqual("2.6.1-8", final_doc["devices"][uh]["stages"]["upgrade"]["completed_target_version"])
                self.assertTrue(bs.is_device_completed(final_doc["devices"][uh]))


class ExecTraceEt2IntegrationAndEvo012Tests(unittest.TestCase):
    """Real subprocess workflow tests for `ET-2` trace hooks and `EVO-012` isolation safety."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt23-1d-et2-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        os.chmod(self.workdir, 0o700)

    def tearDown(self) -> None:
        exec_trace.reset_trace_for_testing()

    def test_project_loader_auto_trace_subprocess_and_unittest_silence(self) -> None:
        http_root = self.workdir / "http"
        proj = http_root / "DAY0-Prepare" / "proj-loader"
        _write_project_with_sn_and_ufm(
            proj,
            ib_rows=["ib-01,ib,tpl,192.0.2.11,24,192.0.2.1,,MT2601IBSN01"],
        )

        # 1) Inside unittest without HTTP_TRACE / .trace-mode -> zero trace side effects!
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            exec_trace.reset_trace_for_testing()
            resolved = project_loader.resolve_project_dir(proj, http_root=http_root)
            ctx = project_loader.load_project_context(proj, http_root=http_root)
            self.assertEqual(proj, resolved)
            self.assertEqual(proj, ctx.project_dir)
            self.assertIsNone(exec_trace.get_active_session())
            self.assertFalse((proj / "99-output-trace").exists())

        # 2) Real CLI consumer (`tools/bcm-device-sync.py`) under HTTP_TRACE=light activates trace cleanly
        sample_bcm = self.workdir / "bcm-sample.json"
        sample_bcm.write_text(
            json.dumps(
                [
                    {
                        "hostname": "gpu-node-01",
                        "serialNumber": "MT2601GPU001",
                        "interfaces": [{"name": "rf0", "mac": "02:00:00:00:08:01", "ip": "192.0.2.81"}],
                    }
                ]
            ),
            encoding="utf-8",
        )
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "tools/bcm-device-sync.py"),
                "--project-dir",
                str(proj),
                "--from-file",
                str(sample_bcm),
                "--dry-run",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env={**clean_env, "HTTP_TRACE": "light"},
        )
        self.assertEqual(0, res.returncode, res.stderr)
        out_json = json.loads(res.stdout)
        self.assertTrue(out_json["dry_run"])

        trace_dir = proj / "99-output-trace"
        self.assertTrue(trace_dir.is_dir())
        self.assertEqual(0o700, stat.S_IMODE(trace_dir.lstat().st_mode))
        sessions = list((trace_dir / "sessions").iterdir())
        self.assertEqual(1, len(sessions))
        sess_doc = json.loads((sessions[0] / "session.json").read_text(encoding="utf-8"))
        self.assertEqual("bcm-device-sync.py", sess_doc["entry_script"])
        self.assertEqual(0, sess_doc["rc"])

    def test_bringup_plan_propagates_session_id_to_children_and_records_subprocesses(self) -> None:
        beh_file = self.workdir / "behavior.json"
        calls_file = self.workdir / "calls.jsonl"
        beh_file.write_text(
            json.dumps(
                {
                    "initial_setup": {
                        "Check": {
                            "ib-01": {
                                "outcome": "ALREADY_CONFIGURED",
                                "category": "CHECKED_EXISTING_CONFIGURATION",
                                "verified_complete": True,
                                "needs_change": False,
                            }
                        }
                    },
                    "upgrade": {"plan": {"ib-01": {"category": "AT_TARGET"}}},
                }
            ),
            encoding="utf-8",
        )
        calls_file.write_text("", encoding="utf-8")
        http_root = bu_wf_mod._setup_synthetic_http_tree(
            self.workdir, behavior_file=beh_file, calls_jsonl=calls_file
        )
        # Upgrade synthetic child scripts to invoke exec_trace.install_entrypoint_trace just like real children!
        for child_rel in (
            "infiniband/bringup/xdr-initial-setup/initial-setup.py",
            "infiniband/bringup/xdr-upgrade/upgrade.py",
        ):
            cpath = http_root / child_rel
            orig_src = cpath.read_text(encoding="utf-8")
            hook_snippet = (
                f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "from tools import exec_trace as _et\n"
                "_et.install_entrypoint_trace(__file__, sys.argv)\n"
            )
            cpath.write_text(
                orig_src.replace("from pathlib import Path\n", "from pathlib import Path\n" + hook_snippet, 1),
                encoding="utf-8",
            )

        proj = http_root / "DAY0-Prepare" / "proj-trace-bu"
        _write_project_with_sn_and_ufm(
            proj,
            ib_rows=["ib-01,ib,tpl,192.0.2.11,24,192.0.2.1,,MT2601IBSN01"],
        )
        entry = http_root / "infiniband" / "bringup" / "bringup.py"
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}

        cred_secret = "PipeCredS3cr3tVal99"
        rfd = ibsw_fam.open_credentials_pipe(
            {"ib_target_password": cred_secret, "switch_password": cred_secret}
        )
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(entry),
                    "--project-dir",
                    str(proj),
                    "--only",
                    "ib",
                    "--plan",
                    "--json",
                    "--credentials-fd",
                    str(rfd),
                ],
                stdin=subprocess.DEVNULL,
                pass_fds=(rfd,),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                env={**clean_env, "HTTP_TRACE": "light"},
            )
        finally:
            os.close(rfd)

        self.assertEqual(0, proc.returncode, proc.stderr)
        plan_doc = json.loads(proc.stdout)
        self.assertIn("ib-01", plan_doc["devices"])
        self.assertFalse(bs.device_state_path(proj).exists())

        trace_dir = proj / "99-output-trace"
        self.assertTrue(trace_dir.is_dir())
        sessions = sorted((trace_dir / "sessions").iterdir())
        self.assertEqual(1, len(sessions), f"children must attach to parent session, not create extra sessions: {sessions}")
        parent_dir = sessions[0]
        sess_doc = json.loads((parent_dir / "session.json").read_text(encoding="utf-8"))
        self.assertEqual("bringup.py", sess_doc["entry_script"])
        self.assertEqual(0, sess_doc["rc"])
        self.assertGreaterEqual(len(sess_doc["subprocesses"]), 2)
        self.assertNotIn(cred_secret, json.dumps(sess_doc))

        child_jsons = sorted((parent_dir / "children").glob("*.json"))
        self.assertGreaterEqual(len(child_jsons), 2)
        self.assertEqual(len(child_jsons), len(sess_doc["children"]))
        for cdoc in sess_doc["children"]:
            self.assertEqual(sess_doc["session_id"], cdoc["parent_id"])
            self.assertNotIn(cred_secret, json.dumps(cdoc))

        metrics = [
            json.loads(ln)
            for ln in (trace_dir / "metrics-30d.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        child_metrics = [m for m in metrics if m["parent_id"] == sess_doc["session_id"]]
        self.assertGreaterEqual(len(child_metrics), 2)

    def test_all_whitelisted_standalone_entrypoints_help_zero_trace_and_evo012_isolated_copy(self) -> None:
        no_proj_trace = self.workdir / "help-must-not-create"
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}
        help_env = {
            **clean_env,
            "HTTP_TRACE": "verbose",
            "HTTP_TRACE_NO_PROJECT_DIR": str(no_proj_trace),
        }

        for script_path in STANDALONE_ENTRYPOINTS:
            with self.subTest(script=str(script_path.relative_to(REPO_ROOT))):
                res = subprocess.run(
                    [sys.executable, "-B", str(script_path), "--help"],
                    cwd=self.workdir,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                    env=help_env,
                )
                self.assertEqual(0, res.returncode, f"{script_path}: {res.stderr}")
                self.assertFalse(no_proj_trace.exists(), f"--help on {script_path} must create zero trace files")

        # EVO-012: Copy standalone scripts into an isolated temp directory WITHOUT tools/exec_trace.py!
        iso_dir = self.workdir / "isolated-no-exec-trace"
        iso_dir.mkdir(mode=0o700)
        shutil.copyfile(REPO_ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py", iso_dir / "initial-setup.py")
        shutil.copyfile(REPO_ROOT / "infra/infra-setup.py", iso_dir / "infra-setup.py")
        shutil.copyfile(REPO_ROOT / "infra/ubuntu24_host.py", iso_dir / "ubuntu24_host.py")
        shutil.copyfile(REPO_ROOT / "infra/infra-neutral.conf", iso_dir / "infra-neutral.conf")
        shutil.copyfile(REPO_ROOT / "infra/dependencies.json", iso_dir / "dependencies.json")

        iso_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(iso_dir),
            "TMPDIR": str(self.workdir),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_TRACE": "verbose",
            "HTTP_TRACE_NO_PROJECT_DIR": str(no_proj_trace),
        }
        for flag in ("--help", "--version"):
            r_init = subprocess.run(
                [sys.executable, "-I", "-B", str(iso_dir / "initial-setup.py"), flag],
                cwd=iso_dir,
                env=iso_env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, r_init.returncode, r_init.stderr)
            self.assertNotIn("ImportError", r_init.stderr)
            self.assertNotIn("ModuleNotFoundError", r_init.stderr)

        r_infra_help = subprocess.run(
            [sys.executable, "-I", "-B", str(iso_dir / "infra-setup.py"), "--help"],
            cwd=iso_dir,
            env=iso_env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(0, r_infra_help.returncode, r_infra_help.stderr)

        # Also trigger post-parse_arguments execution path on isolated infra-setup.py without exec_trace.py
        r_infra_run = subprocess.run(
            [sys.executable, "-I", "-B", str(iso_dir / "infra-setup.py"), "--apply", "--non-interactive"],
            cwd=iso_dir,
            env=iso_env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(1, r_infra_run.returncode)
        self.assertNotIn("ImportError", r_infra_run.stderr)
        self.assertNotIn("ModuleNotFoundError", r_infra_run.stderr)

    def test_real_bringup_to_real_ufm_setup_upgrade_trace_correlation(self) -> None:
        import base64
        import struct
        from xml.sax.saxutils import escape
        import zipfile

        proj = self.workdir / "proj-real-ufm-trace"
        proj.mkdir(parents=True, mode=0o700)
        main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        p2p_rows = [
            ["Name", "Port", "Name", "Port"],
            ["ufm01", "8303", "oob-leaf01", "17"],
            ["ufm02", "8303", "oob-leaf01", "18"],
            ["ufm01", "8403", "ufm02", "8403"],
            ["ufm01", "BMC", "oob-leaf01", "19"],
            ["ufm02", "BMC", "oob-leaf01", "20"],
            ["ufm01", "IB0", "ib-leaf01", "1"],
            ["ufm02", "IB0", "ib-leaf01", "2"],
        ]
        sheet_body = "".join(
            f'<row r="{r}">'
            + "".join(
                f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>'
                for c, v in enumerate(row)
            )
            + "</row>"
            for r, row in enumerate(p2p_rows, 1)
        )
        with zipfile.ZipFile(proj / "p2p.xlsx", "w") as zf:
            zf.writestr(
                "xl/workbook.xml",
                f'<workbook xmlns="{main_ns}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="P2P" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                f'<worksheet xmlns="{main_ns}"><sheetData>{sheet_body}</sheetData></worksheet>',
            )

        alg = b"ssh-ed25519"
        key_blob = struct.pack(">I", len(alg)) + alg + struct.pack(">I", 32) + bytes(range(32))
        pub_dir = proj / "publickey"
        pub_dir.mkdir()
        (pub_dir / "mgmt-server.pub").write_text(
            "ssh-ed25519 " + base64.b64encode(key_blob).decode("ascii") + " synthetic-trace\n",
            encoding="utf-8",
        )

        rows = [
            "oob-leaf01,eth_jump,NA,NA,NA,NA,02:00:00:00:02:10,",
            "ufm01,server_ufm,NA,192.0.2.61,24,192.0.2.1,02:00:00:00:01:61,MT2601UFM061",
            "ufm02,server_ufm,NA,192.0.2.62,24,192.0.2.1,02:00:00:00:01:62,MT2601UFM062",
        ]
        _write_project_with_sn_and_ufm(proj, ib_rows=rows, ufm_ver="2.6.1-8")
        # Include common.switch.system for real ufm-setup-upgrade.py validation
        gdoc = json.loads((proj / "01-global.yaml").read_text(encoding="utf-8"))
        gdoc["common"]["switch"] = {
            "system": {
                "dns": {"server": ["192.0.2.53"]},
                "ntp": {"server": ["192.0.2.123"]},
                "date-time": {"timezone": "Etc/UTC"},
            }
        }
        gdoc["common"]["mgmt"]["http"]["http_root"] = str(REPO_ROOT)
        gdoc["switches"] = [{"eth": {"system": {}}}]
        (proj / "01-global.yaml").write_text(json.dumps(gdoc, indent=2) + "\n", encoding="utf-8")

        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")}
        rfd = ibsw_fam.open_credentials_pipe({"ufm_root_password": "secret-value"})
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "infiniband/bringup/bringup.py"),
                    "--project-dir",
                    str(proj),
                    "--only",
                    "ufm",
                    "--plan",
                    "--json",
                    "--connect-timeout",
                    "1",
                    "--credentials-fd",
                    str(rfd),
                ],
                stdin=subprocess.DEVNULL,
                pass_fds=(rfd,),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                env={**clean_env, "HTTP_TRACE": "light"},
            )
        finally:
            os.close(rfd)

        self.assertEqual(0, proc.returncode, proc.stderr)
        plan_doc = json.loads(proc.stdout)
        self.assertEqual("mac+sn", plan_doc["devices"]["ufm02"]["bound_identity"]["identity_mode"])

        trace_dir = proj / "99-output-trace"
        sessions = sorted((trace_dir / "sessions").iterdir())
        self.assertEqual(1, len(sessions))
        sess_doc = json.loads((sessions[0] / "session.json").read_text(encoding="utf-8"))
        self.assertEqual("bringup.py", sess_doc["entry_script"])
        self.assertEqual(1, len(sess_doc["subprocesses"]))
        self.assertEqual(1, len(sess_doc["children"]))
        self.assertEqual("ufm-setup-upgrade.py", sess_doc["children"][0]["entry_script"])
        self.assertEqual(sess_doc["session_id"], sess_doc["children"][0]["parent_id"])


if __name__ == "__main__":
    unittest.main()
