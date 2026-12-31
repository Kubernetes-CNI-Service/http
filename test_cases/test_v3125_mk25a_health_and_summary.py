#!/usr/bin/env python3
"""Independent direct and workflow tests for v3.1.25 Wave 0 (MK-25A) contracts.

Covers:
1. monitor/tools/health_classifier.py: 16-class port truth table, BER parsing,
   32-bit single wrap vs verified boot reset vs N/C, unused-down static error
   suppression, bidirectional cell-tone/severity equivalence, SN2201_M Step-0
   PSU normalization, device rollup predicates/buckets, and formula-safe CSV.
2. monitor/tools/domain_bundle_store.py: pure-data JSON validation, MDB1 framing
   and anti-expansion decode guards, .summary-publish.lock + activation_epoch
   fencing, monotonic source/state_input merging, zero-write stale rejection,
   mixed-domain convergence and retry-cap safety, crash-journal roll-forward,
   and pure read-only parity inspection.
3. monitor/tools/auto_schedule_contract.py: link/device/config interval bounds,
   256 B / 16 KiB atomic password batch validation, CAS schedule transitions,
   pre-first-run order preservation, Running shorten-then-lengthen merge reset,
   dual-promoted anti-starvation retention, partial manual Collect Now overlap,
   Stop ufm_slow_pending clearing, legacy 10/30/60/90/240m migration, v2 3-slot
   artifact validator, and conservative worker busy/credential inspection.
4. tools/device_identity.py (R25-34): 3/4-column Source alias tables, invalid
   Source, duplicate_source_device, alias_claimed_by_multiple_devices, and
   row-order-invariant manual* > p2p > alpha > auto* resolution.
5. R25-25 / R25-26 / R25-28 + exec_trace cross-script workflows across
   project_contract, switch_collection_gate, manual-ztp.py, 12-ztp-monitor.py,
   http-doctor.py, and exec_trace.py.
"""

from __future__ import annotations

import copy
from decimal import Decimal
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
for _rel in ("", "tools", "monitor/tools"):
    _cand = str((ROOT / _rel).resolve()) if _rel else str(ROOT)
    if _cand not in sys.path:
        sys.path.insert(0, _cand)

from monitor.tools import auto_schedule_contract as asc  # noqa: E402
from monitor.tools import domain_bundle_store as dbs  # noqa: E402
from monitor.tools import health_classifier as hc  # noqa: E402
from monitor.tools import switch_collection_gate as scg  # noqa: E402
from tools import device_identity  # noqa: E402
from tools import devices_csv  # noqa: E402
from tools import exec_trace  # noqa: E402
from tools import project_contract  # noqa: E402


def _load_script_module(module_name: str, rel_path: str):
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(module_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load script module {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(module_name)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        if prev is None:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = prev
    return mod


MANUAL_ZTP = _load_script_module("mk25a_manual_ztp_under_test", "ztp/manual-ztp.py")
ZTP_MONITOR = _load_script_module("mk25a_ztp_monitor_under_test", "DAY0-Prepare/12-ztp-monitor.py")
HTTP_DOCTOR = _load_script_module("mk25a_http_doctor_under_test", "tools/http-doctor.py")


def _temp_root_dir() -> Path:
    return Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or os.environ.get("TMPDIR") or "/tmp").resolve()


def _build_tar_gz_bytes(members: list[tuple[str, bytes]]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for name, payload in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = 1_766_000_000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return gzip.compress(tar_buf.getvalue(), mtime=0)


def _snapshot_tree_bytes(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    snap: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            snap[f"symlink:{rel}"] = os.readlink(p).encode("utf-8")
        elif p.is_file():
            snap[f"file:{rel}"] = p.read_bytes()
        elif p.is_dir():
            snap[f"dir:{rel}"] = b""
    return snap


class HealthClassifierTruthTableTests(unittest.TestCase):
    """Direct tests for monitor/tools/health_classifier.py."""

    def _assert_tone_severity_invariant(self, result: hc.PortClassification, label: str = "") -> None:
        tones = dict(result.cell_tones)
        sev = result.severity
        self.assertEqual(set(hc.TONE_COLUMNS), set(tones.keys()), label)
        tone_vals = set(tones.values())
        self.assertTrue(tone_vals.issubset({"neutral", "warn", "bad"}), label)

        # Bidirectional equivalence between cell tones and warning/problem severities:
        #   "bad" present <=> SEVERITY_PROBLEM
        #   "warn" present (and no "bad") <=> SEVERITY_WARNING
        #   all "neutral" <=> SEVERITY_GOOD or SEVERITY_UNVERIFIED (and tone_bits == 0)
        has_bad = "bad" in tone_vals
        has_warn = "warn" in tone_vals
        self.assertEqual(sev == hc.SEVERITY_PROBLEM, has_bad, f"{label}: bad-tone <=> Problem")
        self.assertEqual(
            sev == hc.SEVERITY_WARNING,
            (has_warn and not has_bad),
            f"{label}: warn-only-tone <=> Warning",
        )
        self.assertEqual(
            sev in (hc.SEVERITY_GOOD, hc.SEVERITY_UNVERIFIED),
            (not has_bad and not has_warn),
            f"{label}: all-neutral <=> Good/Unverified",
        )
        if not has_bad and not has_warn:
            self.assertEqual(0, result.tone_bits, label)
        else:
            self.assertGreater(result.tone_bits, 0, label)
        self.assertEqual(hc.encode_tone_bits(result.reason_bits), result.tone_bits, label)
        for col in hc.TONE_COLUMNS:
            self.assertEqual(tones[col], hc.cell_tone(result, col), f"{label}.{col}")

    def test_ber_threshold_and_invalid_or_missing_online_ber_rules(self) -> None:
        warnings_out: list[dict[str, str]] = []
        self.assertEqual(Decimal("1.5E-12"), hc.resolve_ber_threshold("1.5E-12", config_warnings=warnings_out))
        self.assertEqual(Decimal("2.5E-10"), hc.resolve_ber_threshold(Decimal("2.5E-10"), config_warnings=warnings_out))
        self.assertEqual(Decimal("1.5E-12"), hc.resolve_ber_threshold(None, config_warnings=warnings_out))
        self.assertEqual([], warnings_out)

        for bad_thresh in (True, False, 0, 1, -0.5, "0", "1", "NaN", "Inf", "bad"):
            w_list: list[dict[str, str]] = []
            resolved = hc.resolve_ber_threshold(bad_thresh, config_warnings=w_list)
            self.assertEqual(Decimal("1.5E-12"), resolved)
            self.assertEqual(1, len(w_list), repr(bad_thresh))

        # Corrupt / non-numeric / NaN / out-of-range BER strings NEVER classify as ok
        for bad_ber in ("bad", "NaN", "nan", "Inf", "-Inf", "-1e-15", "1.2", True, False, "1.5e-12-garbage"):
            with self.subTest(bad_ber=bad_ber):
                res = hc.parse_ber_value(bad_ber, oper_status="up", ber_applicable=True)
                self.assertEqual("BER_INVALID", res.kind)
                self.assertEqual("invalid", res.level)
                self.assertNotEqual("ok", res.level)
                self.assertEqual(hc.BER_STATE_INVALID, res.ber_state)
                self.assertEqual(hc.REASON_INVALID_BER, res.reason_bits)
                self.assertEqual(hc.DEV_QUAL_PARSE_INCOMPLETE, res.dev_qual_bits)
                self.assertIsNone(res.decimal_value)

        # Online port missing BER triggers REASON_BER_MISSING_ONLINE + DEV_QUAL_PARSE_INCOMPLETE
        for missing_tok in (None, "", "  ", "-", "NA", "n/a", "None"):
            with self.subTest(missing_online=missing_tok):
                res_up = hc.parse_ber_value(missing_tok, oper_status="up", ber_applicable=True)
                self.assertEqual("BER_MISSING", res_up.kind)
                self.assertEqual("missing", res_up.level)
                self.assertEqual(hc.REASON_BER_MISSING_ONLINE, res_up.reason_bits)
                self.assertEqual(hc.DEV_QUAL_PARSE_INCOMPLETE, res_up.dev_qual_bits)

                res_down = hc.parse_ber_value(missing_tok, oper_status="down", ber_applicable=True)
                self.assertEqual("BER_MISSING", res_down.kind)
                self.assertEqual(0, res_down.reason_bits)

                res_inapp = hc.parse_ber_value(missing_tok, oper_status="up", ber_applicable=False)
                self.assertEqual("BER_MISSING", res_inapp.kind)
                self.assertEqual(0, res_inapp.reason_bits)

        # Floor <= 15E-255 -> ok; (15E-255, threshold) -> warn; >= threshold -> high
        self.assertEqual("ok", hc.parse_ber_value("0").level)
        self.assertEqual("ok", hc.parse_ber_value("15E-255").level)
        self.assertEqual("warn", hc.parse_ber_value("16E-255").level)
        self.assertEqual("warn", hc.parse_ber_value("1.49E-12").level)
        self.assertEqual("high", hc.parse_ber_value("1.5E-12").level)

    def test_counter_delta_wrap_verified_reset_and_nc_rules(self) -> None:
        # Boot window check: (t_prev - eps, t_cur]
        # t_prev=1000, t_cur=1600, eps=5 -> window is (995, 1600]
        self.assertFalse(hc.is_boot_within_observation_window(1000, 1600, 1600, 605.0, eps=5.0))  # boot=995.0 (excluded)
        self.assertTrue(hc.is_boot_within_observation_window(1000, 1600, 1600, 604.9, eps=5.0))   # boot=995.1 (included)
        self.assertTrue(hc.is_boot_within_observation_window(1000, 1600, 1605, 5.0, eps=5.0))     # boot=1600.0 (included)
        self.assertFalse(hc.is_boot_within_observation_window(1000, 1600, 1605, 4.9, eps=5.0))    # boot=1600.1 (excluded)

        # 32-bit 4294967295 -> 0 single wrap MUST count as +1, NEVER RESET(0)!
        wrap_32 = hc.compute_counter_delta(0, 4294967295, counter_bits=32, verified_reset_in_window=False)
        self.assertEqual(hc.DELTA_POSITIVE, wrap_32.state)
        self.assertTrue(wrap_32.wrapped)
        self.assertEqual(1, wrap_32.delta_int)
        self.assertEqual("1", wrap_32.display)
        self.assertNotEqual("RESET(0)", wrap_32.display)
        self.assertEqual(hc.REASON_ERR_DELTA, wrap_32.reason_bits)

        # Same observation window verified reboot: RESET(2) vs RESET(0)
        reset_2 = hc.compute_counter_delta(2, 100, counter_bits=32, verified_reset_in_window=True)
        self.assertEqual(hc.DELTA_VERIFIED_RESET, reset_2.state)
        self.assertEqual("RESET(2)", reset_2.display)
        self.assertEqual(2, reset_2.delta_int)
        self.assertEqual(hc.REASON_ERR_DELTA, reset_2.reason_bits)

        reset_0 = hc.compute_counter_delta(0, 100, counter_bits=32, verified_reset_in_window=True)
        self.assertEqual(hc.DELTA_VERIFIED_RESET, reset_0.state)
        self.assertEqual("RESET(0)", reset_0.display)
        self.assertEqual(0, reset_0.delta_int)
        self.assertEqual(0, reset_0.reason_bits)

        # Decrease 5 -> 2 without reboot evidence -> "N/C" (uncomparable)
        for bits in (None, 32, 64):
            with self.subTest(bits=bits):
                nc = hc.compute_counter_delta(2, 5, counter_bits=bits, verified_reset_in_window=False)
                self.assertEqual(hc.DELTA_UNCOMPARABLE, nc.state)
                self.assertEqual("N/C", nc.display)
                self.assertIsNone(nc.delta_int)
                self.assertEqual(hc.REASON_COUNTER_UNCOMPARABLE, nc.reason_bits)

        # Fractions / negative / missing rejected as insufficient_history
        for invalid_cnt in (1.5, "-1", None, "-"):
            ins = hc.compute_counter_delta(invalid_cnt, 0)
            self.assertEqual(hc.DELTA_INSUFFICIENT_HISTORY, ins.state)
            self.assertEqual("-", ins.display)

    def test_sixteen_port_truth_table_and_cell_tone_equivalence(self) -> None:
        # 16 canonical port classification scenarios spanning planned/unused, oper, wrap/reset/N-C, optical, and evidence
        truth_cases = [
            # 1. GOOD_UP (planned up, clean BER & counters)
            (
                "01_good_up",
                dict(is_unused=False, oper_status="up", effective_ber="0", effective_error=0, prev_effective_error=0),
                hc.SEVERITY_GOOD, "GOOD_UP", 0, False,
                {"oper": "neutral", "signal": "neutral", "ber": "neutral", "err": "neutral",
                 "err_delta": "neutral", "flap": "neutral", "temp": "neutral", "ufm": "neutral"},
            ),
            # 2. WARN_METRIC: BER warn (between 15e-255 and 1.5e-12)
            (
                "02_warn_ber_warn",
                dict(is_unused=False, oper_status="up", effective_ber="1.0E-13", effective_error=0, prev_effective_error=0),
                hc.SEVERITY_WARNING, "WARN_METRIC", hc.REASON_BER_WARN, False,
                {"ber": "warn"},
            ),
            # 3. WARN_MISSING_BER: online missing BER -> REASON_BER_MISSING_ONLINE
            (
                "03_warn_ber_missing_online",
                dict(is_unused=False, oper_status="up", effective_ber="-", ber_applicable=True, effective_error=0, prev_effective_error=0),
                hc.SEVERITY_WARNING, "WARN_MISSING_BER", hc.REASON_BER_MISSING_ONLINE, False,
                {"ber": "warn"},
            ),
            # 4. WARN_INVALID_BER: "bad"/"NaN" BER -> REASON_INVALID_BER (never ok)
            (
                "04_warn_invalid_ber_nan",
                dict(is_unused=False, oper_status="up", effective_ber="NaN", ber_applicable=True, effective_error=0, prev_effective_error=0),
                hc.SEVERITY_WARNING, "WARN_INVALID_BER", hc.REASON_INVALID_BER, False,
                {"ber": "warn"},
            ),
            # 5. WARN_OPTICAL_NATIVE: per-lane native optical warning
            (
                "05_warn_native_optical_warning",
                dict(is_unused=False, oper_status="up", effective_ber="0", effective_error=0, prev_effective_error=0,
                     optical_channels=[{"direction": "rx", "lane": "CH1", "warning": True, "reading": "-11.2", "threshold": "-10.0"}]),
                hc.SEVERITY_WARNING, "WARN_OPTICAL_NATIVE", hc.REASON_NATIVE_OPTICAL_WARNING, False,
                {"signal": "warn"},
            ),
            # 6. WARN_WRAP_DELTA: 32-bit 4294967295 -> 0 wrap counts as +1, never RESET(0)
            (
                "06_warn_32bit_wrap_delta",
                dict(is_unused=False, oper_status="up", effective_ber="0",
                     effective_error=0, prev_effective_error=4294967295, counter_bits=32, verified_reset_in_window=False),
                hc.SEVERITY_WARNING, "WARN_WRAP_DELTA", hc.REASON_ERR_DELTA | hc.REASON_ERR_NONZERO, False,
                {"err": "warn", "err_delta": "warn"},
            ),
            # 7. WARN_RESET_NONZERO vs RESET(0): verified reboot with post-boot errors=2
            (
                "07_warn_verified_reset_nonzero",
                dict(is_unused=False, oper_status="up", effective_ber="0",
                     effective_error=2, prev_effective_error=50, counter_bits=32, verified_reset_in_window=True),
                hc.SEVERITY_WARNING, "WARN_RESET_NONZERO", hc.REASON_ERR_DELTA | hc.REASON_ERR_NONZERO, False,
                {"err": "warn", "err_delta": "warn"},
            ),
            # 8. WARN_UNCOMPARABLE: 5 -> 2 without reboot -> "N/C"
            (
                "08_warn_uncomparable_nc",
                dict(is_unused=False, oper_status="up", effective_ber="0",
                     effective_error=2, prev_effective_error=5, counter_bits=32, verified_reset_in_window=False),
                hc.SEVERITY_WARNING, "WARN_UNCOMPARABLE", hc.REASON_COUNTER_UNCOMPARABLE | hc.REASON_ERR_NONZERO, False,
                {"err": "warn", "err_delta": "warn"},
            ),
            # 9. PROB_DOWN: planned down with signal_bad=True MUST NOT double-report REASON_SIGNAL_BAD
            (
                "09_prob_down_no_duplicate_signal_bad",
                dict(is_unused=False, oper_status="down", signal_bad=True, effective_ber="-", effective_error=0, prev_effective_error=0),
                hc.SEVERITY_PROBLEM, "PROB_DOWN", hc.REASON_DOWN, False,
                {"oper": "bad", "signal": "neutral"},
            ),
            # 10. PROB_OPTICAL_NATIVE: per-lane native optical alarm
            (
                "10_prob_native_optical_alarm",
                dict(is_unused=False, oper_status="up", effective_ber="0", effective_error=0, prev_effective_error=0,
                     optical_channels=[{"direction": "rx", "lane": "CH0", "alarm": True, "reading": "-18.5", "threshold": "-14.0"}]),
                hc.SEVERITY_PROBLEM, "PROB_OPTICAL_NATIVE", hc.REASON_NATIVE_OPTICAL_ALARM, False,
                {"signal": "bad"},
            ),
            # 11. PROB_METRIC: BER high + signal_bad + flap + temp_high + ufm_unhealthy
            (
                "11_prob_metric_ber_sig_flap_temp_ufm",
                dict(is_unused=False, oper_status="up", effective_ber="5.0E-11", signal_bad=True,
                     flap_count_24h=2, temp_high=True, ufm_unhealthy=True, effective_error=0, prev_effective_error=0),
                hc.SEVERITY_PROBLEM, "PROB_METRIC",
                hc.REASON_BER_HIGH | hc.REASON_SIGNAL_BAD | hc.REASON_FLAP | hc.REASON_TEMP_HIGH | hc.REASON_UFM_UNHEALTHY,
                False,
                {"ber": "bad", "signal": "bad", "flap": "bad", "temp": "bad", "ufm": "bad"},
            ),
            # 12. GOOD_UNUSED_DOWN: Unused + confirmed down suppresses static historical cumulative errors!
            (
                "12_good_unused_down_suppresses_static_errors",
                dict(is_unused=True, oper_status="down", ber_applicable=False, effective_error=42, prev_effective_error=42),
                hc.SEVERITY_GOOD, "GOOD_UNUSED_DOWN", 0, False,
                {"err": "neutral", "err_delta": "neutral"},
            ),
            # 13. ATTN_UNUSED_HW (Warning & Problem): Unused + down does NOT suppress optical/temp/UFM alarms
            (
                "13_attn_unused_hw_not_suppressed_on_temp_ufm_optical",
                dict(is_unused=True, oper_status="down", ber_applicable=False, effective_error=42, prev_effective_error=42,
                     temp_high=True, ufm_unhealthy=True, native_optical_alarm=True, native_optical_warning=True),
                hc.SEVERITY_PROBLEM, "ATTN_UNUSED_HW",
                hc.REASON_TEMP_HIGH | hc.REASON_UFM_UNHEALTHY | hc.REASON_NATIVE_OPTICAL_ALARM
                | hc.REASON_NATIVE_OPTICAL_WARNING | hc.REASON_ERR_NONZERO,
                False,
                {"temp": "bad", "ufm": "bad", "signal": "bad", "err": "warn"},
            ),
            # 14. WARN_UNPLANNED_UP: Unused port confirmed up without red fault
            (
                "14_warn_unplanned_up",
                dict(is_unused=True, oper_status="up", ber_applicable=False, effective_error=0, prev_effective_error=0),
                hc.SEVERITY_WARNING, "WARN_UNPLANNED_UP", hc.REASON_UNPLANNED_UP, True,
                {"oper": "warn"},
            ),
            # 15. PROB_UNPLANNED_RED: Unused port up with red BER fault
            (
                "15_prob_unplanned_red",
                dict(is_unused=True, oper_status="up", effective_ber="3.0E-9", ber_applicable=True, effective_error=0, prev_effective_error=0),
                hc.SEVERITY_PROBLEM, "PROB_UNPLANNED_RED", hc.REASON_UNPLANNED_UP | hc.REASON_BER_HIGH, True,
                {"oper": "warn", "ber": "bad"},
            ),
            # 16. WARN_UNUSED_UNKNOWN: unknown state on unused port -> REASON_UNPLANNED_UNKNOWN, NOT Unplanned Up!
            (
                "16_warn_unused_unknown_excluded_from_unplanned_up",
                dict(is_unused=True, oper_status="unknown", ber_applicable=False, effective_error=0, prev_effective_error=0),
                hc.SEVERITY_WARNING, "WARN_UNUSED_UNKNOWN", hc.REASON_UNPLANNED_UNKNOWN, False,
                {"oper": "warn"},
            ),
        ]

        for name, kwargs, exp_sev, exp_sub, exp_bits, exp_unplanned_up, exp_tones in truth_cases:
            with self.subTest(case=name):
                res = hc.classify_port_record(**kwargs)
                self.assertEqual(exp_sev, res.severity)
                self.assertEqual(exp_sub, res.substate)
                self.assertEqual(exp_bits, res.reason_bits)
                self.assertEqual(exp_unplanned_up, res.counts_as_unplanned_up)
                for field, tone in exp_tones.items():
                    self.assertEqual(tone, res.cell_tones[field], f"{name}.{field}")
                self._assert_tone_severity_invariant(res, label=name)

        # Also check RESET(0) on online planned port stays GOOD_UP, and unused-down + optical warning gives Warning ATTN_UNUSED_HW
        reset_zero_port = hc.classify_port_record(
            is_unused=False, oper_status="up", effective_ber="0",
            effective_error=0, prev_effective_error=50, counter_bits=32, verified_reset_in_window=True,
        )
        self.assertEqual(hc.SEVERITY_GOOD, reset_zero_port.severity)
        self.assertEqual("GOOD_UP", reset_zero_port.substate)
        self.assertEqual("RESET(0)", reset_zero_port.error_delta.display)
        self._assert_tone_severity_invariant(reset_zero_port, label="reset_zero_port")

        unused_opt_warn = hc.classify_port_record(
            is_unused=True, oper_status="down", ber_applicable=False,
            effective_error=42, prev_effective_error=42, native_optical_warning=True,
        )
        self.assertEqual(hc.SEVERITY_WARNING, unused_opt_warn.severity)
        self.assertEqual("ATTN_UNUSED_HW", unused_opt_warn.substate)
        self.assertEqual(hc.REASON_NATIVE_OPTICAL_WARNING | hc.REASON_ERR_NONZERO, unused_opt_warn.reason_bits)
        self._assert_tone_severity_invariant(unused_opt_warn, label="unused_opt_warn")

        # Exhaustive sweep over combinations to prove bidirectional tone <-> severity equivalence invariant
        for unused in (False, True):
            for oper in ("up", "down", "unknown"):
                for ber in ("0", "1e-13", "5e-10", "bad", "-"):
                    for sig_bad in (False, True):
                        for opt_w, opt_a in ((False, False), (True, False), (False, True)):
                            for ev_ok in (True, False):
                                out = hc.classify_port_record(
                                    is_unused=unused,
                                    oper_status=oper,
                                    effective_ber=ber,
                                    signal_bad=sig_bad,
                                    native_optical_warning=opt_w,
                                    native_optical_alarm=opt_a,
                                    evidence_valid=ev_ok,
                                )
                                self._assert_tone_severity_invariant(
                                    out,
                                    label=f"u={unused},op={oper},ber={ber},sig={sig_bad},ow={opt_w},oa={opt_a},ev={ev_ok}",
                                )

    def test_rollup_device_health_sn2201_predicates_ufm_ineligible_and_paused_routing(self) -> None:
        # 1. Step 0 SN2201_M '-' PSU normalization happens BEFORE P2 red-fault evaluation!
        sn2201_good = hc.rollup_device_health(
            hostname="eth-oob-01",
            disposition="ok",
            online=True,
            raw_health="Not OK",
            model="SN2201_M",
            psu="-",
            fan="4/4",
            temp="OK",
            system_health_reason="PSU1: -; PSU2: absent",
            measured_ports=48,
            problem_ports=0,
            warning_ports=0,
        )
        self.assertTrue(sn2201_good.sn2201_dc_psu_exempted)
        self.assertTrue(sn2201_good.effective_health_ok)
        self.assertEqual(hc.SEVERITY_GOOD, sn2201_good.verdict)
        self.assertEqual("P7", sn2201_good.priority_rule)
        self.assertTrue(sn2201_good.link_group_all_good)
        self.assertTrue(sn2201_good.is_switch_all_good)

        # Crucially: SN2201_M '-' PSU + DEV_QUAL_PARTIAL_COLLECTION MUST normalize before P2 -> lands in P3 (Unverified), NOT P2 (Problem)!
        sn2201_partial = hc.rollup_device_health(
            hostname="eth-oob-02",
            disposition="ok",
            dev_qual_bits=hc.DEV_QUAL_PARTIAL_COLLECTION,
            online=True,
            raw_health="Not OK",
            model="SN2201_M",
            psu="-",
            fan="OK",
            temp="OK",
            system_health_reason="PSU1: -",
            measured_ports=48,
        )
        self.assertEqual("P3", sn2201_partial.priority_rule)
        self.assertEqual(hc.SEVERITY_UNVERIFIED, sn2201_partial.verdict)

        # Non-SN2201_M or non-PSU reason ('No data' / fan fault) MUST NOT be exempted
        sn5600_bad = hc.rollup_device_health(
            hostname="eth-leaf-01",
            disposition="ok",
            online=True,
            raw_health="Not OK",
            model="SN5600",
            psu="-",
            system_health_reason="PSU1: -",
            measured_ports=48,
        )
        self.assertFalse(sn5600_bad.sn2201_dc_psu_exempted)
        self.assertFalse(sn5600_bad.effective_health_ok)
        self.assertEqual(hc.SEVERITY_PROBLEM, sn5600_bad.verdict)

        sn2201_nodata = hc.rollup_device_health(
            hostname="eth-oob-03",
            disposition="ok",
            online=True,
            raw_health="Not OK",
            model="SN2201_M",
            psu="-",
            system_health_reason="No data",
            measured_ports=48,
        )
        self.assertFalse(sn2201_nodata.sn2201_dc_psu_exempted)
        self.assertEqual(hc.SEVERITY_PROBLEM, sn2201_nodata.verdict)

        # 2. 1 healthy port while whole-switch Health != OK -> link_group_all_good=True, is_switch_all_good=False
        dual_pred = hc.rollup_device_health(
            hostname="eth-leaf-02",
            disposition="ok",
            online=True,
            raw_health="Critical",
            model="SN4700",
            psu="1/2 (1 down)",
            measured_ports=1,
            problem_ports=0,
            warning_ports=0,
        )
        self.assertTrue(dual_pred.link_group_all_good)
        self.assertFalse(dual_pred.is_switch_all_good)
        self.assertEqual(hc.SEVERITY_PROBLEM, dual_pred.verdict)
        self.assertEqual("P4", dual_pred.priority_rule)

        # 3. Red port + DEV_QUAL_UFM_INELIGIBLE enters Problem (P2) AND carries UFM Unverified badge
        red_ufm_inelig = hc.rollup_device_health(
            hostname="ib-leaf-01",
            disposition="ok",
            online=True,
            raw_health="OK",
            measured_ports=64,
            problem_ports=1,
            warning_ports=0,
            dev_qual_bits=hc.DEV_QUAL_UFM_INELIGIBLE,
        )
        self.assertEqual(hc.SEVERITY_PROBLEM, red_ufm_inelig.verdict)
        self.assertEqual("P2", red_ufm_inelig.priority_rule)
        self.assertIn("UFM Unverified", red_ufm_inelig.quality_badges)
        self.assertIn("UFM_INELIGIBLE", red_ufm_inelig.quality_codes)
        self.assertFalse(red_ufm_inelig.link_group_all_good)
        self.assertFalse(red_ufm_inelig.is_switch_all_good)

        # 4. Planned 1 switch, 0 snapshot, 0 ports -> unverified=1, good=0
        planned_zero = hc.rollup_device_health(
            hostname="eth-leaf-99",
            disposition="due_but_missing",
            online=True,
            raw_health="-",
            link_applicable=True,
            measured_ports=0,
        )
        self.assertEqual(hc.SEVERITY_UNVERIFIED, planned_zero.verdict)
        self.assertEqual("P1", planned_zero.priority_rule)
        fleet_summary = hc.summarize_fleet_rollup([planned_zero])
        self.assertEqual(1, fleet_summary["planned_devices"])
        self.assertEqual(1, fleet_summary["unverified_devices"])
        self.assertEqual(0, fleet_summary["good"])
        self.assertEqual(0, fleet_summary["good_devices"])

        export_rows = hc.build_link_attention_export_rows([(planned_zero, [])])
        self.assertEqual(1, len(export_rows))
        self.assertEqual("device_unverified", export_rows[0]["Record_Type"])

        # 5. Paused / not_due / unsupported historical snapshot routing (P6)
        for paused_disp in ("not_due", "disabled", "unsupported"):
            with self.subTest(paused_disp=paused_disp):
                paused = hc.rollup_device_health(
                    hostname="eth-paused-01",
                    disposition=paused_disp,
                    online=False,
                    raw_health="Bad",
                    measured_ports=32,
                    problem_ports=4,
                    has_historical_snapshot=True,
                    last_valid_at="2026-12-24T10:00Z",
                )
                self.assertEqual(hc.SEVERITY_UNVERIFIED, paused.verdict)
                self.assertEqual("P6", paused.priority_rule)
                self.assertEqual("Not Yet Collected / Paused Historical Snapshot", paused.bucket)
                self.assertEqual("Paused / Not Due (Last valid: 2026-12-24T10:00Z)", paused.historical_badge)
                self.assertFalse(paused.link_group_all_good)
                self.assertFalse(paused.is_switch_all_good)

    def test_serialize_safe_csv_utf8_bom_formula_guard_and_record_type(self) -> None:
        headers = ["Record_Type", "Device", "Port", "Note", "BER"]
        rows = [
            {
                "Record_Type": "port_attention",
                "Device": "=SUM(1,2)",
                "Port": "+swp1",
                "Note": "  @IMPORTXML(A1,B1)",
                "BER": "-",
            },
            ["device_unverified", "-sw02", "\t=cmd", "\n-danger", "1.5E-12"],
            ["port_good", "eth-leaf-01", "swp2", 'clean, "quoted"', "0"],
        ]
        csv_text = hc.serialize_safe_csv(rows, headers)
        self.assertTrue(csv_text.startswith("\ufeff"))
        body = csv_text[1:]
        lines = body.split("\r\n")
        self.assertEqual("Record_Type,Device,Port,Note,BER", lines[0])
        self.assertEqual('port_attention,"\'=SUM(1,2)",\'+swp1,"\'  @IMPORTXML(A1,B1)",-', lines[1])
        self.assertEqual("device_unverified,'-sw02,'\t=cmd,\"'\n-danger\",1.5E-12", lines[2])
        self.assertEqual('port_good,eth-leaf-01,swp2,"clean, ""quoted""",0', lines[3])
        self.assertEqual("", lines[4])

        with self.assertRaisesRegex(ValueError, "invalid Record_Type"):
            hc.serialize_safe_csv([{"Record_Type": "bogus_type", "Device": "sw01", "Port": "swp1", "Note": "", "BER": "-"}], headers)


class DomainBundleStoreAndSharedLockTests(unittest.TestCase):
    """Direct tests for monitor/tools/domain_bundle_store.py."""

    def test_pure_data_bundle_rejects_self_referential_keys_and_mdb1_codec_guards(self) -> None:
        clean_bundle = {
            "schema_version": 1,
            "domain": "spx",
            "strings": ["", "ok", "eth-leaf-01"],
            "devices": {"name_s": [2], "disposition_s": [1]},
            "rows": [{"device": "eth-leaf-01", "ports_up": 64}],
        }
        raw_bytes, expected_sha = dbs.canonicalize_domain_bundle(clean_bundle)
        self.assertEqual(hashlib.sha256(raw_bytes).hexdigest(), expected_sha)

        for forbidden_key in dbs.FORBIDDEN_BUNDLE_KEYS:
            with self.subTest(top_level_forbidden=forbidden_key):
                bad_top = dict(clean_bundle)
                bad_top[forbidden_key] = "x"
                with self.assertRaises(ValueError):
                    dbs.canonicalize_domain_bundle(bad_top)
            with self.subTest(nested_forbidden=forbidden_key):
                bad_nested = {
                    "schema_version": 1,
                    "domain": "spx",
                    "nested": [{"meta": {forbidden_key: "2026-12-25T00:00:00Z"}}],
                }
                with self.assertRaises(ValueError):
                    dbs.encode_mdb1_bundle(bad_nested)

        # Disposition index 0 ('') inside MonitorDomainBundle is strictly forbidden
        bad_disp_bundle = {
            "schema_version": 1,
            "domain": "spx",
            "strings": ["", "ok"],
            "devices": {"disposition_s": [0]},
        }
        with self.assertRaises(ValueError):
            dbs.canonicalize_domain_bundle(bad_disp_bundle)

        with self.assertRaises(ValueError):
            dbs.encode_mdb1_bundle(b'{"schema_version":1,"domain":"spx","val":NaN}')

        mdb1_frame = dbs.encode_mdb1_bundle(clean_bundle)
        magic, ver, flags, reserved, raw_len, raw_crc = struct.unpack_from(">4sBBHII", mdb1_frame, 0)
        self.assertEqual(b"MDB1", magic)
        self.assertEqual(1, ver)
        self.assertEqual(0, flags)
        self.assertEqual(0, reserved)
        self.assertEqual(len(raw_bytes), raw_len)
        self.assertEqual(zlib.crc32(raw_bytes) & 0xFFFFFFFF, raw_crc)

        decoded = dbs.decode_mdb1_bundle(mdb1_frame, expected_content_sha256=expected_sha)
        self.assertEqual(clean_bundle, decoded)

        # CRC32 corruption
        bad_crc_frame = (
            struct.pack(">4sBBHII", b"MDB1", 1, 0, 0, raw_len, raw_crc ^ 1)
            + mdb1_frame[16:]
        )
        with self.assertRaisesRegex(ValueError, "CRC32 mismatch"):
            dbs.decode_mdb1_bundle(bad_crc_frame)

        # SHA256 mismatch
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            dbs.decode_mdb1_bundle(mdb1_frame, expected_content_sha256="0" * 64)

        # Anti-inflation / length expansion bomb: declare smaller raw_utf8_len than actual deflate stream
        big_bundle = {"schema_version": 1, "domain": "ibl", "rows": ["port-ok"] * 200}
        big_frame = dbs.encode_mdb1_bundle(big_bundle)
        shrunk_len_frame = (
            struct.pack(">4sBBHII", b"MDB1", 1, 0, 0, 16, 0) + big_frame[16:]
        )
        with self.assertRaisesRegex(ValueError, "exceeds declared raw_utf8_len"):
            dbs.decode_mdb1_bundle(shrunk_len_frame)

        # Oversized raw_utf8_len > 128 MiB rejected immediately at header check
        oversized_hdr = struct.pack(
            ">4sBBHII", b"MDB1", 1, 0, 0, dbs.MAX_RAW_BUNDLE_UTF8_BYTES + 1, 0
        ) + mdb1_frame[16:]
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            dbs.decode_mdb1_bundle(oversized_hdr)

    def test_shared_lock_and_activation_epoch_discard_late_workers_with_zero_writes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-epoch-", dir=_temp_root_dir()) as td:
            http_root = Path(td) / "http-root"
            mon_dir = http_root / "monitor"
            proj_a = Path(td) / "DAY0-Prepare/proj-A"
            proj_a.mkdir(parents=True)

            # 1. Activate A (epoch 1)
            ident_a1 = dbs.activate_publication_identity(mon_dir, project="proj-A", scope="prod")
            self.assertEqual(1, ident_a1.activation_epoch)
            self.assertEqual("active", ident_a1.state)
            self.assertTrue((mon_dir / ".summary-publish.lock").is_file())

            sample_art = dbs.StagedDomainArtifact(
                domain="ztp",
                state="ready",
                bundle_obj={"schema_version": 1, "domain": "ztp", "items": [1]},
                bound_seq={"device": 1},
            )

            # 2. Switch to B (epoch 2); slow worker from A(1) arrives late -> 0 bytes changed in monitor_dir
            ident_b2 = dbs.activate_publication_identity(mon_dir, project="proj-B", scope="prod")
            self.assertEqual(2, ident_b2.activation_epoch)
            snap_b2 = _snapshot_tree_bytes(mon_dir)

            late_res_1 = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_a,
                bound_identity=ident_a1,
                owned_sources={"device": {"attempt_seq": 1, "published_seq": 1, "effective_observed_seq": 1, "status": "ok"}},
                initial_bundles={"ztp": sample_art},
            )
            self.assertEqual("discarded_inactive_identity", late_res_1.outcome)
            self.assertEqual(snap_b2, _snapshot_tree_bytes(mon_dir))

            # 3. Reactivate A -> B -> A (epoch 3); worker from old A(1) arrives late -> 0 bytes changed in monitor_dir
            ident_a3 = dbs.activate_publication_identity(mon_dir, project="proj-A", scope="prod")
            self.assertEqual(3, ident_a3.activation_epoch)
            snap_a3 = _snapshot_tree_bytes(mon_dir)

            late_res_2 = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_a,
                bound_identity=ident_a1,
                owned_sources={"device": {"attempt_seq": 2, "published_seq": 2, "effective_observed_seq": 2, "status": "ok"}},
                initial_bundles={"ztp": sample_art},
            )
            self.assertEqual("discarded_inactive_identity", late_res_2.outcome)
            self.assertEqual(snap_a3, _snapshot_tree_bytes(mon_dir))

            # 4. Unbind project=None (epoch 4); worker from A(3) arrives late -> 0 bytes changed in monitor_dir
            ident_unbound = dbs.activate_publication_identity(mon_dir, project=None)
            self.assertEqual("unbound", ident_unbound.state)
            self.assertEqual(4, ident_unbound.activation_epoch)
            snap_unbound = _snapshot_tree_bytes(mon_dir)

            late_res_3 = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_a,
                bound_identity=ident_a3,
                owned_sources={"device": {"attempt_seq": 3, "published_seq": 3, "effective_observed_seq": 3, "status": "ok"}},
                initial_bundles={"ztp": sample_art},
            )
            self.assertEqual("discarded_inactive_identity", late_res_3.outcome)
            self.assertEqual(snap_unbound, _snapshot_tree_bytes(mon_dir))

    def test_sequences_state_inputs_zero_write_rejection_and_mixed_domain_convergence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-merge-", dir=_temp_root_dir()) as td:
            http_root = Path(td) / "http-root"
            mon_dir = http_root / "monitor"
            proj_dir = Path(td) / "DAY0-Prepare/proj-M"
            proj_dir.mkdir(parents=True)
            ident = dbs.activate_publication_identity(mon_dir, project="proj-M", scope="prod")

            pub1 = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={
                    "device": {"attempt_seq": 5, "published_seq": 5, "effective_observed_seq": 5, "status": "ok", "content_sha256": "a" * 64},
                    "link": {"attempt_seq": 3, "published_seq": 3, "effective_observed_seq": 3, "status": "ok", "content_sha256": "c" * 64},
                },
                owned_state_inputs={
                    "topology_plan": {"snapshot_sha256": "b" * 64, "updated_at": "2026-12-25T00:00:00Z"},
                },
                initial_bundles={
                    "ztp": dbs.StagedDomainArtifact(
                        domain="ztp",
                        bundle_obj={"schema_version": 1, "domain": "ztp", "dev_seq": 5},
                        bound_seq={"device": 5},
                    ),
                    "spx": dbs.StagedDomainArtifact(
                        domain="spx",
                        bundle_obj={"schema_version": 1, "domain": "spx", "dev_seq": 5, "link_seq": 3},
                        bound_seq={"device": 5, "link": 3},
                    ),
                },
            )
            self.assertEqual("published", pub1.outcome)
            assert pub1.summary is not None
            self.assertFalse(pub1.summary["domains"]["spx"]["sync_pending"])
            self.assertEqual("b" * 64, pub1.summary["state_inputs"]["topology_plan"]["snapshot_sha256"])

            # Zero accepted sources & unchanged state_inputs -> zero disk writes to monitor_dir!
            files_before = {
                rel: (mon_dir / rel).stat().st_mtime_ns
                for rel in ("data/summary.json", "monitor.html", ".publish-journal.json")
            }
            bytes_before = _snapshot_tree_bytes(mon_dir)
            stale_attempt = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={
                    "device": {"attempt_seq": 4, "published_seq": 4, "effective_observed_seq": 4, "status": "ok"},
                },
                owned_state_inputs={
                    "topology_plan": {"snapshot_sha256": "b" * 64, "updated_at": "2026-12-25T00:00:00Z"},
                },
                initial_bundles={
                    "ztp": dbs.StagedDomainArtifact(
                        domain="ztp",
                        bundle_obj={"schema_version": 1, "domain": "ztp", "dev_seq": 4},
                        bound_seq={"device": 4},
                    ),
                },
            )
            self.assertEqual("rejected_all_stale_sources", stale_attempt.outcome)
            self.assertIn("device", stale_attempt.rejected)
            self.assertEqual(bytes_before, _snapshot_tree_bytes(mon_dir))
            for rel, mtime_ns in files_before.items():
                self.assertEqual(mtime_ns, (mon_dir / rel).stat().st_mtime_ns)

            # Same-seq running -> failed preserves published_seq=5, effective_observed_seq=5 while advancing attempt_seq=6
            run_6 = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={
                    "device": {"attempt_seq": 6, "published_seq": 5, "effective_observed_seq": 5, "status": "running"},
                },
            )
            self.assertEqual("published", run_6.outcome)
            fail_6 = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={
                    "device": {"attempt_seq": 6, "published_seq": 5, "effective_observed_seq": 5, "status": "failed"},
                },
            )
            self.assertEqual("published", fail_6.outcome)
            sum_after_fail = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(6, sum_after_fail["sources"]["device"]["attempt_seq"])
            self.assertEqual(5, sum_after_fail["sources"]["device"]["published_seq"])
            self.assertEqual(5, sum_after_fail["sources"]["device"]["effective_observed_seq"])

            # Mixed-domain recompute convergence: link advances to 4 while initial candidate spx had stale device=4;
            # recompute_mixed_domains_fn rebuilds spx at (device=5, link=4) and converges!
            recompute_calls: list[set[str]] = []

            def _converging_recompute(
                stale_domains: set[str], target_seq: dict[str, int]
            ) -> dict[str, dbs.StagedDomainArtifact]:
                recompute_calls.append(set(stale_domains))
                return {
                    "spx": dbs.StagedDomainArtifact(
                        domain="spx",
                        bundle_obj={
                            "schema_version": 1,
                            "domain": "spx",
                            "dev_seq": target_seq["device"],
                            "link_seq": target_seq["link"],
                        },
                        bound_seq={"device": target_seq["device"], "link": target_seq["link"]},
                    )
                }

            conv_res = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={
                    "link": {"attempt_seq": 4, "published_seq": 4, "effective_observed_seq": 4, "status": "ok"},
                },
                initial_bundles={
                    "spx": dbs.StagedDomainArtifact(
                        domain="spx",
                        bundle_obj={"schema_version": 1, "domain": "spx", "dev_seq": 4, "link_seq": 4},
                        bound_seq={"device": 4, "link": 4},
                    ),
                },
                recompute_mixed_domains_fn=_converging_recompute,
            )
            self.assertEqual("published", conv_res.outcome)
            self.assertEqual([{"spx"}], recompute_calls)
            assert conv_res.summary is not None
            good_spx_sha = conv_res.summary["domains"]["spx"]["content_sha256"]
            self.assertIsNotNone(good_spx_sha)
            self.assertFalse(conv_res.summary["domains"]["spx"]["sync_pending"])

            # Retry exhaustion: device advances to 7, recompute stubbornly returns stale bound_seq device=5.
            # Must commit fresh ztp, NEVER overwrite published spx with stale candidate, and set sync_pending=True!
            def _still_stale_recompute(
                _stale_domains: set[str], _target_seq: dict[str, int]
            ) -> dict[str, dbs.StagedDomainArtifact]:
                return {
                    "spx": dbs.StagedDomainArtifact(
                        domain="spx",
                        bundle_obj={"schema_version": 1, "domain": "spx", "stale_attempt": True},
                        bound_seq={"device": 5, "link": 4},
                    )
                }

            exhausted = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={
                    "device": {"attempt_seq": 7, "published_seq": 7, "effective_observed_seq": 7, "status": "ok"},
                },
                initial_bundles={
                    "ztp": dbs.StagedDomainArtifact(
                        domain="ztp",
                        bundle_obj={"schema_version": 1, "domain": "ztp", "dev_seq": 7},
                        bound_seq={"device": 7},
                    ),
                    "spx": dbs.StagedDomainArtifact(
                        domain="spx",
                        bundle_obj={"schema_version": 1, "domain": "spx", "stale_attempt": True},
                        bound_seq={"device": 5, "link": 4},
                    ),
                },
                recompute_mixed_domains_fn=_still_stale_recompute,
            )
            self.assertEqual("published", exhausted.outcome)
            sum_exh = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(good_spx_sha, sum_exh["domains"]["spx"]["content_sha256"])
            self.assertTrue(sum_exh["domains"]["spx"]["sync_pending"])
            self.assertFalse(sum_exh["domains"]["ztp"]["sync_pending"])
            html_exh = (mon_dir / "monitor.html").read_text(encoding="utf-8")
            self.assertIn(f'id="bundle-spx" data-encoding="mdb1-deflate-raw-base64" data-content-sha256="{good_spx_sha}"', html_exh)

    def test_fault_hook_crash_between_replaces_rolls_forward_and_parity_is_readonly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-crash-", dir=_temp_root_dir()) as td:
            http_root = Path(td) / "http-root"
            mon_dir = http_root / "monitor"
            proj_dir = Path(td) / "DAY0-Prepare/proj-C"
            proj_dir.mkdir(parents=True)
            ident = dbs.activate_publication_identity(mon_dir, project="proj-C", scope="prod")

            parity0 = dbs.inspect_bundle_generation_parity(mon_dir)
            self.assertEqual("OK", parity0["status"])
            self.assertEqual("synced", parity0["parity_state"])

            def _crash_between_replaces() -> None:
                raise RuntimeError("simulated crash between summary.json and monitor.html replace")

            with self.assertRaisesRegex(RuntimeError, "simulated crash"):
                dbs.publish_domain_updates_locked(
                    http_root=http_root,
                    project_dir=proj_dir,
                    bound_identity=ident,
                    owned_sources={"device": {"attempt_seq": 1, "published_seq": 1, "effective_observed_seq": 1, "status": "ok"}},
                    initial_bundles={
                        "ztp": dbs.StagedDomainArtifact(
                            domain="ztp",
                            bundle_obj={"schema_version": 1, "domain": "ztp", "v": 1},
                            bound_seq={"device": 1},
                        )
                    },
                    _after_summary_replace_hook=_crash_between_replaces,
                )

            # Pure read-only check during torn state: zero byte changes on disk
            snap_torn = _snapshot_tree_bytes(mon_dir)
            parity_torn = dbs.inspect_bundle_generation_parity(mon_dir)
            self.assertEqual(snap_torn, _snapshot_tree_bytes(mon_dir))
            self.assertEqual("WARN", parity_torn["status"])
            self.assertEqual("interrupted_publish_pending_rollforward", parity_torn["parity_state"])

            # Subsequent publish rolls forward journal and restores full generation parity
            recovered = dbs.publish_domain_updates_locked(
                http_root=http_root,
                project_dir=proj_dir,
                bound_identity=ident,
                owned_sources={"device": {"attempt_seq": 2, "published_seq": 2, "effective_observed_seq": 2, "status": "ok"}},
                initial_bundles={
                    "bringup": dbs.StagedDomainArtifact(
                        domain="bringup",
                        bundle_obj={"schema_version": 1, "domain": "bringup", "v": 2},
                        bound_seq={"device": 2},
                    )
                },
            )
            self.assertEqual("published", recovered.outcome)

            parity_after = dbs.inspect_bundle_generation_parity(mon_dir)
            self.assertEqual("OK", parity_after["status"], parity_after)
            self.assertEqual("synced", parity_after["parity_state"])
            self.assertEqual([], parity_after["missing_or_corrupt_bins"])

    def test_r26_09_short_write_resumes_to_full_bytes_and_zero_progress_preserves_prior_generation(self) -> None:
        """R26-09 (`34-4.8`): Partial `os.write` on `summary.json` / `monitor.html` loops to full completion; 0-byte stall raises `EIO` without corrupting prior generation."""
        import errno
        from unittest import mock

        for target_prefix in ("summary.json", "monitor.html"):
            with self.subTest(short_write_target=target_prefix), tempfile.TemporaryDirectory(prefix="mk26-sw-", dir=_temp_root_dir()) as td:
                http_root = Path(td) / "http-root"
                mon_dir = http_root / "monitor"
                proj_dir = Path(td) / "DAY0-Prepare/proj-sw"
                proj_dir.mkdir(parents=True)
                ident = dbs.activate_publication_identity(mon_dir, project="proj-sw", scope="prod")

                def _pub(seq: int, dom_name: str) -> str:
                    src_meta = {"attempt_seq": seq, "published_seq": seq, "effective_observed_seq": seq, "status": "ok"}
                    art = dbs.StagedDomainArtifact(domain=dom_name, bundle_obj={"schema_version": 1, "domain": dom_name, "v": seq}, bound_seq={"device": seq})
                    return dbs.publish_domain_updates_locked(
                        http_root=http_root, project_dir=proj_dir, bound_identity=ident,
                        owned_sources={"device": src_meta}, initial_bundles={dom_name: art},
                    ).outcome

                self.assertEqual("published", _pub(1, "ztp"))
                real_mk, real_w = tempfile.mkstemp, os.write
                pending_fds: set[int] = set()
                short_hits: list[int] = []

                def _track_mk(*a: object, **kw: object) -> tuple[int, str]:
                    fd, p = real_mk(*a, **kw)  # type: ignore[arg-type]
                    if Path(p).name.startswith("." + target_prefix + "."):
                        pending_fds.add(fd)
                    return fd, p

                def _partial_write(fd: int, buf: bytes | memoryview) -> int:
                    if fd in pending_fds and not short_hits:
                        pending_fds.remove(fd)
                        half = max(1, len(buf) // 2)
                        n = real_w(fd, buf[:half])
                        short_hits.append(n)
                        return n
                    return real_w(fd, buf)

                with mock.patch("tempfile.mkstemp", _track_mk), mock.patch("os.write", _partial_write):
                    self.assertEqual("published", _pub(2, "ztp"))
                self.assertEqual(1, len(short_hits))
                p_mid = dbs.inspect_bundle_generation_parity(mon_dir)
                self.assertEqual("OK", p_mid["status"], p_mid)
                self.assertEqual("synced", p_mid["parity_state"])
                self.assertEqual("published", _pub(3, "bringup"))
                self.assertEqual("synced", dbs.inspect_bundle_generation_parity(mon_dir)["parity_state"])

                # Zero-progress write (`return 0`) must raise `OSError(EIO)` and keep generation 3 intact & synced!
                prev_sum_bytes = (mon_dir / "data/summary.json").read_bytes()
                prev_html_bytes = (mon_dir / "monitor.html").read_bytes()
                pending_zero: set[int] = set()

                def _track_zero(*a: object, **kw: object) -> tuple[int, str]:
                    fd, p = real_mk(*a, **kw)  # type: ignore[arg-type]
                    if Path(p).name.startswith("." + target_prefix + "."):
                        pending_zero.add(fd)
                    return fd, p

                def _zero_write(fd: int, buf: bytes | memoryview) -> int:
                    if fd in pending_zero:
                        return 0
                    return real_w(fd, buf)

                with mock.patch("tempfile.mkstemp", _track_zero), mock.patch("os.write", _zero_write):
                    with self.assertRaises(OSError) as z_ctx:
                        _pub(4, "ztp")
                self.assertEqual(errno.EIO, z_ctx.exception.errno)
                p_zero = dbs.inspect_bundle_generation_parity(mon_dir)
                self.assertIn(p_zero["parity_state"], ("synced", "interrupted_publish_pending_rollforward"))
                self.assertNotEqual("ERROR", p_zero["status"])
                self.assertEqual(prev_sum_bytes, (mon_dir / "data/summary.json").read_bytes())
                self.assertEqual(prev_html_bytes, (mon_dir / "monitor.html").read_bytes())
                jpath = next(mon_dir.rglob(".publish-journal.json"))
                self.assertIs(False, json.loads(jpath.read_text(encoding="utf-8"))["completed"])

                # Recovery publish after clearing fault succeeds cleanly
                self.assertEqual("published", _pub(5, "ztp"))
                self.assertEqual("synced", dbs.inspect_bundle_generation_parity(mon_dir)["parity_state"])

    def test_r26_11_link_bundle_v1_interns_pn_s_and_fw_s_and_tracks_dep_digest(self) -> None:
        """R26-11: `build_link_domain_bundle_v1` interns `pn_s` and `fw_s` per port and `compute_link_dependency_digest` tracks `transceiver_pn_fw`."""
        meta = {
            "total_ports": 2,
            "front_headers": ["Hostname", "Transceiver Temp", "PN", "FW", "Interface", "State", "Signal"],
            "export_headers": ["Hostname", "Transceiver Temp", "PN", "FW", "Interface", "State", "Signal"],
            "cong_headers": [],
            "diff_headers": [],
            "inventory_match": {"verified": True, "matched_csv_devices": 1, "planned_devices": 1},
            "bundle_device_records": [
                {
                    "hostname": "ib-sw01",
                    "environment": "production",
                    "su_rack": "SU1/R1",
                    "uptime": "10d",
                    "disposition": "ok",
                    "dev_qual_bits": 0,
                    "verdict": 0,
                    "problem_ports": 0,
                    "warning_ports": 0,
                    "good_up_ports": 2,
                    "unused_down_ports": 0,
                    "port_offset": 0,
                    "port_count": 2,
                    "link_group_all_good": True,
                }
            ],
            "bundle_port_records": [
                {"dev_idx": 0, "orig_idx": 0, "port": "sw1p1", "oper": "Active", "temp": "42C", "pn": "MMS4X00-NM-T", "fw": "130.13.0", "signal": "Normal", "ber": "0", "err": "0", "flap": "0", "severity": 0, "reason_bits": 0, "tone_bits": 0},
                {"dev_idx": 0, "orig_idx": 1, "port": "sw2p1", "oper": "Down", "temp": "-", "signal": "-", "ber": "-", "err": "0", "flap": "0", "severity": 0, "reason_bits": 0, "tone_bits": 0, "is_unused": True},
            ],
        }
        bundle, _ = dbs.build_link_domain_bundle_v1("ibl", meta, project="demo", scope="prod")
        strings = bundle["strings"]
        ports = bundle["ports"]
        self.assertEqual(["MMS4X00-NM-T", "-"], [strings[i] for i in ports["pn_s"]])
        self.assertEqual(["130.13.0", "-"], [strings[i] for i in ports["fw_s"]])

        d1, _, _ = dbs.compute_link_dependency_digest(
            domain="ibl", scope="prod", snapshot_lineage_sha256="a" * 64,
            diff_hours=[1, 24], watch_fields=["Effective-Error"], show_transceiver_temp=True,
            planned_port_map=None, expected_inventory_hosts=["ib-sw01"],
            transceiver_temps={}, transceiver_signals={}, unhealthy_ports_by_host=None,
            switch_uptimes={}, ber_threshold="1e-5",
            transceiver_pn_fw={"ib-sw01": {"sw1": ["MMS4X00-NM-T", "130.13.0"]}},
        )
        d2, _, _ = dbs.compute_link_dependency_digest(
            domain="ibl", scope="prod", snapshot_lineage_sha256="a" * 64,
            diff_hours=[1, 24], watch_fields=["Effective-Error"], show_transceiver_temp=True,
            planned_port_map=None, expected_inventory_hosts=["ib-sw01"],
            transceiver_temps={}, transceiver_signals={}, unhealthy_ports_by_host=None,
            switch_uptimes={}, ber_threshold="1e-5",
            transceiver_pn_fw={"ib-sw01": {"sw1": ["MMS4X00-NM-T", "130.57.0"]}},
        )
        self.assertNotEqual(d1, d2)


class AutoScheduleContractAndLoadExemptionTests(unittest.TestCase):
    """Direct tests for monitor/tools/auto_schedule_contract.py."""

    def test_link_interval_bounds_and_atomic_password_batch_validation(self) -> None:
        self.assertEqual(20, asc.LINK_INTERVAL_MIN_MINUTES)
        self.assertEqual(360, asc.LINK_INTERVAL_MAX_MINUTES)

        for rejected in (19, 361, 0, -5, True, False, 30.0, None, "30m", "-30"):
            with self.subTest(rejected_link_interval=rejected):
                with self.assertRaises(ValueError):
                    asc.validate_category_interval("link", rejected)

        for accepted in (20, 30, 360, "30"):
            with self.subTest(accepted_link_interval=accepted):
                self.assertEqual(int(accepted), asc.validate_category_interval("link", accepted))

        self.assertEqual(1, asc.validate_category_interval("device", 1))
        self.assertEqual(24, asc.validate_category_interval("device", 24))
        with self.assertRaises(ValueError):
            asc.validate_category_interval("device", 0)
        with self.assertRaises(ValueError):
            asc.validate_category_interval("config", 25)

        self.assertEqual("eth", asc.resolve_platform_password_slot("eth_spx"))
        self.assertEqual("eth", asc.resolve_platform_password_slot("eth"))
        for role in ("spx", "spx_leaf", "spx_spine"):
            self.assertEqual("spx", asc.resolve_platform_password_slot(role))
        self.assertEqual({"eth": "one", "spx": "two", "ib": None, "nvl": None}, asc.validate_password_batch(
            {"eth": "one", "spx": "two"}, body_bytes_len=40, ipc_bytes_len=40))
        self.assertEqual("ib", asc.resolve_platform_password_slot("ib"))
        self.assertEqual("nvl", asc.resolve_platform_password_slot("nvl"))

        # Password batch: 256 UTF-8 bytes & 16 KiB body/IPC bounds
        exact_256_ascii = "a" * 256
        exact_256_utf8 = ("测" * 85) + "z"  # 85 * 3 + 1 == 256 UTF-8 bytes
        self.assertEqual(256, len(exact_256_utf8.encode("utf-8")))
        valid_batch = asc.validate_password_batch(
            {"eth": exact_256_ascii, "ib_password": exact_256_utf8, "nvl": "placeholder"},
            body_bytes_len=16_384,
            ipc_bytes_len=16_384,
        )
        self.assertEqual(
            {"eth": exact_256_ascii, "spx": None, "ib": exact_256_utf8, "nvl": "placeholder"},
            valid_batch,
        )

        # Whole-batch atomic rejection on >256 B, >16 KiB, control chars, non-str, or unknown platform
        atomic_reject_cases = [
            ({"eth": "a" * 257, "ib": "placeholder"}, 100, 100),
            ({"eth": "测" * 86}, 100, 100),
            ({"eth": "placeholder"}, 16_385, 100),
            ({"eth": "placeholder"}, 100, 16_385),
            ({"eth": "bad\nline", "ib": "placeholder"}, 100, 100),
            ({"eth": "bad\x00nul"}, 100, 100),
            ({"eth": 12345}, 100, 100),
            ({"unknown_net": "placeholder"}, 100, 100),
        ]
        for batch, blen, ilen in atomic_reject_cases:
            with self.subTest(blen=blen, ilen=ilen, keys=list(batch.keys())):
                with self.assertRaises(ValueError):
                    asc.validate_password_batch(batch, body_bytes_len=blen, ipc_bytes_len=ilen)

    def test_cas_schedule_transitions_anti_starvation_overlap_and_stop_ufm_slow(self) -> None:
        st0 = asc.create_initial_schedule_state(project="site-a", scope="prod")
        self.assertEqual(1, st0["schedule_version"])

        # CAS mismatch fails closed without mutating input state
        with self.assertRaisesRegex(asc.ScheduleValidationError, "CAS mismatch"):
            asc.apply_schedule_selection(
                st0,
                selected_categories=["link"],
                intervals_by_category={"link": 30},
                now_mono=100.0,
                now_epoch=1000.0,
                expected_schedule_version=99,
            )
        self.assertEqual("Paused", st0["categories"]["link"]["status"])

        # Enable device (enqueue_seq=1) then config (enqueue_seq=2); update device interval BEFORE first run
        st1 = asc.apply_schedule_selection(
            st0,
            selected_categories=["device", "config"],
            intervals_by_category={"device": 2, "config": 12},
            now_mono=100.0,
            now_epoch=1000.0,
            expected_schedule_version=1,
        )
        self.assertEqual(2, st1["schedule_version"])
        orig_dev_seq = st1["categories"]["device"]["enqueue_seq"]
        orig_cfg_seq = st1["categories"]["config"]["enqueue_seq"]
        self.assertLess(orig_dev_seq, orig_cfg_seq)

        st2 = asc.apply_schedule_selection(
            st1,
            selected_categories=["device"],
            intervals_by_category={"device": 4},
            now_mono=105.0,
            now_epoch=1005.0,
            expected_schedule_version=2,
        )
        self.assertEqual(3, st2["schedule_version"])
        # Pre-first-run interval update preserves enqueue_seq AND immediate next_due!
        self.assertEqual(4, st2["categories"]["device"]["saved_interval"])
        self.assertEqual(orig_dev_seq, st2["categories"]["device"]["enqueue_seq"])
        self.assertEqual(1000.0, st2["categories"]["device"]["next_due_epoch"])
        self.assertEqual(100.0, st2["categories"]["device"]["next_due_mono"])

        # Running category shortened (sets pending_merged=True) then lengthened (clears pending_merged=False)
        st_link = asc.apply_schedule_selection(
            asc.create_initial_schedule_state(project="site-a"),
            selected_categories=["link"],
            intervals_by_category={"link": 60},
            now_mono=100.0,
            now_epoch=1000.0,
        )
        self.assertEqual("link", asc.select_next_due_category(st_link, now_mono=100.0))
        running_st = asc.start_category_run(
            st_link, "link", run_id="run-1", now_mono=100.0, now_epoch=1000.0, link_seq=1
        )
        self.assertEqual("Running", running_st["categories"]["link"]["status"])

        # At now_mono=1600 (25m elapsed), shorten link to 20m -> new_due_mono=1300 <= 1600 -> pending_merged=True
        shortened = asc.apply_schedule_selection(
            running_st,
            selected_categories=["link"],
            intervals_by_category={"link": 20},
            now_mono=1600.0,
            now_epoch=2500.0,
        )
        self.assertTrue(shortened["categories"]["link"]["pending_merged"])

        # At now_mono=1700 (still Running), lengthen link back to 60m -> new_due_mono=3700 > 1700 -> pending_merged=False!
        lengthened = asc.apply_schedule_selection(
            shortened,
            selected_categories=["link"],
            intervals_by_category={"link": 60},
            now_mono=1700.0,
            now_epoch=2600.0,
        )
        self.assertFalse(lengthened["categories"]["link"]["pending_merged"])
        self.assertEqual(3700.0, lengthened["categories"]["link"]["next_due_mono"])
        self.assertEqual(4600.0, lengthened["categories"]["link"]["next_due_epoch"])

        # Dual promoted categories (actual_yield_count >= 2): runner-up MUST retain actual_yield_count >= 2!
        starve_st = asc.apply_schedule_selection(
            asc.create_initial_schedule_state(project="site-a"),
            selected_categories=["device", "link", "config"],
            intervals_by_category={"device": 1, "link": 20, "config": 12},
            now_mono=500.0,
            now_epoch=5000.0,
        )
        starve_st["categories"]["device"]["actual_yield_count"] = 2
        starve_st["categories"]["device"]["starvation_promoted"] = True
        starve_st["categories"]["config"]["actual_yield_count"] = 2
        starve_st["categories"]["config"]["starvation_promoted"] = True

        win1 = asc.select_next_due_category(starve_st, now_mono=500.0)
        self.assertEqual("device", win1)
        started1 = asc.start_category_run(
            starve_st, "device", run_id="r-dev", now_mono=500.0, now_epoch=5000.0
        )
        self.assertEqual(0, started1["categories"]["device"]["actual_yield_count"])
        self.assertFalse(started1["categories"]["device"]["starvation_promoted"])
        self.assertEqual(2, started1["categories"]["config"]["actual_yield_count"])
        self.assertTrue(started1["categories"]["config"]["starvation_promoted"])

        after_dev = asc.complete_category_run(
            started1, "device", now_mono=600.0, now_epoch=5100.0
        )
        # Even with link (20m) still due at 600.0, config retains promotion and wins next!
        win2 = asc.select_next_due_category(after_dev, now_mono=600.0)
        self.assertEqual("config", win2)

        # R27-23: a single enabled category blocks the whole Collect request.
        for scheduled in (st_link, running_st):
            plan = asc.plan_manual_collect_now(scheduled)
            self.assertEqual("blocked", plan["state"])
            self.assertEqual(["link"], plan["blocking_categories"])
            self.assertEqual([], plan["reused_categories"])
            self.assertEqual([], plan["queued_categories"])

        # Legacy timestamps include manual starts. They cannot prove Auto ran.
        previous = asc.serialize_schedule_for_disk(running_st)
        previous["categories"]["link"].pop("last_start_is_auto", None)
        previous["manual"]["collect"]["state"] = "running"
        recovered = asc.recover_schedule_after_restart(previous, now_mono=10, now_epoch=1100)
        self.assertIsNone(recovered["categories"]["link"]["last_actual_started_epoch"])
        self.assertEqual(4600.0, recovered["categories"]["link"]["next_due_epoch"])
        self.assertEqual("idle", recovered["manual"]["collect"]["state"])
        known = asc.recover_schedule_after_restart(
            asc.serialize_schedule_for_disk(running_st), now_mono=10, now_epoch=1100)
        self.assertEqual(1000.0, known["categories"]["link"]["last_actual_started_epoch"])

        overlap_none = asc.plan_manual_collect_now(asc.create_initial_schedule_state(project="site-a"))
        self.assertEqual("started", overlap_none["state"])
        self.assertEqual(["all"], overlap_none["queued_categories"])

        both_running = asc.start_category_run(
            running_st, "device", run_id="run-dev", now_mono=110.0, now_epoch=1010.0
        )
        overlap_both = asc.plan_manual_collect_now(both_running)
        self.assertEqual("blocked", overlap_both["state"])
        self.assertEqual(["device", "link"], overlap_both["blocking_categories"])

        # Stop clears ufm_slow pending queue in BOTH Scheduled (idle) and Running branches
        sched_ufm = asc.apply_schedule_selection(
            asc.create_initial_schedule_state(project="site-a"),
            selected_categories=["link"],
            intervals_by_category={"link": 30},
            now_mono=100.0,
            now_epoch=1000.0,
        )
        sched_ufm["categories"]["link"]["ufm_slow"]["pending"] = True
        sched_ufm["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"] = 11
        stopped_sched = asc.stop_schedule_selection(
            sched_ufm, selected_categories=["link"], expected_schedule_version=sched_ufm["schedule_version"]
        )
        self.assertEqual("Paused", stopped_sched["categories"]["link"]["status"])
        self.assertFalse(stopped_sched["categories"]["link"]["ufm_slow"]["pending"])
        self.assertIsNone(stopped_sched["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])

        run_ufm = asc.start_category_run(
            running_st, "link", run_id="run-2", now_mono=200.0, now_epoch=1100.0, link_seq=2
        )
        self.assertTrue(run_ufm["categories"]["link"]["ufm_slow"]["pending"])
        stopped_run = asc.stop_schedule_selection(run_ufm, selected_categories=["link"])
        self.assertEqual("Running", stopped_run["categories"]["link"]["status"])
        self.assertFalse(stopped_run["categories"]["link"]["enabled"])
        self.assertFalse(stopped_run["categories"]["link"]["ufm_slow"]["pending"])
        self.assertIsNone(stopped_run["categories"]["link"]["ufm_slow"]["pending_bound_link_seq"])
        completed_stop = asc.complete_category_run(
            stopped_run, "link", now_mono=300.0, now_epoch=1200.0
        )
        self.assertEqual("Paused", completed_stop["categories"]["link"]["status"])

    def test_legacy_minutes_migration_10_30_60_90_240(self) -> None:
        # Whole-hour intervals in [60..360] map losslessly to Scheduled Device + Link;
        # 10 / 30 / 90 keep both Paused with explicit migration_notices while preserving valid link minutes!
        expected_matrix = [
            (10, "Paused", 1, "Paused", 30, "interval_out_of_range"),
            (30, "Paused", 1, "Paused", 30, "non_whole_hour_interval"),
            (60, "Scheduled", 1, "Scheduled", 60, None),
            (90, "Paused", 1, "Paused", 90, "non_whole_hour_interval"),
            (240, "Scheduled", 4, "Scheduled", 240, None),
        ]
        for mins, exp_dev_st, exp_dev_iv, exp_link_st, exp_link_iv, exp_reason in expected_matrix:
            with self.subTest(legacy_minutes=mins):
                mig = asc.migrate_legacy_continuous_config(
                    {"enabled": True, "interval_minutes": mins},
                    None,
                    project="site-mig",
                    now_epoch=1000.0,
                )
                cats = mig["categories"]
                self.assertEqual(exp_dev_st, cats["device"]["status"])
                self.assertEqual(exp_dev_iv, cats["device"]["saved_interval"])
                self.assertEqual(exp_link_st, cats["link"]["status"])
                self.assertEqual(exp_link_iv, cats["link"]["saved_interval"])
                if exp_reason is None:
                    self.assertEqual([], mig["migration_notices"])
                else:
                    self.assertEqual(1, len(mig["migration_notices"]))
                    self.assertEqual(exp_reason, mig["migration_notices"][0]["reason"])

        # Legacy backup migration: 240m -> 4h Scheduled; 90m -> kept Paused with non_whole_hour_interval
        mig_bkp_ok = asc.migrate_legacy_continuous_config(
            None, {"enabled": True, "interval_minutes": 240}, project="site-mig"
        )
        self.assertEqual(4, mig_bkp_ok["categories"]["config"]["saved_interval"])
        self.assertEqual("Scheduled", mig_bkp_ok["categories"]["config"]["status"])

        mig_bkp_90 = asc.migrate_legacy_continuous_config(
            None, {"enabled": True, "interval_minutes": 90}, project="site-mig"
        )
        self.assertEqual("Paused", mig_bkp_90["categories"]["config"]["status"])
        self.assertEqual("non_whole_hour_interval", mig_bkp_90["migration_notices"][0]["reason"])

    def test_validate_v2_category_roles_and_worker_busy_credentials_inspector(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-v2roles-", dir=_temp_root_dir()) as td:
            base = Path(td)
            win_start = 1_766_500_000.0
            win_end = win_start + 30.0
            valid_tgz = _build_tar_gz_bytes([("sw01/info.txt", b"switch-ok\n")])
            valid_link_tgz = _build_tar_gz_bytes([("sw01/link.txt", b"ports-ok\n")])
            valid_csv = b"Device,Port,OperStatus\r\neth-leaf-01,swp1,up\r\n"

            (base / "20261225_010000_info.tar.gz").write_bytes(valid_tgz)
            (base / "20261225_010000.tar.gz").write_bytes(valid_link_tgz)
            (base / "20261225_010000.csv").write_bytes(valid_csv)
            for fname in ("20261225_010000_info.tar.gz", "20261225_010000.tar.gz", "20261225_010000.csv"):
                os.utime(base / fname, (win_start + 5.0, win_start + 5.0))

            good_roles = [
                {
                    "role": "info_archive",
                    "state": "present",
                    "relative_path": "20261225_010000_info.tar.gz",
                    "sha256": hashlib.sha256(valid_tgz).hexdigest(),
                    "size_bytes": len(valid_tgz),
                },
                {
                    "role": "link_archive",
                    "state": "present",
                    "relative_path": "20261225_010000.tar.gz",
                    "sha256": hashlib.sha256(valid_link_tgz).hexdigest(),
                    "size_bytes": len(valid_link_tgz),
                },
                {
                    "role": "link_csv",
                    "state": "present",
                    "relative_path": "20261225_010000.csv",
                    "sha256": hashlib.sha256(valid_csv).hexdigest(),
                    "size_bytes": len(valid_csv),
                },
            ]
            validated = asc.validate_v2_category_roles(
                good_roles,
                category="all",
                slot="ethernet/prod",
                has_link_targets=True,
                http_root=base,
                run_window_epoch=(win_start, win_end),
            )
            self.assertEqual(3, len(validated))

            # 1) Reject 0-byte artifact
            zero_roles = copy.deepcopy(good_roles)
            zero_roles[2]["size_bytes"] = 0
            with self.assertRaisesRegex(asc.ScheduleValidationError, "0-byte"):
                asc.validate_v2_category_roles(zero_roles, category="all", http_root=base)

            # 2) Reject empty tar.gz (zero regular non-empty members)
            empty_tgz = _build_tar_gz_bytes([])
            (base / "empty_info.tar.gz").write_bytes(empty_tgz)
            os.utime(base / "empty_info.tar.gz", (win_start + 5.0, win_start + 5.0))
            empty_tar_roles = copy.deepcopy(good_roles)
            empty_tar_roles[0] = {
                "role": "info_archive",
                "state": "present",
                "relative_path": "empty_info.tar.gz",
                "sha256": hashlib.sha256(empty_tgz).hexdigest(),
                "size_bytes": len(empty_tgz),
            }
            with self.assertRaisesRegex(asc.ScheduleValidationError, "empty tar"):
                asc.validate_v2_category_roles(
                    empty_tar_roles, category="all", http_root=base, run_window_epoch=(win_start, win_end)
                )

            # 3) Reject borrowed stale artifact (by previous_artifact_hashes AND by pre-window mtime)
            with self.assertRaisesRegex(asc.ScheduleValidationError, "borrowed"):
                asc.validate_v2_category_roles(
                    good_roles,
                    category="all",
                    http_root=base,
                    previous_artifact_hashes={hashlib.sha256(valid_link_tgz).hexdigest()},
                )

            os.utime(base / "20261225_010000_info.tar.gz", (win_start - 30.0, win_start - 30.0))
            with self.assertRaisesRegex(asc.ScheduleValidationError, "outside run window"):
                asc.validate_v2_category_roles(
                    good_roles, category="all", http_root=base, run_window_epoch=(win_start, win_end)
                )

            # 4) Worker busy & credentials inspection: idle, ufm_slow.status=="running", and corrupt JSON
            sdir = base / "status"
            sdir.mkdir()
            idle_doc = asc.create_initial_schedule_state(project="site-a")
            idle_doc["categories"]["config"]["credentials"]["eth"]["has_password"] = True
            idle_doc["categories"]["config"]["credentials"]["nvl"]["has_password"] = True
            (sdir / "auto-schedule.status.json").write_text(json.dumps(idle_doc), encoding="utf-8")
            idle_insp = asc.inspect_auto_worker_busy_and_credentials(sdir)
            self.assertFalse(idle_insp.busy)
            self.assertTrue(idle_insp.has_ram_passwords)
            self.assertEqual(("eth", "nvl"), idle_insp.ram_password_platforms)
            self.assertFalse(idle_insp.corrupt_state)

            # ufm_slow.status == "running" -> conservative busy=True & ufm_slow_running=True
            ufm_running_doc = copy.deepcopy(idle_doc)
            ufm_running_doc["categories"]["link"]["ufm_slow"]["status"] = "running"
            (sdir / "auto-schedule.status.json").write_text(json.dumps(ufm_running_doc), encoding="utf-8")
            ufm_insp = asc.inspect_auto_worker_busy_and_credentials(sdir)
            self.assertTrue(ufm_insp.busy)
            self.assertTrue(ufm_insp.ufm_slow_running)
            self.assertIn("ufm_slow:running", ufm_insp.busy_reasons)

            # Corrupt JSON -> conservative busy=True, corrupt_state=True
            (sdir / "switch-collection.status.json").write_text("{corrupt-json", encoding="utf-8")
            corrupt_insp = asc.inspect_auto_worker_busy_and_credentials(sdir)
            self.assertTrue(corrupt_insp.busy)
            self.assertTrue(corrupt_insp.corrupt_state)
            self.assertIn("switch_collection:corrupt_json", corrupt_insp.busy_reasons)


class MultiSourceDeviceAliasesTests(unittest.TestCase):
    """Direct tests for tools/device_identity.py R25-34 multi-Source 04-device-aliases.csv."""

    def test_source_3_and_4_col_headers_invalid_source_and_conflict_gates(self) -> None:
        # 3-column Source header
        csv_3col = (
            b"Source,P2P Device Name,Alias\n"
            b"manual,Eth-Leaf-01,leaf01-man\n"
            b"p2p,Eth-Leaf-01,leaf01-p2p\n"
            b"auto_lldp,Eth-Leaf-02,leaf02-auto\n"
        )
        snap3 = device_identity.parse_device_aliases_bytes(csv_3col, strict_header=True)
        self.assertEqual("loaded", snap3.state)
        self.assertEqual(3, snap3.header_columns)
        self.assertTrue(snap3.has_source_column)
        self.assertEqual((), snap3.diagnostics)
        self.assertEqual(("leaf01-man", "leaf01-p2p"), snap3.display_aliases["eth-leaf-01"])
        self.assertEqual(frozenset({"leaf02-auto"}), snap3.auto_entries["eth-leaf-02"])

        # 4-column Source + Generator Name header + invalid Source + duplicate_source_device + alias_claimed_by_multiple_devices
        csv_4col_conflicts = (
            b"Source,P2P Device Name,Alias,Generator Name\n"
            b"-bad_src,eth-leaf-01,bad-alias,gen-bad\n"
            b"bad space,eth-leaf-01,bad-alias2,\n"
            b"p2p,eth-leaf-03,dup-a,gen-03a\n"
            b"P2P,ETH-LEAF-03,dup-b,gen-03b\n"
            b"manual,eth-leaf-04,contested-nick,gen-04\n"
            b"p2p,eth-leaf-05,contested-nick,gen-05\n"
            b"cmdb,eth-leaf-06,eth-leaf-04,\n"
            b"manual,eth-leaf-07,valid-07,fs-leaf07\n"
            b"auto-lldp,eth-leaf-08,valid-07,\n"
        )
        snap4 = device_identity.parse_device_aliases_bytes(
            csv_4col_conflicts,
            known_canonicals=["eth-leaf-01", "eth-leaf-04", "eth-leaf-07", "eth-leaf-08"],
            strict_header=True,
        )
        self.assertEqual(4, snap4.header_columns)
        self.assertTrue(snap4.has_source_column)

        by_lineno = {d.lineno: d.reason for d in snap4.diagnostics}
        self.assertEqual("invalid_source", by_lineno[2])
        self.assertEqual("invalid_source", by_lineno[3])
        self.assertEqual("duplicate_source_device", by_lineno[4])
        self.assertEqual("duplicate_source_device", by_lineno[5])
        self.assertEqual("alias_claimed_by_multiple_devices", by_lineno[6])
        self.assertEqual("alias_claimed_by_multiple_devices", by_lineno[7])
        self.assertEqual("alias_claimed_by_multiple_devices", by_lineno[8])  # collides with canonical eth-leaf-04
        self.assertEqual("auto_alias_suppressed", by_lineno[10])             # yields to manual owner eth-leaf-07

        # Conflicted & duplicate rows never pollute active mappings; valid row & generator name work
        self.assertNotIn("eth-leaf-03", snap4.canonical_to_aliases)
        self.assertNotIn("contested-nick", snap4.alias_to_canonical)
        self.assertEqual("eth-leaf-07", snap4.alias_to_canonical["valid-07"])
        self.assertEqual(
            "eth-leaf-07",
            device_identity.resolve_generator_name("fs-leaf07", ["eth-leaf-07", "eth-leaf-08"], snap4),
        )

    def test_source_tier_priority_and_row_permutation_invariance(self) -> None:
        header = "Source,P2P Device Name,Alias,Generator Name\n"
        canonical_rows = [
            "manual,eth-leaf-01,01-man-base,fs-sw01",
            "manual-ops,eth-leaf-01,01-man-ops,",
            "p2p,eth-leaf-01,01-p2p,fs-sw01",
            "alpha_cmdb,eth-leaf-01,01-alpha,",
            "zeta_netbox,eth-leaf-01,01-zeta,",
            "auto,eth-leaf-02,02-auto-base,",
            "auto-lldp,eth-leaf-02,02-auto-lldp,",
            "auto_ufm,eth-leaf-02,02-auto-ufm,",
        ]
        expected_sw01_order = (
            "01-man-base",
            "01-man-ops",
            "01-p2p",
            "01-alpha",
            "01-zeta",
        )
        expected_sw02_order = (
            "02-auto-base",
            "02-auto-lldp",
            "02-auto-ufm",
        )
        expected_source_order = [
            "manual",
            "manual-ops",
            "p2p",
            "alpha_cmdb",
            "zeta_netbox",
            "auto",
            "auto-lldp",
            "auto_ufm",
        ]

        rng = random.Random(20261225)
        permutations = [
            list(canonical_rows),
            list(reversed(canonical_rows)),
        ]
        for _ in range(6):
            shuffled = list(canonical_rows)
            rng.shuffle(shuffled)
            permutations.append(shuffled)

        baseline_snap = None
        for idx, rows in enumerate(permutations):
            payload = (header + "\n".join(rows) + "\n").encode("utf-8")
            snap = device_identity.parse_device_aliases_bytes(payload, strict_header=True)
            with self.subTest(permutation=idx):
                self.assertEqual((), snap.diagnostics)
                self.assertEqual(expected_sw01_order, snap.display_aliases["eth-leaf-01"])
                self.assertEqual(expected_sw02_order, snap.display_aliases["eth-leaf-02"])
                self.assertEqual(expected_source_order, list(snap.entries_by_source.keys()))
                self.assertEqual(snap.entries_by_source, snap.by_source)
                self.assertEqual("eth-leaf-01", snap.generator_to_canonical["fs-sw01"])
                self.assertEqual("01-man-base", snap.generator_to_alias["fs-sw01"])
                if baseline_snap is None:
                    baseline_snap = snap
                else:
                    self.assertEqual(baseline_snap.canonical_to_aliases, snap.canonical_to_aliases)
                    self.assertEqual(baseline_snap.alias_to_canonical, snap.alias_to_canonical)
                    self.assertEqual(baseline_snap.display_aliases, snap.display_aliases)
                    self.assertEqual(baseline_snap.entries_by_source, snap.entries_by_source)
                    self.assertEqual(baseline_snap.generator_to_canonical, snap.generator_to_canonical)
                    self.assertEqual(baseline_snap.generator_to_alias, snap.generator_to_alias)


class PureMonitorDevicesIdentityDualHashTests(unittest.TestCase):
    """Cross-script workflow tests for R25-25 / R25-26 / R25-28 and exec_trace fidelity."""

    def _create_sealed_project(
        self,
        base_dir: Path,
        *,
        project_name: str = "site-mk25a",
        dhcp_status: str = "disabled",
        ztp_status: str = "disabled",
        seal_devices_input: bool = True,
        seal_global_input: bool = True,
    ) -> dict[str, object]:
        root = base_dir / f"repo-{project_name}"
        proj = root / "DAY0-Prepare" / project_name
        proj.mkdir(parents=True, mode=0o755)
        os.chmod(root, 0o755)
        os.chmod(root / "DAY0-Prepare", 0o755)

        global_yaml = (
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            f"    dhcp-server: {{status: {dhcp_status}, package: isc-dhcp-server}}\n"
            f"    ztp: {{status: {ztp_status}, ztp_url_prefix: /ztp}}\n"
            "    http: {status: enabled, address: 192.0.2.10, port: 8080, http_root: /srv/http-ztp, package: apache2}\n"
            "    issue-tracker: {status: disabled}\n"
            "  switch:\n"
            "    ber-threshold: 1.5E-12\n"
            "    system: {date-time: {timezone: Etc/UTC}}\n"
            "switches:\n"
            "- eth: {version: 5.16.4, system: {}}\n"
            "- ib: {version: '25.03.1014', system: {}}\n"
            "ufm:\n"
            "  version: '6.18.0-5'\n"
            "  vip: '192.0.2.250'\n"
            "  ha: {primary_ip: '192.0.2.251', secondary_ip: '192.0.2.252'}\n"
            "  monitoring: {interval: 60}\n"
            "servers:\n"
            "- ufm:\n"
            "    version: '6.18.0-5'\n"
            "    vip: '192.0.2.250'\n"
            "    interfaces: {alias: {eth0: eno1}}\n"
            "    upgrade: {target_version: '6.18.1-1'}\n"
        )
        csv_cols = [
            "hostname", "sn", "type", "template",
            "eth0_ip", "netmask", "eth0_gw", "eth0_mac",
            "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
            "lo_ip",
            "vlan_id", "svi_ip", "netmask", "vlan_ports",
            "vlan_id", "svi_ip", "netmask", "vlan_ports",
            "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac", "peerlink_ports", "vrl",
        ]
        row1 = [""] * len(csv_cols)
        row1[0], row1[1], row1[2], row1[3] = "eth-leaf-01", "SNOLD001", "eth", "leaf"
        row1[4], row1[5], row1[6], row1[7] = "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11"
        row1[21] = "65001"
        row2 = [""] * len(csv_cols)
        row2[0], row2[1], row2[2], row2[3] = "ib-leaf-01", "SNOLD002", "ib", "leaf"
        row2[4], row2[5], row2[6], row2[7] = "192.0.2.12", "24", "192.0.2.1", "02:00:00:00:00:21"
        row2[11] = "02:00:00:00:00:22"
        row2[21] = "65002"
        csv_text = "\n".join([",".join(csv_cols), ",".join(row1), ",".join(row2)]) + "\n"
        subnet_bytes = b"subnet,netmask,range_start,range_end,routers\n192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.150,192.0.2.1\n"
        p2p_bytes = b"synthetic-p2p-seed\n"
        p2p_real_name = "Site_P2P_v1.0.xlsx"

        global_bytes = global_yaml.encode("utf-8")
        csv_bytes = csv_text.encode("utf-8")
        (proj / "01-global.yaml").write_bytes(global_bytes)
        (proj / "02-devices_config.csv").write_bytes(csv_bytes)
        (proj / "02-dhcp-subnet_config.csv").write_bytes(subnet_bytes)
        (proj / p2p_real_name).write_bytes(p2p_bytes)
        (proj / "p2p.xlsx").symlink_to(p2p_real_name)
        (root / "DAY0-Prepare/activate-project").symlink_to(project_name)

        # Build valid child Cumulus + NVOS releases so manual-ztp & 12-ztp-monitor verify both child manifests
        eth_rel_dir = proj / "99-output-eth/20261225_000000_combine"
        eth_rel_dir.mkdir(parents=True, mode=0o755)
        sw1_yaml = "- header:\n    model: VX\n- set:\n    system:\n      hostname: eth-leaf-01\n"
        (eth_rel_dir / "eth-leaf-01.yaml").write_text(sw1_yaml, encoding="utf-8")
        child_manifest = {
            "release_id": "cumulus-rel-001",
            "devices": [
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "config": "eth-leaf-01.yaml",
                    "config_sha256": hashlib.sha256(sw1_yaml.encode("utf-8")).hexdigest(),
                },
            ],
        }
        child_manifest_bytes = (json.dumps(child_manifest, sort_keys=True) + "\n").encode("utf-8")
        marker_bytes = b"published\n"
        (eth_rel_dir / "release-manifest.json").write_bytes(child_manifest_bytes)
        (eth_rel_dir / ".published-complete").write_bytes(marker_bytes)
        (proj / "99-output-eth/latest").symlink_to("20261225_000000_combine")

        ib_rel_dir = proj / "99-output-ib_nvl/20261225_000000_combine"
        ib_rel_dir.mkdir(parents=True, mode=0o755)
        sw2_yaml = "- header:\n    model: QM3400\n- set:\n    system:\n      hostname: ib-leaf-01\n"
        (ib_rel_dir / "ib-leaf-01.yaml").write_text(sw2_yaml, encoding="utf-8")
        ib_child_manifest = {
            "release_id": "nvos-rel-001",
            "devices": [
                {
                    "hostname": "ib-leaf-01",
                    "type": "ib",
                    "config": "ib-leaf-01.yaml",
                    "config_sha256": hashlib.sha256(sw2_yaml.encode("utf-8")).hexdigest(),
                },
            ],
        }
        ib_manifest_bytes = (json.dumps(ib_child_manifest, sort_keys=True) + "\n").encode("utf-8")
        (ib_rel_dir / "release-manifest.json").write_bytes(ib_manifest_bytes)
        (ib_rel_dir / ".published-complete").write_bytes(marker_bytes)
        (proj / "99-output-ib_nvl/latest").symlink_to("20261225_000000_combine")

        components: dict[str, object] = {
            "cumulus": {
                "release_id": "cumulus-rel-001",
                "release_dir": "99-output-eth/20261225_000000_combine",
                "manifest_sha256": hashlib.sha256(child_manifest_bytes).hexdigest(),
                "published_marker_sha256": hashlib.sha256(marker_bytes).hexdigest(),
            },
            "nvos": {
                "release_id": "nvos-rel-001",
                "release_dir": "99-output-ib_nvl/20261225_000000_combine",
                "manifest_sha256": hashlib.sha256(ib_manifest_bytes).hexdigest(),
                "published_marker_sha256": hashlib.sha256(marker_bytes).hexdigest(),
            },
        }

        out_ztp = proj / "99-output-ztp"
        (out_ztp / "load-records").mkdir(parents=True, mode=0o755)
        (out_ztp / "load-records/current_success.json").write_text(
            json.dumps({"result": "committed_serving"}), encoding="utf-8"
        )

        dhcp_files_payloads: dict[str, bytes] = {}
        if dhcp_status == "enabled":
            dhcp_files_payloads = {
                "dhcpd.conf": b"# dhcpd\n",
                "dhcpd_eth.hosts": b"# eth\n",
                "dhcpd_ib.hosts": b"# ib\n",
                "dhcpd_nvl.hosts": b"# nvl\n",
            }
            dhcp_manifest_obj = {
                "release_id": "dhcp-rel-001",
                "outputs": {
                    k: {"sha256": hashlib.sha256(v).hexdigest()}
                    for k, v in dhcp_files_payloads.items()
                },
            }
            dhcp_manifest_bytes = (json.dumps(dhcp_manifest_obj, sort_keys=True) + "\n").encode("utf-8")
            components["dhcp"] = {
                "release_id": "dhcp-rel-001",
                "manifest_sha256": hashlib.sha256(dhcp_manifest_bytes).hexdigest(),
            }

        p2p_sha = hashlib.sha256(p2p_bytes).hexdigest()
        basis = {
            "project": project_name,
            "deployment_scope": "prod",
            "switch_scope": "all",
            "dhcp_status": dhcp_status,
            "inputs": {
                "global": hashlib.sha256(global_bytes).hexdigest(),
                "devices": hashlib.sha256(csv_bytes).hexdigest(),
                "subnet": hashlib.sha256(subnet_bytes).hexdigest(),
                "p2p": p2p_sha,
            },
            "input_sources": {"p2p": {"path": p2p_real_name, "sha256": p2p_sha}},
            "components": components,
            "inventory": [
                {
                    "hostname": "eth-leaf-01",
                    "type": "eth",
                    "sn": "SNOLD001",
                    "eth0_mac": "02:00:00:00:00:11",
                    "eth1_mac": None,
                },
                {
                    "hostname": "ib-leaf-01",
                    "type": "ib",
                    "sn": "SNOLD002",
                    "eth0_mac": "02:00:00:00:00:21",
                    "eth1_mac": "02:00:00:00:00:22",
                },
            ],
        }
        rel_id = hashlib.sha256(
            json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]

        g_dom = project_contract.compute_global_yaml_domain_hashes(
            project_contract.safe_load_global_yaml(global_yaml)
        )
        parent_doc = {
            "schema_version": 2,
            "release_id": rel_id,
            "generated_at": "2026-12-25T00:00:00+00:00",
            "validation": "passed",
            "ztp_delivery_sha256": g_dom["ztp_delivery_sha256"],
            "independent_ops_sha256": g_dom["independent_ops_sha256"],
            **basis,
        }
        parent_bytes = (json.dumps(parent_doc, sort_keys=True) + "\n").encode("utf-8")
        gen_dir = out_ztp / "generations" / rel_id
        inputs_dir = gen_dir / "inputs"
        inputs_dir.mkdir(parents=True, mode=0o755)
        if seal_global_input:
            (inputs_dir / "global").write_bytes(global_bytes)
        if seal_devices_input:
            (inputs_dir / "devices").write_bytes(csv_bytes)
        if dhcp_status == "enabled":
            dhcp_dir = gen_dir / "dhcp"
            dhcp_dir.mkdir(parents=True, mode=0o755)
            for fname, fbytes in dhcp_files_payloads.items():
                (dhcp_dir / fname).write_bytes(fbytes)
            (dhcp_dir / "dhcp-release-manifest.json").write_bytes(dhcp_manifest_bytes)
            os.chmod(dhcp_dir, 0o555)

        (out_ztp / "current-release.json").write_bytes(parent_bytes)
        (gen_dir / "current-release.json").write_bytes(parent_bytes)
        (out_ztp / "current").symlink_to(f"generations/{rel_id}")
        os.chmod(inputs_dir, 0o555)
        os.chmod(gen_dir, 0o555)

        def _unseal() -> None:
            for p in (gen_dir, inputs_dir, gen_dir / "dhcp"):
                if p.exists():
                    try:
                        os.chmod(p, 0o755)
                    except OSError:
                        pass

        self.addCleanup(_unseal)
        return {
            "root": root,
            "project": proj,
            "release_id": rel_id,
            "parent": parent_doc,
            "global_yaml": global_yaml,
            "csv_text": csv_text,
        }

    def test_r25_25_ufm_blocks_and_yaml_comments_pass_all_four_gates_without_load(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-r25-25-", dir=_temp_root_dir()) as td:
            ctx = self._create_sealed_project(
                Path(td),
                project_name="site-r25-25",
                dhcp_status="disabled",
                ztp_status="enabled",
            )
            proj: Path = ctx["project"]  # type: ignore[assignment]
            root: Path = ctx["root"]     # type: ignore[assignment]
            base_yaml = str(ctx["global_yaml"])

            # Mutate top-level `ufm`, `servers[].ufm` (including vip, ha, interfaces, version), AND add comments
            edited_yaml = (
                "# R25-25 operator comment without re-running 11-load.py\n"
                + base_yaml
                .replace("vip: '192.0.2.250'", "vip: '198.51.100.200'")
                .replace("primary_ip: '192.0.2.251'", "primary_ip: '198.51.100.201'")
                .replace("eth0: eno1", "eth0: eno8303")
                .replace("version: '6.18.0-5'", "version: '6.19.0-2'")
                + "# trailing comment\n"
            )
            (proj / "01-global.yaml").write_text(edited_yaml, encoding="utf-8")

            device_rec = {
                "hostname": "eth-leaf-01",
                "type": "eth",
                "sn": "SNOLD001",
                "csv_sn": "SNOLD001",
                "mac_plain": "020000000011",
                "identity_macs": {"eth0": "02:00:00:00:00:11"},
                "csv_identity_macs": {"eth0": "02:00:00:00:00:11"},
            }

            # 1) project_contract.open_release_inventory
            opened = project_contract.open_release_inventory(proj)
            self.assertEqual(ctx["release_id"], opened.release_id)

            # 2) manual-ztp.py validate_parent_release_binding
            bound_manual = MANUAL_ZTP.validate_parent_release_binding(proj, device_rec)
            self.assertEqual(ctx["release_id"], bound_manual["parent_release_id"])

            # 3) 12-ztp-monitor.py load_release_identity & capture_monitor_method_input
            rel_ident = ZTP_MONITOR.load_release_identity(proj)
            self.assertEqual(ctx["release_id"], rel_ident["release_id"])
            captured = ZTP_MONITOR.capture_monitor_method_input(proj, device_rec, rel_ident)
            self.assertIn("eth-leaf-01", captured["text"])

            # 4) http-doctor.py _inspect_load_drift
            drift_res = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
            self.assertEqual("OK", drift_res["status"], drift_res)
            self.assertEqual([], drift_res["drifted_inputs"])

            # Negative check: non-ufm key in servers[] (e.g. mgmt_relay) MUST fail closed across all four!
            bad_yaml = edited_yaml + "  mgmt_relay: {ip: '198.51.100.77'}\n"
            (proj / "01-global.yaml").write_text(bad_yaml, encoding="utf-8")
            with self.assertRaises(ValueError):
                project_contract.open_release_inventory(proj)
            with self.assertRaises(MANUAL_ZTP.ManualZtpError):
                MANUAL_ZTP.validate_parent_release_binding(proj, device_rec)
            with self.assertRaises(ValueError):
                ZTP_MONITOR.load_release_identity(proj)
            bad_drift = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
            self.assertEqual("WARN", bad_drift["status"])
            self.assertIn("global", bad_drift["drifted_inputs"])

    def test_r25_26_and_r25_28_pure_monitor_devices_csv_identity_updates_and_rejections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-r25-28-", dir=_temp_root_dir()) as td:
            ctx = self._create_sealed_project(
                Path(td),
                project_name="site-pure-mon",
                dhcp_status="disabled",
                ztp_status="disabled",
            )
            proj: Path = ctx["project"]  # type: ignore[assignment]
            root: Path = ctx["root"]     # type: ignore[assignment]
            orig_csv = str(ctx["csv_text"])

            # Capture dispatched device identities BEFORE RMA swap of ib-leaf-01
            dispatched_snap = scg.capture_dispatched_device_identities(
                proj, ("eth-leaf-01", "ib-leaf-01")
            )
            self.assertEqual("SNOLD002", dispatched_snap["ib-leaf-01"]["sn"])

            # Update sn / eth0_mac / eth1_mac on ib-leaf-01 (0-second pure-monitor update)
            rma_csv = (
                orig_csv
                .replace("SNOLD002", "SNNEW202")
                .replace("02:00:00:00:00:21", "02:00:00:00:00:91")
                .replace("02:00:00:00:00:22", "02:00:00:00:00:92")
            )
            (proj / "02-devices_config.csv").write_text(rma_csv, encoding="utf-8")

            # 1) open_release_inventory & switch_collection_gate immediately project new identity!
            opened = project_contract.open_release_inventory(proj)
            self.assertIn(b"SNNEW202", opened.effective_payload)
            self.assertIn(b"02:00:00:00:00:91", opened.effective_payload)
            self.assertEqual("SNNEW202", opened.identity_by_hostname["ib-leaf-01"]["sn"])

            gate_inv = scg.open_project_inventory(proj)
            self.assertIsNotNone(gate_inv)
            parsed_rows = devices_csv.read_columns(gate_inv.effective_payload)
            by_host = {r.hostname: r for r in parsed_rows}
            self.assertEqual("SNNEW202", by_host["ib-leaf-01"].sn)
            self.assertEqual("02:00:00:00:00:91", by_host["ib-leaf-01"].eth0_mac)
            self.assertEqual("02:00:00:00:00:92", by_host["ib-leaf-01"].eth1_mac)

            # Dispatched identity filter drops mid-flight swapped ib-leaf-01 while retaining eth-leaf-01
            filtered = scg.filter_unchanged_dispatched_devices(dispatched_snap, proj)
            self.assertEqual(("eth-leaf-01",), tuple(filtered))
            self.assertEqual(("eth-leaf-01",), filtered.unchanged)
            self.assertEqual(("ib-leaf-01",), filtered.changed)
            self.assertEqual({"ib-leaf-01": "identity_changed"}, dict(filtered.changed_reasons))

            # 2) 12-ztp-monitor.py read_devices & capture_monitor_method_input accept projected identity
            mon_devices = ZTP_MONITOR.read_devices(
                proj / "02-devices_config.csv", dhcp_leases=None
            )
            sw2_mon = next(d for d in mon_devices if d["hostname"] == "ib-leaf-01")
            self.assertEqual("SNNEW202", sw2_mon["sn"])
            rel_ident = ZTP_MONITOR.load_release_identity(proj)
            cap_sw2 = ZTP_MONITOR.capture_monitor_method_input(proj, sw2_mon, rel_ident)
            self.assertEqual(opened.devices_identity_sha256, cap_sw2["devices_identity_sha256"])

            # 3) manual-ztp.py accepts new identity and rejects stale MAC
            bound_sw2 = MANUAL_ZTP.validate_parent_release_binding(
                proj,
                {
                    "hostname": "ib-leaf-01",
                    "type": "ib",
                    "sn": "SNNEW202",
                    "mac_plain": "020000000091",
                    "identity_macs": {"eth0": "02:00:00:00:00:91", "eth1": "02:00:00:00:00:92"},
                },
            )
            self.assertEqual(ctx["release_id"], bound_sw2["parent_release_id"])

            # 4) http-doctor.py _inspect_load_drift reports OK (independent_ops_only)
            doc_ok = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
            self.assertEqual("OK", doc_ok["status"], doc_ok)
            self.assertEqual([], doc_ok["drifted_inputs"])

            # Reject Case A: modifying eth0_ip or bgp_asn (core configuration drift)
            for label, mutated_csv in (
                ("eth0_ip", rma_csv.replace("192.0.2.12", "192.0.2.99")),
                ("bgp_asn", rma_csv.replace(",65002", ",65099")),
                ("duplicate_mac", rma_csv.replace("02:00:00:00:00:91", "02:00:00:00:00:11")),
                ("duplicate_sn", rma_csv.replace("SNNEW202", "SNOLD001")),
            ):
                with self.subTest(csv_rejection=label):
                    (proj / "02-devices_config.csv").write_text(mutated_csv, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        project_contract.open_release_inventory(proj)
                    with self.assertRaises(MANUAL_ZTP.ManualZtpError):
                        MANUAL_ZTP.validate_parent_release_binding(
                            proj,
                            {
                                "hostname": "ib-leaf-01",
                                "type": "ib",
                                "sn": "SNNEW202",
                                "identity_macs": {"eth0": "02:00:00:00:00:91", "eth1": "02:00:00:00:00:92"},
                            },
                        )
                    doc_warn = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
                    self.assertEqual("WARN", doc_warn["status"])
                    self.assertIn("devices", doc_warn["drifted_inputs"])

            # Restore valid RMA CSV, then Reject Case B: enabling ztp or dhcp-server
            (proj / "02-devices_config.csv").write_text(rma_csv, encoding="utf-8")
            base_yaml = str(ctx["global_yaml"])
            (proj / "01-global.yaml").write_text(
                base_yaml.replace("ztp: {status: disabled", "ztp: {status: enabled"),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                project_contract.open_release_inventory(proj)
            doc_ztp_on = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
            self.assertEqual("WARN", doc_ztp_on["status"])

            # Reject Case C: missing sealed baseline input -> baseline_insufficient
            no_base_ctx = self._create_sealed_project(
                Path(td),
                project_name="site-no-baseline",
                dhcp_status="disabled",
                ztp_status="disabled",
                seal_devices_input=False,
            )
            no_base_proj: Path = no_base_ctx["project"]  # type: ignore[assignment]
            no_base_root: Path = no_base_ctx["root"]     # type: ignore[assignment]
            (no_base_proj / "02-devices_config.csv").write_text(rma_csv, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "baseline_insufficient"):
                project_contract.open_release_inventory(no_base_proj)
            no_base_doc = HTTP_DOCTOR._inspect_load_drift(no_base_proj, http_root=no_base_root)
            self.assertEqual("WARN", no_base_doc["status"])
            self.assertEqual("baseline_insufficient", no_base_doc["drift_state"])
            self.assertTrue(no_base_doc.get("baseline_insufficient"))
            self.assertIn("baseline_insufficient", no_base_doc["detail"])
            self.assertIn("--no-upgrade", no_base_doc["detail"])

    def test_r25_26_pubkey_hint_and_subnet_exemption_and_readonly_doctor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mk25a-r25-26-", dir=_temp_root_dir()) as td:
            ctx = self._create_sealed_project(
                Path(td),
                project_name="site-r25-26",
                dhcp_status="disabled",
                ztp_status="disabled",
            )
            proj: Path = ctx["project"]  # type: ignore[assignment]
            root: Path = ctx["root"]     # type: ignore[assignment]

            # Modify 02-dhcp-subnet_config.csv and add ops.pub while ztp & dhcp-server are disabled
            (proj / "02-dhcp-subnet_config.csv").write_text(
                "subnet,netmask,range_start,range_end,routers\n198.51.100.0,255.255.255.0,198.51.100.10,198.51.100.20,198.51.100.1\n",
                encoding="utf-8",
            )
            (proj / "ops.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticKey ops@test\n", encoding="utf-8")

            before_snap = _snapshot_tree_bytes(root)
            drift_res = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
            self.assertEqual(before_snap, _snapshot_tree_bytes(root), "http-doctor must be 100% read-only")
            self.assertEqual("OK", drift_res["status"], drift_res)
            self.assertEqual("independent_ops_ready", drift_res["drift_state"])
            self.assertEqual([], drift_res["drifted_inputs"])
            self.assertEqual(["ops.pub"], drift_res["added_pubkeys"])
            self.assertIn("无需执行 11-load.py", drift_res["pubkey_push_hint"])
            self.assertIn("ssh-copy-id", drift_res["pubkey_push_hint"])
            self.assertIn("01-a-setup.py", drift_res["pubkey_push_hint"])

            # Re-enabling dhcp-server immediately restores strict subnet drift detection
            base_yaml = str(ctx["global_yaml"])
            (proj / "01-global.yaml").write_text(
                base_yaml.replace("dhcp-server: {status: disabled", "dhcp-server: {status: enabled"),
                encoding="utf-8",
            )
            drift_reenabled = HTTP_DOCTOR._inspect_load_drift(proj, http_root=root)
            self.assertEqual("WARN", drift_reenabled["status"])
            self.assertIn("subnet", drift_reenabled["drifted_inputs"])

    def test_73_column_devices_csv_dual_hash_positional_disambiguation(self) -> None:
        base_cols = [
            "hostname", "type", "template",
            "eth0_ip", "netmask", "eth0_gw", "eth0_mac",
            "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
            "lo_ip",
        ]
        vlan_groups = ["vlan_id", "svi_ip", "netmask", "vlan_ports"] * 6  # 24 cols
        fixed_cols = ["bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac", "peerlink_ports", "vrl"]  # 7 cols
        evpn_groups = [
            "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
            "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
        ] * 3  # 27 cols
        ext_cols = ["config_method", "sn", "source_yaml_b64", "source_yaml_sha256", "source_fields_sha256"]  # 5 cols
        cols_75 = base_cols + vlan_groups + fixed_cols + evpn_groups + ext_cols
        self.assertEqual(75, len(cols_75))

        rows = [",".join(cols_75)]
        for i in range(1, 65):
            r = [""] * len(cols_75)
            r[0] = f"eth-leaf-{i:03d}"
            r[1] = "eth"
            r[2] = "leaf"
            r[3] = f"192.0.2.{i}"
            r[4] = "24"
            r[5] = "192.0.2.254"
            r[6] = f"02:00:00:00:01:{i:02x}"
            r[12] = "100"
            r[16] = "200"
            r[36] = str(65000 + i)
            r[71] = f"MT2600SW{i:04d}"
            rows.append(",".join(r))
        raw_a = ("\n".join(rows) + "\n").encode("utf-8")
        res_a = project_contract.compute_devices_csv_domain_hashes(raw_a)

        # Mutate ONLY sn and eth0_mac -> core_sha256 unchanged, identity_sha256 changes!
        raw_id_change = raw_a.replace(b"MT2600SW0001", b"MT2600SW9999").replace(
            b"02:00:00:00:01:01", b"02:00:00:00:99:01"
        )
        res_id = project_contract.compute_devices_csv_domain_hashes(raw_id_change)
        self.assertEqual(res_a["devices_core_sha256"], res_id["devices_core_sha256"])
        self.assertNotEqual(res_a["devices_identity_sha256"], res_id["devices_identity_sha256"])

        # Swap values between two repeated `vlan_id` columns (col 12 vs col 16) -> core_sha256 MUST change!
        swapped_rows = list(rows)
        cells1 = swapped_rows[1].split(",")
        cells1[12], cells1[16] = cells1[16], cells1[12]
        swapped_rows[1] = ",".join(cells1)
        res_swapped = project_contract.compute_devices_csv_domain_hashes(("\n".join(swapped_rows) + "\n").encode("utf-8"))
        self.assertNotEqual(res_a["devices_core_sha256"], res_swapped["devices_core_sha256"])


class ExecTraceSystemExitFidelityTests(unittest.TestCase):
    """R25-37: Real Python subprocess fidelity tests across SystemExit, exceptions, signals, and trace-off."""

    def test_exec_trace_record_exit_code_and_subprocess_exit_fidelity(self) -> None:
        self.assertEqual(0, exec_trace._normalize_system_exit_code(None))
        self.assertEqual(0, exec_trace._normalize_system_exit_code(SystemExit(None)))
        self.assertEqual(2, exec_trace._normalize_system_exit_code(SystemExit(2)))
        self.assertEqual(1, exec_trace._normalize_system_exit_code(SystemExit("fatal config error")))
        self.assertEqual(1, exec_trace._normalize_system_exit_code(True))
        self.assertEqual(0, exec_trace._normalize_system_exit_code(False))

        with tempfile.TemporaryDirectory(prefix="mk25a-trace-sub-", dir=_temp_root_dir()) as td:
            base = Path(td)
            proj = base / "DAY0-Prepare/site-trace"
            proj.mkdir(parents=True)
            trace_dir = proj / "99-output-trace"

            # 1) Trace OFF -> 0 disk writes even on non-zero exit
            off_script = base / "trace_off_entry.py"
            off_script.write_text(
                "import sys\n"
                f"sys.path.insert(0, {str(ROOT)!r})\n"
                "from tools import exec_trace\n"
                f"exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})\n"
                "raise SystemExit(1)\n",
                encoding="utf-8",
            )
            off_env = {
                **{k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")},
                "HTTP_TRACE": "off",
            }
            cp_off = subprocess.run([sys.executable, "-B", str(off_script)], capture_output=True, text=True, check=False, env=off_env)
            self.assertEqual(1, cp_off.returncode)
            self.assertFalse(trace_dir.exists(), "trace mode off must produce 0 disk writes")

            # 2) Real subprocess matrix under HTTP_TRACE=light: parent rc == session.json['rc'] == metrics['rc']
            on_env = {
                **{k: v for k, v in os.environ.items() if not k.startswith("HTTP_TRACE")},
                "HTTP_TRACE": "light",
            }
            sub_cases = (
                ("sub_ok", "raise SystemExit(0)", 0, False),
                ("sub_raise1", "def cli():\n    return 1\nraise SystemExit(cli())", 1, False),
                ("sub_raise2", "raise SystemExit(2)", 2, False),
                ("sub_str_err", "raise SystemExit('err')", 1, False),
                ("sub_uncaught", "raise RuntimeError('boom')", 1, True),
            )
            for slug, code_body, exp_rc, exp_crash in sub_cases:
                with self.subTest(sub_case=slug):
                    scr = base / f"{slug}.py"
                    scr.write_text(
                        "import sys\n"
                        f"sys.path.insert(0, {str(ROOT)!r})\n"
                        "from tools import exec_trace\n"
                        f"exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})\n"
                        + code_body + "\n",
                        encoding="utf-8",
                    )
                    crashes_before = len(list((trace_dir / "crashes").iterdir())) if (trace_dir / "crashes").exists() else 0
                    cp = subprocess.run([sys.executable, "-B", str(scr)], capture_output=True, text=True, check=False, env=on_env)
                    self.assertEqual(exp_rc, cp.returncode, cp.stderr)
                    matched_sdirs = [d for d in (trace_dir / "sessions").iterdir() if slug in d.name]
                    self.assertEqual(1, len(matched_sdirs))
                    sdoc = json.loads((matched_sdirs[0] / "session.json").read_text(encoding="utf-8"))
                    self.assertEqual(exp_rc, sdoc["rc"])
                    m_rows = [
                        json.loads(ln)
                        for ln in (trace_dir / "metrics-30d.jsonl").read_text(encoding="utf-8").splitlines()
                        if ln.strip()
                    ]
                    m_hit = [m for m in m_rows if m["session_id"] == sdoc["session_id"]]
                    self.assertEqual(1, len(m_hit))
                    self.assertEqual(exp_rc, m_hit[0]["rc"])
                    crashes_after = len(list((trace_dir / "crashes").iterdir()))
                    if exp_crash:
                        self.assertEqual(crashes_before + 1, crashes_after)
                    else:
                        self.assertEqual(crashes_before, crashes_after)

            # 3) SIGTERM -> 128 + SIGTERM (143) in session.json & metrics-30d.jsonl + signal crash snapshot
            sig_scr = base / "sub_sigterm.py"
            sig_scr.write_text(
                "import os, signal, sys\n"
                f"sys.path.insert(0, {str(ROOT)!r})\n"
                "from tools import exec_trace\n"
                f"exec_trace.install_entrypoint_trace(__file__, sys.argv, project_dir={str(proj)!r})\n"
                "os.kill(os.getpid(), signal.SIGTERM)\n",
                encoding="utf-8",
            )
            cp_sig = subprocess.run([sys.executable, "-B", str(sig_scr)], capture_output=True, text=True, check=False, env=on_env)
            expected_sig_rc = 128 + int(signal.SIGTERM)
            normalized_proc_rc = (128 - cp_sig.returncode) if cp_sig.returncode < 0 else cp_sig.returncode
            self.assertEqual(expected_sig_rc, normalized_proc_rc)
            sig_sdirs = [d for d in (trace_dir / "sessions").iterdir() if "sub_sigterm" in d.name]
            self.assertEqual(1, len(sig_sdirs))
            sig_sdoc = json.loads((sig_sdirs[0] / "session.json").read_text(encoding="utf-8"))
            self.assertEqual(expected_sig_rc, sig_sdoc["rc"])
            m_rows_sig = [
                json.loads(ln)
                for ln in (trace_dir / "metrics-30d.jsonl").read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            sig_m = next(m for m in m_rows_sig if m["session_id"] == sig_sdoc["session_id"])
            self.assertEqual(expected_sig_rc, sig_m["rc"])


class CodexR27R28DirectHealthAndBundleContractTests(unittest.TestCase):
    """Direct regression tests for Codex R27/R28 items 1, 3a, 3b, 3c, and 4."""

    def test_r28_p0_1_link_bundle_hard_invariants_reject_duplicate_device_zero_port_conflict_and_port_count_mismatch(self) -> None:
        valid_meta = {
            "front_headers": ["Hostname", "Interface", "State"],
            "cong_headers": [],
            "diff_headers": [],
            "export_headers": ["Hostname", "Interface", "State"],
            "total_ports": 1,
            "bundle_device_records": [
                {
                    "hostname": "nvl-sw01", "environment": "production", "su_rack": "R1", "uptime": "3d",
                    "disposition": "ok", "dev_qual_bits": 0, "verdict": hc.SEVERITY_GOOD,
                    "problem_ports": 0, "warning_ports": 0, "good_up_ports": 1, "unused_down_ports": 0,
                    "port_offset": 0, "port_count": 1, "link_group_all_good": True,
                },
                {
                    "hostname": "nvl-sw08", "environment": "production", "su_rack": "R1", "uptime": "-",
                    "disposition": "due_but_missing", "dev_qual_bits": hc.DEV_QUAL_UNVERIFIED_ZERO_PORT,
                    "verdict": hc.SEVERITY_UNVERIFIED,
                    "problem_ports": 0, "warning_ports": 0, "good_up_ports": 0, "unused_down_ports": 0,
                    "port_offset": 1, "port_count": 0, "link_group_all_good": False,
                },
            ],
            "bundle_port_records": [
                {
                    "dev_idx": 0, "orig_idx": 0, "port": "acp1", "oper": "up", "is_unused": False,
                    "signal": "N", "optical_evidence": "", "ber": "1E-254", "ber_state": hc.BER_STATE_OK,
                    "err": "0", "flap": "0", "temp": "-", "obs_override": "",
                    "cong_cols": [], "delta_cols": [], "ufm_unhealthy": False, "ufm_cond": "",
                    "severity": hc.SEVERITY_GOOD, "reason_bits": 0, "tone_bits": 0, "is_new": False,
                }
            ],
            "inventory_match": {"verified": True, "matched_csv_devices": 1, "planned_devices": 2},
        }
        bundle_ok, metrics_ok = dbs.build_link_domain_bundle_v1("nvl", valid_meta, project="p1", scope="prod")
        self.assertEqual(2, bundle_ok["devices"]["count"])
        self.assertEqual(len(set(bundle_ok["devices"]["dev_key_s"])), bundle_ok["devices"]["count"])
        self.assertEqual(1, bundle_ok["ports"]["count"])
        self.assertEqual({"attention": 0, "unverified": 1, "good": 1}, metrics_ok)

        # 1) Duplicate device (`nvl-sw08` twice, e.g. 595th ghost entry) MUST fail closed:
        dup_meta = copy.deepcopy(valid_meta)
        dup_meta["bundle_device_records"].append(copy.deepcopy(valid_meta["bundle_device_records"][1]))  # type: ignore[index,union-attr]
        with self.assertRaisesRegex(dbs.DomainBundleError, "duplicate"):
            dbs.build_link_domain_bundle_v1("nvl", dup_meta, project="p1", scope="prod")

        # Case-insensitive duplicate (`NVL-SW08` vs `nvl-sw08`) MUST also fail closed:
        case_dup_meta = copy.deepcopy(valid_meta)
        extra_case = copy.deepcopy(valid_meta["bundle_device_records"][1])  # type: ignore[index]
        extra_case["hostname"] = "NVL-SW08"
        case_dup_meta["bundle_device_records"].append(extra_case)  # type: ignore[union-attr]
        with self.assertRaisesRegex(dbs.DomainBundleError, "duplicate"):
            dbs.build_link_domain_bundle_v1("nvl", case_dup_meta, project="p1", scope="prod")

        # 2) `port_count > 0` with `DEV_QUAL_UNVERIFIED_ZERO_PORT` (and `port_count == 0` without it) MUST fail closed:
        bad_qual_1 = copy.deepcopy(valid_meta)
        bad_qual_1["bundle_device_records"][0]["dev_qual_bits"] = hc.DEV_QUAL_UNVERIFIED_ZERO_PORT  # type: ignore[index]
        with self.assertRaisesRegex(dbs.DomainBundleError, "mutual exclusivity"):
            dbs.build_link_domain_bundle_v1("nvl", bad_qual_1, project="p1", scope="prod")

        bad_qual_2 = copy.deepcopy(valid_meta)
        bad_qual_2["bundle_device_records"][1]["dev_qual_bits"] = 0  # type: ignore[index]
        with self.assertRaisesRegex(dbs.DomainBundleError, "mutual exclusivity"):
            dbs.build_link_domain_bundle_v1("nvl", bad_qual_2, project="p1", scope="prod")

        # 3) `ports["count"]` disagreeing with `total_ports` or `sum(port_count)` MUST fail closed:
        bad_total = copy.deepcopy(valid_meta)
        bad_total["total_ports"] = 145
        with self.assertRaisesRegex(dbs.DomainBundleError, "latest valid port rows"):
            dbs.build_link_domain_bundle_v1("nvl", bad_total, project="p1", scope="prod")

        bad_sum = copy.deepcopy(valid_meta)
        bad_sum["bundle_device_records"][0]["port_count"] = 2  # type: ignore[index]
        with self.assertRaisesRegex(dbs.DomainBundleError, "sum\\(devices\\.port_count\\)"):
            dbs.build_link_domain_bundle_v1("nvl", bad_sum, project="p1", scope="prod")

    def test_r28_p1_3a_3b_3c_missing_vs_offline_nonlink_zero_measured_ports_and_eth_val_missing_interface_severity(self) -> None:
        # 3a: 290 never-collected `MISSING` NVLink switches (`disposition="due_but_missing"`, even if `online=False` + `UNVERIFIED_ZERO_PORT`)
        #     MUST route to P1 Unverified (`verdict=3`), NEVER P2 Problem (`verdict=2`)!
        missing_290 = [
            hc.rollup_device_health(
                hostname=f"nvl-miss-{i:03d}",
                disposition="due_but_missing",
                dev_qual_bits=hc.DEV_QUAL_UNVERIFIED_ZERO_PORT,
                link_applicable=True,
                online=(i % 2 == 0),  # Both online=False and online=True unconfirmed missing -> P1 Unverified
                raw_health="missing",
                measured_ports=0,
            )
            for i in range(1, 291)
        ]
        self.assertTrue(all(d.verdict == hc.SEVERITY_UNVERIFIED and d.priority_rule == "P1" for d in missing_290))

        # Confirmed `OFFLINE` (`disposition="ok", online=False`) -> P2 Problem (`verdict=2`), including `Offline + PARTIAL`:
        for q_bits in (hc.DEV_QUAL_OK, hc.DEV_QUAL_PARTIAL_COLLECTION, hc.DEV_QUAL_UNVERIFIED_ZERO_PORT):
            with self.subTest(offline_qual=q_bits):
                off_dr = hc.rollup_device_health(
                    hostname="eth-offline-01",
                    disposition="ok",
                    dev_qual_bits=q_bits,
                    link_applicable=True,
                    online=False,
                    raw_health="OK",
                    measured_ports=0,
                )
                self.assertEqual(hc.SEVERITY_PROBLEM, off_dr.verdict)
                self.assertEqual("P2", off_dr.priority_rule)
                self.assertEqual("Problem (Health / Port Fault)", off_dr.bucket)

        # 3b: 153 non-link ETH switches + 2 UFM servers (`link_applicable=False`) MUST have `measured_ports == 0`,
        #     `link_group_all_good == False`, while healthy online switches keep `is_switch_all_good == True`!
        non_link_eth = [
            hc.rollup_device_health(
                hostname=f"oob-eth-{i:03d}",
                disposition="ok",
                link_applicable=False,
                online=True,
                raw_health="OK",
                measured_ports=1,  # Even if caller passes 1, health_classifier clamps non-link to 0!
            )
            for i in range(1, 154)
        ]
        ufm_devs = [
            hc.rollup_device_health(
                hostname=f"ufm-{i:02d}",
                disposition="ok",
                link_applicable=False,
                online=True,
                raw_health="OK",
                measured_ports=1,
            )
            for i in (1, 2)
        ]
        for nl_d in [*non_link_eth, *ufm_devs]:
            self.assertEqual(0, nl_d.measured_ports)
            self.assertFalse(nl_d.link_group_all_good)
            self.assertTrue(nl_d.is_switch_all_good)

        link_devs = [
            hc.rollup_device_health(hostname="spx-01", disposition="ok", link_applicable=True, online=True, raw_health="OK", measured_ports=7360),
            hc.rollup_device_health(hostname="ibl-01", disposition="ok", link_applicable=True, online=True, raw_health="OK", measured_ports=12400),
            hc.rollup_device_health(hostname="nvl-01", disposition="ok", link_applicable=True, online=True, raw_health="OK", measured_ports=43632),
        ]
        fleet = hc.summarize_fleet_rollup([*non_link_eth, *ufm_devs, *link_devs, *missing_290])
        self.assertEqual(63392, fleet["measured_ports"])  # Exact 7360 + 12400 + 43632 == 63,392 (NEVER 63,547!)
        self.assertEqual(290, fleet["unverified_devices"])
        self.assertEqual(0, fleet["attention_devices"])
        self.assertEqual(158, fleet["good_devices"])  # 153 ETH + 2 UFM + 3 link switches

        # 3c: ETH validation `Down` rows with `MISSING_INTERFACE` / `MISSING_DEVICE` / `UNVERIFIED*` -> `severity == 3`,
        #     while confirmed physical `DOWN` keeps `severity == 2`:
        eth_hdrs = ["ID", "SU/POD", "Link Type", "Status", "Device A", "Interface A", "A Oper", "Expected Device B", "Expected Interface B", "Detail", "Source Ref"]
        down_rows = [
            *[
                [
                    str(1000 + i), "SU1", "SW-HOST",
                    ("MISSING_INTERFACE" if i % 3 == 0 else ("MISSING_DEVICE" if i % 3 == 1 else "UNVERIFIED_MISSING_INTERFACE")),
                    f"oob-{i:02d}", "swp1", "-", f"srv-{i:02d}", "eth0", "interface not found in snapshot", f"DOT:{i}",
                ]
                for i in range(30)
            ],
            *[
                [str(2000 + j), "SU1", "SW-HOST", "DOWN", f"oob-dn-{j:02d}", "swp2", "down", f"srv-dn-{j:02d}", "eth0", "CONFIRMED_DOWN", f"DOT:D{j}"]
                for j in range(10)
            ],
        ]
        eth_topo = {
            "path": None, "source": "eth.xlsx", "generated": "2026-12-25 08:00:00", "result": "FAIL",
            "counts": {"Matching": 0, "Loose_Matching": 0, "Miswired": 0, "Down": 40, "Undefined": 0},
            "down_subcounts": {"CONFIRMED_DOWN": 10, "UNVERIFIED_MISSING_INTERFACE": 30, "UNKNOWN_DOWN_SUBSTATUS": 0},
            "sections": [{"label": "Down", "sheet": "Down_Links", "headers": eth_hdrs, "rows": down_rows}],
        }
        val_bundle, val_metrics = dbs.build_validation_domain_bundle_v1(
            "eth_val", eth_topo, project="p1", scope="prod", network="ethernet",
            row_env_fn=lambda _r: "production", row_sort_key_fn=lambda r, _h: str(r[0]), ascii_fn=str,
        )
        sevs = val_bundle["rows"]["severity"]
        self.assertEqual(30, sum(1 for s in sevs if s == hc.SEVERITY_UNVERIFIED))
        self.assertEqual(10, sum(1 for s in sevs if s == hc.SEVERITY_PROBLEM))
        self.assertEqual(30, val_metrics["unverified"])
        self.assertEqual(10, val_metrics["attention"])

    def test_r27_4_3_and_6_real_receipts_config_backup_offline_partial_null_success_and_4point_lock_timings(self) -> None:
        import fcntl
        import threading

        with tempfile.TemporaryDirectory(prefix="r27-receipts-lock-", dir=_temp_root_dir()) as td:
            base = Path(td)
            mon_dir = base / "http-root/monitor"
            proj_dir = base / "http-root/DAY0-Prepare/proj-r27"
            tpl_dir = ROOT / "monitor/templates"
            for sub in (
                proj_dir / "99-output-monitor/ethernet/eth-info",
                proj_dir / "99-output-monitor/infiniband/ib-info",
                proj_dir / "99-output-monitor/infiniband/ufm-info",
                proj_dir / "99-output-monitor/nvlink/nvsw-info",
                proj_dir / "99-output-p2p",
                proj_dir / "99-output-ztp",
                mon_dir / "status",
            ):
                sub.mkdir(parents=True, exist_ok=True)
            gfile = proj_dir / "01-global.yaml"
            dcsv = proj_dir / "02-devices_config.csv"
            gfile.write_text("common:\n  switch:\n    ber-threshold: 1.5e-12\n", encoding="utf-8")
            dcsv.write_text("hostname,type,eth0_ip\noob-sw01,eth,10.0.0.1\nnvl-sw01,nvl,10.0.1.1\nnvl-sw02,nvl,10.0.1.2\n", encoding="utf-8")
            # Create one offline archive (20261225-0821) while `nvl-sw02` is missing -> first `partial`!
            import io as _io
            import tarfile as _tarfile
            tar_p = proj_dir / "99-output-monitor/nvlink/nvsw-info/20261225-0821.tar.gz"
            with _tarfile.open(tar_p, "w:gz") as tf:
                raw_i = b"Switch Type: NVLINK\n"
                ti = _tarfile.TarInfo("nvl-sw01.info")
                ti.size = len(raw_i)
                tf.addfile(ti, _io.BytesIO(raw_i))

            sw_rollups = [
                hc.rollup_device_health(hostname="oob-sw01", disposition="ok", link_applicable=False, online=True, raw_health="OK"),
                hc.rollup_device_health(hostname="nvl-sw01", disposition="ok", link_applicable=True, online=True, raw_health="OK", measured_ports=1),
                hc.rollup_device_health(hostname="nvl-sw02", disposition="due_but_missing", dev_qual_bits=hc.DEV_QUAL_UNVERIFIED_ZERO_PORT, link_applicable=True, online=True, raw_health="missing", measured_ports=0),
            ]
            nvl_meta = {
                "front_headers": ["Hostname", "Interface", "State"], "cong_headers": [], "diff_headers": [],
                "export_headers": ["Hostname", "Interface", "State"], "total_ports": 1,
                "unverified_device_count": 1, "snapshot_lineage_sha256": "a" * 64, "link_dependency_sha256": "b" * 64,
                "bundle_device_records": [
                    {"hostname": "nvl-sw01", "environment": "production", "su_rack": "R1", "uptime": "1d", "disposition": "ok", "dev_qual_bits": 0, "verdict": 0, "problem_ports": 0, "warning_ports": 0, "good_up_ports": 1, "unused_down_ports": 0, "port_offset": 0, "port_count": 1, "link_group_all_good": True},
                    {"hostname": "nvl-sw02", "environment": "production", "su_rack": "R1", "uptime": "-", "disposition": "due_but_missing", "dev_qual_bits": hc.DEV_QUAL_UNVERIFIED_ZERO_PORT, "verdict": 3, "problem_ports": 0, "warning_ports": 0, "good_up_ports": 0, "unused_down_ports": 0, "port_offset": 1, "port_count": 0, "link_group_all_good": False},
                ],
                "bundle_port_records": [
                    {"dev_idx": 0, "orig_idx": 0, "port": "acp1", "oper": "up", "is_unused": False, "signal": "N", "optical_evidence": "", "ber": "1E-254", "ber_state": 0, "err": "0", "flap": "0", "temp": "-", "obs_override": "", "cong_cols": [], "delta_cols": [], "ufm_unhealthy": False, "ufm_cond": "", "severity": 0, "reason_bits": 0, "tone_bits": 0, "is_new": False},
                ],
                "inventory_match": {"verified": True, "matched_csv_devices": 1, "planned_devices": 2},
            }
            empty_topo = {"path": None, "source": "(No Data)", "generated": "-", "result": "NO DATA", "counts": {}, "sections": []}
            empty_diag = {"path": None, "href": "", "source": "(No Data)", "modified": "-"}
            shell_html = '<!DOCTYPE html><html><head><title>T</title></head><body></body></html>'

            def _run_pub(ber_val: str = "1.5e-12"):
                return dbs.assemble_and_publish_monitor_snapshot(
                    monitor_dir=mon_dir, project_dir=proj_dir, project_name="proj-r27", scope="prod",
                    templates_dir=tpl_dir, base_shell_html=shell_html, config_warnings=[],
                    ztp_status={"available": False, "counts": {}, "devices": []}, bringup_progress=None,
                    xlsx_payload={"headers": ["Hostname"], "rows": [["oob-sw01"]]},
                    switch_device_rollups=sw_rollups, link_meta_bundle={"nvl": nvl_meta},
                    spx_obs_at=None, ibl_obs_at=None, nvl_obs_at="2026-12-25 08:21:00",
                    ethernet_topology=empty_topo, infiniband_topology=empty_topo,
                    ethernet_diagram=empty_diag, air_diagram=empty_diag,
                    global_file=gfile, devices_csv=dcsv, p2p_output_dir=proj_dir / "99-output-p2p",
                    ztp_status_dir=proj_dir / "99-output-ztp",
                    eth_info_dir=proj_dir / "99-output-monitor/ethernet/eth-info",
                    ib_info_dir=proj_dir / "99-output-monitor/infiniband/ib-info",
                    nv_info_dir=proj_dir / "99-output-monitor/nvlink/nvsw-info",
                    ufm_info_dir=proj_dir / "99-output-monitor/infiniband/ufm-info",
                    ber_threshold=ber_val, row_env_fn=lambda _r: "production",
                    row_sort_key_fn=lambda r, _h: str(r), ascii_fn=str,
                )

            # 1) Offline first `partial` (no receipt): `observed_at` kept, `last_success_at` MUST be `None`!
            out1, _, _ = _run_pub("1.5e-12")
            self.assertEqual("published", out1.outcome)
            sum1 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual("2026-12-25 08:21:00", sum1["domains"]["nvl"]["observed_at"])
            self.assertEqual("partial", sum1["sources"]["link"]["status"])
            self.assertEqual(1, sum1["sources"]["link"]["attempt_seq"])
            self.assertEqual(0, sum1["sources"]["link"]["published_seq"])
            self.assertEqual(1, sum1["sources"]["link"]["effective_observed_seq"])
            self.assertEqual("2026-12-25T08:21:00Z", sum1["sources"]["link"]["last_attempt_at"])
            self.assertIsNone(sum1["sources"]["link"]["last_success_at"])
            self.assertIsNone(sum1["sources"]["device"]["last_success_at"])
            self.assertEqual(0, sum1["sources"]["config"]["attempt_seq"])

            # 2) Re-running & changing `01-global.yaml` threshold MUST NOT increment `attempt_seq`!
            gfile.write_text("common:\n  switch:\n    ber-threshold: 1.0e-10\n", encoding="utf-8")
            _run_pub("1.0e-10")
            sum2 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(1, sum2["sources"]["link"]["attempt_seq"])
            self.assertEqual(1, sum2["sources"]["device"]["attempt_seq"])
            self.assertIsNone(sum2["sources"]["link"]["last_success_at"])

            # 3) Wire real `collection-v2` cycle receipt + `yaml-backup.status.json` + verified `99-output-backup` `startup.yaml` batch:
            pk = hashlib.sha256(str(proj_dir.resolve()).encode("utf-8")).hexdigest()
            rec_dir = mon_dir / "status/collection-cycles" / pk / "prod/switch_collection/records"
            art_dir = mon_dir / "status/collection-cycles" / pk / "prod/switch_collection/artifacts/00000000000000000003/ethernet-prod"
            rec_dir.mkdir(parents=True, exist_ok=True)
            art_dir.mkdir(parents=True, exist_ok=True)
            (rec_dir / "00000000000000000003.start.json").write_text(json.dumps({"schema_version": 1, "kind": "start", "sequence": 3}), encoding="utf-8")
            (rec_dir / "00000000000000000003.completion.json").write_text(
                json.dumps({
                    "schema_version": 1, "kind": "completion", "outcome": "cycle_completed",
                    "run_result": {"state": "success", "category": "device", "started_at": "2026-12-25T09:00:00Z", "finished_at": "2026-12-25T09:02:00Z"},
                }),
                encoding="utf-8",
            )
            (art_dir / "evidence-manifest.json").write_text(
                json.dumps({"category": "device", "roles": [{"role": "info_archive", "state": "present", "sha256": "f" * 64}]}),
                encoding="utf-8",
            )
            # Make all devices measured so `device` is full `"ok"`:
            sw_rollups[2] = hc.rollup_device_health(hostname="nvl-sw02", disposition="ok", link_applicable=True, online=True, raw_health="OK", measured_ports=1)

            bak_batch = proj_dir / "99-output-backup/20261225_0915-prod-backup"
            (bak_batch / "eth").mkdir(parents=True, exist_ok=True)
            (bak_batch / "collection.json").write_text(
                json.dumps({"schema_version": 1, "environment": "prod", "collector": "yaml-collect.py", "collected_at": "2026-12-25T09:15:00Z", "planned_device_count": 1}),
                encoding="utf-8",
            )
            (bak_batch / "eth/oob-sw01.yaml").write_text("- set:\n    system:\n      hostname: oob-sw01\n", encoding="utf-8")
            # Invalid UTF-8 file (`0xff`) in backup dir must be ignored, never crashing or poisoning valid YAML:
            (bak_batch / "eth/corrupt.yaml").write_bytes(b"\xff\xfebad")
            (mon_dir / "status/yaml-backup.status.json").write_text(
                json.dumps({"state": "success", "started_at": "2026-12-25T09:14:00Z", "finished_at": "2026-12-25T09:15:30Z", "last_success_at": "2026-12-25T09:15:30Z", "sequence": 2}),
                encoding="utf-8",
            )

            _run_pub("1.0e-10")
            sum3 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(3, sum3["sources"]["device"]["attempt_seq"])
            self.assertEqual(3, sum3["sources"]["device"]["published_seq"])
            self.assertEqual("ok", sum3["sources"]["device"]["status"])
            self.assertEqual("2026-12-25T09:02:00Z", sum3["sources"]["device"]["last_success_at"])
            self.assertEqual(2, sum3["sources"]["config"]["attempt_seq"])
            self.assertEqual(2, sum3["sources"]["config"]["published_seq"])
            self.assertEqual("ok", sum3["sources"]["config"]["status"])
            self.assertEqual("yaml-collect.py:startup.yaml", sum3["sources"]["config"]["collector"])
            self.assertEqual("2026-12-25T09:15:30Z", sum3["sources"]["config"]["last_success_at"])
            self.assertRegex(str(sum3["sources"]["config"]["receipt_sha256"]), r"^[0-9a-f]{64}$")

            # Re-run again with unchanged receipts -> neither `device`, `link`, nor `config` increments `attempt_seq`!
            _run_pub("1.0e-10")
            sum4 = json.loads((mon_dir / "data/summary.json").read_text(encoding="utf-8"))
            self.assertEqual(3, sum4["sources"]["device"]["attempt_seq"])
            self.assertEqual(1, sum4["sources"]["link"]["attempt_seq"])
            self.assertEqual(2, sum4["sources"]["config"]["attempt_seq"])

            # 4) Separate 4-point monotonic `lock_wait_ms`, `lock_hold_ms`, and `publish_total_ms` under real `flock` contention:
            lock_file = mon_dir / ".summary-publish.lock"
            peer_ready = threading.Event()

            def _hold_lock_briefly() -> None:
                fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o660)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    peer_ready.set()
                    time.sleep(0.14)
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)

            holder = threading.Thread(target=_hold_lock_briefly)
            holder.start()
            self.assertTrue(peer_ready.wait(timeout=5.0))
            try:
                ident_now = dbs.read_active_identity(mon_dir)
                assert ident_now is not None
                contended_out = dbs.publish_domain_updates_locked(
                    mon_dir,
                    project_dir=proj_dir,
                    bound_identity=ident_now,
                    owned_sources={"device": {"attempt_seq": 4, "published_seq": 4, "effective_observed_seq": 4, "status": "ok"}},
                )
            finally:
                holder.join(timeout=5.0)
            self.assertEqual("published", contended_out.outcome)
            self.assertGreaterEqual(contended_out.lock_wait_ms, 90)
            self.assertLess(contended_out.lock_hold_ms, contended_out.lock_wait_ms)
            self.assertGreaterEqual(contended_out.publish_total_ms, contended_out.lock_wait_ms + contended_out.lock_hold_ms)


if __name__ == "__main__":
    unittest.main()
