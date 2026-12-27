"""Unified health, data-quality, counter-delta, and safe-CSV engine (`v3.1.25` `MK-25A` `R25-01/03/04/11`).

Pure Python standard library only.  Provides the single authoritative verdict
and export classification engine shared across backend HTML/bundle builders,
`switch-status.py`, `switch_status_xlsx.py`, and frontend payload projections:

1. Four-level orthogonal severity taxonomy (`SEVERITY_GOOD=0`, `SEVERITY_WARNING=1`,
   `SEVERITY_PROBLEM=2`, `SEVERITY_UNVERIFIED=3`) and 5-value collection disposition
   enum (`DISPOSITION_VALUES`, never using `""` for `"ok"`).
2. Device-level quality bitmask (`DEV_QUAL_*`, evaluated prior to `Good`) and
   16-bit+ port-level `REASON_*` bitmask (including `REASON_UNPLANNED_UNKNOWN`,
   `REASON_BER_MISSING_ONLINE`, `REASON_NATIVE_OPTICAL_WARNING`,
   `REASON_NATIVE_OPTICAL_ALARM`, `REASON_INVALID_BER`, and
   `REASON_COUNTER_UNCOMPARABLE`).
3. Exact `Decimal` BER parser (`parse_ber_value`) strictly separating
   `BER_MISSING`, `BER_INVALID` (never `"ok"`), and `BER_FINITE`.
4. Arbitrary-precision integer `compute_counter_delta` distinguishing same-boot
   32/64-bit upper-bound wraparound (`+1` `DELTA_POSITIVE`, never `RESET(0)`),
   observation-window verified reboot (`is_boot_within_observation_window` ->
   `RESET(<cur>)`), uncomparable decrease (`"N/C"`), and insufficient history (`"-"`).
5. Complete 16-row port truth table (`classify_port_record`) with bidirectional
   cell-tone equivalence (`cell_tone in {warn, bad} <=> severity in {1, 2}`) and
   `GOOD_UNUSED_DOWN` static historical error suppression under strict hardware
   and window-delta preconditions.
6. Step-0 normalized device rollup (`rollup_device_health`) normalizing DC
   busbar `SN2201_M` (`PSU == "-"`) and separating current `"ok"` observations
   from `"not_due"/"disabled"` historical snapshots before `P1..P7`, outputting
   separated `link_group_all_good` and `is_switch_all_good` predicates.
7. RFC-4180 UTF-8 BOM `serialize_safe_csv` with formula-injection neutralization
   for `= + - @ \\t \\r` prefixes and `Record_Type in {"port_attention", "device_unverified"}`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import csv
from dataclasses import dataclass
import decimal
from decimal import Decimal, InvalidOperation
import io
import math
import re
from types import MappingProxyType

VERDICT_MODEL_VERSION = "v3.1.25-1"

SEVERITY_GOOD = 0
SEVERITY_WARNING = 1
SEVERITY_PROBLEM = 2
SEVERITY_UNVERIFIED = 3

SEVERITY_LABELS: Mapping[int, str] = MappingProxyType({
    SEVERITY_GOOD: "Good",
    SEVERITY_WARNING: "Warning",
    SEVERITY_PROBLEM: "Problem",
    SEVERITY_UNVERIFIED: "Unverified",
})

DISPOSITION_VALUES: tuple[str, ...] = (
    "ok",
    "disabled",
    "unsupported",
    "not_due",
    "due_but_missing",
)
_ACTIVE_DISPOSITIONS = frozenset({"ok", "due_but_missing"})
_PAUSED_OR_INACTIVE_DISPOSITIONS = frozenset({"disabled", "unsupported", "not_due"})

DEV_QUAL_OK = 0
DEV_QUAL_UNVERIFIED_ZERO_PORT = 1 << 0
DEV_QUAL_PARTIAL_COLLECTION = 1 << 1
DEV_QUAL_PARSE_INCOMPLETE = 1 << 2
DEV_QUAL_GENERATION_UNSYNCED = 1 << 3
DEV_QUAL_UFM_INELIGIBLE = 1 << 4

DEV_QUAL_CODE_ORDER: tuple[tuple[int, str, str], ...] = (
    (DEV_QUAL_UNVERIFIED_ZERO_PORT, "UNVERIFIED_ZERO_PORT", "Collection Missing"),
    (DEV_QUAL_PARTIAL_COLLECTION, "PARTIAL_COLLECTION", "Partial Collection"),
    (DEV_QUAL_PARSE_INCOMPLETE, "PARSE_INCOMPLETE", "Parse Incomplete"),
    (DEV_QUAL_GENERATION_UNSYNCED, "GENERATION_UNSYNCED", "Generation Unsynced"),
    (DEV_QUAL_UFM_INELIGIBLE, "UFM_INELIGIBLE", "UFM Unverified"),
)

REASON_DOWN = 1 << 0
REASON_BER_HIGH = 1 << 1
REASON_FLAP = 1 << 2
REASON_SIGNAL_BAD = 1 << 3
REASON_TEMP_HIGH = 1 << 4
REASON_UFM_UNHEALTHY = 1 << 5
REASON_NATIVE_OPTICAL_ALARM = 1 << 6

REASON_BER_WARN = 1 << 8
REASON_ERR_DELTA = 1 << 9
REASON_ERR_NONZERO = 1 << 10
REASON_UNPLANNED_UP = 1 << 11
REASON_NATIVE_OPTICAL_WARNING = 1 << 12
REASON_INVALID_BER = 1 << 13
REASON_COUNTER_UNCOMPARABLE = 1 << 14
REASON_UNPLANNED_UNKNOWN = 1 << 15
REASON_BER_MISSING_ONLINE = 1 << 16

PROBLEM_MASK: int = (
    REASON_DOWN
    | REASON_BER_HIGH
    | REASON_FLAP
    | REASON_SIGNAL_BAD
    | REASON_TEMP_HIGH
    | REASON_UFM_UNHEALTHY
    | REASON_NATIVE_OPTICAL_ALARM
)

WARNING_MASK: int = (
    REASON_BER_WARN
    | REASON_ERR_DELTA
    | REASON_ERR_NONZERO
    | REASON_UNPLANNED_UP
    | REASON_NATIVE_OPTICAL_WARNING
    | REASON_INVALID_BER
    | REASON_COUNTER_UNCOMPARABLE
    | REASON_UNPLANNED_UNKNOWN
    | REASON_BER_MISSING_ONLINE
)

UNUSED_DOWN_DISQUALIFYING_MASK: int = (
    REASON_ERR_DELTA
    | REASON_COUNTER_UNCOMPARABLE
    | REASON_TEMP_HIGH
    | REASON_UFM_UNHEALTHY
    | REASON_NATIVE_OPTICAL_WARNING
    | REASON_NATIVE_OPTICAL_ALARM
)

REASON_CODE_ORDER: tuple[tuple[int, str], ...] = (
    (REASON_DOWN, "DOWN"),
    (REASON_BER_HIGH, "BER_HIGH"),
    (REASON_FLAP, "FLAP"),
    (REASON_SIGNAL_BAD, "SIGNAL_BAD"),
    (REASON_TEMP_HIGH, "TEMP_HIGH"),
    (REASON_UFM_UNHEALTHY, "UFM_UNHEALTHY"),
    (REASON_NATIVE_OPTICAL_ALARM, "NATIVE_OPTICAL_ALARM"),
    (REASON_BER_WARN, "BER_WARN"),
    (REASON_ERR_DELTA, "ERR_DELTA"),
    (REASON_ERR_NONZERO, "ERR_NONZERO"),
    (REASON_UNPLANNED_UP, "UNPLANNED_UP"),
    (REASON_NATIVE_OPTICAL_WARNING, "NATIVE_OPTICAL_WARNING"),
    (REASON_INVALID_BER, "INVALID_BER"),
    (REASON_COUNTER_UNCOMPARABLE, "COUNTER_UNCOMPARABLE"),
    (REASON_UNPLANNED_UNKNOWN, "UNPLANNED_UNKNOWN"),
    (REASON_BER_MISSING_ONLINE, "BER_MISSING_ONLINE"),
)

TONE_TEMP_BAD = 1 << 0
TONE_OPER_WARN = 1 << 1
TONE_OPER_BAD = 1 << 2
TONE_UFM_BAD = 1 << 3
TONE_SIGNAL_WARN = 1 << 4
TONE_SIGNAL_BAD = 1 << 5
TONE_BER_WARN = 1 << 6
TONE_BER_BAD = 1 << 7
TONE_ERR_WARN = 1 << 8
TONE_DELTA_WARN = 1 << 9
TONE_FLAP_BAD = 1 << 10

TONE_COLUMNS: tuple[str, ...] = (
    "oper",
    "signal",
    "ber",
    "err",
    "err_delta",
    "flap",
    "temp",
    "ufm",
)

DEFAULT_BER_THRESHOLD = Decimal("1.5E-12")
BER_NOISE_FLOOR = Decimal("15E-255")
BER_MISSING_TOKENS: frozenset[str] = frozenset({"", "-", "na", "n/a", "none"})

BER_STATE_OK = 0
BER_STATE_WARN = 1
BER_STATE_HIGH = 2
BER_STATE_MISSING = 3
BER_STATE_INVALID = 4

DELTA_ZERO = "DELTA_ZERO"
DELTA_POSITIVE = "DELTA_POSITIVE"
DELTA_VERIFIED_RESET = "DELTA_VERIFIED_RESET"
DELTA_UNCOMPARABLE = "DELTA_UNCOMPARABLE"
DELTA_INSUFFICIENT_HISTORY = "DELTA_INSUFFICIENT_HISTORY"

VALID_RECORD_TYPES: tuple[str, ...] = ("port_attention", "device_unverified")
_ALLOWED_CSV_RECORD_TYPES: frozenset[str] = frozenset({"port_attention", "device_unverified", "port_good"})

_ONLINE_OPER_TOKENS: frozenset[str] = frozenset({"up", "active"})
_CONFIRMED_DOWN_OPER_TOKENS: frozenset[str] = frozenset({"down"})
_COUNTER_MISSING_TOKENS: frozenset[str] = frozenset({"", "-", "na", "n/a", "none", "null"})
_PSU_ABSENT_TOKENS: frozenset[str] = frozenset({"", "-", "na", "n/a", "none", "not present", "absent"})
_FORMULA_TRIGGER_CHARS: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_PSU_REASON_ITEM_RE = re.compile(r"^psu\d*(?:[-_/:\s]|$)", re.IGNORECASE)


@dataclass(frozen=True)
class BerParseResult:
    kind: str  # "BER_FINITE" | "BER_MISSING" | "BER_INVALID"
    level: str  # "ok" | "warn" | "high" | "missing" | "invalid"
    ber_state: int
    raw_text: str
    decimal_value: Decimal | None
    reason_bits: int
    dev_qual_bits: int


@dataclass(frozen=True)
class CounterDeltaResult:
    state: str
    display: str
    delta_int: int | None
    reason_bits: int
    wrapped: bool = False
    tooltip: str | None = None


@dataclass(frozen=True)
class PortClassification:
    severity: int
    reason_bits: int
    dev_qual_bits: int
    substate: str
    default_visible: bool
    removes_from_good: bool
    counts_as_unplanned_up: bool
    ber_state: int
    ber_result: BerParseResult
    error_delta: CounterDeltaResult
    tone_bits: int
    cell_tones: Mapping[str, str]
    optical_evidence: str = ""


@dataclass(frozen=True)
class EffectiveHealthResult:
    effective_health_ok: bool
    health_observed: bool
    sn2201_dc_psu_exempted: bool


@dataclass(frozen=True)
class DeviceRollup:
    hostname: str
    disposition: str
    dev_qual_bits: int
    verdict: int
    priority_rule: str  # "P1".."P7"
    bucket: str
    quality_badges: tuple[str, ...]
    quality_codes: tuple[str, ...]
    effective_health_ok: bool
    sn2201_dc_psu_exempted: bool
    link_applicable: bool
    online: bool
    upgrade_needed: bool
    unhealthy_ports: int
    measured_ports: int
    problem_ports: int
    warning_ports: int
    good_up_ports: int
    unused_down_ports: int
    link_group_all_good: bool
    all_measured_ports_good: bool
    is_switch_all_good: bool
    show_in_good: bool
    historical_badge: str | None = None


def _coerce_ber_threshold(raw_threshold: object) -> Decimal:
    if isinstance(raw_threshold, Decimal):
        val = raw_threshold
    elif isinstance(raw_threshold, bool) or raw_threshold is None:
        raise ValueError(f"invalid ber_threshold: {raw_threshold!r}")
    else:
        text = str(raw_threshold).strip()
        if not text:
            raise ValueError("empty ber_threshold")
        try:
            val = Decimal(text)
        except InvalidOperation as exc:
            raise ValueError(f"invalid ber_threshold: {raw_threshold!r}") from exc
    if not val.is_finite() or val <= Decimal(0) or val >= Decimal(1):
        raise ValueError(f"ber_threshold must satisfy 0 < threshold < 1, got {raw_threshold!r}")
    return val


def resolve_ber_threshold(
    raw_threshold: object,
    *,
    config_warnings: list[dict[str, str]] | None = None,
) -> Decimal:
    """Resolve `common.switch.ber-threshold` to exact `Decimal`, recording fallback warning on bad config."""
    if raw_threshold is None or (isinstance(raw_threshold, str) and not raw_threshold.strip()):
        return DEFAULT_BER_THRESHOLD
    try:
        return _coerce_ber_threshold(raw_threshold)
    except ValueError as exc:
        if config_warnings is not None:
            config_warnings.append({
                "field": "common.switch.ber-threshold",
                "raw_value": str(raw_threshold),
                "fallback": "1.5E-12",
                "message": f"Invalid common.switch.ber-threshold ({raw_threshold!r}); fell back to 1.5E-12 ({exc})",
            })
        return DEFAULT_BER_THRESHOLD


def parse_ber_value(
    raw: object,
    *,
    oper_status: str | None = "up",
    ber_applicable: bool = True,
    ber_threshold: Decimal | float | str = DEFAULT_BER_THRESHOLD,
) -> BerParseResult:
    """Parse `Effective-BER` strictly into `BER_MISSING`, `BER_INVALID`, or `BER_FINITE` using `Decimal`."""
    threshold = _coerce_ber_threshold(ber_threshold)
    oper_norm = str(oper_status or "").strip().casefold()
    is_online_up = oper_norm in _ONLINE_OPER_TOKENS

    if raw is None:
        if ber_applicable and is_online_up:
            return BerParseResult(
                kind="BER_MISSING",
                level="missing",
                ber_state=BER_STATE_MISSING,
                raw_text="",
                decimal_value=None,
                reason_bits=REASON_BER_MISSING_ONLINE,
                dev_qual_bits=DEV_QUAL_PARSE_INCOMPLETE,
            )
        return BerParseResult(
            kind="BER_MISSING",
            level="missing",
            ber_state=BER_STATE_MISSING,
            raw_text="",
            decimal_value=None,
            reason_bits=0,
            dev_qual_bits=0,
        )

    if isinstance(raw, bool):
        return BerParseResult(
            kind="BER_INVALID",
            level="invalid",
            ber_state=BER_STATE_INVALID,
            raw_text=str(raw),
            decimal_value=None,
            reason_bits=REASON_INVALID_BER,
            dev_qual_bits=DEV_QUAL_PARSE_INCOMPLETE,
        )

    text = str(raw).strip()
    if text.casefold() in BER_MISSING_TOKENS:
        if ber_applicable and is_online_up:
            return BerParseResult(
                kind="BER_MISSING",
                level="missing",
                ber_state=BER_STATE_MISSING,
                raw_text=text,
                decimal_value=None,
                reason_bits=REASON_BER_MISSING_ONLINE,
                dev_qual_bits=DEV_QUAL_PARSE_INCOMPLETE,
            )
        return BerParseResult(
            kind="BER_MISSING",
            level="missing",
            ber_state=BER_STATE_MISSING,
            raw_text=text,
            decimal_value=None,
            reason_bits=0,
            dev_qual_bits=0,
        )

    try:
        with decimal.localcontext() as ctx:
            ctx.prec = max(50, len(text) + 16)
            val = Decimal(text)
    except InvalidOperation:
        return BerParseResult(
            kind="BER_INVALID",
            level="invalid",
            ber_state=BER_STATE_INVALID,
            raw_text=text,
            decimal_value=None,
            reason_bits=REASON_INVALID_BER,
            dev_qual_bits=DEV_QUAL_PARSE_INCOMPLETE,
        )

    if not val.is_finite() or val < Decimal(0) or val > Decimal(1):
        return BerParseResult(
            kind="BER_INVALID",
            level="invalid",
            ber_state=BER_STATE_INVALID,
            raw_text=text,
            decimal_value=None,
            reason_bits=REASON_INVALID_BER,
            dev_qual_bits=DEV_QUAL_PARSE_INCOMPLETE,
        )

    if not ber_applicable or val <= BER_NOISE_FLOOR:
        return BerParseResult(
            kind="BER_FINITE",
            level="ok",
            ber_state=BER_STATE_OK,
            raw_text=text,
            decimal_value=val,
            reason_bits=0,
            dev_qual_bits=0,
        )
    if val < threshold:
        return BerParseResult(
            kind="BER_FINITE",
            level="warn",
            ber_state=BER_STATE_WARN,
            raw_text=text,
            decimal_value=val,
            reason_bits=REASON_BER_WARN,
            dev_qual_bits=0,
        )
    return BerParseResult(
        kind="BER_FINITE",
        level="high",
        ber_state=BER_STATE_HIGH,
        raw_text=text,
        decimal_value=val,
        reason_bits=REASON_BER_HIGH,
        dev_qual_bits=0,
    )


def _parse_exact_nonneg_int(raw: object) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    text = str(raw).strip()
    if text.casefold() in _COUNTER_MISSING_TOKENS:
        return None
    try:
        with decimal.localcontext() as ctx:
            ctx.prec = max(80, len(text) + 16)
            dec = Decimal(text)
            if not dec.is_finite() or dec < Decimal(0) or dec != dec.to_integral_value():
                return None
            return int(dec)
    except (InvalidOperation, ValueError):
        return None


def is_boot_within_observation_window(
    t_prev: float | int | Decimal | None,
    t_cur: float | int | Decimal | None,
    t_device_obs: float | int | Decimal | None,
    uptime_seconds: float | int | Decimal | None,
    eps: float = 5.0,
) -> bool:
    """Verify `t_boot = t_device_obs - uptime_seconds` falls strictly within `(t_prev - eps, t_cur]`."""
    for item in (t_prev, t_cur, t_device_obs, uptime_seconds, eps):
        if item is None or isinstance(item, bool):
            return False
    try:
        prev_f = float(t_prev)  # type: ignore[arg-type]
        cur_f = float(t_cur)  # type: ignore[arg-type]
        obs_f = float(t_device_obs)  # type: ignore[arg-type]
        up_f = float(uptime_seconds)  # type: ignore[arg-type]
        eps_f = float(eps)
    except (TypeError, ValueError, OverflowError):
        return False
    if not all(math.isfinite(x) for x in (prev_f, cur_f, obs_f, up_f, eps_f)):
        return False
    if up_f < 0.0 or eps_f < 0.0 or cur_f < prev_f:
        return False
    t_boot = obs_f - up_f
    return (prev_f - eps_f) < t_boot <= cur_f


def compute_counter_delta(
    cur_raw: object,
    old_raw: object,
    *,
    counter_bits: int | None = None,
    verified_reset_in_window: bool = False,
) -> CounterDeltaResult:
    """Compute arbitrary-precision monotonic counter delta across wrap, verified reset, or `N/C`."""
    if counter_bits is not None and (isinstance(counter_bits, bool) or counter_bits not in (32, 64)):
        raise ValueError(f"counter_bits must be None, 32, or 64, got {counter_bits!r}")

    cur = _parse_exact_nonneg_int(cur_raw)
    old = _parse_exact_nonneg_int(old_raw)
    if cur is None or old is None:
        return CounterDeltaResult(
            state=DELTA_INSUFFICIENT_HISTORY,
            display="-",
            delta_int=None,
            reason_bits=0,
            wrapped=False,
            tooltip=None,
        )

    if cur == old:
        return CounterDeltaResult(
            state=DELTA_ZERO,
            display="0",
            delta_int=0,
            reason_bits=0,
            wrapped=False,
            tooltip=None,
        )

    if cur > old:
        diff = cur - old
        return CounterDeltaResult(
            state=DELTA_POSITIVE,
            display=str(diff),
            delta_int=diff,
            reason_bits=REASON_ERR_DELTA,
            wrapped=False,
            tooltip=None,
        )

    # cur < old:
    # 1) Same boot cycle (`verified_reset_in_window == False`) known 32/64-bit upper-bound single wraparound:
    if not verified_reset_in_window and counter_bits in (32, 64):
        modulus = 1 << counter_bits
        half_range = 1 << (counter_bits - 1)
        if old < modulus and cur < modulus and old >= half_range:
            wrapped_delta = (modulus - old) + cur
            if 0 < wrapped_delta <= half_range:
                return CounterDeltaResult(
                    state=DELTA_POSITIVE,
                    display=str(wrapped_delta),
                    delta_int=wrapped_delta,
                    reason_bits=REASON_ERR_DELTA,
                    wrapped=True,
                    tooltip=f"{old} -> {cur} ({counter_bits}-bit counter wraparound +{wrapped_delta})",
                )

    # 2) Verified reboot / counter clear within `(t_prev - eps, t_cur]`:
    if verified_reset_in_window:
        return CounterDeltaResult(
            state=DELTA_VERIFIED_RESET,
            display=f"RESET({cur})",
            delta_int=cur,
            reason_bits=REASON_ERR_DELTA if cur > 0 else 0,
            wrapped=False,
            tooltip=f"{old} -> {cur} (verified reset within observation window)",
        )

    # 3) Unverified decrease -> strictly N/C (never negative or 0):
    return CounterDeltaResult(
        state=DELTA_UNCOMPARABLE,
        display="N/C",
        delta_int=None,
        reason_bits=REASON_COUNTER_UNCOMPARABLE,
        wrapped=False,
        tooltip=f"{old} -> {cur} (uncomparable decrease)",
    )


def format_reason_codes(reason_bits: int) -> list[str]:
    """Project `reason_bits` bitmask into ordered canonical reason code strings."""
    bits = int(reason_bits)
    return [code for bit, code in REASON_CODE_ORDER if bits & bit]


def format_dev_qual_codes(dev_qual_bits: int) -> list[str]:
    """Project `dev_qual_bits` bitmask into ordered canonical quality code strings."""
    bits = int(dev_qual_bits)
    return [code for bit, code, _badge in DEV_QUAL_CODE_ORDER if bits & bit]


def format_dev_qual_badges(dev_qual_bits: int) -> list[str]:
    """Project `dev_qual_bits` bitmask into ordered human-readable UI quality badge labels."""
    bits = int(dev_qual_bits)
    return [badge for bit, _code, badge in DEV_QUAL_CODE_ORDER if bits & bit]


def project_cell_tones(reason_bits: int) -> dict[str, str]:
    """Project `reason_bits` deterministically onto column tones (`'neutral' | 'warn' | 'bad'`)."""
    b = int(reason_bits)
    oper_tone = (
        "bad"
        if (b & REASON_DOWN)
        else ("warn" if (b & (REASON_UNPLANNED_UP | REASON_UNPLANNED_UNKNOWN)) else "neutral")
    )
    signal_tone = (
        "bad"
        if (b & (REASON_SIGNAL_BAD | REASON_NATIVE_OPTICAL_ALARM))
        else ("warn" if (b & REASON_NATIVE_OPTICAL_WARNING) else "neutral")
    )
    ber_tone = (
        "bad"
        if (b & REASON_BER_HIGH)
        else (
            "warn"
            if (b & (REASON_BER_WARN | REASON_INVALID_BER | REASON_BER_MISSING_ONLINE))
            else "neutral"
        )
    )
    err_tone = (
        "warn"
        if (b & (REASON_ERR_NONZERO | REASON_ERR_DELTA | REASON_COUNTER_UNCOMPARABLE))
        else "neutral"
    )
    err_delta_tone = (
        "warn"
        if (b & (REASON_ERR_DELTA | REASON_COUNTER_UNCOMPARABLE))
        else "neutral"
    )
    flap_tone = "bad" if (b & REASON_FLAP) else "neutral"
    temp_tone = "bad" if (b & REASON_TEMP_HIGH) else "neutral"
    ufm_tone = "bad" if (b & REASON_UFM_UNHEALTHY) else "neutral"
    return {
        "oper": oper_tone,
        "signal": signal_tone,
        "ber": ber_tone,
        "err": err_tone,
        "err_delta": err_delta_tone,
        "flap": flap_tone,
        "temp": temp_tone,
        "ufm": ufm_tone,
    }


def encode_tone_bits(reason_bits: int) -> int:
    """Encode `reason_bits` into compact `tone_bits` integer (`MonitorDomainBundle v1`)."""
    tones = project_cell_tones(reason_bits)
    bits = 0
    if tones["temp"] == "bad":
        bits |= TONE_TEMP_BAD
    if tones["oper"] == "warn":
        bits |= TONE_OPER_WARN
    elif tones["oper"] == "bad":
        bits |= TONE_OPER_BAD
    if tones["ufm"] == "bad":
        bits |= TONE_UFM_BAD
    if tones["signal"] == "warn":
        bits |= TONE_SIGNAL_WARN
    elif tones["signal"] == "bad":
        bits |= TONE_SIGNAL_BAD
    if tones["ber"] == "warn":
        bits |= TONE_BER_WARN
    elif tones["ber"] == "bad":
        bits |= TONE_BER_BAD
    if tones["err"] == "warn":
        bits |= TONE_ERR_WARN
    if tones["err_delta"] == "warn":
        bits |= TONE_DELTA_WARN
    if tones["flap"] == "bad":
        bits |= TONE_FLAP_BAD
    return bits


def cell_tone(row_or_reason_bits: PortClassification | Mapping[str, object] | int, col: str) -> str:
    """Return `'neutral' | 'warn' | 'bad'` for `col`, derived strictly from `reason_bits`."""
    if isinstance(row_or_reason_bits, PortClassification):
        tones = row_or_reason_bits.cell_tones
    elif isinstance(row_or_reason_bits, Mapping):
        rb = int(row_or_reason_bits.get("reason_bits") or 0)  # type: ignore[arg-type]
        tones = project_cell_tones(rb)
    else:
        tones = project_cell_tones(int(row_or_reason_bits))
    if col not in tones:
        raise KeyError(f"unknown Link Monitor tone column {col!r}; expected one of {TONE_COLUMNS}")
    return tones[col]


def _extract_optical_channel_flags(
    optical_channels: Sequence[Mapping[str, object]] | None,
) -> tuple[bool, bool, str]:
    if not optical_channels:
        return False, False, ""
    has_alarm = False
    has_warn = False
    evidences: list[str] = []
    for ch in optical_channels:
        if not isinstance(ch, Mapping):
            continue
        flags = ch.get("native_flags")
        ch_alarm = bool(
            (isinstance(flags, Mapping) and flags.get("alarm") is True)
            or ch.get("alarm") is True
            or str(ch.get("level") or "").strip().casefold() == "alarm"
        )
        ch_warn = bool(
            (isinstance(flags, Mapping) and flags.get("warning") is True)
            or ch.get("warning") is True
            or str(ch.get("level") or "").strip().casefold() == "warning"
        )
        if not ch_alarm and not ch_warn:
            continue
        direction = str(ch.get("direction") or "rx").strip().lower() or "rx"
        lane = str(ch.get("lane") or ch.get("channel") or "CH0").strip() or "CH0"
        reading = ch.get("reading", ch.get("power_dbm", "-"))
        threshold = ch.get("threshold")
        if threshold is None and isinstance(ch.get("thresholds_dbm"), Mapping):
            th_map = ch["thresholds_dbm"]  # type: ignore[assignment]
            if ch_alarm:
                threshold = th_map.get("low_alarm", th_map.get("high_alarm", "-"))
            else:
                threshold = th_map.get("low_warn", th_map.get("high_warn", "-"))
        if threshold is None:
            threshold = "-"
        if ch_alarm:
            has_alarm = True
            evidences.append(f"{direction}:{lane}:alarm:{reading}/{threshold}")
        else:
            has_warn = True
            evidences.append(f"{direction}:{lane}:warning:{reading}/{threshold}")
    return has_alarm, has_warn, ";".join(evidences)


def classify_port_record(
    *,
    oper_status: str | None = "up",
    is_unused: bool = False,
    evidence_valid: bool = True,
    effective_ber: object = "0",
    ber_applicable: bool = True,
    ber_threshold: Decimal | float | str = DEFAULT_BER_THRESHOLD,
    effective_error: object = "0",
    prev_effective_error: object = None,
    error_delta: CounterDeltaResult | None = None,
    counter_bits: int | None = None,
    verified_reset_in_window: bool = False,
    flap_count_24h: int | str | None = 0,
    signal_bad: bool = False,
    temp_high: bool = False,
    ufm_unhealthy: bool = False,
    native_optical_warning: bool = False,
    native_optical_alarm: bool = False,
    optical_channels: Sequence[Mapping[str, object]] | None = None,
    optical_evidence: str = "",
) -> PortClassification:
    """Classify one Link Monitor port across all 16 truth-table combinations (`04` §5.2)."""
    oper_norm = str(oper_status or "").strip().casefold()
    oper_confirmed_up = oper_norm in _ONLINE_OPER_TOKENS
    oper_confirmed_down = oper_norm in _CONFIRMED_DOWN_OPER_TOKENS

    reason_bits = 0
    dev_qual_bits = 0

    if not evidence_valid:
        dev_qual_bits |= DEV_QUAL_PARTIAL_COLLECTION

    if not is_unused:
        if not oper_confirmed_up:
            reason_bits |= REASON_DOWN
    else:
        if oper_confirmed_up:
            reason_bits |= REASON_UNPLANNED_UP
        elif not oper_confirmed_down or not evidence_valid:
            reason_bits |= REASON_UNPLANNED_UNKNOWN

    ber_res = parse_ber_value(
        effective_ber,
        oper_status=oper_status,
        ber_applicable=ber_applicable,
        ber_threshold=ber_threshold,
    )
    reason_bits |= ber_res.reason_bits
    dev_qual_bits |= ber_res.dev_qual_bits

    flap_int = _parse_exact_nonneg_int(flap_count_24h)
    if flap_int is not None and flap_int >= 2:
        reason_bits |= REASON_FLAP

    # Down ports do not double-report numeric low-RX SIGNAL_BAD, while independent HW/native flags always stack.
    if signal_bad and not oper_confirmed_down:
        reason_bits |= REASON_SIGNAL_BAD
    if temp_high:
        reason_bits |= REASON_TEMP_HIGH
    if ufm_unhealthy:
        reason_bits |= REASON_UFM_UNHEALTHY

    ch_alarm, ch_warn, ch_evidence = _extract_optical_channel_flags(optical_channels)
    if native_optical_alarm or ch_alarm:
        reason_bits |= REASON_NATIVE_OPTICAL_ALARM
    if native_optical_warning or ch_warn:
        reason_bits |= REASON_NATIVE_OPTICAL_WARNING
    eff_optical_ev = optical_evidence or ch_evidence

    eff_delta = (
        error_delta
        if error_delta is not None
        else compute_counter_delta(
            effective_error,
            prev_effective_error,
            counter_bits=counter_bits,
            verified_reset_in_window=verified_reset_in_window,
        )
    )
    reason_bits |= eff_delta.reason_bits

    cur_err_int = _parse_exact_nonneg_int(effective_error)
    err_is_nonzero = bool((cur_err_int is not None and cur_err_int > 0) or eff_delta.wrapped)

    # Static old cumulative error suppression ONLY when `Unused + confirmed down + evidence_valid`
    # AND zero window error growth / uncomparable delta / hardware / UFM / native optical flags!
    if err_is_nonzero:
        can_suppress_static_old_error = bool(
            evidence_valid
            and is_unused
            and oper_confirmed_down
            and (reason_bits == 0)
        )
        if not can_suppress_static_old_error:
            reason_bits |= REASON_ERR_NONZERO

    if reason_bits & PROBLEM_MASK:
        severity = SEVERITY_PROBLEM
        if is_unused and (reason_bits & REASON_UNPLANNED_UP):
            substate = "PROB_UNPLANNED_RED"
        elif is_unused and oper_confirmed_down:
            substate = "ATTN_UNUSED_HW"
        elif reason_bits & REASON_DOWN:
            substate = "PROB_DOWN"
        elif reason_bits & REASON_NATIVE_OPTICAL_ALARM:
            substate = "PROB_OPTICAL_NATIVE"
        else:
            substate = "PROB_METRIC"
    elif reason_bits & WARNING_MASK:
        severity = SEVERITY_WARNING
        if is_unused and (reason_bits & REASON_UNPLANNED_UP):
            substate = "WARN_UNPLANNED_UP"
        elif is_unused and (reason_bits & REASON_UNPLANNED_UNKNOWN):
            substate = "WARN_UNUSED_UNKNOWN"
        elif is_unused and oper_confirmed_down:
            substate = "ATTN_UNUSED_HW"
        elif reason_bits & REASON_INVALID_BER:
            substate = "WARN_INVALID_BER"
        elif reason_bits & REASON_BER_MISSING_ONLINE:
            substate = "WARN_MISSING_BER"
        elif eff_delta.state == DELTA_POSITIVE and eff_delta.wrapped:
            substate = "WARN_WRAP_DELTA"
        elif reason_bits & REASON_COUNTER_UNCOMPARABLE:
            substate = "WARN_UNCOMPARABLE"
        elif eff_delta.state == DELTA_VERIFIED_RESET:
            substate = "WARN_RESET_NONZERO"
        elif reason_bits & REASON_NATIVE_OPTICAL_WARNING:
            substate = "WARN_OPTICAL_NATIVE"
        else:
            substate = "WARN_METRIC"
    elif not evidence_valid:
        severity = SEVERITY_UNVERIFIED
        substate = "UNVERIFIED_EVIDENCE"
    else:
        severity = SEVERITY_GOOD
        substate = "GOOD_UNUSED_DOWN" if (is_unused and oper_confirmed_down) else "GOOD_UP"

    tones = project_cell_tones(reason_bits)
    t_bits = encode_tone_bits(reason_bits)
    return PortClassification(
        severity=severity,
        reason_bits=reason_bits,
        dev_qual_bits=dev_qual_bits,
        substate=substate,
        default_visible=(severity != SEVERITY_GOOD),
        removes_from_good=(severity != SEVERITY_GOOD),
        counts_as_unplanned_up=bool(reason_bits & REASON_UNPLANNED_UP),
        ber_state=ber_res.ber_state,
        ber_result=ber_res,
        error_delta=eff_delta,
        tone_bits=t_bits,
        cell_tones=MappingProxyType(tones),
        optical_evidence=eff_optical_ev,
    )


def is_sn2201_m_model(model_or_info: object) -> bool:
    """Return True when switch model / system_type matches DC-busbar `SN2201_M`."""
    if isinstance(model_or_info, Mapping):
        raw = str(model_or_info.get("model") or model_or_info.get("system_type") or "")
    else:
        raw = str(model_or_info or "")
    return "SN2201_M" in raw.strip().upper()


def _is_psu_only_reason(reason: str) -> bool:
    cleaned = reason.strip()
    if not cleaned:
        return True
    if cleaned.casefold() == "no data":
        return False
    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    return bool(parts) and all(_PSU_REASON_ITEM_RE.match(p) for p in parts)


def _component_has_fault(raw: object) -> bool:
    txt = str(raw or "").strip().casefold()
    if not txt or txt in {"-", "ok", "n/a", "na", "normal", "good"}:
        return False
    if any(bad in txt for bad in ("down", "fail", "fault", "crit", "alarm", "err", "bad", "leak", "high")):
        return True
    # e.g. "4/4" is healthy; "3/4 (1 down)" caught above
    m = re.match(r"^(\d+)/(\d+)$", txt)
    if m:
        return int(m.group(1)) < int(m.group(2))
    return False


def compute_effective_switch_health(
    raw_health: object,
    *,
    model: object = "",
    psu: object = "",
    fan: object = "",
    temp: object = "",
    leaking: object = "",
    system_health_reason: str = "",
) -> EffectiveHealthResult:
    """Step-0 normalization (`04` §5.3): normalize `SN2201_M` DC `PSU == '-'` before `P1..P7`."""
    if isinstance(raw_health, bool):
        return EffectiveHealthResult(
            effective_health_ok=raw_health,
            health_observed=True,
            sn2201_dc_psu_exempted=False,
        )
    txt = str(raw_health or "").strip()
    folded = txt.casefold()
    if not folded or folded in {"-", "unknown", "n/a", "na", "no data", "unverified", "missing", "never collected", "uncollected"}:
        return EffectiveHealthResult(
            effective_health_ok=False,
            health_observed=False,
            sn2201_dc_psu_exempted=False,
        )

    other_hw_fault = (
        _component_has_fault(fan)
        or _component_has_fault(temp)
        or _component_has_fault(leaking)
    )
    if folded == "ok":
        if other_hw_fault:
            return EffectiveHealthResult(
                effective_health_ok=False,
                health_observed=True,
                sn2201_dc_psu_exempted=False,
            )
        return EffectiveHealthResult(
            effective_health_ok=True,
            health_observed=True,
            sn2201_dc_psu_exempted=False,
        )

    psu_folded = str(psu or "").strip().casefold()
    if (
        is_sn2201_m_model(model)
        and psu_folded in _PSU_ABSENT_TOKENS
        and not other_hw_fault
        and _is_psu_only_reason(system_health_reason)
        and not any(tok in folded for tok in ("fan", "temp", "leak", "thermal", "asic", "disk", "mem"))
    ):
        return EffectiveHealthResult(
            effective_health_ok=True,
            health_observed=True,
            sn2201_dc_psu_exempted=True,
        )

    return EffectiveHealthResult(
        effective_health_ok=False,
        health_observed=True,
        sn2201_dc_psu_exempted=False,
    )


def rollup_device_health(
    *,
    hostname: str = "",
    disposition: str = "ok",
    dev_qual_bits: int = DEV_QUAL_OK,
    link_applicable: bool = True,
    online: bool = True,
    raw_health: object = "OK",
    model: object = "",
    psu: object = "",
    fan: object = "",
    temp: object = "",
    leaking: object = "",
    system_health_reason: str = "",
    upgrade_needed: bool = False,
    unhealthy_ports: int = 0,
    port_classifications: Sequence[PortClassification] | None = None,
    measured_ports: int | None = None,
    problem_ports: int | None = None,
    warning_ports: int | None = None,
    good_up_ports: int = 0,
    unused_down_ports: int = 0,
    has_historical_snapshot: bool = False,
    last_valid_at: str | None = None,
) -> DeviceRollup:
    """Compute unique Switch Status bucket (`P1..P7`) and separated `link_group_all_good` / `is_switch_all_good`."""
    if not isinstance(disposition, str) or disposition not in DISPOSITION_VALUES:
        raise ValueError(
            f"disposition must be one of {DISPOSITION_VALUES} (never empty string), got {disposition!r}"
        )

    qual = int(dev_qual_bits)
    if port_classifications is not None:
        m_ports = len(port_classifications)
        p_ports = sum(1 for p in port_classifications if p.severity == SEVERITY_PROBLEM)
        w_ports = sum(1 for p in port_classifications if p.severity == SEVERITY_WARNING)
        g_up = sum(1 for p in port_classifications if p.substate == "GOOD_UP")
        u_down = sum(1 for p in port_classifications if p.substate == "GOOD_UNUSED_DOWN")
        for p in port_classifications:
            qual |= p.dev_qual_bits
    else:
        m_ports = 0 if measured_ports is None else int(measured_ports)
        p_ports = 0 if problem_ports is None else int(problem_ports)
        w_ports = 0 if warning_ports is None else int(warning_ports)
        g_up = int(good_up_ports)
        u_down = int(unused_down_ports)

    if not link_applicable:
        m_ports = 0
        g_up = 0
        u_down = 0

    unhealthy_cnt = max(0, int(unhealthy_ports))

    # Step 0a: Normalize hardware health exceptions (`SN2201_M` DC `PSU == "-"`) FIRST.
    eff_health = compute_effective_switch_health(
        raw_health,
        model=model,
        psu=psu,
        fan=fan,
        temp=temp,
        leaking=leaking,
        system_health_reason=system_health_reason,
    )

    # Step 0b: Non-current / paused / not-due / unsupported historical snapshots go to P6 FIRST
    # so stale paused history never masquerades as current-round Good OR fresh current-round fault.
    if disposition in _PAUSED_OR_INACTIVE_DISPOSITIONS:
        hist_badge = (
            f"Paused / Not Due (Last valid: {last_valid_at or 'unknown'})"
            if has_historical_snapshot
            else "Not Yet Collected"
        )
        return DeviceRollup(
            hostname=hostname,
            disposition=disposition,
            dev_qual_bits=qual,
            verdict=SEVERITY_UNVERIFIED,
            priority_rule="P6",
            bucket="Not Yet Collected / Paused Historical Snapshot",
            quality_badges=tuple(format_dev_qual_badges(qual)),
            quality_codes=tuple(format_dev_qual_codes(qual)),
            effective_health_ok=eff_health.effective_health_ok,
            sn2201_dc_psu_exempted=eff_health.sn2201_dc_psu_exempted,
            link_applicable=bool(link_applicable),
            online=bool(online),
            upgrade_needed=bool(upgrade_needed),
            unhealthy_ports=unhealthy_cnt,
            measured_ports=m_ports,
            problem_ports=p_ports,
            warning_ports=w_ports,
            good_up_ports=g_up,
            unused_down_ports=u_down,
            link_group_all_good=False,
            all_measured_ports_good=False,
            is_switch_all_good=False,
            show_in_good=False,
            historical_badge=hist_badge,
        )

    # Active round (`disposition in {"ok", "due_but_missing"}`):
    # Strictly separate confirmed device offline (`disposition == "ok" and not online` -> P2 Problem)
    # from unconfirmed `MISSING` / never-collected (`disposition == "due_but_missing"` -> P1 Unverified).
    confirmed_offline = bool(disposition == "ok" and not online)
    has_observed_red_fault = bool(
        confirmed_offline
        or (eff_health.health_observed and not eff_health.effective_health_ok)
        or unhealthy_cnt > 0
        or p_ports > 0
    )

    # Link-applicable switch with 0 measured ports and no confirmed red fault is unverified zero-port.
    if link_applicable and m_ports == 0 and not has_observed_red_fault:
        qual |= DEV_QUAL_UNVERIFIED_ZERO_PORT

    # Link-domain quality bits (independent of Switch-only unobserved raw_health):
    link_qual = qual

    # Missing Health telemetry on an online `"ok"` switch cannot pass as `Good` (`P3`).
    if disposition == "ok" and online and not eff_health.health_observed:
        qual |= DEV_QUAL_PARTIAL_COLLECTION

    link_group_good = bool(
        link_applicable
        and link_qual == DEV_QUAL_OK
        and disposition == "ok"
        and m_ports > 0
        and p_ports == 0
        and w_ports == 0
    )

    switch_all_good = bool(
        qual == DEV_QUAL_OK
        and disposition == "ok"
        and (m_ports > 0 or not link_applicable)
        and online
        and eff_health.health_observed
        and eff_health.effective_health_ok
        and not upgrade_needed
        and unhealthy_cnt == 0
        and p_ports == 0
        and w_ports == 0
    )

    q_badges = tuple(format_dev_qual_badges(qual))
    q_codes = tuple(format_dev_qual_codes(qual))

    # P1..P7 ordered evaluation:
    # Confirmed Offline (`disposition == "ok" and not online`) or confirmed red fault alongside quality bits
    # (e.g. red port + UFM_INELIGIBLE, SN2201_M + real red port + PARTIAL, or Offline + PARTIAL) -> P2 Problem.
    if confirmed_offline or (has_observed_red_fault and qual != DEV_QUAL_OK):
        verdict = SEVERITY_PROBLEM
        p_rule = "P2"
        bucket = "Problem (Health / Port Fault)"
    elif disposition == "due_but_missing" or (qual & DEV_QUAL_UNVERIFIED_ZERO_PORT):
        verdict = SEVERITY_UNVERIFIED
        p_rule = "P1"
        bucket = "Unverified / Collection Missing"
    elif qual != DEV_QUAL_OK:
        verdict = SEVERITY_UNVERIFIED
        p_rule = "P3"
        bucket = "Incomplete / Unverified Telemetry"
    elif has_observed_red_fault:
        verdict = SEVERITY_PROBLEM
        p_rule = "P4"
        bucket = "Problem (Check Needed - Red)"
    elif upgrade_needed or w_ports > 0:
        verdict = SEVERITY_WARNING
        p_rule = "P5"
        bucket = "Warning (Upgrade / Link Warn)"
    else:
        verdict = SEVERITY_GOOD
        p_rule = "P7"
        bucket = "Good (OK)"

    return DeviceRollup(
        hostname=hostname,
        disposition=disposition,
        dev_qual_bits=qual,
        verdict=verdict,
        priority_rule=p_rule,
        bucket=bucket,
        quality_badges=q_badges,
        quality_codes=q_codes,
        effective_health_ok=eff_health.effective_health_ok,
        sn2201_dc_psu_exempted=eff_health.sn2201_dc_psu_exempted,
        link_applicable=bool(link_applicable),
        online=bool(online),
        upgrade_needed=bool(upgrade_needed),
        unhealthy_ports=unhealthy_cnt,
        measured_ports=m_ports,
        problem_ports=p_ports,
        warning_ports=w_ports,
        good_up_ports=g_up,
        unused_down_ports=u_down,
        link_group_all_good=link_group_good,
        all_measured_ports_good=link_group_good,
        is_switch_all_good=switch_all_good,
        show_in_good=switch_all_good,
        historical_badge=None,
    )


def summarize_fleet_rollup(device_rollups: Sequence[DeviceRollup]) -> dict[str, int]:
    """Summarize fleet-level port attention vs unverified devices vs good devices (`01` §3.1)."""
    planned = len(device_rollups)
    measured_devs = sum(
        1 for d in device_rollups if d.disposition == "ok" and (d.measured_ports > 0 or not d.link_applicable)
    )
    measured_ports = sum(d.measured_ports for d in device_rollups if d.link_applicable)
    prob_ports = sum(d.problem_ports for d in device_rollups)
    warn_ports = sum(d.warning_ports for d in device_rollups)
    port_attention = prob_ports + warn_ports
    unverified_devs = sum(1 for d in device_rollups if d.verdict == SEVERITY_UNVERIFIED)
    good_link_devs = sum(1 for d in device_rollups if d.link_group_all_good)
    good_switch_devs = sum(1 for d in device_rollups if d.is_switch_all_good)
    attention_switch_devs = sum(1 for d in device_rollups if d.verdict in (SEVERITY_PROBLEM, SEVERITY_WARNING))
    return {
        "planned_devices": planned,
        "measured_devices": measured_devs,
        "measured_ports": measured_ports,
        "problem_ports": prob_ports,
        "warning_ports": warn_ports,
        "port_attention": port_attention,
        "unverified_devices": unverified_devs,
        "attention_devices": attention_switch_devs,
        "good_link_devices": good_link_devs,
        "good_devices": good_switch_devs,
        "good": good_switch_devs,
    }


def build_link_attention_export_rows(
    device_entries: Sequence[tuple[DeviceRollup, Sequence[tuple[str, bool, PortClassification]]]],
) -> list[dict[str, str]]:
    """Build standard Link Monitor `Attention CSV` prefix rows separating `port_attention` and `device_unverified`."""
    rows: list[dict[str, str]] = []
    for dev, port_items in device_entries:
        for port_name, is_unused, p_cls in port_items:
            if p_cls.severity in (SEVERITY_PROBLEM, SEVERITY_WARNING):
                rows.append({
                    "Record_Type": "port_attention",
                    "Severity": SEVERITY_LABELS[p_cls.severity],
                    "Port_Plan": "Unused" if is_unused else "Planned",
                    "Attention_Reasons": ";".join(format_reason_codes(p_cls.reason_bits)),
                    "Optical_Evidence": p_cls.optical_evidence or "-",
                    "Hostname": dev.hostname,
                    "Interface": port_name,
                })
        if dev.dev_qual_bits != DEV_QUAL_OK or dev.disposition == "due_but_missing":
            qual_codes = format_dev_qual_codes(dev.dev_qual_bits)
            if not qual_codes and dev.disposition == "due_but_missing":
                qual_codes = ["DUE_BUT_MISSING"]
            rows.append({
                "Record_Type": "device_unverified",
                "Severity": "Unverified",
                "Port_Plan": "-",
                "Attention_Reasons": ";".join(qual_codes),
                "Optical_Evidence": "-",
                "Hostname": dev.hostname,
                "Interface": "-",
            })
    return rows


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV formula injection on untrusted strings starting with `= + - @ \\t \\r`."""
    if value is None:
        return ""
    text = str(value)
    if not text or text == "-":
        return text
    if text[0] in _FORMULA_TRIGGER_CHARS or text.startswith("\n"):
        return "'" + text
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in _FORMULA_TRIGGER_CHARS:
        return "'" + text
    return text


def serialize_safe_csv(
    rows: Iterable[Mapping[str, object] | Sequence[object]],
    headers: Sequence[str],
    *,
    include_bom: bool = True,
) -> str:
    """Serialize RFC-4180 UTF-8 CSV (with BOM) and formula-injection escaping (`R25-11`)."""
    header_list = [str(h) for h in headers]
    if not header_list:
        raise ValueError("headers must be non-empty")
    record_type_idx = header_list.index("Record_Type") if "Record_Type" in header_list else None

    buf = io.StringIO()
    if include_bom:
        buf.write("\ufeff")
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow([sanitize_csv_cell(h) for h in header_list])

    for raw_row in rows:
        if isinstance(raw_row, Mapping):
            ordered_vals = [raw_row.get(h, "") for h in header_list]
        elif isinstance(raw_row, (list, tuple)):
            if len(raw_row) != len(header_list):
                raise ValueError(
                    f"CSV row length {len(raw_row)} does not match headers length {len(header_list)}"
                )
            ordered_vals = list(raw_row)
        else:
            raise TypeError(f"unsupported CSV row type: {type(raw_row)!r}")

        if record_type_idx is not None:
            rt_val = str(ordered_vals[record_type_idx] or "").strip()
            if rt_val not in _ALLOWED_CSV_RECORD_TYPES:
                raise ValueError(
                    f"invalid Record_Type {rt_val!r}; expected one of {VALID_RECORD_TYPES}"
                )

        writer.writerow([sanitize_csv_cell(cell) for cell in ordered_vals])

    return buf.getvalue()
