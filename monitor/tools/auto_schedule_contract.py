"""Multi-frequency `Auto` scheduler, `v2` category-role validator, and worker busy inspector (`v3.1.25` `MK-25A` `R25-18/21`).

Pure Python standard library only.  Shared contract between:
- `monitor/switch-collection-control.cgi` & `monitor/switch-collection-worker.py` (`WT-25-1C`),
- `monitor/collector-cron.py` & `monitor/tools/collection_v2_emitter.py` (`WT-25-1A`),
- `tools/hotfix.py` (`WT-25-1G`).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import copy
import csv
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

DEVICE_INTERVAL_MIN_HOURS = 1
DEVICE_INTERVAL_MAX_HOURS = 24
DEVICE_INTERVAL_DEFAULT_HOURS = 1

LINK_INTERVAL_MIN_MINUTES = 20
LINK_INTERVAL_MAX_MINUTES = 360
LINK_INTERVAL_DEFAULT_MINUTES = 30

CONFIG_INTERVAL_MIN_HOURS = 1
CONFIG_INTERVAL_MAX_HOURS = 24
CONFIG_INTERVAL_DEFAULT_HOURS = 12

AUTO_CATEGORIES: tuple[str, ...] = ("device", "link", "config")
AUTO_STATUS_VALUES: tuple[str, ...] = ("Paused", "Scheduled", "Running")

CATEGORY_SPEC: dict[str, dict[str, object]] = {
    "device": {
        "unit": "hours",
        "min_interval": DEVICE_INTERVAL_MIN_HOURS,
        "max_interval": DEVICE_INTERVAL_MAX_HOURS,
        "default_interval": DEVICE_INTERVAL_DEFAULT_HOURS,
        "minutes_multiplier": 60,
    },
    "link": {
        "unit": "minutes",
        "min_interval": LINK_INTERVAL_MIN_MINUTES,
        "max_interval": LINK_INTERVAL_MAX_MINUTES,
        "default_interval": LINK_INTERVAL_DEFAULT_MINUTES,
        "minutes_multiplier": 1,
    },
    "config": {
        "unit": "hours",
        "min_interval": CONFIG_INTERVAL_MIN_HOURS,
        "max_interval": CONFIG_INTERVAL_MAX_HOURS,
        "default_interval": CONFIG_INTERVAL_DEFAULT_HOURS,
        "minutes_multiplier": 60,
    },
}

PLATFORM_PASSWORD_FIELDS: tuple[str, ...] = ("eth", "spx", "ib", "nvl")
PLATFORM_SLOT_MAP: dict[str, str] = {
    "eth": "eth",
    "eth_spx": "eth",
    "spx": "spx",
    "spx_leaf": "spx",
    "spx_spine": "spx",
    "ib": "ib",
    "nvl": "nvl",
}

MAX_PASSWORD_UTF8_BYTES = 256
MAX_CONTROL_POST_BODY_BYTES = 16_384
MAX_MEMORY_IPC_BYTES = 16_384

STARVATION_YIELD_THRESHOLD = 2

V2_ROLE_NAMES: tuple[str, ...] = ("info_archive", "link_archive", "link_csv")
V2_VALID_CATEGORIES: tuple[str, ...] = ("all", "device", "link", "ufm_slow")
V2_VALID_SLOTS: frozenset[str] = frozenset({
    "ethernet/air",
    "ethernet/prod",
    "spx/prod",
    "infiniband/prod",
    "nvlink/prod",
})

COLLECTION_TERMINAL_STATES: frozenset[str] = frozenset({
    "idle",
    "success",
    "partial",
    "failed",
    "skipped_cooldown",
    "stopped",
    "never",
    "ok",
})

_STRICT_POS_INT_RE = re.compile(r"^[0-9]+$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ScheduleValidationError(ValueError):
    """Raised on invalid `Auto` interval, category selection, password batch, or v2 role contract."""

    def __init__(self, message: str, *, category: str | None = None, code: str = "invalid_input") -> None:
        super().__init__(message)
        self.category = category
        self.code = code


@dataclass(frozen=True)
class WorkerBusyAndCredentialsState:
    busy: bool
    busy_reasons: tuple[str, ...]
    has_ram_passwords: bool
    ram_password_platforms: tuple[str, ...]
    corrupt_state: bool = False
    ufm_slow_running: bool = False

    @property
    def req_ids(self) -> tuple[str, ...]:
        return self.busy_reasons

    @property
    def configured_password_platforms(self) -> tuple[str, ...]:
        return self.ram_password_platforms

    def to_dict(self) -> dict[str, object]:
        return {
            "busy": self.busy,
            "busy_reasons": list(self.busy_reasons),
            "req_ids": list(self.busy_reasons),
            "has_ram_passwords": self.has_ram_passwords,
            "ram_password_platforms": list(self.ram_password_platforms),
            "configured_password_platforms": list(self.ram_password_platforms),
            "corrupt_state": self.corrupt_state,
            "ufm_slow_running": self.ufm_slow_running,
        }

    def keys(self) -> tuple[str, ...]:
        return tuple(self.to_dict().keys())

    def get(self, key: str, default: object = None) -> object:
        return self.to_dict().get(key, default)

    def __contains__(self, key: object) -> bool:
        return key in self.to_dict()

    def __iter__(self):
        return iter(self.to_dict())

    def __getitem__(self, key: str) -> object:
        return self.to_dict()[key]


def resolve_platform_password_slot(device_type: str) -> str:
    """Map switch `type` (`eth`, `eth_spx`, `spx`, `ib`, `nvl`) to canonical password slot (`eth|ib|nvl`)."""
    cleaned = str(device_type or "").strip().casefold()
    slot = PLATFORM_SLOT_MAP.get(cleaned)
    if slot is None:
        raise ScheduleValidationError(f"unsupported switch platform for password slot: {device_type!r}")
    return slot


def validate_category_interval(category: str, raw_value: object) -> int:
    """Strictly validate positive integer interval for `device` (1..24h), `link` (20..360m), or `config` (1..24h)."""
    cat = str(category or "").strip().casefold()
    if cat not in CATEGORY_SPEC:
        raise ScheduleValidationError(f"unknown category {category!r}", category=cat, code="unknown_category")
    spec = CATEGORY_SPEC[cat]
    lo = int(spec["min_interval"])  # type: ignore[arg-type]
    hi = int(spec["max_interval"])  # type: ignore[arg-type]

    if raw_value is None or isinstance(raw_value, (bool, float)):
        raise ScheduleValidationError(
            f"{cat} interval must be a positive integer in [{lo}, {hi}], got {raw_value!r}",
            category=cat,
            code="non_integer_interval",
        )
    if isinstance(raw_value, int):
        val = raw_value
    elif isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not _STRICT_POS_INT_RE.fullmatch(stripped):
            raise ScheduleValidationError(
                f"{cat} interval must be digits-only positive integer in [{lo}, {hi}], got {raw_value!r}",
                category=cat,
                code="non_integer_interval",
            )
        val = int(stripped, 10)
    else:
        raise ScheduleValidationError(
            f"unsupported {cat} interval type {type(raw_value).__name__}",
            category=cat,
            code="non_integer_interval",
        )

    if not (lo <= val <= hi):
        raise ScheduleValidationError(
            f"{cat} interval {val} out of allowed range [{lo}, {hi}]",
            category=cat,
            code="interval_out_of_range",
        )
    return val


def validate_apply_selection(
    selected_categories: Iterable[str],
    intervals_by_category: Mapping[str, object],
) -> dict[str, int]:
    """Validate non-empty `Apply` selection atomically; unselected draft rows are ignored."""
    ordered_selected: list[str] = []
    for raw_cat in selected_categories:
        cat = str(raw_cat or "").strip().casefold()
        if cat not in CATEGORY_SPEC:
            raise ScheduleValidationError(f"unknown category {raw_cat!r}", category=cat, code="unknown_category")
        if cat not in ordered_selected:
            ordered_selected.append(cat)
    if not ordered_selected:
        raise ScheduleValidationError(
            "at least one category must be selected for Apply",
            code="empty_selection",
        )

    validated: dict[str, int] = {}
    for cat in ordered_selected:
        if cat not in intervals_by_category:
            raise ScheduleValidationError(
                f"missing interval value for selected category {cat!r}",
                category=cat,
                code="missing_interval",
            )
        validated[cat] = validate_category_interval(cat, intervals_by_category[cat])
    return validated


def validate_stop_selection(selected_categories: Iterable[str]) -> tuple[str, ...]:
    """Validate non-empty `Stop` selection (draft interval inputs are completely ignored)."""
    ordered_selected: list[str] = []
    for raw_cat in selected_categories:
        cat = str(raw_cat or "").strip().casefold()
        if cat not in CATEGORY_SPEC:
            raise ScheduleValidationError(f"unknown category {raw_cat!r}", category=cat, code="unknown_category")
        if cat not in ordered_selected:
            ordered_selected.append(cat)
    if not ordered_selected:
        raise ScheduleValidationError(
            "at least one category must be selected for Stop",
            code="empty_selection",
        )
    return tuple(ordered_selected)


def validate_password_batch(
    passwords_by_platform: Mapping[str, object] | None,
    *,
    body_bytes_len: int = 0,
    ipc_bytes_len: int = 0,
) -> dict[str, str | None]:
    """Atomically validate `(eth, ib, nvl)` password inputs (`<= 256 B` UTF-8, request/IPC `<= 16 KiB`)."""
    if body_bytes_len > MAX_CONTROL_POST_BODY_BYTES:
        raise ScheduleValidationError(
            f"POST body length {body_bytes_len} exceeds {MAX_CONTROL_POST_BODY_BYTES} bytes",
            code="payload_too_large",
        )
    if ipc_bytes_len > MAX_MEMORY_IPC_BYTES:
        raise ScheduleValidationError(
            f"IPC message length {ipc_bytes_len} exceeds {MAX_MEMORY_IPC_BYTES} bytes",
            code="ipc_payload_too_large",
        )
    normalized: dict[str, str | None] = {p: None for p in PLATFORM_PASSWORD_FIELDS}
    if not passwords_by_platform:
        return normalized

    for raw_key, raw_val in passwords_by_platform.items():
        key = str(raw_key or "").strip().casefold().removesuffix("_password")
        if key not in PLATFORM_PASSWORD_FIELDS:
            raise ScheduleValidationError(f"unknown password platform {raw_key!r}", code="unknown_platform")
        if raw_val is None or raw_val == "":
            normalized[key] = None
            continue
        if not isinstance(raw_val, str):
            raise ScheduleValidationError(f"{key} password must be string", code="invalid_password_type")
        if any(ch in raw_val for ch in ("\x00", "\r", "\n")):
            raise ScheduleValidationError(
                f"{key} password contains forbidden control character",
                code="invalid_password_chars",
            )
        encoded_len = len(raw_val.encode("utf-8", errors="strict"))
        if encoded_len > MAX_PASSWORD_UTF8_BYTES:
            raise ScheduleValidationError(
                f"{key} password UTF-8 length {encoded_len} exceeds {MAX_PASSWORD_UTF8_BYTES} bytes",
                code="password_too_long",
            )
        normalized[key] = raw_val
    return normalized


def _interval_seconds(category: str, interval_val: int) -> float:
    mult = int(CATEGORY_SPEC[category]["minutes_multiplier"])  # type: ignore[arg-type]
    return float(interval_val * mult * 60)


def _interval_minutes(category: str, interval_val: int) -> int:
    mult = int(CATEGORY_SPEC[category]["minutes_multiplier"])  # type: ignore[arg-type]
    return int(interval_val * mult)


def create_initial_schedule_state(
    *,
    project: str,
    scope: str = "prod",
    activation_epoch: int = 1,
    schedule_version: int = 1,
    has_ufm_targets: bool = True,
) -> dict[str, object]:
    """Create a fresh `Paused` 3-category `Auto` schedule state."""
    categories: dict[str, dict[str, object]] = {}
    for cat in AUTO_CATEGORIES:
        spec = CATEGORY_SPEC[cat]
        row: dict[str, object] = {
            "category": cat,
            "unit": spec["unit"],
            "min_interval": spec["min_interval"],
            "max_interval": spec["max_interval"],
            "saved_interval": spec["default_interval"],
            "enabled": False,
            "status": "Paused",
            "in_flight_run_id": None,
            "last_actual_started_mono": None,
            "last_actual_started_epoch": None,
            "next_due_mono": None,
            "next_due_epoch": None,
            "scheduled_at_epoch": None,
            "enqueue_seq": 0,
            "pending_merged": False,
            "actual_yield_count": 0,
            "starvation_promoted": False,
        }
        if cat == "link":
            row["ufm_slow"] = {
                "status": "idle" if has_ufm_targets else "not_applicable",
                "pending": False,
                "pending_bound_link_seq": None,
                "attempt_seq": 0,
                "published_seq": 0,
                "bound_link_seq": 0,
            }
        elif cat == "config":
            row["credentials"] = {
                p: {
                    "has_password": False,
                    "credential_version": 0,
                    "auth_halted": False,
                    "halt_reason": None,
                }
                for p in PLATFORM_PASSWORD_FIELDS
            }
        categories[cat] = row

    return {
        "schema_version": 1,
        "project": project,
        "scope": scope,
        "activation_epoch": int(activation_epoch),
        "schedule_version": int(schedule_version),
        "next_enqueue_seq": 1,
        "migration_notices": [],
        "categories": categories,
        "manual": {
            "collect": {"state": "idle", "reused_categories": [], "queued_categories": []},
            "yaml_backup": {"state": "idle"},
        },
    }


def _verify_expected_schedule_version(
    state: Mapping[str, object],
    expected_schedule_version: int | None,
) -> int:
    cur_ver = state.get("schedule_version", 1)
    if isinstance(cur_ver, bool) or not isinstance(cur_ver, int) or cur_ver < 0:
        raise ScheduleValidationError(
            f"corrupt state schedule_version: {cur_ver!r}",
            code="corrupt_schedule_version",
        )
    if expected_schedule_version is not None:
        if isinstance(expected_schedule_version, bool) or not isinstance(expected_schedule_version, int) or expected_schedule_version < 0:
            raise ScheduleValidationError(
                f"expected_schedule_version must be a non-negative integer, got {expected_schedule_version!r}",
                code="invalid_schedule_version",
            )
        if expected_schedule_version != cur_ver:
            raise ScheduleValidationError(
                f"schedule_version CAS mismatch: expected {expected_schedule_version}, current {cur_ver}",
                code="schedule_version_conflict",
            )
    return cur_ver


def apply_schedule_selection(
    state: Mapping[str, object],
    *,
    selected_categories: Iterable[str],
    intervals_by_category: Mapping[str, object],
    now_mono: float,
    now_epoch: float,
    expected_schedule_version: int | None = None,
) -> dict[str, object]:
    """Pure transition for `Apply`: handles unstarted-first-run order preservation & shorten->lengthen clearing."""
    cur_ver = _verify_expected_schedule_version(state, expected_schedule_version)
    validated = validate_apply_selection(selected_categories, intervals_by_category)
    nxt = copy.deepcopy(dict(state))
    cats: dict[str, dict[str, object]] = nxt["categories"]  # type: ignore[assignment]
    enq = int(nxt.get("next_enqueue_seq", 1))  # type: ignore[arg-type]

    for cat, new_interval in validated.items():
        row = cats[cat]
        was_enabled = bool(row.get("enabled"))
        in_flight = row.get("in_flight_run_id") is not None
        last_started_mono = row.get("last_actual_started_mono")
        last_started_epoch = row.get("last_actual_started_epoch")
        dur_s = _interval_seconds(cat, new_interval)

        row["saved_interval"] = new_interval
        row["enabled"] = True

        if in_flight:
            # In-flight run continues uninterrupted (never spawns a second concurrent run!);
            # recompute next_due from current run's start and clear pending_merged if lengthened past now!
            row["status"] = "Running"
            base_mono = float(last_started_mono) if last_started_mono is not None else float(now_mono)
            base_epoch = float(last_started_epoch) if last_started_epoch is not None else float(now_epoch)
            new_due_mono = base_mono + dur_s
            new_due_epoch = base_epoch + dur_s
            row["next_due_mono"] = new_due_mono
            row["next_due_epoch"] = new_due_epoch
            row["pending_merged"] = bool(new_due_mono <= now_mono)
        elif was_enabled and row.get("status") == "Scheduled" and last_started_mono is None:
            # Unstarted first queued run: preserve immediate `next_due` AND original `enqueue_seq` queue order!
            pass
        elif was_enabled and last_started_mono is not None and last_started_epoch is not None:
            # Scheduled after at least one completed run: recompute from `last_actual_started_at + new_interval`
            row["status"] = "Scheduled"
            new_due_mono = float(last_started_mono) + dur_s
            new_due_epoch = float(last_started_epoch) + dur_s
            row["next_due_mono"] = new_due_mono
            row["next_due_epoch"] = new_due_epoch
            row["pending_merged"] = False
            if int(row.get("enqueue_seq") or 0) == 0:
                row["enqueue_seq"] = enq
                enq += 1
        else:
            # First Apply or resuming from Paused (with no in-flight run): immediately eligible!
            row["status"] = "Scheduled"
            row["next_due_mono"] = float(now_mono)
            row["next_due_epoch"] = float(now_epoch)
            row["scheduled_at_epoch"] = float(now_epoch)
            row["pending_merged"] = False
            row["enqueue_seq"] = enq
            enq += 1

    nxt["next_enqueue_seq"] = enq
    nxt["schedule_version"] = cur_ver + 1
    return nxt


def stop_schedule_selection(
    state: Mapping[str, object],
    *,
    selected_categories: Iterable[str],
    expected_schedule_version: int | None = None,
) -> dict[str, object]:
    """Pure transition for `Stop`: ignores drafts, preserves in-flight run, and clears queued `ufm_slow` in both branches."""
    cur_ver = _verify_expected_schedule_version(state, expected_schedule_version)
    selected = validate_stop_selection(selected_categories)
    nxt = copy.deepcopy(dict(state))
    cats: dict[str, dict[str, object]] = nxt["categories"]  # type: ignore[assignment]

    for cat in selected:
        row = cats[cat]
        row["enabled"] = False
        row["pending_merged"] = False
        row["actual_yield_count"] = 0
        row["starvation_promoted"] = False
        if row.get("in_flight_run_id") is not None:
            # In-flight branch: stays Running until current round finishes, then transitions to Paused.
            row["status"] = "Running"
        else:
            # Idle Scheduled/Paused branch: immediately Paused.
            row["status"] = "Paused"
            row["next_due_mono"] = None
            row["next_due_epoch"] = None

        if cat == "link":
            # Dual-branch `ufm_slow` queue purge: clear pending queued slow run in BOTH idle & Running branches!
            ufm_slow = row.get("ufm_slow")
            if isinstance(ufm_slow, dict):
                ufm_slow["pending"] = False
                ufm_slow["pending_bound_link_seq"] = None

    nxt["schedule_version"] = cur_ver + 1
    return nxt


def select_next_due_category(
    state: dict[str, object],
    *,
    now_mono: float,
    resource_busy: bool = False,
    has_ufm_targets: bool = True,
) -> str | None:
    """Select next eligible category to dispatch, enforcing 2-yield starvation promotion & dual-promoted retention."""
    _ = has_ufm_targets
    if resource_busy:
        # Busy/idle polling ticks NEVER increment actual_yield_count!
        return None

    cats: dict[str, dict[str, object]] = state["categories"]  # type: ignore[assignment]
    eligible: list[dict[str, object]] = []
    for cat in AUTO_CATEGORIES:
        row = cats[cat]
        if not row.get("enabled") or row.get("status") != "Scheduled" or row.get("in_flight_run_id") is not None:
            continue
        due_mono = row.get("next_due_mono")
        if row.get("pending_merged") or (due_mono is not None and float(due_mono) <= float(now_mono)):
            eligible.append(row)

    if not eligible:
        return None

    promoted = [
        r for r in eligible
        if bool(r.get("starvation_promoted")) or int(r.get("actual_yield_count", 0)) >= STARVATION_YIELD_THRESHOLD
    ]
    if promoted:
        promoted.sort(
            key=lambda r: (
                float(r["next_due_mono"]) if r.get("next_due_mono") is not None else 0.0,
                _interval_minutes(str(r["category"]), int(r["saved_interval"])),  # type: ignore[arg-type]
                int(r.get("enqueue_seq", 0)),
            )
        )
        winner = promoted[0]
        # Note: Runner-up promoted tasks keep `actual_yield_count >= 2` and `starvation_promoted = True`!
        return str(winner["category"])

    eligible.sort(
        key=lambda r: (
            _interval_minutes(str(r["category"]), int(r["saved_interval"])),  # type: ignore[arg-type]
            float(r["next_due_mono"]) if r.get("next_due_mono") is not None else 0.0,
            int(r.get("enqueue_seq", 0)),
        )
    )
    winner = eligible[0]
    winner_mins = _interval_minutes(str(winner["category"]), int(winner["saved_interval"]))  # type: ignore[arg-type]

    # Only count real yields when a contending longer-interval due task is preempted by a shorter-interval task:
    for other in eligible[1:]:
        other_mins = _interval_minutes(str(other["category"]), int(other["saved_interval"]))  # type: ignore[arg-type]
        if other_mins > winner_mins:
            yc = int(other.get("actual_yield_count", 0)) + 1
            other["actual_yield_count"] = yc
            if yc >= STARVATION_YIELD_THRESHOLD:
                other["starvation_promoted"] = True

    return str(winner["category"])


def start_category_run(
    state: Mapping[str, object],
    category: str,
    *,
    run_id: str,
    now_mono: float,
    now_epoch: float,
    link_seq: int | None = None,
    has_ufm_targets: bool = True,
) -> dict[str, object]:
    """Mark `category` as `Running`, reset ONLY winner's yield count, and bind `ufm_slow` for `Link`."""
    nxt = copy.deepcopy(dict(state))
    cats: dict[str, dict[str, object]] = nxt["categories"]  # type: ignore[assignment]
    row = cats[category]
    dur_s = _interval_seconds(category, int(row["saved_interval"]))  # type: ignore[arg-type]

    row["status"] = "Running"
    row["in_flight_run_id"] = run_id
    row["last_actual_started_mono"] = float(now_mono)
    row["last_actual_started_epoch"] = float(now_epoch)
    row["last_start_is_auto"] = True
    row["pending_merged"] = False
    row["actual_yield_count"] = 0
    row["starvation_promoted"] = False
    if row.get("enabled"):
        row["next_due_mono"] = float(now_mono) + dur_s
        row["next_due_epoch"] = float(now_epoch) + dur_s

    if category == "link" and link_seq is not None:
        ufm_slow = row.get("ufm_slow")
        if isinstance(ufm_slow, dict):
            if not has_ufm_targets:
                ufm_slow["status"] = "not_applicable"
                ufm_slow["pending"] = False
                ufm_slow["pending_bound_link_seq"] = None
            elif ufm_slow.get("status") == "running":
                # Single-flight merge: at most 1 running + 1 pending marker bound to new link_seq
                ufm_slow["pending"] = True
                ufm_slow["pending_bound_link_seq"] = int(link_seq)
            else:
                ufm_slow["status"] = "running"
                ufm_slow["attempt_seq"] = int(ufm_slow.get("attempt_seq", 0)) + 1
                ufm_slow["bound_link_seq"] = int(link_seq)
                ufm_slow["pending"] = False
                ufm_slow["pending_bound_link_seq"] = None

    return nxt


def select_next_dispatch(
    state: Mapping[str, object],
    *,
    now_mono: float,
    now_epoch: float,
    run_id: str | None = None,
    link_seq: int | None = None,
    resource_busy: bool = False,
    has_ufm_targets: bool = True,
) -> tuple[str | None, dict[str, object]]:
    """Select next eligible category and start its run (`ufm_slow` stays `not_applicable` when `has_ufm_targets=False`)."""
    working = copy.deepcopy(dict(state))
    winner = select_next_due_category(
        working,
        now_mono=now_mono,
        resource_busy=resource_busy,
        has_ufm_targets=has_ufm_targets,
    )
    if winner is None:
        if not has_ufm_targets:
            link_row = (working.get("categories") or {}).get("link")  # type: ignore[union-attr]
            if isinstance(link_row, dict) and isinstance(link_row.get("ufm_slow"), dict):
                if link_row["ufm_slow"].get("status") != "running":
                    link_row["ufm_slow"]["status"] = "not_applicable"
                    link_row["ufm_slow"]["pending"] = False
                    link_row["ufm_slow"]["pending_bound_link_seq"] = None
        return None, working
    eff_run_id = run_id or f"auto-{winner}-{int(now_epoch)}"
    eff_link_seq: int | None = None
    if winner == "link":
        if link_seq is not None:
            eff_link_seq = int(link_seq)
        else:
            prev_ufm = (((working.get("categories") or {}).get("link") or {}).get("ufm_slow") or {})  # type: ignore[union-attr]
            eff_link_seq = max(
                int(prev_ufm.get("bound_link_seq") or 0),
                int(prev_ufm.get("pending_bound_link_seq") or 0),
            ) + 1
    started = start_category_run(
        working,
        winner,
        run_id=eff_run_id,
        now_mono=now_mono,
        now_epoch=now_epoch,
        link_seq=eff_link_seq,
        has_ufm_targets=has_ufm_targets,
    )
    return winner, started


def complete_category_run(
    state: Mapping[str, object],
    category: str,
    *,
    now_mono: float,
    now_epoch: float,
) -> dict[str, object]:
    """Complete `category` run: transition to `Scheduled` if still enabled, or `Paused` if stopped mid-run."""
    nxt = copy.deepcopy(dict(state))
    cats: dict[str, dict[str, object]] = nxt["categories"]  # type: ignore[assignment]
    row = cats[category]
    enq = int(nxt.get("next_enqueue_seq", 1))  # type: ignore[arg-type]

    row["in_flight_run_id"] = None
    if row.get("enabled"):
        row["status"] = "Scheduled"
        if row.get("pending_merged"):
            row["next_due_mono"] = float(now_mono)
            row["next_due_epoch"] = float(now_epoch)
            row["pending_merged"] = False
        elif row.get("next_due_mono") is None:
            dur_s = _interval_seconds(category, int(row["saved_interval"]))  # type: ignore[arg-type]
            base_m = float(row["last_actual_started_mono"]) if row.get("last_actual_started_mono") is not None else float(now_mono)
            base_e = float(row["last_actual_started_epoch"]) if row.get("last_actual_started_epoch") is not None else float(now_epoch)
            row["next_due_mono"] = base_m + dur_s
            row["next_due_epoch"] = base_e + dur_s
        row["enqueue_seq"] = enq
        nxt["next_enqueue_seq"] = enq + 1
    else:
        row["status"] = "Paused"
        row["next_due_mono"] = None
        row["next_due_epoch"] = None
        row["pending_merged"] = False

    return nxt


def manual_conflicts(state: Mapping[str, object], categories: Sequence[str]) -> list[str]:
    """A stopped Auto run retains ownership until it finishes."""
    cats: Mapping[str, Mapping[str, object]] = state["categories"]  # type: ignore[assignment]
    return [
        k for k in categories if cats[k].get("enabled")
        or cats[k].get("in_flight_run_id")
        or cats[k].get("status") in {"Running", "Scheduled"}
    ]


def plan_manual_collect_now(state: Mapping[str, object]) -> dict[str, object]:
    """Collect Now always covers both Device and Link, or neither."""
    blocked = manual_conflicts(state, ("device", "link"))
    if blocked:
        return {"state": "blocked", "blocking_categories": blocked,
                "reused_categories": [], "queued_categories": []}
    manual_col = ((state.get("manual") or {}).get("collect") or {}) if isinstance(state.get("manual"), Mapping) else {}
    if manual_col.get("state") in {"running", "started", "attached_in_progress"}:
        return {"state": "attached_in_progress", "reused_categories": ["device", "link"],
                "queued_categories": []}
    return {"state": "started", "reused_categories": [], "queued_categories": ["all"]}


def serialize_schedule_for_disk(state: Mapping[str, object]) -> dict[str, object]:
    """Persist ONLY UTC epochs and non-secret metadata to `schedule.json` (never monotonic clock or RAM passwords!)."""
    doc = copy.deepcopy(dict(state))
    cats: dict[str, dict[str, object]] = doc.get("categories", {})  # type: ignore[assignment]
    for cat in AUTO_CATEGORIES:
        row = cats.get(cat)
        if not isinstance(row, dict):
            continue
        row.pop("last_actual_started_mono", None)
        row.pop("next_due_mono", None)
        if cat == "config" and isinstance(row.get("credentials"), dict):
            for p in PLATFORM_PASSWORD_FIELDS:
                p_doc = row["credentials"].setdefault(p, {"credential_version": 0})  # type: ignore[union-attr]
                if isinstance(p_doc, dict):
                    p_doc.pop("password", None)
                    p_doc["has_password"] = False
    return doc


def recover_schedule_after_restart(
    persisted_doc: Mapping[str, object],
    *,
    now_mono: float,
    now_epoch: float,
    has_ufm_targets: bool | None = None,
) -> dict[str, object]:
    """Recover UTC-persisted schedule onto fresh process monotonic clock without catching up missed downtime runs."""
    recovered = copy.deepcopy(dict(persisted_doc))
    # Process-local manual jobs cannot survive a worker restart.
    recovered["manual"] = {
        "collect": {"state": "idle", "reused_categories": [], "queued_categories": []},
        "yaml_backup": {"state": "idle"},
    }
    cats: dict[str, dict[str, object]] = recovered.get("categories", {})  # type: ignore[assignment]
    enq = int(recovered.get("next_enqueue_seq", 1))  # type: ignore[arg-type]

    for cat in AUTO_CATEGORIES:
        row = cats.get(cat)
        if not isinstance(row, dict):
            continue
        row["in_flight_run_id"] = None
        row["pending_merged"] = False
        row["last_actual_started_mono"] = None
        # v3.1.26 mixed manual and Auto starts. Keep next_due_epoch intact.
        if row.get("last_start_is_auto") is not True:
            row["last_actual_started_epoch"] = None
        if cat == "link" and isinstance(row.get("ufm_slow"), dict):
            if has_ufm_targets is False or (
                has_ufm_targets is None and row["ufm_slow"].get("status") == "not_applicable"
            ):
                row["ufm_slow"]["status"] = "not_applicable"
            else:
                row["ufm_slow"]["status"] = "idle"
            row["ufm_slow"]["pending"] = False
            row["ufm_slow"]["pending_bound_link_seq"] = None
        if cat == "config" and isinstance(row.get("credentials"), dict):
            for p in PLATFORM_PASSWORD_FIELDS:
                p_doc = row["credentials"].setdefault(p, {"credential_version": 0})
                if isinstance(p_doc, dict):
                    p_doc["has_password"] = False
                    p_doc["auth_halted"] = False
                    p_doc["halt_reason"] = None

        if row.get("enabled"):
            row["status"] = "Scheduled"
            due_epoch = row.get("next_due_epoch")
            if isinstance(due_epoch, (int, float)) and float(due_epoch) > float(now_epoch):
                remaining = float(due_epoch) - float(now_epoch)
                row["next_due_mono"] = float(now_mono) + remaining
                row["missed_downtime_cycles_skipped"] = False
            else:
                # Never catch up missed historical cycles: schedule at most 1 next run at `now`.
                row["next_due_epoch"] = float(now_epoch)
                row["next_due_mono"] = float(now_mono)
                row["missed_downtime_cycles_skipped"] = True
            if int(row.get("enqueue_seq") or 0) == 0:
                row["enqueue_seq"] = enq
                enq += 1
        else:
            row["status"] = "Paused"
            row["next_due_epoch"] = None
            row["next_due_mono"] = None

    recovered["next_enqueue_seq"] = enq
    return recovered


def _extract_legacy_minutes(legacy_doc: Mapping[str, object] | None) -> tuple[bool, int | None]:
    if not isinstance(legacy_doc, Mapping):
        return False, None
    enabled = legacy_doc.get("enabled") is True
    raw_mins = legacy_doc.get("interval_minutes")
    if raw_mins is None and legacy_doc.get("interval_seconds") is not None:
        sec = legacy_doc.get("interval_seconds")
        if isinstance(sec, int) and not isinstance(sec, bool) and sec > 0 and sec % 60 == 0:
            raw_mins = sec // 60
    if isinstance(raw_mins, bool) or not isinstance(raw_mins, int):
        return enabled, None
    return enabled, raw_mins


def migrate_legacy_continuous_config(
    legacy_collection: Mapping[str, object] | None = None,
    legacy_backup: Mapping[str, object] | None = None,
    *,
    project: str = "default",
    scope: str = "prod",
    activation_epoch: int = 1,
    now_epoch: float = 0.0,
) -> dict[str, object]:
    """Losslessly migrate legacy minute-based continuous collection/backup state (`02` §8 & `04` §3.2(3))."""
    state = create_initial_schedule_state(
        project=project,
        scope=scope,
        activation_epoch=activation_epoch,
    )
    cats: dict[str, dict[str, object]] = state["categories"]  # type: ignore[assignment]
    notices: list[dict[str, object]] = []

    col_enabled, col_mins = _extract_legacy_minutes(legacy_collection)
    if col_enabled:
        if (
            col_mins is not None
            and col_mins % 60 == 0
            and DEVICE_INTERVAL_MIN_HOURS <= (col_mins // 60) <= DEVICE_INTERVAL_MAX_HOURS
            and LINK_INTERVAL_MIN_MINUTES <= col_mins <= LINK_INTERVAL_MAX_MINUTES
        ):
            cats["device"]["saved_interval"] = col_mins // 60
            cats["device"]["enabled"] = True
            cats["device"]["status"] = "Scheduled"
            cats["device"]["next_due_epoch"] = float(now_epoch)
            cats["device"]["enqueue_seq"] = 1

            cats["link"]["saved_interval"] = col_mins
            cats["link"]["enabled"] = True
            cats["link"]["status"] = "Scheduled"
            cats["link"]["next_due_epoch"] = float(now_epoch)
            cats["link"]["enqueue_seq"] = 2
            state["next_enqueue_seq"] = 3
        else:
            # Non-whole-hour (e.g. 10, 30, 90) or out-of-bounds: keep BOTH Device and Link Paused!
            if col_mins is not None and LINK_INTERVAL_MIN_MINUTES <= col_mins <= LINK_INTERVAL_MAX_MINUTES:
                cats["link"]["saved_interval"] = col_mins
            reason_code = (
                "interval_out_of_range"
                if (col_mins is None or col_mins < LINK_INTERVAL_MIN_MINUTES or col_mins > LINK_INTERVAL_MAX_MINUTES)
                else "non_whole_hour_interval"
            )
            notices.append({
                "source": "continuous_collection",
                "legacy_interval_minutes": col_mins,
                "reason": reason_code,
                "message": (
                    f"Legacy auto-collection interval ({col_mins} min) cannot be losslessly mapped to whole-hour "
                    f"Device [1..24h] and Link [20..360m]; kept Paused for administrator confirmation."
                ),
            })

    bak_enabled, bak_mins = _extract_legacy_minutes(legacy_backup)
    if bak_enabled:
        if (
            bak_mins is not None
            and bak_mins % 60 == 0
            and CONFIG_INTERVAL_MIN_HOURS <= (bak_mins // 60) <= CONFIG_INTERVAL_MAX_HOURS
        ):
            enq = int(state["next_enqueue_seq"])  # type: ignore[arg-type]
            cats["config"]["saved_interval"] = bak_mins // 60
            cats["config"]["enabled"] = True
            cats["config"]["status"] = "Scheduled"
            cats["config"]["next_due_epoch"] = float(now_epoch)
            cats["config"]["enqueue_seq"] = enq
            state["next_enqueue_seq"] = enq + 1
        else:
            reason_code = (
                "interval_out_of_range"
                if (bak_mins is None or bak_mins < 60 or bak_mins > CONFIG_INTERVAL_MAX_HOURS * 60)
                else "non_whole_hour_interval"
            )
            notices.append({
                "source": "continuous_backup",
                "legacy_interval_minutes": bak_mins,
                "reason": reason_code,
                "message": (
                    f"Legacy auto-backup interval ({bak_mins} min) cannot be losslessly mapped to whole-hour "
                    f"Config [1..24h]; kept Paused for administrator confirmation."
                ),
            })

    state["migration_notices"] = notices
    state["legacy_snapshot"] = {
        "collection": copy.deepcopy(dict(legacy_collection)) if isinstance(legacy_collection, Mapping) else None,
        "backup": copy.deepcopy(dict(legacy_backup)) if isinstance(legacy_backup, Mapping) else None,
    }
    return state


def _verify_non_empty_tar_gz(path: Path) -> None:
    try:
        with tarfile.open(path, mode="r:gz") as tf:
            members = tf.getmembers()
            has_real_payload = any(m.isfile() and m.size > 0 for m in members)
            if not has_real_payload:
                raise ScheduleValidationError(
                    f"archive {path.name} is an empty tar or contains zero non-empty files",
                    code="empty_tar_archive",
                )
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ScheduleValidationError(
            f"invalid or corrupt .tar.gz archive {path.name}: {exc}",
            code="corrupt_tar_archive",
        ) from exc


def _verify_non_empty_csv_header(path: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8-sig", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScheduleValidationError(f"invalid UTF-8 CSV {path.name}: {exc}", code="corrupt_csv") from exc
    if not text.strip():
        raise ScheduleValidationError(f"CSV {path.name} is empty", code="empty_csv")
    try:
        header = next(csv.reader(io.StringIO(text, newline="")), [])
    except csv.Error as exc:
        raise ScheduleValidationError(f"invalid CSV syntax in {path.name}: {exc}", code="corrupt_csv") from exc
    if not header or not any(str(col).strip() for col in header):
        raise ScheduleValidationError(f"CSV {path.name} has empty header", code="empty_csv_header")


def validate_v2_category_roles(
    roles: Sequence[Mapping[str, object]],
    *,
    category: str = "all",
    slot: str = "ethernet/prod",
    has_link_targets: bool = True,
    http_root: Path | None = None,
    run_window_epoch: tuple[float, float] | None = None,
    previous_artifact_hashes: set[str] | frozenset[str] | None = None,
) -> tuple[dict[str, object], ...]:
    """Shared producer/consumer validator for fixed 3-slot `v2` roles (`04` §4.2)."""
    cat = str(category or "all").strip().casefold()
    if cat not in V2_VALID_CATEGORIES:
        raise ScheduleValidationError(f"invalid v2 category {category!r}", code="invalid_category")
    if slot not in V2_VALID_SLOTS:
        raise ScheduleValidationError(f"invalid v2 collection slot {slot!r}", code="invalid_slot")

    eff_link_applicable = False if slot == "ethernet/air" else bool(has_link_targets)
    if cat == "device":
        expected_states = ("present", "not_applicable", "not_applicable")
    elif cat == "ufm_slow":
        expected_states = ("not_applicable", "not_applicable", "not_applicable")
    elif cat == "link":
        expected_states = (
            ("not_applicable", "present", "present")
            if eff_link_applicable
            else ("not_applicable", "not_applicable", "not_applicable")
        )
    else:  # cat == "all"
        expected_states = (
            ("present", "present", "present")
            if eff_link_applicable
            else ("present", "not_applicable", "not_applicable")
        )

    if not isinstance(roles, (list, tuple)) or len(roles) != 3:
        raise ScheduleValidationError("v2 roles must have exact length 3", code="invalid_roles_shape")

    validated_roles: list[dict[str, object]] = []
    for idx, expected_role_name in enumerate(V2_ROLE_NAMES):
        r = roles[idx]
        if not isinstance(r, Mapping) or r.get("role") != expected_role_name:
            raise ScheduleValidationError(
                f"roles[{idx}] must be {expected_role_name!r}",
                code="role_order_mismatch",
            )
        exp_state = expected_states[idx]
        actual_state = r.get("state")
        if actual_state != exp_state:
            raise ScheduleValidationError(
                f"role {expected_role_name!r} for category={cat!r} slot={slot!r} must be {exp_state!r}, got {actual_state!r}",
                code="role_state_mismatch",
            )

        if exp_state == "not_applicable":
            if (
                r.get("relative_path") is not None
                or r.get("sha256") is not None
                or r.get("size_bytes") is not None
            ):
                raise ScheduleValidationError(
                    f"not_applicable role {expected_role_name!r} must have null relative_path/sha256/size_bytes",
                    code="non_null_inapplicable_role",
                )
            validated_roles.append({
                "role": expected_role_name,
                "state": "not_applicable",
                "relative_path": None,
                "sha256": None,
                "size_bytes": None,
            })
            continue

        rel_path = r.get("relative_path")
        sha = r.get("sha256")
        sz = r.get("size_bytes")
        if not isinstance(rel_path, str) or not rel_path:
            raise ScheduleValidationError(f"present role {expected_role_name!r} missing relative_path", code="missing_path")
        pure = PurePosixPath(rel_path)
        if pure.is_absolute() or "\\" in rel_path or any(p in {"", ".", ".."} for p in rel_path.split("/")):
            raise ScheduleValidationError(f"unsafe role relative_path {rel_path!r}", code="unsafe_path")
        if not isinstance(sha, str) or not _HEX64_RE.fullmatch(sha):
            raise ScheduleValidationError(f"invalid sha256 on role {expected_role_name!r}", code="invalid_sha256")
        if isinstance(sz, bool) or not isinstance(sz, int) or sz <= 0:
            raise ScheduleValidationError(
                f"0-byte or invalid size_bytes={sz!r} rejected on role {expected_role_name!r}",
                code="zero_byte_artifact",
            )
        if previous_artifact_hashes and sha in previous_artifact_hashes:
            raise ScheduleValidationError(
                f"cross-round borrowed artifact digest rejected for {expected_role_name!r}",
                code="borrowed_previous_artifact",
            )

        if http_root is not None:
            full_path = Path(http_root) / rel_path
            if full_path.is_symlink() or not full_path.is_file():
                raise ScheduleValidationError(
                    f"artifact {rel_path!r} missing or is a symlink",
                    code="missing_disk_artifact",
                )
            st = full_path.stat()
            if st.st_size <= 0 or st.st_size != sz:
                raise ScheduleValidationError(
                    f"artifact {rel_path!r} disk size {st.st_size} != declared {sz}",
                    code="size_mismatch",
                )
            if run_window_epoch is not None:
                win_start, win_end = run_window_epoch
                if st.st_mtime < (win_start - 1.0) or st.st_mtime > (win_end + 5.0):
                    raise ScheduleValidationError(
                        f"artifact {rel_path!r} mtime {st.st_mtime} outside run window [{win_start}, {win_end}]",
                        code="borrowed_stale_timestamp",
                    )
            actual_sha = hashlib.sha256(full_path.read_bytes()).hexdigest()
            if actual_sha != sha:
                raise ScheduleValidationError(
                    f"artifact {rel_path!r} sha256 mismatch",
                    code="sha256_mismatch",
                )
            if expected_role_name in ("info_archive", "link_archive"):
                _verify_non_empty_tar_gz(full_path)
            elif expected_role_name == "link_csv":
                _verify_non_empty_csv_header(full_path)

        validated_roles.append({
            "role": expected_role_name,
            "state": "present",
            "relative_path": rel_path,
            "sha256": sha,
            "size_bytes": sz,
        })

    if validated_roles[1]["state"] == "present" and validated_roles[2]["state"] == "present":
        stem_arc = Path(str(validated_roles[1]["relative_path"])).name.removesuffix(".tar.gz")
        stem_csv = Path(str(validated_roles[2]["relative_path"])).name.removesuffix(".csv")
        if stem_arc != stem_csv:
            raise ScheduleValidationError(
                f"link_archive ({stem_arc}) and link_csv ({stem_csv}) timestamp stems disagree",
                code="link_timestamp_mismatch",
            )

    return tuple(validated_roles)


def _read_json_safe(path: Path) -> tuple[bool, object]:
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return False, None
        return True, json.loads(path.read_text(encoding="utf-8", errors="strict"))
    except FileNotFoundError:
        return True, None
    except Exception:
        return False, None


def inspect_auto_worker_busy_and_credentials(
    status_dir: Path | None = None,
    *,
    auto_schedule_doc: Mapping[str, object] | None = None,
    request_state: str | None = None,
    collection_status_doc: Mapping[str, object] | None = None,
    backup_status_doc: Mapping[str, object] | None = None,
) -> WorkerBusyAndCredentialsState:
    """Shared busy & RAM-password inspector for `switch-collection-worker` and `tools/hotfix.py` (`HF-5`)."""
    busy_reasons: list[str] = []
    ram_platforms: list[str] = []
    corrupt = False
    ufm_running = False

    sdir = Path(status_dir) if status_dir is not None else None

    # 1) `switch-collection.request` check:
    eff_req = request_state
    if eff_req is None and sdir is not None:
        req_file = sdir / "switch-collection.request"
        if os.path.lexists(req_file):
            try:
                raw_req = req_file.read_text(encoding="utf-8", errors="strict").strip()
                if raw_req.startswith("{"):
                    parsed_req = json.loads(raw_req)
                    if isinstance(parsed_req, Mapping):
                        eff_req = str(parsed_req.get("state") or parsed_req.get("request") or "queued")
                    else:
                        corrupt = True
                        busy_reasons.append("request:corrupt")
                else:
                    eff_req = raw_req
            except Exception:
                corrupt = True
                busy_reasons.append("request:corrupt")
    if eff_req is not None and eff_req.strip() not in {"", "idle"}:
        busy_reasons.append(f"request:{eff_req.strip()}")

    # 2) `switch-collection.status.json` & `yaml-backup.status.json`:
    for label, override_doc, fname in (
        ("switch_collection", collection_status_doc, "switch-collection.status.json"),
        ("yaml_backup", backup_status_doc, "yaml-backup.status.json"),
    ):
        doc = override_doc
        if doc is None and sdir is not None:
            ok, loaded = _read_json_safe(sdir / fname)
            if not ok:
                corrupt = True
                busy_reasons.append(f"{label}:corrupt_json")
                continue
            doc = loaded if isinstance(loaded, Mapping) else (None if loaded is None else {})
            if loaded is not None and not isinstance(loaded, Mapping):
                corrupt = True
                busy_reasons.append(f"{label}:corrupt_root")
                continue
        if isinstance(doc, Mapping):
            st_val = str(doc.get("state") or "idle").strip().casefold()
            if st_val not in COLLECTION_TERMINAL_STATES:
                busy_reasons.append(f"{label}:{st_val}")

    # 3) `auto-schedule.status.json` (v3.1.25 unified Auto scheduler):
    sched_doc = auto_schedule_doc
    saw_auto_schedule = sched_doc is not None
    if sched_doc is None and sdir is not None:
        sched_path = sdir / "auto-schedule.status.json"
        if os.path.lexists(sched_path):
            saw_auto_schedule = True
            ok, loaded = _read_json_safe(sched_path)
            if not ok or not isinstance(loaded, Mapping):
                corrupt = True
                busy_reasons.append("auto_schedule:corrupt")
            else:
                sched_doc = loaded

    if isinstance(sched_doc, Mapping):
        cats = sched_doc.get("categories")
        if not isinstance(cats, Mapping):
            corrupt = True
            busy_reasons.append("auto_schedule:missing_categories")
        else:
            for cat in AUTO_CATEGORIES:
                c_row = cats.get(cat)
                if not isinstance(c_row, Mapping):
                    corrupt = True
                    busy_reasons.append(f"auto_schedule:invalid_{cat}")
                    continue
                c_status = str(c_row.get("status") or "Paused")
                in_flight_id = c_row.get("in_flight_run_id")
                if c_status == "Running" or (isinstance(in_flight_id, str) and in_flight_id.strip()):
                    busy_reasons.append(f"category:{cat}:running")
                elif c_status not in AUTO_STATUS_VALUES:
                    corrupt = True
                    busy_reasons.append(f"category:{cat}:invalid_status")

                if cat == "link":
                    ufm_blk = c_row.get("ufm_slow")
                    if isinstance(ufm_blk, Mapping):
                        if str(ufm_blk.get("status") or "").strip().casefold() == "running":
                            ufm_running = True
                            busy_reasons.append("ufm_slow:running")
                elif cat == "config":
                    creds = c_row.get("credentials")
                    if isinstance(creds, Mapping):
                        for p in PLATFORM_PASSWORD_FIELDS:
                            p_info = creds.get(p)
                            if isinstance(p_info, Mapping) and p_info.get("has_password") is True:
                                ram_platforms.append(p)

        manual_blk = sched_doc.get("manual")
        if isinstance(manual_blk, Mapping):
            for m_key in ("collect", "yaml_backup"):
                m_row = manual_blk.get(m_key)
                if isinstance(m_row, Mapping):
                    m_st = str(m_row.get("state") or "idle").strip().casefold()
                    if m_st not in COLLECTION_TERMINAL_STATES:
                        busy_reasons.append(f"manual:{m_key}:{m_st}")
    elif not saw_auto_schedule and sdir is not None:
        # Legacy pre-v3.1.25 fallback: ONLY actively executing `running|starting|stopping` is busy (NOT idle waiting!).
        for leg_label, leg_fname in (
            ("legacy_collection", "continuous-collection.status.json"),
            ("legacy_backup", "continuous-backup.status.json"),
        ):
            ok, leg_doc = _read_json_safe(sdir / leg_fname)
            if not ok:
                corrupt = True
                busy_reasons.append(f"{leg_label}:corrupt")
            elif isinstance(leg_doc, Mapping):
                leg_st = str(leg_doc.get("state") or "").strip().casefold()
                if leg_st in {"running", "starting", "stopping"}:
                    busy_reasons.append(f"{leg_label}:{leg_st}")

    dedup_reasons = tuple(dict.fromkeys(busy_reasons))
    dedup_platforms = tuple(dict.fromkeys(ram_platforms))
    return WorkerBusyAndCredentialsState(
        busy=bool(dedup_reasons or corrupt),
        busy_reasons=dedup_reasons,
        has_ram_passwords=bool(dedup_platforms),
        ram_password_platforms=dedup_platforms,
        corrupt_state=corrupt,
        ufm_slow_running=ufm_running,
    )
