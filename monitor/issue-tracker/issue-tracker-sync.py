#!/usr/bin/env python3
"""Sync validated IB and ETH Completion Point B link payloads into the project's online Issue Tracker.

REQ7 (owner 2026-10-23) & v3.1.11 / v3.1.12 cutover:
- `./cabletracker/` is a byte-for-byte locked copy of the reference CableTracker sync engine and is
  never edited here. Production sync never invokes `cabletracker/ibdiagnet/` converters.
- In production sync, each network's `post-collect.py` runs the network's managed `analyze-tool` once
  to stage the human-readable `.xlsx` report together with the wire sync JSON, validates byte
  provenance and SHA-256 digests, and atomically publishes Completion Point B `latest-b.json`:
    * IB : `<project>/99-output-monitor/infiniband/ib-status/latest-b.json` (`ib-post-collect-b-v1`)
           -> validated & projected to `infiniband/issue-tracker/ib-cvt.json` (`--source-type cvt`)
    * ETH: `<project>/99-output-monitor/ethernet/eth-status/latest-b.json` (`eth-post-collect-b-v1`)
           -> validated & projected to `ethernet/issue-tracker/eth-lldpq.json` (`--source-type lldpq`)

The sync is enabled per project in DAY0-Prepare/<project>/01-global.yaml (owner 2026-10-23):

    common:
      mgmt:
        issue-tracker:
          status: enabled
          spreadsheet_id: <the ID in the document URL>
          credentials: cre.json      # the Google service account key in the project directory

Not enabled: nothing is done. The key file is read in the project directory and never linked into the
web-served tree; only its path is passed to the engine, its content is never logged. Prepared data and
each network's sync state are kept with that network's monitor output,
`<project>/99-output-monitor/{infiniband,ethernet}/issue-tracker/`; this script's log is
`<project>/99-output-monitor/issue-tracker-sync.log`.

Deduplication binds the 5-tuple `(collection_archive_sha256, topology_sha256, alias_snapshot_sha256,
target_env, verified_state)` together with `run_id` / `collected_epoch` and `target` so identical
evidence is skipped while a new collection round refreshes online `Last Update (UTC)` timestamps.

I-065: when the selected IB input comes from an ibdiagnet run that timed out (rc 124/137) but left
usable output, its .done (same run-id and sha256) says so and this log gets one line
`[IB] ibdiagnet timed out after 900s; partial output (run-id <run-id>)`, also when the input is
unchanged or with --convert-only / --precheck-only. The notice itself is never sent online.

    python3 monitor/issue-tracker/issue-tracker-sync.py [--project-dir DIR] [--only ib|eth]
                                                         [--convert-only | --precheck-only] [--force]

Before every engine run, format_precheck.py checks read-only that the document already has exactly the
worksheets and header rows the engine enforces (owner 2026-10-23: the online Issue Tracker is a standard
format; a sync fills rows and never changes the format); any difference stops the run before a write.

Exit 0: every enabled domain synced, was unchanged, or had no input. Exit 1: a conversion, the
engine or Google failed for a domain. Exit 2: configuration or input/provenance/alias gate error, or the
document's format differs from the engine's; nothing was sent. Exit 75: another sync of the same project
is running.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
from functools import lru_cache
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, Iterable


BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
ENGINE_DIR = BASE / "cabletracker"
RUNNER = ENGINE_DIR / "cabletracker_runner.py"
MAPPING = ENGINE_DIR / "mapping_v4.json"
# Retired in v3.1.12 (.12 §4.1): production sync never invokes any external IB report converter;
# retained as None attribute only so legacy unit-test stand-in patches do not raise AttributeError.
GENERATE_REPORT: Path | None = None
FORMAT_PRECHECK = BASE / "format_precheck.py"
LLDP_ANALYZER = HTTP_ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"
IB_ANALYZER_ROOT = HTTP_ROOT / "tools/ibdiagnet-analyze-tool"
IB_DEFAULT_PROFILES = IB_ANALYZER_ROOT / "config/port_profiles.csv"
IB_POST_COLLECT = HTTP_ROOT / "infiniband/monitor/post-collect.py"
ETH_POST_COLLECT = HTTP_ROOT / "ethernet/monitor/post-collect.py"
# setup link beside this directory (owner 2026-10-23) -> DAY0-Prepare/<project>/99-output-monitor:
# prepared data and the log
MONITOR_LINK = HTTP_ROOT / "monitor/99-output-monitor"
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
from tools.log_rotation import rotate  # noqa: E402

GLOBAL_NAME = "01-global.yaml"
OUTPUT_SUBDIR = "issue-tracker"
DEFAULT_TIMEZONE = "Asia/Shanghai"
# owner 2026-10-23: prepared data lives with each network's monitor output (UFM belongs to IB)
NETWORK_DIRS = {"ib": "infiniband", "eth": "ethernet"}
STATUS_SUBDIRS = {"ib": "ib-status", "eth": "eth-status"}
IB_POINT_B_SCHEMA = "ib-post-collect-b-v1"
ETH_POINT_B_SCHEMA = "eth-post-collect-b-v1"
STATE_SCHEMA = "issue-tracker-sync-state-v1"
LOG_NAME = "issue-tracker-sync.log"
SPREADSHEET_ID = re.compile(r"[A-Za-z0-9_-]{20,128}")
# BUG-05: allow `_` in UFM node names (`[A-Za-z0-9][A-Za-z0-9_-]*`)
IB_INPUT = re.compile(
    r"^(?P<stem>(?P<run_id>(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)-[0-9a-f]{16})"
    r"_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))_ibdiagnet2\.tgz$"
)
IB_B_SNAPSHOT = re.compile(
    r"^(?P<stem>(?P<run_id>(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)-[0-9a-f]{16})"
    r"_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))_(?P<file>ibdiagnet2\.tgz|iblinkinfo\.log)$"
)
ETH_INPUT = re.compile(r"^(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)\.(?:tar\.gz|tgz)$")
STEP_TIMEOUT = 1800
ENGINE_TIMEOUT = 3600
DOMAINS = ("ib", "eth")
DOMAIN_KEYS = frozenset({"enabled", "environment", "import_sheet", "cabling_sheet", "include_warnings"})
DOMAIN_DEFAULTS = {
    # the standard Issue Tracker template (owner 2026-10-23) imports into these two worksheets
    "ib": {"import_sheet": "CVT_Import_GS", "cabling_sheet": "IB Cabling"},
    "eth": {"import_sheet": "LLDPQ_Import_GS", "cabling_sheet": "ETH Cabling"},
}
# analyze_lldp statuses -> LLDPQ schema-v1 status and the A-side report text. The engine tags a
# report containing "wrong device" or "port mismatch" as Mis-wiring and one containing "link down"
# as Link Down; warning texts deliberately contain none of these markers.
SUCCESS_STATUSES = frozenset({"CONFIRMED_BOTH_SIDE", "CONFIRMED_SW_SIDE"})
LLDPQ_STATUS = {
    "CONFIRMED_BOTH_SIDE": ("SUCCESS", ""),
    "CONFIRMED_SW_SIDE": ("SUCCESS", ""),
    "DOWN": ("FAILED", "Link Down"),
    "MISSING_INTERFACE": ("FAILED", "Interface missing"),
    "SW_LLDP_PRESENT": ("WARNING", "LLDP neighbor not confirmed"),
    "NO_LLDP": ("WARNING", "No LLDP neighbor"),
    "MISSING_DEVICE": ("NO INFO", "Switch not collected"),
}
VALID_LLDPQ_WIRE_STATUSES = frozenset({"SUCCESS", "FAILED", "WARNING", "NO INFO"})
DISPLAY_ONLY_KEYS = frozenset({
    "SU/POD",
    "Expected_DstDevice_Alias",
    "su_pod",
    "expected_dst_device_alias",
})
WRONG_PEER_SEGMENT = re.compile(
    r"(?P<local>\S+) sees (?P<host>[^:\s]*):(?P<port>\S*), expected (?P<device>[^:\s]+):(?P<interface>\S+)"
)


class SyncError(Exception):
    """A configuration or input problem; nothing has been sent (exit 2)."""


class StepError(Exception):
    """A conversion or engine run failed for one domain (exit 1)."""


@dataclass(frozen=True)
class Domain:
    name: str
    enabled: bool
    environment: str
    import_sheet: str
    cabling_sheet: str
    include_warnings: bool


@dataclass(frozen=True)
class Config:
    spreadsheet_id: str
    timezone: str
    domains: dict


class Log:
    """Timestamped lines to stdout and, once the output directory is known, to its own log."""

    def __init__(self) -> None:
        self.path: Path | None = None

    def attach(self, path: Path) -> None:
        self.path = path
        try:
            rotate(path)
        except OSError as exc:
            self("WARNING: log rotation failed: %s" % (exc.strerror or exc))

    def __call__(self, message: str) -> None:
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        line = f"[{timestamp}] [ISSUE-TRACKER-SYNC] {message}"
        print(line, flush=True)
        if self.path is not None:
            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError:
                pass


def _string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SyncError(f"{label} must be a non-empty string")
    return value.strip()


def _boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise SyncError(f"{label} must be true or false")
    return value


def _finite_number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise SyncError(f"{label} must be a finite number")
    return float(value)


def _reject_json_nan(token: str) -> object:
    raise ValueError(f"non-standard JSON numeric token rejected: {token!r}")


def _read_strict_json(path: Path, label: str) -> Any:
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise SyncError(f"{label} is missing: {path}") from None
    except OSError as exc:
        raise SyncError(f"cannot inspect {label} ({path}): {exc.strerror or exc}") from None
    if not stat.S_ISREG(info.st_mode):
        raise SyncError(f"{label} must be a regular file: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        return json.loads(raw_text, parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise SyncError(f"{label} is not valid strict JSON ({path.name}): {exc}") from None


def _assert_no_display_columns(value: object, label: str) -> None:
    stack: list[object] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            bad = DISPLAY_ONLY_KEYS.intersection(current.keys())
            if bad:
                raise SyncError(f"{label} contains forbidden display-only column(s): {sorted(bad)}")
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _project_key(project: Path) -> str:
    from tools.project_contract import collection_cycle_project_key
    return collection_cycle_project_key(str(project.resolve()))


def load_global_config(project: Path):
    """(Config, credentials file name) of an enabled sync, or (None, None) when the project's
    01-global.yaml does not enable common.mgmt.issue-tracker (owner 2026-10-23)."""
    from tools.project_contract import (
        issue_tracker_credentials_name, normalize_issue_tracker_policy, safe_load_global_yaml,
    )
    path = project / GLOBAL_NAME
    try:
        with path.open(encoding="utf-8") as stream:
            document = safe_load_global_yaml(stream)
    except FileNotFoundError:
        raise SyncError(f"{path} is missing") from None
    except Exception as exc:  # YAML errors carry no secret
        raise SyncError(f"{path.name} cannot be read: {exc}") from None
    try:
        policy = normalize_issue_tracker_policy(document)
        credentials = issue_tracker_credentials_name(document)
    except ValueError as exc:
        raise SyncError(f"{path.name}: {exc}") from None
    if policy["status"] != "enabled":
        return None, None
    return default_config(policy["spreadsheet_id"]), credentials


def default_config(spreadsheet_id: str) -> Config:
    """Worksheet names of the standard Issue Tracker template; production data only."""
    return Config(spreadsheet_id, DEFAULT_TIMEZONE, {
        name: Domain(name, True, "prod", DOMAIN_DEFAULTS[name]["import_sheet"],
                     DOMAIN_DEFAULTS[name]["cabling_sheet"], False)
        for name in DOMAINS})


def check_credentials(path: Path) -> None:
    """Shape and permission checks only; no value of the key is ever printed."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise SyncError(f"service account key not found: {path} (put cre.json in the project directory)") from None
    except OSError as exc:
        raise SyncError(f"cannot inspect {path}: {exc.strerror or exc}") from None
    if not stat.S_ISREG(info.st_mode):
        raise SyncError(f"{path} must be a regular file (not a link or directory)")
    if info.st_mode & 0o077:
        raise SyncError(f"{path} is readable by group or others; run: chmod 600 {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SyncError(f"{path} is not a readable JSON key file") from None
    if (not isinstance(data, dict) or data.get("type") != "service_account"
            or not all(isinstance(data.get(key), str) and data.get(key)
                       for key in ("client_email", "private_key", "token_uri"))):
        raise SyncError(f"{path} is not a Google service account key "
                        "(type service_account with client_email, private_key and token_uri)")


def project_directory(explicit: Path | None) -> Path:
    if explicit is not None:
        directory = explicit.expanduser().resolve()
    else:
        # R-016 §5.1: the project DAY0-Prepare/activate-project selects, never the directory a project
        # file's link resolves into (a project input may be a link elsewhere, R-014 第 3 条).
        from tools.project_contract import active_project_dir
        try:
            directory = active_project_dir(HTTP_ROOT)
        except ValueError as exc:  # project_contract.ActiveProjectPointerError
            raise SyncError(f"{exc}; rerun DAY0-Prepare/01-a-setup.py or pass --project-dir") from None
        if directory is None:
            raise SyncError("no active project (DAY0-Prepare/activate-project is missing); "
                            "run DAY0-Prepare/01-a-setup.py or pass --project-dir")
    if not directory.is_dir():
        raise SyncError(f"project directory does not exist: {directory}")
    return directory


def monitor_output(project: Path, explicit: bool) -> Path:
    """Where prepared data and the log go: this directory's setup link to the project's
    99-output-monitor, or that directory itself when --project-dir names the project."""
    target = project / "99-output-monitor"
    if explicit:
        if not target.is_dir():
            raise SyncError(f"{target} is missing; rerun DAY0-Prepare/01-a-setup.py")
        return target
    if not MONITOR_LINK.is_dir():
        raise SyncError(f"{MONITOR_LINK} is missing; rerun DAY0-Prepare/01-a-setup.py")
    if MONITOR_LINK.resolve() != target.resolve():
        raise SyncError(f"{MONITOR_LINK} does not point to {target}; rerun DAY0-Prepare/01-a-setup.py")
    return MONITOR_LINK


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SyncError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _not_failed(done: Path) -> bool:
    """cron.sh publishes <...>_ibdiagnet2.tgz under its final name only after the UFM's completion
    record said result=ok and the sha256/size matched; it keeps that record beside the data as .done
    (runs collected before 2026-10-22 have none). A record that says anything but ok excludes it."""
    try:
        lines = done.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    fields = dict(line.split("=", 1) for line in lines if "=" in line)
    if "result" in fields:
        return fields["result"].strip() == "ok"
    return fields.get("rc", "0").strip() in {"0", "1", "124", "137"}


def newest_ib_input(project: Path, environment: str) -> Path | None:
    directory = project / "99-output-monitor/infiniband/ufm-ibdiagnet"
    candidates = []
    if directory.is_dir():
        for path in directory.iterdir():
            named = IB_INPUT.fullmatch(path.name)
            if not named or named.group("env") != environment or not path.is_file():
                continue
            if not _not_failed(path.with_name(path.name[:-len(".tgz")] + ".done")):
                continue
            candidates.append((named.group("minute"), path.stat().st_mtime_ns, path.name, path))
    return max(candidates)[3] if candidates else None


def newest_eth_input(project: Path, environment: str) -> Path | None:
    directory = project / "99-output-monitor/ethernet/eth-info"
    candidates = []
    if directory.is_dir():
        for path in directory.iterdir():
            named = ETH_INPUT.fullmatch(path.name)
            if named and named.group("env") == environment and path.is_file():
                candidates.append((named.group("minute"), path.stat().st_mtime_ns, path.name, path))
    return max(candidates)[3] if candidates else None


def collected_epoch(archive: Path) -> float:
    """The collection minute in the archive name; cron.sh writes it in UTC (`date -u`)."""
    minute = re.match(r"(\d{8}-\d{4})", archive.name)
    if minute is None:
        raise SyncError(f"cannot read the collection time from {archive.name}")
    return datetime.strptime(minute.group(1), "%Y%m%d-%H%M").replace(tzinfo=timezone.utc).timestamp()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_project_aliases(
    project: Path,
    domain_label: str,
    receipt_aliases: object | None = None,
) -> tuple[str, Any]:
    from tools.device_identity import read_device_aliases

    alias_file = project / "04-device-aliases.csv"
    try:
        snap = read_device_aliases(alias_file, allow_missing=True)
    except (OSError, ValueError) as exc:
        raise SyncError(f"{domain_label}: invalid 04-device-aliases.csv (all_verified=False): {exc}") from None

    if len(snap.diagnostics) > 0:
        first = snap.diagnostics[0]
        raise SyncError(
            f"{domain_label}: 04-device-aliases.csv failed all_verified gate "
            f"({first.reason} at line {first.lineno})"
        )

    disk_sha = snap.sha256 or ""
    if receipt_aliases is not None:
        if not isinstance(receipt_aliases, dict):
            raise SyncError(f"{domain_label}: B-group aliases field must be an object")
        if receipt_aliases.get("all_verified") is not True:
            raise SyncError(
                f"{domain_label}: device aliases failed all_verified gate in latest-b.json; refusing sync"
            )
        rec_sha = str(receipt_aliases.get("sha256") or "")
        if rec_sha != disk_sha:
            raise SyncError(
                f"{domain_label}: 04-device-aliases.csv SHA-256 changed since latest-b.json was published"
            )
        rec_path = receipt_aliases.get("path")
        if snap.state == "missing":
            if rec_path not in (None, ""):
                raise SyncError(f"{domain_label}: latest-b.json names missing 04-device-aliases.csv")
        elif rec_path:
            if Path(str(rec_path)).resolve() != alias_file.resolve():
                raise SyncError(
                    f"{domain_label}: latest-b.json aliases.path does not match project 04-device-aliases.csv"
                )
    return disk_sha, snap


def _maybe_log_ib_partial_notice(
    source_input: Path,
    run_id: str,
    input_sha: str,
    log: Callable[[str], Any],
) -> None:
    """I-065: log timed-out (rc 124/137) partial ibdiagnet notice bound by run_id and sha256."""
    stem_base = (
        source_input.name[:-len(".tgz")]
        if source_input.name.endswith(".tgz")
        else source_input.name.rsplit(".", 1)[0]
    )
    done = source_input.with_name(stem_base + ".done")
    fields = (
        dict(line.split("=", 1) for line in done.read_text(encoding="utf-8").splitlines() if "=" in line)
        if done.is_file()
        else {}
    )
    if (
        fields.get("result") == "ok"
        and fields.get("kind") == "ibdiagnet"
        and fields.get("rc") in ("124", "137")
        and fields.get("reason")
        and fields.get("run_id") == run_id
        and fields.get("sha256") == input_sha
    ):
        log(f"[IB] {fields['reason']} (run-id {run_id})")


def _miswire_kind(detail: str) -> str:
    """'wrong device' when an end sees another device, else 'port mismatch' (analyze_lldp names the
    ends that disagree; an end whose host matched only through an alias reads as a wrong device)."""
    for segment in WRONG_PEER_SEGMENT.finditer(detail or ""):
        if segment.group("host").casefold() != segment.group("device").casefold():
            return "wrong device"
    return "port mismatch" if WRONG_PEER_SEGMENT.search(detail or "") else "wrong device"


def _text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def lldpq_row(record: dict) -> dict:
    status = record.get("status")
    detail = str(record.get("detail") or "").strip()
    if status == "WRONG_PEER":
        lldpq_status, health = "FAILED", f"{_miswire_kind(detail)}: {detail}"
    elif status in LLDPQ_STATUS:
        lldpq_status, label = LLDPQ_STATUS[status]
        health = "" if status in SUCCESS_STATUSES else f"{label}: {detail}"
    else:
        raise StepError(f"unknown LLDP link status {status!r}")
    observed = record.get("observation_a") or {}
    for key in ("device_a", "interface_a", "device_b", "interface_b"):
        if not _text(record.get(key)):
            raise StepError(f"LLDP link result without {key}")
    return {
        "status": lldpq_status,
        "local_device": _text(record["device_a"]),
        "local_port": _text(record["interface_a"]),
        "expected_device": _text(record["device_b"]),
        "expected_port": _text(record["interface_b"]),
        "actual_device": _text(observed.get("remote_host")),
        "actual_port": _text(observed.get("remote_port")),
        "port_status": _text(observed.get("oper")),
        "connection_health": health,
        "lldp_status": status,
    }


def lldpq_document(payload: dict, collected_at: float) -> dict:
    """Project analyze_lldp's payload onto the engine's LLDPQ schema v1: one row per P2P link,
    the Ethernet switch end as local (A), the planned peer as expected (Z)."""
    records = []
    for key in ("matching_links", "miswired_links", "missing_links"):
        group = payload.get(key)
        if not isinstance(group, list):
            raise StepError(f"LLDP analysis result has no {key} list")
        records.extend(group)
    rows = sorted((lldpq_row(record) for record in records),
                  key=lambda row: (row["local_device"].casefold(), row["local_port"],
                                   row["expected_device"].casefold(), row["expected_port"]))
    identities = [(row["local_device"].casefold(), row["local_port"],
                   row["expected_device"].casefold(), row["expected_port"]) for row in rows]
    if len(set(identities)) != len(identities):
        raise StepError("LLDP analysis result repeats a planned link")
    return {
        "schema_version": 1,
        "domain": "lldp_results",
        "collection_status": "complete",
        "generated_at": collected_at,
        "row_count": len(rows),
        "rows": rows,
    }


def _validate_wire_lldpq_document(raw_doc: object, collected_at: float) -> dict:
    if not isinstance(raw_doc, dict):
        raise SyncError("ETH B-group payload must be a JSON object")
    _assert_no_display_columns(raw_doc, "ETH B-group payload")
    if raw_doc.get("domain") == "lldp_results" and isinstance(raw_doc.get("rows"), list):
        if raw_doc.get("schema_version") != 1:
            raise SyncError(f"ETH B-group payload unsupported schema_version: {raw_doc.get('schema_version')!r}")
        rows = raw_doc["rows"]
        if raw_doc.get("row_count") != len(rows):
            raise SyncError("ETH B-group payload row_count disagrees with rows length")
        identities: list[tuple[str, str, str, str]] = []
        cleaned_rows: list[dict] = []
        for idx, item in enumerate(rows):
            if not isinstance(item, dict):
                raise SyncError(f"ETH B-group payload row {idx} is not an object")
            if item.get("status") not in VALID_LLDPQ_WIRE_STATUSES:
                raise SyncError(f"ETH B-group payload row {idx} has invalid status {item.get('status')!r}")
            for req in ("local_device", "local_port", "expected_device", "expected_port"):
                if not _text(item.get(req)):
                    raise SyncError(f"ETH B-group payload row {idx} missing {req}")
            ident = (
                str(item["local_device"]).strip().casefold(),
                str(item["local_port"]).strip(),
                str(item["expected_device"]).strip().casefold(),
                str(item["expected_port"]).strip(),
            )
            identities.append(ident)
            cleaned_rows.append(dict(item))
        if len(set(identities)) != len(identities):
            raise SyncError("ETH B-group payload repeats a planned link")
        return {
            "schema_version": 1,
            "domain": "lldp_results",
            "collection_status": str(raw_doc.get("collection_status") or "complete"),
            "generated_at": collected_at,
            "row_count": len(cleaned_rows),
            "rows": cleaned_rows,
        }
    try:
        return lldpq_document(raw_doc, collected_at)
    except StepError as exc:
        raise SyncError(f"ETH B-group payload invalid: {exc}") from None


def _validate_ib_cvt_circuits(raw_doc: object) -> list[dict]:
    if not isinstance(raw_doc, list):
        raise SyncError("IB payload JSON root must be a JSON array")
    _assert_no_display_columns(raw_doc, "IB payload JSON")
    seen_ids: set[str] = set()
    validated: list[dict] = []
    for idx, item in enumerate(raw_doc):
        if not isinstance(item, dict):
            raise SyncError(f"IB payload element {idx} must be a JSON object")
        cid = item.get("circuit_id")
        if not isinstance(cid, str) or not cid.strip():
            raise SyncError(f"IB payload element {idx} missing non-empty circuit_id")
        if cid in seen_ids:
            raise SyncError(f"IB payload contains duplicate circuit_id: {cid}")
        seen_ids.add(cid)
        validated.append(item)
    return validated


def _summarize_ib_circuits(circuits: list[dict]) -> dict[str, int]:
    pass_cnt = sum(1 for c in circuits if c.get("status") == "Pass")
    fail_cnt = sum(1 for c in circuits if c.get("status") == "Fail")
    no_rep_cnt = len(circuits) - pass_cnt - fail_cnt
    return {
        "records": len(circuits),
        "pass": pass_cnt,
        "fail": fail_cnt,
        "no_report": no_rep_cnt,
    }


def _write_json(document: object, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle, ensure_ascii=False, indent=1, allow_nan=False)
            handle.write("\n")
        os.replace(temporary, destination)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _run(command: list, log: Callable[[str], Any], timeout: int, cwd: Path | None = None, echo: bool = True) -> int:
    try:
        completed = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise StepError(f"{Path(command[1]).name} did not finish within {timeout} s") from None
    except OSError as exc:
        raise StepError(f"cannot start {command[0]}: {exc.strerror or exc}") from None
    if echo or completed.returncode != 0:
        for stream, output in (("stdout", completed.stdout), ("stderr", completed.stderr)):
            for line in (output or "").splitlines():
                log(f"  [{Path(command[1]).name} {stream}] {line}")
    return completed.returncode


def _ensure_ib_analyzer_import_path() -> None:
    for entry in (IB_ANALYZER_ROOT, HTTP_ROOT / "ztp/tools", HTTP_ROOT):
        entry_str = str(entry)
        if entry_str not in sys.path:
            sys.path.insert(0, entry_str)


def convert_ib(tgz: Path, cvt: Path, destination: Path, log: Callable[[str], Any]) -> None:
    """Build wire `ib-cvt.json` directly via `tools/ibdiagnet-analyze-tool` (zero locked-converter calls)."""
    from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance, sidecar_path

    cvt_record: dict | None = None
    try:
        sidecar_path(cvt).lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise SyncError(f"IB: cannot inspect CVT provenance: {exc}") from None
    else:
        try:
            cvt_record = read_cvt_provenance(cvt)
        except ProvenanceError as exc:
            raise SyncError(f"IB: {exc}") from None

    summary = destination.with_name(destination.name[:-len(".json")] + ".summary.json")

    # Legacy test stand-in hook ONLY when a unit test explicitly monkeypatched GENERATE_REPORT
    # to a synthetic script outside the locked cabletracker directory.
    if GENERATE_REPORT is not None:
        standin = Path(GENERATE_REPORT).resolve()
        if standin.is_relative_to(ENGINE_DIR.resolve()):
            raise SyncError("IB: locked cabletracker converter is retired in production")
        command = [sys.executable, str(GENERATE_REPORT), "--p2p", str(cvt), "--ibdiagnet-tar", str(tgz),
                   "--output", str(destination), "--summary-output", str(summary), "--force"]
        log(f"IB: converting {tgz.name} with {cvt.name}")
        returncode = _run(command, log, STEP_TIMEOUT, echo=False)
        if returncode != 0 or not destination.is_file():
            raise StepError(f"{Path(GENERATE_REPORT).name} exited {returncode}")
        try:
            counts = json.loads(summary.read_text(encoding="utf-8"))
            log("IB: %s records (pass %s, fail %s, no report %s)" % (
                counts.get("records"), counts.get("pass"), counts.get("fail"), counts.get("no_report")))
        except (OSError, ValueError):
            log("IB: converted (no summary)")
        return

    log(f"IB: converting {tgz.name} with {cvt.name}")
    _ensure_ib_analyzer_import_path()
    from lib.snapshot import open_snapshot
    from lib.topology import (
        build_cvt_payload_from_ibdiagnet,
        build_cvt_payload_from_iblinkinfo,
        parse_plan,
        summarize_cvt_payload,
    )

    device_type_for = None
    if cvt_record is not None and "inventory" in cvt_record.get("sources", {}):
        from ztp.tools.topology_rules import load_inventory_sections, resolve_inventory_device_type
        inv_path = Path(cvt_record["sources"]["inventory"]["resolved_path"])
        sections = load_inventory_sections(inv_path)

        @lru_cache(maxsize=None)
        def _device_type_for(name: str) -> str:
            return resolve_inventory_device_type(name, sections)

        device_type_for = _device_type_for

    aliases = None
    candidate_project = cvt.resolve().parent.parent
    if (candidate_project / "04-device-aliases.csv").is_file():
        _, aliases = _verify_project_aliases(candidate_project, "IB")

    snap_match = IB_B_SNAPSHOT.fullmatch(tgz.name)
    snap_epoch = (
        datetime.strptime(snap_match.group("minute"), "%Y%m%d-%H%M").replace(tzinfo=timezone.utc).timestamp()
        if snap_match is not None
        else None
    )
    profile_catalog = IB_DEFAULT_PROFILES if IB_DEFAULT_PROFILES.is_file() else None

    try:
        plan = parse_plan(cvt, profile_catalog, device_type_for=device_type_for)
        if tgz.suffix.casefold() in {".log", ".txt", ".out"}:
            circuits = build_cvt_payload_from_iblinkinfo(
                plan, tgz, collected_epoch=snap_epoch, aliases=aliases
            )
        else:
            with open_snapshot(tgz) as ibdir:
                circuits = build_cvt_payload_from_ibdiagnet(
                    plan, ibdir, actual_input=tgz, collected_epoch=snap_epoch, aliases=aliases
                )
        validated = _validate_ib_cvt_circuits(circuits)
        counts = summarize_cvt_payload(validated)
        _write_json(validated, destination)
        _write_json(counts, summary)
    except SyncError:
        raise
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        raise StepError(f"IB payload generation failed: {exc}") from None

    log("IB: %s records (pass %s, fail %s, no report %s)" % (
        counts.get("records"), counts.get("pass"), counts.get("fail"), counts.get("no_report")))


def convert_eth(archive: Path, dot: Path, destination: Path, work: Path, log: Log, *, project: Path) -> None:
    # The analyzer's default bridge follows activate-project, which may not be --project-dir.
    rules = project / "p2p-rules"
    inventory = rules / "01-inventory.log"
    try:
        if not stat.S_ISDIR(rules.lstat().st_mode):
            raise StepError(f"{rules} must be a real project rules directory")
        info = inventory.lstat()
    except OSError as exc:
        raise StepError(f"cannot inspect {inventory}: {exc.strerror or exc}") from None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise StepError(f"{inventory} must be a single-link regular project inventory")
    payload_path = work / "eth-payload.json"
    command = [sys.executable, str(LLDP_ANALYZER), "--archive", str(archive), "--dot", str(dot),
               "--inventory", str(inventory), "--output-dir", str(work), "--payload-json", str(payload_path)]
    log(f"ETH: analyzing {archive.name} against {dot.name}")
    returncode = _run(command, log, STEP_TIMEOUT)
    # analyze_lldp exits 1 when the report was written and shows mismatches
    if returncode not in (0, 1) or not payload_path.is_file():
        raise StepError(f"analyze_lldp.py exited {returncode}")
    try:
        payload = json.loads(payload_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, ValueError) as exc:
        raise StepError(f"unreadable LLDP analysis result: {exc}") from None
    document = lldpq_document(payload, collected_epoch(archive))
    _assert_no_display_columns(document, "ETH wire payload")
    _write_json(document, destination)
    counts: dict = {}
    for row in document["rows"]:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    log("ETH: %d rows (%s)" % (document["row_count"],
                               ", ".join(f"{key} {counts[key]}" for key in sorted(counts)) or "none"))


def consume_ib_b_group(
    domain: Domain,
    *,
    project: Path,
    p2p: Path,
    b_path: Path,
    log: Log,
) -> tuple[Path, dict, list[dict] | None]:
    """Strictly verify `ib-status/latest-b.json` (`ib-post-collect-b-v1`) and return `(source_input, inputs, circuits)`."""
    from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance, sidecar_path

    b_receipt = _read_strict_json(b_path, "IB latest-b.json")
    if not isinstance(b_receipt, dict) or b_receipt.get("schema") != IB_POINT_B_SCHEMA:
        raise SyncError(f"IB: latest-b.json has invalid schema: {b_receipt.get('schema') if isinstance(b_receipt, dict) else type(b_receipt).__name__}")
    if b_receipt.get("project_key") != _project_key(project):
        raise SyncError("IB: latest-b.json project_key does not match current project")
    if b_receipt.get("environment") != domain.environment:
        raise SyncError(f"IB: latest-b.json environment {b_receipt.get('environment')!r} != {domain.environment!r}")

    run_id = _string(b_receipt.get("run_id"), "IB B-group run_id")
    node = _string(b_receipt.get("node"), "IB B-group node")
    kind = _string(b_receipt.get("kind"), "IB B-group kind")
    if kind not in {"ibdiagnet", "iblinkinfo"}:
        raise SyncError(f"IB: unsupported B-group kind {kind!r}")
    collected_ep = _finite_number(b_receipt.get("collected_epoch"), "IB B-group collected_epoch")

    input_entry = b_receipt.get("input")
    if not isinstance(input_entry, dict):
        raise SyncError("IB: latest-b.json input must be an object")
    source_input = Path(_string(input_entry.get("path"), "IB B-group input.path"))
    input_name = _string(input_entry.get("name"), "IB B-group input.name")
    expected_input_sha = _string(input_entry.get("sha256"), "IB B-group input.sha256")
    if not source_input.is_file() or source_input.name != input_name:
        raise SyncError(f"IB: B-group input file missing or mismatched: {source_input}")
    named = IB_B_SNAPSHOT.fullmatch(source_input.name)
    if (
        named is None
        or named.group("run_id") != run_id
        or named.group("env") != domain.environment
        or named.group("node") != node
    ):
        raise SyncError(f"IB: B-group input filename {source_input.name!r} disagrees with run metadata")
    expected_kind = "ibdiagnet" if named.group("file").startswith("ibdiagnet") else "iblinkinfo"
    if kind != expected_kind:
        raise SyncError(f"IB: B-group kind {kind!r} disagrees with input {source_input.name!r}")
    actual_input_sha = sha256(source_input)
    if actual_input_sha != expected_input_sha:
        raise SyncError("IB: B-group input SHA-256 mismatch")

    stem_base = (
        source_input.name[:-len(".tgz")]
        if source_input.name.endswith(".tgz")
        else source_input.name.rsplit(".", 1)[0]
    )
    done_file = source_input.with_name(stem_base + ".done")
    done_entry = b_receipt.get("done")
    if done_entry is not None:
        if not isinstance(done_entry, dict):
            raise SyncError("IB: B-group done field must be an object or null")
        if (
            not done_file.is_file()
            or done_file.name != _string(done_entry.get("name"), "IB B-group done.name")
            or sha256(done_file) != _string(done_entry.get("sha256"), "IB B-group done.sha256")
        ):
            raise SyncError("IB: B-group .done completion record missing or SHA-256 mismatch")
    if done_file.is_file():
        if not _not_failed(done_file):
            raise SyncError("IB: B-group .done record marks collection failed")
        done_fields = dict(
            line.split("=", 1) for line in done_file.read_text(encoding="utf-8").splitlines() if "=" in line
        )
        if done_fields.get("run_id") and done_fields["run_id"].strip() != run_id:
            raise SyncError("IB: B-group .done run_id disagrees with latest-b.json")
        if done_fields.get("sha256") and done_fields["sha256"].strip() != actual_input_sha:
            raise SyncError("IB: B-group .done sha256 disagrees with input")

    try:
        selected_cvt = _load_module(IB_POST_COLLECT, "ib_post_collect").select_cvt(p2p)
    except ValueError as exc:
        raise SyncError(f"IB: {exc}") from None

    cvt_entry = b_receipt.get("cvt")
    if not isinstance(cvt_entry, dict):
        raise SyncError("IB: latest-b.json cvt must be an object")
    cvt_path = Path(_string(cvt_entry.get("path"), "IB B-group cvt.path"))
    if cvt_path.resolve() != selected_cvt.resolve() or selected_cvt.name != _string(cvt_entry.get("name"), "IB B-group cvt.name"):
        raise SyncError("IB: latest-b.json CVT does not match current project's selected CVT")
    cvt_sha = sha256(selected_cvt)
    if cvt_sha != _string(cvt_entry.get("sha256"), "IB B-group cvt.sha256"):
        raise SyncError("IB: selected CVT SHA-256 drifted since latest-b.json was published")

    cvt_sc = sidecar_path(selected_cvt)
    expected_cvt_prov_sha = str(cvt_entry.get("provenance_sha256") or "").strip()
    must_have_cvt_prov = bool(expected_cvt_prov_sha) or (
        GENERATE_REPORT is None and "DAY0-Prepare" in selected_cvt.resolve().parts
    )
    if must_have_cvt_prov or os.path.lexists(cvt_sc):
        if not cvt_sc.is_file():
            raise SyncError(f"IB: CVT provenance sidecar is missing: {cvt_sc.name}")
        if expected_cvt_prov_sha and sha256(cvt_sc) != expected_cvt_prov_sha:
            raise SyncError("IB: CVT provenance sidecar SHA-256 drifted since latest-b.json was published")
        try:
            read_cvt_provenance(selected_cvt)
        except ProvenanceError as exc:
            raise SyncError(f"IB: {exc}") from None

    alias_sha, _ = _verify_project_aliases(project, "IB", b_receipt.get("aliases"))

    rep_entry = b_receipt.get("report")
    if not isinstance(rep_entry, dict):
        raise SyncError("IB: latest-b.json report must be an object")
    rep_path = Path(_string(rep_entry.get("path"), "IB B-group report.path"))
    if not rep_path.is_file() or sha256(rep_path) != _string(rep_entry.get("sha256"), "IB B-group report.sha256"):
        raise SyncError("IB: B-group report XLSX missing or SHA-256 mismatch")
    rep_prov_sha = str(rep_entry.get("provenance_sha256") or "").strip()
    if rep_prov_sha:
        rep_sc = sidecar_path(rep_path)
        if not rep_sc.is_file() or sha256(rep_sc) != rep_prov_sha:
            raise SyncError("IB: B-group report provenance sidecar missing or SHA-256 mismatch")

    pay_entry = b_receipt.get("payload")
    circuits: list[dict] | None = None
    pay_sha = ""
    if pay_entry is None and GENERATE_REPORT is not None:
        # Legacy unit-test stand-in analyzer did not emit --payload-json
        circuits = None
    else:
        if not isinstance(pay_entry, dict):
            raise SyncError("IB: latest-b.json payload is missing or invalid")
        pay_path = Path(_string(pay_entry.get("path"), "IB B-group payload.path"))
        expected_pay_sha = _string(pay_entry.get("sha256"), "IB B-group payload.sha256")
        if not pay_path.is_file():
            raise SyncError(f"IB: B-group payload JSON missing: {pay_path}")
        pay_sha = sha256(pay_path)
        if pay_sha != expected_pay_sha:
            raise SyncError("IB: B-group payload SHA-256 mismatch")
        raw_circuits = _read_strict_json(pay_path, "IB B-group payload")
        circuits = _validate_ib_cvt_circuits(raw_circuits)

    # I-065: emit timeout partial-output notice before any early return (`unchanged`, `--convert-only`, `--precheck-only`).
    _maybe_log_ib_partial_notice(source_input, run_id, actual_input_sha, log)

    verified_state = "degraded_iblinkinfo" if kind == "iblinkinfo" else "verified"
    inputs = {
        "run_id": run_id,
        "collected_epoch": collected_ep,
        "input": {"name": source_input.name, "sha256": actual_input_sha},
        "planned": {"name": selected_cvt.name, "sha256": cvt_sha},
        "payload_sha256": pay_sha,
        "alias_sha256": alias_sha,
        "dedup_tuple": [
            actual_input_sha,
            cvt_sha,
            alias_sha,
            domain.environment,
            verified_state,
        ],
    }
    return source_input, inputs, circuits


def consume_eth_b_group(
    domain: Domain,
    *,
    project: Path,
    p2p: Path,
    b_path: Path,
) -> tuple[Path, dict, dict]:
    """Strictly verify `eth-status/latest-b.json` (`eth-post-collect-b-v1`) and return `(source_input, inputs, wire_doc)`."""
    b_receipt = _read_strict_json(b_path, "ETH latest-b.json")
    if not isinstance(b_receipt, dict) or b_receipt.get("schema") != ETH_POINT_B_SCHEMA:
        raise SyncError(f"ETH: latest-b.json has invalid schema: {b_receipt.get('schema') if isinstance(b_receipt, dict) else type(b_receipt).__name__}")
    if b_receipt.get("project_key") != _project_key(project):
        raise SyncError("ETH: latest-b.json project_key does not match current project")
    if b_receipt.get("environment") != domain.environment:
        raise SyncError(f"ETH: latest-b.json environment {b_receipt.get('environment')!r} != {domain.environment!r}")

    has_vs = "verified_state" in b_receipt
    has_tv = "topology_verified" in b_receipt
    if not has_vs and not has_tv:
        raise SyncError("ETH: latest-b.json missing verified_state / topology_verified")
    verified_state = (
        _string(b_receipt["verified_state"], "ETH B-group verified_state")
        if has_vs
        else ("verified" if _boolean(b_receipt["topology_verified"], "ETH B-group topology_verified") else "unverified")
    )
    if has_tv and (verified_state == "verified") != _boolean(b_receipt["topology_verified"], "ETH B-group topology_verified"):
        raise SyncError("ETH: latest-b.json verified_state disagrees with topology_verified")
    if verified_state != "verified":
        reason = str(b_receipt.get("unverified_reason") or "").strip()
        detail = f" ({reason})" if reason else ""
        raise SyncError(f"ETH: B-group in eth-status is not topology-verified (verified_state={verified_state!r}){detail}")

    collected_ep = _finite_number(b_receipt.get("collected_epoch"), "ETH B-group collected_epoch")

    input_entry = b_receipt.get("input")
    if not isinstance(input_entry, dict):
        raise SyncError("ETH: latest-b.json input must be an object")
    source_input = Path(_string(input_entry.get("path"), "ETH B-group input.path"))
    input_name = _string(input_entry.get("name"), "ETH B-group input.name")
    expected_input_sha = _string(input_entry.get("sha256"), "ETH B-group input.sha256")
    if not source_input.is_file() or source_input.name != input_name:
        raise SyncError(f"ETH: B-group input archive missing or mismatched: {source_input}")
    actual_input_sha = sha256(source_input)
    if actual_input_sha != expected_input_sha:
        raise SyncError("ETH: B-group input archive SHA-256 mismatch")

    try:
        selected_dot = _load_module(ETH_POST_COLLECT, "eth_post_collect").select_expected_dot(
            p2p, domain.environment
        )
    except ValueError as exc:
        raise SyncError(f"ETH: {exc}") from None

    dot_entry = b_receipt.get("dot")
    if not isinstance(dot_entry, dict):
        raise SyncError("ETH: latest-b.json dot must be an object")
    dot_path = Path(_string(dot_entry.get("path"), "ETH B-group dot.path"))
    if dot_path.resolve() != selected_dot.resolve() or selected_dot.name != _string(dot_entry.get("name"), "ETH B-group dot.name"):
        raise SyncError("ETH: latest-b.json DOT does not match current project's selected expected DOT")
    dot_sha = sha256(selected_dot)
    if dot_sha != _string(dot_entry.get("sha256"), "ETH B-group dot.sha256"):
        raise SyncError("ETH: expected DOT SHA-256 drifted since latest-b.json was published")

    alias_sha, _ = _verify_project_aliases(project, "ETH", b_receipt.get("aliases"))

    if "dedup_key" in b_receipt and b_receipt["dedup_key"] is not None:
        dk = b_receipt["dedup_key"]
        expected_dk = {
            "collection_archive_sha256": actual_input_sha,
            "dot_sha256": dot_sha,
            "alias_snapshot_sha256": alias_sha,
            "target_env": domain.environment,
            "verified_state": verified_state,
        }
        if not isinstance(dk, dict) or dk != expected_dk:
            raise SyncError("ETH: latest-b.json dedup_key disagrees with verified artifact digests")

    rep_entry = b_receipt.get("report")
    if rep_entry is not None:
        if not isinstance(rep_entry, dict):
            raise SyncError("ETH: latest-b.json report must be an object or null")
        rep_path = Path(_string(rep_entry.get("path"), "ETH B-group report.path"))
        if not rep_path.is_file() or sha256(rep_path) != _string(rep_entry.get("sha256"), "ETH B-group report.sha256"):
            raise SyncError("ETH: B-group report XLSX missing or SHA-256 mismatch")

    pay_entry = b_receipt.get("payload")
    if not isinstance(pay_entry, dict):
        raise SyncError("ETH: latest-b.json payload must be an object")
    pay_path = Path(_string(pay_entry.get("path"), "ETH B-group payload.path"))
    expected_pay_sha = _string(pay_entry.get("sha256"), "ETH B-group payload.sha256")
    if not pay_path.is_file():
        raise SyncError(f"ETH: B-group payload JSON missing: {pay_path}")
    pay_sha = sha256(pay_path)
    if pay_sha != expected_pay_sha:
        raise SyncError("ETH: B-group payload SHA-256 mismatch")
    raw_doc = _read_strict_json(pay_path, "ETH B-group payload")
    wire_doc = _validate_wire_lldpq_document(raw_doc, collected_ep)

    inputs = {
        "collected_epoch": collected_ep,
        "input": {"name": source_input.name, "sha256": actual_input_sha},
        "planned": {"name": selected_dot.name, "sha256": dot_sha},
        "payload_sha256": pay_sha,
        "alias_sha256": alias_sha,
        "dedup_tuple": [
            actual_input_sha,
            dot_sha,
            alias_sha,
            domain.environment,
            verified_state,
        ],
    }
    return source_input, inputs, wire_doc


def engine_command(python: str, config: Config, domain: Domain, source: Path,
                   credentials: Path) -> list:
    command = [python, str(RUNNER),
               "--credentials", str(credentials),
               "--spreadsheet-id", config.spreadsheet_id,
               "--timezone", config.timezone,
               "--mapping-config", str(MAPPING),
               "--source-type", "cvt" if domain.name == "ib" else "lldpq",
               "--source-transport", "file",
               "--source-file", str(source),
               "--cvt-sheet", domain.import_sheet,
               f"--{domain.name}-cabling-sheet", domain.cabling_sheet,
               "--operation", "both",
               "--max-runs", "1"]
    if domain.include_warnings:
        command += ["--include-warnings", "true"]
    return command


def _precheck(python: str, arguments: list) -> tuple:
    try:
        completed = subprocess.run([python, str(FORMAT_PRECHECK), *arguments], stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=STEP_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StepError(f"format check could not run: {exc}") from None
    lines = (completed.stdout or "").strip().splitlines()
    try:
        report = json.loads(lines[-1]) if lines else {}
    except ValueError:
        report = {}
    return completed, report


def format_gate(python: str, command: list, credentials: Path, work: Path, log: Log) -> Path:
    """The online Issue Tracker is a standard format: the engine may only fill rows. A shadow run of
    this exact engine command (reads real, writes intercepted) must not create a worksheet, touch a
    title/header row or another worksheet. Returns the snapshot of the header rows for the after-check."""
    command_file = work / "engine-command.json"
    command_file.write_text(json.dumps(command[2:]), encoding="utf-8")
    snapshot = work / "format-before.json"
    completed, report = _precheck(python, ["--credentials", str(credentials), "--engine-command-json",
                                           str(command_file), "--snapshot", str(snapshot)])
    if completed.returncode == 3:
        for change in report.get("changes", []):
            log(f"  format change refused: {change}")
        raise SyncError("the online document does not match the engine's format; nothing was written "
                        "(the document must follow the standard Issue Tracker template)")
    if completed.returncode != 0 or report.get("ok") is not True:
        for line in (completed.stderr or "").splitlines()[-5:]:
            log(f"  [format_precheck.py stderr] {line}")
        raise StepError(f"format pre-check failed: {report.get('error') or completed.returncode}")
    log("format pre-check: document matches the engine; only rows will be written")
    return snapshot


def format_after_check(python: str, credentials: Path, spreadsheet_id: str, snapshot: Path, log: Log) -> None:
    """After the real run: the worksheets and header rows must be exactly as before."""
    completed, report = _precheck(python, ["--credentials", str(credentials), "--spreadsheet-id",
                                           spreadsheet_id, "--compare-snapshot", str(snapshot)])
    if completed.returncode == 3:
        for change in report.get("changes", []):
            log(f"  FORMAT CHANGED BY THE ENGINE: {change}")
        raise StepError("the engine changed the online document's format during the sync; "
                        "restore it from the document's version history and update the engine")
    if completed.returncode != 0:
        raise StepError(f"format after-check failed: {report.get('error') or completed.returncode}")


def read_state(path: Path) -> dict:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) and state.get("schema") == STATE_SCHEMA else {}


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=("Sync validated IB (UFM ibdiagnet) and ETH (LLDP) Completion Point B results "
                     "into the project's online Issue Tracker with the CableTracker engine."),
    )
    parser.add_argument("--project-dir", type=Path,
                        help="DAY0-Prepare/<project> (default: the project linked by setup)")
    parser.add_argument("--only", choices=DOMAINS, help="handle only this domain")
    parser.add_argument("--convert-only", action="store_true",
                        help="write ib-cvt.json / eth-lldpq.json but do not contact Google")
    parser.add_argument("--force", action="store_true",
                        help="sync even when the newest input was already synced")
    parser.add_argument("--precheck-only", action="store_true",
                        help=("prepare and run the read-only format pre-check against the online document, "
                              "then stop without writing (use after the engine or the document changed)"))
    parser.add_argument("--engine-python", default=sys.executable,
                        help="interpreter with the engine's Google libraries (default: this one)")
    return parser.parse_args(argv)


def handle_domain(domain: Domain, *, project: Path, output: Path, config: Config, credentials,
                  state: dict, args: argparse.Namespace, log: Log) -> str:
    """Return 'synced', 'converted', 'prechecked', 'unchanged' or 'no-input'; raise StepError on failure."""
    p2p = project / "99-output-p2p"
    status_dir = project / "99-output-monitor" / NETWORK_DIRS[domain.name] / STATUS_SUBDIRS[domain.name]
    latest_b = status_dir / "latest-b.json"

    target = {
        "spreadsheet_id": config.spreadsheet_id,
        "import_sheet": domain.import_sheet,
        "cabling_sheet": domain.cabling_sheet,
        "include_warnings": domain.include_warnings,
    }
    previous = state.get(domain.name) or {}

    if domain.name == "ib":
        destination = output / "ib-cvt.json"
        if os.path.lexists(latest_b):
            source_input, inputs, circuits = consume_ib_b_group(
                domain, project=project, p2p=p2p, b_path=latest_b, log=log
            )
            if (
                not args.force
                and not args.convert_only
                and not args.precheck_only
                and previous.get("inputs") == inputs
                and previous.get("target") == target
            ):
                log(f"IB: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            if circuits is not None:
                counts = _summarize_ib_circuits(circuits)
                _write_json(circuits, destination)
                _write_json(counts, destination.with_name("ib-cvt.summary.json"))
                log("IB: %s records (pass %s, fail %s, no report %s)" % (
                    counts["records"], counts["pass"], counts["fail"], counts["no_report"]))
            else:
                planned = _load_module(IB_POST_COLLECT, "ib_post_collect").select_cvt(p2p)
                convert_ib(source_input, planned, destination, log)
        elif args.convert_only or GENERATE_REPORT is not None:
            # Offline `--convert-only` or legacy stand-in unit test when post-collect has not published latest-b.json
            source_input = newest_ib_input(project, domain.environment)
            if source_input is None:
                log(f"IB: no {domain.environment} ibdiagnet2.tgz in 99-output-monitor/infiniband/ufm-ibdiagnet")
                return "no-input"
            named = IB_INPUT.fullmatch(source_input.name)
            input_sha = sha256(source_input)
            if named is not None:
                _maybe_log_ib_partial_notice(source_input, named.group("run_id"), input_sha, log)
            try:
                planned = _load_module(IB_POST_COLLECT, "ib_post_collect").select_cvt(p2p)
            except ValueError as exc:
                raise SyncError(f"IB: {exc}") from None
            alias_sha, _ = _verify_project_aliases(project, "IB")
            planned_sha = sha256(planned)
            inputs = {
                "run_id": named.group("run_id") if named else source_input.name,
                "collected_epoch": collected_epoch(source_input),
                "input": {"name": source_input.name, "sha256": input_sha},
                "planned": {"name": planned.name, "sha256": planned_sha},
                "alias_sha256": alias_sha,
                "dedup_tuple": [input_sha, planned_sha, alias_sha, domain.environment, "verified"],
            }
            if (
                not args.force
                and not args.convert_only
                and not args.precheck_only
                and previous.get("inputs") == inputs
                and previous.get("target") == target
            ):
                log(f"IB: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            convert_ib(source_input, planned, destination, log)
        else:
            raw_candidate = newest_ib_input(project, domain.environment)
            if raw_candidate is None:
                log(
                    f"IB: no {domain.environment} ibdiagnet2.tgz in 99-output-monitor/infiniband/ufm-ibdiagnet "
                    "(no qualified B-group in 99-output-monitor/infiniband/ib-status)"
                )
            else:
                log("IB: no current qualified B-group in 99-output-monitor/infiniband/ib-status (run post-collect first)")
            return "no-input"
    else:
        destination = output / "eth-lldpq.json"
        if os.path.lexists(latest_b):
            source_input, inputs, wire_doc = consume_eth_b_group(
                domain, project=project, p2p=p2p, b_path=latest_b
            )
            if (
                not args.force
                and not args.convert_only
                and not args.precheck_only
                and previous.get("inputs") == inputs
                and previous.get("target") == target
            ):
                log(f"ETH: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            _write_json(wire_doc, destination)
            counts: dict[str, int] = {}
            for row in wire_doc["rows"]:
                counts[row["status"]] = counts.get(row["status"], 0) + 1
            log("ETH: %d rows (%s)" % (
                wire_doc["row_count"],
                ", ".join(f"{key} {counts[key]}" for key in sorted(counts)) or "none",
            ))
        elif status_dir.is_dir() and not args.convert_only:
            raw_eth = newest_eth_input(project, domain.environment)
            if raw_eth is None:
                log(
                    f"ETH: no {domain.environment} archive in 99-output-monitor/ethernet/eth-info "
                    "(no qualified B-group in 99-output-monitor/ethernet/eth-status)"
                )
            else:
                log("ETH: no current qualified B-group in 99-output-monitor/ethernet/eth-status (run post-collect first)")
            return "no-input"
        else:
            source_input = newest_eth_input(project, domain.environment)
            if source_input is None:
                log(f"ETH: no {domain.environment} archive in 99-output-monitor/ethernet/eth-info")
                return "no-input"
            try:
                planned = _load_module(ETH_POST_COLLECT, "eth_post_collect").select_expected_dot(
                    p2p, domain.environment
                )
            except ValueError as exc:
                raise SyncError(f"ETH: {exc}") from None
            alias_sha, _ = _verify_project_aliases(project, "ETH")
            input_sha = sha256(source_input)
            planned_sha = sha256(planned)
            inputs = {
                "collected_epoch": collected_epoch(source_input),
                "input": {"name": source_input.name, "sha256": input_sha},
                "planned": {"name": planned.name, "sha256": planned_sha},
                "alias_sha256": alias_sha,
                "dedup_tuple": [input_sha, planned_sha, alias_sha, domain.environment, "verified"],
            }
            if (
                not args.force
                and not args.convert_only
                and not args.precheck_only
                and previous.get("inputs") == inputs
                and previous.get("target") == target
            ):
                log(f"ETH: {source_input.name} already synced at {previous.get('synced_at')}; skipped")
                return "unchanged"
            with tempfile.TemporaryDirectory(prefix=".work-", dir=output) as work:
                convert_eth(source_input, planned, destination, Path(work), log, project=project)

    if args.convert_only:
        log(f"{domain.name.upper()}: wrote {destination.name} (no sync: --convert-only)")
        return "converted"
    command = engine_command(args.engine_python, config, domain, destination, credentials)
    if args.precheck_only:
        with tempfile.TemporaryDirectory(prefix=".precheck-", dir=output) as work:
            format_gate(args.engine_python, command, credentials, Path(work), log)
        log(f"{domain.name.upper()}: pre-check passed; nothing written (--precheck-only)")
        return "prechecked"
    log(f"{domain.name.upper()}: syncing into '{domain.import_sheet}' and '{domain.cabling_sheet}'")
    with tempfile.TemporaryDirectory(prefix=".engine-", dir=output) as engine_cwd:
        snapshot = format_gate(args.engine_python, command, credentials, Path(engine_cwd), log)
        returncode = _run(command, log, ENGINE_TIMEOUT, cwd=Path(engine_cwd))
        format_after_check(args.engine_python, credentials, config.spreadsheet_id, snapshot, log)
    if returncode != 0:
        raise StepError(f"cabletracker_runner.py exited {returncode}")
    state[domain.name] = {"inputs": inputs, "target": target,
                          "synced_at": datetime.now().astimezone().isoformat(timespec="seconds")}
    return "synced"


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    log = Log()
    try:
        if args.convert_only and args.precheck_only:
            raise SyncError("--convert-only and --precheck-only exclude each other")
        project = project_directory(args.project_dir)
        config, credentials_name = load_global_config(project)
        if config is None:
            if not args.convert_only:
                log("online Issue Tracker sync is not enabled in 01-global.yaml "
                    "(common.mgmt.issue-tracker); nothing to do")
                return 0
            config = default_config("")
        credentials = project / credentials_name if credentials_name else None
        if not args.convert_only:
            check_credentials(credentials)
        monitor = monitor_output(project, args.project_dir is not None)
        if not (project / "99-output-p2p").is_dir():
            raise SyncError(f"{project / '99-output-p2p'} is missing; rerun DAY0-Prepare/01-a-setup.py")
    except SyncError as exc:
        log(f"ERROR: {exc}")
        return 2
    log.attach(monitor / LOG_NAME)
    lock = (monitor / ".issue-tracker-sync.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("another sync of this project is running; nothing done")
        lock.close()
        return 75
    try:
        selected = [config.domains[name] for name in DOMAINS
                    if (args.only in (None, name)) and config.domains[name].enabled]
        failed = False
        for domain in selected:
            output = monitor / NETWORK_DIRS[domain.name] / OUTPUT_SUBDIR
            try:
                output.mkdir(mode=0o750, parents=True, exist_ok=True)
                state_path = output / "state.json"
                state = read_state(state_path)
                outcome = handle_domain(domain, project=project, output=output, config=config,
                                        credentials=credentials, state=state, args=args, log=log)
            except SyncError as exc:
                log(f"ERROR: {exc}")
                return 2
            except StepError as exc:
                log(f"ERROR: {domain.name.upper()}: {exc}")
                failed = True
                continue
            if outcome == "no-input" and args.only == domain.name:
                log(f"ERROR: {domain.name.upper()}: no input to sync")
                return 2
            if outcome == "synced":
                _write_json({"schema": STATE_SCHEMA, domain.name: state[domain.name]}, state_path)
                log(f"{domain.name.upper()}: sync complete")
        return 1 if failed else 0
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
