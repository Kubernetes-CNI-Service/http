#!/usr/bin/env python3
"""Independent tree-owner worker for fixed Switch Status collection requests."""

from __future__ import annotations

import argparse
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
import copy
import csv
from contextlib import ExitStack
import ctypes
from datetime import datetime
import fcntl
import grp
import hashlib
import hmac
import inspect
import io
import ipaddress
import json
import math
import os
from pathlib import Path, PurePosixPath
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
import re
import select
import shlex
import shutil

HTTP_ROOT = Path(__file__).resolve().parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

from monitor.tools.switch_collection_gate import (
    CollectionGate,
    CollectionGateCancelled,
    CollectionGateError,
    NoActiveProjectError,
    active_project_identity,
    capture_dispatched_device_identities,
    collection_keys_for_scope,
    collector_inventory,
    with_server_inventory,
    filter_unchanged_dispatched_devices,
    project_inventory_targets,
)

try:
    from monitor.tools import auto_schedule_contract
except ImportError:
    auto_schedule_contract = None  # type: ignore[assignment]

TOOLS_ROOT = HTTP_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

from project_contract import (
    MIN_CONTINUOUS_INTERVAL_MINUTES,
    MAX_CONTINUOUS_INTERVAL_MINUTES,
    MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES,
    MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES,
    COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
    COLLECTION_CYCLE_MAX_SEQUENCE,
    COLLECTION_CYCLE_MAX_FAILED_DEVICES,
    COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES,
    YAML_BACKUP_FAILED_DEVICE_OPERATIONS,
    _validate_collection_cycle_legacy_result,
    active_project_dir,
    pointer_link_target,
    setup_collection_link_hop,
    build_collection_cycle_identity,
    canonical_collection_cycle_json,
    release_inventory_for_csv,
    recheck_release_inventory,
    collection_cycle_project_key,
    collection_cycle_source_slots,
    summarize_collection_cycle_results,
    validate_collection_cycle_sequence,
    validate_collection_cycle_identity,
    validate_collection_cycle_result,
    safe_load_global_yaml,
)
from operator_identity import ROOT_PARENT_MARKER, ROOT_PARENT_MARKER_VALUE
from tools.log_rotation import rotate as rotate_log_file


STATUS_DIR = HTTP_ROOT / "monitor/status"
# 11-load.py starts the worker with stdout appended to this file; under Docker supervisord writes it
WORKER_LOG = STATUS_DIR / "switch-collection.log"
REQUEST_FILE = STATUS_DIR / "switch-collection.request"
STATUS_FILE = STATUS_DIR / "switch-collection.status.json"
PID_FILE = STATUS_DIR / "switch-collection.pid"
YAML_BACKUP_STATUS_FILE = STATUS_DIR / "yaml-backup.status.json"
CONTINUOUS_STATUS_FILE = STATUS_DIR / "continuous-collection.status.json"
CONTINUOUS_BACKUP_STATUS_FILE = STATUS_DIR / "continuous-backup.status.json"
AUTO_SCHEDULE_STATUS_FILE = STATUS_DIR / "auto-schedule.status.json"
AUTO_SCHEDULE_ACKS_FILE = STATUS_DIR / "auto-schedule.acks.json"
ACTIVE_IDENTITY_FILE = STATUS_DIR / "active-identity.json"
YAML_BACKUP_SOCKET = STATUS_DIR / ".yaml-backup.sock"
YAML_BACKUP_SCRIPT = HTTP_ROOT / "ztp/backup/yaml-collect.py"
YAML_BACKUP_COOLDOWN_SECONDS = 10 * 60
MAX_PASSWORD_UTF8_BYTES = 256
MAX_PASSWORD_BYTES = MAX_PASSWORD_UTF8_BYTES
MAX_MEMORY_IPC_BYTES = 16_384
MAX_MEMORY_REQUEST_BYTES = MAX_MEMORY_IPC_BYTES
PLATFORM_PASSWORD_KEYS = ("eth", "spx", "ib", "nvl")
MAX_REQUEST_ACK_CACHE_ENTRIES = 256
MAX_ATTEMPT_OUTCOME_ENTRIES = 128
NEW_AUTO_ACTIONS = frozenset((
    "auto_schedule_apply",
    "auto_schedule_stop",
    "auto_schedule_clear_passwords",
    "manual_collect",
    "manual_yaml_backup",
))
TASK_RESULT_PREFIX = "[HTTP_ZTP_TASK_RESULT] "
MAX_TASK_RESULT_DEVICES = COLLECTION_CYCLE_MAX_FAILED_DEVICES
MAX_TASK_RESULT_TEXT_BYTES = COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES
HTML_SCRIPT = HTTP_ROOT / "monitor/generate-monitor-html.py"
SCRIPTS = {
    "ethernet": HTTP_ROOT / "ethernet/monitor/cron.sh",
    "spx": HTTP_ROOT / "spectrumX/monitor/cron.sh",
    "infiniband": HTTP_ROOT / "infiniband/monitor/cron.sh",
    "nvlink": HTTP_ROOT / "nvlink/monitor/cron.sh",
}
DEFAULT_COLLECTION_TIMEOUT = 4200  # 60 min fabric scan plus preparation, transfer and reporting
COLLECTOR_TERM_GRACE_SECONDS = 5.0
COLLECTOR_KILL_GRACE_SECONDS = 2.0
COLLECTOR_EXIT_POLL_SECONDS = 0.05

# Child task states and worker-owned terminal lifecycle outcomes are separate
# closed vocabularies.  A child may never assert a lifecycle outcome.
COLLECTION_SLOT_CHILD_STATES = ("success", "partial", "failed")
COLLECTION_SLOT_TERMINAL_OUTCOMES = (
    "accepted",
    "cancelled",
    "crashed",
    "worker_error",
    "missing_marker",
    "malformed_marker",
    "duplicate_marker",
    "extra_marker",
    "returncode_conflict",
    "artifact_mismatch",
    "identity_mismatch",
    # I-052: a Production slot whose frozen inventory has none of its device types; not run.
    "no_devices",
)
COLLECTION_CYCLE_COMPLETION_OUTCOMES = (
    "cycle_completed",
    "cycle_crashed",
)
assert not set(COLLECTION_SLOT_CHILD_STATES) & set(
    COLLECTION_SLOT_TERMINAL_OUTCOMES
)
assert not set(COLLECTION_CYCLE_COMPLETION_OUTCOMES) & set(
    COLLECTION_SLOT_CHILD_STATES
)
assert not set(COLLECTION_CYCLE_COMPLETION_OUTCOMES) & set(
    COLLECTION_SLOT_TERMINAL_OUTCOMES
)

COLLECTION_LANE = "collection"
BACKUP_LANE = "backup"
VALID_LANES = frozenset((COLLECTION_LANE, BACKUP_LANE))

_ACTIVE_COLLECTORS = {COLLECTION_LANE: None, BACKUP_LANE: None}
_ACTIVE_COLLECTOR_LOCK = threading.RLock()
_LANE_TASKS = {COLLECTION_LANE: None, BACKUP_LANE: None}
_LANE_TASK_ORIGINS = {COLLECTION_LANE: None, BACKUP_LANE: None}
_LANE_TASK_LOCK = threading.RLock()
_LANE_CANCEL = {
    COLLECTION_LANE: threading.Event(), BACKUP_LANE: threading.Event(),
}
_CONTINUOUS_STATE_LOCK = threading.RLock()
_SHUTDOWN_SIGNAL = None
_CONTINUOUS_COLLECTION_INTERVAL_SECONDS = 0
_CONTINUOUS_COLLECTION_NEXT_RUN = 0.0
_CONTINUOUS_COLLECTION_STOP_REQUESTED = False
_CONTINUOUS_BACKUP_PASSWORD = None
_CONTINUOUS_BACKUP_PASSWORDS: dict[str, str] | None = None
_CONTINUOUS_BACKUP_INTERVAL_SECONDS = 0
_CONTINUOUS_BACKUP_NEXT_RUN = 0.0
_CONTINUOUS_BACKUP_STOP_REQUESTED = False

_AUTO_SCHEDULE_LOCK = threading.RLock()
_AUTO_SCHEDULE_STATE: dict[str, object] | None = None
_RAM_PASSWORDS: dict[str, str | None] = {k: None for k in PLATFORM_PASSWORD_KEYS}
_REQUEST_ACK_CACHE: OrderedDict[tuple[str, str, int, str], dict[str, object]] = OrderedDict()
_ATTEMPT_OUTCOMES: OrderedDict[str, dict[str, object]] = OrderedDict()
_IPC_HMAC_KEY: bytes = secrets.token_bytes(32)
_LINK_RUN_SEQ: int = 0
_UFM_SLOW_THREAD: threading.Thread | None = None
_UFM_SLOW_PROCESS: subprocess.Popen | None = None
_UFM_SLOW_PROC_LOCK = threading.RLock()
_UFM_SLOW_CANCEL = threading.Event()
_SAFE_PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_COOLDOWN_STATUS_FIELDS = (
    "cooldown_seconds", "last_success_at", "next_allowed_epoch",
    "next_allowed_at",
)

_COLLECTION_CYCLE_RECORD_NAME = re.compile(
    r"^(?P<sequence>[0-9]{20})\.(?P<kind>start|launch|completion)\.json$"
)
# N11/N23 retention (v3.1.10 WP-4; OD-1 executed by default under 04 Q-122): each
# project/scope ledger keeps its newest 48 completed rounds plus the current one; the
# last successful and the last qualifying rounds are kept however old.
COLLECTION_CYCLE_RETENTION_ROUNDS = 48


class CollectionCycleHoldError(RuntimeError):
    """Persistent cycle evidence cannot safely admit another allocation."""


def _canonical_json_line(payload: object) -> bytes:
    return (
        json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def durable_publish_collection_cycle_json(path: Path, payload: object) -> None:
    """Durably publish one immutable private JSON record without clobbering."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(target.parent, 0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", dir=target.parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(_canonical_json_line(payload))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, target)
        os.chmod(target, 0o600)
        _fsync_directory(target.parent)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def _read_private_json(path: Path) -> object:
    descriptor = -1
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > 16 * 1024 * 1024
        ):
            raise ValueError("persistent cycle record is not a bounded regular file")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            return json.load(stream)
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _mint_cycle_run_token() -> str:
    """Mint the sole production cycle token authority."""
    return uuid.uuid4().hex


def redacted_collection_cycle_invocation_digest(
    argv: object,
    context: object,
    *,
    credential_argv_positions: object,
    credential_context_names: object,
) -> str:
    """Hash invocation metadata after caller-declared credential redaction.

    The caller is authoritative for which fields are credentials.  This
    function mechanically validates only the declaration's shape and applies
    it before hashing; the two-credential invariance test is the guarantee
    that the declared invocation does not create a durable credential oracle.
    """
    if not isinstance(argv, (list, tuple)) or not all(
        isinstance(value, str) for value in argv
    ):
        raise ValueError("collection cycle argv must be text values")
    if not isinstance(context, dict) or not all(
        isinstance(name, str) for name in context
    ):
        raise ValueError("collection cycle context must be a string-keyed mapping")
    if not isinstance(credential_argv_positions, (list, tuple)) or not isinstance(
        credential_context_names, (list, tuple)
    ):
        raise ValueError("credential redaction metadata must be sequences")
    positions = tuple(credential_argv_positions)
    names = tuple(credential_context_names)
    if bool(positions) != bool(names):
        raise ValueError("credential positions and names must be declared together")
    if len(set(positions)) != len(positions) or len(set(names)) != len(names):
        raise ValueError("credential redaction metadata contains duplicates")
    if any(
        isinstance(position, bool)
        or not isinstance(position, int)
        or position < 0
        or position >= len(argv)
        for position in positions
    ):
        raise ValueError("credential argv position is invalid")
    if any(not isinstance(name, str) or name not in context for name in names):
        raise ValueError("credential context name is invalid")
    redacted_argv = list(argv)
    redacted_context = dict(context)
    for position in positions:
        redacted_argv[position] = "<redacted>"
    for name in names:
        redacted_context[name] = "<redacted>"
    payload = {"argv": redacted_argv, "context": redacted_context}
    return hashlib.sha256(canonical_collection_cycle_json(payload)).hexdigest()


def _current_boot_identity() -> str:
    linux_boot = Path("/proc/sys/kernel/random/boot_id")
    if linux_boot.is_file():
        return linux_boot.read_text(encoding="ascii").strip()
    try:
        result = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.boottime"],
            text=True,
            capture_output=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is not None and not result.returncode and result.stdout.strip():
        return hashlib.sha256(result.stdout.strip().encode("utf-8")).hexdigest()
    # Sandboxed macOS can deny both sysctl and foreign-process inspection.
    # The wall-clock/monotonic delta is the boot epoch; minute quantisation
    # removes call jitter while remaining a reboot discriminator.
    boot_minute = int((time.time() - time.monotonic()) // 60)
    return hashlib.sha256(f"boot-minute:{boot_minute}".encode("ascii")).hexdigest()


def _process_start_identity(pid: int) -> str:
    linux_stat = Path(f"/proc/{pid}/stat")
    if linux_stat.is_file():
        fields = linux_stat.read_text(encoding="ascii").rsplit(")", 1)[1].split()
        if len(fields) < 20:
            raise ProcessLookupError(pid)
        return f"linux:{fields[19]}"
    if sys.platform == "darwin":
        # PROC_PIDTBSDINFO returns a 136-byte proc_bsdinfo whose final two
        # uint64 values are process start seconds and microseconds.
        library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        buffer = ctypes.create_string_buffer(136)
        size = library.proc_pidinfo(pid, 3, 0, buffer, len(buffer))
        if size != len(buffer):
            error = ctypes.get_errno()
            if error == 3:
                raise ProcessLookupError(pid)
            raise OSError(error, "proc_pidinfo failed")
        seconds, microseconds = struct.unpack_from("=QQ", buffer.raw, 120)
        return f"darwin:{seconds}.{microseconds:06d}"
    result = subprocess.run(
        ["/bin/ps", "-o", "lstart=", "-p", str(pid)],
        text=True,
        capture_output=True,
        timeout=2,
        check=False,
    )
    if result.returncode or not result.stdout.strip():
        raise ProcessLookupError(pid)
    return result.stdout.strip()


def inspect_collection_cycle_process(binding: object) -> str:
    """Return live/dead/unavailable for an exact coordinator binding."""
    try:
        if not isinstance(binding, dict):
            return "unavailable"
        pid = binding.get("pid")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return "unavailable"
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return "dead"
        except (PermissionError, OSError):
            return "unavailable"
        if _current_boot_identity() != binding.get("boot_id"):
            return "dead"
        if _process_start_identity(pid) != binding.get("process_start_time"):
            return "dead"
        return "live"
    except ProcessLookupError:
        return "dead"
    except Exception:
        return "unavailable"


def _validate_collection_cycle_run_result(
    value: object, identity: dict,
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {
        "identity", "outcomes", "summary"
    }:
        raise ValueError("collection cycle run result has invalid keys")
    validated_identity = validate_collection_cycle_identity(value["identity"])
    if validated_identity != identity:
        raise ValueError("collection cycle run result identity mismatch")
    raw_outcomes = value["outcomes"]
    include_spx = isinstance(raw_outcomes, list) and any(
        isinstance(item, dict) and item.get("source_slot") == "spx/prod" for item in raw_outcomes)
    slots = collection_cycle_source_slots(identity["scope"], include_spx=include_spx)
    if not isinstance(raw_outcomes, list) or len(raw_outcomes) != len(slots):
        raise ValueError("collection cycle outcome set does not match scope")
    outcomes = [
        validate_collection_slot_outcome(
            raw,
            expected_slot=slot,
            expected_context=identity,
        )
        for slot, raw in zip(slots, raw_outcomes)
    ]
    summary = value["summary"]
    can_summarize = all(item["outcome"] == "accepted" for item in outcomes) and all(
        item["child_result"]["schema_version"] == 2 for item in outcomes
    )
    if not can_summarize:
        if summary is not None:
            raise ValueError("nonaccepted collection cycle cannot carry a summary")
    else:
        if not isinstance(summary, dict):
            raise ValueError("accepted collection cycle requires a summary")
        expected = summarize_collection_cycle_results(
            identity,
            [item["child_result"] for item in outcomes],
            html_annotation=summary.get("html_annotation"), include_spx=include_spx,
        )
        if summary != expected:
            raise ValueError("collection cycle summary is not worker-derived")
        summary = expected
    return {
        "identity": validated_identity,
        "outcomes": outcomes,
        "summary": summary,
    }


class CollectionCycleStore:
    """Private immutable collection-cycle ledger bound to one held gate."""

    def __init__(self, *, gate: CollectionGate, source: str = "switch_collection"):
        self.gate = gate
        if source != "switch_collection":
            raise ValueError("collection cycle source is fixed")
        self.source = source
        self._require_gate()
        self.scope = gate.scope
        self.project_identity = gate.project
        self.project_key = collection_cycle_project_key(gate.project)
        self.root_status_dir = Path(gate.status_dir)
        self.status_dir = (
            self.root_status_dir / "collection-cycles" / self.project_key
            / self.scope / self.source
        )
        self.records_dir = self.status_dir / "records"
        self.witness_path = self.status_dir / "high-water.json"
        self.artifacts_dir = self.status_dir / "artifacts"
        self.retention_path = self.status_dir / "retention.json"
        self.retention_report_path = self.status_dir / "retention-report.json"

    def _require_gate(self) -> None:
        if (
            not isinstance(self.gate, CollectionGate)
            or self.gate.lane != COLLECTION_LANE
            or self.gate._lock_fd < 0
            or not self.gate.decision.allowed
        ):
            raise CollectionCycleHoldError(
                "collection cycle store requires an active allowed collection gate"
            )

    @staticmethod
    def _sequence_name(sequence: int, kind: str) -> str:
        validate_collection_cycle_sequence(sequence)
        if kind not in {"start", "launch", "completion"}:
            raise ValueError("invalid collection cycle record kind")
        return f"{sequence:020d}.{kind}.json"

    def start_path(self, sequence: int) -> Path:
        return self.records_dir / self._sequence_name(sequence, "start")

    def launch_path(self, sequence: int) -> Path:
        return self.records_dir / self._sequence_name(sequence, "launch")

    def completion_path(self, sequence: int) -> Path:
        return self.records_dir / self._sequence_name(sequence, "completion")

    def _read_witness(self) -> int | None:
        try:
            payload = _read_private_json(self.witness_path)
        except FileNotFoundError:
            return None
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise CollectionCycleHoldError("witness corrupt") from exc
        if (
            not isinstance(payload, dict)
            or set(payload) != {"high_water"}
        ):
            raise CollectionCycleHoldError("witness corrupt")
        value = payload["high_water"]
        try:
            return validate_collection_cycle_sequence(value)
        except ValueError as exc:
            raise CollectionCycleHoldError("witness corrupt") from exc

    def _write_witness(self, sequence: int) -> None:
        self._require_gate()
        sequence = validate_collection_cycle_sequence(sequence)
        current = self._read_witness()
        if current is not None and sequence <= current:
            raise ValueError("collection cycle witness must strictly increase")
        self.status_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.status_dir, 0o700)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".high-water.", dir=self.status_dir
        )
        temporary = Path(temporary_name)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                descriptor = -1
                stream.write(_canonical_json_line({"high_water": sequence}))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.witness_path)
            os.chmod(self.witness_path, 0o600)
            _fsync_directory(self.status_dir)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            temporary.unlink(missing_ok=True)

    def _publish_start(self, identity: dict) -> dict:
        self._require_gate()
        validated = validate_collection_cycle_identity(identity)
        durable_publish_collection_cycle_json(
            self.start_path(validated["sequence"]),
            {"schema_version": 1, "kind": "start", "identity": validated},
        )
        return validated

    def _validate_identity_for_store(self, identity: object) -> dict:
        validated = validate_collection_cycle_identity(identity)
        if (
            validated["project_key"] != self.project_key
            or validated["scope"] != self.scope
            or validated["source"] != self.source
        ):
            raise ValueError("collection cycle identity does not belong to store")
        return validated

    def _validate_start_record(self, payload: object, sequence: int) -> dict:
        if not isinstance(payload, dict) or set(payload) != {
            "schema_version", "kind", "identity"
        } or payload.get("schema_version") != 1 or payload.get("kind") != "start":
            raise CollectionCycleHoldError("invalid start record")
        try:
            identity = self._validate_identity_for_store(payload["identity"])
        except ValueError as exc:
            raise CollectionCycleHoldError("invalid start record") from exc
        if identity["sequence"] != sequence:
            raise CollectionCycleHoldError("start identity association mismatch")
        return identity

    def _validate_launch_record(
        self, payload: object, identity: dict,
    ) -> dict[str, object]:
        if not isinstance(payload, dict) or set(payload) != {
            "schema_version", "kind", "identity", "pid", "boot_id",
            "process_start_time", "invocation_digest",
        } or payload.get("schema_version") != 1 or payload.get("kind") != "launch":
            raise CollectionCycleHoldError("invalid launch record")
        try:
            launch_identity = self._validate_identity_for_store(payload["identity"])
        except ValueError as exc:
            raise CollectionCycleHoldError("invalid launch record") from exc
        if launch_identity != identity:
            raise CollectionCycleHoldError("launch identity association mismatch")
        if (
            isinstance(payload["pid"], bool)
            or not isinstance(payload["pid"], int)
            or payload["pid"] <= 0
            or not isinstance(payload["boot_id"], str)
            or not payload["boot_id"]
            or not isinstance(payload["process_start_time"], str)
            or not payload["process_start_time"]
            or not isinstance(payload["invocation_digest"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", payload["invocation_digest"])
        ):
            raise CollectionCycleHoldError("invalid launch record")
        return dict(payload)

    def _validate_completion_record(
        self, payload: object, identity: dict,
    ) -> dict[str, object]:
        if not isinstance(payload, dict) or set(payload) != {
            "schema_version", "kind", "identity", "outcome", "run_result"
        } or payload.get("schema_version") != 1 or payload.get("kind") != "completion":
            raise CollectionCycleHoldError("invalid completion record")
        try:
            completion_identity = self._validate_identity_for_store(
                payload["identity"]
            )
        except ValueError as exc:
            raise CollectionCycleHoldError("invalid completion record") from exc
        if completion_identity != identity:
            raise CollectionCycleHoldError("completion identity association mismatch")
        outcome = payload["outcome"]
        if outcome not in COLLECTION_CYCLE_COMPLETION_OUTCOMES:
            raise CollectionCycleHoldError("invalid completion record")
        if outcome == "cycle_crashed":
            if payload["run_result"] is not None:
                raise CollectionCycleHoldError("invalid crashed completion")
            return dict(payload)
        try:
            run_result = _validate_collection_cycle_run_result(
                payload["run_result"], identity
            )
        except ValueError as exc:
            raise CollectionCycleHoldError("invalid completed result") from exc
        return {**payload, "run_result": run_result}

    def _record_groups(self) -> dict[int, dict[str, Path]]:
        if not self.records_dir.exists():
            return {}
        if not self.records_dir.is_dir():
            raise CollectionCycleHoldError("cycle record path is not a directory")
        groups: dict[int, dict[str, Path]] = {}
        for path in self.records_dir.iterdir():
            match = _COLLECTION_CYCLE_RECORD_NAME.fullmatch(path.name)
            if match is None or not path.is_file():
                raise CollectionCycleHoldError("unexpected cycle record filename")
            sequence = int(match.group("sequence"))
            try:
                validate_collection_cycle_sequence(sequence)
            except ValueError as exc:
                raise CollectionCycleHoldError("invalid cycle record sequence") from exc
            kind = match.group("kind")
            if kind in groups.setdefault(sequence, {}):
                raise CollectionCycleHoldError("duplicate cycle record kind")
            groups[sequence][kind] = path
        return groups

    def _scan_and_reconcile(self, process_inspector) -> tuple[int, frozenset[str]]:
        groups = self._record_groups()
        witness = self._read_witness()
        floor, kept = self._read_retention()
        # N11: a round at or below the retention floor that is not kept is a removal
        # in progress; prune_retained finishes it.  Every other round must be present.
        groups = {
            sequence: records for sequence, records in groups.items()
            if sequence > floor or sequence in kept
        }
        if not groups:
            if witness is None:
                return 0, frozenset()
            raise CollectionCycleHoldError("witness has no matching start")
        if witness is None:
            raise CollectionCycleHoldError("witness absent with records")
        maximum = max(groups)
        if witness < maximum:
            raise CollectionCycleHoldError("witness below record maximum")
        if witness > maximum:
            raise CollectionCycleHoldError("record maximum below witness")
        expected = [*sorted(kept), *range(floor + 1, maximum + 1)]
        if sorted(groups) != expected:
            raise CollectionCycleHoldError("record gap")
        seen_tokens: set[str] = set()
        unfinished: tuple[dict, dict] | None = None
        for sequence in expected:
            records = groups[sequence]
            if "start" not in records:
                raise CollectionCycleHoldError("orphan cycle record")
            try:
                start_payload = _read_private_json(records["start"])
            except Exception as exc:
                raise CollectionCycleHoldError("invalid start record") from exc
            identity = self._validate_start_record(start_payload, sequence)
            if identity["run_token"] in seen_tokens:
                raise CollectionCycleHoldError("duplicate cycle run token")
            seen_tokens.add(identity["run_token"])
            launch = None
            if "launch" in records:
                try:
                    launch = self._validate_launch_record(
                        _read_private_json(records["launch"]), identity
                    )
                except CollectionCycleHoldError:
                    raise
                except Exception as exc:
                    raise CollectionCycleHoldError("invalid launch record") from exc
            completion = None
            if "completion" in records:
                if launch is None:
                    raise CollectionCycleHoldError("orphan completion record")
                try:
                    completion = self._validate_completion_record(
                        _read_private_json(records["completion"]), identity
                    )
                except CollectionCycleHoldError:
                    raise
                except Exception as exc:
                    raise CollectionCycleHoldError("invalid completion record") from exc
            if completion is None:
                if sequence != maximum:
                    raise CollectionCycleHoldError("record gap")
                if launch is None:
                    raise CollectionCycleHoldError("launch record missing")
                unfinished = (identity, launch)
        if unfinished is not None:
            identity, launch = unfinished
            binding = {
                **identity,
                **{
                    name: launch[name]
                    for name in (
                        "pid", "boot_id", "process_start_time",
                        "invocation_digest",
                    )
                },
            }
            try:
                state = process_inspector(binding)
            except Exception as exc:
                raise CollectionCycleHoldError(
                    "process inspection unavailable"
                ) from exc
            if state == "live":
                raise CollectionCycleHoldError("exact-token child live")
            if state != "dead":
                raise CollectionCycleHoldError("process inspection unavailable")
            self._publish_crashed_completion(identity)
        return witness, frozenset(seen_tokens)

    def allocate_start(
        self, *, process_inspector=inspect_collection_cycle_process,
    ) -> dict:
        self._require_gate()
        old_high_water, seen_tokens = self._scan_and_reconcile(process_inspector)
        sequence = validate_collection_cycle_sequence(old_high_water + 1)
        run_token = _mint_cycle_run_token()
        # A local-chain check is sufficient: project_key and scope are both
        # inside the cycle identity, so the same token under another key root
        # cannot collide the derived cycle_id.  Cross-root scanning would add
        # coupling without strengthening identity uniqueness.
        if run_token in seen_tokens:
            raise CollectionCycleHoldError("run_token_collision")
        self._write_witness(sequence)
        identity = build_collection_cycle_identity(
            self.project_identity,
            self.scope,
            sequence,
            run_token,
        )
        start = self._publish_start(identity)
        # N11-O1 (a): the writer prunes once after it created this round, under the same gate.
        # Retention never decides a round; a failed prune is retried by the next round.
        try:
            self.prune_retained()
        except (OSError, ValueError, CollectionCycleHoldError) as exc:
            print(
                f"[{timestamp()}] [WARN] collection cycle retention skipped: {exc}",
                file=sys.stderr, flush=True,
            )
        return start

    def publish_launch(
        self,
        start: object,
        *,
        pid: object,
        boot_id: object,
        process_start_time: object,
        argv: object,
        context: object,
        credential_argv_positions: object,
        credential_context_names: object,
    ) -> dict[str, object]:
        self._require_gate()
        identity = self._validate_identity_for_store(start)
        if (
            isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
            or not isinstance(boot_id, str) or not boot_id
            or not isinstance(process_start_time, str) or not process_start_time
        ):
            raise ValueError("collection cycle process binding is invalid")
        record = {
            "schema_version": 1,
            "kind": "launch",
            "identity": identity,
            "pid": pid,
            "boot_id": boot_id,
            "process_start_time": process_start_time,
            "invocation_digest": redacted_collection_cycle_invocation_digest(
                argv,
                context,
                credential_argv_positions=credential_argv_positions,
                credential_context_names=credential_context_names,
            ),
        }
        durable_publish_collection_cycle_json(
            self.launch_path(identity["sequence"]), record
        )
        return record

    def publish_completion(
        self, start: object, run_result: object,
    ) -> dict[str, object]:
        self._require_gate()
        identity = self._validate_identity_for_store(start)
        validated_result = _validate_collection_cycle_run_result(
            run_result, identity
        )
        record = {
            "schema_version": 1,
            "kind": "completion",
            "identity": identity,
            "outcome": "cycle_completed",
            "run_result": validated_result,
        }
        durable_publish_collection_cycle_json(
            self.completion_path(identity["sequence"]), record
        )
        return record

    def _publish_crashed_completion(self, start: object) -> dict[str, object]:
        self._require_gate()
        identity = self._validate_identity_for_store(start)
        record = {
            "schema_version": 1,
            "kind": "completion",
            "identity": identity,
            "outcome": "cycle_crashed",
            "run_result": None,
        }
        durable_publish_collection_cycle_json(
            self.completion_path(identity["sequence"]), record
        )
        return record

    def _require_real_ledger_path(self) -> None:
        current = self.root_status_dir
        for part in (
            "collection-cycles", self.project_key, self.scope, self.source,
        ):
            current = current / part
            if current.is_symlink() or not current.is_dir():
                raise CollectionCycleHoldError("cycle ledger path is not a real directory")
        for child in (self.records_dir, self.artifacts_dir):
            if child.is_symlink() or (child.exists() and not child.is_dir()):
                raise CollectionCycleHoldError("cycle ledger path is not a real directory")

    def _read_retention(self) -> tuple[int, frozenset[int]]:
        try:
            payload = _read_private_json(self.retention_path)
        except FileNotFoundError:
            return 0, frozenset()
        except (OSError, ValueError) as exc:
            raise CollectionCycleHoldError("retention record corrupt") from exc
        if (
            not isinstance(payload, dict)
            or set(payload) != {"schema_version", "pruned_through", "kept"}
            or payload["schema_version"] != 1
            or not isinstance(payload["kept"], list)
        ):
            raise CollectionCycleHoldError("retention record corrupt")
        try:
            floor = validate_collection_cycle_sequence(payload["pruned_through"])
            kept = [validate_collection_cycle_sequence(item) for item in payload["kept"]]
        except ValueError as exc:
            raise CollectionCycleHoldError("retention record corrupt") from exc
        if kept != sorted(set(kept)) or any(item > floor for item in kept):
            raise CollectionCycleHoldError("retention record corrupt")
        return floor, frozenset(kept)

    def _replace_private_json(self, path: Path, payload: object) -> None:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", dir=self.status_dir
        )
        temporary = Path(temporary_name)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                descriptor = -1
                stream.write(_canonical_json_line(payload))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            _fsync_directory(self.status_dir)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            temporary.unlink(missing_ok=True)

    def prune_retained(
        self, keep: int = COLLECTION_CYCLE_RETENTION_ROUNDS,
    ) -> dict[str, object] | None:
        """Remove whole old rounds of this ledger under the held gate (N11/N23, guide WP-4).

        Rounds are chosen by their ledger sequence, never by a name or an mtime, and only
        complete terminal rounds of this project/scope/source are candidates.  The current
        round, the newest ``keep`` completed rounds, the last successful round and the last
        qualifying round stay (OD-1).  A round whose artifact entry is a link or not a
        directory is kept and never followed.  The new floor is made durable before
        anything is removed, so a removal that fails stays below the floor and the next
        round finishes it.  At most ``keep`` rounds go per pass.  The floor record is what
        _scan_and_reconcile accepts (owner 04 Q-147: (a)); the report is only a record.
        """
        self._require_gate()
        self._require_real_ledger_path()
        witness = self._read_witness()
        floor, kept = self._read_retention()
        groups = self._record_groups()
        if witness is None:
            return None
        new_floor = max(floor, witness - keep - 1)
        retained = sorted(item for item in groups if item > floor or item in kept)
        leftovers = sorted(item for item in groups if item <= floor and item not in kept)
        if new_floor == floor and not kept and not leftovers:
            return None
        success = qualifying = None
        for sequence in reversed(retained):
            records = groups[sequence]
            if success is not None and qualifying is not None:
                break
            if "completion" not in records:
                continue
            identity = self._validate_start_record(
                _read_private_json(records["start"]), sequence
            )
            completion = self._validate_completion_record(
                _read_private_json(records["completion"]), identity
            )
            if completion["outcome"] != "cycle_completed":
                continue
            run_result = completion["run_result"]
            outcomes = [item["outcome"] for item in run_result["outcomes"]]
            if success is None and set(outcomes) <= {"accepted", "no_devices"} and any(
                item["outcome"] == "accepted"
                and item["child_result"]["state"] != "failed"
                and item["child_result"]["succeeded"] > 0
                for item in run_result["outcomes"]
            ):
                success = sequence
            if (
                qualifying is None and run_result["summary"] is not None
                and run_result["summary"]["qualifying"]
            ):
                qualifying = sequence
        new_kept = {
            item for item in (success, qualifying)
            if item is not None and item <= new_floor
        }
        for sequence in retained:
            artifact = self.artifacts_dir / f"{sequence:020d}"
            if sequence <= new_floor and (
                set(groups[sequence]) != {"start", "launch", "completion"}
                or artifact.is_symlink()
                or (artifact.exists() and not artifact.is_dir())
            ):
                new_kept.add(sequence)
        remove = sorted(
            item for item in leftovers + retained
            if item <= new_floor and item not in new_kept
        )
        if len(remove) > keep:
            # Review S5: at most ``keep`` rounds per pass, so a first pass over a long
            # history does not hold this round up; later rounds take the rest.
            remove = remove[:keep]
            new_floor = max(floor, remove[-1])
            new_kept = {item for item in new_kept if item <= new_floor}
        if new_floor == floor and new_kept == set(kept) and not remove:
            return None
        self._require_gate()
        if (
            self._read_witness() != witness
            or self._read_retention() != (floor, kept)
            or self._record_groups() != groups
        ):
            raise CollectionCycleHoldError("cycle ledger changed during retention")
        if (new_floor, new_kept) != (floor, set(kept)):
            self._replace_private_json(self.retention_path, {
                "schema_version": 1, "pruned_through": new_floor, "kept": sorted(new_kept),
            })
        removed, errors = [], []
        for sequence in sorted(remove):
            self._require_gate()
            artifact = self.artifacts_dir / f"{sequence:020d}"
            try:
                if artifact.is_symlink() or (artifact.exists() and not artifact.is_dir()):
                    raise OSError("artifact entry is not a real directory")
                if artifact.exists():
                    shutil.rmtree(artifact)
                for kind in ("completion", "launch", "start"):
                    if kind in groups[sequence]:
                        groups[sequence][kind].unlink(missing_ok=True)
            except OSError as exc:
                errors.append({"sequence": sequence, "error": str(exc)[-300:]})
                continue
            removed.append(sequence)
        _fsync_directory(self.records_dir)
        report = {
            "schema_version": 1, "at": timestamp(), "keep": keep,
            "pruned_through": new_floor, "kept": sorted(new_kept),
            "removed": removed, "errors": errors,
        }
        self._replace_private_json(self.retention_report_path, report)
        return report

    def qualifying_completions(self) -> list[dict]:
        groups = self._record_groups()
        summaries = []
        for sequence in sorted(groups):
            records = groups[sequence]
            if "start" not in records or "completion" not in records:
                continue
            identity = self._validate_start_record(
                _read_private_json(records["start"]), sequence
            )
            completion = self._validate_completion_record(
                _read_private_json(records["completion"]), identity
            )
            run_result = completion["run_result"]
            if (
                completion["outcome"] == "cycle_completed"
                and run_result is not None
                and run_result["summary"] is not None
                and run_result["summary"]["qualifying"]
            ):
                summaries.append(run_result["summary"])
        return summaries


def timestamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _write_status_file(path: Path, prefix: str, state: str, **extra) -> None:
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {"state": state, "updated_at": timestamp(), **extra}
    descriptor, temporary = tempfile.mkstemp(prefix=prefix, dir=STATUS_DIR)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _active_cooldown_fields(path: Path) -> dict:
    """Preserve an unexpired cooldown while a status moves through other states."""
    descriptor = -1
    try:
        flags = (
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > 64 * 1024
        ):
            return {}
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            payload = json.load(stream)
        if not isinstance(payload, dict):
            return {}
        next_epoch = payload.get("next_allowed_epoch")
        if (
            isinstance(next_epoch, bool)
            or not isinstance(next_epoch, (int, float))
            or not math.isfinite(float(next_epoch))
            or float(next_epoch) <= time.time()
        ):
            return {}
        return {
            name: payload[name]
            for name in _COOLDOWN_STATUS_FIELDS if name in payload
        }
    except (OSError, OverflowError, TypeError, ValueError, json.JSONDecodeError):
        return {}
    finally:
        if descriptor >= 0:
            os.close(descriptor)


_PROGRESS_LOCK = threading.Lock()
_PROGRESS_PREFIX = "[HTTP_ZTP_PROGRESS] "


def _task_progress(lane: str, category: str) -> dict:
    automatic = _LANE_TASK_ORIGINS.get(lane) == "continuous"
    return {"category": category, "trigger": "auto" if automatic else "manual", "networks": {}}


def _retain_progress(path: Path, state: str, status: dict) -> None:
    if state not in {"failed", "success", "partial"} or "started_at" not in status:
        return
    try:
        prior = json.loads(path.read_text())
        if prior.get("started_at") == status["started_at"] and prior.get("progress"):
            status["progress"] = prior["progress"]
    except (OSError, ValueError, AttributeError):
        pass


def _publish_progress(backup: bool, updates: dict, log_path: Path, elapsed: int | None) -> None:
    path = YAML_BACKUP_STATUS_FILE if backup else STATUS_FILE
    with _PROGRESS_LOCK:
        try:
            status = json.loads(path.read_text())
            if status.get("state") != "collecting" or not isinstance(status.get("progress"), dict):
                return
            networks = status["progress"]["networks"]
            for network, event in updates.items():
                row = networks.setdefault(network, {})
                row.update(event, updated_at=timestamp())
                if elapsed is not None:
                    row.update(log_path=str(log_path), elapsed_seconds=elapsed)
                else:
                    row.setdefault("log_path", str(log_path))
                if "planned" in row:
                    row["remaining"] = row["planned"] - row["succeeded"] - row["failed_count"]
            status.pop("updated_at", None)
            _write_status_file(path, ".task-progress.", **status)
        except (OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
            print(f"[WARN] cannot update task progress: {exc}",file=sys.stderr,flush=True)


class _TaskOutput:
    """Tail completed lines via pread, without changing the child's file offset or evidence."""
    def __init__(self, directory: Path, *, backup: bool = False, ufm: bool = False):
        self.directory = directory
        self.backup = backup
        self.ufm = ufm
        self.area = directory.parent.name
        self.log_path = STATUS_DIR / "yaml-backup.log" if backup else directory / "cronjob.log"
        if not backup and not self.log_path.exists() and (directory / "project-files").is_dir():
            self.log_path = directory / "project-files/99-output-monitor" / self.area / "cronjob.log"
        self.offsets = [0,0]
        self.started = time.monotonic()
        self.last_progress = -1
        self.networks = set()
        self.phase_starts = {}

    def pump(self, stdout_file, stderr_file, final=False):
        lines, updates = [], {}
        elapsed = int(time.monotonic() - self.started)
        for i, stream in enumerate((stdout_file,stderr_file)):
            fd = stream.fileno()
            fresh = os.pread(fd, max(0,os.fstat(fd).st_size-self.offsets[i]), self.offsets[i])
            if not final:
                fresh = fresh[:fresh.rfind(b"\n")+1]
            self.offsets[i] += len(fresh)
            for line in fresh.decode("utf-8","replace").splitlines():
                prefix = "[stderr] " if i else ""
                if self.ufm:
                    prefix += "[UFM] "
                lines.append(f"[{timestamp()}] {prefix}{line}")
                if not i and line.startswith(_PROGRESS_PREFIX):
                    try:
                        event = json.loads(line[len(_PROGRESS_PREFIX):])
                        network = event["network"]
                        if network not in (("eth","spx","ib","nvl") if self.backup else (self.area,)):
                            continue
                        fields = {k:event[k] for k in ("planned","succeeded","failed_count")}
                        if any(type(n) is not int or n < 0 for n in fields.values()):
                            continue
                        if fields["planned"] < fields["succeeded"]+fields["failed_count"]:
                            continue
                        if event["phase"] not in {"ssh","collect","read startup.yaml","save","publish","parse","validate","refresh","complete","wait"}:
                            continue
                        prior, begin = self.phase_starts.get(network, (None,0))
                        if prior != event["phase"]:
                            lines.append(f"[{timestamp()}] {network} phase={event['phase']} previous={prior} duration={elapsed-begin}s")
                            self.phase_starts[network] = event["phase"], elapsed
                        updates[network] = dict(fields, phase=event["phase"])
                        self.networks.add(network)
                    except (KeyError,ValueError,TypeError):
                        continue
        if lines:
            if not self.backup:
                _append_lane_cron_log(self.directory,self.area,"",stream_lines=lines)
            else:
                try:
                    fd = os.open(self.log_path, os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,"a",encoding="utf-8") as stream:
                        stream.write("\n".join(lines)+"\n")
                    rotate_log_file(self.log_path)
                except OSError as exc:
                    print(f"[WARN] cannot append backup log: {exc}",file=sys.stderr,flush=True)
        if not self.ufm and self.networks and (updates or final or elapsed-self.last_progress >= 5):
            for net in self.networks:
                updates.setdefault(net,{})
            _publish_progress(self.backup,updates,self.log_path,elapsed)
            self.last_progress = elapsed


def write_status(state: str, **extra) -> None:
    retained = _active_cooldown_fields(STATUS_FILE)
    retained.update(extra)
    _retain_progress(STATUS_FILE, state, retained)
    _write_status_file(STATUS_FILE, ".switch-collection.", state, **retained)


def write_yaml_backup_status(state: str, **extra) -> None:
    retained = _active_cooldown_fields(YAML_BACKUP_STATUS_FILE)
    retained.update(extra)
    _retain_progress(YAML_BACKUP_STATUS_FILE, state, retained)
    _write_status_file(YAML_BACKUP_STATUS_FILE, ".yaml-backup.", state, **retained)


def write_continuous_status(state: str, **extra) -> None:
    _write_status_file(
        CONTINUOUS_STATUS_FILE, ".continuous-collection.", state, **extra,
    )


def write_continuous_backup_status(state: str, **extra) -> None:
    _write_status_file(
        CONTINUOUS_BACKUP_STATUS_FILE, ".continuous-backup.", state, **extra,
    )


def _require_auto_schedule_contract():
    global auto_schedule_contract
    if auto_schedule_contract is None:
        from monitor.tools import auto_schedule_contract as _loaded_asc
        auto_schedule_contract = _loaded_asc
    return auto_schedule_contract


def _validated_password(value) -> str:
    if not isinstance(value, str):
        raise ValueError("password must be text")
    payload = value.encode("utf-8", errors="strict")
    if len(payload) > MAX_PASSWORD_UTF8_BYTES:
        raise ValueError(f"password exceeds {MAX_PASSWORD_UTF8_BYTES} bytes")
    if any(marker in value for marker in ("\x00", "\r", "\n")):
        raise ValueError("password contains a forbidden control character")
    return value


def _validated_passwords_map(value) -> dict[str, str]:
    if not isinstance(value, dict) or not set(value).issubset(PLATFORM_PASSWORD_KEYS):
        raise ValueError("passwords must be an eth/spx/ib/nvl mapping")
    return {
        key: _validated_password(value[key])
        for key in PLATFORM_PASSWORD_KEYS
        if key in value
    }


def _decode_new_auto_schedule_ipc(message: dict, payload_len: int) -> dict:
    asc = _require_auto_schedule_contract()
    action = message["action"]
    allowed_keys = {
        "action",
        "request_id",
        "attempt_nonce",
        "params_sha256",
        "expected_project",
        "expected_scope",
        "expected_activation_epoch",
        "expected_schedule_version",
        "selected_categories",
        "intervals",
        "platforms",
        "passwords",
    }
    if not set(message).issubset(allowed_keys):
        raise ValueError(f"unsupported keys in {action} request")

    req_id = message.get("request_id")
    if req_id is None:
        req_id = uuid.uuid4().hex
    elif not isinstance(req_id, str) or not _SAFE_REQUEST_ID_RE.fullmatch(req_id):
        raise ValueError("invalid request_id in IPC request")

    attempt_nonce = message.get("attempt_nonce")
    if attempt_nonce is not None and (
        not isinstance(attempt_nonce, str) or len(attempt_nonce) > 128
    ):
        raise ValueError("invalid attempt_nonce in IPC request")

    params_sha = message.get("params_sha256")
    if params_sha is not None and (
        not isinstance(params_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", params_sha)
    ):
        raise ValueError("invalid params_sha256 in IPC request")

    exp_proj = message.get("expected_project")
    if exp_proj is not None and (not isinstance(exp_proj, str) or not exp_proj.strip()):
        raise ValueError("invalid expected_project in IPC request")

    exp_scope = message.get("expected_scope")
    if exp_scope is not None and (not isinstance(exp_scope, str) or not exp_scope.strip()):
        raise ValueError("invalid expected_scope in IPC request")

    exp_epoch = message.get("expected_activation_epoch")
    if exp_epoch is not None and (isinstance(exp_epoch, bool) or not isinstance(exp_epoch, int) or exp_epoch < 1):
        raise ValueError("invalid expected_activation_epoch in IPC request")

    exp_ver = message.get("expected_schedule_version")
    if exp_ver is not None and (isinstance(exp_ver, bool) or not isinstance(exp_ver, int) or exp_ver < 0):
        raise ValueError("invalid expected_schedule_version in IPC request")

    raw_pw = message.get("passwords")
    if raw_pw is not None and action not in {"auto_schedule_apply", "manual_yaml_backup"}:
        raise ValueError(f"{action} does not accept passwords")
    validated_pws = asc.validate_password_batch(
        raw_pw if isinstance(raw_pw, dict) else (None if raw_pw is None else {"_invalid": raw_pw}),
        ipc_bytes_len=payload_len,
    )

    selected_categories: list[str] = []
    intervals: dict[str, int] = {}
    platforms: list[str] = []

    if action == "auto_schedule_apply":
        raw_sel = message.get("selected_categories")
        raw_iv = message.get("intervals")
        if not isinstance(raw_sel, list) or not isinstance(raw_iv, dict):
            raise ValueError("auto_schedule_apply requires selected_categories list and intervals object")
        validated_iv = asc.validate_apply_selection(raw_sel, raw_iv)
        selected_categories = list(validated_iv.keys())
        intervals = validated_iv
    elif action == "auto_schedule_stop":
        raw_sel = message.get("selected_categories")
        if not isinstance(raw_sel, list):
            raise ValueError("auto_schedule_stop requires selected_categories list")
        selected_categories = list(asc.validate_stop_selection(raw_sel))
    elif action == "auto_schedule_clear_passwords":
        raw_plats = message.get("platforms")
        if raw_plats is None:
            platforms = list(PLATFORM_PASSWORD_KEYS)
        else:
            if not isinstance(raw_plats, list) or not raw_plats:
                raise ValueError("platforms must be a non-empty list")
            for rp in raw_plats:
                if not isinstance(rp, str) or rp.strip().casefold() not in PLATFORM_PASSWORD_KEYS:
                    raise ValueError(f"unsupported password platform: {rp!r}")
                p = rp.strip().casefold()
                if p not in platforms:
                    platforms.append(p)

    return {
        "action": action,
        "request_id": req_id,
        "attempt_nonce": attempt_nonce,
        "params_sha256": params_sha,
        "expected_project": exp_proj,
        "expected_scope": exp_scope,
        "expected_activation_epoch": exp_epoch,
        "expected_schedule_version": exp_ver,
        "selected_categories": selected_categories,
        "intervals": intervals,
        "platforms": platforms,
        "passwords": validated_pws,
    }


def decode_yaml_backup_request(payload: bytes) -> dict:
    """Decode one strict in-memory CGI request without logging its secret."""
    if not isinstance(payload, bytes) or len(payload) > MAX_MEMORY_REQUEST_BYTES:
        raise ValueError("invalid YAML backup request size")
    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid YAML backup request JSON") from exc
    if not isinstance(message, dict) or not isinstance(message.get("action"), str):
        raise ValueError("invalid YAML backup request schema")
    action = message["action"]
    if action in NEW_AUTO_ACTIONS:
        return _decode_new_auto_schedule_ipc(message, len(payload))
    if action == "yaml_backup":
        if set(message) == {"action", "password"}:
            return {"action": action, "password": _validated_password(message["password"])}
        if "passwords" in message and set(message).issubset({"action", "password", "passwords"}):
            pw_map = _validated_passwords_map(message["passwords"])
            if not pw_map and "password" not in message:
                raise ValueError("invalid YAML backup request schema")
            shared_pw = _validated_password(message.get("password", ""))
            decoded = {"action": action, "password": shared_pw}
            if pw_map:
                decoded["passwords"] = pw_map
            return decoded
        raise ValueError("invalid YAML backup request schema")
    if action == "continuous_collection_start":
        if set(message) != {"action", "interval_minutes"}:
            raise ValueError("invalid continuous collection request schema")
        interval = _validated_interval(message, action)
        return {
            "action": action,
            "interval_minutes": interval,
        }
    if action == "continuous_backup_start":
        if set(message) == {"action", "password", "interval_minutes"}:
            interval = _validated_interval(message, action)
            return {
                "action": action,
                "password": _validated_password(message["password"]),
                "interval_minutes": interval,
            }
        if (
            "passwords" in message
            and "interval_minutes" in message
            and set(message).issubset({"action", "password", "passwords", "interval_minutes"})
        ):
            interval = _validated_interval(message, action)
            pw_map = _validated_passwords_map(message["passwords"])
            if not pw_map and "password" not in message:
                raise ValueError("invalid continuous backup request schema")
            shared_pw = _validated_password(message.get("password", ""))
            decoded = {
                "action": action,
                "password": shared_pw,
                "interval_minutes": interval,
            }
            if pw_map:
                decoded["passwords"] = pw_map
            return decoded
        raise ValueError("invalid continuous backup request schema")
    if action in {
        "continuous_collection_stop", "continuous_backup_stop",
    } and set(message) == {"action"}:
        return {"action": action}
    raise ValueError("unsupported YAML backup request action")


def open_memory_socket(path: Path = YAML_BACKUP_SOCKET):
    """Bind the root worker's private datagram endpoint for the CGI."""
    if sys.platform == "darwin" and os.geteuid() != 0:
        # macOS is configuration-generation/test mode only; its sandbox can
        # reject filesystem AF_UNIX binds.  Keep the worker lifecycle testable
        # without publishing a control endpoint that cannot be served there.
        class DisabledMemorySocket:
            def recv(self, _size):
                raise BlockingIOError()

            def close(self):
                return None

        return DisabledMemorySocket(), None
    path = Path(path)
    if os.path.lexists(path):
        metadata = os.lstat(path)
        if (
            not stat.S_ISSOCK(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid()
        ):
            raise OSError(f"unsafe existing YAML backup socket: {path}")
        path.unlink()
    endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        endpoint.bind(str(path))
        os.chmod(path, 0o660)
        if os.geteuid() == 0:
            os.chown(path, 0, grp.getgrnam("www-data").gr_gid)
        else:
            try:
                os.chown(path, -1, grp.getgrnam("www-data").gr_gid)
            except (KeyError, PermissionError):
                pass
        metadata = os.lstat(path)
        if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError(f"invalid YAML backup socket: {path}")
        endpoint.setblocking(False)
        return endpoint, (metadata.st_dev, metadata.st_ino)
    except Exception:
        endpoint.close()
        try:
            path.unlink()
        except OSError:
            pass
        raise


def close_memory_socket(endpoint, identity, path: Path = YAML_BACKUP_SOCKET) -> None:
    endpoint.close()
    if identity is None:
        return
    try:
        metadata = os.lstat(path)
        if (
            stat.S_ISSOCK(metadata.st_mode)
            and (metadata.st_dev, metadata.st_ino) == identity
        ):
            Path(path).unlink()
    except OSError:
        pass


def receive_memory_requests(endpoint) -> list[dict]:
    requests = []
    while True:
        try:
            payload = endpoint.recv(MAX_MEMORY_REQUEST_BYTES + 1)
        except BlockingIOError:
            return requests
        requests.append(decode_yaml_backup_request(payload))


def read_request() -> str:
    """Compatibility read helper using the same safe file contract as claim."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(REQUEST_FILE, flags)
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_SH)
            metadata = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_size > 64
            ):
                return ""
            value = stream.read(64).strip()
            return value if value == "collect" else ""
    except OSError:
        return ""


def claim_request(expected: str = "") -> str:
    """Atomically consume one exact request without erasing a newer action."""
    if expected and expected != "collect":
        return ""
    try:
        flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(REQUEST_FILE, flags)
        with os.fdopen(descriptor, "r+", encoding="utf-8") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            metadata = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_size > 64
            ):
                return ""
            current = stream.read().strip()
            if current != "collect" or (expected and current != expected):
                return ""
            stream.seek(0)
            stream.write("idle\n")
            stream.truncate()
            stream.flush()
            os.fsync(stream.fileno())
            return current
    except OSError as exc:
        print(f"[{timestamp()}] [WARN] cannot claim request: {exc}", flush=True)
        return ""


def commands_for_scope(scope: str, lock_wait: int = 600) -> list[list[str]]:
    commands = []
    wait_args = ["--wait-lock", str(max(lock_wait, 0))]
    if scope in {"air", "all"}:
        commands.append(["bash", str(SCRIPTS["ethernet"]), *wait_args, "--air"])
    if scope in {"prod", "all"}:
        commands.extend([
            ["bash", str(SCRIPTS["ethernet"]), *wait_args, "--prod"],
            ["bash", str(SCRIPTS["infiniband"]), *wait_args],
            ["bash", str(SCRIPTS["nvlink"]), *wait_args],
        ])
        if "spx" in SCRIPTS:
            directory = SCRIPTS["spx"].parent
            if ((directory / "project-files").is_dir() or (directory / "spx.csv").is_file()
                    or (directory / "minerva.csv").is_file()):
                _, payload = _collection_inventory_payload(directory, "spx")
                from tools.device_identity import SPX_TYPES
                if any((row.get("type") or "").strip().casefold() in SPX_TYPES | {"server_minerva"}
                       for row in csv.DictReader(io.StringIO(payload.decode("utf-8-sig")))):
                    commands.insert(len(commands) - 2, ["bash", str(SCRIPTS["spx"]), *wait_args, "--prod"])
    return commands


def collection_process_ids(proc_root: Path = Path("/proc")) -> set[int]:
    """Find only processes whose argv contains one of our exact cron.sh paths."""
    if not proc_root.is_dir():
        return set()
    # argv preserves the path used to invoke a script.  IB and NVLink cron.sh
    # are deployment aliases of the Ethernet implementation, so resolving the
    # three paths would collapse them to one canonical filename and make stop
    # miss processes started through either alias.
    scripts = {str(path) for path in SCRIPTS.values()}
    scripts.update(str(path.resolve()) for path in SCRIPTS.values())
    parents: dict[int, int] = {}
    targets: set[int] = set()
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            argv = [item.decode("utf-8", errors="replace") for item in
                    (entry / "cmdline").read_bytes().split(b"\0") if item]
            stat_fields = (entry / "stat").read_text(encoding="utf-8").split(") ", 1)[1].split()
            parents[pid] = int(stat_fields[1])
        except (OSError, ValueError, IndexError):
            continue
        if any(argument in scripts for argument in argv):
            targets.add(pid)
    # Include SSH/SCP/sleep descendants belonging to those exact collectors.
    changed = True
    while changed:
        changed = False
        for pid, parent in parents.items():
            if parent in targets and pid not in targets:
                targets.add(pid)
                changed = True
    targets.discard(os.getpid())
    return targets


def _process_group_exists(process_group: int) -> bool:
    try:
        os.killpg(process_group, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Treat a group we cannot inspect as live so the shutdown contract
        # fails closed and still attempts the configured escalation.
        return True


def _signal_collector_group(process: subprocess.Popen, sig: int) -> bool:
    """Signal the private session created for one collector invocation."""
    try:
        os.killpg(process.pid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError as exc:
        if process.returncode is None:
            try:
                os.kill(process.pid, sig)
                return True
            except (ProcessLookupError, PermissionError):
                pass
        print(
            f"[{timestamp()}] [WARN] cannot signal collector process group "
            f"{process.pid}: {exc}",
            file=sys.stderr, flush=True,
        )
        return False


def _wait_for_collector_group_exit(
    process: subprocess.Popen, timeout: float,
) -> bool:
    deadline = time.monotonic() + max(float(timeout), 0.0)
    while True:
        # poll() reaps the direct child while killpg(..., 0) also accounts for
        # descendants that remain after their group leader has exited.
        process.poll()
        if not _process_group_exists(process.pid):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(COLLECTOR_EXIT_POLL_SECONDS, remaining))


def _wait_for_collector_leader_exit(
    process: subprocess.Popen, timeout: float,
) -> bool:
    """Wait for the group leader to exit without reaping it (R-048)."""
    timeout = max(float(timeout), 0.0)
    if hasattr(os, "waitid"):  # Linux
        deadline = time.monotonic() + timeout
        while os.waitid(os.P_PID, process.pid,
                        os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(COLLECTOR_EXIT_POLL_SECONDS, remaining))
        return True
    # macOS has no waitid and rejects waitpid(WNOWAIT).  A leader that is already
    # exiting or a zombie answers the registration at once with an error event (ESRCH).
    queue = select.kqueue()
    try:
        return bool(queue.control([select.kevent(
            process.pid, filter=select.KQ_FILTER_PROC,
            flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT,
        )], 1, timeout))
    finally:
        queue.close()


def terminate_collector_process(
    process: subprocess.Popen,
    *,
    term_grace_seconds: float = COLLECTOR_TERM_GRACE_SECONDS,
    kill_grace_seconds: float = COLLECTOR_KILL_GRACE_SECONDS,
) -> bool:
    """Stop one collector session, escalating from TERM to KILL if needed.

    R-048: every group signal is sent while the leader is unreaped, so the group
    number is still this session's; once poll() reaps the leader the number is
    never signalled again.  The last signal is one group KILL, sent when the
    leader has exited or its TERM grace ran out, which also stops members that
    outlived the leader.
    """
    if process.returncode is not None:
        # The caller reaped the leader after a normal exit and found its group
        # still present: the existing group-presence escalation applies.
        if _process_group_exists(process.pid):
            _signal_collector_group(process, signal.SIGTERM)
        stopped = _wait_for_collector_group_exit(process, term_grace_seconds)
        if not stopped:
            _signal_collector_group(process, signal.SIGKILL)
            stopped = _wait_for_collector_group_exit(process, kill_grace_seconds)
        return stopped
    _signal_collector_group(process, signal.SIGTERM)
    _wait_for_collector_leader_exit(process, term_grace_seconds)
    _signal_collector_group(process, signal.SIGKILL)
    # macOS reports an exiting leader before it is reapable, so reap with poll()
    # within the KILL grace; nothing is signalled after this point.
    deadline = time.monotonic() + max(float(kill_grace_seconds), 0.0)
    while process.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(COLLECTOR_EXIT_POLL_SECONDS, remaining))
    return True


def _validate_lane(lane: str) -> str:
    if lane not in VALID_LANES:
        raise ValueError(f"invalid collection lane: {lane}")
    return lane


def _active_processes_for_lane(lane: str) -> tuple[subprocess.Popen, ...]:
    entry = _ACTIVE_COLLECTORS[lane]
    if entry is None:
        return ()
    if isinstance(entry, tuple):
        return entry
    if isinstance(entry, (list, set)):
        return tuple(entry)
    return (entry,)


def _set_active_collector(
    process: subprocess.Popen, lane: str = COLLECTION_LANE,
) -> None:
    lane = _validate_lane(lane)
    with _ACTIVE_COLLECTOR_LOCK:
        current = _active_processes_for_lane(lane)
        if lane == BACKUP_LANE and current:
            raise RuntimeError(f"another {lane} process is already active")
        if any(item is process for item in current):
            return
        _ACTIVE_COLLECTORS[lane] = (*current, process)


def _clear_active_collector(
    process: subprocess.Popen, lane: str = COLLECTION_LANE,
) -> None:
    lane = _validate_lane(lane)
    with _ACTIVE_COLLECTOR_LOCK:
        remaining = tuple(
            item for item in _active_processes_for_lane(lane)
            if item is not process
        )
        _ACTIVE_COLLECTORS[lane] = remaining if remaining else None


def lane_cancelled(lane: str) -> bool:
    return _LANE_CANCEL[_validate_lane(lane)].is_set()


def lane_busy(lane: str, *, origin: str | None = None) -> bool:
    lane = _validate_lane(lane)
    with _LANE_TASK_LOCK:
        task = _LANE_TASKS[lane]
        return (
            task is not None and task.is_alive()
            and (origin is None or _LANE_TASK_ORIGINS[lane] == origin)
        )


def start_lane_task(lane: str, origin: str, target, *args) -> bool:
    """Start one lane task without serializing the other operation type."""
    lane = _validate_lane(lane)
    if origin not in {"manual", "continuous"} or not callable(target):
        raise ValueError("invalid lane task")

    def run() -> None:
        try:
            target(*args)
        except Exception as exc:  # defensive boundary for a persistent worker
            print(
                f"[{timestamp()}] [ERROR] unexpected {lane} task failure: "
                f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True,
            )
            traceback.print_exc()
        finally:
            if origin == "continuous":
                _finalize_continuous_stop_if_requested(lane)
            current = threading.current_thread()
            with _LANE_TASK_LOCK:
                if _LANE_TASKS[lane] is current:
                    _LANE_TASKS[lane] = None
                    _LANE_TASK_ORIGINS[lane] = None
                    _LANE_CANCEL[lane].clear()

    with _LANE_TASK_LOCK:
        current = _LANE_TASKS[lane]
        if current is not None and current.is_alive():
            return False
        _LANE_CANCEL[lane].clear()
        task = threading.Thread(
            target=run, name=f"switch-worker-{lane}-{origin}", daemon=False,
        )
        _LANE_TASKS[lane] = task
        _LANE_TASK_ORIGINS[lane] = origin
        task.start()
    return True


def request_lane_stop(lane: str, *, origin: str | None = None) -> bool:
    """Cancel only a matching active lane task; never cross operation types."""
    lane = _validate_lane(lane)
    with _LANE_TASK_LOCK:
        task = _LANE_TASKS[lane]
        if task is None or not task.is_alive():
            return False
        if origin is not None and _LANE_TASK_ORIGINS[lane] != origin:
            return False
        _LANE_CANCEL[lane].set()
    with _ACTIVE_COLLECTOR_LOCK:
        processes = _active_processes_for_lane(lane)
    for process in processes:
        _signal_collector_group(process, signal.SIGTERM)
    return True


def join_lane_tasks(timeout: float | None = None) -> None:
    deadline = None if timeout is None else time.monotonic() + max(timeout, 0.0)
    for lane in (COLLECTION_LANE, BACKUP_LANE):
        with _LANE_TASK_LOCK:
            task = _LANE_TASKS[lane]
        if task is None or task is threading.current_thread():
            continue
        remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
        task.join(remaining)


def join_ufm_slow_task(timeout: float | None = None) -> bool:
    """Wait up to `timeout` seconds for any active asynchronous `ufm_slow` thread to finish."""
    with _AUTO_SCHEDULE_LOCK:
        task = _UFM_SLOW_THREAD
    if task is None or task is threading.current_thread():
        return True
    task.join(None if timeout is None else max(float(timeout), 0.0))
    return not task.is_alive()


def stop_ufm_slow_task(timeout: float | None = 5.0) -> None:
    """Cancel and join any active asynchronous `ufm_slow` child process and thread."""
    _UFM_SLOW_CANCEL.set()
    with _UFM_SLOW_PROC_LOCK:
        proc = _UFM_SLOW_PROCESS
    if proc is not None:
        terminate_collector_process(proc)
    join_ufm_slow_task(timeout=timeout)
    _UFM_SLOW_CANCEL.clear()


def _request_shutdown(signum: int, _frame) -> None:
    """Record service shutdown and promptly TERM both detached child sessions."""
    global _SHUTDOWN_SIGNAL
    if _SHUTDOWN_SIGNAL is None:
        _SHUTDOWN_SIGNAL = int(signum)
    _UFM_SLOW_CANCEL.set()
    with _UFM_SLOW_PROC_LOCK:
        slow_proc = _UFM_SLOW_PROCESS
    if slow_proc is not None:
        _signal_collector_group(slow_proc, signal.SIGTERM)
    for lane in VALID_LANES:
        _LANE_CANCEL[lane].set()
        for process in _active_processes_for_lane(lane):
            _signal_collector_group(process, signal.SIGTERM)


def _shutdown_requested() -> bool:
    return _SHUTDOWN_SIGNAL is not None


def stop_all_collectors() -> list[int]:
    targets = collection_process_ids()
    _UFM_SLOW_CANCEL.set()
    with _UFM_SLOW_PROC_LOCK:
        slow_proc = _UFM_SLOW_PROCESS
    if slow_proc is not None:
        targets.add(slow_proc.pid)
        terminate_collector_process(slow_proc)
    for lane in VALID_LANES:
        _LANE_CANCEL[lane].set()
        with _ACTIVE_COLLECTOR_LOCK:
            processes = _active_processes_for_lane(lane)
        for process in processes:
            targets.add(process.pid)
            terminate_collector_process(process)
    targets.update(collection_process_ids())
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in sorted(targets, reverse=True):
            try:
                os.kill(pid, sig)
            except (OSError, ProcessLookupError):
                pass
        if sig == signal.SIGTERM and targets:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if not any((Path("/proc") / str(pid)).exists() for pid in targets):
                    return sorted(targets)
                time.sleep(0.2)
    return sorted(targets)


def run_interruptible(
    command: list[str], cwd: Path, timeout: int, *, pass_fds: tuple[int, ...] = (),
    lane: str = COLLECTION_LANE, env: dict[str, str] | None = None,
) -> tuple[dict, bool]:
    """Run one child while servicing only its lane's stop request."""
    lane = _validate_lane(lane)
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stdout_file, \
            tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stderr_file:
        if _shutdown_requested():
            return {
                "returncode": 128 + int(_SHUTDOWN_SIGNAL),
                "stdout": "", "stderr": "worker shutdown requested",
            }, True
        backup = lane == BACKUP_LANE and str(YAML_BACKUP_SCRIPT) in command
        collect = "--worker-context-fd" in command and "--emit-target-plan-fd" not in command
        live = _TaskOutput(Path(cwd), backup=backup) if backup or collect else None
        if live:
            env = {**(os.environ if env is None else env), "PYTHONUNBUFFERED":"1", "HTTP_ZTP_LIVE_PROGRESS":"1"}
        process = subprocess.Popen(
            command, cwd=cwd, text=True, stdout=stdout_file, stderr=stderr_file,
            stdin=subprocess.DEVNULL, start_new_session=True, pass_fds=pass_fds, env=env,
        )
        try:
            _set_active_collector(process, lane)
        except Exception:
            terminate_collector_process(process)
            raise
        deadline = time.monotonic() + timeout
        cancelled = False
        timed_out = False
        cleanup_succeeded = True
        try:
            while process.poll() is None:
                if live:
                    live.pump(stdout_file,stderr_file)
                if _shutdown_requested() or lane_cancelled(lane):
                    cancelled = True
                    cleanup_succeeded = terminate_collector_process(process)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    cleanup_succeeded = terminate_collector_process(process)
                    break
                # Preserve the 200 ms cancellation bound without imposing a
                # full polling sleep on collectors that finish sooner.
                try:
                    process.wait(timeout=min(0.2, remaining))
                except subprocess.TimeoutExpired:
                    pass
            if (
                not cancelled
                and not timed_out
                and (_shutdown_requested() or lane_cancelled(lane))
                and isinstance(process.returncode, int)
                and process.returncode < 0
            ):
                cancelled = True
        finally:
            # This also handles exceptions in request processing and prevents
            # a detached session from surviving an unexpected worker failure.
            try:
                if _process_group_exists(process.pid):
                    cleanup_succeeded = (
                        terminate_collector_process(process) and cleanup_succeeded
                    )
            finally:
                _clear_active_collector(process, lane)
        if not cleanup_succeeded:
            raise RuntimeError(
                f"collector process group {process.pid} did not stop after escalation"
            )
        process.wait()
        if live:
            live.pump(stdout_file,stderr_file,final=True)
        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout = stdout_file.read()
        stderr = stderr_file.read()
        if timed_out:
            # Retain the actual child streams for diagnosis, but a partial
            # success marker cannot turn an expired collector into success.
            if stderr and not stderr.endswith("\n"):
                stderr += "\n"
            stderr += f"timeout after {timeout}s"
        return {"returncode": 124 if timed_out else process.returncode,
                "stdout": stdout, "stderr": stderr}, cancelled


def _read_project_deployment_scope(project_dir: Path | str | None = None) -> str | None:
    try:
        proj = Path(project_dir) if project_dir is not None else active_project_dir(HTTP_ROOT)
        if proj is None:
            return None
        rel_path = proj / "99-output-ztp/current-release.json"
        if not os.path.lexists(rel_path):
            return None
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(rel_path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 16 * 1024 * 1024:
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                fd = -1
                doc = json.load(stream)
        finally:
            if fd >= 0:
                os.close(fd)
        if isinstance(doc, dict):
            dep = str(doc.get("deployment_scope") or "").strip().lower()
            if dep in {"prod", "air"}:
                return dep
    except Exception:
        return None
    return None


def _yaml_backup_scope(scope: str, project_dir: Path | str | None = None) -> str:
    if scope in {"air", "prod"}:
        return scope
    if scope == "all":
        dep = _read_project_deployment_scope(project_dir)
        if dep in {"air", "prod"}:
            return dep
    return "auto"


def _native_project_operator(project_dir: Path | str | None = None):
    """Return `(project_path, operator)` when root runs under Native systemd for a non-root project owner."""
    if os.geteuid() != 0 or os.environ.get("HTTP_ZTP_RUNTIME_BACKEND", "systemd") != "systemd":
        return None
    try:
        proj = Path(project_dir) if project_dir is not None else active_project_dir(HTTP_ROOT)
        if proj is None or not os.path.lexists(proj):
            return None
        from operator_identity import resolve_operator

        op = resolve_operator(proj, euid=0).operator
        if op is not None and op.uid != 0:
            return proj, op
    except Exception:
        return None
    return None


def _apply_operator_ssh_env(base_env: dict[str, str], operator) -> dict[str, str]:
    base_env["HTTP_ZTP_OPERATOR_SSH_HOME"] = operator.home
    ssh_dir = Path(operator.home) / ".ssh"
    try:
        if os.path.lexists(ssh_dir) and not ssh_dir.is_symlink() and ssh_dir.is_dir():
            base_env["HTTP_ZTP_SSH_IDENTITY_DIR"] = str(ssh_dir)
    except OSError:
        pass
    return base_env


def _chown_root_tree_nofollow(target_dir: Path, uid: int, gid: int) -> None:
    """Recursively hand uid-0 regular files/dirs inside `target_dir` to `(uid, gid)` without following symlinks."""
    try:
        if not os.path.lexists(target_dir):
            return
        top_st = target_dir.lstat()
        if stat.S_ISLNK(top_st.st_mode) or not stat.S_ISDIR(top_st.st_mode):
            return
    except OSError:
        return

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    use_dir_fd_chown = (
        os.chown in getattr(os, "supports_dir_fd", set())
        and os.chown in getattr(os, "supports_follow_symlinks", set())
    )

    def _walk(cur_path: Path, dir_fd: int) -> None:
        try:
            st_self = os.fstat(dir_fd)
            if st_self.st_uid == 0:
                try:
                    os.fchown(dir_fd, uid, gid)
                except OSError:
                    pass
            entries = list(os.scandir(dir_fd))
        except OSError:
            return
        for entry in entries:
            child_path = cur_path / entry.name
            try:
                est = child_path.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode):
                continue
            if stat.S_ISDIR(est.st_mode):
                cfd = -1
                try:
                    cfd = os.open(entry.name, dir_flags, dir_fd=dir_fd)
                    _walk(child_path, cfd)
                except OSError:
                    pass
                finally:
                    if cfd >= 0:
                        os.close(cfd)
            elif stat.S_ISREG(est.st_mode) and est.st_uid == 0:
                try:
                    if use_dir_fd_chown:
                        os.chown(entry.name, uid, gid, dir_fd=dir_fd, follow_symlinks=False)
                    else:
                        os.chown(child_path, uid, gid, follow_symlinks=False)
                except OSError:
                    pass

    top_fd = -1
    try:
        top_fd = os.open(target_dir, dir_flags)
        _walk(target_dir, top_fd)
    except OSError:
        pass
    finally:
        if top_fd >= 0:
            os.close(top_fd)


def _reclaim_project_outputs_to_operator(project_dir: Path | str | None = None) -> None:
    op_ctx = _native_project_operator(project_dir)
    if op_ctx is None:
        return
    proj_path, op = op_ctx
    try:
        pst = proj_path.lstat()
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            return
    except OSError:
        return
    for subdir_name in ("99-output-monitor", "99-output-p2p", "99-output-backup"):
        _chown_root_tree_nofollow(proj_path / subdir_name, op.uid, op.gid)


_FAILED_DEVICE_OPERATION_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _validated_operation_authority(permitted_operations: object) -> tuple[str, ...]:
    if (
        not isinstance(permitted_operations, tuple)
        or not permitted_operations
        or len(permitted_operations) != len(set(permitted_operations))
        or tuple(sorted(permitted_operations)) != permitted_operations
        or any(
            not isinstance(operation, str)
            or not _FAILED_DEVICE_OPERATION_RE.fullmatch(operation)
            for operation in permitted_operations
        )
    ):
        raise ValueError("permitted_operations must be a non-empty canonical tuple")
    return permitted_operations


def parse_task_result(
    output: str,
    expected_task: str,
    *,
    permitted_operations: tuple[str, ...],
) -> dict:
    """Validate one collector-owned machine result without trusting log text."""
    permitted_operations = _validated_operation_authority(permitted_operations)
    if expected_task not in {"switch_collection", "yaml_backup"}:
        raise ValueError("unsupported task result type")
    if not isinstance(output, str):
        raise ValueError("task output must be text")
    markers = [
        line[len(TASK_RESULT_PREFIX):]
        for line in output.splitlines()
        if line.startswith(TASK_RESULT_PREFIX)
    ]
    if len(markers) != 1:
        raise ValueError("task output must contain exactly one result marker")
    try:
        payload = json.loads(markers[0])
    except json.JSONDecodeError as exc:
        raise ValueError("task result is not valid JSON") from exc
    required = {
        "schema_version", "task", "state", "planned", "succeeded",
        "failed_count", "failed_devices",
    }
    if not isinstance(payload, dict) or not required.issubset(payload):
        raise ValueError("invalid task result schema")
    extra_keys = set(payload) - required
    publication_failed = False
    if extra_keys:
        if (
            expected_task != "switch_collection"
            or payload.get("state") != "failed"
            or "publication_status" not in extra_keys
            or not extra_keys.issubset({"publication_status", "publication_error"})
        ):
            raise ValueError("invalid task result schema")
        pub_status = payload["publication_status"]
        if not isinstance(pub_status, str) or pub_status != "failed":
            raise ValueError("invalid publication_status")
        if "publication_error" in payload:
            pub_err = payload["publication_error"]
            if (
                not isinstance(pub_err, str)
                or not pub_err.strip()
                or len(pub_err.encode("utf-8")) > MAX_TASK_RESULT_TEXT_BYTES
                or any(marker in pub_err for marker in ("\x00", "\r", "\n"))
            ):
                raise ValueError("invalid publication_error")
        publication_failed = True
    if (
        isinstance(payload["schema_version"], bool)
        or payload["schema_version"] != 1
        or payload["task"] != expected_task
    ):
        raise ValueError("task result identity mismatch")
    if payload["state"] not in {"success", "partial", "failed"}:
        raise ValueError("invalid task result state")
    for name in ("planned", "succeeded", "failed_count"):
        value = payload[name]
        if (
            isinstance(value, bool) or not isinstance(value, int)
            or value < 0 or value > MAX_TASK_RESULT_DEVICES
        ):
            raise ValueError(f"invalid {name}")
    failures = payload["failed_devices"]
    if not isinstance(failures, list) or len(failures) > MAX_TASK_RESULT_DEVICES:
        raise ValueError("invalid failed_devices")
    seen = set()
    for item in failures:
        if not isinstance(item, dict) or set(item) != {
            "hostname", "operation", "reason",
        }:
            raise ValueError("invalid failed_devices entry")
        for name in ("hostname", "operation", "reason"):
            value = item[name]
            if (
                not isinstance(value, str) or not value.strip()
                or len(value.encode("utf-8")) > MAX_TASK_RESULT_TEXT_BYTES
                or any(marker in value for marker in ("\x00", "\r", "\n"))
            ):
                raise ValueError(f"invalid failed_devices {name}")
        operations = item["operation"].split(",")
        if (
            any(not operation for operation in operations)
            or len(operations) != len(set(operations))
            or tuple(sorted(operations)) != tuple(operations)
            or any(operation not in permitted_operations for operation in operations)
            or ",".join(operations) != item["operation"]
        ):
            raise ValueError("invalid failed_devices operation")
        folded = item["hostname"].casefold()
        if folded in seen:
            raise ValueError("duplicate failed device")
        seen.add(folded)
    if payload["failed_count"] != len(failures):
        raise ValueError("failed_count does not match failed_devices")
    if payload["succeeded"] + payload["failed_count"] != payload["planned"]:
        raise ValueError("task result counts do not match planned")
    if expected_task == "yaml_backup" and payload["planned"] == 0:
        raise ValueError("yaml backup task reported zero planned devices")
    state = payload["state"]
    if state == "success" and payload["failed_count"] != 0:
        raise ValueError("success task result contains failures")
    if state == "partial" and not (
        payload["succeeded"] > 0 and payload["failed_count"] > 0
    ):
        raise ValueError("partial task result requires success and failure")
    if state == "failed" and not publication_failed and payload["succeeded"] != 0:
        raise ValueError("failed task result contains successes")
    return payload


def _validate_worker_legacy_collection_result(payload: object) -> dict[str, object]:
    """Validate bounded v1 collection child (including v2 publication-failed markers)."""
    if isinstance(payload, dict) and "publication_status" in payload:
        encoded = TASK_RESULT_PREFIX + json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"),
        )
        validated = parse_task_result(
            encoded,
            "switch_collection",
            permitted_operations=COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
        )
        normalized = dict(validated)
        normalized["failed_devices"] = sorted(
            (dict(item) for item in validated["failed_devices"]),
            key=lambda item: item["hostname"].casefold(),
        )
        return normalized
    return _validate_collection_cycle_legacy_result(payload)


class CollectionSlotParseError(ValueError):
    """One fail-closed worker outcome produced while parsing a child marker."""

    def __init__(self, outcome: str, detail: str):
        if outcome not in COLLECTION_SLOT_TERMINAL_OUTCOMES or outcome == "accepted":
            raise ValueError("invalid collection slot parse outcome")
        super().__init__(detail)
        self.outcome = outcome


def _collection_slot_marker_payload(output: object) -> object:
    if not isinstance(output, str):
        raise CollectionSlotParseError(
            "malformed_marker", "collection slot output must be text"
        )
    markers = [
        line[len(TASK_RESULT_PREFIX):]
        for line in output.splitlines()
        if line.startswith(TASK_RESULT_PREFIX)
    ]
    if not markers:
        raise CollectionSlotParseError(
            "missing_marker", "collection slot output has no result marker"
        )
    if len(markers) == 2:
        raise CollectionSlotParseError(
            "duplicate_marker", "collection slot output has a duplicate marker"
        )
    if len(markers) > 2:
        raise CollectionSlotParseError(
            "extra_marker", "collection slot output has extra markers"
        )
    try:
        return json.loads(markers[0])
    except json.JSONDecodeError as exc:
        raise CollectionSlotParseError(
            "malformed_marker", "collection slot marker is not valid JSON"
        ) from exc


def parse_collection_slot_result(
    output: object,
    *,
    expected_context: object,
    expected_slot: object,
) -> dict:
    """Return one validated v2 child or bounded evidence-only v1 child.

    Legacy markers remain schema v1.  In particular, this boundary never
    manufactures the identity, slot, artifact, or inventory assertions that
    only a future v2 producer is allowed to make.
    """
    identity = validate_collection_cycle_identity(expected_context)
    if expected_slot not in collection_cycle_source_slots(identity["scope"], include_spx=True):
        raise CollectionSlotParseError(
            "identity_mismatch", "collection slot is outside the expected scope"
        )
    payload = _collection_slot_marker_payload(output)
    if not isinstance(payload, dict):
        raise CollectionSlotParseError(
            "malformed_marker", "collection slot marker must contain an object"
        )
    version = payload.get("schema_version")
    try:
        if type(version) is int and version == 1:
            return _validate_worker_legacy_collection_result(payload)
        if type(version) is not int or version != 2:
            raise ValueError("unsupported collection slot schema")

        # Classify a structurally present but forged context separately from a
        # malformed child record.  The full validator still rechecks every
        # field and exact key set below.
        for key, expected in identity.items():
            if key in payload and (
                type(payload[key]) is not type(expected)
                or payload[key] != expected
            ):
                raise CollectionSlotParseError(
                    "identity_mismatch",
                    f"collection slot identity mismatch: {key}",
                )
        if "source_slot" in payload and payload["source_slot"] != expected_slot:
            raise CollectionSlotParseError(
                "identity_mismatch", "collection slot source mismatch"
            )
        return validate_collection_cycle_result(
            payload,
            expected_identity=identity,
            expected_slot=expected_slot,
        )
    except CollectionSlotParseError:
        raise
    except ValueError as exc:
        raise CollectionSlotParseError(
            "malformed_marker", f"invalid collection slot marker: {exc}"
        ) from exc


def _collection_slot_stream_evidence(value: str) -> dict[str, object]:
    encoded = value.encode("utf-8")
    return {
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "size_bytes": len(encoded),
    }


def _collection_slot_process_evidence(result: object) -> dict[str, object]:
    if not isinstance(result, dict) or set(result) != {
        "returncode", "stdout", "stderr"
    }:
        raise ValueError("collection slot process result has invalid keys")
    returncode = result["returncode"]
    if isinstance(returncode, bool) or not isinstance(returncode, int):
        raise ValueError("collection slot returncode must be an integer")
    stdout = result["stdout"]
    stderr = result["stderr"]
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        raise ValueError("collection slot streams must be text")
    # Stream digests are permitted only while the real collector's
    # password-invariance proof remains true.  If that proof regresses, these
    # digests must be treated as credential oracles and reconsidered.
    return {
        "stdout": _collection_slot_stream_evidence(stdout),
        "stderr": _collection_slot_stream_evidence(stderr),
        "returncode": returncode,
    }


def _validate_collection_slot_stream_evidence(
    value: object, field: str,
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {"sha256", "size_bytes"}:
        raise ValueError(f"collection slot {field} evidence has invalid keys")
    digest = value["sha256"]
    size = value["size_bytes"]
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
        or isinstance(size, bool)
        or not isinstance(size, int)
        or size < 0
    ):
        raise ValueError(f"collection slot {field} evidence is invalid")
    if size == 0 and digest != hashlib.sha256(b"").hexdigest():
        raise ValueError(f"collection slot {field} zero-byte digest is invalid")
    return {"sha256": digest, "size_bytes": size}


def validate_collection_slot_outcome(
    value: object,
    *,
    expected_slot: object,
    expected_context: object,
) -> dict[str, object]:
    """Validate one exact worker-owned terminal lifecycle wrapper."""
    identity = validate_collection_cycle_identity(expected_context)
    if expected_slot not in collection_cycle_source_slots(identity["scope"], include_spx=True):
        raise ValueError("collection slot outcome is outside the expected scope")
    if not isinstance(value, dict) or set(value) != {
        "source_slot", "outcome", "child_result", "evidence"
    }:
        raise ValueError("collection slot outcome has invalid keys")
    if value["source_slot"] != expected_slot:
        raise ValueError("collection slot outcome source mismatch")
    outcome = value["outcome"]
    if outcome not in COLLECTION_SLOT_TERMINAL_OUTCOMES:
        raise ValueError("collection slot outcome is not in the closed vocabulary")
    child = value["child_result"]
    if outcome == "accepted":
        if not isinstance(child, dict):
            raise ValueError("accepted collection slot outcome requires a child")
        if type(child.get("schema_version")) is int and child["schema_version"] == 1:
            normalized_child = _validate_worker_legacy_collection_result(child)
        else:
            normalized_child = validate_collection_cycle_result(
                child,
                expected_identity=identity,
                expected_slot=expected_slot,
            )
    else:
        if child is not None:
            raise ValueError("non-success collection slot outcome cannot carry a child")
        normalized_child = None
    evidence = value["evidence"]
    if not isinstance(evidence, dict) or set(evidence) != {
        "stdout", "stderr", "returncode"
    }:
        raise ValueError("collection slot outcome evidence has invalid keys")
    returncode = evidence["returncode"]
    if isinstance(returncode, bool) or not isinstance(returncode, int):
        raise ValueError("collection slot outcome returncode must be an integer")
    return {
        "source_slot": expected_slot,
        "outcome": outcome,
        "child_result": normalized_child,
        "evidence": {
            "stdout": _validate_collection_slot_stream_evidence(
                evidence["stdout"], "stdout"
            ),
            "stderr": _validate_collection_slot_stream_evidence(
                evidence["stderr"], "stderr"
            ),
            "returncode": returncode,
        },
    }


def _collection_slot_file_evidence(path: object) -> dict[str, object]:
    candidate = Path(path)
    content = candidate.read_bytes()
    return {
        "sha256": hashlib.sha256(content).hexdigest(),
        "size_bytes": len(content),
    }


_COLLECTION_ARTIFACT_ROLES = ("info_archive", "link_archive", "link_csv")


def _collection_private_json(path: Path) -> dict:
    content = path.read_bytes()
    if len(content) > 1024 * 1024:
        raise ValueError("collection sidecar is oversized")
    value = json.loads(content.decode("utf-8"))
    if not isinstance(value, dict) or _canonical_json_line(value) != content:
        raise ValueError("collection sidecar is not canonical JSON")
    return value


def _collection_artifact_path(root: Path, relative: object) -> Path:
    if (not isinstance(relative, str) or not relative
            or any(character in relative for character in ("\x00", "\r", "\n"))
            or "\\" in relative):
        raise ValueError("collection artifact path is invalid")
    pure = PurePosixPath(relative)
    if (pure.is_absolute() or str(pure) != relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))):
        raise ValueError("collection artifact path is not canonical relative")
    candidate = root
    for part in pure.parts:
        candidate = candidate / part
        # setup's own collection output link is the one walkable hop (R0, 2026-10-23)
        if candidate.is_symlink() and not setup_collection_link_hop(root, candidate):
            raise ValueError("collection artifact path traverses a symlink")
    if not candidate.is_file() or candidate.is_symlink():
        raise ValueError("collection artifact is missing")
    return candidate


def _collection_inventory_count(content: bytes, slot: str) -> tuple[int, bool]:
    text = content.decode("utf-8")
    rows = list(csv.DictReader(io.StringIO(text)))
    expected_type = {"ethernet": {"eth", "eth_spx", "server_bcm"},
                     "spx": {"spx", "spx_leaf", "spx_spine", "server_minerva"},
                     "infiniband": {"ib"}, "nvlink": {"nvl"}}[slot.split("/")[0]]
    selected = [row for row in rows if row.get("type", "").lower() in expected_type]
    return len(selected), any(row.get("type", "").lower() in {"eth_spx", "spx", "spx_leaf", "spx_spine"}
                              for row in selected)


def _collection_target_plan_matches_sources(
    context: dict, inventory: bytes, slot: str,
) -> bool:
    """Independently reject planner rows without frozen input provenance."""
    try:
        area, scope = slot.split("/", 1)
        plan = context["target_plan"]
        rows = list(csv.DictReader(io.StringIO(inventory.decode("utf-8"))))
        types = {"ethernet": {"air"} if scope == "air" else
                 {"eth", "eth_spx"}, "spx": {"spx", "spx_leaf", "spx_spine"},
                 "infiniband": {"ib"}, "nvlink": {"nvl"}}[area]
        static = [row for row in rows if row.get("type", "").strip().lower() in types]
        key = {"ethernet": "eth", "spx": "spx_switches", "infiniband": "ib", "nvlink": "nv"}[area]
        entries = plan[key]
        servers = []
        for kind, lane in (("bcm", "ethernet"), ("minerva", "spx")):
            expected = [f'{row["hostname"].strip()}|{row["eth0_ip"].strip()}' for row in rows
                        if row.get("type", "").strip().lower() == f"server_{kind}"
                        and row["hostname"].strip() and not row["hostname"].strip().startswith("#")
                        and area == lane and scope == "prod"]
            if plan.get(kind, []) != expected:
                return False
            servers.extend(expected)
        if not isinstance(entries, list) or not (entries or servers):
            return False
        parsed = []
        for item in entries:
            pieces = item.split("|")
            if len(pieces) not in (2, 3):
                return False
            ipaddress.IPv4Address(pieces[1])
            parsed.append((pieces[0], pieces[1]))
        if ([item[0] for item in parsed[:len(static)]] !=
                [row["hostname"].strip() for row in static]):
            return False
        for row, (name, actual_ip) in zip(static, parsed):
            source_ip = row["eth0_ip"].strip()
            if actual_ip == source_ip:
                continue
            if scope != "air" or not any(
                (parts := raw.split("|"))[0] == name
                and len(parts) == 6 and parts[1] == actual_ip
                and parts[4] == "dhcp-lease-transition"
                for raw in context["air_dynamic_rows"]
            ):
                return False
        if len({name.casefold() for name, _ip in parsed}) != len(parsed):
            return False
        # UFMs (owner 2026-10-21) belong to the infiniband slot only, exactly as the frozen
        # inventory lists them; cron.sh keeps their results out of the switch result.
        expected_ufm = [
            f'{row["hostname"].strip()}|{row["eth0_ip"].strip()}' for row in rows
            if row.get("type", "").strip().lower() == "server_ufm"
            and row["hostname"].strip() and not row["hostname"].strip().startswith("#")
            and row.get("eth0_ip", "").strip().lower() not in {"", "na"}
        ] if area == "infiniband" else []
        # A plan frozen before the UFM key existed (five keys) planned no UFM; its recorded digest is
        # never rewritten, so it is checked as it was (codex review 2026-10-22).
        if "ufm" in plan and plan["ufm"] != expected_ufm:
            return False
        if area == "ethernet":
            expected_links = [row["hostname"].strip() for row in static
                              if row.get("type", "").strip().lower() in
                              {"eth_spx"}]
            if [item.split("|", 1)[0] for item in plan["spx"]] != expected_links:
                return False
        elif plan["spx"] or plan["dynamic_identities"]:
            return False
        if any(plan.get(name) for name in {"eth", "spx_switches", "ib", "nv"} - {key}):
            return False
        expected_extra = []
        expected_identities = []
        static_names = {row["hostname"].strip().casefold() for row in static}
        if area == "ethernet" and scope == "air":
            for raw in context["air_dynamic_rows"]:
                pieces = raw.split("|")
                if len(pieces) != 6:
                    return False
                name, ip, mac, _template, source, _issue = pieces
                if not ip:
                    continue
                ipaddress.IPv4Address(ip)
                if name.casefold() in static_names:
                    if source == "dhcp-lease-transition":
                        expected_identities.append(f"{name}|{mac}|{source}")
                    continue
                if name.casefold() in {n.casefold() for n, _ in expected_extra}:
                    continue
                expected_extra.append((name, ip))
                expected_identities.append(f"{name}|{mac}|{source or 'dhcp-lease'}")
        elif area == "ethernet":
            used_ips = {ip for _name, ip in parsed[:len(static)]}
            for raw in context["prod_runtime_rows"]:
                pieces = raw.split("|")
                if len(pieces) != 4:
                    return False
                mac, ip, platform, lease_state = pieces
                if platform != "cumulus" or lease_state not in {"active", "observed"}:
                    continue
                normalized = re.sub(r"[^0-9a-f]", "", mac.casefold())
                if len(normalized) != 12 or any(c not in "0123456789abcdef" for c in normalized):
                    continue
                if not ip:
                    continue
                ipaddress.IPv4Address(ip)
                name = "DISCOVERED-CUMULUS-" + normalized.upper()
                if (ip in used_ips or name.casefold() in static_names
                        or name.casefold() in {n.casefold() for n, _ in expected_extra}):
                    continue
                expected_extra.append((name, ip))
                expected_identities.append(f"{name}|{mac}|dhcp-unbound-cumulus")
                used_ips.add(ip)
        return (parsed[len(static):] == expected_extra
                and plan["dynamic_identities"] == expected_identities)
    except (ValueError, KeyError, TypeError, UnicodeError, AttributeError):
        return False


def _collection_runtime_snapshots_match(context: dict, inventory_path: Path) -> bool:
    try:
        hashes = context["runtime_input_hashes"]
        allowed = {"leases": ".leases", "air_json": ".air.json",
                   "dhcp_log": ".dhcp.log"}
        if (not isinstance(hashes, dict) or
                not set(hashes).issubset(set(allowed) | {"journal_derived_rows"})):
            return False
        for key, suffix in allowed.items():
            if key not in hashes:
                continue
            path = inventory_path.with_suffix(suffix)
            if path.is_symlink() or not path.is_file():
                return False
            if hashlib.sha256(path.read_bytes()).hexdigest() != hashes[key]:
                return False
        if "journal_derived_rows" in hashes and hashlib.sha256(
            _canonical_json_line(context["prod_runtime_rows"])
        ).hexdigest() != hashes["journal_derived_rows"]:
            return False
        return True
    except (OSError, TypeError, ValueError, KeyError):
        return False


def _collection_freeze_plan_sources(
    slot: str, bindings: dict, context: dict, plan_raw: bytes,
) -> dict[str, str]:
    """Persist the exact planner output and derived rows within this cycle.

    The anonymous planning FD is deliberately not a later source authority:
    a read-only consumer must be able to recheck these fixed, private bytes
    against the child envelope rather than accepting a caller-supplied plan.
    """
    if not getattr(os, "O_NOFOLLOW", 0):
        raise ValueError("cycle-owned input freeze requires no-follow support")
    directory = Path(bindings["input_inventory"]).parent
    stem = slot.replace("/", "-")
    payloads = {"target_plan": (directory / f"{stem}.target-plan.json", plan_raw)}
    if slot == "ethernet/prod":
        payloads["runtime_derived_rows"] = (
            directory / f"{stem}.runtime-derived-rows.json",
            _canonical_json_line(context["prod_runtime_rows"]),
        )
    frozen = {}
    for role, (path, payload) in payloads.items():
        descriptor = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0), 0o600,
        )
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(descriptor)
        finally:
            os.close(descriptor)
        frozen[role] = str(path)
    _fsync_directory(directory)
    return frozen


def _collection_frozen_plan_sources_match(
    slot: str, bindings: dict, context: dict, plan_raw: bytes,
) -> bool:
    try:
        directory = Path(bindings["input_inventory"]).parent
        stem = slot.replace("/", "-")
        expected = {directory / f"{stem}.target-plan.json": plan_raw}
        if slot == "ethernet/prod":
            expected[directory / f"{stem}.runtime-derived-rows.json"] = (
                _canonical_json_line(context["prod_runtime_rows"])
            )
        for path, payload in expected.items():
            if path.is_symlink() or not path.is_file() or path.read_bytes() != payload:
                return False
        return True
    except (OSError, TypeError, ValueError, KeyError):
        return False


def validate_consumed_v2_roles(
    roles: object,
    *,
    category: str = "all",
    slot: str = "ethernet/prod",
    has_link_targets: bool = True,
    http_root: Path | None = None,
    run_window_epoch: tuple[float, float] | None = None,
    previous_artifact_hashes: set[str] | frozenset[str] | None = None,
) -> tuple[dict[str, object], ...]:
    """Consumer-side `v2` role integrity gate delegating to `auto_schedule_contract.validate_v2_category_roles`."""
    asc = _require_auto_schedule_contract()
    if not isinstance(roles, (list, tuple)):
        raise asc.ScheduleValidationError("v2 roles must have exact length 3", code="invalid_roles_shape")
    return asc.validate_v2_category_roles(
        roles,
        category=category,
        slot=slot,
        has_link_targets=has_link_targets,
        http_root=http_root,
        run_window_epoch=run_window_epoch,
        previous_artifact_hashes=previous_artifact_hashes,
    )


def _collection_validate_artifact_roles(
    evidence: dict, *, root: Path, child: dict, inventory: bytes,
    context: dict | None = None, ufm_run_binding: dict | None = None,
) -> bool:
    if (
        set(evidence) - {"roles", "category", "category_target_plan"}
        or "roles" not in evidence
        or not isinstance(evidence["roles"], list)
    ):
        return False
    roles = evidence["roles"]
    activity = context is not None and "activity" in context
    if ufm_run_binding is not None and (context is None or activity):
        return False
    expected_roles = [*_COLLECTION_ARTIFACT_ROLES]
    if activity:
        expected_roles.append("activity_observation")
    if ufm_run_binding is not None:
        from monitor.tools.collection_ufm_run_binding import UFM_RUN_ROLE_NAMES
        expected_roles.extend(UFM_RUN_ROLE_NAMES)
    if len(roles) != len(expected_roles) or [
        item.get("role") if isinstance(item, dict) else None for item in roles
    ] != expected_roles:
        return False
    slot = child["source_slot"]
    area, _scope = slot.split("/", 1)
    prefix = {"ethernet": ("eth-info", "eth_spx-link", "eth_spx-link"),
              "spx": ("spx-info", "spx-link", "spx-link"),
              "infiniband": ("ib-info", "ib-link", "ib-link"),
              "nvlink": ("nvsw-info", "nvsw-link", "nvsw-link")}[area]
    eff_category = str(
        (context or {}).get("category")
        or child.get("category")
        or evidence.get("category")
        or "all"
    )
    count, link_selected = _collection_inventory_count(inventory, slot)
    if context is not None:
        plan = context["target_plan"]
        key = {"ethernet": "eth", "spx": "spx_switches", "infiniband": "ib", "nvlink": "nv"}[area]
        switches = plan[key]
        if not isinstance(switches, list):
            return False
        entries = list(switches)
        if eff_category != "link":
            entries += plan.get("bcm", []) + plan.get("minerva", [])
        if not switches and entries:
            prefix = (("bcm-info" if area == "ethernet" else "minerva-info"), *prefix[1:])
        names = [entry.split("|", 1)[0] for entry in entries]
        if len({name.casefold() for name in names}) != len(names):
            return False
        link_selected = False if _scope == "air" else bool(plan["spx"] if area == "ethernet" else switches)
        if eff_category == "link":
            if _scope == "air":
                count = 0
            elif area == "ethernet":
                count = len(plan["spx"])
            else:
                count = len(names)
        else:
            count = len(names)
    elif eff_category == "link":
        if _scope == "air":
            count, link_selected = 0, False
        elif area in {"ethernet", "spx"}:
            text = inventory.decode("utf-8")
            rows = list(csv.DictReader(io.StringIO(text)))
            link_types = {"eth_spx"} if area == "ethernet" else {"spx", "spx_leaf", "spx_spine"}
            spx_rows = [r for r in rows if r.get("type", "").lower() in link_types]
            count = len(spx_rows)
            link_selected = bool(spx_rows)
    if count != child["planned"] or (eff_category != "link" and count == 0):
        return False
    if "category_target_plan" in evidence:
        ctp = evidence["category_target_plan"]
        if (
            not isinstance(ctp, dict)
            or ctp.get("category") != eff_category
            or ctp.get("slot") != slot
            or ctp.get("planned_count") != count
        ):
            return False
    prev_hashes = (context or {}).get("previous_artifact_hashes")
    run_window = (context or {}).get("run_window_epoch")
    if auto_schedule_contract is not None:
        try:
            auto_schedule_contract.validate_v2_category_roles(
                roles[:3],
                category=eff_category,
                slot=slot,
                has_link_targets=(area not in {"ethernet", "spx"} or link_selected),
                http_root=None,
                previous_artifact_hashes=prev_hashes if isinstance(prev_hashes, (set, frozenset)) else None,
            )
        except auto_schedule_contract.ScheduleValidationError:
            return False

    strict_payload_check = eff_category in {"device", "link"} or (
        context is not None and ("category" in context or "run_window_epoch" in context)
    )
    for index, role in enumerate(roles[:3]):
        if not isinstance(role, dict) or set(role) != {
            "role", "state", "relative_path", "sha256", "size_bytes"
        }:
            return False
        if role["state"] == "not_applicable":
            if eff_category == "all":
                applicable = index == 0 or (slot != "ethernet/air" and (area not in {"ethernet", "spx"} or link_selected))
                if applicable:
                    return False
            if any(role[key] is not None for key in ("relative_path", "sha256", "size_bytes")):
                return False
            continue
        if role["state"] != "present":
            return False
        if eff_category == "all" and slot == "ethernet/air" and index in (1, 2):
            return False
        if eff_category == "all" and area in {"ethernet", "spx"} and not link_selected and index in (1, 2):
            return False
        relative = role["relative_path"]
        if not isinstance(relative, str):
            return False
        parent = root / Path(relative).parent
        folder = "spectrumX" if area == "spx" else area
        if parent != root / folder / "monitor" / prefix[index]:
            active = active_project_dir(root)
            if (active is None or collection_cycle_project_key(str(active)) != child.get("project_key")
                    or parent != active / "99-output-monitor" / folder / prefix[index]):
                return False
        path = _collection_artifact_path(root, relative)
        suffix = ".csv" if index == 2 else ".tar.gz"
        if not re.fullmatch(r"[0-9]{8}-[0-9]{4}(?:-(?:air|prod))?" + re.escape(suffix), path.name):
            return False
        if _collection_slot_file_evidence(path) != {
            "sha256": role["sha256"], "size_bytes": role["size_bytes"]
        }:
            return False
        if strict_payload_check and auto_schedule_contract is not None:
            try:
                if isinstance(run_window, tuple) and len(run_window) == 2:
                    st = path.stat()
                    if st.st_mtime < (float(run_window[0]) - 1.0) or st.st_mtime > (float(run_window[1]) + 5.0):
                        return False
                if index in (0, 1):
                    auto_schedule_contract._verify_non_empty_tar_gz(path)
                else:
                    auto_schedule_contract._verify_non_empty_csv_header(path)
            except auto_schedule_contract.ScheduleValidationError:
                return False
    if roles[1]["state"] == "present" and roles[2]["state"] == "present":
        link_name = Path(roles[1]["relative_path"]).name.removesuffix(".tar.gz")
        csv_name = Path(roles[2]["relative_path"]).name.removesuffix(".csv")
        if link_name != csv_name:
            return False
    if activity:
        from monitor.tools.issue_tracker_activity_source import (
            load_eth_activity_evidence, validate_worker_eth_activity_context,
        )
        binding = validate_worker_eth_activity_context(context)
        fourth = roles[3]
        if area != "ethernet" or not isinstance(fourth, dict) or set(fourth) != {
            "role", "state", "relative_path", "sha256", "size_bytes"
        } or fourth["state"] != "present":
            return False
        slot_dir = Path(context["artifacts"]["evidence"]).parent
        expected_path = slot_dir / "activity-observation.json"
        if fourth["relative_path"] != expected_path.relative_to(root).as_posix():
            return False
        published = _collection_artifact_path(root, fourth["relative_path"])
        if _collection_slot_file_evidence(published) != {
            "sha256": fourth["sha256"], "size_bytes": fourth["size_bytes"]
        }:
            return False
        original = Path(context["activity"]["sidecar_path"])
        if original.is_symlink() or _collection_slot_file_evidence(original) != {
            "sha256": fourth["sha256"], "size_bytes": fourth["size_bytes"]
        }:
            return False
        payload = json.loads(published.read_bytes())
        archive = roles[0]
        expected_archive = root / archive["relative_path"]
        if payload["sources"]["archive"] != {
            "path": str(expected_archive), "sha256": archive["sha256"]
        } or _collection_slot_file_evidence(expected_archive) != {
            "sha256": archive["sha256"], "size_bytes": archive["size_bytes"]
        }:
            return False
        source_paths = {
            role: Path(context["activity"]["sources"][role]["path"])
            for role in ("dot", "inventory", "device_aliases")
        }
        source_paths["archive"] = expected_archive
        report = Path(payload["report"]["path"])
        expected_report = (
            root / "tools/lldp-analyze-tool/99-output-p2p"
            / (expected_archive.name.removesuffix(".tar.gz")
               + "-ethernet-topology-validation.xlsx")
        ).resolve()
        if report != expected_report:
            return False
        load_eth_activity_evidence(
            published, sources=source_paths, report_path=report,
            expected_evidence_sha256=fourth["sha256"],
            expected_cycle_binding=binding,
        )
    if ufm_run_binding is not None:
        # REQ7 R1: the emitter bound this cycle's UFM run; replay it from the files, never trust it.
        from monitor.tools.collection_ufm_run_binding import (
            UfmRunBindingHold, validate_ufm_run_binding,
        )
        if slot != "infiniband/prod":
            return False
        try:
            validate_ufm_run_binding(
                context["identity"], ufm_run_binding, roles[3:], http_root=root,
            )
        except UfmRunBindingHold:
            return False
    return True


def _collection_slot_artifacts_match(
    child: dict[str, object], bindings: object, context: dict | None = None,
) -> bool:
    if not isinstance(bindings, dict) or set(bindings) != {
        "evidence", "envelope", "input_inventory"
    }:
        return False
    if not _collection_private_binding_paths(child, bindings):
        return False
    try:
        evidence_path = Path(bindings["evidence"])
        envelope_path = Path(bindings["envelope"])
        inventory_path = Path(bindings["input_inventory"])
        evidence = _collection_slot_file_evidence(evidence_path)
        envelope = _collection_slot_file_evidence(envelope_path)
        inventory_content = inventory_path.read_bytes()
        inventory_sha256 = hashlib.sha256(inventory_content).hexdigest()
        manifest = _collection_private_json(evidence_path)
        identity_envelope = _collection_private_json(envelope_path)
        expected_envelope_keys = {
            "identity", "source_slot", "state", "planned", "succeeded",
            "failed_count", "input_inventory_sha256", "evidence"
        }
        # Present only when the UFM lane's run of this cycle succeeded (REQ7 R1); replayed below.
        ufm_run_binding = (identity_envelope.get("ufm_run_binding")
                           if isinstance(identity_envelope, dict) else None)
        if ufm_run_binding is not None:
            expected_envelope_keys.add("ufm_run_binding")
        if context is not None:
            plan = context["target_plan"]
            plan_raw = _canonical_json_line(plan)
            # Six keys since 2026-10-21; a cycle recorded before that keeps its five-key plan.
            if (not isinstance(plan, dict) or set(plan) not in (
                {"eth", "spx", "ib", "nv", "dynamic_identities", "ufm", "bcm", "minerva", "spx_switches"},
                {"eth", "spx", "ib", "nv", "dynamic_identities", "ufm"},
                {"eth", "spx", "ib", "nv", "dynamic_identities"},
            ) or hashlib.sha256(plan_raw).hexdigest()
                    != context["target_plan_sha256"]):
                return False
            expected_envelope_keys.add("target_plan_sha256")
            expected_envelope_keys.add("runtime_input_hashes")
            if "activity" in context:
                expected_envelope_keys.add("activity_context_sha256")
            if not _collection_target_plan_matches_sources(
                context, inventory_content, child["source_slot"]
            ) or not _collection_runtime_snapshots_match(context, inventory_path):
                return False
        if set(identity_envelope) != expected_envelope_keys:
            return False
        expected_envelope = {
            "identity": {key: child[key] for key in (
                "project_key", "run_token", "scope", "sequence", "source", "cycle_id"
            )},
            "source_slot": child["source_slot"], "state": child["state"],
            "planned": child["planned"], "succeeded": child["succeeded"],
            "failed_count": child["failed_count"],
            "input_inventory_sha256": inventory_sha256,
            "evidence": evidence,
        }
        if context is not None:
            expected_envelope["target_plan_sha256"] = context["target_plan_sha256"]
            expected_envelope["runtime_input_hashes"] = context["runtime_input_hashes"]
            if "activity" in context:
                expected_envelope["activity_context_sha256"] = hashlib.sha256(
                    _canonical_json_line(context)
                ).hexdigest()
        if ufm_run_binding is not None:
            expected_envelope["ufm_run_binding"] = ufm_run_binding
        if identity_envelope != expected_envelope:
            return False
        if not _collection_validate_artifact_roles(
            manifest, root=HTTP_ROOT, child=child, inventory=inventory_content,
            context=context, ufm_run_binding=ufm_run_binding,
        ):
            return False
    except (OSError, TypeError, ValueError, KeyError, UnicodeError, json.JSONDecodeError):
        return False
    return (
        child["evidence"] == evidence
        and child["envelope"] == envelope
        and child["input_inventory_sha256"] == inventory_sha256
    )


def _collection_slot_wrapper(
    slot: str,
    outcome: str,
    child: dict | None,
    process_result: dict,
    identity: dict,
) -> dict[str, object]:
    return validate_collection_slot_outcome(
        {
            "source_slot": slot,
            "outcome": outcome,
            "child_result": child,
            "evidence": _collection_slot_process_evidence(process_result),
        },
        expected_slot=slot,
        expected_context=identity,
    )


def _collection_managed_bindings(identity: dict, slot: str) -> dict[str, str]:
    area = slot.split("/", 1)[0]
    scope = identity["scope"]
    directory = (
        HTTP_ROOT / "monitor/status/collection-cycles" / identity["project_key"] / scope
        / "switch_collection" / "artifacts" / f"{identity['sequence']:020d}"
        / slot.replace("/", "-")
    )
    return {
        "evidence": str(directory / "evidence-manifest.json"),
        "envelope": str(directory / "identity-envelope.json"),
        "input_inventory": str(directory.parent / "inputs" /
                               f"{slot.replace('/', '-')}.csv"),
    }


def _collection_private_binding_paths(child: dict, bindings: dict) -> bool:
    identity = {key: child[key] for key in (
        "project_key", "run_token", "scope", "sequence", "source", "cycle_id"
    )}
    if bindings != _collection_managed_bindings(identity, child["source_slot"]):
        return False
    for raw in bindings.values():
        path = Path(raw)
        try:
            parts = path.relative_to(HTTP_ROOT).parts
        except ValueError:
            return False
        current = HTTP_ROOT
        for part in parts:
            current = current / part
            if current.is_symlink():
                return False
    return True


def _selected_collector_inventory(area: str, source: Path):
    try:
        return release_inventory_for_csv(source)
    except ValueError as exc:
        if area == "infiniband" and str(exc) == "inventory alias is not the committed source/effective CSV":
            active = active_project_dir(HTTP_ROOT)
            if active is not None and os.path.lexists(active / "ib.csv"):
                resolved_source = source.resolve(strict=True)
                resolved_ib = (active / "ib.csv").resolve(strict=True)
                resolved_devices = (active / "02-devices_config.csv").resolve(strict=True)
                if resolved_source == resolved_ib and resolved_ib != resolved_devices:
                    return None
        raise


def _collection_inventory_payload(directory: Path, area: str):
    source, master = collector_inventory(directory, area)
    selected = _selected_collector_inventory(area, master or source)
    content = selected.effective_payload if selected is not None else source.read_bytes()
    if master is not None and selected is not None:
        from tools.inventory_subset import restrict_payload
        content = restrict_payload(content, source)
    return selected, with_server_inventory(directory, area, content,
                                           effective=selected.effective_payload if selected else None)


def _collection_snapshot_inventory(slot: str, bindings: dict) -> bytes:
    area = slot.split("/", 1)[0]
    selected, content = _collection_inventory_payload(SCRIPTS[area].parent, area)
    destination = Path(bindings["input_inventory"])
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent,
                                     prefix=".frozen-inventory-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            if selected is not None:
                recheck_release_inventory(selected.source_path.parent, selected.binding)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
    return content


def _collection_freeze_activity_member(source: Path, destination: Path,
                                       *, maximum: int, source_dir_fd: int | None = None) -> str:
    """Freeze one selected topology authority without following a moving name."""
    name = source if source_dir_fd is None else source.name
    named = os.stat(name, dir_fd=source_dir_fd, follow_symlinks=False)
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
        raise ValueError("activity source is not one regular file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(name, flags, dir_fd=source_dir_fd)
    temporary = None
    try:
        before = os.fstat(descriptor)
        if (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino) \
                or before.st_size < 0 or before.st_size > maximum:
            raise ValueError("activity source identity or size is invalid")
        digest = hashlib.sha256()
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=destination.parent,
                                         prefix=".activity-freeze-", delete=False) as out:
            temporary = Path(out.name)
            os.fchmod(out.fileno(), 0o600)
            copied = 0
            while True:
                part = os.read(descriptor, 1024 * 1024)
                if not part:
                    break
                copied += len(part)
                if copied > maximum:
                    raise ValueError("activity source exceeds snapshot bound")
                out.write(part)
                digest.update(part)
            out.flush()
            os.fsync(out.fileno())
        after = os.fstat(descriptor)
        named_after = os.stat(name, dir_fd=source_dir_fd, follow_symlinks=False)
        identity = lambda value: (
            value.st_dev, value.st_ino, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns,
        )
        if copied != before.st_size or identity(before) != identity(after) \
                or identity(after) != identity(named_after):
            raise ValueError("activity source changed during snapshot")
        os.link(temporary, destination)
        temporary.unlink()
        temporary = None
        _fsync_directory(destination.parent)
        return digest.hexdigest()
    finally:
        os.close(descriptor)
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _collection_activity_file_identity(metadata: os.stat_result) -> tuple:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode,
        metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _collection_activity_link_identity(path: Path) -> tuple:
    """Bind one setup-managed link's inode and exact text, not its resolved name."""
    try:
        before = path.lstat()
        if not stat.S_ISLNK(before.st_mode) or before.st_nlink != 1:
            raise ValueError("activity P2P selection is not one symlink")
        text = os.readlink(path)
        after = path.lstat()
    except OSError as exc:
        raise ValueError("activity P2P selection link is unavailable") from exc
    if _collection_activity_file_identity(before) != _collection_activity_file_identity(after):
        raise ValueError("activity P2P selection changed while read")
    return _collection_activity_file_identity(after), text


def _collection_activity_selected_workbook(fixed: Path) -> tuple[Path, str, tuple]:
    """Resolve setup's P2P link through the pointer, then the project's own selection link.

    R-016 §5.2: the tree link must be setup's exact text through DAY0-Prepare/activate-project; the
    pointer is resolved once (active_project_dir) and the original checks run on the real project
    directory.  The pointer's own link identity is bound with the two links, so a project switch
    during the snapshot is detected like a retargeted link.
    """
    outer = _collection_activity_link_identity(fixed)
    if outer[1] != pointer_link_target(fixed.relative_to(HTTP_ROOT).as_posix(), "p2p.xlsx"):
        raise ValueError("activity P2P selection is not setup's link through activate-project")
    project = active_project_dir(HTTP_ROOT)
    if project is None:
        raise ValueError("activity P2P selection has no active project")
    pointer = HTTP_ROOT / "DAY0-Prepare/activate-project"
    pointed = _collection_activity_link_identity(pointer)
    if pointed[1] != project.name:
        raise ValueError("activity P2P selection changed during snapshot")
    for directory in (HTTP_ROOT / "DAY0-Prepare", project):
        metadata = directory.lstat()
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("activity P2P project directory is not real")
    canonical = project / "p2p.xlsx"
    inner = _collection_activity_link_identity(canonical)
    target_name = inner[1]
    if (
        not target_name
        or "\x00" in target_name
        or "\\" in target_name
        or os.path.isabs(target_name)
        or target_name.startswith(("/", "./", "../"))
        or target_name.endswith("/")
        or "//" in target_name
    ):
        raise ValueError("activity P2P selected workbook name is invalid")
    target_parts = target_name.split("/")
    if len(target_parts) == 1:
        leaf_name = target_parts[0]
        if leaf_name in {"", ".", ".."} or leaf_name.casefold() == "p2p.xlsx":
            raise ValueError("activity P2P selected workbook name is invalid")
    elif len(target_parts) == 2 and target_parts[0] == "p2p":
        leaf_name = target_parts[1]
        if leaf_name in {"", ".", ".."} or leaf_name.casefold() == "p2p.xlsx":
            raise ValueError("activity P2P selected workbook name is invalid")
        p2p_subdir = canonical.parent / "p2p"
        p2p_meta = p2p_subdir.lstat()
        if not stat.S_ISDIR(p2p_meta.st_mode):
            raise ValueError("activity P2P p2p/ directory is not real")
    else:
        raise ValueError("activity P2P selected workbook name is invalid")
    if not leaf_name.lower().endswith(".xlsx") or leaf_name.lower() == ".xlsx":
        raise ValueError("activity P2P selected workbook name is invalid")
    if re.search(r"intra[-_ ]?rack", Path(leaf_name).stem, re.IGNORECASE):
        raise ValueError("activity P2P selected workbook cannot be an intra-rack workbook")
    selected = canonical.parent / target_name
    metadata = selected.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError("activity P2P selected workbook is not one regular file")
    return selected, selected.stem, ((fixed, outer), (pointer, pointed), (canonical, inner),
                                     _collection_activity_file_identity(metadata))


def _collection_activity_verify_selection(selection: tuple, digest: str) -> None:
    *links, initial_target = selection

    def links_unchanged() -> bool:
        return all(_collection_activity_link_identity(path) == identity for path, identity in links)

    if not links_unchanged():
        raise ValueError("activity P2P selection changed during snapshot")
    canonical, inner = links[-1]
    if "/" in inner[1]:
        p2p_subdir = canonical.parent / "p2p"
        p2p_meta = p2p_subdir.lstat()
        if not stat.S_ISDIR(p2p_meta.st_mode):
            raise ValueError("activity P2P p2p/ directory is not real")
    target = canonical.parent / inner[1]
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags)
    try:
        before = os.fstat(descriptor)
        if _collection_activity_file_identity(before) != initial_target:
            raise ValueError("activity P2P selected workbook identity changed")
        hasher = hashlib.sha256()
        copied = 0
        while True:
            part = os.read(descriptor, 1024 * 1024)
            if not part:
                break
            copied += len(part)
            if copied > 64 * 1024 * 1024:
                raise ValueError("activity P2P selected workbook exceeded snapshot bound")
            hasher.update(part)
        after = os.fstat(descriptor)
        named_after = target.lstat()
        if (_collection_activity_file_identity(after) != initial_target
                or _collection_activity_file_identity(named_after) != initial_target
                or hasher.hexdigest() != digest):
            raise ValueError("activity P2P selected workbook changed during snapshot")
    finally:
        os.close(descriptor)
    if not links_unchanged():
        raise ValueError("activity P2P selection changed during snapshot")


ACTIVE_TOPOLOGY_SNAPSHOT_NAME = "active-topology-snapshot.json"
ACTIVE_TOPOLOGY_SNAPSHOT_SCHEMA = "http-active-topology-snapshot-v1"


def load_active_topology_snapshot(
    project: Path | str | None = None,
    *,
    http_root: Path | str | None = None,
) -> dict[str, object] | None:
    """Reload and verify `<project>/99-output-p2p/active-topology-snapshot.json` without worker restart."""
    eff_root = Path(http_root).resolve() if http_root is not None else HTTP_ROOT.resolve()
    proj_dir = Path(project).resolve() if project is not None else active_project_dir(eff_root)
    if proj_dir is None:
        return None
    out_p2p = proj_dir / "99-output-p2p"
    snap_path = out_p2p / ACTIVE_TOPOLOGY_SNAPSHOT_NAME
    if not os.path.lexists(snap_path):
        return None
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(snap_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
            raise ValueError(f"active topology snapshot is not a bounded regular file: {snap_path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            doc = json.load(fh)
    finally:
        if fd >= 0:
            os.close(fd)
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != ACTIVE_TOPOLOGY_SNAPSHOT_SCHEMA
        or doc.get("schema_version") != 1
    ):
        raise ValueError(f"invalid active topology snapshot schema: {snap_path}")
    expected_key = collection_cycle_project_key(str(proj_dir))
    if doc.get("project_key") != expected_key:
        raise ValueError("active topology snapshot project_key mismatch")

    artifacts = doc.get("artifacts")
    if isinstance(artifacts, dict):
        ib_cvt_meta = artifacts.get("ib_cvt")
        if isinstance(ib_cvt_meta, dict) and isinstance(ib_cvt_meta.get("path"), str):
            cvt_file = Path(ib_cvt_meta["path"])
            if cvt_file.is_file():
                from ztp.tools import ib_topology_provenance
                cvt_rec = ib_topology_provenance.read_cvt_provenance(cvt_file)
                if ib_cvt_meta.get("sha256") and cvt_rec.get("cvt_sha256") != ib_cvt_meta["sha256"]:
                    raise ValueError("active topology snapshot IB CVT sha256 drifted from provenance")
        for dot_role in ("lldpq_dot", "air_dot"):
            dmeta = artifacts.get(dot_role)
            if isinstance(dmeta, dict) and isinstance(dmeta.get("path"), str) and dmeta.get("sha256"):
                dfile = Path(dmeta["path"])
                if dfile.is_file():
                    actual_sha = hashlib.sha256(dfile.read_bytes()).hexdigest()
                    if actual_sha != dmeta["sha256"]:
                        raise ValueError(f"active topology snapshot {dot_role} sha256 mismatch")
    return doc


def _collection_snapshot_activity_sources(slot: str, bindings: dict, *, project_key: str) -> dict | None:
    """Freeze ETH topology inputs for this worker slot before collection.

    Absent source files keep the existing operational three-role collector;
    they can never silently become activity evidence.  Present but unsafe
    sources are an explicit worker error, not a substituted latest report.
    """
    if slot not in {"ethernet/air", "ethernet/prod"}:
        return None
    p2p = HTTP_ROOT / "ztp/config/cumulus/template/P2P"
    workbook = p2p / "p2p.xlsx"
    if not workbook.exists() and not workbook.is_symlink():
        return None
    selection = None
    selected = workbook
    selected_stem = workbook.stem
    if workbook.is_symlink():
        selected, selected_stem, selection = _collection_activity_selected_workbook(workbook)
        canonical, _inner = selection[2]
        project = active_project_dir(HTTP_ROOT)
        if project is None or project != canonical.parent:
            raise ValueError("activity P2P selection changed during snapshot")
        pointer, pointed = selection[1]
    else:
        project = active_project_dir(HTTP_ROOT)
        pointer = HTTP_ROOT / "DAY0-Prepare/activate-project"
        if project is None:
            raise ValueError("activity has no selected project")
        pointed = _collection_activity_link_identity(pointer)
    if (project.parent != HTTP_ROOT / "DAY0-Prepare" or pointed[1] != project.name
            or collection_cycle_project_key(str(project)) != project_key):
        raise ValueError("activity selected project differs from the cycle project")
    rules = project / "p2p-rules"
    suffix = "-air.dot" if slot.endswith("/air") else "-lldpq.dot"
    dot = p2p / "output-p2p" / f"{selected_stem}{suffix}"
    project_aliases_csv = project / "04-device-aliases.csv"
    use_project_aliases = os.path.lexists(project_aliases_csv)
    aliases_source = (
        project_aliases_csv
        if use_project_aliases
        else (HTTP_ROOT / "tools/lldp-analyze-tool/04-lldp-device-aliases.json")
    )
    inputs = {
        "topology": (selected, "p2p.xlsx", 64 * 1024 * 1024),
        "dot": (dot, "dot", 16 * 1024 * 1024),
        "inventory": (rules / "01-inventory.log", "lldp-inventory.log", 4 * 1024 * 1024),
        "device_aliases": (
            aliases_source,
            "aliases.json", 4 * 1024 * 1024,
        ),
    }
    if any(not source.exists() and not source.is_symlink()
           for role, (source, _suffix, _maximum) in inputs.items() if role != "inventory"):
        raise ValueError("activity P2P selected source or matching DOT is missing")
    derivation_inputs = {}
    private = Path(bindings["input_inventory"]).parent
    stem = slot.replace("/", "-")
    frozen = {}
    # Keep the selected project's real rules directory open throughout the copy.
    # Neither the compatibility links nor a replacement project may supply bytes.
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    with ExitStack() as held:
        # Coordinate with `topology_refresh.py` via shared `.report-writer.lock` when present.
        out_p2p_dir = project / "99-output-p2p"
        report_lock = out_p2p_dir / ".report-writer.lock"
        if out_p2p_dir.is_dir() and not out_p2p_dir.is_symlink() and os.path.lexists(report_lock):
            try:
                rl_fd = os.open(
                    report_lock,
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                )
                held.callback(os.close, rl_fd)
                fcntl.flock(rl_fd, fcntl.LOCK_SH)
                held.callback(fcntl.flock, rl_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        directories = []
        dir_fds = []
        parent_fd = None
        for path in (project.parent, project, rules):
            fd = os.open(path if parent_fd is None else path.name, dir_flags, dir_fd=parent_fd)
            held.callback(os.close, fd)
            directories.append((path, os.fstat(fd)))
            dir_fds.append(fd)
            parent_fd = fd
        proj_dir_fd = dir_fds[1]
        rules_fd = parent_fd
        if selection is not None and selected.parent == project / "p2p":
            p2p_fd = os.open("p2p", dir_flags, dir_fd=proj_dir_fd)
            held.callback(os.close, p2p_fd)
            directories.append((project / "p2p", os.fstat(p2p_fd)))
        rule_stats = {"inventory": os.stat("01-inventory.log", dir_fd=rules_fd, follow_symlinks=False)}
        alias_initial_stat = None
        if use_project_aliases:
            alias_initial_stat = os.stat("04-device-aliases.csv", dir_fd=proj_dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(alias_initial_stat.st_mode) or alias_initial_stat.st_nlink != 1:
                raise ValueError("activity project 04-device-aliases.csv is not one regular file")
        if slot.endswith("/prod"):
            port_mapping = rules / "02-port-mapping.log"
            splitter_profiles = p2p / "output-p2p" / f"{selected_stem}-splitter-profiles.json"
            try:
                mapping = os.stat(port_mapping.name, dir_fd=rules_fd, follow_symlinks=False)
            except FileNotFoundError:
                mapping = None
            if (mapping is not None and (not stat.S_ISREG(mapping.st_mode) or mapping.st_nlink != 1)
                    or splitter_profiles.is_symlink()
                    or splitter_profiles.exists() and not splitter_profiles.is_file()):
                raise ValueError("activity P2P derivation source is not a regular file")
            # A partially generated old project may collect without a derivation witness.
            if mapping is not None and splitter_profiles.exists():
                rule_stats["port_mapping"] = mapping
                derivation_inputs = {
                    "port_mapping": (port_mapping, "port-mapping.log", 4 * 1024 * 1024),
                    "splitter_profiles": (splitter_profiles, "splitter-profiles.json", 4 * 1024 * 1024),
                }
        sources = {**inputs, **derivation_inputs}
        for role, (source, suffix_name, maximum) in sources.items():
            destination = private / f"{stem}.{suffix_name}"
            freeze_kwargs = {}
            if role in rule_stats:
                freeze_kwargs["source_dir_fd"] = rules_fd
            elif role == "device_aliases" and use_project_aliases:
                freeze_kwargs["source_dir_fd"] = proj_dir_fd
            frozen[role] = {
                "path": str(destination),
                "sha256": _collection_freeze_activity_member(
                    source, destination, maximum=maximum,
                    **freeze_kwargs,
                ),
            }
        if selection is not None:
            _collection_activity_verify_selection(selection, frozen["topology"]["sha256"])
        if (_collection_activity_link_identity(pointer) != pointed
                or any(not os.path.samestat(path.lstat(), initial) for path, initial in directories)):
            raise ValueError("activity project or rule selection changed during snapshot")
        for role, initial in rule_stats.items():
            named = os.stat(sources[role][0].name, dir_fd=rules_fd, follow_symlinks=False)
            if _collection_activity_file_identity(named) != _collection_activity_file_identity(initial):
                raise ValueError("activity project rule changed during snapshot")
        if alias_initial_stat is not None:
            alias_after = os.stat("04-device-aliases.csv", dir_fd=proj_dir_fd, follow_symlinks=False)
            if _collection_activity_file_identity(alias_after) != _collection_activity_file_identity(alias_initial_stat):
                raise ValueError("activity project aliases changed during snapshot")
    activity = {
        "schema_version": 1,
        "source_slot": slot,
        "topology": frozen["topology"],
        "sources": {role: frozen[role] for role in (
            "dot", "inventory", "device_aliases"
        )},
        "sidecar_path": str(private / f"{stem}.activity.json"),
    }
    if derivation_inputs:
        activity["derivation_sources"] = {
            role: frozen[role] for role in ("port_mapping", "splitter_profiles")
        }
        activity["selected_workbook_name"] = selected.name
    return activity


def _collection_snapshot_runtime(slot: str, bindings: dict) -> dict:
    """Freeze dynamic resolver inputs and derived rows before cron planning."""
    source_inventory = Path(bindings["input_inventory"])
    directory = source_inventory.parent
    if not slot.startswith("ethernet/"):
        return {"air_dynamic_rows": [], "prod_runtime_rows": [],
                "runtime_input_hashes": {}}

    def unavailable() -> dict:
        # The collection may still run under its preheld lock, but this slot
        # must emit only legacy v1. Absence is never proof of zero dynamic rows.
        return {"air_dynamic_rows": [], "prod_runtime_rows": [],
                "runtime_input_hashes": {},
                "v2_unavailable": "resolver_unavailable"}

    def freeze(source: Path, suffix: str) -> Path:
        if source.is_symlink():
            raise ValueError("runtime input symlink is not trusted")
        data = source.read_bytes() if source.is_file() else b""
        if len(data) > 32 * 1024 * 1024:
            raise ValueError("runtime input exceeds snapshot bound")
        target = directory / (source_inventory.stem + suffix)
        with tempfile.NamedTemporaryFile(mode="wb", dir=directory,
                                         prefix=".runtime-freeze-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
        return target

    lease_source = Path(os.environ.get("DHCP_LEASES_FILE", "/var/lib/dhcp/dhcpd.leases"))
    if lease_source.is_symlink():
        raise ValueError("runtime resolver lease input is unsafe")
    if not lease_source.is_file():
        return unavailable()
    frozen_lease = freeze(lease_source, ".leases")
    hashes = {"leases": hashlib.sha256(frozen_lease.read_bytes()).hexdigest()}
    if slot == "ethernet/air":
        # I-030: setup's AIR json link is resolved to its real file first, and that file is read
        # without following links; a project without an AIR json (absent or dangling link, R-016
        # §3.4 optional) leaves this slot unavailable, as before.
        try:
            air_source = (HTTP_ROOT / "ztp/config/isc-dhcp-server/p2p-air.json").resolve(strict=True)
        except FileNotFoundError:
            return unavailable()
        helper = HTTP_ROOT / "ztp/tools/dynamic_air_inventory.py"
        if helper.is_symlink():
            raise ValueError("AIR resolver input or helper is unsafe")
        if not air_source.is_file() or not helper.is_file():
            return unavailable()
        frozen_air = freeze(air_source, ".air.json")
        hashes["air_json"] = hashlib.sha256(frozen_air.read_bytes()).hexdigest()
        result = subprocess.run(
            [sys.executable, str(helper), "--inventory", str(source_inventory),
             "--air-json", str(frozen_air), "--leases", str(frozen_lease),
             "--include-static-transitions", "--format", "pipe"],
            cwd=HTTP_ROOT, capture_output=True, text=True, timeout=20,
            check=False,
        )
        if result.returncode or len(result.stdout) > 1024 * 1024:
            return unavailable()
        rows = result.stdout.splitlines()
        return {"air_dynamic_rows": rows, "prod_runtime_rows": [],
                "runtime_input_hashes": hashes}

    log_source = os.environ.get("DHCP_RUNTIME_LOG_FILE", "")
    helper = HTTP_ROOT / "ztp/tools/dhcp_runtime_inventory.py"
    if helper.is_symlink():
        raise ValueError("Production runtime resolver helper is unsafe")
    if not helper.is_file():
        return unavailable()
    if log_source:
        source = Path(log_source)
        if source.is_symlink():
            raise ValueError("Production runtime resolver log is unsafe")
        if not source.is_file():
            return unavailable()
        frozen_log = freeze(source, ".dhcp.log")
    else:
        journal = subprocess.run(
            ["journalctl", "--no-pager", "-o", "short-iso-precise", "-u",
             "isc-dhcp-server", "--since", "-7 days"],
            capture_output=True, timeout=20, check=False,
        )
        if journal.returncode or len(journal.stdout) > 32 * 1024 * 1024:
            return unavailable()
        with tempfile.NamedTemporaryFile(mode="wb", dir=directory,
                                         prefix=".runtime-journal-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(journal.stdout)
                stream.flush()
                os.fsync(stream.fileno())
                frozen_log = directory / (source_inventory.stem + ".dhcp.log")
                os.replace(temporary, frozen_log)
            finally:
                temporary.unlink(missing_ok=True)
    hashes["dhcp_log"] = hashlib.sha256(frozen_log.read_bytes()).hexdigest()
    command = [sys.executable, str(helper), "--stdout", "--inventory",
               str(source_inventory), "--leases", str(frozen_lease),
               "--dhcp-log", str(frozen_log)]
    result = subprocess.run(command, cwd=HTTP_ROOT, capture_output=True,
                            text=True, timeout=20, check=False)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        return unavailable()
    payload = json.loads(result.stdout)
    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), list):
        return unavailable()
    rows = ["|".join("" if item.get(key) is None else str(item[key])
                     for key in ("mac", "ip", "platform", "lease_state"))
            for item in payload["devices"]]
    hashes["journal_derived_rows"] = hashlib.sha256(
        _canonical_json_line(rows)).hexdigest()
    return {"air_dynamic_rows": [], "prod_runtime_rows": rows,
            "runtime_input_hashes": hashes}


def _append_lane_cron_log(lane: Path, area: str, head: str, result: dict | None = None, *, stream_lines=None) -> None:
    """I-053: append one cron.sh run (or one skipped slot) to the lane's cronjob.log, then rotate it.

    Called only while this worker holds the lane's cron.lock, in the format of
    12-ztp-monitor.py::append_collector_log with a [SWITCH-COLLECTION] head.  This root worker writes a
    regular file, or follows only setup's pointer link (pointer_link_target) into the active project when
    every directory from DAY0-Prepare down to 99-output-monitor/<network>/ is real, and opens the file
    with O_NOFOLLOW like cron.lock (C3-O7 (a)).  Anything else, or a failed write, is one WARN on stderr;
    the slot's outcome stays as it is.  Whoever writes a log rotates it (owner 2026-10-22):
    tools/log_rotation with its defaults, 10 MB and 7 copies as cron.sh.
    """
    stamp = timestamp()
    lines = stream_lines or [f"[{stamp}] [SWITCH-COLLECTION]{head}"]
    if result is not None:
        lines.extend(f"[{stamp}] {line}" for line in result["stdout"].splitlines())
        lines.extend(f"[{stamp}] [stderr] {line}" for line in result["stderr"].splitlines())
        lines.append(f"[{timestamp()}] [SWITCH-COLLECTION][EXIT] {result['returncode']}")
    log_file = lane / "cronjob.log"
    try:
        if not log_file.exists() and (lane / "project-files").is_dir():
            project = active_project_dir(HTTP_ROOT)
            if project is None or project != (lane / "project-files").resolve():
                raise ValueError("unexpected project-files pointer")
            log_file = project / "99-output-monitor" / area / "cronjob.log"
            if log_file.parent.is_symlink() or log_file.parent.parent.is_symlink():
                raise ValueError("invalid log directory")
        if log_file.is_symlink():
            if os.readlink(log_file) != pointer_link_target(
                f"{area}/monitor/cronjob.log", f"99-output-monitor/{area}/cronjob.log"
            ):
                raise ValueError("the link is not the one setup writes")
            project = active_project_dir(HTTP_ROOT)  # ActiveProjectPointerError is a ValueError
            if project is None:
                raise ValueError("no active project")
            log_file = HTTP_ROOT
            for part in ("DAY0-Prepare", project.name, "99-output-monitor", area):
                log_file = log_file / part
                if log_file.is_symlink() or not log_file.is_dir():
                    raise ValueError(f"{log_file} is not a real directory")
            log_file = log_file / "cronjob.log"
        descriptor = os.open(
            log_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o666
        )
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        message = rotate_log_file(log_file)
    except (OSError, ValueError) as exc:
        print(f"[{timestamp()}] [WARN] 无法写入 cron 日志 {lane / 'cronjob.log'}: {exc}",
              file=sys.stderr, flush=True)
        return
    if message:
        print(f"[{timestamp()}] [LOG] {message}", flush=True)


def _read_ib_slot_hostnames(frozen_inventory: bytes) -> list[str]:
    """Extract IB-slot target hostnames matching infiniband/monitor/cron.sh rules.

    Only ``type=ib`` switches and ``type=server_ufm`` nodes with a non-empty,
    non-``NA`` management IP enter the IB slot's target list. Non-IB rows
    (``eth``, ``eth_spx``, ``spx``, ``air``, ``nvl``, ``server_mgmt``, etc.)
    and ``server_ufm`` rows missing ``eth0_ip`` are excluded so ``--devices``
    never hands an unknown hostname to ``infiniband/monitor/cron.sh``.
    """
    try:
        table = list(csv.reader(io.StringIO(frozen_inventory.decode("utf-8-sig"))))
    except (UnicodeDecodeError, csv.Error):
        return []
    header = ["".join(name.split()).lower() for name in table[0]] if table else []
    if "hostname" not in header or "type" not in header:
        return []
    host_idx = header.index("hostname")
    type_idx = header.index("type")
    eth0_idx = (
        header.index("eth0_ip")
        if "eth0_ip" in header
        else (header.index("ip") if "ip" in header else None)
    )
    hostnames: list[str] = []
    seen_folded: set[str] = set()
    for row in table[1:]:
        cells = row + [""] * len(header)
        hostname = cells[host_idx].strip()
        if not hostname or hostname.startswith("#"):
            continue
        dev_type = cells[type_idx].strip().lower()
        if dev_type == "ib":
            pass
        elif dev_type == "server_ufm":
            if eth0_idx is not None:
                target_ip = cells[eth0_idx].strip()
                if not target_ip or target_ip.lower() == "na":
                    continue
        else:
            continue
        folded = hostname.casefold()
        if folded not in seen_folded:
            seen_folded.add(folded)
            hostnames.append(hostname)
    return hostnames


def resolve_bringup_ib_slot_devices(
    project_dir: Path | None,
    frozen_inventory: bytes,
    *,
    on_warning=None,
) -> tuple[bool, list[str] | None]:
    """BU1.5: Filter IB collection targets while .bringup.lock is held.

    Returns ``(skip_slot, devices_override)``:
    - ``(False, None)`` when bringup is not running or all IB-slot devices are collectable.
    - ``(True, [])`` when bringup is running and zero IB-slot devices are collectable, or
      when ``device-state.json`` is unreadable/corrupt while ``.bringup.lock`` is held.
    - ``(False, allowed)`` when bringup is running and only a subset of IB-slot devices is collectable.
    """
    if project_dir is None:
        return False, None
    from bringup_state import (
        DeviceStateError,
        collectable_ib_devices_during_bringup,
        is_bringup_running,
        load_device_state,
    )

    if not is_bringup_running(project_dir):
        return False, None
    ib_hostnames = _read_ib_slot_hostnames(frozen_inventory)
    if not ib_hostnames:
        return False, None
    try:
        load_device_state(project_dir)
    except (DeviceStateError, OSError) as exc:
        if on_warning is not None:
            on_warning(
                f"bringup state unreadable while .bringup.lock is held; deferring IB slot: {exc}"
            )
        return True, []

    state_unreadable = False

    def _capture_warning(message: str) -> None:
        nonlocal state_unreadable
        state_unreadable = True
        if on_warning is not None:
            on_warning(message)

    try:
        allowed = collectable_ib_devices_during_bringup(
            project_dir, ib_hostnames, on_warning=_capture_warning,
        )
    except (DeviceStateError, OSError) as exc:
        if on_warning is not None:
            on_warning(
                f"bringup state check failed while .bringup.lock is held; deferring IB slot: {exc}"
            )
        return True, []
    if state_unreadable or not allowed:
        return True, []
    if len(allowed) == len(ib_hostnames):
        return False, None
    return False, allowed


def _collector_supports_category_flag() -> bool:
    cron_py = HTTP_ROOT / "monitor/collector-cron.py"
    try:
        return cron_py.is_file() and '"--category"' in cron_py.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def run_collection_slots(
    identity: object,
    *,
    artifact_bindings: object,
    timeout: int,
    lock_wait: int,
    category: str = "all",
) -> dict[str, object]:
    """Run each declared slot once and return total terminal coverage.

    ``timeout`` and ``lock_wait`` are required so this API does not create a
    second default authority. Real collectors can emit v2 only with frozen
    inputs, a matching target plan, and independently checked private
    artifacts. Missing resolver authority or a legacy collector remains
    operational as v1 and cannot qualify a production cycle. The pure
    summarizer independently returns ``qualifying=False`` with the closed
    ``legacy`` reason for such results.
    """
    validated_identity = validate_collection_cycle_identity(identity)
    eff_category = str(category or "all").strip().casefold()
    if eff_category not in {"all", "device", "link"}:
        raise ValueError(f"invalid collection category: {category!r}")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise ValueError("collection slot timeout must be a positive integer")
    if isinstance(lock_wait, bool) or not isinstance(lock_wait, int) or lock_wait < 0:
        raise ValueError("collection slot lock wait must be a nonnegative integer")
    if not isinstance(artifact_bindings, dict):
        raise ValueError("collection slot artifact bindings must be a mapping")

    commands = commands_for_scope(validated_identity["scope"], lock_wait)
    include_spx = "spx" in SCRIPTS and any(str(SCRIPTS["spx"]) in command for command in commands)
    slots = collection_cycle_source_slots(validated_identity["scope"], include_spx=include_spx)
    if eff_category in {"device", "link"} and _collector_supports_category_flag():
        commands = [[*cmd, "--category", eff_category] for cmd in commands]
    if len(commands) != len(slots):
        raise RuntimeError("collection command count does not match declared slots")

    # Non-root tree-owner worker (v3.1.18 K4): only propagate ROOT_PARENT_MARKER when euid==0.
    collector_env = (
        {**os.environ, ROOT_PARENT_MARKER: ROOT_PARENT_MARKER_VALUE}
        if os.geteuid() == 0
        else dict(os.environ)
    )
    collector_env["HTTP_COLLECTION_CATEGORY"] = eff_category
    if len(slots) > 1:
        collector_env["HTTP_TOPOLOGY_REFRESH_DEFER_HTML"] = "1"
    op_ctx = _native_project_operator()
    if op_ctx is not None:
        _apply_operator_ssh_env(collector_env, op_ctx[1])

    slot_invoking = [threading.Event() for _ in slots]
    slot_collect_invoking = [threading.Event() for _ in slots]
    slot_done = [threading.Event() for _ in slots]
    area_locks = {area: threading.Lock() for area in ("ethernet", "spx", "infiniband", "nvlink")}

    def _run_single_slot(slot_idx: int, slot: str, command: list[str]) -> dict[str, object]:
        if slot_idx > 0:
            slot_invoking[slot_idx - 1].wait()
            slot_done[slot_idx - 1].wait(timeout=0.05)
        empty_result = {"returncode": 1, "stdout": "", "stderr": ""}
        evidence_result = empty_result
        context = None
        cron_lock_fd = None
        area = slot.split("/", 1)[0]
        area_lock = area_locks.get(area)
        if area_lock is not None:
            area_lock.acquire()
        try:
            script = next(
                (Path(argument) for argument in command
                 if isinstance(argument, str) and argument.endswith("/cron.sh")),
                HTTP_ROOT,
            )
            cwd = script.parent if script != HTTP_ROOT else HTTP_ROOT
            bindings = artifact_bindings.get(slot)
            if area == "ethernet":
                current_project = active_project_dir(HTTP_ROOT)
                if current_project is None:
                    if os.path.lexists(HTTP_ROOT / "ztp/config/cumulus/template/P2P/p2p.xlsx"):
                        raise ValueError("activity has no selected project")
                elif collection_cycle_project_key(str(current_project)) != validated_identity["project_key"]:
                    raise ValueError("activity selected project differs from the cycle project")
            inventory_available = collector_inventory(SCRIPTS[area].parent, area)[0].is_file()
            if script != HTTP_ROOT and script.is_file() and inventory_available:
                cron_lock_fd = os.open(
                    cwd / "cron.lock",
                    os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                )
                if os.geteuid() == 0 and os.environ.get(
                    "HTTP_ZTP_RUNTIME_BACKEND", "systemd"
                ) == "systemd":
                    # I-029: a native root worker hands the lock it opened (new, or one root left
                    # behind) to the project's operator, so the operator's own cron.sh can take it;
                    # root still opens it later.  Only the owner changes.  No project: nobody to hand
                    # it to.  K4 (the worker as the tree owner) never enters this branch.  Docker is
                    # frozen (开发计划 :112): a container (compose.yaml / deploy.sh set
                    # HTTP_ZTP_RUNTIME_BACKEND=supervisor for every process in it) keeps v3.1.1.
                    from operator_identity import resolve_operator

                    operator = resolve_operator(active_project_dir(HTTP_ROOT), euid=0).operator
                    if operator is not None:
                        os.fchown(cron_lock_fd, operator.uid, operator.gid)
                lock_deadline = time.monotonic() + lock_wait
                while True:
                    try:
                        fcntl.flock(cron_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= lock_deadline or lane_cancelled(COLLECTION_LANE):
                            raise ValueError("collection cron lock is unavailable")
                        time.sleep(0.05)
                if bindings is None:
                    bindings = _collection_managed_bindings(validated_identity, slot)
                if not isinstance(bindings, dict) or set(bindings) != {
                    "evidence", "envelope", "input_inventory"
                }:
                    raise ValueError("collection slot bindings are invalid")
                frozen = _collection_snapshot_inventory(slot, bindings)
                context = {
                    "identity": validated_identity,
                    "source_slot": slot,
                    "artifacts": bindings,
                    "input_inventory_sha256": hashlib.sha256(frozen).hexdigest(),
                    **_collection_snapshot_runtime(slot, bindings),
                }
                if eff_category in {"device", "link"}:
                    context["category"] = eff_category
                # I-052: a Production slot is not run when the frozen bytes cron.sh would read show
                # rows (cron.sh's rule: hostname not empty, not starting with '#') and none of this
                # lane's types.  Unreadable bytes, no hostname/type header, no row, or an unavailable
                # runtime resolver for ethernet/prod still run cron.sh, which fails an empty lane.
                lane_types = {"ethernet/prod": {"eth", "eth_spx", "server_bcm"},
                              "spx/prod": {"spx", "spx_leaf", "spx_spine", "server_minerva"},
                              "infiniband/prod": {"ib", "server_ufm"},
                              "nvlink/prod": {"nvl"}}.get(slot)
                if lane_types is not None:
                    try:
                        table = list(csv.reader(io.StringIO(frozen.decode("utf-8"))))
                    except (UnicodeDecodeError, csv.Error):
                        table = []
                    header = ["".join(name.split()).lower() for name in table[0]] if table else []
                    row_types = []
                    if "hostname" in header and "type" in header:
                        for row in table[1:]:
                            cells = row + [""] * len(header)
                            hostname = cells[header.index("hostname")].strip()
                            if hostname and not hostname.startswith("#"):
                                row_types.append(cells[header.index("type")].strip().lower())
                    runtime_devices = "v2_unavailable" in context or any(
                        platform == "cumulus" and lease_state in {"active", "observed"}
                        for mac, _ip, platform, lease_state in (
                            row.split("|", 3) for row in context["prod_runtime_rows"]
                        ) if mac
                    )
                    if (area in {"ethernet", "spx"} and eff_category == "link"):
                        lane_types = {"eth_spx"} if area == "ethernet" else {"spx", "spx_leaf", "spx_spine"}
                    no_configured_targets = (row_types or (table and "type" in header and (cwd / "project-files").is_dir()))
                    if no_configured_targets and not lane_types & set(row_types) and not (
                        slot == "ethernet/prod" and runtime_devices and eff_category != "link" and row_types
                    ):
                        _append_lane_cron_log(
                            cwd, area,
                            f"[SKIP] slot={slot} cycle={validated_identity['sequence']}: "
                            "清单里没有这类设备",
                        )
                        return _collection_slot_wrapper(
                            slot, "no_devices", None,
                            {"returncode": 0, "stdout": "", "stderr": ""}, validated_identity,
                        )
                slot_command = list(command)
                if area == "infiniband":
                    ib_warnings: list[str] = []
                    skip_ib, ib_devices_override = resolve_bringup_ib_slot_devices(
                        active_project_dir(HTTP_ROOT),
                        frozen,
                        on_warning=ib_warnings.append,
                    )
                    for warning in ib_warnings:
                        _append_lane_cron_log(
                            cwd, area,
                            f"[WARN] slot={slot} cycle={validated_identity['sequence']}: {warning}",
                        )
                    if skip_ib:
                        skip_reason = (
                            "bringup 运行中且状态不可读，暂缓本轮 IB 采集"
                            if ib_warnings
                            else "bringup 运行中，当前无可采集 IB 设备"
                        )
                        _append_lane_cron_log(
                            cwd, area,
                            f"[SKIP] slot={slot} cycle={validated_identity['sequence']}: "
                            f"{skip_reason}",
                        )
                        return _collection_slot_wrapper(
                            slot, "no_devices", None,
                            {"returncode": 0, "stdout": "", "stderr": ""}, validated_identity,
                        )
                    if ib_devices_override:
                        from tools import hostname_ranges
                        ib_selector = ",".join(ib_devices_override)
                        hostname_ranges.parse_selector(ib_selector, option="--devices")
                        slot_command.extend(["--devices", ib_selector])
                with tempfile.TemporaryFile(mode="w+b") as plan_context, \
                        tempfile.TemporaryFile(mode="w+b") as plan_file:
                    plan_context.write(_canonical_json_line(context))
                    plan_context.flush()
                    plan_context.seek(0)
                    planner_command = [
                        *slot_command, "--worker-context-fd", str(plan_context.fileno()),
                        "--emit-target-plan-fd", str(plan_file.fileno()),
                        "--preheld-lock-fd", str(cron_lock_fd),
                    ]
                    slot_invoking[slot_idx].set()
                    plan_result, plan_cancelled = run_interruptible(
                        planner_command, cwd, timeout,
                        pass_fds=(plan_context.fileno(), plan_file.fileno(), cron_lock_fd),
                        lane=COLLECTION_LANE, env=dict(collector_env),
                    )
                    # I-053: logged before any check -- a failed plan is the run that most needs it
                    _append_lane_cron_log(
                        cwd, area,
                        f"[RUN] slot={slot} cycle={validated_identity['sequence']} phase=plan "
                        f"{shlex.join(planner_command)}",
                        plan_result,
                    )
                    if plan_cancelled or plan_result["returncode"] != 0:
                        evidence_result = plan_result
                        raise ValueError("collector target planning failed")
                    plan_size = os.fstat(plan_file.fileno()).st_size
                    if plan_size <= 0 or plan_size > 1024 * 1024:
                        raise ValueError("collector target plan size is invalid")
                    plan_raw = os.pread(plan_file.fileno(), plan_size, 0)
                    plan = json.loads(plan_raw)
                    if _canonical_json_line(plan) != plan_raw:
                        raise ValueError("collector target plan is noncanonical")
                    base_keys = {"eth", "spx", "ib", "nv", "dynamic_identities", "ufm"}
                    if not isinstance(plan, dict) or set(plan) not in (
                        base_keys, base_keys | {"bcm", "minerva", "spx_switches"}
                    ):
                        raise ValueError("collector target plan shape is invalid")
                    context["target_plan"] = plan
                    if ("spx_switches" in plan or area == "spx") and not _collection_target_plan_matches_sources(
                            context, frozen, slot):
                        raise ValueError("collector target plan disagrees with frozen inventory")
                    context["target_plan_sha256"] = hashlib.sha256(plan_raw).hexdigest()
                    _collection_freeze_plan_sources(slot, bindings, context, plan_raw)
                activity = _collection_snapshot_activity_sources(
                    slot, bindings, project_key=validated_identity["project_key"],
                ) if plan["eth"] and eff_category != "link" else None
                if activity is not None:
                    context["activity"] = activity
                with tempfile.TemporaryFile(mode="w+b") as context_file:
                    context_file.write(_canonical_json_line(context))
                    context_file.flush()
                    context_file.seek(0)
                    managed_command = [
                        *slot_command, "--worker-context-fd", str(context_file.fileno()),
                        "--preheld-lock-fd", str(cron_lock_fd),
                    ]
                    if slot_idx > 0:
                        slot_collect_invoking[slot_idx - 1].wait()
                        slot_done[slot_idx - 1].wait(timeout=0.25)
                    slot_collect_invoking[slot_idx].set()
                    _append_lane_cron_log(cwd, area,
                        f"[RUN] slot={slot} cycle={validated_identity['sequence']} phase=collect "
                        f"{shlex.join(managed_command)}")
                    process_result, cancelled = run_interruptible(
                        managed_command, cwd, timeout,
                        pass_fds=(context_file.fileno(), cron_lock_fd), lane=COLLECTION_LANE,
                        env=dict(collector_env),
                    )
                    _append_lane_cron_log(cwd, area, f"[EXIT] {process_result['returncode']}")
            else:
                # No input inventory means this cannot be an A4 evidence run.
                # Preserve the existing operational/legacy collector path so
                # process supervision remains testable, never v2 qualifying.
                slot_invoking[slot_idx].set()
                if slot_idx > 0:
                    slot_collect_invoking[slot_idx - 1].wait()
                    slot_done[slot_idx - 1].wait(timeout=0.25)
                slot_collect_invoking[slot_idx].set()
                process_result, cancelled = run_interruptible(
                    command, cwd, timeout, lane=COLLECTION_LANE, env=dict(collector_env),
                )
            evidence_result = process_result
            if cancelled:
                return _collection_slot_wrapper(
                    slot, "cancelled", None, process_result, validated_identity
                )
            if process_result["returncode"] < 0:
                return _collection_slot_wrapper(
                    slot, "crashed", None, process_result, validated_identity
                )
            try:
                child = parse_collection_slot_result(
                    process_result["stdout"],
                    expected_context=validated_identity,
                    expected_slot=slot,
                )
            except CollectionSlotParseError as exc:
                return _collection_slot_wrapper(
                    slot, exc.outcome, None, process_result, validated_identity
                )
            returncode = process_result["returncode"]
            if (
                (returncode != 0 and child["state"] != "failed")
                or (returncode == 0 and child["state"] == "failed")
            ):
                return _collection_slot_wrapper(
                    slot, "returncode_conflict", None, process_result,
                    validated_identity,
                )
            if child["schema_version"] == 2 and not _collection_slot_artifacts_match(
                child, bindings, context
            ):
                return _collection_slot_wrapper(
                    slot, "artifact_mismatch", None, process_result,
                    validated_identity,
                )
            return _collection_slot_wrapper(
                slot, "accepted", child, process_result, validated_identity
            )
        except Exception:
            # Exactly one terminal wrapper is still emitted for this declared
            # slot.  A later slot may proceed, but this wrapper is never
            # replaced or upgraded to accepted.
            process_result = evidence_result
            return _collection_slot_wrapper(
                slot, "worker_error", None, process_result, validated_identity
            )
        finally:
            if cron_lock_fd is not None:
                fcntl.flock(cron_lock_fd, fcntl.LOCK_UN)
                os.close(cron_lock_fd)
            if area_lock is not None:
                area_lock.release()
            slot_invoking[slot_idx].set()
            slot_collect_invoking[slot_idx].set()
            slot_done[slot_idx].set()

    if len(slots) <= 1:
        outcomes = [
            _run_single_slot(idx, slot, cmd)
            for idx, (slot, cmd) in enumerate(zip(slots, commands))
        ]
    else:
        # N20-01: Pre-create the shared cycle artifact directory & .publish.lock in parent before parallel fan-out
        has_managed_slot = any(
            any(isinstance(arg, str) and arg.endswith("/cron.sh") and Path(arg).is_file() for arg in cmd)
            and collector_inventory(SCRIPTS[slot.split("/", 1)[0]].parent, slot.split("/", 1)[0])[0].is_file()
            for slot, cmd in zip(slots, commands)
        )
        if has_managed_slot:
            try:
                first_bind = next(
                    (b for b in artifact_bindings.values() if isinstance(b, dict) and isinstance(b.get("evidence"), str)),
                    None,
                )
                cycle_art_dir = (
                    Path(first_bind["evidence"]).parent.parent
                    if first_bind is not None
                    else (
                        HTTP_ROOT
                        / "monitor/status/collection-cycles"
                        / validated_identity["project_key"]
                        / validated_identity["scope"]
                        / "switch_collection/artifacts"
                        / f"{validated_identity['sequence']:020d}"
                    )
                )
                if not cycle_art_dir.is_symlink():
                    cycle_art_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                    (cycle_art_dir / "inputs").mkdir(mode=0o700, exist_ok=True)
                    pre_lfd = os.open(
                        cycle_art_dir / ".publish.lock",
                        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                    )
                    os.close(pre_lfd)
            except OSError:
                pass
        with ThreadPoolExecutor(max_workers=len(slots)) as executor:
            futures = [
                executor.submit(_run_single_slot, idx, slot, cmd)
                for idx, (slot, cmd) in enumerate(zip(slots, commands))
            ]
            outcomes = [fut.result() for fut in futures]

    summary = None
    all_accepted_v2 = all(
        item["outcome"] == "accepted" and item["child_result"]["schema_version"] == 2
        for item in outcomes
    )
    accepted_v2_with_no_devices = (
        set(item["outcome"] for item in outcomes) <= {"accepted", "no_devices"}
        and any(item["outcome"] == "accepted" for item in outcomes)
        and all(
            item["child_result"]["schema_version"] == 2
            for item in outcomes
            if item["outcome"] == "accepted"
        )
    )
    if accepted_v2_with_no_devices:
        html_cmd = [sys.executable, str(HTML_SCRIPT), "--no-p2p-convert"]
        if validated_identity.get("scope") in {"prod", "air"}:
            html_cmd.extend(["--scope", str(validated_identity["scope"])])
        html_result = subprocess.run(
            html_cmd,
            cwd=HTTP_ROOT,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if all_accepted_v2:
            html_error = html_result.stderr or html_result.stdout
            html_annotation = {
                "attempted": True,
                "state": "success" if html_result.returncode == 0 else "failed",
                "error_sha256": (
                    None if html_result.returncode == 0
                    else hashlib.sha256(html_error.encode("utf-8")).hexdigest()
                ),
            }
            summary = summarize_collection_cycle_results(
                validated_identity,
                [item["child_result"] for item in outcomes],
                html_annotation=html_annotation, include_spx=include_spx,
            )
    if op_ctx is not None:
        _reclaim_project_outputs_to_operator(op_ctx[0])
    return {
        "identity": validated_identity,
        "outcomes": outcomes,
        "summary": summary,
    }


def _read_collection_cycle_fd_json(descriptor: int) -> object:
    if isinstance(descriptor, bool) or not isinstance(descriptor, int) or descriptor < 3:
        raise ValueError("collection cycle descriptor is invalid")
    chunks = []
    size = 0
    while True:
        chunk = os.read(descriptor, 65536)
        if not chunk:
            break
        size += len(chunk)
        if size > 16 * 1024 * 1024:
            raise ValueError("collection cycle descriptor payload is too large")
        chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8"))


def _write_collection_cycle_fd_json(descriptor: int, payload: object) -> None:
    if isinstance(descriptor, bool) or not isinstance(descriptor, int) or descriptor < 3:
        raise ValueError("collection cycle descriptor is invalid")
    content = _canonical_json_line(payload)
    position = 0
    while position < len(content):
        position += os.write(descriptor, content[position:])


def _wait_for_collection_cycle_go(descriptor: int, timeout: float = 5.0) -> None:
    offset = os.lseek(descriptor, 0, os.SEEK_CUR)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.fstat(descriptor).st_size > offset:
            command = os.pread(descriptor, 3, offset)
            if command != b"go\n":
                raise ValueError("internal collection cycle go signal is invalid")
            return
        time.sleep(0.01)
    raise TimeoutError("internal collection cycle go signal timed out")


def _run_internal_collection_cycle(context_fd: int, result_fd: int) -> int:
    context = _read_collection_cycle_fd_json(context_fd)
    base_keys = {"identity", "artifact_bindings", "timeout", "lock_wait"}
    if not isinstance(context, dict) or set(context) not in (base_keys, base_keys | {"category"}):
        raise ValueError("internal collection cycle context has invalid keys")
    _write_collection_cycle_fd_json(
        result_fd,
        {
            "kind": "ready",
            "pid": os.getpid(),
            "boot_id": _current_boot_identity(),
            "process_start_time": _process_start_identity(os.getpid()),
        },
    )
    _wait_for_collection_cycle_go(context_fd)
    slot_kwargs: dict[str, object] = {
        "artifact_bindings": context["artifact_bindings"],
        "timeout": context["timeout"],
        "lock_wait": context["lock_wait"],
    }
    if "category" in context and context["category"] != "all":
        slot_kwargs["category"] = context["category"]
    result = run_collection_slots(
        context["identity"],
        **slot_kwargs,
    )
    _write_collection_cycle_fd_json(result_fd, result)
    return 0


def _wait_for_collection_cycle_ready(
    process: subprocess.Popen, descriptor: int, timeout: float = 5.0,
) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        size = os.fstat(descriptor).st_size
        if size:
            content = os.pread(descriptor, size, 0)
            if b"\n" in content:
                try:
                    ready = json.loads(content.split(b"\n", 1)[0].decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise CollectionCycleHoldError(
                        "collection cycle coordinator readiness is invalid"
                    ) from exc
                if (
                    not isinstance(ready, dict)
                    or set(ready) != {
                        "kind", "pid", "boot_id", "process_start_time"
                    }
                    or ready["kind"] != "ready"
                    or ready["pid"] != process.pid
                    or not isinstance(ready["boot_id"], str)
                    or not ready["boot_id"]
                    or not isinstance(ready["process_start_time"], str)
                    or not ready["process_start_time"]
                ):
                    raise CollectionCycleHoldError(
                        "collection cycle coordinator readiness is invalid"
                    )
                return ready
        if process.poll() is not None:
            raise CollectionCycleHoldError(
                "collection cycle coordinator exited before readiness"
            )
        time.sleep(0.01)
    raise CollectionCycleHoldError("collection cycle coordinator readiness timeout")


def run_collection_cycle_coordinator(
    gate: CollectionGate,
    *,
    artifact_bindings: object,
    timeout: int,
    lock_wait: int,
    category: str = "all",
) -> dict[str, object]:
    """Run one gate-bound cycle in a dedicated subprocess and persist it."""
    store = CollectionCycleStore(gate=gate, source="switch_collection")
    start = store.allocate_start()
    context: dict[str, object] = {
        "identity": start,
        "artifact_bindings": artifact_bindings,
        "timeout": timeout,
        "lock_wait": lock_wait,
    }
    if category != "all":
        context["category"] = category
    with tempfile.TemporaryFile(mode="w+b") as context_file, \
            tempfile.TemporaryFile(mode="w+b") as result_file:
        context_file.write(_canonical_json_line(context))
        context_file.flush()
        context_size = context_file.tell()
        context_file.seek(0)
        argv = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--internal-cycle",
            "--internal-cycle-context-fd", str(context_file.fileno()),
            "--internal-cycle-result-fd", str(result_file.fileno()),
        ]
        process = subprocess.Popen(
            argv,
            cwd=HTTP_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(context_file.fileno(), result_file.fileno()),
        )
        _set_active_collector(process, COLLECTION_LANE)
        try:
            ready = _wait_for_collection_cycle_ready(
                process, result_file.fileno()
            )
            store.publish_launch(
                start,
                pid=process.pid,
                boot_id=ready["boot_id"],
                process_start_time=ready["process_start_time"],
                argv=argv,
                context=context,
                credential_argv_positions=(),
                credential_context_names=(),
            )
            os.pwrite(context_file.fileno(), b"go\n", context_size)
            coordinator_timeout = max(
                60,
                timeout * (len(collection_cycle_source_slots(start["scope"], include_spx=True)) + 1),
            )
            try:
                _stdout, stderr = process.communicate(timeout=coordinator_timeout)
            except subprocess.TimeoutExpired as exc:
                process.terminate()
                try:
                    process.wait(timeout=COLLECTOR_TERM_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=COLLECTOR_KILL_GRACE_SECONDS)
                raise CollectionCycleHoldError(
                    "collection cycle coordinator timeout"
                ) from exc
            if process.returncode != 0:
                detail = (stderr or "internal coordinator failed")[-2000:]
                raise CollectionCycleHoldError(
                    f"collection cycle coordinator failed: {detail}"
                )
            try:
                content = os.pread(
                    result_file.fileno(), os.fstat(result_file.fileno()).st_size, 0
                )
                lines = content.splitlines()
                if len(lines) != 2:
                    raise json.JSONDecodeError("expected two records", "", 0)
                run_result = json.loads(lines[1].decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CollectionCycleHoldError(
                    "collection cycle coordinator result is invalid"
                ) from exc
            completion = store.publish_completion(start, run_result)
            return completion["run_result"]
        finally:
            _clear_active_collector(process, COLLECTION_LANE)


def _task_result_status_fields(result: dict) -> dict:
    if result["state"] == "failed":
        if result.get("publication_status") == "failed":
            summary = (
                f"evidence publication failed ({result['succeeded']}/{result['planned']} "
                f"device(s) collected; {result['failed_count']} device(s) failed)"
            )
        else:
            summary = f"all {result['failed_count']} selected device(s) failed"
    else:
        summary = (
            f"completed with warnings: {result['failed_count']} device(s) failed"
        )
    fields: dict[str, object] = {
        "planned": result["planned"],
        "succeeded": result["succeeded"],
        "failed_count": result["failed_count"],
        "failed_devices": result["failed_devices"],
        "summary": summary,
    }
    if result.get("publication_status") == "failed":
        fields["publication_status"] = "failed"
        if result.get("publication_error"):
            fields["publication_error"] = result["publication_error"]
    return fields


_AUTH_FAILURE_REASON_RE = re.compile(
    r"\b(?P<code>auth_failed|sudo_authentication_failed)(?:\s*\((?P<slot>eth|spx|ib|nvl)\))?",
    re.IGNORECASE,
)
_MISSING_CRED_REASON_RE = re.compile(
    r"\bcredentials_required_after_restart(?:\s*\((?P<slot>eth|spx|ib|nvl|ssh)\))?",
    re.IGNORECASE,
)


def capture_worker_dispatch_identities(
    project: str | Path,
    hostnames: object = None,
):
    """Capture `R25-28` per-device identity snapshot before dispatching collection/backup."""
    proj_path = Path(project)
    csv_file = proj_path / "02-devices_config.csv"
    if not os.path.lexists(csv_file):
        return None
    target_list = list(hostnames) if isinstance(hostnames, (list, tuple, set, frozenset)) else None
    if target_list == []:
        return None
    current_dir = proj_path / "99-output-ztp/current"
    has_real_release = os.path.lexists(current_dir) and (current_dir / "inputs/02-devices_config.csv").is_file()
    if has_real_release:
        return capture_dispatched_device_identities(proj_path, target_list)
    try:
        return capture_dispatched_device_identities(proj_path, target_list)
    except (ImportError, ValueError):
        return None


def isolate_midflight_identity_changes(
    dispatch_snapshot: object,
    project: str | Path,
    *,
    failed_devices: list[dict],
    planned: int,
    succeeded: int,
) -> dict[str, object]:
    """Reconcile finished run against `filter_unchanged_dispatched_devices` (`R25-28`).

    Devices whose `(type, sn, eth0_mac, eth1_mac)` changed mid-flight in pure-monitor
    mode are isolated to `isolated_history_devices` so stale pre-swap results never
    overwrite the replacement switch's current status or backup receipt, while all
    unchanged devices publish normally.
    """
    if dispatch_snapshot is None:
        return {
            "failed_devices": failed_devices,
            "planned": planned,
            "succeeded": succeeded,
            "unchanged_hostnames": None,
            "current_device_backups": None,
            "isolated_history_devices": [],
        }

    filter_res = filter_unchanged_dispatched_devices(dispatch_snapshot, Path(project))
    unchanged_list = list(filter_res.unchanged)
    changed_list = list(filter_res.changed)
    if not changed_list:
        failed_folded = {str(item.get("hostname") or "").casefold() for item in failed_devices}
        cur_backups = [hn for hn in unchanged_list if hn.casefold() not in failed_folded]
        return {
            "failed_devices": failed_devices,
            "planned": planned,
            "succeeded": succeeded,
            "unchanged_hostnames": unchanged_list,
            "current_device_backups": cur_backups,
            "isolated_history_devices": [],
        }

    changed_folded = {hn.casefold() for hn in changed_list}
    kept_failures = [
        item for item in failed_devices
        if str(item.get("hostname") or "").casefold() not in changed_folded
    ]
    isolated_failures_by_host = {
        str(item.get("hostname") or "").casefold(): item
        for item in failed_devices
        if str(item.get("hostname") or "").casefold() in changed_folded
    }
    isolated_records: list[dict[str, object]] = []
    for hn in changed_list:
        reason_code = str(filter_res.changed_reasons.get(hn, "identity_changed"))
        late_fail = isolated_failures_by_host.get(hn.casefold())
        rec: dict[str, object] = {
            "hostname": hn,
            "change_reason": reason_code,
            "historical_only": True,
            "note": f"mid-flight hardware identity change ({reason_code}); late pre-swap result isolated to history",
        }
        if late_fail is not None:
            rec["late_failure"] = late_fail
        isolated_records.append(rec)
        print(
            f"[{timestamp()}] [ISOLATED-RMA] {hn}: {rec['note']}",
            flush=True,
        )

    kept_failed_folded = {str(item.get("hostname") or "").casefold() for item in kept_failures}
    cur_backups = [hn for hn in unchanged_list if hn.casefold() not in kept_failed_folded]
    # Recompute counts over the unchanged fleet only so pre-swap hardware never skews current status:
    swapped_succeeded = max(0, len(changed_list) - len(isolated_failures_by_host))
    eff_planned = max(0, planned - len(changed_list))
    eff_succeeded = max(0, succeeded - swapped_succeeded)
    return {
        "failed_devices": kept_failures,
        "planned": eff_planned,
        "succeeded": eff_succeeded,
        "unchanged_hostnames": unchanged_list,
        "current_device_backups": cur_backups,
        "isolated_history_devices": isolated_records,
    }


def extract_platform_auth_outcomes(
    failed_devices: list[dict],
    dispatch_snapshot: object = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Extract `(platform_auth_failures, platform_missing_passwords)` from post-RMA-filtered failures."""
    asc = auto_schedule_contract
    auth_failures: dict[str, str] = {}
    missing_pw: dict[str, str] = {}

    def _slot_from_snapshot(hostname: str) -> str | None:
        if not isinstance(dispatch_snapshot, dict):
            return None
        rec = dispatch_snapshot.get(hostname.casefold())
        if not isinstance(rec, dict) or not rec.get("type"):
            return None
        if asc is not None:
            try:
                return asc.resolve_platform_password_slot(str(rec["type"]))
            except Exception:
                return None
        t = str(rec["type"]).strip().casefold()
        return "ib" if t == "ib" else ("nvl" if t == "nvl" else "eth")

    for item in failed_devices:
        hn = str(item.get("hostname") or "")
        reason = str(item.get("reason") or "")
        m_auth = _AUTH_FAILURE_REASON_RE.search(reason)
        if m_auth is not None:
            code = m_auth.group("code").lower()
            slot = (m_auth.group("slot") or "").lower() or _slot_from_snapshot(hn)
            if slot in PLATFORM_PASSWORD_KEYS and slot not in auth_failures:
                auth_failures[slot] = f"{code}: {reason}"
            continue
        m_miss = _MISSING_CRED_REASON_RE.search(reason)
        if m_miss is not None:
            raw_slot = (m_miss.group("slot") or "").lower()
            slot = raw_slot if raw_slot in PLATFORM_PASSWORD_KEYS else _slot_from_snapshot(hn)
            if slot in PLATFORM_PASSWORD_KEYS and slot not in missing_pw:
                missing_pw[slot] = "credentials_required_after_restart"
    return auth_failures, missing_pw


def run_yaml_backup(
    password: str,
    scope: str,
    timeout: int,
    lock_wait: int,
    *,
    passwords: dict[str, str] | None = None,
    enforce_cooldown: bool = True,
    credential_dispatch_ctx: dict[str, object] | None = None,
) -> bool:
    """Run the existing YAML collector with a shared or per-platform password on an anonymous FD."""
    started_at = timestamp()
    write_yaml_backup_status("collecting", scope=scope, started_at=started_at,
                             progress=_task_progress(BACKUP_LANE, "config"))
    op_ctx = None
    try:
        project = active_project_identity(HTTP_ROOT)
        op_ctx = _native_project_operator(project)
        targets = project_inventory_targets(project, scope, include_servers=False)
        if targets == ():
            write_yaml_backup_status(
                "success", scope=scope, started_at=started_at,
                finished_at=timestamp(), planned=0, succeeded=0,
                failed_count=0, failed_devices=[],
                summary="no monitorable devices selected",
            )
            return True
        with CollectionGate(
            project, scope, collection_keys=("yaml-backup",),
            enforce_cooldown=enforce_cooldown,
            status_dir=STATUS_DIR,
            cooldown_seconds=YAML_BACKUP_COOLDOWN_SECONDS,
            lock_wait_seconds=lock_wait,
            cancel_check=lambda: lane_cancelled(BACKUP_LANE),
            lane=BACKUP_LANE,
        ) as gate:
            if not gate.decision.allowed:
                finished_at = timestamp()
                if gate.decision.reason == "cooldown":
                    write_yaml_backup_status(
                        "success", scope=scope, started_at=started_at,
                        finished_at=finished_at, cooldown_skipped=True,
                        cooldown_seconds=gate.cooldown_seconds,
                        last_success_at=gate.decision.last_success_at,
                        next_allowed_at=gate.decision.next_allowed_at,
                        remaining_seconds=gate.decision.remaining_seconds,
                    )
                    return True
                write_yaml_backup_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=finished_at,
                    reason="another managed collection is already running",
                )
                return False
            if not YAML_BACKUP_SCRIPT.is_file():
                write_yaml_backup_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=timestamp(), reason="yaml-collect.py is missing",
                )
                return False
            dispatch_snapshot = capture_worker_dispatch_identities(project, targets)
            password = _validated_password(password)
            validated_map = _validated_passwords_map(passwords) if passwords else {}
            eff_scope = _yaml_backup_scope(scope, project)
            read_fd, write_fd = os.pipe()
            try:
                try:
                    if validated_map:
                        merged_map = {
                            key: validated_map.get(key, "" if key == "spx" else password)
                            for key in PLATFORM_PASSWORD_KEYS
                        }
                        encoded = json.dumps(
                            merged_map, ensure_ascii=False, separators=(",", ":"),
                        ).encode("utf-8")
                    else:
                        encoded = password.encode("utf-8")
                    view = memoryview(encoded)
                    while view:
                        written = os.write(write_fd, view)
                        view = view[written:]
                finally:
                    os.close(write_fd)
                fd_flag = "--passwords-json-fd" if validated_map else "--password-fd"
                command = [
                    sys.executable, str(YAML_BACKUP_SCRIPT), "-y", "--scope",
                    eff_scope, fd_flag, str(read_fd),
                ]
                run_kwargs: dict[str, object] = {
                    "pass_fds": (read_fd,),
                    "lane": BACKUP_LANE,
                }
                if op_ctx is not None:
                    backup_env = _apply_operator_ssh_env(
                        {**os.environ, ROOT_PARENT_MARKER: ROOT_PARENT_MARKER_VALUE},
                        op_ctx[1],
                    )
                    run_kwargs["env"] = backup_env
                result, cancelled = run_interruptible(
                    command, YAML_BACKUP_SCRIPT.parent, timeout,
                    **run_kwargs,
                )
            finally:
                os.close(read_fd)
                if op_ctx is not None:
                    _reclaim_project_outputs_to_operator(op_ctx[0])
            if cancelled:
                write_yaml_backup_status(
                    "idle", scope=scope, stopped_at=timestamp(),
                )
                return False
            if result["stdout"]:
                print(
                    result["stdout"],
                    end="" if result["stdout"].endswith("\n") else "\n",
                    flush=True,
                )
            if result["stderr"]:
                print(
                    result["stderr"],
                    end="" if result["stderr"].endswith("\n") else "\n",
                    file=sys.stderr, flush=True,
                )
            if result["returncode"] and not any(
                line.startswith(TASK_RESULT_PREFIX) for line in result["stdout"].splitlines()
            ):
                # Expose only our fixed diagnostic, never a traceback or raw device output.
                matched = re.search(
                    r"unsafe fixed bounded-process source: [^\n]*/ztp/tools/"
                    r"(_bounded_process(?:_launcher)?\.py owner=\d+ euid=\d+ reason=[a-z-]+)$",
                    result["stderr"], flags=re.MULTILINE,
                )
                detail = ("unsafe source ztp/tools/" + matched.group(1)
                          if matched else "process exited before reporting a result")
                write_yaml_backup_status(
                    "failed", scope=scope, started_at=started_at, finished_at=timestamp(),
                    reason=f"yaml-collect.py exit={result['returncode']}: {detail}. "
                           "See monitor/status/switch-collection.log",
                )
                return False
            task_result = parse_task_result(
                result["stdout"], "yaml_backup",
                permitted_operations=YAML_BACKUP_FAILED_DEVICE_OPERATIONS,
            )
            reconciled = isolate_midflight_identity_changes(
                dispatch_snapshot,
                project,
                failed_devices=list(task_result["failed_devices"]),
                planned=int(task_result["planned"]),
                succeeded=int(task_result["succeeded"]),
            )
            eff_failures: list[dict] = reconciled["failed_devices"]  # type: ignore[assignment]
            eff_planned = int(reconciled["planned"])  # type: ignore[arg-type]
            eff_succeeded = int(reconciled["succeeded"])  # type: ignore[arg-type]
            isolated_history: list[dict] = reconciled["isolated_history_devices"]  # type: ignore[assignment]
            cur_device_backups = reconciled["current_device_backups"]

            auth_failures, missing_pw = extract_platform_auth_outcomes(
                eff_failures, dispatch_snapshot,
            )
            if credential_dispatch_ctx is not None:
                record_backup_credential_outcomes(
                    credential_dispatch_ctx,
                    auth_failures=auth_failures,
                    missing_passwords=missing_pw,
                )

            extra_rma_fields: dict[str, object] = {}
            if isolated_history:
                extra_rma_fields["isolated_history_devices"] = isolated_history
            if cur_device_backups is not None:
                extra_rma_fields["current_device_backups"] = cur_device_backups

            if eff_planned == 0 and isolated_history:
                write_yaml_backup_status(
                    "skipped",
                    scope=scope,
                    started_at=started_at,
                    finished_at=timestamp(),
                    planned=0,
                    succeeded=0,
                    failed_count=0,
                    failed_devices=[],
                    reason="all dispatched devices changed hardware identity mid-flight; isolated to history",
                    **extra_rma_fields,
                )
                return False

            eff_state = (
                "failed" if eff_succeeded == 0
                else ("partial" if eff_failures else "success")
            )
            eff_task_result = {
                **task_result,
                "state": eff_state,
                "planned": eff_planned,
                "succeeded": eff_succeeded,
                "failed_count": len(eff_failures),
                "failed_devices": eff_failures,
            }
            if eff_state == "failed":
                write_yaml_backup_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=timestamp(),
                    reason="all selected devices failed",
                    **_task_result_status_fields(eff_task_result),
                    **extra_rma_fields,
                )
                return False
            if result["returncode"] and not isolated_history:
                write_yaml_backup_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=timestamp(),
                    reason=f"yaml-collect.py exit={result['returncode']}",
                    **extra_rma_fields,
                )
                return False
            successful_at = gate.mark_success()
            next_epoch = time.time() + gate.cooldown_seconds
            write_yaml_backup_status(
                eff_state, scope=scope, started_at=started_at,
                finished_at=timestamp(), cooldown_seconds=gate.cooldown_seconds,
                last_success_at=successful_at, next_allowed_epoch=next_epoch,
                next_allowed_at=(
                    datetime.fromtimestamp(next_epoch).astimezone()
                    .isoformat(timespec="seconds")
                ),
                **(
                    _task_result_status_fields(eff_task_result)
                    if eff_state == "partial" else {}
                ),
                **extra_rma_fields,
            )
            return True
    except CollectionGateCancelled:
        write_yaml_backup_status("idle", scope=scope, stopped_at=timestamp())
        return False
    except NoActiveProjectError as exc:
        # R-016 §6: no DAY0-Prepare/activate-project, no project: skip this cycle.
        write_yaml_backup_status(
            "skipped", scope=scope, started_at=started_at,
            finished_at=timestamp(), reason=str(exc),
        )
        return False
    except (CollectionGateError, OSError, ValueError) as exc:
        write_yaml_backup_status(
            "failed", scope=scope, started_at=started_at,
            finished_at=timestamp(), reason=f"YAML backup failed: {type(exc).__name__}: {exc}",
        )
        return False


def run_yaml_backup_safely(
    password: str,
    scope: str,
    timeout: int,
    lock_wait: int,
    passwords: dict[str, str] | None = None,
    *,
    enforce_cooldown: bool = True,
    credential_dispatch_ctx: dict[str, object] | None = None,
) -> bool:
    """Keep the persistent scheduler alive after an unexpected backup failure."""
    try:
        extra_kw: dict[str, object] = {}
        if not enforce_cooldown:
            extra_kw["enforce_cooldown"] = False
        if credential_dispatch_ctx is not None:
            extra_kw["credential_dispatch_ctx"] = credential_dispatch_ctx
        if passwords:
            return run_yaml_backup(
                password, scope, timeout, lock_wait, passwords=passwords, **extra_kw,
            )
        return run_yaml_backup(password, scope, timeout, lock_wait, **extra_kw)
    except Exception as exc:  # defensive boundary for the long-running worker
        finished_at = timestamp()
        detail = f"{type(exc).__name__}: {exc}"
        write_yaml_backup_status(
            "failed", scope=scope, finished_at=finished_at,
            reason=f"unexpected YAML backup failure: {type(exc).__name__}",
        )
        print(
            f"[{finished_at}] [ERROR] unexpected YAML backup failure: {detail}",
            file=sys.stderr, flush=True,
        )
        traceback.print_exc()
        return False


def _validated_interval(message: dict, action: str) -> int:
    if message.get("action") != action:
        raise ValueError(f"{action} request required")
    interval = message.get("interval_minutes")
    if action == "continuous_collection_start":
        minimum = MIN_CONTINUOUS_INTERVAL_MINUTES
        maximum = MAX_CONTINUOUS_INTERVAL_MINUTES
    elif action == "continuous_backup_start":
        minimum = MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES
        maximum = MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES
    else:
        raise ValueError("unsupported continuous interval action")
    if (
        isinstance(interval, bool) or not isinstance(interval, int)
        or not minimum <= interval <= maximum
    ):
        raise ValueError("invalid continuous interval")
    return interval


def continuous_collection_enabled() -> bool:
    with _CONTINUOUS_STATE_LOCK:
        return (
            _CONTINUOUS_COLLECTION_INTERVAL_SECONDS > 0
            or _CONTINUOUS_COLLECTION_STOP_REQUESTED
        )


def continuous_backup_enabled() -> bool:
    with _CONTINUOUS_STATE_LOCK:
        return (
            _CONTINUOUS_BACKUP_PASSWORD is not None
            or _CONTINUOUS_BACKUP_STOP_REQUESTED
        )


def continuous_collection_scheduled() -> bool:
    with _CONTINUOUS_STATE_LOCK:
        return (
            _CONTINUOUS_COLLECTION_INTERVAL_SECONDS > 0
            and not _CONTINUOUS_COLLECTION_STOP_REQUESTED
        )


def continuous_backup_scheduled() -> bool:
    with _CONTINUOUS_STATE_LOCK:
        return (
            _CONTINUOUS_BACKUP_PASSWORD is not None
            and not _CONTINUOUS_BACKUP_STOP_REQUESTED
        )


def configure_continuous_collection(message: dict) -> None:
    global _CONTINUOUS_COLLECTION_INTERVAL_SECONDS
    global _CONTINUOUS_COLLECTION_NEXT_RUN
    global _CONTINUOUS_COLLECTION_STOP_REQUESTED
    interval = _validated_interval(message, "continuous_collection_start")
    next_run = time.monotonic()
    with _CONTINUOUS_STATE_LOCK:
        write_continuous_status(
            "scheduled", enabled=True, interval_minutes=interval,
            message="continuous collection uses the collection cooldown only",
        )
        _CONTINUOUS_COLLECTION_INTERVAL_SECONDS = interval * 60
        _CONTINUOUS_COLLECTION_NEXT_RUN = next_run
        _CONTINUOUS_COLLECTION_STOP_REQUESTED = False


def configure_continuous_backup(message: dict) -> None:
    global _CONTINUOUS_BACKUP_PASSWORD, _CONTINUOUS_BACKUP_PASSWORDS
    global _CONTINUOUS_BACKUP_INTERVAL_SECONDS
    global _CONTINUOUS_BACKUP_NEXT_RUN
    global _CONTINUOUS_BACKUP_STOP_REQUESTED
    interval = _validated_interval(message, "continuous_backup_start")
    password = _validated_password(message.get("password", ""))
    passwords_map = (
        _validated_passwords_map(message["passwords"])
        if message.get("passwords")
        else None
    )
    next_run = time.monotonic()
    with _CONTINUOUS_STATE_LOCK:
        write_continuous_backup_status(
            "scheduled", enabled=True, interval_minutes=interval,
            message="password is held only in worker memory",
        )
        _CONTINUOUS_BACKUP_PASSWORD = password
        _CONTINUOUS_BACKUP_PASSWORDS = passwords_map
        _CONTINUOUS_BACKUP_INTERVAL_SECONDS = interval * 60
        _CONTINUOUS_BACKUP_NEXT_RUN = next_run
        _CONTINUOUS_BACKUP_STOP_REQUESTED = False


def stop_continuous_collection_mode(reason: str) -> None:
    global _CONTINUOUS_COLLECTION_INTERVAL_SECONDS
    global _CONTINUOUS_COLLECTION_NEXT_RUN
    global _CONTINUOUS_COLLECTION_STOP_REQUESTED
    with _CONTINUOUS_STATE_LOCK:
        was_enabled = (
            _CONTINUOUS_COLLECTION_INTERVAL_SECONDS > 0
            or _CONTINUOUS_COLLECTION_STOP_REQUESTED
        )
        _CONTINUOUS_COLLECTION_INTERVAL_SECONDS = 0
        _CONTINUOUS_COLLECTION_NEXT_RUN = 0.0
        if was_enabled and lane_busy(COLLECTION_LANE, origin="continuous"):
            _CONTINUOUS_COLLECTION_STOP_REQUESTED = True
            write_continuous_status(
                "stopping", enabled=True, reason=reason,
                message="waiting for the current collection task to finish",
            )
        else:
            _CONTINUOUS_COLLECTION_STOP_REQUESTED = False
            write_continuous_status("stopped", enabled=False, reason=reason)


def stop_continuous_backup_mode(reason: str) -> None:
    global _CONTINUOUS_BACKUP_PASSWORD, _CONTINUOUS_BACKUP_PASSWORDS
    global _CONTINUOUS_BACKUP_INTERVAL_SECONDS
    global _CONTINUOUS_BACKUP_NEXT_RUN
    global _CONTINUOUS_BACKUP_STOP_REQUESTED
    with _CONTINUOUS_STATE_LOCK:
        was_enabled = (
            _CONTINUOUS_BACKUP_PASSWORD is not None
            or _CONTINUOUS_BACKUP_STOP_REQUESTED
        )
        _CONTINUOUS_BACKUP_PASSWORD = None
        if isinstance(_CONTINUOUS_BACKUP_PASSWORDS, dict):
            _CONTINUOUS_BACKUP_PASSWORDS.clear()
        _CONTINUOUS_BACKUP_PASSWORDS = None
        _CONTINUOUS_BACKUP_INTERVAL_SECONDS = 0
        _CONTINUOUS_BACKUP_NEXT_RUN = 0.0
        if was_enabled and lane_busy(BACKUP_LANE, origin="continuous"):
            _CONTINUOUS_BACKUP_STOP_REQUESTED = True
            write_continuous_backup_status(
                "stopping", enabled=True, reason=reason,
                message="waiting for the current backup task to finish",
            )
        else:
            _CONTINUOUS_BACKUP_STOP_REQUESTED = False
            write_continuous_backup_status("stopped", enabled=False, reason=reason)


def _finalize_continuous_stop_if_requested(lane: str) -> bool:
    """Publish stopped only after the selected continuous task has drained."""
    global _CONTINUOUS_COLLECTION_STOP_REQUESTED
    global _CONTINUOUS_BACKUP_STOP_REQUESTED
    lane = _validate_lane(lane)
    with _CONTINUOUS_STATE_LOCK:
        if lane == COLLECTION_LANE and _CONTINUOUS_COLLECTION_STOP_REQUESTED:
            _CONTINUOUS_COLLECTION_STOP_REQUESTED = False
            write_continuous_status(
                "stopped", enabled=False, reason="current collection task finished",
            )
            return True
        if lane == BACKUP_LANE and _CONTINUOUS_BACKUP_STOP_REQUESTED:
            _CONTINUOUS_BACKUP_STOP_REQUESTED = False
            write_continuous_backup_status(
                "stopped", enabled=False, reason="current backup task finished",
            )
            return True
    return False


def continuous_cooldown_wait(scope: str, lane: str) -> dict:
    """Read only the selected lane's manual/continuous shared cooldown."""
    lane = _validate_lane(lane)
    project = active_project_identity(HTTP_ROOT)
    keys = (
        collection_keys_for_scope(scope)
        if lane == COLLECTION_LANE else ("yaml-backup",)
    )
    with CollectionGate(
        project, scope, collection_keys=keys, status_dir=STATUS_DIR,
        cooldown_seconds=YAML_BACKUP_COOLDOWN_SECONDS,
        lock_wait_seconds=0, clock=time.time, lane=lane,
    ) as gate:
        decision = gate.decision
    if decision.allowed:
        return {}
    if decision.reason == "busy":
        return {
            "remaining_seconds": 1,
            "wait_reason": f"active {lane} task",
            "next_allowed_at": "",
        }
    if decision.reason == "cooldown":
        return {
            "remaining_seconds": decision.remaining_seconds,
            "wait_reason": f"{lane} cooldown",
            "next_allowed_at": decision.next_allowed_at or "",
        }
    raise CollectionGateError(
        f"unexpected continuous {lane} cooldown decision: {decision.reason}"
    )


def _schedule_after_wait(write_status_fn, interval_minutes: int, wait: dict) -> int:
    remaining = max(1, int(wait["remaining_seconds"]))
    next_epoch = time.time() + remaining
    write_status_fn(
        "waiting", enabled=True, interval_minutes=interval_minutes,
        remaining_seconds=remaining, wait_reason=wait["wait_reason"],
        next_run_at=(
            wait.get("next_allowed_at")
            or datetime.fromtimestamp(next_epoch).astimezone()
            .isoformat(timespec="seconds")
        ),
    )
    return remaining


def run_continuous_collection_cycle(
    scope: str, timeout: int, lock_wait: int,
) -> bool:
    global _CONTINUOUS_COLLECTION_NEXT_RUN
    with _CONTINUOUS_STATE_LOCK:
        if _CONTINUOUS_COLLECTION_INTERVAL_SECONDS <= 0:
            return False
        interval_seconds = _CONTINUOUS_COLLECTION_INTERVAL_SECONDS
        interval_minutes = interval_seconds // 60
    try:
        wait = continuous_cooldown_wait(scope, COLLECTION_LANE)
    except NoActiveProjectError as exc:
        # R-016 §6: no project this cycle; keep the schedule and wait one interval.
        wait = {"remaining_seconds": interval_seconds, "wait_reason": str(exc),
                "next_allowed_at": ""}
    except CollectionGateError as exc:
        stop_continuous_collection_mode("cooldown gate failed")
        write_continuous_status(
            "failed", enabled=False, interval_minutes=interval_minutes,
            reason=f"continuous collection cooldown gate: {type(exc).__name__}",
        )
        return False
    if wait:
        with _CONTINUOUS_STATE_LOCK:
            if _CONTINUOUS_COLLECTION_STOP_REQUESTED:
                _finalize_continuous_stop_if_requested(COLLECTION_LANE)
                return False
            if _CONTINUOUS_COLLECTION_INTERVAL_SECONDS <= 0:
                return False
            _CONTINUOUS_COLLECTION_NEXT_RUN = (
                time.monotonic()
                + _schedule_after_wait(
                    write_continuous_status, interval_minutes, wait,
                )
            )
        return True
    with _CONTINUOUS_STATE_LOCK:
        if _CONTINUOUS_COLLECTION_STOP_REQUESTED:
            _finalize_continuous_stop_if_requested(COLLECTION_LANE)
            return False
        if _CONTINUOUS_COLLECTION_INTERVAL_SECONDS <= 0:
            return False
        write_continuous_status(
            "running", enabled=True, interval_minutes=interval_minutes,
            started_at=timestamp(),
        )
    result = collect_safely(scope, timeout, lock_wait)
    with _CONTINUOUS_STATE_LOCK:
        if _CONTINUOUS_COLLECTION_STOP_REQUESTED:
            _finalize_continuous_stop_if_requested(COLLECTION_LANE)
            return result
        if _CONTINUOUS_COLLECTION_INTERVAL_SECONDS <= 0:
            return False
        _CONTINUOUS_COLLECTION_NEXT_RUN = time.monotonic() + interval_seconds
        next_epoch = time.time() + interval_seconds
        write_continuous_status(
            "scheduled", enabled=True, interval_minutes=interval_minutes,
            finished_at=timestamp(), collection_ok=result,
            next_run_at=datetime.fromtimestamp(next_epoch).astimezone().isoformat(
                timespec="seconds"
            ),
        )
    return result


def run_continuous_backup_cycle(
    scope: str, timeout: int, lock_wait: int,
) -> bool:
    global _CONTINUOUS_BACKUP_NEXT_RUN
    with _CONTINUOUS_STATE_LOCK:
        password = _CONTINUOUS_BACKUP_PASSWORD
        passwords_map = (
            dict(_CONTINUOUS_BACKUP_PASSWORDS)
            if _CONTINUOUS_BACKUP_PASSWORDS
            else None
        )
        if password is None:
            return False
        interval_seconds = _CONTINUOUS_BACKUP_INTERVAL_SECONDS
        interval_minutes = interval_seconds // 60
    try:
        wait = continuous_cooldown_wait(scope, BACKUP_LANE)
    except NoActiveProjectError as exc:
        # R-016 §6: no project this cycle; keep the schedule and wait one interval.
        wait = {"remaining_seconds": interval_seconds, "wait_reason": str(exc),
                "next_allowed_at": ""}
    except CollectionGateError as exc:
        stop_continuous_backup_mode("cooldown gate failed")
        write_continuous_backup_status(
            "failed", enabled=False, interval_minutes=interval_minutes,
            reason=f"continuous backup cooldown gate: {type(exc).__name__}",
        )
        return False
    if wait:
        with _CONTINUOUS_STATE_LOCK:
            if _CONTINUOUS_BACKUP_STOP_REQUESTED:
                _finalize_continuous_stop_if_requested(BACKUP_LANE)
                return False
            if _CONTINUOUS_BACKUP_PASSWORD is None:
                return False
            _CONTINUOUS_BACKUP_NEXT_RUN = (
                time.monotonic()
                + _schedule_after_wait(
                    write_continuous_backup_status, interval_minutes, wait,
                )
            )
        return True
    with _CONTINUOUS_STATE_LOCK:
        if _CONTINUOUS_BACKUP_STOP_REQUESTED:
            _finalize_continuous_stop_if_requested(BACKUP_LANE)
            return False
        if _CONTINUOUS_BACKUP_PASSWORD is None:
            return False
        write_continuous_backup_status(
            "running", enabled=True, interval_minutes=interval_minutes,
            started_at=timestamp(),
        )
    if passwords_map:
        result = run_yaml_backup_safely(password, scope, timeout, lock_wait, passwords_map)
    else:
        result = run_yaml_backup_safely(password, scope, timeout, lock_wait)
    with _CONTINUOUS_STATE_LOCK:
        if _CONTINUOUS_BACKUP_STOP_REQUESTED:
            _finalize_continuous_stop_if_requested(BACKUP_LANE)
            return result
        if _CONTINUOUS_BACKUP_PASSWORD is None:
            return False
        _CONTINUOUS_BACKUP_NEXT_RUN = time.monotonic() + interval_seconds
        next_epoch = time.time() + interval_seconds
        write_continuous_backup_status(
            "scheduled", enabled=True, interval_minutes=interval_minutes,
            finished_at=timestamp(), backup_ok=result,
            next_run_at=datetime.fromtimestamp(next_epoch).astimezone().isoformat(
                timespec="seconds"
            ),
        )
    return result


def collect(
    scope: str,
    timeout: int,
    lock_wait: int,
    *,
    category: str = "all",
    enforce_cooldown: bool = True,
) -> bool:
    started_at = timestamp()
    write_status("collecting", scope=scope, started_at=started_at,
                 progress=_task_progress(COLLECTION_LANE, category))
    try:
        project = active_project_identity(HTTP_ROOT)
        targets = project_inventory_targets(project, scope)
        with CollectionGate(
            project, scope, collection_keys=collection_keys_for_scope(scope),
            enforce_cooldown=enforce_cooldown,
            status_dir=STATUS_DIR, lock_wait_seconds=lock_wait,
            cancel_check=lambda: lane_cancelled(COLLECTION_LANE),
            lane=COLLECTION_LANE,
        ) as gate:
            decision = gate.decision
            if not decision.allowed:
                finished_at = timestamp()
                if decision.reason == "cooldown":
                    print(
                        f"[{finished_at}] [COOLDOWN] skipped; "
                        f"next collection allowed at {decision.next_allowed_at}",
                        flush=True,
                    )
                    write_status(
                        "success", scope=scope, started_at=started_at,
                        finished_at=finished_at, cooldown_skipped=True,
                        last_success_at=decision.last_success_at,
                        next_allowed_at=decision.next_allowed_at,
                        remaining_seconds=decision.remaining_seconds,
                    )
                    return True
                write_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=finished_at,
                    reason="another managed Switch collection is already running",
                )
                return False

            if lane_cancelled(COLLECTION_LANE):
                write_status(
                    "idle", scope=scope, stopped_at=timestamp(), stopped_pids=[]
                )
                return False
            dispatch_snapshot = capture_worker_dispatch_identities(project, targets)
            coord_kwargs: dict[str, object] = {
                "artifact_bindings": {},
                "timeout": timeout,
                "lock_wait": lock_wait,
            }
            if category != "all":
                coord_kwargs["category"] = category
            run_result = run_collection_cycle_coordinator(
                gate,
                **coord_kwargs,
            )
            errors = []
            publication_failures = []
            task_results = []
            for outcome in run_result["outcomes"]:
                if outcome["outcome"] == "no_devices":
                    # I-052: a skipped Production slot is neither an error nor a result.
                    print(
                        f"[{timestamp()}] [SKIP] {outcome['source_slot']}: 清单里没有这类设备",
                        flush=True,
                    )
                elif outcome["outcome"] == "accepted":
                    child = outcome["child_result"]
                    area = outcome["source_slot"].split("/",1)[0]
                    counts = {k: child[k] for k in ("planned","succeeded","failed_count")}
                    if area in SCRIPTS:
                        _publish_progress(False, {area:dict(counts, phase=child.get("state","complete"))},
                                          SCRIPTS[area].parent / "cronjob.log", None)
                    task_results.append(child)
                    if child.get("publication_status") == "failed":
                        pub_err = child.get("publication_error") or "v2 evidence publication failed"
                        publication_failures.append(f"{outcome['source_slot']}: {pub_err}")
                else:
                    errors.append(
                        f"{outcome['source_slot']}: {outcome['outcome']}"
                    )

            failed_devices = []
            seen_failures = set()
            for task_result in task_results:
                for failure in task_result["failed_devices"]:
                    key = failure["hostname"].casefold()
                    if key not in seen_failures:
                        seen_failures.add(key)
                        failed_devices.append(failure)
            failed_devices.sort(key=lambda item: item["hostname"].casefold())
            planned = sum(task_result["planned"] for task_result in task_results)
            succeeded = sum(task_result["succeeded"] for task_result in task_results)

            reconciled = isolate_midflight_identity_changes(
                dispatch_snapshot,
                project,
                failed_devices=failed_devices,
                planned=planned,
                succeeded=succeeded,
            )
            failed_devices = list(reconciled["failed_devices"])  # type: ignore[arg-type]
            planned = int(reconciled["planned"])  # type: ignore[arg-type]
            succeeded = int(reconciled["succeeded"])  # type: ignore[arg-type]
            isolated_history: list[dict] = reconciled["isolated_history_devices"]  # type: ignore[assignment]
            rma_status_kw = (
                {"isolated_history_devices": isolated_history}
                if isolated_history
                else {}
            )

            failed_count = len(failed_devices)
            prev_last_success = getattr(decision, "last_success_at", None)
            prev_success_kw = (
                {"last_success_at": prev_last_success}
                if isinstance(prev_last_success, str) and prev_last_success
                else {}
            )
            finished_at = timestamp()
            if not errors and not publication_failures and planned == 0 and isolated_history:
                write_status(
                    "skipped",
                    scope=scope,
                    started_at=started_at,
                    finished_at=finished_at,
                    planned=0,
                    succeeded=0,
                    failed_count=0,
                    failed_devices=[],
                    reason="all dispatched devices changed hardware identity mid-flight; isolated to history",
                    **rma_status_kw,
                )
                return False
            if not errors and not publication_failures and planned == 0:
                write_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=finished_at, reason="no devices selected",
                    planned=0, succeeded=0, failed_count=0,
                    failed_devices=[], summary="no devices selected",
                )
                return False
            if not errors and not publication_failures and planned > 0 and succeeded == 0:
                write_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=finished_at,
                    reason="all selected devices failed",
                    planned=planned, succeeded=0, failed_count=failed_count,
                    failed_devices=failed_devices,
                    publication_status="ok",
                    summary=f"all {failed_count} selected device(s) failed",
                    **prev_success_kw,
                    **rma_status_kw,
                )
                return False

            # Schema-v2 runs already bind HTML generation into their summary.
            # Legacy operational runs remain nonqualifying but preserve the
            # existing HTML refresh before cooldown success is recorded.
            run_summary = run_result.get("summary")
            if isinstance(run_summary, dict):
                html_ann = run_summary.get("html_annotation")
                if isinstance(html_ann, dict) and html_ann.get("state") == "failed":
                    errors.append("monitor.html generation failed")
            if not errors and not publication_failures and run_summary is None:
                html_command = [sys.executable, str(HTML_SCRIPT), "--no-p2p-convert"]
                if scope in {"air", "prod"}:
                    html_command += ["--scope", scope]
                result = subprocess.run(
                    html_command, cwd=HTTP_ROOT, text=True,
                    capture_output=True, timeout=180, check=False,
                )
                if result.returncode:
                    errors.append(
                        (result.stderr.strip() or result.stdout.strip()
                         or "monitor.html generation failed")[-2000:]
                    )
            elif (errors or publication_failures) and succeeded > 0 and run_summary is None:
                html_command = [sys.executable, str(HTML_SCRIPT), "--no-p2p-convert"]
                if scope in {"air", "prod"}:
                    html_command += ["--scope", scope]
                result = subprocess.run(
                    html_command, cwd=HTTP_ROOT, text=True,
                    capture_output=True, timeout=180, check=False,
                )
                if result.returncode:
                    errors.append(
                        (result.stderr.strip() or result.stdout.strip()
                         or "monitor.html generation failed")[-2000:]
                    )
            _reclaim_project_outputs_to_operator(project)
            finished_at = timestamp()
            if publication_failures:
                pub_error_text = " | ".join(publication_failures)
                reason_parts = [*publication_failures, *errors]
                pub_summary = (
                    f"evidence publication failed ({succeeded}/{planned} "
                    f"device(s) collected; {failed_count} device(s) failed)"
                )
                print(
                    f"[{finished_at}] [FAILED] {pub_summary}: {pub_error_text}",
                    flush=True,
                )
                write_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=finished_at,
                    reason=" | ".join(reason_parts),
                    planned=planned, succeeded=succeeded,
                    failed_count=failed_count,
                    failed_devices=failed_devices,
                    publication_status="failed",
                    publication_error=pub_error_text,
                    summary=pub_summary,
                    **prev_success_kw,
                    **rma_status_kw,
                )
                return False
            if errors:
                err_counts = (
                    {
                        "planned": planned,
                        "succeeded": succeeded,
                        "failed_count": failed_count,
                        "failed_devices": failed_devices,
                        "publication_status": "ok",
                    }
                    if task_results else {}
                )
                write_status(
                    "failed", scope=scope, started_at=started_at,
                    finished_at=finished_at, reason=" | ".join(errors),
                    **err_counts,
                    **prev_success_kw,
                    **rma_status_kw,
                )
                return False
            successful_at = gate.mark_success()
            next_epoch = time.time() + gate.cooldown_seconds
            final_state = "partial" if failed_devices else "success"
            write_status(
                final_state, scope=scope, started_at=started_at,
                finished_at=finished_at, cooldown_seconds=gate.cooldown_seconds,
                last_success_at=successful_at,
                next_allowed_epoch=next_epoch,
                next_allowed_at=(
                    datetime.fromtimestamp(next_epoch).astimezone()
                    .isoformat(timespec="seconds")
                ),
                planned=planned,
                succeeded=succeeded,
                failed_count=failed_count,
                failed_devices=failed_devices,
                publication_status="ok",
                **(
                    {
                        "summary": (
                            f"completed with warnings: {failed_count} device(s) failed"
                        ),
                    }
                    if final_state == "partial" else {}
                ),
                **rma_status_kw,
            )
            return True
    except CollectionGateCancelled:
        write_status(
            "idle", scope=scope, stopped_at=timestamp(), stopped_pids=[],
        )
        return False
    except NoActiveProjectError as exc:
        # R-016 §6: no DAY0-Prepare/activate-project, no project: skip this cycle.
        write_status(
            "skipped", scope=scope, started_at=started_at,
            finished_at=timestamp(), reason=str(exc),
        )
        return False
    except (CollectionGateError, CollectionCycleHoldError, ValueError) as exc:
        finished_at = timestamp()
        write_status(
            "failed", scope=scope, started_at=started_at,
            finished_at=finished_at, reason=f"collection cooldown gate: {exc}",
        )
        return False


def collect_safely(
    scope: str,
    timeout: int,
    lock_wait: int,
    *,
    category: str = "all",
    enforce_cooldown: bool = True,
) -> bool:
    """Keep the persistent worker alive if one collection has an internal error."""
    try:
        if category == "all" and enforce_cooldown:
            return collect(scope, timeout, lock_wait)
        return collect(
            scope, timeout, lock_wait, category=category, enforce_cooldown=enforce_cooldown,
        )
    except Exception as exc:  # defensive boundary for the long-running worker
        finished_at = timestamp()
        detail = f"{type(exc).__name__}: {exc}"
        write_status("failed", scope=scope, finished_at=finished_at, reason=detail)
        print(f"[{finished_at}] [ERROR] unexpected collection failure: {detail}",
              file=sys.stderr, flush=True)
        traceback.print_exc()
        return False


# ── Unified v3.1.25 `Auto` 3-Category Scheduler & RAM Credential Manager ─────

_DEFAULT_STATUS_DIR_CONST = HTTP_ROOT / "monitor/status"
_DEFAULT_AUTO_SCHEDULE_STATUS_CONST = _DEFAULT_STATUS_DIR_CONST / "auto-schedule.status.json"
_DEFAULT_AUTO_SCHEDULE_ACKS_CONST = _DEFAULT_STATUS_DIR_CONST / "auto-schedule.acks.json"
_DEFAULT_ACTIVE_IDENTITY_CONST = _DEFAULT_STATUS_DIR_CONST / "active-identity.json"
_DEFAULT_CONTINUOUS_STATUS_CONST = _DEFAULT_STATUS_DIR_CONST / "continuous-collection.status.json"
_DEFAULT_CONTINUOUS_BACKUP_CONST = _DEFAULT_STATUS_DIR_CONST / "continuous-backup.status.json"


def _worker_status_file_path(current_path: Path, default_path: Path, leaf_name: str) -> Path:
    if current_path != default_path:
        return current_path
    if STATUS_DIR != _DEFAULT_STATUS_DIR_CONST:
        return STATUS_DIR / leaf_name
    return HTTP_ROOT / "monitor/status" / leaf_name


def _read_regular_json_safe(path: Path) -> tuple[bool, bool, object]:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False, True, None
    except OSError:
        return True, False, None
    if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
        return True, False, None
    try:
        doc = json.loads(path.read_text(encoding="utf-8", errors="strict"))
    except (OSError, UnicodeDecodeError, ValueError):
        return True, False, None
    return True, True, doc


def _write_json_status_atomic(path: Path, prefix: str, payload: Mapping[str, object]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=prefix, dir=target.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            descriptor = -1
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if os.path.exists(temporary):
            os.unlink(temporary)


def resolve_worker_active_identity(
    default_scope: str = "prod",
) -> tuple[bool, str | None, str | None, int]:
    """Resolve `(ok, project_name, scope, activation_epoch)` verifying pointer vs `active-identity.json`."""
    id_path = _worker_status_file_path(
        ACTIVE_IDENTITY_FILE, _DEFAULT_ACTIVE_IDENTITY_CONST, "active-identity.json",
    )
    id_exists, id_valid, id_doc = _read_regular_json_safe(id_path)
    if id_exists and (not id_valid or not isinstance(id_doc, dict) or id_doc.get("schema_version") != 1):
        return False, None, None, 1

    day0_dir = HTTP_ROOT / "DAY0-Prepare"
    day0_exists = day0_dir.is_dir()
    ptr_project: str | None = None
    try:
        proj_dir = active_project_dir(HTTP_ROOT)
        if proj_dir is not None:
            ptr_project = proj_dir.name
    except ValueError:
        return False, None, None, 1

    if id_exists and isinstance(id_doc, dict):
        epoch = id_doc.get("activation_epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            return False, None, None, 1
        id_state = str(id_doc.get("state") or ("unbound" if id_doc.get("project") is None else "active"))
        id_proj = id_doc.get("project")
        id_scope = id_doc.get("scope")
        if id_state != "active" or not isinstance(id_proj, str) or not _SAFE_PROJECT_NAME_RE.fullmatch(id_proj):
            return False, None, None, epoch
        if id_scope not in {"prod", "air", "all"}:
            return False, None, None, epoch
        if ptr_project is not None and ptr_project != id_proj:
            return False, None, None, epoch
        if day0_exists and ptr_project is None and os.path.lexists(day0_dir / id_proj):
            return False, None, None, epoch
        return True, id_proj, str(id_scope), epoch

    eff_scope = default_scope if default_scope in {"prod", "air", "all"} else "prod"
    sched_path = _worker_status_file_path(
        AUTO_SCHEDULE_STATUS_FILE, _DEFAULT_AUTO_SCHEDULE_STATUS_CONST, "auto-schedule.status.json",
    )
    _s_ex, s_ok, s_doc = _read_regular_json_safe(sched_path)
    sched_epoch = (
        int(s_doc["activation_epoch"])
        if (
            s_ok and isinstance(s_doc, dict)
            and isinstance(s_doc.get("activation_epoch"), int)
            and not isinstance(s_doc.get("activation_epoch"), bool)
            and s_doc["activation_epoch"] >= 1
        )
        else 1
    )
    if ptr_project is not None:
        return True, ptr_project, eff_scope, sched_epoch
    if day0_exists:
        return False, None, None, sched_epoch
    fallback_proj = (
        str(s_doc["project"])
        if (s_ok and isinstance(s_doc, dict) and isinstance(s_doc.get("project"), str) and s_doc["project"])
        else "default"
    )
    return True, fallback_proj, eff_scope, sched_epoch


def _clear_all_ram_passwords() -> None:
    with _AUTO_SCHEDULE_LOCK:
        for slot in PLATFORM_PASSWORD_KEYS:
            _RAM_PASSWORDS[slot] = None
        if isinstance(_AUTO_SCHEDULE_STATE, dict):
            cats = _AUTO_SCHEDULE_STATE.get("categories")
            if isinstance(cats, dict) and isinstance(cats.get("config"), dict):
                creds = cats["config"].get("credentials")
                if isinstance(creds, dict):
                    for slot in PLATFORM_PASSWORD_KEYS:
                        if isinstance(creds.get(slot), dict):
                            creds[slot]["has_password"] = False


def _sync_credentials_metadata_to_state(state: dict[str, object], *, live: bool = True) -> None:
    cats = state.get("categories")
    if not isinstance(cats, dict) or not isinstance(cats.get("config"), dict):
        return
    creds = cats["config"].get("credentials")
    if not isinstance(creds, dict):
        return
    for slot in PLATFORM_PASSWORD_KEYS:
        p_doc = creds.get(slot)
        if isinstance(p_doc, dict):
            p_doc.pop("password", None)
            p_doc["has_password"] = bool(live and _RAM_PASSWORDS.get(slot))


def write_auto_schedule_status(
    state: Mapping[str, object] | None = None,
    *,
    live: bool = True,
) -> dict[str, object]:
    """Persist UTC-only `auto-schedule.status.json` without monotonic timestamps or secrets."""
    asc = _require_auto_schedule_contract()
    with _AUTO_SCHEDULE_LOCK:
        target_state = state if state is not None else _AUTO_SCHEDULE_STATE
        if target_state is None:
            return {}
        disk_doc = asc.serialize_schedule_for_disk(target_state)
        if live:
            cats = disk_doc.get("categories")
            if isinstance(cats, dict) and isinstance(cats.get("config"), dict):
                creds = cats["config"].get("credentials")
                if isinstance(creds, dict):
                    for slot in PLATFORM_PASSWORD_KEYS:
                        if isinstance(creds.get(slot), dict):
                            creds[slot]["has_password"] = bool(_RAM_PASSWORDS.get(slot))
        disk_doc["updated_at"] = timestamp()
        out_path = _worker_status_file_path(
            AUTO_SCHEDULE_STATUS_FILE, _DEFAULT_AUTO_SCHEDULE_STATUS_CONST, "auto-schedule.status.json",
        )
        _write_json_status_atomic(out_path, ".auto-schedule.", disk_doc)
        return disk_doc


def _ack_quad_key_str(project: str, scope: str, activation_epoch: int, request_id: str) -> str:
    return f"{project}\x1f{scope}\x1f{int(activation_epoch)}\x1f{request_id}"


def _write_auto_schedule_acks_locked() -> None:
    acks_serialized: dict[str, dict[str, object]] = {}
    for (proj, scp, ep, rid), entry in _REQUEST_ACK_CACHE.items():
        qkey = _ack_quad_key_str(proj, scp, ep, rid)
        acks_serialized[qkey] = {
            "project": proj,
            "scope": scp,
            "activation_epoch": ep,
            "request_id": rid,
            "params_sha256": entry["params_sha256"],
            "http_status": entry["http_status"],
            "confirmed": entry["confirmed"],
            "schedule_version": entry["schedule_version"],
            "action": entry["action"],
            "result": entry["result"],
            "acked_at_epoch": entry["acked_at_epoch"],
        }
    doc = {
        "schema_version": 1,
        "updated_at": timestamp(),
        "acks": acks_serialized,
        "attempt_outcomes": dict(_ATTEMPT_OUTCOMES),
    }
    out_path = _worker_status_file_path(
        AUTO_SCHEDULE_ACKS_FILE, _DEFAULT_AUTO_SCHEDULE_ACKS_CONST, "auto-schedule.acks.json",
    )
    _write_json_status_atomic(out_path, ".auto-schedule-acks.", doc)


def _record_attempt_outcome_locked(
    attempt_nonce: str | None,
    http_status: str,
    payload: dict[str, object],
    *,
    now_epoch: float,
) -> None:
    if not attempt_nonce:
        return
    _ATTEMPT_OUTCOMES[attempt_nonce] = {
        "http_status": http_status,
        "confirmed": bool(payload.get("confirmed", False)),
        "payload": copy.deepcopy(payload),
        "at_epoch": float(now_epoch),
    }
    _ATTEMPT_OUTCOMES.move_to_end(attempt_nonce)
    while len(_ATTEMPT_OUTCOMES) > MAX_ATTEMPT_OUTCOME_ENTRIES:
        _ATTEMPT_OUTCOMES.popitem(last=False)


def _compute_ipc_non_secret_sha256(req: Mapping[str, object], project: str, scope: str, epoch: int) -> str:
    pws = req.get("passwords") if isinstance(req.get("passwords"), Mapping) else {}
    pw_slots = sorted(k for k in PLATFORM_PASSWORD_KEYS if pws.get(k))
    canonical_doc = {
        "action": req.get("action"),
        "selected_categories": list(req.get("selected_categories") or []),
        "intervals": {k: int(v) for k, v in sorted((req.get("intervals") or {}).items())},  # type: ignore[union-attr]
        "platforms": list(req.get("platforms") or []),
        "expected_project": project,
        "expected_scope": scope,
        "expected_activation_epoch": int(epoch),
        "expected_schedule_version": req.get("expected_schedule_version"),
        "password_slots_present": pw_slots,
    }
    encoded = json.dumps(canonical_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _compute_ipc_ram_hmac(non_secret_sha256: str, passwords: Mapping[str, object] | None) -> str:
    mac = hmac.new(_IPC_HMAC_KEY, non_secret_sha256.encode("ascii"), hashlib.sha256)
    for slot in PLATFORM_PASSWORD_KEYS:
        val = (passwords or {}).get(slot) or ""
        encoded = str(val).encode("utf-8", errors="strict")
        mac.update(f"|{slot}:{len(encoded)}:".encode("ascii"))
        mac.update(encoded)
    return mac.hexdigest()


def _csv_bytes_has_valid_server_ufm(raw_bytes: bytes) -> bool:
    """Return `True` iff CSV bytes declare at least one `type=server_ufm` row with a valid management IP."""
    try:
        table = list(csv.reader(io.StringIO(raw_bytes.decode("utf-8-sig"))))
    except (UnicodeDecodeError, csv.Error):
        return False
    header = ["".join(name.split()).lower() for name in table[0]] if table else []
    if "hostname" not in header or "type" not in header:
        return False
    host_idx = header.index("hostname")
    type_idx = header.index("type")
    eth0_idx = (
        header.index("eth0_ip")
        if "eth0_ip" in header
        else (header.index("ip") if "ip" in header else None)
    )
    if eth0_idx is None:
        return False
    for row in table[1:]:
        cells = row + [""] * len(header)
        hostname = cells[host_idx].strip()
        if not hostname or hostname.startswith("#"):
            continue
        if cells[type_idx].strip().lower() != "server_ufm":
            continue
        target_ip = cells[eth0_idx].strip()
        if target_ip and target_ip.lower() != "na":
            return True
    return False


def has_ufm_targets(scope: str = "prod", *, project_name: str | None = None) -> bool:
    """Return `True` iff the active project & scope configure at least one enabled `server_ufm` target."""
    if str(scope or "").strip().casefold() == "air":
        return False
    proj_dir: Path | None = None
    try:
        proj_dir = active_project_dir(HTTP_ROOT)
    except Exception:
        proj_dir = None
    if proj_dir is None and project_name and _SAFE_PROJECT_NAME_RE.fullmatch(str(project_name)):
        cand_proj = HTTP_ROOT / "DAY0-Prepare" / str(project_name)
        if cand_proj.is_dir():
            proj_dir = cand_proj
    if proj_dir is not None:
        g_yaml = proj_dir / "01-global.yaml"
        if g_yaml.is_file():
            try:
                g_doc = safe_load_global_yaml(g_yaml.read_bytes().decode("utf-8-sig", errors="strict"))
                if isinstance(g_doc, Mapping):
                    servers_blk = g_doc.get("servers")
                    ufm_blk = servers_blk.get("ufm") if isinstance(servers_blk, Mapping) else None
                    if isinstance(ufm_blk, Mapping) and ufm_blk.get("enabled") is False:
                        return False
            except Exception:
                pass

    directory = HTTP_ROOT / "infiniband/monitor"
    if os.path.lexists(directory / "project-files"):
        try:
            _, payload = _collection_inventory_payload(directory, "infiniband")
            return _csv_bytes_has_valid_server_ufm(payload)
        except (ValueError, OSError):
            return False
    candidates: list[Path] = []
    if proj_dir is not None:
        candidates.append(proj_dir / "99-output-ztp/current/inputs/devices")
        candidates.append(proj_dir / "02-devices_config.csv")
    candidates.append(HTTP_ROOT / "infiniband/monitor/ib.csv")

    for csv_path in candidates:
        try:
            if csv_path.is_file():
                return _csv_bytes_has_valid_server_ufm(csv_path.read_bytes())
        except OSError:
            continue
    return False


def initialize_auto_scheduler(
    scope: str = "prod",
    *,
    now_mono: float | None = None,
    now_epoch: float | None = None,
    force_reload: bool = False,
) -> dict[str, object]:
    """Initialize or recover `Device / Link / Config` `Auto` state, migrating legacy config on first load."""
    global _AUTO_SCHEDULE_STATE, _LINK_RUN_SEQ
    asc = _require_auto_schedule_contract()
    eff_mono = time.monotonic() if now_mono is None else float(now_mono)
    eff_epoch = time.time() if now_epoch is None else float(now_epoch)

    with _AUTO_SCHEDULE_LOCK:
        ctx_ok, proj, resolved_scope, act_epoch = resolve_worker_active_identity(scope)
        eff_proj = proj if (ctx_ok and proj) else "unbound"
        eff_scope = resolved_scope if (ctx_ok and resolved_scope) else (scope if scope in {"prod", "air", "all"} else "prod")
        eff_has_ufm = False if eff_proj == "unbound" else has_ufm_targets(eff_scope, project_name=eff_proj)

        if (
            not force_reload
            and _AUTO_SCHEDULE_STATE is not None
            and _AUTO_SCHEDULE_STATE.get("project") == eff_proj
            and _AUTO_SCHEDULE_STATE.get("scope") == eff_scope
            and _AUTO_SCHEDULE_STATE.get("activation_epoch") == act_epoch
        ):
            ufm_cached = ((_AUTO_SCHEDULE_STATE.get("categories") or {}).get("link") or {}).get("ufm_slow")  # type: ignore[union-attr]
            if isinstance(ufm_cached, dict) and ufm_cached.get("status") in {"idle", "not_applicable"}:
                want_st = "idle" if eff_has_ufm else "not_applicable"
                if ufm_cached.get("status") != want_st:
                    ufm_cached["status"] = want_st
                    write_auto_schedule_status(_AUTO_SCHEDULE_STATE, live=True)
            return _AUTO_SCHEDULE_STATE

        # Switching project or fresh boot clears RAM passwords so project A secrets never enter project B!
        for slot in PLATFORM_PASSWORD_KEYS:
            _RAM_PASSWORDS[slot] = None

        sched_path = _worker_status_file_path(
            AUTO_SCHEDULE_STATUS_FILE, _DEFAULT_AUTO_SCHEDULE_STATUS_CONST, "auto-schedule.status.json",
        )
        s_exists, s_valid, persisted = _read_regular_json_safe(sched_path)
        if (
            s_exists
            and s_valid
            and isinstance(persisted, dict)
            and persisted.get("schema_version") == 1
            and persisted.get("project") == eff_proj
            and persisted.get("scope") == eff_scope
            and persisted.get("activation_epoch") == act_epoch
        ):
            state = asc.recover_schedule_after_restart(
                persisted,
                now_mono=eff_mono,
                now_epoch=eff_epoch,
                has_ufm_targets=eff_has_ufm,
            )
        else:
            # First load for this project/epoch: check legacy continuous status files if no auto-schedule existed!
            leg_col_path = _worker_status_file_path(
                CONTINUOUS_STATUS_FILE, _DEFAULT_CONTINUOUS_STATUS_CONST, "continuous-collection.status.json",
            )
            leg_bak_path = _worker_status_file_path(
                CONTINUOUS_BACKUP_STATUS_FILE, _DEFAULT_CONTINUOUS_BACKUP_CONST, "continuous-backup.status.json",
            )
            _lc_ex, lc_ok, leg_col = _read_regular_json_safe(leg_col_path)
            _lb_ex, lb_ok, leg_bak = _read_regular_json_safe(leg_bak_path)
            if not s_exists and (isinstance(leg_col, dict) or isinstance(leg_bak, dict)):
                migrated = asc.migrate_legacy_continuous_config(
                    leg_col if (lc_ok and isinstance(leg_col, dict)) else None,
                    leg_bak if (lb_ok and isinstance(leg_bak, dict)) else None,
                    project=eff_proj,
                    scope=eff_scope,
                    activation_epoch=act_epoch,
                    now_epoch=eff_epoch,
                )
                state = asc.recover_schedule_after_restart(
                    migrated,
                    now_mono=eff_mono,
                    now_epoch=eff_epoch,
                    has_ufm_targets=eff_has_ufm,
                )
            else:
                state = asc.create_initial_schedule_state(
                    project=eff_proj,
                    scope=eff_scope,
                    activation_epoch=act_epoch,
                    has_ufm_targets=eff_has_ufm,
                )

        ufm_slow = ((state.get("categories") or {}).get("link") or {}).get("ufm_slow")  # type: ignore[union-attr]
        if isinstance(ufm_slow, dict):
            _LINK_RUN_SEQ = max(
                _LINK_RUN_SEQ,
                int(ufm_slow.get("bound_link_seq") or 0),
                int(ufm_slow.get("pending_bound_link_seq") or 0),
            )
        _sync_credentials_metadata_to_state(state, live=True)
        _AUTO_SCHEDULE_STATE = state
        write_auto_schedule_status(state, live=True)
        return state


def get_auto_schedule_snapshot() -> dict[str, object]:
    asc = _require_auto_schedule_contract()
    with _AUTO_SCHEDULE_LOCK:
        if _AUTO_SCHEDULE_STATE is None:
            return {}
        snap = asc.serialize_schedule_for_disk(_AUTO_SCHEDULE_STATE)
        _sync_credentials_metadata_to_state(snap, live=True)
        return snap


def record_backup_credential_outcomes(
    dispatch_ctx: Mapping[str, object],
    *,
    auth_failures: Mapping[str, str],
    missing_passwords: Mapping[str, str],
) -> None:
    """Apply `credential_version`-guarded `auth_halted` updates (`R25-23` + Codex R25/R26)."""
    with _AUTO_SCHEDULE_LOCK:
        if _AUTO_SCHEDULE_STATE is None:
            return
        if (
            _AUTO_SCHEDULE_STATE.get("project") != dispatch_ctx.get("project")
            or _AUTO_SCHEDULE_STATE.get("activation_epoch") != dispatch_ctx.get("activation_epoch")
        ):
            return
        cats = _AUTO_SCHEDULE_STATE.get("categories")
        if not isinstance(cats, dict) or not isinstance(cats.get("config"), dict):
            return
        creds = cats["config"].get("credentials")
        if not isinstance(creds, dict):
            return
        dispatched_versions: Mapping[str, int] = dispatch_ctx.get("credential_versions", {})  # type: ignore[assignment]
        dispatched_had_pw: Mapping[str, bool] = dispatch_ctx.get("had_password", {})  # type: ignore[assignment]
        changed = False
        for slot, reason in auth_failures.items():
            if slot not in PLATFORM_PASSWORD_KEYS or not isinstance(creds.get(slot), dict):
                continue
            cur_slot = creds[slot]
            cur_ver = int(cur_slot.get("credential_version", 0))
            disp_ver = int(dispatched_versions.get(slot, -1))
            # CRITICAL: Only halt if dispatched_credential_version == current.credential_version!
            if dispatched_had_pw.get(slot) and cur_ver == disp_ver:
                cur_slot["auth_halted"] = True
                cur_slot["halt_reason"] = str(reason)
                changed = True
        for slot, miss_reason in missing_passwords.items():
            if slot not in PLATFORM_PASSWORD_KEYS or not isinstance(creds.get(slot), dict):
                continue
            cur_slot = creds[slot]
            if not _RAM_PASSWORDS.get(slot) and not cur_slot.get("auth_halted"):
                cur_slot["halt_reason"] = str(miss_reason)
                changed = True
        if changed:
            write_auto_schedule_status(_AUTO_SCHEDULE_STATE, live=True)


def _default_ufm_slow_runner(
    command: list[str],
    cwd: Path,
    timeout: int,
    env: dict[str, str],
) -> dict[str, object]:
    """Default low-level subprocess runner for asynchronous `ufm_slow` (`collector-cron.py --category ufm_slow`)."""
    global _UFM_SLOW_PROCESS
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stdout_file, \
            tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stderr_file:
        if _shutdown_requested() or _UFM_SLOW_CANCEL.is_set():
            sig = int(_SHUTDOWN_SIGNAL) if _SHUTDOWN_SIGNAL is not None else int(signal.SIGTERM)
            return {
                "returncode": 128 + sig,
                "stdout": "",
                "stderr": "ufm_slow cancelled before start",
            }
        live = _TaskOutput(Path(cwd), ufm=True)
        process = subprocess.Popen(
            command,
            cwd=cwd,
            text=True,
            stdout=stdout_file,
            stderr=stderr_file,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
        with _UFM_SLOW_PROC_LOCK:
            _UFM_SLOW_PROCESS = process
        deadline = time.monotonic() + max(float(timeout), 1.0)
        timed_out = False
        try:
            while process.poll() is None:
                live.pump(stdout_file,stderr_file)
                if _shutdown_requested() or _UFM_SLOW_CANCEL.is_set():
                    terminate_collector_process(process)
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    terminate_collector_process(process)
                    break
                time.sleep(0.05)
            rc = process.wait()
        finally:
            with _UFM_SLOW_PROC_LOCK:
                if _UFM_SLOW_PROCESS is process:
                    _UFM_SLOW_PROCESS = None
        live.pump(stdout_file,stderr_file,final=True)
        stdout_file.seek(0)
        stderr_file.seek(0)
        out_txt = stdout_file.read()
        err_txt = stderr_file.read()
        if timed_out:
            raise subprocess.TimeoutExpired(command, timeout, output=out_txt, stderr=err_txt)
        return {
            "returncode": int(rc),
            "stdout": out_txt,
            "stderr": err_txt,
        }


ufm_slow_runner: Callable[..., object] = _default_ufm_slow_runner


def _complete_ufm_slow_attempt_locked(
    *,
    succeeded: bool = False,
    error_reason: str | None = None,
    outcome: str | None = None,
    expected_project: str | None = None,
    expected_activation_epoch: int | None = None,
) -> bool:
    """Update `ufm_slow` under `_AUTO_SCHEDULE_LOCK` and return `True` iff a pending round was promoted."""
    eff_outcome = outcome if outcome in {"success", "failed", "not_applicable"} else ("success" if succeeded else "failed")
    if _AUTO_SCHEDULE_STATE is None:
        return False
    if expected_project is not None and _AUTO_SCHEDULE_STATE.get("project") != expected_project:
        return False
    if (
        expected_activation_epoch is not None
        and int(_AUTO_SCHEDULE_STATE.get("activation_epoch") or 0) != int(expected_activation_epoch)
    ):
        return False
    cats: dict[str, dict[str, object]] = _AUTO_SCHEDULE_STATE["categories"]  # type: ignore[assignment]
    link_row = cats["link"]
    ufm_slow = link_row.get("ufm_slow")
    if not isinstance(ufm_slow, dict):
        return False

    eff_scope = str(_AUTO_SCHEDULE_STATE.get("scope") or "prod")
    eff_proj = str(_AUTO_SCHEDULE_STATE.get("project") or "")
    eff_has_ufm = False if eff_proj == "unbound" else has_ufm_targets(eff_scope, project_name=eff_proj)

    if ufm_slow.get("status") == "running" and eff_outcome == "success":
        ufm_slow["published_seq"] = max(
            int(ufm_slow.get("published_seq") or 0),
            int(ufm_slow.get("bound_link_seq") or 0),
        )
        ufm_slow.pop("last_error", None)
    elif eff_outcome == "not_applicable":
        ufm_slow.pop("last_error", None)
    elif eff_outcome == "failed" and error_reason:
        ufm_slow["last_error"] = str(error_reason)[:512]

    if eff_outcome == "not_applicable":
        ufm_slow["status"] = "not_applicable"
        ufm_slow["pending"] = False
        ufm_slow["pending_bound_link_seq"] = None
        promoted = False
    elif (
        not _shutdown_requested()
        and not _UFM_SLOW_CANCEL.is_set()
        and eff_has_ufm
        and ufm_slow.get("pending") is True
        and link_row.get("enabled") is True
        and ufm_slow.get("pending_bound_link_seq") is not None
    ):
        ufm_slow["status"] = "running"
        ufm_slow["attempt_seq"] = int(ufm_slow.get("attempt_seq", 0)) + 1
        ufm_slow["bound_link_seq"] = int(ufm_slow["pending_bound_link_seq"])
        ufm_slow["pending"] = False
        ufm_slow["pending_bound_link_seq"] = None
        promoted = True
    else:
        if not eff_has_ufm:
            ufm_slow["status"] = "not_applicable"
        else:
            ufm_slow["status"] = "idle" if eff_outcome == "success" else "failed"
        ufm_slow["pending"] = False
        ufm_slow["pending_bound_link_seq"] = None
        promoted = False

    write_auto_schedule_status(_AUTO_SCHEDULE_STATE, live=True)
    return promoted


def complete_ufm_slow_run(*, succeeded: bool = True, error_reason: str | None = None) -> dict[str, object]:
    """Complete in-flight `ufm_slow` and promote pending marker only if not purged by `Stop`."""
    with _AUTO_SCHEDULE_LOCK:
        if _AUTO_SCHEDULE_STATE is None:
            return {}
        _complete_ufm_slow_attempt_locked(succeeded=succeeded, error_reason=error_reason)
        return get_auto_schedule_snapshot()


def _execute_single_ufm_slow_attempt(
    scope: str,
    *,
    timeout: int,
    lock_wait: int,
    bound_link_seq: int | None = None,
    attempt_seq: int | None = None,
    runner_override: Callable[..., object] | None = None,
) -> tuple[str, str | None]:
    def _is_strict_int(val: object) -> bool:
        return isinstance(val, int) and not isinstance(val, bool)

    state_bseq: int | None = None
    state_aseq: int | None = None
    if not _is_strict_int(bound_link_seq) or not _is_strict_int(attempt_seq):
        with _AUTO_SCHEDULE_LOCK:
            if isinstance(_AUTO_SCHEDULE_STATE, Mapping):
                ufm_state = (((_AUTO_SCHEDULE_STATE.get("categories") or {}).get("link") or {}).get("ufm_slow"))  # type: ignore[union-attr]
                if isinstance(ufm_state, Mapping):
                    rb = ufm_state.get("bound_link_seq")
                    ra = ufm_state.get("attempt_seq")
                    if _is_strict_int(rb):
                        state_bseq = int(rb)
                    if _is_strict_int(ra):
                        state_aseq = int(ra)

    exp_bound_seq = int(bound_link_seq) if _is_strict_int(bound_link_seq) else state_bseq
    exp_attempt_seq = int(attempt_seq) if _is_strict_int(attempt_seq) else state_aseq

    cron_py = HTTP_ROOT / "monitor/collector-cron.py"
    ib_mon = HTTP_ROOT / "infiniband/monitor"
    cwd = ib_mon if ib_mon.is_dir() else HTTP_ROOT
    command = [
        sys.executable,
        "-B",
        str(cron_py),
        "--network",
        "infiniband",
        "--category",
        "ufm_slow",
        "--wait-lock",
        str(max(int(lock_wait), 0)),
    ]
    slow_env = (
        {**os.environ, ROOT_PARENT_MARKER: ROOT_PARENT_MARKER_VALUE}
        if os.geteuid() == 0
        else dict(os.environ)
    )
    slow_env["HTTP_COLLECTION_CATEGORY"] = "ufm_slow"
    if exp_bound_seq is not None:
        slow_env["HTTP_UFM_SLOW_BOUND_LINK_SEQ"] = str(exp_bound_seq)
    else:
        slow_env.pop("HTTP_UFM_SLOW_BOUND_LINK_SEQ", None)
    if exp_attempt_seq is not None:
        slow_env["HTTP_UFM_SLOW_ATTEMPT_SEQ"] = str(exp_attempt_seq)
    else:
        slow_env.pop("HTTP_UFM_SLOW_ATTEMPT_SEQ", None)
    slow_env.pop("HTTP_TOPOLOGY_REFRESH_DEFER_HTML", None)
    op_ctx = _native_project_operator()
    if op_ctx is not None:
        _apply_operator_ssh_env(slow_env, op_ctx[1])

    runner = runner_override if runner_override is not None else ufm_slow_runner
    invoke_single_arg = False
    try:
        sig = inspect.signature(runner)
        params = list(sig.parameters.values())
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        pos_params = [
            p for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        if not has_varargs and len(pos_params) == 1:
            invoke_single_arg = True
    except (TypeError, ValueError):
        invoke_single_arg = False

    raw_res = runner(command) if invoke_single_arg else runner(command, cwd, int(timeout), slow_env)
    if isinstance(raw_res, tuple) and len(raw_res) == 2:
        res_obj, cancelled = raw_res
        if cancelled:
            return "failed", "ufm_slow cancelled"
    else:
        res_obj = raw_res

    if isinstance(res_obj, Mapping):
        rc = int(res_obj.get("returncode", 1))
        out_txt = str(res_obj.get("stdout") or "")
        err_txt = str(res_obj.get("stderr") or "")
    elif isinstance(res_obj, subprocess.CompletedProcess):
        rc = int(res_obj.returncode)
        out_txt = (
            res_obj.stdout.decode("utf-8", errors="replace")
            if isinstance(res_obj.stdout, bytes)
            else str(res_obj.stdout or "")
        )
        err_txt = (
            res_obj.stderr.decode("utf-8", errors="replace")
            if isinstance(res_obj.stderr, bytes)
            else str(res_obj.stderr or "")
        )
    elif isinstance(res_obj, int) and not isinstance(res_obj, bool):
        rc = int(res_obj)
        out_txt = ""
        err_txt = ""
    else:
        return "failed", f"unsupported ufm_slow_runner return type: {type(res_obj).__name__}"

    if _shutdown_requested() or _UFM_SLOW_CANCEL.is_set():
        return "failed", "ufm_slow cancelled"
    if rc != 0:
        tail = (err_txt.strip().splitlines() or [f"collector-cron ufm_slow exited {rc}"])[-1]
        return "failed", tail

    marker_lines = [
        raw_line[len(TASK_RESULT_PREFIX):]
        for raw_line in out_txt.splitlines()
        if raw_line.startswith(TASK_RESULT_PREFIX)
    ]
    if not marker_lines:
        return "failed", "ufm_slow missing [HTTP_ZTP_TASK_RESULT] receipt marker"
    if len(marker_lines) > 1:
        return "failed", "ufm_slow emitted duplicate [HTTP_ZTP_TASK_RESULT] receipt markers"

    non_empty_lines = [ln for ln in out_txt.splitlines() if ln.strip()]
    if not non_empty_lines or not non_empty_lines[-1].startswith(TASK_RESULT_PREFIX):
        return "failed", "ufm_slow [HTTP_ZTP_TASK_RESULT] must be the final non-empty stdout line"

    def _reject_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    def _reject_nan_const(c: str) -> None:
        raise ValueError(f"non-finite JSON constant rejected: {c}")

    try:
        task_doc = json.loads(
            marker_lines[0],
            object_pairs_hook=_reject_dup_pairs,
            parse_constant=_reject_nan_const,
        )
    except ValueError as exc:
        return "failed", f"ufm_slow malformed [HTTP_ZTP_TASK_RESULT] JSON: {exc}"

    if not isinstance(task_doc, Mapping):
        return "failed", "ufm_slow [HTTP_ZTP_TASK_RESULT] payload must be a JSON object"
    raw_schema = task_doc.get("schema_version")
    if not _is_strict_int(raw_schema) or raw_schema != 1:
        return "failed", f"ufm_slow unexpected schema_version={raw_schema!r}"
    if task_doc.get("task") != "switch_collection":
        return "failed", f"ufm_slow unexpected task={task_doc.get('task')!r}"
    if task_doc.get("category") != "ufm_slow":
        return "failed", f"ufm_slow unexpected category={task_doc.get('category')!r}"

    raw_bseq = task_doc.get("bound_link_seq")
    if not _is_strict_int(raw_bseq) or int(raw_bseq) < 0:
        return "failed", f"ufm_slow missing or non-integer bound_link_seq={raw_bseq!r}"
    raw_aseq = task_doc.get("attempt_seq")
    if not _is_strict_int(raw_aseq) or int(raw_aseq) < 0:
        return "failed", f"ufm_slow missing or non-integer attempt_seq={raw_aseq!r}"
    if exp_bound_seq is not None and int(raw_bseq) != exp_bound_seq:
        return "failed", f"ufm_slow bound_link_seq mismatch ({raw_bseq!r} != {exp_bound_seq})"
    if exp_attempt_seq is not None and int(raw_aseq) != exp_attempt_seq:
        return "failed", f"ufm_slow attempt_seq mismatch ({raw_aseq!r} != {exp_attempt_seq})"

    if (
        task_doc.get("state") == "failed"
        or task_doc.get("ufm_run_status") == "failed"
        or task_doc.get("publication_status") == "failed"
        or task_doc.get("postprocess_status") == "failed"
    ):
        return "failed", str(
            task_doc.get("publication_error") or task_doc.get("error") or "ufm_slow task reported failed"
        )

    raw_planned = task_doc.get("planned")
    raw_succeeded = task_doc.get("succeeded")
    raw_failed_count = task_doc.get("failed_count")
    if (
        not _is_strict_int(raw_planned)
        or not _is_strict_int(raw_succeeded)
        or not _is_strict_int(raw_failed_count)
    ):
        return (
            "failed",
            f"ufm_slow non-integer task counts (planned={raw_planned!r}, "
            f"succeeded={raw_succeeded!r}, failed_count={raw_failed_count!r})",
        )
    planned = int(raw_planned)
    succeeded_cnt = int(raw_succeeded)
    failed_cnt = int(raw_failed_count)
    raw_failed_devs = task_doc.get("failed_devices")
    has_failed_devs = (
        isinstance(raw_failed_devs, Sequence)
        and not isinstance(raw_failed_devs, (str, bytes))
        and len(raw_failed_devs) > 0
    )

    if (
        planned == 0
        and succeeded_cnt == 0
        and failed_cnt == 0
        and not has_failed_devs
        and task_doc.get("ufm_run_status") == "not_applicable"
        and task_doc.get("state") in {"success", "not_applicable"}
    ):
        return "not_applicable", None

    if (
        task_doc.get("state") == "success"
        and planned >= 1
        and succeeded_cnt == planned
        and failed_cnt == 0
        and not has_failed_devs
        and task_doc.get("ufm_run_status") == "ok"
    ):
        return "success", None

    return (
        "failed",
        f"ufm_slow incomplete task receipt (state={task_doc.get('state')!r}, "
        f"planned={raw_planned!r}, succeeded={raw_succeeded!r}, failed_count={raw_failed_count!r}, "
        f"ufm_run_status={task_doc.get('ufm_run_status')!r})",
    )


def _ufm_slow_worker_loop(
    initial_scope: str,
    timeout: int,
    lock_wait: int,
    runner_override: Callable[..., object] | None = None,
) -> None:
    """Background `ufm_slow` executor loop with guaranteed `try/finally` completion & `pending` continuation."""
    global _UFM_SLOW_THREAD
    while True:
        with _AUTO_SCHEDULE_LOCK:
            if _AUTO_SCHEDULE_STATE is None or _shutdown_requested() or _UFM_SLOW_CANCEL.is_set():
                if _UFM_SLOW_THREAD is threading.current_thread():
                    _UFM_SLOW_THREAD = None
                return
            proj = str(_AUTO_SCHEDULE_STATE.get("project") or "")
            act_epoch = int(_AUTO_SCHEDULE_STATE.get("activation_epoch") or 0)
            eff_scope = str(_AUTO_SCHEDULE_STATE.get("scope") or initial_scope or "prod")
            ufm_blk = ((_AUTO_SCHEDULE_STATE.get("categories") or {}).get("link") or {}).get("ufm_slow")  # type: ignore[union-attr]
            if not isinstance(ufm_blk, dict) or ufm_blk.get("status") != "running":
                if _UFM_SLOW_THREAD is threading.current_thread():
                    _UFM_SLOW_THREAD = None
                return
            bound_seq = int(ufm_blk.get("bound_link_seq") or 0)
            attempt_seq = int(ufm_blk.get("attempt_seq") or 0)

        attempt_outcome = "failed"
        err_reason: str | None = None
        try:
            attempt_outcome, err_reason = _execute_single_ufm_slow_attempt(
                eff_scope,
                timeout=timeout,
                lock_wait=lock_wait,
                bound_link_seq=bound_seq,
                attempt_seq=attempt_seq,
                runner_override=runner_override,
            )
        except subprocess.TimeoutExpired:
            attempt_outcome = "failed"
            err_reason = f"ufm_slow timed out after {timeout}s"
        except Exception as exc:
            attempt_outcome = "failed"
            err_reason = f"{type(exc).__name__}: {exc}"
        finally:
            with _AUTO_SCHEDULE_LOCK:
                promoted = _complete_ufm_slow_attempt_locked(
                    succeeded=(attempt_outcome == "success"),
                    error_reason=err_reason,
                    outcome=attempt_outcome,
                    expected_project=proj,
                    expected_activation_epoch=act_epoch,
                )
                if not promoted:
                    if _UFM_SLOW_THREAD is threading.current_thread():
                        _UFM_SLOW_THREAD = None
                    return


def _maybe_start_ufm_slow_worker(
    scope: str,
    timeout: int,
    lock_wait: int,
    *,
    dispatch_async: bool = True,
    ufm_slow_runner_override: Callable[..., object] | None = None,
) -> bool:
    """Spawn the asynchronous `ufm_slow` worker thread if `ufm_slow.status == 'running'` and no thread is active."""
    global _UFM_SLOW_THREAD
    should_spawn = bool(
        dispatch_async
        or ufm_slow_runner_override is not None
        or (ufm_slow_runner is not _default_ufm_slow_runner)
    )
    if not should_spawn or _shutdown_requested():
        return False
    with _AUTO_SCHEDULE_LOCK:
        if _AUTO_SCHEDULE_STATE is None:
            return False
        ufm_blk = ((_AUTO_SCHEDULE_STATE.get("categories") or {}).get("link") or {}).get("ufm_slow")  # type: ignore[union-attr]
        if not isinstance(ufm_blk, dict) or ufm_blk.get("status") != "running":
            return False
        if _UFM_SLOW_THREAD is not None and _UFM_SLOW_THREAD.is_alive():
            return False
        _UFM_SLOW_CANCEL.clear()
        worker_thread = threading.Thread(
            target=_ufm_slow_worker_loop,
            args=(scope, max(int(timeout), 1), max(int(lock_wait), 0), ufm_slow_runner_override),
            name="switch-worker-ufm-slow",
            daemon=False,
        )
        _UFM_SLOW_THREAD = worker_thread
        worker_thread.start()
        return True


def complete_auto_category_run(
    category: str,
    run_id: str,
    *,
    now_mono: float | None = None,
    now_epoch: float | None = None,
) -> dict[str, object]:
    """Finish the matching manual or Auto run without changing the other schedule."""
    global _AUTO_SCHEDULE_STATE
    asc = _require_auto_schedule_contract()
    eff_mono = time.monotonic() if now_mono is None else float(now_mono)
    eff_epoch = time.time() if now_epoch is None else float(now_epoch)

    with _AUTO_SCHEDULE_LOCK:
        if _AUTO_SCHEDULE_STATE is None:
            return {}
        state = _AUTO_SCHEDULE_STATE
        cats: dict[str, dict[str, object]] = state["categories"]  # type: ignore[assignment]
        manual_key = "collect" if category == "all" else "yaml_backup"
        manual = state["manual"][manual_key]  # type: ignore[index]
        if manual.get("run_id") == run_id:
            manual.pop("run_id")
            manual["state"] = "idle"
        elif category in cats and cats[category].get("in_flight_run_id") == run_id:
            state = asc.complete_category_run(
                state, category, now_mono=eff_mono, now_epoch=eff_epoch,
            )
        _sync_credentials_metadata_to_state(state, live=True)
        _AUTO_SCHEDULE_STATE = state
        write_auto_schedule_status(state, live=True)
        return get_auto_schedule_snapshot()


def _build_backup_dispatch_credentials(
    override_passwords: Mapping[str, str | None] | None = None,
) -> tuple[dict[str, str], dict[str, object]]:
    """Snapshot RAM credentials and `credential_version` under `_AUTO_SCHEDULE_LOCK`."""
    with _AUTO_SCHEDULE_LOCK:
        state = _AUTO_SCHEDULE_STATE or {}
        creds = (((state.get("categories") or {}).get("config") or {}).get("credentials") or {})  # type: ignore[union-attr]
        pw_map: dict[str, str] = {}
        versions: dict[str, int] = {}
        had_pw: dict[str, bool] = {}
        for slot in PLATFORM_PASSWORD_KEYS:
            c_info = creds.get(slot) if isinstance(creds, Mapping) else {}
            c_ver = int(c_info.get("credential_version", 0)) if isinstance(c_info, Mapping) else 0
            halted = bool(c_info.get("auth_halted")) if isinstance(c_info, Mapping) else False
            override_val = (override_passwords or {}).get(slot)
            if override_val:
                pw_map[slot] = str(override_val)
                versions[slot] = c_ver
                had_pw[slot] = False  # ad-hoc manual override does not trip stored RAM version unless stored
            elif not halted and _RAM_PASSWORDS.get(slot):
                pw_map[slot] = str(_RAM_PASSWORDS[slot])
                versions[slot] = c_ver
                had_pw[slot] = True
            else:
                pw_map[slot] = ""
                versions[slot] = c_ver
                had_pw[slot] = False
        ctx = {
            "project": state.get("project"),
            "activation_epoch": state.get("activation_epoch"),
            "credential_versions": versions,
            "had_password": had_pw,
        }
        return pw_map, ctx


def _run_scheduled_or_manual_category_worker(
    category: str,
    run_id: str,
    scope: str,
    timeout: int,
    lock_wait: int,
    override_passwords: dict[str, str | None] | None = None,
) -> bool:
    col_ok = False
    try:
        if category == "config":
            pw_map, cred_ctx = _build_backup_dispatch_credentials(override_passwords)
            col_ok = run_yaml_backup_safely(
                "",
                scope,
                timeout,
                lock_wait,
                pw_map,
                enforce_cooldown=False,
                credential_dispatch_ctx=cred_ctx,
            )
            return col_ok
        col_ok = collect_safely(
            scope,
            timeout,
            lock_wait,
            category=category,
            enforce_cooldown=False,
        )
        return col_ok
    finally:
        complete_auto_category_run(category, run_id)


def _dispatch_category_execution(
    category: str,
    run_id: str,
    scope: str,
    timeout: int,
    lock_wait: int,
    *,
    origin: str = "continuous",
    override_passwords: dict[str, str | None] | None = None,
    dispatch_async: bool = True,
) -> bool:
    lane = BACKUP_LANE if category == "config" else COLLECTION_LANE
    if not dispatch_async:
        return True
    started = start_lane_task(
        lane,
        origin,
        _run_scheduled_or_manual_category_worker,
        category,
        run_id,
        scope,
        timeout,
        lock_wait,
        override_passwords,
    )
    if not started:
        complete_auto_category_run(category, run_id)
    return started


def handle_auto_schedule_request(
    message: Mapping[str, object],
    worker_scope: str,
    timeout: int = DEFAULT_COLLECTION_TIMEOUT,
    lock_wait: int = 600,
    *,
    now_mono: float | None = None,
    now_epoch: float | None = None,
    dispatch_async: bool = True,
    ufm_slow_runner: Callable[..., object] | None = None,
) -> tuple[dict[str, object], str]:
    """Process one v3.1.25 `Auto` or `manual_*` IPC message with secondary CAS & 256-entry ack cache."""
    global _AUTO_SCHEDULE_STATE
    asc = _require_auto_schedule_contract()
    eff_mono = time.monotonic() if now_mono is None else float(now_mono)
    eff_epoch = time.time() if now_epoch is None else float(now_epoch)

    action = str(message.get("action") or "")
    request_id = str(message.get("request_id") or uuid.uuid4().hex)
    attempt_nonce = str(message["attempt_nonce"]) if message.get("attempt_nonce") else None
    exp_proj = message.get("expected_project")
    exp_scope = message.get("expected_scope")
    exp_act_epoch = message.get("expected_activation_epoch")
    exp_sched_ver_raw = message.get("expected_schedule_version")
    exp_sched_ver = int(exp_sched_ver_raw) if isinstance(exp_sched_ver_raw, int) and not isinstance(exp_sched_ver_raw, bool) else None

    with _AUTO_SCHEDULE_LOCK:
        # 1) Secondary active `(project, scope, activation_epoch)` check before touching schedule or RAM!
        ctx_ok, cur_proj, cur_scope, cur_act_epoch = resolve_worker_active_identity(worker_scope)
        if (
            not ctx_ok
            or cur_proj is None
            or cur_scope is None
            or (exp_proj is not None and exp_proj != cur_proj)
            or (exp_scope is not None and exp_scope != cur_scope)
            or (exp_act_epoch is not None and exp_act_epoch != cur_act_epoch)
        ):
            err_payload = {
                "error": "active_project_changed",
                "confirmed": False,
                "project": cur_proj,
                "scope": cur_scope,
                "activation_epoch": cur_act_epoch,
            }
            _record_attempt_outcome_locked(attempt_nonce, "409 Conflict", err_payload, now_epoch=eff_epoch)
            _write_auto_schedule_acks_locked()
            return err_payload, "409 Conflict"

        state = initialize_auto_scheduler(
            cur_scope, now_mono=eff_mono, now_epoch=eff_epoch,
        )

        # 2) 256-entry 4-tuple `(project, scope, activation_epoch, request_id)` idempotency & conflict check:
        non_secret_sha = str(
            message.get("params_sha256")
            or _compute_ipc_non_secret_sha256(message, cur_proj, cur_scope, cur_act_epoch)
        )
        raw_pws = message.get("passwords") if isinstance(message.get("passwords"), Mapping) else None
        ram_hmac = _compute_ipc_ram_hmac(non_secret_sha, raw_pws)
        quad_tuple = (cur_proj, cur_scope, int(cur_act_epoch), request_id)

        cached = _REQUEST_ACK_CACHE.get(quad_tuple)
        if cached is not None:
            if (
                cached["params_sha256"] == non_secret_sha
                and hmac.compare_digest(str(cached["ram_hmac"]), ram_hmac)
            ):
                _REQUEST_ACK_CACHE.move_to_end(quad_tuple)
                replay_payload = {
                    **copy.deepcopy(cached["result"]),  # type: ignore[arg-type]
                    "confirmed": True,
                    "idempotent_replay": True,
                    "project": cur_proj,
                    "scope": cur_scope,
                    "activation_epoch": cur_act_epoch,
                    "request_id": request_id,
                    "schedule_version": cached["schedule_version"],
                }
                _record_attempt_outcome_locked(attempt_nonce, "200 OK", replay_payload, now_epoch=eff_epoch)
                _write_auto_schedule_acks_locked()
                return replay_payload, "200 OK"
            conflict_payload = {
                "error": "request_id_conflict",
                "message": "request_id already used with different action or parameters",
                "confirmed": False,
                "request_id": request_id,
            }
            _record_attempt_outcome_locked(attempt_nonce, "400 Bad Request", conflict_payload, now_epoch=eff_epoch)
            _write_auto_schedule_acks_locked()
            return conflict_payload, "400 Bad Request"

        # 3) `expected_schedule_version` CAS check:
        try:
            cur_ver = asc._verify_expected_schedule_version(state, exp_sched_ver)
        except asc.ScheduleValidationError as exc:
            http_st = "409 Conflict" if exc.code == "schedule_version_conflict" else "400 Bad Request"
            cas_err = {
                "error": exc.code,
                "confirmed": False,
                "schedule_version": state.get("schedule_version", 1),
                "project": cur_proj,
                "scope": cur_scope,
                "activation_epoch": cur_act_epoch,
            }
            _record_attempt_outcome_locked(attempt_nonce, http_st, cas_err, now_epoch=eff_epoch)
            _write_auto_schedule_acks_locked()
            return cas_err, http_st

        if action in {"manual_collect", "manual_yaml_backup"}:
            categories = ("device", "link") if action == "manual_collect" else ("config",)
            blocked = asc.manual_conflicts(state, categories)
            if blocked:
                conflict = {
                    "error": "Pause Auto " + ", ".join(blocked) + " and wait for completion",
                    "confirmed": False, "state": "blocked", "blocking_categories": blocked,
                    "reused_categories": [], "queued_categories": [],
                }
                _record_attempt_outcome_locked(attempt_nonce, "409 Conflict", conflict, now_epoch=eff_epoch)
                _write_auto_schedule_acks_locked()
                return conflict, "409 Conflict"

        # 4) Pure transition & atomic validation BEFORE mutating RAM passwords or disk:
        try:
            validated_pws = asc.validate_password_batch(raw_pws)
            next_state = copy.deepcopy(state)
            result_info: dict[str, object] = {"action": action}
            pending_dispatch: tuple[str, str, str, dict[str, str | None] | None] | None = None

            if action == "auto_schedule_apply":
                next_state = asc.apply_schedule_selection(
                    next_state,
                    selected_categories=message.get("selected_categories") or (),  # type: ignore[arg-type]
                    intervals_by_category=message.get("intervals") or {},  # type: ignore[arg-type]
                    now_mono=eff_mono,
                    now_epoch=eff_epoch,
                    expected_schedule_version=exp_sched_ver,
                )
            elif action == "auto_schedule_stop":
                next_state = asc.stop_schedule_selection(
                    next_state,
                    selected_categories=message.get("selected_categories") or (),  # type: ignore[arg-type]
                    expected_schedule_version=exp_sched_ver,
                )
            elif action == "auto_schedule_clear_passwords":
                next_state["schedule_version"] = cur_ver + 1
            elif action in {"manual_collect", "manual_yaml_backup"}:
                collect = action == "manual_collect"
                manual = next_state["manual"]["collect" if collect else "yaml_backup"]  # type: ignore[index]
                category = "all" if collect else "config"
                if collect:
                    plan = asc.plan_manual_collect_now(next_state)
                elif manual.get("state") == "running":
                    plan = {"state": "attached_in_progress", "reused_categories": ["config"], "queued_categories": []}
                else:
                    plan = {"state": "started", "reused_categories": [], "queued_categories": ["config"]}
                result_info[action] = plan
                result_info.update(plan)
                if plan["state"] == "started":
                    # Manual runs occupy a lane, never advance Auto clocks or queue UFM slow.
                    run_id = f"manual-{category}-{uuid.uuid4().hex[:12]}"
                    manual.update(state="running", run_id=run_id)
                    pending_dispatch = (category, run_id, "manual", None if collect else dict(validated_pws))
            else:
                raise asc.ScheduleValidationError(f"unsupported action {action!r}")
        except (asc.ScheduleValidationError, ValueError) as exc:
            val_err = {
                "error": getattr(exc, "code", "invalid_input"),
                "message": str(exc),
                "confirmed": False,
            }
            _record_attempt_outcome_locked(attempt_nonce, "400 Bad Request", val_err, now_epoch=eff_epoch)
            _write_auto_schedule_acks_locked()
            return val_err, "400 Bad Request"

        # 5) Re-verify active `(project, scope, activation_epoch)` right before committing RAM & disk!
        recheck_ok, recheck_proj, recheck_scope, recheck_epoch = resolve_worker_active_identity(worker_scope)
        if (
            not recheck_ok
            or recheck_proj != cur_proj
            or recheck_scope != cur_scope
            or recheck_epoch != cur_act_epoch
        ):
            race_err = {
                "error": "active_project_changed",
                "confirmed": False,
                "project": recheck_proj,
                "scope": recheck_scope,
                "activation_epoch": recheck_epoch,
            }
            _record_attempt_outcome_locked(attempt_nonce, "409 Conflict", race_err, now_epoch=eff_epoch)
            _write_auto_schedule_acks_locked()
            return race_err, "409 Conflict"

        # 6) Atomically commit RAM passwords + `credential_version` updates:
        creds_blk = next_state["categories"]["config"]["credentials"]  # type: ignore[index]
        if action == "auto_schedule_apply":
            for slot in PLATFORM_PASSWORD_KEYS:
                new_pw = validated_pws.get(slot)
                if new_pw:
                    _RAM_PASSWORDS[slot] = new_pw
                    slot_meta = creds_blk[slot]
                    slot_meta["has_password"] = True
                    slot_meta["credential_version"] = int(slot_meta.get("credential_version", 0)) + 1
                    slot_meta["auth_halted"] = False
                    slot_meta["halt_reason"] = None
        elif action == "auto_schedule_clear_passwords":
            target_plats = list(message.get("platforms") or PLATFORM_PASSWORD_KEYS)  # type: ignore[arg-type]
            for slot in target_plats:
                if slot in PLATFORM_PASSWORD_KEYS:
                    _RAM_PASSWORDS[slot] = None
                    slot_meta = creds_blk[slot]
                    slot_meta["has_password"] = False
                    slot_meta["credential_version"] = int(slot_meta.get("credential_version", 0)) + 1
                    slot_meta["auth_halted"] = False
                    slot_meta["halt_reason"] = None

        _sync_credentials_metadata_to_state(next_state, live=True)
        _AUTO_SCHEDULE_STATE = next_state
        persisted_view = write_auto_schedule_status(next_state, live=True)

        new_sched_ver = int(next_state["schedule_version"])  # type: ignore[arg-type]
        result_info["schedule_version"] = new_sched_ver
        result_info["categories"] = copy.deepcopy(persisted_view.get("categories", {}))
        result_info["manual"] = copy.deepcopy(persisted_view.get("manual", {}))

        _REQUEST_ACK_CACHE[quad_tuple] = {
            "params_sha256": non_secret_sha,
            "ram_hmac": ram_hmac,
            "http_status": "200 OK",
            "confirmed": True,
            "schedule_version": new_sched_ver,
            "action": action,
            "result": copy.deepcopy(result_info),
            "acked_at_epoch": float(eff_epoch),
        }
        _REQUEST_ACK_CACHE.move_to_end(quad_tuple)
        while len(_REQUEST_ACK_CACHE) > MAX_REQUEST_ACK_CACHE_ENTRIES:
            _REQUEST_ACK_CACHE.popitem(last=False)

        ok_payload = {
            **copy.deepcopy(result_info),
            "confirmed": True,
            "project": cur_proj,
            "scope": cur_scope,
            "activation_epoch": cur_act_epoch,
            "request_id": request_id,
            "schedule_version": new_sched_ver,
        }
        _record_attempt_outcome_locked(attempt_nonce, "200 OK", ok_payload, now_epoch=eff_epoch)
        _write_auto_schedule_acks_locked()

    if pending_dispatch is not None:
        disp_cat, disp_run_id, disp_origin, disp_pws = pending_dispatch
        _dispatch_category_execution(
            disp_cat,
            disp_run_id,
            cur_scope,
            timeout,
            lock_wait,
            origin=disp_origin,
            override_passwords=disp_pws,
            dispatch_async=dispatch_async,
        )

    return ok_payload, "200 OK"


def tick_auto_scheduler(
    scope: str,
    timeout: int,
    lock_wait: int,
    *,
    now_mono: float | None = None,
    now_epoch: float | None = None,
    dispatch_async: bool = True,
    ufm_slow_runner: Callable[..., object] | None = None,
) -> str | None:
    """Single unified `Device / Link / Config` scheduler tick (replaces retired dual continuous loops)."""
    global _AUTO_SCHEDULE_STATE, _LINK_RUN_SEQ
    asc = _require_auto_schedule_contract()
    eff_mono = time.monotonic() if now_mono is None else float(now_mono)
    eff_epoch = time.time() if now_epoch is None else float(now_epoch)

    pending_dispatch: tuple[str, str, str] | None = None
    with _AUTO_SCHEDULE_LOCK:
        ctx_ok, cur_proj, cur_scope, cur_act_epoch = resolve_worker_active_identity(scope)
        if not ctx_ok or cur_proj is None or cur_scope is None:
            # No active project: clear RAM secrets if bound to a previous project and skip tick!
            if _AUTO_SCHEDULE_STATE is not None and _AUTO_SCHEDULE_STATE.get("project") not in {None, "unbound"}:
                _clear_all_ram_passwords()
                _AUTO_SCHEDULE_STATE = None
            return None

        state = initialize_auto_scheduler(
            cur_scope, now_mono=eff_mono, now_epoch=eff_epoch,
        )
        eff_has_ufm = has_ufm_targets(cur_scope, project_name=cur_proj)
        cats: dict[str, dict[str, object]] = state["categories"]  # type: ignore[assignment]

        # Mark `pending_merged` if an enabled `Running` category has passed `next_due_mono`:
        merged_changed = False
        for cat in asc.AUTO_CATEGORIES:
            row = cats[cat]
            if (
                row.get("enabled")
                and row.get("in_flight_run_id") is not None
                and row.get("next_due_mono") is not None
                and float(row["next_due_mono"]) <= eff_mono
                and not row.get("pending_merged")
            ):
                row["pending_merged"] = True
                merged_changed = True

        any_auto_in_flight = any(
            cats[cat].get("in_flight_run_id") is not None for cat in asc.AUTO_CATEGORIES
        )
        lanes_running = (lane_busy(COLLECTION_LANE) or lane_busy(BACKUP_LANE)) if dispatch_async else False
        manual_running = any(row.get("state") == "running" for row in state["manual"].values())
        resource_busy = any_auto_in_flight or lanes_running or manual_running

        if resource_busy:
            asc.select_next_due_category(
                state,
                now_mono=eff_mono,
                resource_busy=True,
                has_ufm_targets=eff_has_ufm,
            )
            if merged_changed:
                write_auto_schedule_status(state, live=True)
            _maybe_start_ufm_slow_worker(
                cur_scope,
                timeout,
                lock_wait,
                dispatch_async=dispatch_async,
                ufm_slow_runner_override=ufm_slow_runner,
            )
            return None

        winner = asc.select_next_due_category(
            state,
            now_mono=eff_mono,
            resource_busy=False,
            has_ufm_targets=eff_has_ufm,
        )
        if winner is None:
            if merged_changed:
                write_auto_schedule_status(state, live=True)
            _maybe_start_ufm_slow_worker(
                cur_scope,
                timeout,
                lock_wait,
                dispatch_async=dispatch_async,
                ufm_slow_runner_override=ufm_slow_runner,
            )
            return None
        run_id = f"auto-{winner}-{uuid.uuid4().hex[:12]}"
        link_seq = None
        if winner == "link":
            _LINK_RUN_SEQ += 1
            link_seq = _LINK_RUN_SEQ
        state = asc.start_category_run(
            state,
            winner,
            run_id=run_id,
            now_mono=eff_mono,
            now_epoch=eff_epoch,
            link_seq=link_seq,
            has_ufm_targets=eff_has_ufm,
        )
        _sync_credentials_metadata_to_state(state, live=True)
        _AUTO_SCHEDULE_STATE = state
        write_auto_schedule_status(state, live=True)
        pending_dispatch = (winner, run_id, "continuous")

    disp_cat, disp_run_id, disp_origin = pending_dispatch
    _dispatch_category_execution(
        disp_cat,
        disp_run_id,
        cur_scope,
        timeout,
        lock_wait,
        origin=disp_origin,
        dispatch_async=dispatch_async,
    )
    if disp_cat == "link":
        _maybe_start_ufm_slow_worker(
            cur_scope,
            timeout,
            lock_wait,
            dispatch_async=dispatch_async,
            ufm_slow_runner_override=ufm_slow_runner,
        )
    return disp_cat


def handle_memory_request(message: dict, scope: str, timeout: int, lock_wait: int) -> None:
    action = message["action"]
    if action in NEW_AUTO_ACTIONS:
        handle_auto_schedule_request(message, scope, timeout, lock_wait)
        return
    if action == "yaml_backup":
        with _AUTO_SCHEDULE_LOCK:
            if (_AUTO_SCHEDULE_STATE is not None
                    and _require_auto_schedule_contract().manual_conflicts(_AUTO_SCHEDULE_STATE, ("config",))):
                return
        write_yaml_backup_status("queued", scope=scope, queued_at=timestamp())
        backup_args: tuple[object, ...] = (
            (message["password"], scope, timeout, lock_wait, dict(message["passwords"]))
            if message.get("passwords")
            else (message["password"], scope, timeout, lock_wait)
        )
        if not start_lane_task(
            BACKUP_LANE, "manual", run_yaml_backup_safely,
            *backup_args,
        ):
            raise ValueError("another backup task is already running")
    elif action == "continuous_collection_start":
        if continuous_collection_enabled():
            raise ValueError("continuous collection is already enabled")
        if lane_busy(COLLECTION_LANE):
            raise ValueError("another collection task is already running")
        configure_continuous_collection(message)
        if auto_schedule_contract is not None and _AUTO_SCHEDULE_STATE is not None:
            mins = int(message["interval_minutes"])
            if mins % 60 == 0 and 1 <= (mins // 60) <= 24 and 20 <= mins <= 360:
                handle_auto_schedule_request(
                    {
                        "action": "auto_schedule_apply",
                        "request_id": f"legacy-col-start-{uuid.uuid4().hex[:12]}",
                        "selected_categories": ["device", "link"],
                        "intervals": {"device": mins // 60, "link": mins},
                    },
                    scope,
                    timeout,
                    lock_wait,
                )
    elif action == "continuous_backup_start":
        if continuous_backup_enabled():
            raise ValueError("continuous backup is already enabled")
        if lane_busy(BACKUP_LANE):
            raise ValueError("another backup task is already running")
        configure_continuous_backup(message)
        if auto_schedule_contract is not None and _AUTO_SCHEDULE_STATE is not None:
            mins = int(message["interval_minutes"])
            if mins % 60 == 0 and 1 <= (mins // 60) <= 24:
                pw_map = dict(message.get("passwords") or {})
                if not pw_map and message.get("password"):
                    pw_map = {k: message["password"] for k in PLATFORM_PASSWORD_KEYS if k != "spx"}
                handle_auto_schedule_request(
                    {
                        "action": "auto_schedule_apply",
                        "request_id": f"legacy-bak-start-{uuid.uuid4().hex[:12]}",
                        "selected_categories": ["config"],
                        "intervals": {"config": mins // 60},
                        "passwords": pw_map,
                    },
                    scope,
                    timeout,
                    lock_wait,
                )
    elif action == "continuous_collection_stop":
        stop_continuous_collection_mode("operator")
        if auto_schedule_contract is not None and _AUTO_SCHEDULE_STATE is not None:
            handle_auto_schedule_request(
                {
                    "action": "auto_schedule_stop",
                    "request_id": f"legacy-col-stop-{uuid.uuid4().hex[:12]}",
                    "selected_categories": ["device", "link"],
                },
                scope,
                timeout,
                lock_wait,
            )
    elif action == "continuous_backup_stop":
        stop_continuous_backup_mode("operator")
        if auto_schedule_contract is not None and _AUTO_SCHEDULE_STATE is not None:
            handle_auto_schedule_request(
                {
                    "action": "auto_schedule_stop",
                    "request_id": f"legacy-bak-stop-{uuid.uuid4().hex[:12]}",
                    "selected_categories": ["config"],
                },
                scope,
                timeout,
                lock_wait,
            )
            _clear_all_ram_passwords()
            write_auto_schedule_status(_AUTO_SCHEDULE_STATE, live=True)
    else:
        raise ValueError("unsupported memory request")


def parser() -> argparse.ArgumentParser:
    desc = "Switch Status independent collection worker"
    try:
        import cli_args
        result = cli_args.create_parser(description=desc)
        cli_args.add_scope_arg(result, choices=("air", "prod", "all"), default=None, dest="scope")
    except ImportError:
        result = argparse.ArgumentParser(description=desc, allow_abbrev=False)
        result.add_argument(
            "--scope", choices=("air", "prod", "all"), default=None, dest="scope",
            help="目标部署环境。取值格式：air/prod/all。默认值：None。约束：后台常驻参数。",
        )
        result.add_argument("--type", choices=("air", "prod", "all"), dest="_retired_type", help=argparse.SUPPRESS)
    result.add_argument(
        "--internal-cycle", action="store_true", help=argparse.SUPPRESS,
    )
    result.add_argument(
        "--internal-cycle-context-fd", type=int, help=argparse.SUPPRESS,
    )
    result.add_argument(
        "--internal-cycle-result-fd", type=int, help=argparse.SUPPRESS,
    )
    result.add_argument(
        "--poll", type=int, default=2,
        help="请求队列轮询间隔秒数。取值格式：正整数秒。默认值：2。约束：后台常驻服务参数。",
    )
    result.add_argument(
        "--timeout", type=int, default=DEFAULT_COLLECTION_TIMEOUT,
        help=f"单轮采集最大超时秒数。取值格式：正整数秒。默认值：{DEFAULT_COLLECTION_TIMEOUT}。约束：超时终止当前采集子进程。",
    )
    result.add_argument(
        "--lock-wait", type=int, default=600,
        help="等待采集串行门禁锁的超时秒数。取值格式：非负整数秒。默认值：600。约束：锁超时返回繁忙。",
    )
    return result


def rotate_own_log(stdout_fd: int | None = None) -> None:
    """Owner 2026-10-22: whoever writes a log rotates it (tools/log_rotation.py). The worker rotates
    switch-collection.log only when its own stdout is that file (started by 11-load.py, appending);
    under Docker its stdout is supervisord's pipe and supervisord rotates the log."""
    try:
        written = os.fstat(sys.stdout.fileno() if stdout_fd is None else stdout_fd)
        log_file = os.stat(WORKER_LOG)
    except (OSError, ValueError, AttributeError):
        return
    if (written.st_dev, written.st_ino) != (log_file.st_dev, log_file.st_ino):
        return
    try:
        message = rotate_log_file(WORKER_LOG)
    except OSError as exc:
        message = f"{WORKER_LOG.name} 压缩失败，原文件保留: {exc}"
    if message:
        print(f"[{timestamp()}] [LOG] {message}", flush=True)


def main() -> int:
    global _SHUTDOWN_SIGNAL
    _SHUTDOWN_SIGNAL = None
    signal.signal(signal.SIGTERM, _request_shutdown)
    signal.signal(signal.SIGINT, _request_shutdown)
    argument_parser = parser()
    args = argument_parser.parse_args()
    if args.internal_cycle:
        if (
            args.internal_cycle_context_fd is None
            or args.internal_cycle_result_fd is None
        ):
            print("internal_cycle_gate_required", file=sys.stderr)
            return 64
        try:
            return _run_internal_collection_cycle(
                args.internal_cycle_context_fd,
                args.internal_cycle_result_fd,
            )
        except Exception as exc:
            print(
                f"internal_cycle_failed:{type(exc).__name__}",
                file=sys.stderr,
            )
            return 65
    if args.scope is None:
        argument_parser.error("--scope is required outside internal cycle mode")
    try:
        import exec_trace as _exec_trace_mod
        _exec_trace_mod.install_entrypoint_trace(__file__, sys.argv, periodic=True)
    except Exception:
        pass
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    write_status("idle", scope=args.scope)
    write_yaml_backup_status("idle", scope=args.scope)
    _clear_all_ram_passwords()
    if auto_schedule_contract is not None:
        initialize_auto_scheduler(args.scope)
    stop_continuous_collection_mode("worker started")
    stop_continuous_backup_mode("worker started")
    memory_socket, socket_identity = open_memory_socket()
    try:
        while not _shutdown_requested():
            rotate_own_log()
            try:
                messages = receive_memory_requests(memory_socket)
            except ValueError as exc:
                write_yaml_backup_status(
                    "failed", scope=args.scope, finished_at=timestamp(),
                    reason=f"invalid in-memory request: {type(exc).__name__}",
                )
                messages = []
            for message in messages:
                try:
                    handle_memory_request(
                        message, args.scope, max(args.timeout, 60),
                        max(args.lock_wait, 0),
                    )
                except Exception as exc:
                    write_yaml_backup_status(
                        "failed", scope=args.scope, finished_at=timestamp(),
                        reason=f"memory request failed: {type(exc).__name__}",
                    )
                finally:
                    if "password" in message:
                        message["password"] = ""
                    if "passwords" in message and isinstance(message["passwords"], dict):
                        for key in list(message["passwords"]):
                            message["passwords"][key] = ""
                        message["passwords"].clear()
            action = claim_request()
            if action == "collect":
                if auto_schedule_contract is not None:
                    handle_auto_schedule_request(
                        {
                            "action": "manual_collect",
                            "request_id": f"file-collect-{uuid.uuid4().hex[:12]}",
                        },
                        args.scope,
                        max(args.timeout, 60),
                        max(args.lock_wait, 0),
                    )
                else:
                    write_status("queued", scope=args.scope, queued_at=timestamp())
                    if not start_lane_task(
                        COLLECTION_LANE, "manual", collect_safely,
                        args.scope, max(args.timeout, 60), max(args.lock_wait, 0),
                    ):
                        write_status(
                            "failed", scope=args.scope, finished_at=timestamp(),
                            reason="another collection task is already running",
                        )
            if auto_schedule_contract is not None and not _shutdown_requested():
                tick_auto_scheduler(
                    args.scope, max(args.timeout, 60), max(args.lock_wait, 0),
                )
            wait_slice = max(float(args.poll), 0.1)
            sock_fd = getattr(memory_socket, "fileno", None)
            if callable(sock_fd):
                try:
                    select.select([memory_socket], [], [], min(wait_slice, 0.25))
                except (OSError, ValueError, TypeError):
                    time.sleep(min(wait_slice, 0.25))
            else:
                time.sleep(max(args.poll, 1))
    finally:
        _clear_all_ram_passwords()
        if auto_schedule_contract is not None and _AUTO_SCHEDULE_STATE is not None:
            try:
                write_auto_schedule_status(_AUTO_SCHEDULE_STATE, live=False)
            except OSError:
                pass
        stop_continuous_collection_mode("worker stopped")
        stop_continuous_backup_mode("worker stopped")
        stop_all_collectors()
        join_lane_tasks(timeout=COLLECTOR_TERM_GRACE_SECONDS + COLLECTOR_KILL_GRACE_SECONDS)
        join_ufm_slow_task(timeout=COLLECTOR_TERM_GRACE_SECONDS + COLLECTOR_KILL_GRACE_SECONDS)
        close_memory_socket(memory_socket, socket_identity)
        try:
            if int(PID_FILE.read_text().strip()) == os.getpid():
                PID_FILE.unlink(missing_ok=True)
        except (OSError, ValueError):
            pass
    if _SHUTDOWN_SIGNAL is not None:
        return 128 + int(_SHUTDOWN_SIGNAL)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
