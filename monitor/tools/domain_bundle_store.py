"""Pure-data `MonitorDomainBundle v1`, `MDB1` `deflate-raw`, and shared-lock publisher (`v3.1.25` `MK-25A` `R25-12/14`).

Pure Python standard library only.  Implements:
1. Canonical self-reference-free `MonitorDomainBundle v1` serialization
   (rejecting `content_sha256`, `ui_version`, `published_at`, `bound_seq`,
   `sources`, `device_archive_sha256`, `info_archive_sha256`, `link_archive_sha256`,
   and timestamps inside domain payloads so identical business facts reuse
   content-addressed `data/<dom>-<sha16>.bin` across new verification rounds).
2. `MDB1` 16-byte binary envelope (`b"MDB1"`, ver=1, flags=0, reserved=0,
   `raw_utf8_len` uint32, `raw_crc32` uint32 + RFC 1951 `deflate-raw` `wbits=-15`)
   via `encode_mdb1_bundle` and `decode_mdb1_bundle`.
3. Active publication identity `<http_root>/monitor/status/active-identity.json`
   and `activate_publication_identity` (advancing `activation_epoch` under
   shared root lock `<http_root>/monitor/.summary-publish.lock`, supporting
   `project=None` `"unbound"` state, and purging old `*.bin` chunks).
4. Optimistic mixed-domain convergence publisher `publish_domain_updates_locked`:
   - Step 1 inside lock: verify `active-identity.json == bound_identity` FIRST
     (zero bytes written on stale project/scope/epoch!);
   - Step 2 inside lock: reconcile incomplete `.publish-journal.json` ONLY for
     matching `bound_identity` (quarantining foreign journals);
   - Monotonic `attempt_seq / published_seq / effective_observed_seq` merge +
     `state_inputs` (`ztp`, `bringup`, `topology_plan`); zero writes when initial
     `accepted_sources` is empty;
   - Mixed-domain convergence: ALWAYS filter out `stale_mixed_domains` (both
     during retries and at retry cap, setting `sync_pending=True` without
     regressing already-published newer domain seqs, `ui_version`, or `config_warnings`);
   - Same-filesystem temp files + `fsync` + `os.replace` in strict order
     `journal -> summary.json -> monitor.html` with shared `bundle_generation_id`
     and safe `<= N-2` chunk garbage collection.
5. 100% read-only `inspect_bundle_generation_parity(monitor_dir)` for `http-doctor.py`
   and `tar-for-download.py`.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping, Sequence
import csv
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone, tzinfo
from decimal import Decimal, InvalidOperation
import errno
import fcntl
import gzip
import hashlib
import html as html_mod
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tarfile
import tempfile
import time
from urllib.parse import quote
from xml.etree import ElementTree as ET
import zipfile
import zlib

try:
    from monitor.tools import health_classifier as hc
except ImportError:  # pragma: no cover - direct tools path import fallback
    import health_classifier as hc  # type: ignore[no-redef]

DISPOSITION_VALUES = hc.DISPOSITION_VALUES

MDB1_MAGIC = b"MDB1"
MDB1_ENVELOPE_VERSION = 1
MDB1_FLAGS_DEFLATE_RAW = 0
MDB1_HEADER_STRUCT = struct.Struct(">4sBBHII")
MDB1_HEADER_SIZE = 16

MAX_RAW_BUNDLE_UTF8_BYTES = 134_217_728  # 128 MiB
MAX_SUMMARY_UNCOMPRESSED_BYTES = 8_192   # 8 KiB
MAX_SUMMARY_GZIP_BYTES = 2_048           # 2 KiB
MAX_SELF_CONTAINED_HTML_BYTES = 8_388_608  # 8.0 MiB
MAX_CONVERGENCE_RETRIES = 3

BUNDLE_MODEL_VERSION = "v3.1.28-1"

CANONICAL_DOMAINS: tuple[str, ...] = (
    "ztp",
    "bringup",
    "switch_status",
    "spx",
    "ibl",
    "nvl",
    "eth_val",
    "ib_val",
    "topology",
    "spx_val",
    "spx_link",
)

CANONICAL_SOURCES: tuple[str, ...] = (
    "device",
    "link",
    "config",
    "ufm_slow",
)

CANONICAL_STATE_INPUTS: tuple[str, ...] = (
    "ztp",
    "bringup",
    "topology_plan",
)

DOMAIN_SOURCE_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "ztp": ("device",),
    "bringup": ("device",),
    "switch_status": ("device", "link", "config"),
    "spx": ("device", "link"),
    "spx_val": ("device", "link"),
    "spx_link": ("device", "link"),
    "ibl": ("device", "link"),
    "nvl": ("device", "link"),
    "eth_val": ("device", "link"),
    "ib_val": ("device", "ufm_slow"),
    "topology": ("device", "link", "ufm_slow"),
}

FORBIDDEN_BUNDLE_KEYS: frozenset[str] = frozenset({
    "content_sha256",
    "ui_version",
    "published_at",
    "bound_seq",
    "effective_observed_seq",
    "sources",
    "device_archive_sha256",
    "info_archive_sha256",
    "link_archive_sha256",
    "ufm_archive_sha256",
    "last_attempt_at",
    "last_success_at",
    "attempt_seq",
    "published_seq",
    "bundle_generation_id",
})

VALID_SOURCE_STATUSES: frozenset[str] = frozenset({
    "never",
    "running",
    "ok",
    "partial",
    "failed",
    "disabled",
    "unsupported",
})
_TERMINAL_SOURCE_STATUSES: frozenset[str] = frozenset({"ok", "partial", "failed"})

_PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_META_GEN_RE = re.compile(
    r'<meta\s+name="monitor-bundle-generation"\s+content="([^"]+)"\s*/?>'
)
_SCRIPT_BUNDLE_RE = re.compile(
    r'<script\s+type="application/(?:x-mdb1-base64|octet-stream)"\s+id="bundle-([a-z0-9_]+)"\s+'
    r'(?:data-encoding="mdb1-deflate-raw-base64"\s+)?data-content-sha256="([0-9a-f]{64})">'
    r"([^<]*)</script>"
)


class DomainBundleError(ValueError):
    """Raised when bundle schema, MDB1 envelope, or summary invariant fails."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise DomainBundleError(f"duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _loads_strict_json(raw: bytes | str) -> object:
    text = raw.decode("utf-8", errors="strict") if isinstance(raw, (bytes, bytearray, memoryview)) else raw
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(DomainBundleError(f"JSON constant {c!r} forbidden")),
        )
    except (ValueError, TypeError) as exc:
        if isinstance(exc, DomainBundleError):
            raise
        raise DomainBundleError(f"invalid strict JSON: {exc}") from exc


@dataclass(frozen=True)
class ActiveIdentity:
    project: str | None
    scope: str | None
    activation_epoch: int
    state: str = "active"
    activated_at: str | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.activation_epoch, bool) or not isinstance(self.activation_epoch, int) or self.activation_epoch < 1:
            raise DomainBundleError(f"activation_epoch must be int >= 1, got {self.activation_epoch!r}")
        if self.project is None:
            object.__setattr__(self, "state", "unbound")
            if self.scope is not None:
                raise DomainBundleError("unbound ActiveIdentity must have scope=None")
        else:
            if self.state != "active":
                raise DomainBundleError(f"ActiveIdentity with project={self.project!r} must have state='active'")
            if not _PROJECT_NAME_RE.fullmatch(self.project):
                raise DomainBundleError(f"invalid project name: {self.project!r}")
            if self.scope not in {"prod", "air", "all"}:
                raise DomainBundleError(f"invalid scope: {self.scope!r}")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "state": self.state,
            "project": self.project,
            "scope": self.scope,
            "activation_epoch": self.activation_epoch,
            "activated_at": self.activated_at or _utc_now_iso(),
        }


@dataclass(frozen=True)
class StagedDomainArtifact:
    domain: str
    state: str = "ready"  # "ready" | "empty" | "not_applicable"
    bundle_obj: Mapping[str, object] | None = None
    observed_at: str | None = None
    bound_seq: Mapping[str, int] = field(default_factory=dict)
    effective_observed_seq: Mapping[str, int] | None = None
    attention: int = 0
    unverified: int = 0
    good: int = 0
    extra_fields: Mapping[str, object] = field(default_factory=dict)
    pre_encoded_mdb1: bytes | None = None
    pre_encoded_sha256: str | None = None


@dataclass(frozen=True)
class _PreparedArtifact:
    artifact: StagedDomainArtifact
    content_sha256: str | None
    mdb1_bytes: bytes | None
    staging_path: Path | None
    html_script_tag: str | None


@dataclass(frozen=True)
class PublishOutcome:
    outcome: str
    summary: dict[str, object] | None = None
    accepted: dict[str, dict[str, object]] = field(default_factory=dict)
    rejected: dict[str, str] = field(default_factory=dict)
    active_identity: ActiveIdentity | None = None
    bundle_generation_id: str | None = None
    lock_wait_ms: int = 0
    lock_hold_ms: int = 0
    publish_total_ms: int = 0


_SCALAR_BUNDLE_TYPES = (str, int, float, bool, type(None))


def _validate_pure_bundle_tree(node: object, path: str = "$") -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            if not isinstance(k, str):
                raise DomainBundleError(f"non-string key at {path}: {k!r}")
            if k in FORBIDDEN_BUNDLE_KEYS:
                raise DomainBundleError(
                    f"self-referential or archive-digest field {k!r} is forbidden inside MonitorDomainBundle ({path}.{k})"
                )
            if not isinstance(v, _SCALAR_BUNDLE_TYPES):
                _validate_pure_bundle_tree(v, f"{path}.{k}")
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            if not isinstance(item, _SCALAR_BUNDLE_TYPES):
                _validate_pure_bundle_tree(item, f"{path}[{idx}]")


def _validate_bundle_top_contract(bundle_obj: Mapping[str, object]) -> None:
    if not isinstance(bundle_obj, Mapping):
        raise DomainBundleError("MonitorDomainBundle must be a JSON object")
    _validate_pure_bundle_tree(bundle_obj)

    if bundle_obj.get("schema_version") != 1:
        raise DomainBundleError(f"MonitorDomainBundle schema_version must be 1, got {bundle_obj.get('schema_version')!r}")
    dom = bundle_obj.get("domain")
    if dom not in CANONICAL_DOMAINS:
        raise DomainBundleError(f"MonitorDomainBundle domain must be in {CANONICAL_DOMAINS}, got {dom!r}")

    strings = bundle_obj.get("strings")
    if strings is not None:
        if not isinstance(strings, list) or not strings or strings[0] != "":
            raise DomainBundleError("MonitorDomainBundle strings[] must start with strings[0] == ''")
        if not all(isinstance(s, str) for s in strings):
            raise DomainBundleError("MonitorDomainBundle strings[] elements must all be str")

    devices = bundle_obj.get("devices")
    if isinstance(devices, Mapping) and "disposition_s" in devices and isinstance(strings, list):
        disp_indices = devices["disposition_s"]
        if not isinstance(disp_indices, list):
            raise DomainBundleError("devices.disposition_s must be a list of integer string indices")
        for idx in disp_indices:
            if isinstance(idx, bool) or not isinstance(idx, int) or idx <= 0 or idx >= len(strings):
                raise DomainBundleError(
                    f"devices.disposition_s index {idx!r} invalid (index 0 '' is forbidden for disposition)"
                )
            if strings[idx] not in DISPOSITION_VALUES:
                raise DomainBundleError(
                    f"devices.disposition_s resolved to {strings[idx]!r}, expected one of {DISPOSITION_VALUES}"
                )


def canonicalize_domain_bundle(bundle_obj: Mapping[str, object]) -> tuple[bytes, str]:
    """Validate and deterministically serialize a pure-data `MonitorDomainBundle v1`."""
    _validate_bundle_top_contract(bundle_obj)
    try:
        raw_utf8 = json.dumps(
            bundle_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DomainBundleError(f"MonitorDomainBundle serialization failed: {exc}") from exc
    if not (0 < len(raw_utf8) <= MAX_RAW_BUNDLE_UTF8_BYTES):
        raise DomainBundleError(f"MonitorDomainBundle raw UTF-8 size {len(raw_utf8)} out of bounds")
    digest = hashlib.sha256(raw_utf8).hexdigest()
    return raw_utf8, digest


def encode_mdb1_bundle(
    bundle_or_raw_bytes: Mapping[str, object] | bytes,
    *,
    level: int = 6,
) -> bytes:
    """Encode a pure `MonitorDomainBundle v1` into a 16B `MDB1` + RFC 1951 `deflate-raw` binary stream."""
    if isinstance(bundle_or_raw_bytes, Mapping):
        raw_utf8, _sha = canonicalize_domain_bundle(bundle_or_raw_bytes)
    elif isinstance(bundle_or_raw_bytes, (bytes, bytearray, memoryview)):
        raw_utf8 = bytes(bundle_or_raw_bytes)
        if not (0 < len(raw_utf8) <= MAX_RAW_BUNDLE_UTF8_BYTES):
            raise DomainBundleError(f"MDB1 raw UTF-8 length {len(raw_utf8)} out of bounds")
        parsed = _loads_strict_json(raw_utf8)
        if not isinstance(parsed, Mapping):
            raise DomainBundleError("MDB1 payload must be a JSON object")
        _validate_bundle_top_contract(parsed)
    else:
        raise TypeError(f"unsupported input for encode_mdb1_bundle: {type(bundle_or_raw_bytes)!r}")

    raw_crc32 = zlib.crc32(raw_utf8) & 0xFFFFFFFF
    compressor = zlib.compressobj(level, zlib.DEFLATED, -15)
    deflate_stream = compressor.compress(raw_utf8) + compressor.flush()
    header = MDB1_HEADER_STRUCT.pack(
        MDB1_MAGIC,
        MDB1_ENVELOPE_VERSION,
        MDB1_FLAGS_DEFLATE_RAW,
        0,
        len(raw_utf8),
        raw_crc32,
    )
    return header + deflate_stream


def decode_mdb1_bytes(
    mdb1_bytes: bytes,
    *,
    expected_content_sha256: str | None = None,
) -> bytes:
    """Verify `MDB1` 16B header, inflate `deflate-raw` (`wbits=-15`), check length, CRC32, UTF-8 & SHA-256."""
    if not isinstance(mdb1_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("mdb1_bytes must be bytes-like")
    raw_in = bytes(mdb1_bytes)
    if len(raw_in) <= MDB1_HEADER_SIZE:
        raise DomainBundleError(f"MDB1 stream too short ({len(raw_in)} bytes)")

    magic, ver, flags, reserved, raw_utf8_len, expected_crc32 = MDB1_HEADER_STRUCT.unpack_from(raw_in, 0)
    if magic != MDB1_MAGIC:
        raise DomainBundleError(f"invalid MDB1 magic {magic!r}")
    if ver != MDB1_ENVELOPE_VERSION:
        raise DomainBundleError(f"unsupported MDB1 envelope version {ver}")
    if flags != MDB1_FLAGS_DEFLATE_RAW:
        raise DomainBundleError(f"unsupported MDB1 flags 0x{flags:02x}")
    if reserved != 0:
        raise DomainBundleError(f"non-zero MDB1 reserved header field 0x{reserved:04x}")
    if not (0 < raw_utf8_len <= MAX_RAW_BUNDLE_UTF8_BYTES):
        raise DomainBundleError(f"MDB1 raw_utf8_len {raw_utf8_len} out of bounds")

    try:
        decomp = zlib.decompressobj(-15)
        inflated = decomp.decompress(raw_in[MDB1_HEADER_SIZE:], raw_utf8_len + 1)
        if decomp.unconsumed_tail:
            raise DomainBundleError("MDB1 decompressed output exceeds declared raw_utf8_len")
        inflated += decomp.flush()
        if decomp.unused_data:
            raise DomainBundleError("MDB1 stream contains trailing garbage after deflate-raw end")
    except zlib.error as exc:
        raise DomainBundleError(f"MDB1 deflate-raw decompression failed: {exc}") from exc

    if len(inflated) != raw_utf8_len:
        raise DomainBundleError(f"MDB1 length mismatch: header={raw_utf8_len}, actual={len(inflated)}")
    actual_crc32 = zlib.crc32(inflated) & 0xFFFFFFFF
    if actual_crc32 != expected_crc32:
        raise DomainBundleError(
            f"MDB1 CRC32 mismatch: header=0x{expected_crc32:08x}, actual=0x{actual_crc32:08x}"
        )
    if expected_content_sha256 is not None:
        actual_sha = hashlib.sha256(inflated).hexdigest()
        if actual_sha != expected_content_sha256:
            raise DomainBundleError(
                f"MDB1 SHA-256 mismatch: expected={expected_content_sha256}, actual={actual_sha}"
            )
    try:
        inflated.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise DomainBundleError(f"MDB1 payload is not valid UTF-8: {exc}") from exc
    return inflated


def decode_mdb1_bundle(
    mdb1_bytes: bytes,
    *,
    expected_content_sha256: str | None = None,
) -> dict[str, object]:
    """Decode `MDB1` binary stream back into a validated pure-data `MonitorDomainBundle v1` dict."""
    raw_utf8 = decode_mdb1_bytes(mdb1_bytes, expected_content_sha256=expected_content_sha256)
    parsed = _loads_strict_json(raw_utf8)
    if not isinstance(parsed, dict):
        raise DomainBundleError("MDB1 decoded JSON is not an object")
    _validate_bundle_top_contract(parsed)
    return parsed


def _write_all_fd(fd: int, payload: bytes | bytearray | memoryview, *, label: str = "temp file") -> None:
    """Write 100% of ``payload`` to ``fd``, retrying ``EINTR`` and failing closed on zero-progress (`R26-09`)."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        try:
            count = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if count <= 0:
            raise OSError(errno.EIO, f"short/zero-progress write to {label} ({written}/{len(view)} bytes)")
        written += count


def _atomic_write_same_dir(target: Path, payload: bytes, *, mode: int = 0o644) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_str)
    try:
        os.fchmod(fd, mode)
        _write_all_fd(fd, payload, label=str(target))
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _open_shared_publish_lock_timed(lock_path: Path) -> tuple[int, float]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o660)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DomainBundleError(f"publish lock is not a regular file: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd, time.monotonic()
    except Exception:
        os.close(fd)
        raise


def _open_shared_publish_lock(lock_path: Path) -> int:
    fd, _t = _open_shared_publish_lock_timed(lock_path)
    return fd


import stat  # noqa: E402


def _release_shared_publish_lock_timed(fd: int) -> float:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return time.monotonic()
    finally:
        os.close(fd)


def _release_shared_publish_lock(fd: int) -> None:
    _release_shared_publish_lock_timed(fd)


def _resolve_identity_path(monitor_dir_or_file: Path) -> Path:
    p = Path(monitor_dir_or_file)
    if p.name == "active-identity.json":
        return p
    return p / "status" / "active-identity.json"


def read_active_identity(monitor_dir_or_file: Path) -> ActiveIdentity | None:
    """Read `<monitor_dir>/status/active-identity.json` strictly; return `None` if absent."""
    id_path = _resolve_identity_path(monitor_dir_or_file)
    try:
        raw = id_path.read_bytes()
    except FileNotFoundError:
        return None
    doc = _loads_strict_json(raw)
    if not isinstance(doc, Mapping) or doc.get("schema_version") != 1:
        raise DomainBundleError(f"invalid active-identity.json schema at {id_path}")
    raw_proj = doc.get("project")
    raw_scope = doc.get("scope")
    raw_state = str(doc.get("state") or ("unbound" if raw_proj is None else "active"))
    epoch = doc.get("activation_epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        raise DomainBundleError(f"invalid activation_epoch in {id_path}")
    return ActiveIdentity(
        project=None if raw_proj is None else str(raw_proj),
        scope=None if raw_proj is None else str(raw_scope),
        activation_epoch=epoch,
        state=raw_state,
        activated_at=str(doc["activated_at"]) if doc.get("activated_at") is not None else None,
    )


def _project_sources_effective(sources: Mapping[str, Mapping[str, object]]) -> dict[str, dict[str, object]]:
    out: dict[str, dict[str, object]] = {}
    for src in CANONICAL_SOURCES:
        s = sources.get(src, {})
        out[src] = {
            "published_seq": int(s.get("published_seq", 0)),  # type: ignore[arg-type]
            "effective_observed_seq": int(s.get("effective_observed_seq", 0)),  # type: ignore[arg-type]
            "attempt_seq": int(s.get("attempt_seq", 0)),  # type: ignore[arg-type]
            "status": str(s.get("status", "never")),
            "last_success_at": s.get("last_success_at"),
            "artifact_digest": s.get("content_sha256") or s.get("receipt_sha256"),
            "bound_link_seq": s.get("bound_link_seq") if src == "ufm_slow" else None,
        }
    return out


def compute_summary_content_sha256(summary_doc: Mapping[str, object]) -> str:
    """Compute canonical `summary.content_sha256` excluding `content_sha256`, `published_at`, and `bundle_generation_id`."""
    projection = {
        "schema_version": 1,
        "state": summary_doc["state"],
        "project": summary_doc["project"],
        "scope": summary_doc["scope"],
        "activation_epoch": summary_doc["activation_epoch"],
        "model_version": summary_doc["model_version"],
        "ui_version": summary_doc["ui_version"],
        "config_warnings": summary_doc["config_warnings"],
        "sources_effective": _project_sources_effective(summary_doc["sources"]),  # type: ignore[arg-type]
        "state_inputs": summary_doc["state_inputs"],
        "domains": summary_doc["domains"],
    }
    raw = json.dumps(projection, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _initial_sources_dict() -> dict[str, dict[str, object]]:
    sources: dict[str, dict[str, object]] = {}
    for src in CANONICAL_SOURCES:
        entry: dict[str, object] = {
            "published_seq": 0,
            "effective_observed_seq": 0,
            "attempt_seq": 0,
            "last_attempt_at": None,
            "last_success_at": None,
            "status": "never",
        }
        if src == "config":
            entry["receipt_sha256"] = None
            entry["collector"] = "yaml-collect.py:startup.yaml"
        else:
            entry["content_sha256"] = None
        if src == "ufm_slow":
            entry["bound_link_seq"] = 0
        sources[src] = entry
    return sources


def _initial_state_inputs_dict() -> dict[str, dict[str, object]]:
    return {
        "ztp": {"input_sha256": None, "updated_at": None},
        "bringup": {"input_sha256": None, "updated_at": None},
        "topology_plan": {"snapshot_sha256": None, "updated_at": None},
    }


def _initial_domains_dict(*, default_state: str) -> dict[str, dict[str, object]]:
    domains: dict[str, dict[str, object]] = {}
    for dom in CANONICAL_DOMAINS:
        entry: dict[str, object] = {
            "state": default_state,
            "content_sha256": None,
            "bundle": None,
            "observed_at": None,
            "bound_seq": {dep: 0 for dep in DOMAIN_SOURCE_DEPENDENCIES[dom]},
            "effective_observed_seq": {dep: 0 for dep in DOMAIN_SOURCE_DEPENDENCIES[dom]},
            "sync_pending": False,
            "attention": 0,
            "unverified": 0,
            "good": 0,
        }
        if dom in ("eth_val", "ib_val", "spx_val"):
            entry["loose"] = 0
        if dom == "ib_val":
            entry["table_rows"] = 0
            entry["unique_links"] = 0
            entry["non_matching_unique_links"] = 0
            entry["plane_faulty_links"] = 0
            entry["plane_faulty_rows"] = 0
        domains[dom] = entry
    return domains


def _encode_html_script_tag(domain: str, mdb1_bytes: bytes, content_sha256: str) -> str:
    b64 = base64.b64encode(mdb1_bytes).decode("ascii")
    return (
        f'<script type="application/x-mdb1-base64" id="bundle-{domain}" '
        f'data-encoding="mdb1-deflate-raw-base64" data-content-sha256="{content_sha256}">'
        f"{b64}</script>"
    )


def _default_render_self_contained_html(
    summary_doc: Mapping[str, object],
    script_tags_by_domain: Mapping[str, str],
) -> str:
    gen_id = html_mod.escape(str(summary_doc["bundle_generation_id"]), quote=True)
    summary_json = json.dumps(
        summary_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).replace("</", "<\\/")
    state_label = "unbound" if summary_doc["state"] == "unbound" else str(summary_doc["project"])
    embedded_tags = "\n".join(
        script_tags_by_domain[dom]
        for dom in CANONICAL_DOMAINS
        if dom in script_tags_by_domain
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        f'  <meta name="monitor-bundle-generation" content="{gen_id}">\n'
        f"  <title>Monitor ({html_mod.escape(state_label)})</title>\n"
        "</head>\n"
        f'<body data-monitor-state="{html_mod.escape(str(summary_doc["state"]), quote=True)}">\n'
        f'<script type="application/json" id="monitor-summary-manifest">{summary_json}</script>\n'
        f"{embedded_tags}\n"
        "</body>\n"
        "</html>\n"
    )


def _finalize_summary_doc(
    base_doc: dict[str, object],
    *,
    pub_seq: int,
) -> tuple[dict[str, object], bytes]:
    doc = dict(base_doc)
    content_sha = compute_summary_content_sha256(doc)
    epoch = int(doc["activation_epoch"])  # type: ignore[arg-type]
    gen_id = f"{epoch:08d}-{pub_seq:08d}-{content_sha[:12]}"
    doc["content_sha256"] = content_sha
    doc["bundle_generation_id"] = gen_id
    doc["published_at"] = _utc_now_iso()
    doc["_pub_seq"] = pub_seq
    # Strip internal `_pub_seq` from public summary.json!
    public_doc = {k: v for k, v in doc.items() if not k.startswith("_")}
    raw_bytes = (
        json.dumps(public_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(raw_bytes) > MAX_SUMMARY_UNCOMPRESSED_BYTES:
        raise DomainBundleError(
            f"summary.json uncompressed size {len(raw_bytes)} B exceeds cap {MAX_SUMMARY_UNCOMPRESSED_BYTES} B"
        )
    gz_bytes = gzip.compress(raw_bytes, compresslevel=6)
    if len(gz_bytes) > MAX_SUMMARY_GZIP_BYTES:
        raise DomainBundleError(
            f"summary.json gzip size {len(gz_bytes)} B exceeds cap {MAX_SUMMARY_GZIP_BYTES} B"
        )
    return public_doc, raw_bytes


def activate_publication_identity(
    monitor_dir: Path,
    *,
    project: str | None,
    scope: str | None = "prod",
    ui_version: str = "sha256:" + ("0" * 64),
    html_renderer: Callable[[Mapping[str, object], Mapping[str, str]], str] | None = None,
) -> ActiveIdentity:
    """Advance `activation_epoch` under `.summary-publish.lock`, purge old `.bin` files, and initialize clean outputs."""
    mon = Path(monitor_dir)
    data_dir = mon / "data"
    status_dir = mon / "status"
    data_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
    status_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
    os.chmod(data_dir, 0o755)

    lock_fd = _open_shared_publish_lock(mon / ".summary-publish.lock")
    try:
        prev = read_active_identity(status_dir / "active-identity.json")
        next_epoch = 1 if prev is None else (prev.activation_epoch + 1)
        eff_scope = None if project is None else scope
        new_id = ActiveIdentity(
            project=project,
            scope=eff_scope,
            activation_epoch=next_epoch,
            state="unbound" if project is None else "active",
            activated_at=_utc_now_iso(),
        )

        # Purge all previous identity `.bin` chunks so old project URLs immediately 404.
        for old_bin in sorted(data_dir.glob("*.bin")):
            try:
                old_bin.unlink()
            except FileNotFoundError:
                pass

        # Quarantine / reset generation ledger and journal for the new activation_epoch.
        gen_ledger = {
            "schema_version": 1,
            "activation_epoch": next_epoch,
            "project": project,
            "scope": eff_scope,
            "pub_seq": 0,
            "domains": {dom: [] for dom in CANONICAL_DOMAINS},
        }
        _atomic_write_same_dir(
            mon / ".bundle-generations.json",
            (json.dumps(gen_ledger, sort_keys=True, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        journal_path = mon / ".publish-journal.json"
        if journal_path.exists():
            journal_path.unlink()

        _atomic_write_same_dir(
            status_dir / "active-identity.json",
            (json.dumps(new_id.to_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8"),
            mode=0o644,
        )

        dom_default = "not_applicable" if project is None else "empty"
        summary_Draft = {
            "schema_version": 1,
            "state": new_id.state,
            "project": new_id.project,
            "scope": new_id.scope,
            "activation_epoch": new_id.activation_epoch,
            "model_version": BUNDLE_MODEL_VERSION,
            "ui_version": ui_version,
            "config_warnings": [],
            "sources": _initial_sources_dict(),
            "state_inputs": _initial_state_inputs_dict(),
            "domains": _initial_domains_dict(default_state=dom_default),
        }
        final_summary, summary_bytes = _finalize_summary_doc(summary_Draft, pub_seq=0)
        render_fn = _default_render_self_contained_html if html_renderer is None else html_renderer
        html_bytes = render_fn(final_summary, {}).encode("utf-8")
        if len(html_bytes) > MAX_SELF_CONTAINED_HTML_BYTES:
            raise DomainBundleError("monitor.html exceeds 8.0 MiB size gate")

        _atomic_write_same_dir(data_dir / "summary.json", summary_bytes, mode=0o644)
        _atomic_write_same_dir(mon / "monitor.html", html_bytes, mode=0o644)
        return new_id
    finally:
        _release_shared_publish_lock(lock_fd)


def _stage_and_verify_outside_lock(
    project_dir: Path,
    candidate_bundles: Mapping[str, StagedDomainArtifact],
) -> dict[str, _PreparedArtifact]:
    staging_dir = Path(project_dir) / "99-output-monitor" / ".publish-staging"
    prepared: dict[str, _PreparedArtifact] = {}
    if not candidate_bundles:
        return prepared

    staging_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    for dom, art in candidate_bundles.items():
        if dom not in CANONICAL_DOMAINS:
            raise DomainBundleError(f"unknown domain {dom!r}")
        if art.state not in {"ready", "empty", "not_applicable"}:
            raise DomainBundleError(f"invalid domain state {art.state!r} for {dom}")
        if art.state != "ready":
            prepared[dom] = _PreparedArtifact(
                artifact=art,
                content_sha256=None,
                mdb1_bytes=None,
                staging_path=None,
                html_script_tag=None,
            )
            continue
        if art.pre_encoded_mdb1 is not None and art.pre_encoded_sha256 is not None:
            content_sha = str(art.pre_encoded_sha256)
            mdb1 = bytes(art.pre_encoded_mdb1)
            decode_mdb1_bytes(mdb1, expected_content_sha256=content_sha)
        else:
            if art.bundle_obj is None:
                raise DomainBundleError(f"ready domain {dom!r} requires bundle_obj")
            raw_utf8, content_sha = canonicalize_domain_bundle(art.bundle_obj)
            mdb1 = encode_mdb1_bundle(raw_utf8)
            # Round-trip verify CRC32, length, and SHA-256 BEFORE taking shared lock:
            verified = decode_mdb1_bytes(mdb1, expected_content_sha256=content_sha)
            if verified != raw_utf8:
                raise DomainBundleError(f"round-trip MDB1 verification failed for {dom}")
        fd, stg_name = tempfile.mkstemp(
            prefix=f".{dom}-{content_sha[:16]}.", suffix=".bin.stg", dir=str(staging_dir)
        )
        stg_path = Path(stg_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(mdb1)
            fh.flush()
            os.fsync(fh.fileno())
        script_tag = _encode_html_script_tag(dom, mdb1, content_sha)
        prepared[dom] = _PreparedArtifact(
            artifact=art,
            content_sha256=content_sha,
            mdb1_bytes=mdb1,
            staging_path=stg_path,
            html_script_tag=script_tag,
        )
    return prepared


def _cleanup_private_staging(prepared: Mapping[str, _PreparedArtifact]) -> None:
    for item in prepared.values():
        if item.staging_path is not None:
            try:
                item.staging_path.unlink()
            except OSError:
                pass


def _reconcile_incomplete_publish_journal_if_any(
    monitor_dir: Path,
    journal_path: Path,
    summary_path: Path,
    html_path: Path,
    *,
    expected_identity: ActiveIdentity,
    html_renderer: Callable[[Mapping[str, object], Mapping[str, str]], str] | None = None,
) -> bool:
    if not journal_path.is_file():
        return False
    try:
        j_doc = _loads_strict_json(journal_path.read_bytes())
    except Exception:
        return False
    if not isinstance(j_doc, Mapping) or j_doc.get("completed") is True:
        return False

    j_id_raw = j_doc.get("identity")
    if not isinstance(j_id_raw, Mapping):
        return False
    try:
        j_id = ActiveIdentity(
            project=None if j_id_raw.get("project") is None else str(j_id_raw["project"]),
            scope=None if j_id_raw.get("project") is None else str(j_id_raw["scope"]),
            activation_epoch=int(j_id_raw["activation_epoch"]),  # type: ignore[arg-type]
            state=str(j_id_raw.get("state") or "active"),
        )
    except Exception:
        return False

    # Foreign journal from another project/scope/epoch MUST be quarantined (never rolled onto active project!).
    if j_id != expected_identity:
        quarantined = dict(j_doc)
        quarantined["completed"] = True
        quarantined["quarantined_foreign_identity"] = True
        _atomic_write_same_dir(
            journal_path,
            (json.dumps(quarantined, sort_keys=True, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        return False

    summary_doc = j_doc.get("summary_payload")
    if not isinstance(summary_doc, dict):
        return False

    # Verify all referenced `.bin` files exist and match content_sha256, then rebuild matching HTML & summary.
    script_tags: dict[str, str] = {}
    domains_map = summary_doc.get("domains", {})
    if not isinstance(domains_map, Mapping):
        return False
    for dom in CANONICAL_DOMAINS:
        d_entry = domains_map.get(dom)
        if not isinstance(d_entry, Mapping) or d_entry.get("state") != "ready":
            continue
        rel_bundle = str(d_entry.get("bundle") or "")
        exp_sha = str(d_entry.get("content_sha256") or "")
        bin_path = monitor_dir / rel_bundle
        if not bin_path.is_file():
            return False
        mdb1_bytes = bin_path.read_bytes()
        decode_mdb1_bytes(mdb1_bytes, expected_content_sha256=exp_sha)
        script_tags[dom] = _encode_html_script_tag(dom, mdb1_bytes, exp_sha)

    summary_bytes = (
        json.dumps(summary_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    render_fn = _default_render_self_contained_html if html_renderer is None else html_renderer
    html_bytes = render_fn(summary_doc, script_tags).encode("utf-8")

    _atomic_write_same_dir(summary_path, summary_bytes, mode=0o644)
    _atomic_write_same_dir(html_path, html_bytes, mode=0o644)

    done_doc = dict(j_doc)
    done_doc["completed"] = True
    done_doc["reconciled_at"] = _utc_now_iso()
    _atomic_write_same_dir(
        journal_path,
        (json.dumps(done_doc, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return True


def _load_existing_summary_strict(
    summary_path: Path,
    *,
    expected_identity: ActiveIdentity,
) -> dict[str, object]:
    if not summary_path.is_file():
        return {
            "schema_version": 1,
            "state": expected_identity.state,
            "project": expected_identity.project,
            "scope": expected_identity.scope,
            "activation_epoch": expected_identity.activation_epoch,
            "model_version": BUNDLE_MODEL_VERSION,
            "ui_version": "sha256:" + ("0" * 64),
            "config_warnings": [],
            "sources": _initial_sources_dict(),
            "state_inputs": _initial_state_inputs_dict(),
            "domains": _initial_domains_dict(default_state="empty"),
        }
    doc = _loads_strict_json(summary_path.read_bytes())
    if not isinstance(doc, dict):
        raise DomainBundleError("summary.json root must be an object")
    if (
        doc.get("project") != expected_identity.project
        or doc.get("scope") != expected_identity.scope
        or doc.get("activation_epoch") != expected_identity.activation_epoch
    ):
        raise DomainBundleError("summary.json identity disagrees with active-identity.json")
    return json.loads(json.dumps(doc))


def _merge_sources_monotonic(
    current_sources: dict[str, dict[str, object]],
    pending_sources: Mapping[str, Mapping[str, object]],
) -> tuple[dict[str, dict[str, object]], dict[str, str]]:
    accepted: dict[str, dict[str, object]] = {}
    rejected: dict[str, str] = {}
    for src, cand in pending_sources.items():
        if src not in CANONICAL_SOURCES:
            rejected[src] = f"unknown_source:{src}"
            continue
        cur = current_sources[src]
        cur_att = int(cur.get("attempt_seq", 0))  # type: ignore[arg-type]
        cur_pub = int(cur.get("published_seq", 0))  # type: ignore[arg-type]
        cur_eff = int(cur.get("effective_observed_seq", cur_pub))  # type: ignore[arg-type]
        cur_st = str(cur.get("status", "never"))

        cand_att = int(cand.get("attempt_seq", cur_att))  # type: ignore[arg-type]
        cand_pub = int(cand.get("published_seq", cur_pub))  # type: ignore[arg-type]
        cand_eff = int(cand.get("effective_observed_seq", cand_pub))  # type: ignore[arg-type]
        cand_st = str(cand.get("status", cur_st))
        if cand_st not in VALID_SOURCE_STATUSES:
            rejected[src] = f"invalid_status:{cand_st}"
            continue
        if cand_att < cur_att or cand_pub < cur_pub or cand_eff < cur_eff:
            rejected[src] = "stale_sequence_regression"
            continue
        if cand_pub > cand_eff or cand_eff > cand_att:
            rejected[src] = "invalid_seq_ordering"
            continue
        if cand_att == cur_att and cur_att > 0:
            # Same attempt_seq only allows "never" -> * or "running" -> {"ok", "partial", "failed"}!
            if cur_st in _TERMINAL_SOURCE_STATUSES and cand_st != cur_st:
                rejected[src] = f"illegal_same_attempt_transition:{cur_st}->{cand_st}"
                continue
            if cur_st == cand_st and cand == cur:
                rejected[src] = "duplicate_no_change"
                continue

        merged = dict(cur)
        merged["attempt_seq"] = cand_att
        merged["published_seq"] = cand_pub
        merged["effective_observed_seq"] = cand_eff
        merged["status"] = cand_st
        if "last_attempt_at" in cand and cand["last_attempt_at"] is not None:
            merged["last_attempt_at"] = str(cand["last_attempt_at"])
        if "last_success_at" in cand and cand["last_success_at"] is not None:
            merged["last_success_at"] = str(cand["last_success_at"])
        if src == "config":
            collector = str(cand.get("collector") or merged.get("collector") or "yaml-collect.py:startup.yaml")
            if collector != "yaml-collect.py:startup.yaml":
                rejected[src] = f"invalid_config_collector:{collector}"
                continue
            merged["collector"] = collector
            if "receipt_sha256" in cand and cand["receipt_sha256"] is not None:
                rcpt = str(cand["receipt_sha256"])
                if not _HEX64_RE.fullmatch(rcpt):
                    rejected[src] = "invalid_receipt_sha256"
                    continue
                merged["receipt_sha256"] = rcpt
        else:
            if "content_sha256" in cand and cand["content_sha256"] is not None:
                merged["content_sha256"] = str(cand["content_sha256"])
        if src == "ufm_slow" and "bound_link_seq" in cand and cand["bound_link_seq"] is not None:
            merged["bound_link_seq"] = int(cand["bound_link_seq"])  # type: ignore[arg-type]

        current_sources[src] = merged
        accepted[src] = merged
    return accepted, rejected


def _merge_state_inputs(
    current_state_inputs: dict[str, dict[str, object]],
    owned_state_inputs: Mapping[str, Mapping[str, object]] | None,
) -> dict[str, dict[str, object]]:
    accepted: dict[str, dict[str, object]] = {}
    if not owned_state_inputs:
        return accepted
    for key, val in owned_state_inputs.items():
        if key not in CANONICAL_STATE_INPUTS or not isinstance(val, Mapping):
            continue
        cur = dict(current_state_inputs.get(key, {}))
        nxt = dict(cur)
        for k_field in ("input_sha256", "snapshot_sha256", "updated_at"):
            if k_field in val:
                nxt[k_field] = val[k_field]
        if nxt != cur:
            current_state_inputs[key] = nxt
            accepted[key] = nxt
    return accepted


def _find_unconverged_mixed_domains(
    *,
    current_sources: Mapping[str, Mapping[str, object]],
    current_domains: Mapping[str, Mapping[str, object]],
    candidate_bundles: Mapping[str, _PreparedArtifact],
    accepted_sources: Mapping[str, Mapping[str, object]],
    has_recompute_fn: bool,
) -> set[str]:
    stale: set[str] = set()
    cur_eff_seq = {
        src: int(current_sources[src].get("effective_observed_seq", 0))  # type: ignore[arg-type]
        for src in CANONICAL_SOURCES
    }

    # 1) Check every prepared candidate domain against current effective_observed_seq AND already-published domain seqs:
    for dom, prep in candidate_bundles.items():
        deps = DOMAIN_SOURCE_DEPENDENCIES[dom]
        art = prep.artifact
        cand_eff = (
            dict(art.effective_observed_seq)
            if art.effective_observed_seq is not None
            else dict(art.bound_seq)
        )
        cur_dom = current_domains.get(dom, {})
        cur_dom_eff = cur_dom.get("effective_observed_seq") or {}
        if isinstance(cur_dom_eff, Mapping):
            for s in deps:
                if int(cand_eff.get(s, 0)) < int(cur_dom_eff.get(s, 0)):  # type: ignore[arg-type]
                    stale.add(dom)
                    break
        if len(deps) >= 2:
            for s in deps:
                if int(cand_eff.get(s, 0)) < cur_eff_seq[s]:
                    stale.add(dom)
                    break

    # 2) If a source advanced and an already-ready mixed domain was not included (and recompute callback exists),
    # schedule unlocked mixed-domain recompute so both completion orders converge deterministically!
    if has_recompute_fn and accepted_sources:
        for dom, deps in DOMAIN_SOURCE_DEPENDENCIES.items():
            if len(deps) < 2 or dom in candidate_bundles:
                continue
            if not any(s in accepted_sources for s in deps):
                continue
            cur_dom = current_domains.get(dom, {})
            if cur_dom.get("state") != "ready":
                continue
            cur_dom_eff = cur_dom.get("effective_observed_seq") or {}
            if isinstance(cur_dom_eff, Mapping) and any(
                int(cur_dom_eff.get(s, 0)) < cur_eff_seq[s] for s in deps  # type: ignore[arg-type]
            ):
                stale.add(dom)

    return stale


def _load_generation_ledger(gen_ledger_path: Path, identity: ActiveIdentity) -> dict[str, object]:
    if gen_ledger_path.is_file():
        try:
            doc = _loads_strict_json(gen_ledger_path.read_bytes())
            if (
                isinstance(doc, dict)
                and doc.get("activation_epoch") == identity.activation_epoch
                and doc.get("project") == identity.project
            ):
                return doc
        except Exception:
            pass
    return {
        "schema_version": 1,
        "activation_epoch": identity.activation_epoch,
        "project": identity.project,
        "scope": identity.scope,
        "pub_seq": 0,
        "domains": {dom: [] for dom in CANONICAL_DOMAINS},
    }


def _commit_manifest_and_html_atomic(
    *,
    monitor_dir: Path,
    data_dir: Path,
    journal_path: Path,
    gen_ledger_path: Path,
    summary_path: Path,
    html_path: Path,
    identity: ActiveIdentity,
    current: dict[str, object],
    prepared_ready: Mapping[str, _PreparedArtifact],
    ui_version: str,
    config_warnings: list[dict[str, str]],
    mark_sync_pending: set[str],
    html_renderer: Callable[[Mapping[str, object], Mapping[str, str]], str] | None = None,
    _after_summary_replace_hook: Callable[[], None] | None = None,
) -> tuple[dict[str, object], str]:
    ledger = _load_generation_ledger(gen_ledger_path, identity)
    next_pub_seq = int(ledger.get("pub_seq", 0)) + 1  # type: ignore[arg-type]
    ledger["pub_seq"] = next_pub_seq
    dom_history: dict[str, list[str]] = ledger.setdefault("domains", {})  # type: ignore[assignment]

    domains_doc: dict[str, dict[str, object]] = current["domains"]  # type: ignore[assignment]
    cur_sources: dict[str, dict[str, object]] = current["sources"]  # type: ignore[assignment]

    # 1) Atomically install valid prepared `.bin` files via same-directory temp files in `data_dir`!
    for dom, prep in prepared_ready.items():
        art = prep.artifact
        deps = DOMAIN_SOURCE_DEPENDENCIES[dom]
        b_seq = {
            s: int(art.bound_seq.get(s, cur_sources[s]["published_seq"]))  # type: ignore[arg-type]
            for s in deps
        }
        eff_seq_src = art.effective_observed_seq if art.effective_observed_seq is not None else b_seq
        e_seq = {
            s: int(eff_seq_src.get(s, cur_sources[s]["effective_observed_seq"]))  # type: ignore[arg-type]
            for s in deps
        }
        if art.state == "ready":
            assert prep.content_sha256 is not None and prep.mdb1_bytes is not None
            bin_name = f"{dom}-{prep.content_sha256[:16]}.bin"
            bin_target = data_dir / bin_name
            if not bin_target.is_file():
                _atomic_write_same_dir(bin_target, prep.mdb1_bytes, mode=0o644)
            if prep.staging_path is not None:
                try:
                    prep.staging_path.unlink()
                except OSError:
                    pass
            entry: dict[str, object] = {
                "state": "ready",
                "content_sha256": prep.content_sha256,
                "bundle": f"data/{bin_name}",
                "observed_at": art.observed_at,
                "bound_seq": b_seq,
                "effective_observed_seq": e_seq,
                "sync_pending": False,
                "attention": int(art.attention),
                "unverified": int(art.unverified),
                "good": int(art.good),
            }
            if dom in ("eth_val", "ib_val", "spx_val"):
                entry["loose"] = int(art.extra_fields.get("loose", 0))  # type: ignore[arg-type]
            if dom in ("eth_val", "spx_val"):
                entry["eth_device_observed_at"] = art.extra_fields.get("eth_device_observed_at")
            if dom == "ib_val":
                for k_ib in (
                    "table_rows",
                    "unique_links",
                    "non_matching_unique_links",
                    "plane_faulty_links",
                    "plane_faulty_rows",
                ):
                    entry[k_ib] = int(art.extra_fields.get(k_ib, 0))  # type: ignore[arg-type]
            for k_ex, v_ex in art.extra_fields.items():
                entry.setdefault(k_ex, v_ex)
            domains_doc[dom] = entry

            hist = [b for b in dom_history.get(dom, []) if b != bin_name]
            hist.append(bin_name)
            dom_history[dom] = hist
        else:
            domains_doc[dom] = {
                **domains_doc.get(dom, {}),
                "state": art.state,
                "content_sha256": None,
                "bundle": None,
                "observed_at": art.observed_at,
                "bound_seq": b_seq,
                "effective_observed_seq": e_seq,
                "sync_pending": False,
                "attention": 0,
                "unverified": 0,
                "good": 0,
            }

    for dom in CANONICAL_DOMAINS:
        if dom in mark_sync_pending:
            domains_doc[dom]["sync_pending"] = True
        elif dom in prepared_ready:
            domains_doc[dom]["sync_pending"] = False

    current["ui_version"] = ui_version
    current["config_warnings"] = list(config_warnings)
    final_summary, summary_bytes = _finalize_summary_doc(current, pub_seq=next_pub_seq)
    gen_id = str(final_summary["bundle_generation_id"])

    # Collect Base64 script tags for all currently `"ready"` domains:
    script_tags: dict[str, str] = {}
    referenced_bins: set[str] = set()
    for dom in CANONICAL_DOMAINS:
        d_entry = domains_doc[dom]
        if d_entry.get("state") != "ready":
            continue
        rel_b = str(d_entry["bundle"])
        bin_name = Path(rel_b).name
        referenced_bins.add(bin_name)
        if dom in prepared_ready and prepared_ready[dom].html_script_tag is not None:
            script_tags[dom] = prepared_ready[dom].html_script_tag  # type: ignore[assignment]
        else:
            b_bytes = (monitor_dir / rel_b).read_bytes()
            script_tags[dom] = _encode_html_script_tag(dom, b_bytes, str(d_entry["content_sha256"]))

    render_fn = _default_render_self_contained_html if html_renderer is None else html_renderer
    html_bytes = render_fn(final_summary, script_tags).encode("utf-8")
    if len(html_bytes) > MAX_SELF_CONTAINED_HTML_BYTES:
        raise DomainBundleError(
            f"monitor.html size {len(html_bytes)} B exceeds 8.0 MiB limit ({MAX_SELF_CONTAINED_HTML_BYTES} B)"
        )

    # 2) Write `.publish-journal.json` FIRST (`completed=False`), then same-dir temp files for summary & HTML:
    journal_doc = {
        "schema_version": 1,
        "completed": False,
        "identity": identity.to_dict(),
        "bundle_generation_id": gen_id,
        "summary_payload": final_summary,
        "referenced_bins": sorted(referenced_bins),
        "started_at": _utc_now_iso(),
    }
    _atomic_write_same_dir(
        journal_path,
        (json.dumps(journal_doc, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        mode=0o600,
    )

    s_fd, s_tmp_str = tempfile.mkstemp(prefix=f".summary.json.{gen_id}.", suffix=".tmp", dir=str(data_dir))
    h_fd, h_tmp_str = tempfile.mkstemp(prefix=f".monitor.html.{gen_id}.", suffix=".tmp", dir=str(monitor_dir))
    s_tmp = Path(s_tmp_str)
    h_tmp = Path(h_tmp_str)
    try:
        os.fchmod(s_fd, 0o644)
        _write_all_fd(s_fd, summary_bytes, label=str(summary_path))
        os.fsync(s_fd)
        os.close(s_fd)
        s_fd = -1

        os.fchmod(h_fd, 0o644)
        _write_all_fd(h_fd, html_bytes, label=str(html_path))
        os.fsync(h_fd)
        os.close(h_fd)
        h_fd = -1

        # Strict commit order: summary.json FIRST (single authoritative commit point), then monitor.html!
        os.replace(s_tmp, summary_path)
        if _after_summary_replace_hook is not None:
            _after_summary_replace_hook()
        os.replace(h_tmp, html_path)
    finally:
        for fd_rem in (s_fd, h_fd):
            if fd_rem >= 0:
                try:
                    os.close(fd_rem)
                except OSError:
                    pass
        for tmp_rem in (s_tmp, h_tmp):
            if tmp_rem.exists():
                try:
                    tmp_rem.unlink()
                except OSError:
                    pass

    journal_doc["completed"] = True
    journal_doc["completed_at"] = _utc_now_iso()
    _atomic_write_same_dir(
        journal_path,
        (json.dumps(journal_doc, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        mode=0o600,
    )

    # 3) Retain N and N-1 generations per domain; safely GC `<= N-2` unreferenced `.bin` files:
    protected_bins = set(referenced_bins)
    for dom in CANONICAL_DOMAINS:
        hist = dom_history.get(dom, [])
        kept = hist[-2:]
        evicted = hist[:-2]
        dom_history[dom] = kept
        protected_bins.update(kept)
        for old_name in evicted:
            if old_name not in protected_bins:
                cand_old = data_dir / old_name
                try:
                    cand_old.unlink()
                except FileNotFoundError:
                    pass

    _atomic_write_same_dir(
        gen_ledger_path,
        (json.dumps(ledger, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return final_summary, gen_id


stage_domain_bundles_unlocked = _stage_and_verify_outside_lock


def publish_domain_updates_locked(
    monitor_dir_pos: Path | None = None,
    *,
    http_root: Path | None = None,
    monitor_dir: Path | None = None,
    project_dir: Path,
    bound_identity: ActiveIdentity,
    ui_version: str | None = None,
    owned_sources: Mapping[str, Mapping[str, object]] | None = None,
    owned_state_inputs: Mapping[str, Mapping[str, object]] | None = None,
    initial_bundles: Mapping[str, StagedDomainArtifact] | None = None,
    pre_staged_bundles: Mapping[str, _PreparedArtifact] | None = None,
    recompute_mixed_domains_fn: Callable[[set[str], dict[str, int]], dict[str, StagedDomainArtifact]] | None = None,
    config_warnings: list[dict[str, str]] | None = None,
    html_renderer: Callable[[Mapping[str, object], Mapping[str, str]], str] | None = None,
    _after_summary_replace_hook: Callable[[], None] | None = None,
    _fault_hook: Callable[[], None] | None = None,
) -> PublishOutcome:
    """Publish pure-data domain bundles under shared `.summary-publish.lock` with identity & convergence guards."""
    t_pub_start = time.monotonic()
    total_lock_wait_s = 0.0
    total_lock_hold_s = 0.0
    if _after_summary_replace_hook is None and _fault_hook is not None:
        _after_summary_replace_hook = _fault_hook
    eff_mon = monitor_dir_pos if monitor_dir_pos is not None else monitor_dir
    if eff_mon is not None:
        resolved_mon_dir = Path(eff_mon)
    elif http_root is not None:
        resolved_mon_dir = Path(http_root) / "monitor"
    else:
        raise DomainBundleError("publish_domain_updates_locked requires monitor_dir or http_root")
    monitor_dir = resolved_mon_dir
    data_dir = monitor_dir / "data"
    lock_path = monitor_dir / ".summary-publish.lock"
    journal_path = monitor_dir / ".publish-journal.json"
    gen_ledger_path = monitor_dir / ".bundle-generations.json"
    summary_path = data_dir / "summary.json"
    html_path = monitor_dir / "monitor.html"

    candidate_bundles: dict[str, StagedDomainArtifact] = dict(initial_bundles or {})
    pending_sources: dict[str, Mapping[str, object]] = dict(owned_sources or {})
    pending_state_inputs: dict[str, Mapping[str, object]] = dict(owned_state_inputs or {})
    cumulative_accepted: dict[str, dict[str, object]] = {}

    for attempt in range(MAX_CONVERGENCE_RETRIES + 1):
        # Step A: 100% UNLOCKED staging & verification inside <project>/99-output-monitor/.publish-staging/
        if attempt == 0 and pre_staged_bundles is not None:
            prepared = dict(pre_staged_bundles)
        else:
            prepared = _stage_and_verify_outside_lock(project_dir, candidate_bundles)

        # Step B: Acquire shared root exclusive lock (4-point monotonic timing: before_lock -> acquired -> released -> done)
        t_before_lock = time.monotonic()
        lock_fd, t_lock_acquired = _open_shared_publish_lock_timed(lock_path)
        total_lock_wait_s += max(0.0, t_lock_acquired - t_before_lock)
        exit_kwargs: dict[str, object] | None = None
        try:
            # 1) Active Identity Guard FIRST (Codex R25 §3.1): stale task writes ZERO bytes to shared layer!
            active_id = read_active_identity(monitor_dir / "status" / "active-identity.json")
            if active_id is None or active_id != bound_identity:
                _cleanup_private_staging(prepared)
                exit_kwargs = {
                    "outcome": "discarded_inactive_identity",
                    "active_identity": active_id,
                }
            else:
                # 2) Reconcile incomplete journal ONLY for matching active identity (foreign journals quarantined)
                _reconcile_incomplete_publish_journal_if_any(
                    monitor_dir,
                    journal_path,
                    summary_path,
                    html_path,
                    expected_identity=bound_identity,
                    html_renderer=html_renderer,
                )

                current = _load_existing_summary_strict(summary_path, expected_identity=bound_identity)

                # 3) Monotonic source & state_inputs merge
                accepted_sources, rejected_sources = _merge_sources_monotonic(
                    current["sources"], pending_sources  # type: ignore[arg-type]
                )
                cumulative_accepted.update(accepted_sources)
                accepted_inputs = _merge_state_inputs(
                    current["state_inputs"], pending_state_inputs  # type: ignore[arg-type]
                )
                pending_state_inputs = {}

                if attempt == 0 and pending_sources and not accepted_sources and not accepted_inputs:
                    _cleanup_private_staging(prepared)
                    exit_kwargs = {
                        "outcome": "rejected_all_stale_sources",
                        "rejected": rejected_sources,
                        "active_identity": active_id,
                    }
                elif attempt == 0 and not pending_sources and not accepted_inputs and not prepared:
                    exit_kwargs = {
                        "outcome": "noop_empty_update",
                        "summary": current,
                        "active_identity": active_id,
                    }
                else:
                    # 4) Mixed-dependency convergence check: ALWAYS exclude `stale_mixed_domains`!
                    stale_mixed_domains = _find_unconverged_mixed_domains(
                        current_sources=current["sources"],  # type: ignore[arg-type]
                        current_domains=current["domains"],  # type: ignore[arg-type]
                        candidate_bundles=prepared,
                        accepted_sources=accepted_sources,
                        has_recompute_fn=(recompute_mixed_domains_fn is not None),
                    )
                    valid_prepared = {d: a for d, a in prepared.items() if d not in stale_mixed_domains}
                    for stale_dom in stale_mixed_domains:
                        if stale_dom in prepared and prepared[stale_dom].staging_path is not None:
                            try:
                                prepared[stale_dom].staging_path.unlink()  # type: ignore[union-attr]
                            except OSError:
                                pass

                    # Retries (attempt > 0) MUST NOT regress newer ui_version or config_warnings written concurrently!
                    eff_ui_ver = (
                        str(current["ui_version"])
                        if (attempt > 0 or ui_version is None)
                        else ui_version
                    )
                    eff_cfg_warns: list[dict[str, str]] = (
                        list(current["config_warnings"])  # type: ignore[arg-type]
                        if (attempt > 0 or config_warnings is None)
                        else list(config_warnings)
                    )

                    if attempt > 0 and not valid_prepared and not stale_mixed_domains:
                        exit_kwargs = {
                            "outcome": "already_converged_by_peer",
                            "summary": current,
                            "accepted": cumulative_accepted,
                            "active_identity": active_id,
                            "bundle_generation_id": str(current.get("bundle_generation_id") or ""),
                        }
                    elif stale_mixed_domains and recompute_mixed_domains_fn is not None and attempt < MAX_CONVERGENCE_RETRIES:
                        target_seq_vector = {
                            k: int(v["effective_observed_seq"])  # type: ignore[index,arg-type]
                            for k, v in current["sources"].items()  # type: ignore[union-attr]
                        }
                        pending_sources = {}
                        if valid_prepared or attempt == 0:
                            committed_summary, gen_id = _commit_manifest_and_html_atomic(
                                monitor_dir=monitor_dir,
                                data_dir=data_dir,
                                journal_path=journal_path,
                                gen_ledger_path=gen_ledger_path,
                                summary_path=summary_path,
                                html_path=html_path,
                                identity=bound_identity,
                                current=current,
                                prepared_ready=valid_prepared,
                                ui_version=eff_ui_ver,
                                config_warnings=eff_cfg_warns,
                                mark_sync_pending=stale_mixed_domains,
                                html_renderer=html_renderer,
                                _after_summary_replace_hook=_after_summary_replace_hook,
                            )
                            _after_summary_replace_hook = None
                            current = committed_summary
                    else:
                        # Converged OR retry cap hit: NEVER commit `stale_mixed_domains` over newer published domains!
                        committed_summary, gen_id = _commit_manifest_and_html_atomic(
                            monitor_dir=monitor_dir,
                            data_dir=data_dir,
                            journal_path=journal_path,
                            gen_ledger_path=gen_ledger_path,
                            summary_path=summary_path,
                            html_path=html_path,
                            identity=bound_identity,
                            current=current,
                            prepared_ready=valid_prepared,
                            ui_version=eff_ui_ver,
                            config_warnings=eff_cfg_warns,
                            mark_sync_pending=stale_mixed_domains,
                            html_renderer=html_renderer,
                            _after_summary_replace_hook=_after_summary_replace_hook,
                        )
                        exit_kwargs = {
                            "outcome": "published",
                            "summary": committed_summary,
                            "accepted": cumulative_accepted,
                            "rejected": rejected_sources if attempt == 0 else {},
                            "active_identity": active_id,
                            "bundle_generation_id": gen_id,
                        }
        finally:
            t_lock_released = _release_shared_publish_lock_timed(lock_fd)
            total_lock_hold_s += max(0.0, t_lock_released - t_lock_acquired)

        if exit_kwargs is not None:
            t_pub_done = time.monotonic()
            wait_ms = max(0, int(round(total_lock_wait_s * 1000.0)))
            hold_ms = max(0, int(round(total_lock_hold_s * 1000.0)))
            tot_ms = max(wait_ms + hold_ms, int(round((t_pub_done - t_pub_start) * 1000.0)))
            return PublishOutcome(
                **exit_kwargs,  # type: ignore[arg-type]
                lock_wait_ms=wait_ms,
                lock_hold_ms=hold_ms,
                publish_total_ms=tot_ms,
            )

        # Step C: UNLOCKED recompute of unconverged mixed domains from latest on-disk facts
        assert recompute_mixed_domains_fn is not None
        candidate_bundles = dict(recompute_mixed_domains_fn(set(stale_mixed_domains), target_seq_vector))

    raise RuntimeError("unreachable publish convergence loop exit")


def inspect_bundle_generation_parity(monitor_dir: Path) -> dict[str, object]:
    """100% read-only inspection of `summary.json`, `monitor.html`, `.publish-journal.json` & `.bin` parity."""
    mon = Path(monitor_dir)
    summary_path = mon / "data" / "summary.json"
    html_path = mon / "monitor.html"
    journal_path = mon / ".publish-journal.json"
    id_path = mon / "status" / "active-identity.json"

    try:
        active_id = read_active_identity(id_path)
    except Exception as exc:
        return {
            "status": "ERROR",
            "parity_state": "corrupt_active_identity",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "detail": f"active-identity.json invalid: {exc}",
        }

    # Check incomplete journal (read-only, never mutates files!):
    if journal_path.is_file():
        try:
            j_doc = _loads_strict_json(journal_path.read_bytes())
            if isinstance(j_doc, Mapping) and j_doc.get("completed") is False:
                j_gen = str(j_doc.get("bundle_generation_id") or "unknown")
                scope_hint = (active_id.scope if (active_id and active_id.scope) else "prod")
                return {
                    "status": "WARN",
                    "parity_state": "interrupted_publish_pending_rollforward",
                    "bundle_generation_id": j_gen,
                    "missing_or_corrupt_bins": [],
                    "recovery_command": f"python3 -B monitor/generate-monitor-html.py --scope {scope_hint} --no-p2p-convert",
                    "detail": (
                        f"Incomplete publish journal detected (generation={j_gen}); "
                        f"next authorized publish or generate-monitor-html.py will roll forward automatically."
                    ),
                }
        except Exception as exc:
            return {
                "status": "ERROR",
                "parity_state": "corrupt_publish_journal",
                "bundle_generation_id": None,
                "missing_or_corrupt_bins": [],
                "detail": f".publish-journal.json corrupt: {exc}",
            }

    if not summary_path.is_file() and not html_path.is_file():
        return {
            "status": "OK",
            "parity_state": "uninitialized",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "detail": "Monitor bundle publication not yet initialized",
        }
    if not summary_path.is_file() or not html_path.is_file():
        return {
            "status": "ERROR",
            "parity_state": "missing_counterpart",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "detail": f"summary.json exists={summary_path.is_file()}, monitor.html exists={html_path.is_file()}",
        }

    try:
        summary_raw = summary_path.read_bytes()
        summary_doc = _loads_strict_json(summary_raw)
        html_text = html_path.read_text(encoding="utf-8", errors="strict")
    except Exception as exc:
        return {
            "status": "ERROR",
            "parity_state": "corrupt_artifact",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "detail": f"Failed reading summary.json or monitor.html: {exc}",
        }

    if not isinstance(summary_doc, Mapping):
        return {
            "status": "ERROR",
            "parity_state": "invalid_summary",
            "bundle_generation_id": None,
            "missing_or_corrupt_bins": [],
            "detail": "summary.json root is not an object",
        }

    sum_gen = str(summary_doc.get("bundle_generation_id") or "")
    m_gen = _META_GEN_RE.search(html_text)
    html_gen = m_gen.group(1) if m_gen else ""
    if not sum_gen or sum_gen != html_gen:
        return {
            "status": "ERROR",
            "parity_state": "generation_mismatch",
            "bundle_generation_id": sum_gen or None,
            "html_generation_id": html_gen or None,
            "missing_or_corrupt_bins": [],
            "detail": f"bundle_generation_id mismatch: summary.json={sum_gen!r} vs monitor.html={html_gen!r}",
        }

    embedded_scripts = {
        m.group(1): (m.group(2), m.group(3))
        for m in _SCRIPT_BUNDLE_RE.finditer(html_text)
    }
    bad_bins: list[str] = []
    domains_map = summary_doc.get("domains")
    if isinstance(domains_map, Mapping):
        for dom in CANONICAL_DOMAINS:
            d_entry = domains_map.get(dom)
            if not isinstance(d_entry, Mapping) or d_entry.get("state") != "ready":
                continue
            rel_bundle = str(d_entry.get("bundle") or "")
            exp_sha = str(d_entry.get("content_sha256") or "")
            bin_file = mon / rel_bundle
            if not bin_file.is_file():
                bad_bins.append(f"{dom}:missing_bin:{rel_bundle}")
                continue
            try:
                bin_bytes = bin_file.read_bytes()
                decode_mdb1_bytes(bin_bytes, expected_content_sha256=exp_sha)
            except Exception as exc:
                bad_bins.append(f"{dom}:corrupt_bin:{exc}")
                continue
            emb = embedded_scripts.get(dom)
            if emb is None or emb[0] != exp_sha:
                bad_bins.append(f"{dom}:html_embedded_mismatch")
                continue
            try:
                emb_bytes = base64.b64decode(emb[1], validate=True)
                decode_mdb1_bytes(emb_bytes, expected_content_sha256=exp_sha)
            except Exception as exc:
                bad_bins.append(f"{dom}:corrupt_embedded_b64:{exc}")

    if bad_bins:
        return {
            "status": "ERROR",
            "parity_state": "broken_domain_bundles",
            "bundle_generation_id": sum_gen,
            "missing_or_corrupt_bins": bad_bins,
            "detail": "Domain bundle verification failed: " + ", ".join(bad_bins),
        }

    return {
        "status": "OK",
        "parity_state": "synced",
        "bundle_generation_id": sum_gen,
        "summary_bytes": len(summary_raw),
        "summary_gzip_bytes": len(gzip.compress(summary_raw, compresslevel=6)),
        "missing_or_corrupt_bins": [],
        "detail": f"summary.json and monitor.html matched at generation {sum_gen}",
    }


# ==============================================================================
# WT-25-1D: Identity Bootstrap, HTML Shell Bundle Injection, Unified Validation,
#           9-Domain Columnar Builders & Verified SHA-256 L1/L2 Cache
# ==============================================================================

STATIC_HTML_ROW_CAP = 200
HTML_CACHE_SCHEMA_VERSION = "v3.1.28-cache-1"
LINK_RENDER_VERSION = 3  # High BER includes both warning and problem readings in cached sections.
CSV_SNAP_PARSER_VERSION = "v3.1.25-csv-1"

TOPOLOGY_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("Matching", "Matching_Links"),
    ("Loose_Matching", "Loose_Matching_Links"),
    ("Miswired", "Miswired_Links"),
    ("Down", "Down_Links"),
    ("Unconfirmed", "Unconfirmed_Links"),
    ("Undefined", "Undefined_Links"),
)
def _report_categories(with_unconfirmed: bool) -> list[tuple[str, str]]:
    # The sheet itself signals the six-class contract, even when it has no data rows.
    return [pair for pair in TOPOLOGY_CATEGORIES if with_unconfirmed or pair[0] != "Unconfirmed"]


IB_UNCHECKED_CATEGORY: tuple[str, str] = ("Unchecked", "Unchecked_Links")
DEFAULT_COLLAPSED_TOPOLOGY_CATEGORIES: frozenset[str] = frozenset({"matching", "loose_matching"})

VALIDATION_CORE_15_HEADERS: tuple[str, ...] = (
    "ID",
    "Category",
    "SU/POD",
    "SrcDevice",
    "SrcPort",
    "SrcOper",
    "Expected_DstDevice",
    "Expected_DstDevice_Alias",
    "Expected_DstPort",
    "Actual_DstDevice",
    "Actual_DstPort",
    "Detail",
    "Fix_Group",
    "Suggested_Action",
    "Source-Ref",
)

ETH_UNIFIED_VALIDATION_HEADERS: tuple[str, ...] = (
    "ID",
    "Category",
    "SU/POD",
    "Link_Type",
    "SrcDevice",
    "SrcPort",
    "SrcOper",
    "Expected_DstDevice",
    "Expected_DstDevice_Alias",
    "Expected_DstPort",
    "Actual_DstDevice",
    "Actual_DstPort",
    "B_Oper",
    "B_Remote_Host",
    "B_Remote_Port",
    "Detail",
    "Fix_Group",
    "Suggested_Action",
    "Source-Ref",
)

IB_UNIFIED_VALIDATION_HEADERS: tuple[str, ...] = (
    "ID",
    "Category",
    "SU/POD",
    "SrcDevice",
    "SrcPort_Alias",
    "SrcPort",
    "SrcOper",
    "Expected_DstDevice",
    "Expected_DstDevice_Alias",
    "Expected_DstPort_Alias",
    "Expected_DstPort",
    "Actual_DstDevice",
    "Actual_DstPort",
    "Detail",
    "Fix_Group",
    "Suggested_Action",
    "Source-Ref",
)

_XLSX_NS = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
_REL_NS = {"r": "http://schemas.openxmlformats.org/package/2006/relationships"}
_DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_TOPOLOGY_FILTER_MODES: tuple[tuple[str, str], ...] = (
    ("contains", "Contains"),
    ("not_contains", "Not Contains"),
    ("equals", "Equals"),
    ("not_equals", "Not Equals"),
    ("starts_with", "Starts With"),
    ("ends_with", "Ends With"),
    ("regex", "Regex Pattern"),
)
_UFM_PARTIAL_SUFFIX = " (Timed out, partial output)"
_UFM_PARTIAL_HTML = f'<span class="i-warn">{_UFM_PARTIAL_SUFFIX}</span>'


def compute_templates_ui_version(templates_dir: Path) -> str:
    """Compute `sha256:<hex64>` over sorted static files in `monitor/templates/`."""
    h = hashlib.sha256()
    if templates_dir.is_dir():
        for p in sorted(templates_dir.iterdir(), key=lambda x: x.name):
            if p.is_file() and not p.name.startswith("."):
                h.update(p.name.encode("utf-8") + b"\x00" + p.read_bytes() + b"\x00")
    return "sha256:" + h.hexdigest()


def ensure_active_identity_initialized(
    monitor_dir: Path,
    *,
    project: str | None,
    scope: str | None = "prod",
    ui_version: str = "sha256:" + ("0" * 64),
    html_renderer: Callable[[Mapping[str, object], Mapping[str, str]], str] | None = None,
) -> ActiveIdentity:
    """Ensure `status/active-identity.json` exists under `.summary-publish.lock` without clobbering existing epoch."""
    mon = Path(monitor_dir)
    existing = read_active_identity(mon / "status" / "active-identity.json")
    if existing is not None:
        return existing

    data_dir = mon / "data"
    status_dir = mon / "status"
    data_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
    status_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
    os.chmod(data_dir, 0o755)

    lock_fd = _open_shared_publish_lock(mon / ".summary-publish.lock")
    try:
        again = read_active_identity(status_dir / "active-identity.json")
        if again is not None:
            return again
        eff_scope = None if project is None else (scope if scope in {"prod", "air", "all"} else "all")
        new_id = ActiveIdentity(
            project=project,
            scope=eff_scope,
            activation_epoch=1,
            state="unbound" if project is None else "active",
            activated_at=_utc_now_iso(),
        )
        gen_ledger = {
            "schema_version": 1,
            "activation_epoch": 1,
            "project": project,
            "scope": eff_scope,
            "pub_seq": 0,
            "domains": {dom: [] for dom in CANONICAL_DOMAINS},
        }
        _atomic_write_same_dir(
            mon / ".bundle-generations.json",
            (json.dumps(gen_ledger, sort_keys=True, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        _atomic_write_same_dir(
            status_dir / "active-identity.json",
            (json.dumps(new_id.to_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8"),
            mode=0o644,
        )
        dom_default = "not_applicable" if project is None else "empty"
        draft = {
            "schema_version": 1,
            "state": new_id.state,
            "project": new_id.project,
            "scope": new_id.scope,
            "activation_epoch": new_id.activation_epoch,
            "model_version": BUNDLE_MODEL_VERSION,
            "ui_version": ui_version,
            "config_warnings": [],
            "sources": _initial_sources_dict(),
            "state_inputs": _initial_state_inputs_dict(),
            "domains": _initial_domains_dict(default_state=dom_default),
        }
        final_summary, summary_bytes = _finalize_summary_doc(draft, pub_seq=0)
        _atomic_write_same_dir(data_dir / "summary.json", summary_bytes, mode=0o644)
        if not (mon / "monitor.html").is_file():
            render_fn = _default_render_self_contained_html if html_renderer is None else html_renderer
            html_bytes = render_fn(final_summary, {}).encode("utf-8")
            _atomic_write_same_dir(mon / "monitor.html", html_bytes, mode=0o644)
        return new_id
    finally:
        _release_shared_publish_lock(lock_fd)


def inject_bundles_into_shell_html(
    shell_html: str,
    summary_doc: Mapping[str, object],
    script_tags_by_domain: Mapping[str, str],
    *,
    config_warnings: list[dict[str, str]] | None = None,
) -> str:
    """Inject `<meta name="monitor-bundle-generation">`, config warning banner, summary manifest & `MDB1` tags."""
    gen_id = html_mod.escape(str(summary_doc.get("bundle_generation_id") or ""), quote=True)
    meta_tag = f'<meta name="monitor-bundle-generation" content="{gen_id}">'
    out = shell_html
    if summary_doc.get("published_at"):
        generated = html_mod.escape(str(summary_doc["published_at"]))
        out = re.sub(r'(<span id="monitor-generated" class="meta">Generated: )[^<]*',
                     lambda m: m[1] + generated, out, count=1)
    if 'name="monitor-bundle-generation"' in out:
        out = _META_GEN_RE.sub(meta_tag, out, count=1)
    elif '<meta charset="UTF-8">' in out:
        out = out.replace('<meta charset="UTF-8">', f'<meta charset="UTF-8">\n{meta_tag}', 1)
    elif "<head>" in out:
        out = out.replace("<head>", f"<head>\n{meta_tag}", 1)

    warns = config_warnings if config_warnings is not None else list(summary_doc.get("config_warnings") or [])  # type: ignore[arg-type]
    if warns and 'id="monitor-config-warnings"' not in out:
        items_html = "; ".join(
            html_mod.escape(str(w.get("message") or f"{w.get('field')}: fallback {w.get('fallback')}"))
            for w in warns if isinstance(w, Mapping)
        )
        if items_html:
            banner = (
                f'<div id="monitor-config-warnings" class="config-warning-banner" role="alert">'
                f"<strong>Configuration Fallback Notice:</strong> {items_html}</div>\n"
            )
            anchor = '<div id="factory-credentials-warning"'
            if anchor in out:
                out = out.replace(anchor, banner + anchor, 1)
            elif "<body>" in out:
                out = out.replace("<body>", "<body>\n" + banner, 1)

    summary_json = (
        json.dumps(summary_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        .replace("</", "<\\/")
    )
    manifest_tag = f'<script type="application/json" id="monitor-summary-manifest">{summary_json}</script>'
    ordered_scripts = [manifest_tag] + [
        script_tags_by_domain[dom]
        for dom in CANONICAL_DOMAINS
        if dom in script_tags_by_domain
    ]
    payload_block = "\n".join(ordered_scripts) + "\n"
    app_script_idx = out.rfind("\n<script>\n")
    if app_script_idx >= 0:
        out = out[:app_script_idx + 1] + payload_block + out[app_script_idx + 1:]
    elif "</body>" in out:
        out = out.replace("</body>", payload_block + "</body>", 1)
    else:
        out = out + "\n" + payload_block
    return out


_XLSX_URI = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_X_SI = f"{{{_XLSX_URI}}}si"
_X_T = f"{{{_XLSX_URI}}}t"
_X_V = f"{{{_XLSX_URI}}}v"
_X_SHEET_DATA = f"{{{_XLSX_URI}}}sheetData"
_X_ROW = f"{{{_XLSX_URI}}}row"
_X_C = f"{{{_XLSX_URI}}}c"


def _xlsx_col_index(cell_ref: str) -> int:
    val = 0
    for ch in cell_ref:
        o = ord(ch)
        if 65 <= o <= 90:
            val = val * 26 + o - 64
        elif 97 <= o <= 122:
            val = val * 26 + o - 96
        else:
            break
    return (val - 1) if val else 0


def _xlsx_cell_value(cell: ET.Element, shared_strings: list[str]) -> object:
    cell_type = cell.get("t", "")
    if cell_type == "inlineStr":
        return "".join(node.text or "" for node in cell.iter(_X_T))
    value_node = None
    for sub in cell:
        if sub.tag == _X_V:
            value_node = sub
            break
    if value_node is None or value_node.text is None:
        return ""
    raw = value_node.text
    if cell_type == "s":
        try:
            return shared_strings[int(raw)]
        except (ValueError, IndexError):
            return raw
    if cell_type in {"str", "e"}:
        return raw
    if cell_type == "b":
        return "Yes" if raw == "1" else "No"
    if raw.isdigit():
        return int(raw)
    try:
        number = float(raw)
        return int(number) if number.is_integer() else number
    except ValueError:
        return raw


def read_xlsx_tables_stdlib(path: Path, *, only_sheets: set[str] | None = None) -> dict[str, list[list[object]]]:
    """Read `.xlsx` worksheet cells and cached formula values using Python stdlib only."""
    with zipfile.ZipFile(path) as archive:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in archive.namelist():
            shared_root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
            shared_strings = [
                "".join(node.text or "" for node in item.iter(_X_T))
                for item in shared_root
                if item.tag == _X_SI
            ]
        workbook = ET.fromstring(archive.read("xl/workbook.xml"))
        relationships = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        targets = {
            rel.get("Id", ""): rel.get("Target", "")
            for rel in relationships.findall("r:Relationship", _REL_NS)
        }
        tables: dict[str, list[list[object]]] = {}
        for sheet in workbook.findall("x:sheets/x:sheet", _XLSX_NS):
            name = sheet.get("name", "")
            if only_sheets is not None and name not in only_sheets:
                continue
            target = targets.get(sheet.get(f"{{{_DOC_REL}}}id", ""), "")
            if not target:
                continue
            member = target.lstrip("/")
            root = ET.fromstring(archive.read(member if member.startswith("xl/") else f"xl/{member}"))
            rows: list[list[object]] = []
            sheet_data = root.find(_X_SHEET_DATA)
            if sheet_data is not None:
                for row in sheet_data:
                    if row.tag != _X_ROW:
                        continue
                    values: dict[int, object] = {}
                    max_col = -1
                    for c in row:
                        if c.tag == _X_C:
                            ci = _xlsx_col_index(c.get("r", "A1"))
                            values[ci] = _xlsx_cell_value(c, shared_strings)
                            if ci > max_col:
                                max_col = ci
                    if max_col >= 0:
                        rows.append([values.get(i, "") for i in range(max_col + 1)])
            tables[name] = rows
        return tables


def merge_topology_headers(header_lists: list[list[str]]) -> list[str]:
    """Merge topology sheet header lists preserving order without inventing absent columns."""
    non_empty = [[str(col) for col in hdrs] for hdrs in header_lists if hdrs]
    if not non_empty:
        return []
    merged = list(max(non_empty, key=len))
    for hdrs in non_empty:
        for idx, col in enumerate(hdrs):
            norm = col.strip().casefold()
            if any(existing.strip().casefold() == norm for existing in merged):
                continue
            if norm == "su/pod":
                merged.insert(0, col)
                continue
            inserted = False
            if idx > 0:
                prev_norm = hdrs[idx - 1].strip().casefold()
                for pos, existing in enumerate(merged):
                    if existing.strip().casefold() == prev_norm:
                        merged.insert(pos + 1, col)
                        inserted = True
                        break
            if not inserted and idx + 1 < len(hdrs):
                next_norm = hdrs[idx + 1].strip().casefold()
                for pos, existing in enumerate(merged):
                    if existing.strip().casefold() == next_norm:
                        merged.insert(pos, col)
                        inserted = True
                        break
            if not inserted:
                merged.append(col)
    trailing_map = {h.strip().casefold(): h for h in merged if h.strip().casefold() in {"fix_group", "suggested_action"}}
    if trailing_map:
        merged = [h for h in merged if h.strip().casefold() not in {"fix_group", "suggested_action"}]
        for canonical_key in ("fix_group", "suggested_action"):
            if canonical_key in trailing_map:
                merged.append(trailing_map[canonical_key])
    return merged


def align_topology_row(row: list[object], source_headers: list[str], target_headers: list[str]) -> list[object]:
    """Align a topology row to `target_headers` by column name; missing columns become `""`."""
    if not target_headers:
        return list(row)
    src_norms = [str(h).strip().casefold() for h in source_headers]
    tgt_norms = [str(h).strip().casefold() for h in target_headers]
    if src_norms == tgt_norms:
        return [row[i] if i < len(row) else "" for i in range(len(target_headers))]
    buckets: dict[str, list[object]] = {}
    for col_idx, norm in enumerate(src_norms):
        buckets.setdefault(norm, []).append(row[col_idx] if col_idx < len(row) else "")
    used: dict[str, int] = {}
    aligned: list[object] = []
    for norm in tgt_norms:
        vals = buckets.get(norm)
        pos = used.get(norm, 0)
        if vals is not None and pos < len(vals):
            aligned.append(vals[pos])
            used[norm] = pos + 1
        else:
            aligned.append("")
    return aligned


def _norm_col_token(raw: object) -> str:
    return re.sub(r"[\s_-]+", "_", str(raw or "").strip().casefold()).strip("_")


def _missing_down_evidence(status: str, detail: str) -> bool:
    return bool(re.search(r"\b(?:UNVERIFIED_)?MISSING_(?:INTERFACE|DEVICE)\b",
                          f"{status} {detail}", re.IGNORECASE))


def _classify_down_substatus(row: Sequence[object], headers: Sequence[str]) -> str:
    hmap = {_norm_col_token(h): idx for idx, h in enumerate(headers)}
    def _cell(*names: str) -> str:
        for nm in names:
            idx = hmap.get(nm)
            if idx is not None and idx < len(row):
                txt = str(row[idx] or "").strip()
                if txt:
                    return txt
        return ""

    status = _cell("status")
    detail = _cell("detail", "reason")
    oper = _cell("srcoper", "a_oper", "oper_status", "oper")
    comb = f"{status} {detail}".upper()
    if _missing_down_evidence(status, detail):
        return "UNVERIFIED_MISSING_INTERFACE"
    if oper.casefold() in {"down", "polling", "disabled", "no-carrier"} or "DOWN" in comb:
        return "CONFIRMED_DOWN"
    return "UNKNOWN_DOWN_SUBSTATUS"


def _extract_base_link_id(raw_id: object, fallback_key: str) -> str:
    txt = str(raw_id or "").strip()
    if not txt or txt == "-":
        return fallback_key
    m = re.match(r"^[A-Za-z]+\d+\s*\(([^()]+)\)$", txt)
    return m.group(1).strip() if m else txt


def compute_ib_validation_denominators(
    sections: Sequence[Mapping[str, object]],
    *,
    plane_faulty_sheet_rows: Sequence[Sequence[object]] = (),
    plane_faulty_headers: Sequence[str] = (),
    summary_map: Mapping[str, object] | None = None,
) -> dict[str, int]:
    """Compute IB classified row vs unique-ID vs independent `Plane_Faulty_Links` denominators (`R25-06`)."""
    all_ids: set[str] = set()
    non_match_ids: set[str] = set()
    table_rows = 0
    non_matching_rows = 0
    for sec in sections:
        lbl = str(sec.get("label") or "")
        if lbl not in {"Matching", "Loose_Matching", "Miswired", "Down", "Unconfirmed", "Undefined"}:
            continue
        hdrs = [str(h) for h in (sec.get("headers") or [])]
        hmap = {_norm_col_token(h): idx for idx, h in enumerate(hdrs)}
        id_idx = hmap.get("id")
        sd_idx = hmap.get("srcdevice", hmap.get("device"))
        sp_idx = hmap.get("srcport", hmap.get("port"))
        dd_idx = hmap.get("expected_dstdevice", hmap.get("dstdevice"))
        dp_idx = hmap.get("expected_dstport", hmap.get("dstport"))
        s_rows = list(sec.get("rows") or [])  # type: ignore[arg-type]
        table_rows += len(s_rows)
        is_attn = lbl in {"Miswired", "Down", "Unconfirmed", "Undefined"}
        if is_attn:
            non_matching_rows += len(s_rows)
        for r_i, row in enumerate(s_rows):
            r_seq = list(row) if isinstance(row, (list, tuple)) else []
            a_ep = (
                str(r_seq[sd_idx] if sd_idx is not None and sd_idx < len(r_seq) else "").strip().casefold(),
                str(r_seq[sp_idx] if sp_idx is not None and sp_idx < len(r_seq) else "").strip().casefold(),
            )
            z_ep = (
                str(r_seq[dd_idx] if dd_idx is not None and dd_idx < len(r_seq) else "").strip().casefold(),
                str(r_seq[dp_idx] if dp_idx is not None and dp_idx < len(r_seq) else "").strip().casefold(),
            )
            pair_fb = f"pair:{min(a_ep, z_ep)}<->{max(a_ep, z_ep)}" if (any(a_ep) or any(z_ep)) else f"{lbl}:{r_i}"
            raw_id = r_seq[id_idx] if (id_idx is not None and id_idx < len(r_seq)) else ""
            uid = _extract_base_link_id(raw_id, pair_fb)
            all_ids.add(uid)
            if is_attn:
                non_match_ids.add(uid)

    pf_rows = len(plane_faulty_sheet_rows)
    pf_pairs: set[tuple[tuple[str, str], tuple[str, str]]] = set()
    if plane_faulty_sheet_rows:
        pf_hmap = {_norm_col_token(h): idx for idx, h in enumerate(plane_faulty_headers)}
        sd = pf_hmap.get("srcdevice", pf_hmap.get("nodename1", 0))
        sp = pf_hmap.get("srcport", pf_hmap.get("port1", 1))
        dd = pf_hmap.get("dstdevice", pf_hmap.get("nodename2", 2))
        dp = pf_hmap.get("dstport", pf_hmap.get("port2", 3))
        for r_i, r_pf in enumerate(plane_faulty_sheet_rows):
            ep1 = (
                str(r_pf[sd] if sd < len(r_pf) else f"u{r_i}").strip().casefold(),
                re.sub(r"pl\d+$", "", str(r_pf[sp] if sp < len(r_pf) else "").strip().casefold()),
            )
            ep2 = (
                str(r_pf[dd] if dd < len(r_pf) else f"v{r_i}").strip().casefold(),
                re.sub(r"pl\d+$", "", str(r_pf[dp] if dp < len(r_pf) else "").strip().casefold()),
            )
            pf_pairs.add((min(ep1, ep2), max(ep1, ep2)))
    pf_links = len(pf_pairs)
    if pf_links == 0 and isinstance(summary_map, Mapping):
        for k_pf in ("Plane Faulty Unique Links", "Plane Faulty Links", "Plane_Faulty_Links"):
            if k_pf in summary_map:
                try:
                    pf_links = max(0, int(str(summary_map[k_pf]).strip()))
                    break
                except ValueError:
                    pass
    return {
        "table_rows": table_rows,
        "unique_links": len(all_ids),
        "non_matching_rows": non_matching_rows,
        "non_matching_unique_links": len(non_match_ids),
        "plane_faulty_links": pf_links,
        "plane_faulty_rows": pf_rows,
    }


_TOPOLOGY_REPORT_NEEDED_SHEETS = frozenset({
    "P2P_Link_Table",
    "Summary",
    "Matching_Links",
    "Loose_Matching_Links",
    "Miswired_Links",
    "Down_Links",
    "Missing_Links",
    "Unconfirmed_Links",
    "Undefined_Links",
    "Unchecked_Links",
    "Plane_Faulty_Links",
})


def _undefined_with_report_plan(
    tables: Mapping[str, list[list[object]]],
) -> list[list[object]]:
    """Attach planned peers by local endpoint, using only this validation workbook."""
    rows = tables.get("Undefined_Links", [])
    plan = tables.get("P2P_Link_Table", [])
    if len(rows) < 2 or len(plan) < 2:
        return rows

    def fields(header):
        return {_norm_col_token(h): i for i, h in enumerate(header)}

    def cell(row, cols, *names):
        for name in names:
            i = cols.get(name)
            if i is not None and i < len(row):
                text = str(row[i] or "").strip()
                if text and text != "-":
                    return text
        return ""

    # The IB report may use a FQDN in the observation and a short switch name
    # in the plan. Never choose between two plans for the same local port.
    def endpoint(device, port):
        return device.split(".", 1)[0].casefold(), port.casefold()

    by_port = {}
    cols = fields(plan[0])
    for row in plan[1:]:
        left = (cell(row, cols, "device_a", "srcdevice"), cell(row, cols, "interface_a", "srcport"),
                cell(row, cols, "srcport_alias"))
        right = (cell(row, cols, "device_b", "dstdevice"), cell(row, cols, "interface_b", "dstport"),
                 cell(row, cols, "dstport_alias"))
        if not all((*left[:2], *right[:2])):
            continue
        for local, peer in ((left, right), (right, left)):
            by_port.setdefault(endpoint(*local[:2]), set()).add(
                (local[0], local[2], *peer, cell(row, cols, "source_ref")))
    if not by_port:
        return rows

    # Alias values must also come from the workbook, never from a newer live CSV.
    aliases = {}
    for sheet in ("Matching_Links", "Loose_Matching_Links", "Miswired_Links", "Down_Links", "Missing_Links", "Unconfirmed_Links"):
        block = tables.get(sheet)
        if not block:
            continue
        hdr = fields(block[0])
        for row in block[1:]:
            name = cell(row, hdr, "expected_device_b", "expected_dstdevice", "dstdevice")
            alias = cell(row, hdr, "expected_dstdevice_alias", "dstdevice_alias")
            if name and alias:
                aliases.setdefault(name.casefold(), set()).add(alias)

    header = list(rows[0])
    cols = fields(header)
    extra = ["Expected_DstDevice", "Expected_DstDevice_Alias", "Expected_DstPort", "Source-Ref"]
    if "srcport" in cols:
        extra.extend(["SrcPort_Alias", "Expected_DstPort_Alias"])
    header.extend(name for name in extra if _norm_col_token(name) not in cols)
    cols = fields(header)
    out = [header]
    for original in rows[1:]:
        row = list(original) + [""] * (len(header) - len(original))
        out.append(row)
        dev, port = cell(row, cols, "device", "srcdevice"), cell(row, cols, "interface", "srcport")
        choices = by_port.get(endpoint(dev, port), ())
        if len(choices) != 1:
            continue
        local, local_alias, peer, remote_port, remote_alias, ref = next(iter(choices))
        if "." in dev and "." in local and dev.casefold() != local.casefold():
            continue
        if cell(row, cols, "expected_dstdevice", "expected_device_b") or cell(row, cols, "expected_dstport", "expected_interface_b"):
            continue
        names = aliases.get(peer.casefold(), ())
        for key, value in (
            ("expected_dstdevice", peer), ("expected_dstport", remote_port),
            ("expected_dstdevice_alias", next(iter(names)) if len(names) == 1 else ""),
            ("source_ref", ref), ("srcport_alias", local_alias), ("expected_dstport_alias", remote_alias),
        ):
            if key in cols and not cell(row, cols, key):
                row[cols[key]] = value
    return out


def load_topology_report_impl(
    path: Path,
    *,
    network: str = "",
    row_sort_key_fn: Callable[[list[object], list[str]], object],
    ascii_fn: Callable[[object], str],
) -> dict[str, object]:
    """Load one ETH or IB topology validation `.xlsx` compatible with both `Down_Links` and `Missing_Links`."""
    tables = read_xlsx_tables_stdlib(path, only_sheets=set(_TOPOLOGY_REPORT_NEEDED_SHEETS))
    tables["Undefined_Links"] = _undefined_with_report_plan(tables)
    summary_rows = tables.get("Summary", [])
    summary = {
        str(row[0]).strip(): row[1] if len(row) > 1 else ""
        for row in summary_rows[1:] if row and str(row[0]).strip()
    }
    legacy_unsplit_loose = "Loose_Matching_Links" not in tables
    legacy_missing_sheet = ("Down_Links" not in tables) and ("Missing_Links" in tables)

    sections: list[dict[str, object]] = []
    counts: dict[str, int] = {}
    down_subcounts = {"CONFIRMED_DOWN": 0, "UNVERIFIED_MISSING_INTERFACE": 0, "UNKNOWN_DOWN_SUBSTATUS": 0}

    sheet_specs = _report_categories("Unconfirmed_Links" in tables)
    if network == "infiniband" and IB_UNCHECKED_CATEGORY[1] in tables:
        sheet_specs.append(IB_UNCHECKED_CATEGORY)

    for label, canonical_sheet in sheet_specs:
        if label == "Down":
            actual_sheet = "Down_Links" if "Down_Links" in tables else ("Missing_Links" if "Missing_Links" in tables else "Down_Links")
            rows = tables.get(actual_sheet, [])
        else:
            actual_sheet = canonical_sheet
            rows = tables.get(canonical_sheet, [])
        headers = [str(v) for v in rows[0]] if rows else []
        data_rows = sorted(
            rows[1:] if rows else [],
            key=lambda r, hdrs=headers: row_sort_key_fn(r, hdrs),
        )
        if label == "Down":
            for d_row in data_rows:
                sub_k = _classify_down_substatus(d_row, headers)
                down_subcounts[sub_k] = down_subcounts.get(sub_k, 0) + 1
        counts[label] = len(data_rows)
        sections.append({
            "label": label,
            "sheet": canonical_sheet,
            "source_sheet": actual_sheet,
            "headers": headers,
            "rows": data_rows,
        })

    pf_table = tables.get("Plane_Faulty_Links", []) if network == "infiniband" else []
    pf_headers = [str(v) for v in pf_table[0]] if pf_table else []
    pf_rows = pf_table[1:] if len(pf_table) > 1 else []
    ib_denoms = (
        compute_ib_validation_denominators(
            sections,
            plane_faulty_sheet_rows=pf_rows,
            plane_faulty_headers=pf_headers,
            summary_map=summary,
        )
        if network == "infiniband"
        else {}
    )

    result = str(summary.get("Validation Result") or "").strip().upper()
    if not result:
        # Loose_Matching NEVER counts as FAIL!
        result = (
            "PASS"
            if all(counts.get(lbl, 0) == 0 for lbl in ("Miswired", "Down", "Unconfirmed", "Undefined"))
            else "FAIL"
        )
    if result == "PASS" and counts.get("Unchecked"):
        result = "INCOMPLETE"
    return {
        "path": path,
        "source": path.name,
        "href": "99-output-p2p/" + quote(path.name),
        "generated": ascii_fn(summary.get("Generated Local") or summary.get("Generated UTC") or "-"),
        "result": result,
        "summary": summary,
        "sections": sections,
        "counts": counts,
        "legacy_unsplit_loose": legacy_unsplit_loose,
        "legacy_missing_sheet": legacy_missing_sheet,
        "down_subcounts": down_subcounts,
        "plane_faulty": {"headers": pf_headers, "rows": pf_rows},
        "ib_denominators": ib_denoms,
    }


def load_topology_validation_impl(
    directory: Path,
    network: str,
    scope: str,
    *,
    archive_time_fn: Callable[[Path], datetime | None],
    display_tz: tzinfo,
    find_reports_fn: Callable[[Path, str], list[Path]],
    selected_envs_fn: Callable[[str], tuple[str, ...]],
    load_report_fn: Callable[[Path], dict[str, object]],
    report_envs_fn: Callable[[dict[str, object]], set[str]],
    row_env_fn: Callable[[list[object]], str],
    row_sort_key_fn: Callable[[list[object], list[str]], object],
    ufm_collection_fn: Callable[[Path], str],
    cache: VerifiedSnapshotHtmlCache | None = None,
) -> dict[str, object]:
    """Select latest AIR/Production validation reports and merge report categories by environment."""
    paths = find_reports_fn(directory, network)
    if not paths:
        return {
            "path": None,
            "source": "(No Data)",
            "generated": "-",
            "result": "NO DATA",
            "summary": {},
            "sections": [],
            "counts": {},
            "sources": {},
            "downloads": [],
            "legacy_unsplit_loose": False,
            "down_subcounts": {"CONFIRMED_DOWN": 0, "UNVERIFIED_MISSING_INTERFACE": 0, "UNKNOWN_DOWN_SUBSTATUS": 0},
            "ib_denominators": {},
        }
    environments = selected_envs_fn(scope)
    selected: dict[str, dict[str, object]] = {}
    for p in paths:
        rep = cache.load_or_parse_xlsx_report(p, network=network, load_report_fn=load_report_fn) if cache is not None else load_report_fn(p)
        for env in report_envs_fn(rep):
            if env in environments:
                selected.setdefault(env, rep)
        if len(selected) == len(environments):
            break

    sections: list[dict[str, object]] = []
    counts: dict[str, int] = {}
    down_subcounts = {"CONFIRMED_DOWN": 0, "UNVERIFIED_MISSING_INTERFACE": 0, "UNKNOWN_DOWN_SUBSTATUS": 0}
    has_unchecked = any("Unchecked" in (rep.get("counts") or {}) for rep in selected.values())  # type: ignore[operator]
    has_pending = any("Unconfirmed" in (rep.get("counts") or {}) for rep in selected.values())
    sheet_specs = _report_categories(has_pending) + ([IB_UNCHECKED_CATEGORY] if has_unchecked else [])

    for label, sheet_name in sheet_specs:
        env_entries: list[tuple[str, list[str], list[list[object]]]] = []
        for env in environments:
            rep = selected.get(env)
            if rep is None:
                continue
            sec = next((s for s in (rep.get("sections") or []) if s["label"] == label), None)  # type: ignore[index,union-attr]
            if sec is None:
                continue
            rep_envs = report_envs_fn(rep)
            sel_rows = [r for r in sec["rows"] if rep_envs == {env} or row_env_fn(r) == env]  # type: ignore[index]
            env_entries.append((env, list(sec["headers"]), sel_rows))  # type: ignore[index]
        headers = merge_topology_headers([sh for _, sh, _ in env_entries])
        rows: list[list[object]] = []
        environment_rows: dict[str, list[list[object]]] = {"air": [], "production": []}
        for env, sh, sel_rows in env_entries:
            aligned = sorted(
                [align_topology_row(r, sh, headers) for r in sel_rows],
                key=lambda r, hdrs=headers: row_sort_key_fn(r, hdrs),
            )
            environment_rows[env].extend(aligned)
            rows.extend(aligned)
        if len(env_entries) > 1:
            rows.sort(key=lambda r, hdrs=headers: row_sort_key_fn(r, hdrs))
        if label == "Down":
            for d_row in rows:
                sub_k = _classify_down_substatus(d_row, headers)
                down_subcounts[sub_k] = down_subcounts.get(sub_k, 0) + 1
        counts[label] = len(rows)
        sections.append({
            "label": label,
            "sheet": sheet_name,
            "headers": headers,
            "rows": rows,
            "environment_rows": environment_rows,
        })

    unique_reports: list[dict[str, object]] = []
    seen_sources: set[str] = set()
    for env in environments:
        rep = selected.get(env)
        if rep and str(rep["source"]) not in seen_sources:
            unique_reports.append(rep)
            seen_sources.add(str(rep["source"]))

    results = {str(rep["result"]) for rep in unique_reports}
    result = (
        "FAIL"
        if "FAIL" in results
        else (
            "ERROR"
            if "ERROR" in results
            else (
                "INCOMPLETE"
                if "Unchecked" in counts and (counts["Unchecked"] or "INCOMPLETE" in results)
                else ("PASS" if results and results == {"PASS"} else "NO DATA")
            )
        )
    )
    source_labels = {env: str(rep["source"]) for env, rep in selected.items()}
    generated_labels = {env: str(rep["generated"]) for env, rep in selected.items()}
    source = "; ".join(
        f'{"AIR" if env == "air" else "Production"}: {source_labels[env]}'
        for env in environments if env in source_labels
    )
    generated = "; ".join(
        f'{"AIR" if env == "air" else "Production"}: {generated_labels[env]}'
        for env in environments if env in generated_labels
    )
    downloads = [
        {
            "label": "/".join(
                "AIR" if env == "air" else "Production"
                for env, sel_rep in selected.items() if sel_rep is rep
            ),
            "href": str(rep["href"]),
        }
        for rep in unique_reports
    ]
    first_report = unique_reports[0] if unique_reports else None
    collection = "; ".join(
        filter(None, (ufm_collection_fn(Path(rep["path"])) for rep in unique_reports if rep.get("path")))  # type: ignore[arg-type]
    )

    pf_rows_merged: list[list[object]] = []
    pf_headers_merged: list[str] = []
    if network == "infiniband":
        for rep in unique_reports:
            pf_info = rep.get("plane_faulty")
            if isinstance(pf_info, Mapping) and pf_info.get("rows"):
                if not pf_headers_merged:
                    pf_headers_merged = list(pf_info.get("headers") or [])  # type: ignore[arg-type]
                pf_rows_merged.extend(list(pf_info.get("rows") or []))  # type: ignore[arg-type]
    ib_denoms = (
        compute_ib_validation_denominators(
            sections,
            plane_faulty_sheet_rows=pf_rows_merged,
            plane_faulty_headers=pf_headers_merged,
            summary_map=(first_report.get("summary") if isinstance(first_report, Mapping) else None),  # type: ignore[arg-type]
        )
        if network == "infiniband"
        else {}
    )
    legacy_unsplit_loose = any(bool(rep.get("legacy_unsplit_loose")) for rep in unique_reports)

    # Reports may be regenerated long after collection. Never use the report
    # timestamp or a newer Link run as a substitute for the Device archive.
    batches = []
    if network in {"ethernet", "spx"}:
        for env in environments:
            summary = selected.get(env, {}).get("summary")
            if isinstance(summary, Mapping) and summary.get("Collection Archive"):
                archive = Path(str(summary["Collection Archive"]))
                # A local FDB replay retains the original LLDP batch before "-fdb-".
                # Its second timestamp is the bridge capture, not the device batch.
                batch = re.fullmatch(
                    r"(\d{8}-\d{4})-fdb-\d{8}-\d{6}(?:-sim\d+)?-(prod|air)\.tar\.gz",
                    archive.name, re.IGNORECASE,
                )
                if batch:
                    archive = Path(f"{batch[1]}-{batch[2]}.tar.gz")
                stamp = archive_time_fn(archive)
                if stamp is not None:
                    label = "AIR" if env == "air" else "Production"
                    batches.append(f"{label}: {stamp.astimezone(display_tz).isoformat(' ', timespec='minutes')}")
    return {
        **({"eth_device_observed_at": "; ".join(batches) or None} if network in {"ethernet", "spx"} else {}),
        "path": first_report["path"] if first_report else None,
        "collection": collection,
        "source": source or "(No Data)",
        "generated": generated or "-",
        "result": result,
        "summary": dict(first_report.get("summary") or {}) if first_report else {},  # type: ignore[arg-type]
        "sections": sections,
        "counts": counts,
        "sources": source_labels,
        "downloads": downloads,
        "legacy_unsplit_loose": legacy_unsplit_loose,
        "down_subcounts": down_subcounts,
        "plane_faulty": {"headers": pf_headers_merged, "rows": pf_rows_merged},
        "ib_denominators": ib_denoms,
    }


def topology_th_class(header: str, label: str = "") -> str:
    """Return semantic 6-group header class `th-val-*` for unified or legacy validation headers."""
    tok = _norm_col_token(header)
    cat = label.strip().casefold()
    if tok in {"id", "link_id", "fault_id", "category", "su_pod"} or header.strip().casefold() == "su/pod":
        return "th-val-su"
    if tok.startswith("src") or tok in {
        "link_type", "status", "device_a", "interface_a", "a_oper", "device", "interface", "oper_status",
    }:
        return "th-val-src"
    if tok.startswith("expected") or (cat == "matching" and tok.startswith("dst")):
        return "th-val-exp"
    if (
        tok.startswith("actual")
        or tok in {
            "a_remote_host", "a_remote_port", "b_oper", "b_remote_host", "b_remote_port",
            "lldp_remote_host", "lldp_remote_port",
        }
        or (cat != "matching" and tok.startswith("dst"))
    ):
        return "th-val-act"
    if tok in {"detail", "reason", "fix_group", "suggested_action", "source_ref"}:
        return "th-val-fix"
    return ""


def _canonical_category_display(label: str) -> str:
    norm = _norm_col_token(label)
    if norm in {"missing", "down", "down_links", "missing_links"}:
        return "Down"
    if norm in {"loose_matching", "loose_matching_links", "loose"}:
        return "Loose_Matching"
    if norm in {"matching", "matching_links"}:
        return "Matching"
    if norm in {"miswired", "miswired_links"}:
        return "Miswired"
    if norm in {"unconfirmed", "unconfirmed_links"}:
        return "Unconfirmed"
    if norm in {"undefined", "undefined_links"}:
        return "Undefined"
    if norm in {"unchecked", "unchecked_links"}:
        return "Unchecked"
    return label.strip() or "Undefined"


def _canonical_category_slug(label: str) -> str:
    return _canonical_category_display(label).lower()


def normalize_topology_row_to_unified(
    row: Sequence[object],
    source_headers: Sequence[str],
    *,
    category_label: str,
    network: str,
    ascii_fn: Callable[[object], str],
    fault_map: Mapping[str, Mapping[str, str]] | None = None,
    alias_map: Mapping[str, str] | None = None,
    link_id_ledger_mod: object = None,
) -> tuple[dict[str, str], str]:
    """Losslessly project any legacy or v3.1.25 topology row onto unified ETH (19-col) / IB (17-col) schema."""
    cat_disp = _canonical_category_display(category_label)
    is_ib = network in {"ib", "infiniband"}
    hmap: dict[str, int] = {}
    for idx, raw_h in enumerate(source_headers):
        tok = _norm_col_token(raw_h)
        if tok and tok != "operator_action" and tok not in hmap:
            hmap[tok] = idx
        raw_low = str(raw_h or "").strip().casefold()
        if raw_low == "su/pod" and "su_pod" not in hmap:
            hmap["su_pod"] = idx

    def _pick(*keys: str) -> str:
        for k in keys:
            if not k:
                continue
            pos = hmap.get(k)
            if pos is not None and pos < len(row):
                txt = ascii_fn(row[pos]).strip()
                if txt and txt != "-":
                    return txt
        return ""

    raw_status = _pick("status")
    raw_id = _pick("id", "link_id", "fault_id")
    su_pod = _pick("su_pod") or "-"
    src_dev = _pick("srcdevice", "device_a", "device", "a_node", "src") or "-"
    src_port = _pick("srcport", "interface_a", "interface", "port", "a_port") or "-"
    raw_oper = _pick("srcoper", "a_oper", "oper_status", "oper", "physportstate", "portstate")
    if not raw_oper and is_ib and raw_status.casefold() in {"active", "down", "polling", "init", "armed"}:
        raw_oper = raw_status
    src_oper = raw_oper or "-"

    # Expected destination fields: NEVER backfill Expected_DstDevice_Alias from live 04-device-aliases.csv!
    exp_alias = _pick("expected_dstdevice_alias", "dstdevice_alias") or "-"
    if cat_disp == "Undefined":
        exp_dev = _pick("expected_dstdevice", "expected_device_b") or "-"
        exp_port = _pick("expected_dstport", "expected_interface_b") or "-"
    elif cat_disp in {"Matching", "Unchecked"}:
        exp_dev = _pick("expected_dstdevice", "expected_device_b", "dstdevice", "z_node") or "-"
        exp_port = _pick("expected_dstport", "expected_interface_b", "dstport", "z_port") or "-"
    else:
        exp_dev = _pick("expected_dstdevice", "expected_device_b", "z_node") or "-"
        exp_port = _pick("expected_dstport", "expected_interface_b", "z_port") or "-"

    # Actual destination fields:
    # IRON LAW (R25-35): Loose_Matching MUST preserve raw observed placeholder (e.g. `scout`, `FDB:<mac>`)
    # and MUST NEVER copy `Expected_DstDevice` into `Actual_DstDevice`!
    if cat_disp == "Loose_Matching":
        act_dev = _pick("actual_dstdevice", "a_remote_host", "lldp_remote_host") or "-"
        act_port = _pick("actual_dstport", "a_remote_port", "lldp_remote_port") or "-"
    elif cat_disp == "Matching":
        act_dev = _pick("actual_dstdevice", "a_remote_host", "lldp_remote_host", "dstdevice") or "-"
        act_port = _pick("actual_dstport", "a_remote_port", "lldp_remote_port", "dstport") or "-"
    elif cat_disp in {"Down", "Unchecked"}:
        act_dev = _pick("actual_dstdevice", "a_remote_host", "lldp_remote_host") or "-"
        act_port = _pick("actual_dstport", "a_remote_port", "lldp_remote_port") or "-"
    elif cat_disp == "Undefined":
        act_dev = _pick("actual_dstdevice", "a_remote_host", "lldp_remote_host", "dstdevice") or "-"
        act_port = _pick("actual_dstport", "a_remote_port", "lldp_remote_port", "dstport") or "-"
    else:
        act_dev = _pick("actual_dstdevice", "a_remote_host", "lldp_remote_host") or "-"
        act_port = _pick("actual_dstport", "a_remote_port", "lldp_remote_port") or "-"

    raw_detail = _pick("detail", "reason")
    raw_guid = _pick("actual_dstguid")
    if cat_disp == "Unconfirmed":
        detail = raw_detail
        if raw_status and raw_status not in detail:
            detail = f"{raw_status}: {detail}" if detail else raw_status
        if raw_guid and raw_guid not in detail:
            detail = f"{detail}; GUID={raw_guid}" if detail else f"GUID={raw_guid}"
        detail = detail or "-"
    elif cat_disp == "Undefined" and raw_status == "PENDING_HOST_OS" and "PENDING_HOST_OS" not in raw_detail:
        detail = f"PENDING_HOST_OS: {raw_detail}" if raw_detail else "PENDING_HOST_OS"
    elif cat_disp == "Loose_Matching" and raw_guid and raw_guid not in raw_detail:
        detail = f"{raw_detail}; GUID={raw_guid}" if raw_detail else f"GUID={raw_guid}"
    elif cat_disp == "Down" and _missing_down_evidence(raw_status, raw_detail):
        reason = raw_detail
        if raw_status and raw_status.upper() not in raw_detail.upper():
            reason = f"{raw_status}: {raw_detail}" if raw_detail else raw_status
        detail = f"NO DATA - {reason}"
    else:
        detail = raw_detail or "-"

    if cat_disp in {"Matching", "Loose_Matching"}:
        fix_group = "-"
        suggested_action = "-"
    else:
        fix_group = _pick("fix_group") or "-"
        suggested_action = _pick("suggested_action") or "-"
    source_ref = _pick("source_ref") or "-"

    # Apply live Fault ID overlay (NV30xxx) when link_id_ledger fault_map is active:
    has_fmap = bool(fault_map and (fault_map.get("by_pair") or fault_map.get("by_local")))
    if has_fmap and link_id_ledger_mod is not None and raw_id:
        a_n = "" if src_dev == "-" else src_dev
        a_p = "" if src_port == "-" else src_port
        z_n = "" if exp_dev == "-" else exp_dev
        z_p = "" if exp_port == "-" else exp_port
        if not z_n and act_dev != "-":
            z_n, z_p = act_dev, ("" if act_port == "-" else act_port)
        fid = link_id_ledger_mod.lookup_fault_id(fault_map, a_n, a_p, z_n, z_p, alias_map=alias_map)  # type: ignore[attr-defined]
        if not fid and act_dev != "-" and (act_dev, act_port) != (z_n, z_p):
            fid = link_id_ledger_mod.lookup_fault_id(  # type: ignore[attr-defined]
                fault_map, a_n, a_p, act_dev, ("" if act_port == "-" else act_port), alias_map=alias_map
            )
        if fid:
            m_base = re.match(r"^[A-Za-z]+\d+\s*\(([^()]+)\)$", raw_id)
            base_id = m_base.group(1).strip() if m_base else raw_id
            raw_id = ascii_fn(link_id_ledger_mod.format_display_id(base_id, fid))  # type: ignore[attr-defined]

    out_row: dict[str, str] = {
        "ID": raw_id or "-",
        "Category": cat_disp,
        "SU/POD": su_pod,
        "SrcDevice": src_dev,
        "SrcPort": src_port,
        "SrcOper": src_oper,
        "Expected_DstDevice": exp_dev,
        "Expected_DstDevice_Alias": exp_alias,
        "Expected_DstPort": exp_port,
        "Actual_DstDevice": act_dev,
        "Actual_DstPort": act_port,
        "Detail": detail,
        "Fix_Group": fix_group,
        "Suggested_Action": suggested_action,
        "Source-Ref": source_ref,
    }
    if is_ib:
        out_row["SrcPort_Alias"] = _pick("srcport_alias") or "-"
        if cat_disp in {"Matching", "Unchecked"}:
            out_row["Expected_DstPort_Alias"] = _pick("expected_dstport_alias", "dstport_alias") or "-"
        else:
            out_row["Expected_DstPort_Alias"] = _pick("expected_dstport_alias") or "-"
    else:
        out_row["Link_Type"] = _pick("link_type") or "-"
        out_row["B_Oper"] = _pick("b_oper") or "-"
        out_row["B_Remote_Host"] = _pick("b_remote_host") or "-"
        out_row["B_Remote_Port"] = _pick("b_remote_port") or "-"

    return out_row, raw_status


def _resolve_unified_visible_headers(network: str, hidden_headers: Sequence[str] = ()) -> list[str]:
    is_ib = network in {"ib", "infiniband"}
    base = list(IB_UNIFIED_VALIDATION_HEADERS if is_ib else ETH_UNIFIED_VALIDATION_HEADERS)
    hidden_tokens = {_norm_col_token(h) for h in hidden_headers} | {"operator_action"}
    return [h for h in base if _norm_col_token(h) not in hidden_tokens]


def normalize_topology_for_bundle_and_table(
    topology: Mapping[str, object],
    *,
    network: str,
    hidden_headers: Sequence[str] = (),
    row_env_fn: Callable[[list[object]], str],
    row_sort_key_fn: Callable[[list[object], list[str]], object],
    ascii_fn: Callable[[object], str],
    link_id_ledger_mod: object = None,
    read_aliases_fn: Callable[..., object] | None = None,
) -> dict[str, object]:
    """Normalize `topology` into unified headers, per-environment ordered categories & filter statuses."""
    eff_net = "ib" if network in {"ib", "infiniband"} else ("spx" if network == "spx" else "eth")
    norm_cache_key = (eff_net, tuple(str(h) for h in hidden_headers))
    if isinstance(topology, dict):
        cached_norm = topology.get("_normalized_topology_cache")
        if isinstance(cached_norm, dict) and norm_cache_key in cached_norm:
            return cached_norm[norm_cache_key]
    vis_headers = _resolve_unified_visible_headers(eff_net, hidden_headers)
    full_headers = list(IB_UNIFIED_VALIDATION_HEADERS if eff_net == "ib" else ETH_UNIFIED_VALIDATION_HEADERS)
    source_sections = list(topology.get("sections") or [])  # type: ignore[arg-type]

    topo_path = topology.get("path")
    real_topo_path = Path(str(topo_path)) if topo_path else None
    fault_map: dict[str, dict[str, str]] = {"by_pair": {}, "by_local": {}}
    alias_map: Mapping[str, str] | None = None
    if link_id_ledger_mod is not None and real_topo_path is not None and real_topo_path.is_file():
        mon_dir = link_id_ledger_mod.resolve_project_monitor_dir(real_topo_path)  # type: ignore[attr-defined]
        fault_map = link_id_ledger_mod.load_fault_id_map(mon_dir, eff_net)  # type: ignore[attr-defined]
        if not (fault_map["by_pair"] or fault_map["by_local"]) and real_topo_path.parent.name == "99-output-p2p":
            fault_map = link_id_ledger_mod.load_fault_id_map(real_topo_path.parent.parent, eff_net)  # type: ignore[attr-defined]
        if (fault_map["by_pair"] or fault_map["by_local"]) and mon_dir is not None and read_aliases_fn is not None:
            try:
                snap = read_aliases_fn(mon_dir.parent / "04-device-aliases.csv", allow_missing=True)
                if getattr(snap, "state", "missing") != "missing":
                    alias_map = getattr(snap, "alias_to_canonical", None)
            except (OSError, ValueError):
                pass

    # Map input sections by canonical category label while preserving report order.
    sec_by_cat: dict[str, dict[str, object]] = {}
    extra_cats: list[tuple[str, str]] = []
    for raw_sec in source_sections:
        if not isinstance(raw_sec, Mapping):
            continue
        c_disp = _canonical_category_display(str(raw_sec.get("label") or ""))
        sec_by_cat[c_disp] = dict(raw_sec)
        if c_disp not in {k for k, _ in TOPOLOGY_CATEGORIES} and (c_disp, str(raw_sec.get("sheet") or f"{c_disp}_Links")) not in extra_cats:
            extra_cats.append((c_disp, str(raw_sec.get("sheet") or f"{c_disp}_Links")))

    ordered_cat_specs = _report_categories("Unconfirmed" in sec_by_cat) + extra_cats if source_sections else []
    statuses: set[str] = set()
    env_blocks: list[dict[str, object]] = []
    all_normalized_rows: list[dict[str, object]] = []
    total_rows = 0

    for env, env_label in (("air", "AIR"), ("production", "Production")):
        cat_entries: list[dict[str, object]] = []
        env_count = 0
        for c_disp, c_sheet in ordered_cat_specs:
            sec = sec_by_cat.get(c_disp)
            if sec is None:
                raw_hdrs: list[str] = []
                env_rows: list[list[object]] = []
            else:
                raw_hdrs = [ascii_fn(h) for h in (sec.get("headers") or [])]  # type: ignore[union-attr]
                if "environment_rows" in sec and isinstance(sec["environment_rows"], Mapping):
                    env_rows = list(sec["environment_rows"].get(env, []))  # type: ignore[arg-type]
                else:
                    env_rows = sorted(
                        [r for r in (sec.get("rows") or []) if row_env_fn(r) == env],  # type: ignore[union-attr]
                        key=lambda r, hdrs=raw_hdrs: row_sort_key_fn(r, hdrs),
                    )

            norm_rows_for_cat: list[dict[str, object]] = []
            for r in env_rows:
                row_dict, st_val = normalize_topology_row_to_unified(
                    r,
                    raw_hdrs,
                    category_label=c_disp,
                    network=eff_net,
                    ascii_fn=ascii_fn,
                    fault_map=fault_map,
                    alias_map=alias_map,
                    link_id_ledger_mod=link_id_ledger_mod,
                )
                if st_val:
                    statuses.add(st_val)
                vis_cells = [row_dict[h] for h in vis_headers]
                full_cells = [row_dict[h] for h in full_headers]
                rec = {
                    "category": c_disp,
                    "category_slug": _canonical_category_slug(c_disp),
                    "environment": env,
                    "status": st_val,
                    "cells_visible": vis_cells,
                    "cells_full": full_cells,
                    "row_map": row_dict,
                }
                norm_rows_for_cat.append(rec)
                all_normalized_rows.append(rec)

            env_count += len(norm_rows_for_cat)
            total_rows += len(norm_rows_for_cat)
            cat_entries.append({
                "label": c_disp,
                "slug": _canonical_category_slug(c_disp),
                "sheet": c_sheet,
                "collapsed": _canonical_category_slug(c_disp) in DEFAULT_COLLAPSED_TOPOLOGY_CATEGORIES,
                "rows": norm_rows_for_cat,
            })
        env_blocks.append({
            "environment": env,
            "environment_label": env_label,
            "count": env_count,
            "categories": cat_entries,
        })

    norm_result = {
        "network": eff_net,
        "visible_headers": vis_headers,
        "full_headers": full_headers,
        "environments": env_blocks,
        "all_rows": all_normalized_rows,
        "total_rows": total_rows,
        "statuses": sorted(statuses, key=str.casefold),
    }
    if isinstance(topology, dict):
        topology.setdefault("_normalized_topology_cache", {})[norm_cache_key] = norm_result
    return norm_result


def render_unified_topology_tables(
    topology: Mapping[str, object],
    prefix: str,
    hidden_headers: Sequence[str] = (),
    *,
    network: str = "",
    row_env_fn: Callable[[list[object]], str],
    row_sort_key_fn: Callable[[list[object], list[str]], object],
    ascii_fn: Callable[[object], str],
    link_id_ledger_mod: object = None,
    read_aliases_fn: Callable[..., object] | None = None,
    static_row_cap: int = STATIC_HTML_ROW_CAP,
) -> tuple[str, list[str]]:
    """Render unified single-table ETH (19-col) / IB (17-col) validation HTML (`R25-33`, `OCP-25-03/04`)."""
    source_sections = topology.get("sections") or []
    if not source_sections:
        return "", []
    eff_net = network or (
        "spx" if prefix.startswith("spx") else "eth"
        if prefix.strip().casefold().startswith(("etop", "eth")) or "ethernet" in str(topology.get("path") or "").casefold()
        else "ib"
    )
    norm = normalize_topology_for_bundle_and_table(
        topology,
        network=eff_net,
        hidden_headers=hidden_headers,
        row_env_fn=row_env_fn,
        row_sort_key_fn=row_sort_key_fn,
        ascii_fn=ascii_fn,
        link_id_ledger_mod=link_id_ledger_mod,
        read_aliases_fn=read_aliases_fn,
    )
    vis_headers: list[str] = norm["visible_headers"]  # type: ignore[assignment]
    total_rows = int(norm["total_rows"])  # type: ignore[arg-type]
    bundle_dom = norm["network"] + "_val"
    if bundle_dom == "spx_val":
        static_row_cap = 0

    head_html = "".join(
        f'<th class="{th_cls}">{html_mod.escape(hdr)}</th>'
        if (th_cls := topology_th_class(hdr))
        else f"<th>{html_mod.escape(hdr)}</th>"
        for hdr in vis_headers
    )
    mode_opts = "".join(f'<option value="{v}">{lbl}</option>' for v, lbl in _TOPOLOGY_FILTER_MODES)
    pfx_esc = html_mod.escape(prefix, quote=True)
    filter_html = "".join(
        f'<th><div class="topo-col-filter-wrap">'
        f'<select class="topo-col-mode" data-col="{idx}" '
        f'aria-label="{html_mod.escape(hdr, quote=True)} filter mode" '
        f'onchange="filterTopology(\'{pfx_esc}\')">{mode_opts}</select>'
        f'<input class="topo-col-filter" data-col="{idx}" type="text" '
        f'aria-label="Filter {html_mod.escape(hdr, quote=True)}" placeholder="Filter; !exclude..." '
        f'oninput="filterTopology(\'{pfx_esc}\')"></div></th>'
        for idx, hdr in enumerate(vis_headers)
    )
    colspan = max(1, len(vis_headers))
    blocks: list[str] = []

    for env_blk in norm["environments"]:  # type: ignore[attr-defined]
        env = str(env_blk["environment"])
        env_label = str(env_blk["environment_label"])
        env_cnt = int(env_blk["count"])
        blocks.append(f'<div class="topo-environment" data-environment="{env}">{env_label} ({env_cnt} rows)</div>')
        if env_cnt == 0:
            continue

        if total_rows > static_row_cap:
            tbody_inner = ""
            tbody_attrs = (
                f' data-bundle-domain="{bundle_dom}" data-environment="{env}" '
                f'data-deferred-bundle="1" data-total-rows="{env_cnt}"'
            )
        else:
            tbody_attrs = f' data-bundle-domain="{bundle_dom}" data-environment="{env}"'
            body_parts: list[str] = []
            for cat_entry in env_blk["categories"]:
                c_slug = str(cat_entry["slug"])
                c_sheet = html_mod.escape(ascii_fn(cat_entry["sheet"]))
                c_rows: list[dict[str, object]] = cat_entry["rows"]
                is_collapsed = bool(cat_entry["collapsed"])
                cat_cls = "lst-cat topo-cat-row collapsed" if is_collapsed else "lst-cat topo-cat-row"
                exp_attr = "false" if is_collapsed else "true"
                body_parts.append(
                    f'<tr class="{cat_cls}" data-category="{c_slug}" data-environment="{env}" '
                    f'data-row-count="{len(c_rows)}" role="button" tabindex="0" aria-expanded="{exp_attr}" '
                    f'onclick="if(window.toggleTopologyCategory)toggleTopologyCategory(this)">'
                    f'<td colspan="{colspan}"><span class="topo-collapse-icon">v</span> '
                    f'<span class="topo-section-title">{c_sheet}</span> '
                    f'(<span class="topo-section-count" data-total="{len(c_rows)}">{len(c_rows)}</span>)</td></tr>'
                )
                row_cls = "topo-row cat-hidden" if is_collapsed else "topo-row"
                for r_obj in c_rows:
                    vis_vals: list[str] = r_obj["cells_visible"]  # type: ignore[assignment]
                    st_val = str(r_obj.get("status") or "")
                    search_txt = " ".join(vis_vals).casefold()
                    cell_parts: list[str] = []
                    for hdr, vtxt in zip(vis_headers, vis_vals):
                        htok = _norm_col_token(hdr)
                        if htok == "fix_group":
                            inner = (
                                f'<span class="fix-grp-badge">{html_mod.escape(vtxt.strip())}</span>'
                                if vtxt.strip() and vtxt.strip() != "-"
                                else html_mod.escape(vtxt)
                            )
                            cell_parts.append(f'<td class="topo-fix-group">{inner}</td>')
                        elif htok == "suggested_action":
                            cell_parts.append(f'<td class="topo-suggested-action">{html_mod.escape(vtxt)}</td>')
                        elif htok == "detail":
                            cell_parts.append(f'<td class="topo-detail">{html_mod.escape(vtxt)}</td>')
                        else:
                            cell_parts.append(f"<td>{html_mod.escape(vtxt)}</td>")
                    body_parts.append(
                        f'<tr class="{row_cls}" data-category="{c_slug}" '
                        f'data-status="{html_mod.escape(st_val.casefold(), quote=True)}" '
                        f'data-search="{html_mod.escape(search_txt, quote=True)}">'
                        f'{"".join(cell_parts)}</tr>'
                    )
            body_parts.append(
                f'<tr class="topo-no-match hidden"><td colspan="{colspan}">No records match the current filters.</td></tr>'
            )
            tbody_inner = "".join(body_parts)

        blocks.append(
            f'<section class="topo-section topo-unified-section" data-environment="{env}" data-unified-table="1">'
            f'<div class="topo-table-wrap"><table class="topo-tbl" data-network="{norm["network"]}">'
            f'<thead><tr>{head_html}</tr><tr class="topo-filter-row">{filter_html}</tr></thead>'
            f'<tbody{tbody_attrs}>{tbody_inner}</tbody>'
            f"</table></div></section>"
        )

    return "".join(blocks), list(norm["statuses"])  # type: ignore[arg-type]


def render_unified_topology_panel(
    topology: Mapping[str, object],
    panel_name: str,
    title: str,
    hidden_headers: Sequence[str] = (),
    *,
    render_tables_fn: Callable[..., tuple[str, list[str]]],
    ascii_fn: Callable[[object], str],
) -> str:
    """Render one ETH or IB Link Validation tab with read-only report totals and a filter toolbar."""
    prefix = f"{panel_name}-topo"
    net_hint = "spx" if panel_name == "spx_val" else "eth" if ("eth" in title.casefold() or panel_name.casefold().startswith("e")) else "ib"
    tables_html, statuses = render_tables_fn(topology, prefix, tuple(hidden_headers), network=net_hint)
    counts = dict(topology.get("counts") or {})  # type: ignore[arg-type]
    match_n = int(counts.get("Matching", 0))
    loose_n = int(counts.get("Loose_Matching", 0))
    misw_n = int(counts.get("Miswired", 0))
    down_n = int(counts.get("Down", counts.get("Missing", 0)))
    no_data_n = int((topology.get("down_subcounts") or {}).get("UNVERIFIED_MISSING_INTERFACE", 0))
    no_data_label = f" ({no_data_n} No Data)" if no_data_n else ""
    undef_n = int(counts.get("Undefined", 0))

    result = ascii_fn(topology.get("result", "NO DATA"))
    result_cls = "topo-pass" if result == "PASS" else ("topo-fail" if result == "FAIL" else "topo-unknown")
    status_options = "".join(
        f'<option value="{html_mod.escape(st.casefold(), quote=True)}">{html_mod.escape(st)}</option>'
        for st in statuses
    )
    downloads = list(topology.get("downloads") or (  # type: ignore[arg-type]
        [{"label": "", "href": topology.get("href", "")}] if topology.get("path") else []
    ))
    download_html = "".join(
        f'<a class="dl-btn topo-download" href="{html_mod.escape(str(item["href"]), quote=True)}" '
        f'download>Download{(" " + html_mod.escape(ascii_fn(item.get("label", "")))) if item.get("label") else ""} XLSX</a>'
        for item in downloads if isinstance(item, Mapping)
    )
    if not tables_html:
        notice = topology.get("notice") or f"No {title} topology-validation.xlsx found under 99-output-p2p/."
        tables_html = f'<div class="topo-no-data">{html_mod.escape(str(notice))}</div>'

    coll_txt = ascii_fn(topology.get("collection", ""))
    coll_html = (
        f'&nbsp;|&nbsp; Collection: <strong>{html_mod.escape(coll_txt).replace(_UFM_PARTIAL_SUFFIX, _UFM_PARTIAL_HTML)}</strong>'
        if coll_txt
        else ""
    )
    coll_html = f'<span id="{panel_name}-collection">{coll_html}</span>'
    if panel_name in {"etop", "spx_val"}:
        batch = html_mod.escape(str(topology.get("eth_device_observed_at") or "Unavailable"))
        coll_html += f'&nbsp;|&nbsp; Device LLDP: <strong id="{panel_name}-device-lldp">{batch}</strong>'
    ib_denoms = topology.get("ib_denominators") if isinstance(topology.get("ib_denominators"), Mapping) else {}
    pf_badge = ""
    pf_toggle = ""
    denom_note = ""
    if net_hint == "ib" and ib_denoms:
        pf_links = int(ib_denoms.get("plane_faulty_links", 0))
        pf_rows = int(ib_denoms.get("plane_faulty_rows", 0))
        if pf_links or pf_rows:
            pf_badge = f'<span class="topo-count topo-plane-faulty">Plane Faulty {pf_links} ({pf_rows} rows)</span>'
            pf_toggle = (
                f'<button type="button" class="topo-plane-toggle" aria-expanded="false" '
                f'aria-controls="{prefix}-plane-detail" disabled>Plane Details</button>'
            )
        if ib_denoms.get("table_rows"):
            denom_note = (
                f'&nbsp;|&nbsp; <span class="topo-ib-denom">'
                f'Rows {ib_denoms["table_rows"]} (Unique {ib_denoms["unique_links"]}) | '
                f'Non-Matching {ib_denoms["non_matching_rows"]} (Unique {ib_denoms["non_matching_unique_links"]})</span>'
            )

    mode_opts = "".join(f'<option value="{v}">{lbl}</option>' for v, lbl in _TOPOLOGY_FILTER_MODES)
    pending_badge = (f'<span class="topo-count topo-unconfirmed" data-total="unconfirmed">Unconfirmed {counts["Unconfirmed"]}</span>'
                     if "Unconfirmed" in counts else "")
    pending_opt = '<option value="unconfirmed">Unconfirmed</option>' if "Unconfirmed" in counts else ""
    unchk_badge = f'<span class="topo-count topo-unknown" data-total="unchecked">Unchecked {counts["Unchecked"]}</span>' if "Unchecked" in counts else ""
    unchk_opt = '<option value="unchecked">Unchecked</option>' if "Unchecked" in counts else ""

    return (
        f"<!-- {html_mod.escape(title)} Topology Validation -->\n"
        f'<div id="panel-{panel_name}" class="panel topo-panel">\n'
        f'  <div class="topo-summary">\n'
        f'    <span class="topo-source">\n'
        f"      <strong>{html_mod.escape(title)}</strong>\n"
        f"      &nbsp;|&nbsp; Latest Report: <strong id=\"{panel_name}-report\">{html_mod.escape(ascii_fn(topology.get('source', '(No Data)')))}</strong>\n"
        f"      &nbsp;|&nbsp; Generated: <strong id=\"{panel_name}-generated\">{html_mod.escape(ascii_fn(topology.get('generated', '-')))}</strong>\n"
        f"      {coll_html}{denom_note}\n"
        f"    </span>\n"
        f'    <span class="topo-result {result_cls}">{html_mod.escape(result)}</span>\n'
        f'    <span class="topo-count topo-matching" data-total="matching">Matching {match_n}</span>\n'
        f'    <span class="topo-count topo-loose-chip" data-total="loose_matching">Loose Match {loose_n}</span>\n'
        f'    <span class="topo-count topo-miswired" data-total="miswired">Miswired {misw_n}</span>\n'
        f'    <span class="topo-count topo-down" data-total="down">Down {down_n}{no_data_label}</span>\n'
        f'    {pending_badge}<span class="topo-count topo-undefined" data-total="undefined">Undefined {undef_n}</span>\n'
        f"    {unchk_badge}{pf_badge}\n"
        f"  </div>\n"
        f'  <div class="topo-toolbar">\n'
        f"    <label>Search:\n"
        f'      <select id="{prefix}-search-mode" onchange="filterTopology(\'{prefix}\')">{mode_opts}</select>\n'
        f'      <input id="{prefix}-search" class="link-search" type="text" '
        f'placeholder="ID / Device / Port / Peer; !exclude..." oninput="filterTopology(\'{prefix}\')">\n'
        f"    </label>\n"
        f"    <label>Category:\n"
        f'      <select id="{prefix}-category" onchange="filterTopology(\'{prefix}\')">\n'
        f'        <option value="all">All</option>\n'
        f'        <option value="matching">Matching</option>\n'
        f'        <option value="loose_matching">Loose Match</option>\n'
        f'        <option value="miswired">Miswired</option>\n'
        f'        <option value="down">Down</option>\n'
        f'        {pending_opt}<option value="undefined">Undefined</option>\n'
        f"        {unchk_opt}\n"
        f"      </select>\n"
        f"    </label>\n"
        f"    <label>Status:\n"
        f'      <select id="{prefix}-status" onchange="filterTopology(\'{prefix}\')">\n'
        f'        <option value="all">All</option>\n'
        f"        {status_options}\n"
        f"      </select>\n"
        f"    </label>\n"
        f'    <button id="{prefix}-clear" class="topo-clear-btn" type="button" '
        f'onclick="resetTopologyFilters(\'{prefix}\')" disabled>Clear Filters</button>\n'
        f'    <button type="button" class="dl-btn" onclick="downloadTopologyCsv(\'{prefix}\', \'current\')">Export Filtered CSV</button>\n'
        f"    {pf_toggle}<span id=\"{panel_name}-downloads\">{download_html}</span>\n"
        f'    <span id="{prefix}-row-info" class="row-info"></span>\n'
        f"  </div>\n"
        f'  <div class="topo-content">{tables_html}</div>\n'
        f"</div>"
    )


# ==============================================================================
# Pure UFM Unhealthy-Port Correlation, Switch-Status Projection & CSV Helpers
# ==============================================================================

_GUID_NULL_WORDS = frozenset({"", "0", "0x0", "na", "n/a", "none", "null", "unknown", "-"})
_SINGLE_PORT_IB_SW_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:M?QM87\d*|M?SB78\d*|M?SX60\d*|M?IS50\d*|CS[78]5\d*|1X[-_]?CAGE|SINGLE[-_]?CAGE)(?:[^A-Za-z0-9]|$)",
    re.IGNORECASE,
)
_QUAD_PORT_IB_SW_RE = re.compile(r"(?:4X[-_]?SPLIT|SPLIT[-_]?4|QUAD[-_]?CAGE|1TO4)", re.IGNORECASE)


def normalize_ib_guid_impl(raw: object) -> str:
    """Normalize a 64-bit IB GUID to lowercase `0x%016x`; return `""` for null/invalid inputs."""
    text = str(raw or "").strip()
    if not text or text.casefold() in _GUID_NULL_WORDS:
        return ""
    if ":" in text:
        parts = text.split(":")
        if len(parts) == 8 and all(re.fullmatch(r"[0-9a-fA-F]{1,2}", p) for p in parts):
            hex_str = "".join(f"{int(p, 16):02x}" for p in parts)
        elif len(parts) == 4 and all(re.fullmatch(r"[0-9a-fA-F]{1,4}", p) for p in parts):
            hex_str = "".join(f"{int(p, 16):04x}" for p in parts)
        else:
            return ""
    elif m_ox := re.fullmatch(r"0[xX]([0-9a-fA-F]{1,16})", text):
        hex_str = m_ox.group(1)
    elif re.fullmatch(r"[0-9a-fA-F]{16}", text):
        hex_str = text
    else:
        return ""
    val = int(hex_str, 16)
    return f"0x{val:016x}" if 0 < val <= 0xFFFFFFFFFFFFFFFF else ""


def extract_ib_switch_guids_impl(ib_dev_text: str, ibstat_text: str = "") -> list[str]:
    seen: dict[str, None] = {}
    for tok in re.findall(
        r"(?:0[xX][0-9a-fA-F]{1,16}|(?:[0-9a-fA-F]{1,2}:){7}[0-9a-fA-F]{1,2}|(?:[0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4})",
        ib_dev_text or "",
    ):
        if g := normalize_ib_guid_impl(tok):
            seen.setdefault(g, None)
    for m in re.finditer(r"(?:Node|System\s+image|Port)\s+GUID:\s*(\S+)", ibstat_text or "", re.IGNORECASE):
        if g := normalize_ib_guid_impl(m.group(1)):
            seen.setdefault(g, None)
    return list(seen)


def normalize_ufm_switch_port_impl(
    raw_port: object,
    *,
    port_label: object = "",
    port_dname: object = "",
    port_number: object = None,
    switch_model: str = "",
    known_ports: Iterable[str] = (),
    iblinkinfo_port_map: Mapping[int, str] | None = None,
) -> tuple[str, str]:
    """Return `(display_port, normalized_sw_port)` mapping UFM port labels/numbers to NVOS `swNpM`."""
    def _clean(v: object) -> str:
        s = str(v or "").strip()
        return "" if s.casefold() in _GUID_NULL_WORDS else s

    def _try_sw(tok: str) -> str:
        s = tok.strip().strip("[]()")
        if not s:
            return ""
        if m_sw := re.fullmatch(r"sw([a-z]?\d+)p(\d+)(?:pl\d+)?", s, re.IGNORECASE):
            cr = m_sw.group(1)
            return f"sw{cr[0].upper() + str(int(cr[1:])) if cr[0].isalpha() else str(int(cr))}p{int(m_sw.group(2))}"
        if m4 := re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", s):
            cg, pn, sp = int(m4.group(2)), int(m4.group(3)), int(m4.group(4))
            return f"sw{cg}p{(pn - 1) * 2 + sp if sp > 1 else pn}"
        if m3 := re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", s):
            return f"sw{int(m3.group(2))}p{int(m3.group(3))}"
        if m2 := re.fullmatch(r"(\d+)\s*/\s*(\d+)", s):
            return f"sw{int(m2.group(1))}p{int(m2.group(2))}"
        m_br = re.search(r"\[(sw[a-z]?\d+p\d+|\d+/\d+(?:/\d+){0,2})\]", s, re.IGNORECASE)
        return _try_sw(m_br.group(1)) if m_br else ""

    lbl_s, raw_s, dn_s = _clean(port_label), _clean(raw_port), _clean(port_dname)
    disp = lbl_s or raw_s or dn_s
    if disp and re.fullmatch(r"sw[a-z]?\d+p\d+(?:pl\d+)?", disp, re.IGNORECASE):
        disp = _try_sw(disp) or disp
    for cand in (lbl_s, raw_s, dn_s):
        if sw_p := _try_sw(cand):
            return (disp or sw_p, sw_p)
    p_num = 0
    if port_number is not None and not isinstance(port_number, bool):
        try:
            p_num = int(str(port_number).strip())
        except ValueError:
            p_num = 0
    if p_num <= 0 and raw_s and (m_num := re.fullmatch(r"(?:port\s+)?(\d+)", raw_s, re.IGNORECASE)):
        p_num = int(m_num.group(1))
    if 0 < p_num <= 65535:
        if iblinkinfo_port_map and p_num in iblinkinfo_port_map:
            return (disp or str(p_num), iblinkinfo_port_map[p_num])
        kp_list = [str(x).strip().lower() for x in known_ports if str(x).strip()]
        k = (
            4
            if (_QUAD_PORT_IB_SW_RE.search(switch_model or "") or any(re.search(r"p[34]$", x) for x in kp_list))
            else (
                1
                if (_SINGLE_PORT_IB_SW_RE.search(switch_model or "") or (kp_list and all(re.fullmatch(r"sw\d+p1", x) for x in kp_list)))
                else 2
            )
        )
        return (disp or str(p_num), f"sw{(p_num - 1) // k + 1}p{(p_num - 1) % k + 1}")
    return (disp, "")


def _node_type_bucket(raw_type: object) -> str:
    folded = str(raw_type or "").strip().casefold()
    return "switch" if folded in {"switch", "sw"} else ("host" if folded in {"host", "hca", "ca", "server"} else "unknown")


def _normalize_obs_status(raw_status: object) -> str:
    s = str(raw_status or "").strip().casefold()
    for canon, words in (
        ("complete", {"complete", "ok", "success"}),
        ("unavailable", {"unavailable", "uncollected", "not_configured", "disabled"}),
        ("incomplete", {"incomplete", "partial", "truncated"}),
        ("failed", {"failed", "error", "timeout"}),
    ):
        if s in words:
            return canon
    return ""


def load_ufm_obs_unhealthy_ports_impl(
    ufm_source: Path | None,
    *,
    find_latest_tar_fn: Callable[[Path], Path | None],
) -> dict[str, object]:
    """Load `ufm-obs/unhealthy_ports.json` (+ `obs-manifest.json`) from UFM archive or directory."""
    empty_legacy = {"present": False, "status": "legacy_absent", "records": [], "identity_sufficient": True, "error": ""}
    if ufm_source is None:
        return dict(empty_legacy)
    tar_path = find_latest_tar_fn(ufm_source) if ufm_source.is_dir() else (ufm_source if ufm_source.is_file() else None)
    if tar_path is None:
        return dict(empty_legacy)
    raw_unh: str | None = None
    raw_man: str | None = None
    try:
        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                norm_name = member.name.lstrip("./")
                if norm_name == "ufm-obs/unhealthy_ports.json" or norm_name.endswith("/ufm-obs/unhealthy_ports.json"):
                    fh = tf.extractfile(member) if member.size <= 256 * 1024 * 1024 else None
                    raw_b = fh.read(256 * 1024 * 1024 + 1) if fh is not None else None
                    if raw_b is None or len(raw_b) > 256 * 1024 * 1024:
                        return {"present": True, "status": "incomplete", "records": [], "identity_sufficient": False, "error": "unhealthy_ports.json exceeds 256 MiB"}
                    raw_unh = raw_b.decode("utf-8")
                elif norm_name == "ufm-obs/obs-manifest.json" or norm_name.endswith("/ufm-obs/obs-manifest.json"):
                    if member.size <= 4 * 1024 * 1024:
                        fh = tf.extractfile(member)
                        raw_man = fh.read().decode("utf-8") if fh is not None else ""
    except (OSError, tarfile.TarError, UnicodeDecodeError) as exc:
        return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": str(exc)}
    if raw_unh is None and raw_man is None:
        return dict(empty_legacy)

    man_status, man_id_ok, man_err = "", True, ""
    if raw_man is not None:
        try:
            man_doc = _loads_strict_json(raw_man)
            if not isinstance(man_doc, dict):
                raise ValueError("obs-manifest root must be object")
            ep = ((man_doc.get("endpoints") or {}).get("unhealthy_ports") if isinstance(man_doc.get("endpoints"), dict) else None) or man_doc.get("unhealthy_ports")
            if isinstance(ep, dict):
                man_status = _normalize_obs_status(ep.get("status"))
                man_err = str(ep.get("error") or "")
                if ep.get("identity_sufficient") is False or str(ep.get("identity_mapping_status") or "").casefold() in {"insufficient", "failed", "incomplete", "conflict"}:
                    man_id_ok = False
        except ValueError as exc:
            return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": f"invalid obs-manifest.json: {exc}"}

    if raw_unh is None:
        eff = man_status or "incomplete"
        return {"present": True, "status": eff if eff != "complete" else "incomplete", "records": [], "identity_sufficient": False, "error": man_err or "missing unhealthy_ports.json"}

    try:
        parsed = _loads_strict_json(raw_unh)
    except ValueError as exc:
        return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": f"invalid unhealthy_ports.json: {exc}"}

    env_status, id_ok, err_msg = "", man_id_ok, man_err
    if isinstance(parsed, dict):
        if parsed.get("truncated") or parsed.get("has_more") or parsed.get("next_page"):
            return {"present": True, "status": "incomplete", "records": [], "identity_sufficient": False, "error": "paginated or truncated response"}
        env_status = _normalize_obs_status(parsed.get("status")) or "incomplete"
        if parsed.get("identity_sufficient") is False:
            id_ok = False
        err_msg = str(parsed.get("error") or err_msg)
        raw_list = parsed.get("records")
        if not isinstance(raw_list, list):
            return {"present": True, "status": env_status if env_status in {"failed", "unavailable"} else "incomplete", "records": [], "identity_sufficient": False, "error": err_msg or "missing records array"}
    elif isinstance(parsed, list):
        env_status = man_status or "complete"
        raw_list = parsed
    else:
        return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": "unsupported unhealthy_ports root"}

    final_status = (
        "failed" if "failed" in {man_status, env_status}
        else ("incomplete" if "incomplete" in {man_status, env_status} else ("unavailable" if "unavailable" in {man_status, env_status} else "complete"))
    )
    if final_status != "complete":
        return {"present": True, "status": final_status, "records": [], "identity_sufficient": False, "error": err_msg}

    def _opt_pnum(v: object) -> int | None:
        if v is None or v == "" or isinstance(v, bool):
            return None
        if isinstance(v, int) or (isinstance(v, str) and re.fullmatch(r"\d{1,5}", v.strip())):
            n = int(v)
            if 0 <= n <= 65535:
                return n
        raise ValueError(f"invalid port_number: {v!r}")

    records: list[dict[str, object]] = []
    try:
        for item in raw_list:
            if not isinstance(item, dict):
                raise ValueError("record is not an object")
            is_raw_shape = "UnhealthyGUID" in item or "UnhealthyNode" in item or "PeerGUID" in item
            if is_raw_shape and ("State" not in item and "state" not in item):
                raise ValueError("missing State in raw UFM record")
            u_guid_raw = str(item.get("unhealthy_guid") or item.get("local_guid") or item.get("UnhealthyGUID") or "")
            p_guid_raw = str(item.get("peer_guid") or item.get("PeerGUID") or "")
            u_guid, p_guid = normalize_ib_guid_impl(u_guid_raw), normalize_ib_guid_impl(p_guid_raw)
            u_node = str(item.get("unhealthy_node") or item.get("local_name") or item.get("UnhealthyNode") or item.get("UnhealthyPortNodeDesc") or "").strip()
            p_node = str(item.get("peer_node") or item.get("peer_name") or item.get("PeerNode") or item.get("UnhealthyPortPeerNodeDesc") or "").strip()
            u_type = str(item.get("unhealthy_node_type") if item.get("unhealthy_node_type") is not None else (item.get("UnhealthyNodeType") or "Unknown")).strip() or "Unknown"
            p_type = str(item.get("peer_node_type") if item.get("peer_node_type") is not None else (item.get("PeerNodeType") or "Unknown")).strip() or "Unknown"
            u_port = str(item.get("unhealthy_port") if item.get("unhealthy_port") is not None else (item.get("UnhealthyPort") or "")).strip()
            u_lbl = str(item.get("unhealthy_port_label") or item.get("UnhealthyPortLabel") or "").strip()
            u_dn = str(item.get("unhealthy_port_dname") or item.get("UnhealthyPortDname") or "").strip()
            u_num = _opt_pnum(item.get("unhealthy_port_number") if "unhealthy_port_number" in item else (item.get("local_port_number") if "local_port_number" in item else item.get("UnhealthyPortNumber")))
            p_port = str(item.get("peer_port") if item.get("peer_port") is not None else (item.get("PeerPort") or "")).strip()
            p_lbl = str(item.get("peer_port_label") or item.get("PeerPortLabel") or "").strip()
            p_dn = str(item.get("peer_port_dname") or item.get("PeerPortDname") or "").strip()
            p_num = _opt_pnum(item.get("peer_port_number") if "peer_port_number" in item else item.get("PeerPortNumber"))
            raw_conds = item.get("conditions") if "conditions" in item else item.get("Condition")
            if raw_conds is None:
                conds: list[str] = []
            elif isinstance(raw_conds, list) and all(isinstance(c, str) for c in raw_conds):
                conds = list(dict.fromkeys(c.strip() for c in raw_conds if c.strip()))
            elif isinstance(raw_conds, str) and not is_raw_shape:
                conds = [raw_conds.strip()] if raw_conds.strip() else []
            else:
                raise ValueError("invalid conditions field")
            state_val = str(item.get("state") or item.get("reported_state") or item.get("State") or "").strip()
            stime_val = str(item.get("status_time") or item.get("source_at") or item.get("StatusTime") or "").strip()
            id_st = str(item.get("identity_status") or "").strip()
            u_has_p = bool((u_num and u_num > 0) or (u_lbl and u_lbl.casefold() not in _GUID_NULL_WORDS) or (u_port and u_port.casefold() not in _GUID_NULL_WORDS))
            p_has_p = bool((p_num and p_num > 0) or (p_lbl and p_lbl.casefold() not in _GUID_NULL_WORDS) or (p_port and p_port.casefold() not in _GUID_NULL_WORDS))
            qualified = bool(u_guid and u_has_p and p_guid and p_has_p)
            records.append({
                "unhealthy_guid": u_guid, "unhealthy_guid_raw": u_guid_raw, "unhealthy_node": u_node,
                "unhealthy_node_type": u_type, "unhealthy_node_type_bucket": _node_type_bucket(u_type),
                "unhealthy_port": u_port, "unhealthy_port_label": u_lbl, "unhealthy_port_dname": u_dn, "unhealthy_port_number": u_num,
                "peer_guid": p_guid, "peer_guid_raw": p_guid_raw, "peer_node": p_node,
                "peer_node_type": p_type, "peer_node_type_bucket": _node_type_bucket(p_type),
                "peer_port": p_port, "peer_port_label": p_lbl, "peer_port_dname": p_dn, "peer_port_number": p_num,
                "conditions": conds, "state": state_val, "status_time": stime_val,
                "identity_status": id_st, "qualified": qualified,
            })
    except ValueError as exc:
        return {"present": True, "status": "incomplete", "records": [], "identity_sufficient": False, "error": str(exc)}
    return {"present": True, "status": "complete", "records": records, "identity_sufficient": id_ok, "error": err_msg}


def _ufm_node_host_candidates(raw_node: str) -> list[str]:
    txt = str(raw_node or "").strip()
    if not txt or txt.casefold() in _GUID_NULL_WORDS:
        return []
    cands: list[str] = []
    if m_mf := re.match(r"^MF0;([^:;]+)", txt, re.IGNORECASE):
        cands.append(m_mf.group(1).strip())
    head = re.split(r"[\s/:;]+", txt, maxsplit=1)[0].strip()
    if head:
        cands.append(head)
    cands.append(txt)
    return list(dict.fromkeys(c for c in cands if c))


def _load_iblinkinfo_guid_hints(iblinkinfo_dir: Path | None) -> tuple[dict[str, str], dict[tuple[str, int], str]]:
    guid_desc: dict[str, str] = {}
    port_map: dict[tuple[str, int], str] = {}
    if iblinkinfo_dir is None or not iblinkinfo_dir.is_dir():
        return guid_desc, port_map
    logs = sorted(iblinkinfo_dir.glob("*_iblinkinfo.log"), key=lambda p: p.name, reverse=True)
    if not logs:
        return guid_desc, port_map
    cur_guid, cur_desc = "", ""
    try:
        for line in logs[0].read_text(encoding="utf-8", errors="replace").splitlines():
            if m_hdr := re.match(r"^Switch:\s+(0x[0-9a-fA-F]+)\s+(.+?):\s*$", line):
                cur_guid, cur_desc = normalize_ib_guid_impl(m_hdr.group(1)), m_hdr.group(2).strip()
                if cur_guid and cur_desc:
                    guid_desc.setdefault(cur_guid, cur_desc)
            elif cur_guid and (m_p := re.match(r"^\s*\d+\s+(\d+)\[([^\]]*)\]", line)):
                _, sw_p = normalize_ufm_switch_port_impl(
                    m_p.group(1), port_label=m_p.group(2), port_number=int(m_p.group(1)), switch_model=cur_desc
                )
                if sw_p:
                    port_map.setdefault((cur_guid, int(m_p.group(1))), sw_p)
    except OSError:
        pass
    return guid_desc, port_map


def correlate_ufm_unhealthy_ports_impl(
    obs_snapshot: Mapping[str, object],
    *,
    ufm_servers: Iterable[dict] = (),
    ib_switches: Iterable[dict] = (),
    iblinkinfo_dir: Path | None = None,
    short_key_fn: Callable[[str], str],
) -> dict[str, object]:
    """Correlate `ufm-obs/unhealthy_ports` with UFM servers, IB switches, and IB Link ports."""
    ufm_list = list(ufm_servers or [])
    sw_list = [sw for sw in (ib_switches or []) if sw.get("device_kind") != "ufm"]
    present = bool(obs_snapshot.get("present"))
    status = str(obs_snapshot.get("status") or ("legacy_absent" if not present else "incomplete"))
    raw_records = list(obs_snapshot.get("records") or []) if status == "complete" else []  # type: ignore[arg-type]
    guid_desc_hints, ibl_port_hints = _load_iblinkinfo_guid_hints(iblinkinfo_dir)

    sw_by_host: dict[str, dict] = {}
    exact_map: dict[str, list[str]] = {}
    skey_map: dict[str, list[str]] = {}
    guid_to_hosts: dict[str, list[str]] = {}
    sw_has_guids: dict[str, bool] = {}

    for sw in sw_list:
        host = str(sw.get("hostname") or "").strip()
        if not host:
            continue
        sw_by_host[host] = sw
        exact_map.setdefault(host.casefold(), []).append(host)
        if sk := short_key_fn(host):
            if host not in skey_map.setdefault(sk, []):
                skey_map[sk].append(host)
        guids: set[str] = set()
        for g_raw in (
            list(sw.get("ib_guids") or [])
            + [d.get("guid") for d in (sw.get("ib_devices") or []) if isinstance(d, dict)]
            + [sw.get("node_guid"), sw.get("system_guid")]
        ):
            if g := normalize_ib_guid_impl(g_raw):
                guids.add(g)
        sw_has_guids[host] = bool(guids)
        for g in guids:
            if host not in guid_to_hosts.setdefault(g, []):
                guid_to_hosts[g].append(host)

    for g_hint, desc_hint in guid_desc_hints.items():
        if g_hint in guid_to_hosts:
            continue
        for cand in _ufm_node_host_candidates(desc_hint):
            hits = exact_map.get(cand.casefold()) or skey_map.get(short_key_fn(cand), [])
            if len(hits) == 1:
                guid_to_hosts[g_hint] = [hits[0]]
                sw_has_guids[hits[0]] = True
                break

    inv_guid_conflicts = {g for g, hosts in guid_to_hosts.items() if len(hosts) > 1}
    conflict_hosts = {h for g in inv_guid_conflicts for h in guid_to_hosts[g]}
    id_sufficient = bool(status == "complete" and obs_snapshot.get("identity_sufficient", True) is not False and not inv_guid_conflicts)

    def _match_sw(guid_norm: str, node_raw: str) -> tuple[str | None, str]:
        g_hits = guid_to_hosts.get(guid_norm, []) if guid_norm else []
        if len(g_hits) > 1:
            return None, "guid_conflict"
        n_hits: list[str] = []
        for cand in _ufm_node_host_candidates(node_raw):
            eh = exact_map.get(cand.casefold(), [])
            if eh:
                n_hits = eh
                break
            sh = skey_map.get(short_key_fn(cand), [])
            if sh:
                n_hits = sh
                break
        if len(n_hits) > 1:
            return None, "multi_host_match"
        if len(g_hits) == 1 and len(n_hits) == 1 and g_hits[0] != n_hits[0]:
            return None, "guid_conflict"
        if len(g_hits) == 1:
            return g_hits[0], "resolved"
        if len(n_hits) == 1:
            return n_hits[0], "resolved"
        return None, ("unresolved_guid" if not guid_norm else "unresolved")

    by_type = {"switch": 0, "host": 0, "unknown": 0}
    dedup_keys: set[str] = set()
    qualified_cnt = 0
    enriched_records: list[dict[str, object]] = []
    per_sw_hits: dict[str, dict[str, dict[str, object]]] = {h: {} for h in sw_by_host}
    link_by_host: dict[str, dict[str, dict[str, object]]] = {}
    has_unmatched_sw_guid = False

    for idx, rec in enumerate(raw_records):
        rcopy = dict(rec)  # type: ignore[arg-type]
        ub = str(rcopy.get("unhealthy_node_type_bucket") or _node_type_bucket(rcopy.get("unhealthy_node_type")))
        pb = str(rcopy.get("peer_node_type_bucket") or _node_type_bucket(rcopy.get("peer_node_type")))
        by_type[ub if ub in by_type else "unknown"] += 1
        u_guid = normalize_ib_guid_impl(rcopy.get("unhealthy_guid"))
        p_guid = normalize_ib_guid_impl(rcopy.get("peer_guid"))
        u_disp, _ = normalize_ufm_switch_port_impl(
            rcopy.get("unhealthy_port"),
            port_label=rcopy.get("unhealthy_port_label"),
            port_dname=rcopy.get("unhealthy_port_dname"),
            port_number=rcopy.get("unhealthy_port_number"),
        )
        p_disp, _ = normalize_ufm_switch_port_impl(
            rcopy.get("peer_port"),
            port_label=rcopy.get("peer_port_label"),
            port_dname=rcopy.get("peer_port_dname"),
            port_number=rcopy.get("peer_port_number"),
        )
        rcopy["display_port"], rcopy["display_peer_port"] = u_disp or "-", p_disp or "-"
        if rcopy.get("qualified"):
            qualified_cnt += 1
            dedup_keys.add(f"{u_guid}:{u_disp or rcopy.get('unhealthy_port_number')}")
        else:
            dedup_keys.add(f"unq:{idx}:{u_guid}:{u_disp}")

        u_host, u_st = _match_sw(u_guid, str(rcopy.get("unhealthy_node") or "")) if (ub == "switch" or u_guid in guid_to_hosts) else (None, "")
        p_host, p_st = _match_sw(p_guid, str(rcopy.get("peer_node") or "")) if (pb == "switch" or p_guid in guid_to_hosts) else (None, "")
        if ub == "switch" and u_host is None and u_guid:
            has_unmatched_sw_guid = True

        up_id = str(rcopy.get("identity_status") or "").strip()
        if up_id in {"guid_conflict", "multi_host_match", "unresolved_guid", "unknown_type"}:
            fin_id = up_id
        elif "guid_conflict" in {u_st, p_st}:
            fin_id = "guid_conflict"
        elif "multi_host_match" in {u_st, p_st}:
            fin_id = "multi_host_match"
        elif ub == "unknown":
            fin_id = "unknown_type" if u_guid else "unresolved_guid"
        elif not rcopy.get("qualified") or u_st == "unresolved_guid":
            fin_id = "unresolved_guid"
        else:
            fin_id = "resolved"
        rcopy["identity_status"] = fin_id
        enriched_records.append(rcopy)

        conds = list(rcopy.get("conditions") or [])  # type: ignore[arg-type]
        st_txt = str(rcopy.get("state") or "")
        tm_txt = str(rcopy.get("status_time") or "")

        for hit_host, side, raw_p, lbl_p, dn_p, num_p, hit_guid, other_node, other_type_b in (
            (u_host, "self", rcopy.get("unhealthy_port"), rcopy.get("unhealthy_port_label"), rcopy.get("unhealthy_port_dname"), rcopy.get("unhealthy_port_number"), u_guid, rcopy.get("peer_node"), pb),
            (p_host, "peer", rcopy.get("peer_port"), rcopy.get("peer_port_label"), rcopy.get("peer_port_dname"), rcopy.get("peer_port_number"), p_guid, rcopy.get("unhealthy_node"), ub),
        ):
            if not hit_host or hit_host not in sw_by_host:
                continue
            sw_obj = sw_by_host[hit_host]
            pmap_hint = {pn: sp for (gg, pn), sp in ibl_port_hints.items() if gg == hit_guid} if hit_guid else None
            d_port, norm_p = normalize_ufm_switch_port_impl(
                raw_p,
                port_label=lbl_p,
                port_dname=dn_p,
                port_number=num_p,
                switch_model=str(sw_obj.get("model") or sw_obj.get("system_type") or ""),
                iblinkinfo_port_map=pmap_hint,
            )
            slot = per_sw_hits[hit_host].setdefault(
                norm_p or d_port or f"rec-{idx}",
                {"display_port": d_port or norm_p or "-", "sw_port": norm_p, "has_self": False, "has_peer": False, "peer_buckets": [], "conditions": [], "states": [], "times": [], "peers": []},
            )
            if d_port and "/" in d_port and "/" not in str(slot["display_port"]):
                slot["display_port"] = d_port
            targets = [slot]
            if norm_p:
                targets.append(
                    link_by_host.setdefault(hit_host, {}).setdefault(
                        norm_p.lower(),
                        {"sw_port": norm_p, "display_port": d_port or norm_p, "has_self": False, "has_peer": False, "peer_buckets": [], "conditions": [], "state": st_txt, "status_time": tm_txt},
                    )
                )
            for tgt in targets:
                if side == "self":
                    tgt["has_self"] = True
                else:
                    tgt["has_peer"] = True
                    if other_type_b not in tgt["peer_buckets"]:  # type: ignore[operator]
                        tgt["peer_buckets"].append(other_type_b)  # type: ignore[union-attr]
                for c in conds:
                    if c not in tgt["conditions"]:  # type: ignore[operator]
                        tgt["conditions"].append(c)  # type: ignore[union-attr]
            if st_txt and st_txt not in slot["states"]:  # type: ignore[operator]
                slot["states"].append(st_txt)  # type: ignore[union-attr]
            if tm_txt and tm_txt not in slot["times"]:  # type: ignore[operator]
                slot["times"].append(tm_txt)  # type: ignore[union-attr]
            if other_node and str(other_node) not in slot["peers"]:  # type: ignore[operator]
                slot["peers"].append(str(other_node))  # type: ignore[union-attr]
            if norm_p:
                if st_txt:
                    targets[1]["state"] = st_txt
                if tm_txt:
                    targets[1]["status_time"] = tm_txt

    for h_map in link_by_host.values():
        for lslot in h_map.values():
            role = (
                "self+peer"
                if (lslot["has_self"] and lslot["has_peer"])
                else ("self" if lslot["has_self"] else f"peer-{lslot['peer_buckets'][0] if lslot['peer_buckets'] else 'unknown'}")  # type: ignore[index]
            )
            lslot["role"] = role
            cond_str = ", ".join(lslot["conditions"]) or "UNHEALTHY"  # type: ignore[arg-type]
            lslot["tooltip"] = f"UFM Unhealthy ({role}): Condition={cond_str}; State={lslot['state'] or '-'}; StatusTime={lslot['status_time'] or '-'}"

    resolved_link_ports = sum(len(m) for m in link_by_host.values())
    total_rec = len(enriched_records)
    ufm_summary = {
        "present": present,
        "status": status,
        "identity_sufficient": id_sufficient,
        "error": str(obs_snapshot.get("error") or ""),
        "total_records": total_rec,
        "by_node_type": by_type,
        "dedup_unhealthy_ports": len(dedup_keys),
        "qualified_records": qualified_cnt,
        "unresolved_records": max(0, total_rec - qualified_cnt),
        "resolved_link_ports": resolved_link_ports,
        "records": enriched_records,
    }
    for srv in ufm_list:
        srv["ufm_unhealthy_view"] = ufm_summary
    for host, sw in sw_by_host.items():
        sw_id_ok = id_sufficient and (host not in conflict_hosts) and not (has_unmatched_sw_guid and not sw_has_guids.get(host, False))
        hits = list(per_sw_hits.get(host, {}).values())
        self_hits = [h for h in hits if h["has_self"]]
        peer_only = [h for h in hits if not h["has_self"]]
        p_host_n = sum(1 for h in peer_only if "host" in h["peer_buckets"])  # type: ignore[operator]
        p_unk_n = sum(1 for h in peer_only if "host" not in h["peer_buckets"] and "unknown" in h["peer_buckets"])  # type: ignore[operator]
        p_sw_n = sum(1 for h in peer_only if "host" not in h["peer_buckets"] and "unknown" not in h["peer_buckets"])  # type: ignore[operator]
        sw["ib_unhealthy_view"] = {
            "present": present,
            "status": status,
            "identity_sufficient": sw_id_ok,
            "error": str(obs_snapshot.get("error") or ""),
            "self_count": len(self_hits),
            "peer_host_count": p_host_n,
            "peer_unknown_count": p_unk_n,
            "peer_sw_count": p_sw_n,
            "hits": self_hits + peer_only,
        }
    return {**ufm_summary, "ib_link_unhealthy_by_host": link_by_host}


_HISTORY_SCHEMA = "switch-device-history-v1"
_STATUS_KIND_META: dict[str, dict[str, object]] = {
    "eth": {"network": "ethernet", "sw_type": "ETH", "prod_types": {"eth", "eth_spx"}, "air_types": {"air"}},
    "spx": {"network": "spectrumX", "sw_type": "SPX", "prod_types": {"spx", "spx_leaf", "spx_spine"}, "air_types": set()},
    "ib": {"network": "infiniband", "sw_type": "IB", "prod_types": {"ib"}, "air_types": set()},
    "bcm": {"network": "ethernet", "sw_type": "BCM", "prod_types": {"server_bcm"}, "air_types": set()},
    "minerva": {"network": "spectrumX", "sw_type": "MINERVA", "prod_types": {"server_minerva"}, "air_types": set()},
    "ufm": {"network": "infiniband", "sw_type": "UFM", "prod_types": {"server_ufm"}, "air_types": set()},
    "nvl": {"network": "nvlink", "sw_type": "NVL", "prod_types": {"nvl"}, "air_types": set()},
}


def validate_switch_status_document_impl(
    document: object,
    *,
    kind: str,
    environment: str,
    expected_project: str = "",
) -> dict:
    if not isinstance(document, dict) or document.get("schema") != _HISTORY_SCHEMA:
        raise ValueError(f"unsupported status schema: {(document.get('schema') if isinstance(document, dict) else type(document).__name__)!r}")
    spec, expected_env = _STATUS_KIND_META[kind], ("air" if environment == "air" else "prod")
    if document.get("network") != spec["network"] or document.get("device_type") != kind or document.get("environment") != expected_env:
        raise ValueError("status document metadata (network/device_type/environment) mismatch")
    if expected_project and document.get("project") != expected_project:
        raise ValueError(f"status project {document.get('project')!r} != {expected_project!r}")
    if not isinstance(document.get("devices"), list) or not isinstance(document.get("source"), dict):
        raise ValueError("status document missing devices list or source object")
    return document


def hydrate_snapshot_dict_impl(
    raw_snap: dict,
    *,
    hostname: str,
    sw_type: str,
    is_ufm: bool,
    make_missing_fn: Callable[[str, str], dict],
) -> dict:
    base = make_missing_fn(hostname, sw_type)
    if is_ufm:
        base.update({"device_kind": "ufm", "ha_summary": "Not Ready", "ufm_release": ""})
    base.update(raw_snap)
    base["hostname"], base["sw_type"] = hostname, sw_type
    if is_ufm:
        base["device_kind"] = "ufm"
    raw_tt = base.get("transceiver_temps")
    if isinstance(raw_tt, dict):
        norm_tt: dict[str, tuple[float, float | None]] = {}
        for mod_name, pair in raw_tt.items():
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] is not None:
                try:
                    norm_tt[str(mod_name).lower()] = (float(pair[0]), float(pair[1]) if pair[1] is not None else None)
                except (TypeError, ValueError):
                    continue
        base["transceiver_temps"] = norm_tt
    raw_ts = base.get("transceiver_signals")
    if isinstance(raw_ts, dict):
        norm_ts: dict[str, dict[str, object]] = {}
        for mod_name, mod_rec in raw_ts.items():
            if not isinstance(mod_rec, dict):
                continue
            mcopy = dict(mod_rec)
            raw_chs = mcopy.get("channels")
            if isinstance(raw_chs, dict):
                norm_chs: dict[int, dict[str, object]] = {}
                for ch_k, ch_v in raw_chs.items():
                    if isinstance(ch_v, dict):
                        try:
                            norm_chs[int(ch_k)] = dict(ch_v)
                        except (TypeError, ValueError):
                            continue
                mcopy["channels"] = norm_chs
            elif isinstance(raw_chs, list):
                mcopy["channels"] = [dict(ch_v) for ch_v in raw_chs if isinstance(ch_v, Mapping)]
            norm_ts[str(mod_name).lower()] = mcopy
        base["transceiver_signals"] = norm_ts
    return base


def project_status_document_devices_impl(
    status_doc: dict | None,
    inventory_rows: list[dict],
    *,
    kind: str,
    environment: str = "production",
    short_key_fn: Callable[[str], str],
    norm_serial_fn: Callable[[object], str],
    norm_mac_fn: Callable[[object], str],
    make_missing_fn: Callable[[str, str], dict],
    fmt_iso_fn: Callable[[object], str],
    fmt_elapsed_fn: Callable[[object, object], str],
    ascii_fn: Callable[[object], str],
    host_sort_key_fn: Callable[[object], tuple],
) -> list[dict]:
    """Project `*-device-status.json` onto current inventory via the shared 5-state table."""
    spec, is_ufm = _STATUS_KIND_META[kind], (kind == "ufm")
    sw_type, env_norm = str(spec["sw_type"]), ("air" if environment == "air" else "production")
    allowed_types: set[str] = spec["air_types"] if env_norm == "air" else spec["prod_types"]  # type: ignore[assignment]
    scoped_rows, seen_hosts, short_counts = [], set(), {}
    for row in inventory_rows:
        host, rtype = str(row.get("hostname") or "").strip(), str(row.get("type") or "").strip().casefold()
        if host and rtype in allowed_types and host.casefold() not in seen_hosts:
            seen_hosts.add(host.casefold())
            scoped_rows.append(row)
            if sk := short_key_fn(host):
                short_counts[sk] = short_counts.get(sk, 0) + 1

    rec_by_exact: dict[str, list[dict]] = {}
    rec_by_short: dict[str, list[dict]] = {}
    for item in ((status_doc.get("devices") or []) if isinstance(status_doc, dict) else []):
        if isinstance(item, dict) and str(item.get("hostname") or "").strip():
            rhost = str(item["hostname"]).strip()
            rec_by_exact.setdefault(rhost.casefold(), []).append(item)
            if rsk := str(item.get("short_key") or short_key_fn(rhost)):
                rec_by_short.setdefault(rsk, []).append(item)

    generated_at = status_doc.get("generated_at") if isinstance(status_doc, dict) else None
    projected: list[dict] = []
    for entry in scoped_rows:
        host, folded, sk = entry["hostname"], entry["hostname"].casefold(), short_key_fn(entry["hostname"])
        exact_hits, short_hits = rec_by_exact.get(folded, []), rec_by_short.get(sk, [])
        rec = exact_hits[0] if len(exact_hits) == 1 else (short_hits[0] if short_counts.get(sk, 0) == 1 and len(short_hits) == 1 else None)
        inv_sn = norm_serial_fn(entry.get("serial") or entry.get("sn") or "")
        inv_mac = norm_mac_fn(entry.get("eth0_mac") or entry.get("mac") or "")
        if rec is not None:
            pid = rec.get("physical_identity") if isinstance(rec.get("physical_identity"), dict) else {}
            prev_sn, prev_mac = norm_serial_fn(pid.get("serial")), norm_mac_fn(pid.get("mgmt_mac"))
            if (inv_sn and prev_sn and inv_sn.casefold() != prev_sn.casefold()) or (inv_mac and prev_mac and inv_mac != prev_mac):
                rec = None

        attempt = (rec.get("current_attempt") or {}) if isinstance(rec, dict) and isinstance(rec.get("current_attempt"), dict) else {}
        selected_now = bool(rec is not None and not rec.get("carried") and str(attempt.get("status") or "") != "skipped_unplanned")
        last_success_at = rec.get("last_success_at") if isinstance(rec, dict) else None
        raw_snap = rec.get("last_known_snapshot") if isinstance(rec, dict) and isinstance(rec.get("last_known_snapshot"), dict) else None
        has_prior_history = bool(last_success_at and raw_snap is not None)
        collected_ok = bool(rec is not None and rec.get("collected") is True and raw_snap is not None)
        prior_avail = str(rec.get("availability_state") or "") if isinstance(rec, dict) else ""

        if not selected_now:
            if has_prior_history:
                preserved_state = "Offline" if prior_avail == "Offline" else "Online"
                sw = hydrate_snapshot_dict_impl(raw_snap, hostname=host, sw_type=sw_type, is_ufm=is_ufm, make_missing_fn=make_missing_fn)  # type: ignore[arg-type]
                sw["availability_state"] = preserved_state
                sw["_disposition"] = "not_due"
                last_disp = fmt_iso_fn(last_success_at)
                if not sw.get("collect_time") and last_disp:
                    sw["collect_time"] = last_disp
                if preserved_state == "Offline":
                    sw.update({
                        "last_success_at": last_success_at,
                        "last_success_display": last_disp,
                        "offline_elapsed_text": fmt_elapsed_fn(last_success_at, attempt.get("timestamp") or generated_at),
                        "collection_attempt_time": fmt_iso_fn(attempt.get("timestamp")),
                        "collection_error": ascii_fn(attempt.get("failure_reason") or "Not selected in current round; keeping last offline state"),
                    })
            else:
                sw = make_missing_fn(host, sw_type)
                if is_ufm:
                    sw["device_kind"] = "ufm"
                sw.update({
                    "availability_state": "MISSING",
                    "collection_attempted": False,
                    "_disposition": "not_due",
                    "collection_attempt_time": fmt_iso_fn(attempt.get("timestamp") or generated_at),
                    "collection_error": "Not selected in current round; no prior successful snapshot",
                })
                if inv_sn:
                    sw["serial"] = inv_sn
        elif collected_ok:
            sw = hydrate_snapshot_dict_impl(raw_snap, hostname=host, sw_type=sw_type, is_ufm=is_ufm, make_missing_fn=make_missing_fn)  # type: ignore[arg-type]
            sw["availability_state"] = "Online"
            sw["_device_batch_utc"] = (status_doc.get("source") or {}).get("collected_at_utc")
            sw["last_success_at"] = last_success_at
            sw["_disposition"] = "ok"
            last_disp = fmt_iso_fn(last_success_at)
            if not sw.get("collect_time") and last_disp:
                sw["collect_time"] = last_disp
            sw["collection_attempt_time"] = fmt_iso_fn(attempt.get("timestamp"))
        elif has_prior_history:
            sw = hydrate_snapshot_dict_impl(raw_snap, hostname=host, sw_type=sw_type, is_ufm=is_ufm, make_missing_fn=make_missing_fn)  # type: ignore[arg-type]
            sw.update({
                "availability_state": "Offline",
                "_disposition": "ok",
                "last_success_at": last_success_at,
                "last_success_display": fmt_iso_fn(last_success_at),
                "offline_elapsed_text": fmt_elapsed_fn(last_success_at, attempt.get("timestamp") or generated_at),
                "collection_attempt_time": fmt_iso_fn(attempt.get("timestamp")),
                "collection_error": ascii_fn(attempt.get("failure_reason") or "No snapshot returned in current round"),
            })
        else:
            sw = make_missing_fn(host, sw_type)
            if is_ufm:
                sw["device_kind"] = "ufm"
            sw.update({
                "availability_state": "MISSING",
                "collection_attempted": True,
                "_disposition": "due_but_missing",
                "collection_attempt_time": fmt_iso_fn(attempt.get("timestamp") or generated_at),
                "collection_error": ascii_fn(attempt.get("failure_reason") or ("No UFM snapshot returned in current batch" if is_ufm else "No snapshot returned in current batch")),
            })
            if inv_sn:
                sw["serial"] = inv_sn
        sw.update({"environment": env_norm, "template": str(entry.get("template") or ""), "csv_type": str(entry.get("type") or "")})
        if kind in {"bcm", "minerva"}:
            sw["device_kind"] = kind
        projected.append(sw)
    projected.sort(key=lambda item: host_sort_key_fn(item["hostname"]))
    return projected


_VALID_LINK_IFACE_RE = re.compile(r"(?:swp\d+(?:s\d+)?|sw\d+p\d+|acp\d+)", re.IGNORECASE)
_BER_LIKE_RE = re.compile(r"[-+]?\d+(?:\.\d+)?E[-+]?\d+", re.IGNORECASE)
_STATE_WORD_RE = re.compile(r"[A-Za-z][A-Za-z_-]*")


def _looks_numeric_cell(val: str) -> bool:
    if val == "":
        return True
    try:
        float(val)
        return True
    except ValueError:
        return False


def scoped_link_snapshots(link_dir, inventory_hosts, parse_timestamp, read_snapshot, log):
    """Filter before selecting baselines, preserving both sources for a shared batch."""
    hosts = {h.casefold(): h for h in inventory_hosts}
    by_time = {}
    for directory in (link_dir / "history", link_dir):
        for path in directory.glob("*.csv"):
            ts = parse_timestamp(path.stem)
            if ts is not None:
                by_time.setdefault(ts, []).append(path)
    selected, cutoff = {}, None
    for ts in sorted(by_time, reverse=True):
        if cutoff and ts < cutoff:
            break
        headers, rows, digests = [], {}, []
        for path in by_time[ts]:
            try:
                cols, source, digest = read_snapshot(path)
            except (OSError, UnicodeError, ValueError, csv.Error) as exc:
                log(f"Could not read {path.name}: {exc}")
                continue
            if not source:
                continue
            if headers and headers != cols:
                # Prefer the current schema while retaining older, non-overlapping ports.
                indexes = [headers.index(col) if col in headers else None for col in cols]
                rows = {k: [r[i] if i is not None and i < len(r) else "" for i in indexes] for k, r in rows.items()}
            headers = cols
            digests.append(digest)
            for (name, port), row in source.items():
                canonical = hosts.get(name.strip().casefold())
                if canonical:
                    rows[canonical, port] = row if name == canonical else [canonical, *row[1:]]
        if rows:
            cutoff = cutoff or ts - timedelta(days=8)
            selected[by_time[ts][-1]] = (headers, rows, hashlib.sha256("|".join(digests).encode()).hexdigest())
    return selected


def normalize_link_row_impl(headers: list[str], row: list[str]) -> list[str] | None:
    """Validate and recover short legacy Link CSV rows while preserving full-length invalid-BER rows (`R25-01`)."""
    if len(row) < 3 or len(row) > len(headers):
        return None
    if not _VALID_LINK_IFACE_RE.fullmatch(row[1]):
        return None
    header_keys = [h.casefold() for h in headers]
    header_set = set(header_keys)

    def _ok_state(v: str, *, allow_empty: bool = True) -> bool:
        s = str(v or "").strip()
        return allow_empty if s == "" else bool(_STATE_WORD_RE.fullmatch(s))

    if "oper-status" in header_set:
        st_idx = header_keys.index("oper-status")
        return row if (len(row) == len(headers) and _ok_state(row[st_idx], allow_empty=True)) else None

    if not _ok_state(row[-1], allow_empty=(len(row) == len(headers))):
        return None

    middle = list(row[2:-1])
    if len(row) == len(headers):
        # Full-column IB (8 cols) or NVLink (7 cols) row: keep raw Effective-BER (even `"bad"` / `"NaN"`)
        # so `health_classifier.parse_ber_value` raises `REASON_INVALID_BER` instead of dropping the port!
        if ("carrier-down-count" in header_set or "link-downed" in header_set) and any(
            not _looks_numeric_cell(v) for v in middle[1:]
        ):
            return None
        return list(row)

    if "carrier-down-count" in header_set:
        values = ["", "", "", "", ""]
        if middle and _BER_LIKE_RE.fullmatch(middle[0]):
            values[0] = middle.pop(0)
            if middle:
                values[1] = middle.pop(0)
        elif len(middle) >= 2 and middle[0] == "0":
            values[1] = middle.pop(0)
        for pos in (2, 3, 4):
            if middle:
                values[pos] = middle.pop(0)
        if middle or any(not _looks_numeric_cell(v) for v in values[1:]):
            return None
        return row[:2] + values + [row[-1]]

    if "link-downed" in header_set:
        values = ["", "", "", ""]
        if middle and _BER_LIKE_RE.fullmatch(middle[0]):
            values[0] = middle.pop(0)
            if middle:
                values[1] = middle.pop(0)
        elif len(middle) >= 3 and middle[0] == "0":
            values[1] = middle.pop(0)
        for pos in (2, 3):
            if middle:
                values[pos] = middle.pop(0)
        if middle or any(not _looks_numeric_cell(v) for v in values[1:]):
            return None
        return row[:2] + values + [row[-1]]

    return None


def split_concatenated_link_row_impl(headers: list[str], row: list[str]) -> list[list[str]]:
    if len(row) <= len(headers):
        return [row]
    starts = [
        i for i in range(len(row) - 1)
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]*", row[i]) and _VALID_LINK_IFACE_RE.fullmatch(row[i + 1])
    ]
    return [row[s:e] for s, e in zip(starts, starts[1:] + [len(row)])]


def compute_flapping_events_impl(cur_raw: object, old_raw: object, *, multiplier: int = 1) -> int:
    if multiplier <= 0:
        return 0
    cur_text, old_text = str(cur_raw or "").strip(), str(old_raw or "").strip()
    if not cur_text or not old_text:
        return 0
    try:
        cur_val, old_val = Decimal(cur_text), Decimal(old_text)
    except InvalidOperation:
        return 0
    if not cur_val.is_finite() or not old_val.is_finite() or cur_val < 0 or old_val < 0:
        return 0
    delta = cur_val if cur_val < old_val else (cur_val - old_val)
    return int(delta // Decimal(multiplier))


def parse_uptime_days_impl(raw_uptime: object) -> float | None:
    txt = str(raw_uptime or "").strip().lower()
    if not txt or txt in {"-", "n/a", "na"}:
        return None
    total_days, matched = 0.0, False
    scales = {
        "year": 365.0, "years": 365.0, "yr": 365.0, "yrs": 365.0,
        "month": 30.0, "months": 30.0, "mon": 30.0, "mons": 30.0,
        "week": 7.0, "weeks": 7.0, "wk": 7.0, "wks": 7.0,
        "day": 1.0, "days": 1.0, "d": 1.0,
        "hour": 1.0 / 24.0, "hours": 1.0 / 24.0, "hr": 1.0 / 24.0, "hrs": 1.0 / 24.0, "h": 1.0 / 24.0,
        "minute": 1.0 / 1440.0, "minutes": 1.0 / 1440.0, "min": 1.0 / 1440.0, "mins": 1.0 / 1440.0, "m": 1.0 / 1440.0,
        "second": 1.0 / 86400.0, "seconds": 1.0 / 86400.0, "sec": 1.0 / 86400.0, "secs": 1.0 / 86400.0, "s": 1.0 / 86400.0,
    }
    for num_s, unit in re.findall(r"(\d+)\s*([a-z]+)\b", txt):
        if unit in {"load", "average", "user", "users"}:
            continue
        if unit not in scales:
            return None
        matched = True
        total_days += float(num_s) * scales[unit]
    if hm := re.search(r"(?:^|,\s*|\s|up\s+)(\d{1,2}):(\d{2})(?::\d{2})?(?:\s|,|$)", txt):
        matched = True
        total_days += int(hm.group(1)) / 24.0 + int(hm.group(2)) / 1440.0
    return total_days if (matched and total_days > 0.0) else None


def _fmt_flap_span(span: timedelta | None) -> str:
    if span is None:
        return ""
    total_minutes = max(0, int(span.total_seconds() // 60))
    hours, minutes = divmod(total_minutes, 60)
    return f"{hours}h{minutes}m" if (hours and minutes) else (f"{hours}h" if hours else f"{minutes}m")


def evaluate_port_flapping_impl(
    key: tuple,
    cur_raw: object,
    *,
    flap_idx: int,
    multiplier: int,
    latest_ts: datetime | None,
    in_24h: list[tuple[datetime, object, dict]],
    prior_valid: list[tuple[datetime, object, dict]],
    uptime_days: float | None = None,
    domain: str = "",
    flapping_window: timedelta = timedelta(hours=24),
    min_events: int = 2,
    burst_events: int = 3,
    fallback_burst_events: int = 5,
    severe_total_events: int = 50,
    uptime_min_events: int = 10,
    uptime_daily_rate: float = 3.0,
) -> tuple[bool, str]:
    if multiplier <= 0:
        return False, ""
    cur_text = str(cur_raw or "").strip()
    if not cur_text:
        return False, ""
    try:
        cur_val = Decimal(cur_text)
    except InvalidOperation:
        return False, ""
    if not cur_val.is_finite() or cur_val < 0:
        return False, ""
    total_downs = int(cur_val // Decimal(multiplier))

    def _port_pts(snaps_seq: list[tuple[datetime, object, dict]]) -> list[tuple[datetime, str, Decimal]]:
        pts: list[tuple[datetime, str, Decimal]] = []
        for s_ts, _, s_map in snaps_seq:
            row = s_map.get(key)
            if row is None or flap_idx >= len(row):
                continue
            vt = str(row[flap_idx] or "").strip()
            if not vt:
                continue
            try:
                vd = Decimal(vt)
            except InvalidOperation:
                continue
            if vd.is_finite() and vd >= 0:
                pts.append((s_ts, vt, vd))
        return pts

    all_prior_pts = _port_pts(prior_valid) if prior_valid else _port_pts(in_24h)
    port_in_24h = [pt for pt in all_prior_pts if latest_ts is None or pt[0] >= latest_ts - flapping_window]
    if domain == "ibl":
        # Carrier-Down-Count is cumulative. Replay only this port's comparable
        # samples. A reset or a gap beyond the window establishes a new baseline.
        if not port_in_24h or latest_ts is None:
            return False, "Flapping unverified: no recent baseline"
        previous = port_in_24h[-1][2]
        rising = quiet = 0
        reason = ""
        for _, _, value in [*reversed(port_in_24h[:-1]), (latest_ts, cur_text, cur_val)]:
            delta = value - previous
            previous = value
            if delta < 0:
                reason = ""
                rising = quiet = 0
                continue
            events = int(delta // Decimal(multiplier))
            rising = rising + 1 if events else 0
            quiet = 0 if events else quiet + 1
            if events >= burst_events:
                reason = f"Flapping: +{events} down events in one interval"
            elif rising >= min_events:
                reason = f"Flapping: down events in {rising} consecutive intervals"
            elif quiet >= 2:
                reason = ""
        if reason:
            return True, f"{reason} (total {total_downs}, quiet intervals {quiet})"
        return False, ""

    port_older = [pt for pt in all_prior_pts if latest_ts is not None and pt[0] < latest_ts - flapping_window]

    if port_in_24h:
        chron = list(reversed(port_in_24h)) + [(latest_ts or port_in_24h[0][0], cur_text, cur_val)]
        osc_intervals = sum(1 for a, b in zip(chron, chron[1:]) if compute_flapping_events_impl(b[1], a[1], multiplier=multiplier) >= 1)
        raw_steps = [(b[2] - a[2] if b[2] >= a[2] else b[2]) for a, b in zip(chron, chron[1:])]
        raw_active = sum(1 for rs in raw_steps if rs >= 1)
        if osc_intervals >= min_events or (
            multiplier > 1 and raw_active >= min_events and int(sum(raw_steps, Decimal(0)) // Decimal(multiplier)) >= min_events
        ):
            eff_n = max(osc_intervals, raw_active)
            return True, f"Flapping: oscillated in {eff_n} intervals within 24h (total {total_downs})"
        win_delta = compute_flapping_events_impl(cur_text, port_in_24h[-1][1], multiplier=multiplier)
        if win_delta >= burst_events:
            span_s = _fmt_flap_span(latest_ts - port_in_24h[-1][0]) if latest_ts is not None else "24h"
            return True, f"Flapping: +{win_delta} down events in {span_s} (total {total_downs})"
    elif port_older and latest_ts is not None:
        p_ts, p_txt, _ = port_older[0]
        span = latest_ts - p_ts
        gap_days = max(1.0, span.total_seconds() / 86400.0)
        win_delta = compute_flapping_events_impl(cur_text, p_txt, multiplier=multiplier)
        if win_delta >= fallback_burst_events or (win_delta >= burst_events and win_delta / gap_days >= 2.0):
            return True, f"Flapping: +{win_delta} down events over {_fmt_flap_span(span)} (total {total_downs})"

    if uptime_days is not None and uptime_days > 0 and total_downs >= uptime_min_events:
        daily_rate = total_downs / max(uptime_days, 1.0)
        if daily_rate >= uptime_daily_rate:
            return True, f"Flapping: {total_downs} down events over {uptime_days:.1f}d uptime ({daily_rate:.1f}/d)"
    if total_downs >= severe_total_events:
        return True, f"Flapping: severe cumulative {total_downs} down events"
    return False, ""


# ==============================================================================
# Verified SHA-256 L1/L2 Cache & 9-Domain Pure-Data `MonitorDomainBundle v1`
# ==============================================================================

def _canonical_json_sha256(obj: object) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()


def normalize_planned_port_map_digest(planned_port_map: Mapping[str, Iterable[str]] | None) -> tuple[bool, str]:
    """Return `(plan_available, plan_sha256)` distinguishing `None` (no plan) from `{}` or active plan."""
    if not isinstance(planned_port_map, Mapping):
        return False, _canonical_json_sha256({"plan_available": False, "ports": None})
    norm_entries: list[tuple[str, list[str]]] = []
    for dev_k, pset in planned_port_map.items():
        dk = str(dev_k or "").strip().rstrip(".").casefold()
        if not dk:
            continue
        norm_ps = sorted({str(p).strip().casefold() for p in (pset or ()) if str(p).strip()})
        if norm_ps:
            norm_entries.append((dk, norm_ps))
    norm_entries.sort(key=lambda item: item[0])
    return True, _canonical_json_sha256({"plan_available": True, "ports": norm_entries})


def compute_planned_ports_digest(planned_ports: Mapping[str, object] | None) -> str:
    """Deterministic SHA-256 over full `load_planned_ports` structure (`eth`, `ib`, `ufm`)."""
    if not isinstance(planned_ports, Mapping):
        return _canonical_json_sha256({"available": False})
    summary_map: dict[str, object] = {}
    for net in sorted(str(k) for k in planned_ports.keys()):
        blk = planned_ports.get(net)
        if not isinstance(blk, Mapping):
            summary_map[net] = None
            continue
        raw_pm = blk.get("raw_ports") if blk.get("raw_ports") is not None else blk.get("ports")
        p_avail, p_sha = normalize_planned_port_map_digest(raw_pm if isinstance(raw_pm, Mapping) else None)
        summary_map[net] = {
            "plan_available": p_avail and (blk.get("counts") is not None or bool(raw_pm)),
            "counts": blk.get("counts"),
            "ports_sha256": p_sha,
        }
    return _canonical_json_sha256(summary_map)


def compute_link_dependency_digest(
    *,
    domain: str,
    scope: str,
    snapshot_lineage_sha256: str,
    diff_hours: Sequence[int],
    watch_fields: Sequence[str],
    show_transceiver_temp: bool,
    planned_port_map: Mapping[str, Iterable[str]] | None,
    expected_inventory_hosts: Sequence[str],
    transceiver_temps: Mapping[str, object] | None,
    transceiver_signals: Mapping[str, object] | None,
    unhealthy_ports_by_host: Mapping[str, object] | None,
    switch_uptimes: Mapping[str, object] | None,
    ber_threshold: object,
    timezone_name: str = "UTC",
    transceiver_pn_fw: Mapping[str, object] | None = None,
) -> tuple[str, bool, str]:
    """Compute `(link_dep_sha256, plan_available, plan_sha256)` over ALL Link classification & UI inputs."""
    plan_avail, plan_sha = normalize_planned_port_map_digest(planned_port_map)
    inv_sha = _canonical_json_sha256([str(h).strip() for h in expected_inventory_hosts if str(h or "").strip()])
    temps_sha = _canonical_json_sha256(transceiver_temps or {})
    pn_fw_sha = _canonical_json_sha256(transceiver_pn_fw or {})
    sigs_sha = _canonical_json_sha256(transceiver_signals or {})
    unh_sha = _canonical_json_sha256((unhealthy_ports_by_host or {}) if domain == "ibl" else {})
    up_sha = _canonical_json_sha256(switch_uptimes or {})
    dep_sha = _canonical_json_sha256({
        "cache_schema": HTML_CACHE_SCHEMA_VERSION,
        "bundle_model": BUNDLE_MODEL_VERSION,
        "verdict_model": hc.VERDICT_MODEL_VERSION,
        "csv_parser": CSV_SNAP_PARSER_VERSION,
        "row_cap": STATIC_HTML_ROW_CAP,
        "domain": domain,
        "scope": scope,
        "tz": timezone_name,
        "link_render_version": LINK_RENDER_VERSION,
        **({"ib_flapping_policy": "recent-deltas-v1"} if domain == "ibl" else {}),
        "snapshot_lineage_sha256": snapshot_lineage_sha256,
        "diff_hours": list(diff_hours),
        "watch_fields": list(watch_fields),
        "show_transceiver_temp": bool(show_transceiver_temp),
        "plan_available": plan_avail,
        "plan_sha256": plan_sha,
        "inventory_sha256": inv_sha,
        "temps_sha256": temps_sha,
        "pn_fw_sha256": pn_fw_sha,
        "signals_sha256": sigs_sha,
        "unhealthy_sha256": unh_sha,
        "uptimes_sha256": up_sha,
        "ber_threshold": str(ber_threshold),
    })
    return dep_sha, plan_avail, plan_sha


def _serialize_device_rollup(dr: hc.DeviceRollup) -> dict[str, object]:
    return {
        "hostname": dr.hostname,
        "disposition": dr.disposition,
        "dev_qual_bits": dr.dev_qual_bits,
        "verdict": dr.verdict,
        "priority_rule": dr.priority_rule,
        "bucket": dr.bucket,
        "quality_badges": list(dr.quality_badges),
        "quality_codes": list(dr.quality_codes),
        "effective_health_ok": dr.effective_health_ok,
        "sn2201_dc_psu_exempted": dr.sn2201_dc_psu_exempted,
        "link_applicable": dr.link_applicable,
        "online": dr.online,
        "upgrade_needed": dr.upgrade_needed,
        "unhealthy_ports": dr.unhealthy_ports,
        "measured_ports": dr.measured_ports,
        "problem_ports": dr.problem_ports,
        "warning_ports": dr.warning_ports,
        "good_up_ports": dr.good_up_ports,
        "unused_down_ports": dr.unused_down_ports,
        "link_group_all_good": dr.link_group_all_good,
        "all_measured_ports_good": dr.all_measured_ports_good,
        "is_switch_all_good": dr.is_switch_all_good,
        "show_in_good": dr.show_in_good,
        "historical_badge": dr.historical_badge,
    }


def _deserialize_device_rollup(d: Mapping[str, object]) -> hc.DeviceRollup:
    return hc.DeviceRollup(
        hostname=str(d["hostname"]),
        disposition=str(d["disposition"]),
        dev_qual_bits=int(d["dev_qual_bits"]),  # type: ignore[arg-type]
        verdict=int(d["verdict"]),  # type: ignore[arg-type]
        priority_rule=str(d["priority_rule"]),
        bucket=str(d["bucket"]),
        quality_badges=tuple(str(x) for x in (d.get("quality_badges") or ())),  # type: ignore[union-attr]
        quality_codes=tuple(str(x) for x in (d.get("quality_codes") or ())),  # type: ignore[union-attr]
        effective_health_ok=bool(d["effective_health_ok"]),
        sn2201_dc_psu_exempted=bool(d["sn2201_dc_psu_exempted"]),
        link_applicable=bool(d["link_applicable"]),
        online=bool(d["online"]),
        upgrade_needed=bool(d["upgrade_needed"]),
        unhealthy_ports=int(d["unhealthy_ports"]),  # type: ignore[arg-type]
        measured_ports=int(d["measured_ports"]),  # type: ignore[arg-type]
        problem_ports=int(d["problem_ports"]),  # type: ignore[arg-type]
        warning_ports=int(d["warning_ports"]),  # type: ignore[arg-type]
        good_up_ports=int(d["good_up_ports"]),  # type: ignore[arg-type]
        unused_down_ports=int(d["unused_down_ports"]),  # type: ignore[arg-type]
        link_group_all_good=bool(d["link_group_all_good"]),
        all_measured_ports_good=bool(d["all_measured_ports_good"]),
        is_switch_all_good=bool(d["is_switch_all_good"]),
        show_in_good=bool(d["show_in_good"]),
        historical_badge=None if d.get("historical_badge") is None else str(d["historical_badge"]),
    )


_XCVR_MOD_RE = re.compile(r"^(swp\d+|sw\d+|acp\d+|fnm\d+)(?:$|[sp]\d+)")
_XCVR_EMPTY_TOKENS = frozenset({"", "n/a", "na", "none", "-", "null"})


def transceiver_module_for_interface(interface: str) -> str:
    """把breakout接口名规范化为其共享的物理模块名。"""
    name = interface.strip().lower()
    m = _XCVR_MOD_RE.match(name)
    return m.group(1) if m else name


def _clean_xcvr_token(raw: object) -> str:
    s = str(raw or "").strip()
    return "" if s.casefold() in _XCVR_EMPTY_TOKENS else s


def parse_transceiver_pn_and_fw(text: str) -> dict[str, tuple[str, str]]:
    """Parse per-module `(pn, fw)` from `nv show platform transceiver detail` (`R26-11`)."""
    results: dict[str, tuple[str, str]] = {}
    cur_mod = ""
    sub_indent = -1
    fields: dict[str, str] = {}

    def _save() -> None:
        if not cur_mod:
            return
        st_fold = fields.get("status", "").casefold()
        diag_fold = fields.get("diagnostics-status", "").casefold()
        present = st_fold not in {"absent", "removed", "not present", "non present"} and "non present" not in diag_fold
        if not present:
            results[cur_mod] = ("-", "-")
            return
        pn = _clean_xcvr_token(fields.get("vendor-pn") or fields.get("vendor_pn")) or _clean_xcvr_token(fields.get("part-number") or fields.get("part_number")) or "-"
        # Priority: fw-version -> active-firmware -> firmware-version -> vendor-rev -> "-" (NEVER CMIS revision-compliance!)
        fw = (
            _clean_xcvr_token(fields.get("fw-version") or fields.get("fw_version"))
            or _clean_xcvr_token(fields.get("active-firmware") or fields.get("active_firmware"))
            or _clean_xcvr_token(fields.get("firmware-version") or fields.get("firmware_version"))
            or _clean_xcvr_token(fields.get("vendor-rev") or fields.get("vendor_rev"))
            or "-"
        )
        results[cur_mod] = (pn, fw)

    for line in text.splitlines():
        # Optical lane telemetry can vastly outnumber module fields. Skip nested
        # sections before splitting values; never use a lane's revision as FW.
        if sub_indent >= 0 and len(line) > sub_indent and line[sub_indent] == " " and line.startswith(" " * (sub_indent + 1)):
            continue
        if not line.strip() or line.lstrip().startswith(("#", "$", "=")):
            continue
        if not line.startswith(" "):
            top = re.match(r"^(?:Port\s+)?([A-Za-z0-9_.-]+)\s*:?\s*$", line.strip(), re.IGNORECASE)
            _save()
            cur_mod = transceiver_module_for_interface(top.group(1)) if top else ""
            sub_indent = -1
            fields = {}
            continue
        if not cur_mod:
            continue
        ind = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if ":" not in s:
            continue
        k_raw, v_raw = s.split(":", 1)
        k, v = k_raw.strip().lower(), v_raw.strip()
        if not v:
            if sub_indent < 0 or ind < sub_indent:
                sub_indent = ind
            continue
        if sub_indent >= 0:
            if ind > sub_indent:
                continue
            sub_indent = -1
        fields[k] = v
    _save()
    return results


_XCVR_CMD_HDR = "# Execute Command: nv show platform transceiver detail"


def extract_tar_pn_fw_cached(
    tar_path: Path | None, cache: VerifiedSnapshotHtmlCache | None,
) -> dict[str, dict[str, tuple[str, str]]]:
    if tar_path is None or not tar_path.is_file():
        return {}
    c_file: Path | None = None
    tar_sha = ""
    if cache is not None and cache.cache_root is not None:
        try:
            tar_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
            c_file = cache.cache_root / "l1-pnfw" / tar_sha[:2] / f"{tar_sha}.{BUNDLE_MODEL_VERSION}.json"
            if c_file.is_file():
                doc = json.loads(c_file.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and doc.get("sha256") == tar_sha and isinstance(doc.get("hosts"), dict):
                    return {str(h): {str(m): (str(v[0]), str(v[1])) for m, v in mmap.items() if isinstance(v, list) and len(v) == 2} for h, mmap in doc["hosts"].items() if isinstance(mmap, dict)}
        except (OSError, ValueError, TypeError, AttributeError):
            pass
    out: dict[str, dict[str, tuple[str, str]]] = {}
    try:
        with tarfile.open(tar_path, "r:*") as tf:
            for member in tf:
                if not member.isfile() or not member.name.lower().endswith(".info"):
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                txt = fobj.read().decode("utf-8", errors="replace")
                idx = txt.find(_XCVR_CMD_HDR)
                if idx < 0:
                    continue
                after = txt[idx + len(_XCVR_CMD_HDR):]
                nxt = after.find("# Execute Command:")
                sec_body = after[:nxt] if nxt >= 0 else after
                mod_pf = parse_transceiver_pn_and_fw(sec_body)
                if mod_pf:
                    out[Path(member.name).stem] = mod_pf
    except (OSError, tarfile.TarError, EOFError):
        return {}
    if c_file is not None and tar_sha:
        try:
            c_file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(c_file.parent, 0o700)
            payload = {"sha256": tar_sha, "hosts": {h: {m: [p, f] for m, (p, f) in mmap.items()} for h, mmap in out.items()}}
            _atomic_write_same_dir(c_file, json.dumps(payload, separators=(",", ":")).encode("utf-8"), mode=0o600)
        except OSError:
            pass
    return out


class VerifiedSnapshotHtmlCache:
    """Private `0700` L1/L2 cache keyed strictly by verified `content_sha256` (never `mtime/size`!)."""

    def __init__(self, cache_root: Path | None) -> None:
        self.cache_root = cache_root
        self._mem_csv_cache: dict[tuple[str, str], tuple[list[str], dict[tuple, list[str]]]] = {}
        if cache_root is not None:
            try:
                cache_root.mkdir(parents=True, mode=0o700, exist_ok=True)
                os.chmod(cache_root, 0o700)
            except OSError:
                self.cache_root = None

    def load_or_parse_csv_snap(
        self,
        path: Path,
        *,
        scope: str,
        is_air_fn: Callable[[object], bool],
        split_fn: Callable[[list[str], list[str]], list[list[str]]],
        normalize_fn: Callable[[list[str], list[str]], list[str] | None],
        raw_bytes: bytes | None = None,
        precomputed_sha256: str | None = None,
    ) -> tuple[list[str], dict[tuple, list[str]], str]:
        if raw_bytes is None:
            raw_bytes = path.read_bytes()
        snap_sha = precomputed_sha256 or hashlib.sha256(raw_bytes).hexdigest()
        mem_hit = self._mem_csv_cache.get((snap_sha, scope))
        if mem_hit is not None:
            return list(mem_hit[0]), dict(mem_hit[1]), snap_sha
        cache_file: Path | None = None
        if self.cache_root is not None:
            sub = self.cache_root / "l1-csv" / snap_sha[:2]
            cache_file = sub / f"{snap_sha}.{scope}.{CSV_SNAP_PARSER_VERSION}.json"
            if cache_file.is_file():
                try:
                    cached = json.loads(cache_file.read_text(encoding="utf-8"))
                    if isinstance(cached, dict) and cached.get("sha256") == snap_sha:
                        hdrs = [str(x) for x in cached["headers"]]
                        rows_map = {tuple(item[0]): list(item[1]) for item in cached["items"]}
                        self._mem_csv_cache[(snap_sha, scope)] = (hdrs, rows_map)
                        return list(hdrs), dict(rows_map), snap_sha
                except Exception:
                    pass

        text = raw_bytes.decode("utf-8", errors="replace").replace("\0", "")
        headers: list[str] = []
        data: dict[tuple, list[str]] = {}
        # Locate columns once per snapshot. Malformed/concatenated records still use
        # the legacy normalizer, including its invalid BER preservation semantics.
        status_idx = -1
        check_counts = False
        interfaces: dict[str, bool] = {}
        air_hosts: dict[str, bool] = {}
        for raw in csv.reader(io.StringIO(text)):
            if not raw:
                continue
            row = [c.strip() for c in raw]
            if row[0].startswith("#") or (not row[0] and not any(row)):
                continue
            if not headers:
                headers = row
                keys = [h.casefold() for h in headers]
                if "oper-status" in keys:
                    status_idx = keys.index("oper-status")
                else:
                    check_counts = "carrier-down-count" in keys or "link-downed" in keys
                continue
            if len(row) == len(headers) and len(row) >= 3:
                iface = row[1]
                if iface not in interfaces:
                    interfaces[iface] = bool(_VALID_LINK_IFACE_RE.fullmatch(iface))
                if not interfaces[iface] or (row[status_idx] and not _STATE_WORD_RE.fullmatch(row[status_idx])):
                    continue
                if check_counts and any(not (v.isdigit() or _looks_numeric_cell(v)) for v in row[3:-1]):
                    continue
                rows = (row,)
            else:
                rows = (normalize_fn(headers, part) for part in split_fn(headers, row))
            for normalized in rows:
                if normalized is None:
                    continue
                hn = normalized[0]
                if scope != "all":
                    if hn not in air_hosts:
                        air_hosts[hn] = is_air_fn(hn)
                    if (scope == "air") != air_hosts[hn]:
                        continue
                key = (hn, normalized[1])
                prev = data.get(key)
                if prev is None or sum(bool(v) for v in normalized[2:]) > sum(bool(v) for v in prev[2:]):
                    data[key] = normalized

        if cache_file is not None:
            try:
                cache_file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                os.chmod(cache_file.parent, 0o700)
                doc = {"sha256": snap_sha, "headers": headers, "items": [[list(k), v] for k, v in data.items()]}
                _atomic_write_same_dir(cache_file, json.dumps(doc, separators=(",", ":")).encode("utf-8"), mode=0o600)
            except OSError:
                pass
        self._mem_csv_cache[(snap_sha, scope)] = (headers, data)
        return headers, data, snap_sha

    def load_or_parse_cvt_endpoints(
        self,
        path: Path,
        *,
        loader_fn: Callable[[Path], list[tuple[str, str]]],
    ) -> list[tuple[str, str]]:
        if self.cache_root is None or not path.is_file():
            return loader_fn(path)
        try:
            raw_bytes = path.read_bytes()
        except OSError:
            return loader_fn(path)
        c_sha = hashlib.sha256(raw_bytes).hexdigest()
        cfile = self.cache_root / "l1-cvt" / c_sha[:2] / f"{c_sha}.{HTML_CACHE_SCHEMA_VERSION}.json"
        if cfile.is_file():
            try:
                doc = _loads_strict_json(cfile.read_bytes())
                if isinstance(doc, dict) and doc.get("sha256") == c_sha and isinstance(doc.get("endpoints"), list):
                    return [(str(pair[0]), str(pair[1])) for pair in doc["endpoints"] if isinstance(pair, list) and len(pair) == 2]
            except Exception:
                pass
        eps = loader_fn(path)
        try:
            cfile.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(cfile.parent, 0o700)
            _atomic_write_same_dir(
                cfile,
                json.dumps({"sha256": c_sha, "endpoints": [[a, b] for a, b in eps]}, separators=(",", ":")).encode("utf-8"),
                mode=0o600,
            )
        except Exception:
            pass
        return eps

    def load_or_parse_xlsx_report(
        self,
        path: Path,
        *,
        network: str,
        load_report_fn: Callable[[Path], dict[str, object]],
    ) -> dict[str, object]:
        if self.cache_root is None or not path.is_file():
            return load_report_fn(path)
        try:
            raw_bytes = path.read_bytes()
        except OSError:
            return load_report_fn(path)
        x_sha = hashlib.sha256(raw_bytes).hexdigest()
        cfile = self.cache_root / "l1-xlsx" / x_sha[:2] / f"{x_sha}.{network}.{HTML_CACHE_SCHEMA_VERSION}.p2p-peer-v1.json"
        if cfile.is_file():
            try:
                doc = _loads_strict_json(cfile.read_bytes())
                if isinstance(doc, dict) and doc.get("sha256") == x_sha and isinstance(doc.get("report"), dict):
                    rep_cached = dict(doc["report"])
                    rep_cached["path"] = path
                    rep_cached["source"] = path.name
                    rep_cached["href"] = "99-output-p2p/" + quote(path.name)
                    return rep_cached
            except Exception:
                pass
        parsed = load_report_fn(path)
        try:
            cfile.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(cfile.parent, 0o700)
            serializable = {k: (str(v) if isinstance(v, Path) else v) for k, v in parsed.items()}
            _atomic_write_same_dir(
                cfile,
                json.dumps({"sha256": x_sha, "report": serializable}, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                mode=0o600,
            )
        except Exception:
            pass
        return parsed

    def get_l2_link_section(
        self,
        domain: str,
        link_dep_sha256: str,
    ) -> tuple[str, str, dict[str, int], datetime | None, dict[str, object]] | None:
        if self.cache_root is None:
            return None
        sec_dir = self.cache_root / "l2-link-sec"
        meta_path = sec_dir / f"{domain}-{link_dep_sha256}.json"
        mdb1_path = sec_dir / f"{domain}-{link_dep_sha256}.mdb1"
        if not meta_path.is_file() or not mdb1_path.is_file():
            return None
        try:
            doc = _loads_strict_json(meta_path.read_bytes())
            if (
                not isinstance(doc, dict)
                or doc.get("schema") != HTML_CACHE_SCHEMA_VERSION
                or doc.get("domain") != domain
                or doc.get("link_dep_sha256") != link_dep_sha256
            ):
                return None
            mdb1_bytes = mdb1_path.read_bytes()
            exp_mdb1_sha = str(doc.get("mdb1_sha256") or "")
            content_sha = str(doc.get("content_sha256") or "")
            if not exp_mdb1_sha or not content_sha or hashlib.sha256(mdb1_bytes).hexdigest() != exp_mdb1_sha:
                return None
            decode_mdb1_bytes(mdb1_bytes, expected_content_sha256=content_sha)
            light_meta = dict(doc["light_meta"])  # type: ignore[arg-type]
            light_meta["device_rollups"] = [_deserialize_device_rollup(r) for r in (doc.get("device_rollups") or [])]  # type: ignore[union-attr]
            light_meta["_preverified_mdb1"] = {
                "project": str(doc["project"]),
                "scope": str(doc["scope"]),
                "content_sha256": content_sha,
                "mdb1_bytes": mdb1_bytes,
                "attention": int(doc["bundle_metrics"]["attention"]),  # type: ignore[index,arg-type]
                "unverified": int(doc["bundle_metrics"]["unverified"]),  # type: ignore[index,arg-type]
                "good": int(doc["bundle_metrics"]["good"]),  # type: ignore[index,arg-type]
            }
            ts_raw = doc.get("latest_ts_iso")
            latest_ts = datetime.fromisoformat(str(ts_raw)) if ts_raw else None
            stats = {str(k): int(v) for k, v in (doc.get("stats") or {}).items()}  # type: ignore[union-attr]
            return str(doc["thead"]), str(doc["tbody"]), stats, latest_ts, light_meta
        except Exception:
            return None

    def put_l2_link_section(
        self,
        domain: str,
        link_dep_sha256: str,
        *,
        project: str,
        scope: str,
        section_payload: Mapping[str, object],
        mdb1_bytes: bytes,
        content_sha256: str,
        bundle_metrics: Mapping[str, int],
    ) -> None:
        if self.cache_root is None:
            return
        sec_dir = self.cache_root / "l2-link-sec"
        meta_path = sec_dir / f"{domain}-{link_dep_sha256}.json"
        mdb1_path = sec_dir / f"{domain}-{link_dep_sha256}.mdb1"
        try:
            sec_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(sec_dir, 0o700)
            _atomic_write_same_dir(mdb1_path, mdb1_bytes, mode=0o600)
            doc = {
                "schema": HTML_CACHE_SCHEMA_VERSION,
                "domain": domain,
                "link_dep_sha256": link_dep_sha256,
                "project": project,
                "scope": scope,
                "content_sha256": content_sha256,
                "mdb1_sha256": hashlib.sha256(mdb1_bytes).hexdigest(),
                "bundle_metrics": {str(k): int(v) for k, v in bundle_metrics.items()},
                "thead": section_payload["thead"],
                "tbody": section_payload["tbody"],
                "stats": section_payload["stats"],
                "latest_ts_iso": section_payload["latest_ts_iso"],
                "light_meta": section_payload["light_meta"],
                "device_rollups": section_payload["device_rollups"],
            }
            _atomic_write_same_dir(
                meta_path,
                json.dumps(doc, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"),
                mode=0o600,
            )
        except Exception:
            pass

    def get_l2_domain_artifact(self, domain: str, lineage_sha256: str) -> StagedDomainArtifact | None:
        if self.cache_root is None:
            return None
        cpath = self.cache_root / "l2-dom" / f"{domain}-{lineage_sha256}.json"
        bpath = self.cache_root / "l2-dom" / f"{domain}-{lineage_sha256}.mdb1"
        if not cpath.is_file():
            return None
        try:
            doc = _loads_strict_json(cpath.read_bytes())
            if not isinstance(doc, dict) or doc.get("lineage_sha256") != lineage_sha256 or doc.get("schema") != HTML_CACHE_SCHEMA_VERSION:
                return None
            st = str(doc["state"])
            pre_mdb1: bytes | None = None
            pre_sha: str | None = None
            b_obj = doc.get("bundle_obj")
            if st == "ready":
                if bpath.is_file() and doc.get("content_sha256") and doc.get("mdb1_sha256"):
                    raw_mdb1 = bpath.read_bytes()
                    if hashlib.sha256(raw_mdb1).hexdigest() != str(doc["mdb1_sha256"]):
                        return None
                    c_sha = str(doc["content_sha256"])
                    decode_mdb1_bytes(raw_mdb1, expected_content_sha256=c_sha)
                    pre_mdb1 = raw_mdb1
                    pre_sha = c_sha
                elif isinstance(b_obj, dict):
                    _validate_bundle_top_contract(b_obj)
                else:
                    return None
            return StagedDomainArtifact(
                domain=domain,
                state=st,
                bundle_obj=b_obj if isinstance(b_obj, dict) else None,
                observed_at=str(doc["observed_at"]) if doc.get("observed_at") is not None else None,
                bound_seq={str(k): int(v) for k, v in (doc.get("bound_seq") or {}).items()},  # type: ignore[union-attr]
                effective_observed_seq={str(k): int(v) for k, v in (doc.get("effective_observed_seq") or {}).items()} if isinstance(doc.get("effective_observed_seq"), dict) else None,
                attention=int(doc.get("attention", 0)),  # type: ignore[arg-type]
                unverified=int(doc.get("unverified", 0)),  # type: ignore[arg-type]
                good=int(doc.get("good", 0)),  # type: ignore[arg-type]
                extra_fields=dict(doc.get("extra_fields") or {}),  # type: ignore[arg-type]
                pre_encoded_mdb1=pre_mdb1,
                pre_encoded_sha256=pre_sha,
            )
        except Exception:
            return None

    def put_l2_domain_artifact(self, domain: str, lineage_sha256: str, artifact: StagedDomainArtifact) -> StagedDomainArtifact:
        if self.cache_root is None:
            return artifact
        cpath = self.cache_root / "l2-dom" / f"{domain}-{lineage_sha256}.json"
        bpath = self.cache_root / "l2-dom" / f"{domain}-{lineage_sha256}.mdb1"
        try:
            cpath.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(cpath.parent, 0o700)
            pre_mdb1 = artifact.pre_encoded_mdb1
            pre_sha = artifact.pre_encoded_sha256
            mdb1_sha_hex: str | None = None
            if artifact.state == "ready":
                if pre_mdb1 is None or pre_sha is None:
                    if artifact.bundle_obj is None:
                        return artifact
                    raw_utf8, pre_sha = canonicalize_domain_bundle(artifact.bundle_obj)
                    pre_mdb1 = encode_mdb1_bundle(raw_utf8)
                    if decode_mdb1_bytes(pre_mdb1, expected_content_sha256=pre_sha) != raw_utf8:
                        return artifact
                _atomic_write_same_dir(bpath, pre_mdb1, mode=0o600)
                mdb1_sha_hex = hashlib.sha256(pre_mdb1).hexdigest()
            doc = {
                "schema": HTML_CACHE_SCHEMA_VERSION,
                "lineage_sha256": lineage_sha256,
                "state": artifact.state,
                "content_sha256": pre_sha,
                "mdb1_sha256": mdb1_sha_hex,
                "observed_at": artifact.observed_at,
                "bound_seq": dict(artifact.bound_seq),
                "effective_observed_seq": dict(artifact.effective_observed_seq) if artifact.effective_observed_seq is not None else None,
                "attention": int(artifact.attention),
                "unverified": int(artifact.unverified),
                "good": int(artifact.good),
                "extra_fields": dict(artifact.extra_fields),
            }
            _atomic_write_same_dir(
                cpath,
                json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"),
                mode=0o600,
            )
            if pre_mdb1 is not None and pre_sha is not None:
                return StagedDomainArtifact(
                    domain=artifact.domain,
                    state=artifact.state,
                    bundle_obj=artifact.bundle_obj,
                    observed_at=artifact.observed_at,
                    bound_seq=artifact.bound_seq,
                    effective_observed_seq=artifact.effective_observed_seq,
                    attention=artifact.attention,
                    unverified=artifact.unverified,
                    good=artifact.good,
                    extra_fields=artifact.extra_fields,
                    pre_encoded_mdb1=pre_mdb1,
                    pre_encoded_sha256=pre_sha,
                )
        except Exception:
            pass
        return artifact


class _StringPool:
    """Deduplicating string pool guaranteeing `strings[0] == ''` and `strings[1] == 'ok'`."""

    def __init__(self) -> None:
        self.strings: list[str] = ["", "ok"]
        self._index: dict[str, int] = {"": 0, "ok": 1}

    def intern(self, value: object) -> int:
        if value is None:
            return 0
        s = str(value)
        idx = self._index.get(s)
        if idx is None:
            idx = len(self.strings)
            self.strings.append(s)
            self._index[s] = idx
        return idx

    def intern_disposition(self, disposition: str) -> int:
        disp = str(disposition or "").strip()
        if disp not in DISPOSITION_VALUES:
            raise DomainBundleError(f"invalid disposition {disp!r}; expected one of {DISPOSITION_VALUES}")
        return self.intern(disp)


def _scrub_forbidden_keys(node: object) -> object:
    if isinstance(node, float):
        return node if (node == node and node not in (float("inf"), float("-inf"))) else None
    if isinstance(node, Mapping):
        out: dict[str, object] = {}
        for raw_k, raw_v in node.items():
            k = str(raw_k)
            if k in FORBIDDEN_BUNDLE_KEYS:
                continue
            out[k] = _scrub_forbidden_keys(raw_v)
        return out
    if isinstance(node, (list, tuple)):
        return [_scrub_forbidden_keys(v) for v in node]
    return node


def _natural_port_rank_int(port_name: str) -> int:
    nums = [int(x) for x in re.findall(r"\d+", str(port_name or ""))]
    if not nums:
        return 0
    if len(nums) == 1:
        return nums[0] * 100
    return nums[0] * 1000 + nums[1] * 10 + (nums[2] if len(nums) > 2 else 0)


def build_link_domain_bundle_v1(
    domain: str,
    meta: Mapping[str, object] | None,
    *,
    project: str,
    scope: str,
) -> tuple[dict[str, object], dict[str, int]]:
    """Build canonical pure-data `MonitorDomainBundle v1` for `spx`, `ibl`, or `nvl` (`04` §2.3)."""
    pool = _StringPool()
    m = meta or {}
    dev_records: list[Mapping[str, object]] = list(m.get("bundle_device_records") or [])  # type: ignore[arg-type]
    port_records: list[Mapping[str, object]] = list(m.get("bundle_port_records") or [])  # type: ignore[arg-type]
    inv_match = m.get("inventory_match") if isinstance(m.get("inventory_match"), Mapping) else {}

    dev_key_s: list[int] = []
    hostname_s: list[int] = []
    env_s: list[int] = []
    su_rack_s: list[int] = []
    uptime_s: list[int] = []
    disposition_s: list[int] = []
    dev_qual_bits: list[int] = []
    verdict_arr: list[int] = []
    prob_cnt: list[int] = []
    warn_cnt: list[int] = []
    good_up_cnt: list[int] = []
    unused_down_cnt: list[int] = []
    port_offset: list[int] = []
    port_count: list[int] = []

    attention_dev_indices: list[int] = []
    good_dev_indices: list[int] = []
    unverified_dev_indices: list[int] = []

    seen_dev_folds: set[str] = set()
    for d_idx, d in enumerate(dev_records):
        hn = str(d.get("hostname") or "")
        hn_fold = hn.strip().rstrip(".").casefold()
        if not hn_fold or hn_fold in seen_dev_folds:
            raise DomainBundleError(
                f"link bundle {domain!r} contains duplicate or empty device hostname at index {d_idx}: {hn!r}"
            )
        seen_dev_folds.add(hn_fold)
        dev_key_s.append(pool.intern(hn))
        hostname_s.append(pool.intern(hn))
        env_s.append(pool.intern(d.get("environment") or "production"))
        su_rack_s.append(pool.intern(d.get("su_rack") or "-"))
        uptime_s.append(pool.intern(d.get("uptime") or "-"))
        disposition_s.append(pool.intern_disposition(str(d.get("disposition") or "ok")))
        dq = int(d.get("dev_qual_bits", 0))  # type: ignore[arg-type]
        vd = int(d.get("verdict", 0))  # type: ignore[arg-type]
        p_off = int(d.get("port_offset", 0))  # type: ignore[arg-type]
        p_cnt = int(d.get("port_count", 0))  # type: ignore[arg-type]
        if p_cnt < 0 or p_off < 0:
            raise DomainBundleError(
                f"link bundle {domain!r} device {hn!r} has negative port_offset={p_off} or port_count={p_cnt}"
            )
        has_zero_port_qual = bool(dq & hc.DEV_QUAL_UNVERIFIED_ZERO_PORT)
        if (p_cnt > 0) == has_zero_port_qual:
            raise DomainBundleError(
                f"link bundle {domain!r} device {hn!r} violates mutual exclusivity between "
                f"port_count={p_cnt} and DEV_QUAL_UNVERIFIED_ZERO_PORT={has_zero_port_qual}"
            )
        dev_qual_bits.append(dq)
        verdict_arr.append(vd)
        prob_cnt.append(int(d.get("problem_ports", 0)))  # type: ignore[arg-type]
        warn_cnt.append(int(d.get("warning_ports", 0)))  # type: ignore[arg-type]
        good_up_cnt.append(int(d.get("good_up_ports", 0)))  # type: ignore[arg-type]
        unused_down_cnt.append(int(d.get("unused_down_ports", 0)))  # type: ignore[arg-type]
        port_offset.append(p_off)
        port_count.append(p_cnt)

        if vd in (hc.SEVERITY_PROBLEM, hc.SEVERITY_WARNING):
            attention_dev_indices.append(d_idx)
        elif vd == hc.SEVERITY_UNVERIFIED:
            unverified_dev_indices.append(d_idx)
        elif bool(d.get("link_group_all_good")):
            good_dev_indices.append(d_idx)

    if len(set(dev_key_s)) != len(dev_records):
        raise DomainBundleError(
            f"link bundle {domain!r} failed unique device key check: {len(set(dev_key_s))} != {len(dev_records)}"
        )

    p_dev_idx: list[int] = []
    p_orig_idx: list[int] = []
    p_port_s: list[int] = []
    p_nat_rank: list[int] = []
    p_oper_s: list[int] = []
    p_is_unused: list[int] = []
    p_peer_dev_s: list[int] = []
    p_peer_port_s: list[int] = []
    p_signal_s: list[int] = []
    p_signal_tip_s: list[int] = []
    p_opt_ev_s: list[int] = []
    p_ber_s: list[int] = []
    p_ber_state: list[int] = []
    p_err_s: list[int] = []
    p_flap_s: list[int] = []
    p_temp_s: list[int] = []
    p_pn_s: list[int] = []
    p_fw_s: list[int] = []
    p_obs_override_s: list[int] = []
    p_cong_cols_s: list[list[int]] = []
    p_delta_cols_s: list[list[int]] = []
    p_ufm_unh: list[int] = []
    p_ufm_cond_s: list[int] = []
    p_severity: list[int] = []
    p_reason_bits: list[int] = []
    p_tone_bits: list[int] = []
    p_is_new: list[int] = []
    p_is_changed: list[int] = []
    attention_port_indices: list[int] = []
    reason_counts: dict[str, int] = {}

    for p_idx, pr in enumerate(port_records):
        p_name = str(pr.get("port") or "")
        p_dev_idx.append(int(pr.get("dev_idx", 0)))  # type: ignore[arg-type]
        p_orig_idx.append(int(pr.get("orig_idx", p_idx)))  # type: ignore[arg-type]
        p_port_s.append(pool.intern(p_name))
        p_nat_rank.append(_natural_port_rank_int(p_name))
        p_oper_s.append(pool.intern(pr.get("oper") or "-"))
        p_is_unused.append(1 if pr.get("is_unused") else 0)
        p_peer_dev_s.append(0)
        p_peer_port_s.append(0)
        p_signal_s.append(pool.intern(pr.get("signal") or "-"))
        p_signal_tip_s.append(pool.intern(pr.get("signal_tip") or ""))
        p_opt_ev_s.append(pool.intern(pr.get("optical_evidence") or ""))
        p_ber_s.append(pool.intern(pr.get("ber") or "-"))
        p_ber_state.append(int(pr.get("ber_state", 0)))  # type: ignore[arg-type]
        p_err_s.append(pool.intern(pr.get("err") or "0"))
        p_flap_s.append(pool.intern(pr.get("flap") or "0"))
        p_temp_s.append(pool.intern(pr.get("temp") or "-"))
        p_pn_s.append(pool.intern(pr.get("pn") or "-"))
        p_fw_s.append(pool.intern(pr.get("fw") or "-"))
        p_obs_override_s.append(pool.intern(pr.get("obs_override") or ""))
        p_cong_cols_s.append([pool.intern(x) for x in (pr.get("cong_cols") or [])])  # type: ignore[union-attr]
        p_delta_cols_s.append([pool.intern(x) for x in (pr.get("delta_cols") or [])])  # type: ignore[union-attr]
        p_ufm_unh.append(1 if pr.get("ufm_unhealthy") else 0)
        p_ufm_cond_s.append(pool.intern(pr.get("ufm_cond") or ""))
        sev = int(pr.get("severity", 0))  # type: ignore[arg-type]
        rb = int(pr.get("reason_bits", 0))  # type: ignore[arg-type]
        tb = int(pr.get("tone_bits", 0))  # type: ignore[arg-type]
        p_severity.append(sev)
        p_reason_bits.append(rb)
        p_tone_bits.append(tb)
        p_is_new.append(1 if pr.get("is_new") else 0)
        p_is_changed.append(1 if pr.get("is_changed") else 0)
        if sev in (hc.SEVERITY_PROBLEM, hc.SEVERITY_WARNING):
            attention_port_indices.append(p_idx)
        for rcode in hc.format_reason_codes(rb):
            reason_counts[rcode] = reason_counts.get(rcode, 0) + 1

    if sum(port_count) != len(port_records):
        raise DomainBundleError(
            f"link bundle {domain!r} sum(devices.port_count)={sum(port_count)} != ports.count={len(port_records)}"
        )
    if "total_ports" in m and int(m["total_ports"]) != len(port_records):  # type: ignore[arg-type]
        raise DomainBundleError(
            f"link bundle {domain!r} ports.count={len(port_records)} != latest valid port rows={m['total_ports']}"
        )
    expected_off = 0
    for d_idx, (p_off, p_cnt) in enumerate(zip(port_offset, port_count)):
        if p_off != expected_off:
            raise DomainBundleError(
                f"link bundle {domain!r} non-contiguous port_offset at dev_idx={d_idx}: {p_off} != {expected_off}"
            )
        for sl_idx in range(p_off, p_off + p_cnt):
            if p_dev_idx[sl_idx] != d_idx:
                raise DomainBundleError(
                    f"link bundle {domain!r} port {sl_idx} dev_idx={p_dev_idx[sl_idx]} != expected {d_idx}"
                )
        expected_off += p_cnt

    planned_devs = int(inv_match.get("planned_devices", len(dev_records)))  # type: ignore[arg-type]
    measured_devs = sum(1 for d in dev_records if str(d.get("disposition")) == "ok" and int(d.get("port_count", 0)) > 0)  # type: ignore[arg-type]
    prob_ports_total = sum(1 for s in p_severity if s == hc.SEVERITY_PROBLEM)
    warn_ports_total = sum(1 for s in p_severity if s == hc.SEVERITY_WARNING)
    unv_zero_devs = sum(1 for dq in dev_qual_bits if dq & hc.DEV_QUAL_UNVERIFIED_ZERO_PORT)
    part_devs = sum(1 for dq in dev_qual_bits if dq & hc.DEV_QUAL_PARTIAL_COLLECTION)
    parse_inc_devs = sum(1 for dq in dev_qual_bits if dq & hc.DEV_QUAL_PARSE_INCOMPLETE)

    summary_counts = {
        "planned_devices": planned_devs,
        "measured_devices": measured_devs,
        "attention_devices": len(attention_dev_indices),
        "good_devices": len(good_dev_indices),
        "unverified_zero_port_devices": unv_zero_devs,
        "partial_collection_devices": part_devs,
        "parse_incomplete_devices": parse_inc_devs,
        "measured_ports": len(port_records),
        "problem_ports": prob_ports_total,
        "warning_ports": warn_ports_total,
        "good_up_ports": sum(good_up_cnt),
        "unused_down_ports": sum(unused_down_cnt),
        "reason_counts": dict(sorted(reason_counts.items())),
    }
    bundle_obj: dict[str, object] = {
        "schema_version": 1,
        "domain": domain,
        "project": project,
        "scope": scope,
        "model_version": BUNDLE_MODEL_VERSION,
        "plan_available": bool(m.get("plan_available")),
        "snapshot_count": int(m.get("snapshot_count", 0)),
        "snapshot_at": str(m.get("snapshot_at") or "-"),
        "snapshot_stats": dict(m.get("snapshot_stats") or {}),
        "problem_counts": dict(m.get("problem_counts") or {}),
        "flap_span_text": str(m.get("flap_span_text") or ""),
        "provenance": {
            "verified": bool(inv_match.get("verified", measured_devs > 0)),
            "matched_devices": int(inv_match.get("matched_csv_devices", measured_devs)),  # type: ignore[arg-type]
            "planned_devices": planned_devs,
            "generation_synced": True,
        },
        "headers": {
            "front_headers": [str(x) for x in (m.get("front_headers") or [])],  # type: ignore[union-attr]
            "export_headers": [str(x) for x in (m.get("export_headers") or [])],  # type: ignore[union-attr]
            "cong_headers": [str(x) for x in (m.get("cong_headers") or [])],  # type: ignore[union-attr]
            "diff_headers": [str(x) for x in (m.get("diff_headers") or [])],  # type: ignore[union-attr]
        },
        "summary": summary_counts,
        "strings": pool.strings,
        "devices": {
            "count": len(dev_records),
            "dev_key_s": dev_key_s,
            "hostname_s": hostname_s,
            "env_s": env_s,
            "su_rack_s": su_rack_s,
            "uptime_s": uptime_s,
            "disposition_s": disposition_s,
            "dev_qual_bits": dev_qual_bits,
            "verdict": verdict_arr,
            "prob_cnt": prob_cnt,
            "warn_cnt": warn_cnt,
            "good_up_cnt": good_up_cnt,
            "unused_down_cnt": unused_down_cnt,
            "port_offset": port_offset,
            "port_count": port_count,
        },
        "ports": {
            "count": len(port_records),
            "dev_idx": p_dev_idx,
            "orig_idx": p_orig_idx,
            "port_s": p_port_s,
            "natural_port_rank": p_nat_rank,
            "oper_s": p_oper_s,
            "is_unused": p_is_unused,
            "peer_dev_s": p_peer_dev_s,
            "peer_port_s": p_peer_port_s,
            "signal_s": p_signal_s,
            "signal_tip_s": p_signal_tip_s,
            "optical_ev_s": p_opt_ev_s,
            "ber_s": p_ber_s,
            "ber_state": p_ber_state,
            "err_s": p_err_s,
            "flap_s": p_flap_s,
            "temp_s": p_temp_s,
            "pn_s": p_pn_s,
            "fw_s": p_fw_s,
            "obs_override_s": p_obs_override_s,
            "cong_cols_s": p_cong_cols_s,
            "delta_cols_s": p_delta_cols_s,
            "ufm_unhealthy": p_ufm_unh,
            "ufm_cond_s": p_ufm_cond_s,
            "severity": p_severity,
            "reason_bits": p_reason_bits,
            "tone_bits": p_tone_bits,
            "is_new": p_is_new,
            "is_changed": p_is_changed,
        },
        "attention_dev_indices": attention_dev_indices,
        "attention_port_indices": attention_port_indices,
        "good_dev_indices": good_dev_indices,
        "unverified_dev_indices": unverified_dev_indices,
    }
    domain_metrics = {
        "attention": prob_ports_total + warn_ports_total,
        "unverified": len(unverified_dev_indices),
        "good": len(good_dev_indices),
    }
    return bundle_obj, domain_metrics


def monitor_project_paths(directory: Path) -> dict:
    """A public monitor must never expose a symlink to the whole active project."""
    project = (directory.parent / "DAY0-Prepare/activate-project").resolve()
    if not (project / ".devices-classified.json").is_file():
        return {}
    from tools.inventory_subset import network_path, output_path
    data = {
        "DEVICES_CSV": output_path(directory, project, "02-devices_config.csv","02-devices_config.csv"),
        "GLOBAL_FILE": output_path(directory, project, "01-global.yaml","01-global.yaml"),
        "P2P_OUTPUT_DIR": output_path(directory, project, "99-output-p2p","99-output-p2p"),
        "P2P_INPUT_LINK": project / "p2p.xlsx",
        "ACTIVE_AIR_JSON": project / "99-output-p2p/p2p-air.json",
        "ZTP_STATUS_DIR": output_path(directory, project, "ztp-status","99-output-ztp"),
    }
    for prefix, network, basename, files in (
        ("ETH", "ethernet", "eth", {"ETH_INFO":"eth-info","ETH_STATUS":"eth-status","SPX_LINK":"eth_spx-link"}),
        ("SPX", "spectrumX", "spx", {"SPX_STATUS":"spx-status","SPX_INFO":"spx-info","COMPUTE_LINK":"spx-link"}),
        ("BCM", "ethernet", "bcm", {"BCM_STATUS": "bcm-status"}),
        ("MINERVA", "spectrumX", "minerva", {"MINERVA_STATUS": "minerva-status"}),
        ("IB", "infiniband", "ib", {"IB_INFO":"ib-info","IB_STATUS":"ib-status","IBL_LINK":"ib-link",
                                    "UFM_INFO":"ufm-info","UFM_STATUS":"ufm-status"}),
        ("NV", "nvlink", "nvsw", {"NV_INFO":"nvsw-info","NV_STATUS":"nvsw-status","NVL_LINK":"nvsw-link"}),
    ):
        data[prefix+"_LOG"] = network_path(project, project, basename+".csv")
        base = output_path(directory, project, network, "99-output-monitor/"+network)
        data[prefix+"_MON_DIR"] = base
        collector = directory.parent/network/"monitor"
        for key, name in files.items():
            local = collector/name
            data[key+"_DIR"] = local if local.is_dir() and not local.is_symlink() else base/name
    data["SPX_LOG"] = data["DEVICES_CSV"]
    data["_DEFAULT_STATUS_DIRS"] = {key:data[name+"_STATUS_DIR"] for key,name in
                                    (("eth","ETH"),("ib","IB"),("ufm","UFM"),("nvl","NV"))}
    return data


def device_batch_utc(devices: Iterable[dict], parse_iso) -> Optional[str]:
    """Newest Device archive, with per-device success time for older slices."""
    latest = None
    for device in devices:
        if str(device.get("sw_type") or "").lower() in {"ufm", "server_ufm"}:
            continue
        stamp = (parse_iso(device.get("_device_batch_utc"))
                 or parse_iso(device.get("last_success_at"))
                 or parse_iso(device.get("collect_time")))
        if stamp and (latest is None or stamp > latest):
            latest = stamp
    return latest.isoformat().replace("+00:00", "Z") if latest else None


def build_validation_domain_bundle_v1(
    domain: str,
    topology: Mapping[str, object],
    *,
    project: str,
    scope: str,
    network: str,
    row_env_fn: Callable[[list[object]], str],
    row_sort_key_fn: Callable[[list[object], list[str]], object],
    ascii_fn: Callable[[object], str],
    link_id_ledger_mod: object = None,
    read_aliases_fn: Callable[..., object] | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Build pure-data `MonitorDomainBundle v1` for `eth_val` (19-col) or `ib_val` (17-col)."""
    pool = _StringPool()
    norm = normalize_topology_for_bundle_and_table(
        topology,
        network=network,
        hidden_headers=(),
        row_env_fn=row_env_fn,
        row_sort_key_fn=row_sort_key_fn,
        ascii_fn=ascii_fn,
        link_id_ledger_mod=link_id_ledger_mod,
        read_aliases_fn=read_aliases_fn,
    )
    full_headers: list[str] = norm["full_headers"]  # type: ignore[assignment]
    all_rows: list[dict[str, object]] = norm["all_rows"]  # type: ignore[assignment]
    counts = {str(k): int(v) for k, v in (topology.get("counts") or {}).items()}  # type: ignore[union-attr]
    down_sub = {str(k): int(v) for k, v in (topology.get("down_subcounts") or {}).items()}  # type: ignore[union-attr]

    cat_s: list[int] = []
    env_s: list[int] = []
    status_s: list[int] = []
    severity_arr: list[int] = []
    cells_s: list[list[int]] = []

    for r in all_rows:
        c_slug = str(r["category_slug"])
        st_raw = str(r.get("status") or "")
        detail = str((r.get("row_map") or {}).get("Detail") or "")
        is_unverified_down = c_slug == "down" and _missing_down_evidence(st_raw, detail)
        cat_s.append(pool.intern(r["category"]))
        env_s.append(pool.intern(r["environment"]))
        status_s.append(pool.intern(st_raw))
        cells_s.append([pool.intern(c) for c in r["cells_full"]])  # type: ignore[union-attr]
        if c_slug in {"matching", "loose_matching"}:
            severity_arr.append(hc.SEVERITY_GOOD)
        elif c_slug in {"unconfirmed", "undefined", "unchecked"}:
            severity_arr.append(hc.SEVERITY_WARNING)
        elif is_unverified_down:
            severity_arr.append(hc.SEVERITY_UNVERIFIED)
        else:
            severity_arr.append(hc.SEVERITY_PROBLEM)

    match_n = int(counts.get("Matching", 0))
    loose_n = int(counts.get("Loose_Matching", 0))
    misw_n = int(counts.get("Miswired", 0))
    down_n = int(counts.get("Down", counts.get("Missing", 0)))
    undef_n = int(counts.get("Undefined", 0))
    unchk_n = int(counts.get("Unchecked", 0))
    row_unv_n = sum(1 for s in severity_arr if s == hc.SEVERITY_UNVERIFIED)
    unverified_n = max(int(down_sub.get("UNVERIFIED_MISSING_INTERFACE", 0)), row_unv_n)
    if row_unv_n > int(down_sub.get("UNVERIFIED_MISSING_INTERFACE", 0)):
        down_sub["UNVERIFIED_MISSING_INTERFACE"] = row_unv_n
    attention_n = misw_n + max(0, down_n - unverified_n) + int(counts.get("Unconfirmed", 0)) + undef_n + unchk_n

    extra: dict[str, object] = {"loose": loose_n}
    if bool(topology.get("legacy_unsplit_loose")):
        extra["legacy_unsplit_loose"] = True

    pf_block: dict[str, object] = {"headers": [], "rows_s": []}
    if domain == "ib_val":
        ib_denoms = dict(topology.get("ib_denominators") or {})  # type: ignore[arg-type]
        for k_ib in ("table_rows", "unique_links", "non_matching_unique_links", "plane_faulty_links", "plane_faulty_rows"):
            extra[k_ib] = int(ib_denoms.get(k_ib, 0))
        pf_info = topology.get("plane_faulty")
        if isinstance(pf_info, Mapping):
            pf_hdrs = [ascii_fn(h) for h in (pf_info.get("headers") or [])]  # type: ignore[union-attr]
            pf_rows_s = [[pool.intern(ascii_fn(c)) for c in rw] for rw in (pf_info.get("rows") or [])]  # type: ignore[union-attr]
            pf_block = {"headers": pf_hdrs, "rows_s": pf_rows_s}

    bundle_obj: dict[str, object] = {
        "schema_version": 1,
        "domain": domain,
        "project": project,
        "scope": scope,
        "model_version": BUNDLE_MODEL_VERSION,
        "notice": str(topology.get("notice") or ""),
        "source": str(topology.get("source") or "(No Data)"),
        "generated": str(topology.get("generated") or "-"),
        "collection": str(topology.get("collection") or ""),
        "downloads": list(topology.get("downloads") or (
            [{"href": topology.get("href"), "label": ""}] if topology.get("href") else [])),
        "result": str(topology.get("result") or "NO DATA"),
        "headers": full_headers,
        "counts": counts,
        "down_subcounts": down_sub,
        "legacy_unsplit_loose": bool(topology.get("legacy_unsplit_loose")),
        "strings": pool.strings,
        "rows": {
            "count": len(all_rows),
            "category_s": cat_s,
            "env_s": env_s,
            "status_s": status_s,
            "severity": severity_arr,
            "cells_s": cells_s,
        },
        "plane_faulty": pf_block,
    }
    if domain in ("eth_val", "spx_val"):
        extra["report_source"] = (topology.get("sources") or {}).get("production") or topology.get("source")
        bundle_obj["eth_device_observed_at"] = extra["eth_device_observed_at"] = topology.get("eth_device_observed_at")
    metrics: dict[str, object] = {
        "attention": attention_n,
        "unverified": unverified_n,
        "good": match_n,
        "extra_fields": extra,
    }
    return bundle_obj, metrics


def ubuntu_display(sw: dict) -> dict:
    kind = sw.get("device_kind")
    if kind not in {"bcm", "minerva"}:
        return {}
    display = {"server": kind, "kernel": sw.get("kernel_version") or "N/A"}
    if kind == "bcm":
        display["version_tip"] = "BCM initial installation version. Package updates do not change this value."
        nodes = sw.get("managed_nodes") or {}
        details = ["Managed Nodes (UP / Total)"]
        for name, group in sorted((nodes.get("categories") or {}).items()):
            details.append(f'{name} {group["up"]}/{group["total"]}')
        if sw.get("managed_nodes_error"):
            details.append(sw["managed_nodes_error"])
        display["managed_tip"] = "\n".join(details)
    return display


def switch_row_facts(
    sw: dict, family: str, plans: dict | None, *, category: str, bucket: str, comparison: dict,
    planned: tuple[int | None, str], short_key: Callable, natural_key: Callable, ascii_fn: Callable,
    thresholds: dict, percent_fn: Callable, sensor_class: Callable, sensor_title: Callable,
) -> dict:
    """Keep non-exported switch facts and threshold decisions alongside the export row."""
    def sensor_values(metric):
        details = sw.get(metric + "_temperature_details") or [
            {"current": v} for v in (sw.get(metric + "_temperatures") or [])]
        return [[f'{float(s["current"]):.0f}C', sensor_class(s), sensor_title(s)]
                for s in details if s.get("current") is not None]

    def use(value, metric):
        if value is None:
            return None
        warn, crit = thresholds[metric]
        return percent_fn(value, warn=warn, crit=crit)

    def slots(field):
        return [{"name": ascii_fn(s.get("name") or str(s.get("slot") or "")),
                 "actual": ascii_fn(s.get("actual") or "N/A")}
                for s in sw.get(field) or []]

    planned, reason = planned
    # The domain describes the plan, not transient diagnostics from the conversion step.
    if family in {"eth", "ib", "spx"} and ((plans or {}).get(family) or {}).get("counts") is None:
        reason = "No P2P conversion result"
    downs = sw.get("interfaces_down_all")
    downs = list(sw.get("interfaces_down") or []) if downs is None else list(downs)
    ports = ((plans or {}).get(family) or {}).get("ports") or {}
    wanted = ports.get(short_key(sw["hostname"])) if family in {"eth", "ib", "spx"} else None
    if planned is not None and wanted:
        downs = [p for p in downs if str(p).split() and str(p).split()[0].casefold() in wanted]
    facts = {
        "family": family, "bucket": bucket, "comparison": comparison,
        "category": category,
        "health": str(sw.get("health") or "").strip(),
        "reason": ascii_fn(sw.get("system_health_reason") or sw.get("collection_error") or ""),
        "availability": sw.get("availability_state") or "",
    }
    if str(facts["health"]).casefold() == "missing":
        return facts
    disk = sw.get("disk_use") or {}
    facts.update({
        "cpu": use(sw.get("cpu_use"), "cpu"), "memory": use(sw.get("mem_use"), "memory"),
        "disk": [[ascii_fn(k), use(disk[k], "disk")] for k in sorted(
            disk, key=lambda path: (path != "/", path.count("/"), natural_key(path)))],
        "asic_temp": sensor_values("asic"), "psu_temp": sensor_values("psu"),
        "cpld": slots("cpld_slots"), "bmc": sw.get("bmc_version") or "-",
        "fpga": sw.get("fpga_version") or "-", "erot": sw.get("erot_version") or "-",
        "erot_slots": slots("erot_slots"), "erot_diverged": bool(sw.get("erot_diverged")),
        "lids": [[i.get("device") or "", i.get("lid")] for i in sw.get("ib_devices") or []],
        "leak": sw.get("leakage_status") or "uncollected",
        "leak_sensors": [[s.get("name"), s.get("state")] for s in sw.get("leakage_sensors") or []
                         if isinstance(s, dict)],
        "down": [ascii_fn(p) for p in downs[:20]],
        "plan": ascii_fn(reason if planned is None else ""),
        **ubuntu_display(sw),
        "ufm_interfaces": [ascii_fn(p) for p in sw.get("server_interface_details") or sw.get("ufm_interface_details") or []],
        "ha_ok": sw.get("ha_ok"),
        "ha_tip": ascii_fn(sw.get("ha_detail") or sw.get("nmx_detail") or ""),
        "ha_members": [[ascii_fn(b.get("interface") or b.get("name") or b.get("bond") or ""), bool(b.get("up"))]
                       for field in ("evpn_bond_details", "mlag_bond_details") for b in sw.get(field) or []],
    })
    return facts


# Shared Switch Status metadata for the bundle, initial table and column picker.
SWITCH_CONFIG_COLUMNS = frozenset({"ntp_sync", "interfaces", "bgp", "bond", "asic_lid"})


def _col(k, lbl, fixed=False, default=True):
    return {"key": k, "label": lbl, "fixed": fixed, "default": fixed or default,
            "config_check": k in SWITCH_CONFIG_COLUMNS}


_COL_HEAD7 = (_col("hostname", "Hostname", True), _col("serial", "SN", True), _col("model", "Model", True), _col("sw_version", "SW Version", True), _col("bios_version", "BIOS Version"), _col("ssd_version", "SSD Version"), _col("cpld_version", "CPLD Version"))
_COL_USE = (_col("cpu_use", "CPU Use"), _col("disk_use", "Disk Use"), _col("mem_use", "Mem Use"))
_COL_NET_BASE = (_col("ntp_sync", "NTP Sync"), _col("interfaces", "Interfaces (A/P/T)", True))
_COL_TAIL = (_col("upgrade", "Upgrade Check"), _col("health", "Health", True), _col("uptime", "Uptime"), _col("collect", "Collection", True))
SWITCH_FAMILY_COLUMNS: dict[str, tuple[dict[str, object], ...]] = {
    "eth": (*_COL_HEAD7, _col("asic_version", "ASIC Version"), _col("asic_temp", "ASIC Temp"), _col("psu_temp", "PSU Temp"), _col("psu", "PSU"), _col("fan", "FAN"), *_COL_USE, *_COL_NET_BASE, _col("bgp", "BGP"), _col("bond", "HA"), *_COL_TAIL),
    "ib": (*_COL_HEAD7, _col("asic_version", "ASIC Version"), _col("asic_temp", "ASIC Temp"), _col("psu_temp", "PSU Temp"), _col("psu", "PSU"), _col("fan", "FAN"), *_COL_USE, _col("asic_lid", "ASIC LID"), *_COL_NET_BASE, _col("bond", "HA"), *_COL_TAIL),
    "nvl": (*_COL_HEAD7, _col("bmc_version", "BMC Version"), _col("fpga_version", "FPGA Version"), _col("erot_version", "ERoT Version"), _col("asic_version", "ASIC Version"), _col("asic_temp", "ASIC Temp"), _col("psu_temp", "PSU Temp", False, False), _col("psu", "PSU", False, False), _col("fan", "FAN", False, False), _col("leaking", "Leaking"), *_COL_USE, _col("asic_lid", "ASIC LID"), *_COL_NET_BASE, _col("bond", "HA"), *_COL_TAIL),
}
SWITCH_FAMILY_COLUMNS["spx"] = SWITCH_FAMILY_COLUMNS["eth"]
_SW_COL_TH_CLASS: dict[str, str] = {
    "hostname": "th-sw-id", "serial": "th-sw-id", "model": "th-sw-id",
    "sw_version": "th-sw-ver", "bios_version": "th-sw-ver", "ssd_version": "th-sw-ver", "cpld_version": "th-sw-ver",
    "bmc_version": "th-sw-ver", "fpga_version": "th-sw-ver", "erot_version": "th-sw-ver", "asic_version": "th-sw-ver",
    "asic_temp": "th-sw-env", "psu_temp": "th-sw-env", "psu": "th-sw-env", "fan": "th-sw-env", "leaking": "th-sw-env",
    "cpu_use": "th-sw-res", "disk_use": "th-sw-res", "mem_use": "th-sw-res",
    "asic_lid": "th-sw-net", "ntp_sync": "th-sw-net", "interfaces": "th-sw-net", "bgp": "th-sw-net", "bond": "th-sw-net",
    "upgrade": "th-sw-hlth", "health": "th-sw-hlth",
    "uptime": "th-sw-ops", "collect": "th-sw-ops",
}


def render_family_headers(family: str) -> str:
    specs = SWITCH_FAMILY_COLUMNS.get(family, SWITCH_FAMILY_COLUMNS["eth"])
    return "".join(
        f'<th data-col="{html_mod.escape(str(c["key"]))}" class="{" ".join(x for x in (_SW_COL_TH_CLASS.get(str(c["key"]), ""), "sw-col-hidden" if (not c["fixed"] and not c["default"]) else "") if x)}">{html_mod.escape(str(c["label"]))}</th>'
        for c in specs
    )


def render_switch_column_picker(family: str, group_id: str) -> str:
    specs = SWITCH_FAMILY_COLUMNS.get(family, SWITCH_FAMILY_COLUMNS["eth"])
    fam_esc, grp_esc = html_mod.escape(family), html_mod.escape(group_id)
    opts = [
        f'<label class="{"sw-col-opt sw-col-fixed" if c["fixed"] else "sw-col-opt"}">'
        f'<input type="checkbox" data-col="{html_mod.escape(str(c["key"]))}"'
        f'{" checked" if (c["fixed"] or c["default"]) else ""}{" disabled" if c["fixed"] else ""} onchange="toggleSwitchColumn(this)">'
        f'<span>{html_mod.escape(str(c["label"]))}</span></label>'
        for c in specs
    ]
    return (
        f'<details class="sw-col-picker" data-family="{fam_esc}" data-group="{grp_esc}"><summary class="sw-col-picker-btn">Columns v</summary>'
        f'<div class="sw-col-picker-menu"><div class="sw-col-picker-hdr"><span>Columns ({fam_esc.upper()})</span>'
        f'<button type="button" class="sw-col-reset" onclick="resetSwitchColumns(this)">Reset</button></div>{"".join(opts)}</div></details>'
    )


def switch_column_alerts(cells: Mapping[str, str], facts: Mapping, family: str) -> dict[str, int]:
    """Return alerts keyed by applicable Switch Status columns, independent of Link Monitor."""
    warn, bad = hc.SEVERITY_WARNING, hc.SEVERITY_PROBLEM
    alerts: dict[str, int] = {}
    collection = cells.get("Collection", "")
    health = cells.get("Health", "").upper()
    if ("(MISSING:" in collection or health == "MISSING"
            or facts.get("availability") in ("MISSING", "Never Collected")):
        return {"collect": hc.SEVERITY_UNVERIFIED}
    if collection and collection != "-" and not collection.startswith("OK"):
        alerts["collect"] = bad
    if health not in ("", "-", "OK") or facts.get("bucket") in ("offline", "notok"):
        alerts["health"] = bad
    if cells.get("NTP Sync", "").casefold() == "no":
        alerts["ntp_sync"] = warn
    comparison = facts.get("comparison") or {}
    if comparison.get("diff") or comparison.get("unknown") or (comparison.get("missing") and comparison.get("targets")):
        alerts["upgrade"] = warn

    # Share the rounded values and configured thresholds used by individual cells.
    def metric(key, samples):
        for sample in samples:
            if sample and sample[1] in ("t-crit", "use-crit"):
                alerts[key] = bad
                return
            if sample and sample[1] in ("t-warn", "use-warn"):
                alerts[key] = warn

    metric("asic_temp", facts.get("asic_temp") or ())
    if cells.get("PSU Temp") != "-":
        metric("psu_temp", facts.get("psu_temp") or ())
    metric("cpu_use", [facts.get("cpu")])
    metric("mem_use", [facts.get("memory")])
    metric("disk_use", (usage for _, usage in facts.get("disk") or ()))

    for col, key in (("PSU", "psu"), ("FAN", "fan"), ("Interfaces", "interfaces"), ("BGP", "bgp")):
        if key == "bgp" and (facts.get("server") or family not in {"eth", "spx"}):
            continue
        value = cells.get(col, "")
        ratio = re.match(r"^(\d+)/(\d+)", value)
        if re.search(r"\([1-9]\d* down\)", value, re.I):
            alerts[key] = bad
        elif ratio and int(ratio[1]) != int(ratio[2]):
            alerts[key] = warn
    ha = cells.get("HA", "")
    bonds = re.findall(r"(?:EVPN|MLAG)\s+(\d+)/(\d+)", ha, re.I)
    if ha not in ("", "-", "Not Ready", "N/A") and (
        any(up != total for up, total in bonds) or (not bonds and facts.get("ha_ok") is False)
    ):
        alerts["bond"] = warn
    if family in ("ib", "nvl") and any(str(lid) == "0" for _, lid in facts.get("lids") or ()):
        alerts["asic_lid"] = bad
    if family == "nvl":
        if facts.get("leak") == "leak":
            alerts["leaking"] = bad
        if facts.get("erot_diverged") and facts.get("erot_slots"):
            alerts["erot_version"] = warn
    return alerts


def _switch_table_rollups(rows, headers, row_facts, device_rollups):
    """Table order differs from inventory order. Match by host and AIR/production occurrence."""
    if len(row_facts) != len(rows):
        raise ValueError("switch row facts do not match device rows")
    by_host: dict[str, list[int]] = {}
    for i, dr in enumerate(device_rollups):
        by_host.setdefault(dr.hostname.casefold(), []).append(i)
    projected = list(device_rollups)
    annotated = []
    for row, facts in zip(rows, row_facts):
        cells = dict(zip(headers, row))
        alerts = switch_column_alerts(cells, facts, facts.get("family") or "eth")
        annotated.append(dict(facts, alerts=alerts))
        indices = by_host.get(cells.get("Hostname", "").casefold())
        if not indices:
            continue  # Unbound rows have no inventory rollup.
        i = indices.pop(0)
        dr = projected[i]
        severity = max(alerts.values(), default=hc.SEVERITY_GOOD)
        rule, label = {
            hc.SEVERITY_GOOD: ("P7", "Good (OK)"),
            hc.SEVERITY_WARNING: ("P5", "Warning (Device)"),
            hc.SEVERITY_PROBLEM: ("P4" if dr.online else "P2", "Problem (Device)"),
            hc.SEVERITY_UNVERIFIED: ("P1", "Unverified / Collection Missing"),
        }[severity]
        projected[i] = replace(dr, verdict=severity, priority_rule=rule, bucket=label,
                               is_switch_all_good=not alerts, show_in_good=not alerts)
    return projected, annotated


def build_switch_status_domain_bundle_v1(
    xlsx_rows: Sequence[Sequence[str]],
    xlsx_headers: Sequence[str],
    device_rollups: Sequence[hc.DeviceRollup],
    *,
    project: str,
    scope: str,
    row_facts: Sequence[Mapping] | None = None,
) -> tuple[dict[str, object], dict[str, int]]:
    """Build pure-data `MonitorDomainBundle v1` for `switch_status`."""
    if row_facts is not None:
        device_rollups, row_facts = _switch_table_rollups(xlsx_rows, xlsx_headers, row_facts, device_rollups)
    pool = _StringPool()
    hostname_s: list[int] = []
    disposition_s: list[int] = []
    dev_qual_bits: list[int] = []
    verdict_arr: list[int] = []
    p_rule_s: list[int] = []
    bucket_s: list[int] = []
    link_good_arr: list[int] = []
    sw_good_arr: list[int] = []

    for dr in device_rollups:
        hostname_s.append(pool.intern(dr.hostname))
        disposition_s.append(pool.intern_disposition(dr.disposition))
        dev_qual_bits.append(int(dr.dev_qual_bits))
        verdict_arr.append(int(dr.verdict))
        p_rule_s.append(pool.intern(dr.priority_rule))
        bucket_s.append(pool.intern(dr.bucket))
        link_good_arr.append(1 if dr.link_group_all_good else 0)
        sw_good_arr.append(1 if dr.is_switch_all_good else 0)

    rows_s = [[pool.intern(c) for c in row] for row in xlsx_rows]
    fleet = hc.summarize_fleet_rollup(device_rollups)
    bundle_obj: dict[str, object] = {
        "schema_version": 1,
        "domain": "switch_status",
        "project": project,
        "scope": scope,
        "model_version": BUNDLE_MODEL_VERSION,
        "xlsx_headers": [str(h) for h in xlsx_headers],
        "summary": fleet,
        "strings": pool.strings,
        "devices": {
            "count": len(device_rollups),
            "hostname_s": hostname_s,
            "disposition_s": disposition_s,
            "dev_qual_bits": dev_qual_bits,
            "verdict": verdict_arr,
            "priority_rule_s": p_rule_s,
            "bucket_s": bucket_s,
            "link_group_all_good": link_good_arr,
            "is_switch_all_good": sw_good_arr,
        },
        "table_rows_s": rows_s,
    }
    if row_facts is not None:
        bundle_obj["row_facts"] = row_facts
    metrics = {
        "attention": int(fleet["attention_devices"]),
        "unverified": int(fleet["unverified_devices"]),
        "good": int(fleet["good_devices"]),
    }
    return bundle_obj, metrics


def build_ztp_domain_bundle_v1(
    ztp_status: Mapping[str, object],
    *,
    project: str,
    scope: str,
) -> tuple[dict[str, object], dict[str, int]]:
    """Build pure-data `MonitorDomainBundle v1` for `ztp` (`R25-07`)."""
    pool = _StringPool()
    raw_devs = list(ztp_status.get("devices") or [])  # type: ignore[arg-type]
    counts = {str(k): int(v) for k, v in (ztp_status.get("counts") or {}).items()}  # type: ignore[union-attr]

    hostname_s: list[int] = []
    type_s: list[int] = []
    ip_s: list[int] = []
    mac_s: list[int] = []
    overall_s: list[int] = []
    progress_pct: list[int] = []
    severity_arr: list[int] = []

    for d in raw_devs:
        if not isinstance(d, Mapping):
            continue
        ov = str(d.get("overall") or "unknown").casefold()
        hostname_s.append(pool.intern(d.get("hostname") or ""))
        type_s.append(pool.intern(d.get("type") or ""))
        ip_s.append(pool.intern(d.get("ip") or ""))
        mac_s.append(pool.intern(d.get("mac") or ""))
        overall_s.append(pool.intern(ov))
        prog = d.get("progress") if isinstance(d.get("progress"), Mapping) else {}
        try:
            pct = int(prog.get("percent") or 0)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            pct = 0
        progress_pct.append(pct)
        if ov == "failed":
            severity_arr.append(hc.SEVERITY_PROBLEM)
        elif ov in {"warning", "pending"}:
            severity_arr.append(hc.SEVERITY_WARNING)
        elif ov == "success":
            severity_arr.append(hc.SEVERITY_GOOD)
        else:
            severity_arr.append(hc.SEVERITY_UNVERIFIED)

    # In-Progress (`running`) is displayed in focus view but NOT counted as fault attention (`R25-07`):
    attention_n = int(counts.get("failed", 0)) + int(counts.get("warning", 0)) + int(counts.get("pending", 0))
    good_n = int(counts.get("success", 0))
    unverified_n = int(counts.get("unknown", 0))

    bundle_obj: dict[str, object] = {
        "schema_version": 1,
        "domain": "ztp",
        "project": project,
        "scope": scope,
        "model_version": BUNDLE_MODEL_VERSION,
        "available": bool(ztp_status.get("available")),
        "counts": counts,
        "strings": pool.strings,
        "rows": {
            "count": len(hostname_s),
            "hostname_s": hostname_s,
            "type_s": type_s,
            "ip_s": ip_s,
            "mac_s": mac_s,
            "overall_s": overall_s,
            "progress_pct": progress_pct,
            "severity": severity_arr,
        },
    }
    return bundle_obj, {"attention": attention_n, "unverified": unverified_n, "good": good_n}


def build_bringup_domain_bundle_v1(
    bringup_progress: Mapping[str, object] | None,
    *,
    project: str,
    scope: str,
) -> tuple[dict[str, object], dict[str, int]]:
    """Build pure-data `MonitorDomainBundle v1` for `bringup` (`R25-07`)."""
    pool = _StringPool()
    bp = dict(_scrub_forbidden_keys(bringup_progress)) if isinstance(bringup_progress, Mapping) else {"available": False, "families": {}}  # type: ignore[arg-type]
    bp.pop("updated_at", None)
    fams = bp.get("families") if isinstance(bp.get("families"), Mapping) else {}
    manual_n = sum(int((f or {}).get("manual_devices", 0)) for f in fams.values() if isinstance(f, Mapping))  # type: ignore[arg-type]
    pending_n = sum(int((f or {}).get("pending_devices", 0)) for f in fams.values() if isinstance(f, Mapping))  # type: ignore[arg-type]
    good_n = sum(int((f or {}).get("completed_devices", 0)) for f in fams.values() if isinstance(f, Mapping))  # type: ignore[arg-type]
    bundle_obj: dict[str, object] = {
        "schema_version": 1,
        "domain": "bringup",
        "project": project,
        "scope": scope,
        "model_version": BUNDLE_MODEL_VERSION,
        "strings": pool.strings,
        "progress": bp,
    }
    return bundle_obj, {"attention": manual_n + pending_n, "unverified": 0, "good": good_n}


def build_topology_diagram_domain_bundle_v1(
    ethernet_diagram: Mapping[str, object],
    air_diagram: Mapping[str, object],
    *,
    project: str,
    scope: str,
    anomaly_nodes: Sequence[str] = (),
    unverified_nodes: Sequence[str] = (),
    healthy_nodes_count: int = 0,
) -> tuple[dict[str, object], dict[str, int]]:
    """Build pure-data `MonitorDomainBundle v1` for `topology` (`R25-08`)."""
    pool = _StringPool()
    anom_s = [pool.intern(n) for n in sorted(set(str(x) for x in anomaly_nodes if str(x).strip()))]
    unv_s = [pool.intern(n) for n in sorted(set(str(x) for x in unverified_nodes if str(x).strip()))]
    bundle_obj: dict[str, object] = {
        "schema_version": 1,
        "domain": "topology",
        "project": project,
        "scope": scope,
        "model_version": BUNDLE_MODEL_VERSION,
        "strings": pool.strings,
        "diagrams": {
            "ethernet": {
                "available": bool(ethernet_diagram.get("path")),
                "href": str(ethernet_diagram.get("href") or ""),
                "name": str(ethernet_diagram.get("source") or "(No Data)"),
            },
            "air": {
                "available": bool(air_diagram.get("path")),
                "href": str(air_diagram.get("href") or ""),
                "name": str(air_diagram.get("source") or "(No Data)"),
            },
        },
        "anomaly_nodes_s": anom_s,
        "unverified_nodes_s": unv_s,
    }
    return bundle_obj, {
        "attention": len(anom_s),
        "unverified": len(unv_s),
        "good": max(0, int(healthy_nodes_count)),
    }


def _sha256_file_if_exists(path: Path | None) -> str:
    if path is None:
        return "absent"
    try:
        if path.is_file():
            return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "unreadable"
    return "absent"


def _sha256_dir_files(directory: Path | None, pattern: str = "*", *, limit: int = 32) -> str:
    if directory is None or not directory.is_dir():
        return "absent"
    h = hashlib.sha256()
    matched = 0
    try:
        candidates = sorted(
            (p for p in directory.glob(pattern) if p.is_file() and not p.name.startswith(".")),
            key=lambda x: x.name,
            reverse=True,
        )[:limit]
        for p in candidates:
            h.update(p.name.encode("utf-8") + b"\x00")
            h.update(hashlib.sha256(p.read_bytes()).digest())
            matched += 1
    except OSError:
        return "unreadable"
    return h.hexdigest() if matched > 0 else "empty"


def _sanitize_project_slug(raw: str | None) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw or "").strip()).strip("-._")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "proj-" + (cleaned or "default")
    return cleaned[:128]


def resolve_bound_project_context(
    monitor_dir: Path,
    devices_csv: Path,
    ztp_status: Mapping[str, object] | None = None,
) -> tuple[Path, str]:
    """Resolve `(project_dir, project_name)` from symlinked `02-devices_config.csv` or fallback."""
    cand_dir: Path | None = None
    try:
        if os.path.lexists(devices_csv):
            parent = devices_csv.resolve(strict=True).parent
            if parent.name.startswith(".load-inventory-"):
                parent = parent.parent
            if parent != monitor_dir:
                cand_dir = parent
    except OSError:
        pass
    if cand_dir is None:
        z_proj = str((ztp_status or {}).get("project") or "").strip()
        if z_proj and z_proj != "-" and "/" not in z_proj:
            return monitor_dir, _sanitize_project_slug(z_proj)
        return monitor_dir, _sanitize_project_slug(monitor_dir.parent.name or "default")
    return cand_dir, _sanitize_project_slug(cand_dir.name)


_ARCHIVE_TS_TOKEN_RE = re.compile(r"(20\d{2})(\d{2})(\d{2})[-_](\d{2})(\d{2})(\d{2})?")


def _normalize_receipt_iso_utc(raw: object) -> str | None:
    txt = str(raw or "").strip()
    if not txt or txt in {"-", "None", "null", "(No Data)"}:
        return None
    try:
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        dt_utc = (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc))
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    m = _ARCHIVE_TS_TOKEN_RE.search(txt)
    if m:
        try:
            sec = int(m.group(6) or "0")
            dt_utc = datetime(
                int(m.group(1)), int(m.group(2)), int(m.group(3)),
                int(m.group(4)), int(m.group(5)), sec, tzinfo=timezone.utc,
            )
            return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return None
    return None


def _latest_dir_timestamp_iso(directory: Path | None, pattern: str = "*.tar.gz") -> str | None:
    if directory is None or not directory.is_dir():
        return None
    best: str | None = None
    try:
        for p in sorted(directory.glob(pattern), key=lambda x: x.name, reverse=True):
            if not p.is_file() or p.name.startswith(".") or "daily" in p.name.casefold():
                continue
            ts_iso = _normalize_receipt_iso_utc(p.name)
            if ts_iso is not None and (best is None or ts_iso > best):
                best = ts_iso
    except OSError:
        return None
    return best


def _map_receipt_state(raw_state: object) -> str | None:
    st = str(raw_state or "").strip().casefold()
    if st in {"collecting", "running", "starting"}:
        return "running"
    if st in {"success", "ok"}:
        return "ok"
    if st == "partial":
        return "partial"
    if st == "failed":
        return "failed"
    return None


def _read_worker_status_receipt(status_path: Path) -> dict[str, object] | None:
    if not status_path.is_file() or status_path.is_symlink():
        return None
    try:
        doc = _loads_strict_json(status_path.read_bytes())
    except Exception:
        return None
    if not isinstance(doc, Mapping):
        return None
    mapped_st = _map_receipt_state(doc.get("state"))
    started_iso = _normalize_receipt_iso_utc(doc.get("started_at"))
    finished_iso = _normalize_receipt_iso_utc(doc.get("finished_at"))
    raw_succ_iso = _normalize_receipt_iso_utc(doc.get("last_success_at"))
    raw_seq = doc.get("attempt_seq") if doc.get("attempt_seq") is not None else doc.get("sequence")
    exp_seq = int(raw_seq) if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq > 0 else None
    if mapped_st is None and raw_succ_iso is None and exp_seq is None:
        return None
    if mapped_st is None:
        return None
    att_iso = finished_iso or started_iso or _normalize_receipt_iso_utc(doc.get("updated_at"))
    if mapped_st == "ok":
        succ_iso = raw_succ_iso or finished_iso or att_iso
    elif mapped_st == "partial":
        # Worker cooldown gate writes `last_success_at == finished_at` on partial runs;
        # only treat `raw_succ_iso` as a true full success if it strictly precedes `started_iso`!
        succ_iso = raw_succ_iso if (raw_succ_iso and started_iso and raw_succ_iso < started_iso) else None
    else:
        succ_iso = raw_succ_iso if (raw_succ_iso and (not started_iso or raw_succ_iso < started_iso)) else None
    cat = str(doc.get("category") or "all").strip().casefold()
    token = _canonical_json_sha256({
        "state": mapped_st,
        "category": cat,
        "seq": exp_seq,
        "started_at": started_iso,
        "finished_at": finished_iso,
        "planned": doc.get("planned"),
        "succeeded": doc.get("succeeded"),
        "failed_count": doc.get("failed_count"),
    })
    return {
        "status": mapped_st,
        "category": cat,
        "explicit_seq": exp_seq,
        "started_at": started_iso,
        "last_attempt_at": att_iso,
        "last_success_at": succ_iso,
        "token": token,
    }


def _read_collection_v2_receipts(
    monitor_dir: Path,
    project_dir: Path,
    scope: str,
) -> dict[str, dict[str, object]]:
    """Extract authoritative `device` / `link` sequences & timestamps from `collection-v2` manifests/cycles."""
    out: dict[str, dict[str, object]] = {}
    status_dir = monitor_dir / "status"

    # Optional direct manifest file (`status/collection-v2-manifest.json`):
    direct_manifest = status_dir / "collection-v2-manifest.json"
    if direct_manifest.is_file() and not direct_manifest.is_symlink():
        try:
            mdoc = _loads_strict_json(direct_manifest.read_bytes())
            if isinstance(mdoc, Mapping):
                for src_k in ("device", "link", "ufm_slow"):
                    sub = mdoc.get(src_k)
                    if isinstance(sub, Mapping):
                        st = _map_receipt_state(sub.get("status") or sub.get("state"))
                        if st:
                            att_s = int(sub.get("attempt_seq") or sub.get("sequence") or 0)  # type: ignore[arg-type]
                            pub_s = int(sub.get("published_seq", att_s if st == "ok" else 0))  # type: ignore[arg-type]
                            eff_s = int(sub.get("effective_observed_seq", att_s if st in {"ok", "partial"} else pub_s))  # type: ignore[arg-type]
                            out[src_k] = {
                                "attempt_seq": att_s,
                                "published_seq": pub_s,
                                "effective_observed_seq": eff_s,
                                "status": st,
                                "last_attempt_at": _normalize_receipt_iso_utc(sub.get("last_attempt_at") or sub.get("finished_at") or sub.get("started_at")),
                                "last_success_at": _normalize_receipt_iso_utc(sub.get("last_success_at")) if st != "partial" or sub.get("last_success_at") else None,
                                "token": _canonical_json_sha256(sub),
                            }
        except Exception:
            pass

    cycles_root = status_dir / "collection-cycles"
    if not cycles_root.is_dir() or cycles_root.is_symlink():
        return out

    cand_pks: list[str] = []
    try:
        cand_pks.append(hashlib.sha256(str(project_dir.resolve()).encode("utf-8")).hexdigest())
    except OSError:
        pass
    cand_pks.append(hashlib.sha256(str(project_dir).encode("utf-8")).hexdigest())
    pk_dir: Path | None = next((cycles_root / pk for pk in cand_pks if (cycles_root / pk).is_dir() and not (cycles_root / pk).is_symlink()), None)
    if pk_dir is None:
        try:
            real_children = [d for d in cycles_root.iterdir() if d.is_dir() and not d.is_symlink()]
            if len(real_children) == 1:
                pk_dir = real_children[0]
        except OSError:
            pk_dir = None
    if pk_dir is None:
        return out

    scope_cands = [scope] if scope == "all" else [scope, "all"]
    ledger_dir: Path | None = None
    for sc in scope_cands:
        cand_l = pk_dir / sc / "switch_collection"
        if cand_l.is_dir() and not cand_l.is_symlink():
            ledger_dir = cand_l
            break
    if ledger_dir is None:
        return out

    records_dir = ledger_dir / "records"
    artifacts_dir = ledger_dir / "artifacts"
    if not records_dir.is_dir() or records_dir.is_symlink():
        return out

    seqs: set[int] = set()
    try:
        for p in records_dir.iterdir():
            if not p.is_file() or p.is_symlink():
                continue
            m_seq = re.match(r"^(\d+)\.(?:start|completion)\.json$", p.name)
            if m_seq:
                seqs.add(int(m_seq.group(1)))
    except OSError:
        return out
    if not seqs:
        return out

    per_src_cycles: dict[str, list[dict[str, object]]] = {"device": [], "link": []}
    for seq in sorted(seqs):
        seq20 = f"{seq:020d}"
        comp_p = records_dir / f"{seq20}.completion.json"
        start_p = records_dir / f"{seq20}.start.json"
        comp_doc: Mapping[str, object] | None = None
        if comp_p.is_file() and not comp_p.is_symlink():
            try:
                loaded_c = _loads_strict_json(comp_p.read_bytes())
                if isinstance(loaded_c, Mapping):
                    comp_doc = loaded_c
            except Exception:
                continue
        elif not (start_p.is_file() and not start_p.is_symlink()):
            continue

        cats_hit: set[str] = set()
        role_digests: list[str] = []
        art_seq_dir = artifacts_dir / seq20
        if art_seq_dir.is_dir() and not art_seq_dir.is_symlink():
            try:
                for slot_d in sorted(art_seq_dir.iterdir(), key=lambda x: x.name):
                    ev_p = slot_d / "evidence-manifest.json"
                    if slot_d.is_dir() and not slot_d.is_symlink() and ev_p.is_file() and not ev_p.is_symlink():
                        ev_doc = _loads_strict_json(ev_p.read_bytes())
                        if isinstance(ev_doc, Mapping):
                            ev_cat = str(ev_doc.get("category") or "all").strip().casefold()
                            if ev_cat in {"all", "device"}:
                                cats_hit.add("device")
                            if ev_cat in {"all", "link"}:
                                cats_hit.add("link")
                            for r_it in (ev_doc.get("roles") or ()):  # type: ignore[union-attr]
                                if isinstance(r_it, Mapping):
                                    role_digests.append(f"{slot_d.name}:{r_it.get('role')}:{r_it.get('sha256')}")
            except Exception:
                pass

        if comp_doc is None:
            cyc_st = "running"
            att_at = _normalize_receipt_iso_utc(datetime.fromtimestamp(start_p.stat().st_mtime, tz=timezone.utc).isoformat())
        else:
            rr = comp_doc.get("run_result") if isinstance(comp_doc.get("run_result"), Mapping) else None
            if comp_doc.get("outcome") != "cycle_completed" or rr is None:
                cyc_st = "failed"
                att_at = _normalize_receipt_iso_utc(comp_doc.get("finished_at") or comp_doc.get("completed_at"))
            else:
                rr_cat = str(rr.get("category") or "all").strip().casefold()
                if rr_cat in {"all", "device"}:
                    cats_hit.add("device")
                if rr_cat in {"all", "link"}:
                    cats_hit.add("link")
                cyc_st = _map_receipt_state(rr.get("state")) or "failed"
                att_at = _normalize_receipt_iso_utc(rr.get("finished_at") or rr.get("completed_at") or rr.get("started_at"))
        if not cats_hit:
            cats_hit = {"device", "link"}
        for ck in cats_hit:
            per_src_cycles[ck].append({
                "seq": seq,
                "status": cyc_st,
                "attempt_at": att_at,
                "roles": role_digests,
            })

    for ck, cyc_list in per_src_cycles.items():
        if not cyc_list:
            continue
        latest_c = cyc_list[-1]
        ok_cycles = [c for c in cyc_list if c["status"] == "ok"]
        obs_cycles = [c for c in cyc_list if c["status"] in {"ok", "partial"}]
        out[ck] = {
            "attempt_seq": int(latest_c["seq"]),  # type: ignore[arg-type]
            "published_seq": int(ok_cycles[-1]["seq"]) if ok_cycles else 0,  # type: ignore[arg-type]
            "effective_observed_seq": int(obs_cycles[-1]["seq"]) if obs_cycles else 0,  # type: ignore[arg-type]
            "status": str(latest_c["status"]),
            "last_attempt_at": latest_c["attempt_at"],
            "last_success_at": ok_cycles[-1]["attempt_at"] if ok_cycles else None,
            "token": _canonical_json_sha256(cyc_list),
        }
    return out


def _read_verified_config_backup_receipt(
    monitor_dir: Path,
    project_dir: Path,
    scope: str,
    prev_cfg: Mapping[str, object],
) -> dict[str, object] | None:
    """Read `yaml-backup.status.json` & latest verified `startup.yaml` batch in `99-output-backup/`."""
    bak_status = _read_worker_status_receipt(monitor_dir / "status" / "yaml-backup.status.json")

    backup_roots: list[Path] = []
    p_bak = project_dir / "99-output-backup"
    if p_bak.is_dir() and not p_bak.is_symlink():
        backup_roots.append(p_bak)
    alt_bak = monitor_dir.parent / "ztp" / "backup" / "yaml-backup"
    try:
        if os.path.lexists(alt_bak):
            res_alt = alt_bak.resolve(strict=True)
            if res_alt.is_dir() and res_alt not in backup_roots:
                backup_roots.append(res_alt)
    except OSError:
        pass

    latest_batch_info: dict[str, object] | None = None
    for broot in backup_roots:
        try:
            batch_dirs = sorted(
                (
                    d for d in broot.iterdir()
                    if d.is_dir() and not d.is_symlink() and not d.name.startswith(".") and d.name.endswith("-backup")
                ),
                key=lambda x: x.name,
                reverse=True,
            )
        except OSError:
            continue
        for bdir in batch_dirs:
            if scope == "prod" and bdir.name.endswith("-air-backup"):
                continue
            if scope == "air" and bdir.name.endswith("-prod-backup"):
                continue
            verified_yamls: list[tuple[str, str]] = []
            try:
                for yf in sorted(bdir.rglob("*.yaml")):
                    if yf.is_symlink() or not yf.is_file():
                        continue
                    ybytes = yf.read_bytes()
                    if not ybytes or b"\xff" in ybytes:
                        continue
                    try:
                        ybytes.decode("utf-8", errors="strict")
                    except UnicodeDecodeError:
                        continue
                    verified_yamls.append((yf.relative_to(bdir).as_posix(), hashlib.sha256(ybytes).hexdigest()))
            except OSError:
                continue
            if not verified_yamls:
                continue
            coll_meta: Mapping[str, object] = {}
            coll_sha = "absent"
            cpath = bdir / "collection.json"
            if cpath.is_file() and not cpath.is_symlink():
                try:
                    cbytes = cpath.read_bytes()
                    coll_sha = hashlib.sha256(cbytes).hexdigest()
                    cdoc = _loads_strict_json(cbytes)
                    if isinstance(cdoc, Mapping):
                        coll_meta = cdoc
                except Exception:
                    pass
            planned_n = coll_meta.get("planned_device_count")
            batch_st = (
                "partial"
                if (isinstance(planned_n, int) and not isinstance(planned_n, bool) and planned_n > len(verified_yamls))
                else "ok"
            )
            batch_iso = _normalize_receipt_iso_utc(coll_meta.get("collected_at")) or _normalize_receipt_iso_utc(bdir.name)
            rcpt_sha = _canonical_json_sha256({
                "batch": bdir.name,
                "collection_sha256": coll_sha,
                "verified_startup_yamls": verified_yamls,
            })
            latest_batch_info = {
                "batch_name": bdir.name,
                "status": batch_st,
                "observed_iso": batch_iso,
                "receipt_sha256": rcpt_sha,
                "verified_count": len(verified_yamls),
            }
            break
        if latest_batch_info is not None:
            break

    if bak_status is None and latest_batch_info is None:
        return None

    cur_att = int(prev_cfg.get("attempt_seq", 0))  # type: ignore[arg-type]
    cur_pub = int(prev_cfg.get("published_seq", 0))  # type: ignore[arg-type]
    cur_eff = int(prev_cfg.get("effective_observed_seq", cur_pub))  # type: ignore[arg-type]
    cur_st = str(prev_cfg.get("status") or "never")
    cur_rcpt = str(prev_cfg.get("receipt_sha256") or "")
    cur_att_at = prev_cfg.get("last_attempt_at")
    cur_succ_at = prev_cfg.get("last_success_at")

    if bak_status is not None:
        eff_status = str(bak_status["status"])
        att_at = bak_status["last_attempt_at"] or (latest_batch_info["observed_iso"] if latest_batch_info else None)
    else:
        assert latest_batch_info is not None
        eff_status = str(latest_batch_info["status"])
        att_at = latest_batch_info["observed_iso"]

    comb_rcpt_sha = _canonical_json_sha256({
        "batch_receipt": latest_batch_info["receipt_sha256"] if latest_batch_info else None,
        "worker_token": bak_status["token"] if bak_status else None,
    })

    if eff_status == "ok":
        succ_at = (
            (bak_status["last_success_at"] if bak_status and bak_status.get("last_success_at") else None)
            or (latest_batch_info["observed_iso"] if latest_batch_info else None)
            or att_at
        )
    else:
        succ_at = (bak_status["last_success_at"] if bak_status and bak_status.get("last_success_at") else None) or cur_succ_at

    exp_seq = bak_status["explicit_seq"] if bak_status else None
    if isinstance(exp_seq, int) and exp_seq >= max(1, cur_att):
        nxt_att = exp_seq
    elif cur_att == 0:
        nxt_att = 1
    elif comb_rcpt_sha == cur_rcpt and eff_status == cur_st:
        return None
    elif cur_st == "running" and eff_status in {"ok", "partial", "failed"} and att_at and cur_att_at == (bak_status.get("started_at") if bak_status else None):
        nxt_att = cur_att
    else:
        nxt_att = cur_att + 1

    nxt_pub = nxt_att if eff_status == "ok" else cur_pub
    nxt_eff = nxt_att if eff_status in {"ok", "partial"} else cur_eff
    entry_cfg: dict[str, object] = {
        "attempt_seq": nxt_att,
        "published_seq": nxt_pub,
        "effective_observed_seq": nxt_eff,
        "status": eff_status,
        "last_attempt_at": att_at,
        "last_success_at": succ_at,
        "receipt_sha256": comb_rcpt_sha,
        "collector": "yaml-collect.py:startup.yaml",
    }
    return entry_cfg


def assemble_and_publish_monitor_snapshot(
    *,
    monitor_dir: Path,
    project_dir: Path,
    project_name: str,
    scope: str,
    templates_dir: Path,
    base_shell_html: str,
    config_warnings: list[dict[str, str]],
    ztp_status: Mapping[str, object],
    bringup_progress: Mapping[str, object] | None,
    xlsx_payload: Mapping[str, object],
    switch_device_rollups: Sequence[hc.DeviceRollup],
    link_meta_bundle: Mapping[str, Mapping[str, object]],
    spx_obs_at: str | None,
    spx_topology: Mapping[str, object] | None = None,
    compute_obs_at: str | None = None,
    ibl_obs_at: str | None,
    nvl_obs_at: str | None,
    ethernet_topology: Mapping[str, object],
    infiniband_topology: Mapping[str, object],
    ethernet_diagram: Mapping[str, object],
    air_diagram: Mapping[str, object],
    global_file: Path | None,
    devices_csv: Path | None,
    p2p_output_dir: Path | None,
    ztp_status_dir: Path | None,
    eth_info_dir: Path | None = None,
    ib_info_dir: Path | None = None,
    nv_info_dir: Path | None = None,
    ufm_info_dir: Path | None = None,
    additional_status_dirs: Sequence[Path] = (),
    planned_ports: Mapping[str, object] | None = None,
    ber_threshold: object = None,
    timezone_name: str = "UTC",
    row_env_fn: Callable[[list[object]], str],
    row_sort_key_fn: Callable[[list[object], list[str]], object],
    ascii_fn: Callable[[object], str],
    link_id_ledger_mod: object = None,
    read_aliases_fn: Callable[..., object] | None = None,
    cache: VerifiedSnapshotHtmlCache | None = None,
) -> tuple[PublishOutcome, list[str], dict[str, int]]:
    """Build 11 pure-data domain bundles (using L2 SHA-256 cache), stage outside lock & publish atomically."""
    t0 = time.monotonic()
    eff_scope = scope if scope in {"prod", "air", "all"} else "all"
    ui_version = compute_templates_ui_version(templates_dir)

    # Resolve or bootstrap active-identity.json:
    existing_id = read_active_identity(monitor_dir / "status" / "active-identity.json")
    pinned_epoch_env = os.environ.get("GENERATE_MONITOR_BOUND_EPOCH", "").strip()
    if pinned_epoch_env.isdigit():
        bound_id = ActiveIdentity(
            project=project_name,
            scope=eff_scope,
            activation_epoch=int(pinned_epoch_env),
            state="active",
        )
    elif existing_id is None:
        bound_id = ensure_active_identity_initialized(
            monitor_dir,
            project=project_name,
            scope=eff_scope,
            ui_version=ui_version,
        )
    elif existing_id.state == "unbound":
        # If no real project inventory is bound on disk, preserve unbound identity:
        has_bound_inv = bool(devices_csv is not None and os.path.lexists(devices_csv) and devices_csv.is_file())
        if not has_bound_inv:
            return (
                PublishOutcome(outcome="preserved_unbound_identity", active_identity=existing_id),
                [],
                {"bundle_ms": 0, "lock_wait_ms": 0, "lock_hold_ms": 0, "publish_total_ms": 0, "lock_ms": 0},
            )
        bound_id = activate_publication_identity(monitor_dir, project=project_name, scope=eff_scope, ui_version=ui_version)
    elif existing_id.project == project_name and existing_id.scope != eff_scope:
        bound_id = activate_publication_identity(monitor_dir, project=project_name, scope=eff_scope, ui_version=ui_version)
    else:
        bound_id = existing_id

    eff_project = str(bound_id.project or project_name)
    eff_id_scope = str(bound_id.scope or eff_scope)

    # Compute real SHA-256 input digests (NEVER trusting mtime/size alone!):
    global_sha = _sha256_file_if_exists(global_file)
    dev_csv_sha = _sha256_file_if_exists(devices_csv)
    aliases_sha = _sha256_file_if_exists(project_dir / "04-device-aliases.csv")
    host_if_sha = _sha256_file_if_exists(project_dir / "04-host-interfaces.csv")
    topo_snap_sha = _sha256_file_if_exists((p2p_output_dir / "active-topology-snapshot.json") if p2p_output_dir else None)
    p2p_book_sha = _sha256_file_if_exists(project_dir / "p2p.xlsx")
    cvt_files_sha = _sha256_dir_files(p2p_output_dir, "*-cvt.xlsx", limit=4)
    dot_files_sha = _sha256_dir_files(p2p_output_dir, "*-lldpq.dot", limit=4)
    planned_ports_sha = compute_planned_ports_digest(planned_ports)
    eth_xlsx_sha = _sha256_file_if_exists(Path(str(ethernet_topology["path"])) if ethernet_topology.get("path") else None)
    ib_xlsx_sha = _sha256_file_if_exists(Path(str(infiniband_topology["path"])) if infiniband_topology.get("path") else None)
    eth_diag_sha = _sha256_file_if_exists(Path(str(ethernet_diagram["path"])) if ethernet_diagram.get("path") else None)
    air_diag_sha = _sha256_file_if_exists(Path(str(air_diagram["path"])) if air_diagram.get("path") else None)
    ztp_in_sha = hashlib.sha256(
        json.dumps(
            {"sources": ztp_status.get("sources"), "counts": ztp_status.get("counts"), "devs": len(ztp_status.get("devices") or [])},  # type: ignore[arg-type]
            sort_keys=True,
            default=str,
        ).encode("utf-8")
        + _sha256_dir_files(ztp_status_dir, "*/report.json", limit=8).encode("utf-8")
    ).hexdigest()
    bringup_state_path = project_dir / "99-output-bringup" / "device-state.json"
    bringup_in_sha = _sha256_file_if_exists(bringup_state_path)
    p2p_lineage_sha = hashlib.sha256(
        "|".join([
            topo_snap_sha, p2p_book_sha, cvt_files_sha, dot_files_sha, planned_ports_sha,
            eth_xlsx_sha, ib_xlsx_sha, eth_diag_sha, air_diag_sha, aliases_sha, host_if_sha,
        ]).encode("utf-8")
    ).hexdigest()

    # Pure collection archive digests (strictly excluding config/inventory/topology-plan edits so reruns keep attempt_seq!):
    dev_archive_parts = [
        _sha256_dir_files(eth_info_dir, "*.tar.gz", limit=2),
        _sha256_dir_files(ib_info_dir, "*.tar.gz", limit=2),
        _sha256_dir_files(nv_info_dir, "*.tar.gz", limit=2),
        _sha256_dir_files(eth_info_dir.parent / "eth-status" if eth_info_dir else None, "*.json", limit=4),
        _sha256_dir_files(ib_info_dir.parent / "ib-status" if ib_info_dir else None, "*.json", limit=4),
        _sha256_dir_files(nv_info_dir.parent / "nvsw-status" if nv_info_dir else None, "*.json", limit=4),
        _sha256_dir_files(ufm_info_dir.parent / "ufm-status" if ufm_info_dir else None, "*.json", limit=4),
    ]
    dev_archive_parts.extend(_sha256_dir_files(d, "*.json", limit=4) for d in additional_status_dirs)
    has_dev_archives = any(x not in {"absent", "empty", "unreadable"} for x in dev_archive_parts)

    link_snap_digests = {
        dom: str((link_meta_bundle.get(dom) or {}).get("snapshot_lineage_sha256") or "empty")
        for dom in ("spx", "ibl", "nvl", "spx_link")
    }
    link_dep_digests = {
        dom: str((link_meta_bundle.get(dom) or {}).get("link_dependency_sha256") or link_snap_digests[dom])
        for dom in ("spx", "ibl", "nvl", "spx_link")
    }
    has_link_archives = any(v not in {"empty", "absent"} for v in link_snap_digests.values())

    ufm_tar_sha = _sha256_dir_files(ufm_info_dir, "*.tar.gz", limit=2)
    ufm_ibdiag_sha = _sha256_dir_files(ufm_info_dir.parent / "ufm-ibdiagnet" if ufm_info_dir else None, "*", limit=4)
    has_ufm_archives = any(x not in {"absent", "empty", "unreadable"} for x in (ufm_tar_sha, ufm_ibdiag_sha))

    # Determine monotonic source sequences against existing summary.json (if matching identity):
    summary_path = monitor_dir / "data" / "summary.json"
    prev_sources: dict[str, dict[str, object]] = _initial_sources_dict()
    prev_state_inputs: dict[str, dict[str, object]] = _initial_state_inputs_dict()
    if summary_path.is_file():
        try:
            prev_doc = _loads_strict_json(summary_path.read_bytes())
            if (
                isinstance(prev_doc, dict)
                and prev_doc.get("project") == bound_id.project
                and prev_doc.get("scope") == bound_id.scope
                and prev_doc.get("activation_epoch") == bound_id.activation_epoch
            ):
                if isinstance(prev_doc.get("sources"), dict):
                    prev_sources = prev_doc["sources"]  # type: ignore[assignment]
                if isinstance(prev_doc.get("state_inputs"), dict):
                    prev_state_inputs = prev_doc["state_inputs"]  # type: ignore[assignment]
        except Exception:
            pass

    now_iso = _utc_now_iso()
    owned_sources: dict[str, Mapping[str, object]] = {}
    effective_seqs: dict[str, int] = {}
    bound_seqs: dict[str, int] = {}

    v2_receipts = _read_collection_v2_receipts(monitor_dir, project_dir, eff_id_scope)
    sw_coll_receipt = _read_worker_status_receipt(monitor_dir / "status" / "switch-collection.status.json")

    has_unverified_dev = any(d.disposition == "due_but_missing" for d in switch_device_rollups)
    has_unverified_link = any(
        int((link_meta_bundle.get(d) or {}).get("unverified_device_count") or 0) > 0  # type: ignore[arg-type]
        for d in ("spx", "ibl", "nvl", "spx_link")
    )

    dev_obs_iso = max(
        filter(None, (
            _latest_dir_timestamp_iso(eth_info_dir),
            _latest_dir_timestamp_iso(ib_info_dir),
            _latest_dir_timestamp_iso(nv_info_dir),
        )),
        default=None,
    )
    link_obs_iso = max(
        filter(None, (_normalize_receipt_iso_utc(spx_obs_at), _normalize_receipt_iso_utc(compute_obs_at), _normalize_receipt_iso_utc(ibl_obs_at), _normalize_receipt_iso_utc(nvl_obs_at))),
        default=None,
    )
    ufm_obs_iso = _latest_dir_timestamp_iso(ufm_info_dir)

    def _resolve_source_entry(
        src_name: str,
        *,
        pure_archive_sha: str,
        has_archives: bool,
        archive_obs_iso: str | None,
        has_unverified: bool,
    ) -> None:
        cur_s = prev_sources.get(src_name, {})
        cur_att = int(cur_s.get("attempt_seq", 0))  # type: ignore[arg-type]
        cur_pub = int(cur_s.get("published_seq", 0))  # type: ignore[arg-type]
        cur_eff = int(cur_s.get("effective_observed_seq", cur_pub))  # type: ignore[arg-type]
        cur_st = str(cur_s.get("status") or "never")
        cur_dig = str(cur_s.get("content_sha256") or "")
        cur_succ = cur_s.get("last_success_at")

        if src_name == "ufm_slow" and eff_id_scope == "air":
            if cur_att == 0:
                owned_sources[src_name] = {
                    "attempt_seq": 1,
                    "published_seq": 1,
                    "effective_observed_seq": 1,
                    "status": "unsupported",
                    "last_attempt_at": None,
                    "last_success_at": None,
                    "content_sha256": hashlib.sha256(b"air-unsupported").hexdigest(),
                    "bound_link_seq": 0,
                }
                effective_seqs[src_name] = 1
                bound_seqs[src_name] = 1
            else:
                effective_seqs[src_name] = cur_eff
                bound_seqs[src_name] = cur_pub
            return

        v2_r = v2_receipts.get(src_name)
        sw_r = (
            sw_coll_receipt
            if (
                sw_coll_receipt is not None
                and src_name in {"device", "link"}
                and sw_coll_receipt["category"] in {"all", src_name}
            )
            else None
        )

        if v2_r is None and sw_r is None and not has_archives:
            effective_seqs[src_name] = cur_eff
            bound_seqs[src_name] = cur_pub
            return

        round_sha = hashlib.sha256(
            "|".join([
                pure_archive_sha,
                str(v2_r["token"]) if v2_r else "",
                str(sw_r["token"]) if sw_r else "",
            ]).encode("utf-8")
        ).hexdigest()

        if v2_r is not None:
            r_status = str(v2_r["status"])
            if r_status == "ok" and has_unverified:
                r_status = "partial"
            att_at = v2_r["last_attempt_at"] or archive_obs_iso
            succ_at = (v2_r["last_success_at"] or att_at) if r_status == "ok" else (v2_r["last_success_at"] or cur_succ)
            exp_att = int(v2_r["attempt_seq"])  # type: ignore[arg-type]
            if exp_att > cur_att or (exp_att == cur_att and cur_st == "running" and r_status != "running"):
                nxt_att = exp_att
                nxt_pub = int(v2_r["published_seq"]) if r_status == "ok" else max(cur_pub, int(v2_r["published_seq"]))  # type: ignore[arg-type]
                if r_status != "ok" and nxt_pub > cur_pub and has_unverified:
                    nxt_pub = cur_pub
                nxt_eff = nxt_att if r_status in {"ok", "partial"} else cur_eff
            elif cur_dig != round_sha and exp_att >= cur_att:
                nxt_att = max(exp_att, cur_att + 1)
                nxt_pub = nxt_att if r_status == "ok" else cur_pub
                nxt_eff = nxt_att if r_status in {"ok", "partial"} else cur_eff
            else:
                effective_seqs[src_name] = cur_eff
                bound_seqs[src_name] = cur_pub
                return
        elif sw_r is not None:
            r_status = str(sw_r["status"])
            if r_status == "ok" and has_unverified:
                r_status = "partial"
            att_at = sw_r["last_attempt_at"] or archive_obs_iso
            succ_at = (sw_r["last_success_at"] or att_at) if r_status == "ok" else (sw_r["last_success_at"] or cur_succ)
            exp_seq = sw_r["explicit_seq"]
            if cur_dig == round_sha and r_status == cur_st and cur_att > 0:
                effective_seqs[src_name] = cur_eff
                bound_seqs[src_name] = cur_pub
                return
            if isinstance(exp_seq, int) and exp_seq >= max(1, cur_att):
                nxt_att = exp_seq
            elif cur_att == 0:
                nxt_att = 1
            elif cur_st == "running" and r_status in {"ok", "partial", "failed"}:
                nxt_att = cur_att
            else:
                nxt_att = cur_att + 1
            nxt_pub = nxt_att if r_status == "ok" else cur_pub
            nxt_eff = nxt_att if r_status in {"ok", "partial"} else cur_eff
        else:
            # Offline archive mode (no live collection receipt):
            # Never fabricate wall-clock `now_iso` as `last_success_at`! First `partial` keeps `last_success_at = None`.
            r_status = "partial" if has_unverified else "ok"
            if cur_att > 0 and cur_dig == round_sha:
                effective_seqs[src_name] = cur_eff
                bound_seqs[src_name] = cur_pub
                return
            nxt_att = cur_att + 1
            nxt_pub = nxt_att if r_status == "ok" else cur_pub
            nxt_eff = nxt_att
            att_at = archive_obs_iso
            succ_at = archive_obs_iso if r_status == "ok" else cur_succ

        entry_s: dict[str, object] = {
            "attempt_seq": nxt_att,
            "published_seq": nxt_pub,
            "effective_observed_seq": nxt_eff,
            "status": r_status,
            "last_attempt_at": att_at,
            "last_success_at": succ_at,
            "content_sha256": round_sha,
        }
        if src_name == "ufm_slow":
            entry_s["bound_link_seq"] = effective_seqs.get("link", nxt_eff)
        owned_sources[src_name] = entry_s
        effective_seqs[src_name] = nxt_eff
        bound_seqs[src_name] = nxt_pub

    dev_pure_sha = hashlib.sha256("|".join(dev_archive_parts).encode("utf-8")).hexdigest()
    link_pure_sha = hashlib.sha256(
        f"{link_snap_digests['spx']}|{link_snap_digests['spx_link']}|{link_snap_digests['ibl']}|{link_snap_digests['nvl']}".encode("utf-8")
    ).hexdigest()
    ufm_pure_sha = hashlib.sha256(f"{ufm_tar_sha}|{ufm_ibdiag_sha}".encode("utf-8")).hexdigest()

    _resolve_source_entry(
        "device",
        pure_archive_sha=dev_pure_sha,
        has_archives=has_dev_archives,
        archive_obs_iso=dev_obs_iso,
        has_unverified=has_unverified_dev,
    )
    _resolve_source_entry(
        "link",
        pure_archive_sha=link_pure_sha,
        has_archives=has_link_archives,
        archive_obs_iso=link_obs_iso,
        has_unverified=has_unverified_link,
    )
    _resolve_source_entry(
        "ufm_slow",
        pure_archive_sha=ufm_pure_sha,
        has_archives=has_ufm_archives,
        archive_obs_iso=ufm_obs_iso,
        has_unverified=False,
    )

    cfg_cur = prev_sources.get("config", {})
    cfg_entry = _read_verified_config_backup_receipt(monitor_dir, project_dir, eff_id_scope, cfg_cur)
    if cfg_entry is not None:
        owned_sources["config"] = cfg_entry
        effective_seqs["config"] = int(cfg_entry["effective_observed_seq"])  # type: ignore[arg-type]
        bound_seqs["config"] = int(cfg_entry["published_seq"])  # type: ignore[arg-type]
    else:
        effective_seqs["config"] = int(cfg_cur.get("effective_observed_seq", 0))  # type: ignore[arg-type]
        bound_seqs["config"] = int(cfg_cur.get("published_seq", 0))  # type: ignore[arg-type]

    prev_ztp_in = prev_state_inputs.get("ztp") or {}
    prev_bu_in = prev_state_inputs.get("bringup") or {}
    prev_tp_in = prev_state_inputs.get("topology_plan") or {}
    eff_bu_sha = None if bringup_in_sha == "absent" else bringup_in_sha
    owned_state_inputs: dict[str, Mapping[str, object]] = {
        "ztp": {
            "input_sha256": ztp_in_sha,
            "updated_at": prev_ztp_in.get("updated_at") if prev_ztp_in.get("input_sha256") == ztp_in_sha and prev_ztp_in.get("updated_at") else now_iso,
        },
        "bringup": {
            "input_sha256": eff_bu_sha,
            "updated_at": (
                prev_bu_in.get("updated_at")
                if prev_bu_in.get("input_sha256") == eff_bu_sha and (eff_bu_sha is None or prev_bu_in.get("updated_at"))
                else (now_iso if eff_bu_sha is not None else None)
            ),
        },
        "topology_plan": {
            "snapshot_sha256": p2p_lineage_sha,
            "updated_at": prev_tp_in.get("updated_at") if prev_tp_in.get("snapshot_sha256") == p2p_lineage_sha and prev_tp_in.get("updated_at") else now_iso,
        },
    }

    def _mk_seq_pair(dom: str) -> tuple[dict[str, int], dict[str, int]]:
        deps = DOMAIN_SOURCE_DEPENDENCIES[dom]
        return ({s: bound_seqs.get(s, 0) for s in deps}, {s: effective_seqs.get(s, 0) for s in deps})

    def _lineage(dom: str, *parts: object) -> str:
        raw_l = "|".join([
            HTML_CACHE_SCHEMA_VERSION,
            BUNDLE_MODEL_VERSION,
            hc.VERDICT_MODEL_VERSION,
            ui_version,
            timezone_name,
            eff_project,
            eff_id_scope,
            global_sha,
            aliases_sha,
            host_if_sha,
            dom,
            *(str(x) for x in parts),
        ])
        return hashlib.sha256(raw_l.encode("utf-8")).hexdigest()

    cache_hits: list[str] = []
    staged: dict[str, StagedDomainArtifact] = {}

    def _get_or_build(dom: str, lin_sha: str, builder_fn: Callable[[], StagedDomainArtifact]) -> None:
        b_seq, e_seq = _mk_seq_pair(dom)
        if cache is not None:
            hit = cache.get_l2_domain_artifact(dom, lin_sha)
            if hit is not None:
                cache_hits.append(dom)
                staged[dom] = StagedDomainArtifact(
                    domain=dom,
                    state=hit.state,
                    bundle_obj=hit.bundle_obj,
                    observed_at=hit.observed_at,
                    bound_seq=b_seq,
                    effective_observed_seq=e_seq,
                    attention=hit.attention,
                    unverified=hit.unverified,
                    good=hit.good,
                    extra_fields=hit.extra_fields,
                    pre_encoded_mdb1=hit.pre_encoded_mdb1,
                    pre_encoded_sha256=hit.pre_encoded_sha256,
                )
                return
        built = builder_fn()
        art = StagedDomainArtifact(
            domain=dom,
            state=built.state,
            bundle_obj=built.bundle_obj,
            observed_at=built.observed_at,
            bound_seq=b_seq,
            effective_observed_seq=e_seq,
            attention=built.attention,
            unverified=built.unverified,
            good=built.good,
            extra_fields=built.extra_fields,
            pre_encoded_mdb1=built.pre_encoded_mdb1,
            pre_encoded_sha256=built.pre_encoded_sha256,
        )
        if cache is not None:
            art = cache.put_l2_domain_artifact(dom, lin_sha, art)
        staged[dom] = art

    # 1) ztp
    def _build_ztp() -> StagedDomainArtifact:
        b_obj, m_cnt = build_ztp_domain_bundle_v1(ztp_status, project=eff_project, scope=eff_id_scope)
        obs = str(ztp_status.get("generated_at") or "")
        return StagedDomainArtifact(
            domain="ztp",
            state="ready",
            bundle_obj=b_obj,
            observed_at=None if obs in {"", "-"} else obs,
            attention=m_cnt["attention"],
            unverified=m_cnt["unverified"],
            good=m_cnt["good"],
        )

    _get_or_build("ztp", _lineage("ztp", ztp_in_sha, dev_csv_sha), _build_ztp)

    # 2) bringup
    def _build_bringup() -> StagedDomainArtifact:
        if eff_id_scope == "air":
            return StagedDomainArtifact(domain="bringup", state="not_applicable")
        b_obj, m_cnt = build_bringup_domain_bundle_v1(bringup_progress, project=eff_project, scope=eff_id_scope)
        obs = str((bringup_progress or {}).get("updated_at") or "")
        return StagedDomainArtifact(
            domain="bringup",
            state="ready",
            bundle_obj=b_obj,
            observed_at=None if obs in {"", "-"} else obs,
            attention=m_cnt["attention"],
            unverified=m_cnt["unverified"],
            good=m_cnt["good"],
        )

    _get_or_build("bringup", _lineage("bringup", bringup_in_sha), _build_bringup)

    # 3) switch_status
    sw_rows_raw: list[list[str]] = list(xlsx_payload.get("rows") or [])  # type: ignore[arg-type]
    sw_hdrs_raw: list[str] = list(xlsx_payload.get("headers") or [])  # type: ignore[arg-type]
    sw_facts = list(xlsx_payload.get("row_facts") or [])
    if sw_facts and len(sw_facts) != len(sw_rows_raw):
        raise ValueError("switch row facts do not match device rows")
    sw_lin = hashlib.sha256(
        json.dumps(
            [
                sw_rows_raw, sw_facts,
                [(d.hostname, d.disposition, d.dev_qual_bits, d.verdict, d.measured_ports, d.online) for d in switch_device_rollups],
            ],
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    def _build_sw() -> StagedDomainArtifact:
        b_obj, m_cnt = build_switch_status_domain_bundle_v1(
            sw_rows_raw, sw_hdrs_raw, switch_device_rollups, project=eff_project, scope=eff_id_scope,
            row_facts=sw_facts or None,
        )
        obs = xlsx_payload.get("observed_at")
        return StagedDomainArtifact(
            domain="switch_status",
            state="ready",
            bundle_obj=b_obj,
            observed_at=obs,
            attention=m_cnt["attention"],
            unverified=m_cnt["unverified"],
            good=m_cnt["good"],
        )

    _get_or_build(
        "switch_status",
        _lineage(
            "switch_status",
            "switch-column-alerts-v1", xlsx_payload.get("observed_at"),
            dev_csv_sha,
            dev_pure_sha,
            link_pure_sha,
            link_dep_digests["spx"],
            link_dep_digests["spx_link"],
            link_dep_digests["ibl"],
            link_dep_digests["nvl"],
            p2p_lineage_sha,
            str(ber_threshold),
            sw_lin,
        ),
        _build_sw,
    )

    # Link data is filtered by authoritative inventory before reaching this stage.
    for l_dom, l_obs in (("spx", spx_obs_at), ("ibl", ibl_obs_at), ("nvl", nvl_obs_at), ("spx_link", compute_obs_at)):
        l_meta = link_meta_bundle.get(l_dom)

        def _build_link(d_name: str = l_dom, m_ref: Mapping[str, object] | None = l_meta, obs_s: str | None = l_obs) -> StagedDomainArtifact:
            if eff_id_scope == "air" and d_name in {"ibl", "nvl", "spx_link"}:
                return StagedDomainArtifact(domain=d_name, state="not_applicable")
            pre_v = m_ref.get("_preverified_mdb1") if isinstance(m_ref, Mapping) else None
            if isinstance(pre_v, Mapping) and pre_v.get("project") == eff_project and pre_v.get("scope") == eff_id_scope:
                return StagedDomainArtifact(
                    domain=d_name,
                    state="ready",
                    bundle_obj=None,
                    observed_at=obs_s,
                    attention=int(pre_v["attention"]),  # type: ignore[arg-type]
                    unverified=int(pre_v["unverified"]),  # type: ignore[arg-type]
                    good=int(pre_v["good"]),  # type: ignore[arg-type]
                    pre_encoded_mdb1=bytes(pre_v["mdb1_bytes"]),  # type: ignore[arg-type]
                    pre_encoded_sha256=str(pre_v["content_sha256"]),
                )
            b_obj, m_cnt = build_link_domain_bundle_v1(d_name, m_ref, project=eff_project, scope=eff_id_scope)
            return StagedDomainArtifact(
                domain=d_name,
                state="ready",
                bundle_obj=b_obj,
                observed_at=obs_s,
                attention=m_cnt["attention"],
                unverified=m_cnt["unverified"],
                good=m_cnt["good"],
            )

        _get_or_build(
            l_dom,
            _lineage(
                l_dom,
                link_snap_digests[l_dom],
                link_dep_digests[l_dom],
                dev_csv_sha,
                dev_pure_sha,
                ufm_pure_sha if l_dom == "ibl" else "",
                p2p_lineage_sha,
                str(ber_threshold),
            ),
            _build_link,
        )
        if cache is not None and isinstance(l_meta, Mapping) and isinstance(l_meta.get("_pending_link_sec_cache"), Mapping):
            pend_sec = l_meta["_pending_link_sec_cache"]  # type: ignore[assignment]
            st_art = staged.get(l_dom)
            if st_art is not None and st_art.state == "ready" and st_art.pre_encoded_mdb1 is not None and st_art.pre_encoded_sha256 is not None:
                cache.put_l2_link_section(
                    l_dom,
                    str(pend_sec["link_dep_sha256"]),
                    project=eff_project,
                    scope=eff_id_scope,
                    section_payload=pend_sec,
                    mdb1_bytes=st_art.pre_encoded_mdb1,
                    content_sha256=st_art.pre_encoded_sha256,
                    bundle_metrics={
                        "attention": st_art.attention,
                        "unverified": st_art.unverified,
                        "good": st_art.good,
                    },
                )

    spx_topology = spx_topology or {}
    spx_xlsx_sha = _sha256_file_if_exists(Path(str(spx_topology["path"])) if spx_topology.get("path") else None)
    for domain, network, report, digest in (
        ("eth_val", "ethernet", ethernet_topology, eth_xlsx_sha),
        ("ib_val", "infiniband", infiniband_topology, ib_xlsx_sha),
        ("spx_val", "spx", spx_topology, spx_xlsx_sha),
    ):
        def _build_validation(domain=domain, network=network, report=report) -> StagedDomainArtifact:
            if eff_id_scope == "air" and domain != "eth_val":
                return StagedDomainArtifact(domain=domain, state="not_applicable")
            b_obj, metrics = build_validation_domain_bundle_v1(
                domain, report, project=eff_project, scope=eff_id_scope, network=network,
                row_env_fn=row_env_fn, row_sort_key_fn=row_sort_key_fn, ascii_fn=ascii_fn,
                link_id_ledger_mod=link_id_ledger_mod, read_aliases_fn=read_aliases_fn,
            )
            obs = str(report.get("generated") or "")
            return StagedDomainArtifact(
                domain=domain, state="ready", bundle_obj=b_obj, observed_at=None if obs in {"", "-"} else obs,
                attention=int(metrics["attention"]), unverified=int(metrics["unverified"]),
                good=int(metrics["good"]), extra_fields=dict(metrics["extra_fields"]),
            )
        _get_or_build(domain, _lineage(
            domain, digest, report.get("source"), report.get("generated"), report.get("downloads"),
            report.get("notice"), report.get("eth_device_observed_at"),
            ufm_pure_sha if domain == "ib_val" else "", p2p_lineage_sha,
        ), _build_validation)

    # Topology diagrams
    anom_hosts = [d.hostname for d in switch_device_rollups if d.verdict in (hc.SEVERITY_PROBLEM, hc.SEVERITY_WARNING)]
    unv_hosts = [d.hostname for d in switch_device_rollups if d.verdict == hc.SEVERITY_UNVERIFIED]
    good_hosts_n = sum(1 for d in switch_device_rollups if d.is_switch_all_good)

    def _build_topo_diag() -> StagedDomainArtifact:
        b_obj, m_cnt = build_topology_diagram_domain_bundle_v1(
            ethernet_diagram,
            air_diagram,
            project=eff_project,
            scope=eff_id_scope,
            anomaly_nodes=anom_hosts,
            unverified_nodes=unv_hosts,
            healthy_nodes_count=good_hosts_n,
        )
        obs = str(ethernet_diagram.get("modified") or air_diagram.get("modified") or "")
        return StagedDomainArtifact(
            domain="topology",
            state="ready",
            bundle_obj=b_obj,
            observed_at=None if obs in {"", "-"} else obs,
            attention=m_cnt["attention"],
            unverified=m_cnt["unverified"],
            good=m_cnt["good"],
        )

    _get_or_build("topology", _lineage("topology", eth_diag_sha, air_diag_sha, sw_lin), _build_topo_diag)

    # Stage and verify all 9 MDB1 deflate-raw chunks OUTSIDE `.summary-publish.lock`:
    pre_staged = stage_domain_bundles_unlocked(project_dir, staged)
    t_after_stage = time.monotonic()

    def _recompute_mixed(stale_domains: set[str], target_seq: dict[str, int]) -> dict[str, StagedDomainArtifact]:
        out_r: dict[str, StagedDomainArtifact] = {}
        disk_pub_seq: dict[str, int] = dict(bound_seqs)
        if summary_path.is_file():
            try:
                s_doc = _loads_strict_json(summary_path.read_bytes())
                if isinstance(s_doc, Mapping) and isinstance(s_doc.get("sources"), Mapping):
                    for sk, sv in s_doc["sources"].items():  # type: ignore[union-attr]
                        if isinstance(sv, Mapping):
                            disk_pub_seq[str(sk)] = int(sv.get("published_seq", 0))  # type: ignore[arg-type]
            except Exception:
                pass
        for dom_r in stale_domains:
            if dom_r not in staged:
                continue
            orig_a = staged[dom_r]
            deps_r = DOMAIN_SOURCE_DEPENDENCIES[dom_r]
            eff_map = {s: int(target_seq.get(s, 0)) for s in deps_r}
            bnd_map = {s: min(int(target_seq.get(s, 0)), int(disk_pub_seq.get(s, target_seq.get(s, 0)))) for s in deps_r}
            out_r[dom_r] = StagedDomainArtifact(
                domain=dom_r,
                state=orig_a.state,
                bundle_obj=orig_a.bundle_obj,
                observed_at=orig_a.observed_at,
                bound_seq=bnd_map,
                effective_observed_seq=eff_map,
                attention=orig_a.attention,
                unverified=orig_a.unverified,
                good=orig_a.good,
                extra_fields=orig_a.extra_fields,
                pre_encoded_mdb1=orig_a.pre_encoded_mdb1,
                pre_encoded_sha256=orig_a.pre_encoded_sha256,
            )
        return out_r

    def _render_html(summary_doc: Mapping[str, object], script_tags: Mapping[str, str]) -> str:
        return inject_bundles_into_shell_html(
            base_shell_html,
            summary_doc,
            script_tags,
            config_warnings=config_warnings,
        )

    outcome = publish_domain_updates_locked(
        monitor_dir,
        project_dir=project_dir,
        bound_identity=bound_id,
        ui_version=ui_version,
        owned_sources=owned_sources,
        owned_state_inputs=owned_state_inputs,
        initial_bundles=staged,
        pre_staged_bundles=pre_staged,
        recompute_mixed_domains_fn=_recompute_mixed,
        config_warnings=config_warnings,
        html_renderer=_render_html,
    )
    timings = {
        "bundle_ms": int(round((t_after_stage - t0) * 1000.0)),
        "lock_wait_ms": outcome.lock_wait_ms,
        "lock_hold_ms": outcome.lock_hold_ms,
        "publish_total_ms": outcome.publish_total_ms,
        "lock_ms": outcome.lock_hold_ms,
    }
    return outcome, cache_hits, timings


# ==============================================================================
# Pure UFM `.info` & VIP HA Cluster Snapshot Parsers
# ==============================================================================

_UFM_HIDDEN_INTERFACES = re.compile(r"^(?:lo|docker\d*|br-\S+|veth\S+|virbr\S+|idrac|ib\d+|ipmi\d*|bmc\d*)$", re.IGNORECASE)


def _ufm_section(secs: Mapping[str, str], command: str) -> str:
    return re.split(r"\n={10,}\n", secs.get(command, ""), maxsplit=1)[0].strip()


def _ufm_count_label(values: list[str]) -> str:
    vals = [v for v in values if v]
    distinct = list(dict.fromkeys(vals))
    return " / ".join(f"{v} x{vals.count(v)}" if vals.count(v) > 1 else v for v in distinct)


def _ufm_sdr_rows(text: str) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 5 and parts[0]:
            rows.append((parts[0], parts[2].casefold(), parts[3], parts[4]))
    return rows


def _ufm_ibstat(text: str) -> tuple[list[dict], list[dict]]:
    hcas: list[dict] = []
    ports: list[dict] = []
    hca: dict | None = None
    port: dict | None = None
    for line in text.splitlines():
        m_ca = re.match(r"^CA '([^']+)'", line)
        if m_ca:
            name = m_ca.group(1)
            hca = None if name.startswith("smi") else {"name": name, "type": "", "firmware": ""}
            if hca is not None:
                hcas.append(hca)
            port = None
            continue
        if hca is None:
            continue
        s = line.strip()
        m_p = re.match(r"^Port (\d+):$", s)
        if m_p:
            port = {"name": f'{hca["name"]}/{m_p.group(1)}', "state": "", "physical": "", "sm_lid": ""}
            ports.append(port)
            continue
        key, sep, val = s.partition(":")
        if not sep:
            continue
        val = val.strip()
        if port is None and key == "CA type":
            hca["type"] = val
        elif port is None and key == "Firmware version":
            hca["firmware"] = val
        elif port is not None and key == "State":
            port["state"] = val
        elif port is not None and key == "Physical state":
            port["physical"] = val
        elif port is not None and key == "SM lid":
            port["sm_lid"] = val
    return hcas, ports


def _ufm_disk_revisions(text: str) -> list[str]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines or "REV" not in lines[0].split():
        return []
    m_rev = re.search(r"(?<!\S)REV(?!\S)", lines[0])
    if m_rev is None:
        return []
    col = m_rev.start()
    revs: list[str] = []
    for ln in lines[1:]:
        parts = ln.split()
        if not parts or parts[-1] != "disk":
            continue
        starts_here = len(ln) > col and not ln[col].isspace() and (col == 0 or ln[col - 1].isspace())
        revs.append(ln[col:].split()[0] if starts_here else "")
    return revs


def _ufm_with_hardware(info: Mapping[str, object], health: str) -> str:
    return "warning" if health == "ok" and (info.get("psu_fail") or info.get("fan_fail")) else health


def parse_ufm_ha_status_impl(content: str, *, split_sections_fn: Callable[[str], dict[str, str]]) -> dict:
    secs = split_sections_fn(content)
    text = _ufm_section(secs, "ufm_ha_cluster status")
    sanity = _ufm_section(secs, "ufm_enterprise_sanity.sh")

    def names(*labels: str) -> list[str]:
        for lbl in labels:
            m = re.search(rf"^[\s*]*{lbl}:\s*\[([^\]]*)\]", text, re.MULTILINE)
            if m:
                return m.group(1).split()
        return []

    status: dict = {
        "online": names("Online"), "offline": names("OFFLINE"),
        "masters": names("Masters", "Promoted"), "slaves": names("Slaves", "Unpromoted"),
        "nodes": 0, "dc": "", "quorum": None, "resources": [], "daemons": {}, "drbd": {},
        "sanity": None, "sanity_text": sanity,
    }
    configured = re.search(r"^[\s*]*(\d+) nodes? configured", text, re.MULTILINE)
    status["nodes"] = max(int(configured.group(1)) if configured else 0, len(status["online"]) + len(status["offline"]))
    dc = re.search(r"^[\s*]*Current DC:\s*(\S+).*partition (with|WITHOUT) quorum", text, re.MULTILINE)
    if dc:
        status["dc"], status["quorum"] = dc.group(1), dc.group(2) == "with"
    for m in re.finditer(r"^\s+(?:\*\s+)?(\S+)\s+\(([^)]*)\):\s+(\S+)(?:\s+(\S+))?\s*$", text, re.MULTILINE):
        status["resources"].append({"name": m.group(1), "state": m.group(3), "node": m.group(4) or ""})
    for m in re.finditer(r"^\s+(corosync|pacemaker|pcsd):\s+(\S+)", text, re.MULTILINE):
        status["daemons"][m.group(1)] = m.group(2)
    for m in re.finditer(
        r"^[ \t]*(DRBD_CONNECTIVITY|DISK_STATE|DRBD_ROLE|PEER_DISK_STATE|PEER_DRBD_ROLE|VIRTUAL_IP):[ \t]*\[?[ \t]*([^\]\s]+)",
        text,
        re.MULTILINE,
    ):
        status["drbd"][m.group(1)] = m.group(2)
    if sanity:
        status["sanity"] = bool(re.search(r"Sanity tests completed successfully", sanity))
    return status


def apply_ufm_ha_status_impl(
    servers: list[dict],
    content: str,
    *,
    split_sections_fn: Callable[[str], dict[str, str]],
    short_key_fn: Callable[[str], str],
) -> None:
    status = parse_ufm_ha_status_impl(content, split_sections_fn=split_sections_fn)
    online = {short_key_fn(str(n)) for n in status["online"]}
    offline = {short_key_fn(str(n)) for n in status["offline"]}
    masters = {short_key_fn(str(n)) for n in status["masters"]}
    slaves = {short_key_fn(str(n)) for n in status["slaves"]}
    drbd = status["drbd"]
    cluster_issues: list[str] = []
    primary_errors: list[str] = []
    if status["quorum"] is False:
        cluster_issues.append("Cluster has no quorum")
    if len(online) < status["nodes"]:
        cluster_issues.append(f'Online {len(online)}/{status["nodes"]}')
    for nm, st in status["daemons"].items():
        if not st.startswith("active"):
            cluster_issues.append(f"{nm} {st}")
    if drbd.get("DRBD_CONNECTIVITY", "Connected") != "Connected":
        cluster_issues.append(f'DRBD {drbd["DRBD_CONNECTIVITY"]}')
    for k, lbl in (("DISK_STATE", "primary"), ("PEER_DISK_STATE", "peer")):
        if drbd.get(k, "UpToDate") != "UpToDate":
            cluster_issues.append(f"DRBD {lbl} disk {drbd[k]}")
    for res in status["resources"]:
        if res["state"] != "Started":
            primary_errors.append(f'{res["name"]} {res["state"]}')
    sanity_note = {False: "Note: ufm_enterprise_sanity failed", None: "Note: ufm_enterprise_sanity produced no output"}.get(status["sanity"], "")
    sanity_lines = status["sanity_text"].splitlines()
    details = [
        f'Current DC: {status["dc"] or "-"}' + {True: " (with quorum)", False: " (WITHOUT quorum)"}.get(status["quorum"], ""),
        f'Online: {" ".join(status["online"]) or "-"}' + (f'; OFFLINE: {" ".join(status["offline"])}' if status["offline"] else ""),
        f'Masters: {" ".join(status["masters"]) or "-"}; Slaves: {" ".join(status["slaves"]) or "-"}',
        *(f'{it["name"]}: {it["state"]} {it["node"]}'.rstrip() for it in status["resources"]),
        "Daemons: " + (", ".join(f"{nm} {st}" for nm, st in status["daemons"].items()) or "-"),
        "DRBD: " + (", ".join(f"{k}={v}" for k, v in drbd.items() if k != "VIRTUAL_IP") or "-"),
        f'VIRTUAL_IP: {drbd.get("VIRTUAL_IP", "-")}',
        f'sanity: {sanity_lines[-1] if sanity_lines else "-"}',
    ]
    for srv in servers:
        if srv.get("device_kind") != "ufm" or srv.get("health") == "missing":
            continue
        node = short_key_fn(str(srv.get("os_hostname") or srv["hostname"]))
        problems = list(cluster_issues)
        if node in offline:
            role, health = "Offline", "error"
        elif node in masters:
            role = "Primary"
            errors = list(primary_errors)
            for res in status["resources"]:
                if res["name"] == "ufm-enterprise" and res["state"] == "Started" and short_key_fn(str(res["node"])) != node:
                    errors.append(f'ufm-enterprise running on {res["node"]}')
            problems = errors + problems
            health = "error" if errors else ("warning" if problems else "ok")
        elif node in slaves:
            role, health = "Standby", "warning" if problems else "ok"
        elif node in online:
            role, health = "Online", "warning"
            problems.append("Online but neither DRBD primary nor standby")
        else:
            role, health = "Not in Cluster", "warning"
        srv["ha_role"] = role.lower()
        srv["ha_summary"] = f'{role} | Online {len(online)}/{status["nodes"]}'
        srv["ha_ok"] = health == "ok"
        srv["ha_detail"] = "\n".join(details + (["Issues: " + "; ".join(problems)] if problems else []) + ([sanity_note] if sanity_note and role == "Primary" else []))
        srv["health"] = _ufm_with_hardware(srv, health)


def parse_ufm_info_file_impl(
    hostname: str,
    content: str,
    expected_collect_utc: datetime | None,
    *,
    make_missing_fn: Callable[[str, str], dict],
    split_sections_fn: Callable[[str], dict[str, str]],
    parse_tz_fn: Callable[[str], object],
    convert_time_fn: Callable[..., str],
    parse_cpu_fn: Callable[[str], float | None],
    parse_disk_fn: Callable[[str], dict[str, int]],
    parse_mem_fn: Callable[[str], float | None],
    parse_ntp_fn: Callable[[str], bool | None],
) -> dict:
    info = make_missing_fn(hostname, "UFM")
    info.update({
        "device_kind": "ufm", "health": "unknown", "collection_error": "",
        "collection_attempt_time": "", "inventory_components": [],
        "ha_summary": "Not Ready", "ufm_release": "",
    })
    secs = split_sections_fn(content)
    device_tz = parse_tz_fn(_ufm_section(secs, "timedatectl"))
    m_ct = re.search(r"Collect Time:\s+(.+)", content)
    if m_ct:
        info["collect_time"] = convert_time_fn(m_ct.group(1), expected_collect_utc, device_tz)

    manufacturer = _ufm_section(secs, "dmidecode -s system-manufacturer")
    product = _ufm_section(secs, "dmidecode -s system-product-name")
    info["system_type"] = product
    info["model"] = " ".join(v for v in (manufacturer, product) if v)
    info["serial"] = _ufm_section(secs, "dmidecode -s system-serial-number")
    info["bios_version"] = _ufm_section(secs, "dmidecode -s bios-version")
    release = _ufm_section(secs, "cat /etc/ufm-release")
    info["ufm_release"] = release
    release_kv = {
        k.strip(): v.strip().strip('"').strip("'")
        for k, v in (ln.split("=", 1) for ln in release.splitlines() if "=" in ln)
    }
    info["version"] = release_kv.get("UFM_APPLIANCE") or release_kv.get("UFM_ENTERPRISE", "")
    info["version_source"] = (
        "UFM_APPLIANCE" if release_kv.get("UFM_APPLIANCE")
        else ("UFM_ENTERPRISE" if release_kv.get("UFM_ENTERPRISE") else "")
    )
    info["ssd_version"] = _ufm_count_label(_ufm_disk_revisions(_ufm_section(secs, "lsblk -d -o NAME,MODEL,SERIAL,REV,SIZE,TYPE")))

    hcas, ports = _ufm_ibstat(_ufm_section(secs, "ibstat"))
    info["asic"] = hcas[0]["type"] if hcas else ""
    info["asic_version"] = _ufm_count_label([f'{h["type"]} {h["firmware"]}'.strip() for h in hcas])
    info["ib_asic_count"] = len(hcas)
    info["ib_asic_type"] = info["asic"]

    for cmd in secs:
        m_t = re.fullmatch(r"mget_temp -d (mlx5_\d+)", cmd)
        rd = re.match(r"\s*(-?\d+(?:\.\d+)?)\s*$", _ufm_section(secs, cmd))
        if m_t and rd:
            sensor = {"name": m_t.group(1), "current": float(rd.group(1)), "critical": None, "maximum": None, "state": ""}
            info["asic_temperature_details"].append(sensor)
            info["asic_temperatures"].append(sensor["current"])
    bmc_sensors: list[dict] = []
    for nm, st, _ent, rd_s in _ufm_sdr_rows(_ufm_section(secs, "ipmitool sdr type Temperature")):
        val_m = re.match(r"(-?\d+(?:\.\d+)?) degrees C", rd_s)
        if val_m and st != "ns":
            bmc_sensors.append({"name": nm, "current": float(val_m.group(1)), "critical": None, "maximum": None, "state": st})
    info["psu_temperature_details"] = [s for s in bmc_sensors if re.search(r"\bPSU?\d*\b", s["name"], re.IGNORECASE)]
    info["psu_temperatures"] = [s["current"] for s in info["psu_temperature_details"]]
    info["temperature_details"] = info["asic_temperature_details"] + bmc_sensors
    info["temperature"] = [(s["name"], s["current"]) for s in info["temperature_details"]]
    if info["temperature"]:
        info["temp_max"] = max(v for _, v in info["temperature"])

    psu_by_entity: dict[str, list[tuple[str, str]]] = {}
    for _nm, st, ent, rd_s in _ufm_sdr_rows(_ufm_section(secs, "ipmitool sdr type 'Power Supply'")):
        if ent.startswith("10."):
            psu_by_entity.setdefault(ent, []).append((st, rd_s))
    for ent, s_rows in psu_by_entity.items():
        fault_reason, failed = "", False
        for st, rd_s in s_rows:
            if st != "ok" or bool(re.search(r"fail|lost|error|absent", rd_s, re.IGNORECASE)):
                failed = True
                if not fault_reason or re.search(r"fail|lost|error|absent", rd_s, re.IGNORECASE):
                    fault_reason = rd_s or st
        info["psu_fail" if failed else "psu_ok"] += 1
        info["inventory_components"].append({"type": "psu", "name": f'PSU{ent.split(".", 1)[1]}', "state": "ok" if not failed else fault_reason})
    for nm, st, _ent, rd_s in _ufm_sdr_rows(_ufm_section(secs, "ipmitool sdr type Fan")):
        if rd_s.endswith("RPM"):
            info["fan_ok" if st == "ok" else "fan_fail"] += 1
            info["inventory_components"].append({"type": "fan", "name": nm, "state": st})

    info["cpu_use"] = parse_cpu_fn(_ufm_section(secs, "top -bn2 -d 1"))
    info["disk_use"] = {
        p: u for p, u in parse_disk_fn(_ufm_section(secs, "df -PT")).items()
        if not p.startswith(("/var/lib/docker/", "/run/"))
    }
    info["mem_use"] = parse_mem_fn(_ufm_section(secs, "free -b"))
    info["ntp_sync"] = parse_ntp_fn(_ufm_section(secs, "timedatectl"))
    up_txt = _ufm_section(secs, "uptime -p")
    info["uptime"] = up_txt.splitlines()[0] if up_txt else ""

    up, total = 0, 0
    downs: list[str] = []
    if_details: list[str] = []
    addr_map: dict[str, tuple[str, list[str]]] = {}
    ipoib_ips: dict[str, list[str]] = {}
    for ln in _ufm_section(secs, "ip -br addr").splitlines():
        parts = ln.split()
        if len(parts) < 2:
            continue
        ifname = parts[0].split("@", 1)[0]
        v4s = [p for p in parts[2:] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", p)]
        if re.fullmatch(r"ib\d+", ifname, re.IGNORECASE):
            ipoib_ips[ifname.lower()] = v4s
            continue
        if not _UFM_HIDDEN_INTERFACES.match(ifname):
            addr_map[ifname] = (parts[1], v4s)
    link_order: list[tuple[str, str]] = []
    for ln in _ufm_section(secs, "ip -br link").splitlines():
        parts = ln.split()
        if len(parts) >= 2:
            ifname = parts[0].split("@", 1)[0]
            if not _UFM_HIDDEN_INTERFACES.match(ifname) and ifname not in {k for k, _ in link_order}:
                link_order.append((ifname, parts[1]))
    if not link_order:
        link_order = [(ifname, st) for ifname, (st, v4s) in addr_map.items() if v4s]
    for ifname, link_st in link_order:
        st, v4s = addr_map.get(ifname, (link_st, []))
        total += 1
        if st in {"UP", "UNKNOWN"} and (v4s or link_st in {"UP", "UNKNOWN"}):
            up += 1
            if_details.append(f"{ifname}: {st} ({', '.join(v4s)})" if v4s else f"{ifname}: {st}")
        else:
            if v4s:
                downs.append(f"{ifname} ({st})")
                if_details.append(f"{ifname}: {st} ({', '.join(v4s)})")
            else:
                if_details.append(f"{ifname}: {st} (unconfigured)")
    for idx, port in enumerate(ports):
        total += 1
        ib_ip_note = f" [{', '.join(ipoib_ips[f'ib{idx}'])}]" if ipoib_ips.get(f"ib{idx}") else ""
        if port["state"] == "Active":
            up += 1
            if_details.append(f'{port["name"]}: Active / {port["physical"] or "LinkUp"}{ib_ip_note}')
        elif port["physical"] == "LinkUp":
            note = ", SM has not assigned LID" if port["sm_lid"] == "0" else ""
            downs.append(f'{port["name"]} ({port["state"]} / LinkUp{note})')
            if_details.append(f'{port["name"]}: {port["state"]} / LinkUp{note}{ib_ip_note}')
        elif port["physical"] != "Disabled":
            downs.append(f'{port["name"]} ({port["physical"] or port["state"]})')
            if_details.append(f'{port["name"]}: {port["state"]} / {port["physical"] or "-"}')
        else:
            if_details.append(f'{port["name"]}: {port["state"]} / Disabled')
    info["interfaces_up"], info["interfaces_total"] = up, total
    info["interfaces_down_count"], info["interfaces_down"] = len(downs), downs[:20]
    info["ufm_interface_details"] = if_details

    hn_lines = _ufm_section(secs, "hostname").splitlines()
    info["os_hostname"] = hn_lines[0].strip() if hn_lines else ""
    info["ha_summary"], info["ha_ok"] = "Not Ready", False
    info["ha_detail"] = "VIP did not respond or HA status not collected (HA Not Ready)"
    svc = _ufm_section(secs, "systemctl is-active ufm-enterprise").split()
    svc_st = svc[0].casefold() if svc else ""
    info["health"] = _ufm_with_hardware(info, {"active": "ok", "failed": "error"}.get(svc_st, "warning" if svc_st else "unknown"))
    return info


# ==============================================================================
# Pure Switch `.info` Section Table Parsers
# ==============================================================================


def parse_evpn_multihoming_bonds_impl(
    text: str,
    *,
    fixed_cols_fn: Callable[[str, tuple[str, ...]], dict[str, tuple[int, int | None]]],
    fixed_val_fn: Callable[[str, dict[str, tuple[int, int | None]], str], str],
) -> list[dict[str, object]]:
    lines = text.splitlines()
    hdr_idx = next((i for i, ln in enumerate(lines) if "ESInterface" in ln and "RemoteVTEPs" in ln and "Flags" in ln), None)
    if hdr_idx is None:
        return []
    cols = fixed_cols_fn(lines[hdr_idx], ("ESI", "ESInterface", "NHG", "RemoteVTEPs", "Flags"))
    if not cols:
        return []
    records: list[dict[str, object]] = []
    cur_loc: dict[str, object] | None = None
    for ln in lines[hdr_idx + 1:]:
        if not ln.strip() or re.fullmatch(r"[-\s]+", ln):
            continue
        esi = fixed_val_fn(ln, cols, "ESI")
        ifname = fixed_val_fn(ln, cols, "ESInterface")
        rem_val = fixed_val_fn(ln, cols, "RemoteVTEPs")
        rem_vteps = [v for v in re.split(r"[,\s]+", rem_val) if v and v not in {"-", "—"}]
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){9}[0-9a-f]{2}", esi, re.IGNORECASE):
            if cur_loc is not None and not ifname and rem_vteps:
                cur_loc["remote_vteps"].extend(rem_vteps)  # type: ignore[union-attr]
            continue
        cur_loc = None
        if not ifname.casefold().startswith("bond"):
            continue
        cur_loc = {"interface": ifname, "remote_vteps": rem_vteps, "flags": fixed_val_fn(ln, cols, "Flags")}
        records.append(cur_loc)
    req_flags = {"l", "r", "*", "b", "s", "A"}
    for rec in records:
        rec["up"] = bool(rec["remote_vteps"]) and req_flags.issubset(set(str(rec["flags"])))
    return records


def parse_clag_bonds_impl(
    text: str,
    *,
    fixed_cols_fn: Callable[[str, tuple[str, ...]], dict[str, tuple[int, int | None]]],
    fixed_val_fn: Callable[[str, dict[str, tuple[int, int | None]], str], str],
) -> list[dict[str, object]]:
    lines = text.splitlines()
    hdr_idx = next((i for i, ln in enumerate(lines) if "Our Interface" in ln and "Peer Interface" in ln and "CLAG Id" in ln), None)
    if hdr_idx is None:
        return []
    cols = fixed_cols_fn(lines[hdr_idx], ("Our Interface", "Peer Interface", "CLAG Id", "Conflicts", "Proto-Down Reason"))
    if not cols:
        cols = fixed_cols_fn(lines[hdr_idx], ("Our Interface", "Peer Interface", "CLAG Id"))
    if not cols:
        return []
    records: list[dict[str, object]] = []
    invalid = {"", "-", "—", "none", "n/a"}
    for ln in lines[hdr_idx + 1:]:
        if not ln.strip() or re.fullmatch(r"[-\s]+", ln):
            continue
        ifname = fixed_val_fn(ln, cols, "Our Interface")
        if not ifname.casefold().startswith("bond"):
            continue
        peer_if = fixed_val_fn(ln, cols, "Peer Interface")
        clag_id = fixed_val_fn(ln, cols, "CLAG Id")
        records.append({
            "interface": ifname,
            "peer_interface": peer_if,
            "clag_id": clag_id,
            "conflicts": fixed_val_fn(ln, cols, "Conflicts") if "Conflicts" in cols else "",
            "proto_down_reason": fixed_val_fn(ln, cols, "Proto-Down Reason") if "Proto-Down Reason" in cols else "",
            "up": (peer_if.casefold() not in invalid) and (clag_id.casefold() not in invalid),
        })
    return records


def parse_temp_table_details_impl(
    text: str,
    *,
    dash_cols_fn: Callable[[list[str]], tuple[list[str], list[list[str]]]],
) -> list[dict]:
    lines = text.splitlines()
    hdr_idx = next((i for i, raw in enumerate(lines) if "Cur Temp" in raw or ("Name" in raw and "State" in raw)), None)
    if hdr_idx is None:
        return []

    def _cfloat(raw_cell: str) -> float | None:
        s = raw_cell.strip()
        if not s or s.casefold() in {"n/a", "na", "none", "-"}:
            return None
        try:
            return float(s)
        except ValueError:
            return None

    dash_hdrs, dash_rows = dash_cols_fn(lines[hdr_idx:])
    if len(dash_hdrs) >= 2 and dash_rows:
        lh = [h.casefold() for h in dash_hdrs]
        cur_c = next((i for i, h in enumerate(lh) if "cur" in h), 1)
        crit_c = next((i for i, h in enumerate(lh) if "crit" in h), 2 if len(dash_hdrs) > 2 else None)
        max_c = next((i for i, h in enumerate(lh) if "max" in h), 3 if len(dash_hdrs) > 3 else None)
        min_c = next((i for i, h in enumerate(lh) if "min" in h), 4 if len(dash_hdrs) > 4 else None)
        st_c = next((i for i, h in enumerate(lh) if "state" in h), 5 if len(dash_hdrs) > 5 else None)
        d_res: list[dict] = []
        valid_d = True
        for cells in dash_rows:
            if not cells[0]:
                continue
            cur_v = _cfloat(cells[cur_c]) if cur_c < len(cells) else None
            if cur_v is None:
                valid_d = False
                break
            d_res.append({
                "name": cells[0],
                "current": cur_v,
                "critical": _cfloat(cells[crit_c]) if crit_c is not None and crit_c < len(cells) else None,
                "maximum": _cfloat(cells[max_c]) if max_c is not None and max_c < len(cells) else None,
                "minimum": _cfloat(cells[min_c]) if min_c is not None and min_c < len(cells) else None,
                "state": cells[st_c].strip().casefold() if st_c is not None and st_c < len(cells) else "",
            })
        if valid_d:
            return d_res

    res: list[dict] = []
    for ln in lines[hdr_idx + 1:]:
        s = ln.strip()
        if not s or re.match(r"^[-\s]+$", s):
            continue
        parts = re.split(r"\s{2,}", s)
        if len(parts) < 2:
            continue
        cur_v = _cfloat(parts[1])
        if cur_v is None:
            continue
        res.append({
            "name": parts[0].strip(),
            "current": cur_v,
            "critical": _cfloat(parts[2]) if len(parts) > 2 else None,
            "maximum": _cfloat(parts[3]) if len(parts) > 3 else None,
            "minimum": _cfloat(parts[4]) if len(parts) > 4 else None,
            "state": parts[5].strip().casefold() if len(parts) > 5 else "",
        })
    return res


def parse_firmware_versions_impl(text: str) -> tuple[str, str, str]:
    bios = ssd = asic = ""
    a_start = a_end = None
    for ln in text.splitlines():
        a_hdr, p_hdr = re.search(r"\bActual\s+FW\b", ln), re.search(r"\bPart\s+Number\b", ln)
        if a_hdr and p_hdr and a_hdr.start() < p_hdr.start():
            a_start, a_end = a_hdr.start(), p_hdr.start()
            continue
        parts = ln.split()
        if len(parts) < 2:
            continue
        comp = parts[0].upper()
        ver = ln[a_start:a_end].strip() if a_start is not None else parts[1]
        if comp == "BIOS":
            bios = "NA" if ver.casefold() == "not specified" else ver
        elif comp == "SSD":
            ssd = ver
        elif comp == "ASIC" or comp.startswith(("SPECTRUM", "QUANTUM")):
            asic = ver
    return bios, ssd, asic


def parse_nvl_firmware_components_impl(text: str) -> dict[str, object]:
    bmc, fpga, erot_slots, a_span = "", "", [], None
    na_words = {"", "n/a", "na", "not specified", "-"}
    for ln in text.splitlines():
        actual, part = re.search(r"\bActual\s+FW\b", ln), re.search(r"\bPart\s+Number\b", ln)
        if actual and part:
            a_span = (actual.start(), part.start()) if actual.start() < part.start() else None
            continue
        if not ln.strip() or re.fullmatch(r"[-\s]+", ln):
            continue
        if a_span is not None:
            comp_raw, ver_raw = ln[:a_span[0]].strip(), ln[a_span[0]:a_span[1]].strip()
        else:
            parts = ln.split()
            if len(parts) < 2:
                continue
            comp_raw, ver_raw = parts[0].strip(), parts[1].strip()
        cu = comp_raw.upper()
        if cu == "BMC":
            bmc = "" if ver_raw.casefold() in na_words else ver_raw
        elif re.fullmatch(r"FPGA\d*", cu):
            fpga = "" if ver_raw.casefold() in na_words else ver_raw
        elif cu == "EROT" or cu.startswith(("EROT-", "EROT_")):
            erot_slots.append({"name": comp_raw, "actual": ver_raw})
    distinct_erot = list(dict.fromkeys(s["actual"] for s in erot_slots if s["actual"].casefold() not in na_words))
    has_erot_na = any(s["actual"].casefold() in na_words for s in erot_slots)
    erot_diverged = bool(erot_slots and (len(distinct_erot) > 1 or (distinct_erot and has_erot_na)))
    erot_ver = distinct_erot[0] if (len(distinct_erot) == 1 and not has_erot_na) else " / ".join(distinct_erot)
    return {"bmc_version": bmc, "fpga_version": fpga, "erot_version": erot_ver, "erot_slots": erot_slots, "erot_diverged": erot_diverged}


def parse_ib_devices_impl(
    text: str,
    *,
    dash_cols_fn: Callable[[list[str]], tuple[list[str], list[list[str]]]],
    fixed_cols_fn: Callable[[str, tuple[str, ...]], dict[str, tuple[int, int | None]]],
    fixed_val_fn: Callable[[str, dict[str, tuple[int, int | None]], str], str],
) -> list[dict[str, object]]:
    lines = text.splitlines()
    hdr_idx = next((i for i, r in enumerate(lines) if re.search(r"\bDevice\b", r) and re.search(r"\bLID\b", r)), None)
    raw_rows: list[tuple[str, str, str, str, str]] = []
    if hdr_idx is not None:
        dash_hdrs, dash_rows = dash_cols_fn(lines[hdr_idx:])
        lh = [h.casefold() for h in dash_hdrs]
        if "device" in lh and "lid" in lh and dash_rows:
            d_i, t_i, g_i, l_i = lh.index("device"), (lh.index("type") if "type" in lh else -1), (lh.index("guid") if "guid" in lh else -1), lh.index("lid")
            s_i = next((i for i, h in enumerate(lh) if "subnet" in h), -1)
            for c in dash_rows:
                raw_rows.append((c[d_i] if d_i < len(c) else "", c[t_i] if 0 <= t_i < len(c) else "", c[s_i] if 0 <= s_i < len(c) else "", c[g_i] if 0 <= g_i < len(c) else "", c[l_i] if l_i < len(c) else ""))
        else:
            cols = fixed_cols_fn(lines[hdr_idx], ("Device", "Type", "IB Subnet", "GUID", "LID"))
            if cols:
                raw_rows = [(fixed_val_fn(ln, cols, "Device"), fixed_val_fn(ln, cols, "Type"), fixed_val_fn(ln, cols, "IB Subnet"), fixed_val_fn(ln, cols, "GUID"), fixed_val_fn(ln, cols, "LID")) for ln in lines[hdr_idx + 1:] if ln.strip() and not re.fullmatch(r"[-\s]+", ln)]
    if not raw_rows:
        for ln in lines[hdr_idx + 1 if hdr_idx is not None else 0:]:
            s = ln.strip()
            if not s or re.fullmatch(r"[-\s]+", s):
                continue
            if m_full := re.match(r"^(ASIC\d+)\s+(.+?)\s+(\S+)\s+([0-9A-Fa-f:]{11,}|0x[0-9A-Fa-f]+)(?:\s+(\S+))?$", s, re.IGNORECASE):
                raw_rows.append((m_full.group(1), m_full.group(2).strip(), m_full.group(3), m_full.group(4), m_full.group(5) or ""))
            elif m_min := re.match(r"^(ASIC\d+)\s+(\S+)", s, re.IGNORECASE):
                raw_rows.append((m_min.group(1), m_min.group(2), "", "", ""))
    devs: list[tuple[int, dict[str, object]]] = []
    for dev, dtype, subnet, guid, lid_raw in raw_rows:
        m_asic = re.fullmatch(r"ASIC(\d+)", dev.strip(), re.IGNORECASE)
        if not m_asic:
            continue
        lc = lid_raw.strip()
        lv: int | str | None = None
        if lc and lc.casefold() not in {"n/a", "na", "-", "none"}:
            try:
                lv = int(lc, 0)
            except ValueError:
                lv = lc
        devs.append((int(m_asic.group(1)), {"device": f"ASIC{int(m_asic.group(1))}", "type": dtype.strip(), "subnet": subnet.strip(), "guid": guid.strip(), "lid": lv}))
    return [it[1] for it in sorted(devs, key=lambda it: it[0])]


def parse_leakage_sensors_impl(
    text: str | None,
    *,
    dash_cols_fn: Callable[[list[str]], tuple[list[str], list[list[str]]]],
) -> tuple[str, list[dict[str, str]]]:
    if text is None or not text.strip() or re.search(r"^(?:Error|Invalid)\b|is not one of", text.strip(), re.IGNORECASE | re.MULTILINE):
        return "uncollected", []
    if re.search(r"^\s*No\s+Data\s*$", text.strip(), re.IGNORECASE | re.MULTILINE):
        return "na", []
    lines = text.splitlines()
    hdr_idx = next((i for i, r in enumerate(lines) if re.search(r"\bName\b", r) and re.search(r"\bState\b", r)), None)
    if hdr_idx is None:
        return "uncollected", []
    sensors: list[dict[str, str]] = []
    dash_hdrs, dash_rows = dash_cols_fn(lines[hdr_idx:])
    lh = [h.casefold() for h in dash_hdrs]
    if "name" in lh and "state" in lh and dash_rows:
        n_i, s_i = lh.index("name"), lh.index("state")
        sensors = [{"name": c[n_i].strip(), "state": c[s_i].strip().casefold()} for c in dash_rows if n_i < len(c) and s_i < len(c) and c[n_i].strip() and c[s_i].strip()]
    else:
        for raw in lines[hdr_idx + 1:]:
            s = raw.strip()
            if not s or re.fullmatch(r"[-\s]+", s):
                continue
            parts = re.split(r"\s{2,}|\t+", s, maxsplit=1)
            parts = s.split(None, 1) if len(parts) < 2 else parts
            if len(parts) == 2 and parts[0].strip() and parts[1].strip():
                sensors.append({"name": parts[0].strip(), "state": parts[1].strip().casefold()})
    return (("leak" if any(it["state"] != "ok" for it in sensors) else "ok"), sensors) if sensors else ("na", [])


def parse_nmx_status_impl(
    config_text: str | None,
    apps_text: str | None,
    *,
    dash_cols_fn: Callable[[list[str]], tuple[list[str], list[list[str]]]],
) -> dict[str, object]:
    cluster_state: str | None = None
    if config_text is not None and str(config_text).strip():
        if cmd_m := re.search(r"^\s*nv\s+set\s+cluster\s+state\s+(enabled|disabled)\b", config_text, re.IGNORECASE | re.MULTILINE):
            cluster_state = cmd_m.group(1).casefold()
        else:
            in_cl, cl_ind = False, 0
            for raw in config_text.splitlines():
                if not raw.strip() or raw.lstrip().startswith("#"):
                    continue
                if m_cl := re.match(r"^(\s*)cluster\s*:\s*$", raw):
                    in_cl, cl_ind = True, len(m_cl.group(1))
                elif in_cl and len(raw) - len(raw.lstrip(" ")) <= cl_ind:
                    in_cl = False
                elif in_cl and (m_st := re.match(r"^\s*state\s*:\s*(enabled|disabled)\b", raw, re.IGNORECASE)):
                    cluster_state = m_st.group(1).casefold()
                    break
            if cluster_state is None and re.search(r"(?:^\s*-\s*(?:header|set)\s*:|^\s*nv\s+set\s+)", config_text, re.MULTILINE):
                cluster_state = "unset"
    apps_state, app_notes, nmx_c_active, nmx_t_active = None, [], False, False
    if apps_text is not None and str(apps_text).strip() and not re.search(r"^(?:Error|Invalid)\b|is not one of", apps_text.strip(), re.IGNORECASE | re.MULTILINE):
        if re.search(r"^\s*No\s+Data\s*$", apps_text, re.IGNORECASE | re.MULTILINE):
            apps_state = "none"
        else:
            lines = apps_text.splitlines()
            hdr_idx = next((i for i, r in enumerate(lines) if re.search(r"\bName\b", r) and re.search(r"\bStatus\b", r)), None)
            if hdr_idx is not None:
                nmx_rows: list[tuple[str, str, str]] = []
                dash_hdrs, dash_rows = dash_cols_fn(lines[hdr_idx:])
                lh = [h.casefold() for h in dash_hdrs]
                if "name" in lh and "status" in lh and dash_rows:
                    ni, si, ai = lh.index("name"), lh.index("status"), next((i for i, h in enumerate(lh) if "additional" in h or "info" in h), -1)
                    nmx_rows = [(c[ni].strip(), c[si].strip().casefold(), c[ai].strip() if 0 <= ai < len(c) else "") for c in dash_rows if ni < len(c) and si < len(c) and c[ni].strip().casefold().startswith("nmx")]
                else:
                    for raw in lines[hdr_idx + 1:]:
                        parts = raw.strip().split() if raw.strip() and not re.fullmatch(r"[-\s]+", raw.strip()) else []
                        if len(parts) >= 2 and parts[0].casefold().startswith("nmx"):
                            nmx_rows.append((parts[0], parts[1].casefold(), " ".join(parts[2:])))
                app_notes = [f"{n}={st}" + (f" ({ad})" if ad else "") for n, st, ad in nmx_rows]
                nmx_c_active = any(n.casefold() in {"nmx-controller", "nmx_controller", "nmx-c"} and st in {"ok", "running", "active"} and "control_plane_state_unconfigured" not in ad.casefold() for n, st, ad in nmx_rows)
                nmx_t_active = any(n.casefold() in {"nmx-telemetry", "nmx_telemetry", "nmx-t"} and st in {"ok", "running", "active"} for n, st, _ in nmx_rows)
                apps_state = "none" if not nmx_rows else ("running" if all(st in {"ok", "running", "active"} for _, st, _ in nmx_rows) else "degraded")
    ha_display = "nmx-c/nmx-t" if (nmx_c_active and nmx_t_active) else ("nmx-c" if nmx_c_active else ("nmx-t" if nmx_t_active else "-"))
    display = "Yes" if (cluster_state == "enabled" and apps_state == "running") else ("No" if (cluster_state in {"disabled", "unset"} and apps_state == "none") else "-")
    detail = f"cluster.state={cluster_state or 'missing'}; apps={', '.join(app_notes) if app_notes else (apps_state or 'missing')}"
    return {"display": display, "ha": ha_display, "nmx_c": nmx_c_active, "nmx_t": nmx_t_active, "cluster_state": cluster_state or "", "apps_state": apps_state or "", "detail": detail}


def parse_cpld_slots_impl(text: str) -> list[dict[str, object]]:
    slots: list[dict[str, object]] = []
    cols = None
    src_start = None
    for ln in text.splitlines():
        actual, part = re.search(r"\bActual\s+FW\b", ln), re.search(r"\bPart\s+Number\b", ln)
        if actual and part:
            cols = (actual.start(), part.start()) if actual.start() < part.start() else None
            src = re.search(r"\bFW\s+Source\b", ln)
            src_start = src.start() if src and part and src.start() > part.start() else None
            continue
        m = re.match(r"^(CPLD(\d+))\s", ln)
        if cols is None or not m:
            continue
        slots.append({
            "slot": int(m.group(2)),
            "name": m.group(1),
            "actual": ln[cols[0]:cols[1]].strip(),
            "part": ln[cols[1]:src_start].strip() if src_start else ln[cols[1]:].strip(),
            "source": ln[src_start:].strip() if src_start else "",
        })
    return sorted(slots, key=lambda s: int(s["slot"]))  # type: ignore[arg-type]







def _parse_dash_columns(
    lines: list[str] | tuple[str, ...] | str,
) -> tuple[list[str], list[list[str]]]:
    """Slice fixed-width CLI tables delimited by a `---` separator line.

    Returns `(headers, rows)` where each column span starts at character `0` for
    column 0 (or `dash_match.start()` for subsequent columns) and extends up to
    the next column's `dash_match.start()` (with the final column extending to
    end-of-line).  If no multi-column `---` separator follows a header line or
    data rows cut mid-token across column boundaries (synthetic unaligned rows),
    returns `([], [])` so callers can fall back cleanly.
    """
    seq = lines.splitlines() if isinstance(lines, str) else list(lines)
    for idx in range(len(seq) - 1):
        header_line = seq[idx]
        sep_line = seq[idx + 1]
        if not header_line.strip() or re.fullmatch(r"[-\s]+", header_line):
            continue
        if not re.fullmatch(r"\s*-+(?:\s+-+)+\s*", sep_line):
            continue
        dash_matches = list(re.finditer(r"-+", sep_line))
        if len(dash_matches) < 2:
            continue
        spans: list[tuple[int, Optional[int]]] = [
            (
                0 if col_idx == 0 else dash_matches[col_idx].start(),
                dash_matches[col_idx + 1].start() if col_idx + 1 < len(dash_matches) else None,
            )
            for col_idx in range(len(dash_matches))
        ]
        headers = [header_line[start:end].strip() for start, end in spans]
        rows: list[list[str]] = []
        for raw_line in seq[idx + 2:]:
            stripped = raw_line.strip()
            if re.fullmatch(r"={10,}", stripped) or re.match(r"^#\s*Collect complete\b", stripped, re.IGNORECASE):
                break
            if not stripped or re.fullmatch(r"[-\s]+", raw_line):
                continue
            if any(
                0 < start < len(raw_line) and not raw_line[start - 1].isspace()
                for start, _ in spans[1:]
            ):
                return [], []
            rows.append([raw_line[start:end].strip() for start, end in spans])
        return headers, rows
    return [], []


def parse_disk_filesystems(text: str) -> dict[str, int]:
    """解析 ``df -PT``，返回真实文件系统的 {挂载点: 使用率}。

    根文件系统始终保留；其他 tmpfs、proc、sysfs 等内存/虚拟文件系统不属于
    磁盘分区，因此不会进入 Switch Status。loop 设备通常是 snap、镜像或只读
    挂载，也不作为设备磁盘容量展示。
    """
    pseudo_types = {
        "tmpfs", "devtmpfs", "proc", "sysfs", "devpts", "cgroup",
        "cgroup2", "securityfs", "pstore", "debugfs", "tracefs",
        "configfs", "fusectl", "mqueue", "hugetlbfs", "ramfs",
        "efivarfs", "squashfs", "nsfs", "autofs",
    }
    # Cumulus Linux mounts internal system images below /mnt. They are not
    # operator-managed data partitions and only add noise to Disk Use.
    hidden_mountpoints = {"/mnt/cl-etc", "/mnt/cl-system-2"}
    result: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 7 or parts[0].lower() == "filesystem":
            continue
        device = parts[0]
        fs_type = parts[1].lower()
        mountpoint = parts[-1]
        use_match = re.fullmatch(r"(\d+)%", parts[-2])
        if not use_match:
            continue
        if device.startswith("/dev/loop"):
            continue
        if mountpoint in hidden_mountpoints:
            continue
        if mountpoint != "/" and fs_type in pseudo_types:
            continue
        result[mountpoint] = int(use_match.group(1))
    return result


def parse_transceiver_temperatures(
    text: str,
) -> dict[str, tuple[float, Optional[float]]]:
    """解析模块当前温度及high alarm threshold，单位均为摄氏度。

    detail输出为缩进的YAML风格文本。顶层键是模块名（例如 ``sw72``
    或 ``swp1``），模块的 ``temperature`` 块内还有一个同名数值字段。
    一个模块可能服务多个breakout接口，因此这里只保存模块到温度的映射，
    接口展开由 ``transceiver_reading_for_interface`` 处理。
    """
    results: dict[str, tuple[float, Optional[float]]] = {}
    module = ""
    in_temperature = False
    current: Optional[float] = None
    high_threshold: Optional[float] = None

    def save_reading() -> None:
        if module and current is not None:
            results[module.lower()] = (current, high_threshold)

    for line in text.splitlines():
        top = re.match(r"^(\S+):\s*$", line)
        if top:
            save_reading()
            module = top.group(1)
            in_temperature = False
            current = None
            high_threshold = None
            continue
        if not module:
            continue
        if re.match(r"^\s{2}temperature\s*:\s*$", line, re.IGNORECASE):
            in_temperature = True
            continue
        if in_temperature:
            value = re.match(
                r"^\s{4,}temperature\s*:\s*([-+]?\d+(?:\.\d+)?)\s*(?:°?\s*C)?\s*$",
                line,
                re.IGNORECASE,
            )
            if value:
                current = float(value.group(1))
                continue
            high = re.match(
                r"^\s{4,}high-alarm-threshold\s*:\s*([-+]?\d+(?:\.\d+)?)\s*(?:°?\s*C)?\s*$",
                line,
                re.IGNORECASE,
            )
            if high:
                high_threshold = float(high.group(1))
                continue
            elif line.strip() and len(line) - len(line.lstrip()) <= 2:
                save_reading()
                in_temperature = False

    save_reading()
    return results


def parse_inventory(text: str, *, is_nvl: bool = False) -> dict:
    """
    解析 nv show platform inventory，提取 PSU 和 FAN 状态。
    表格格式：
      Component   HW Version  Model  Serial  State  Type
      PSU1        A3          ...    ...     ok     psu
      PSU1/FAN1   ...         ...    ...     ok     fan
      FAN1        ...         ...    ...     ok     fan
    """
    lines = text.splitlines()
    header_index = None
    header_kind = None
    for index, line in enumerate(lines):
        fields = line.split()
        explicit_component_header = False
        try:
            component_index = fields.index("Component")
            state_index = fields.index("State")
            type_index = fields.index("Type")
            explicit_component_header = component_index < state_index < type_index
        except ValueError:
            pass
        unnamed_component_header = (
            fields == ["HW", "Version", "Model", "Serial", "State", "Type"]
            and index + 1 < len(lines)
            and len(lines[index + 1].split()) == 6
            and all(
                re.fullmatch(r"-+", separator)
                for separator in lines[index + 1].split()
            )
        )
        if explicit_component_header or unnamed_component_header:
            header_index = index
            header_kind = "explicit" if explicit_component_header else "unnamed"
            break

    components = []
    component_metadata = []
    if header_index is not None:
        dash_headers, dash_rows = _parse_dash_columns(lines[header_index:])
        used_dash = False
        if len(dash_headers) >= 5 and dash_rows:
            lower_hdrs = [h.casefold() for h in dash_headers]
            model_col = lower_hdrs.index("model") if "model" in lower_hdrs else len(dash_headers) - 4
            serial_col = lower_hdrs.index("serial") if "serial" in lower_hdrs else len(dash_headers) - 3
            state_col = lower_hdrs.index("state") if "state" in lower_hdrs else len(dash_headers) - 2
            type_col = lower_hdrs.index("type") if "type" in lower_hdrs else len(dash_headers) - 1
            if all(cells[state_col] and cells[type_col] for cells in dash_rows):
                used_dash = True
                for cells in dash_rows:
                    name_val = cells[0]
                    state_val = re.sub(r"\s+", " ", cells[state_col]).strip().casefold()
                    type_val = cells[type_col].strip().casefold()
                    if not name_val or type_val not in {"psu", "fan"} or not state_val:
                        continue
                    model_val = (cells[model_col].strip().casefold() if 0 <= model_col < len(cells) else "") or "n/a"
                    serial_val = (cells[serial_col].strip().casefold() if 0 <= serial_col < len(cells) else "") or "n/a"
                    components.append({
                        "name": name_val,
                        "type": type_val,
                        "state": state_val,
                    })
                    component_metadata.append((model_val, serial_val))

        if not used_dash:
            for line in lines[header_index + 1:]:
                if not line.strip() or re.match(r"^[-\s]+$", line):
                    continue
                fields = line.split()
                if len(fields) < 6 or (header_kind == "unnamed" and len(fields) != 6):
                    continue
                type_value = fields[-1].casefold()
                if (
                    header_kind == "explicit"
                    and len(fields) >= 7
                    and fields[-3].casefold() == "not"
                    and fields[-2].casefold() == "ok"
                ):
                    state_value = "not ok"
                    model_value = fields[-5].casefold()
                    serial_value = fields[-4].casefold()
                else:
                    state_value = fields[-2].casefold()
                    model_value = fields[-4].casefold()
                    serial_value = fields[-3].casefold()
                if type_value not in {"psu", "fan"} or not state_value:
                    continue
                components.append({
                    "name": fields[0],
                    "type": type_value,
                    "state": state_value,
                })
                component_metadata.append((model_value, serial_value))

    identified_psu = any(
        component["type"] == "psu" and (model != "n/a" or serial != "n/a")
        for component, (model, serial) in zip(components, component_metadata)
    )
    if identified_psu:
        for component, (model, serial) in zip(components, component_metadata):
            if (
                component["type"] == "psu"
                and component["state"] == "ok"
                and model == "n/a"
                and serial == "n/a"
            ):
                component["state"] = "absent"

    if is_nvl:
        absent_states = {"n/a", "na", "absent", "not present", "not-present", "none", "-", "removed"}
        for kind_name in ("psu", "fan"):
            has_real = any(
                comp["type"] == kind_name and (m != "n/a" or s != "n/a" or comp["state"] == "ok")
                for comp, (m, s) in zip(components, component_metadata)
            )
            if not has_real:
                kept_pairs = [
                    (comp, meta)
                    for comp, meta in zip(components, component_metadata)
                    if not (comp["type"] == kind_name and comp["state"] in absent_states)
                ]
                components = [p[0] for p in kept_pairs]
                component_metadata = [p[1] for p in kept_pairs]

    counts = {"psu_ok": 0, "psu_fail": 0, "fan_ok": 0, "fan_fail": 0}
    for component in components:
        state_group = "ok" if component["state"] == "ok" else "fail"
        counts[f'{component["type"]}_{state_group}'] += 1
    return {"inventory_components": components, **counts}
