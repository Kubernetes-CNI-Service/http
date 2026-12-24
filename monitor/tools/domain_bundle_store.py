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
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
import gzip
import hashlib
import html as html_mod
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import zlib

from monitor.tools.health_classifier import DISPOSITION_VALUES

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

BUNDLE_MODEL_VERSION = "v3.1.25-1"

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
    r'<script\s+type="application/octet-stream"\s+id="bundle-([a-z0-9_]+)"\s+'
    r'data-encoding="mdb1-deflate-raw-base64"\s+data-content-sha256="([0-9a-f]{64})">'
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


def _validate_pure_bundle_tree(node: object, path: str = "$") -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            if not isinstance(k, str):
                raise DomainBundleError(f"non-string key at {path}: {k!r}")
            if k in FORBIDDEN_BUNDLE_KEYS:
                raise DomainBundleError(
                    f"self-referential or archive-digest field {k!r} is forbidden inside MonitorDomainBundle ({path}.{k})"
                )
            _validate_pure_bundle_tree(v, f"{path}.{k}")
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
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


def _atomic_write_same_dir(target: Path, payload: bytes, *, mode: int = 0o644) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_str)
    try:
        os.fchmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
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


def _open_shared_publish_lock(lock_path: Path) -> int:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o660)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DomainBundleError(f"publish lock is not a regular file: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except Exception:
        os.close(fd)
        raise


import stat  # noqa: E402


def _release_shared_publish_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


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
        if dom in ("eth_val", "ib_val"):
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
        f'<script type="application/octet-stream" id="bundle-{domain}" '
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
            if dom in ("eth_val", "ib_val"):
                entry["loose"] = int(art.extra_fields.get("loose", 0))  # type: ignore[arg-type]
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
        os.write(s_fd, summary_bytes)
        os.fsync(s_fd)
        os.close(s_fd)
        s_fd = -1

        os.fchmod(h_fd, 0o644)
        os.write(h_fd, html_bytes)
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


def publish_domain_updates_locked(
    *,
    http_root: Path,
    project_dir: Path,
    bound_identity: ActiveIdentity,
    ui_version: str | None = None,
    owned_sources: Mapping[str, Mapping[str, object]] | None = None,
    owned_state_inputs: Mapping[str, Mapping[str, object]] | None = None,
    initial_bundles: Mapping[str, StagedDomainArtifact] | None = None,
    recompute_mixed_domains_fn: Callable[[set[str], dict[str, int]], dict[str, StagedDomainArtifact]] | None = None,
    config_warnings: list[dict[str, str]] | None = None,
    html_renderer: Callable[[Mapping[str, object], Mapping[str, str]], str] | None = None,
    _after_summary_replace_hook: Callable[[], None] | None = None,
    _fault_hook: Callable[[], None] | None = None,
) -> PublishOutcome:
    """Publish pure-data domain bundles under shared `.summary-publish.lock` with identity & convergence guards."""
    if _after_summary_replace_hook is None and _fault_hook is not None:
        _after_summary_replace_hook = _fault_hook
    monitor_dir = Path(http_root) / "monitor"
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
        prepared = _stage_and_verify_outside_lock(project_dir, candidate_bundles)

        # Step B: Acquire shared root exclusive lock
        lock_fd = _open_shared_publish_lock(lock_path)
        try:
            # 1) Active Identity Guard FIRST (Codex R25 §3.1): stale task writes ZERO bytes to shared layer!
            active_id = read_active_identity(monitor_dir / "status" / "active-identity.json")
            if active_id is None or active_id != bound_identity:
                _cleanup_private_staging(prepared)
                return PublishOutcome(
                    outcome="discarded_inactive_identity",
                    active_identity=active_id,
                )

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

            if attempt == 0:
                if pending_sources and not accepted_sources and not accepted_inputs:
                    _cleanup_private_staging(prepared)
                    return PublishOutcome(
                        outcome="rejected_all_stale_sources",
                        rejected=rejected_sources,
                        active_identity=active_id,
                    )
                if not pending_sources and not accepted_inputs and not prepared:
                    return PublishOutcome(
                        outcome="noop_empty_update",
                        summary=current,
                        active_identity=active_id,
                    )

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
                return PublishOutcome(
                    outcome="already_converged_by_peer",
                    summary=current,
                    accepted=cumulative_accepted,
                    active_identity=active_id,
                    bundle_generation_id=str(current.get("bundle_generation_id") or ""),
                )

            if stale_mixed_domains and recompute_mixed_domains_fn is not None and attempt < MAX_CONVERGENCE_RETRIES:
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
                return PublishOutcome(
                    outcome="published",
                    summary=committed_summary,
                    accepted=cumulative_accepted,
                    rejected=rejected_sources if attempt == 0 else {},
                    active_identity=active_id,
                    bundle_generation_id=gen_id,
                )
        finally:
            _release_shared_publish_lock(lock_fd)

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
