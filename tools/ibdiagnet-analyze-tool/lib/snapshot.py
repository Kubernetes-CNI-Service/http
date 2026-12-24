"""Safe access to ibdiagnet snapshots stored in a directory or archive."""

from __future__ import annotations

import csv
import hashlib
from io import StringIO
import os
import re
import shutil
import tarfile
import tempfile
import threading
import zipfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator


ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".tar", ".zip")
MAX_MEMBERS = 20_000
MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024 * 1024
TIMESTAMP_PATTERNS = (
    re.compile(r"(?<!\d)(\d{4}[-_]\d{2}[-_]\d{2}[-_]\d{2}(?:\d{2})?)(?!\d)"),
    re.compile(r"(?<!\d)(\d{4}[-_]\d{4}[-_]\d{4})(?!\d)"),
    re.compile(r"(?<!\d)(\d{8}(?:[-_]\d{2}(?:\d{2})?)?)(?!\d)"),
)

_XDR_SWITCH_MODEL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:Q34\d{2}|QM34\d{2}|QM97\d{2})(?:[A-Za-z0-9_-]*)",
    re.IGNORECASE,
)
_SW_DESC_MODEL_ASIC_RE = re.compile(
    r"MF0;[^:\r\n\"]+:([^/\s,\"]+?)(?:/U(\d+))?(?=[\s,\"']|$)",
    re.IGNORECASE,
)
_MULTIPLANE_ASIC_RE = re.compile(r":[^,\s\"\r\n]*/U([2-9]|\d{2,})(?=[\s,\"']|$)", re.IGNORECASE)
_NET_DUMP_HDR_RE = re.compile(r'^"(.+)",\s*\w+,\s*(0x[0-9a-fA-F]+),\s*LID\s+(\d+)')
_APORT_STANZA_RE = re.compile(r"^APort\s*=\s*\d+(?:\b|\s|$)", re.IGNORECASE)
_APORT_KV_RE = re.compile(
    r"^(?:Plane\s*\d*\s*[:=].*|[A-Za-z_][A-Za-z0-9_.\s/-]*\s*[:=]\s*\S.*)$"
)

_ARCHIVE_SHA_LOCK = threading.Lock()
_ACTIVE_ARCHIVE_SHA256: dict[Path, str] = {}


class DataIncompleteError(ValueError):
    """Raised when an ibdiagnet snapshot is missing required XDR `.aports` or contains corrupt data."""

    def __init__(
        self,
        message: str,
        *,
        raw_archive_sha256: str | None = None,
        reason: str = "",
    ) -> None:
        self.raw_archive_sha256 = raw_archive_sha256
        self.reason = reason
        super().__init__(message)


def compute_archive_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_raw_archive_sha256(path: Path | None) -> str | None:
    if path is None:
        return None
    cand = Path(path).expanduser()
    try:
        resolved = cand.resolve()
    except OSError:
        resolved = cand
    with _ARCHIVE_SHA_LOCK:
        bound = _ACTIVE_ARCHIVE_SHA256.get(resolved)
    if bound:
        return bound
    if resolved.is_file() and is_supported_archive(resolved):
        return compute_archive_sha256(resolved)
    return None


def parse_aports_file(
    aports_path: Path,
    *,
    raw_archive_sha256: str | None = None,
) -> list[dict[str, str]]:
    """Validate and parse `ibdiagnet2.aports`; reject missing, 0-byte, or corrupt files."""
    p = Path(aports_path)
    eff_sha = raw_archive_sha256 or snapshot_raw_archive_sha256(p.parent)
    sha_tag = f" [raw_archive_sha256={eff_sha}]" if eff_sha else ""
    if os.path.lexists(p) and p.is_symlink():
        raise DataIncompleteError(
            f"ibdiagnet2.aports must not be a symlink: {p}{sha_tag}",
            raw_archive_sha256=eff_sha,
            reason="aports_symlink",
        )
    if not p.is_file():
        raise DataIncompleteError(
            f"ibdiagnet2.aports is missing: {p}{sha_tag}",
            raw_archive_sha256=eff_sha,
            reason="aports_missing",
        )
    raw_bytes = p.read_bytes()
    if len(raw_bytes) == 0:
        raise DataIncompleteError(
            f"ibdiagnet2.aports is 0-byte empty: {p}{sha_tag}",
            raw_archive_sha256=eff_sha,
            reason="aports_empty",
        )
    if b"\x00" in raw_bytes:
        raise DataIncompleteError(
            f"ibdiagnet2.aports contains NUL bytes (corrupt): {p}{sha_tag}",
            raw_archive_sha256=eff_sha,
            reason="aports_corrupt_nul",
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DataIncompleteError(
            f"ibdiagnet2.aports is not valid UTF-8 (corrupt): {p}{sha_tag}: {exc}",
            raw_archive_sha256=eff_sha,
            reason="aports_corrupt_utf8",
        ) from exc

    content_lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if not content_lines:
        raise DataIncompleteError(
            f"ibdiagnet2.aports has no valid records: {p}{sha_tag}",
            raw_archive_sha256=eff_sha,
            reason="aports_empty_content",
        )

    # Format 1: START_<SECTION> ... END_<SECTION> CSV blocks
    if any(ln.startswith("START_") for ln in content_lines):
        records: list[dict[str, str]] = []
        idx = 0
        while idx < len(content_lines):
            ln = content_lines[idx]
            if not ln.startswith("START_"):
                raise DataIncompleteError(
                    f"ibdiagnet2.aports has unexpected line outside START/END block: {ln!r}{sha_tag}",
                    raw_archive_sha256=eff_sha,
                    reason="aports_corrupt_section",
                )
            sec_name = ln[len("START_"):].strip()
            end_marker = f"END_{sec_name}"
            idx += 1
            body_lines: list[str] = []
            found_end = False
            while idx < len(content_lines):
                if content_lines[idx] == end_marker:
                    found_end = True
                    idx += 1
                    break
                if content_lines[idx].startswith(("START_", "END_")):
                    raise DataIncompleteError(
                        f"ibdiagnet2.aports has mismatched section marker {content_lines[idx]!r} before {end_marker!r}{sha_tag}",
                        raw_archive_sha256=eff_sha,
                        reason="aports_corrupt_unclosed_section",
                    )
                body_lines.append(content_lines[idx])
                idx += 1
            if not found_end:
                raise DataIncompleteError(
                    f"ibdiagnet2.aports is truncated (missing {end_marker}){sha_tag}",
                    raw_archive_sha256=eff_sha,
                    reason="aports_corrupt_truncated",
                )
            if sec_name.upper() == "APORTS" or not records:
                if len(body_lines) < 2:
                    raise DataIncompleteError(
                        f"ibdiagnet2.aports section {sec_name} has no data rows{sha_tag}",
                        raw_archive_sha256=eff_sha,
                        reason="aports_empty_section",
                    )
                try:
                    reader = csv.reader(StringIO("\n".join(body_lines)), strict=True)
                    rows = list(reader)
                except csv.Error as exc:
                    raise DataIncompleteError(
                        f"ibdiagnet2.aports CSV parse error in {sec_name}: {exc}{sha_tag}",
                        raw_archive_sha256=eff_sha,
                        reason="aports_corrupt_csv",
                    ) from exc
                headers = [h.strip() for h in rows[0] if h.strip()]
                if not headers or len(headers) != len(rows[0]):
                    raise DataIncompleteError(
                        f"ibdiagnet2.aports invalid header in {sec_name}{sha_tag}",
                        raw_archive_sha256=eff_sha,
                        reason="aports_corrupt_header",
                    )
                for r_cells in rows[1:]:
                    if len(r_cells) != len(headers):
                        raise DataIncompleteError(
                            f"ibdiagnet2.aports column count mismatch in {sec_name}{sha_tag}",
                            raw_archive_sha256=eff_sha,
                            reason="aports_corrupt_row",
                        )
                    records.append({headers[i]: r_cells[i].strip() for i in range(len(headers))})
        if not records:
            raise DataIncompleteError(
                f"ibdiagnet2.aports yielded 0 APort records{sha_tag}",
                raw_archive_sha256=eff_sha,
                reason="aports_zero_records",
            )
        return records

    # Format 2: `APort=<N> ...` stanza format
    stanzas: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for ln in content_lines:
        if _APORT_STANZA_RE.match(ln):
            if current is not None:
                stanzas.append(current)
            current = {"header": ln}
            for kv in re.finditer(r"([A-Za-z_][A-Za-z0-9_-]*)=([^\s]+)", ln):
                current[kv.group(1)] = kv.group(2)
        elif current is not None and _APORT_KV_RE.match(ln):
            sep = "=" if "=" in ln else ":"
            k, v = ln.split(sep, 1)
            current[k.strip()] = v.strip()
        else:
            raise DataIncompleteError(
                f"ibdiagnet2.aports contains corrupt/unrecognized line: {ln!r}{sha_tag}",
                raw_archive_sha256=eff_sha,
                reason="aports_corrupt_stanza",
            )
    if current is not None:
        stanzas.append(current)
    if not stanzas:
        raise DataIncompleteError(
            f"ibdiagnet2.aports contains no valid APort stanzas{sha_tag}",
            raw_archive_sha256=eff_sha,
            reason="aports_zero_stanzas",
        )
    return stanzas


def _model_is_xdr_switch(model_text: str) -> bool:
    cleaned = str(model_text or "").strip()
    if not cleaned:
        return False
    return _XDR_SWITCH_MODEL_RE.search(cleaned) is not None


def detect_xdr_or_multiplane(
    ibdiagnet_dir: Path,
    *,
    switch_models: Iterable[str] = (),
) -> tuple[bool, bool, str]:
    """Return `(is_xdr_or_multiplane, has_multiplane_rows, reason)` from ibdiagnet dump files."""
    ibdir = Path(ibdiagnet_dir)
    reasons: list[str] = []
    has_multiplane_rows = False
    has_ibdiagnet_dump_rows = False

    db_csv = ibdir / "ibdiagnet2.db_csv"
    if db_csv.is_file():
        try:
            db_text = db_csv.read_text(encoding="utf-8", errors="replace")
        except OSError:
            db_text = ""
        if db_text.strip():
            has_ibdiagnet_dump_rows = True
            for m_sw in _SW_DESC_MODEL_ASIC_RE.finditer(db_text):
                model_tok, plane_tok = m_sw.group(1), m_sw.group(2)
                if _model_is_xdr_switch(model_tok) and f"switch_model:{model_tok}" not in reasons:
                    reasons.append(f"switch_model:{model_tok}")
                if plane_tok and plane_tok.isdigit() and int(plane_tok) >= 2:
                    has_multiplane_rows = True
                    if f"plane_asic:U{plane_tok}" not in reasons:
                        reasons.append(f"plane_asic:U{plane_tok}")
            mp_m = _MULTIPLANE_ASIC_RE.search(db_text)
            if mp_m:
                has_multiplane_rows = True
                tag = f"plane_asic:U{mp_m.group(1)}"
                if tag not in reasons:
                    reasons.append(tag)
            if "START_APORTS" in db_text or "ERRORS_APORT_SYMMETRY_CHECK" in db_text:
                reasons.append("db_csv_aport_section")

    net_dump = ibdir / "ibdiagnet2.net_dump"
    if net_dump.is_file():
        try:
            nd_lines = net_dump.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            nd_lines = []
        cur_host = ""
        cur_guid = ""
        cur_plane = 0
        port_planes: dict[tuple[str, str], set[str]] = {}
        for ln in nd_lines:
            hdr_m = _NET_DUMP_HDR_RE.match(ln)
            if hdr_m:
                has_ibdiagnet_dump_rows = True
                full_name, cur_guid = hdr_m.group(1), hdr_m.group(2).lower()
                name_part = full_name[4:] if full_name.startswith("MF0;") else full_name
                if ":" in name_part:
                    cur_host, model_asic = name_part.split(":", 1)
                    if "/" in model_asic:
                        model_tok, asic_tok = model_asic.rsplit("/", 1)
                    else:
                        model_tok, asic_tok = model_asic, ""
                    if _model_is_xdr_switch(model_tok) and f"switch_model:{model_tok}" not in reasons:
                        reasons.append(f"switch_model:{model_tok}")
                    if asic_tok.upper().startswith("U") and asic_tok[1:].isdigit():
                        cur_plane = int(asic_tok[1:])
                        if cur_plane >= 2:
                            has_multiplane_rows = True
                            if f"plane_asic:U{cur_plane}" not in reasons:
                                reasons.append(f"plane_asic:U{cur_plane}")
                    else:
                        cur_plane = 0
                else:
                    cur_host = name_part
                    cur_plane = 0
                continue
            stripped = ln.strip()
            if not stripped or stripped.startswith("#") or not cur_host:
                continue
            parts = [p.strip() for p in ln.split(":")]
            if len(parts) >= 13 and parts[0] != "#":
                phys_p = parts[0]
                if phys_p and not phys_p.upper().startswith("FNMA"):
                    plane_id = f"U{cur_plane}" if cur_plane > 0 else cur_guid
                    if plane_id:
                        bucket = port_planes.setdefault((cur_host.casefold(), phys_p.casefold()), set())
                        bucket.add(plane_id)
                        if len(bucket) > 1:
                            has_multiplane_rows = True
                            if "multiplane_logical_port" not in reasons:
                                reasons.append("multiplane_logical_port")
                rem_desc = ":".join(parts[12:]).strip().strip('"')
                mp_rem = _MULTIPLANE_ASIC_RE.search(rem_desc)
                if mp_rem:
                    has_multiplane_rows = True
                    tag = f"plane_asic:U{mp_rem.group(1)}"
                    if tag not in reasons:
                        reasons.append(tag)

    ext_path = ibdir / "ibdiagnet2.net_dump_ext"
    if ext_path.is_file():
        try:
            ext_text = ext_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            ext_text = ""
        for m_sw in _SW_DESC_MODEL_ASIC_RE.finditer(ext_text):
            has_ibdiagnet_dump_rows = True
            model_tok, plane_tok = m_sw.group(1), m_sw.group(2)
            if _model_is_xdr_switch(model_tok) and f"switch_model:{model_tok}" not in reasons:
                reasons.append(f"switch_model:{model_tok}")
            if plane_tok and plane_tok.isdigit() and int(plane_tok) >= 2:
                has_multiplane_rows = True
                if f"plane_asic:U{plane_tok}" not in reasons:
                    reasons.append(f"plane_asic:U{plane_tok}")

    if has_ibdiagnet_dump_rows:
        for sm in switch_models:
            if _model_is_xdr_switch(sm) and f"planned_model:{sm}" not in reasons:
                reasons.append(f"planned_model:{sm}")

    return bool(reasons), has_multiplane_rows, ",".join(reasons)


def verify_xdr_aports_integrity(
    ibdiagnet_dir: Path,
    *,
    raw_archive_sha256: str | None = None,
    switch_models: Iterable[str] = (),
    require_on_directory: bool = False,
) -> dict[str, Any]:
    """Enforce `R25-20` `.aports` completeness guard on XDR/multi-plane snapshots."""
    ibdir = Path(ibdiagnet_dir)
    eff_sha = raw_archive_sha256 if raw_archive_sha256 is not None else snapshot_raw_archive_sha256(ibdir)
    aports_path = ibdir / "ibdiagnet2.aports"
    aports_present = os.path.lexists(aports_path)
    aport_records: list[dict[str, str]] = []
    if aports_present:
        aport_records = parse_aports_file(aports_path, raw_archive_sha256=eff_sha)

    is_xdr_mp, has_mp_rows, reason = detect_xdr_or_multiplane(
        ibdir, switch_models=switch_models
    )
    if is_xdr_mp and not aports_present:
        if eff_sha is not None or has_mp_rows or require_on_directory:
            sha_tag = f" [raw_archive_sha256={eff_sha}]" if eff_sha else ""
            raise DataIncompleteError(
                f"XDR/multi-plane ibdiagnet snapshot ({reason}) is missing required ibdiagnet2.aports{sha_tag}",
                raw_archive_sha256=eff_sha,
                reason=reason or "aports_missing",
            )

    return {
        "raw_archive_sha256": eff_sha,
        "is_xdr_or_multiplane": is_xdr_mp,
        "has_multiplane_rows": has_mp_rows,
        "aports_valid": aports_present and bool(aport_records),
        "aport_record_count": len(aport_records),
        "reason": reason,
    }


def is_supported_archive(path: Path) -> bool:
    name = path.name.casefold()
    return any(name.endswith(suffix) for suffix in ARCHIVE_SUFFIXES)


def archive_stem(path: Path) -> str:
    name = path.name
    lower = name.casefold()
    for suffix in sorted(ARCHIVE_SUFFIXES, key=len, reverse=True):
        if lower.endswith(suffix):
            return name[: -len(suffix)]
    return path.stem


def timestamp_first_stem(stem: str) -> str:
    """Move a timestamp embedded in an input stem to the filename front."""
    for pattern in TIMESTAMP_PATTERNS:
        match = pattern.search(stem)
        if match is None:
            continue
        timestamp = match.group(1)
        label = f"{stem[:match.start()]}-{stem[match.end():]}"
        label = re.sub(r"[\s._-]+", "-", label).strip("-")
        return f"{timestamp}-{label}" if label else timestamp
    return stem


def default_report_path(snapshot: Path) -> Path:
    """Choose a topology-report path without overwriting the input."""
    if snapshot.is_dir():
        input_stem = snapshot.name
    else:
        input_stem = archive_stem(snapshot)
    report_stem = timestamp_first_stem(input_stem)
    return snapshot.parent / f"{report_stem}-topology-validation.xlsx"


def _safe_member_name(raw_name: str) -> Path:
    normalized = raw_name.replace("\\", "/")
    pure = PurePosixPath(normalized)
    if pure.is_absolute() or ".." in pure.parts:
        raise ValueError(f"unsafe archive member path: {raw_name!r}")
    parts = [part for part in pure.parts if part not in ("", ".")]
    if not parts:
        return Path()
    return Path(*parts)


def _validate_archive_totals(count: int, total_size: int) -> None:
    if count > MAX_MEMBERS:
        raise ValueError(f"archive contains too many entries: {count} > {MAX_MEMBERS}")
    if total_size > MAX_UNCOMPRESSED_BYTES:
        gib = total_size / (1024 ** 3)
        raise ValueError(f"archive expands to {gib:.1f} GiB; safety limit is 20 GiB")


def _extract_tar(path: Path, destination: Path) -> None:
    with tarfile.open(path, mode="r:*") as archive:
        members = archive.getmembers()
        _validate_archive_totals(len(members), sum(max(0, member.size) for member in members))
        for member in members:
            relative = _safe_member_name(member.name)
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ValueError(f"unsupported archive member type: {member.name!r}")
            target = destination / relative
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"could not read archive member: {member.name!r}")
            with source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)


def _extract_zip(path: Path, destination: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        _validate_archive_totals(len(members), sum(max(0, member.file_size) for member in members))
        for member in members:
            relative = _safe_member_name(member.filename)
            mode = member.external_attr >> 16
            if os.path.islink(destination / relative) or (mode & 0o170000) == 0o120000:
                raise ValueError(f"symbolic links are not allowed in archives: {member.filename!r}")
            target = destination / relative
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)


def _find_ibdiagnet_dir(root: Path) -> Path:
    matches = sorted(path.parent for path in root.rglob("ibdiagnet2.net_dump"))
    if not matches:
        raise ValueError("archive does not contain ibdiagnet2.net_dump")
    unique = list(dict.fromkeys(path.resolve() for path in matches))
    if len(unique) != 1:
        formatted = ", ".join(str(path.relative_to(root.resolve())) for path in unique)
        raise ValueError(f"archive contains multiple ibdiagnet snapshots: {formatted}")
    return unique[0]


@contextmanager
def open_snapshot(snapshot: Path) -> Iterator[Path]:
    """Yield an ibdiagnet directory, extracting an archive temporarily if needed."""
    snapshot = snapshot.expanduser().resolve()
    if snapshot.is_dir():
        if not (snapshot / "ibdiagnet2.net_dump").is_file():
            raise ValueError(f"ibdiagnet2.net_dump not found in directory: {snapshot}")
        verify_xdr_aports_integrity(snapshot, raw_archive_sha256=None)
        yield snapshot
        return
    if not snapshot.is_file():
        raise ValueError(f"ibdiagnet input not found: {snapshot}")
    if not is_supported_archive(snapshot):
        raise ValueError(
            f"unsupported ibdiagnet archive: {snapshot.name}; "
            "supported suffixes: .tgz, .tar.gz, .tar, .zip"
        )
    raw_sha = compute_archive_sha256(snapshot)
    with tempfile.TemporaryDirectory(prefix="ibdiagnet-analyze-") as temp:
        root = Path(temp)
        if zipfile.is_zipfile(snapshot):
            _extract_zip(snapshot, root)
        elif tarfile.is_tarfile(snapshot):
            _extract_tar(snapshot, root)
        else:
            raise ValueError(f"invalid or unreadable archive: {snapshot}")
        ibdir = _find_ibdiagnet_dir(root)
        resolved_ibdir = ibdir.resolve()
        with _ARCHIVE_SHA_LOCK:
            _ACTIVE_ARCHIVE_SHA256[resolved_ibdir] = raw_sha
        try:
            verify_xdr_aports_integrity(ibdir, raw_archive_sha256=raw_sha)
            yield ibdir
        finally:
            with _ARCHIVE_SHA_LOCK:
                _ACTIVE_ARCHIVE_SHA256.pop(resolved_ibdir, None)
