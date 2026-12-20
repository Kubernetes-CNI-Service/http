#!/usr/bin/env python3
"""REQ-16 R16-9: record the public keys actually published for a release.

This is the first report at this governed path (schema 3), not a migration of
the unrelated project-root, ad-hoc schema-2 file.  Other artifacts elsewhere
in the repository do use schema versions 1 and 2.  The parent
release and this report are two distinct file publications and cannot be
committed atomically as a pair.  An absent/stale report after a parent commit
must therefore fail inspection; a full load rerun under its deployment lock
reconstructs it before services may start.

The report proves only local published public-key identity.  It does not read
private keys, prove private-key possession, or prove installation on a device.

A Native management server may publish no laptop key (R-035/P053, v3.1.6
WP-NS2).  Under the caller's laptop_key_optional policy, a project laptop.pub
that is missing or 0 bytes with no published laptop link yields exactly the
management record; every other state still needs the two ordered records.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import sys
from typing import Any

try:
    from tools.project_contract import ActiveProjectPointerError, active_project_dir
    from tools.ssh_key_preparation import PUBLIC_KEY_LIMIT, public_key_identity_bytes
except ModuleNotFoundError as exc:
    if exc.name != "tools":
        raise
    # Direct execution as `python3 tools/generation_report.py` places tools/
    # rather than the repository root on sys.path.
    from project_contract import ActiveProjectPointerError, active_project_dir
    from ssh_key_preparation import PUBLIC_KEY_LIMIT, public_key_identity_bytes


RECORD_TYPE = "http-v3-public-key-generation-report"
REPORT_NAME = "generation-report.json"
PARENT_NAME = "current-release.json"
REPORT_LIMIT = 64 * 1024
PARENT_LIMIT = 16 * 1024 * 1024
ROLES = (("laptop", "laptop.pub"), ("management", "mgmt-server.pub"))
PARENT_BASIS = (
    "project", "deployment_scope", "switch_scope", "dhcp_status", "inputs",
    "input_sources", "components", "inventory",
)
REPORT_FIELDS = frozenset((
    "schema_version", "record_type", "project", "release_id",
    "generated_at", "public_keys",
))
KEY_FIELDS = frozenset(("role", "name", "algorithm", "fingerprint"))
# Mirror the bounded public-line parser's accepted SSH type vocabulary.  A
# previously published report must be semantically valid before replacement.
_PUBLIC_ALGORITHMS = frozenset((
    "ssh-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
))
_RELEASE_RE = re.compile(r"[0-9a-f]{20}\Z")
_FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class GenerationReportError(ValueError):
    """A report or one of its bounded publication inputs failed closed."""


@dataclass(frozen=True)
class PreparedGenerationReport:
    destination: Path
    temporary: Path
    directory_identity: tuple[int, int]
    temporary_identity: tuple[int, ...]
    old_identity: tuple[int, ...] | None
    old_payload_sha256: str | None
    payload_sha256: str
    laptop_key_optional: bool = False


def _identity(metadata: os.stat_result) -> tuple[int, int]:
    return metadata.st_dev, metadata.st_ino


def _stable_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


def _report_preimage_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """A prepared overwrite must not adopt a same-inode write or metadata ABA."""
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink,
            metadata.st_uid, metadata.st_gid, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


def _project_owner_refusal(uid: int, project: Path | None) -> tuple[int, int] | None:
    """None when ``uid`` may own a governed directory, else the (uid, gid) that should.

    The euid always may, as before.  On the project side (``project`` given) a native root load also
    accepts the project's operator, the directory owner it acts for (I-006 v3.1.2 WP-5;
    tools/operator_identity.py).  The operator is looked up only then: a non-root run, and the Docker
    supervisor (Docker frozen; its project owner may be missing from the container's passwd), compare
    with the euid exactly as before.  Only the uid is compared; the gid only completes the fix the refusal
    names (review c-7): the egid beside the euid, the operator's passwd primary group pw_gid beside the
    operator (O9).
    """
    euid = os.geteuid()
    if uid == euid:
        return None
    if project is None or euid != 0 or os.environ.get("HTTP_ZTP_RUNTIME_BACKEND") == "supervisor":
        return euid, os.getegid()
    try:
        from tools import operator_identity
    except ModuleNotFoundError as exc:
        if exc.name != "tools":
            raise
        import operator_identity
    resolution = operator_identity.resolve_operator(project)
    if resolution.refusal is not None:
        raise GenerationReportError(resolution.refusal)
    operator = resolution.operator
    return None if uid == operator.uid else (operator.uid, operator.gid)


def _require_directory(path: Path, *, project: Path | None = None) -> tuple[int, int]:
    try:
        named = os.lstat(path)
    except OSError as exc:
        raise GenerationReportError(f"directory unavailable: {path}") from exc
    if not stat.S_ISDIR(named.st_mode):
        raise GenerationReportError(f"owned no-follow directory required: {path}")
    expected = _project_owner_refusal(named.st_uid, project)
    if expected is not None:
        # 问题文档 I-006 方案第 7 条第 3 点: name the path, the actual and expected uid:gid and the fix, in
        # 11-load _owner_fix's form (review c-7).
        owner = f"{expected[0]}:{expected[1]}"
        raise GenerationReportError(
            f"owned no-follow directory required: {path} (uid:gid {named.st_uid}:{named.st_gid}, "
            f"expected {owner}; fix: sudo chown {owner} {shlex.quote(os.fspath(path))})"
        )
    return _identity(named)


def _read_regular(
    path: Path, limit: int, *, missing_ok: bool = False,
    directory_fd: int | None = None,
) -> bytes | None:
    try:
        named = (os.lstat(path) if directory_fd is None else os.stat(
            path.name, dir_fd=directory_fd, follow_symlinks=False,
        ))
    except FileNotFoundError:
        if missing_ok:
            return None
        raise GenerationReportError(f"required record missing: {path}") from None
    except OSError as exc:
        raise GenerationReportError(f"cannot inspect record: {path}") from exc
    if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1 or named.st_size > limit:
        raise GenerationReportError(f"unsafe regular record: {path}")
    descriptor = -1
    try:
        descriptor = os.open(
            path if directory_fd is None else path.name,
            os.O_RDONLY | _NOFOLLOW | _CLOEXEC | os.O_NONBLOCK,
            **({} if directory_fd is None else {"dir_fd": directory_fd}),
        )
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or _stable_identity(before) != _stable_identity(named)):
            raise GenerationReportError(f"record rebound before read: {path}")
        payload = bytearray()
        while len(payload) <= limit:
            part = os.read(descriptor, min(64 * 1024, limit + 1 - len(payload)))
            if not part:
                break
            payload.extend(part)
        if len(payload) > limit:
            raise GenerationReportError(f"record exceeds bound: {path}")
        after = os.fstat(descriptor)
        rebound = (os.lstat(path) if directory_fd is None else os.stat(
            path.name, dir_fd=directory_fd, follow_symlinks=False,
        ))
        if (_stable_identity(before) != _stable_identity(after)
                or _stable_identity(before) != _stable_identity(rebound)):
            raise GenerationReportError(f"record changed during read: {path}")
        return bytes(payload)
    except OSError as exc:
        raise GenerationReportError(f"cannot safely read record: {path}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise GenerationReportError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _decode_record(payload: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_fields)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise GenerationReportError(f"invalid {label} JSON") from exc
    if not isinstance(value, dict):
        raise GenerationReportError(f"{label} must be an object")
    return value


def _project_name(project: Path) -> str:
    name = project.name
    if not name or name in (".", "..") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise GenerationReportError("project must have a safe basename")
    _require_directory(project, project=project)
    return name



def release_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Reuse the existing full nine-field governance identity."""
    return _report_preimage_identity(metadata)


def decode_release_record(payload: bytes, label: str) -> dict[str, Any]:
    """Decode a bounded payload already read from held authority."""
    return _decode_record(payload, label)


def validate_parent_release_basis(parent: dict[str, Any], project_name: str) -> None:
    """Validate the exact schema-1/2 canonical basis without report policy."""
    schema = parent.get("schema_version")
    if type(schema) is not int or schema not in {1, 2}:
        raise GenerationReportError("unsupported parent release schema")
    if parent.get("validation") != "passed" or parent.get("project") != project_name:
        raise GenerationReportError("parent release is not validated for this project")
    release_id = parent.get("release_id")
    if not isinstance(release_id, str) or not _RELEASE_RE.fullmatch(release_id):
        raise GenerationReportError("invalid parent release ID")
    if schema == 1 and ("dhcp_status" in parent or any(
            key in parent for key in ("generated_inputs", "imported_configs"))):
        raise GenerationReportError("legacy parent cannot claim new release fields")
    if schema == 2 and parent.get("dhcp_status") not in {"enabled", "disabled"}:
        raise GenerationReportError("invalid parent DHCP status")
    try:
        basis_keys = tuple(key for key in PARENT_BASIS
                           if key != "dhcp_status" or schema == 2)
        basis_keys += tuple(key for key in ("generated_inputs", "imported_configs")
                            if key in parent)
        basis = {key: parent[key] for key in basis_keys}
        expected = hashlib.sha256(json.dumps(
            basis, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()[:20]
    except (KeyError, TypeError, ValueError) as exc:
        raise GenerationReportError("incomplete parent release basis") from exc
    if release_id != expected:
        raise GenerationReportError("parent release digest mismatch")


def _validate_parent(project: Path, parent: dict[str, Any]) -> None:
    if type(parent.get("schema_version")) is not int or parent["schema_version"] != 2:
        raise GenerationReportError("parent release must be schema 2")
    validate_parent_release_basis(parent, _project_name(project))
    generated_at = parent.get("generated_at")
    if not isinstance(generated_at, str):
        raise GenerationReportError("parent timestamp missing")
    try:
        timestamp = datetime.fromisoformat(generated_at)
    except ValueError as exc:
        raise GenerationReportError("parent timestamp invalid") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise GenerationReportError("parent timestamp must include timezone")


def _public_key(project: Path, published: Path, name: str) -> tuple[str, str]:
    leaf = project / name
    link = published / name
    try:
        link_before = os.lstat(link)
        target = os.readlink(link)
        leaf_before = os.lstat(leaf)
    except OSError as exc:
        raise GenerationReportError(f"published key missing or unreadable: {name}") from exc
    if not stat.S_ISLNK(link_before.st_mode):
        raise GenerationReportError(f"published key is not a link: {name}")
    # R-016 §3.2: a published key links through DAY0-Prepare/activate-project, which selects this project.
    try:
        selected = active_project_dir(project.parent.parent)
    except ActiveProjectPointerError as exc:
        raise GenerationReportError(f"active project pointer is invalid: {exc}") from exc
    if selected is None:
        # Review 3 A3: name the cause; existing callers match the original text, so it follows.
        raise GenerationReportError(
            f"no active project (DAY0-Prepare/activate-project is missing); "
            f"published key targets another project or role: {name}")
    target_path = Path(os.path.normpath(os.path.join(published, target)))
    if (target_path != project.parent.absolute() / "activate-project" / name
            or selected != Path(os.path.realpath(project))):
        raise GenerationReportError(f"published key targets another project or role: {name}")
    if (not stat.S_ISREG(leaf_before.st_mode) or leaf_before.st_nlink != 1
            or leaf_before.st_size <= 0 or leaf_before.st_size > PUBLIC_KEY_LIMIT):
        raise GenerationReportError(f"unsafe project public key: {name}")
    descriptor = -1
    try:
        descriptor = os.open(leaf, os.O_RDONLY | _NOFOLLOW | _CLOEXEC | os.O_NONBLOCK)
        held = os.fstat(descriptor)
        if (_stable_identity(held) != _stable_identity(leaf_before)
                or not stat.S_ISREG(held.st_mode) or held.st_nlink != 1):
            raise GenerationReportError(f"project public key rebound: {name}")
        payload = bytearray()
        while len(payload) <= PUBLIC_KEY_LIMIT:
            part = os.read(descriptor, min(64 * 1024, PUBLIC_KEY_LIMIT + 1 - len(payload)))
            if not part:
                break
            payload.extend(part)
        if len(payload) > PUBLIC_KEY_LIMIT:
            raise GenerationReportError(f"project public key too large: {name}")
        after = os.fstat(descriptor)
        leaf_after = os.lstat(leaf)
        link_after = os.lstat(link)
        if (_stable_identity(held) != _stable_identity(after)
                or _stable_identity(held) != _stable_identity(leaf_after)
                or _stable_identity(link_before) != _stable_identity(link_after)
                or os.readlink(link) != target):
            raise GenerationReportError(f"published public key changed: {name}")
        algorithm, blob = public_key_identity_bytes(bytes(payload))
    except OSError as exc:
        raise GenerationReportError(f"cannot safely read published public key: {name}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")
    return algorithm.decode("ascii"), "SHA256:" + fingerprint


def build_report(
    project: Path, parent: dict[str, Any], *, published_dir: Path,
    laptop_key_optional: bool = False,
) -> dict[str, Any]:
    """Build a report from validated parent and actual same-project published links."""
    project, published = Path(project), Path(published_dir)
    _validate_parent(project, parent)
    _require_directory(published)
    roles = ROLES
    if laptop_key_optional and not os.path.lexists(published / ROLES[0][1]):
        try:
            laptop = os.lstat(project / ROLES[0][1])
        except FileNotFoundError:
            laptop = None
        if laptop is None or (stat.S_ISREG(laptop.st_mode) and laptop.st_size == 0):
            roles = ROLES[1:]
    keys = []
    seen: set[tuple[str, str]] = set()
    for role, name in roles:
        algorithm, fingerprint = _public_key(project, published, name)
        identity = algorithm, fingerprint
        if identity in seen:
            raise GenerationReportError("laptop and management published the same public key")
        seen.add(identity)
        keys.append({
            "role": role, "name": name, "algorithm": algorithm,
            "fingerprint": fingerprint,
        })
    return {
        "schema_version": 3, "record_type": RECORD_TYPE,
        "project": project.name, "release_id": parent["release_id"],
        "generated_at": parent["generated_at"], "public_keys": keys,
    }


def _validate_report_shape(
    report: dict[str, Any], project: Path, *, laptop_key_optional: bool = False,
) -> None:
    if set(report) != REPORT_FIELDS or type(report.get("schema_version")) is not int:
        raise GenerationReportError("report has unknown or missing fields")
    if report["schema_version"] != 3 or report["record_type"] != RECORD_TYPE:
        raise GenerationReportError("unsupported governed report version or type")
    if report["project"] != _project_name(project):
        raise GenerationReportError("report belongs to another project")
    release_id = report["release_id"]
    if not isinstance(release_id, str) or not _RELEASE_RE.fullmatch(release_id):
        raise GenerationReportError("invalid report release ID")
    generated_at = report["generated_at"]
    if not isinstance(generated_at, str):
        raise GenerationReportError("invalid report timestamp")
    try:
        timestamp = datetime.fromisoformat(generated_at)
    except ValueError as exc:
        raise GenerationReportError("invalid report timestamp") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise GenerationReportError("report timestamp must include timezone")
    keys = report["public_keys"]
    roles = ROLES[1:] if laptop_key_optional and isinstance(keys, list) and len(keys) == 1 else ROLES
    if not isinstance(keys, list) or len(keys) != len(roles):
        raise GenerationReportError("report requires two ordered public keys")
    seen_fingerprints: set[str] = set()
    for record, (role, name) in zip(keys, roles):
        if not isinstance(record, dict) or set(record) != KEY_FIELDS:
            raise GenerationReportError("invalid public key record")
        if record["role"] != role or record["name"] != name:
            raise GenerationReportError("public key role/order mismatch")
        fingerprint = record["fingerprint"]
        if (not isinstance(record["algorithm"], str)
                or record["algorithm"] not in _PUBLIC_ALGORITHMS
                or not isinstance(fingerprint, str)
                or not _FINGERPRINT_RE.fullmatch(fingerprint)):
            raise GenerationReportError("invalid public key identity")
        if fingerprint in seen_fingerprints:
            raise GenerationReportError("duplicate public key identity")
        seen_fingerprints.add(fingerprint)


def _output_directory(project: Path) -> Path:
    output = project / "99-output-ztp"
    _require_directory(output, project=project)
    return output


def _open_prepared_directory(output: Path, expected: tuple[int, int]) -> int:
    """Hold the prepared directory inode through its final mutation."""
    flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(output, flags)
    except OSError as exc:
        raise GenerationReportError("report output directory unavailable") from exc
    try:
        observed = os.fstat(descriptor)
        if (not stat.S_ISDIR(observed.st_mode)
                or _project_owner_refusal(observed.st_uid, output.parent) is not None
                or _identity(observed) != expected):
            raise GenerationReportError("report output directory rebound")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _existing_report_preimage(
    destination: Path, project: Path, *, directory_fd: int | None = None,
    laptop_key_optional: bool = False,
) -> tuple[tuple[int, ...] | None, str | None]:
    """Bind one bounded, validated old record to both its identity and bytes."""
    def named():
        return (os.lstat(destination) if directory_fd is None else os.stat(
            destination.name, dir_fd=directory_fd, follow_symlinks=False,
        ))
    try:
        before = named()
    except FileNotFoundError:
        return None, None
    payload = _read_regular(destination, REPORT_LIMIT, directory_fd=directory_fd)
    assert payload is not None
    old = _decode_record(payload, "existing governed report")
    _validate_report_shape(old, project, laptop_key_optional=laptop_key_optional)
    identity = _report_preimage_identity(before)
    if identity != _report_preimage_identity(named()):
        raise GenerationReportError("existing report changed while validating preimage")
    return identity, hashlib.sha256(payload).hexdigest()


def _existing_report_identity(destination: Path, project: Path) -> tuple[int, ...] | None:
    """Compatibility accessor; publication must compare the complete preimage."""
    return _existing_report_preimage(destination, project)[0]


def prepare_generation_report(
    project: Path, report: dict[str, Any], *, laptop_key_optional: bool = False,
) -> PreparedGenerationReport:
    """Fsync a candidate without publishing it or touching the parent record."""
    project = Path(project)
    _validate_report_shape(report, project, laptop_key_optional=laptop_key_optional)
    if not isinstance(report["release_id"], str) or not _RELEASE_RE.fullmatch(report["release_id"]):
        raise GenerationReportError("invalid report release ID")
    if not isinstance(report["generated_at"], str):
        raise GenerationReportError("invalid report timestamp")
    output = _output_directory(project)
    directory_identity = _require_directory(output, project=project)
    destination = output / REPORT_NAME
    old_identity, old_payload_sha256 = _existing_report_preimage(
        destination, project, laptop_key_optional=laptop_key_optional,
    )
    payload = (json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(payload) > REPORT_LIMIT:
        raise GenerationReportError("report exceeds bound")
    directory_fd = _open_prepared_directory(output, directory_identity)
    descriptor = -1
    temporary_name: str | None = None
    temporary_identity: tuple[int, int] | None = None
    try:
        for _ in range(16):
            proposed = f".generation-report.{secrets.token_hex(16)}.tmp"
            try:
                descriptor = os.open(
                    proposed, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC,
                    0o600, dir_fd=directory_fd,
                )
            except FileExistsError:
                continue
            temporary_name = proposed
            temporary_identity = _identity(os.fstat(descriptor))
            break
        if temporary_name is None or temporary_identity is None:
            raise GenerationReportError("cannot create unique staged report")
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fchmod(descriptor, 0o644)
            os.fsync(stream.fileno())
        observed = os.stat(temporary_name, dir_fd=directory_fd, follow_symlinks=False)
        if (not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
                or _identity(observed) != temporary_identity):
            raise GenerationReportError("staged report is not a single-link regular file")
        if _identity(os.lstat(output)) != directory_identity:
            raise GenerationReportError("report output directory rebound during preparation")
        return PreparedGenerationReport(
            destination=destination, temporary=output / temporary_name,
            directory_identity=directory_identity,
            temporary_identity=_report_preimage_identity(observed), old_identity=old_identity,
            old_payload_sha256=old_payload_sha256,
            payload_sha256=hashlib.sha256(payload).hexdigest(),
            laptop_key_optional=laptop_key_optional,
        )
    except BaseException:
        if temporary_name is not None and temporary_identity is not None:
            try:
                named = os.stat(temporary_name, dir_fd=directory_fd, follow_symlinks=False)
                if _identity(named) == temporary_identity:
                    os.unlink(temporary_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            except OSError as cleanup_exc:
                print(f"staged report cleanup failed: {cleanup_exc}", file=sys.stderr)
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(directory_fd)


def commit_prepared_generation_report(candidate: PreparedGenerationReport, *, require_authority=None) -> Path:
    """Replace only a known-safe governed record, then fsync its directory.

    A successful parent commit followed by a failed report commit is not an
    atomic pair.  The inspector will reject that state; the load caller must
    prevent service start and rerun under its lock.
    """
    if require_authority is not None:
        require_authority()
    if not isinstance(candidate, PreparedGenerationReport):
        raise GenerationReportError("invalid prepared report candidate")
    if ((candidate.old_identity is None) != (candidate.old_payload_sha256 is None)
            or candidate.old_payload_sha256 is not None and (
                not isinstance(candidate.old_payload_sha256, str)
                or re.fullmatch(r"[0-9a-f]{64}", candidate.old_payload_sha256) is None)):
        raise GenerationReportError("invalid prepared old report byte binding")
    project = candidate.destination.parent.parent
    output = _output_directory(project)
    if (_identity(os.lstat(output)) != candidate.directory_identity
            or candidate.destination != output / REPORT_NAME
            or candidate.temporary.parent != output):
        raise GenerationReportError("report output directory rebound")
    staged = _read_regular(candidate.temporary, REPORT_LIMIT)
    if staged is None or hashlib.sha256(staged).hexdigest() != candidate.payload_sha256:
        raise GenerationReportError("staged report changed")
    if _report_preimage_identity(os.lstat(candidate.temporary)) != candidate.temporary_identity:
        raise GenerationReportError("staged report identity changed")
    expected_old = candidate.old_identity, candidate.old_payload_sha256
    optional = candidate.laptop_key_optional
    if _existing_report_preimage(
            candidate.destination, project, laptop_key_optional=optional) != expected_old:
        raise GenerationReportError("existing report changed before commit")
    descriptor = _open_prepared_directory(output, candidate.directory_identity)
    try:
        staged_named = os.stat(
            candidate.temporary.name, dir_fd=descriptor, follow_symlinks=False,
        )
        if (_report_preimage_identity(staged_named) != candidate.temporary_identity
                or not stat.S_ISREG(staged_named.st_mode)
                or staged_named.st_nlink != 1):
            raise GenerationReportError("staged report changed before commit")
        if require_authority is not None:
            require_authority()
        # The last checks use the held parent and occur after the caller's
        # authority callback, not only before obtaining the directory FD.
        if _existing_report_preimage(
                candidate.destination, project, directory_fd=descriptor,
                laptop_key_optional=optional) != expected_old:
            raise GenerationReportError("existing report changed before commit")
        _require_original_staged_report(candidate, descriptor)
        os.replace(
            candidate.temporary.name, REPORT_NAME,
            src_dir_fd=descriptor, dst_dir_fd=descriptor,
        )
        os.fsync(descriptor)
        if _identity(os.lstat(output)) != candidate.directory_identity:
            raise GenerationReportError("report output directory rebound after commit")
    finally:
        os.close(descriptor)
    return candidate.destination


def _require_original_staged_report(
    candidate: PreparedGenerationReport, directory_fd: int,
) -> None:
    """Recheck prepared bytes and full identity through the held parent.

    This detects observed same-inode writes/metadata ABA; it does not make
    the subsequent mutation atomic against noncooperating concurrent writers.
    """
    payload = _read_regular(candidate.temporary, REPORT_LIMIT, directory_fd=directory_fd)
    named = os.stat(candidate.temporary.name, dir_fd=directory_fd, follow_symlinks=False)
    if (payload is None or hashlib.sha256(payload).hexdigest() != candidate.payload_sha256
            or _report_preimage_identity(named) != candidate.temporary_identity):
        raise GenerationReportError("staged report changed; refusing publication or cleanup")


def discard_prepared_generation_report(
    candidate: PreparedGenerationReport | None,
) -> bool:
    """Discard only the still-staged inode owned by this preparation attempt.

    The load caller may use this in its ``finally`` block.  It never removes
    the final report, a rebound name, or a same-inode changed candidate.
    """
    if candidate is None:
        return False
    if not isinstance(candidate, PreparedGenerationReport):
        raise GenerationReportError("invalid prepared report candidate")
    try:
        named = os.lstat(candidate.temporary)
    except FileNotFoundError:
        return False
    if (_report_preimage_identity(named) != candidate.temporary_identity
            or not stat.S_ISREG(named.st_mode) or named.st_nlink != 1):
        raise GenerationReportError("staged report name rebound; refusing cleanup")
    output = candidate.temporary.parent
    descriptor = _open_prepared_directory(output, candidate.directory_identity)
    try:
        staged_named = os.stat(
            candidate.temporary.name, dir_fd=descriptor, follow_symlinks=False,
        )
        if (_report_preimage_identity(staged_named) != candidate.temporary_identity
                or not stat.S_ISREG(staged_named.st_mode)
                or staged_named.st_nlink != 1):
            raise GenerationReportError("staged report changed before cleanup")
        _require_original_staged_report(candidate, descriptor)
        os.unlink(candidate.temporary.name, dir_fd=descriptor)
        if _identity(os.lstat(output)) != candidate.directory_identity:
            raise GenerationReportError("staged report directory rebound after cleanup")
    finally:
        os.close(descriptor)
    return True


def inspect_published_report_links(
    project: Path, *, published_dir: Path, laptop_key_optional: bool = False,
) -> dict[str, Any]:
    """Check a selected report against its parent and the published link set, not current key bytes.

    Q-106 (owner default (a)): load's freeze-A capture uses this.  The report must be bound to the
    selected parent and name exactly the keys whose links are published, each through
    DAY0-Prepare/activate-project to this project's same-name key.  The project key leaves are not read,
    so a key returned, emptied or rotated since A does not block the rerun that publishes it.
    """
    project, published = Path(project), Path(published_dir)
    output = _output_directory(project)
    directory_identity = _require_directory(output, project=project)
    directory_fd = _open_prepared_directory(output, directory_identity)
    try:
        parent_payload = _read_regular(
            output / PARENT_NAME, PARENT_LIMIT, directory_fd=directory_fd,
        )
        assert parent_payload is not None
        parent = _decode_record(parent_payload, "parent release")
        _validate_parent(project, parent)
        report_payload = _read_regular(
            output / REPORT_NAME, REPORT_LIMIT, directory_fd=directory_fd,
        )
        assert report_payload is not None
        report = _decode_record(report_payload, "governed report")
        _validate_report_shape(report, project, laptop_key_optional=laptop_key_optional)
        if (report["release_id"], report["generated_at"]) != (parent["release_id"], parent["generated_at"]):
            raise GenerationReportError("report is stale relative to parent or published keys")
        _require_directory(published)
        try:
            selected = active_project_dir(project.parent.parent)
        except ActiveProjectPointerError as exc:
            raise GenerationReportError(f"active project pointer is invalid: {exc}") from exc
        reported = {record["name"] for record in report["public_keys"]}
        for _role, name in ROLES:
            link = published / name
            if name not in reported:
                if os.path.lexists(link):
                    raise GenerationReportError(f"published key is not in the report: {name}")
                continue
            try:
                target = os.readlink(link)
            except OSError as exc:
                raise GenerationReportError(f"published key missing or unreadable: {name}") from exc
            target_path = Path(os.path.normpath(os.path.join(published, target)))
            if (target_path != project.parent.absolute() / "activate-project" / name
                    or selected != Path(os.path.realpath(project))):
                raise GenerationReportError(f"published key targets another project or role: {name}")
        if _identity(os.lstat(output)) != directory_identity:
            raise GenerationReportError("report output directory rebound during inspection")
        return report
    finally:
        os.close(directory_fd)


def inspect_generation_report(
    project: Path, *, published_dir: Path, laptop_key_optional: bool = False,
) -> dict[str, Any]:
    """Read only the governed path and reject any parent/key/report mismatch."""
    project = Path(project)
    output = _output_directory(project)
    directory_identity = _require_directory(output, project=project)
    directory_fd = _open_prepared_directory(output, directory_identity)
    try:
        parent_payload = _read_regular(
            output / PARENT_NAME, PARENT_LIMIT, directory_fd=directory_fd,
        )
        assert parent_payload is not None
        parent = _decode_record(parent_payload, "parent release")
        _validate_parent(project, parent)
        report_payload = _read_regular(
            output / REPORT_NAME, REPORT_LIMIT, directory_fd=directory_fd,
        )
        assert report_payload is not None
        report = _decode_record(report_payload, "governed report")
        _validate_report_shape(report, project, laptop_key_optional=laptop_key_optional)
        expected = build_report(
            project, parent, published_dir=published_dir,
            laptop_key_optional=laptop_key_optional,
        )
        if report != expected:
            raise GenerationReportError("report is stale relative to parent or published keys")
        if _identity(os.lstat(output)) != directory_identity:
            raise GenerationReportError("report output directory rebound during inspection")
        return report
    finally:
        os.close(directory_fd)


def main(argv: list[str] | None = None) -> int:
    try:
        from tools import cli_args
    except ModuleNotFoundError:
        import cli_args  # type: ignore[no-redef]

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    want_json = (
        "--json" in raw_argv
        and "-h" not in raw_argv
        and "--help" not in raw_argv
    )

    parser = cli_args.create_parser(description=__doc__)
    parser.add_argument(
        "action", nargs="?", choices=("inspect",), default="inspect",
        help="执行只读公钥发布报告校验动作。可选值：inspect。默认值：inspect。约束：只读无副作用。",
    )
    proj_group = parser.add_mutually_exclusive_group()
    proj_group.add_argument(
        "project", nargs="?", type=Path, default=None,
        help="指定要校验的 DAY0 项目目录路径。取值格式：目录路径。默认可通过 --project-dir 或活动项目解析。约束：与 --project-dir 互斥。",
    )
    cli_args.add_project_dir_arg(parser, dest="project_dir", mutex_group=proj_group)
    cli_args.add_json_arg(parser)
    parser.add_argument(
        "--published-dir", type=Path,
        default=Path(__file__).resolve().parents[1] / "ztp/config/publickey",
        help="指定已发布的公钥目录路径。取值格式：目录路径。默认值：<HTTP_ROOT>/ztp/config/publickey。约束：只读校验软链与指纹。",
    )

    def _emit_error(reason: str) -> int:
        if want_json:
            print(json.dumps({
                "error": f"generation report invalid: {reason}",
                "ok": False,
                "status": "error",
            }, ensure_ascii=False, sort_keys=True))
            return 2
        parser.exit(2, f"generation report invalid: {reason}\n")

    if want_json:
        def _json_parser_error(message: str) -> None:
            print(json.dumps({
                "error": f"generation report invalid: {message}",
                "ok": False,
                "status": "error",
            }, ensure_ascii=False, sort_keys=True))
            raise SystemExit(2)

        parser.error = _json_parser_error  # type: ignore[method-assign]

    args = parser.parse_args(raw_argv)
    target_project = Path(args.project_dir).expanduser() if args.project_dir is not None else args.project
    if target_project is None:
        try:
            try:
                from tools import project_loader
            except ModuleNotFoundError:
                import project_loader  # type: ignore[no-redef]
            target_project = project_loader.resolve_project_dir(
                caller_file=__file__, http_root=Path(__file__).resolve().parents[1],
            )
        except Exception as exc:
            return _emit_error(str(exc))
    try:
        # The CLI has no host role: it checks the report by its own shape.  The single management record
        # passes only while no laptop key is published; otherwise the two ordered records are required.
        report = inspect_generation_report(
            target_project, published_dir=args.published_dir, laptop_key_optional=True,
        )
    except GenerationReportError as exc:
        return _emit_error(str(exc))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        for item in report["public_keys"]:
            print(f"{item['role']}: {item['algorithm']} {item['fingerprint']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
