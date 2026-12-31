"""Persistent numeric Link ID ledger and Online Fault ID (`NV30xxx`) resolver.

Implements v3.1.24 Link Validation leftmost ID contract (hardened per N20-04):
- Ethernet links receive permanent 6-digit numeric IDs in `100001..199999`.
- InfiniBand links receive permanent 6-digit numeric IDs in `200001..999999`.
- Read-modify-write transactions are serialized under `.link-id-ledger.lock` (`fcntl.flock`).
- Existing corrupt, symlinked, duplicate-ID, or out-of-range ledgers fail closed (`ValueError`)
  instead of silently resetting historical IDs; write errors are surfaced rather than swallowed.
- Online `Fault ID` lookup never falls back to single-endpoint match when a full `(A, Z)` pair
  is provided and disagrees with the ticketed Z peer, nor when a local endpoint is ambiguous.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import tempfile
from typing import Iterator, Mapping, Sequence

LEDGER_SCHEMA = "link-id-ledger-v1"
FAULT_MAP_SCHEMA = "fault-id-map-v1"
LEDGER_FILENAME = "link-id-ledger.json"
LEDGER_LOCK_FILENAME = ".link-id-ledger.lock"
FAULT_MAP_FILENAME = "fault-id-map.json"
START_IDS: dict[str, int] = {
    "eth": 100001,
    "ib": 200001,
    "spx": 1000001,
}
MAX_IDS: dict[str, int] = {
    "eth": 199999,
    "ib": 999999,
    "spx": 1999999,
}
NETWORK_SUBDIRS: dict[str, str] = {
    "eth": "ethernet",
    "ib": "infiniband",
    "spx": "spectrumX",
}


def _norm_net(net: str) -> str:
    token = str(net or "").strip().casefold()
    if token in {"eth", "ethernet"}:
        return "eth"
    if token in {"ib", "infiniband"}:
        return "ib"
    if token == "spx":
        return "spx"
    raise ValueError(f"unsupported link_id_ledger network: {net!r}")


def canonical_endpoint(
    node: object,
    port: object,
    alias_map: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    n = str(node or "").strip().rstrip(".").casefold()
    if n and alias_map:
        mapped = alias_map.get(n)
        if mapped:
            n = str(mapped).strip().rstrip(".").casefold()
    p = str(port or "").strip().casefold()
    return n, p


def canonical_pair_token(
    a_node: object,
    a_port: object,
    z_node: object,
    z_port: object,
    alias_map: Mapping[str, str] | None = None,
) -> str:
    ep1 = canonical_endpoint(a_node, a_port, alias_map)
    ep2 = canonical_endpoint(z_node, z_port, alias_map)
    lo, hi = sorted((ep1, ep2))
    return f"{lo[0]}:{lo[1]}<->{hi[0]}:{hi[1]}"


def canonical_link_key(
    net: str,
    a_node: object,
    a_port: object,
    z_node: object = "",
    z_port: object = "",
    *,
    kind: str = "planned",
    alias_map: Mapping[str, str] | None = None,
) -> str:
    net_key = _norm_net(net)
    pair = canonical_pair_token(a_node, a_port, z_node, z_port, alias_map)
    kind_tok = "undef" if str(kind or "").strip().casefold().startswith("undef") else "plan"
    return f"{net_key}|{kind_tok}|{pair}"


def resolve_project_monitor_dir(hint_path: Path | str | None) -> Path | None:
    """Locate `<project>/99-output-monitor` from a report, archive, or project path."""
    if hint_path is None:
        return None
    try:
        cur = Path(hint_path).resolve(strict=False)
    except OSError:
        return None
    candidates = [cur] + list(cur.parents)
    for cand in candidates:
        if cand.name == "99-output-monitor" and cand.parent.is_dir():
            return cand
        if cand.name == "99-output-p2p" and cand.parent.is_dir():
            proj = cand.parent
            if (proj / "02-devices_config.csv").exists() or (proj / "01-global.yaml").exists() or (proj / "99-output-monitor").is_dir():
                return proj / "99-output-monitor"
        if (cand / "02-devices_config.csv").exists() and (cand / "01-global.yaml").exists():
            return cand / "99-output-monitor"
    return None


def _resolve_nonroot_project_owner(monitor_dir: Path) -> tuple[int, int] | None:
    if os.geteuid() != 0:
        return None
    try:
        st = os.lstat(monitor_dir.parent)
    except OSError:
        return None
    if st.st_uid != 0:
        return (st.st_uid, st.st_gid)
    return None


def _ensure_dir_with_owner(directory: Path, owner: tuple[int, int] | None) -> None:
    if owner is None:
        directory.mkdir(parents=True, exist_ok=True)
        return
    missing: list[Path] = []
    cur = directory
    while not cur.exists() and cur != cur.parent:
        missing.append(cur)
        cur = cur.parent
    directory.mkdir(parents=True, exist_ok=True)
    for created in reversed(missing):
        try:
            os.chown(created, owner[0], owner[1], follow_symlinks=False)
        except OSError:
            pass


@contextmanager
def _ledger_file_lock(monitor_dir: Path) -> Iterator[None]:
    owner = _resolve_nonroot_project_owner(monitor_dir)
    _ensure_dir_with_owner(monitor_dir, owner)
    lock_path = monitor_dir / LEDGER_LOCK_FILENAME
    if os.path.lexists(lock_path) and lock_path.is_symlink():
        raise ValueError(f"refusing symlinked ledger lock: {lock_path}")
    lfd = os.open(
        lock_path,
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
        0o644,
    )
    try:
        if owner is not None:
            try:
                os.fchown(lfd, owner[0], owner[1])
            except OSError:
                pass
        fcntl.flock(lfd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lfd, fcntl.LOCK_UN)
        finally:
            os.close(lfd)


def _atomic_write_json(
    target: Path,
    payload: Mapping[str, object],
    *,
    owner: tuple[int, int] | None = None,
) -> None:
    if os.path.lexists(target) and target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink: {target}")
    _ensure_dir_with_owner(target.parent, owner)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        try:
            os.fchmod(fd, 0o644)
        except OSError:
            pass
        if owner is not None:
            try:
                os.fchown(fd, owner[0], owner[1])
            except OSError:
                pass
        view = memoryview(raw)
        total_written = 0
        while view:
            n_written = os.write(fd, view)
            if n_written <= 0:
                raise OSError("short write while persisting link ID ledger")
            total_written += n_written
            view = view[n_written:]
        if total_written != len(raw):
            raise OSError("incomplete write while persisting link ID ledger")
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if Path(tmp_name).stat().st_size != len(raw):
            raise OSError("persisted temporary ledger size mismatch")
        os.replace(tmp_name, target)
        dir_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_ledger_doc(ledger_path: Path) -> dict[str, object]:
    if not os.path.lexists(ledger_path):
        return {
            "schema": LEDGER_SCHEMA,
            "next_seq": dict(START_IDS),
            "links": {key: {} for key in START_IDS},
        }
    if ledger_path.is_symlink() or not ledger_path.is_file():
        raise ValueError(f"invalid link ID ledger file: {ledger_path}")
    try:
        loaded = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(f"corrupt link ID ledger {ledger_path}: {exc}") from exc
    if not isinstance(loaded, dict) or loaded.get("schema") != LEDGER_SCHEMA:
        raise ValueError(f"invalid link ID ledger schema in {ledger_path}")
    links_raw = loaded.get("links")
    next_raw = loaded.get("next_seq")
    if not isinstance(links_raw, dict) or not isinstance(next_raw, dict):
        raise ValueError(f"malformed link ID ledger structure in {ledger_path}")
    links_out: dict[str, dict[str, str]] = {key: {} for key in START_IDS}
    next_out: dict[str, int] = dict(START_IDS)
    for nk in START_IDS:
        # Older ledgers have neither SPX section. Reject partially written sections.
        if nk == "spx" and nk not in links_raw and nk not in next_raw:
            continue
        if nk not in links_raw or nk not in next_raw:
            raise ValueError(f"missing required {nk} section in {ledger_path}")
        sub = links_raw[nk]
        if not isinstance(sub, dict):
            raise ValueError(f"invalid links.{nk} in {ledger_path}")
        seen_ids: set[int] = set()
        lo_bound, hi_bound = START_IDS[nk], MAX_IDS[nk]
        for k, v in sub.items():
            ks, vs = str(k).strip(), str(v).strip()
            if not ks or not vs.isdigit():
                raise ValueError(f"invalid link ID entry {k!r}: {v!r}")
            num = int(vs)
            if not (lo_bound <= num <= hi_bound) or num in seen_ids:
                raise ValueError(f"duplicate or out-of-range {nk} link ID {num}")
            seen_ids.add(num)
            links_out[nk][ks] = vs
            next_out[nk] = max(next_out[nk], num + 1)
        nv = next_raw.get(nk, START_IDS[nk])
        if isinstance(nv, bool) or not isinstance(nv, int) or nv < next_out[nk]:
            raise ValueError(f"invalid next_seq.{nk}={nv!r} in {ledger_path}")
        next_out[nk] = nv
    return {"schema": LEDGER_SCHEMA, "next_seq": next_out, "links": links_out}


def assign_link_ids(
    net: str,
    link_keys: Sequence[str],
    *,
    monitor_dir: Path | str | None = None,
    persist: bool = True,
) -> dict[str, str]:
    """Return `{link_key: numeric_id_str}` under an exclusive file lock when persisted."""
    net_key = _norm_net(net)
    mon_path = Path(monitor_dir) if monitor_dir is not None else None
    hi_bound = MAX_IDS[net_key]

    def _allocate(doc: dict[str, object]) -> tuple[dict[str, str], bool]:
        net_map: dict[str, str] = doc["links"][net_key]  # type: ignore[index]
        next_seq: int = int(doc["next_seq"][net_key])  # type: ignore[index]
        dirty = False
        unseen = sorted({k for k in link_keys if k and k not in net_map})
        for k in unseen:
            if next_seq > hi_bound:
                raise ValueError(f"{net_key} link ID range exhausted at {next_seq} (max {hi_bound})")
            net_map[k] = str(next_seq)
            next_seq += 1
            dirty = True
        doc["next_seq"][net_key] = next_seq  # type: ignore[index]
        return {k: net_map.get(k, "") for k in link_keys if k}, dirty

    if mon_path is None:
        doc = {
            "schema": LEDGER_SCHEMA,
            "next_seq": dict(START_IDS),
            "links": {key: {} for key in START_IDS},
        }
        out, _ = _allocate(doc)
        return out

    ledger_path = mon_path / LEDGER_FILENAME
    if not persist:
        doc = _load_ledger_doc(ledger_path)
        out, _ = _allocate(doc)
        return out

    with _ledger_file_lock(mon_path):
        doc = _load_ledger_doc(ledger_path)
        out, dirty = _allocate(doc)
        if dirty:
            _atomic_write_json(ledger_path, doc, owner=_resolve_nonroot_project_owner(mon_path))
        return out


def fault_map_path(monitor_dir: Path | str, net: str) -> Path:
    net_key = _norm_net(net)
    return Path(monitor_dir) / NETWORK_SUBDIRS[net_key] / "issue-tracker" / FAULT_MAP_FILENAME


def write_fault_id_map(
    monitor_dir: Path | str,
    net: str,
    active_entries: Sequence[Mapping[str, object]],
    *,
    alias_map: Mapping[str, str] | None = None,
) -> Path:
    """Persist active Online Google Sheet `NV30xxx` Fault IDs keyed by canonical cable endpoints."""
    target = fault_map_path(monitor_dir, net)
    by_pair: dict[str, str] = {}
    ambiguous_pairs: set[str] = set()
    by_local: dict[str, str] = {}
    ambiguous_locals: set[str] = set()
    for item in active_entries:
        fid = str(item.get("fault_id") or "").strip()
        status = str(item.get("status") or "").strip().casefold()
        if not fid or status == "closed":
            continue
        a_n = str(item.get("local_device") or item.get("a_node") or "").strip()
        a_p = str(item.get("local_port") or item.get("a_port") or "").strip()
        z_n = str(item.get("z_node") or "").strip()
        z_p = str(item.get("z_port") or "").strip()
        if a_n and a_p:
            ep_a = canonical_endpoint(a_n, a_p, alias_map)
            lk = f"{ep_a[0]}:{ep_a[1]}"
            if lk in by_local and by_local[lk] != fid:
                ambiguous_locals.add(lk)
            else:
                by_local[lk] = fid
        if a_n and a_p and z_n and z_p:
            pair = canonical_pair_token(a_n, a_p, z_n, z_p, alias_map)
            if pair in by_pair and by_pair[pair] != fid:
                ambiguous_pairs.add(pair)
            else:
                by_pair[pair] = fid
    for pk in ambiguous_pairs:
        by_pair.pop(pk, None)
    for lk in ambiguous_locals:
        by_local.pop(lk, None)
    payload = {
        "schema": FAULT_MAP_SCHEMA,
        "network": _norm_net(net),
        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "by_pair": by_pair,
        "by_local": by_local,
    }
    _atomic_write_json(target, payload, owner=_resolve_nonroot_project_owner(Path(monitor_dir)))
    return target


def load_fault_id_map(monitor_dir: Path | str | None, net: str) -> dict[str, dict[str, str]]:
    empty: dict[str, dict[str, str]] = {"by_pair": {}, "by_local": {}}
    if monitor_dir is None:
        return empty
    target = fault_map_path(monitor_dir, net)
    if not target.is_file() or target.is_symlink():
        return empty
    try:
        doc = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return empty
    if not isinstance(doc, dict):
        return empty
    by_pair = doc.get("by_pair")
    by_local = doc.get("by_local")
    return {
        "by_pair": {str(k): str(v) for k, v in by_pair.items() if k and v} if isinstance(by_pair, dict) else {},
        "by_local": {str(k): str(v) for k, v in by_local.items() if k and v} if isinstance(by_local, dict) else {},
    }


def lookup_fault_id(
    fault_map: Mapping[str, Mapping[str, str]] | None,
    a_node: object,
    a_port: object,
    z_node: object = "",
    z_port: object = "",
    *,
    alias_map: Mapping[str, str] | None = None,
) -> str:
    if not fault_map:
        return ""
    by_pair = fault_map.get("by_pair") or {}
    by_local = fault_map.get("by_local") or {}
    has_a = bool(str(a_node or "").strip() and str(a_port or "").strip())
    has_z = bool(str(z_node or "").strip() and str(z_port or "").strip())
    if has_a and has_z:
        # Full endpoint identity provided: match strictly by canonical (A, Z) pair (no conflicting single-end fallback!)
        pair = canonical_pair_token(a_node, a_port, z_node, z_port, alias_map)
        return by_pair.get(pair, "")
    if has_a:
        ep_a = canonical_endpoint(a_node, a_port, alias_map)
        return by_local.get(f"{ep_a[0]}:{ep_a[1]}", "")
    return ""


def format_display_id(link_id: str, fault_id: str = "") -> str:
    lid = str(link_id or "").strip()
    fid = str(fault_id or "").strip()
    if fid and lid and fid != lid and f"({lid})" not in fid:
        return f"{fid} ({lid})"
    return fid or lid
