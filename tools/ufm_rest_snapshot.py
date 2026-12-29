#!/usr/bin/env python3
"""Pure-stdlib UFM 6-REST + Telemetry CSV + Log Tail Normalizer & FB10-D1 Summary (`v3.1.23 OBS-1`).

Capabilities:
1. CLI (`tools/cli_args.py`, `allow_abbrev=False`, no `-v/--verbose`, `--help` zero side effect):
   - `normalize-dir --input-dir <raw_obs_dir> [--output-dir <norm_obs_dir>] [--json]`
   - `summarize --file <unhealthy_ports.json> [--json]`
2. Strict HTTP & JSON integrity gates:
   - Rejects duplicate JSON keys, `NaN`/`Infinity`, oversize payloads (`>256 MiB` JSON,
     `>256 MiB` Telemetry CSV, `>256 KiB` per log tail), truncated `Content-Length`,
     HTML login/error pages, HTTP status != 200, and undeclared pagination/truncation
     keys (`next_page`, `truncated`, `has_more`).
   - Separates valid empty `[]` (`status="complete"`, `green_zero_eligible=True`) from
     `incomplete`/`failed`/`unavailable` (`green_zero_eligible=False`).
3. Frozen `ufm-obs/unhealthy_ports.json` & `FB10-D1` 3-metric schema (`summarize_unhealthy_ports`)
   preserving raw `UnhealthyNodeType` and `PeerNodeType` without double-counting undirected
   both-ends-unhealthy links in `resolved_link_ports`.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import cli_args  # noqa: E402

MAX_REST_JSON_BYTES = 256 * 1024 * 1024
MAX_TELEMETRY_CSV_BYTES = 256 * 1024 * 1024
MAX_LOG_TAIL_BYTES = 256 * 1024

REST_ENDPOINTS: Mapping[str, str] = {
    "ufm_version": "/ufmRest/app/ufm_version",
    "alarms": "/ufmRest/app/alarms",
    "events": "/ufmRest/app/events",
    "unhealthy_ports": "/ufmRest/app/unhealthy_ports",
    "unhealthy_devices": "/ufmRest/app/unhealthy_devices",
    "pkeys": "/ufmRest/resources/pkeys?guids_data=true&port_info=true",
}

TELEMETRY_SPECS: Mapping[str, int] = {
    "telemetry_primary": 9001,
    "telemetry_secondary": 9002,
}

LOG_TAIL_NAMES: tuple[str, ...] = ("ufm.log", "opensm.log", "event.log", "ufmhealth.log")
PAGINATION_FORBIDDEN_KEYS: frozenset[str] = frozenset({"next_page", "truncated", "has_more"})
VALID_STATUSES: frozenset[str] = frozenset({"complete", "incomplete", "failed", "unavailable"})
ZERO_GUID = "0x0000000000000000"

# Constructed dynamically so public-tree scanners never misclassify source literals as PEM keys.
_PEM_BEGIN = "-----" + "BEGIN"
_PEM_END = "-----" + "END"
_FALLBACK_PEM_RE = re.compile(
    _PEM_BEGIN + r"[ \t]+[^\r\n-]*?PRIVATE[ \t]+KEY-----[\s\S]*?"
    + _PEM_END + r"[ \t]+[^\r\n-]*?PRIVATE[ \t]+KEY-----"
)
_FALLBACK_UNCLOSED_PEM_RE = re.compile(
    _PEM_BEGIN + r"[ \t]+[^\r\n-]*?PRIVATE[ \t]+KEY-----[\s\S]*"
)
_FALLBACK_URL_USERINFO_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)(?!<redacted:)([^\s/@\"'<>]+?)(?::([^\s@\"'<>]*))?@(?=[A-Za-z0-9\[])"
)
_FALLBACK_AUTH_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization)(\s*[:=]\s*[\"']?)(?:bearer|basic|token)\s+(?!<redacted:)[^\s,;\"'}\]]+"
)
_FALLBACK_BEARER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer)(\s+)(?!<redacted:)[A-Za-z0-9._~+/=-]{6,}"
)
_FALLBACK_CRYPT_RE = re.compile(r"\$(?:1|2[abxy]?|5|6|y)\$[./A-Za-z0-9$=_-]{6,}")
_FALLBACK_KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])"
    r"((?:password|passwd|pass|passphrase|hashed[_-]?password|client[_-]?secret|secret|"
    r"api[_-]?key|(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|private[_-]?key)\s*[:=]\s*)"
    r"(?!<redacted:)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]})\"']+)"
)
_HTML_HEAD_RE = re.compile(r"(?is)^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<title\b)")
_CANON_GUID_RE = re.compile(r"^0x[0-9a-f]{16}$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_bytes(target: Path, data: bytes, mode: int = 0o644) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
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
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _atomic_write_json(target: Path, payload: Mapping[str, Any]) -> None:
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n").encode("utf-8")
    _atomic_write_bytes(target, encoded)


def scrub_ufm_log_tail(text: str) -> str:
    """Scrub passwords, tokens, URL credentials, PEM blocks, and hashes from UFM log tails."""
    out = text
    try:
        import exec_trace as _et  # type: ignore[import-not-found]

        out = _et.scrub_trace_text(out)
    except Exception:
        pass
    out = _FALLBACK_PEM_RE.sub("<redacted:private-key>", out)
    if _PEM_BEGIN in out:
        out = _FALLBACK_UNCLOSED_PEM_RE.sub("<redacted:private-key>", out)
    out = _FALLBACK_URL_USERINFO_RE.sub(r"\1<redacted:userinfo>@", out)
    out = _FALLBACK_AUTH_RE.sub(r"\1\2<redacted:authorization>", out)
    out = _FALLBACK_BEARER_RE.sub(r"\1\2<redacted:token>", out)
    out = _FALLBACK_CRYPT_RE.sub("<redacted:password-hash>", out)
    out = _FALLBACK_KV_SECRET_RE.sub(r"\1<redacted:secret>", out)
    return out


def normalize_guid(raw: object) -> str:
    """Normalize a 64-bit InfiniBand GUID to `0x%016x`; return `""` when empty/N/A."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return f"0x{raw:016x}" if 0 <= raw <= 0xFFFFFFFFFFFFFFFF else str(raw)
    s = str(raw).strip()
    if not s or s.casefold() in {"n/a", "na", "none", "null", "-"}:
        return ""
    cleaned = s[2:] if s.casefold().startswith("0x") else s
    if ":" in cleaned and len(cleaned.split(":")) == 8:
        cleaned = "".join(cleaned.split(":"))
    if re.fullmatch(r"[0-9a-fA-F]{1,16}", cleaned):
        return f"0x{int(cleaned, 16):016x}"
    return s


def _is_valid_nonzero_guid(guid: str) -> bool:
    return bool(_CANON_GUID_RE.fullmatch(guid)) and guid != ZERO_GUID


def normalize_pkey(raw: object) -> str:
    """Normalize a 16-bit InfiniBand PKey to `0x%04x`."""
    if isinstance(raw, int) and not isinstance(raw, bool):
        if 0 <= raw <= 0xFFFF:
            return f"0x{raw:04x}"
        raise ValueError(f"PKey out of 16-bit range: {raw}")
    s = str(raw or "").strip()
    if not s:
        raise ValueError("empty PKey")
    val = int(s, 16) if s.casefold().startswith("0x") else (int(s, 10) if s.isdigit() else int(s, 16))
    if not (0 <= val <= 0xFFFF):
        raise ValueError(f"PKey out of 16-bit range: {raw!r}")
    return f"0x{val:04x}"


def normalize_port_label(raw: object) -> str:
    """Normalize UFM port labels (e.g. `'Port 12'` -> `'12'`, `1` -> `'1'`)."""
    if raw is None or isinstance(raw, bool):
        return ""
    s = str(raw).strip()
    if not s or s.casefold() in {"n/a", "na", "none", "null", "-"}:
        return ""
    m = re.match(r"(?i)^port\s+([0-9][0-9A-Za-z/_.-]*)$", s)
    return m.group(1) if m else s


def normalize_conditions(raw: object) -> list[str]:
    """Normalize UFM `BadConditions` / `Condition` into a deduplicated `list[str]`."""
    if raw is None or isinstance(raw, bool):
        return []
    tokens: list[str] = []
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    for item in items:
        for piece in re.split(r"[,;]", str(item)):
            tok = piece.strip()
            if tok and tok.casefold() not in {"n/a", "na", "none", "null"} and tok not in tokens:
                tokens.append(tok)
    return tokens


def _normalize_node_type(raw: object) -> str:
    """Preserve UFM node type across `'switch' | 'host' | 'Unknown'`."""
    s = str(raw or "").strip()
    low = s.casefold()
    if low == "switch":
        return "switch"
    if low in {"host", "ca", "computer", "gateway"}:
        return "host"
    if not s or low in {"unknown", "n/a", "na", "none", "null"}:
        return "Unknown"
    return s


def _parse_meta_file(meta_path: Path) -> dict[str, str]:
    if not meta_path.is_file():
        return {}
    out: dict[str, str] = {}
    for line in meta_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _parse_headers_file(headers_path: Path) -> tuple[int | None, dict[str, list[str]]]:
    """Parse the final HTTP header block from `curl -D` output."""
    if not headers_path.is_file():
        return None, {}
    raw_text = headers_path.read_text(encoding="latin-1", errors="replace")
    blocks = [b for b in re.split(r"\r?\n\r?\n", raw_text) if b.strip()]
    http_blocks = [b for b in blocks if b.lstrip().upper().startswith("HTTP/")]
    target_block = http_blocks[-1] if http_blocks else (blocks[-1] if blocks else "")
    if not target_block:
        return None, {}
    status_code: int | None = None
    hdrs: dict[str, list[str]] = {}
    for idx, line in enumerate(target_block.splitlines()):
        stripped = line.strip()
        if idx == 0 and stripped.upper().startswith("HTTP/"):
            parts = stripped.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1], 10)
            continue
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            hdrs.setdefault(k.strip().casefold(), []).append(v.strip())
    return status_code, hdrs


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate_json_key:{key}")
        obj[key] = val
    return obj


def _strict_parse_constant(token: str) -> Any:
    raise ValueError(f"forbidden_json_constant:{token}")


def _has_pagination_key(node: Any) -> str | None:
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k in PAGINATION_FORBIDDEN_KEYS:
                    return k
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _check_http_and_framing(
    raw_bytes: bytes,
    *,
    headers: Mapping[str, str | Sequence[str]] | None,
    http_code: int,
    curl_rc: int,
    max_bytes: int,
    optional_endpoint: bool = False,
) -> tuple[str, str] | None:
    """Return `(status, reason)` on HTTP/framing failure, or `None` when clean."""
    if curl_rc == 28:
        return ("incomplete", "timeout")
    if curl_rc != 0:
        if optional_endpoint and curl_rc in {7, 22, 52, 56}:
            return ("unavailable", f"curl_unreachable_{curl_rc}")
        return ("failed", f"curl_error_{curl_rc}")
    if http_code != 200:
        if optional_endpoint and http_code in {0, 404, 502, 503}:
            return ("unavailable", f"http_unavailable_{http_code}")
        return ("failed", f"http_status_{http_code}")

    norm_hdrs: dict[str, list[str]] = {}
    if headers:
        for k, v in headers.items():
            vals = [v] if isinstance(v, str) else [str(x) for x in v]
            norm_hdrs[k.casefold()] = vals

    ctype = " ".join(norm_hdrs.get("content-type", ())).casefold()
    if "text/html" in ctype or "application/xhtml" in ctype:
        return ("failed", "html_response")

    head_sample = raw_bytes[:1024].decode("latin-1", errors="ignore")
    if _HTML_HEAD_RE.search(head_sample):
        return ("failed", "html_response")

    if len(raw_bytes) > max_bytes:
        return ("incomplete", f"payload_too_large:{len(raw_bytes)}>{max_bytes}")

    cl_vals = [v.strip() for v in norm_hdrs.get("content-length", ()) if v.strip()]
    if cl_vals:
        if len(set(cl_vals)) > 1 or not cl_vals[0].isdigit():
            return ("failed", "invalid_content_length")
        expected_len = int(cl_vals[0], 10)
        if len(raw_bytes) != expected_len:
            return ("incomplete", f"truncated_content_length:{len(raw_bytes)}!={expected_len}")
    return None


def loads_strict_json(
    raw_bytes: bytes,
    *,
    headers: Mapping[str, str | Sequence[str]] | None = None,
    http_code: int = 200,
    curl_rc: int = 0,
    max_bytes: int = MAX_REST_JSON_BYTES,
) -> tuple[str, Any, str | None]:
    """Validate HTTP framing + strict JSON rules; return `(status, parsed_doc, error_reason)`."""
    framing_err = _check_http_and_framing(
        raw_bytes, headers=headers, http_code=http_code, curl_rc=curl_rc, max_bytes=max_bytes
    )
    if framing_err is not None:
        return framing_err[0], None, framing_err[1]

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return "failed", None, "invalid_utf8"

    if not text.strip():
        return "incomplete", None, "empty_body"

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_strict_parse_constant,
        )
    except json.JSONDecodeError as exc:
        return "failed", None, f"malformed_json:{exc.msg}"
    except ValueError as exc:
        return "failed", None, str(exc)

    pag_key = _has_pagination_key(parsed)
    if pag_key is not None:
        return "incomplete", None, f"pagination_or_truncation_key:{pag_key}"

    return "complete", parsed, None


def _first_present(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for k in keys:
        if k in mapping and mapping[k] is not None:
            return mapping[k]
    return None


def _normalize_unhealthy_port_row(raw_row: Mapping[str, Any]) -> dict[str, Any]:
    u_guid = normalize_guid(_first_present(raw_row, ("unhealthy_guid", "UnhealthyGUID", "NodeGUID", "guid")))
    u_node = str(_first_present(raw_row, ("unhealthy_node", "UnhealthyNode", "UnhealthyNodeDesc", "dname")) or "").strip()
    u_type = _normalize_node_type(_first_present(raw_row, ("unhealthy_node_type", "UnhealthyNodeType")))
    u_port = normalize_port_label(_first_present(raw_row, ("unhealthy_port", "UnhealthyPort", "UnhealthyPortNumber", "PortNumber")))
    p_guid = normalize_guid(_first_present(raw_row, ("peer_guid", "PeerGUID")))
    p_node = str(_first_present(raw_row, ("peer_node", "PeerNode", "PeerNodeDesc")) or "").strip()
    p_type = _normalize_node_type(_first_present(raw_row, ("peer_node_type", "PeerNodeType")))
    p_port = normalize_port_label(_first_present(raw_row, ("peer_port", "PeerPort", "PeerPortNumber")))
    conds = normalize_conditions(_first_present(raw_row, ("conditions", "BadConditions", "Conditions", "Condition")))
    state = str(_first_present(raw_row, ("state", "State", "Status")) or "").strip()
    stime = str(_first_present(raw_row, ("status_time", "StatusTime", "Timestamp")) or "").strip()
    return {
        "unhealthy_guid": u_guid,
        "unhealthy_node": u_node,
        "unhealthy_node_type": u_type,
        "unhealthy_port": u_port,
        "peer_guid": p_guid,
        "peer_node": p_node,
        "peer_node_type": p_type,
        "peer_port": p_port,
        "conditions": conds,
        "state": state,
        "status_time": stime,
        "identity_status": str(raw_row.get("identity_status") or "unknown_type"),
    }


def _extract_index_targets(entry: Any) -> tuple[list[str], bool]:
    """Extract canonical identity strings and explicit conflict flag from an index entry."""
    if entry is None:
        return [], False
    if isinstance(entry, str):
        s = entry.strip()
        return ([s] if s else []), False
    if isinstance(entry, Mapping):
        if entry.get("conflict") or entry.get("guid_conflict") or entry.get("multi_host"):
            return [], True
        cands = entry.get("candidates") or entry.get("hosts")
        if isinstance(cands, (list, tuple, set)):
            vals = sorted({str(x).strip() for x in cands if str(x).strip()})
            return vals, len(vals) > 1
        ident = str(entry.get("hostname") or entry.get("name") or entry.get("guid") or "").strip()
        return ([ident] if ident else []), False
    if isinstance(entry, (list, tuple, set)):
        vals: list[str] = []
        for sub in entry:
            sub_vals, sub_conf = _extract_index_targets(sub)
            if sub_conf:
                return vals, True
            for v in sub_vals:
                if v not in vals:
                    vals.append(v)
        return vals, len(vals) > 1
    s = str(entry).strip()
    return ([s] if s else []), False


def summarize_unhealthy_ports(
    snapshot_doc: Mapping[str, Any],
    *,
    device_guid_index: Mapping[str, Any] | None = None,
    device_name_index: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute the frozen `FB10-D1` summary envelope without double-counting undirected links."""
    raw_status = str(snapshot_doc.get("status") or "failed").strip()
    status = raw_status if raw_status in VALID_STATUSES else "failed"
    raw_records = snapshot_doc.get("records")
    if not isinstance(raw_records, list):
        raw_records = []
        if status == "complete":
            status = "failed"

    norm_guid_idx: dict[str, list[str]] = {}
    guid_conflicts: set[str] = set()
    index_has_conflict = False

    if device_guid_index is not None:
        for raw_g, val in device_guid_index.items():
            cg = normalize_guid(raw_g)
            targets, explicit_conf = _extract_index_targets(val)
            if explicit_conf or len(targets) > 1 or not _is_valid_nonzero_guid(cg):
                guid_conflicts.add(cg)
                index_has_conflict = True
            prev = norm_guid_idx.get(cg)
            if prev is not None and prev != targets:
                guid_conflicts.add(cg)
                index_has_conflict = True
            norm_guid_idx[cg] = targets

    norm_name_idx: dict[str, list[str]] = {}
    multi_host_names: set[str] = set()
    if device_name_index is not None:
        for raw_n, val in device_name_index.items():
            key = str(raw_n or "").strip()
            if not key:
                continue
            targets, explicit_conf = _extract_index_targets(val)
            if explicit_conf or len(targets) > 1:
                multi_host_names.add(key)
                multi_host_names.add(key.casefold())
                index_has_conflict = True
            norm_name_idx[key] = targets
            norm_name_idx.setdefault(key.casefold(), targets)

    prepared = [_normalize_unhealthy_port_row(r) for r in raw_records if isinstance(r, Mapping)]
    if len(prepared) != len(raw_records):
        status = "failed"

    # Detect snapshot-internal GUID type conflicts (`switch` vs `host` on same non-zero GUID)
    seen_guid_types: dict[str, set[str]] = {}
    for rec in prepared:
        for g_key, t_key in (("unhealthy_guid", "unhealthy_node_type"), ("peer_guid", "peer_node_type")):
            gv = rec[g_key]
            tv = rec[t_key]
            if _is_valid_nonzero_guid(gv) and tv in {"switch", "host"}:
                seen_guid_types.setdefault(gv, set()).add(tv)
    for gv, tset in seen_guid_types.items():
        if len(tset) > 1:
            guid_conflicts.add(gv)
            index_has_conflict = True

    out_records: list[dict[str, Any]] = []
    dedup_ports: set[tuple[str, ...]] = set()
    switch_ports: set[tuple[str, str]] = set()
    host_ports: set[tuple[str, str]] = set()
    resolved_links: set[tuple[tuple[str, str], ...]] = set()
    unknown_or_unresolved = 0
    record_has_conflict = False

    for idx, rec in enumerate(prepared):
        ug = rec["unhealthy_guid"]
        unode = rec["unhealthy_node"]
        utype = rec["unhealthy_node_type"]
        uport = rec["unhealthy_port"]
        pg = rec["peer_guid"]
        pnode = rec["peer_node"]
        pport = rec["peer_port"]

        name_candidates = (
            norm_name_idx.get(unode) or norm_name_idx.get(unode.casefold()) or []
            if device_name_index is not None and unode
            else []
        )
        guid_candidates = norm_guid_idx.get(ug, []) if device_guid_index is not None else []

        cross_disagree = False
        if len(guid_candidates) == 1 and len(name_candidates) == 1:
            g_tok = guid_candidates[0]
            n_tok = name_candidates[0]
            # Compare either GUID-to-GUID or hostname-to-hostname
            if _is_valid_nonzero_guid(normalize_guid(n_tok)):
                cross_disagree = normalize_guid(n_tok) != ug
            elif not _is_valid_nonzero_guid(normalize_guid(g_tok)):
                cross_disagree = g_tok.casefold() != n_tok.casefold()

        if (
            unode in multi_host_names
            or unode.casefold() in multi_host_names
            or (pnode and (pnode in multi_host_names or pnode.casefold() in multi_host_names))
        ):
            id_status = "multi_host_match"
            record_has_conflict = True
        elif ug in guid_conflicts or (pg and pg in guid_conflicts) or cross_disagree:
            id_status = "guid_conflict"
            record_has_conflict = True
        elif not _is_valid_nonzero_guid(ug):
            id_status = "unresolved_guid"
        elif device_guid_index is not None and ug not in norm_guid_idx and utype != "Unknown":
            id_status = "unresolved_guid"
        elif utype == "Unknown":
            id_status = "unknown_type"
        else:
            id_status = "resolved"

        rec_out = dict(rec)
        rec_out["identity_status"] = id_status
        out_records.append(rec_out)

        if _is_valid_nonzero_guid(ug) and uport:
            dedup_ports.add((ug, uport))
        else:
            dedup_ports.add(("__raw__", str(idx), ug, uport))

        if id_status == "resolved" and utype in {"switch", "host"}:
            self_ep = (ug, uport or f"__idx_{idx}")
            if utype == "switch":
                switch_ports.add(self_ep)
            else:
                host_ports.add(self_ep)
            if _is_valid_nonzero_guid(pg) and pport:
                peer_ep = (pg, pport)
                link_key: tuple[tuple[str, str], ...] = tuple(sorted((self_ep, peer_ep)))
            else:
                link_key = (self_ep,)
            resolved_links.add(link_key)
        else:
            unknown_or_unresolved += 1

    total_records = len(out_records)
    green_zero = bool(
        status == "complete"
        and not index_has_conflict
        and not record_has_conflict
        and total_records == 0
    )

    return {
        "schema_version": 1,
        "status": status,
        "records": out_records,
        "total_records": total_records,
        "dedup_unhealthy_ports": len(dedup_ports),
        "resolved_link_ports": len(resolved_links),
        "self_switch_ports": len(switch_ports),
        "peer_host_ports": len(host_ports),
        "unknown_or_unresolved_records": unknown_or_unresolved,
        "green_zero_eligible": green_zero,
    }


def _locate_raw_capture(
    input_dir: Path, name: str, fallback_ext: str
) -> tuple[bytes | None, dict[str, list[str]], int, int]:
    """Locate `<name>.body` (or `<name>.<ext>`), `.headers`, and `.meta` in `input_dir`."""
    meta = _parse_meta_file(input_dir / f"{name}.meta")
    hdr_status, hdrs = _parse_headers_file(input_dir / f"{name}.headers")
    body_path = input_dir / f"{name}.body"
    if not body_path.is_file():
        alt = input_dir / f"{name}.{fallback_ext}"
        body_path = alt if alt.is_file() else body_path

    if not body_path.is_file() and not meta and hdr_status is None:
        return None, {}, 0, 0

    raw_bytes = body_path.read_bytes() if body_path.is_file() else b""
    curl_rc = int(meta["curl_rc"], 10) if meta.get("curl_rc", "").lstrip("-").isdigit() else 0
    meta_http = int(meta["http_code"], 10) if meta.get("http_code", "").isdigit() else None
    if hdr_status is not None and meta_http is not None and meta_http != 0 and hdr_status != meta_http:
        http_code = hdr_status
    elif hdr_status is not None:
        http_code = hdr_status
    elif meta_http is not None:
        http_code = meta_http
    else:
        http_code = 200 if curl_rc == 0 else 0
    return raw_bytes, hdrs, http_code, curl_rc


def _scrub_json_strings(obj: Any) -> Any:
    if isinstance(obj, str):
        return scrub_ufm_log_tail(obj)
    if isinstance(obj, list):
        return [_scrub_json_strings(x) for x in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k.casefold() in {"guid", "node_guid", "object_name"} and isinstance(v, str):
                ng = normalize_guid(v)
                out[k] = ng if _CANON_GUID_RE.fullmatch(ng) else scrub_ufm_log_tail(v)
            else:
                out[k] = _scrub_json_strings(v)
        return out
    return obj


def _normalize_pkeys_doc(parsed: Any) -> tuple[str, dict[str, Any], str | None]:
    if not isinstance(parsed, (dict, list)):
        return "failed", {}, "invalid_root_type"
    out_pkeys: dict[str, Any] = {}
    items: list[tuple[Any, Any]] = (
        list(parsed.items())
        if isinstance(parsed, dict)
        else [(row.get("pkey"), row) for row in parsed if isinstance(row, dict)]
    )
    if isinstance(parsed, list) and len(items) != len(parsed):
        return "failed", {}, "invalid_pkey_element"
    try:
        for raw_pk, pval in items:
            cpk = normalize_pkey(raw_pk)
            if cpk in out_pkeys:
                return "failed", {}, f"duplicate_normalized_pkey:{cpk}"
            if isinstance(pval, dict):
                entry = _scrub_json_strings(dict(pval))
                for list_key in ("guids", "ports", "memberships"):
                    if isinstance(entry.get(list_key), list):
                        norm_members = []
                        for mem in entry[list_key]:
                            if isinstance(mem, dict):
                                mcopy = dict(mem)
                                for gk in ("guid", "GUID", "port_guid", "node_guid"):
                                    if gk in mcopy:
                                        mcopy[gk] = normalize_guid(mcopy[gk])
                                for pk in ("port", "port_num", "port_number"):
                                    if pk in mcopy:
                                        mcopy[pk] = normalize_port_label(mcopy[pk])
                                norm_members.append(mcopy)
                            else:
                                norm_members.append(mem)
                        entry[list_key] = norm_members
                out_pkeys[cpk] = entry
            else:
                out_pkeys[cpk] = _scrub_json_strings(pval)
    except ValueError as exc:
        return "failed", {}, str(exc)
    return "complete", out_pkeys, None


def _validate_telemetry_csv(
    raw_bytes: bytes | None,
    *,
    headers: Mapping[str, list[str]],
    http_code: int,
    curl_rc: int,
) -> tuple[str, bytes | None, str | None]:
    if raw_bytes is None:
        return "unavailable", None, "not_collected"
    framing_err = _check_http_and_framing(
        raw_bytes,
        headers=headers,
        http_code=http_code,
        curl_rc=curl_rc,
        max_bytes=MAX_TELEMETRY_CSV_BYTES,
        optional_endpoint=True,
    )
    if framing_err is not None:
        return framing_err[0], None, framing_err[1]
    if not raw_bytes:
        return "unavailable", None, "empty_telemetry_body"
    if not raw_bytes.endswith(b"\n"):
        return "incomplete", None, "missing_trailing_newline"
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return "failed", None, "invalid_utf8"

    normalized_text = text.replace("\r\n", "\n")
    data_lines = [ln for ln in normalized_text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not data_lines:
        return "failed", None, "missing_csv_header"
    header_cols = [c.strip() for c in data_lines[0].split(",")]
    if len(header_cols) < 2 or any(not c for c in header_cols):
        return "failed", None, "invalid_csv_header"
    clean_bytes = scrub_ufm_log_tail(normalized_text).encode("utf-8")
    return "complete", clean_bytes, None


def normalize_obs_dir(
    input_dir: str | os.PathLike[str],
    output_dir: str | os.PathLike[str],
) -> dict[str, Any]:
    """Normalize a raw `ufm-obs` staging directory into `<output_dir>` and return `obs-manifest`."""
    in_dir = Path(input_dir)
    out_dir = Path(output_dir)
    if not in_dir.is_dir():
        raise FileNotFoundError(f"raw UFM obs directory does not exist: {in_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "logs").mkdir(parents=True, exist_ok=True)

    endpoints_manifest: dict[str, dict[str, Any]] = {}
    up_summary: dict[str, Any] = summarize_unhealthy_ports({"schema_version": 1, "status": "unavailable", "records": []})

    for ep_name, ep_path in REST_ENDPOINTS.items():
        raw_bytes, hdrs, http_code, curl_rc = _locate_raw_capture(in_dir, ep_name, "json")
        out_file = out_dir / f"{ep_name}.json"
        if raw_bytes is None:
            status, parsed, err = "unavailable", None, "not_collected"
        else:
            status, parsed, err = loads_strict_json(
                raw_bytes, headers=hdrs, http_code=http_code, curl_rc=curl_rc, max_bytes=MAX_REST_JSON_BYTES
            )

        if ep_name == "unhealthy_ports":
            if status == "complete" and not isinstance(parsed, list):
                status, parsed, err = "failed", None, "expected_json_array"
            up_summary = summarize_unhealthy_ports(
                {"schema_version": 1, "status": status, "records": parsed if status == "complete" else []}
            )
            _atomic_write_json(out_file, up_summary)
            ep_meta: dict[str, Any] = {
                "status": up_summary["status"],
                "path": ep_path,
                "file": out_file.name,
                "total_records": up_summary["total_records"],
                "green_zero_eligible": up_summary["green_zero_eligible"],
            }
            if err:
                ep_meta["reason"] = err
            endpoints_manifest[ep_name] = ep_meta
            continue

        if ep_name == "ufm_version":
            if status == "complete" and not isinstance(parsed, dict):
                status, parsed, err = "failed", None, "expected_json_object"
            clean_data = _scrub_json_strings(parsed) if status == "complete" and isinstance(parsed, dict) else None
            ver_str = (
                str(clean_data.get("ufm_release_version") or clean_data.get("version") or "").strip()
                if isinstance(clean_data, dict)
                else ""
            )
            doc: dict[str, Any] = {
                "schema_version": 1,
                "endpoint": ep_name,
                "status": status,
                "version": ver_str,
                "data": clean_data,
            }
            _atomic_write_json(out_file, doc)
            ep_meta = {"status": status, "path": ep_path, "file": out_file.name, "version": ver_str}
            if err:
                ep_meta["reason"] = err
            endpoints_manifest[ep_name] = ep_meta
            continue

        if ep_name == "pkeys":
            pkeys_map: dict[str, Any] = {}
            if status == "complete":
                status, pkeys_map, err = _normalize_pkeys_doc(parsed)
            doc = {
                "schema_version": 1,
                "endpoint": ep_name,
                "status": status,
                "pkeys": pkeys_map,
                "total_pkeys": len(pkeys_map),
            }
            _atomic_write_json(out_file, doc)
            ep_meta = {"status": status, "path": ep_path, "file": out_file.name, "total_pkeys": len(pkeys_map)}
            if err:
                ep_meta["reason"] = err
            endpoints_manifest[ep_name] = ep_meta
            continue

        # List-shaped endpoints: alarms, events, unhealthy_devices
        records_out: list[dict[str, Any]] = []
        if status == "complete":
            if not isinstance(parsed, list) or any(not isinstance(x, dict) for x in parsed):
                status, err = "failed", "expected_json_object_array"
            elif ep_name == "unhealthy_devices":
                for row in parsed:
                    records_out.append(
                        {
                            "guid": normalize_guid(_first_present(row, ("guid", "GUID", "NodeGUID"))),
                            "name": str(_first_present(row, ("name", "dname", "NodeDesc")) or "").strip(),
                            "node_type": _normalize_node_type(_first_present(row, ("node_type", "type", "NodeType"))),
                            "conditions": normalize_conditions(
                                _first_present(row, ("conditions", "BadConditions", "Conditions", "Condition"))
                            ),
                            "state": str(_first_present(row, ("state", "State", "Status")) or "").strip(),
                        }
                    )
            else:
                records_out = [_scrub_json_strings(row) for row in parsed]

        doc = {
            "schema_version": 1,
            "endpoint": ep_name,
            "status": status,
            "records": records_out,
            "total_records": len(records_out),
        }
        _atomic_write_json(out_file, doc)
        ep_meta = {"status": status, "path": ep_path, "file": out_file.name, "total_records": len(records_out)}
        if err:
            ep_meta["reason"] = err
        endpoints_manifest[ep_name] = ep_meta

    telemetry_manifest: dict[str, dict[str, Any]] = {}
    for t_name, t_port in TELEMETRY_SPECS.items():
        raw_csv, hdrs, http_code, curl_rc = _locate_raw_capture(in_dir, t_name, "csv")
        t_status, clean_csv, t_reason = _validate_telemetry_csv(
            raw_csv, headers=hdrs, http_code=http_code, curl_rc=curl_rc
        )
        csv_out = out_dir / f"{t_name}.csv"
        if t_status == "complete" and clean_csv is not None:
            _atomic_write_bytes(csv_out, clean_csv)
            t_entry: dict[str, Any] = {
                "port": t_port,
                "status": "complete",
                "file": csv_out.name,
                "present": True,
                "size_bytes": len(clean_csv),
                "sha256": hashlib.sha256(clean_csv).hexdigest(),
            }
        else:
            if csv_out.exists():
                csv_out.unlink()
            t_entry = {"port": t_port, "status": t_status, "file": csv_out.name, "present": False}
            if t_reason:
                t_entry["reason"] = t_reason
        telemetry_manifest[t_name] = t_entry

    logs_manifest: dict[str, dict[str, Any]] = {}
    raw_logs_dir = in_dir / "logs"
    for log_name in LOG_TAIL_NAMES:
        src_log = raw_logs_dir / log_name
        if not src_log.is_file():
            src_alt = in_dir / log_name
            src_log = src_alt if src_alt.is_file() else src_log
        dst_log = out_dir / "logs" / log_name
        if not src_log.is_file() or src_log.is_symlink():
            if dst_log.exists():
                dst_log.unlink()
            logs_manifest[log_name] = {"status": "unavailable", "file": f"logs/{log_name}", "present": False}
            continue
        raw_log_bytes = src_log.read_bytes()
        if len(raw_log_bytes) > MAX_LOG_TAIL_BYTES:
            if dst_log.exists():
                dst_log.unlink()
            logs_manifest[log_name] = {
                "status": "incomplete",
                "file": f"logs/{log_name}",
                "present": False,
                "reason": f"payload_too_large:{len(raw_log_bytes)}>{MAX_LOG_TAIL_BYTES}",
            }
            continue
        scrubbed_text = scrub_ufm_log_tail(raw_log_bytes.decode("utf-8", errors="replace"))
        scrubbed_bytes = scrubbed_text.encode("utf-8")
        if len(scrubbed_bytes) > MAX_LOG_TAIL_BYTES:
            trimmed = scrubbed_bytes[-MAX_LOG_TAIL_BYTES:]
            nl = trimmed.find(b"\n")
            scrubbed_bytes = trimmed[nl + 1 :] if 0 <= nl < 512 else trimmed
        _atomic_write_bytes(dst_log, scrubbed_bytes)
        logs_manifest[log_name] = {
            "status": "complete",
            "file": f"logs/{log_name}",
            "present": True,
            "size_bytes": len(scrubbed_bytes),
            "sha256": hashlib.sha256(scrubbed_bytes).hexdigest(),
        }

    ep_statuses = {m["status"] for m in endpoints_manifest.values()}
    if ep_statuses == {"complete"}:
        overall = "complete"
    elif "failed" in ep_statuses:
        overall = "failed"
    elif "incomplete" in ep_statuses:
        overall = "incomplete"
    else:
        overall = "degraded"

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": _utc_now_iso(),
        "overall_status": overall,
        "endpoints": endpoints_manifest,
        "telemetry": telemetry_manifest,
        "logs": logs_manifest,
        "unhealthy_ports_summary": {k: v for k, v in up_summary.items() if k != "records"},
    }
    _atomic_write_json(out_dir / "obs-manifest.json", manifest)
    return manifest


def _non_empty_path(label: str):
    def _validate(raw: str) -> str:
        val = str(raw or "").strip()
        if not val:
            raise argparse.ArgumentTypeError(f"{label} 不能为空字符串")
        return val

    return _validate


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        description="UFM 6-REST + Telemetry CSV + 日志尾部归一化校验与 FB10-D1 端口汇总工具。",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_norm = sub.add_parser(
        "normalize-dir",
        help="校验并归一化 ufm-info.sh 采集的原始 ufm-obs 目录（输出 6 个 REST JSON、Telemetry CSV、脱敏日志与 obs-manifest.json）。",
    )
    p_norm.add_argument(
        "--input-dir",
        required=True,
        type=_non_empty_path("--input-dir"),
        metavar="DIR",
        help="原始 UFM 可观测性暂存目录路径。 取值格式：已存在的目录路径 DIR。 约束：必传非空路径。",
    )
    cli_args.add_output_dir_arg(p_norm, help_extra="默认写入 tools/project-files/99-output-info/ufm-obs-<时间>/。")
    cli_args.add_json_arg(p_norm)

    p_sum = sub.add_parser(
        "summarize",
        help="读取归一化 unhealthy_ports.json 并输出 FB10-D1 三指标与身份状态汇总。",
    )
    p_sum.add_argument(
        "--file",
        required=True,
        type=_non_empty_path("--file"),
        metavar="FILE",
        help="归一化 unhealthy_ports.json 文件路径。 取值格式：可读 JSON 文件路径 FILE。 约束：必传非空路径。",
    )
    cli_args.add_json_arg(p_sum)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        import exec_trace as _et  # type: ignore[import-not-found]

        _et.activate_for_script_cli(__file__, argv, http_root=REPO_ROOT)
    except Exception:
        pass
    try:
        if args.subcommand == "normalize-dir":
            if not args.output_dir:
                from project_pointer import tools_output_directory
                root = tools_output_directory(REPO_ROOT, "99-output-info")
                if not Path(args.input_dir).is_dir():
                    raise FileNotFoundError(f"raw UFM obs directory does not exist: {args.input_dir}")
                root.mkdir(mode=0o700, exist_ok=True)
                args.output_dir = root / datetime.now().strftime("ufm-obs-%Y%m%d-%H%M%S-%f")
            manifest = normalize_obs_dir(args.input_dir, args.output_dir)
            if args.json:
                sys.stdout.write(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
            else:
                up = manifest["unhealthy_ports_summary"]
                sys.stdout.write(
                    f"[OK] ufm-obs normalized -> {args.output_dir} "
                    f"(overall={manifest['overall_status']}, unhealthy_ports_status={up['status']}, "
                    f"total={up['total_records']}, green_zero_eligible={up['green_zero_eligible']})\n"
                )
            return 0

        if args.subcommand == "summarize":
            fpath = Path(args.file)
            status, parsed, err = loads_strict_json(fpath.read_bytes())
            if status != "complete" or not isinstance(parsed, dict):
                raise ValueError(f"invalid unhealthy_ports JSON ({err or status})")
            summary = summarize_unhealthy_ports(parsed)
            if args.json:
                sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
            else:
                sys.stdout.write(
                    f"status={summary['status']} total={summary['total_records']} "
                    f"self_switch_ports={summary['self_switch_ports']} "
                    f"peer_host_ports={summary['peer_host_ports']} "
                    f"resolved_link_ports={summary['resolved_link_ports']} "
                    f"unknown_or_unresolved={summary['unknown_or_unresolved_records']} "
                    f"green_zero_eligible={summary['green_zero_eligible']}\n"
                )
            return 0
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
