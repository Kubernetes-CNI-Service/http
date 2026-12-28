"""Layer-2 pure fact normalizer for NVUE JSON & switch collection bundles (`v3.1.25` `R25-19`).

Pure Python standard library only (zero `argparse`, zero CLI entrypoint, and zero imports
of `health_classifier`, threshold configs, HTML renderers, or legacy table-header modules).
Parses JSON via `json.loads(..., object_pairs_hook=reject_duplicate_keys)` and manages `0600`
atomic caches at `<project>/99-output-monitor/.fact-cache/<scope>/<sha256>.<NORMALIZER_VERSION>.json`.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import copy, hashlib, json, math, os, re, secrets, tarfile

NORMALIZER_VERSION = "v3.1.26-fact-1"
SCHEMA_VERSION = 1
_SCOPE_RE, _SHA256_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"), re.compile(r"^[0-9a-f]{64}$")
_CMD_SEC_RE, _SHELL_TAIL_RE = re.compile(r"^# Execute Command:\s*(.+?)\s*$", re.MULTILINE), re.compile(r"\s*2>/dev/null\s*(?:\|\|\s*true)?\s*$")
_SEP_BORDER_LINE_RE = re.compile(r"^#{10,}\s*$")
_COLLECT_FOOTER_RE = re.compile(r"(?:^|\r?\n)(?:={10,}\s*\r?\n)?#\s*Collect complete\b[\s\S]*$")
_DEV_HDR_RE, _SW_TYPE_RE = re.compile(r"^Device:\s*(\S+)\s*$", re.MULTILINE), re.compile(r"^Switch Type:\s*([A-Za-z0-9_-]+)(?:\s*\(([^)]+)\))?", re.MULTILINE)
_CTIME_RE = re.compile(r"^Collect Time:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*$", re.MULTILINE)
_MAC_SEP_RE, _MAC_HEX_RE, _NAT_RE = re.compile(r"[.:-]"), re.compile(r"^[0-9a-fA-F]{12}$"), re.compile(r"(\d+)")
_MW_RE = re.compile(r"([-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)\s*mW\b", re.IGNORECASE)
_DBM_RE, _NINF_RE = re.compile(r"(?:/\s*)?([-+]?(?:\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|inf|nan))\s*dBm\b", re.IGNORECASE), re.compile(r"(?:/\s*)?-\s*inf\s*dBm\b", re.IGNORECASE)

_VIRT_PREFIXES = ("vxlan", "vtep", "nve", "tunnel", "lo", "br", "vlan", "mgmt", "docker", "dummy", "peerlink", "svi", "cpu")
_VIRT_PORTS = frozenset({"lo", "eth0", "mgmt", "br_default", "cpu", "host", "peerlink"})
_NON_DYN_FDB = frozenset({"permanent", "static", "self", "local", "evpn", "remote", "extern_learn", "extern-learn", "router"})
_KNOWN_IF_KEYS = frozenset({"name", "interface", "type", "admin-status", "admin_status", "oper-status", "oper_status", "state", "speed", "mtu", "effective-ber", "effective_ber", "link", "phy", "stats", "counters", "lldp", "lldp_neighbors", "transceiver", "description", "ip"})
_KNOWN_LINK_KEYS = frozenset({"admin-status", "admin_status", "oper-status", "oper_status", "state", "speed", "mtu", "carrier-transitions", "carrier_transitions", "oper-status-last-change", "oper_status_last_change", "phy", "stats", "counters", "fec"})
_KNOWN_XCVR_KEYS = frozenset({"module", "present", "status", "diagnostics-status", "diagnostics_status", "vendor", "vendor-name", "part-number", "part_number", "vendor-pn", "vendor_pn", "serial-number", "serial_number", "vendor-sn", "vendor_sn", "fw-version", "fw_version", "active-firmware", "active_firmware", "firmware-version", "firmware_version", "vendor-rev", "vendor_rev", "fw_or_rev", "pn", "fw", "cable-type", "cable_type", "temperature", "temperature_c", "high-alarm-threshold", "high-warn-threshold", "high-warning-threshold", "low-warn-threshold", "low-warning-threshold", "low-alarm-threshold", "channels", "channel", "alarm", "warning", "fault", "raw_reason", "voltage", "temp-flags", "vcc-flags"})
_XCVR_NA_TOKENS = frozenset({"", "n/a", "na", "none", "-", "null"})
_SNAP_KEYS = ("schema_version", "normalizer_version", "device", "collection_quality", "config_projection_safe", "bridge_fdb", "interfaces")
_CACHE_KEYS = ("schema_version", "normalizer_version", "scope", "archive_sha256", "devices", "cache_path", "cache_hit")
_DOM_TH_KEYS = ("high_alarm", "high_warn", "low_warn", "low_alarm")


class DuplicateJsonKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys at the same object level."""
    def __init__(self, key: str, message: str | None = None) -> None:
        self.key = str(key)
        super().__init__(message or f"duplicate JSON key rejected: {self.key!r}")


def reject_duplicate_keys(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    """`json.loads` `object_pairs_hook` rejecting duplicate keys in any JSON object."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateJsonKeyError(key)
        obj[key] = value
    return obj


def loads_strict_json(raw: str | bytes) -> Any:
    """Parse UTF-8 JSON while strictly rejecting duplicate object keys."""
    return json.loads(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw), object_pairs_hook=reject_duplicate_keys)


def _nat_key(text: str) -> list[int | str]:
    return [int(p) if p.isdigit() else p.casefold() for p in _NAT_RE.split(str(text))]

def _canon_id(raw_name: str) -> str:
    cleaned = str(raw_name or "").strip().rstrip(".")
    return cleaned.split(".", 1)[0].casefold() if cleaned else "unknown"

def _norm_unicast_mac(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    hx = _MAC_SEP_RE.sub("", value.strip())
    low = hx.lower() if _MAC_HEX_RE.fullmatch(hx) else ""
    return "" if (not low or low == "000000000000" or (int(low[:2], 16) & 1) != 0) else ":".join(low[i:i + 2] for i in range(0, 12, 2))

def _to_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return value if isinstance(value, int) else (int(value) if math.isfinite(value) and value.is_integer() else None)
    s = str(value).strip().replace(",", "")
    return int(s, 10) if re.fullmatch(r"[-+]?\d+", s) else None

def _to_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    s = re.sub(r"\s*°?\s*C\s*$", "", str(value).strip(), flags=re.IGNORECASE)
    if not s or s.casefold() in {"-", "na", "n/a", "none", "null"}:
        return None
    try:
        fv = float(s)
    except ValueError:
        return None
    return fv if math.isfinite(fv) else None

def _mw_dbm(value: Any) -> tuple[float | None, float | None, bool]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return (None, float(value) if math.isfinite(float(value)) else None, float(value) == float("-inf"))
    if not isinstance(value, str) or not value.strip():
        return (None, None, False)
    s = value.strip()
    ninf = bool(_NINF_RE.search(s)) or s.casefold() in {"-inf", "-infinity"}
    m_mw, m_dbm = _MW_RE.search(s), _DBM_RE.search(s)
    mw = float(m_mw.group(1)) if m_mw and math.isfinite(float(m_mw.group(1))) else None
    dbm = (float(m_dbm.group(1)) if math.isfinite(float(m_dbm.group(1))) else None) if m_dbm else (_to_float(s) if not m_mw and not ninf else None)
    return (mw, dbm, ninf)

def _expand_sel(selector: str) -> list[str]:
    key = str(selector).strip()
    if "," not in key and not re.search(r"\d-\d", key):
        return [key]
    out: list[str] = []
    for tok in (t.strip() for t in key.split(",")):
        if (mb := re.fullmatch(r"([A-Za-z_][A-Za-z_-]*)(\d+)(?:-(\d+))?s(\d+)(?:-(\d+))?", tok)) and int(mb.group(3) or mb.group(2)) >= int(mb.group(2)) and int(mb.group(5) or mb.group(4)) >= int(mb.group(4)) and (int(mb.group(3) or mb.group(2)) - int(mb.group(2)) + 1) * (int(mb.group(5) or mb.group(4)) - int(mb.group(4)) + 1) <= 1024:
            out.extend(f"{mb.group(1)}{maj}s{mn}" for maj in range(int(mb.group(2)), int(mb.group(3) or mb.group(2)) + 1) for mn in range(int(mb.group(4)), int(mb.group(5) or mb.group(4)) + 1))
        elif (mr := re.fullmatch(r"([A-Za-z_][A-Za-z_-]*)(\d+)(?:-(\d+))?", tok)) and int(mr.group(3) or mr.group(2)) >= int(mr.group(2)) and (int(mr.group(3) or mr.group(2)) - int(mr.group(2)) + 1) <= 1024:
            out.extend(f"{mr.group(1)}{num}" for num in range(int(mr.group(2)), int(mr.group(3) or mr.group(2)) + 1))
        else:
            return [key]
    return out or [key]


class _KeyedMappingMixin(Mapping[str, Any]):
    _KEYS = ()
    def __getitem__(self, key: str) -> Any:
        if key == "cache_path" and "cache_path" in self._KEYS:
            return str(getattr(self, "cache_path"))
        if key in self._KEYS:
            return getattr(self, key)
        raise KeyError(key)
    def __iter__(self) -> Iterator[str]:
        return iter(self._KEYS)
    def __len__(self) -> int:
        return len(self._KEYS)


@dataclass(frozen=True)
class SwitchFactSnapshot(_KeyedMappingMixin):
    """Immutable Layer-2 pure fact snapshot supporting both attribute and Mapping access."""
    _KEYS = _SNAP_KEYS
    schema_version: int
    normalizer_version: str
    device: dict[str, Any]
    collection_quality: dict[str, Any]
    config_projection_safe: dict[str, Any]
    bridge_fdb: list[dict[str, Any]]
    interfaces: dict[str, dict[str, Any]]
    def to_dict(self) -> dict[str, Any]:
        return {k: copy.deepcopy(getattr(self, k)) for k in _SNAP_KEYS}
    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> SwitchFactSnapshot:
        return cls(int(doc.get("schema_version", SCHEMA_VERSION)), str(doc.get("normalizer_version") or NORMALIZER_VERSION), copy.deepcopy(dict(doc.get("device") or {})), copy.deepcopy(dict(doc.get("collection_quality") or {})), copy.deepcopy(dict(doc.get("config_projection_safe") or {})), copy.deepcopy(list(doc.get("bridge_fdb") or [])), copy.deepcopy(dict(doc.get("interfaces") or {})))


@dataclass(frozen=True)
class FactCacheBundle(_KeyedMappingMixin):
    """Versioned archive-level cache container holding per-switch `SwitchFactSnapshot` entries."""
    _KEYS = _CACHE_KEYS
    schema_version: int
    normalizer_version: str
    scope: str
    archive_sha256: str
    devices: dict[str, SwitchFactSnapshot]
    cache_path: Path
    cache_hit: bool
    def to_cache_dict(self) -> dict[str, Any]:
        return {"schema_version": self.schema_version, "normalizer_version": self.normalizer_version, "scope": self.scope, "archive_sha256": self.archive_sha256, "devices": {did: snap.to_dict() for did, snap in sorted(self.devices.items())}}


def _parse_uptime(raw: Any) -> int | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return int(raw) if raw >= 0 and math.isfinite(float(raw)) else None
    text = str(raw or "").strip()
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return int(float(text))
    total, hit = 0, False
    for pat, mult in ((r"(\d+)\s*week", 604800), (r"(\d+)\s*day", 86400), (r"(\d+)\s*hour", 3600), (r"(\d+)\s*min", 60), (r"(\d+)\s*sec", 1)):
        if m := re.search(pat, text, re.IGNORECASE):
            total, hit = total + int(m.group(1)) * mult, True
    if mh := re.search(r"(?:,\s*|\b)(\d+):(\d{2})(?::(\d{2}))?\b", text):
        total, hit = total + int(mh.group(1)) * 3600 + int(mh.group(2)) * 60 + int(mh.group(3) or 0), True
    return total if hit else None


def _norm_fec(val: Any) -> str:
    if isinstance(val, bool):
        return "off" if val is False else "on"
    s = str(val).strip()
    return s.lower() if s.casefold() in {"off", "on", "auto", "rs", "baser", "none"} else s


def _norm_cfg_tree(node: Any, *, pk: str = "") -> Any:
    if isinstance(node, list):
        return [_norm_cfg_tree(i, pk=pk) for i in node]
    if not isinstance(node, Mapping):
        return _norm_fec(node) if (pk == "fec" and node is not None) else copy.deepcopy(node)
    return {(sk := (f"{rk // 60}:{rk % 60}" if pk == "route-target" and isinstance(rk, int) and not isinstance(rk, bool) else str(rk))): _norm_cfg_tree(rv, pk=sk) for rk, rv in node.items()}


def _extract_cfg_safe(raw_cfg: Any) -> dict[str, Any]:
    sdict: dict[str, Any] = {}
    if isinstance(raw_cfg, list):
        for item in raw_cfg:
            if isinstance(item, Mapping) and isinstance(item.get("set"), Mapping):
                sdict.update(_norm_cfg_tree(item["set"]))
    elif isinstance(raw_cfg, Mapping):
        sdict = _norm_cfg_tree(raw_cfg["set"] if isinstance(raw_cfg.get("set"), Mapping) else raw_cfg)

    def _scan_rt(sub: Any, bkt: set[str]) -> None:
        if isinstance(sub, Mapping):
            for k, v in sub.items():
                if k == "route-target" and isinstance(v, Mapping):
                    bkt.update(s for rk in v.keys() if (s := (f"{rk // 60}:{rk % 60}" if isinstance(rk, int) and not isinstance(rk, bool) else str(rk).strip())))
                else:
                    _scan_rt(v, bkt)
        elif isinstance(sub, list):
            for item in sub:
                _scan_rt(item, bkt)

    vrf_rts: dict[str, list[str]] = {}
    for vn, vb in (sdict["vrf"].items() if isinstance(sdict.get("vrf"), Mapping) else ()):
        found: set[str] = set()
        _scan_rt(vb, found)
        if found:
            vrf_rts[str(vn)] = sorted(found, key=_nat_key)

    port_fec: dict[str, str] = {}
    for sel, ib in (sdict["interface"].items() if isinstance(sdict.get("interface"), Mapping) else ()):
        if isinstance(ib, Mapping) and (rf := (ib["link"].get("fec") if isinstance(ib.get("link"), Mapping) else ib.get("fec"))) is not None:
            fs = _norm_fec(rf)
            for p in _expand_sel(str(sel)):
                port_fec[p] = fs
    return {"vrf_route_targets_str_keys": vrf_rts, "port_fec_mode": dict(sorted(port_fec.items(), key=lambda kv: _nat_key(kv[0]))), "nvue_set": sdict}


def _is_phys_port(port_name: str) -> bool:
    p = str(port_name or "").strip()
    low = p.casefold()
    return bool(p) and low not in _VIRT_PORTS and not low.startswith(_VIRT_PREFIXES) and not low.startswith("bond")


def _extract_fdb(fdb_json: Any, mac_tbl: Any, bonds: Mapping[str, Sequence[str]]) -> list[dict[str, Any]]:
    by_pm: dict[tuple[str, str], dict[str, Any]] = {}

    def _rec(rport: Any, rmac: Any, rvlan: Any, src: str) -> None:
        p = str(rport or "").strip()
        if p.casefold().startswith("bond"):
            sl = bonds.get(p.casefold()) or bonds.get(p) or ()
            p = str(sl[0]) if len(sl) == 1 and _is_phys_port(sl[0]) else ""
        elif not _is_phys_port(p):
            p = ""
        if p and (mac := _norm_unicast_mac(rmac)):
            vl = _to_int(rvlan)
            if (p, mac) not in by_pm:
                by_pm[(p, mac)] = {"port": p, "mac": mac, "vlan": vl, "source": src}
            elif by_pm[(p, mac)]["vlan"] is None and vl is not None:
                by_pm[(p, mac)]["vlan"] = vl

    for e in (fdb_json if isinstance(fdb_json, list) else ()):
        if isinstance(e, Mapping) and not any(e.get(k) for k in ("dst", "vni", "nhid", "remote_vtep", "remote-vtep", "extern_learn", "self", "permanent", "local")):
            fl = {str(f).strip().casefold() for f in e["flags"]} if isinstance(e.get("flags"), list) else set()
            if str(e.get("state") or "").strip().casefold() not in _NON_DYN_FDB and not (fl & _NON_DYN_FDB):
                _rec(e.get("ifname") or e.get("port") or e.get("dev"), e.get("mac"), e.get("vlan"), "bridge_fdb_json")

    def _insp_nvue(mv: Any, e: Mapping[str, Any], iv: Any) -> None:
        if any(e.get(rk) for rk in ("dst", "remote-vtep", "remote_vtep", "vtep", "remote-ip", "extern-learn", "extern_learn")) or str(e.get("entry-type") or e.get("type") or e.get("state") or "").strip().casefold() in _NON_DYN_FDB:
            return
        rf = e.get("flags")
        if (isinstance(rf, Mapping) and ({k.casefold() for k, fv in rf.items() if fv is not False} & _NON_DYN_FDB)) or (isinstance(rf, list) and ({str(x).strip().casefold() for x in rf} & _NON_DYN_FDB)):
            return
        rp = next(iter(e["interface"].keys())) if isinstance(e.get("interface"), Mapping) and len(e["interface"]) == 1 else (e.get("interface") or e.get("port") or e.get("ifname"))
        rv = next(iter(e["vlan"].keys())) if isinstance(e.get("vlan"), Mapping) and len(e["vlan"]) == 1 else e.get("vlan", iv)
        _rec(rp, mv, rv, "nvue_mac_table_json")

    def _walk(node: Any, iv: Any = None) -> None:
        if isinstance(node, list):
            for it in node:
                if isinstance(it, Mapping):
                    _insp_nvue(it.get("mac"), it, iv)
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if (mc := _norm_unicast_mac(k)) and isinstance(v, Mapping):
                    _insp_nvue(mc, v, iv)
                elif k in {"mac-table", "mac", "entries", "vlan"} and isinstance(v, (Mapping, list)):
                    _walk(v, iv)
                elif re.fullmatch(r"\d+", str(k)) and isinstance(v, (Mapping, list)):
                    _walk(v, int(k))

    _walk(mac_tbl)
    return [by_pm[k] for k in sorted(by_pm.keys(), key=lambda pair: (_nat_key(pair[0]), pair[1]))]


def _parse_lldp_map(lldp_json: Any) -> dict[str, list[dict[str, Any]]]:
    by_if: dict[str, list[dict[str, Any]]] = {}

    def _one(rn: Mapping[str, Any], fh: str = "", fr: str = "") -> dict[str, Any]:
        rh, cid, ctype, sdescr, mips = str(rn.get("remote_host") or rn.get("remote-host") or rn.get("system-name") or fh or "").strip(), "", "", "", []
        if isinstance(ch := rn.get("chassis"), Mapping):
            for cn, cv in ([("", ch)] if ("id" in ch or "descr" in ch) else list(ch.items())):
                if cn and not rh and str(cn).strip() != "id":
                    rh = str(cn).strip()
                if isinstance(cv, Mapping):
                    if isinstance(ib := cv.get("id"), Mapping):
                        cid, ctype = str(ib.get("value") or "").strip(), str(ib.get("type") or "").strip()
                    sdescr = str(cv.get("descr") or "").strip()
                    rips = cv.get("mgmt-ip")
                    mips = [str(x).strip() for x in rips if str(x).strip()] if isinstance(rips, list) else ([str(rips).strip()] if rips else [])
        cid = cid or str(rn.get("chassis_id") or rn.get("chassis-id") or "").strip()
        pb = rn.get("port")
        pid = str((pb["id"].get("value") if isinstance(pb.get("id"), Mapping) else pb.get("id")) or "").strip() if isinstance(pb, Mapping) else ""
        pds = str(pb.get("descr") or "").strip() if isinstance(pb, Mapping) else ""
        pid = pid or str(rn.get("remote_port_id") or rn.get("remote-port-id") or rn.get("remote_port") or rn.get("remote-port") or "").strip()
        pds = pds or str(rn.get("remote_port_descr") or rn.get("remote-port-descr") or "").strip()
        ep = pid if (pid and not _norm_unicast_mac(pid)) else (pds or pid)
        return {"remote_host": rh, "remote_port": ep, "remote_port_id": pid or ep, "remote_port_descr": pds, "chassis_id": cid, "chassis_id_type": ctype, "mgmt_ips": mips, "sys_descr": sdescr, "rid": str(rn.get("rid") or fr or "").strip()}

    def _add(ifn: str, rec: dict[str, Any]) -> None:
        if ifn and any((rec["remote_host"], rec["remote_port"], rec["chassis_id"])):
            bkt = by_if.setdefault(ifn, [])
            sig = (rec["remote_host"], rec["remote_port"], rec["chassis_id"], rec["rid"])
            if not any((x["remote_host"], x["remote_port"], x["chassis_id"], x["rid"]) == sig for x in bkt):
                bkt.append(rec)

    root = lldp_json["lldp"] if isinstance(lldp_json, Mapping) and "lldp" in lldp_json else lldp_json
    ic = root["interface"] if isinstance(root, Mapping) and "interface" in root else root
    pairs = [p for it in ic if isinstance(it, Mapping) for p in it.items()] if isinstance(ic, list) else (list(ic.items()) if isinstance(ic, Mapping) else [])
    for ifn, rv in pairs:
        if isinstance(rv, list):
            for el in rv:
                if isinstance(el, Mapping):
                    _add(str(ifn), _one(el))
        elif isinstance(rv, Mapping):
            nm = rv.get("neighbor") or rv.get("neighbors")
            if isinstance(nm, Mapping):
                for nk, nv in nm.items():
                    if isinstance(nv, Mapping):
                        _add(str(ifn), _one(nv, fh=str(nk), fr=str(nk)))
            elif isinstance(nm, list):
                for idx, nv in enumerate(nm, 1):
                    if isinstance(nv, Mapping):
                        _add(str(ifn), _one(nv, fr=str(idx)))
            else:
                _add(str(ifn), _one(rv))
    return by_if


def _parse_xcvr_mod(mod_name: str, rm: Mapping[str, Any]) -> dict[str, Any]:
    tb = rm.get("temperature")
    tc = _to_float(tb.get("temperature", tb.get("current", tb.get("value")))) if isinstance(tb, Mapping) else _to_float(rm.get("temperature_c", tb))

    def _th_lookup_temp(tk: str) -> float | None:
        hk = f"{tk.replace('_', '-')}-threshold"
        hk_alt = f"{tk.replace('_warn', '_warning').replace('_', '-')}-threshold"
        if isinstance(tb, Mapping):
            return _to_float(tb.get(hk, tb.get(hk_alt, tb.get(tk))))
        return _to_float(rm.get(hk, rm.get(hk_alt)))

    tth = {tk: _th_lookup_temp(tk) for tk in _DOM_TH_KEYS}

    def _ch(cn: int, d: str, dobj: Mapping[str, Any], lobj: Mapping[str, Any]) -> dict[str, Any]:
        mw, dbm, ninf = _mw_dbm(dobj.get("power", dobj.get("power_dbm", dobj.get("value"))))
        mw = _to_float(dobj.get("power_mw")) if (mw is None and "power_mw" in dobj) else mw
        dbm = _to_float(dobj.get("power_dbm")) if (dbm is None and "power_dbm" in dobj) else dbm
        rth = dobj["thresholds_dbm"] if isinstance(dobj.get("thresholds_dbm"), Mapping) else {}

        def _th_dbm_lookup(tk: str) -> float | None:
            if tk in rth:
                return _to_float(rth[tk])
            hk = f"{tk.replace('_', '-')}-threshold"
            hk_alt = f"{tk.replace('_warn', '_warning').replace('_', '-')}-threshold"
            return _mw_dbm(dobj.get(hk, dobj.get(hk_alt)))[1]

        th_dbm = {tk: _th_dbm_lookup(tk) for tk in _DOM_TH_KEYS}
        rnf = dobj.get("native_flags")
        al, wn = (bool(rnf.get("alarm")), bool(rnf.get("warning"))) if isinstance(rnf, Mapping) else (False, False)
        rsn = [str(rnf["raw_reason"])] if (isinstance(rnf, Mapping) and rnf.get("raw_reason")) else []
        for fk, is_al in ((f"{d}-los", True), (f"{d}_los", True), (f"{d}-fault", True), (f"{d}_fault", True), (f"{d}-cdr-lol", True), ("high-alarm", True), ("low-alarm", True), ("high-warn", False), ("low-warn", False), ("high-warning", False), ("low-warning", False)):
            fv = dobj.get(fk, lobj.get(fk))
            if fv is True or str(fv or "").strip().casefold() in {"true", "alarm", "warn", "on", "yes"}:
                al, wn = (True, wn) if is_al else (al, True)
                norm_rsn = fk.replace("-warning", "-warn").replace("-", "_")
                if norm_rsn not in rsn:
                    rsn.append(norm_rsn)
        raw_ch_al = str(dobj.get("alarm") or "").strip()
        if raw_ch_al and raw_ch_al.casefold() not in {"off", "false", "none", "ok", "normal", "n/a", "na"}:
            al = True
            if f"alarm_{raw_ch_al.lower()}" not in rsn:
                rsn.append(f"alarm_{raw_ch_al.lower()}")
        if ninf and f"{d}_no_light" not in rsn:
            rsn.append(f"{d}_no_light")
        return {"channel": cn, "lane": f"CH{cn}", "direction": d, "power_mw": mw, "power_dbm": dbm, "thresholds_dbm": th_dbm, "native_flags": {"alarm": al, "warning": wn, "raw_reason": ",".join(rsn)}}

    chs: list[dict[str, Any]] = []
    if isinstance(rc := rm.get("channels"), list):
        chs.extend(_ch(_to_int(ci.get("channel")) or i, str(ci.get("direction") or "rx").strip().lower(), ci, ci) for i, ci in enumerate(rc, 1) if isinstance(ci, Mapping))
    elif isinstance(rc, Mapping):
        for ck, cv in sorted(rc.items(), key=lambda kv: _nat_key(str(kv[0]))):
            if isinstance(cv, Mapping):
                cn = int(m.group(1)) if (m := re.search(r"(\d+)", str(ck))) else 1
                chs.extend(_ch(cn, dn, cv[dk], cv) for dn, dk in (("rx", "rx-power"), ("tx", "tx-power")) if isinstance(cv.get(dk), Mapping))
    for k, v in sorted(rm.items(), key=lambda kv: _nat_key(str(kv[0]))):
        if (mc := re.match(r"^channel[-_](\d+)$", str(k), re.IGNORECASE)) and isinstance(v, Mapping):
            chs.extend(_ch(int(mc.group(1)), dn, v[dk], v) for dn, dk in (("rx", "rx-power"), ("tx", "tx-power")) if isinstance(v.get(dk), Mapping))

    unm = {str(k): copy.deepcopy(v) for k, v in rm.items() if str(k) not in _KNOWN_XCVR_KEYS and not re.match(r"^channel[-_]\d+$", str(k), re.IGNORECASE)}
    diag_fold = str(rm.get("diagnostics-status") or rm.get("diagnostics_status") or "").strip().casefold()
    pres = rm["present"] if isinstance(rm.get("present"), bool) else (str(rm.get("status") or "").strip().casefold() not in {"absent", "removed", "not present", "non present"} and "non present" not in diag_fold)

    def _pick_xcvr_tok(*keys: str) -> str:
        for k_cand in keys:
            if k_cand in rm:
                sv = _unwrap_nvue_scalar(rm[k_cand])
                if sv and sv.casefold() not in _XCVR_NA_TOKENS:
                    return sv
        return ""

    pn_val = (_pick_xcvr_tok("vendor-pn", "vendor_pn", "part-number", "part_number", "pn") or "-") if pres else "-"
    # R26-11: FW priority is fw-version -> active-firmware -> firmware-version -> vendor-rev -> "-" (NEVER CMIS revision-compliance!)
    fw_val = (_pick_xcvr_tok("fw-version", "fw_version", "active-firmware", "active_firmware", "firmware-version", "firmware_version", "vendor-rev", "vendor_rev", "fw_or_rev", "fw") or "-") if pres else "-"
    mal, mwn = any(c["native_flags"]["alarm"] for c in chs) or bool(rm.get("alarm") or rm.get("fault")), any(c["native_flags"]["warning"] for c in chs) or bool(rm.get("warning"))
    return {
        "module": mod_name, "present": bool(pres), "vendor": str(rm.get("vendor") or rm.get("vendor-name") or "").strip(),
        "part_number": pn_val, "fw_or_rev": fw_val, "pn": pn_val, "fw": fw_val,
        "serial_number": str(rm.get("serial_number") or rm.get("serial-number") or rm.get("vendor-sn") or rm.get("vendor_sn") or "").strip(),
        "cable_type": str(rm.get("cable_type") or rm.get("cable-type") or "").strip(), "temperature_c": tc, "temperature_thresholds_c": tth,
        "native_flags": {"alarm": mal, "warning": mwn, "raw_reason": ";".join(c["native_flags"]["raw_reason"] for c in chs if c["native_flags"]["raw_reason"])},
        "channels": chs, "unmapped_raw_fields": unm,
    }


def _mod_for_if(ifname: str) -> str:
    low = ifname.strip().lower()
    m = re.match(r"^(swp\d+|sw\d+|acp\d+|fnm\d+)(?:$|[sp]\d+)", low)
    return m.group(1) if m else low


def _parse_cli_if_table(text: str) -> dict[str, dict[str, Any]]:
    lines = text.splitlines()
    hi = next((i for i, ln in enumerate(lines) if "Interface" in ln and ("Oper Status" in ln or "State" in ln)), None)
    if hi is None or hi + 1 >= len(lines) or len(st := [s.start() for s in re.finditer(r"-+", lines[hi + 1])]) < 2:
        return {}
    col = lambda s, i: s[st[i]:(st[i + 1] if i + 1 < len(st) else len(s))].strip() if i < len(st) and st[i] < len(s) else ""
    hdrs = [col(lines[hi], i).casefold() for i in range(len(st))]
    out: dict[str, dict[str, Any]] = {}
    for ln in lines[hi + 2:]:
        if ln.startswith(("#", "=")):
            break
        if ifn := col(ln, 0):
            rm = {hdrs[i]: col(ln, i) for i in range(len(st))}
            rh, rp = rm.get("remote host", ""), rm.get("remote port", "")
            nbrs = [{"remote_host": rh, "remote_port": rp, "remote_port_id": rp, "remote_port_descr": "", "chassis_id": "", "chassis_id_type": "", "mgmt_ips": [], "sys_descr": "", "rid": "1"}] if (rh and rh.casefold() not in {"-", "na", "n/a", "none"}) else []
            out[ifn] = {"admin-status": rm.get("admin status", ""), "oper-status": rm.get("oper status") or rm.get("state", ""), "speed": rm.get("speed", ""), "mtu": _to_int(rm.get("mtu")), "type": rm.get("type", ""), "lldp_neighbors": nbrs}
    return out


def _clean_info_section_body(raw_slice: str) -> str:
    s = _COLLECT_FOOTER_RE.sub("", raw_slice)
    lines = s.splitlines()
    while lines and (not lines[0].strip() or _SEP_BORDER_LINE_RE.fullmatch(lines[0].lstrip())):
        lines.pop(0)
    while lines and (not lines[-1].strip() or _SEP_BORDER_LINE_RE.fullmatch(lines[-1].lstrip())):
        lines.pop()
    return "\n".join(lines).strip()


def _parse_yaml_cfg_safe(text: str) -> dict[str, Any]:
    vrf_rts: dict[str, set[str]] = {}
    port_fec: dict[str, str] = {}
    nvue_if: dict[str, dict[str, Any]] = {}
    stack: list[tuple[int, str]] = []
    for raw_ln in text.splitlines():
        if not raw_ln.strip() or raw_ln.lstrip().startswith("#"):
            continue
        nv_m = re.match(r"^\s*nv\s+set\s+(.+?)\s*$", raw_ln)
        if nv_m:
            toks = nv_m.group(1).split()
            if len(toks) >= 4 and toks[0] == "interface" and "fec" in toks:
                fi = toks.index("fec")
                if fi + 1 < len(toks):
                    fs = _norm_fec(toks[fi + 1])
                    nvue_if.setdefault(toks[1], {}).setdefault("link", {})["fec"] = fs
                    for p in _expand_sel(toks[1]):
                        port_fec[p] = fs
            elif len(toks) >= 5 and toks[0] == "interface" and toks[2] == "bond" and toks[3] == "member":
                nvue_if.setdefault(toks[1], {}).setdefault("bond", {}).setdefault("member", {})[toks[4]] = {}
            elif len(toks) >= 4 and toks[0] == "vrf" and "route-target" in toks:
                ri = toks.index("route-target")
                if ri + 1 < len(toks):
                    rk = toks[ri + 1].strip("'\"")
                    rt_s = f"{int(rk) // 60}:{int(rk) % 60}" if rk.isdigit() else rk
                    vrf_rts.setdefault(toks[1], set()).add(rt_s)
            continue
        ind = len(raw_ln) - len(raw_ln.lstrip(" "))
        stripped = re.sub(r"^-\s+", "", raw_ln.strip())
        if ":" not in stripped:
            continue
        k_part, v_part = stripped.split(":", 1)
        k_clean = k_part.strip().strip("'\"")
        v_clean = v_part.strip()
        while stack and stack[-1][0] >= ind:
            stack.pop()
        path_keys = [k for _, k in stack]
        if k_clean == "fec" and v_clean and v_clean != "{}" and "interface" in path_keys:
            ii = path_keys.index("interface")
            if ii + 1 < len(path_keys):
                sel = path_keys[ii + 1]
                raw_v: Any = False if v_clean.casefold() == "false" else (True if v_clean.casefold() == "true" else v_clean.strip("'\""))
                fs = _norm_fec(raw_v)
                nvue_if.setdefault(sel, {}).setdefault("link", {})["fec"] = fs
                for p in _expand_sel(sel):
                    port_fec[p] = fs
        elif "vrf" in path_keys and "route-target" in path_keys and path_keys[-1] == "route-target":
            vi = path_keys.index("vrf")
            if vi + 1 < len(path_keys) and k_clean:
                rt_s = f"{int(k_clean) // 60}:{int(k_clean) % 60}" if k_clean.isdigit() else k_clean
                vrf_rts.setdefault(path_keys[vi + 1], set()).add(rt_s)
        elif "interface" in path_keys and "bond" in path_keys and path_keys[-1] == "member" and k_clean:
            ii = path_keys.index("interface")
            if ii + 1 < len(path_keys):
                nvue_if.setdefault(path_keys[ii + 1], {}).setdefault("bond", {}).setdefault("member", {})[k_clean] = {}
        if not v_clean or v_clean == "{}":
            stack.append((ind, k_clean))
    nvue_set: dict[str, Any] = {}
    if nvue_if:
        nvue_set["interface"] = nvue_if
    return {
        "vrf_route_targets_str_keys": {vn: sorted(rts, key=_nat_key) for vn, rts in vrf_rts.items() if rts},
        "port_fec_mode": dict(sorted(port_fec.items(), key=lambda kv: _nat_key(kv[0]))),
        "nvue_set": nvue_set,
    }


def _parse_cli_xcvr_detail(text: str) -> dict[str, dict[str, Any]]:
    mods: dict[str, dict[str, Any]] = {}
    cur_mod, cur_mod_sub, cur_ch, cur_dir = "", "", "", ""
    mod_sub_indent, ch_indent, dir_indent = -1, -1, -1
    for raw_ln in text.splitlines():
        if not raw_ln.strip() or raw_ln.lstrip().startswith(("#", "$", "=")):
            continue
        ind = len(raw_ln) - len(raw_ln.lstrip(" "))
        s = raw_ln.strip()
        if ind == 0:
            hm = re.match(r"^(?:Port\s+)?(swp\d+(?:s\d+)?|sw\d+(?:p\d+)?|acp\d+(?:p\d+)?|fnm\d+(?:p\d+)?)\s*:?\s*$", s, re.IGNORECASE)
            cur_mod = _mod_for_if(hm.group(1)) if hm else ""
            cur_mod_sub = cur_ch = cur_dir = ""
            mod_sub_indent = ch_indent = dir_indent = -1
            if cur_mod:
                mods.setdefault(cur_mod, {})
            continue
        if not cur_mod:
            continue
        if cur_dir and ind <= dir_indent:
            cur_dir = ""
            dir_indent = -1
        if cur_ch and ind < ch_indent:
            cur_ch = cur_dir = ""
            ch_indent = dir_indent = -1
        if cur_mod_sub and ind <= mod_sub_indent:
            cur_mod_sub = ""
            mod_sub_indent = -1
        cm = re.match(r"^(channel[-_]\d+)\s*:?\s*$", s, re.IGNORECASE)
        if cm:
            cur_ch = cm.group(1).lower().replace("_", "-")
            ch_indent = ind
            cur_dir = cur_mod_sub = ""
            dir_indent = mod_sub_indent = -1
            mods[cur_mod].setdefault(cur_ch, {})
            continue
        dm = re.match(r"^(rx-power|tx-power)\s*:?\s*$", s, re.IGNORECASE)
        if dm and cur_ch:
            cur_dir = dm.group(1).lower()
            dir_indent = ind
            mods[cur_mod][cur_ch].setdefault(cur_dir, {})
            continue
        if ":" not in s:
            continue
        k_raw, v_raw = s.split(":", 1)
        k, v = k_raw.strip().lower(), v_raw.strip()
        if not v:
            if cur_ch:
                cur_dir = "__skip__"
                dir_indent = ind
            elif k == "channel":
                cur_mod_sub = ""
                mod_sub_indent = -1
            elif k == "temperature":
                cur_ch = cur_dir = ""
                cur_mod_sub = "temperature"
                mod_sub_indent = ind
                if not isinstance(mods[cur_mod].get("temperature"), dict):
                    mods[cur_mod]["temperature"] = {}
            elif k == "temp-flags":
                cur_ch = cur_dir = ""
                cur_mod_sub = "temp-flags"
                mod_sub_indent = ind
            else:
                cur_ch = cur_dir = ""
                cur_mod_sub = "__skip__"
                mod_sub_indent = ind
            continue
        k_norm = re.sub(r"-thresh$", "-threshold", k)
        k_norm = re.sub(r"^(high|low)-warning-threshold$", r"\1-warn-threshold", k_norm)
        if cur_ch and cur_dir:
            if cur_dir != "__skip__":
                mods[cur_mod][cur_ch][cur_dir][k_norm] = v
        elif cur_ch:
            mods[cur_mod][cur_ch][k_norm] = v
        elif cur_mod_sub == "temperature":
            mods[cur_mod]["temperature"][k_norm] = v
        elif cur_mod_sub == "temp-flags":
            if v.casefold() in {"true", "on", "yes", "alarm", "warn"}:
                if "alarm" in k_norm:
                    mods[cur_mod]["alarm"] = True
                elif "warn" in k_norm:
                    mods[cur_mod]["warning"] = True
        elif not cur_mod_sub:
            if k_norm == "temperature" and isinstance(mods[cur_mod].get("temperature"), dict):
                mods[cur_mod]["temperature"]["temperature"] = v
            else:
                mods[cur_mod][k_norm] = v
    return mods


def _parse_cli_kv_section(text: str) -> dict[str, str]:
    lines = text.splitlines()
    sep_idx = next(
        (i for i, ln in enumerate(lines) if re.match(r"^\s*-{3,}\s+-{3,}\s*$", ln)),
        None,
    )
    out: dict[str, str] = {}
    if sep_idx is not None:
        spans = [m.start() for m in re.finditer(r"-+", lines[sep_idx])]
        if len(spans) >= 2:
            c0, c1 = spans[0], spans[1]
            cur_grp, grp_ind = "", -1
            for ln in lines[sep_idx + 1:]:
                if not ln.strip() or ln.lstrip().startswith(("#", "=")):
                    continue
                raw_k_slice = ln[c0:c1] if len(ln) >= c1 else ln[c0:]
                ind = len(raw_k_slice) - len(raw_k_slice.lstrip(" "))
                k_raw = raw_k_slice.strip()
                v_raw = ln[c1:].strip() if len(ln) > c1 else ""
                if not k_raw:
                    continue
                k_norm = re.sub(r"[\s_]+", "-", k_raw.lower()).strip(":")
                if not v_raw:
                    cur_grp, grp_ind = k_norm, ind
                    continue
                if cur_grp and ind <= grp_ind:
                    cur_grp, grp_ind = "", -1
                if cur_grp:
                    out.setdefault(f"{cur_grp}.{k_norm}", v_raw)
                    out.setdefault(k_norm, v_raw)
                else:
                    out[k_norm] = v_raw
            return out

    cur_grp, grp_ind = "", -1
    for ln in lines:
        if not ln.strip() or ln.lstrip().startswith(("#", "=")) or re.match(r"^\s*-{3,}(\s+-{3,})*\s*$", ln):
            continue
        if ln.strip().casefold() == "operational":
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        s = ln.strip()
        if ":" in s and not re.match(r"^\S+\s{2,}", s):
            k_part, v_part = s.split(":", 1)
            k_norm = re.sub(r"[\s_]+", "-", k_part.strip().lower())
            v_clean = v_part.strip()
            if not v_clean:
                cur_grp, grp_ind = k_norm, ind
                continue
            if cur_grp and ind <= grp_ind:
                cur_grp, grp_ind = "", -1
            if cur_grp:
                out.setdefault(f"{cur_grp}.{k_norm}", v_clean)
                out.setdefault(k_norm, v_clean)
            else:
                out[k_norm] = v_clean
        else:
            parts = re.split(r"\s{2,}", s, maxsplit=1)
            if len(parts) < 2:
                parts = s.split(None, 1)
            if len(parts) == 2:
                k_norm = re.sub(r"[\s_]+", "-", parts[0].strip().lower()).rstrip(":")
                v_clean = parts[1].strip()
                if cur_grp and ind <= grp_ind:
                    cur_grp, grp_ind = "", -1
                if v_clean:
                    if cur_grp:
                        out.setdefault(f"{cur_grp}.{k_norm}", v_clean)
                        out.setdefault(k_norm, v_clean)
                    else:
                        out[k_norm] = v_clean
    return out


def _unwrap_nvue_scalar(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return ""
    if isinstance(val, (int, float)):
        return str(val).strip() if math.isfinite(float(val)) else ""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, Mapping):
        for sub_k in ("operational", "value", "actual", "applied"):
            if sub_k in val:
                inner = _unwrap_nvue_scalar(val[sub_k])
                if inner:
                    return inner
        if len(val) == 1:
            only_k, only_v = next(iter(val.items()))
            if only_v == {}:
                return str(only_k).strip()
    return ""


def _lookup_nvue_field(obj: Mapping[str, Any] | None, *keys: str) -> tuple[str, str]:
    if not isinstance(obj, Mapping) or not obj:
        return "", ""
    norm_top = {re.sub(r"[\s_]+", "-", str(k).strip().lower()): v for k, v in obj.items()}
    oper_sub = obj.get("operational")
    norm_oper = (
        {re.sub(r"[\s_]+", "-", str(k).strip().lower()): v for k, v in oper_sub.items()}
        if isinstance(oper_sub, Mapping)
        else {}
    )
    img_sub = obj.get("image") or (oper_sub.get("image") if isinstance(oper_sub, Mapping) else None)
    norm_img = (
        {re.sub(r"[\s_]+", "-", str(k).strip().lower()): v for k, v in img_sub.items()}
        if isinstance(img_sub, Mapping)
        else {}
    )
    for raw_k in keys:
        nk = re.sub(r"[\s_]+", "-", raw_k.strip().lower())
        if nk in norm_top and (sv := _unwrap_nvue_scalar(norm_top[nk])):
            return nk, sv
        if nk in norm_oper and (sv := _unwrap_nvue_scalar(norm_oper[nk])):
            return f"operational.{nk}", sv
        if nk.startswith("image.") and (ik := nk[len("image."):]) in norm_img and (sv := _unwrap_nvue_scalar(norm_img[ik])):
            return nk, sv
    return "", ""


def normalize_switch_facts(
    raw_input: str | bytes | Mapping[str, Any],
    *,
    canonical_id: str | None = None,
    collected_epoch: int | float | None = None,
    strict_duplicate_keys: bool = False,
) -> SwitchFactSnapshot:
    """Normalize raw switch JSON bundle, command map, or `.info` text into `SwitchFactSnapshot`."""
    dup_rej, miss_cmds, fail_cmds, cmd_json, cmd_text = [], [], [], {}, {}
    hdr_dev, hdr_swt, hdr_mod = "", "", ""
    eff_ep: int | None = int(collected_epoch) if isinstance(collected_epoch, (int, float)) and not isinstance(collected_epoch, bool) else None

    def _try_json(cname: str, payload: Any) -> Any:
        if isinstance(payload, (Mapping, list)):
            return payload
        if not isinstance(payload, (str, bytes, bytearray)):
            return None
        s = (payload.decode("utf-8", errors="replace") if isinstance(payload, (bytes, bytearray)) else payload).strip()
        if not s:
            if cname not in miss_cmds:
                miss_cmds.append(cname)
            return None
        if not s.startswith(("{", "[")):
            return None
        try:
            return loads_strict_json(s)
        except DuplicateJsonKeyError as exc:
            if strict_duplicate_keys:
                raise
            dup_rej.append(f"{cname}:{exc.key}" if cname else exc.key)
            if cname and cname not in fail_cmds:
                fail_cmds.append(cname)
            return None
        except ValueError:
            if ("-o json" in cname or " -j " in cname or "-f json" in cname) and cname not in fail_cmds:
                fail_cmds.append(cname)
            return None

    raw_input = raw_input.decode("utf-8", errors="replace") if isinstance(raw_input, (bytes, bytearray)) else raw_input
    if isinstance(raw_input, str):
        if raw_input.strip().startswith("{"):
            pt = _try_json("bundle_json", raw_input.strip())
            raw_map: Mapping[str, Any] = pt if isinstance(pt, Mapping) else {}
        else:
            hdr_dev = md.group(1).strip() if (md := _DEV_HDR_RE.search(raw_input)) else ""
            hdr_swt, hdr_mod = ((ms.group(1) or "").strip(), (ms.group(2) or "").strip()) if (ms := _SW_TYPE_RE.search(raw_input)) else ("", "")
            if eff_ep is None and (mc := _CTIME_RE.search(raw_input)):
                try:
                    eff_ep = int(datetime.strptime(mc.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
                except ValueError:
                    pass
            ms_all = list(_CMD_SEC_RE.finditer(raw_input))
            raw_map = {
                m.group(1).strip(): _clean_info_section_body(
                    raw_input[m.end():(ms_all[i + 1].start() if i + 1 < len(ms_all) else len(raw_input))]
                )
                for i, m in enumerate(ms_all)
            }
    elif isinstance(raw_input, Mapping):
        if raw_input.get("schema_version") == SCHEMA_VERSION and "interfaces" in raw_input and "device" in raw_input:
            return SwitchFactSnapshot.from_dict(raw_input)
        raw_map = raw_input
    else:
        raise TypeError(f"unsupported raw_input type: {type(raw_input).__name__}")

    cmds = raw_map["commands"] if isinstance(raw_map.get("commands"), Mapping) else raw_map
    for mk, dst in (("missing_commands", miss_cmds), ("failed_commands", fail_cmds)):
        if isinstance(raw_map.get(mk), list):
            dst.extend(str(x) for x in raw_map[mk] if str(x) not in dst)
    for rk, v in cmds.items():
        ck = _SHELL_TAIL_RE.sub("", str(rk)).strip()
        if isinstance(v, Mapping) and ("stdout" in v or "returncode" in v or "rc" in v):
            if v.get("returncode", v.get("rc", 0)) not in (0, None):
                if ck not in fail_cmds:
                    fail_cmds.append(ck)
                continue
            v = v.get("stdout", v.get("data", ""))
        if isinstance(v, str):
            cmd_text[ck] = v
        if (pj := _try_json(ck, v)) is not None:
            cmd_json[ck] = pj

    pick = lambda *ks: next((cmd_json[k] for k in ks if k in cmd_json), None)
    pobj_json = pick("nv show platform -o json", "nv show platform", "platform")
    pobj_cli = _parse_cli_kv_section(cmd_text["nv show platform"]) if "nv show platform" in cmd_text else {}
    pobj = pobj_json if isinstance(pobj_json, Mapping) else pobj_cli
    sobj = pick("nv show system -o json", "nv show system version -o json", "nv show system", "system") or {}
    dmeta = raw_map["device"] if isinstance(raw_map.get("device"), Mapping) else {}

    sys_ver_keys = ("product-release", "os-version", "version-id", "release", "build-version", "image.build-id", "build-id")
    plat_ver_keys = ("product-release", "software-version", "os-version", "version-id", "release")
    ver_candidates: list[tuple[str, str]] = []
    if dm_ver := _unwrap_nvue_scalar(dmeta.get("os_version")):
        ver_candidates.append(("device.os_version", dm_ver))

    for sec_name, key_order in (
        ("nv show system version -o json", sys_ver_keys),
        ("system_version", sys_ver_keys),
        ("nv show system version", sys_ver_keys),
        ("nv show system -o json", sys_ver_keys),
        ("system", sys_ver_keys),
        ("nv show system", sys_ver_keys),
        ("nv show platform -o json", plat_ver_keys),
        ("platform", plat_ver_keys),
        ("nv show platform", plat_ver_keys),
    ):
        sec_map: Mapping[str, Any] | None = None
        if isinstance(cmd_json.get(sec_name), Mapping):
            sec_map = cmd_json[sec_name]
        elif sec_name in cmd_text and not sec_name.endswith("-o json"):
            sec_map = _parse_cli_kv_section(cmd_text[sec_name])
        if sec_map:
            fk, fv = _lookup_nvue_field(sec_map, *key_order)
            if fv:
                ver_candidates.append((f"{sec_name}:{fk}", fv))

    os_ver = ver_candidates[0][1] if ver_candidates else ""
    os_ver_src = ver_candidates[0][0] if ver_candidates else ""
    quality_warnings: list[str] = []
    version_conflicts: list[dict[str, str]] = []
    distinct_vers = list(dict.fromkeys(v for _, v in ver_candidates if v))
    if len(distinct_vers) > 1:
        version_conflicts = [{"source": s, "value": v} for s, v in ver_candidates]
        quality_warnings.append(
            "os_version_conflict: " + " vs ".join(f"{s}={v}" for s, v in ver_candidates)
        )

    _, plat_from_json = _lookup_nvue_field(pobj_json if isinstance(pobj_json, Mapping) else None, "system-type", "platform-name", "product-name")
    _, plat_from_cli = _lookup_nvue_field(pobj_cli, "system-type", "platform-name", "product-name")
    plat = str(_unwrap_nvue_scalar(dmeta.get("platform")) or plat_from_json or plat_from_cli or hdr_mod or "").strip()
    plat_src = (
        "device.platform"
        if _unwrap_nvue_scalar(dmeta.get("platform"))
        else ("nv show platform -o json" if plat_from_json else ("nv show platform" if plat_from_cli else ("header.Switch Type" if hdr_mod else "")))
    )

    _, model_from_json = _lookup_nvue_field(pobj_json if isinstance(pobj_json, Mapping) else None, "product-name", "hardware-model", "part-number", "system-type")
    _, model_from_cli = _lookup_nvue_field(pobj_cli, "product-name", "hardware-model", "part-number", "system-type")
    model = str(_unwrap_nvue_scalar(dmeta.get("model")) or model_from_json or model_from_cli or plat).strip()
    model_src = (
        "device.model"
        if _unwrap_nvue_scalar(dmeta.get("model"))
        else ("nv show platform -o json" if model_from_json else ("nv show platform" if model_from_cli else plat_src))
    )
    _, serial_from_p = _lookup_nvue_field(pobj if isinstance(pobj, Mapping) else None, "serial-number", "serial_number")
    serial_num = str(_unwrap_nvue_scalar(dmeta.get("serial_number")) or serial_from_p or "").strip()

    _, host_from_s = _lookup_nvue_field(sobj if isinstance(sobj, Mapping) else None, "hostname")
    cid = _canon_id(canonical_id or str(dmeta.get("canonical_id") or dmeta.get("hostname") or host_from_s or hdr_dev or raw_map.get("hostname") or "unknown"))
    pu = (plat or hdr_swt).upper()
    os_fam = str(dmeta.get("os_family") or ("cumulus" if pu.startswith(("SN", "MSN", "VX", "ETH")) or "cumulus" in str(sobj).casefold() or "cumulus" in cmd_text.get("nv show system version", "").casefold() or "debian" in cmd_text.get("nv show system version", "").casefold() and "nvos" not in cmd_text.get("nv show system version", "").casefold() else ("nvos" if pu.startswith(("Q", "MQM", "MNV", "N", "IB", "NV")) else "linux"))).strip().lower()
    _, up_from_s = _lookup_nvue_field(sobj if isinstance(sobj, Mapping) else None, "uptime")
    up_s = _parse_uptime(dmeta.get("uptime_seconds") or up_from_s or cmd_text.get("uptime -p"))
    _, boot_from_s = _lookup_nvue_field(sobj if isinstance(sobj, Mapping) else None, "boot-time", "boot_epoch_utc")
    boot_ep = _to_int(dmeta.get("boot_epoch_utc") or boot_from_s)
    boot_ep = (eff_ep - up_s) if (boot_ep is None and eff_ep is not None and up_s is not None and eff_ep >= up_s) else boot_ep

    field_sources: dict[str, str] = {"os_version": os_ver_src, "platform": plat_src, "model": model_src}
    missing_fields: dict[str, str] = {}
    if not os_ver:
        has_ver_sec = any(
            k in cmd_json or k in cmd_text
            for k in ("nv show system version -o json", "nv show system version", "nv show system -o json", "nv show system")
        )
        missing_fields["os_version"] = "version_field_absent_or_empty" if has_ver_sec else "missing_system_version_command"

    rcfg = pick("nv config show -o json", "nv config show", "config")
    cfg_safe = (
        _extract_cfg_safe(rcfg)
        if rcfg is not None
        else (_parse_yaml_cfg_safe(cmd_text["nv config show"]) if "nv config show" in cmd_text else {"vrf_route_targets_str_keys": {}, "port_fec_mode": {}, "nvue_set": {}})
    )

    bonds: dict[str, list[str]] = {}
    for lk in (pick("ip -j -d link show", "ip_link") or ()) if isinstance(pick("ip -j -d link show", "ip_link"), list) else ():
        if isinstance(lk, Mapping) and lk.get("master") and lk.get("ifname"):
            m_cf, if_s = str(lk["master"]).casefold(), str(lk["ifname"]).strip()
            if if_s and not any(x.casefold() == if_s.casefold() for x in bonds.setdefault(m_cf, [])):
                bonds[m_cf].append(if_s)
    for bn, bc in (cfg_safe["nvue_set"]["interface"].items() if isinstance(cfg_safe["nvue_set"].get("interface"), Mapping) else ()):
        if isinstance(bc, Mapping) and isinstance(bc.get("bond"), Mapping) and isinstance(bc["bond"].get("member"), Mapping):
            m_cf = str(bn).casefold()
            for m in bc["bond"]["member"].keys():
                if_s = str(m).strip()
                if if_s and not any(x.casefold() == if_s.casefold() for x in bonds.setdefault(m_cf, [])):
                    bonds[m_cf].append(if_s)

    mtbl = pick("nv show bridge domain br_default mac-table -o json", "mac_table") or next((cv for ck, cv in cmd_json.items() if "bridge domain" in ck and "mac-table" in ck), None)
    fdb = _extract_fdb(pick("bridge -j fdb show", "bridge_fdb"), mtbl, bonds)

    lldp_if: dict[str, list[dict[str, Any]]] = {}
    for lkey in ("lldpcli -f json show neighbors details", "nv show lldp -o json", "nv show service lldp -o json", "lldp"):
        if lkey in cmd_json:
            for ifn, nl in _parse_lldp_map(cmd_json[lkey]).items():
                lldp_if.setdefault(ifn, []).extend(nl)

    xr = pick("nv show platform transceiver detail -o json", "nv show platform transceiver -o json", "nv show platform transceiver detail", "nv show platform transceiver", "transceivers", "transceiver")
    if xr is None and "nv show platform transceiver detail" in cmd_text:
        xr = _parse_cli_xcvr_detail(cmd_text["nv show platform transceiver detail"]) or None
    xmods = {str(mn).strip().lower(): _parse_xcvr_mod(str(mn).strip().lower(), mb) for mn, mb in xr.items() if isinstance(mb, Mapping)} if isinstance(xr, Mapping) else {}
    rif_obj = pick("nv show interface -o json", "interfaces")
    rif_obj = _parse_cli_if_table(cmd_text["nv show interface"]) if (rif_obj is None and "nv show interface" in cmd_text) else rif_obj
    rif = rif_obj if isinstance(rif_obj, Mapping) else {}

    empty_th = {tk: None for tk in _DOM_TH_KEYS}
    if_out: dict[str, dict[str, Any]] = {}
    for ifn in sorted(set(rif.keys()) | set(lldp_if.keys()), key=_nat_key):
        im: Mapping[str, Any] = rif[ifn] if isinstance(rif.get(ifn), Mapping) else {}
        lnk = im["link"] if isinstance(im.get("link"), Mapping) else {}
        phy = lnk["phy"] if isinstance(lnk.get("phy"), Mapping) else (im["phy"] if isinstance(im.get("phy"), Mapping) else {})
        sts = lnk["stats"] if isinstance(lnk.get("stats"), Mapping) else (im["counters"] if isinstance(im.get("counters"), Mapping) else (im["stats"] if isinstance(im.get("stats"), Mapping) else {}))
        oper = lnk.get("oper-status", lnk.get("oper_status", im.get("oper-status", im.get("oper_status", ""))))
        sf = lnk.get("state", im.get("state"))
        oper = oper or (next(iter(sf.keys()), "") if isinstance(sf, Mapping) else (sf or ""))
        ber = phy.get("effective-ber", phy.get("effective_ber", im.get("effective-ber", im.get("effective_ber"))))
        cnt = {
            "effective_errors": _to_int(phy.get("effective-errors", phy.get("effective-error", sts.get("effective_errors", sts.get("effective-errors"))))),
            "carrier_transitions": _to_int(lnk.get("carrier-transitions", lnk.get("carrier_transitions", sts.get("carrier_transitions")))),
            "carrier_down_count": _to_int(sts.get("carrier-down-count", sts.get("carrier_down_count"))), "link_downed": _to_int(sts.get("link-downed", sts.get("link_downed"))),
            "ecn_marked": _to_int(sts.get("ecn-marked-packets", sts.get("ecn_marked"))), "pfc_rx": _to_int(sts.get("pfc-rx", sts.get("pfc_rx"))), "pfc_tx": _to_int(sts.get("pfc-tx", sts.get("pfc_tx"))),
            "qp1_drops": _to_int(sts.get("qp1-drops", sts.get("qp1_drops"))), "qp1_drops_rx": _to_int(sts.get("qp1-drops-rx", sts.get("qp1_drops_rx"))), "qp1_drops_tx": _to_int(sts.get("qp1-drops-tx", sts.get("qp1_drops_tx"))),
            "rx_errors": _to_int(sts.get("in-errors", sts.get("rx_errors"))), "tx_errors": _to_int(sts.get("out-errors", sts.get("tx_errors"))),
            "oper_status_last_change": str(lnk.get("oper-status-last-change", lnk.get("oper_status_last_change", sts.get("oper_status_last_change") or ""))).strip(),
        }
        nbrs = [copy.deepcopy(x) for x in im.get("lldp_neighbors", ()) if isinstance(x, Mapping)] if isinstance(im.get("lldp_neighbors"), list) else []
        if isinstance(im.get("lldp"), (Mapping, list)):
            nbrs.extend(_parse_lldp_map({ifn: im["lldp"]}).get(ifn, []))
        for en in lldp_if.get(ifn, ()):
            sig = (en["remote_host"], en["remote_port"], en["chassis_id"], en["rid"])
            stub_idx = next(
                (
                    idx
                    for idx, x in enumerate(nbrs)
                    if not x.get("chassis_id")
                    and x.get("remote_host") == en["remote_host"]
                    and x.get("remote_port") == en["remote_port"]
                ),
                None,
            )
            if stub_idx is not None:
                nbrs[stub_idx] = copy.deepcopy(en)
            elif not any((x.get("remote_host"), x.get("remote_port"), x.get("chassis_id"), x.get("rid")) == sig for x in nbrs):
                nbrs.append(copy.deepcopy(en))
        mk = _mod_for_if(ifn)
        xcvr = _parse_xcvr_mod(mk, im["transceiver"]) if isinstance(im.get("transceiver"), Mapping) else (copy.deepcopy(xmods[mk]) if mk in xmods else {"module": mk, "present": False, "vendor": "", "part_number": "-", "fw_or_rev": "-", "pn": "-", "fw": "-", "serial_number": "", "cable_type": "", "temperature_c": None, "temperature_thresholds_c": dict(empty_th), "native_flags": {"alarm": False, "warning": False, "raw_reason": ""}, "channels": [], "unmapped_raw_fields": {}})
        uif = {str(k): copy.deepcopy(v) for k, v in im.items() if str(k) not in _KNOWN_IF_KEYS}
        if ulnk := {str(k): copy.deepcopy(v) for k, v in lnk.items() if str(k) not in _KNOWN_LINK_KEYS}:
            uif["link"] = ulnk
        if_out[ifn] = {"name": ifn, "admin_status": str(lnk.get("admin-status", lnk.get("admin_status", im.get("admin-status", im.get("admin_status", "")))) or "").strip().lower(), "oper_status": str(oper or "").strip().lower() or "unknown", "speed": str(lnk.get("speed", im.get("speed") or "")).strip(), "mtu": _to_int(lnk.get("mtu", im.get("mtu"))), "type": str(im.get("type") or "").strip().lower(), "effective_ber": str(ber).strip() if ber is not None and str(ber).strip() != "" else None, "counters": cnt, "lldp_neighbors": nbrs, "transceiver": xcvr, "unmapped_raw_fields": uif}

    caps = sorted({"nvue", *(["bridge_fdb"] if fdb else []), *(["lldp"] if any(i["lldp_neighbors"] for i in if_out.values()) else []), *(["transceiver_dom"] if any(i["transceiver"]["present"] or i["transceiver"]["channels"] for i in if_out.values()) else []), *(["evpn"] if cfg_safe["vrf_route_targets_str_keys"] else [])})
    dev_dict: dict[str, Any] = {"canonical_id": cid, "platform": plat, "os_family": os_fam, "os_version": os_ver, "os_version_source": os_ver_src, "model": model, "serial_number": serial_num, "capabilities": caps, "boot_epoch_utc": boot_ep, "uptime_seconds": up_s}
    qual_dict: dict[str, Any] = {"duplicate_json_keys_rejected": dup_rej, "missing_commands": miss_cmds, "failed_commands": fail_cmds, "field_sources": field_sources, "missing_fields": missing_fields, "warnings": quality_warnings, "version_conflicts": version_conflicts}
    return SwitchFactSnapshot(SCHEMA_VERSION, NORMALIZER_VERSION, dev_dict, qual_dict, cfg_safe, fdb, if_out)


def fact_cache_path(project_dir: Path | str, scope: str, archive_sha256: str, *, normalizer_version: str | None = None) -> Path:
    """Return `<project>/99-output-monitor/.fact-cache/<scope>/<archive_sha256>.<NORMALIZER_VERSION>.json`."""
    ns, nsha, ver = str(scope or "").strip(), str(archive_sha256 or "").strip().lower(), str(normalizer_version or NORMALIZER_VERSION).strip()
    if not _SCOPE_RE.fullmatch(ns) or not _SHA256_RE.fullmatch(nsha) or not ver or "/" in ver or "\\" in ver or ".." in ver:
        raise ValueError(f"unsafe fact-cache path parameters: scope={scope!r}, sha={archive_sha256!r}, ver={ver!r}")
    return Path(project_dir) / "99-output-monitor" / ".fact-cache" / ns / f"{nsha}.{ver}.json"


def _write_0600_json(target: Path, payload: Mapping[str, Any]) -> None:
    for anc in (target.parents[2], target.parents[1], target.parent):
        if os.path.lexists(anc) and os.path.islink(anc):
            raise ValueError(f"refusing symlinked fact-cache directory: {anc}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(target) and os.path.islink(target):
        raise ValueError(f"refusing symlinked fact-cache file: {target}")
    enc = (json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(10)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    ok = False
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(enc)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        ok = True
    finally:
        if not ok:
            tmp.unlink(missing_ok=True)


def load_or_build_fact_cache(project_dir: Path | str, scope: str, archive_path: Path | str) -> FactCacheBundle:
    """Load `0600` versioned fact cache if valid for `(archive_sha256, NORMALIZER_VERSION)`, else rebuild offline."""
    arch = Path(archive_path)
    if not arch.is_file():
        raise FileNotFoundError(f"archive_path does not exist: {arch}")
    abytes = arch.read_bytes()
    asha, ver, ns = hashlib.sha256(abytes).hexdigest(), NORMALIZER_VERSION, str(scope or "").strip()
    cpath = fact_cache_path(project_dir, ns, asha, normalizer_version=ver)
    if cpath.is_file() and not cpath.is_symlink():
        try:
            doc = loads_strict_json(cpath.read_bytes())
            if isinstance(doc, Mapping) and doc.get("schema_version") == SCHEMA_VERSION and doc.get("normalizer_version") == ver and doc.get("scope") == ns and doc.get("archive_sha256") == asha and isinstance(doc.get("devices"), Mapping):
                devs = {str(did): SwitchFactSnapshot.from_dict(sd) for did, sd in doc["devices"].items() if isinstance(sd, Mapping)}
                return FactCacheBundle(SCHEMA_VERSION, ver, ns, asha, devs, cpath, True)
        except (OSError, ValueError, TypeError):
            pass

    devs_built: dict[str, SwitchFactSnapshot] = {}
    if tarfile.is_tarfile(arch):
        cep: int | None = None
        with tarfile.open(arch, "r:*") as tf:
            ms = [m for m in tf.getmembers() if m.isfile()]
            if (cm := next((m for m in ms if Path(m.name).name == "collection.json"), None)) is not None and (s := tf.extractfile(cm)) is not None:
                try:
                    cmeta = loads_strict_json(s.read())
                    if isinstance(cmeta, Mapping) and isinstance(cmeta.get("collected_at"), str):
                        cep = int(datetime.fromisoformat(cmeta["collected_at"].replace("Z", "+00:00")).timestamp())
                except (ValueError, TypeError):
                    pass
            for m in sorted(ms, key=lambda it: it.name.casefold()):
                m_parts = [p.casefold() for p in Path(m.name).parts]
                lf = Path(m.name).name
                if lf.casefold() in {"collection.json", "obs-manifest.json"} or "ufm-obs" in m_parts:
                    continue
                if lf.casefold().endswith((".json", ".info")) and (st := tf.extractfile(m)) is not None:
                    raw_member = st.read()
                    if lf.casefold().endswith(".json") and not raw_member.lstrip().startswith(b"{"):
                        continue
                    sn = normalize_switch_facts(raw_member, canonical_id=re.sub(r"\.(?:json|info)$", "", lf, flags=re.IGNORECASE), collected_epoch=cep)
                    devs_built[sn.device["canonical_id"]] = sn
    else:
        sn = normalize_switch_facts(abytes, canonical_id=re.sub(r"\.(?:json|info)$", "", arch.name, flags=re.IGNORECASE))
        devs_built[sn.device["canonical_id"]] = sn
    bundle = FactCacheBundle(SCHEMA_VERSION, ver, ns, asha, devs_built, cpath, False)
    _write_0600_json(cpath, bundle.to_cache_dict())
    return bundle
