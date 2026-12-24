"""Layer-3 unidirectional legacy projection adapter (`v3.1.25` `R25-19`).

Pure Python standard library only (zero CLI / `argparse`).
Consumes `SwitchFactSnapshot` (or its dictionary form) and projects:
1. `project_to_legacy_info_sections(snapshot)` — keeps `# Execute Command: nv config show` intact.
2. `project_to_legacy_link_csv_rows(snapshot)` — SPX / IB / NVLink `.link` CSV row dicts.
3. `project_to_lldp_observations(snapshot)` — multi-neighbor `lldp_neighbors` expansion.
4. `project_to_feedback_config_map(snapshot)` — string `route-target` (`"65000:3"`) & `fec` (`"off"`).
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
import json
import re
from typing import Any

from monitor.tools.nvue_json_normalizer import SwitchFactSnapshot

_NATURAL_SPLIT_RE = re.compile(r"(\d+)")
_EXECUTE_PREFIX = "# Execute Command: "
_NON_DATA_PORT_PREFIXES = (
    "lo", "eth0", "eth1", "mgmt", "vlan", "br", "vxlan", "vtep", "nve", "bond", "peerlink", "docker", "dummy",
)


def _natural_key(text: str) -> list[int | str]:
    return [int(p) if p.isdigit() else p.casefold() for p in _NATURAL_SPLIT_RE.split(str(text))]


def _as_snapshot_dict(snapshot: SwitchFactSnapshot | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(snapshot, (SwitchFactSnapshot, Mapping)):
        return snapshot
    raise TypeError(f"expected SwitchFactSnapshot or Mapping, got {type(snapshot).__name__}")


def _fmt_counter(val: Any) -> str:
    return "" if (val is None or isinstance(val, bool)) else str(val)


def _normalize_feedback_tree(node: Any, *, parent_key: str = "") -> Any:
    if isinstance(node, list):
        return [_normalize_feedback_tree(item, parent_key=parent_key) for item in node]
    if not isinstance(node, Mapping):
        if parent_key == "fec" and node is not None:
            if node is False:
                return "off"
            if node is True:
                return "on"
            s = str(node).strip()
            return s.lower() if s.casefold() in {"off", "on", "auto", "rs", "baser", "none"} else s
        return copy.deepcopy(node)
    out: dict[str, Any] = {}
    for raw_k, raw_v in node.items():
        str_k = f"{raw_k // 60}:{raw_k % 60}" if (parent_key == "route-target" and isinstance(raw_k, int) and not isinstance(raw_k, bool)) else str(raw_k)
        out[str_k] = _normalize_feedback_tree(raw_v, parent_key=str_k)
    return out


class LegacyInfoSections(dict[str, str]):
    """`dict[str, str]` keyed by `# Execute Command: <cmd>` that also resolves bare `<cmd>` lookups."""

    def __init__(self, sections: Mapping[str, str], *, device_header: str = "") -> None:
        super().__init__(sections)
        self.device_header = device_header

    @staticmethod
    def _candidate_keys(key: object) -> tuple[str, ...]:
        if not isinstance(key, str):
            return ()
        s = key.strip()
        return (s, s[len(_EXECUTE_PREFIX):].strip()) if s.startswith(_EXECUTE_PREFIX) else (s, f"{_EXECUTE_PREFIX}{s}")

    def __contains__(self, key: object) -> bool:
        return any(dict.__contains__(self, cand) for cand in self._candidate_keys(key))

    def __getitem__(self, key: str) -> str:
        for cand in self._candidate_keys(key):
            if dict.__contains__(self, cand):
                return dict.__getitem__(self, cand)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        for cand in self._candidate_keys(key):
            if dict.__contains__(self, cand):
                return dict.__getitem__(self, cand)
        return default

    def render_info_text(self) -> str:
        sep = "#" * 52
        blocks = [self.device_header.rstrip("\n")] if self.device_header else []
        for hdr, body in self.items():
            title = hdr if hdr.startswith(_EXECUTE_PREFIX) else f"{_EXECUTE_PREFIX}{hdr}"
            blocks.append(f"\n{sep}\n{title}\n{sep}\n{body.rstrip()}")
        blocks.append("\n====================================================\n# Collect complete\n====================================================\n")
        return "\n".join(blocks).lstrip("\n")


def project_to_feedback_config_map(snapshot: SwitchFactSnapshot | Mapping[str, Any]) -> dict[str, Any]:
    """Project `SwitchFactSnapshot` into a `feedback.py`-compatible NVUE `set` config dictionary."""
    snap = _as_snapshot_dict(snapshot)
    cfg_safe = snap.get("config_projection_safe")
    if not isinstance(cfg_safe, Mapping):
        return {}

    raw_set = cfg_safe.get("nvue_set")
    config_map: dict[str, Any] = _normalize_feedback_tree(raw_set) if isinstance(raw_set, Mapping) else {}

    vrf_rts = cfg_safe.get("vrf_route_targets_str_keys")
    if isinstance(vrf_rts, Mapping) and vrf_rts:
        vrf_root = config_map.setdefault("vrf", {})
        if isinstance(vrf_root, dict):
            for vrf_name, rt_list in vrf_rts.items():
                vrf_entry = vrf_root.setdefault(str(vrf_name), {})
                if isinstance(vrf_entry, dict) and isinstance(rt_list, (list, tuple, set)):
                    str_rts = [f"{rt // 60}:{rt % 60}" if isinstance(rt, int) and not isinstance(rt, bool) else str(rt) for rt in rt_list]
                    if str_rts and "route-target" not in json.dumps(vrf_entry, ensure_ascii=False):
                        (
                            vrf_entry.setdefault("router", {})
                            .setdefault("bgp", {})
                            .setdefault("address-family", {})
                            .setdefault("ipv4-unicast", {})
                            .setdefault("route-export", {})
                            .setdefault("to-evpn", {})["route-target"]
                        ) = {rt_k: {} for rt_k in str_rts}

    port_fecs = cfg_safe.get("port_fec_mode")
    if isinstance(port_fecs, Mapping) and port_fecs:
        iface_root = config_map.setdefault("interface", {})
        if isinstance(iface_root, dict):
            for port_name, fec_val in port_fecs.items():
                norm_fec = "off" if fec_val is False else ("on" if fec_val is True else str(fec_val).strip().lower())
                p_entry = iface_root.setdefault(str(port_name), {})
                if isinstance(p_entry, dict):
                    link_entry = p_entry.setdefault("link", {})
                    if isinstance(link_entry, dict):
                        link_entry["fec"] = norm_fec

    return _normalize_feedback_tree(config_map)


def project_to_lldp_observations(snapshot: SwitchFactSnapshot | Mapping[str, Any]) -> list[dict[str, Any]]:
    """Expand per-interface `lldp_neighbors` into flat observation dicts preserving all neighbors."""
    snap = _as_snapshot_dict(snapshot)
    dev = snap.get("device") if isinstance(snap.get("device"), Mapping) else {}
    local_dev = str(dev.get("canonical_id") or "unknown").strip()
    ifaces = snap.get("interfaces") if isinstance(snap.get("interfaces"), Mapping) else {}

    observations: list[dict[str, Any]] = []
    for ifname in sorted(ifaces.keys(), key=_natural_key):
        ibody = ifaces.get(ifname)
        if not isinstance(ibody, Mapping) or not isinstance(ibody.get("lldp_neighbors"), list):
            continue
        valid_nbrs = [n for n in ibody["lldp_neighbors"] if isinstance(n, Mapping)]
        total = len(valid_nbrs)
        oper = str(ibody.get("oper_status") or "").strip()
        for idx, nbr in enumerate(valid_nbrs):
            rport = str(nbr.get("remote_port") or nbr.get("remote_port_id") or "").strip()
            observations.append({
                "local_device": local_dev,
                "local_interface": str(ifname),
                "oper_status": oper,
                "neighbor_index": idx,
                "neighbor_count": total,
                "remote_host": str(nbr.get("remote_host") or "").strip(),
                "remote_port": rport,
                "remote_port_id": str(nbr.get("remote_port_id") or rport).strip(),
                "remote_port_descr": str(nbr.get("remote_port_descr") or "").strip(),
                "chassis_id": str(nbr.get("chassis_id") or "").strip(),
                "chassis_id_type": str(nbr.get("chassis_id_type") or "").strip(),
                "mgmt_ips": [str(ip).strip() for ip in (nbr.get("mgmt_ips") or []) if str(ip).strip()],
                "sys_descr": str(nbr.get("sys_descr") or "").strip(),
                "rid": str(nbr.get("rid") or "").strip(),
            })
    return observations


def _detect_link_domain(dev: Mapping[str, Any], ifaces: Mapping[str, Any]) -> str:
    platform = str(dev.get("platform") or dev.get("model") or "").strip().upper()
    if platform.startswith(("MNV", "NV")) or any(
        str(k).lower().startswith("acp") or (isinstance(v, Mapping) and str(v.get("type") or "").lower() == "nvl")
        for k, v in ifaces.items()
    ):
        return "nvl"
    if platform.startswith(("QM", "MQM", "Q")) or any(re.match(r"^sw\d+p\d+$", str(k).lower()) for k in ifaces.keys()):
        return "ib"
    return "spx"


def project_to_legacy_link_csv_rows(snapshot: SwitchFactSnapshot | Mapping[str, Any]) -> list[dict[str, str]]:
    """Project `SwitchFactSnapshot` interfaces into SPX / IB / NVLink `.link` CSV row dicts."""
    snap = _as_snapshot_dict(snapshot)
    dev = snap.get("device") if isinstance(snap.get("device"), Mapping) else {}
    hostname = str(dev.get("canonical_id") or "unknown").strip()
    ifaces = snap.get("interfaces") if isinstance(snap.get("interfaces"), Mapping) else {}
    domain = _detect_link_domain(dev, ifaces)

    rows: list[dict[str, str]] = []
    for ifname in sorted(ifaces.keys(), key=_natural_key):
        low = str(ifname).casefold()
        ibody = ifaces.get(ifname)
        if low.startswith(_NON_DATA_PORT_PREFIXES) or not isinstance(ibody, Mapping):
            continue
        if domain == "nvl" and not (low.startswith("acp") or str(ibody.get("type") or "").lower() in {"nvl", ""}):
            continue
        if domain == "ib" and not (re.match(r"^sw\d+p\d+$", low) or str(ibody.get("type") or "").lower() in {"ib", "swp", ""}):
            continue

        cnt = ibody.get("counters") if isinstance(ibody.get("counters"), Mapping) else {}
        ber, err, oper = str(ibody.get("effective_ber") or ""), _fmt_counter(cnt.get("effective_errors")), str(ibody.get("oper_status") or "")
        if domain == "ib":
            rows.append({
                "Hostname": hostname, "Interface": str(ifname), "Effective-BER": ber, "Effective-Error": err,
                "Carrier-Down-Count": _fmt_counter(cnt.get("carrier_down_count")),
                "QP1-Drops-Receive": _fmt_counter(cnt.get("qp1_drops_rx")),
                "QP1-Drops-Transmit": _fmt_counter(cnt.get("qp1_drops_tx")), "State": oper,
            })
        elif domain == "nvl":
            rows.append({
                "Hostname": hostname, "Interface": str(ifname), "Effective-BER": ber, "Effective-Error": err,
                "Link-Downed": _fmt_counter(cnt.get("link_downed")), "QP1-Drops": _fmt_counter(cnt.get("qp1_drops")), "State": oper,
            })
        else:
            chg_parts = str(cnt.get("oper_status_last_change") or "").strip().split(None, 1)
            nbrs = ibody["lldp_neighbors"] if isinstance(ibody.get("lldp_neighbors"), list) else []
            first_nbr = nbrs[0] if nbrs and isinstance(nbrs[0], Mapping) else {}
            rows.append({
                "Hostname": hostname, "Interface": str(ifname), "Effective-BER": ber, "Effective-Error": err,
                "Carrier-Transitions": _fmt_counter(cnt.get("carrier_transitions")),
                "Date": chg_parts[0] if len(chg_parts) >= 1 else "", "Time": chg_parts[1] if len(chg_parts) >= 2 else "",
                "ECN-Marked": _fmt_counter(cnt.get("ecn_marked")), "PFC-Receive": _fmt_counter(cnt.get("pfc_rx")),
                "PFC-Send": _fmt_counter(cnt.get("pfc_tx")), "Oper-Status": oper,
                "Peer": str(first_nbr.get("remote_host") or ""), "Peer-Interface": str(first_nbr.get("remote_port") or ""),
            })
    return rows


def project_to_legacy_info_sections(snapshot: SwitchFactSnapshot | Mapping[str, Any]) -> LegacyInfoSections:
    """Project `SwitchFactSnapshot` into legacy `.info` sections keeping `# Execute Command: nv config show`."""
    snap = _as_snapshot_dict(snapshot)
    dev = snap.get("device") if isinstance(snap.get("device"), Mapping) else {}
    ifaces = snap.get("interfaces") if isinstance(snap.get("interfaces"), Mapping) else {}
    hostname = str(dev.get("canonical_id") or "unknown").strip()
    platform = str(dev.get("platform") or "ETH").strip()
    model, os_ver = str(dev.get("model") or platform).strip(), str(dev.get("os_version") or "").strip()

    header_block = "\n".join([
        "====================================================",
        f"Device:       {hostname}",
        f"Switch Type:  ETH ({platform})",
        "====================================================",
    ])
    plat_lines = [f"system-type    {platform}", f"product-name   {model}", f"os-version     {os_ver}"]
    iface_lines = [
        f"{'Interface':<14}  {'Admin Status':<12}  {'Oper Status':<11}  {'Speed':<8}  {'MTU':<6}  {'Type':<8}  {'Remote Host':<28}  {'Remote Port':<16}  {'Summary':<12}",
        f"{'-' * 14}  {'-' * 12}  {'-' * 11}  {'-' * 8}  {'-' * 6}  {'-' * 8}  {'-' * 28}  {'-' * 16}  {'-' * 12}",
    ]
    for ifname in sorted(ifaces.keys(), key=_natural_key):
        ibody = ifaces[ifname]
        if isinstance(ibody, Mapping):
            nbrs = ibody["lldp_neighbors"] if isinstance(ibody.get("lldp_neighbors"), list) else []
            fn = nbrs[0] if nbrs and isinstance(nbrs[0], Mapping) else {}
            iface_lines.append(
                f"{str(ifname):<14}  {str(ibody.get('admin_status') or 'up'):<12}  {str(ibody.get('oper_status') or 'down'):<11}  "
                f"{str(ibody.get('speed') or ''):<8}  {str(ibody.get('mtu') or ''):<6}  {str(ibody.get('type') or 'swp'):<8}  "
                f"{str(fn.get('remote_host') or ''):<28}  {str(fn.get('remote_port') or ''):<16}  {'':<12}"
            )

    cfg_text = json.dumps([{"set": project_to_feedback_config_map(snap)}], ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    sections = {
        "# Execute Command: nv show platform": "\n".join(plat_lines) + "\n",
        "# Execute Command: nv show interface": "\n".join(iface_lines) + "\n",
        "# Execute Command: nv config show": cfg_text,
    }
    if snap.get("bridge_fdb"):
        sections["# Execute Command: bridge -j fdb show"] = json.dumps(snap["bridge_fdb"], ensure_ascii=False, sort_keys=True) + "\n"
    return LegacyInfoSections(sections, device_header=header_block)
