#!/usr/bin/env python3
"""Shared lightweight topology miswire pattern auto-attribution (`REQ18`).

Pure standard-library graph matcher consumed by both Ethernet (`analyze_lldp.py` /
`build_report.py`) and InfiniBand (`ibdiagnet-analyze-tool`) validation pipelines.

Detects three high-frequency field cabling error patterns:
1. `Splitter-Flip`: switch main transceiver/splitter cage is right, server-side
   splitter branches are flipped (warns never to unplug the switch main cage).
2. `Swap`: unambiguous 2-port cross-connection where a single swap restores 2 links.
3. `Spare-Shift`: `Missing_Links` peer is active on an unplanned `Undefined_Links`
   spare port (instructs moving fiber back to planned port instead of RMA).

Strict safety rule: definitive swap/move instructions (`Fix_Group = "FIX-XX"`)
are emitted ONLY when bidirectional / per-port evidence is complete and unique;
partial, one-sided, or group-only evidence emits a cautious verification hint
with `Fix_Group = ""`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Mapping, Sequence


ATTRIBUTION_SCHEMA = "topology-miswire-attribution-v1"

_ETH_BREAKOUT_RE = re.compile(r"^(swp\d+)s(\d+)$", re.IGNORECASE)
_IB_CAGE_SUBPORT_RE = re.compile(r"^(sw[a-z]?\d+)p(\d+)(?:pl\d+)?$", re.IGNORECASE)
_IB_SLASH_SUBPORT_RE = re.compile(r"^(\d+/\d+)/(\d+)(?:/(\d+))?$")


@dataclass(frozen=True)
class MiswiredEdgeInput:
    """Normalized representation of one `Miswired_Links` candidate row."""

    index: int
    src_device: str
    src_port: str
    src_key_device: str
    src_key_port: str
    exp_dst_device: str
    exp_dst_port: str
    exp_dst_key_device: str
    exp_dst_key_port: str
    act_dst_device: str = ""
    act_dst_port: str = ""
    act_dst_key_device: str = ""
    act_dst_key_port: str = ""
    act_src_from_b_device: str = ""
    act_src_from_b_port: str = ""
    act_src_from_b_key_device: str = ""
    act_src_from_b_key_port: str = ""
    is_sw_sw: bool = False
    b_collected: bool = True
    evidence_confidence: str = "per_port"


@dataclass(frozen=True)
class MissingEdgeInput:
    """Normalized representation of one `Down_Links` / `Missing_Links` candidate row."""

    index: int
    src_device: str
    src_port: str
    src_key_device: str
    src_key_port: str
    exp_dst_device: str
    exp_dst_port: str
    exp_dst_key_device: str
    exp_dst_key_port: str
    is_sw_sw: bool = False
    can_pair_spare: bool = True


DownEdgeInput = MissingEdgeInput


@dataclass(frozen=True)
class UndefinedEdgeInput:
    """Normalized representation of one active `Undefined_Links` spare-port row."""

    index: int
    src_device: str
    src_port: str
    src_key_device: str
    src_key_port: str
    act_dst_device: str = ""
    act_dst_port: str = ""
    act_dst_key_device: str = ""
    act_dst_key_port: str = ""


@dataclass(frozen=True)
class RowAttribution:
    """Attribution output for one `Miswired_Links` or `Missing_Links` row."""

    fix_group: str = ""
    suggested_action: str = ""
    pattern: str = ""


@dataclass
class AttributionSummary:
    """Complete attribution result across `Miswired`, `Down` (`Missing`), and `Undefined`."""

    miswired: dict[int, RowAttribution] = field(default_factory=dict)
    missing: dict[int, RowAttribution] = field(default_factory=dict)
    undefined_notes: dict[int, str] = field(default_factory=dict)
    groups: list[dict[str, object]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=lambda: {
        "swap": 0,
        "spare_shift": 0,
        "splitter_flip": 0,
        "cautious_hints": 0,
        "groups": 0,
    })

    @property
    def down(self) -> dict[int, RowAttribution]:
        return self.missing

    def to_metadata_dict(self) -> dict[str, object]:
        return {
            "schema": ATTRIBUTION_SCHEMA,
            "counts": dict(self.counts),
            "groups": list(self.groups),
        }


def _switch_splitter_cage(port_name: str) -> tuple[str, str] | None:
    """Return `(cage_label, lane_id)` when `port_name` is a multi-lane cage/splitter subport."""
    cleaned = str(port_name or "").strip()
    if not cleaned:
        return None
    m_eth = _ETH_BREAKOUT_RE.fullmatch(cleaned)
    if m_eth:
        return (m_eth.group(1).lower(), m_eth.group(2))
    m_ib = _IB_CAGE_SUBPORT_RE.fullmatch(cleaned)
    if m_ib:
        return (m_ib.group(1).lower(), m_ib.group(2))
    m_sl = _IB_SLASH_SUBPORT_RE.fullmatch(cleaned)
    if m_sl:
        lane = f"{m_sl.group(2)}/{m_sl.group(3)}" if m_sl.group(3) else m_sl.group(2)
        return (m_sl.group(1), lane)
    return None


def _undirected_wire(
    a: tuple[str, str], b: tuple[str, str]
) -> frozenset[tuple[str, str]] | None:
    if not a[0] or not a[1] or not b[0] or not b[1] or a == b:
        return None
    return frozenset((a, b))


def attribute_topology_anomalies(
    *,
    miswired: Sequence[MiswiredEdgeInput],
    missing: Sequence[MissingEdgeInput] | None = None,
    down: Sequence[MissingEdgeInput] | None = None,
    undefined: Sequence[UndefinedEdgeInput] = (),
    missing_sheet_name: str | None = None,
) -> AttributionSummary:
    """Match `Swap`, `Splitter-Flip`, and `Spare-Shift` patterns with strict ambiguity guards."""
    if missing is not None and down is not None and missing is not down:
        raise ValueError("pass either `down` or `missing` to attribute_topology_anomalies, not both")
    eff_missing: Sequence[MissingEdgeInput] = down if down is not None else (missing or ())
    eff_missing_sheet = missing_sheet_name or "Down_Links"
    summary = AttributionSummary(
        miswired={e.index: RowAttribution() for e in miswired},
        missing={m.index: RowAttribution() for m in eff_missing},
    )

    confirmed_wires: set[frozenset[tuple[str, str]]] = set()
    partial_only_wires: set[frozenset[tuple[str, str]]] = set()

    for e in miswired:
        if e.evidence_confidence != "per_port":
            continue
        src_ep = (e.src_key_device, e.src_key_port)
        act_ep = (e.act_dst_key_device, e.act_dst_key_port)
        w1 = _undirected_wire(src_ep, act_ep)
        if w1 is not None:
            if e.is_sw_sw and not e.b_collected:
                partial_only_wires.add(w1)
            else:
                confirmed_wires.add(w1)
        if e.is_sw_sw and e.b_collected and e.act_src_from_b_key_device and e.act_src_from_b_key_port:
            exp_b = (e.exp_dst_key_device, e.exp_dst_key_port)
            act_b = (e.act_src_from_b_key_device, e.act_src_from_b_key_port)
            wb = _undirected_wire(exp_b, act_b)
            if wb is not None:
                confirmed_wires.add(wb)

    for u in undefined:
        wu = _undirected_wire(
            (u.src_key_device, u.src_key_port),
            (u.act_dst_key_device, u.act_dst_key_port),
        )
        if wu is not None:
            confirmed_wires.add(wu)

    # Identify all valid 2-link closed crosses among per-port Miswired edges.
    candidate_crosses: dict[int, list[tuple[int, tuple[tuple[str, str], ...]]]] = {}
    by_pos = list(miswired)
    for pos_i in range(len(by_pos)):
        ei = by_pos[pos_i]
        if ei.evidence_confidence != "per_port":
            continue
        pi = (ei.src_key_device, ei.src_key_port)
        qi = (ei.exp_dst_key_device, ei.exp_dst_key_port)
        for pos_j in range(pos_i + 1, len(by_pos)):
            ej = by_pos[pos_j]
            if ej.evidence_confidence != "per_port":
                continue
            pj = (ej.src_key_device, ej.src_key_port)
            qj = (ej.exp_dst_key_device, ej.exp_dst_key_port)
            if len({pi, qi, pj, qj}) != 4:
                continue

            matched_orient: tuple[tuple[str, str], ...] | None = None
            for ai, bi in ((pi, qi), (qi, pi)):
                for aj, bj in ((pj, qj), (qj, pj)):
                    w_cross_1 = _undirected_wire(ai, bj)
                    w_cross_2 = _undirected_wire(aj, bi)
                    if (
                        w_cross_1 is not None
                        and w_cross_2 is not None
                        and w_cross_1 in confirmed_wires
                        and w_cross_2 in confirmed_wires
                    ):
                        matched_orient = (ai, bi, aj, bj)
                        break
                if matched_orient is not None:
                    break

            if matched_orient is not None:
                candidate_crosses.setdefault(pos_i, []).append((pos_j, matched_orient))
                candidate_crosses.setdefault(pos_j, []).append((pos_i, matched_orient))

    matched_miswired_indices: set[int] = set()
    next_group_num = 1

    # Pass 1: Deterministic unique 2-link crosses (`Splitter-Flip` vs `Swap`).
    for pos_i in range(len(by_pos)):
        peers_i = candidate_crosses.get(pos_i, [])
        if len(peers_i) != 1:
            continue
        pos_j, _orient = peers_i[0]
        if pos_j <= pos_i:
            continue
        if len(candidate_crosses.get(pos_j, [])) != 1:
            continue
        ei = by_pos[pos_i]
        ej = by_pos[pos_j]
        if ei.index in matched_miswired_indices or ej.index in matched_miswired_indices:
            continue

        group_id = f"FIX-{next_group_num:02d}"
        next_group_num += 1

        cage_i = _switch_splitter_cage(ei.src_port)
        cage_j = _switch_splitter_cage(ej.src_port)
        is_splitter_flip = (
            not ei.is_sw_sw
            and not ej.is_sw_sw
            and ei.src_key_device == ej.src_key_device
            and cage_i is not None
            and cage_j is not None
            and cage_i[0] == cage_j[0]
            and cage_i[1] != cage_j[1]
        )

        if is_splitter_flip:
            assert cage_i is not None
            pattern = "splitter_flip"
            action = (
                f"[Splitter-Flip] Switch {ei.src_device} cage {cage_i[0]} "
                f"({ei.src_port}/{ej.src_port}) is seated properly - do NOT unplug the switch transceiver; "
                f"swap breakout tails on the host side between {ei.exp_dst_device}:{ei.exp_dst_port} and "
                f"{ej.exp_dst_device}:{ej.exp_dst_port}"
            )
            summary.counts["splitter_flip"] += 1
        else:
            pattern = "swap"
            if ei.src_key_device == ej.src_key_device:
                action = (
                    f"[Swap] Confirmed 2-way cross-connect: swap cables between {ei.src_device}:{ei.src_port} "
                    f"and {ej.src_device}:{ej.src_port} (restores both links in 1 swap)"
                )
            else:
                action = (
                    f"[Swap] Confirmed 2-way cross-connect: swap cables between "
                    f"{ei.src_device}:{ei.src_port} (expected {ei.exp_dst_device}:{ei.exp_dst_port}) and "
                    f"{ej.src_device}:{ej.src_port} (expected {ej.exp_dst_device}:{ej.exp_dst_port}) "
                    f"(restores both links in 1 swap)"
                )
            summary.counts["swap"] += 1

        attr = RowAttribution(fix_group=group_id, suggested_action=action, pattern=pattern)
        summary.miswired[ei.index] = attr
        summary.miswired[ej.index] = attr
        matched_miswired_indices.update((ei.index, ej.index))
        summary.groups.append({
            "fix_group": group_id,
            "pattern": pattern,
            "suggested_action": action,
            "members": [
                {"sheet": "Miswired_Links", "index": ei.index, "device": ei.src_device, "port": ei.src_port},
                {"sheet": "Miswired_Links", "index": ej.index, "device": ej.src_device, "port": ej.src_port},
            ],
        })

    # Pass 2: `Spare-Shift` (`Down_Links` / `Missing_Links` expected peer found on `Undefined_Links` spare port).
    missing_by_exp_target: dict[tuple[str, str], list[MissingEdgeInput]] = {}
    for m in eff_missing:
        if not m.can_pair_spare:
            continue
        if m.exp_dst_key_device and m.exp_dst_key_port:
            missing_by_exp_target.setdefault((m.exp_dst_key_device, m.exp_dst_key_port), []).append(m)

    undef_by_act_peer: dict[tuple[str, str], list[UndefinedEdgeInput]] = {}
    undef_by_act_host: dict[str, list[UndefinedEdgeInput]] = {}
    for u in undefined:
        if u.act_dst_key_device:
            undef_by_act_host.setdefault(u.act_dst_key_device, []).append(u)
            if u.act_dst_key_port:
                undef_by_act_peer.setdefault((u.act_dst_key_device, u.act_dst_key_port), []).append(u)

    used_undef_indices: set[int] = set()
    for m in eff_missing:
        if not m.can_pair_spare:
            continue
        target = (m.exp_dst_key_device, m.exp_dst_key_port)
        exact_undef = [
            u for u in undef_by_act_peer.get(target, [])
            if u.index not in used_undef_indices
            and (u.src_key_device, u.src_key_port) != (m.src_key_device, m.src_key_port)
        ]
        if len(exact_undef) == 1 and len(missing_by_exp_target.get(target, [])) == 1:
            u = exact_undef[0]
            used_undef_indices.add(u.index)
            group_id = f"FIX-{next_group_num:02d}"
            next_group_num += 1
            if u.src_key_device == m.src_key_device:
                action = (
                    f"[Spare-Shift] Expected peer {m.exp_dst_device}:{m.exp_dst_port} "
                    f"is online on local spare port {u.src_device}:{u.src_port}; "
                    f"move fiber from {u.src_port} back to {m.src_port} (do NOT replace transceiver)"
                )
            else:
                action = (
                    f"[Spare-Shift] Expected peer {m.exp_dst_device}:{m.exp_dst_port} "
                    f"is online on neighbor spare port {u.src_device}:{u.src_port}; "
                    f"move fiber from {u.src_device}:{u.src_port} back to {m.src_device}:{m.src_port} (do NOT replace transceiver)"
                )
            summary.missing[m.index] = RowAttribution(
                fix_group=group_id,
                suggested_action=action,
                pattern="spare_shift",
            )
            summary.undefined_notes[u.index] = (
                f"[{group_id}] Shifted peer belonging to planned link {m.src_device}:{m.src_port}"
            )
            summary.counts["spare_shift"] += 1
            summary.groups.append({
                "fix_group": group_id,
                "pattern": "spare_shift",
                "suggested_action": action,
                "members": [
                    {"sheet": eff_missing_sheet, "index": m.index, "device": m.src_device, "port": m.src_port},
                    {"sheet": "Undefined_Links", "index": u.index, "device": u.src_device, "port": u.src_port},
                ],
            })
            continue

        # Partial / ambiguous spare candidate on the same expected host
        host_undef = [
            u for u in undef_by_act_host.get(m.exp_dst_key_device, [])
            if u.index not in used_undef_indices
            and (u.src_key_device, u.src_key_port) != (m.src_key_device, m.src_key_port)
        ]
        if host_undef:
            u0 = host_undef[0]
            summary.missing[m.index] = RowAttribution(
                fix_group="",
                suggested_action=(
                    f"[Verify On-Site] Expected peer {m.exp_dst_device} seen on spare port {u0.src_device}:{u0.src_port} "
                    "(non-unique or partial port evidence); verify cable labels at both ends before moving"
                ),
                pattern="cautious_hint",
            )
            summary.counts["cautious_hints"] += 1

    # Pass 3: Cautious hints for partial / one-sided / group-only Miswired rows.
    planned_anomaly_endpoints: set[tuple[str, str]] = set()
    for e in miswired:
        planned_anomaly_endpoints.add((e.src_key_device, e.src_key_port))
        planned_anomaly_endpoints.add((e.exp_dst_key_device, e.exp_dst_key_port))
    for m in eff_missing:
        planned_anomaly_endpoints.add((m.src_key_device, m.src_key_port))
        planned_anomaly_endpoints.add((m.exp_dst_key_device, m.exp_dst_key_port))

    for pos_i, e in enumerate(by_pos):
        if e.index in matched_miswired_indices:
            continue
        if e.evidence_confidence == "group_only":
            summary.miswired[e.index] = RowAttribution(
                fix_group="",
                suggested_action=(
                    "[Verify On-Site] Unexpected peer seen at bond group level without per-port evidence; inspect member cable labels on-site before re-cabling"
                ),
                pattern="cautious_hint",
            )
            summary.counts["cautious_hints"] += 1
            continue

        act_ep = (e.act_dst_key_device, e.act_dst_key_port)
        ambiguous_multi = len(candidate_crosses.get(pos_i, [])) > 1
        partial_cross = (
            bool(act_ep[0] and act_ep[1])
            and act_ep != (e.exp_dst_key_device, e.exp_dst_key_port)
            and (
                act_ep in planned_anomaly_endpoints
                or _undirected_wire((e.src_key_device, e.src_key_port), act_ep) in partial_only_wires
            )
        )
        if ambiguous_multi or partial_cross:
            peer_disp = f"{e.act_dst_device}:{e.act_dst_port}".strip(":") or "peer"
            summary.miswired[e.index] = RowAttribution(
                fix_group="",
                suggested_action=(
                    f"[Verify On-Site] One-sided cross-connect sign involving {peer_disp} and another anomalous planned port; "
                    "two-way evidence is incomplete - verify cable labels at both ends before swapping"
                ),
                pattern="cautious_hint",
            )
            summary.counts["cautious_hints"] += 1

    summary.counts["groups"] = len(summary.groups)
    return summary
