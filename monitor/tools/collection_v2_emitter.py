#!/usr/bin/env python3
"""Publish one worker-bound Switch collection child from exact run artifacts.

This helper receives only paths; the cycle identity is read from a private
context file copied from an anonymous worker descriptor by the real cron.
The sidecar pair is prepared in one private directory and made visible with
one directory rename. No legacy marker is upgraded by the worker.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import argparse
import csv
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from project_contract import (  # noqa: E402
    _validate_collection_cycle_legacy_result,
    active_project_dir, collection_cycle_project_key,
    setup_collection_link_hop,
    validate_collection_cycle_identity,
    validate_collection_cycle_result,
)

try:
    import monitor.tools.auto_schedule_contract as _auto_schedule_contract  # noqa: E402
except ModuleNotFoundError as _asc_exc:
    if _asc_exc.name not in {"monitor", "monitor.tools", "monitor.tools.auto_schedule_contract"}:
        raise
    _auto_schedule_contract = None  # type: ignore[assignment]

PREFIX = "[HTTP_ZTP_TASK_RESULT] "
ROLE_NAMES = ("info_archive", "link_archive", "link_csv")
VALID_CATEGORIES = ("all", "device", "link")
SOURCE = {
    "ethernet": ("eth-info", "eth_spx-link", "eth_spx-link"),
    "spx": ("spx-info", "spx-link", "spx-link"),
    "infiniband": ("ib-info", "ib-link", "ib-link"),
    "nvlink": ("nvsw-info", "nvsw-link", "nvsw-link"),
}
_PENDING_CONTEXT_BYTES: dict[tuple[str, str], bytes] = {}


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def digest(content: bytes) -> dict[str, object]:
    return {"sha256": hashlib.sha256(content).hexdigest(), "size_bytes": len(content)}


def regular_member(path: Path, area: str, stem: str, suffix: str, *, project_key: str | None = None) -> tuple[str, bytes]:
    relative = path.relative_to(ROOT).as_posix()
    pure = PurePosixPath(relative)
    folder = "spectrumX" if area == "spx" else area
    if path.parent != ROOT / folder / "monitor" / stem:
        project = active_project_dir(ROOT)
        if (project is None or project_key != collection_cycle_project_key(str(project))
                or path.parent != project / "99-output-monitor" / folder / stem):
            raise ValueError("collection artifact does not belong to the active cycle project")
    if (pure.is_absolute() or str(pure) != relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
            or not re.fullmatch(r"[0-9]{8}-[0-9]{4}(?:-(?:air|prod))?" + re.escape(suffix), path.name)):
        raise ValueError("collection artifact location is invalid")
    current = ROOT
    for part in pure.parts:
        current = current / part
        # setup's own collection output link is the one walkable hop (R0, 2026-10-23)
        if current.is_symlink() and not setup_collection_link_hop(ROOT, current):
            raise ValueError("collection artifact traverses a symlink")
    if not current.is_file() or current.is_symlink():
        raise ValueError("collection artifact is missing")
    return relative, current.read_bytes()


def inventory_selection(
    content: bytes, slot: str, *, category: str = "all",
) -> tuple[tuple[str, ...], bool]:
    cat = str(category or "all").strip().casefold()
    if cat not in VALID_CATEGORIES:
        raise ValueError(f"invalid collection category: {category!r}")
    rows = list(csv.DictReader(io.StringIO(content.decode("utf-8"))))
    if not rows or not {"hostname", "type", "eth0_ip"}.issubset(rows[0]):
        raise ValueError("frozen inventory schema is invalid")
    area, scope = slot.split("/", 1)
    selected_types = {
        "ethernet": {"air"} if scope == "air" else {"eth", "eth_spx", "server_bcm"},
        "spx": {"spx", "spx_leaf", "spx_spine", "server_minerva"},
        "infiniband": {"ib"}, "nvlink": {"nvl"},
    }[area]
    selected = [row for row in rows if row["type"].strip().lower() in selected_types]
    names = tuple(row["hostname"].strip() for row in selected)
    if (not names or any(not name or not row["eth0_ip"].strip()
                         for name, row in zip(names, selected))
            or len({name.casefold() for name in names}) != len(names)):
        raise ValueError("frozen inventory selected zero or invalid targets")
    spx_names = tuple(
        row["hostname"].strip()
        for row in selected
        if row["type"].strip().lower() in {"eth_spx", "spx", "spx_leaf", "spx_spine"}
    )
    link_selected = False if scope == "air" else (area not in {"ethernet", "spx"} or bool(spx_names))
    if cat == "link":
        if scope == "air":
            return (), False
        if area in {"ethernet", "spx"}:
            return spx_names, bool(spx_names)
        return names, True
    return names, link_selected


def build_category_target_plan(
    category: str,
    slot: str,
    planned_devices: Sequence[str],
    *,
    has_link_targets: bool,
    ufm_targets: Sequence[str] = (),
) -> dict[str, object]:
    cat = str(category or "all").strip().casefold()
    if cat not in VALID_CATEGORIES:
        raise ValueError(f"invalid collection category: {category!r}")
    eff_link = False if slot == "ethernet/air" else bool(has_link_targets)
    devices = list(planned_devices)
    applicable = bool(devices) and (cat != "link" or eff_link)
    doc: dict[str, object] = {
        "category": cat,
        "slot": slot,
        "state": "present" if applicable else "not_applicable",
        "planned_devices": devices if applicable else [],
        "planned_count": len(devices) if applicable else 0,
        "has_link_targets": eff_link,
    }
    if slot == "infiniband/prod" and ufm_targets:
        doc["ufm_targets"] = [u.split("|", 1)[0] for u in ufm_targets]
    return doc


def write_v2_context_file(
    path: Path,
    context: Mapping[str, object],
    *,
    category: str = "all",
    category_target_plan: Mapping[str, object] | None = None,
) -> bytes:
    cat = str(category or context.get("category") or "all").strip().casefold()
    if cat not in VALID_CATEGORIES:
        raise ValueError(f"invalid collection category: {category!r}")
    slot = str(context.get("source_slot") or "")
    plan_doc = (
        dict(category_target_plan)
        if isinstance(category_target_plan, Mapping)
        else (
            dict(context["category_target_plan"])
            if isinstance(context.get("category_target_plan"), Mapping)
            else build_category_target_plan(cat, slot, (), has_link_targets=False)
        )
    )
    payload = canonical({
        **dict(context),
        "category": cat,
        "category_target_plan": plan_doc,
    })
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return payload


def _fallback_validate_v2_category_roles(
    roles: Sequence[Mapping[str, object]],
    *,
    category: str = "all",
    slot: str = "ethernet/prod",
    has_link_targets: bool = True,
    http_root: Path | None = None,
    run_window_epoch: tuple[float, float] | None = None,
    previous_artifact_hashes: set[str] | frozenset[str] | None = None,
) -> tuple[dict[str, object], ...]:
    if _auto_schedule_contract is not None:
        return _auto_schedule_contract.validate_v2_category_roles(
            roles,
            category=category,
            slot=slot,
            has_link_targets=has_link_targets,
            http_root=http_root,
            run_window_epoch=run_window_epoch,
            previous_artifact_hashes=previous_artifact_hashes,
        )
    cat = str(category or "all").strip().casefold()
    if cat not in VALID_CATEGORIES:
        raise ValueError(f"invalid v2 category {category!r}")
    eff_link = False if slot == "ethernet/air" else bool(has_link_targets)
    if cat == "device":
        exp_states = ("present", "not_applicable", "not_applicable")
    elif cat == "link":
        exp_states = ("not_applicable", "present", "present") if eff_link else ("not_applicable",) * 3
    else:
        exp_states = ("present", "present", "present") if eff_link else ("present", "not_applicable", "not_applicable")
    if len(roles) != 3:
        raise ValueError("v2 roles must have exact length 3")
    out: list[dict[str, object]] = []
    for idx, rname in enumerate(ROLE_NAMES):
        r = roles[idx]
        if r.get("role") != rname or r.get("state") != exp_states[idx]:
            raise ValueError(f"role {rname!r} state mismatch")
        if exp_states[idx] == "not_applicable":
            if any(r.get(k) is not None for k in ("relative_path", "sha256", "size_bytes")):
                raise ValueError("not_applicable role must have null fields")
            out.append({"role": rname, "state": "not_applicable", "relative_path": None, "sha256": None, "size_bytes": None})
            continue
        rel = str(r["relative_path"])
        sha = str(r["sha256"])
        sz = int(r["size_bytes"])  # type: ignore[arg-type]
        if sz <= 0:
            raise ValueError("0-byte artifact rejected")
        if previous_artifact_hashes and sha in previous_artifact_hashes:
            raise ValueError("cross-round borrowed artifact digest rejected")
        if http_root is not None:
            fp = Path(http_root) / rel
            if fp.is_symlink() or not fp.is_file() or fp.stat().st_size != sz:
                raise ValueError("artifact missing or size mismatch")
            if run_window_epoch is not None:
                mt = fp.stat().st_mtime
                if mt < run_window_epoch[0] - 1.0 or mt > run_window_epoch[1] + 5.0:
                    raise ValueError("artifact mtime outside run window")
            if rname in ("info_archive", "link_archive"):
                try:
                    with tarfile.open(fp, "r:gz") as tf:
                        if not any(m.isfile() and m.size > 0 for m in tf.getmembers()):
                            raise ValueError("empty tar archive")
                except tarfile.TarError as exc:
                    raise ValueError("invalid tar.gz archive") from exc
        out.append({"role": rname, "state": "present", "relative_path": rel, "sha256": sha, "size_bytes": sz})
    if out[1]["state"] == "present" and out[2]["state"] == "present":
        if Path(str(out[1]["relative_path"])).name.removesuffix(".tar.gz") != Path(str(out[2]["relative_path"])).name.removesuffix(".csv"):
            raise ValueError("link archive and CSV timestamps disagree")
    return tuple(out)


def verify_runtime_snapshots(context: dict, inventory_path: Path) -> None:
    hashes = context["runtime_input_hashes"]
    if not isinstance(hashes, dict):
        raise ValueError("runtime source hashes are invalid")
    allowed = {"leases": ".leases", "air_json": ".air.json",
               "dhcp_log": ".dhcp.log"}
    if not set(hashes).issubset(set(allowed) | {"journal_derived_rows"}):
        raise ValueError("runtime source hash keys are invalid")
    for key, suffix in allowed.items():
        if key not in hashes:
            continue
        path = inventory_path.with_suffix(suffix)
        if path.is_symlink() or not path.is_file():
            raise ValueError("runtime source snapshot is not a regular file")
        if hashlib.sha256(path.read_bytes()).hexdigest() != hashes[key]:
            raise ValueError("runtime source changed after worker snapshot")
    if "journal_derived_rows" in hashes and hashlib.sha256(
        canonical(context["prod_runtime_rows"])
    ).hexdigest() != hashes["journal_derived_rows"]:
        raise ValueError("journal-derived rows changed after worker snapshot")


def build_result(args: argparse.Namespace) -> tuple[dict, bytes, bytes, Path]:
    context = json.loads(args.context_file.read_text(encoding="utf-8"))
    shapes = ({
        "identity", "source_slot", "artifacts", "input_inventory_sha256"
    }, {
        "identity", "source_slot", "artifacts", "input_inventory_sha256",
        "target_plan", "target_plan_sha256", "air_dynamic_rows",
        "prod_runtime_rows", "runtime_input_hashes"
    })
    optional_shapes = (*shapes, *(shape | {"activity"} for shape in shapes))
    v25_extra_keys = {"category", "category_target_plan", "run_window_epoch", "previous_artifact_hashes"}
    if not isinstance(context, dict) or (set(context) - v25_extra_keys) not in optional_shapes:
        raise ValueError("worker context shape is invalid")
    arg_category = getattr(args, "category", None)
    ctx_category = context.get("category")
    if arg_category is not None and ctx_category is not None:
        if str(arg_category).strip().casefold() != str(ctx_category).strip().casefold():
            raise ValueError("collection category disagrees with worker context")
    eff_category = str(
        ctx_category if ctx_category is not None else (arg_category if arg_category is not None else "all")
    ).strip().casefold()
    if eff_category not in VALID_CATEGORIES:
        raise ValueError("collection category is invalid")
    identity = validate_collection_cycle_identity(context["identity"])
    slot = context["source_slot"]
    if slot not in {"ethernet/air", "ethernet/prod", "spx/prod", "infiniband/prod", "nvlink/prod"}:
        raise ValueError("collection source slot is invalid")
    area, scope = slot.split("/", 1)
    if scope != identity["scope"] and identity["scope"] != "all":
        raise ValueError("collection slot scope disagrees with cycle")
    paths = context["artifacts"]
    if not isinstance(paths, dict) or set(paths) != {
        "evidence", "envelope", "input_inventory"
    }:
        raise ValueError("artifact binding shape is invalid")
    slot_dir = (ROOT / "monitor/status/collection-cycles" / identity["project_key"]
                / identity["scope"] / "switch_collection" / "artifacts"
                / f"{identity['sequence']:020d}" / slot.replace("/", "-"))
    expected = {
        "evidence": str(slot_dir / "evidence-manifest.json"),
        "envelope": str(slot_dir / "identity-envelope.json"),
        "input_inventory": str(slot_dir.parent / "inputs" /
                               f"{slot.replace('/', '-')}.csv"),
    }
    if paths != expected:
        raise ValueError("artifact bindings do not match private slot")
    frozen = Path(paths["input_inventory"]).read_bytes()
    if hashlib.sha256(frozen).hexdigest() != context["input_inventory_sha256"]:
        raise ValueError("frozen inventory changed after worker allocation")
    if "runtime_input_hashes" in context:
        verify_runtime_snapshots(context, Path(paths["input_inventory"]))
    static_all_selected, static_all_link = inventory_selection(frozen, slot, category="all")
    static_cat_selected, static_cat_link = inventory_selection(frozen, slot, category=eff_category)
    ufm_targets: tuple[str, ...] = ()
    if "target_plan" in context:
        plan = context["target_plan"]
        base_keys = {"eth", "spx", "ib", "nv", "dynamic_identities", "ufm"}
        if not isinstance(plan, dict) or set(plan) not in (
            base_keys, base_keys | {"bcm", "minerva", "spx_switches"}
        ) or digest(canonical(plan))["sha256"] != context["target_plan_sha256"]:
            raise ValueError("frozen target plan is invalid")
        # UFM rows (owner 2026-10-21) only ride on the infiniband slot and never count as devices.
        if not isinstance(plan["ufm"], list) or (area != "infiniband" and plan["ufm"]):
            raise ValueError("frozen target plan UFM rows are invalid")
        active_key = {"ethernet": "eth", "spx": "spx_switches", "infiniband": "ib", "nvlink": "nv"}[area]
        entries = plan[active_key]
        if area in {"ethernet", "spx"} and scope == "prod":
            entries = entries + plan.get("bcm" if area == "ethernet" else "minerva", [])
        if not isinstance(entries, list) or any(not isinstance(row, str) or "|" not in row
                                                 for row in entries):
            raise ValueError("frozen target plan entries are invalid")
        all_plan_selected = tuple(row.split("|", 1)[0] for row in entries)
        if (not all_plan_selected
                or len(set(name.casefold() for name in all_plan_selected)) != len(all_plan_selected)
                or not set(static_all_selected).issubset(set(all_plan_selected))):
            raise ValueError("frozen target plan disagrees with static inventory")
        plan_link_selected = False if scope == "air" else bool(plan["spx"] if area == "ethernet" else plan[active_key])
        if area in {"ethernet", "spx"} and static_all_link != plan_link_selected:
            raise ValueError("frozen target plan link applicability changed")
        if eff_category == "link":
            if scope == "air":
                selected, link_selected = (), False
            elif area in {"ethernet", "spx"}:
                spx_entries = plan["spx" if area == "ethernet" else active_key]
                if not isinstance(spx_entries, list) or any(
                    not isinstance(row, str) or "|" not in row for row in spx_entries
                ):
                    raise ValueError("frozen target plan SPX entries are invalid")
                selected = tuple(row.split("|", 1)[0] for row in spx_entries)
                if (len(set(name.casefold() for name in selected)) != len(selected)
                        or not set(selected).issubset(set(all_plan_selected))):
                    raise ValueError("frozen target plan SPX entries disagree with inventory")
                link_selected = bool(selected)
            else:
                selected, link_selected = all_plan_selected, True
            ufm_targets = tuple(plan["ufm"]) if area == "infiniband" else ()
        else:
            selected, link_selected = all_plan_selected, plan_link_selected
            ufm_targets = tuple(plan["ufm"]) if (area == "infiniband" and eff_category == "all") else ()
    else:
        selected, link_selected = static_cat_selected, static_cat_link
    planned = tuple(line.strip() for line in args.planned_file.read_text(
        encoding="utf-8").splitlines() if line.strip())
    if planned != selected:
        raise ValueError("collector target set differs from frozen worker selection")
    markers = [line.removeprefix(PREFIX) for line in args.legacy_result_file.read_text(
        encoding="utf-8").splitlines() if line.startswith(PREFIX)]
    if len(markers) != 1:
        raise ValueError("legacy collector result is missing or duplicated")
    legacy = _validate_collection_cycle_legacy_result(json.loads(markers[0]))
    if legacy["state"] == "failed" or legacy["planned"] != len(selected):
        raise ValueError("failed or inconsistent collector cannot publish v2")

    supplied = (args.info, args.link, args.csv)
    base_roles: list[dict[str, object]] = []
    raw_role_contents: dict[int, bytes] = {}
    for index, role in enumerate(ROLE_NAMES):
        if index == 0:
            applicable = eff_category in {"all", "device"}
        else:
            applicable = eff_category in {"all", "link"} and scope != "air" and bool(link_selected)
        if not applicable:
            if supplied[index] is not None:
                raise ValueError("unexpected inapplicable artifact")
            base_roles.append({"role": role, "state": "not_applicable",
                               "relative_path": None, "sha256": None, "size_bytes": None})
            continue
        if supplied[index] is None:
            raise ValueError("required archive or CSV is missing")
        suffix = ".csv" if index == 2 else ".tar.gz"
        stem = SOURCE[area][index]
        if index == 0 and "target_plan" in context and not plan[active_key]:
            stem = "bcm-info" if area == "ethernet" else "minerva-info"
        relative, content = regular_member(
            supplied[index], area, stem, suffix, project_key=identity["project_key"],
        )
        raw_role_contents[index] = content
        base_roles.append({"role": role, "state": "present", "relative_path": relative,
                           **digest(content)})

    run_win: tuple[float, float] | None = getattr(args, "run_window_epoch", None)
    if run_win is None and "run_window_epoch" in context:
        raw_win = context["run_window_epoch"]
        if (
            not isinstance(raw_win, list)
            or len(raw_win) != 2
            or any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in raw_win)
        ):
            raise ValueError("worker context run_window_epoch is invalid")
        run_win = (float(raw_win[0]), float(raw_win[1]))
    prev_hashes: frozenset[str] | None = getattr(args, "previous_artifact_hashes", None)
    if prev_hashes is None and "previous_artifact_hashes" in context:
        raw_prev = context["previous_artifact_hashes"]
        if not isinstance(raw_prev, list) or any(not isinstance(h, str) for h in raw_prev):
            raise ValueError("worker context previous_artifact_hashes is invalid")
        prev_hashes = frozenset(raw_prev)

    explicit_v25_mode = bool(
        arg_category is not None
        or "category" in context
        or "category_target_plan" in context
        or run_win is not None
        or prev_hashes is not None
    )
    is_legacy_synthetic_bytes = (
        not explicit_v25_mode
        and all(
            len(raw_role_contents[idx]) > 0 and not raw_role_contents[idx].startswith(b"\x1f\x8b")
            for idx in raw_role_contents
            if idx in (0, 1)
        )
        and any(idx in raw_role_contents for idx in (0, 1))
    )
    try:
        validated_base = _fallback_validate_v2_category_roles(
            base_roles,
            category=eff_category,
            slot=slot,
            has_link_targets=link_selected,
            http_root=None if is_legacy_synthetic_bytes else ROOT,
            run_window_epoch=run_win,
            previous_artifact_hashes=prev_hashes,
        )
    except ValueError as exc:
        if getattr(exc, "code", "") == "link_timestamp_mismatch":
            raise ValueError("link archive and CSV timestamps disagree") from exc
        raise
    roles: list[dict[str, object]] = [dict(item) for item in validated_base]
    activity_binding = None
    activity_path = getattr(args, "activity", None)
    if "activity" in context:
        if area != "ethernet" or activity_path is None or str(activity_path) != context["activity"].get("sidecar_path"):
            raise ValueError("Ethernet activity sidecar does not match worker context")
        from monitor.tools.issue_tracker_activity_source import (  # noqa: E402
            load_eth_activity_evidence, validate_worker_eth_activity_context,
        )
        activity_binding = validate_worker_eth_activity_context(context)
        archive = roles[0]
        if archive["state"] != "present":
            raise ValueError("Ethernet activity archive is absent")
        sources = {
            role: Path(context["activity"]["sources"][role]["path"])
            for role in ("dot", "inventory", "device_aliases")
        }
        sources["archive"] = ROOT / archive["relative_path"]
        raw_activity = activity_path.read_bytes()
        payload = json.loads(raw_activity)
        report_path = Path(payload["report"]["path"])
        expected_report = (
            ROOT / "tools/lldp-analyze-tool/99-output-p2p"
            / (sources["archive"].name.removesuffix(".tar.gz")
               + "-ethernet-topology-validation.xlsx")
        ).resolve()
        if report_path != expected_report:
            raise ValueError("Ethernet activity report is not the exact archive output")
        load_eth_activity_evidence(
            activity_path, sources=sources, report_path=report_path,
            expected_evidence_sha256=hashlib.sha256(raw_activity).hexdigest(),
            expected_cycle_binding=activity_binding,
        )
        if (payload["sources"]["archive"] != {
                "path": str(sources["archive"]), "sha256": archive["sha256"]
        } or digest(sources["archive"].read_bytes()) != {
                "sha256": archive["sha256"], "size_bytes": archive["size_bytes"]
        }):
            raise ValueError("Ethernet activity archive disagrees with info role")
        roles.append({
            "role": "activity_observation", "state": "present",
            "relative_path": (slot_dir / "activity-observation.json").relative_to(ROOT).as_posix(),
            **digest(raw_activity),
        })
    elif activity_path is not None:
        raise ValueError("unexpected Ethernet activity sidecar")
    # REQ7 R1 (2026-10-23): the cron.sh UFM lane's run record binds its IB analysis to this cycle only
    # when the record names this cycle and the run succeeded; otherwise the slot keeps its base roles,
    # because a UFM problem never changes the switch result (infiniband/monitor/UFM-MONITOR.md 15).
    ufm_binding = None
    ufm_record = getattr(args, "ufm_run_record", None)
    if ufm_record is not None:
        if slot != "infiniband/prod":
            print("UFM IB analysis not bound: only a prod IB slot binds it", file=sys.stderr)
        else:
            try:
                from monitor.tools.collection_ufm_run_binding import UfmRunBindingHold, derive_ufm_run_roles
            except ImportError as exc:   # a broken install must not fail the switch slot
                print(f"UFM IB analysis not bound: binding module unavailable: {exc}", file=sys.stderr)
            else:
                try:
                    ufm_roles, ufm_binding = derive_ufm_run_roles(identity, ufm_record, http_root=ROOT)
                except UfmRunBindingHold as exc:
                    print(f"UFM IB analysis not bound to this cycle: {exc}", file=sys.stderr)
                else:
                    roles.extend(ufm_roles)
    computed_cat_plan = build_category_target_plan(
        eff_category,
        slot,
        selected,
        has_link_targets=link_selected,
        ufm_targets=ufm_targets,
    )
    if "category_target_plan" in context:
        raw_cat_plan = context["category_target_plan"]
        if not isinstance(raw_cat_plan, dict):
            raise ValueError("worker context category_target_plan must be a mapping")
        for chk_key in ("category", "slot", "state", "planned_count", "planned_devices"):
            if chk_key in raw_cat_plan and raw_cat_plan[chk_key] != computed_cat_plan[chk_key]:
                raise ValueError(f"worker context category_target_plan.{chk_key} disagrees with selection")
        category_target_plan: dict[str, object] = {**computed_cat_plan, **raw_cat_plan}
    else:
        category_target_plan = computed_cat_plan

    evidence = canonical({
        "category": eff_category,
        "category_target_plan": category_target_plan,
        "roles": roles,
    })
    context_out = canonical({
        **context,
        "category": eff_category,
        "category_target_plan": category_target_plan,
    })
    _PENDING_CONTEXT_BYTES[(str(slot_dir), digest(evidence)["sha256"])] = context_out

    envelope_body = {
        "identity": identity, "source_slot": slot, "state": legacy["state"],
        "planned": legacy["planned"], "succeeded": legacy["succeeded"],
        "failed_count": legacy["failed_count"],
        "input_inventory_sha256": hashlib.sha256(frozen).hexdigest(),
        "evidence": digest(evidence),
    }
    if "target_plan_sha256" in context:
        envelope_body["target_plan_sha256"] = context["target_plan_sha256"]
        envelope_body["runtime_input_hashes"] = context["runtime_input_hashes"]
    if activity_binding is not None:
        envelope_body["activity_context_sha256"] = activity_binding["context_sha256"]
    if ufm_binding is not None:
        envelope_body["ufm_run_binding"] = ufm_binding
    envelope = canonical(envelope_body)
    failed_devices_v2 = [
        {
            "hostname": item["hostname"],
            "operations": item["operation"].split(","),
            "reason": item["reason"],
        }
        for item in legacy["failed_devices"]
    ]
    child = {
        **legacy, **identity, "schema_version": 2, "source_slot": slot,
        "failed_devices": failed_devices_v2,
        "evidence": digest(evidence), "envelope": digest(envelope),
        "input_inventory_sha256": hashlib.sha256(frozen).hexdigest(),
    }
    validate_collection_cycle_result(child, expected_identity=identity,
                                     expected_slot=slot)
    return child, evidence, envelope, slot_dir


def _publication_parent(
    sidecar_dir: Path, *, create_missing: bool = True,
) -> tuple[int, str]:
    """Open the canonical status ancestry without following a swapped component."""
    try:
        parts = sidecar_dir.relative_to(ROOT).parts
    except ValueError as exc:
        raise ValueError("collection sidecar is outside the project") from exc
    if (
        len(parts) != 9
        or parts[:3] != ("monitor", "status", "collection-cycles")
        or re.fullmatch(r"[0-9a-f]{64}", parts[3]) is None
        or parts[4] not in {"air", "prod", "all"}
        or parts[5:7] != ("switch_collection", "artifacts")
        or re.fullmatch(r"[0-9]{20}", parts[7]) is None
        or parts[8] not in {
            "ethernet-air", "ethernet-prod", "spx-prod", "infiniband-prod", "nvlink-prod"
        }
    ):
        raise ValueError("collection sidecar slot is not canonical")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("platform lacks no-follow directory publication")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(ROOT, flags)
    try:
        for part in parts[:-1]:
            try:
                child_fd = os.open(part, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                if not create_missing:
                    raise
                try:
                    os.mkdir(part, mode=0o700, dir_fd=parent_fd)
                except FileExistsError:
                    pass
                child_fd = os.open(part, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd
        return parent_fd, parts[-1]
    except BaseException:
        os.close(parent_fd)
        raise


def _assert_publication_parent_bound(sidecar_dir: Path, parent_fd: int) -> None:
    """Detect a visible rebind; not exclusion against a noncooperating rename."""
    current_fd, _leaf = _publication_parent(sidecar_dir, create_missing=False)
    try:
        held = os.fstat(parent_fd)
        current = os.fstat(current_fd)
        if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError("collection publication status ancestry changed")
    finally:
        os.close(current_fd)


def _activity_bytes(parent_fd: int, leaf: str) -> bytes:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    inputs_fd = os.open("inputs", flags, dir_fd=parent_fd)
    try:
        source_fd = os.open(
            f"{leaf}.activity.json", os.O_RDONLY | os.O_NOFOLLOW,
            dir_fd=inputs_fd,
        )
        try:
            source = os.fstat(source_fd)
            if not stat.S_ISREG(source.st_mode) or source.st_nlink != 1:
                raise ValueError("Ethernet activity sidecar is not single-link regular")
            with os.fdopen(source_fd, "rb", closefd=False) as stream:
                return stream.read()
        finally:
            os.close(source_fd)
    finally:
        os.close(inputs_fd)


def publish(
    sidecar_dir: Path,
    evidence: bytes,
    envelope: bytes,
    *,
    context_bytes: bytes | None = None,
) -> None:
    parent_fd, leaf = _publication_parent(sidecar_dir)
    stage_name: str | None = None
    stage_fd: int | None = None
    published = False
    renamed = False
    evidence_doc = json.loads(evidence)
    envelope_doc = json.loads(envelope)
    resolved_context = context_bytes
    if resolved_context is None:
        resolved_context = _PENDING_CONTEXT_BYTES.pop(
            (str(sidecar_dir), digest(evidence)["sha256"]),
            None,
        )
    if resolved_context is None:
        cat_val = str(evidence_doc.get("category") or "all")
        slot_val = str(envelope_doc.get("source_slot") or "")
        cat_plan_val = evidence_doc.get("category_target_plan")
        if not isinstance(cat_plan_val, dict):
            cat_plan_val = build_category_target_plan(
                cat_val, slot_val, (), has_link_targets=False,
            )
        resolved_context = canonical({
            "identity": envelope_doc.get("identity"),
            "source_slot": slot_val,
            "input_inventory_sha256": envelope_doc.get("input_inventory_sha256"),
            "category": cat_val,
            "category_target_plan": cat_plan_val,
        })
    members = [("context.json", resolved_context),
               ("evidence-manifest.json", evidence),
               ("identity-envelope.json", envelope)]
    try:
        _assert_publication_parent_bound(sidecar_dir, parent_fd)
        for _attempt in range(16):
            candidate = ".v2-evidence-" + secrets.token_hex(16)
            try:
                os.mkdir(candidate, mode=0o700, dir_fd=parent_fd)
                stage_name = candidate
                break
            except FileExistsError:
                continue
        if stage_name is None:
            raise OSError("cannot reserve a private collection evidence stage")
        stage_fd = os.open(
            stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent_fd,
        )
        roles = json.loads(evidence)["roles"]
        if len(roles) == 4:
            role = roles[3]
            if role["role"] != "activity_observation" or role["state"] != "present":
                raise ValueError("Ethernet activity role is invalid")
            raw = _activity_bytes(parent_fd, leaf)
            if digest(raw) != {"sha256": role["sha256"],
                               "size_bytes": role["size_bytes"]}:
                raise ValueError("Ethernet activity sidecar changed before publication")
            members.append(("activity-observation.json", raw))
        elif len(roles) == 10:
            from monitor.tools.collection_ufm_run_binding import validate_ufm_run_binding
            bound_envelope = json.loads(envelope)
            # Replayed once more just before publication: the files may not change in between.
            validate_ufm_run_binding(
                bound_envelope["identity"], bound_envelope.get("ufm_run_binding"), roles[3:],
                http_root=ROOT,
            )
        elif len(roles) != 3:
            raise ValueError("collection evidence role count is invalid")
        for name, content in members:
            descriptor = os.open(
                name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600, dir_fd=stage_fd,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        os.fsync(stage_fd)
        lock_fd: int | None = None
        for _lock_attempt in range(8):
            try:
                lock_fd = os.open(
                    ".publish.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                    0o600, dir_fd=parent_fd,
                )
                break
            except FileNotFoundError:
                _assert_publication_parent_bound(sidecar_dir, parent_fd)
                if _lock_attempt == 7:
                    raise
        assert lock_fd is not None
        try:
            lock_stat = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_nlink != 1:
                raise ValueError("collection publication lock is not single-link regular")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("collection sidecar slot already exists")
            _assert_publication_parent_bound(sidecar_dir, parent_fd)
            # The directory FDs, not the path recheck, guard this rename from
            # following a rebound status path; keep both fd arguments.
            os.rename(
                stage_name, leaf,
                src_dir_fd=parent_fd, dst_dir_fd=parent_fd,
            )
            renamed = True
            os.fsync(parent_fd)
            _assert_publication_parent_bound(sidecar_dir, parent_fd)
            published = True
        finally:
            os.close(lock_fd)
    finally:
        try:
            try:
                if not published and stage_fd is not None:
                    for name, _content in members:
                        try:
                            os.unlink(name, dir_fd=stage_fd)
                        except FileNotFoundError:
                            pass
            finally:
                if stage_fd is not None:
                    os.close(stage_fd)
            if not published and stage_name is not None:
                os.rmdir(leaf if renamed else stage_name, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--context-file", type=Path, required=True,
                        help="Worker-bound collection cycle context JSON path.")
    parser.add_argument("--legacy-result-file", type=Path, required=True,
                        help="Collector output containing its legacy result marker.")
    parser.add_argument("--planned-file", type=Path, required=True,
                        help="Newline-delimited frozen collector target list.")
    parser.add_argument("--info", type=Path,
                        help="Collector info archive path for the source slot.")
    parser.add_argument("--link", type=Path,
                        help="Collector link archive path when applicable.")
    parser.add_argument("--csv", type=Path,
                        help="Collector link CSV path when applicable.")
    parser.add_argument("--category", choices=VALID_CATEGORIES, default=None,
                        help="Collection category role contract (all, device, or link).")
    parser.add_argument("--activity", type=Path,
                        help="Worker-bound Ethernet activity sidecar when applicable.")
    parser.add_argument("--ufm-run-record", type=Path,
                        help="The UFM lane's run record of this cycle (prod IB slot); bound only "
                             "when it names this cycle and the run and its analysis succeeded.")
    args = parser.parse_args()
    try:
        child, evidence, envelope, sidecar_dir = build_result(args)
        publish(sidecar_dir, evidence, envelope)
    except (OSError, ValueError, KeyError, TypeError, UnicodeError,
            json.JSONDecodeError) as exc:
        print(f"v2 evidence publication failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(PREFIX + canonical(child).decode("utf-8").rstrip("\n"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
