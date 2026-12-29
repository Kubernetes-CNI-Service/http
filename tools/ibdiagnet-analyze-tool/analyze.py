#!/usr/bin/env python3
"""User-facing and managed entry point for single and directory-batch IB topology analysis."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import sys

PROJECT = Path(__file__).resolve().parent
HTTP_ROOT = PROJECT.parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))
if str(HTTP_ROOT / "ztp/tools") not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT / "ztp/tools"))
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

from ib_topology_provenance import ProvenanceError, read_report_provenance  # noqa: E402
from lib.snapshot import archive_stem, default_report_path, is_supported_archive  # noqa: E402
from scripts.validate_ib_topology import (  # noqa: E402
    DEFAULT_PROFILE_CATALOG,
    default_validation_directory,
    main as validate_main,
)


REPORT_SUFFIX = "-topology-validation.xlsx"
UFM_SNAPSHOT_RE = re.compile(
    r"^(?P<stem>(?P<run_id>(?P<minute>\d{8}-\d{4})-(?P<env>prod|air)-[0-9a-f]{16})"
    r"_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))_(?P<file>ibdiagnet2\.tgz|iblinkinfo\.log)$"
)


def is_snapshot_directory(path: Path) -> bool:
    return path.is_dir() and (path / "ibdiagnet2.net_dump").is_file()


def is_iblinkinfo_file(path: Path) -> bool:
    return (
        path.is_file()
        and "iblinkinfo" in path.name.casefold()
        and path.suffix.casefold() in {".log", ".txt", ".out"}
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _qualified_ufm_snapshot(path: Path) -> bool:
    matched = UFM_SNAPSHOT_RE.fullmatch(path.name)
    if matched is None or not path.is_file():
        return False
    done_path = path.with_name(path.name.rsplit(".", 1)[0] + ".done")
    if not done_path.is_file():
        return True
    try:
        lines = done_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    fields = dict(line.split("=", 1) for line in lines if "=" in line)
    if "result" in fields:
        if fields["result"].strip() != "ok":
            return False
    elif fields.get("rc", "0").strip() not in {"0", "1", "124", "137"}:
        return False
    if fields.get("run_id") and fields["run_id"].strip() != matched.group("run_id"):
        return False
    if fields.get("hostname", "").strip():
        from tools.device_identity import short_key
        if short_key(fields["hostname"]) != short_key(matched.group("node")):
            return False
    if fields.get("sha256") and fields["sha256"].strip() != _sha256_file(path):
        return False
    return True


def newest_qualified_ufm_snapshot(ufm_directory: Path) -> Path | None:
    if not ufm_directory.is_dir():
        return None
    candidates: list[tuple[str, int, str, Path]] = []
    for path in ufm_directory.iterdir():
        matched = UFM_SNAPSHOT_RE.fullmatch(path.name)
        if matched is None or not _qualified_ufm_snapshot(path):
            continue
        candidates.append((matched.group("minute"), path.stat().st_mtime_ns, path.name, path))
    return max(candidates)[3] if candidates else None


def ib_info_directories(output_directory: Path) -> list[Path]:
    """Return supported ib-info locations associated with an output directory."""
    candidates = [
        output_directory / "ib-info",
        output_directory / "infiniband" / "ib-info",
        output_directory.parent / "99-output-monitor" / "infiniband" / "ib-info",
    ]
    default_output = (PROJECT / "99-output-p2p").resolve()
    if output_directory.resolve() == default_output:
        candidates.insert(0, PROJECT.parent / "ib-info")
    result: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_dir() and resolved not in seen:
            seen.add(resolved)
            result.append(resolved)
    return result


def _ib_info_sources(output_directory: Path) -> dict[str, Path]:
    sources: list[Path] = []
    for ib_info in ib_info_directories(output_directory):
        sources.extend(
            path for path in ib_info.rglob("*")
            if path.is_file()
            and not path.name.startswith("._")
            and (
                ("ibdiagnet" in path.name.casefold() and is_supported_archive(path))
                or is_iblinkinfo_file(path)
            )
        )

    by_name: dict[str, Path] = {}
    for source in sorted(set(path.resolve() for path in sources)):
        previous = by_name.get(source.name)
        if previous is not None and previous != source:
            raise ValueError(
                f"multiple ib-info inputs have the same filename {source.name!r}: "
                f"{previous} and {source}"
            )
        by_name[source.name] = source
    return by_name


def link_ib_info_inputs(output_directory: Path) -> list[Path]:
    """Link discovered ibdiagnet/iblinkinfo inputs into the output directory."""
    output_directory = Path(output_directory).resolve(strict=True)
    directory_flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                       | getattr(os, "O_NOFOLLOW", 0)
                       | getattr(os, "O_CLOEXEC", 0))
    if not getattr(os, "O_DIRECTORY", 0) or not getattr(os, "O_NOFOLLOW", 0):
        raise ValueError("output directory cannot be safely bound")
    parent_fd = os.open(output_directory, directory_flags)

    def require_visible_parent() -> None:
        visible = output_directory.lstat()
        if (not stat.S_ISDIR(visible.st_mode)
                or (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino)):
            raise ValueError("output directory identity changed")

    linked: list[Path] = []
    try:
        parent = os.fstat(parent_fd)
        require_visible_parent()
        by_name = _ib_info_sources(output_directory)
        for name, source in by_name.items():
            require_visible_parent()
            destination = output_directory / name
            relative_target = Path(os.path.relpath(source, start=output_directory))
            if destination.is_symlink():
                try:
                    current = destination.resolve(strict=True)
                except OSError as exc:
                    raise ValueError(f"broken ib-info link in output directory: {destination}") from exc
                if current != source:
                    raise ValueError(
                        f"ib-info link points to a different file: {destination} -> {current}; "
                        f"expected {source}"
                    )
                if destination.readlink().is_absolute():
                    temporary_name = f".{name}.{secrets.token_hex(8)}.relative-link.tmp"
                    os.symlink(relative_target, temporary_name, dir_fd=parent_fd)
                    try:
                        require_visible_parent()
                        os.replace(temporary_name, name,
                                   src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                        require_visible_parent()
                    finally:
                        try:
                            if os.readlink(temporary_name, dir_fd=parent_fd) == str(relative_target):
                                os.unlink(temporary_name, dir_fd=parent_fd)
                        except FileNotFoundError:
                            pass
                    print(f"[RELINKED] {destination} -> {relative_target}")
            elif destination.exists():
                if destination.resolve() != source:
                    raise ValueError(
                        f"cannot create ib-info link because path already exists: {destination}"
                    )
            else:
                os.symlink(relative_target, name, dir_fd=parent_fd)
                try:
                    require_visible_parent()
                except (OSError, ValueError):
                    try:
                        if os.readlink(name, dir_fd=parent_fd) == str(relative_target):
                            os.unlink(name, dir_fd=parent_fd)
                    except FileNotFoundError:
                        pass
                    raise
                print(f"[LINKED] {destination} -> {relative_target}")
            require_visible_parent()
            linked.append(destination)
        return linked
    finally:
        os.close(parent_fd)


def classify_inputs(paths: list[str]) -> tuple[Path, Path]:
    """Return ``(snapshot, workbook)`` regardless of positional order."""
    if len(paths) != 2:
        raise ValueError("exactly two inputs are required: one archive and one CVT .xlsx")
    resolved = [Path(value).expanduser().resolve() for value in paths]
    archives = [
        path for path in resolved
        if is_supported_archive(path) or is_snapshot_directory(path) or is_iblinkinfo_file(path)
    ]
    workbooks = [path for path in resolved if path.suffix.casefold() == ".xlsx"]
    if len(archives) != 1 or len(workbooks) != 1 or archives[0] == workbooks[0]:
        raise ValueError(
            "inputs must contain exactly one ibdiagnet snapshot or iblinkinfo log, "
            "and one CVT .xlsx workbook"
        )
    for path in (archives[0], workbooks[0]):
        if not path.exists():
            raise ValueError(f"input file not found: {path}")
    return archives[0], workbooks[0]


def preferred_cvt_names(directory: Path) -> list[str]:
    """Return CVT names in discovery order, preferring the real P2P source name."""
    names: list[str] = []
    for candidate in (
        directory.parent / "p2p.xlsx",
        directory / "p2p.xlsx",
    ):
        if not candidate.is_file():
            continue
        try:
            name = f"{candidate.resolve(strict=True).stem}-cvt.xlsx".casefold()
        except OSError:
            continue
        if name not in names:
            names.append(name)
    for fallback in ("cvt.xlsx", "p2p-cvt.xlsx"):
        if fallback not in names:
            names.append(fallback)
    return names


def discover_batch_inputs(directory: Path) -> tuple[Path, list[Path]]:
    """Find one CVT workbook and all supported actual-topology inputs."""
    directory = directory.expanduser().resolve()
    if not directory.is_dir():
        raise ValueError(f"batch input directory not found: {directory}")

    ufm_latest = newest_qualified_ufm_snapshot(
        directory.parent / "99-output-monitor" / "infiniband" / "ufm-ibdiagnet"
    )

    extra_inputs: list[Path] = []
    from tools.project_pointer import p2p_input_project
    if ufm_latest is None and p2p_input_project(directory / "cvt.xlsx") is not None:
        linked_inputs = link_ib_info_inputs(directory)
        if linked_inputs:
            print(f"ib-info inputs linked into batch directory: {len(linked_inputs)}")
    elif ufm_latest is None:
        for name, source in _ib_info_sources(directory).items():
            existing = directory / name
            if existing.exists() and existing.resolve() != source:
                raise ValueError(f"conflicting ib-info input: {existing}")
            if not existing.exists():
                extra_inputs.append(source)

    workbooks = sorted(
        path for path in directory.iterdir()
        if path.is_file()
        and path.suffix.casefold() == ".xlsx"
        and not path.name.casefold().endswith(REPORT_SUFFIX)
        and "cvt" in path.stem.casefold()
    )
    preferred = [
        path for preferred_name in preferred_cvt_names(directory)
        for path in workbooks if path.name.casefold() == preferred_name
    ]
    if preferred:
        workbook = preferred[0]
    elif len(workbooks) == 1:
        workbook = workbooks[0]
    elif not workbooks:
        raise ValueError(
            f"no CVT workbook found in {directory}; expected cvt.xlsx or a name "
            "containing 'cvt'. Generate it with p2p-to-validation.py before analysis"
        )
    else:
        names = ", ".join(path.name for path in workbooks)
        raise ValueError(f"multiple CVT workbooks found in {directory}: {names}")

    snapshots = sorted(
        (
            path for path in [*directory.iterdir(), *extra_inputs]
            if (
                (
                    "ibdiagnet" in path.name.casefold()
                    and (
                        (path.is_file() and is_supported_archive(path))
                        or is_snapshot_directory(path)
                    )
                )
                or is_iblinkinfo_file(path)
            )
            and (UFM_SNAPSHOT_RE.fullmatch(path.name) is None or _qualified_ufm_snapshot(path))
        ),
        key=lambda path: path.name.casefold(),
    )
    if ufm_latest is not None and all(s.resolve() != ufm_latest.resolve() for s in snapshots):
        snapshots.append(ufm_latest)
    if not snapshots:
        raise ValueError(
            f"no ibdiagnet snapshots or iblinkinfo logs found in {directory}; "
            "supported archives are .tgz/.tar.gz/.tar/.zip, plus snapshot directories "
            "containing ibdiagnet2.net_dump and iblinkinfo*.log/.txt/.out"
        )
    return workbook, snapshots


def _resolve_managed_output_directory(invoked: Path) -> Path | None:
    monitor_dir = invoked.parent
    setup_link = monitor_dir / "99-output-p2p"
    if os.path.lexists(HTTP_ROOT / "tools/project-files"):
        from tools.project_pointer import tools_output_directory
        try:
            selected = tools_output_directory(HTTP_ROOT, "99-output-p2p")
        except (ValueError, OSError) as exc:
            raise SystemExit(f"ERROR: {exc}") from None
        if os.path.lexists(setup_link) and setup_link.resolve() != selected:
            raise SystemExit("ERROR: IB monitor output differs from tools/project-files/99-output-p2p")
        return selected if selected.is_dir() else None
    if setup_link.is_dir():
        return setup_link.resolve()
    try:
        from tools.project_contract import active_project_dir
        project = active_project_dir(monitor_dir.parent.parent)
    except Exception:
        project = None
    if project is not None and (project / "99-output-p2p").is_dir():
        return (project / "99-output-p2p").resolve()
    return None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Analyze an ibdiagnet snapshot or iblinkinfo log against a CVT workbook, "
            "or batch-analyze all supported inputs in a directory. With no arguments "
            "from tools/ or via infiniband/monitor/analyze-tool, use the active project's 99-output-p2p."
        ),
        allow_abbrev=False,
    )
    eff_argv = sys.argv[1:] if argv is None else list(argv)
    if "-h" not in eff_argv and "--help" not in eff_argv:
        for tok in eff_argv:
            if tok == "--":
                break
            if tok in {"-v", "--verbose"}:
                parser.exit(2, f"{parser.prog}: error: -v/--verbose 已在 v3.1.22 统一移除（收到 {tok}）\n")
    parser.add_argument(
        "inputs", nargs="*", metavar="INPUT",
        help=(
            "one directory for batch mode, or one actual-topology input and one "
            "CVT .xlsx in either order"
        ),
    )
    parser.add_argument(
        "-i", "--ibdiagnet", metavar="ARCHIVE",
        help="ibdiagnet snapshot archive or extracted directory",
    )
    parser.add_argument(
        "--iblinkinfo", metavar="LOG",
        help="iblinkinfo text log as the actual-topology input",
    )
    parser.add_argument(
        "-p", "--p2p", metavar="CVT_XLSX",
        help="planned CVT workbook to compare with actual links",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="write the analysis workbook to FILE (directory in batch mode). Default directory: the CVT project or tools/project-files/99-output-p2p",
    )
    parser.add_argument(
        "--port-profiles", metavar="CSV",
        help="fallback port profile catalog for link normalization",
    )
    parser.add_argument(
        "--payload-json", metavar="FILE", default=None,
        help="write the wire-format CVT sync JSON payload to this file (or directory in batch mode)",
    )
    parser.add_argument(
        "--collected-epoch", type=float, metavar="FLOAT_UTC_EPOCH", default=None,
        help="authoritative UTC epoch timestamp of snapshot collection",
    )
    parser.add_argument(
        "--device-aliases", metavar="CSV", default=None,
        help="optional 04-device-aliases.csv for device resolution and Expected_DstDevice_Alias",
    )
    parser.add_argument(
        "--location-json", metavar="JSON", default=None,
        help="optional BasicData location.json for SU/POD column",
    )
    parser.add_argument(
        "--host-interfaces", metavar="CSV", default=None,
        help="optional project 04-host-interfaces.csv for HCA PortGUID loose matching",
    )
    parser.add_argument(
        "--allow-sim-sources", dest="allow_sim_sources", action="store_true", default=False,
        help=(
            "允许启用 04-host-interfaces.csv 中的 oem_lom_sim / *_sim 仿真来源行。"
            "取值格式：布尔开关。默认关闭（生产严格忽略仿真来源）；亦可通过 HTTP_ALLOW_SIM_SOURCES=1 显式启用。"
        ),
    )
    args = parser.parse_args(argv)
    args.batch_dir = None
    args.managed_entry = False
    positional_mode = bool(args.inputs)
    option_mode = bool(args.ibdiagnet or args.iblinkinfo or args.p2p)
    if not positional_mode and not option_mode:
        invoked = Path(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else Path("")
        is_managed = (
            invoked.name == "analyze-tool"
            and invoked.parent.name == "monitor"
        )
        direct_tools = (
            Path.cwd() == HTTP_ROOT / "tools"
            and invoked == Path(__file__).resolve()
            and (HTTP_ROOT / "tools/project-files").is_symlink()
        )
        if not is_managed and not direct_tools:
            parser.error(
                "no arguments supplied; run infiniband/monitor/analyze-tool for the active "
                "project, or pass explicit inputs / --ibdiagnet / --p2p"
            )
        if direct_tools:
            from tools.project_pointer import tools_output_directory
            try:
                batch_directory = tools_output_directory(HTTP_ROOT, "99-output-p2p")
            except (OSError, ValueError) as exc:
                parser.error(str(exc))
        else:
            batch_directory = _resolve_managed_output_directory(invoked)
        if batch_directory is None:
            parser.error(
                "no active project 99-output-p2p directory was found; run DAY0-Prepare/01-a-setup.py "
                "or provide explicit inputs"
            )
        args.batch_dir = str(batch_directory)
        args.managed_entry = True
        args.ibdiagnet = None
        args.iblinkinfo = None
        args.p2p = None
        return args
    if positional_mode and option_mode:
        parser.error("do not mix positional inputs with --ibdiagnet/--p2p")
    if positional_mode:
        batch_candidate = Path(args.inputs[0]).expanduser() if len(args.inputs) == 1 else None
        if batch_candidate is not None and batch_candidate.is_dir():
            args.batch_dir = str(batch_candidate.resolve())
            args.ibdiagnet = None
            args.iblinkinfo = None
            args.p2p = None
        else:
            try:
                actual, workbook = classify_inputs(args.inputs)
                args.iblinkinfo = str(actual) if is_iblinkinfo_file(actual) else None
                args.ibdiagnet = None if args.iblinkinfo else str(actual)
                args.p2p = str(workbook)
            except ValueError as exc:
                parser.error(str(exc))
    elif not (bool(args.ibdiagnet) ^ bool(args.iblinkinfo)) or not args.p2p:
        parser.error(
            "provide one batch directory, two positional inputs, or exactly one of "
            "--ibdiagnet/--iblinkinfo together with --p2p"
        )
    return args


def forwarded_args(
    snapshot: Path,
    workbook: Path,
    output: Path | None,
    port_profiles: str | None,
    iblinkinfo: bool | None = None,
    *,
    payload_json: Path | str | None = None,
    collected_epoch: float | None = None,
    device_aliases: Path | str | None = None,
    location_json: Path | str | None = None,
    host_interfaces: Path | str | None = None,
    allow_sim_sources: bool = False,
) -> list[str]:
    if iblinkinfo is None:
        iblinkinfo = is_iblinkinfo_file(snapshot)
    actual_option = "--iblinkinfo" if iblinkinfo else "--ibdiagnet"
    forwarded = [actual_option, str(snapshot), "--p2p", str(workbook)]
    if output is not None:
        forwarded.extend(["--output", str(output)])
    if port_profiles:
        forwarded.extend(["--port-profiles", port_profiles])
    if payload_json is not None:
        forwarded.extend(["--payload-json", str(payload_json)])
    if collected_epoch is not None:
        forwarded.extend(["--collected-epoch", str(collected_epoch)])
    if device_aliases is not None:
        forwarded.extend(["--device-aliases", str(device_aliases)])
    if location_json is not None:
        forwarded.extend(["--location-json", str(location_json)])
    if host_interfaces is not None:
        forwarded.extend(["--host-interfaces", str(host_interfaces)])
    if allow_sim_sources:
        forwarded.append("--allow-sim-sources")
    return forwarded


def _discover_project_p2p_sidecars(
    workbook: Path,
    *,
    device_aliases: str | None,
    location_json: str | None,
    host_interfaces: str | None = None,
    candidate_p2p_dir: Path | None = None,
) -> tuple[str | None, str | None, str | None]:
    eff_aliases = device_aliases
    eff_location = location_json
    eff_host_interfaces = host_interfaces
    p2p_dir: Path | None = None
    for cand in (candidate_p2p_dir, workbook.expanduser().resolve().parent):
        if cand is not None and cand.resolve().name == "99-output-p2p":
            p2p_dir = cand.resolve()
            break
    if p2p_dir is None:
        return eff_aliases, eff_location, eff_host_interfaces
    proj_dir = p2p_dir.parent
    if eff_aliases is None and (proj_dir / "04-device-aliases.csv").is_file():
        eff_aliases = str((proj_dir / "04-device-aliases.csv").resolve())
    if eff_host_interfaces is None and (proj_dir / "04-host-interfaces.csv").is_file():
        eff_host_interfaces = str((proj_dir / "04-host-interfaces.csv").resolve())
    if eff_location is None:
        p2p_link = proj_dir / "p2p.xlsx"
        stem = None
        if p2p_link.is_file():
            stem = p2p_link.resolve().stem
        elif workbook.name.endswith("-cvt.xlsx"):
            stem = workbook.name[: -len("-cvt.xlsx")]
        if stem and (p2p_dir / f"{stem}-location.json").is_file():
            eff_location = str((p2p_dir / f"{stem}-location.json").resolve())
    return eff_aliases, eff_location, eff_host_interfaces


def run_batch(args: argparse.Namespace) -> None:
    batch_root = Path(args.batch_dir)
    try:
        workbook, snapshots = discover_batch_inputs(batch_root)
    except ValueError as exc:
        raise SystemExit(f"ERROR: {exc}") from exc

    if args.output:
        output_dir = Path(args.output).expanduser().resolve()
    elif args.managed_entry:
        output_dir = batch_root
    else:
        output_dir = default_validation_directory(workbook)
    if output_dir.suffix.casefold() == ".xlsx":
        raise SystemExit("ERROR: --output must be a directory in batch mode")

    eff_aliases, eff_location, eff_host_interfaces = _discover_project_p2p_sidecars(
        workbook,
        device_aliases=args.device_aliases,
        location_json=args.location_json,
        host_interfaces=args.host_interfaces,
        candidate_p2p_dir=batch_root if getattr(args, "managed_entry", False) else None,
    )

    payload_dir: Path | None = None
    if args.payload_json:
        payload_dir = Path(args.payload_json).expanduser().resolve()
        if payload_dir.suffix.casefold() == ".json":
            raise SystemExit("ERROR: --payload-json must be a directory in batch mode")

    eff_allow_sim = bool(
        getattr(args, "allow_sim_sources", False)
        or os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"
    )
    print(f"Batch directory: {args.batch_dir}")
    print(f"CVT workbook:    {workbook}")
    print(f"Snapshots:       {len(snapshots)}")
    successes: list[Path] = []
    skipped: list[Path] = []
    failures: list[tuple[Path, str]] = []
    reserved_outputs: set[Path] = set()
    for index, snapshot in enumerate(snapshots, 1):
        ufm_match = UFM_SNAPSHOT_RE.fullmatch(snapshot.name)
        if ufm_match is not None:
            ufm_kind = "ibdiagnet" if ufm_match.group("file").startswith("ibdiagnet") else "iblinkinfo"
            report_filename = f"{ufm_match.group('stem')}-{ufm_kind}-topology-validation.xlsx"
        else:
            report_filename = default_report_path(snapshot).name
        output = output_dir / report_filename
        payload_target = (
            payload_dir / f"{archive_stem(snapshot)}-ib-cvt.json"
            if payload_dir is not None
            else None
        )
        if output in reserved_outputs:
            failures.append((snapshot, f"output name collision: {output.name}"))
            continue
        reserved_outputs.add(output)
        if output.is_file() and (payload_target is None or payload_target.is_file()):
            try:
                existing = read_report_provenance(
                    output,
                    host_interfaces=Path(eff_host_interfaces) if eff_host_interfaces else None,
                    allow_sim_sources=eff_allow_sim,
                )
                wanted_profile = Path(args.port_profiles or DEFAULT_PROFILE_CATALOG).resolve()
                if (
                    existing["cvt"]["path"] != str(workbook.resolve())
                    or existing["actual"]["path"] != str(snapshot.resolve())
                    or existing["profile"]["path"] != str(wanted_profile)
                ):
                    raise ProvenanceError("report was generated from different inputs")
            except ProvenanceError as exc:
                print(f"\n[{index}/{len(snapshots)}] Reanalyzing: {snapshot.name}")
                print(f"[STALE] Byte provenance failed: {exc}")
            else:
                skipped.append(output)
                print(f"\n[{index}/{len(snapshots)}] Skipping: {snapshot.name}")
                print(f"[SKIPPED] Result byte provenance is current: {output}")
                continue
        else:
            print(f"\n[{index}/{len(snapshots)}] Analyzing: {snapshot.name}")
        try:
            validate_main(
                forwarded_args(
                    snapshot,
                    workbook,
                    output,
                    args.port_profiles,
                    payload_json=payload_target,
                    collected_epoch=args.collected_epoch,
                    device_aliases=eff_aliases,
                    location_json=eff_location,
                    host_interfaces=eff_host_interfaces,
                    allow_sim_sources=eff_allow_sim,
                )
            )
        except SystemExit as exc:
            if exc.code not in (None, 0):
                failures.append((snapshot, str(exc.code)))
                print(f"[FAILED] {snapshot.name}: {exc.code}", file=sys.stderr)
                continue
        successes.append(output)
        print(f"[OK] {snapshot.name} -> {output}")

    print("\nBatch summary:")
    print(f"  Successful: {len(successes)}")
    for output in successes:
        print(f"    {output}")
    print(f"  Skipped:    {len(skipped)}")
    for output in skipped:
        print(f"    {output} (already exists)")
    print(f"  Failed:     {len(failures)}")
    for snapshot, reason in failures:
        print(f"    {snapshot}: {reason}")
    if failures:
        raise SystemExit(1)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    if args.batch_dir:
        run_batch(args)
        return
    eff_allow_sim = bool(
        getattr(args, "allow_sim_sources", False)
        or os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"
    )
    workbook = Path(args.p2p)
    eff_aliases, eff_location, eff_host_interfaces = _discover_project_p2p_sidecars(
        workbook,
        device_aliases=args.device_aliases,
        location_json=args.location_json,
        host_interfaces=args.host_interfaces,
    )
    validate_main(
        forwarded_args(
            Path(args.iblinkinfo or args.ibdiagnet),
            workbook,
            Path(args.output) if args.output else None,
            args.port_profiles,
            iblinkinfo=bool(args.iblinkinfo),
            payload_json=args.payload_json,
            collected_epoch=args.collected_epoch,
            device_aliases=eff_aliases,
            location_json=eff_location,
            host_interfaces=eff_host_interfaces,
            allow_sim_sources=eff_allow_sim,
        )
    )


if __name__ == "__main__":
    main()
