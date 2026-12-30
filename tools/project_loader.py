#!/usr/bin/env python3
"""Unified DAY0 project directory resolver and read-only `ProjectContext` loader (`REQ19`).

Implements:
1. `PROJECT_FILES_LINK_DIRS`: 13 non-public script directories receiving
   `project-files -> <relpath>/DAY0-Prepare/activate-project` during `01-a-setup.py`.
2. `resolve_project_dir(cli_project=None, caller_file=None, http_root=None)`:
   3-tier resolution (`cli_project` -> `<caller_dir>/project-files` verified
   against `DAY0-Prepare/activate-project` -> `<http_root>/DAY0-Prepare/activate-project`).
3. `load_project_context(...)`: single-call read-only `ProjectContext`
   combining `01-global.yaml`, `02-devices_config.csv` (with `server_*` short-row
   padding), `ib.csv` alignment verification, `02-dhcp-subnet_config.csv`, and
   `04-device-aliases.csv`.
"""

from __future__ import annotations

from collections.abc import Mapping
import csv
from dataclasses import dataclass, field
import os
from pathlib import Path
import sys
from types import MappingProxyType
from typing import Optional

if __package__:
    from . import device_identity as _device_identity
    from . import devices_csv as _devices_csv
    from . import project_contract as _project_contract
else:
    import device_identity as _device_identity
    import devices_csv as _devices_csv
    import project_contract as _project_contract


PROJECT_FILES_LINK_NAME = _project_contract.PROJECT_FILES_LINK_NAME
PROJECT_FILES_LINK_DIRS = _project_contract.PROJECT_FILES_LINK_DIRS
project_files_link_target = _project_contract.project_files_link_target


class ProjectResolutionError(ValueError):
    """Raised when the target DAY0 project directory cannot be safely resolved."""


def _freeze_value(value: object) -> object:
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    return value


def _infer_http_root(
    caller_file: str | os.PathLike[str] | None,
    http_root: str | os.PathLike[str] | None,
) -> Path:
    if http_root is not None:
        return Path(http_root).resolve()
    if caller_file is not None:
        resolved_caller = Path(caller_file).resolve()
        for anc in (resolved_caller.parent, *resolved_caller.parents):
            if (anc / "DAY0-Prepare").is_dir():
                return anc
    return _project_contract.default_http_root()


def _validate_day0_project_target(target: Path, *, day0_dir: Path) -> Path:
    try:
        resolved = target.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ProjectResolutionError(f"项目目录不存在或无法访问：{target}") from exc
    if not resolved.is_dir():
        raise ProjectResolutionError(f"项目路径不是有效目录：{resolved}")
    if resolved == day0_dir.resolve(strict=False):
        raise ProjectResolutionError(f"不能将 DAY0-Prepare 根目录本身作为项目目录：{resolved}")
    if (
        resolved.parent == day0_dir.resolve(strict=False)
        and (
            resolved.name in _project_contract.ACTIVE_PROJECT_EXCLUDED_NAMES
            or resolved.name.startswith(".")
        )
    ):
        raise ProjectResolutionError(
            f"目录 {resolved.name!r} 是受保护模板或系统保留目录，不可作为活动业务项目"
        )
    try:
        _project_contract.require_project_eligible(resolved)
    except ValueError as exc:
        raise ProjectResolutionError(str(exc)) from exc
    return resolved


def _maybe_activate_project_trace(
    resolved: Path,
    *,
    caller_file: str | os.PathLike[str] | None,
    http_root: Path,
) -> None:
    """Lazily install process-idempotent execution trace for project consumers (`v3.1.23 ET-2` / `EVO-012`)."""
    raw_argv = list(sys.argv) if sys.argv else []
    head = raw_argv[1 : raw_argv.index("--")] if "--" in raw_argv[1:] else raw_argv[1:]
    if any(tok in {"-h", "--help", "--version"} for tok in head):
        return
    try:
        frame = sys._getframe(1)
        while frame is not None:
            if frame.f_code.co_filename.endswith("exec_trace.py"):
                return
            frame = frame.f_back

        entry_script = (
            raw_argv[0]
            if (raw_argv and raw_argv[0] and raw_argv[0] != "-c")
            else (os.fspath(caller_file) if caller_file is not None else __file__)
        )
        if Path(entry_script).name == "exec_trace.py":
            return

        try:
            from tools import exec_trace as _et
        except Exception:
            import exec_trace as _et  # type: ignore[no-redef]

        if "unittest" in sys.modules:
            pol = _et.resolve_trace_policy(
                project_dir=resolved,
                caller_file=entry_script,
                http_root=http_root,
            )
            if pol.get("mode") == "off":
                return

        _et.install_entrypoint_trace(
            entry_script,
            raw_argv if raw_argv else [str(entry_script)],
            project_dir=resolved,
            http_root=http_root,
        )
    except Exception:
        pass


def resolve_project_dir(
    cli_project: str | os.PathLike[str] | None = None,
    caller_file: str | os.PathLike[str] | None = None,
    http_root: str | os.PathLike[str] | None = None,
) -> Path:
    """Resolve a DAY0 project directory by strict 3-tier precedence (`REQ19`).

    Tier 1: Explicit `cli_project` (existing directory path or bare DAY0 project name).
    Tier 2: `Path(caller_file).resolve().parent / "project-files"` (cross-checked
            against `<http_root>/DAY0-Prepare/activate-project` when present).
    Tier 3: Fallback `<http_root>/DAY0-Prepare/activate-project`.
    """
    root = _infer_http_root(caller_file, http_root)
    day0_dir = root / "DAY0-Prepare"

    def _finish(target: Path) -> Path:
        validated = _validate_day0_project_target(target, day0_dir=day0_dir)
        _maybe_activate_project_trace(validated, caller_file=caller_file, http_root=root)
        return validated

    # Tier 1: explicit CLI project name or path (never consults activate-project).
    if cli_project is not None:
        raw_text = os.fspath(cli_project).strip()
        if not raw_text:
            raise ProjectResolutionError("显式传入的项目参数不能为空字符串")
        expanded = Path(raw_text).expanduser()
        if expanded.is_absolute():
            return _finish(expanded)
        cwd_candidate = (Path.cwd() / expanded)
        root_candidate = (root / expanded)
        if os.sep in raw_text or "/" in raw_text or "\\" in raw_text:
            if cwd_candidate.exists():
                return _finish(cwd_candidate)
            if root_candidate.exists():
                return _finish(root_candidate)
            raise ProjectResolutionError(f"指定的项目目录路径不存在：{raw_text}")
        if raw_text in {".", ".."} or raw_text.startswith(".") or raw_text in _project_contract.ACTIVE_PROJECT_EXCLUDED_NAMES:
            raise ProjectResolutionError(f"非法的 DAY0 项目名称：{raw_text!r}")
        if cwd_candidate.is_dir() and (cwd_candidate / "01-global.yaml").is_file():
            return _finish(cwd_candidate)
        return _finish(day0_dir / raw_text)

    # Tier 2: caller script directory sibling `project-files` symlink.
    if caller_file is not None:
        caller_parent = Path(caller_file).resolve().parent
        pf_link = caller_parent / PROJECT_FILES_LINK_NAME
        if os.path.lexists(pf_link):
            if not pf_link.is_symlink():
                raise ProjectResolutionError(
                    f"拒绝非软链接的 {pf_link}：project-files 必须是由 setup 维护的受管软链接"
                )
            link_resolved = _validate_day0_project_target(pf_link, day0_dir=day0_dir)
            pointer = day0_dir / "activate-project"
            if os.path.lexists(pointer):
                try:
                    active_resolved = _project_contract.active_project_dir(root)
                except ValueError as exc:
                    raise ProjectResolutionError(
                        f"DAY0-Prepare/activate-project 状态异常，无法校验 {pf_link}：{exc}"
                    ) from exc
                if active_resolved is None:
                    raise ProjectResolutionError(
                        f"DAY0-Prepare/activate-project 无效，拒绝使用悬空或不一致的 {pf_link}"
                    )
                active_canon = active_resolved.resolve(strict=True)
                if link_resolved != active_canon:
                    raise ProjectResolutionError(
                        f"检测到跨项目软链混指（cross-project mismatch）："
                        f"{pf_link} -> {link_resolved.name}，但 DAY0-Prepare/activate-project -> {active_canon.name}；"
                        f"请重新执行 DAY0-Prepare/01-a-setup.py 同步项目软链"
                    )
            _maybe_activate_project_trace(link_resolved, caller_file=caller_file, http_root=root)
            return link_resolved

    # Tier 3: fallback `<http_root>/DAY0-Prepare/activate-project`.
    try:
        active = _project_contract.active_project_dir(root)
    except ValueError as exc:
        raise ProjectResolutionError(f"当前激活项目指针无效：{exc}") from exc
    if active is None:
        raise ProjectResolutionError(
            f"未检测到当前激活项目（{day0_dir / 'activate-project'} 不存在）；"
            "请先执行 DAY0-Prepare/01-a-setup.py <project> 或通过 --project / --project-dir 显式指定"
        )
    return _finish(active)


@dataclass(frozen=True)
class ProjectContext:
    """Immutable read-only snapshot of a DAY0 project's structured inputs (`REQ19`)."""

    project_dir: Path
    global_cfg: Mapping[str, object]
    devices: tuple[_devices_csv.DeviceCsvRow, ...]
    devices_by_host: Mapping[str, _devices_csv.DeviceCsvRow]
    devices_by_family: Mapping[str, tuple[_devices_csv.DeviceCsvRow, ...]]
    subnets: tuple[Mapping[str, str], ...]
    aliases: _device_identity.DeviceAliasSnapshot
    schema_version: int = 2
    devices_by_type: Mapping[str, tuple[_devices_csv.DeviceCsvRow, ...]] = field(
        default_factory=lambda: MappingProxyType({}), repr=False,
    )

    def get_device(self, name: str) -> Optional[_devices_csv.DeviceCsvRow]:
        """Lookup device by exact casefolded hostname or unique `short_key`."""
        folded = str(name or "").strip().casefold()
        if not folded:
            return None
        direct = self.devices_by_host.get(folded)
        if direct is not None:
            return direct
        matched = _device_identity.resolve(name, [d.hostname for d in self.devices])
        return self.devices_by_host.get(matched.casefold()) if matched is not None else None


def _load_subnets_readonly(subnet_csv: Path, *, allow_missing: bool) -> tuple[Mapping[str, str], ...]:
    if not subnet_csv.is_file():
        if allow_missing:
            return ()
        raise FileNotFoundError(f"项目缺少子网配置文件：{subnet_csv}")
    text = subnet_csv.read_text(encoding="utf-8-sig")
    if not text.strip():
        return ()
    reader = csv.DictReader(text.splitlines())
    if not reader.fieldnames:
        return ()
    clean_fields = [str(f or "").strip() for f in reader.fieldnames]
    reader.fieldnames = clean_fields
    rows: list[Mapping[str, str]] = []
    for raw_row in reader:
        if None in raw_row:
            raise ValueError(f"{subnet_csv}: 子网行包含多余未命名列")
        cleaned = {k: str(v or "").strip() for k, v in raw_row.items() if k is not None}
        if not any(cleaned.values()):
            continue
        rows.append(MappingProxyType(cleaned))
    return tuple(rows)


def _verify_ib_csv_alignment(project_dir: Path, master_csv: Path) -> None:
    ib_csv = project_dir / "ib.csv"
    if not os.path.lexists(ib_csv):
        return
    try:
        resolved_ib = ib_csv.resolve(strict=True)
        resolved_master = master_csv.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"项目 ib.csv 软链接无效或目标缺失：{ib_csv}") from exc
    if os.path.samefile(resolved_ib, resolved_master):
        return

    if __package__:
        from . import inventory_subset as _inv_subset
    else:
        import inventory_subset as _inv_subset

    if _inv_subset.generated(ib_csv):
        return
    # Normalize short rows (omitted trailing empty commas on server_ufm, etc.) in memory
    # before delegating to inventory_subset.compare so short-row convenience works everywhere.
    def _padded_csv_text(src: Path) -> str:
        raw_lines = list(_devices_csv._iter_physical_csv_records(src.read_text(encoding="utf-8-sig")))
        if not raw_lines:
            return ""
        _, hdr = raw_lines[0]
        width = len(hdr)
        has_meta = any(
            str(c or "").strip().casefold() in _devices_csv.DEVICE_SOURCE_METADATA_COLUMNS
            for c in hdr
        )
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(hdr)
        for lineno, r in raw_lines[1:]:
            if not r or all(str(c or "").strip() == "" for c in r):
                writer.writerow(r)
                continue
            padded = _devices_csv.pad_or_validate_csv_row(
                r, header_width=width, has_source_metadata=has_meta, lineno=lineno,
            )
            writer.writerow(padded)
        return out.getvalue()

    import io
    import tempfile

    with tempfile.TemporaryDirectory(prefix="ib-subset-check-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        norm_ib = tmp_path / "ib.csv"
        norm_master = tmp_path / "02-devices_config.csv"
        norm_ib.write_text(_padded_csv_text(resolved_ib), encoding="utf-8")
        norm_master.write_text(_padded_csv_text(resolved_master), encoding="utf-8")
        diffs = _inv_subset.compare(norm_ib, norm_master)
    if diffs:
        first = diffs[0]
        raise ValueError(
            f"项目 ib.csv 与 02-devices_config.csv 不一致（共 {len(diffs)} 处差异；"
            f"首处第 {first.line} 行 [{first.hostname}] {first.kind} {first.column}）"
        )


def load_project_context(
    cli_project: str | os.PathLike[str] | None = None,
    *,
    caller_file: str | os.PathLike[str] | None = None,
    http_root: str | os.PathLike[str] | None = None,
    allow_missing_subnets: bool = False,
    check_ib_subset: bool = True,
) -> ProjectContext:
    """Resolve project directory and load all structured inputs into a frozen `ProjectContext`."""
    project_dir = resolve_project_dir(
        cli_project=cli_project,
        caller_file=caller_file,
        http_root=http_root,
    )
    global_path = project_dir / "01-global.yaml"
    if not global_path.is_file():
        raise FileNotFoundError(f"项目缺少全局配置文件：{global_path}")
    raw_global = _project_contract.safe_load_global_yaml(global_path.read_text(encoding="utf-8"))
    if not isinstance(raw_global, dict):
        raise ValueError(f"{global_path}: 顶层必须是 YAML mapping")
    schema_version = _project_contract.detect_global_schema_version(raw_global)

    devices_path = project_dir / "02-devices_config.csv"
    if not devices_path.is_file():
        raise FileNotFoundError(f"项目缺少设备清单文件：{devices_path}")
    devices = tuple(
        _devices_csv.read_columns(devices_path, schema_version=schema_version)
    )

    if check_ib_subset:
        _verify_ib_csv_alignment(project_dir, devices_path)

    by_host_mut: dict[str, _devices_csv.DeviceCsvRow] = {}
    by_family_lists: dict[str, list[_devices_csv.DeviceCsvRow]] = {
        "eth": [],
        "ib": [],
        "nvl": [],
        "server": [],
    }
    by_type_lists: dict[str, list[_devices_csv.DeviceCsvRow]] = {}
    seen_scoped: dict[tuple[str, str], str] = {}

    for dev in devices:
        hkey = dev.hostname.casefold()
        if hkey in by_host_mut:
            raise ValueError(
                f"{devices_path}: 第 {dev.lineno} 行 hostname 重复：{dev.hostname!r}"
            )
        scoped = _device_identity.scoped_short_key(dev.network, dev.hostname)
        if scoped in seen_scoped and dev.type != "air":
            raise ValueError(
                f"{devices_path}: 第 {dev.lineno} 行同网络({dev.network})短名冲突："
                f"{dev.hostname!r} 与 {seen_scoped[scoped]!r}"
            )
        seen_scoped.setdefault(scoped, dev.hostname)
        by_host_mut[hkey] = dev
        by_family_lists.setdefault(dev.network, []).append(dev)
        by_type_lists.setdefault(dev.type, []).append(dev)

    subnets = _load_subnets_readonly(
        project_dir / "02-dhcp-subnet_config.csv",
        allow_missing=allow_missing_subnets,
    )
    alias_file = project_dir / _device_identity.DEVICE_ALIASES_FILENAME
    canonicals = set(by_host_mut)
    # A UFM inventory FQDN is a login identity. Only accept a distinct planned
    # name when the short and full login names independently agree on it.
    ufm_logins = [d.hostname.casefold() for d in devices if d.type == "server_ufm" and "." in d.hostname]
    if ufm_logins and alias_file.is_file():
        declared = _device_identity.read_device_aliases(alias_file, strict_header=True).alias_to_canonical
        for login in ufm_logins:
            owner = declared.get(login)
            if owner and owner not in canonicals and declared.get(_device_identity.short_key(login)) == owner:
                canonicals.discard(login)
    aliases = _device_identity.read_device_aliases(
        alias_file, allow_missing=True, known_canonicals=canonicals, strict_header=True,
    )

    return ProjectContext(
        project_dir=project_dir,
        global_cfg=_freeze_value(raw_global),  # type: ignore[arg-type]
        devices=devices,
        devices_by_host=MappingProxyType(by_host_mut),
        devices_by_family=MappingProxyType({k: tuple(v) for k, v in by_family_lists.items()}),
        subnets=subnets,
        aliases=aliases,
        schema_version=schema_version,
        devices_by_type=MappingProxyType({k: tuple(v) for k, v in by_type_lists.items()}),
    )
