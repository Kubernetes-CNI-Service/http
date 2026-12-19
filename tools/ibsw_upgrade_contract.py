"""Pure IBSW planning slice. No SSH, package IO, or firmware authorization.

Package paths here are lexical candidates, NOT proof of safe symlinks,
availability, compatible hardware, approved transitions, or published files.
The commands classifier deliberately HOLDs grammar it cannot prove equivalent.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
import base64
import csv
import fnmatch
import io
import ipaddress
import json
import posixpath
import re
import shlex
from typing import Optional

from project_contract import (
    DEFAULT_IBSW_PACKAGE_DIR,
    detect_global_schema_version, normalize_ib_bios_package, normalize_redundancy_mac,
    parse_device_csv_layout, safe_load_global_yaml,
    require_device_csv_row_width, validate_service_endpoint,
    validate_optional_ib_upgrade,
    _ibsw_mapping as _mapping, _ibsw_version as _version,
    _ibsw_version_key as _version_key, _ibsw_file as _file,
    _ibsw_root as _root, _ibsw_subdir as _subdir, _ibsw_ib as _ib,
    _ibsw_ssd_version as _ssd_version,
    _ibsw_cpld_targets as _cpld_targets,
    _ibsw_validate_upgrade as _validate_upgrade,
)

# M4 is imported by package name from the repository root (P3b :162; v3.1.7 H10a-O9 (a)); v3.1.9 A6 (owner 04 Q-024
# 「等v3.1.9版本再改成一致的行为」): the IB inventory eth0_mac takes every M4 spelling.
import sys as _sys  # noqa: E402
from pathlib import Path as _Path  # noqa: E402
if str(_Path(__file__).resolve().parents[1]) not in _sys.path:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))
from tools.device_identity import normalize_mac, normalize_sn  # noqa: E402
from tools import devices_csv as _devices_csv  # noqa: E402


@dataclass(frozen=True)
class _ReadonlyQueryRecord:
    argv: tuple[str, ...]
    stdout: bytes
    stderr: bytes
    returncode: Optional[int]
    parser_state: str = field(default="PARSER_DEFERRED", init=False)
    execution_state: str = field(default="NOT_EXECUTED", init=False)


def record_readonly_query(argv, stdout: bytes, stderr: bytes, returncode: Optional[int]):
    """Retain supplied query bytes only; never execute, parse or attest them.

    A zero return code is not a version/identity fact or execution permission.
    None and nonzero statuses remain raw data. This does not establish that a
    transport captured complete output; that belongs to the future fixed reader.
    Unknown grammar, binary data and stderr are preserved without decoding,
    trimming or inferred OS paths. The OS parser remains explicitly deferred.
    """
    if (type(argv) is not tuple or not all(type(token) is str for token in argv)
            or argv not in (("nv", "show", "system", "version"),
                            ("nv", "show", "platform", "firmware"),
                            ("nv", "show", "system", "health"))):
        raise ValueError("one fixed readonly query argv tuple required")
    if type(stdout) is not bytes or type(stderr) is not bytes:
        raise ValueError("original immutable stdout/stderr bytes required")
    if returncode is not None and type(returncode) is not int:
        raise ValueError("original integer returncode or None required")
    return _ReadonlyQueryRecord(argv, stdout, stderr, returncode)


@dataclass(frozen=True)
class _ParsedReadonlyQueryData:
    state: str
    fields: tuple[tuple[str, str], ...]
    reason: Optional[str] = None
    execution_state: str = field(default="NOT_EXECUTED", init=False)
    attestation_state: str = field(default="DATA_ONLY_UNATTESTED", init=False)


def _documented_table_lines(stdout):
    if not stdout or len(stdout) > 4 * 1024 * 1024:
        raise ValueError("empty/over-limit documented table")
    text = stdout.decode("ascii").replace("\r\n", "\n")
    if re.search(r"[^\x20-\x7e\n]", text):
        raise ValueError("binary/control bytes are not documented table text")
    lines = [line.rstrip(" ") for line in text.strip("\n").split("\n")]
    if any(not line for line in lines):
        raise ValueError("unknown empty row inside documented table")
    return lines


def _documented_os_fields(lines):
    if (len(lines) < 2 or lines[0].strip(" ") != "operational"
            or not re.fullmatch(r"-{2,} {2,}-{2,}", lines[1])):
        raise ValueError("unknown/incomplete operational system version table")
    if "image" in lines[2:]:
        # Observed NVOS 25.02.8008: image is a parent, not a version value.
        # Do not guess from a kernel/base-os string or an unrelated number.
        roots, image, in_image, children = {}, False, False, {}
        for line in lines[2:]:
            if line == "image":
                if image:
                    raise ValueError("duplicate image section")
                image, in_image = True, True
                continue
            if line.startswith("  "):
                row = re.fullmatch(r"  ([A-Za-z0-9][A-Za-z0-9_-]*) {2,}(\S(?:.*\S)?)", line)
                if not in_image or row is None or row[1] in children:
                    raise ValueError("unknown/duplicate image child or image section missing")
                children[row[1]] = row[2]
            else:
                row = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_-]*) {2,}(\S(?:.*\S)?)", line)
                if row is None or row[1] in roots:
                    raise ValueError("unknown/duplicate system version row")
                roots[row[1]], in_image = row[2], False
        if (not image or not {"onie", "kernel", "base-os", "product-release"}.issubset(roots)
                or not {"build-id", "build-date"}.issubset(children)):
            raise ValueError("incomplete hierarchical system version table")
        label = re.fullmatch(r"nvos-([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)", children["build-id"])
        if label is None or roots["product-release"] != label[1]:
            raise ValueError("unknown image build-id or conflicting product-release")
        return (("image", children["build-id"]), ("image_version_text", label[1]))
    values = {}
    for line in lines[2:]:
        row = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_-]*) {2,}(\S(?:.*\S)?)", line)
        if row is None or row[1] in values:
            raise ValueError("unknown/duplicate system version row")
        values[row[1]] = row[2]
    if not {"kernel", "build-date", "image", "onie"}.issubset(values):
        raise ValueError("missing operational system version field")
    image = values["image"]
    label = re.fullmatch(r"nvos-([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)", image)
    if label is None:
        raise ValueError("unknown image label/suffix; no version fallback")
    return (("image", image), ("image_version_text", label[1]))


def _documented_firmware_fields(lines, *, targets=("BIOS", "CPLD")):
    """CPLD selects every observed slot, not a hard-coded hardware layout."""
    if len(lines) < 3:
        raise ValueError("incomplete platform firmware table")
    header = re.fullmatch(r"(Name) {2,}(Actual FW) {2,}(Part Number) {2,}(FW Source)", lines[0])
    if header is None or not re.fullmatch(r"-{2,}(?: {2,}-{2,}){3}", lines[1]):
        raise ValueError("unknown firmware columns/separator")
    starts = tuple(header.start(index) for index in range(1, 5))
    if tuple(match.start() for match in re.finditer(r"-+", lines[1])) != starts:
        raise ValueError("firmware header/separator column boundaries disagree")
    if (type(targets) is not tuple or not targets or len(set(targets)) != len(targets)
            or any(item not in {"BIOS", "CPLD", "SSD"} and not re.fullmatch(r"CPLD[1-9][0-9]*", item) for item in targets)
            or ("CPLD" in targets and any(item != "CPLD" and item.startswith("CPLD") for item in targets))):
        raise ValueError("fixed firmware DATA target subset required")
    values, seen = {}, set()
    for line in lines[2:]:
        if len(line) <= starts[-1]:
            raise ValueError("truncated firmware row")
        columns = [line[starts[index]:starts[index + 1]].strip(" ") for index in range(3)]
        columns.append(line[starts[-1]:].strip(" "))
        name, actual, _part_number, source = columns
        if (any(not item for item in columns) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", name)
                or name in seen):
            raise ValueError("unknown/duplicate firmware row or column layout")
        seen.add(name)
        cpld_slot = re.fullmatch(r"CPLD[1-9][0-9]*", name)
        if name.startswith("CPLD") and cpld_slot is None and any(item.startswith("CPLD") for item in targets):
            raise ValueError("unknown CPLD slot layout")
        if name in targets or ("CPLD" in targets and cpld_slot is not None):
            if " " in actual or " " in source:
                raise ValueError("unknown/duplicate firmware row or column layout")
            if actual == "N/A":
                raise ValueError("target Actual FW missing; never use Part Number")
            values[name] = actual
        # Non-target Actual FW, Part Number and FW Source may legitimately be
        # N/A or "Not Specified". They are neither a target-version failure nor compatibility data.
    result = []
    for target in targets:
        names = (sorted((name for name in values if name.startswith("CPLD")), key=lambda name: int(name[4:]))
                 if target == "CPLD" else [target])
        if not names or any(name not in values for name in names):
            raise ValueError("required BIOS/CPLD/SSD Actual FW row missing")
        result.extend((name, values[name]) for name in names)
    return tuple(result)


def parse_readonly_query_data(record):
    """Pure bounded NVOS IB 25.02.8008 documented TEXT grammar, DATA only.

    Source: installation-management-commands version/firmware table examples.
    Not a claim about all releases, complete transport capture, live identity,
    freshness or activation. Keep the original raw record and its deferred
    parser state unchanged. Do not infer current versions or dispatch permits.
    """
    if type(record) is not _ReadonlyQueryRecord:
        raise ValueError("original immutable fixed query record required")
    record_readonly_query(record.argv, record.stdout, record.stderr, record.returncode)
    if record.argv == ("nv", "show", "system", "health"):
        return _parse_global_health_data(record.stdout, record.stderr, record.returncode)
    if record.returncode != 0:
        return _ParsedReadonlyQueryData("HOLD", (), "query status is nonzero/unfinished")
    if record.stderr:
        return _ParsedReadonlyQueryData("HOLD", (), "original query stderr is not empty")
    try:
        lines = _documented_table_lines(record.stdout)
        fields = (_documented_os_fields(lines) if record.argv == ("nv", "show", "system", "version")
                  else _documented_firmware_fields(lines))
    except ValueError as error:
        return _ParsedReadonlyQueryData("HOLD", (), str(error))
    return _ParsedReadonlyQueryData("TEXT_DATA_PARSED", fields)


def _parse_global_health_data(stdout, stderr, returncode):
    """Shared documented 6077/7002/8008/1010 global-health TEXT facts only.

    Not a collector, baseline comparator, sampling policy or native health
    permit. Legacy fixed two-query evidence rounds remain unchanged.
    No Data is an empty issues section ONLY with explicit global OK; it is
    never an inference of readiness from elapsed time or an empty observation.
    """
    if (type(stdout) is not bytes or type(stderr) is not bytes
            or (returncode is not None and type(returncode) is not int)):
        raise ValueError("original immutable health bytes and integer/None status required")
    if returncode != 0 or stderr:
        return _ParsedReadonlyQueryData("UNKNOWN", (), "health query unfinished/nonzero/stderr")
    try:
        if not stdout or len(stdout) > 4 * 1024 * 1024:
            raise ValueError("empty/over-limit health table")
        text = stdout.decode("ascii").replace("\r\n", "\n")
        if re.search(r"[^\x20-\x7e\n]", text):
            raise ValueError("binary/control health output")
        lines = [line.strip(" ") for line in text.split("\n") if line.strip(" ")]
        if (len(lines) < 7 or not re.fullmatch(r"operational {2,}applied", lines[0])
                or not re.fullmatch(r"-{2,} {2,}-{2,} {2,}-{2,}", lines[1])
                or lines[4] not in {"Health issues", "Health Issues"} or not re.fullmatch(r"={2,}", lines[5])):
            raise ValueError("unknown/incomplete global health layout")
        values = {}
        for row in lines[2:4]:
            match = re.fullmatch(r"(status|status-led) {2,}(\S(?:.*\S)?)", row)
            if match is None or match[1] in values:
                raise ValueError("missing/duplicate global health field")
            values[match[1]] = match[2]
        if (set(values) != {"status", "status-led"} or values["status"] not in {"OK", "Not OK"}
                or values["status-led"] not in {"green", "amber", "off", "red", "blue"}):
            raise ValueError("unsupported global health field value")
        issues = []
        if lines[6:] != ["No Data"]:
            if len(lines) < 9:
                raise ValueError("incomplete original health issues table")
            divider = re.fullmatch(r"(-{2,})( {2,})(-{2,})", lines[7])
            if divider is None:
                raise ValueError("unknown health issues columns")
            width, gap = len(divider[1]), len(divider[2])
            if (lines[6][:width].strip(" ") != "Component" or lines[6][width:width + gap] != " " * gap
                    or lines[6][width + gap:] != "Status information"):
                raise ValueError("health issue header/columns disagree")
            for row in lines[8:]:
                component, information = row[:width].strip(" "), row[width + gap:]
                if (not component or not information or row[width:width + gap] != " " * gap
                        or not re.search(r"[A-Za-z0-9]", component)
                        or information.startswith(" ") or (component, information) in issues):
                    raise ValueError("incomplete/duplicate health issue row")
                issues.append((component, information))
        if (values["status"] == "OK") != (not issues):
            raise ValueError("global health status/issue facts contradict")
        return _ParsedReadonlyQueryData("TEXT_HEALTH_DATA_PARSED", (
            ("global_status", values["status"]), ("status_led", values["status-led"]),
            ("issues_json", json.dumps(issues, ensure_ascii=True, separators=(",", ":")))))
    except ValueError as error:
        return _ParsedReadonlyQueryData("UNKNOWN", (), str(error))


class SharedUpgradeHold(ValueError):
    """Common source/record safety failure; the whole batch must stop."""


def _validate_component_fact(component, hostname, package_index, target_version,
                             raw_records, evidence_paths):
    if (component not in ("os", "bios", "bios_auto", "cpld")
            or type(hostname) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", hostname) is None
            or type(package_index) is not int or package_index < 0
            or (component == "bios" and package_index not in (0, 1))
            or (component not in ("os", "bios") and package_index != 0)
            or type(target_version) is not str or not target_version
            or len(target_version) > 1024
            or type(raw_records) is not tuple or type(evidence_paths) is not tuple):
        raise ValueError("fixed component result facts required")
    for path in evidence_paths:
        if (type(path) is not str or not path.startswith(hostname + "/")
                or any(part in ("", ".", "..") for part in path.split("/"))
                or any(char in path for char in ("\\", "\x00", "\n", "\r"))):
            raise ValueError("original node-relative evidence references required")
    if len(set(evidence_paths)) != len(evidence_paths):
        raise ValueError("duplicate evidence reference")


@dataclass(frozen=True)
class ComponentDispatchResult:
    """Fixed backend facts, NOT caller approval, completion or canary release."""
    component: str
    hostname: str
    package_index: int
    stage: str
    target_version: str
    state: str
    expected_effect: str
    raw_records: tuple
    evidence_paths: tuple

    def __post_init__(self):
        _validate_component_fact(self.component, self.hostname, self.package_index,
                                 self.target_version, self.raw_records, self.evidence_paths)
        expected_stages = ({f"os-{self.package_index:04d}"} if self.component == "os"
                           else {"bios", "bios_auto"} if self.component == "bios"
                           else {self.component})
        if (self.stage not in expected_stages or self.state not in ("NO_WRITE", "DISPATCHED_UNKNOWN")
                or self.expected_effect not in ("NONE", "REBOOT_EXPECTED", "ACTIVATION_EXPECTED", "POWER_CYCLE_EXPECTED")):
            raise ValueError("fixed dispatch state, stage and effect required")


@dataclass(frozen=True)
class ComponentCompletionResult:
    """Observed backend result shape only; persisted JSON never grants writes.

    The fixed live observer must independently validate original evidence,
    identity, actual versions, configuration and health before constructing
    VERIFIED. Constructing this data object alone proves none of those facts.
    """
    component: str
    hostname: str
    package_index: int
    target_version: str
    state: str
    raw_records: tuple
    evidence_paths: tuple
    observed_os_version: Optional[str] = None
    reason: Optional[str] = None

    def __post_init__(self):
        _validate_component_fact(self.component, self.hostname, self.package_index,
                                 self.target_version, self.raw_records, self.evidence_paths)
        if self.state not in ("VERIFIED", "FAIL", "UNKNOWN"):
            raise ValueError("fixed completion fact state required")
        if self.observed_os_version is not None and (type(self.observed_os_version) is not str
                                                     or not self.observed_os_version):
            raise ValueError("actual observed OS text required")
        if self.state == "VERIFIED" and (not self.raw_records or not self.evidence_paths
                                         or not self.observed_os_version):
            raise ValueError("verified shape requires original observation references")
        if self.reason is not None and (type(self.reason) is not str or not self.reason
                                         or len(self.reason) > 512):
            raise ValueError("bounded fixed result reason required")


@dataclass(frozen=True)
class Package:
    file: str
    version: Optional[str]
    path: str
    url: Optional[str] = None


@dataclass(frozen=True)
class UpgradePolicy:
    package_dir: str
    final_os: str
    os: tuple[Package, ...] = ()
    bios: Optional[Package] = None
    cpld_burn: Optional[Package] = None
    cpld_refresh: Optional[Package] = None
    cpld_targets: tuple[tuple[str, str], ...] = ()
    ssd_version: Optional[str] = None
    os_stages: tuple[tuple[int, ...], ...] = ()
    bios_target_version: Optional[str] = None
    bios_auto_update: bool = False
    family: str = "ib"
    cpld_package: Optional[Package] = None

    @property
    def effective_bios_version(self) -> Optional[str]:
        if self.bios_target_version is not None:
            return self.bios_target_version
        return self.bios.version if self.bios is not None else None

    @property
    def has_bios_policy(self) -> bool:
        return self.effective_bios_version is not None

    @property
    def has_cpld_policy(self) -> bool:
        if self.family == "nvl":
            return self.cpld_package is not None and bool(self.cpld_targets)
        return self.cpld_burn is not None and self.cpld_refresh is not None and bool(self.cpld_targets)


def _nvl_family(document):
    _mapping(document, "global")
    switches = document.get("switches")
    if not isinstance(switches, list):
        raise ValueError("switches must be list")
    seen = set()
    nvl = None
    for section in switches:
        if not isinstance(section, dict) or len(section) != 1:
            raise ValueError("switches entry must contain one family")
        fam, config = next(iter(section.items()))
        if fam in seen:
            raise ValueError("duplicate switch family")
        seen.add(fam)
        _mapping(config, f"switches.{fam}")
        if fam == "nvl":
            nvl = config
    return nvl


def _parse_nvsw_cpld_targets(file: str, raw_targets: object = None, raw_version: object = None) -> tuple[tuple[str, str], ...]:
    if not file.endswith((".vme", ".bin", ".fwpkg")):
        raise ValueError("NVSW CPLD filename must end with .vme, .bin, or .fwpkg")
    parsed: dict[str, str] = {}
    for identifier, revision in re.findall(r"(CPLD[0-9]+)_(REV[0-9]+)", file):
        if identifier in parsed and parsed[identifier] != revision:
            raise ValueError("conflicting revision for repeated CPLD ID in filename")
        parsed[identifier] = revision

    explicit: dict[str, str] = {}
    if raw_version is not None:
        if not isinstance(raw_version, str) or not raw_version.strip():
            raise ValueError("NVSW CPLD version must be non-empty string")
        for token in re.split(r"[+;,\s]+", raw_version.strip()):
            if not token:
                continue
            m = re.fullmatch(r"(CPLD[0-9]+)_(REV[0-9]+)", token)
            if m is None:
                raise ValueError("invalid NVSW CPLD target token")
            if m.group(1) in explicit and explicit[m.group(1)] != m.group(2):
                raise ValueError("conflicting NVSW CPLD target revision")
            explicit[m.group(1)] = m.group(2)
    if raw_targets is not None:
        if isinstance(raw_targets, dict):
            for k, v in raw_targets.items():
                pair = f"{k}_{v}" if re.fullmatch(r"CPLD[0-9]+", str(k)) and re.fullmatch(r"REV[0-9]+", str(v)) else str(v)
                m = re.fullmatch(r"(CPLD[0-9]+)_(REV[0-9]+)", pair)
                if m is None:
                    raise ValueError("invalid NVSW CPLD targets mapping entry")
                if m.group(1) in explicit and explicit[m.group(1)] != m.group(2):
                    raise ValueError("conflicting NVSW CPLD target revision")
                explicit[m.group(1)] = m.group(2)
        elif isinstance(raw_targets, list) and raw_targets:
            for item in raw_targets:
                m = re.fullmatch(r"(CPLD[0-9]+)_(REV[0-9]+)", str(item))
                if m is None:
                    raise ValueError("invalid NVSW CPLD targets list entry")
                if m.group(1) in explicit and explicit[m.group(1)] != m.group(2):
                    raise ValueError("conflicting NVSW CPLD target revision")
                explicit[m.group(1)] = m.group(2)
        else:
            raise ValueError("NVSW CPLD targets must be mapping or non-empty list")

    if parsed and explicit and parsed != explicit:
        raise ValueError("NVSW CPLD filename and explicit targets conflict")
    combined = explicit or parsed
    if not combined:
        raise ValueError("NVSW CPLD ID/revision targets required")
    return tuple(sorted(combined.items()))


def _validate_nvl_upgrade(nvl: dict, *, default_package_dir: Optional[str] = None):
    final = _version(nvl.get("version"))
    upgrade = _mapping(nvl.get("upgrade"), "nvl.upgrade", {"package_dir", "packages"})
    fallback_root = DEFAULT_IBSW_PACKAGE_DIR if default_package_dir is None else default_package_dir
    root = _root(upgrade.get("package_dir", fallback_root))
    packages = _mapping(upgrade.get("packages"), "packages", {"os", "bios", "cpld", "ssd"})
    validated: dict[str, object] = {}
    if "os" in packages:
        synthetic_ib = {"version": nvl.get("version"), "upgrade": {"package_dir": root, "packages": {"os": packages["os"]}}}
        _, _, ib_os_val = _validate_upgrade(synthetic_ib, default_package_dir=fallback_root)
        validated["os"] = ib_os_val["os"]
        if "os_stages" in ib_os_val:
            validated["os_stages"] = ib_os_val["os_stages"]
    if "bios" in packages:
        validated["bios"] = normalize_ib_bios_package(packages["bios"])
    if "cpld" in packages:
        raw_cpld = _mapping(packages["cpld"], "nvl.cpld")
        if "burn" in raw_cpld or "refresh" in raw_cpld:
            raise ValueError("NVSW CPLD uses single-entry CPLD1 whole-group package, not IB burn/refresh")
        cpld = _mapping(raw_cpld, "nvl.cpld", {"sub_dir", "file", "version", "targets"})
        subdir = _subdir(cpld.get("sub_dir", ""))
        file = _file(cpld.get("file"))
        targets = _parse_nvsw_cpld_targets(file, cpld.get("targets"), cpld.get("version"))
        validated["cpld"] = (file, subdir, targets)
    if "ssd" in packages:
        ssd = _mapping(packages["ssd"], "ssd", {"version", "file", "sub_dir"})
        validated["ssd"] = _ssd_version(ssd.get("version"))
    return final, root, validated


def validate_optional_nvl_upgrade(document: dict):
    _mapping(document, "global")
    switches = document.get("switches")
    entries = switches if isinstance(switches, list) else (switches,)
    declared = any(
        isinstance(entry, dict) and isinstance(entry.get("nvl"), dict)
        and "upgrade" in entry["nvl"]
        for entry in entries
    )
    if not declared:
        return None
    return _validate_nvl_upgrade(_nvl_family(document))


def load_global_text(text: str) -> dict:
    document = safe_load_global_yaml(text)
    if not isinstance(document, dict):
        raise ValueError("global must be mapping")
    validate_optional_ib_upgrade(document)
    validate_optional_nvl_upgrade(document)
    return document


@dataclass(frozen=True)
class InputPaths:
    project: Optional[str]
    csv_path: str
    global_path: str
    output_path: str


def plan_input_paths(entry, *, cwd, run_id, project=None, csv_path=None, global_path=None, family="ib"):
    """Plan lexical locations only. No active-project lookup or filesystem IO.

    A future filesystem admission layer must pin actual descriptors, resolve
    managed aliases and enforce same-project identities before these paths are
    usable. Caller-supplied run_id is NOT proof of unique/exclusive creation.
    """
    if family not in {"ib", "nvl"}:
        raise ValueError("supported switch families: ib, nvl")
    if not isinstance(cwd, str) or not cwd.startswith("/"):
        raise ValueError("explicit absolute caller cwd required")
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", run_id):
        raise ValueError("safe run_id required")
    def absolute(value):
        if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
            raise ValueError("invalid input path")
        return posixpath.normpath(value if value.startswith("/") else posixpath.join(cwd, value))
    entry_dir = PurePosixPath(absolute(entry)).parent
    project_root = PurePosixPath(absolute(project)) if project is not None else None
    root = project_root or entry_dir
    default_local_csv = "nvsw.csv" if family == "nvl" else "ib.csv"
    chosen_csv = PurePosixPath(absolute(csv_path)) if csv_path is not None else root / ("02-devices_config.csv" if project_root else default_local_csv)
    chosen_global = PurePosixPath(absolute(global_path)) if global_path is not None else root / "01-global.yaml"
    if project_root:
        for selected in (chosen_csv, chosen_global):
            try:
                selected.relative_to(project_root)
            except ValueError as exc:
                raise ValueError("explicit project input cannot silently use foreign source") from exc
        output = project_root / "99-output-ib_nvl" / "bringup" / "xdr-upgrade-logs" / run_id
    else:
        output = entry_dir / "xdr-upgrade-logs" / run_id
    return InputPaths(str(project_root) if project_root else None, str(chosen_csv), str(chosen_global), str(output))


@dataclass(frozen=True)
class InventoryDevice:
    hostname: str
    address: str
    mac: str
    sn: str = ""

    @property
    def identity_mode(self) -> str:
        if self.mac and self.sn:
            return "mac+sn"
        if self.mac:
            return "mac"
        if self.sn:
            return "sn"
        return "pending"

    @property
    def identity_token(self) -> str:
        return self.mac if self.mac else f"SN:{self.sn}"


@dataclass(frozen=True)
class InventoryInputIssue:
    """Fixed per-device input refusal; never a target or SSH permission."""
    hostname: str
    csv_row: int
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class InventorySnapshot:
    csv_text: str
    global_text: str
    schema_version: int
    devices: tuple[InventoryDevice, ...]
    blocked_devices: tuple[InventoryInputIssue, ...] = ()


def snapshot_inventory(csv_text: str, global_text: str, *, family: str = "ib") -> InventorySnapshot:
    """Freeze supplied text and target identities; never reopen source paths.

    Integrates `tools/devices_csv.py` (REQ25) and lifts `ETH0_MAC_MISSING` when
    a valid hardware `sn` is declared (`bool(eth0_mac or sn)`, REQ24 §8.2 #6).
    """
    if family not in {"ib", "nvl"}:
        raise ValueError("supported inventory families: ib, nvl")
    if not isinstance(csv_text, str) or not isinstance(global_text, str) or max(len(csv_text), len(global_text)) > 4 * 1024 * 1024:
        raise ValueError("bounded text inputs required")
    document = load_global_text(global_text)
    schema = detect_global_schema_version(document)
    devices, blocked_devices = [], []
    seen_names, seen_addresses, seen_macs, seen_sns = set(), set(), set(), set()
    try:
        reader = csv.reader(io.StringIO(csv_text), strict=True)
        header = next(reader, None)
        if header is None:
            raise ValueError("CSV header required")
        layout = parse_device_csv_layout(header, schema)
        bidx = layout.base_indices
        hn_idx = bidx["hostname"]
        type_idx = bidx["type"]
        ip_idx = bidx["eth0_ip"]
        mac_idx = bidx["eth0_mac"]
        min_ib_width = max(hn_idx, type_idx, ip_idx, mac_idx) + 1
        ext_indices = dict(getattr(layout, "extension_indices", None) or {})
        has_source_metadata = bool(getattr(layout, "has_source_metadata", False))
        sn_idx = ext_indices.get("sn")
        for lineno, raw_row in enumerate(reader, 2):
            if not raw_row or all(not cell.strip() for cell in raw_row):
                continue
            row_type_probe = raw_row[type_idx].strip().casefold() if len(raw_row) > type_idx else ""
            if row_type_probe.startswith("server") and not has_source_metadata:
                row = _devices_csv.pad_or_validate_csv_row(
                    raw_row, header_width=len(header), has_source_metadata=False, lineno=lineno,
                )
            else:
                require_device_csv_row_width(raw_row, len(header), schema, lineno=lineno)
                row = list(raw_row)
            if len(row) <= type_idx:
                raise ValueError("CSV type column required")
            row_type = row[type_idx].strip().casefold()
            raw_sn = row[sn_idx].strip() if (sn_idx is not None and sn_idx < len(row)) else ""
            if row_type != family:
                if raw_sn and raw_sn.casefold() not in _devices_csv.CSV_NA_WORDS:
                    other_sn = normalize_sn(raw_sn, allow_empty=True)
                    if other_sn:
                        if other_sn in seen_sns:
                            raise ValueError("duplicate IB target identity/address")
                        seen_sns.add(other_sn)
                continue
            if len(row) < min_ib_width:
                raise ValueError("IB row must contain all necessary identity columns through eth0_mac")
            hostname = row[hn_idx].strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", hostname) or hostname.casefold() == "na":
                raise ValueError("explicit safe expected hostname required")
            reasons = []
            address, mac, sn = None, "", ""
            missing = {"", "na", "n/a", "none", "null", "-"}
            raw_address, raw_mac = row[ip_idx].strip(), row[mac_idx].strip()
            if raw_address.casefold() in missing:
                reasons.append("ETH0_IP_MISSING")
            else:
                try:
                    address = validate_service_endpoint(raw_address, field="IB eth0_ip").host
                except ValueError:
                    reasons.append("ETH0_IP_INVALID")
            mac_invalid = False
            try:                                    # M4 first (v3.1.9 A6, O2): one MAC rule with setup and load
                spelled = normalize_mac(raw_mac)
            except ValueError:
                spelled = None
                mac_invalid = True
                reasons.append("ETH0_MAC_INVALID")
            if spelled:
                try:
                    mac = normalize_redundancy_mac(spelled, label="IB eth0_mac")
                except ValueError:
                    mac = ""
                    mac_invalid = True
                    reasons.append("ETH0_MAC_INVALID")
            sn_invalid = False
            if raw_sn and raw_sn.casefold() not in missing:
                try:
                    sn = normalize_sn(raw_sn, allow_empty=False)
                except ValueError:
                    sn = ""
                    sn_invalid = True
                    reasons.append("SN_INVALID")
            if not mac and not sn and not mac_invalid and not sn_invalid:
                reasons.append("ETH0_MAC_MISSING")
            if (hostname.casefold() in seen_names
                    or (address is not None and address in seen_addresses)
                    or (mac and mac in seen_macs)
                    or (sn and sn in seen_sns)):
                raise ValueError("duplicate IB target identity/address")
            seen_names.add(hostname.casefold())
            if address is not None:
                seen_addresses.add(address)
            if mac:
                seen_macs.add(mac)
            if sn:
                seen_sns.add(sn)
            if reasons:
                blocked_devices.append(InventoryInputIssue(hostname, lineno, tuple(reasons)))
            else:
                devices.append(InventoryDevice(hostname, address, mac, sn))
    except csv.Error as exc:
        raise ValueError("invalid CSV format; no legacy fallback") from exc
    if not devices and not blocked_devices:
        raise ValueError(f"no {family.upper()} targets" if family == "nvl" else "no IB targets")
    return InventorySnapshot(csv_text, global_text, schema, tuple(devices), tuple(blocked_devices))


def select_inventory_devices(snapshot, pattern=None):
    """Select only validated IB hostnames; retain the complete original inputs.

    CLI patterns are case-insensitive shell-style hostname globs, not paths,
    shell commands or regular expressions. No match is an error, never all.
    """
    if not isinstance(snapshot, InventorySnapshot):
        raise ValueError("validated original IB inventory required")
    if pattern is None:
        return snapshot
    if (type(pattern) is not str or not pattern or len(pattern) > 255
            or re.fullmatch(r"[A-Za-z0-9._*?\[\]!\-]+", pattern) is None):
        raise ValueError("nonempty bounded hostname glob required for --devices")
    devices = tuple(node for node in snapshot.devices
                    if fnmatch.fnmatchcase(node.hostname.casefold(), pattern.casefold()))
    blocked = tuple(node for node in snapshot.blocked_devices
                    if fnmatch.fnmatchcase(node.hostname.casefold(), pattern.casefold()))
    if not devices and not blocked:
        raise ValueError("--devices matched no IB devices")
    return InventorySnapshot(snapshot.csv_text, snapshot.global_text,
                             snapshot.schema_version, devices, blocked)


validate_optional_upgrade = validate_optional_ib_upgrade


_SHARED_SCRIPT_ENTRY = 'upgrade.py'


def _shared_script_layout(module_file):
    """Select v2/shared templates without requiring the legacy v1 bundle."""
    from pathlib import Path
    directory = Path(module_file).resolve().parent
    canonical = directory.parent / 'infiniband/bringup/xdr-upgrade'
    if directory.name == 'tools' and (canonical / _SHARED_SCRIPT_ENTRY).is_file():
        if any((directory / name).is_file() for name in (_SHARED_SCRIPT_ENTRY, 'upgrade.py')):
            raise ValueError('ambiguous fixed runtime layouts')
        if (canonical / 'ibsw_upgrade_driver.py').is_file():
            raise ValueError('fixed runtime layout/source disagreement')
        scripts = canonical
    elif (directory / _SHARED_SCRIPT_ENTRY).is_file():
        if directory.name == 'tools' and (canonical / 'upgrade.py').is_file():
            raise ValueError('ambiguous fixed runtime layouts')
        scripts = directory
    else:
        # Legacy-only layouts retain the original complete v1 integrity check.
        return _fixed_layout(module_file)
    if any(not (scripts / name).is_file() for name in
           ('upgrade-component.sh', 'upgrade-owned-runner.sh')):
        raise ValueError('incomplete selected shared runtime templates')
    return scripts


def _fixed_layout(module_file):
    """One complete fixed bundle; canonical identity wins over local decoys."""
    from pathlib import Path
    directory = Path(module_file).resolve().parent
    canonical = directory.parent / 'infiniband/bringup/xdr-upgrade'
    if directory.name == 'tools' and (canonical / 'upgrade.py').is_file():
        if (directory / 'upgrade.py').is_file():
            raise ValueError('ambiguous fixed runtime layouts')
        if (canonical / 'ibsw_upgrade_driver.py').is_file():
            raise ValueError('fixed runtime layout/source disagreement')
        scripts = canonical
    else:
        scripts = directory
        if not (scripts / 'upgrade.py').is_file():
            raise ValueError('complete fixed flat runtime entry required')
    modules = ('ibsw_upgrade_driver', 'ibsw_upgrade_contract', 'ibsw_upgrade_inputs',
               'ibsw_upgrade_component', 'ibsw_upgrade_schedule', 'ibsw_upgrade_observer',
               'ibsw_upgrade_executor', 'ibsw_upgrade_access', 'ibsw_upgrade_pipeline',
               '_package_common', 'project_contract', 'ssh_key_preparation',
               'ib_bringup_runtime_guard')
    if (any(not (directory / (name + '.py')).is_file() for name in modules)
            or any(not (scripts / name).is_file() for name in
                   ('upgrade.py', 'upgrade.sh', 'upgrade-component.sh',
                    'upgrade-owned-runner.sh', 'requirements.txt'))):
        raise ValueError('incomplete selected fixed runtime bundle')
    return scripts


def normalize_upgrade(document, *, selected, method, package_dir=None, family="ib"):
    if family not in {"ib", "nvl"}:
        raise ValueError("supported upgrade families: ib, nvl")
    if method not in {"local", "scp", "http"}:
        raise ValueError("supported transports: local, scp, http; no HTTPS")
    selected = tuple(selected)
    if not selected or len(set(selected)) != len(selected) or set(selected) - {"os", "bios", "cpld"}:
        raise ValueError("select explicit unique supported components")
    if family == "nvl":
        nvl = _nvl_family(document)
        if nvl is None or "upgrade" not in nvl:
            raise ValueError("explicit NVL upgrade policy required; no legacy constants")
        final, default_root, validated = _validate_nvl_upgrade(nvl)
    else:
        ib = _ib(document)
        if ib is None or "upgrade" not in ib:
            raise ValueError("explicit IB upgrade policy required; no legacy constants")
        final, default_root, validated = _validate_upgrade(ib)
    root = _root(package_dir) if package_dir is not None else default_root
    if set(selected) - set(validated):
        raise ValueError("selected component requires explicit policy")
    endpoint = http_root = None
    if method == "http":
        common = _mapping(document.get("common"), "common")
        mgmt = _mapping(common.get("mgmt"), "mgmt")
        http = _mapping(mgmt.get("http"), "http")
        if http.get("status") != "enabled":
            raise ValueError("project HTTP is not enabled")
        endpoint = validate_service_endpoint(http.get("address"), http.get("port", 80), field="common.mgmt.http")
        http_root = PurePosixPath(_root(http.get("http_root")))
    def package(file, version, subdir):
        path = PurePosixPath(root) / subdir / file
        url = None
        if endpoint:
            try:
                relative = path.relative_to(http_root)
            except ValueError as exc:
                raise ValueError("package is outside HTTP root; approved mapping unavailable") from exc
            url = endpoint.origin + "/" + relative.as_posix()
        return Package(file, version, path.as_posix(), url)
    os = tuple(package(*entry) for entry in validated.get("os", ())) if "os" in selected else ()
    bios = None
    bios_target_version = None
    bios_auto_update = False
    if "bios" in selected:
        bios_spec = validated["bios"]
        if hasattr(bios_spec, "version") and hasattr(bios_spec, "auto_update"):
            bios_target_version = bios_spec.version
            bios_auto_update = bool(bios_spec.auto_update)
            bios = package(bios_spec.file, bios_spec.version, bios_spec.sub_dir) if bios_spec.file else None
        else:
            bios = package(*bios_spec)
            bios_target_version = bios.version
    burn = refresh = cpld_pkg = None
    targets = ()
    if "cpld" in selected:
        if family == "nvl":
            cpld_file, subdir, targets = validated["cpld"]
            cpld_pkg = package(cpld_file, None, subdir)
        else:
            burn_file, refresh_file, subdir, targets = validated["cpld"]
            burn = package(burn_file, None, subdir)
            refresh = package(refresh_file, None, subdir)
    return UpgradePolicy(root, final, os, bios, burn, refresh, targets, validated.get("ssd"),
                         validated.get('os_stages',()) if 'os' in selected else (),
                         bios_target_version=bios_target_version,
                         bios_auto_update=bios_auto_update,
                         family=family,
                         cpld_package=cpld_pkg)


def ssd_check_from_firmware(expected_version, row, *, verification_basis):
    """Informational comparison only; never component or device admission."""
    result=dict(state='WARNING',status='UNAVAILABLE',expected_version=expected_version,
        observed_version=None,reason_code='SSD_FIRMWARE_QUERY_FAILED',informational_only=True,
        verification_basis=verification_basis)
    if (type(row) is not dict or row.get('command')!='nv show platform firmware'
            or row.get('returncode')!=0 or row.get('stderr_base64') or row.get('stream_complete') is not True):
        return result
    try:
        payload=base64.b64decode(row['stdout_base64'],validate=True)
        actual=dict(_documented_firmware_fields(_documented_table_lines(payload),targets=('SSD',)))['SSD']
    except (ValueError,KeyError,TypeError):
        result['reason_code']='SSD_VERSION_UNAVAILABLE'
        return result
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',actual) is None:
        result['reason_code']='SSD_VERSION_UNAVAILABLE'
        return result
    result['observed_version']=actual
    if actual==expected_version:
        result.update(state='PASS',status='MATCH',reason_code=None)
    else:
        result.update(status='MISMATCH',reason_code='SSD_VERSION_MISMATCH')
    return result


def ssd_check_from_completion(policy, dispatch, completion):
    """Informational DATA from this step's post-query only, never a gate.

    No fourth component, version ordering, package lookup, retry or write
    permission. In particular, pre-dispatch firmware cannot certify post-OS SSD.
    """
    if (policy.ssd_version is None or dispatch.component != "os"
            or dispatch.target_version != policy.final_os):
        return None
    result = dict(state="NOT_CHECKED", status="NOT_REACHED", expected_version=policy.ssd_version,
                  observed_version=None, reason_code="OS_POSTCHECK_NOT_REACHED", informational_only=True,
                  verification_basis='POST_OS_UPGRADE')
    rows = [row for row in completion.raw_records[len(dispatch.raw_records):]
            if row["command"] == "nv show platform firmware"]
    if not rows:
        return result
    return ssd_check_from_firmware(policy.ssd_version,rows[-1],verification_basis='POST_OS_UPGRADE')


def select_os_path(policy: UpgradePolicy, current: str, *, available=None) -> tuple[Package, ...]:
    """Choose one declared candidate per later stage; pure DATA, no filesystem IO.

    No additional model/transition matrix is inferred or required. This is
    package selection, not transfer, activation or post-activation verification.
    """
    normalized = _version(current)
    stages=policy.os_stages or tuple((index,) for index in range(len(policy.os)))
    if available is not None and (type(available) is not frozenset or any(type(p) is not str for p in available)):
        raise ValueError('explicit available package path set required')
    current_stage=next((number for number,group in enumerate(stages)
                        if any(policy.os[index].version==normalized for index in group)),None)
    if current_stage is None:
        raise ValueError("current OS is absent from the declared approved path")
    path=[]
    for group in stages[current_stage+1:]:
        chosen=next((policy.os[index] for index in group
                     if available is None or policy.os[index].path in available),None)
        if chosen is None:
            raise ValueError('OS stage has no available declared package; never skip a stage')
        path.append(chosen)
    return tuple(path)


@dataclass(frozen=True)
class CommandsDifference:
    state: str
    missing: tuple[str, ...]
    added: tuple[str, ...]
    changed: tuple[tuple[str, str], ...]
    holds: tuple[str, ...]


def _parse_commands(text):
    """Read a complete NVUE export without a device-field whitelist.

    Tokens are comparison DATA, never shell code. Masked/sensitive values may
    be compared as opaque text; their actual value is not thereby verified.
    Replay safety is checked separately, and only for commands actually lost.
    """
    parsed, holds = {}, []
    if not isinstance(text, str) or not text.strip() or len(text) > 4 * 1024 * 1024:
        return parsed, ["empty or invalid export"]
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        return parsed, ["control bytes in export require review"]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            words = tuple(shlex.split(line, posix=True))
        except ValueError:
            holds.append("unparseable quoting")
            continue
        if words in (("nv", "config", "apply"), ("nv", "config", "apply", "-y"),
                     ("nv", "config", "save")):
            continue  # Export framing is not configuration to replay.
        if words[:2] != ("nv", "set") or len(words) < 4:
            holds.append("non-configuration command in export requires review")
            continue
        group = re.fullmatch(r"(eth|ib|swp|acp|fnm)([0-9]+)-([0-9]+)", words[3]) if words[:3] == ("nv", "set", "interface") else None
        if group and 0 <= int(group[2]) <= int(group[3]) <= 4096:
            # Bounded known range syntax, not an arbitrary NVUE expression.
            for number in range(int(group[2]), int(group[3])+1):
                interface = group[1] + str(number)
                expanded = words[:3] + (interface,) + words[4:]
                parsed.setdefault(expanded, ((), shlex.join(expanded)))
        else:
            parsed.setdefault(words, ((), line))
    if not parsed and not holds:
        holds.append("export contains no configuration commands")
    return parsed, holds


def _scalar_command_key(words):
    """Known scalar conflicts require review; unknown paths are not guessed."""
    if words[:4] == ("nv", "set", "system", "hostname") and len(words) == 5:
        return words[:-1]
    if words[:3] == ("nv", "set", "system") and words[3:-1] in (
            ("config", "auto-save", "state"), ("ztp", "config-save"),
            ("date-time", "timezone"), ("ssh-server", "state"), ("cluster", "state")):
        return words[:-1]
    if words == ("nv", "set", "cluster", "state", "enabled") or words == ("nv", "set", "cluster", "state", "disabled"):
        return words[:-1]
    if (words[:3] == ("nv", "set", "interface")
            and re.fullmatch(r"(?:eth|ib|swp|acp|fnm)[0-9]+", words[3]) and words[4:-1] in (
            ("link", "state"), ("type",), ("description",),
            ("ipv4", "gateway"), ("ipv4", "address"),
            ("ip", "gateway"), ("ip", "address"))):
        return words[:-1]
    return None


def _missing_command_replay_issue(words, line):
    """No password masks, credentials, placeholders or shell-like recovery."""
    if (any(re.search(r"password|secret|credential|private-key", value, re.I) for value in words[2:-1])
            or re.search(r"\*{2,}|<[^>]+>", line)):
        return "sensitive or masked missing configuration requires manual recovery"
    if re.search(r"[$`;&|<>]", line):
        return "shell-like or placeholder missing configuration requires manual recovery"
    if (_scalar_command_key(words) is None
            and not (words[:5] in (("nv","set","system","ntp","server"),
                                   ("nv","set","system","dns","server")) and len(words) == 6)):
        return "unknown missing configuration semantics requires manual recovery"
    return None


def same_backup_snapshot(before: bytes, current: bytes) -> bool:
    """Detect actual write-time drift; not a backup/field-grammar validator."""
    if any(type(value) is not bytes or not value.strip() for value in (before, current)):
        return False
    try:
        def lines(value):
            return frozenset(line.strip() for line in value.decode("utf-8").splitlines()
                             if line.strip() and not line.lstrip().startswith("#"))
        return lines(before) == lines(current)
    except UnicodeError:
        return False


_BIOS_AUTO_UPDATE_ENABLED_KEY = ("nv", "set", "platform", "firmware", "BIOS", "auto-update", "enabled")
_BIOS_AUTO_UPDATE_DISABLED_KEY = ("nv", "set", "platform", "firmware", "BIOS", "auto-update", "disabled")


def firmware_table_has_bmc(stdout: bytes) -> bool:
    """Return True if nv show platform firmware output contains a BMC row."""
    lines = _documented_table_lines(stdout)
    if len(lines) < 3:
        raise ValueError("incomplete platform firmware table")
    header = re.fullmatch(r"(Name) {2,}(Actual FW) {2,}(Part Number) {2,}(FW Source)", lines[0])
    if header is None or not re.fullmatch(r"-{2,}(?: {2,}-{2,}){3}", lines[1]):
        raise ValueError("unknown firmware columns/separator")
    starts = tuple(header.start(index) for index in range(1, 5))
    for line in lines[2:]:
        if len(line) <= starts[-1]:
            raise ValueError("truncated firmware row")
        name = line[starts[0]:starts[1]].strip(" ")
        if name == "BMC":
            return True
    return False


_READONLY_FIRMWARE_NAMES = frozenset({
    "ASIC", "BMC", "FPGA", "SSD",
    "EROT", "EROT-ASIC1", "EROT-ASIC2", "EROT-BMC", "EROT-CPU", "EROT-FPGA",
})


def parse_readonly_firmware_info(stdout: bytes) -> dict[str, str]:
    """Read informational BMC/FPGA/ERoT/ASIC/SSD firmware versions (read-only in v3.1.22, never flashed)."""
    lines = _documented_table_lines(stdout)
    if len(lines) < 3:
        raise ValueError("incomplete platform firmware table")
    header = re.fullmatch(r"(Name) {2,}(Actual FW) {2,}(Part Number) {2,}(FW Source)", lines[0])
    if header is None or not re.fullmatch(r"-{2,}(?: {2,}-{2,}){3}", lines[1]):
        raise ValueError("unknown firmware columns/separator")
    starts = tuple(header.start(index) for index in range(1, 5))
    if tuple(match.start() for match in re.finditer(r"-+", lines[1])) != starts:
        raise ValueError("firmware header/separator column boundaries disagree")
    out: dict[str, str] = {}
    for line in lines[2:]:
        if len(line) <= starts[-1]:
            raise ValueError("truncated firmware row")
        name = line[starts[0]:starts[1]].strip(" ")
        actual = line[starts[1]:starts[2]].strip(" ")
        if (name in _READONLY_FIRMWARE_NAMES or name.startswith("EROT-")) and actual and actual not in {"N/A", "Not Specified"}:
            out[name] = actual
    return out


def parse_platform_serial_number(stdout: bytes) -> str:
    """Parse and validate `serial-number` from `nv show platform` (REQ24 §8.2 #6)."""
    if type(stdout) is not bytes or not stdout or len(stdout) > 4 * 1024 * 1024:
        raise ValueError("bounded platform stdout bytes required")
    text = stdout.decode("ascii").replace("\r\n", "\n")
    if re.search(r"[^\x20-\x7e\n]", text):
        raise ValueError("binary/control bytes in platform output")
    candidates: list[str] = []
    for raw in text.splitlines():
        line = raw.strip(" ")
        if not line:
            continue
        match = re.fullmatch(r"serial-number {2,}(\S(?:.*\S)?)", line)
        if match is not None:
            candidates.append(match.group(1))
    if len(candidates) != 1:
        raise ValueError("missing or duplicate platform serial-number")
    return normalize_sn(candidates[0], allow_empty=False)


_EMPTY_IMAGE_TOKENS = frozenset({"none", "empty", "n/a", "-", "(empty)", "null", "unoccupied"})
_AMBIGUOUS_IMAGE_VERSION_WORDS = frozenset({
    "unknown", "error", "corrupt", "invalid", "?",
    "failed", "fail", "unavailable", "pending", "installing", "in-progress",
    "partial", "missing", "broken", "aborted", "incomplete", "bad", "warning", "degraded",
    "current", "running", "active", "next", "next-boot", "standby", "backup", "inactive", "default",
})
_OCCUPIED_RUNNING_SLOT_FLAGS = frozenset({
    "current", "running", "active", "next", "next-boot", "default",
})
_OCCUPIED_STANDBY_SLOT_FLAGS = frozenset({
    "standby", "backup", "inactive",
})
_OCCUPIED_SLOT_FLAGS = _OCCUPIED_RUNNING_SLOT_FLAGS | _OCCUPIED_STANDBY_SLOT_FLAGS
_EMPTY_SLOT_FLAGS = frozenset({"none", "empty", "n/a", "-", "unoccupied"})
_KNOWN_IMAGE_SLOT_FLAGS = _OCCUPIED_SLOT_FLAGS | _EMPTY_SLOT_FLAGS
_STANDARD_IMAGE_SLOTS = frozenset({"1", "2"})


def _is_valid_installed_image_version(version_text: object) -> bool:
    """Return True iff *version_text* is a provably valid installed NVOS build/version string."""
    if not isinstance(version_text, str):
        return False
    cleaned = version_text.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if lowered in (_EMPTY_IMAGE_TOKENS | _AMBIGUOUS_IMAGE_VERSION_WORDS):
        return False
    if any(
        bad in lowered
        for bad in (
            "fail", "error", "corrupt", "invalid", "unavailable",
            "unknown", "pending", "install",
        )
    ):
        return False
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", cleaned) is None:
        return False
    return re.search(r"[0-9]+\.[0-9]+", cleaned) is not None


def parse_system_image_state(stdout: bytes) -> dict:
    """Parse nv show system image output for BIOS auto-update cleanup safety gate.

    Fail-safe contract (FB6 W1 + FB7 A1):
      - Never overwrite conflicting current/next declarations or duplicate slot IDs.
      - Never ignore unknown partitions outside standard 2-slot layout (e.g. Partition 3).
      - Preserve explicit empty slot declarations so decide_bios_auto_image_cleanup returns SKIP.
      - Require provably valid installed version tokens and non-contradictory status flags;
        flag any failed/unavailable/pending/contradictory/missing-status slot text for HOLD.
    """
    if type(stdout) is not bytes:
        raise ValueError("original immutable stdout bytes required")
    base_state = lambda **extra: {
        "slots": {},
        "slot_flags": {},
        "empty_slots": (),
        "current": None,
        "next": None,
        "install_in_progress": False,
        "rollback_protected": False,
        "duplicate_slots": (),
        "unknown_partitions": (),
        "ambiguous_lines": (),
        "conflicts": (),
        **extra,
    }
    if not stdout or len(stdout) > 4 * 1024 * 1024:
        return base_state(conflicts=("empty or over-limit system image output",))
    try:
        text = stdout.decode("ascii").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return base_state(conflicts=("non-ascii system image output",))
    if re.search(r"[^\x20-\x7e\n]", text):
        return base_state(conflicts=("binary or control bytes in system image output",))
    raw_lines = [line.rstrip() for line in text.split("\n") if line.strip()]
    if not raw_lines:
        return base_state(conflicts=("empty system image output",))

    slots: dict[str, str] = {}
    slot_flags: dict[str, tuple[str, ...]] = {}
    empty_slots: set[str] = set()
    seen_slots: set[str] = set()
    hierarchical_slots: set[str] = set()
    duplicate_slots: list[str] = []
    unknown_partitions: list[str] = []
    ambiguous_lines: list[str] = []
    conflicts: list[str] = []
    current_candidates: list[str] = []
    next_candidates: list[str] = []
    install_in_progress = False
    rollback_protected = False
    has_status_column = False
    active_partition: Optional[tuple[str, str, dict[str, str]]] = None

    def record_slot(slot_id: str, raw_rest: str, source_line: str, *, is_table_row: bool = False) -> None:
        if slot_id not in _STANDARD_IMAGE_SLOTS:
            unknown_partitions.append(slot_id)
            return
        if slot_id in seen_slots:
            duplicate_slots.append(slot_id)
            return
        seen_slots.add(slot_id)
        body = raw_rest.strip()
        if not body or body.lower() in {"not installed", "no image"}:
            empty_slots.add(slot_id)
            slot_flags[slot_id] = ()
            return
        parts = re.split(r"\s{2,}|\s+", body, maxsplit=1)
        version_text = parts[0]
        flags_raw = parts[1].strip() if len(parts) > 1 else ""
        lowered_flags: list[str] = []
        if flags_raw:
            if flags_raw.lower() in {"not installed", "no image"}:
                lowered_flags = ["empty"]
            else:
                flag_tokens = [tok.strip("(),") for tok in re.split(r"[,\s]+", flags_raw) if tok.strip("(),")]
                if not flag_tokens or any(tok.lower() not in _KNOWN_IMAGE_SLOT_FLAGS for tok in flag_tokens):
                    ambiguous_lines.append(source_line)
                    return
                lowered_flags = [tok.lower() for tok in flag_tokens]

        lowered_ver = version_text.lower()
        if lowered_ver in _EMPTY_IMAGE_TOKENS:
            if any(
                tok in (_OCCUPIED_RUNNING_SLOT_FLAGS | {"standby", "backup"})
                for tok in lowered_flags
            ):
                conflicts.append(f"contradictory empty partition {slot_id} status")
                ambiguous_lines.append(source_line)
                return
            empty_slots.add(slot_id)
            slot_flags[slot_id] = tuple(lowered_flags)
            return

        if not _is_valid_installed_image_version(version_text):
            ambiguous_lines.append(source_line)
            return
        if any(tok in _EMPTY_SLOT_FLAGS for tok in lowered_flags):
            conflicts.append(f"conflicting installed image and empty status on partition {slot_id}")
            ambiguous_lines.append(source_line)
            return
        if (
            any(tok in {"current", "running", "active", "next", "next-boot"} for tok in lowered_flags)
            and any(tok in _OCCUPIED_STANDBY_SLOT_FLAGS for tok in lowered_flags)
        ):
            conflicts.append(f"conflicting active and standby status on partition {slot_id}")
            ambiguous_lines.append(source_line)
            return
        if (is_table_row or has_status_column) and not lowered_flags:
            ambiguous_lines.append(source_line)
            return
        if any(tok in {"current", "running", "active"} for tok in lowered_flags):
            current_candidates.append(slot_id)
        if any(tok in {"next", "next-boot"} for tok in lowered_flags):
            next_candidates.append(slot_id)
        slots[slot_id] = version_text
        slot_flags[slot_id] = tuple(lowered_flags)

    def flush_active_partition() -> None:
        nonlocal active_partition
        if active_partition is None:
            return
        p_slot, p_line, p_children = active_partition
        active_partition = None
        if not p_children:
            record_slot(p_slot, "", p_line, is_table_row=False)
            return
        if "build-id" not in p_children:
            ambiguous_lines.append(p_line)
            return
        bid = p_children["build-id"]
        if "version" in p_children and p_children["version"] not in {bid, bid.removeprefix("nvos-")}:
            conflicts.append(f"conflicting build-id and version on partition {p_slot}")
            ambiguous_lines.append(p_line)
            return
        record_slot(p_slot, bid, p_line, is_table_row=False)
        if p_slot in slots:
            hierarchical_slots.add(p_slot)

    for raw_line in raw_lines:
        stripped = raw_line.strip()
        lower = stripped.lower()
        matched_progress = any(
            token in lower
            for token in ("in-progress", "in progress", "installing", "pending install", "pending-install")
        )
        matched_rollback = any(token in lower for token in ("rollback", "protected", "preserve"))
        if matched_progress:
            install_in_progress = True
        if matched_rollback:
            rollback_protected = True
        if re.fullmatch(r"[=-]{2,}(?:\s+[=-]{2,})*", stripped):
            flush_active_partition()
            continue
        if re.fullmatch(r"operational(?:\s+applied)?", stripped, re.I):
            flush_active_partition()
            continue
        if raw_line.startswith("  ") and active_partition is not None:
            child_match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_-]*)(?:\s*:\s*|\s{2,})(\S(?:.*\S)?)", stripped)
            if child_match and child_match.group(1).lower() in {"build-id", "build-date", "version"}:
                ckey = child_match.group(1).lower()
                if ckey in active_partition[2]:
                    ambiguous_lines.append(stripped)
                else:
                    active_partition[2][ckey] = child_match.group(2).strip()
            else:
                ambiguous_lines.append(stripped)
            continue
        flush_active_partition()
        header_match = re.fullmatch(
            r"(?:partition|slot|id)\s+(?:version|image)(?:\s+(status|state|flags|boot))?",
            stripped,
            re.I,
        )
        if header_match:
            if header_match.group(1):
                has_status_column = True
            continue
        issu_match = re.fullmatch(r"issu-status(?:\s*:\s*|\s+)(\S(?:.*\S)?)", stripped, re.I)
        if issu_match:
            issu_val = issu_match.group(1).strip().lower()
            if issu_val in {"no-issu", "none", "idle", "n/a"} or matched_progress:
                continue
            ambiguous_lines.append(stripped)
            continue
        if re.fullmatch(
            r"(?:install(?:\s+status|\s+state)?|status|rollback(?:\s+protection|\s+state)?)\s*:\s*.+",
            stripped,
            re.I,
        ):
            if not (matched_progress or matched_rollback):
                ambiguous_lines.append(stripped)
            continue
        cur_match = re.fullmatch(
            r"(?:current|running)(?:\s+(?:boot|partition|slot|image))?\s*(?::\s*|\s+)(?:(?:partition|slot)\s*[-#]?)?(\S+)",
            stripped,
            re.I,
        )
        if cur_match:
            current_candidates.append(cur_match.group(1))
            continue
        next_match = re.fullmatch(
            r"next(?:\s+(?:boot|partition|slot|image))?\s*(?::\s*|\s+)(?:(?:partition|slot)\s*[-#]?)?(\S+)",
            stripped,
            re.I,
        )
        if next_match:
            next_candidates.append(next_match.group(1))
            continue
        slot_match = re.fullmatch(
            r"(?:slot|partition|image)(?:\s+([A-Za-z0-9._-]+)|[-#]?([0-9]+))(?:\s*(?::\s*|\s+)(.*))?",
            stripped,
            re.I,
        )
        if slot_match:
            slot_id = slot_match.group(1) or slot_match.group(2)
            rest_body = (slot_match.group(3) or "").strip()
            if not rest_body:
                active_partition = (slot_id, stripped, {})
            else:
                record_slot(slot_id, rest_body, stripped, is_table_row=False)
            continue
        table_match = re.fullmatch(r"([0-9]+)\s+(\S.*)", stripped)
        if table_match:
            record_slot(table_match.group(1), table_match.group(2), stripped, is_table_row=True)
            continue
        ambiguous_lines.append(stripped)

    flush_active_partition()

    def resolve_ref(raw_ref: str, label: str) -> Optional[str]:
        num_match = re.fullmatch(r"(?:(?:partition|slot)[- ]?)?([0-9]+)", raw_ref, re.I)
        if num_match:
            sid = num_match.group(1)
            if sid not in _STANDARD_IMAGE_SLOTS:
                unknown_partitions.append(sid)
                conflicts.append(f"unknown {label} partition {sid}")
                return None
            return sid
        if raw_ref.lower() in (_EMPTY_IMAGE_TOKENS | _AMBIGUOUS_IMAGE_VERSION_WORDS):
            conflicts.append(f"invalid {label} boot target {raw_ref}")
            return None
        matches = [sid for sid, ver in slots.items() if ver == raw_ref]
        if len(matches) == 1:
            return matches[0]
        conflicts.append(f"unresolved or ambiguous {label} boot image {raw_ref}")
        return None

    resolved_cur = [resolve_ref(item, "current") for item in current_candidates]
    if any(item is None for item in resolved_cur) or len(set(resolved_cur)) > 1:
        if len({item for item in resolved_cur if item is not None}) > 1:
            conflicts.append("conflicting current boot declarations")
        current: Optional[str] = None
    else:
        current = resolved_cur[0] if resolved_cur else None

    resolved_next = [resolve_ref(item, "next") for item in next_candidates]
    if any(item is None for item in resolved_next) or len(set(resolved_next)) > 1:
        if len({item for item in resolved_next if item is not None}) > 1:
            conflicts.append("conflicting next boot declarations")
        next_boot: Optional[str] = None
    else:
        next_boot = resolved_next[0] if resolved_next else None

    if current in _STANDARD_IMAGE_SLOTS and next_boot in _STANDARD_IMAGE_SLOTS and not conflicts:
        for sid in hierarchical_slots:
            if sid in slots and not slot_flags.get(sid):
                inferred: list[str] = []
                if sid == current:
                    inferred.append("current")
                if sid == next_boot:
                    inferred.append("next")
                if not inferred:
                    inferred.append("standby")
                slot_flags[sid] = tuple(inferred)

    if duplicate_slots:
        conflicts.append("duplicate system image slot declarations")
    if unknown_partitions:
        conflicts.append("unexpected system image partition outside 2-slot layout")
    if ambiguous_lines:
        conflicts.append("ambiguous system image output")

    return base_state(
        slots=slots,
        slot_flags=slot_flags,
        empty_slots=tuple(sorted(empty_slots)),
        current=current,
        next=next_boot,
        install_in_progress=install_in_progress,
        rollback_protected=rollback_protected,
        duplicate_slots=tuple(duplicate_slots),
        unknown_partitions=tuple(unknown_partitions),
        ambiguous_lines=tuple(ambiguous_lines),
        conflicts=tuple(conflicts),
    )


def decide_bios_auto_image_cleanup(image_state: dict) -> tuple[str, Optional[str], str]:
    """Safety gate for non-running system image uninstall during BIOS auto-update.

    Returns (decision, target_slot, reason) where decision is one of:
      - "SKIP": fewer than 2 slots occupied (including explicit empty Slot 2), no uninstall needed
      - "UNINSTALL": safe to uninstall non-current, non-next standby slot in standard 2-slot layout
      - "HOLD": ambiguous/conflicting/unknown-partition/unsafe state; pause device and preserve evidence
    """
    if not isinstance(image_state, dict):
        return ("HOLD", None, "system image state missing")
    if image_state.get("install_in_progress"):
        return ("HOLD", None, "system image install in progress")
    if image_state.get("rollback_protected"):
        return ("HOLD", None, "system image rollback protection active")
    if image_state.get("unknown_partitions"):
        return ("HOLD", None, "unexpected system image partition outside 2-slot layout")
    if image_state.get("duplicate_slots"):
        return ("HOLD", None, "duplicate system image slot declarations")
    if image_state.get("ambiguous_lines"):
        return ("HOLD", None, "ambiguous system image output")
    if image_state.get("conflicts"):
        return ("HOLD", None, str(image_state["conflicts"][0]))

    raw_slots = image_state.get("slots")
    if not isinstance(raw_slots, dict) or not raw_slots:
        return ("HOLD", None, "system image slots unavailable")
    empty_slots = set(image_state.get("empty_slots") or ())
    if (set(raw_slots) | empty_slots) - _STANDARD_IMAGE_SLOTS:
        return ("HOLD", None, "unexpected system image partition outside 2-slot layout")

    occupied: dict[str, str] = {}
    for sid, val in raw_slots.items():
        if val is None or (isinstance(val, str) and (not val.strip() or val.strip().lower() in _EMPTY_IMAGE_TOKENS)):
            empty_slots.add(sid)
        elif not _is_valid_installed_image_version(val):
            return ("HOLD", None, "ambiguous system image slot version")
        else:
            occupied[sid] = val.strip()

    if set(occupied) & empty_slots:
        return ("HOLD", None, "conflicting occupied and empty slot state")
    if not occupied:
        return ("HOLD", None, "system image slots unavailable")

    current = image_state.get("current")
    next_boot = image_state.get("next")
    if current not in _STANDARD_IMAGE_SLOTS or current not in occupied:
        return ("HOLD", None, "current boot partition unknown")
    if next_boot not in _STANDARD_IMAGE_SLOTS or next_boot not in occupied:
        return ("HOLD", None, "next boot partition unknown")
    if next_boot != current:
        return ("HOLD", None, "next boot partition differs from current")
    if len(occupied) < 2:
        return ("SKIP", None, "single system image installed; no cleanup required")
    if len(occupied) > 2:
        return ("HOLD", None, "unexpected number of system image partitions")
    other_slots = [slot for slot in occupied if slot != current and slot != next_boot]
    if len(other_slots) != 1:
        return ("HOLD", None, "unable to identify unique non-running partition")
    target_slot = other_slots[0]
    raw_slot_flags = image_state.get("slot_flags")
    target_flags = (
        tuple(str(flag).lower() for flag in raw_slot_flags.get(target_slot, ()))
        if isinstance(raw_slot_flags, dict)
        else ()
    )
    if (
        not any(flag in _OCCUPIED_STANDBY_SLOT_FLAGS for flag in target_flags)
        or any(
            flag in (_EMPTY_SLOT_FLAGS | {"current", "running", "active", "next", "next-boot"})
            for flag in target_flags
        )
    ):
        return ("HOLD", None, f"non-running partition {target_slot} lacks explicit standby status")
    return ("UNINSTALL", target_slot, f"safe to uninstall non-running partition {target_slot}")


def compare_commands(before: str, after: str) -> CommandsDifference:
    old, old_holds = _parse_commands(before)
    new, new_holds = _parse_commands(after)
    holds = list(old_holds + new_holds)
    allow_bios_auto_transition = _BIOS_AUTO_UPDATE_ENABLED_KEY in new
    missing_keys = [
        key for key in old
        if key not in new and not (allow_bios_auto_transition and key == _BIOS_AUTO_UPDATE_DISABLED_KEY)
    ]
    added_keys = [key for key in new if key not in old]
    missing = tuple(old[key][1] for key in missing_keys)
    added = tuple(new[key][1] for key in added_keys)
    added_scalars = {}
    for key in added_keys:
        scalar = _scalar_command_key(key)
        if scalar is not None:
            added_scalars.setdefault(scalar, []).append(key)
    changed = tuple((old[key][1], new[other][1]) for key in missing_keys
                    for other in added_scalars.get(_scalar_command_key(key), ()))
    for key in missing_keys:
        issue = _missing_command_replay_issue(key, old[key][1])
        if issue and issue not in holds:
            holds.append(issue)
    state = "HOLD" if holds or changed else "REPAIR_REQUIRED" if missing else "PASS"
    # Do not expose a partly understood patch as executable recovery input.
    return CommandsDifference(state, () if state == "HOLD" else missing, added, changed, tuple(holds))


@dataclass(frozen=True)
class CommandsRepairPlan:
    """Plan data only: no collection success, authentication or apply permit."""
    binding: tuple[str, ...]
    difference: CommandsDifference
    patch_text: str
    export_command: str = "nv config show -o commands"


def plan_commands_restore(before: str, after: str, *, device: InventoryDevice,
                          run_id: str, stage: str) -> CommandsRepairPlan:
    """Compare identically scoped commands exports and plan pure missing text.

    Uses the single conservative classifier above, not a second grammar. The
    caller must separately prove collection success/options, per-stage node
    identity, no foreign pending edits and post-patch health. A saved plan is
    not proof that an input scope is still open or that a device is authorized.
    Non-configuration text, unsafe missing values and known scalar conflicts
    HOLD the whole patch; additions remain.
    """
    if not isinstance(device, InventoryDevice):
        raise ValueError("typed expected inventory required")
    for label, value in (("run", run_id), ("stage", stage)):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", value):
            raise ValueError(f"safe {label} plan binding required")
    if not isinstance(device.hostname, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", device.hostname):
        raise ValueError("safe expected inventory hostname required")
    address = validate_service_endpoint(device.address, field="IB inventory IPv4").host
    raw_sn = getattr(device, "sn", "") or ""
    if not device.mac and not raw_sn:
        raise ValueError("expected inventory eth0_mac or sn required")
    mac = normalize_redundancy_mac(device.mac, label="IB inventory MAC") if device.mac else ""
    sn = normalize_sn(raw_sn, allow_empty=False) if raw_sn else ""
    id_token = mac if mac else f"SN:{sn}"
    difference = compare_commands(before, after)
    patch = "\n".join(difference.missing) + "\n" if difference.state == "REPAIR_REQUIRED" else ""
    return CommandsRepairPlan((run_id, device.hostname, address, id_token, stage), difference, patch)
