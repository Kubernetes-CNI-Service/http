#!/usr/bin/env python3
"""
合并脚本：根据脚本所在路径自动判断分支，生成 ETH 或 IB 交换机的 NVUE/NVOS YAML 配置。

ETH 分支（cumulus/template/）：
  读取 02-devices_config.csv + 01-global.yaml，经由 Jinja2 模板生成每台 eth 设备的 YAML，
  中间产物 91-devices.yaml，支持 EVPN/MLAG/bond 解析、patch_descriptions、air_configs。

IB 分支（nvos/template/）：
  读取 02-devices_config.csv + 01-global.yaml，直接构建 NVOS YAML（无 Jinja2），
  处理 type==ib 和 type==nvl 的行。

用法：
  python3 90-c2-generate_configs.py [-y] [--csv=PATH] [--verify] [--ref-dir=DIR]
                                  [--fail-on-diff] [HOSTNAME]

输出目录：
  ETH  → 99-output/<timestamp>/
  NVOS → 99-output-ib_nvl/<timestamp>-{ib,nvl}/
"""

# ── Imports (union of both scripts) ──────────────────────────────────────────
import argparse
import base64
import binascii
import copy
import csv
import difflib
import fnmatch
import glob
import gzip
import hashlib
import ipaddress
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import tempfile
import stat
import sys
import yaml
from datetime import datetime

try:
    from jinja2 import Environment, FileSystemLoader, StrictUndefined, TemplateNotFound
    _HAS_JINJA2 = True
except ImportError:
    _HAS_JINJA2 = False

# 兼容旧版未压缩 source_yaml_b64；新文件使用 gzip+Base64 并限制单元格长度。
csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

# ── Common constants ──────────────────────────────────────────────────────────

_AUTO_YES = False  # 由 -y 参数设置
# The downstream branch whitelists already keep these rows from rendering.
# This explicit set is a future-proofing/counting signal: if a later whitelist
# widens, these types must remain deliberately configuration-inert.
# server_ufm (a UFM appliance) has no configuration executor in this repo: the
# operator runs infiniband/bringup/ufm-setup-upgrade.  Its row fills only the
# first seven columns, so it is skipped before any config_method check
# (owner 2026-10-19..22).
_NO_EXECUTOR_CONFIG_TYPES = frozenset({"server_ufm", "server_bcm", "server_minerva"})
_EXCLUDED_CONFIG_TYPES = frozenset({"air", "eth_jump"}) | _NO_EXECUTOR_CONFIG_TYPES
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_MAC_SCALAR_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_EXPECTED_DEVICE_HEADER_PREFIX = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
)
AIR_EFFECTIVE_DEFAULT_ARTIFACT = "effective-default.runtime"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SYNC_HELPER = str(Path(__file__).resolve().parents[1] / "d-hostname2mac.py")
TOOLS_DIR = str(Path(SCRIPT_DIR).parents[3] / "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
ZTP_TOOLS_DIR = str(Path(SCRIPT_DIR).parents[2] / "tools")
if ZTP_TOOLS_DIR not in sys.path:
    sys.path.insert(0, ZTP_TOOLS_DIR)
# M4 needs the repository root and the package name (P3b :162); tools/ stays for the flat imports below.
REPOSITORY_ROOT = str(Path(SCRIPT_DIR).parents[3])
if REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, REPOSITORY_ROOT)
import tools.device_identity as device_identity
from tools.ntpb_eth_merge import management_document, merge_minimal_system


def _compress_hostnames(names):
    """Compress human-readable host lists via R-002 helper (lazy for isolated preflight copies)."""
    from tools.hostname_ranges import compress
    return compress(names)
from project_contract import (
    AIR_OUTBOUND_ENDPOINT,
    AIR_UNCONNECTED_ENDPOINT,
    DEVICE_V1_EVPN_COLUMNS,
    DEVICE_V2_EVPN_COLUMNS,
    DISAMBIGUATED_BASE_COLUMNS,
    detect_global_schema_version,
    normalize_redundancy_mac,
    normalize_v2_mlag_policy,
    normalize_v2_vrr_policy,
    parse_device_base_header,
    parse_device_csv_layout,
    require_device_csv_row_width,
    resolve_device_config_method,
    validate_cumulus_dns_domain,
    validate_device_config_method,
    v2_vrr_ipv4_plan,
)
from nvue_normalizer import expand_nvue_selector


def _parse_branch(argv):
    """Return an explicit/inferred network branch and argv without that option."""
    remaining = []
    explicit = None
    index = 0
    while index < len(argv):
        value = argv[index]
        if value.startswith("--branch="):
            if explicit is not None:
                raise SystemExit("[ERROR] --branch may be specified only once")
            explicit = value.split("=", 1)[1]
        elif value == "--branch":
            if explicit is not None:
                raise SystemExit("[ERROR] --branch may be specified only once")
            index += 1
            if index >= len(argv):
                raise SystemExit("[ERROR] --branch requires eth or ib")
            explicit = argv[index]
        else:
            remaining.append(value)
        index += 1
    if explicit is not None:
        if explicit not in {"eth", "ib"}:
            raise SystemExit(f"[ERROR] unsupported --branch={explicit!r}; use eth or ib")
        return explicit, remaining
    normalized = SCRIPT_DIR.replace(os.sep, "/").rstrip("/")
    if normalized.endswith("/config/cumulus/template"):
        return "eth", remaining
    if normalized.endswith("/config/nvos/template"):
        return "ib", remaining
    raise SystemExit(
        "[ERROR] cannot infer generator branch outside config/cumulus/template or "
        "config/nvos/template; pass --branch eth|ib"
    )


def generation_parser(branch):
    """Build the authoritative parser for one generator branch."""
    if branch not in {"eth", "ib"}:
        raise ValueError(f"unsupported generator branch: {branch!r}")
    description = (
        "从 CSV 生成 NVUE YAML（ETH 分支）。"
        if branch == "eth" else
        "从 CSV 生成 NVOS YAML（IB/NVLink 分支）。"
    )
    parser = argparse.ArgumentParser(
        prog="90-c2-generate_configs.py",
        description=description,
        epilog="完整、受支持的操作流程见仓库根目录 user-manual.html 与 docs/scripts/README.md。",
        allow_abbrev=False,
    )
    parser.set_defaults(verbose=False)
    orig_parse_known = parser.parse_known_args

    def _parse_known_rejecting_verbose(args=None, namespace=None):
        eff = sys.argv[1:] if args is None else list(args)
        head = eff[:eff.index("--")] if "--" in eff else eff
        if "-h" not in head and "--help" not in head:
            for tok in head:
                opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
                if opt in ("-v", "--verbose"):
                    parser.error(
                        f"冗余详细日志开关 -v/--verbose 已统一移除；默认输出标准清晰进度与汇总（收到 {opt}）"
                    )
        return orig_parse_known(eff, namespace)

    parser.parse_known_args = _parse_known_rejecting_verbose
    parser.add_argument(
        "-y", "--yes", action="store_true", dest="auto_yes",
        help="自动确认受支持的交互提示（非交互批处理模式）",
    )
    parser.add_argument(
        "--deployment-scope", choices=("all", "prod", "air"), default="all",
        help="生成范围；all=Production+AIR，prod=Production，air=AIR",
    )
    parser.add_argument(
        "--switch", choices=("eth", "ib", "nvl"), default=None,
        dest="switch_scope",
        help="只生成指定设备族；ETH 分支仅接受 eth，NVOS 分支接受 ib 或 nvl",
    )
    parser.add_argument(
        "--presentation-context", choices=("standalone", "load-parent"),
        default="standalone", help="仅操作说明上下文；不改变校验、发布或服务权限",
    )
    parser.add_argument(
        "--devices-file", "--csv", dest="csv_file",
        help="读取指定设备清单 CSV 文件路径，而非项目默认 02-devices_config.csv",
    )
    if branch == "eth":
        parser.add_argument("--verify", action="store_true", help="校验生成结果与参考配置的差异")
        parser.add_argument("--fail-on-diff", action="store_true", help="校验发现配置差异时返回失败")
        parser.add_argument(
            "--ref-dir", action="append", dest="ref_dirs",
            type=_reference_directory,
            help="参考配置目录；可重复指定多个目录",
        )
        parser.add_argument(
            "--skip-descriptions", action="store_true",
            help="显式跳过 LLDP 描述 patch 交互；不改变完整发布门禁",
        )
        parser.add_argument(
            "--require-descriptions", action="store_true",
            help="强制要求完成 LLDP 描述 patch（生成 *_with_desc），缺失或失败直接终止",
        )
    parser.add_argument("hostname", nargs="?")
    return parser


def _reference_directory(value):
    """Accept one existing real directory for reference comparisons."""
    if not value:
        raise argparse.ArgumentTypeError("--ref-dir must not be empty")
    try:
        metadata = os.lstat(value)
    except OSError as exc:
        raise argparse.ArgumentTypeError(
            f"--ref-dir is not readable: {value}: {exc}"
        ) from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise argparse.ArgumentTypeError(
            f"--ref-dir must be one real directory: {value}"
        )
    return value


def parse_generation_args(argv, *, branch):
    parser = generation_parser(branch)
    args = parser.parse_args(list(argv))
    selected = args.switch_scope
    if branch == "eth" and selected not in {None, "eth"}:
        parser.error("ETH generator only accepts --switch eth")
    if branch == "ib" and selected == "eth":
        parser.error("NVOS generator only accepts --switch ib or --switch nvl")
    if args.deployment_scope == "air" and selected not in {None, "eth"}:
        parser.error("AIR environment requires --switch eth")
    if branch == "eth":
        if args.require_descriptions and args.skip_descriptions:
            parser.error("--require-descriptions cannot be combined with --skip-descriptions")
        if args.require_descriptions and args.verify:
            parser.error("--require-descriptions cannot be combined with --verify")
        references = args.ref_dirs or []
        if len(references) > 1:
            parser.error("--ref-dir may be specified only once")
        args.ref_dir = references[0] if references else None
        del args.ref_dirs
    return args


def should_prompt_descriptions(args):
    """Keep prompting explicit and independently testable."""
    return not bool(args.verify) and (
        bool(getattr(args, "require_descriptions", False))
        or not bool(args.skip_descriptions)
    )


class _BoundedProgress:
    """Report completed checks at a bounded cadence, never per device."""

    def __init__(self, total, label):
        self.total = total
        self.label = label
        self.completed = 0
        self.interval = max(10, (total + 9) // 10)

    def advance(self):
        self.completed += 1
        if self.completed < self.total and self.completed % self.interval == 0:
            print(f"[PROGRESS] {self.label} 已检查 {self.completed}/{self.total} 台")


def _atomic_replace_directory(candidate_dir, dest_dir, stage_root):
    """Atomically publish candidate_dir onto dest_dir within the same parent filesystem."""
    previous = os.path.join(stage_root, "previous")
    had_previous = os.path.lexists(dest_dir)
    if had_previous:
        if os.path.islink(dest_dir) or not os.path.isdir(dest_dir):
            raise ValueError(f"目标输出路径不是实际目录，拒绝覆盖：{dest_dir}")
        os.replace(dest_dir, previous)
    try:
        os.replace(candidate_dir, dest_dir)
    except BaseException:
        if had_previous and os.path.lexists(previous) and not os.path.lexists(dest_dir):
            os.replace(previous, dest_dir)
        raise


_BRANCH, _SCRIPT_ARGS = _parse_branch(sys.argv[1:])
P2P_INPUT_DIR = os.path.join(SCRIPT_DIR, "P2P")
P2P_OUTPUT_DIR = os.path.join(P2P_INPUT_DIR, "output-p2p")

_CSV_FILE    = os.path.join(SCRIPT_DIR, "02-devices_config.csv")
_GLOBAL_FILE = os.path.join(SCRIPT_DIR, "01-global.yaml")
_TS          = datetime.now().strftime("%Y%m%d_%H%M%S")
OUTPUT_DIR     = os.path.join(SCRIPT_DIR, "99-output",     _TS)
OUTPUT_IB_NVL_ROOT = os.path.join(SCRIPT_DIR, "99-output-ib_nvl")
OUTPUT_IB_DIR  = os.path.join(OUTPUT_IB_NVL_ROOT, f"{_TS}-ib")
OUTPUT_NVL_DIR = os.path.join(OUTPUT_IB_NVL_ROOT, f"{_TS}-nvl")

# ETH-only constants
DEVICES_FILE  = os.path.join(SCRIPT_DIR, "91-devices.yaml")
TEMPLATES_DIR = os.path.join(SCRIPT_DIR, "03-templates-j2")


# ── Common helpers ────────────────────────────────────────────────────────────

def _timed_input(prompt, timeout=10, default=""):
    """Print prompt and wait up to timeout seconds for input.
    Returns default if no input arrives within the timeout.
    -y 模式下直接返回 default，不等待。
    """
    if _AUTO_YES:
        sys.stdout.write(prompt + f"{default}（-y 模式自动确认）\n")
        sys.stdout.flush()
        return default
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
    except (OSError, ValueError):
        print(f"\n（{timeout}s 内无输入，使用默认值：{default!r}）")
        return default
    if ready:
        try:
            line = sys.stdin.readline()
            return line.rstrip("\n") if line else default
        except EOFError:
            return default
    print(f"\n（{timeout}s 内无输入，使用默认值：{default!r}）")
    return default


def _deep_merge(base, override):
    """递归合并两个 dict，override 的值优先；非 dict 值直接覆盖。"""
    result = dict(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def _exclude_config_type(device_type):
    """Return True for CSV rows that must never produce device configs."""
    return (device_type or "").strip().casefold() in _EXCLUDED_CONFIG_TYPES


_YamlSafeLoaderBase = (
    yaml.CSafeLoader
    if getattr(yaml, "__with_libyaml__", False)
    else yaml.SafeLoader
)
_YamlSafeDumperBase = (
    yaml.CSafeDumper
    if getattr(yaml, "__with_libyaml__", False)
    else yaml.SafeDumper
)


class _MacStringSafeLoader(_YamlSafeLoaderBase):
    """Safe loader that keeps exact colon-form MAC addresses as strings."""


# PyYAML's YAML 1.1 integer resolver treats an all-numeric colon-form MAC as
# sexagesimal.  Copy the resolver table before adding a more specific rule so
# importing this generator never changes PyYAML behavior in other modules.
_MacStringSafeLoader.yaml_implicit_resolvers = copy.deepcopy(
    _YamlSafeLoaderBase.yaml_implicit_resolvers
)
for _first_mac_character in "0123456789abcdefABCDEF":
    _MacStringSafeLoader.yaml_implicit_resolvers.setdefault(
        _first_mac_character, [],
    ).insert(
        0,
        (yaml.resolver.BaseResolver.DEFAULT_SCALAR_TAG, _MAC_SCALAR_RE),
    )


class _UniqueKeyLoader(_MacStringSafeLoader):
    """Safe YAML loader that rejects duplicate keys instead of overwriting."""


class _LiteralYamlString(str):
    """String serialized as a YAML literal block without changing its value."""


class _GeneratedYamlDumper(_YamlSafeDumperBase):
    """Safe dumper for generated NVUE documents."""


def _represent_literal_yaml_string(dumper, value):
    return dumper.represent_scalar(
        "tag:yaml.org,2002:str", str(value), style="|",
    )


_GeneratedYamlDumper.add_representer(
    _LiteralYamlString, _represent_literal_yaml_string,
)


def _dump_generated_yaml(document, stream=None):
    """Serialize NVUE YAML with readable, lossless ifupdown2 snippets.

    PyYAML normally renders a one-line string with a trailing newline as a
    single-quoted scalar followed by an indented blank line.  NVUE snippets
    are line-oriented, so use a literal block only at the documented
    ``ifupdown2_eni`` node while preserving the exact scalar value.
    """
    rendered_document = copy.deepcopy(document)
    documents = (
        rendered_document if isinstance(rendered_document, list)
        else [rendered_document]
    )
    for item in documents:
        if not isinstance(item, dict):
            continue
        operation = item.get("set")
        if not isinstance(operation, dict):
            operation = item
        system = operation.get("system")
        if not isinstance(system, dict):
            continue
        config = system.get("config")
        if not isinstance(config, dict):
            continue
        snippet = config.get("snippet")
        if not isinstance(snippet, dict):
            continue
        ifupdown = snippet.get("ifupdown2_eni")
        if not isinstance(ifupdown, dict):
            continue
        for interface, value in list(ifupdown.items()):
            if isinstance(value, str):
                ifupdown[interface] = _LiteralYamlString(value)

    return yaml.dump(
        rendered_document,
        stream=stream,
        Dumper=_GeneratedYamlDumper,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=120,
    )


def _construct_unique_mapping(loader, node, deep=False):
    seen = {}
    for key_node, _value_node in node.value:
        # YAML merge keys have their own override rules.  Literal keys in the
        # source mapping are still checked before SafeLoader expands merges.
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=deep)
        try:
            first_mark = seen.get(key)
        except TypeError:
            first_mark = None
        if first_mark is not None:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}; first defined at line "
                f"{first_mark.line + 1}",
                key_node.start_mark,
            )
        try:
            seen[key] = key_node.start_mark
        except TypeError:
            # Let SafeLoader produce its standard error for unhashable keys.
            pass
    return _YamlSafeLoaderBase.construct_mapping(loader, node, deep=deep)


_MacStringSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)
_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _load_yaml_bounded_nesting(stream, *, Loader):
    """Translate pure-Python loader recursion into one controlled YAML error."""
    try:
        return yaml.load(stream, Loader=Loader)
    except RecursionError as exc:
        raise yaml.YAMLError("YAML 嵌套层级超过支持上限") from exc


def _load_generated_yaml(text):
    """Parse generated YAML safely and fail on any same-level duplicate key."""
    return _load_yaml_bounded_nesting(text, Loader=_UniqueKeyLoader)


def _validate_yaml_directory(directory):
    """Strictly validate every generated YAML file before publishing it."""
    errors = []
    for path in sorted(glob.glob(os.path.join(directory, "*.yaml"))):
        try:
            with open(path, encoding="utf-8") as stream:
                _load_generated_yaml(stream.read())
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            errors.append(f"{os.path.basename(path)}: {exc}")
    return errors


def _validate_cached_yaml_directory(directory, cached_documents):
    """Validate final staging bytes against documents parsed in this run.

    ``generate_all`` has already parsed and semantically checked each rendered
    document before writing it.  Re-parsing every file here doubles the hot
    YAML load cost, so retain the exact rendered text beside that parsed
    document and prove the staging directory still contains those bytes.
    """
    expected = set(cached_documents)
    actual = {
        os.path.basename(path)
        for path in glob.glob(os.path.join(directory, "*.yaml"))
    }
    errors = []
    if actual != expected:
        missing = sorted(expected - actual)
        unexpected = sorted(actual - expected)
        errors.append(
            f"输出集合不一致: missing={missing!r}, unexpected={unexpected!r}"
        )
    for name in sorted(expected & actual):
        rendered, document = cached_documents[name]
        if document is _DROP_NVUE_NODE:
            errors.append(f"{name}: 已缓存文档为空")
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, encoding="utf-8") as stream:
                written = stream.read()
        except (OSError, UnicodeError) as exc:
            errors.append(f"{name}: {exc}")
            continue
        if written != rendered:
            errors.append(f"{name}: 写入字节与已验证渲染结果不一致")
    return errors


def _validate_final_yaml_outputs(*directories):
    """Validate final (including patched) output directories or abort safely."""
    failures = []
    checked = 0
    for directory in directories:
        if not directory or not os.path.isdir(directory):
            continue
        checked += 1
        for detail in _validate_yaml_directory(directory):
            failures.append((directory, detail))
    if failures:
        for directory, detail in failures:
            print(
                f"[ERROR] 最终 YAML 严格校验失败 "
                f"({os.path.basename(directory)})：{detail}"
            )
        for directory in {item[0] for item in failures}:
            shutil.rmtree(directory, ignore_errors=True)
            print(f"[CLEAN] 已删除无效输出目录：{directory}")
        raise ValueError("最终 YAML 存在重复 key 或语法错误，拒绝保留和发布")
    if checked:
        print(f"[OK] 最终 YAML 严格校验通过：{checked} 个输出目录")


def _load_global_document():
    """Load and schema-check the authoritative project global document."""
    try:
        with open(_GLOBAL_FILE, "rb") as f:
            source = f.read()
    except FileNotFoundError:
        print(f"[ERROR] 找不到配置文件: {_GLOBAL_FILE}"); sys.exit(1)
    # LOAD passes the sha256 of the global it validated (TEST bcdbacc); a standalone run
    # has no such variable and is unchanged.
    expected = os.environ.get("HTTP_EXPECTED_GLOBAL_SHA256")
    if expected is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("invalid global source authority")
        if hashlib.sha256(source).hexdigest() != expected:
            raise ValueError("global input source drift from LOAD authority")
    try:
        data = _load_yaml_bounded_nesting(io.BytesIO(source), Loader=_MacStringSafeLoader)
    except yaml.YAMLError as e:
        print(f"[ERROR] {_GLOBAL_FILE} YAML 语法错误: {e}"); sys.exit(1)
    try:
        schema_version = detect_global_schema_version(data)
    except ValueError as exc:
        print(f"[ERROR] {_GLOBAL_FILE}: {exc}"); sys.exit(1)
    if "schema_version" not in data:
        print("[WARN] 01-global.yaml 缺少 schema_version；按旧版 schema 1 兼容读取")
    return data, schema_version


def load_global(section_key=None):
    """加载 01-global.yaml，支持合并格式（switches 列表），按 section_key 提取对应区段。

    section_key 默认根据分支自动判断（eth 分支 → "eth"，ib 分支 → "ib"）。
    IB 分支可显式传入 "ib" 或 "nvl" 以加载对应区段。
    """
    data, schema_version = _load_global_document()

    if isinstance(data, dict) and "switches" in data:
        if section_key is None:
            section_key = "eth" if _BRANCH == "eth" else "ib"
        section = next((s[section_key] for s in data["switches"]
                        if isinstance(s, dict) and section_key in s), None)
        if section is None:
            print(f"[ERROR] 合并格式 {_GLOBAL_FILE} 缺少 '{section_key}' 部分"); sys.exit(1)
        common = data.get("common", {}).get("switch", {})
        merged = _deep_merge(common, section) if common else copy.deepcopy(section)
    else:
        merged = copy.deepcopy(data)
    if not isinstance(merged, dict):
        print(f"[ERROR] {_GLOBAL_FILE} 对应平台配置必须是 mapping"); sys.exit(1)
    if section_key == "eth":
        try:
            validate_cumulus_dns_domain(merged)
        except ValueError as exc:
            print(f"[ERROR] {_GLOBAL_FILE}: {exc}")
            sys.exit(1)
    merged["_project_schema_version"] = schema_version
    return merged


def _default_sync_module():
    """Load the shared default normalization rules without mutating source."""
    helper_file = DEFAULT_SYNC_HELPER
    if not os.path.isfile(helper_file):
        raise ValueError(f"未找到默认配置同步模块：{helper_file}")
    spec = importlib.util.spec_from_file_location(
        "cumulus_default_sync_for_generate_configs", helper_file
    )
    if spec is None or spec.loader is None:
        raise ValueError(f"无法加载默认配置同步模块：{helper_file}")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def _render_cumulus_default_from_global(default_file, global_file):
    """Render one site default in memory while preserving the neutral source."""
    service_dir = os.path.dirname(os.path.abspath(default_file))
    helper = _default_sync_module()
    with open(global_file, encoding="utf-8") as stream:
        global_data = helper._strict_yaml_load(stream)
    with open(default_file, encoding="utf-8") as stream:
        default_data = helper._strict_yaml_load(stream)
    updated = helper._default_document_with_global(
        default_data, helper._global_system(global_data, "eth"),
    )
    rendered = yaml.dump(
        updated, allow_unicode=True, sort_keys=False,
        default_flow_style=False, width=120, Dumper=_YamlSafeDumperBase,
    )
    return os.path.basename(default_file), rendered


def _refresh_cumulus_defaults_from_global():
    """Validate and render site defaults without writing tracked baselines."""
    service_dir = os.path.dirname(SCRIPT_DIR)
    defaults = sorted(glob.glob(os.path.join(service_dir, "default*.yaml")))
    if not defaults:
        raise ValueError(f"未找到默认配置：{service_dir}/default*.yaml")
    return dict(
        _render_cumulus_default_from_global(path, _GLOBAL_FILE)
        for path in defaults
    )


# ══════════════════════════════════════════════════════════════════════════════
# ETH-only: csv parsing, EVPN, MLAG, template matching
# ══════════════════════════════════════════════════════════════════════════════

_SOURCE_YAML_COL         = "source_yaml_b64"
_SOURCE_SHA256_COL       = "source_yaml_sha256"
_SOURCE_FIELDS_SHA256_COL = "source_fields_sha256"
_SOURCE_YAML_GZIP_PREFIX = "gzip+base64:"

_SIMPLE_TEMPLATES = {"oobofoob-leaf", "oobofoob-spine", "tan-cp-1gleaf"}
_BOND_MARKERS     = {"bond", "mlagbond", "evpnbond"}
_EVPN_COLUMNS = DEVICE_V1_EVPN_COLUMNS
_EVPN_V2_COLUMNS = DEVICE_V2_EVPN_COLUMNS

_NO_BOND_MODE_SETS = frozenset({frozenset()})
_LOCAL_BOND_MODE_SETS = frozenset({
    frozenset(), frozenset({"localbond"}),
})
_EVPN_BOND_MODE_SETS = frozenset({
    frozenset(),
    frozenset({"localbond"}),
    frozenset({"evpn_multihoming"}),
    frozenset({"localbond", "evpn_multihoming"}),
})
_V2_TEMPLATE_BOND_MODE_COMBINATIONS = {
    "border": frozenset({
        frozenset(),
        frozenset({"localbond"}),
        frozenset({"evpn_multihoming"}),
        frozenset({"localbond", "evpn_multihoming"}),
        frozenset({"mlag"}),
        frozenset({"localbond", "mlag"}),
    }),
    "oob-core": _EVPN_BOND_MODE_SETS,
    "oob-leaf": _EVPN_BOND_MODE_SETS,
    "oob-su-leaf": _LOCAL_BOND_MODE_SETS,
    "oob-rack-tor": _LOCAL_BOND_MODE_SETS,
    "oobofoob-leaf": _LOCAL_BOND_MODE_SETS,
    "tan-cp-1gleaf": _LOCAL_BOND_MODE_SETS,
    "tan-cp-leaf": _EVPN_BOND_MODE_SETS,
    "tan-hps-leaf": _EVPN_BOND_MODE_SETS,
    "tan-leaf": _EVPN_BOND_MODE_SETS,
    "tan-su-leaf": _EVPN_BOND_MODE_SETS,
    "tan-spine": _NO_BOND_MODE_SETS,
    "oob-su-spine": _NO_BOND_MODE_SETS,
    "oobofoob-spine": frozenset({
        frozenset({"mlag"}),
        frozenset({"localbond", "mlag"}),
    }),
}

# This set is consumed by the MLAG pair derivation and is deliberately derived
# from the semantic mode-set policy above.  A role cannot become MLAG-capable in
# one validation layer while remaining unsupported in another.
_V2_MLAG_CAPABLE_TEMPLATES = frozenset(
    template
    for template, combinations in _V2_TEMPLATE_BOND_MODE_COMBINATIONS.items()
    if any("mlag" in combination for combination in combinations)
)


def _format_bond_mode_set(modes):
    normalized = sorted(str(mode) for mode in modes)
    return "{" + ",".join(normalized) + "}"


def _validate_template_bond_modes(
        template, bond_types, *, hostname, source_line):
    """Fail closed unless a schema-v2 role supports the complete mode set."""
    normalized_template = str(template or "").strip().casefold()
    allowed = _V2_TEMPLATE_BOND_MODE_COMBINATIONS.get(normalized_template)
    location = f"行{source_line} [{hostname}]"
    if allowed is None:
        raise ValueError(
            f"{location} template={normalized_template or '<empty>'} "
            "未登记 bond 语义；允许组合=未登记"
        )
    normalized_modes = frozenset({
        "mlag" if str(mode or "").strip().casefold() == "mlagbond"
        else str(mode or "").strip().casefold()
        for mode in bond_types
        if str(mode or "").strip()
    })
    if normalized_modes not in allowed:
        allowed_text = ",".join(
            sorted(_format_bond_mode_set(item) for item in allowed)
        )
        raise ValueError(
            f"{location} template={normalized_template} "
            f"mode组合={_format_bond_mode_set(normalized_modes)} 不受支持；"
            f"允许组合={allowed_text}"
        )


def _load_devices_template(csv_file):
    """加载低优先级模板默认值；devices_config.csv 中的显式值始终优先。"""
    csv_dir = os.path.dirname(os.path.abspath(csv_file))
    matches = sorted(
        path for path in glob.glob(os.path.join(csv_dir, "*devices_template*.csv"))
        if "deprecated" not in os.path.basename(path).casefold()
    )
    if not matches:
        print(f"[INFO] 未找到 *devices_template*.csv（查找目录: {csv_dir}），"
              f"将使用 CSV 中 template 列的值")
        return {}
    tmpl_file = matches[0]
    print("[WARN] devices_template 独立输入已废弃；请把 template 列合并到 "
          "02-devices_config.csv")
    print(f"[INFO] 加载设备模板映射: {tmpl_file}")
    mapping = {}
    with open(tmpl_file, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            hn = (row.get("hostname") or "").strip()
            tmpl = (row.get("template") or "").strip()
            if hn and tmpl:
                mapping[hn.lower()] = tmpl
    return mapping


def _select_device_template(csv_template, mapped_template):
    """Return the explicit per-device template, falling back to the defaults map."""
    if csv_template and not _csv_na(csv_template):
        return csv_template.strip()
    if mapped_template:
        return mapped_template.strip()
    return None


def _csv_na(val):
    return not val or val.strip().upper() == "NA"

def _csv_to_int(val):
    return int(val.strip())

def _csv_combine_ip(ip, prefix):
    ip = ip.strip(); prefix = prefix.strip()
    if _csv_na(ip) or ip.lower() == "dhcp-client" or _csv_na(prefix):
        return ip
    return f"{ip}/{prefix}"

def _csv_expand_prefixed(
        spec, prefix, context="", errors=None, *, allow_compact_bond=False):
    if _csv_na(spec):
        return []
    items = []
    for group in spec.strip().split("/"):
        group = group.strip()
        if not group:
            continue
        if (group == "peerlink.4094"
                or re.fullmatch(r'(?:bond\d+)+', group)
                or (allow_compact_bond
                    and re.fullmatch(r'bond\d+(?:b\d+)+', group))):
            items.append(group)
            continue
        m = re.match(rf"^{prefix}(\d+)(?:-(\d+))?(?:s(\d+)(?:-(\d+))?)?$", group)
        if m:
            p_start = int(m.group(1)); p_end = int(m.group(2)) if m.group(2) else p_start
            s_start = int(m.group(3)) if m.group(3) else None
            s_end   = int(m.group(4)) if m.group(4) else s_start
            for p in range(p_start, p_end + 1):
                if s_start is not None:
                    for s in range(s_start, s_end + 1):
                        items.append(f"{prefix}{p}s{s}")
                else:
                    items.append(f"{prefix}{p}")
        else:
            msg = (f"  {context}: 无法识别的端口表达式 {group!r} "
                   f"(期望格式: {prefix}N 或 {prefix}N-M 或 {prefix}NsP-Q)")
            if errors is not None:
                errors.append(msg)
            items.append(group)
    return items

def _normalize_redundancy_mac_m4(value, *, label="bond_mac"):
    """Accept M4 MAC spellings and enforce the non-zero unicast redundancy contract."""
    raw = str(value or "").strip()
    try:
        mac = device_identity.normalize_mac(raw)
    except ValueError as exc:
        raise ValueError(f"{label} 必须是合法 48-bit MAC") from exc
    if not mac:
        raise ValueError(f"{label} 必须是合法 48-bit MAC")
    return normalize_redundancy_mac(mac, label=label)


def _csv_normalize_redundancy_mac_field(val, *, label="vrr_mac"):
    """Normalize optional CSV vrr_mac/bond_mac via M4; keep invalid strings for error reporting."""
    raw = str(val or "").strip()
    if not raw or raw.casefold() in device_identity.MAC_NA_WORDS:
        return ""
    try:
        return _normalize_redundancy_mac_m4(raw, label=label)
    except ValueError:
        return raw


def _csv_valid_redundancy_mac(val):
    try:
        _normalize_redundancy_mac_m4(val)
        return True
    except ValueError:
        return False


def _csv_expand_ports(spec, context="", errors=None):
    return _csv_expand_prefixed(spec, "swp", context, errors)

def _csv_normalize_bond_type(value, *, schema_version=1):
    value = (value or "").strip().lower()
    if value in ("mlag", "mlagbond"):
        return "mlag"
    if value == "localbond" or (schema_version == 2 and value == "local"):
        return "localbond"
    if value == "evpn_multihoming" or (schema_version == 2 and value == "evpn"):
        return "evpn_multihoming"
    raise ValueError(
        f"无法识别的 bond_type {value!r}（支持 localbond、mlagbond、evpn_multihoming）"
    )


def _device_bond_types(device):
    """Return normalized bond redundancy modes declared for one device."""
    result = set()

    def add_type(value):
        normalized = str(value or "").strip().casefold()
        if normalized == "mlagbond":
            normalized = "mlag"
        if normalized:
            result.add(normalized)

    for group in device.get("bond_groups", []):
        if isinstance(group, dict):
            add_type(group.get("type"))
    for vrf in device.get("vrfs", []):
        if not isinstance(vrf, dict):
            continue
        for l2 in vrf.get("l2vlans", []):
            if not isinstance(l2, dict):
                continue
            for port in l2.get("vlan_ports", []):
                bonds = port.get("bonds") if isinstance(port, dict) else None
                if isinstance(bonds, dict):
                    add_type(bonds.get("type"))
    for bond in device.get("computed_bonds", []):
        if isinstance(bond, dict):
            add_type(bond.get("type"))
    return result


def _validate_device_bond_types(bond_types, context=""):
    """Reject mutually exclusive MLAG and EVPN-MH on the same switch."""
    if {"mlag", "evpn_multihoming"}.issubset(set(bond_types)):
        prefix = f"{context}: " if context else ""
        raise ValueError(
            prefix + "MLAG 与 EVPN multihoming 不能在同一设备同时启用"
        )


def _csv_parse_bond_groups(
        bond_ports, bond_types, macs, context="", errors=None, *,
        schema_version=1):
    """Parse aligned ``|``-separated bond profiles.

    A single bond_type/bond_mac remains backward compatible and applies to
    every bond_ports group.  Multiple values must align one-to-one. Local
    bonds can coexist with either redundancy mode, but MLAG and EVPN-MH are
    mutually exclusive on one switch.
    """
    if _csv_na(bond_ports):
        return []
    port_specs = [part.strip() for part in bond_ports.strip().split("|")]
    if any(not part for part in port_specs):
        raise ValueError("bond_ports 的 | 分组不能为空")
    type_specs = [part.strip() for part in str(bond_types or "").split("|")]
    mac_specs = [part.strip() for part in str(macs or "").split("|")]
    if len(type_specs) not in (1, len(port_specs)):
        raise ValueError(
            f"bond_type 有 {len(type_specs)} 个分组，bond_ports 有 {len(port_specs)} 个分组"
        )
    if len(mac_specs) not in (1, len(port_specs)):
        raise ValueError(
            f"bond_mac 有 {len(mac_specs)} 个分组，bond_ports 有 {len(port_specs)} 个分组"
        )
    normalized_types = [
        _csv_normalize_bond_type(
            type_specs[index] if len(type_specs) > 1 else type_specs[0],
            schema_version=schema_version,
        )
        for index in range(len(port_specs))
    ]

    if schema_version == 2:
        if len(mac_specs) == 1:
            shared_mac = mac_specs[0]
            if not _csv_na(shared_mac):
                redundancy_types = {
                    value for value in normalized_types
                    if value in {"mlag", "evpn_multihoming"}
                }
                if not redundancy_types:
                    raise ValueError(
                        "bond_mac 已填写，但设备没有 MLAG 或 EVPN multihoming bond"
                    )
                aligned_macs = [
                    shared_mac if btype in redundancy_types else ""
                    for btype in normalized_types
                ]
            else:
                aligned_macs = ["" for _ in normalized_types]
        else:
            aligned_macs = mac_specs
    else:
        aligned_macs = [
            mac_specs[index] if len(mac_specs) > 1 else mac_specs[0]
            for index in range(len(port_specs))
        ]

    groups = []
    seen_bonds = set()
    seen_members = set()
    for index, spec in enumerate(port_specs):
        btype = normalized_types[index]
        mac = aligned_macs[index]
        normalized_profile_mac = None
        bl = _csv_expand_prefixed(
            spec, "bond", context, errors,
            allow_compact_bond=(schema_version == 2 and btype == "localbond"),
        )
        if schema_version == 2:
            for name in bl:
                if len(name) > 15:
                    raise ValueError(f"bond interface 名称超过 15 字符：{name}")
                if name in seen_bonds:
                    raise ValueError(f"bond_ports 重复定义：{name}")
                if ((re.fullmatch(r'bond\d+(?:b\d+)+', name)
                     or re.fullmatch(r'(?:bond\d+){2,}', name))
                        and btype != "localbond"):
                    raise ValueError(
                        f"多成员 bond {name} 只允许 bond_type=local"
                    )
                if btype == "localbond":
                    if (re.fullmatch(r'bond\d+(?:b\d+)+', name)
                            or re.fullmatch(r'(?:bond\d+){2,}', name)):
                        member_numbers = re.findall(r'\d+', name)
                        members = [f"swp{number}" for number in member_numbers]
                    else:
                        members = [_bond_member(name)]
                else:
                    members = [_bond_member(name)]
                overlap = seen_members.intersection(members)
                if overlap:
                    raise ValueError(
                        "多个 bond 重复使用物理成员：" + ",".join(sorted(overlap))
                    )
                seen_bonds.add(name)
                seen_members.update(members)
            if btype in {"mlag", "evpn_multihoming"}:
                try:
                    normalized_mac = _normalize_redundancy_mac_m4(mac, label="bond_mac")
                except ValueError as exc:
                    label = "MLAG" if btype == "mlag" else "EVPN multihoming"
                    raise ValueError(
                        f"{label} bond 必须配置非零 unicast bond_mac"
                    ) from exc
                normalized_profile_mac = normalized_mac
            elif not _csv_na(mac):
                raise ValueError("local bond 的 bond_mac 必须为空或 NA")
        bi = {"type": btype, "bond_list": bl}
        # LACP bypass is the project-wide default for every bond type.  This
        # keeps a host-facing link usable while its peer has not formed LACP.
        bi["lacp-bypass"] = "enabled"
        if normalized_profile_mac is not None:
            bi["mac-address"] = normalized_profile_mac
        elif schema_version == 1 and not _csv_na(mac):
            bi["mac-address"] = _csv_normalize_redundancy_mac_field(mac, label="bond_mac")
        groups.append(bi)
    _validate_device_bond_types(
        {group["type"] for group in groups}, context=context,
    )
    if schema_version == 2:
        redundancy_macs = {
            str(group.get("mac-address") or "").strip().lower()
            for group in groups
            if group["type"] in {"mlag", "evpn_multihoming"}
        }
        if len(redundancy_macs) > 1:
            raise ValueError(
                "同一设备所有 MLAG 或 EVPN multihoming bond 必须使用相同 bond_mac"
            )
    return groups

def _csv_to_int_opt(val):
    return None if _csv_na(val) else int(val.strip())


def _csv_parse_numeric_selector(val, *, field, minimum, maximum):
    """Parse one number, ranges, or slash/comma-separated selectors."""
    if _csv_na(val):
        return None, "", []
    values = []
    for token in re.split(r'[/,]', val.strip()):
        token = token.strip()
        match = re.fullmatch(r'(\d+)(?:-(\d+))?', token)
        if not match:
            raise ValueError(
                f"{field} 格式无效：{val!r}（支持单值、范围及 / 或 , 分隔组合）"
            )
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start > end:
            raise ValueError(f"{field} 范围起点大于终点：{token!r}")
        if start < minimum or end > maximum:
            raise ValueError(f"{field} 超出有效范围 {minimum}-{maximum}：{token!r}")
        values.extend(range(start, end + 1))
    values = sorted(set(values))
    spec = _compress_vlan_ids(values)
    value = values[0] if len(values) == 1 else None
    return value, spec, values


def _csv_parse_vlan_selector(val):
    return _csv_parse_numeric_selector(
        val, field="evpn_l2vlan", minimum=1, maximum=4094,
    )


def _csv_parse_vlan_selector_with_native(val, field="vlan_id"):
    """Parse a v2 VLAN selector plus its optional single-VLAN native marker."""
    raw = str(val or "").strip()
    folded = raw.casefold()
    native = folded.endswith("/native")
    if native:
        selector = raw[:-len("/native")].strip()
        if not re.fullmatch(r"\d+", selector):
            raise ValueError(
                f"{field} 的 /native 只允许单个 VLAN，例如 100/native"
            )
    else:
        if "/native" in folded or folded == "native":
            raise ValueError(
                f"{field} 的 native 标记格式无效；请使用 VLAN_ID/native"
            )
        selector = raw
    value, spec, values = _csv_parse_numeric_selector(
        selector, field=field, minimum=1, maximum=4094,
    )
    if native and len(values) != 1:
        raise ValueError(f"{field} 的 /native 不能用于 VLAN 范围")
    return value, spec, values, native


def _csv_parse_vni_selector(val):
    return _csv_parse_numeric_selector(
        val, field="evpn_l2vni", minimum=1, maximum=16777215,
    )


def _csv_parse_evpn_group(cols, *, schema_version=1):
    if len(cols) < 6 or _csv_na(cols[0]):
        return None
    l2vni_idx = 4
    l2vlan_idx = 5
    svi_idx = 6
    netmask_idx = 7
    if schema_version == 2:
        vrr_idx = None
        vrr_mac_idx = None
        ports_idx = 8
    else:
        vrr_idx = 8
        vrr_mac_idx = 9
        ports_idx = 10
    svi_nm = cols[netmask_idx].strip() if len(cols) > netmask_idx else ""
    if schema_version == 2:
        vlan_id, vlan_spec, vlan_ids, native = (
            _csv_parse_vlan_selector_with_native(
                cols[l2vlan_idx], "evpn_l2vlan",
            )
        )
    else:
        vlan_id, vlan_spec, vlan_ids = _csv_parse_vlan_selector(cols[l2vlan_idx])
        native = False
    vni_id, vni_spec, vni_ids = _csv_parse_vni_selector(cols[l2vni_idx])
    relay_value = cols[3].strip() if len(cols) > 3 else ""
    relay_folded = relay_value.casefold()
    enabled_values = {"true", "yes", "1"}
    disabled_values = {"false", "no", "0"}
    if _csv_na(relay_value) or relay_folded in disabled_values:
        relay_enabled = False
        relay_server = ""
    elif relay_folded in enabled_values:
        # TRUE enables relay and selects the first server group for the VRF.
        relay_enabled = True
        relay_server = ""
    else:
        # A non-boolean value selects a named server group directly.
        relay_enabled = True
        relay_server = relay_value

    g = {
        "vrf":        cols[0],
        "l3vni":      _csv_to_int_opt(cols[1]),
        "l3vlan":     _csv_to_int_opt(cols[2]),
        "l2vni":      vni_id,
        "l2vni_spec": vni_spec,
        "l2vni_ids":  vni_ids,
        "l2vlan":     vlan_id,
        "l2vlan_spec": vlan_spec,
        "l2vlan_ids": vlan_ids,
        "dhcp_server": relay_server,
        "svi_ip":     (_csv_combine_ip(cols[svi_idx], svi_nm)
                       if len(cols) > svi_idx and not _csv_na(cols[svi_idx]) else ""),
        "vrr_ip":     (_csv_combine_ip(cols[vrr_idx], svi_nm)
                       if vrr_idx is not None and len(cols) > vrr_idx
                       and not _csv_na(cols[vrr_idx]) else ""),
        "vrr_mac":    (_csv_normalize_redundancy_mac_field(cols[vrr_mac_idx], label="vrr_mac")
                       if vrr_mac_idx is not None and len(cols) > vrr_mac_idx
                       and not _csv_na(cols[vrr_mac_idx]) else ""),
        "vlan_ports": cols[ports_idx].strip() if len(cols) > ports_idx else "",
        "native": native,
    }
    if schema_version == 2:
        if g["svi_ip"] and _csv_na(svi_nm):
            raise ValueError("svi_ip 出现时 netmask 不能为空")
        if not g["svi_ip"] and not _csv_na(svi_nm):
            raise ValueError("netmask 出现时 svi_ip 不能为空")
    if relay_enabled:
        g["dhcp_relay"] = True
    return g


def _csv_parse_v2_vlan_group(cols):
    """Parse one optional v2 ordinary VLAN quartet into the shared L2 model."""
    if len(cols) != 4:
        raise ValueError("普通 VLAN v2 字段组必须正好包含 4 列")
    if all(_csv_na(value) for value in cols):
        return None
    if _csv_na(cols[0]):
        raise ValueError("普通 VLAN 组只要填写任一字段，vlan_id 就不能为空")
    vlan_id, vlan_spec, vlan_ids, native = (
        _csv_parse_vlan_selector_with_native(cols[0], "vlan_id")
    )
    svi_raw = cols[1].strip()
    netmask = cols[2].strip()
    if not _csv_na(svi_raw) and _csv_na(netmask):
        raise ValueError("普通 VLAN 的 svi_ip 出现时 netmask 不能为空")
    if _csv_na(svi_raw) and not _csv_na(netmask):
        raise ValueError("普通 VLAN 的 netmask 出现时 svi_ip 不能为空")
    svi_ip = (
        _csv_combine_ip(svi_raw, netmask) if not _csv_na(svi_raw) else ""
    )
    if len(vlan_ids) > 1 and svi_ip:
        raise ValueError(
            f"vlan_id={vlan_spec} 是 VLAN 范围，不能同时配置单值 svi_ip"
        )
    return {
        "vrf": "default",
        "l3vni": None,
        "l3vlan": None,
        "l2vni": None,
        "l2vni_spec": "",
        "l2vni_ids": [],
        "l2vlan": vlan_id,
        "l2vlan_spec": vlan_spec,
        "l2vlan_ids": vlan_ids,
        "dhcp_server": "",
        "svi_ip": svi_ip,
        "vrr_ip": "",
        "vrr_mac": "",
        "vlan_ports": cols[3].strip(),
        "native": native,
        # A v2 ordinary block with no SVI address is an explicit bridge-only
        # membership.  Do not synthesize an empty ``vlan<ID>`` SVI merely
        # because the selector contains one VLAN.
        "bridge_only": not bool(svi_ip),
    }


def _csv_build_vrfs(groups, bond_groups=None, *, schema_version=1):
    seen = {}; order = []; bond_idx = 0
    claimed_v2_vlans = set()
    multi = bond_groups and len(bond_groups) > 1
    l3vni_by_vrf = {}
    l3vlan_by_vrf = {}
    for g in groups:
        if g.get("l3vni") is not None:
            l3vni_by_vrf.setdefault(g["vrf"], set()).add(g["l3vni"])
        if g.get("l3vlan") is not None:
            l3vlan_by_vrf.setdefault(g["vrf"], set()).add(g["l3vlan"])
    for field, values_by_vrf in (
            ("evpn_l3vni", l3vni_by_vrf),
            ("evpn_l3vlan", l3vlan_by_vrf)):
        for vrf_name, values in values_by_vrf.items():
            if len(values) > 1:
                raise ValueError(
                    f"evpn_vrf={vrf_name} 存在冲突的 {field}："
                    + ", ".join(map(str, sorted(values)))
                )
    inherited_l3vni = {name: next(iter(values)) for name, values in l3vni_by_vrf.items()}
    inherited_l3vlan = {name: next(iter(values)) for name, values in l3vlan_by_vrf.items()}
    for g in groups:
        vlan_ids = g.get("l2vlan_ids")
        if vlan_ids is None:
            vlan_ids = [g["l2vlan"]] if g.get("l2vlan") is not None else []
        vlan_spec = g.get("l2vlan_spec") or (
            _compress_vlan_ids(vlan_ids) if vlan_ids else ""
        )
        if schema_version == 2:
            overlap = sorted(claimed_v2_vlans.intersection(vlan_ids))
            if overlap:
                raise ValueError(
                    "schema 2 的重复字段组不能重复定义 VLAN："
                    + ",".join(str(value) for value in overlap)
                )
            claimed_v2_vlans.update(vlan_ids)
        vni_ids = g.get("l2vni_ids")
        if vni_ids is None:
            vni_ids = [g["l2vni"]] if g.get("l2vni") is not None else []
        vn = g["vrf"]
        if vn not in seen:
            entry = {
                "evpn_vrf": vn,
                "evpn_l3vni": g["l3vni"] or inherited_l3vni.get(vn),
                "evpn_l3vlan": g["l3vlan"] or inherited_l3vlan.get(vn),
                "l2vlans": [],
            }
            seen[vn] = entry; order.append(vn)
        else:
            if seen[vn].get("evpn_l3vni") is None:
                seen[vn]["evpn_l3vni"] = g["l3vni"] or inherited_l3vni.get(vn)
            if seen[vn].get("evpn_l3vlan") is None and g.get("l3vlan") is not None:
                seen[vn]["evpn_l3vlan"] = g["l3vlan"]
        # A row can describe an L3-only VRF (L3 VNI present, all L2 fields
        # empty).  Do not turn that row into vlanNone or consume a bond group.
        has_l2 = bool(vlan_ids) or any(g.get(field) not in (None, "", []) for field in (
            "l2vni", "svi_ip", "vrr_ip", "vrr_mac"
        )) or not _csv_na(g.get("vlan_ports", ""))
        if not has_l2:
            continue
        vp_raw = g.get("vlan_ports", "").strip()
        vp_spec = vp_raw.lower()
        is_exact_marker = vp_spec in _BOND_MARKERS or _csv_na(vp_spec)
        if schema_version == 2 and vp_spec in _BOND_MARKERS:
            raise ValueError(
                "schema 2 的 vlan_ports 不再支持 bond/mlagbond/evpnbond "
                "位置标记；请填写 bond_ports 中已定义的显式 bond interface"
            )
        if schema_version == 2 and _csv_na(vp_spec):
            # In v2, an empty vlan_ports means the VLAN/SVI has no physical
            # L2 attachment.  Never consume a bond profile by column order.
            ports = []
        elif bond_groups and is_exact_marker:
            if multi and bond_idx >= len(bond_groups):
                raise ValueError(
                    f"bond_ports 中有 {len(bond_groups)} 个分组，但 EVPN 组引用了第 {bond_idx + 1} 个"
                )
            bi = bond_groups[bond_idx] if multi else bond_groups[0]
            if multi:
                bond_idx += 1
            ports = [{"bonds": copy.deepcopy(bi)}]
        elif not _csv_na(vp_spec):
            bond_tokens = []
            direct_tokens = []
            for token in (part.strip() for part in vp_raw.split("/") if part.strip()):
                if token.casefold().startswith("bond"):
                    bond_tokens.append(token)
                else:
                    direct_tokens.append(token)
            expanded = []
            for token in bond_tokens:
                expanded.extend(_csv_expand_prefixed(token, "bond"))
            ports = []
            for token in direct_tokens:
                ports.extend(_csv_expand_ports(token))
            if expanded and not bond_groups:
                if schema_version == 2:
                    raise ValueError(
                        "vlan_ports 中的 bond 未在 bond_ports 定义："
                        + "/".join(expanded)
                    )
                # Preserve legacy parsing so the later schema validations can
                # report the more specific SVI/VNI error first. Project input
                # should normally define bond_ports/bond_type for these names.
                ports.extend(expanded)
                expanded = []
            if expanded and len(bond_groups) == 1 and schema_version == 1:
                # Backward compatibility: a single device-wide profile applies
                # to explicit EVPN bond ranges even when bond_ports is narrower.
                profile = bond_groups[0]
                ports.append({"bonds": {
                    "type":        profile["type"],
                    "bond_list":   expanded,
                    "lacp-bypass": profile.get("lacp-bypass", "enabled"),
                    "mac-address": profile.get("mac-address", ""),
                }})
            elif expanded:
                assigned = set()
                for profile in bond_groups:
                    selected = [name for name in expanded if name in profile["bond_list"]]
                    if not selected:
                        continue
                    assigned.update(selected)
                    ports.append({"bonds": {
                        "type":        profile["type"],
                        "bond_list":   selected,
                        "lacp-bypass": profile.get("lacp-bypass", "enabled"),
                        "mac-address": profile.get("mac-address", ""),
                    }})
                unmatched = [name for name in expanded if name not in assigned]
                if unmatched:
                    raise ValueError(
                        "EVPN vlan_ports 中的 bond 未在 bond_ports 分组定义："
                        + "/".join(unmatched)
                    )
        else:
            ports = []
        if vni_ids and not vlan_ids:
            raise ValueError("evpn_l2vni 已填写，但 evpn_l2vlan 为空")
        if vni_ids and len(vni_ids) != len(vlan_ids):
            raise ValueError(
                f"evpn_l2vlan={vlan_spec} 与 evpn_l2vni="
                f"{g.get('l2vni_spec') or _compress_vlan_ids(vni_ids)} 数量不一致："
                f"{len(vlan_ids)} != {len(vni_ids)}"
            )
        if len(vlan_ids) > 1 and any((
                bool(g["svi_ip"]), bool(g["vrr_ip"]), bool(g["vrr_mac"]))):
            raise ValueError(
                f"evpn_l2vlan={vlan_spec} 是 VLAN 范围，不能同时指定单值 "
                "svi_ip/vrr_ip/vrr_mac；请为需要三层 SVI 的 VLAN 单独建组"
            )
        if g["vrr_ip"] and not g["vrr_mac"]:
            raise ValueError(
                f"evpn_l2vlan={vlan_spec or g.get('l2vlan')} 的 "
                "vrr_ip 出现时必须同时指定 vrr_mac"
            )
        if g["vrr_mac"] and not (g["vrr_ip"] or g["svi_ip"]):
            raise ValueError(
                f"evpn_l2vlan={vlan_spec or g.get('l2vlan')} 的 "
                "vrr_mac 必须与 svi_ip 或 vrr_ip 一起使用"
            )
        if g["svi_ip"] and g["vrr_ip"]:
            svi_addr = str(g["svi_ip"]).split("/", 1)[0]
            vrr_addr = str(g["vrr_ip"]).split("/", 1)[0]
            if svi_addr == vrr_addr:
                raise ValueError(
                    f"evpn_l2vlan={vlan_spec or g.get('l2vlan')} 的 "
                    f"svi_ip 与 vrr_ip 不能相同：{svi_addr}"
                )
        # Only selector ranges need to be expanded into one item per VLAN.
        # A single VLAN/VNI pair must keep its SVI/VRR fields; treating any
        # non-empty pair list as a range used to erase those fields from every
        # normal EVPN SVI.
        needs_expand = (
            len(vlan_ids) > 1
            and (bool(vni_ids) or bool(g.get("dhcp_relay")))
        )
        if needs_expand:
            expanded_vnis = vni_ids if vni_ids else [None] * len(vlan_ids)
            l2_items = [{
                "vlan_id": vlan_id, "vlan_spec": str(vlan_id),
                "vlan_ids": [vlan_id], "vni": vni_id,
                "emit_svi": not g.get("bridge_only", False),
                "svi_ip": "", "vrr_ip": "", "vrr_mac": "",
                "native": False,
            } for vlan_id, vni_id in zip(vlan_ids, expanded_vnis)]
        else:
            l2_items = [{
                "vlan_id": g["l2vlan"], "vlan_spec": vlan_spec,
                "vlan_ids": vlan_ids, "vni": g["l2vni"],
                "emit_svi": (len(vlan_ids) <= 1
                             and not g.get("bridge_only", False)),
                "svi_ip": g["svi_ip"], "vrr_ip": g["vrr_ip"],
                "vrr_mac": g["vrr_mac"],
                "native": bool(g.get("native")),
            }]
        for l2 in l2_items:
            l2["dhcp_relay"] = bool(g.get("dhcp_relay"))
            l2["dhcp_server"] = g.get("dhcp_server", "")
            l2["vlan_ports"] = copy.deepcopy(ports)
            if g.get("_csv_source"):
                l2["_csv_source"] = copy.deepcopy(g["_csv_source"])
            seen[vn]["l2vlans"].append(l2)
    return [seen[v] for v in order]


def _csv_collect_evpn_groups(
        row, group_count, hostname, errors, base=25, width=11, *,
        schema_version=1, source_line=None, group_starts=None):
    """Parse all EVPN groups and append selector failures to CSV errors."""
    groups = []
    invalid = False
    last_vrf = None
    for group_idx in range(group_count):
        start = (
            group_starts[group_idx]
            if group_starts is not None and group_idx < len(group_starts)
            else base + group_idx * width
        )
        group_cols = list(row[start:start + width])
        # A later group can describe an L2-only VLAN/bond attachment and leave
        # evpn_vrf blank. Attach it to the preceding VRF internally; the VLAN
        # and port semantics do not depend on the user-visible VRF name.
        inherited_l2_only = (
            group_cols and _csv_na(group_cols[0])
            and any(not _csv_na(value) for value in group_cols[4:])
        )
        if inherited_l2_only:
            group_cols[0] = last_vrf or "default"
        try:
            group = _csv_parse_evpn_group(
                group_cols, schema_version=schema_version,
            )
        except ValueError as exc:
            errors.append(f"  {hostname}: EVPN 组 {group_idx + 1}: {exc}")
            invalid = True
            continue
        if group is not None:
            if source_line is not None:
                group["_csv_source"] = {
                    "line": source_line,
                    "group": f"EVPN 组 {group_idx + 1}",
                }
            if inherited_l2_only:
                group["bridge_only"] = True
            groups.append(group)
            last_vrf = group["vrf"]
            vlan_spec = group.get("l2vlan_spec") or group.get("l2vlan") or "NA"
            vlan_ids = group.get("l2vlan_ids") or []
            if len(vlan_ids) > 1 and any(group.get(field) for field in (
                    "svi_ip", "vrr_ip", "vrr_mac")):
                errors.append(
                    f"  {hostname}: EVPN 组 {group_idx + 1}: evpn_l2vlan={vlan_spec} "
                    "是 VLAN 范围，svi_ip/vrr_ip/vrr_mac 必须全部为空/NA"
                )
                invalid = True
            if group.get("vrr_ip") and not group.get("vrr_mac"):
                errors.append(
                    f"  {hostname}: EVPN 组 {group_idx + 1}: evpn_l2vlan={vlan_spec} "
                    "的 vrr_ip 出现时必须同时指定 vrr_mac"
                )
                invalid = True
            if (group.get("vrr_mac") and
                    not (group.get("vrr_ip") or group.get("svi_ip"))):
                errors.append(
                    f"  {hostname}: EVPN 组 {group_idx + 1}: evpn_l2vlan={vlan_spec} "
                    "的 vrr_mac 必须与 svi_ip 或 vrr_ip 一起使用"
                )
                invalid = True
            if group.get("svi_ip") and group.get("vrr_ip"):
                svi_addr = group["svi_ip"].split("/", 1)[0]
                vrr_addr = group["vrr_ip"].split("/", 1)[0]
                if svi_addr == vrr_addr:
                    errors.append(
                        f"  {hostname}: EVPN 组 {group_idx + 1}: evpn_l2vlan={vlan_spec} "
                        f"的 svi_ip 与 vrr_ip 不能相同：{svi_addr}"
                    )
                    invalid = True
    return None if invalid else groups


def _csv_build_vrfs_checked(
        groups, bond_groups, hostname, errors, *, schema_version=1):
    """Build VRFs and append cross-field range failures to CSV errors."""
    try:
        return _csv_build_vrfs(
            groups, bond_groups or None, schema_version=schema_version,
        )
    except ValueError as exc:
        errors.append(f"  {hostname}: EVPN 配置: {exc}")
        return None


def _detect_evpn_schema(header, start, end):
    """Return (width, group_count) for the single supported EVPN schema."""
    columns = tuple(item.strip().lower() for item in header[start:end])
    width = len(_EVPN_COLUMNS)
    if (columns and len(columns) % width == 0
            and all(columns[offset:offset + width] == _EVPN_COLUMNS
                    for offset in range(0, len(columns), width))):
        return width, len(columns) // width
    raise ValueError(
        "固定列后必须重复使用 EVPN 字段组：" +
        ",".join(_EVPN_COLUMNS)
    )


def _normalize_v2_vrr_policy(global_data):
    """Validate schema-v2 derived VRR policy from the merged ETH globals."""
    return normalize_v2_vrr_policy(global_data)


def _v2_vrr_mac(policy, vlan_id):
    """Encode a four-digit decimal VLAN ID in the MAC's low 16 bits.

    The decimal digits are used as hexadecimal nibbles for readability:
    VLAN 110 becomes suffix ``01:10`` and VLAN 4094 becomes ``40:94``.
    """
    try:
        vlan = int(vlan_id)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"VLAN ID 不是整数：{vlan_id!r}") from exc
    if not 1 <= vlan <= 4094:
        raise ValueError(f"VLAN ID 超出 1-4094：{vlan}")
    vlan_suffix = int(f"{vlan:04d}", 16)
    value = int(policy["base_value"]) + vlan_suffix
    if value > 0xFFFFFFFFFFFF:
        raise ValueError("VRR base_mac + VLAN 编码溢出 48 bit")
    raw = f"{value:012x}"
    return ":".join(raw[index:index + 2] for index in range(0, 12, 2))


def _cumulus_uses_native_svi_link_mac(version):
    """Return whether the target release supports an SVI link MAC in NVUE.

    Cumulus Linux 5.18 introduced EVPN-MH operation without a unique SVI IP.
    For that shared-gateway scenario, use the native
    ``interface.<svi>.link.mac-address`` representation.  Older or
    unrecognised versions deliberately retain the compatible ifupdown2
    snippet representation.
    """
    match = re.match(r"^\s*(\d+)\.(\d+)(?:[.\-+_]|$)", str(version or ""))
    if not match:
        return False
    return (int(match.group(1)), int(match.group(2))) >= (5, 18)


def _apply_v2_vrr_policy(devices, policy):
    """Infer and populate the two supported SVI/VRR scenarios project-wide.

    Only single-VLAN entries with an SVI participate.  Pure L2 membership does
    not influence inference.  Claims are scoped by VRF plus VLAN.  Two or more
    unique physical SVIs use the derived gateway as VRR; shared gateway SVIs
    use one common link MAC.  The renderer chooses the version-specific MAC
    representation.  A lone non-gateway SVI remains standalone.
    """
    claims = {}
    seen_device_vlan = set()
    for hostname, device in devices.items():
        if device.get("source_yaml_b64"):
            raise ValueError(
                f"{hostname}: schema 2 不支持 source_yaml 无损回环行；"
                "请删除 source_yaml_* 元数据后使用规范化 v2 字段"
            )
        for vrf in device.get("vrfs", []):
            vrf_name = str(vrf.get("evpn_vrf") or "default")
            for l2 in vrf.get("l2vlans", []):
                raw_svi = str(l2.get("svi_ip") or "").strip()
                vlan_id = l2.get("vlan_id")
                if not raw_svi:
                    continue
                if vlan_id is None:
                    raise ValueError(
                        f"{hostname}: VLAN 范围不能携带 svi_ip"
                    )
                identity = (hostname, int(vlan_id))
                if identity in seen_device_vlan:
                    raise ValueError(
                        f"{hostname}: vlan{vlan_id} 被多个字段组重复定义 SVI"
                    )
                seen_device_vlan.add(identity)
                try:
                    interface = ipaddress.ip_interface(raw_svi)
                except ValueError as exc:
                    raise ValueError(
                        f"{hostname}: vlan{vlan_id} svi_ip 无效：{raw_svi!r}"
                    ) from exc
                if interface.version != 4:
                    raise ValueError(
                        f"{hostname}: vlan{vlan_id} v2 VRR 只支持 IPv4 SVI"
                    )
                network = interface.network
                if network.prefixlen >= 31:
                    raise ValueError(
                        f"{hostname}: vlan{vlan_id} 网段 {network} 没有可用的"
                        " subnet_minimum/subnet_maximum gateway"
                    )
                if interface.ip in {network.network_address, network.broadcast_address}:
                    raise ValueError(
                        f"{hostname}: vlan{vlan_id} svi_ip={interface.ip} 不是可用主机地址"
                    )
                claims.setdefault((vrf_name, int(vlan_id)), []).append({
                    "hostname": hostname,
                    "l2": l2,
                    "interface": interface,
                    "network": network,
                })

    plans = []
    errors = []

    def claim_label(item, current_vlan_id):
        source = item["l2"].get("_csv_source") or {}
        location = (
            f"行{source['line']} [{item['hostname']}] "
            f"{source.get('group') or f'vlan{current_vlan_id}'}"
            if source.get("line") is not None
            else f"[{item['hostname']}] vlan{current_vlan_id}"
        )
        return f"{location} svi_ip={item['interface'].with_prefixlen}"

    for (vrf_name, vlan_id), vlan_claims in sorted(claims.items()):
        networks = {str(item["network"]) for item in vlan_claims}
        if len(networks) != 1:
            details = "; ".join(
                claim_label(item, vlan_id) for item in vlan_claims
            )
            errors.append(
                f"evpn_vrf={vrf_name} vlan{vlan_id} 的 SVI 网段不一致："
                f"{', '.join(sorted(networks))}\n"
                f"    当前输入：{details}"
            )
            continue
        network = vlan_claims[0]["network"]
        gateway = (
            network.network_address + 1
            if policy["gateway_ip"] == "subnet_minimum"
            else network.broadcast_address - 1
        )
        addresses = [item["interface"].ip for item in vlan_claims]
        unique = set(addresses)
        if len(addresses) == 1 and gateway not in unique:
            scenario = "standalone"
        elif len(unique) == len(addresses) and gateway not in unique:
            scenario = "vrr"
        elif len(unique) == 1 and next(iter(unique)) == gateway:
            scenario = "snippet"
        else:
            gateway_claims = [
                item for item in vlan_claims if item["interface"].ip == gateway
            ]
            outliers = [
                item for item in vlan_claims if item["interface"].ip != gateway
            ]
            lines = [
                f"evpn_vrf={vrf_name} vlan{vlan_id} 的 SVI 地址模式冲突"
                f"（网段 {network}）",
                f"    共享网关模式要求所有设备使用 "
                f"{gateway}/{network.prefixlen}",
                "    独立 SVI 模式要求每台设备地址互不重复，且都不能使用"
                f"共享网关 {gateway}",
                "    当前输入：" + "; ".join(
                    claim_label(item, vlan_id) for item in vlan_claims
                ),
            ]
            if gateway_claims and outliers:
                lines.append(
                    "    不符合共享网关模式："
                    + "; ".join(
                        claim_label(item, vlan_id) for item in outliers
                    )
                )
                lines.append(
                    "    已使用共享网关："
                    + "; ".join(
                        claim_label(item, vlan_id) for item in gateway_claims
                    )
                )
            errors.append("\n".join(lines))
            continue
        mac = (
            "" if scenario == "standalone"
            else _v2_vrr_mac(policy, vlan_id)
        )
        plans.append(
            (vlan_claims, network, gateway, scenario, mac)
        )

    if errors:
        raise ValueError("\n".join(errors))

    # Apply derived fields only after every VRF/VLAN claim has passed.  This
    # prevents a later invalid group from leaving earlier groups half-mutated.
    for vlan_claims, network, gateway, scenario, mac in plans:
        for item in vlan_claims:
            l2 = item["l2"]
            l2["vrr_mac"] = mac
            l2["vrr_gateway_ip"] = (
                "" if scenario == "standalone"
                else f"{gateway}/{network.prefixlen}"
            )
            l2["vrr_gateway_mode"] = (
                "" if scenario == "standalone"
                else policy["gateway_ip"]
            )
            l2["vrr_ip"] = (
                f"{gateway}/{network.prefixlen}" if scenario == "vrr" else ""
            )
            l2["vrr_mode"] = scenario


def _assign_v2_border_default_routes(devices):
    """Apply the strict /29 opposite-triplet route plan to Border VRFs only."""
    for hostname, device in devices.items():
        if str(device.get("template") or "").strip().casefold() != "border":
            continue
        for vrf in device.get("vrfs", []):
            vrf.pop("default_route_next_hop", None)
            candidates = []
            for l2 in vrf.get("l2vlans", []):
                l2.pop("peer_gateway_ip", None)
                svi_raw = str(l2.get("svi_ip") or "").strip()
                if not svi_raw:
                    continue
                try:
                    svi_interface = ipaddress.ip_interface(svi_raw)
                except ValueError as exc:
                    vrf_name = str(vrf.get("evpn_vrf") or "default")
                    raise ValueError(
                        f"{hostname}: VRF {vrf_name} 的 Border SVI 地址无效"
                    ) from exc
                if (svi_interface.version == 4
                        and svi_interface.network.prefixlen == 29):
                    candidates.append(l2)
            if not candidates:
                continue
            vrf_name = str(vrf.get("evpn_vrf") or "default")
            if len(candidates) != 1:
                vlans = ", ".join(
                    f"vlan{item.get('vlan_id')}" for item in candidates
                )
                raise ValueError(
                    f"{hostname}: VRF {vrf_name} 有多个 /29 可用于默认路由的"
                    f" SVI（{vlans}）；Border v2 必须唯一"
                )
            l2 = candidates[0]
            gateway_raw = str(l2.get("vrr_gateway_ip") or "").strip()
            gateway_mode = str(l2.get("vrr_gateway_mode") or "").strip()
            if not gateway_raw or not gateway_mode:
                raise ValueError(
                    f"{hostname}: VRF {vrf_name} 缺少 v2 VRR gateway 推导结果"
                )
            try:
                gateway_interface = ipaddress.ip_interface(gateway_raw)
                svi_interface = ipaddress.ip_interface(str(l2["svi_ip"]))
            except ValueError as exc:
                raise ValueError(
                    f"{hostname}: VRF {vrf_name} 的 Border SVI/VRR 地址无效"
                ) from exc
            plan = v2_vrr_ipv4_plan(
                gateway_interface.network, gateway_mode,
            )
            if str(gateway_interface.ip) != plan["gateway_ip"]:
                raise ValueError(
                    f"{hostname}: VRF {vrf_name} 的 gateway "
                    f"{gateway_interface.ip} 与 {gateway_mode} 推导值 "
                    f"{plan['gateway_ip']} 不一致"
                )
            if l2.get("vrr_mode") == "vrr":
                allowed = plan["device_ips"]
                if str(svi_interface.ip) not in allowed:
                    raise ValueError(
                        f"{hostname}: VRF {vrf_name} 使用 {gateway_mode} 时，"
                        f"Border SVI 必须使用 {allowed[0]} 或 {allowed[1]}，"
                        f"实际为 {svi_interface.ip}"
                    )
            elif l2.get("vrr_mode") == "snippet":
                if str(svi_interface.ip) != plan["gateway_ip"]:
                    raise ValueError(
                        f"{hostname}: VRF {vrf_name} 的共享 SVI 必须等于 "
                        f"gateway {plan['gateway_ip']}"
                    )
            else:
                raise ValueError(
                    f"{hostname}: VRF {vrf_name} 缺少可识别的 v2 VRR 场景"
                )
            l2["peer_gateway_ip"] = plan["peer_gateway_ip"]
            vrf["default_route_next_hop"] = plan["peer_gateway_ip"]


def _normalize_dhcp_server_groups(global_data):
    """Validate global DHCP relay server groups while preserving list order."""
    services = global_data.get("services") or {}
    raw = services.get("dhcp_relay")
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("services.dhcp_relay 必须是按 VRF 命名的 mapping")
    result = {}
    for vrf_name, vrf_config in raw.items():
        if not isinstance(vrf_config, dict):
            raise ValueError(f"services.dhcp_relay.{vrf_name} 必须是 mapping")
        configured = vrf_config.get("server_group")
        if not isinstance(configured, list) or not configured:
            raise ValueError(
                f"services.dhcp_relay.{vrf_name}.server_group 必须是非空列表"
            )
        groups = {}
        for index, item in enumerate(configured, 1):
            if not isinstance(item, dict):
                raise ValueError(
                    f"services.dhcp_relay.{vrf_name}.server_group[{index}] 必须是 mapping"
                )
            name = str(item.get("group") or "").strip()
            servers = item.get("servers")
            if not name:
                raise ValueError(
                    f"services.dhcp_relay.{vrf_name}.server_group[{index}] 缺少 group"
                )
            if name in groups:
                raise ValueError(
                    f"services.dhcp_relay.{vrf_name} 重复 server group：{name}"
                )
            if not isinstance(servers, list) or not servers:
                raise ValueError(
                    f"services.dhcp_relay.{vrf_name}.{name}.servers 必须是非空列表"
                )
            normalized_servers = []
            for server in servers:
                text = str(server).strip()
                try:
                    ipaddress.ip_address(text)
                except ValueError as exc:
                    raise ValueError(
                        f"services.dhcp_relay.{vrf_name}.{name} 包含无效地址：{text!r}"
                    ) from exc
                if text not in normalized_servers:
                    normalized_servers.append(text)
            upstream = str(item.get("upstream_interface") or "").strip()
            if upstream and not re.fullmatch(r"vlan\d+(?:_l3)?", upstream):
                raise ValueError(
                    f"services.dhcp_relay.{vrf_name}.{name}.upstream_interface "
                    f"格式无效：{upstream!r}"
                )
            groups[name] = {
                "servers": normalized_servers,
                "upstream_interface": upstream,
            }
        result[str(vrf_name)] = groups
    return result


def _csv_vrl_enabled(value):
    """Parse the optional per-device VRL flag without silently accepting typos."""
    normalized = (value or "").strip().casefold()
    if normalized in ("", "na", "n/a", "false", "0", "no", "n"):
        return False
    if normalized in ("true", "1", "yes", "y"):
        return True
    raise ValueError("vrl 只允许 true/false/na/空")


def _normalize_vrl_config(global_data):
    """Validate global VRF route-leaking input and build template-ready data.

    Each entry defines exactly one VRF pair.  Each side owns one named prefix
    list; that list may contain one subnet (the documented form) or a subnet
    list.  Routes originating in one VRF are imported by the other VRF through
    the originating side's route-map.
    """
    raw_blocks = global_data.get("vrl")
    if raw_blocks in (None, []):
        return {"prefix_lists": [], "route_maps": [], "imports": [], "vrfs": []}
    if not isinstance(raw_blocks, list):
        raise ValueError("vrl 必须是列表")

    prefix_lists = {}
    route_maps = {}
    imports = {}
    target_imports = {}
    all_vrfs = set()
    control_keys = {"min-prefix-len", "max-prefix-len"}

    for block_index, block in enumerate(raw_blocks, 1):
        context = f"vrl[{block_index}]"
        if not isinstance(block, dict):
            raise ValueError(f"{context} 必须是 mapping")
        raw_pair = block.get("leaking_vrfs")
        if isinstance(raw_pair, dict):
            pair = [str(name).strip() for name in raw_pair]
        elif isinstance(raw_pair, (list, tuple)):
            pair = [str(name).strip() for name in raw_pair]
        elif isinstance(raw_pair, str):
            pair = [name.strip() for name in raw_pair.split(",") if name.strip()]
        else:
            raise ValueError(f"{context}.leaking_vrfs 必须是两个 VRF 的列表或 mapping")
        if len(pair) != 2 or len(set(pair)) != 2 or not all(pair):
            raise ValueError(f"{context}.leaking_vrfs 必须且只能包含两个不同的 VRF")

        side_route_maps = {}
        for vrf_name in pair:
            configured = block.get(vrf_name)
            if not isinstance(configured, list) or len(configured) != 1:
                raise ValueError(
                    f"{context}.{vrf_name} 必须是只含一个命名前缀列表的列表"
                )
            item = configured[0]
            if not isinstance(item, dict):
                raise ValueError(f"{context}.{vrf_name}[0] 必须是 mapping")
            names = [name for name in item if name not in control_keys]
            if len(names) != 1:
                raise ValueError(
                    f"{context}.{vrf_name}[0] 必须且只能定义一个 prefix-list 名称"
                )
            list_name = str(names[0]).strip()
            if not list_name or not re.fullmatch(r"[A-Za-z0-9_.:-]+", list_name):
                raise ValueError(f"{context}.{vrf_name} 的 prefix-list 名称无效：{list_name!r}")
            raw_subnets = item[names[0]]
            subnets = raw_subnets if isinstance(raw_subnets, list) else [raw_subnets]
            if not subnets:
                raise ValueError(f"{context}.{vrf_name}.{list_name} 不能为空")

            min_len = item.get("min-prefix-len")
            max_len = item.get("max-prefix-len")
            for label, value in (("min-prefix-len", min_len), ("max-prefix-len", max_len)):
                if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
                    raise ValueError(f"{context}.{vrf_name}.{label} 必须是整数")

            rules = []
            for subnet in subnets:
                try:
                    network = ipaddress.ip_network(str(subnet).strip(), strict=True)
                except ValueError as exc:
                    raise ValueError(
                        f"{context}.{vrf_name}.{list_name} 子网无效：{subnet!r} ({exc})"
                    ) from exc
                if network.version != 4:
                    raise ValueError(f"{context}.{vrf_name}.{list_name} 当前只支持 IPv4")
                minimum = network.prefixlen if min_len is None else min_len
                maximum = network.prefixlen if max_len is None else max_len
                if not network.prefixlen <= minimum <= maximum <= 32:
                    raise ValueError(
                        f"{context}.{vrf_name}.{list_name} 要求 subnet prefix <= "
                        "min-prefix-len <= max-prefix-len <= 32"
                    )
                rules.append({
                    "subnet": str(network),
                    "min_prefix_len": min_len,
                    "max_prefix_len": max_len,
                })

            definition = {"name": list_name, "rules": rules}
            previous = prefix_lists.get(list_name)
            if previous is not None and previous != definition:
                raise ValueError(f"prefix-list {list_name!r} 被重复定义且内容不一致")
            prefix_lists[list_name] = definition
            route_maps[list_name] = {"name": list_name, "prefix_list": list_name}
            side_route_maps[vrf_name] = list_name
            all_vrfs.add(vrf_name)

        for target_vrf, source_vrf in ((pair[0], pair[1]), (pair[1], pair[0])):
            key = (target_vrf, source_vrf)
            definition = {
                "vrf": target_vrf,
                "from_vrf": source_vrf,
                "route_map": side_route_maps[source_vrf],
            }
            previous = imports.get(key)
            if previous is not None and previous != definition:
                raise ValueError(
                    f"{target_vrf} 从 {source_vrf} 的 route-import 被重复定义且不一致"
                )
            previous_target = target_imports.get(target_vrf)
            if previous_target is not None and previous_target != definition:
                raise ValueError(
                    f"VRF {target_vrf!r} 出现在多个 leaking pair 中；"
                    "NVUE 每个 VRF 只能绑定一个 from-vrf route-map"
                )
            imports[key] = definition
            target_imports[target_vrf] = definition

    grouped_imports = {}
    for route_import in imports.values():
        grouped_imports.setdefault(route_import["vrf"], []).append(route_import)
    return {
        "prefix_lists": list(prefix_lists.values()),
        "route_maps": list(route_maps.values()),
        "imports": [
            {"vrf": vrf_name, "sources": sources}
            for vrf_name, sources in grouped_imports.items()
        ],
        "vrfs": sorted(all_vrfs),
    }


def _resolve_device_dhcp_relays(
        dev, server_catalog, *, native_svi_link_mac=False):
    """Build one render-ready DHCP relay entry per VRF."""
    resolved = []
    for vrf in dev.get("vrfs", []):
        relay_l2 = [
            l2 for l2 in vrf.get("l2vlans", []) if l2.get("dhcp_relay")
        ]
        if not relay_l2:
            continue
        vrf_name = vrf["evpn_vrf"]
        available = server_catalog.get(vrf_name)
        if not available:
            raise ValueError(
                f"evpn_vrf={vrf_name} 启用了 dhcp_relay，但 global 没有对应 server_group"
            )
        default_group = next(iter(available))
        downstream = {}
        used_groups = []
        relay_modes = set()
        ifupdown_snippets = {}
        svi_link_macs = {}
        for l2 in relay_l2:
            vlan_id = l2.get("vlan_id")
            if vlan_id is None:
                raise ValueError(
                    f"evpn_vrf={vrf_name} 的 dhcp_relay 缺少可生成接口的 evpn_l2vlan"
                )
            group_name = l2.get("dhcp_server") or default_group
            if group_name not in available:
                raise ValueError(
                    f"evpn_vrf={vrf_name} vlan{vlan_id} 引用了未知 dhcp_server="
                    f"{group_name!r}（可用：{', '.join(available)}）"
                )
            interface = f"vlan{vlan_id}"
            previous = downstream.get(interface)
            if previous and previous != group_name:
                raise ValueError(
                    f"evpn_vrf={vrf_name} {interface} 同时引用 {previous} 和 {group_name}"
                )
            downstream[interface] = group_name
            if group_name not in used_groups:
                used_groups.append(group_name)

            has_svi = bool(l2.get("svi_ip"))
            has_vrr = bool(l2.get("vrr_ip"))
            has_mac = bool(l2.get("vrr_mac"))
            combination = (has_svi, has_vrr, has_mac)
            if combination == (True, True, True):
                relay_modes.add("giaddress")
            elif combination == (True, False, True):
                relay_modes.add("gateway")
                if native_svi_link_mac:
                    svi_link_macs[interface] = l2["vrr_mac"]
                else:
                    ifupdown_snippets[interface] = (
                        f"hwaddress {l2['vrr_mac']}\n"
                    )
            elif combination == (False, True, True):
                raise ValueError(
                    f"evpn_vrf={vrf_name} {interface} 使用已废弃的方案 2："
                    "配置了 vrr_ip+vrr_mac，但缺少每台设备唯一的 svi_ip；"
                    "VRR 虚拟接口 vlan*-v0 不能替代普通 SVI 完成可靠的主动 ARP。"
                    "请补充 svi_ip 改用方案 1，或删除 vrr_ip 并补充 svi_ip 改用方案 3"
                )
            else:
                present = ", ".join(
                    name for name, enabled in zip(
                        ("svi_ip", "vrr_ip", "vrr_mac"), combination,
                    ) if enabled
                ) or "全部为空"
                raise ValueError(
                    f"evpn_vrf={vrf_name} {interface} 启用了 dhcp_relay，"
                    f"但 SVI/VRR 组合不受支持（当前：{present}）；合法组合为 "
                    "方案 1（svi_ip+vrr_ip+vrr_mac）或方案 3（svi_ip+vrr_mac）"
                )
        if len(relay_modes) != 1:
            raise ValueError(
                f"evpn_vrf={vrf_name} 的下联 VLAN 混用了 giaddress 与 "
                "gateway-interface relay 模式；同一 VRF 必须使用同一种模式"
            )
        relay_mode = next(iter(relay_modes))
        loopback_address = ""
        gateway_address = ""
        if relay_mode == "gateway":
            raw_lo = str(dev.get("lo_ip") or "").strip()
            try:
                lo_interface = ipaddress.ip_interface(raw_lo)
            except ValueError as exc:
                raise ValueError(
                    f"evpn_vrf={vrf_name} 使用 gateway-interface relay 时，"
                    "设备必须提供合法的 lo_ip/32"
                ) from exc
            if lo_interface.version != 4 or lo_interface.network.prefixlen != 32:
                raise ValueError(
                    f"evpn_vrf={vrf_name} 使用 gateway-interface relay 时，"
                    f"lo_ip 必须是 IPv4 /32，当前为 {raw_lo!r}"
                )
            loopback_address = str(lo_interface)
            gateway_address = str(lo_interface.ip)
        l3vni = vrf.get("evpn_l3vni")
        local_interfaces = {}
        for l2 in vrf.get("l2vlans", []):
            vlan_id = l2.get("vlan_id")
            raw_svi = str(l2.get("svi_ip") or "").strip()
            if vlan_id is None or not raw_svi:
                continue
            try:
                local_interfaces[f"vlan{vlan_id}"] = ipaddress.ip_interface(raw_svi).network
            except ValueError as exc:
                raise ValueError(
                    f"evpn_vrf={vrf_name} vlan{vlan_id} 的 svi_ip 无效：{raw_svi!r}"
                ) from exc
        fallback_interface = f"vlan{l3vni}_l3" if l3vni is not None else ""
        rendered_groups = []
        for name in used_groups:
            definition = available[name]
            servers = definition["servers"]
            explicit = definition.get("upstream_interface") or ""
            valid_interfaces = set(local_interfaces)
            if fallback_interface:
                valid_interfaces.add(fallback_interface)
            if explicit:
                if explicit not in valid_interfaces:
                    raise ValueError(
                        f"evpn_vrf={vrf_name} server group {name} 指定 "
                        f"upstream_interface={explicit}，但设备没有该接口"
                    )
            # The L3VNI interface is the default routed upstream for every
            # server group. Add every local SVI containing at least one server
            # address. NVUE permits multiple upstream interfaces per group.
            # An explicit interface supplements these paths; it does not
            # replace the L3VNI interface.
            upstream_interfaces = []
            if fallback_interface:
                upstream_interfaces.append(fallback_interface)
            for interface, network in local_interfaces.items():
                if any(ipaddress.ip_address(server) in network for server in servers):
                    if interface not in upstream_interfaces:
                        upstream_interfaces.append(interface)
            if explicit and explicit not in upstream_interfaces:
                upstream_interfaces.append(explicit)
            if not upstream_interfaces:
                raise ValueError(
                    f"evpn_vrf={vrf_name} server group {name} 无法解析 upstream interface；"
                    "请配置 L3VNI、本地 SVI 或显式填写 upstream_interface"
                )
            rendered_groups.append({
                "name": name,
                "servers": servers,
                "upstream_interfaces": upstream_interfaces,
            })
        resolved.append({
            "vrf": vrf_name,
            "mode": relay_mode,
            "downstream_interfaces": [
                {"interface": interface, "server_group": group_name}
                for interface, group_name in downstream.items()
            ],
            "server_groups": rendered_groups,
            "gateway_address": gateway_address,
            "loopback_address": loopback_address,
            "ifupdown_snippets": ifupdown_snippets,
            "svi_link_macs": svi_link_macs,
        })
    return resolved


def _resolve_device_svi_vrr_support(dev, *, native_svi_link_mac=False):
    """Build version-specific SVI/VRR support, independent of relay.

    A gateway-style SVI needs the device loopback installed in the tenant VRF.
    When ``svi_ip`` and ``vrr_mac`` exist but ``vrr_ip`` does not, NVUE must
    not receive an incomplete ``ipv4.vrr`` object.  Cumulus 5.18 and later own
    the MAC through ``link.mac-address``; older releases use an ifupdown2
    snippet.  These interface requirements apply even when DHCP relay itself
    is disabled for the VLAN.
    """
    resolved = []
    raw_lo = str(dev.get("lo_ip") or "").strip()
    lo_interface = None

    for vrf in dev.get("vrfs", []):
        snippets = {}
        svi_link_macs = {}
        needs_loopback = False
        for l2 in vrf.get("l2vlans", []):
            has_svi = bool(l2.get("svi_ip"))
            has_vrr = bool(l2.get("vrr_ip"))
            has_mac = bool(l2.get("vrr_mac"))
            combination = (has_svi, has_vrr, has_mac)
            if combination == (False, True, True):
                vlan_id = l2.get("vlan_id")
                interface = f"vlan{vlan_id}" if vlan_id is not None else "未知 VLAN"
                raise ValueError(
                    f"evpn_vrf={vrf['evpn_vrf']} {interface} 使用已废弃的方案 2："
                    "配置了 vrr_ip+vrr_mac，但缺少每台设备唯一的 svi_ip；"
                    "请补充 svi_ip 改用方案 1，或删除 vrr_ip 并补充 svi_ip 改用方案 3"
                )
            elif combination == (True, False, True):
                vlan_id = l2.get("vlan_id")
                if vlan_id is None:
                    raise ValueError(
                        f"evpn_vrf={vrf['evpn_vrf']} 的 svi_ip+vrr_mac "
                        "组合缺少 evpn_l2vlan"
                    )
                needs_loopback = True
                interface = f"vlan{vlan_id}"
                if native_svi_link_mac:
                    svi_link_macs[interface] = l2["vrr_mac"]
                else:
                    snippets[interface] = f"hwaddress {l2['vrr_mac']}\n"

        if not needs_loopback:
            continue
        if lo_interface is None:
            try:
                lo_interface = ipaddress.ip_interface(raw_lo)
            except ValueError as exc:
                raise ValueError(
                    "gateway-interface SVI/VRR 模式要求设备提供合法的 lo_ip/32"
                ) from exc
            if (lo_interface.version != 4
                    or lo_interface.network.prefixlen != 32):
                raise ValueError(
                    "gateway-interface SVI/VRR 模式要求 lo_ip 为 IPv4 /32，"
                    f"当前为 {raw_lo!r}"
                )
        resolved.append({
            "vrf": vrf["evpn_vrf"],
            "loopback_address": str(lo_interface),
            "ifupdown_snippets": snippets,
            "svi_link_macs": svi_link_macs,
        })
    return resolved


def _validate_and_inherit_project_vrfs(devices):
    """Require one L3 VNI/VLAN value for every same-named VRF project-wide.

    Missing values inherit the sole explicit value used by another device.
    Conflicting explicit values are returned as CSV validation errors.
    """
    catalogs = {"evpn_l3vni": {}, "evpn_l3vlan": {}}
    for hostname, dev in devices.items():
        if dev.get("source_yaml_b64"):
            continue
        for vrf in dev.get("vrfs", []):
            name = vrf.get("evpn_vrf")
            if not name:
                continue
            for field in catalogs:
                value = vrf.get(field)
                if value is not None:
                    catalogs[field].setdefault(name, {}).setdefault(value, []).append(hostname)

    errors = []
    inherited = {"evpn_l3vni": {}, "evpn_l3vlan": {}}
    for field, by_vrf in catalogs.items():
        for vrf_name, values in by_vrf.items():
            if len(values) > 1:
                details = "; ".join(
                    f"{value}: {', '.join(hosts)}"
                    for value, hosts in sorted(values.items())
                )
                errors.append(
                    f"  evpn_vrf={vrf_name} 跨设备存在冲突的 {field}：{details}"
                )
            else:
                inherited[field][vrf_name] = next(iter(values))

    if errors:
        return errors
    for dev in devices.values():
        if dev.get("source_yaml_b64"):
            continue
        for vrf in dev.get("vrfs", []):
            name = vrf.get("evpn_vrf")
            for field in inherited:
                if vrf.get(field) is None and name in inherited[field]:
                    vrf[field] = inherited[field][name]
    return []


def _validate_project_svi_vrr(devices):
    """Validate cross-device SVI uniqueness and per-VLAN anycast identity."""
    vlan_svi_ips = {}
    vlan_vrr_pairs = {}
    for hostname, dev in devices.items():
        l2_items = [
            l2
            for vrf in dev.get("vrfs", [])
            for l2 in vrf.get("l2vlans", [])
        ]
        if not l2_items and dev.get("vlan_id") is not None:
            l2_items = [{
                "vlan_id": dev["vlan_id"],
                "svi_ip": dev.get("svi_ip", ""),
                "vrr_ip": dev.get("vrr_ip", ""),
                "vrr_mac": dev.get("vrr_mac", ""),
            }]
        for vrf in dev.get("vrfs", []):
            vrf_name = str(vrf.get("evpn_vrf") or "default")
            for l2 in vrf.get("l2vlans", []):
                vlan_id = l2.get("vlan_id")
                if vlan_id is None:
                    continue
                key = (vrf_name, vlan_id)
                svi_ip = (l2.get("svi_ip") or "").split("/", 1)[0]
                vrr_ip = (l2.get("vrr_ip") or "").split("/", 1)[0]
                vrr_mac = (l2.get("vrr_mac") or "").lower()
                if svi_ip:
                    vlan_svi_ips.setdefault(key, {}).setdefault(svi_ip, []).append({
                        "hostname": hostname,
                        "vrr_mac": vrr_mac,
                        "has_vrr_ip": bool(vrr_ip),
                    })
                if vrr_ip and vrr_mac:
                    vlan_vrr_pairs.setdefault(key, {}).setdefault(
                        (vrr_ip, vrr_mac), []
                    ).append(hostname)
        if dev.get("vrfs"):
            continue
        for l2 in l2_items:
            vlan_id = l2.get("vlan_id")
            if vlan_id is None:
                continue
            key = ("default", vlan_id)
            svi_ip = (l2.get("svi_ip") or "").split("/", 1)[0]
            vrr_ip = (l2.get("vrr_ip") or "").split("/", 1)[0]
            vrr_mac = (l2.get("vrr_mac") or "").lower()
            if svi_ip:
                vlan_svi_ips.setdefault(key, {}).setdefault(svi_ip, []).append({
                    "hostname": hostname,
                    "vrr_mac": vrr_mac,
                    "has_vrr_ip": bool(vrr_ip),
                })
            if vrr_ip and vrr_mac:
                vlan_vrr_pairs.setdefault(key, {}).setdefault(
                    (vrr_ip, vrr_mac), []
                ).append(hostname)

    errors = []
    for (vrf_name, vlan_id), ip_claims in sorted(vlan_svi_ips.items()):
        for svi_ip, claims in ip_claims.items():
            unique_hosts = sorted({claim["hostname"] for claim in claims})
            if len(unique_hosts) > 1:
                macs = {claim["vrr_mac"] for claim in claims if claim["vrr_mac"]}
                missing_mac = any(not claim["vrr_mac"] for claim in claims)
                has_vrr_ip = any(claim["has_vrr_ip"] for claim in claims)
                if has_vrr_ip:
                    errors.append(
                        f"  evpn_vrf={vrf_name} vlan{vlan_id} 已配置 vrr_ip，"
                        f"svi_ip={svi_ip!r} "
                        "不能被多台设备重复使用：" + ", ".join(unique_hosts)
                    )
                elif missing_mac or len(macs) != 1:
                    details = "; ".join(
                        f"{claim['hostname']}:{claim['vrr_mac'] or '缺少 vrr_mac'}"
                        for claim in claims
                    )
                    errors.append(
                        f"  evpn_vrf={vrf_name} vlan{vlan_id} 重复 svi_ip={svi_ip!r} "
                        "时，所有设备必须使用"
                        f"同一个 vrr_mac：{details}"
                    )
    for (vrf_name, vlan_id), pair_hosts in sorted(vlan_vrr_pairs.items()):
        if len(pair_hosts) > 1:
            details = "; ".join(
                f"{ip}/{mac}: {', '.join(sorted(set(hosts)))}"
                for (ip, mac), hosts in sorted(pair_hosts.items())
            )
            errors.append(
                f"  evpn_vrf={vrf_name} vlan{vlan_id} 的 vrr_ip/vrr_mac "
                f"在设备间不一致：{details}"
            )
    return errors

def _csv_valid_ip(val, allow_dhcp=False):
    if allow_dhcp and val == "dhcp-client":
        return True
    try:
        ipaddress.ip_interface(val); return True
    except ValueError:
        return False

def _csv_valid_mac(val):
    return bool(re.fullmatch(r'[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}', val))

def _csv_valid_asn(val):
    try:
        return 1 <= int(val) <= 4294967295
    except (TypeError, ValueError):
        return False


def _decode_source_yaml(source_b64, expected_sha256):
    """校验并解码 yaml_to_csv.py 写入的无损 NVUE YAML，兼容新旧编码。"""
    compressed = source_b64.startswith(_SOURCE_YAML_GZIP_PREFIX)
    payload = (source_b64[len(_SOURCE_YAML_GZIP_PREFIX):]
               if compressed else source_b64)
    try:
        source_bytes = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"source_yaml_b64 无效: {exc}") from exc
    if compressed:
        try:
            source_bytes = gzip.decompress(source_bytes)
        except (gzip.BadGzipFile, EOFError, OSError) as exc:
            raise ValueError(f"source_yaml_b64 的 gzip 数据无效: {exc}") from exc

    expected_sha256 = (expected_sha256 or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("source_yaml_sha256 缺失或不是 64 位十六进制")
    actual_sha256 = hashlib.sha256(source_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ValueError(
            f"source YAML SHA-256 不一致: expected={expected_sha256}, actual={actual_sha256}"
        )

    try:
        source_text = source_bytes.decode("utf-8")
        source_doc = _load_yaml_bounded_nesting(
            source_text, Loader=_MacStringSafeLoader,
        )
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"source YAML 无法解析: {exc}") from exc
    if not (isinstance(source_doc, list) and any(
            isinstance(item, dict) and isinstance(item.get("set"), dict)
            for item in source_doc)):
        raise ValueError("source YAML 必须是包含 set mapping 的 NVUE YAML list")
    return source_text


def _device_redundancy_mac(device, mode):
    """Return the single normalized v2 redundancy MAC for ``mode``."""
    values = {
        str(group.get("mac-address") or "").strip().lower()
        for group in device.get("bond_groups", [])
        if isinstance(group, dict) and group.get("type") == mode
        and not _csv_na(group.get("mac-address"))
    }
    if len(values) != 1:
        label = "MLAG" if mode == "mlag" else "EVPN multihoming"
        raise ValueError(
            f"{device.get('hostname', '?')}: {label} bond 必须共用一个 bond_mac"
        )
    return next(iter(values))


def _device_uses_vxlan(device):
    """Return whether one generated device owns at least one L2/L3 VNI."""
    for vrf in device.get("vrfs", []):
        if not isinstance(vrf, dict):
            continue
        if vrf.get("evpn_l3vni") is not None:
            return True
        for l2 in vrf.get("l2vlans", []):
            if isinstance(l2, dict) and l2.get("vni") is not None:
                return True
    return False


def _device_vxlan_inventory(device):
    """Return the normalized L2/L3 VNI inventory that MLAG peers must share."""
    inventory = set()
    for vrf in device.get("vrfs", []):
        if not isinstance(vrf, dict):
            continue
        name = str(vrf.get("evpn_vrf") or "default")
        l3vni = vrf.get("evpn_l3vni")
        l3vlan = vrf.get("evpn_l3vlan")
        if l3vni is not None or l3vlan is not None:
            inventory.add(("l3", name, l3vlan, l3vni))
        for l2 in vrf.get("l2vlans", []):
            if not isinstance(l2, dict) or l2.get("vni") is None:
                continue
            vlan_ids = l2.get("vlan_ids") or [l2.get("vlan_id")]
            for vlan_id in vlan_ids:
                inventory.add(("l2", name, vlan_id, l2.get("vni")))
    return inventory


def _device_owned_ip_addresses(device):
    """Yield normalized IPs owned by a device for shared-address collision checks."""
    values = []
    for field in ("eth0_ip", "eth1_ip", "lo_ip", "svi_ip", "vrr_ip"):
        values.append((field, device.get(field)))
    for vrf in device.get("vrfs", []):
        if not isinstance(vrf, dict):
            continue
        for l2 in vrf.get("l2vlans", []):
            if not isinstance(l2, dict):
                continue
            vlan = l2.get("vlan_spec") or l2.get("vlan_id") or "?"
            values.extend((
                (f"vlan{vlan}.svi_ip", l2.get("svi_ip")),
                (f"vlan{vlan}.vrr_ip", l2.get("vrr_ip")),
            ))
    for field, raw in values:
        text = str(raw or "").strip()
        if _csv_na(text) or text.casefold() == "dhcp-client":
            continue
        try:
            yield str(ipaddress.ip_interface(text).ip), field
        except ValueError:
            continue


def _v2_loopback_interface(device):
    text = str(device.get("lo_ip") or "").strip()
    try:
        interface = ipaddress.ip_interface(text)
    except ValueError as exc:
        raise ValueError(
            f"{device.get('hostname', '?')}: VXLAN active-active MLAG "
            "要求合法 IPv4 /32 loopback"
        ) from exc
    if not isinstance(interface, ipaddress.IPv4Interface) or interface.network.prefixlen != 32:
        raise ValueError(
            f"{device.get('hostname', '?')}: VXLAN active-active MLAG "
            "要求合法 IPv4 /32 loopback"
        )
    return interface


def _apply_v2_mlag_attributes(devices_data, mlag_global, policy):
    """Derive schema-v2 MLAG pairs and optional VXLAN shared addresses."""
    priorities = mlag_global.get("priority", []) if isinstance(mlag_global, dict) else []
    overrides = dict((policy or {}).get("shared_addresses", {}))
    groups = {}
    mac_modes = {}
    for hostname, device in devices_data.items():
        if device.get("source_yaml_b64"):
            continue
        bond_types = _device_bond_types(device)
        for mode in ("mlag", "evpn_multihoming"):
            if mode not in bond_types:
                continue
            mac = _device_redundancy_mac(device, mode)
            mac_modes.setdefault(mac, set()).add(mode)
            if mode == "mlag":
                template = str(device.get("template") or "").strip().casefold()
                if template not in _V2_MLAG_CAPABLE_TEMPLATES:
                    raise ValueError(
                        f"{hostname}: schema v2 MLAG 模板 {template or '<empty>'!r} "
                        "不会生成完整 peerlink/top-level MLAG 配置；"
                        "只支持 border 或 oobofoob-spine"
                    )
                groups.setdefault(mac, []).append(hostname)

    for mac, modes in sorted(mac_modes.items()):
        if len(modes) > 1:
            raise ValueError(
                f"bond_mac {mac} 不能同时用于 MLAG 与 EVPN multihoming"
            )

    owned_ips = {}
    for hostname, device in devices_data.items():
        for address, field in _device_owned_ip_addresses(device):
            owned_ips.setdefault(address, []).append(f"{hostname}.{field}")

    selected_shared = {}
    used_overrides = set()
    for mac in sorted(groups):
        members = sorted(set(groups[mac]), key=str.casefold)
        if len(members) != 2:
            raise ValueError(
                f"MLAG bond_mac {mac} 必须恰好对应 2 台设备，实际为 "
                f"{len(members)}：{', '.join(members)}"
            )
        first, second = (devices_data[name] for name in members)
        for hostname, device in zip(members, (first, second)):
            if not str(device.get("peerlink_ports") or "").strip():
                raise ValueError(f"{hostname}: MLAG 设备必须配置 peerlink_ports")
        first_bonds = {
            name for group in first.get("bond_groups", [])
            if group.get("type") == "mlag" for name in group.get("bond_list", [])
        }
        second_bonds = {
            name for group in second.get("bond_groups", [])
            if group.get("type") == "mlag" for name in group.get("bond_list", [])
        }
        if first_bonds != second_bonds:
            raise ValueError(
                f"MLAG bond_mac {mac} 两端 bond 集合不一致："
                f"{members[0]}={sorted(first_bonds)}, {members[1]}={sorted(second_bonds)}"
            )

        active_flags = [_device_uses_vxlan(first), _device_uses_vxlan(second)]
        if active_flags[0] != active_flags[1]:
            raise ValueError(
                f"MLAG bond_mac {mac} 两端 VXLAN active-active 状态不一致"
            )
        active_active = active_flags[0]
        if active_active:
            first_inventory = _device_vxlan_inventory(first)
            second_inventory = _device_vxlan_inventory(second)
            if first_inventory != second_inventory:
                raise ValueError(
                    f"MLAG bond_mac {mac} 两端 VLAN/VNI inventory 不一致："
                    f"{members[0]}={sorted(first_inventory, key=repr)!r}, "
                    f"{members[1]}={sorted(second_inventory, key=repr)!r}"
                )
            templates = {
                str(device.get("template") or "").strip().casefold()
                for device in (first, second)
            }
            if templates != {"border"}:
                raise ValueError(
                    f"MLAG bond_mac {mac} 启用 VNI 时只支持 border 模板；"
                    f"实际为 {', '.join(sorted(templates))}"
                )
        loopbacks = None
        if active_active:
            loopbacks = [_v2_loopback_interface(first), _v2_loopback_interface(second)]
            members = [
                name for _interface, name in sorted(
                    zip(loopbacks, members), key=lambda item: int(item[0].ip),
                )
            ]
            first, second = (devices_data[name] for name in members)
            loopbacks = [_v2_loopback_interface(first), _v2_loopback_interface(second)]

        for role, hostname in enumerate(members):
            device = devices_data[hostname]
            peer = devices_data[members[role ^ 1]]
            backup = str(peer.get("eth0_ip") or "").split("/", 1)[0]
            if not backup or _csv_na(backup) or backup.casefold() == "dhcp-client":
                raise ValueError(f"{hostname}: MLAG peer 缺少静态 eth0_ip backup 地址")
            device["mlag_backup"] = backup
            if role < len(priorities):
                device["mlag_priority"] = priorities[role]
            device["mlag_mac_address"] = mac
            device["mlag_vxlan_active_active"] = active_active
            device.pop("system_mac", None)

        if not active_active:
            continue
        if mac in overrides:
            shared = overrides[mac]
            used_overrides.add(mac)
        else:
            assert loopbacks is not None
            addresses = sorted((item.ip for item in loopbacks), key=int)
            try:
                shared = str(addresses[1] + 1)
            except ipaddress.AddressValueError as exc:
                raise ValueError(
                    f"MLAG bond_mac {mac} 自动推导 shared-address 溢出"
                ) from exc
        if shared in owned_ips:
            raise ValueError(
                f"MLAG bond_mac {mac} 的 anycast-ip {shared} 与现有地址冲突："
                + ", ".join(owned_ips[shared])
            )
        if shared in selected_shared:
            raise ValueError(
                f"MLAG anycast-ip {shared} 被多个 bond_mac 使用："
                f"{selected_shared[shared]}, {mac}"
            )
        selected_shared[shared] = mac
        for hostname in members:
            devices_data[hostname]["mlag_shared_address"] = shared

    unused = sorted(set(overrides) - used_overrides)
    if unused:
        raise ValueError(
            "mlag.shared-addresses 包含未对应 VXLAN active-active MLAG pair "
            "的 bond-mac：" + ", ".join(unused)
        )


# ── ETH: csv_to_yaml main function ───────────────────────────────────────────

def _collect_duplicate_value_errors(devices_data, mac_map, prior_errors):
    """Collect duplicate address and VRR-MAC conflicts before publication."""
    _dup_val_errs = []

    def _collect_dup(field_name, value_map):
        for val, hosts in value_map.items():
            if len(hosts) > 1:
                _dup_val_errs.append(
                    f"  重复 {field_name}={val!r}：{', '.join(hosts)}"
                )

    _eth0_ip_map = {}
    _lo_ip_map   = {}
    _svi_vrrmac  = {}
    _vrr_vrrmac  = {}

    def _record_vrrmac(ip_map, scope, ip_val, mac_val, label):
        if ip_val and not _csv_na(ip_val) and mac_val and not _csv_na(mac_val):
            key = (*scope, ip_val)
            ip_map.setdefault(key, {}).setdefault(mac_val, []).append(label)

    for hn, dev in devices_data.items():
        v = dev.get("eth0_ip", "")
        if v and not _csv_na(v) and v.lower() != 'dhcp-client':
            _eth0_ip_map.setdefault(v, []).append(hn)

        v = dev.get("lo_ip", "")
        if v and not _csv_na(v):
            _lo_ip_map.setdefault(v, []).append(hn)

        for vrf in dev.get("vrfs", []):
            vrf_name = str(vrf.get("evpn_vrf") or "default")
            for l2 in vrf.get("l2vlans", []):
                vlan_id = l2.get("vlan_id")
                label = f"{hn}(vlan{vlan_id if vlan_id is not None else '?'})"
                svi_ip  = (l2.get("svi_ip")  or "").split("/")[0]
                vrr_ip  = (l2.get("vrr_ip")  or "").split("/")[0]
                vrr_mac = (l2.get("vrr_mac", "") or "").lower()
                scope = (vrf_name, vlan_id)
                _record_vrrmac(_svi_vrrmac, scope, svi_ip, vrr_mac, label)
                _record_vrrmac(_vrr_vrrmac, scope, vrr_ip, vrr_mac, label)

    _collect_dup("eth0_ip",  _eth0_ip_map)
    _collect_dup("eth0_mac", mac_map)
    _collect_dup("lo_ip",    _lo_ip_map)

    for (vrf_name, vlan_id, svi_ip), mac_hosts in _svi_vrrmac.items():
        if len(mac_hosts) > 1:
            details = "; ".join(f"{m}:[{', '.join(hs)}]" for m, hs in mac_hosts.items())
            _dup_val_errs.append(
                f"  evpn_vrf={vrf_name} vlan{vlan_id} svi_ip={svi_ip!r} "
                f"对应多个 vrr_mac：{details}"
            )
    for (vrf_name, vlan_id, vrr_ip), mac_hosts in _vrr_vrrmac.items():
        if len(mac_hosts) > 1:
            details = "; ".join(f"{m}:[{', '.join(hs)}]" for m, hs in mac_hosts.items())
            _dup_val_errs.append(
                f"  evpn_vrf={vrf_name} vlan{vlan_id} vrr_ip={vrr_ip!r} "
                f"对应多个 vrr_mac：{details}"
            )

    # When an earlier parse/cross-field error prevented VRR derivation, empty
    # derived vrr_mac values are not independent duplicate errors.  Reporting
    # them would hide the actionable source error from the operator.
    if not prior_errors:
        _dup_val_errs.extend(_validate_project_svi_vrr(devices_data))
    return _dup_val_errs


def _collect_device_field_errors(devices_data, schema_version, source_lines):
    """Validate each parsed device without publishing the intermediate model."""
    _errs = []
    def _chk(ok, hostname, field, val):
        if not ok:
            _errs.append(f"  {hostname}: {field}={val!r}")

    for hostname, dev in devices_data.items():
        if dev.get("source_yaml_b64"):
            continue
        if schema_version == 2:
            try:
                _expected_active_bond_descriptors(dev)
            except ValueError as exc:
                _errs.append(
                    f"  行{source_lines.get(hostname, '?')} [{hostname}] "
                    f"template={dev.get('template') or '<empty>'}: {exc}"
                )
        else:
            # Schema v1 derives bond IDs during preprocessing.  Run that same
            # deterministic check before 91-devices.yaml is staged or replaced;
            # generate_all repeats it later as defense in depth.
            try:
                preprocess_device(copy.deepcopy(dev))
            except ValueError as exc:
                _errs.append(
                    f"  行{source_lines.get(hostname, '?')} [{hostname}] "
                    f"template={dev.get('template') or '<empty>'}: {exc}"
                )
        _chk(_csv_valid_ip(dev.get("eth0_ip", ""), allow_dhcp=True), hostname, "eth0_ip", dev.get("eth0_ip"))
        if not _csv_na(dev.get("eth0_gw", "")):
            _chk(_csv_valid_ip(dev.get("eth0_gw", ""), allow_dhcp=True), hostname, "eth0_gw", dev.get("eth0_gw"))
        lo_ip = dev.get("lo_ip", "")
        if not (_csv_na(lo_ip) or not lo_ip):
            _chk(_csv_valid_ip(lo_ip), hostname, "lo_ip", lo_ip)
        elif _template_requires_lo_ip(TEMPLATES_DIR, dev.get("template")):
            _errs.append(
                f"  行{source_lines.get(hostname, '?')} [{hostname}] "
                f"template={dev.get('template') or '<empty>'}: built-in 模板要求填写有效的 lo_ip（不允许为空或 NA）"
            )
        if dev.get("svi_ip"):
            _chk(_csv_valid_ip(dev["svi_ip"]),       hostname, "svi_ip",   dev["svi_ip"])
        if dev.get("bgp_asn") is not None:
            _chk(_csv_valid_asn(dev["bgp_asn"]),     hostname, "bgp_asn",  dev["bgp_asn"])
        for mac_field in ("system_mac", "mlag_mac_address"):
            if dev.get(mac_field):
                _chk(_csv_valid_mac(dev[mac_field]),  hostname, mac_field,  dev[mac_field])
        if dev.get("mlag_shared_address"):
            _chk(_csv_valid_ip(dev["mlag_shared_address"]), hostname, "mlag_shared_address",
                 dev["mlag_shared_address"])
        if dev.get("vrr_mac"):
            _chk(_csv_valid_redundancy_mac(dev["vrr_mac"]), hostname, "vrr_mac", dev["vrr_mac"])
        for vrf in dev.get("vrfs", []):
            for l2 in vrf.get("l2vlans", []):
                if l2.get("svi_ip"):
                    _chk(_csv_valid_ip(l2["svi_ip"]),  hostname, f"vlan{l2['vlan_id']}.svi_ip",  l2["svi_ip"])
                if l2.get("vrr_ip"):
                    _chk(_csv_valid_ip(l2["vrr_ip"]),  hostname, f"vlan{l2['vlan_id']}.vrr_ip",  l2["vrr_ip"])
                if l2.get("vrr_mac"):
                    _chk(_csv_valid_redundancy_mac(l2["vrr_mac"]), hostname, f"vlan{l2['vlan_id']}.vrr_mac", l2["vrr_mac"])
        for bg in dev.get("bond_groups", []):
            if bg.get("mac-address"):
                _chk(_csv_valid_redundancy_mac(bg["mac-address"]), hostname, "bond_mac", bg["mac-address"])
        for vlan_id in dev.get("vlan_ids", ([dev["vlan_id"]]
                              if dev.get("vlan_id") is not None else [])):
            _chk(1 <= vlan_id <= 4094, hostname, "vlan_id", vlan_id)
        for vrf in dev.get("vrfs", []):
            if vrf.get("evpn_l3vni") is not None:
                _chk(1 <= vrf["evpn_l3vni"] <= 16777215, hostname, "evpn_l3vni", vrf["evpn_l3vni"])
            if vrf.get("evpn_l3vlan") is not None:
                _chk(1 <= vrf["evpn_l3vlan"] <= 4094,    hostname, "evpn_l3vlan", vrf["evpn_l3vlan"])
            for l2 in vrf.get("l2vlans", []):
                for vlan_id in l2.get("vlan_ids", ([l2["vlan_id"]]
                                  if l2.get("vlan_id") is not None else [])):
                    _chk(1 <= vlan_id <= 4094, hostname, "l2vlan", vlan_id)
                if l2.get("vni") is not None:
                    _chk(1 <= l2["vni"] <= 16777215,         hostname, "l2vni",   l2["vni"])

    return _errs


def _prepare_devices_generation_globals():
    """Normalize project-wide inputs before reading any device row."""
    _tmpl_map = _load_devices_template(_CSV_FILE)
    global_data = load_global()  # handles merged format extraction
    schema_version = global_data.get("_project_schema_version", 1)
    native_svi_link_mac = _cumulus_uses_native_svi_link_mac(
        global_data.get("version"),
    )
    v2_vrr_policy = None
    v2_mlag_policy = None
    if schema_version == 2:
        try:
            v2_vrr_policy = _normalize_v2_vrr_policy(global_data)
            v2_mlag_policy = normalize_v2_mlag_policy(global_data)
        except ValueError as exc:
            print(f"[ERROR] 01-global.yaml schema v2 配置无效：{exc}")
            sys.exit(1)
    try:
        _refresh_cumulus_defaults_from_global()
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] Cumulus 默认配置同步失败：{exc}")
        sys.exit(1)
    try:
        dhcp_server_catalog = _normalize_dhcp_server_groups(global_data)
    except ValueError as exc:
        print(f"[ERROR] 01-global.yaml DHCP relay 配置无效：{exc}")
        sys.exit(1)
    try:
        global_data["vrl_render"] = _normalize_vrl_config(global_data)
    except ValueError as exc:
        print(f"[ERROR] 01-global.yaml VRF route-leaking 配置无效：{exc}")
        sys.exit(1)
    return (
        _tmpl_map, global_data, schema_version, native_svi_link_mac,
        v2_vrr_policy, v2_mlag_policy, dhcp_server_catalog,
    )


def _publish_devices_yaml(global_data, devices_data):
    """Atomically replace the project target, not its setup-managed symlink."""
    output = {"global": global_data, "devices": devices_data}
    # DEVICES_FILE is normally a setup-managed symlink into the active project.
    # Atomic replacement must happen beside the target, otherwise os.replace()
    # replaces the symlink itself and breaks project isolation.
    output_path = os.path.realpath(DEVICES_FILE) if os.path.islink(DEVICES_FILE) else DEVICES_FILE
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    tmp_path = f"{output_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        yaml.dump(
            output, f, default_flow_style=False, allow_unicode=True,
            sort_keys=False, width=120, Dumper=_YamlSafeDumperBase,
        )
    os.replace(tmp_path, output_path)


def _device_csv_header_context(header, schema_version):
    """Validate the CSV layout once and retain its positional row offsets."""
    h_lower = [column.strip().lower() for column in header]
    layout = parse_device_csv_layout(h_lower, schema_version)
    metadata_columns = (
        _SOURCE_YAML_COL, _SOURCE_SHA256_COL, _SOURCE_FIELDS_SHA256_COL,
    )
    metadata_indices = {
        name: h_lower.index(name) if name in h_lower else None
        for name in metadata_columns
    }
    return {
        "layout": layout,
        "type_col": h_lower.index("type") if "type" in h_lower else None,
        "source_yaml_col": metadata_indices[_SOURCE_YAML_COL],
        "source_sha256_col": metadata_indices[_SOURCE_SHA256_COL],
        "source_fields_sha256_col": metadata_indices[_SOURCE_FIELDS_SHA256_COL],
        "fixed": layout.fixed_indices,
        "vrl_col": layout.fixed_indices.get("vrl"),
        "evpn_width": len(
            _EVPN_V2_COLUMNS if schema_version == 2 else _EVPN_COLUMNS
        ),
        "evpn_group_count": len(layout.evpn_group_starts),
        "evpn_base": (
            layout.evpn_group_starts[0]
            if layout.evpn_group_starts
            else layout.fixed_start + len(layout.fixed_columns)
        ),
        "evpn_end": layout.metadata_start,
    }


def _triage_device_csv_row(
        raw, lineno, header_width, schema_version, type_col,
        errors, skipped_excluded, hostname_owners, *,
        method_index=None, base_indices=None, has_source_metadata=False):
    """Reject rows that cannot become ETH devices before parsing fields."""
    bidx = base_indices or {name: idx for idx, name in enumerate(DISAMBIGUATED_BASE_COLUMNS)}
    hn_col = bidx["hostname"]
    tmpl_col = bidx["template"]
    row = [cell.strip() for cell in raw]
    if not any(row):
        return None
    early_type = (
        row[type_col].strip().lower()
        if type_col is not None and len(row) > type_col
        else ""
    )
    if early_type in _NO_EXECUTOR_CONFIG_TYPES and not has_source_metadata and len(raw) < header_width:
        raw = list(raw) + [""] * (header_width - len(raw))
        row = [cell.strip() for cell in raw]
    try:
        require_device_csv_row_width(
            raw, header_width, schema_version, lineno=lineno,
        )
    except ValueError as exc:
        errors.append(f"  {exc}")
        return None
    if len(row) < header_width:
        row.extend([""] * (header_width - len(row)))
    row.extend([""] * 47)
    raw_hn = row[hn_col]
    row_type = (
        row[type_col].strip().lower()
        if type_col is not None and len(row) > type_col
        else "ib" if raw_hn.strip().lower().startswith("ib") else "eth"
    )
    if row_type in _NO_EXECUTOR_CONFIG_TYPES:
        skipped_excluded[row_type] = skipped_excluded.get(row_type, 0) + 1
        return None
    config_method = None
    if method_index is not None:
        if len(raw) <= method_index:
            if row_type == "eth_jump":
                config_method = ""
            else:
                errors.append(
                    f"  devices_config.csv 第 {lineno} 行 config_method 列缺失"
                )
                return None
        elif row_type == "eth_jump" and row[method_index].strip().casefold() in {"", "na", "n/a", "-"}:
            config_method = ""
        else:
            try:
                config_method = validate_device_config_method(row_type, row[method_index])
            except ValueError as exc:
                errors.append(f"  devices_config.csv 第 {lineno} 行 {raw_hn} {exc}")
                return None
    if _exclude_config_type(row_type):
        skipped_excluded[row_type] = skipped_excluded.get(row_type, 0) + 1
        return None
    if row_type not in ("eth", "eth_spx", "spx", "spx_leaf", "spx_spine"):
        return None
    if config_method is None:
        try:
            config_method = resolve_device_config_method(row_type)
        except ValueError as exc:
            errors.append(f"  devices_config.csv 第 {lineno} 行 {raw_hn} {exc}")
            return None
    hostname, csv_template = raw_hn, row[tmpl_col]
    if not hostname:
        if csv_template:
            errors.append(f"  行缺少必填字段: hostname={hostname!r}")
        return None
    if not _SAFE_HOSTNAME_RE.fullmatch(hostname):
        errors.append(
            f"  hostname 含不安全字符，不能作为 YAML 文件名: {hostname!r}"
        )
        return None
    hostname_key = device_identity.short_key(hostname)
    if hostname_key in hostname_owners:
        errors.append(f"  重复 hostname: {hostname!r}")
        return None
    hostname_owners[hostname_key] = hostname
    # A CSV without the new optional column retains the REQ8 tuple contract.
    # The per-device default was validated above; LOAD/DHCP carry its
    # materialized value, while legacy C2 YAML remains byte-identical.
    if method_index is None:
        return row, row_type, hostname, csv_template
    return row, row_type, hostname, csv_template, config_method


def _populate_device_csv_interfaces(row, hostname, dev, mac_map, *, base_indices=None):
    """Project one ETH CSV row's base interfaces and MAC collision owners."""
    bidx = base_indices or {name: idx for idx, name in enumerate(DISAMBIGUATED_BASE_COLUMNS)}
    dev["eth0_ip"] = _csv_combine_ip(row[bidx["eth0_ip"]], row[bidx["eth0_netmask"]])
    dev["eth0_gw"] = row[bidx["eth0_gw"]]
    # Duplicate keys use the M4 spelling (I-018); setup already rejected unreadable values at the entry.
    eth0_mac = device_identity.normalize_mac(row[bidx["eth0_mac"]])
    if eth0_mac:
        mac_map.setdefault(eth0_mac, []).append(hostname)
    eth1_valid = (
        not _csv_na(row[bidx["eth1_ip"]]) and not _csv_na(row[bidx["eth1_netmask"]])
        and not _csv_na(row[bidx["eth1_gw"]])
    )
    dev["has_eth1"] = eth1_valid
    if eth1_valid:
        dev["eth1_ip"] = _csv_combine_ip(row[bidx["eth1_ip"]], row[bidx["eth1_netmask"]])
        dev["eth1_gw"] = row[bidx["eth1_gw"]]
    eth1_mac = device_identity.normalize_mac(row[bidx["eth1_mac"]])
    if eth1_mac:
        mac_map.setdefault(eth1_mac, []).append(hostname)
    lo_ip = row[bidx["lo_ip"]]
    if _csv_na(lo_ip):
        dev["lo_ip"] = lo_ip
    elif "/" not in lo_ip:
        dev["lo_ip"] = f"{lo_ip}/32"
    else:
        ip_part = lo_ip.split("/")[0]
        dev["lo_ip"] = lo_ip if not _csv_na(ip_part) else ip_part


def _apply_source_yaml_metadata(row, hostname, dev, context, errors):
    """Validate a lossless source receipt before any generated fields are used.

    None means no receipt; False means a rejected receipt; True means the
    validated receipt is attached and this row bypasses template generation.
    """
    source_yaml_col = context["source_yaml_col"]
    if source_yaml_col is None or _csv_na(row[source_yaml_col]):
        return None
    source_sha256_col = context["source_sha256_col"]
    source_fields_sha256_col = context["source_fields_sha256_col"]
    source_sha256 = row[source_sha256_col] if source_sha256_col is not None else ""
    source_fields_sha256 = (
        row[source_fields_sha256_col]
        if source_fields_sha256_col is not None else ""
    )
    actual_fields_sha256 = hashlib.sha256(json.dumps(
        row[:context["evpn_end"]], ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    if (not re.fullmatch(r"[0-9a-fA-F]{64}", source_fields_sha256)
            or source_fields_sha256.lower() != actual_fields_sha256):
        errors.append(
            f"  {hostname}: CSV 可编辑字段已变化或 source_fields_sha256 无效；"
            f"若要改用模板生成，请删除该行的 source_yaml_* 元数据"
        )
        return False
    try:
        _decode_source_yaml(row[source_yaml_col], source_sha256)
    except ValueError as exc:
        errors.append(f"  {hostname}: {exc}")
        return False
    dev["source_yaml_b64"] = row[source_yaml_col]
    dev["source_yaml_sha256"] = source_sha256.lower()
    dev["source_fields_sha256"] = source_fields_sha256.lower()
    return True


def _parse_v2_ordinary_vlan_groups(row, layout, hostname, lineno, errors):
    """Parse each v2 ordinary VLAN quartet, rejecting the whole bad row."""
    ordinary_groups = []
    invalid_ordinary = False
    for group_index, start in enumerate(layout.vlan_group_starts, start=1):
        try:
            ordinary = _csv_parse_v2_vlan_group(row[start:start + 4])
        except ValueError as exc:
            errors.append(f"  {hostname}: 普通 VLAN 组 {group_index}: {exc}")
            invalid_ordinary = True
            continue
        if ordinary is not None:
            ordinary["_csv_source"] = {
                "line": lineno,
                "group": f"普通 VLAN 组 {group_index}",
            }
            ordinary_groups.append(ordinary)
    return None if invalid_ordinary else ordinary_groups


def _apply_v1_simple_vlan_fields(row, hostname, dev, errors, port_errors, *, v1_vlan_indices=None):
    """Apply legacy simple-template VLAN/SVI/VRR fields or reject the row."""
    v1_idx = v1_vlan_indices or {
        "vlan_id": 13, "svi_ip": 14, "svi_netmask": 15,
        "vrr_ip": 16, "vrr_mac": 17, "vlan_ports": 18,
    }
    vid_col = v1_idx["vlan_id"]
    svi_col = v1_idx["svi_ip"]
    nm_col = v1_idx["svi_netmask"]
    vrr_col = v1_idx["vrr_ip"]
    vmac_col = v1_idx["vrr_mac"]
    vp_col = v1_idx["vlan_ports"]
    if not _csv_na(row[vid_col]):
        try:
            vlan_id, vlan_spec, vlan_ids = _csv_parse_vlan_selector(row[vid_col])
        except ValueError as exc:
            errors.append(f"  {hostname}: vlan_id: {exc}")
            return False
        dev["vlan_id"] = vlan_id
        dev["vlan_spec"] = vlan_spec
        dev["vlan_ids"] = vlan_ids
    dev["svi_ip"] = _csv_combine_ip(row[svi_col], row[nm_col]) if not _csv_na(row[svi_col]) else ""
    dev["vrr_ip"] = _csv_combine_ip(row[vrr_col], row[nm_col]) if not _csv_na(row[vrr_col]) else ""
    dev["vrr_mac"] = (
        _csv_normalize_redundancy_mac_field(row[vmac_col], label="vrr_mac")
        if not _csv_na(row[vmac_col]) else ""
    )
    if len(dev.get("vlan_ids", [])) > 1 and any((
            dev["svi_ip"], dev["vrr_ip"], dev["vrr_mac"])):
        errors.append(
            f"{hostname}: vlan_id={dev['vlan_spec']} 是 VLAN 范围，不能同时指定单值 "
            "svi_ip/vrr_ip/vrr_mac"
        )
        return False
    if dev["vrr_ip"] and not dev["vrr_mac"]:
        errors.append(
            f"  {hostname}: vlan_id={dev.get('vlan_spec') or dev.get('vlan_id')} "
            "的 vrr_ip 出现时必须同时指定 vrr_mac"
        )
        return False
    if dev["vrr_mac"] and not (dev["vrr_ip"] or dev["svi_ip"]):
        errors.append(
            f"  {hostname}: vlan_id={dev.get('vlan_spec') or dev.get('vlan_id')} "
            "的 vrr_mac 必须与 svi_ip 或 vrr_ip 一起使用"
        )
        return False
    if (dev["svi_ip"] and dev["vrr_ip"] and
            dev["svi_ip"].split("/", 1)[0] == dev["vrr_ip"].split("/", 1)[0]):
        errors.append(
            f"  {hostname}: vlan_id={dev.get('vlan_spec') or dev.get('vlan_id')} "
            "的 svi_ip 与 vrr_ip 不能相同"
        )
        return False
    vp = row[vp_col]
    dev.setdefault("vlan_ports", [])
    if not _csv_na(vp) and "bond" not in vp.lower():
        dev["vlan_ports"] = _csv_expand_ports(vp)
    elif not _csv_na(vp):
        dev["legacy_vlan_bonds"] = _csv_expand_prefixed(
            vp, "bond", f"{hostname}.vlan_ports", port_errors
        )
    return True


def _parse_device_csv_bond_groups(
        row, fixed, schema_version, template, hostname, lineno,
        dev, errors, port_errors):
    """Parse bond declarations and keep v2 stale-metadata warning semantics."""
    bond_groups = []
    if (not _csv_na(row[fixed["bond_ports"]])
            and not _csv_na(row[fixed["bond_type"]])):
        try:
            bond_groups = _csv_parse_bond_groups(
                row[fixed["bond_ports"]], row[fixed["bond_type"]],
                row[fixed["bond_mac"]],
                f"{hostname}.bond_ports", port_errors,
                schema_version=schema_version,
            )
        except ValueError as exc:
            errors.append(f"  {hostname}: {exc}")
            return None
    elif schema_version == 2 and _csv_na(row[fixed["bond_ports"]]):
        if not _csv_na(row[fixed["bond_type"]]):
            print(
                f"[WARN] 行{lineno} [{hostname}] bond_type 已填写，"
                "但 bond_ports 为空"
            )
        if not _csv_na(row[fixed["bond_mac"]]):
            print(
                f"[WARN] 行{lineno} [{hostname}] bond_mac 已填写，"
                "但 bond_ports 为空"
            )
    elif schema_version == 2 and any(
            not _csv_na(row[fixed[name]])
            for name in ("bond_ports", "bond_type", "bond_mac")):
        errors.append(f"  {hostname}: bond_ports 与 bond_type 必须同时填写")
        return None
    if schema_version == 2:
        try:
            _validate_template_bond_modes(
                template, {group["type"] for group in bond_groups},
                hostname=hostname, source_line=lineno,
            )
        except ValueError as exc:
            errors.append(f"  {exc}")
            return None
    if (schema_version == 2 or template in _SIMPLE_TEMPLATES) and bond_groups:
        dev["bond_groups"] = bond_groups
    if not _csv_na(row[fixed["peerlink_ports"]]):
        dev["peerlink_ports"] = row[fixed["peerlink_ports"]].strip()
    return bond_groups


def _apply_device_csv_vrfs(
        row, schema_version, template, hostname, lineno,
        evpn_group_count, evpn_base, evpn_width, ordinary_groups,
        bond_groups, dev, errors, *, evpn_group_starts=None):
    """Merge EVPN and ordinary VLAN groups, then keep v1 legacy backfill."""
    extra_evpn_kw = {} if evpn_group_starts is None else {"group_starts": evpn_group_starts}
    groups = _csv_collect_evpn_groups(
        row, evpn_group_count, hostname, errors,
        base=evpn_base, width=evpn_width,
        schema_version=schema_version, source_line=lineno,
        **extra_evpn_kw,
    )
    if groups is None:
        return False
    if schema_version == 2:
        groups = ordinary_groups + groups
    if groups:
        vrfs = _csv_build_vrfs_checked(
            groups, bond_groups, hostname, errors,
            schema_version=schema_version,
        )
        if vrfs is None:
            return False
        dev["vrfs"] = vrfs
    if (schema_version == 1 and template in _SIMPLE_TEMPLATES
            and dev.get("vrfs")):
        first_l2 = dev["vrfs"][0].get("l2vlans", [])
        if first_l2:
            l2 = first_l2[0]
            if "vlan_id" not in dev and l2.get("vlan_id") is not None:
                dev["vlan_id"] = l2["vlan_id"]
            if "vlan_spec" not in dev and l2.get("vlan_spec"):
                dev["vlan_spec"] = l2["vlan_spec"]
            if not dev.get("svi_ip") and l2.get("svi_ip"):
                dev["svi_ip"] = l2["svi_ip"]
    return True


def _apply_project_v2_vrr_routes(devices_data, v2_vrr_policy, errors):
    """Apply v2 address policy before deriving border default routes."""
    if errors:
        return
    try:
        _apply_v2_vrr_policy(devices_data, v2_vrr_policy)
    except ValueError as exc:
        print("[ERROR] 02-devices_config.csv 的 SVI/VRR 地址策略冲突：")
        for line in str(exc).splitlines():
            print(f"  {line}")
        sys.exit(1)
    try:
        _assign_v2_border_default_routes(devices_data)
    except ValueError as exc:
        errors.append(f"  Border 默认路由推导失败：{exc}")


def _apply_project_mlag_attributes(
        devices_data, mlag_global, v2_mlag_policy, schema_version, errors):
    """Apply project MLAG policy and return eligible hosts for v1 pairing checks."""
    mlag_hosts = [
        hostname for hostname, device in devices_data.items()
        if not device.get("source_yaml_b64") and "mlag" in _device_bond_types(device)
    ]
    if schema_version == 2:
        try:
            _apply_v2_mlag_attributes(devices_data, mlag_global, v2_mlag_policy)
        except ValueError as exc:
            errors.append(f"  {exc}")
    else:
        mlag_pairs = mlag_global.get("pairs", [])
        mlag_priority = mlag_global.get("priority", [])
        for i, hostname in enumerate(mlag_hosts):
            pair_idx = i // 2; role_idx = i % 2
            peer = mlag_hosts[i ^ 1] if (i ^ 1) < len(mlag_hosts) else None
            if peer:
                devices_data[hostname]["mlag_backup"] = devices_data[peer]["eth0_ip"].split("/")[0]
            if mlag_priority and role_idx < len(mlag_priority):
                devices_data[hostname]["mlag_priority"] = mlag_priority[role_idx]
            if pair_idx < len(mlag_pairs):
                pair = mlag_pairs[pair_idx]
                sys_macs = pair.get("system-mac", [])
                if role_idx < len(sys_macs):
                    devices_data[hostname]["system_mac"] = sys_macs[role_idx]
                shared = pair.get("shared-addresses", [])
                if shared:
                    devices_data[hostname]["mlag_shared_address"] = shared[0]
                mlag_mac = pair.get("mac-address", [])
                if mlag_mac:
                    devices_data[hostname]["mlag_mac_address"] = mlag_mac[0]
    return mlag_hosts


def _collect_project_device_errors(
        devices_data, schema_version, source_lines, mlag_hosts,
        duplicate_errors, port_errors):
    """Collect final field, v1 pairing, duplicate and port errors in order."""
    errors = _collect_device_field_errors(
        devices_data, schema_version, source_lines,
    )
    if schema_version == 1 and len(mlag_hosts) % 2 != 0:
        errors.append(
            f"  MLAG 设备数量为奇数 ({len(mlag_hosts)})，无法配对: {mlag_hosts}"
        )
    errors.extend(duplicate_errors)
    errors.extend(port_errors)
    return errors


def _resolve_device_csv_template(
        hostname, row_type, csv_template, mapped, errors):
    """Select an explicit CSV/template-map role without hostname guessing."""
    csv_has = csv_template and not _csv_na(csv_template)
    tmpl_has = bool(mapped)
    template = _select_device_template(csv_template, mapped)
    if (csv_has and tmpl_has and
            csv_template.strip().lower() != mapped.strip().lower()):
        print(
            f"  [INFO] {hostname}: devices_config.csv 模板 {csv_template!r} "
            f"覆盖 devices_template 默认值 {mapped!r}"
        )
    if not template:
        errors.append(
            f"  {hostname}: type={row_type} 必须在 devices_config.csv "
            "或 devices_template 中显式指定模板，已禁止按 hostname 自动猜测"
        )
        return None
    if template == "mini":
        return template
    resolved_tmpl_file, is_exact = _best_template(template, hostname)
    if not is_exact:
        errors.append(
            f"  {hostname}: 指定模板 '{template}.yaml.j2' 不存在"
            + (f"（最接近: {resolved_tmpl_file[:-len('.yaml.j2')]}）" if resolved_tmpl_file else "")
        )
        return None
    return resolved_tmpl_file[: -len(".yaml.j2")]


def _new_device_csv_record(
        row, hostname, template, lineno, schema_version, vrl_col,
        errors, source_lines):
    """Initialize one device with stable VRF shape and parsed VRL setting."""
    # vrfs denotes business VRFs beyond default/mgmt; always retain [] shape.
    dev = {
        "template": template,
        "hostname": hostname,
        "vrfs": [],
        "_project_schema_version": schema_version,
    }
    source_lines[hostname] = lineno
    try:
        dev["vrl"] = _csv_vrl_enabled(
            row[vrl_col] if vrl_col is not None else ""
        )
    except ValueError as exc:
        errors.append(f"  {hostname}: {exc}")
        return None
    return dev


def _apply_device_csv_bgp_fields(row, fixed, hostname, dev, port_errors):
    """Parse the row's BGP ASN and neighbors before bond/VRF groups."""
    dev["bgp_asn"] = (
        _csv_to_int(row[fixed["bgp_asn"]])
        if not _csv_na(row[fixed["bgp_asn"]]) else None
    )
    if not _csv_na(row[fixed["bgp_ports"]]):
        dev["bgp_neighbors"] = _csv_expand_ports(
            row[fixed["bgp_ports"]],
            f"{hostname}.bgp_ports", port_errors,
        )


def _apply_project_device_runtime_fields(
        devices_data, global_data, native_svi_link_mac,
        dhcp_server_catalog, errors):
    """Derive each generated device's VRL, SVI/VRR and DHCP relay fields."""
    if errors:
        return
    for hostname, dev in devices_data.items():
        if dev.get("source_yaml_b64") or dev.get("template") == "mini":
            continue
        if dev.get("vrl"):
            vrl_render = global_data["vrl_render"]
            if not vrl_render["imports"]:
                errors.append(
                    f"  {hostname}: vrl=true，但 01-global.yaml 未配置 vrl"
                )
                continue
            device_vrfs = {
                vrf.get("evpn_vrf") for vrf in dev.get("vrfs", [])
                if vrf.get("evpn_vrf")
            }
            missing_vrfs = sorted(set(vrl_render["vrfs"]) - device_vrfs)
            if missing_vrfs:
                errors.append(
                    f"  {hostname}: vrl=true，但设备缺少参与 leaking 的 VRF："
                    + ", ".join(missing_vrfs)
                )
                continue
        try:
            dev["svi_vrr_support"] = _resolve_device_svi_vrr_support(
                dev, native_svi_link_mac=native_svi_link_mac,
            )
            dev["dhcp_relays"] = _resolve_device_dhcp_relays(
                dev, dhcp_server_catalog,
                native_svi_link_mac=native_svi_link_mac,
            )
        except ValueError as exc:
            errors.append(f"  {hostname}: SVI/VRR/DHCP relay 配置: {exc}")
            continue


def _validate_project_duplicates_and_profiles(devices_data, mac_map, errors):
    """Stop on duplicate identities before attaching authoritative profiles."""
    duplicate_errors = _collect_duplicate_value_errors(
        devices_data, mac_map, errors,
    )
    if duplicate_errors:
        print("[ERROR] 02-devices_config.csv 中存在重复值，请修正后重新运行：")
        for error in duplicate_errors:
            print(error)
        sys.exit(1)
    # Profile authority must be current before the intermediate model is staged.
    try:
        _attach_splitter_profiles(devices_data)
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)


def _finalize_device_csv_publication(global_data, devices_data):
    """Discard CSV-only provenance before atomically publishing devices."""
    for dev in devices_data.values():
        for vrf in dev.get("vrfs", []):
            for l2 in vrf.get("l2vlans", []):
                l2.pop("_csv_source", None)
    _publish_devices_yaml(global_data, devices_data)
    print(f"Generated {DEVICES_FILE}: {len(global_data)} global keys, {len(devices_data)} devices")


def _ingest_device_csv_row(
        raw, lineno, header_width, schema_version, context, tmpl_map,
        devices_data, dup_errs, port_errors, mac_map, source_lines,
        skipped_excluded, hostname_owners):
    """Apply one validated CSV row without owning the project-wide flow."""
    layout = context["layout"]
    triaged = _triage_device_csv_row(
        raw, lineno, header_width, schema_version,
        context["type_col"], dup_errs, skipped_excluded, hostname_owners,
        method_index=layout.config_method_index,
        base_indices=layout.base_indices,
        has_source_metadata=layout.has_source_metadata,
    )
    if triaged is None:
        return
    row, row_type, hostname, csv_template = triaged[:4]
    config_method = triaged[4] if len(triaged) == 5 else None
    template = _resolve_device_csv_template(
        hostname, row_type, csv_template,
        tmpl_map.get(hostname.lower()), dup_errs,
    )
    if template is None:
        return
    dev = _new_device_csv_record(
        row, hostname, template, lineno, schema_version,
        context["vrl_col"], dup_errs, source_lines,
    )
    if dev is None:
        return
    if config_method is not None:
        dev["config_method"] = config_method
    receipt = _apply_source_yaml_metadata(
        row, hostname, dev, context, dup_errs,
    )
    if receipt is not None:
        if receipt:
            devices_data[hostname] = dev
        return
    _populate_device_csv_interfaces(
        row, hostname, dev, mac_map, base_indices=layout.base_indices,
    )
    if template == "mini":
        dev["vrl"] = False
        dev["_mini_family"] = "spx" if row_type in {"spx", "spx_leaf", "spx_spine"} else "eth"
        devices_data[hostname] = dev
        return
    ordinary_groups = []
    if schema_version == 2:
        ordinary_groups = _parse_v2_ordinary_vlan_groups(
            row, layout, hostname, lineno, dup_errs,
        )
        if ordinary_groups is None:
            return
    elif template in _SIMPLE_TEMPLATES:
        if not _apply_v1_simple_vlan_fields(
                row, hostname, dev, dup_errs, port_errors,
                v1_vlan_indices=layout.v1_vlan_indices):
            return
    _apply_device_csv_bgp_fields(
        row, context["fixed"], hostname, dev, port_errors,
    )
    bond_groups = _parse_device_csv_bond_groups(
        row, context["fixed"], schema_version, template, hostname, lineno,
        dev, dup_errs, port_errors,
    )
    if bond_groups is None:
        return
    if not _apply_device_csv_vrfs(
            row, schema_version, template, hostname, lineno,
            context["evpn_group_count"], context["evpn_base"],
            context["evpn_width"], ordinary_groups, bond_groups,
            dev, dup_errs, evpn_group_starts=layout.evpn_group_starts):
        return
    devices_data[hostname] = dev


def _generate_devices_yaml():
    """Read 02-devices_config.csv + 01-global.yaml and write 91-devices.yaml."""
    (
        _tmpl_map, global_data, schema_version, native_svi_link_mac,
        v2_vrr_policy, v2_mlag_policy, dhcp_server_catalog,
    ) = _prepare_devices_generation_globals()

    devices_data = {}
    _dup_errs = []
    _port_errors = []
    _mac_map = {}   # eth0_mac → [hostname, ...]（CSV col 5，解析时收集）
    _hostname_owners = {}
    _source_lines = {}

    try:
        _csv_f = open(_CSV_FILE, newline="", encoding="utf-8")
    except FileNotFoundError:
        print(f"[ERROR] 找不到配置文件: {_CSV_FILE}"); sys.exit(1)

    skipped_excluded = {}
    with _csv_f as f:
        reader   = csv.reader(f)
        header   = next(reader, [])
        try:
            context = _device_csv_header_context(header, schema_version)
        except ValueError as exc:
            print(f"[ERROR] {_CSV_FILE} 列结构无效：{exc}")
            sys.exit(1)
        for lineno, raw in enumerate(reader, start=2):
            _ingest_device_csv_row(
                raw, lineno, len(header), schema_version, context,
                _tmpl_map, devices_data, _dup_errs, _port_errors,
                _mac_map, _source_lines, skipped_excluded, _hostname_owners,
            )

    if skipped_excluded:
        excluded_summary = ", ".join(
            f"type={device_type}: {count}"
            for device_type, count in sorted(skipped_excluded.items())
        )
        print(
            f"[INFO] 已忽略 {sum(skipped_excluded.values())} 行显式排除设备"
            f"（{excluded_summary}），不生成配置"
        )

    # Same-named VRFs are a project-wide object: validate their explicit L3
    # identifiers and fill omissions before resolving DHCP upstream interfaces.
    _dup_errs.extend(_validate_and_inherit_project_vrfs(devices_data))
    if schema_version == 2:
        _apply_project_v2_vrr_routes(
            devices_data, v2_vrr_policy, _dup_errs,
        )
    _apply_project_device_runtime_fields(
        devices_data, global_data, native_svi_link_mac,
        dhcp_server_catalog, _dup_errs,
    )
    # MLAG attributes
    mlag_global   = global_data.get("mlag") or {}
    mlag_hosts = _apply_project_mlag_attributes(
        devices_data, mlag_global, v2_mlag_policy, schema_version, _dup_errs,
    )

    _validate_project_duplicates_and_profiles(
        devices_data, _mac_map, _dup_errs,
    )

    _errs = _collect_project_device_errors(
        devices_data, schema_version, _source_lines, mlag_hosts,
        _dup_errs, _port_errors,
    )

    if _errs:
        print("[ERROR] 02-devices_config.csv 中存在格式错误，请修正后重新运行：")
        for e in _errs:
            print(e)
        sys.exit(1)

    _finalize_device_csv_publication(global_data, devices_data)


def _template_requires_lo_ip(templates_dir, template_hint) -> bool:
    """Return True when a built-in Cumulus `.yaml.j2` template unconditionally renders `d.lo_ip`."""
    if not templates_dir or not os.path.isdir(templates_dir):
        return False
    cleaned = str(template_hint or "").strip()
    if not cleaned or cleaned == "mini":
        return False
    if cleaned.endswith(".yaml.j2"):
        cand_path = os.path.join(templates_dir, cleaned)
    else:
        cand_path = os.path.join(templates_dir, f"{cleaned}.yaml.j2")
    if not os.path.isfile(cand_path):
        try:
            best_name, _ = _best_template(cleaned, "")
            cand_path = os.path.join(templates_dir, best_name)
        except Exception:
            return False
    try:
        with open(cand_path, encoding="utf-8") as fh:
            txt = fh.read()
    except OSError:
        return False
    return "d.lo_ip" in txt and not bool(re.search(r"\{%-?\s*if\s+[^%]*\bd\.lo_ip\b", txt))

def _bond_sort_key(name: str) -> list:
    return [int(x) for x in re.findall(r'\d+', name)]


def _expand_swp_range(spec: str) -> list:
    """Expand a strict slash-separated list of ``swpN``/``swpN-M``/``swpNsK`` tokens (`BUG-12`)."""
    value = str(spec or '').strip()
    if not value:
        return []

    members = []
    seen = set()
    plain_parents = set()
    breakout_parents = set()
    max_members = 4096
    token_pattern = re.compile(
        r'^swp([1-9]\d*)(?:-([1-9]\d*))?(?:s([0-7])(?:-([0-7]))?)?$'
    )
    for raw_token in value.split('/'):
        token = raw_token.strip()
        if not token:
            raise ValueError("peerlink_ports 包含空 token")
        match = token_pattern.fullmatch(token)
        if match is None:
            raise ValueError(
                "peerlink_ports 仅支持 swpN、swpN-M 或分拆子口 swpNs0..7，以 / 分隔："
                f"{token!r}"
            )
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if end < start:
            raise ValueError(f"peerlink_ports 范围倒序：{token!r}")
        sub_raw = match.group(3)
        if sub_raw is not None:
            sub_start = int(sub_raw)
            sub_end = int(match.group(4) if match.group(4) is not None else sub_start)
            if sub_end < sub_start:
                raise ValueError(f"peerlink_ports 子口范围倒序：{token!r}")
            count_add = (end - start + 1) * (sub_end - sub_start + 1)
            if len(members) + count_add > max_members:
                raise ValueError(
                    "peerlink_ports 展开后接口数量超过安全上限 "
                    f"{max_members}"
                )
            for number in range(start, end + 1):
                parent = f"swp{number}"
                if parent in plain_parents:
                    raise ValueError(f"peerlink_ports 物理口与分拆子口冲突：{parent}")
                breakout_parents.add(parent)
                for sub in range(sub_start, sub_end + 1):
                    member = f"{parent}s{sub}"
                    if member in seen:
                        raise ValueError(f"peerlink_ports 接口重复：{member}")
                    seen.add(member)
                    members.append(member)
        else:
            if len(members) + end - start + 1 > max_members:
                raise ValueError(
                    "peerlink_ports 展开后接口数量超过安全上限 "
                    f"{max_members}"
                )
            for number in range(start, end + 1):
                member = f"swp{number}"
                if member in breakout_parents:
                    raise ValueError(f"peerlink_ports 物理口与分拆子口冲突：{member}")
                plain_parents.add(member)
                if member in seen:
                    raise ValueError(f"peerlink_ports 接口重复：{member}")
                seen.add(member)
                members.append(member)
    return members


def _bond_id(name: str) -> int:
    """Concatenate all digit groups from bond name: bond1s0 → 10, bond29 → 29."""
    return int(''.join(re.findall(r'\d+', name)))


def _bond_member(name: str) -> str:
    return name.replace('bond', 'swp', 1)


def _compress_vlan_ids(vlan_ids) -> str:
    """Compress only consecutive VLAN IDs, preserving gaps as comma lists."""
    values = sorted(set(int(vlan_id) for vlan_id in vlan_ids))
    ranges = []
    start = end = values[0]
    for vlan_id in values[1:]:
        if vlan_id == end + 1:
            end = vlan_id
            continue
        ranges.append(str(start) if start == end else f'{start}-{end}')
        start = end = vlan_id
    ranges.append(str(start) if start == end else f'{start}-{end}')
    return ','.join(ranges)


def _breakout_info(device: dict, parent: str, max_sub: int, *, observed_subs=None) -> tuple:
    """P2P profile owns mode; uncabled full power-of-2 subport ranges (`s0-1`/`s0-3`/`s0-7`) infer mode."""
    profiles = device.get("splitter_profiles", {})
    has_explicit = isinstance(profiles, dict) and parent in profiles
    profile = profiles.get(parent) if has_explicit else None
    count = {"1to2": 2, "1to4": 4, "1to8": 8}.get(profile) if isinstance(profile, str) else None
    if count is None and not has_explicit and observed_subs is not None:
        if observed_subs == {0, 1}:
            count = 2
            profile = "1to2"
        elif observed_subs == {0, 1, 2, 3}:
            count = 4
            profile = "1to4"
        elif observed_subs == {0, 1, 2, 3, 4, 5, 6, 7}:
            count = 8
            profile = "1to8"
    if count is None:
        raise ValueError(
            f"splitter profile missing/invalid for {parent}; rerun P2P before generation"
        )
    if not 0 <= max_sub < count:
        raise ValueError(f"splitter profile {parent}={profile} cannot contain lane s{max_sub}")
    return count, 8 // count


def _merge_overlapping_breakout_parents(parent_swps, bgp_uplink_parents):
    """Render a physical breakout parent once when lane roles are mixed.

    A physical cage can legitimately use some lanes for routed BGP links and
    other lanes for a server-facing bond or direct VLAN.  Templates render the
    two parent maps in separate loops, so leaving the same parent in both maps
    creates a duplicate YAML key. Keep the authoritative mode unchanged in
    ``parent_swps`` and remove only the duplicate
    parent declaration from the BGP map.  Exact BGP child interfaces remain in
    ``bgp_neighbors`` and are still used by uplink tracking and BGP rendering.
    """
    for swp_name in sorted(
        set(parent_swps).intersection(bgp_uplink_parents),
        key=_bond_sort_key,
    ):
        parent = parent_swps[swp_name]
        bgp_parent = bgp_uplink_parents.pop(swp_name)
        if any(parent.get(key) != bgp_parent.get(key)
               for key in ("breakout", "lanes", "subs")):
            raise ValueError(f"conflicting splitter profile metadata for {swp_name}")


def _device_bridge_vlan_selectors(device):
    """Return one normalized selector covering every rendered bridge VLAN."""
    vlan_ids = set()

    def add(value):
        selector = str(value or "").strip()
        if not selector:
            return
        _single, _normalized, values = _csv_parse_numeric_selector(
            selector,
            field="bridge VLAN",
            minimum=1,
            maximum=4094,
        )
        vlan_ids.update(values)

    # The legacy oobofoob-spine v1 shape renders only d.vlan_id into its
    # global bridge.  Schema v2 uses the normalized repeated VLAN groups.
    template = str(device.get("template") or "").strip().casefold()
    if (template == "oobofoob-spine"
            and device.get("_project_schema_version", 1) == 1):
        if device.get("vlan_id") is not None:
            add(device["vlan_id"])
        return [_compress_vlan_ids(vlan_ids)] if vlan_ids else []

    for vrf in device.get("vrfs", []):
        if not isinstance(vrf, dict):
            continue
        for l2 in vrf.get("l2vlans", []):
            if not isinstance(l2, dict):
                continue
            vlan_id = l2.get("vlan_id")
            if vlan_id is not None:
                add(vlan_id)
                continue
            selector = l2.get("vlan_spec")
            if not selector and l2.get("vlan_ids"):
                selector = _compress_vlan_ids(l2["vlan_ids"])
            add(selector)

    if not vlan_ids and device.get("vlan_id") is not None:
        add(device["vlan_id"])
    return [_compress_vlan_ids(vlan_ids)] if vlan_ids else []


def _check_peerlink_port_conflicts(peerlink_members, other_ports):
    """Reject duplicate or parent/breakout-subport conflicts with peerlink_ports (`BUG-12`)."""
    if not peerlink_members:
        return
    peer_set = set(peerlink_members)
    peer_plain = {p for p in peer_set if re.fullmatch(r'swp\d+', p)}
    peer_sub_parents = {
        f"swp{m.group(1)}"
        for p in peer_set
        for m in [re.match(r'^swp(\d+)s(\d+)$', p)]
        if m is not None
    }
    for other in other_ports:
        if not isinstance(other, str) or other == 'peerlink.4094':
            continue
        if other in peer_set:
            raise ValueError(f"peerlink_ports 接口与其他业务端口重复冲突：{other}")
        m_sub = re.match(r'^swp(\d+)s(\d+)$', other)
        if m_sub:
            parent = f"swp{m_sub.group(1)}"
            if parent in peer_plain:
                raise ValueError(f"peerlink_ports 物理口 {parent} 与业务分拆子口 {other} 冲突")
        elif other in peer_sub_parents:
            raise ValueError(f"peerlink_ports 分拆子口父接口 {other} 与非分拆业务口冲突")


def preprocess_device(dev: dict) -> dict:
    """Compute computed_bonds / parent_swps / member_swps from bond_list data."""
    bond_types = _device_bond_types(dev)
    _validate_device_bond_types(bond_types)
    bond_vlans: dict = {}
    bond_attrs: dict = {}
    direct_port_vlans: dict = {}
    bond_native: dict = {}
    direct_port_native: dict = {}

    def record_native(target, name, vlan_id):
        previous = target.get(name)
        if previous is not None and previous != vlan_id:
            raise ValueError(
                f"接口 {name} 同时配置了多个 native VLAN：{previous}, {vlan_id}"
            )
        target[name] = vlan_id

    for vrf in dev.get('vrfs', []):
        for l2 in vrf.get('l2vlans', []):
            vlan_ids = l2.get('vlan_ids')
            if vlan_ids is None:
                vlan_ids = [l2['vlan_id']] if l2.get('vlan_id') is not None else []
            if not vlan_ids:
                continue
            native_vlan = None
            if l2.get('native'):
                if len(vlan_ids) != 1:
                    raise ValueError("native VLAN 必须是单个 VLAN ID")
                native_vlan = vlan_ids[0]
            for port in l2.get('vlan_ports', []):
                if isinstance(port, str):
                    direct_port_vlans.setdefault(port, [])
                    for vid in vlan_ids:
                        if vid not in direct_port_vlans[port]:
                            direct_port_vlans[port].append(vid)
                    if native_vlan is not None:
                        record_native(direct_port_native, port, native_vlan)
                    continue
                if not isinstance(port, dict) or 'bonds' not in port:
                    continue
                bd = port['bonds']
                btype = bd.get('type', 'evpn_multihoming')
                for bn in bd.get('bond_list', []):
                    bond_vlans.setdefault(bn, [])
                    for vid in vlan_ids:
                        if vid not in bond_vlans[bn]:
                            bond_vlans[bn].append(vid)
                    if native_vlan is not None:
                        record_native(bond_native, bn, native_vlan)
                    if bn not in bond_attrs:
                        bond_attrs[bn] = {
                            'type':        btype,
                            'mac_address': bd.get('mac-address', ''),
                            'lacp_bypass': bd.get('lacp-bypass', 'enabled') == 'enabled',
                        }

    legacy_vlan_ids = dev.get('vlan_ids')
    if legacy_vlan_ids is None:
        legacy_vlan_ids = [dev['vlan_id']] if dev.get('vlan_id') is not None else []
    legacy_vlan_bonds = set(dev.get('legacy_vlan_bonds', []))
    for port in dev.get('vlan_ports', []):
        direct_port_vlans.setdefault(port, [])
        for vlan_id in legacy_vlan_ids:
            if vlan_id not in direct_port_vlans[port]:
                direct_port_vlans[port].append(vlan_id)
    for bg in dev.get('bond_groups', []):
        btype = bg.get('type', 'localbond')
        for bn in bg.get('bond_list', []):
            if (dev.get('_project_schema_version') == 2
                    and bn not in bond_vlans):
                # In v2, vlan_ports is the sole attachment source.  A declared
                # but unused bond profile is inert; never attach the first VLAN
                # implicitly as the v1 compatibility path did.
                continue
            bond_vlans.setdefault(bn, [])
            # vlan_id is a legacy single-VLAN compatibility field.  Explicit
            # vlan_ports assignments are authoritative.  If legacy vlan_ports
            # names bonds, apply the selector only to those bonds; otherwise
            # retain the old fallback for otherwise unassigned bonds.
            use_legacy = (bn in legacy_vlan_bonds if legacy_vlan_bonds
                          else not bond_vlans[bn])
            if use_legacy:
                for vlan_id in legacy_vlan_ids:
                    if vlan_id not in bond_vlans[bn]:
                        bond_vlans[bn].append(vlan_id)
            if bn not in bond_attrs:
                bond_attrs[bn] = {
                    'type':        btype,
                    'mac_address': bg.get('mac-address', ''),
                    'lacp_bypass': bg.get('lacp-bypass', 'enabled') == 'enabled',
                }

    dev = dict(dev)
    dev['is_mlag'] = 'mlag' in bond_types
    dev['bridge_vlan_selectors'] = _device_bridge_vlan_selectors(dev)
    dev.setdefault('bgp_neighbors', [])
    dev['computed_vlan_ports'] = []
    for port in sorted(direct_port_vlans, key=_bond_sort_key):
        vlans = sorted(direct_port_vlans[port])
        if not vlans:
            continue
        native_vlan = direct_port_native.get(port)
        dev['computed_vlan_ports'].append({
            'name': port,
            'vlan_mode': ('access' if len(vlans) == 1 and native_vlan is None
                          else 'trunk'),
            'vlan_access': (vlans[0]
                            if len(vlans) == 1 and native_vlan is None else None),
            'vlan_native': native_vlan,
            'vlan_trunk_range': (_compress_vlan_ids(vlans)
                                 if len(vlans) > 1 or native_vlan is not None
                                 else None),
        })
    dev['computed_vlan_port_names'] = {
        item['name'] for item in dev['computed_vlan_ports']
    }
    observed_subs_by_parent: dict = {}

    def _record_subport_token(tok_str):
        m_sub = re.match(r'^swp(\d+)s(\d+)$', str(tok_str))
        if m_sub:
            observed_subs_by_parent.setdefault(f"swp{m_sub.group(1)}", set()).add(int(m_sub.group(2)))

    for p_tok in direct_port_vlans:
        _record_subport_token(p_tok)
    for nbr_tok in dev.get('bgp_neighbors', []):
        if nbr_tok != 'peerlink.4094':
            _record_subport_token(nbr_tok)
    for bg_item in dev.get('bond_groups', []):
        if isinstance(bg_item, dict):
            for b_tok in bg_item.get('bond_list', ()):
                if re.match(r'^bond\d+s\d+$', str(b_tok)):
                    _record_subport_token(_bond_member(str(b_tok)))
                elif re.fullmatch(r'(?:bond\d+s\d+){2,}', str(b_tok)):
                    for b_num, s_num in re.findall(r'bond(\d+)s(\d+)', str(b_tok)):
                        observed_subs_by_parent.setdefault(f"swp{b_num}", set()).add(int(s_num))
    for b_tok in bond_vlans:
        if re.match(r'^bond\d+s\d+$', str(b_tok)):
            _record_subport_token(_bond_member(str(b_tok)))
        elif re.fullmatch(r'(?:bond\d+s\d+){2,}', str(b_tok)):
            for b_num, s_num in re.findall(r'bond(\d+)s(\d+)', str(b_tok)):
                observed_subs_by_parent.setdefault(f"swp{b_num}", set()).add(int(s_num))
    pp_early = dev.get('peerlink_ports', '') or ''
    if pp_early:
        try:
            for pm_early in _expand_swp_range(pp_early):
                _record_subport_token(pm_early)
        except Exception:
            pass

    if not bond_vlans:
        dev.setdefault('computed_bonds', [])
        direct_parent_maxsub = {}
        for port in direct_port_vlans:
            match = re.match(r'^swp(\d+)s(\d+)$', port)
            if match:
                swp_name = f"swp{match.group(1)}"
                sub = int(match.group(2))
                direct_parent_maxsub[swp_name] = max(
                    direct_parent_maxsub.get(swp_name, 0), sub
                )
        dev['parent_swps'] = {}
        for swp_name in sorted(direct_parent_maxsub, key=_bond_sort_key):
            count, lanes = _breakout_info(
                dev, swp_name, direct_parent_maxsub[swp_name],
                observed_subs=observed_subs_by_parent.get(swp_name),
            )
            dev['parent_swps'][swp_name] = {
                'breakout': count,
                'lanes': lanes,
                'subs': list(range(count)),
            }
        dev.setdefault('member_swps', [])
        dev['bgp_plain_uplinks']  = []
        dev['bgp_uplink_parents'] = {}
        dev['peerlink_member_list'] = []
        bgp_parent_maxsub: dict = {}
        for nbr in dev.get('bgp_neighbors', []):
            if nbr == 'peerlink.4094':
                continue
            m = re.match(r'^swp(\d+)s(\d+)$', nbr)
            if m:
                parent = f"swp{m.group(1)}"
                sub = int(m.group(2))
                bgp_parent_maxsub[parent] = max(bgp_parent_maxsub.get(parent, 0), sub)
            else:
                dev['bgp_plain_uplinks'].append(nbr)
        # Uplink tracking is injected from the exact BGP neighbor set after
        # rendering.  Parent breakout metadata must never mark unused lanes.
        evpn_cfg = None
        for swp_name in sorted(bgp_parent_maxsub.keys(), key=_bond_sort_key):
            count, lanes = _breakout_info(
                dev, swp_name, bgp_parent_maxsub[swp_name],
                observed_subs=observed_subs_by_parent.get(swp_name),
            )
            is_evpn = (evpn_cfg == "all") or (isinstance(evpn_cfg, set) and swp_name in evpn_cfg)
            dev['bgp_uplink_parents'][swp_name] = {
                'breakout': count, 'lanes': lanes,
                'subs': list(range(count)), 'evpn_uplink': is_evpn,
            }
        _merge_overlapping_breakout_parents(
            dev['parent_swps'], dev['bgp_uplink_parents'],
        )
        pp = dev.get('peerlink_ports', '') or ''
        dev['peerlink_member_list'] = _expand_swp_range(pp) if pp else []
        _check_peerlink_port_conflicts(
            dev['peerlink_member_list'],
            [*direct_port_vlans.keys(), *dev.get('bgp_neighbors', [])],
        )
        for pm in dev['peerlink_member_list']:
            m_pm = re.match(r'^swp(\d+)s(\d+)$', pm)
            if m_pm:
                p_name = f"swp{m_pm.group(1)}"
                p_obs = observed_subs_by_parent.get(p_name)
                if p_name in (dev.get('splitter_profiles') or {}) or p_obs in ({0, 1}, {0, 1, 2, 3}, {0, 1, 2, 3, 4, 5, 6, 7}):
                    p_sub = int(m_pm.group(2))
                    count, lanes = _breakout_info(dev, p_name, p_sub, observed_subs=p_obs)
                    dev['parent_swps'].setdefault(p_name, {
                        'breakout': count, 'lanes': lanes, 'subs': list(range(count)),
                    })
        return dev

    computed_bonds = []
    parent_swp_maxsub: dict = {}
    member_swps: list = []

    # Direct VLAN breakout children need the parent breakout declaration too.
    # Previously only bond members contributed to parent_swps, so a rendered
    # swp3s0 could be referenced without first creating swp3 in breakout mode.
    for port in direct_port_vlans:
        match = re.match(r'^swp(\d+)s(\d+)$', port)
        if match:
            swp_name = f"swp{match.group(1)}"
            sub = int(match.group(2))
            parent_swp_maxsub[swp_name] = max(
                parent_swp_maxsub.get(swp_name, 0), sub
            )

    derived_id_names = {}
    for bond_name in bond_vlans:
        if bond_attrs[bond_name]['type'] == 'localbond':
            continue
        derived_id_names.setdefault(_bond_id(bond_name), set()).add(bond_name)
    collisions = [
        (bond_id, sorted(names, key=lambda name: (name.casefold(), name)))
        for bond_id, names in derived_id_names.items()
        if len(names) > 1
    ]
    if collisions:
        details = "; ".join(
            f"ID {bond_id}: {', '.join(names)}"
            for bond_id, names in sorted(collisions)
        )
        raise ValueError(f"同一设备的 bond 派生 ID 冲突：{details}")

    for bn in sorted(bond_vlans.keys(), key=_bond_sort_key):
        attrs = bond_attrs[bn]
        btype = attrs['type']
        vlans = sorted(bond_vlans[bn])

        native_vlan = bond_native.get(bn)
        if len(vlans) == 1 and native_vlan is None:
            vlan_mode, vlan_access, vlan_trunk_range = 'access', vlans[0], None
        else:
            vlan_mode, vlan_access = 'trunk', None
            vlan_trunk_range = _compress_vlan_ids(vlans)

        if btype == 'localbond':
            if re.fullmatch(r'bond\d+(?:b\d+)+', bn):
                members = [f"swp{number}" for number in re.findall(r'\d+', bn)]
            elif re.match(r'^bond\d+[a-zA-Z]\d+$', bn):
                members = [_bond_member(bn)]
            else:
                nums = re.findall(r'\d+', bn)
                members = [f'swp{n}' for n in nums]
            computed_bonds.append({
                'name':             bn,
                'members':          members,
                'type':             btype,
                'vlan_mode':        vlan_mode,
                'vlan_access':      vlan_access,
                'vlan_native':      native_vlan,
                'vlan_trunk_range': vlan_trunk_range,
            })
        else:
            member = _bond_member(bn)
            bid = _bond_id(bn)
            computed_bonds.append({
                'name':             bn,
                'member':           member,
                'id':               bid,
                'type':             btype,
                'mac_address':      attrs['mac_address'],
                'lacp_bypass':      attrs['lacp_bypass'],
                'vlan_mode':        vlan_mode,
                'vlan_access':      vlan_access,
                'vlan_native':      native_vlan,
                'vlan_trunk_range': vlan_trunk_range,
            })
            m = re.match(r'^swp(\d+)s(\d+)$', member)
            if m:
                swp_name = f"swp{m.group(1)}"
                sub = int(m.group(2))
                parent_swp_maxsub[swp_name] = max(parent_swp_maxsub.get(swp_name, 0), sub)
            else:
                if member not in member_swps:
                    member_swps.append(member)

    parent_swps = {}
    for swp_name in sorted(parent_swp_maxsub.keys(), key=_bond_sort_key):
        count, lanes = _breakout_info(
            dev, swp_name, parent_swp_maxsub[swp_name],
            observed_subs=observed_subs_by_parent.get(swp_name),
        )
        parent_swps[swp_name] = {
            'breakout': count,
            'lanes':    lanes,
            'subs':     list(range(count)),
        }

    dev['computed_bonds'] = computed_bonds
    dev['parent_swps']    = parent_swps
    dev['member_swps']    = member_swps

    bgp_plain_uplinks: list = []
    bgp_parent_maxsub: dict = {}
    for nbr in dev.get('bgp_neighbors', []):
        if nbr == 'peerlink.4094':
            continue
        m = re.match(r'^swp(\d+)s(\d+)$', nbr)
        if m:
            parent = f"swp{m.group(1)}"
            sub = int(m.group(2))
            bgp_parent_maxsub[parent] = max(bgp_parent_maxsub.get(parent, 0), sub)
        else:
            bgp_plain_uplinks.append(nbr)

    # Uplink tracking is injected from the exact BGP neighbor set after
    # rendering.  Parent breakout metadata must never mark unused lanes.
    evpn_cfg = None
    bgp_uplink_parents: dict = {}
    for swp_name in sorted(bgp_parent_maxsub.keys(), key=_bond_sort_key):
        count, lanes = _breakout_info(
            dev, swp_name, bgp_parent_maxsub[swp_name],
            observed_subs=observed_subs_by_parent.get(swp_name),
        )
        is_evpn = (evpn_cfg == "all") or (isinstance(evpn_cfg, set) and swp_name in evpn_cfg)
        bgp_uplink_parents[swp_name] = {
            'breakout':    count,
            'lanes':       lanes,
            'subs':        list(range(count)),
            'evpn_uplink': is_evpn,
        }

    _merge_overlapping_breakout_parents(parent_swps, bgp_uplink_parents)

    dev['bgp_plain_uplinks']  = bgp_plain_uplinks
    dev['bgp_uplink_parents'] = bgp_uplink_parents

    pp = dev.get('peerlink_ports', '') or ''
    dev['peerlink_member_list'] = _expand_swp_range(pp) if pp else []
    bond_member_ports = []
    for cb in computed_bonds:
        if cb.get('type') == 'localbond':
            bond_member_ports.extend(cb.get('members') or ())
        elif cb.get('member'):
            bond_member_ports.append(cb['member'])
    _check_peerlink_port_conflicts(
        dev['peerlink_member_list'],
        [*direct_port_vlans.keys(), *bond_member_ports, *dev.get('bgp_neighbors', [])],
    )
    for pm in dev['peerlink_member_list']:
        m_pm = re.match(r'^swp(\d+)s(\d+)$', pm)
        if m_pm:
            p_name = f"swp{m_pm.group(1)}"
            p_obs = observed_subs_by_parent.get(p_name)
            if p_name in (dev.get('splitter_profiles') or {}) or p_obs in ({0, 1}, {0, 1, 2, 3}, {0, 1, 2, 3, 4, 5, 6, 7}):
                p_sub = int(m_pm.group(2))
                count, lanes = _breakout_info(dev, p_name, p_sub, observed_subs=p_obs)
                parent_swps.setdefault(p_name, {
                    'breakout': count, 'lanes': lanes, 'subs': list(range(count)),
                })

    return dev


def _expected_active_bond_descriptors(device):
    """Return immutable schema-v2 intent consumed by the final render gate."""
    prepared = preprocess_device(copy.deepcopy(device))
    template = str(prepared.get("template") or "").strip().casefold()
    peerlink_members = tuple(prepared.get("peerlink_member_list") or ())
    descriptors = []
    for bond in prepared.get("computed_bonds", ()):
        if not isinstance(bond, dict):
            raise ValueError("computed_bonds 中的 bond descriptor 必须是 mapping")
        mode = str(bond.get("type") or "").strip().casefold()
        descriptor = {
            "name": str(bond.get("name") or ""),
            "type": mode,
            "vlan_mode": bond.get("vlan_mode"),
            "vlan_access": bond.get("vlan_access"),
            "vlan_native": bond.get("vlan_native"),
            "vlan_trunk_range": bond.get("vlan_trunk_range"),
            "template": template,
            "peerlink_members": peerlink_members,
        }
        if mode == "localbond":
            descriptor["members"] = tuple(bond.get("members") or ())
        elif mode in {"mlag", "evpn_multihoming"}:
            descriptor.update({
                "member": bond.get("member"),
                "id": bond.get("id"),
                "mac_address": str(bond.get("mac_address") or "").strip(),
            })
        else:
            raise ValueError(f"computed bond type 不受支持：{mode!r}")
        descriptors.append(descriptor)
    if prepared.get("_project_schema_version") == 2:
        declared = {
            str(name)
            for group in prepared.get("bond_groups", ())
            if isinstance(group, dict)
            for name in group.get("bond_list", ())
        }
        rendered = {descriptor["name"] for descriptor in descriptors}
        if declared != rendered:
            raise ValueError(
                "schema v2 active bond 未关联可渲染的 VLAN attachment；"
                f"未生成 render descriptor={sorted(declared - rendered)!r}，"
                f"额外={sorted(rendered - declared)!r}"
            )
    return tuple(descriptors)


def _load_eth_device_aliases(*, dot_file=None):
    """Locate and parse optional `04-device-aliases.csv` for ETH P2P/DOT resolution."""
    repo_root = Path(REPOSITORY_ROOT).resolve()
    candidate_dirs = []
    if _CSV_FILE:
        csv_path = Path(os.path.abspath(_CSV_FILE))
        parent = csv_path.parent
        if parent.name.startswith(".load-inventory-"):
            candidate_dirs.append(parent.parent)
        candidate_dirs.append(parent)
        try:
            resolved_parent = csv_path.resolve().parent
        except OSError:
            resolved_parent = None
        if resolved_parent is not None:
            candidate_dirs.append(resolved_parent)
    if dot_file:
        dot_parent = Path(os.path.abspath(dot_file)).parent
        candidate_dirs.append(dot_parent)
        if dot_parent.name in {"output-p2p", "99-output-p2p"}:
            candidate_dirs.append(dot_parent.parent)
    for p2p_dir in (P2P_OUTPUT_DIR, P2P_INPUT_DIR):
        if not p2p_dir:
            continue
        abs_p2p = Path(os.path.abspath(p2p_dir))
        candidate_dirs.append(abs_p2p)
        if abs_p2p.name in {"output-p2p", "99-output-p2p", "P2P", "p2p-rules"}:
            candidate_dirs.append(abs_p2p.parent)
        try:
            real_p2p = abs_p2p.resolve()
        except OSError:
            real_p2p = None
        if real_p2p is not None:
            candidate_dirs.append(real_p2p)
            if real_p2p.name in {"output-p2p", "99-output-p2p", "P2P", "p2p-rules"}:
                candidate_dirs.append(real_p2p.parent)
    try:
        in_repo = Path(os.path.abspath(_CSV_FILE)).resolve().is_relative_to(repo_root)
    except (OSError, ValueError):
        in_repo = False
    if in_repo:
        candidate_dirs.append(repo_root / "ethernet" / "monitor")

    seen_paths = set()
    for directory in candidate_dirs:
        alias_path = directory / device_identity.DEVICE_ALIASES_FILENAME
        key = os.fspath(alias_path)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        if os.path.lexists(alias_path):
            snap = device_identity.read_device_aliases(alias_path, allow_missing=True)
            if snap.state != "missing":
                return snap
    return None


def _eth_alias_short_keys(hostname, aliases=None):
    """Return `{short_key(hostname)}` plus any equivalence-group short_keys from `aliases`."""
    skey = device_identity.short_key(hostname)
    keys = {skey} if skey else set()
    if aliases is None:
        return keys
    norm_name = device_identity.normalize_alias_token(hostname)
    matched_canonicals = set()
    for tok in (norm_name, skey):
        if not tok:
            continue
        owner = aliases.alias_to_canonical.get(tok)
        if owner is not None:
            matched_canonicals.add(owner)
        if tok in aliases.canonical_to_aliases:
            matched_canonicals.add(tok)
    for canon in matched_canonicals:
        cs = device_identity.short_key(canon)
        if cs:
            keys.add(cs)
        for alias_tok in aliases.canonical_to_aliases.get(canon, ()):
            als = device_identity.short_key(alias_tok)
            if als:
                keys.add(als)
    return keys


def _build_eth_source_owner_index(hostnames, *, aliases=None):
    """Build exact/alias short_key preemption and suffix-candidate sets across ETH switches."""
    owner_raw_names = {}
    for raw in hostnames:
        text = str(raw or "").strip()
        if not text:
            continue
        owner_skey = device_identity.short_key(text)
        if not owner_skey:
            continue
        bucket = owner_raw_names.setdefault(owner_skey, set())
        bucket.add(text)
        bucket.add(owner_skey)

    owner_equiv_skeys = {}
    exact_owners = {}
    for owner_skey in sorted(owner_raw_names):
        equiv = set()
        for raw_name in owner_raw_names[owner_skey]:
            equiv.update(_eth_alias_short_keys(raw_name, aliases))
        owner_equiv_skeys[owner_skey] = equiv
        for skey in equiv:
            exact_owners.setdefault(skey, set()).add(owner_skey)

    return {
        "exact_owners": exact_owners,
        "owner_equiv_skeys": owner_equiv_skeys,
    }


def _resolve_eth_source_owner(source_dev, owner_index, *, context="ETH topology"):
    """Resolve one splitter/DOT/intent source to at most one ETH switch owner."""
    src_skey = device_identity.short_key(source_dev)
    if not src_skey:
        return None
    exact_matches = sorted(owner_index["exact_owners"].get(src_skey, ()))
    if exact_matches:
        if len(exact_matches) > 1:
            raise ValueError(
                f"ambiguous {context} source ownership for {source_dev!r}: {exact_matches}"
            )
        return exact_matches[0]

    suffix_matches = sorted(
        owner_skey
        for owner_skey, equiv_skeys in owner_index["owner_equiv_skeys"].items()
        if any(
            len(src_skey) > len(sk) + 1 and src_skey.endswith(f"-{sk}")
            for sk in equiv_skeys
        )
    )
    if len(suffix_matches) > 1:
        raise ValueError(
            f"ambiguous {context} source ownership for {source_dev!r}: {suffix_matches}"
        )
    return suffix_matches[0] if suffix_matches else None


def _splitter_should_include_csv_hosts():
    if not _CSV_FILE or not os.path.isfile(_CSV_FILE):
        return False
    default_csv = os.path.abspath(os.path.join(SCRIPT_DIR, "02-devices_config.csv"))
    abs_csv = os.path.abspath(_CSV_FILE)
    if abs_csv != default_csv:
        return True
    if not P2P_INPUT_DIR:
        return False
    return os.path.dirname(os.path.abspath(P2P_INPUT_DIR)) == os.path.dirname(abs_csv)


def _load_splitter_profiles():
    """Read only the active workbook's exact, source-bound profile sidecar."""
    workbook = Path(os.path.realpath(os.path.join(P2P_INPUT_DIR, "p2p.xlsx")))
    sidecar = Path(P2P_OUTPUT_DIR) / (workbook.stem + "-splitter-profiles.json")

    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate splitter profile JSON key: {key}")
            result[key] = value
        return result

    try:
        metadata = sidecar.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError("splitter profile sidecar must be a single-link regular file")
        document = json.loads(sidecar.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
        keys = {"schema_version", "source_workbook", "workbook_sha256",
                "inventory_sha256", "port_mapping_sha256", "lldpq_sha256", "profiles"}
        if (not isinstance(document, dict) or set(document) != keys
                or type(document["schema_version"]) is not int
                or document["schema_version"] != 1
                or document["source_workbook"] != workbook.name):
            raise ValueError("invalid splitter profile schema/source identity")
        bindings = {
            "workbook_sha256": workbook,
            "inventory_sha256": Path(P2P_INPUT_DIR) / "01-inventory.log",
            "port_mapping_sha256": Path(P2P_INPUT_DIR) / "02-port-mapping.log",
            "lldpq_sha256": Path(P2P_OUTPUT_DIR) / (workbook.stem + "-lldpq.dot"),
        }
        for key, path in bindings.items():
            if document[key] != hashlib.sha256(path.read_bytes()).hexdigest():
                raise ValueError(f"stale splitter profile binding: {key}")
        if not isinstance(document["profiles"], list):
            raise ValueError("splitter profiles must be a list")
        profiles = {}
        for entry in document["profiles"]:
            if (not isinstance(entry, dict) or set(entry) != {"device", "parent", "profile"}
                    or not all(isinstance(entry[key], str) for key in entry)
                    or not _SAFE_HOSTNAME_RE.fullmatch(entry["device"])
                    or not re.fullmatch(r"swp[0-9]+", entry["parent"])
                    or entry["profile"] not in {"1to2", "1to4", "1to8"}):
                raise ValueError("invalid splitter profile entry")
            host = device_identity.short_key(entry["device"])
            parent = entry["parent"]
            host_profiles = profiles.setdefault(host, {})
            if parent in host_profiles:
                raise ValueError(f"duplicate splitter profile {host}:{parent}")
            host_profiles[parent] = entry["profile"]
        return profiles
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(f"P2P splitter profiles unavailable/invalid ({sidecar}): {exc}; rerun P2P") from exc


def _attach_splitter_profiles(devices, *, known_hostnames=None):
    """Refresh cached model authority, but do not alter source-YAML receipts."""
    def has_breakout(value):
        if isinstance(value, str):
            return any(
                re.fullmatch(r"(?:swp|bond)[0-9]+(?:-[0-9]+)?s[0-9]+(?:-[0-9]+)?", tok.strip()) is not None
                for tok in re.split(r"[/|]", value)
                if tok.strip()
            )
        if isinstance(value, list):
            return any(has_breakout(item) for item in value)
        if isinstance(value, dict):
            return any(has_breakout(item) for key, item in value.items()
                       if key != "splitter_profiles")
        return False

    required = {name: device for name, device in devices.items()
                if not device.get("source_yaml_b64") and has_breakout(device)}
    if not required:
        return
    profiles = _load_splitter_profiles()
    aliases = _load_eth_device_aliases()
    universe = list(devices)
    if known_hostnames:
        universe.extend(known_hostnames)
    if _splitter_should_include_csv_hosts():
        universe.extend(_load_csv_hostnames())
    owner_index = _build_eth_source_owner_index(universe, aliases=aliases)

    owner_to_hosts = {}
    for host in profiles:
        owner_skey = _resolve_eth_source_owner(
            host, owner_index, context="P2P splitter profile",
        )
        if owner_skey is not None:
            owner_to_hosts.setdefault(owner_skey, []).append(host)

    for name, device in required.items():
        name_skey = device_identity.short_key(name)
        matches = owner_to_hosts.get(name_skey, []) if name_skey else []
        if len(matches) > 1:
            raise ValueError(f"ambiguous P2P splitter profile device ownership for {name}: {matches}")
        device["splitter_profiles"] = dict(profiles[matches[0]]) if matches else {}


def load_devices():
    with open(DEVICES_FILE, encoding="utf-8") as f:
        data = _load_yaml_bounded_nesting(f, Loader=_MacStringSafeLoader)
    return data.get("global", {}), data.get("devices", {})


def _subnet_last_usable(ip_cidr: str) -> str:
    """Return the last usable host IP in the subnet. e.g. 192.0.2.5/25 → 192.0.2.126"""
    net = ipaddress.ip_interface(ip_cidr).network
    return str(net.broadcast_address - 1)


def _vrr_gateway(vrr_ip: str) -> str:
    """Return the legacy schema-v1 gateway (last octet + 3)."""
    ip = vrr_ip.split('/')[0]
    prefix, last = ip.rsplit('.', 1)
    return f"{prefix}.{int(last) + 3}"


def _yaml_string(value):
    """Quote a validated string as a JSON scalar, which is valid YAML too."""
    if not isinstance(value, str):
        raise ValueError("YAML 字符串过滤器只接受字符串")
    return json.dumps(value, ensure_ascii=False)


def _yaml_scalar_finalize(value):
    """Quote exact MAC scalars before Jinja emits YAML 1.1-ambiguous text."""
    if isinstance(value, str) and _MAC_SCALAR_RE.fullmatch(value):
        return _yaml_string(value)
    return value


def build_env():
    env = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        undefined=StrictUndefined,
        finalize=_yaml_scalar_finalize,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters['vrr_gateway'] = _vrr_gateway
    env.filters['subnet_last_usable'] = _subnet_last_usable
    env.filters['yaml_string'] = _yaml_string
    return env


def _tokenize(s):
    tokens = set()
    for part in re.split(r'[\-_\s]+', s.lower()):
        for sub in re.findall(r'[a-z]+|\d+', part):
            if sub and not sub.isdigit():
                tokens.add(sub)
    return tokens


def _best_template(template_hint, hostname):
    """在 TEMPLATES_DIR 中查找最匹配的模板文件。"""
    exact = f"{template_hint}.yaml.j2"
    if os.path.isfile(os.path.join(TEMPLATES_DIR, exact)):
        return exact, True

    available = sorted(
        os.path.basename(p) for p in glob.glob(os.path.join(TEMPLATES_DIR, "*.yaml.j2"))
    )
    if not available:
        raise FileNotFoundError(f"模板目录 {TEMPLATES_DIR} 中未找到任何 .yaml.j2 文件")

    query_tokens = _tokenize(hostname) | _tokenize(template_hint)
    hint_tokens  = _tokenize(template_hint)

    best_score = (-1, 0, -1)
    best_file  = available[0]
    for fname in available:
        base  = fname[: -len(".yaml.j2")]
        ftoks = _tokenize(base)
        hit      = len(ftoks & query_tokens)
        extra    = len(ftoks - query_tokens)
        hint_hit = len(ftoks & hint_tokens)
        score = (hit, -extra, hint_hit)
        if score > best_score:
            best_score = score
            best_file  = fname

    return best_file, False


_SPX_RENDER_MINIMUM = object()
_ETH_RENDER_MINIMUM = object()  # Process-local; no YAML/JSON string can grant cache authority.
_LAST_RENDERED_DOCUMENT = (None, None)


def _eth_minimum_for_render(global_vars):
    helper = _default_sync_module()
    selected, _ = helper._effective_cumulus_default(
        os.path.dirname(SCRIPT_DIR), version=global_vars.get("version") or "",
    )
    with open(selected, encoding="utf-8") as stream:
        neutral = helper._strict_yaml_load(stream)
    return helper._default_document_with_global(neutral, global_vars.get("system", {}), section="eth")


def render(env, global_vars, device_name, device_vars):
    global _LAST_RENDERED_DOCUMENT
    source_b64 = device_vars.get("source_yaml_b64")
    if source_b64:
        return _decode_source_yaml(source_b64, device_vars.get("source_yaml_sha256"))

    if device_vars.get("template") == "mini":
        if device_vars.get("_mini_family") == "spx":
            minimum = global_vars.get(_SPX_RENDER_MINIMUM)
            if minimum is None:
                cfg = load_global("spx")
                if not cfg.get("version"):
                    raise ValueError("mini requires switches.spx.version")
                minimum = _eth_minimum_for_render(cfg)
                global_vars[_SPX_RENDER_MINIMUM] = minimum
        else:
            minimum = global_vars.get(_ETH_RENDER_MINIMUM) or _eth_minimum_for_render(global_vars)
        doc = management_document(device_name, device_vars, minimum[0]["set"]["system"])
        dumped = _dump_generated_yaml(doc)
        _LAST_RENDERED_DOCUMENT = (dumped, doc)
        return dumped

    device_vars   = preprocess_device(device_vars)
    template_hint = device_vars.get('template')
    if not isinstance(template_hint, str) or not template_hint.strip():
        raise ValueError(
            f"{device_name}: 必须显式指定 template，已禁止按 hostname 自动猜测"
        )
    template_hint = template_hint.strip()

    template_name, is_exact = _best_template(template_hint, device_name)
    if not is_exact:
        raise ValueError(
            f"{device_name}: 指定模板 '{template_hint}.yaml.j2' 不存在"
        )

    try:
        tmpl = env.get_template(template_name)
    except TemplateNotFound:
        raise FileNotFoundError(f"模板不存在: 03-templates-j2/{template_name}")

    raw_render_lo = str(device_vars.get("lo_ip") or "").strip()
    if _template_requires_lo_ip(TEMPLATES_DIR, template_name) and (not raw_render_lo or _csv_na(raw_render_lo)):
        raise ValueError(
            f"{device_name}: 模板 '{template_name}' 要求提供有效的 lo_ip（不允许为空或 NA）"
        )

    full = _load_generated_yaml(tmpl.render(d=device_vars, global_=global_vars, g=global_vars))
    minimum = (global_vars[_ETH_RENDER_MINIMUM] if _ETH_RENDER_MINIMUM in global_vars
               else _eth_minimum_for_render(global_vars))
    merged = merge_minimal_system(full, minimum)
    dumped = _dump_generated_yaml(merged)
    _LAST_RENDERED_DOCUMENT = (dumped, merged)
    return dumped


def _nvue_null_paths(value, path="$"):
    """Return null placeholders that NVUE rejects inside a generated document.

    Jinja renders a Python ``None`` used in a scalar expression as the literal
    string ``None``. YAML loads that as a normal string, but NVUE still rejects
    values such as ``autonomous-system: None``.
    """
    errors = []
    if value is None:
        return [path]
    if isinstance(value, str) and value.strip().casefold() in {"none", "null"}:
        return [path]
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            if key is None or key_text.casefold() in {"none", "null", "vlannone"}:
                errors.append(f"{path}.<key:{key_text}>")
            errors.extend(_nvue_null_paths(child, f"{path}.{key_text}"))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            errors.extend(_nvue_null_paths(child, f"{path}[{index}]"))
    return errors


def _redundancy_mode_errors(
        document, expected_bond_types=None, *, expected_bonds=None):
    """Prove generated bond intent across all NVUE set operations.

    ``expected_bonds=None`` retains the source-receipt compatibility check: it
    only detects mutually exclusive MLAG/EVPN-MH evidence and the legacy
    expected-mode assertion.  A tuple (including an empty tuple) is the
    schema-v2 generated contract and requires exact per-bond semantics before
    publication.
    """
    documents = document if isinstance(document, list) else [document]
    if expected_bonds is not None:
        structure_errors = []
        mapping_set_count = 0
        for index, item in enumerate(documents):
            if not isinstance(item, dict) or "set" not in item:
                continue
            if not isinstance(item["set"], dict):
                structure_errors.append(
                    f"$[{index}].set: schema v2 generated set operation "
                    f"必须是 mapping，实际={type(item['set']).__name__}"
                )
                continue
            mapping_set_count += 1
        if mapping_set_count != 1:
            structure_errors.append(
                "$.set: schema v2 generated NVUE YAML 必须恰好包含 1 个 "
                "mapping-valued set operation，"
                f"实际={mapping_set_count}"
            )
        if structure_errors:
            return structure_errors

    mlag_evidence = []
    core_mlag_evidence = []
    multihoming_evidence = []
    actual_mlag_bonds = set()
    actual_evpn_bonds = set()
    actual_bond_interfaces = set()
    top_level_mlag = []
    global_evpn_blocks = []

    for index, item in enumerate(documents):
        block = item.get("set") if isinstance(item, dict) else None
        if not isinstance(block, dict):
            continue
        prefix = f"$[{index}].set"

        if isinstance(block.get("mlag"), dict):
            mlag_evidence.append(f"{prefix}.mlag")
            core_mlag_evidence.append(f"{prefix}.mlag")
            top_level_mlag.append(block["mlag"])

        evpn = block.get("evpn")
        if isinstance(evpn, dict):
            global_evpn_blocks.append(evpn)

        interfaces = block.get("interface")
        if isinstance(interfaces, dict):
            for interface_name, config in interfaces.items():
                if not isinstance(config, dict):
                    continue
                interface_path = f"{prefix}.interface.{interface_name}"
                if str(config.get("type") or "").casefold() == "bond":
                    actual_bond_interfaces.add(str(interface_name))
                if str(config.get("type") or "").casefold() == "peerlink":
                    mlag_evidence.append(interface_path)
                    core_mlag_evidence.append(interface_path)
                bond = config.get("bond")
                if isinstance(bond, dict) and isinstance(
                        bond.get("mlag"), dict):
                    path = f"{interface_path}.bond.mlag"
                    mlag_evidence.append(path)
                    core_mlag_evidence.append(path)
                    actual_mlag_bonds.add(str(interface_name))
                interface_evpn = config.get("evpn")
                if isinstance(interface_evpn, dict) and isinstance(
                        interface_evpn.get("multihoming"), dict):
                    multihoming_evidence.append(
                        f"{interface_path}.evpn.multihoming"
                    )
                    if isinstance(
                            interface_evpn["multihoming"].get("segment"),
                            dict):
                        actual_evpn_bonds.add(str(interface_name))

        nve = block.get("nve")
        vxlan = nve.get("vxlan") if isinstance(nve, dict) else None
        if isinstance(vxlan, dict) and isinstance(vxlan.get("mlag"), dict):
            mlag_evidence.append(f"{prefix}.nve.vxlan.mlag")

        global_evpn = block.get("evpn")
        if isinstance(global_evpn, dict) and isinstance(
                global_evpn.get("multihoming"), dict):
            multihoming_evidence.append(f"{prefix}.evpn.multihoming")

    errors = []
    if mlag_evidence and multihoming_evidence:
        errors.append(
            "$.set: MLAG 与 EVPN multihoming 不能在同一设备同时启用"
        )

    normalized_expected = {
        "mlag" if str(value).strip().casefold() == "mlagbond"
        else str(value).strip().casefold()
        for value in (expected_bond_types or ())
    }
    if "mlag" in normalized_expected and not core_mlag_evidence:
        errors.append(
            "$.set: 输入声明 MLAG，但生成的 NVUE YAML 没有生成 MLAG 配置"
        )
    if expected_bonds is None:
        return errors

    descriptors = tuple(expected_bonds)
    expected_names = []
    expected_mlag_names = set()
    expected_evpn_names = set()

    def fragments_for(interface_name):
        matches = []
        for selector, fragments in _interface_fragments(document).items():
            expanded = set(expand_nvue_selector(selector))
            if selector == interface_name or interface_name in expanded:
                matches.extend(fragments)
        return matches

    def mapping_keys(values, label):
        result = set()
        if not values:
            errors.append(f"{label}: 缺少 mapping")
            return result
        for value in values:
            if not isinstance(value, dict):
                errors.append(f"{label}: 必须是 mapping")
                continue
            result.update(str(key) for key in value)
        return result

    def require_scalar(fragments, path, expected, label):
        values = _mapping_policy_values(fragments, *path)
        if values != [expected]:
            errors.append(f"{label}: 实际={values!r}，应为 {expected!r}")

    def validate_bridge(descriptor, fragments):
        name = descriptor["name"]
        prefix = f"$.set.interface.{name}.bridge.domain.br_default"
        access = _mapping_policy_values(
            fragments, "bridge", "domain", "br_default", "access",
        )
        untagged = _mapping_policy_values(
            fragments, "bridge", "domain", "br_default", "untagged",
        )
        vlans = _mapping_policy_values(
            fragments, "bridge", "domain", "br_default", "vlan",
        )
        native = descriptor.get("vlan_native")
        mode = descriptor.get("vlan_mode")
        if native is not None:
            if access or untagged != [native]:
                errors.append(
                    f"{prefix}: native attachment 实际 access={access!r}, "
                    f"untagged={untagged!r}，应为 untagged={native!r}"
                )
            expected_selector = str(descriptor.get("vlan_trunk_range"))
        elif mode == "access":
            expected_access = descriptor.get("vlan_access")
            native_equivalent = (
                not access
                and untagged == [expected_access]
                and len(vlans) == 1
                and isinstance(vlans[0], dict)
                and {str(key) for key in vlans[0]} == {str(expected_access)}
            )
            if not (
                    (access == [expected_access] and not untagged and not vlans)
                    or native_equivalent):
                errors.append(
                    f"{prefix}: access attachment 实际 access={access!r}, "
                    f"untagged={untagged!r}, vlan={vlans!r}，"
                    f"应为 access={expected_access!r}"
                )
            return
        else:
            if access or untagged:
                errors.append(
                    f"{prefix}: trunk attachment 不得含 access/untagged"
                )
            expected_selector = str(descriptor.get("vlan_trunk_range"))
        vlan_keys = mapping_keys(vlans, f"{prefix}.vlan")
        if vlan_keys != {expected_selector}:
            errors.append(
                f"{prefix}.vlan: 实际={sorted(vlan_keys)!r}，"
                f"应为 {[expected_selector]!r}"
            )

    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            errors.append("$.set.interface: expected bond descriptor 必须是 mapping")
            continue
        name = str(descriptor.get("name") or "")
        mode = str(descriptor.get("type") or "").strip().casefold()
        if not name or name in expected_names:
            errors.append(f"$.set.interface: expected bond 名称无效或重复：{name!r}")
            continue
        expected_names.append(name)
        fragments = fragments_for(name)
        if not fragments:
            errors.append(f"$.set.interface.{name}: 输入 bond 未生成")
            continue
        require_scalar(fragments, ("type",), "bond", f"$.set.interface.{name}.type")
        require_scalar(
            fragments, ("bond", "mode"), "lacp",
            f"$.set.interface.{name}.bond.mode",
        )
        expected_members = (
            descriptor.get("members", ())
            if mode == "localbond"
            else (descriptor.get("member"),)
        )
        expected_members = {
            str(member) for member in expected_members if member
        }
        actual_members = mapping_keys(
            _mapping_policy_values(fragments, "bond", "member"),
            f"$.set.interface.{name}.bond.member",
        )
        if actual_members != expected_members:
            errors.append(
                f"$.set.interface.{name}.bond.member: "
                f"实际={sorted(actual_members)!r}，"
                f"应为 {sorted(expected_members)!r}"
            )
        validate_bridge(descriptor, fragments)

        mlag_values = _mapping_policy_values(fragments, "bond", "mlag")
        segment_values = _mapping_policy_values(
            fragments, "evpn", "multihoming", "segment",
        )
        if mode == "mlag":
            expected_mlag_names.add(name)
            expected_mlag = {
                "id": descriptor.get("id"), "state": "enabled",
            }
            if mlag_values != [expected_mlag]:
                errors.append(
                    f"$.set.interface.{name}.bond.mlag: "
                    f"实际={mlag_values!r}，应为 {expected_mlag!r}"
                )
            if segment_values:
                errors.append(
                    f"$.set.interface.{name}: MLAG bond 不得生成 EVPN-MH segment"
                )
        elif mode == "evpn_multihoming":
            expected_evpn_names.add(name)
            if mlag_values:
                errors.append(
                    f"$.set.interface.{name}: EVPN-MH bond 不得生成 MLAG"
                )
            if len(segment_values) != 1 or not isinstance(segment_values[0], dict):
                errors.append(
                    f"$.set.interface.{name}.evpn.multihoming.segment: "
                    "必须生成一个 mapping"
                )
            else:
                segment = segment_values[0]
                if segment.get("local-id") != descriptor.get("id"):
                    errors.append(
                        f"$.set.interface.{name}.evpn.multihoming.segment.local-id: "
                        f"实际={segment.get('local-id')!r}，"
                        f"应为 {descriptor.get('id')!r}"
                    )
                if segment.get("state") != "enabled":
                    errors.append(
                        f"$.set.interface.{name}.evpn.multihoming.segment.state: "
                        "必须为 'enabled'"
                    )
                expected_mac = str(descriptor.get("mac_address") or "").strip()
                if expected_mac:
                    try:
                        actual_mac = _normalize_redundancy_mac_m4(
                            segment.get("mac-address")
                        )
                    except ValueError:
                        actual_mac = None
                    if actual_mac != _normalize_redundancy_mac_m4(expected_mac):
                        errors.append(
                            f"$.set.interface.{name}.evpn.multihoming.segment."
                            f"mac-address: 实际={segment.get('mac-address')!r}，"
                            f"应为 {expected_mac!r}"
                        )
        elif mode == "localbond":
            if mlag_values or segment_values:
                errors.append(
                    f"$.set.interface.{name}: local bond 不得生成 MLAG/EVPN-MH"
                )
        else:
            errors.append(f"$.set.interface.{name}: 未知 expected bond type={mode!r}")

    expected_name_set = set(expected_names)
    if actual_bond_interfaces != expected_name_set:
        errors.append(
            "$.set.interface: 实际 bond interface="
            f"{sorted(actual_bond_interfaces)!r}，应为 {sorted(expected_name_set)!r}"
        )
    if actual_mlag_bonds != expected_mlag_names:
        errors.append(
            "$.set.interface: MLAG 证据属于错误 bond；"
            f"实际={sorted(actual_mlag_bonds)!r}，"
            f"应为 {sorted(expected_mlag_names)!r}"
        )
    if actual_evpn_bonds != expected_evpn_names:
        errors.append(
            "$.set.interface: EVPN-MH 证据属于错误 bond；"
            f"实际={sorted(actual_evpn_bonds)!r}，"
            f"应为 {sorted(expected_evpn_names)!r}"
        )

    global_evpn_states = [
        item.get("state") for item in global_evpn_blocks if "state" in item
    ]
    global_mh_values = [
        item.get("multihoming") for item in global_evpn_blocks
        if "multihoming" in item
    ]
    if expected_evpn_names:
        if "enabled" not in global_evpn_states or not any(
                isinstance(item, dict) and item.get("state") == "enabled"
                for item in global_mh_values):
            errors.append(
                "$.set.evpn: EVPN-MH bond 必须启用全局 EVPN multihoming policy"
            )
    elif multihoming_evidence:
        errors.append(
            "$.set: 没有 active EVPN-MH bond 时不得生成 multihoming 证据"
        )

    if expected_mlag_names:
        peerlink_members = {
            tuple(descriptor.get("peerlink_members", ()))
            for descriptor in descriptors
            if descriptor.get("type") == "mlag"
        }
        if len(peerlink_members) != 1:
            errors.append("$.set.interface.peerlink: MLAG descriptors 的成员不一致")
        else:
            expected_peerlink = set(next(iter(peerlink_members)))
            peerlink_fragments = fragments_for("peerlink")
            require_scalar(
                peerlink_fragments, ("type",), "peerlink",
                "$.set.interface.peerlink.type",
            )
            actual_peerlink = mapping_keys(
                _mapping_policy_values(peerlink_fragments, "bond", "member"),
                "$.set.interface.peerlink.bond.member",
            )
            if actual_peerlink != expected_peerlink:
                errors.append(
                    "$.set.interface.peerlink.bond.member: "
                    f"实际={sorted(actual_peerlink)!r}，"
                    f"应为 {sorted(expected_peerlink)!r}"
                )
            sublink = fragments_for("peerlink.4094")
            require_scalar(
                sublink, ("base-interface",), "peerlink",
                "$.set.interface.peerlink.4094.base-interface",
            )
            require_scalar(
                sublink, ("vlan",), 4094,
                "$.set.interface.peerlink.4094.vlan",
            )
        if not any(
                isinstance(item, dict) and item.get("state") == "enabled"
                and isinstance(item.get("backup"), dict) and item["backup"]
                for item in top_level_mlag):
            errors.append(
                "$.set.mlag: MLAG bond 必须生成 enabled top-level MLAG backup"
            )
    elif mlag_evidence:
        errors.append("$.set: 没有 active MLAG bond 时不得生成 MLAG/peerlink 证据")
    return errors


_TERMINAL_L2_STP_SETTINGS = frozenset({
    "admin-edge",
    "bpdu-guard",
})
_TERMINAL_L2_STP_LEGACY_POLICY = {
    "admin-edge": "on",
    "bpdu-guard": "on",
}
_TERMINAL_L2_STP_CURRENT_POLICY = {
    "admin-edge": "enabled",
    "bpdu-guard": "enabled",
}


def _terminal_l2_stp_policy(cumulus_version):
    """Return the NVUE Edge/BPDU Guard enum for the target CL release.

    NVUE changed both settings from ``on|off`` to ``enabled|disabled`` in
    Cumulus Linux 5.15.  Never guess when the project version is absent or
    malformed because the wrong enum makes the generated replacement fail on
    the switch.
    """
    if not isinstance(cumulus_version, str):
        raise ValueError("Cumulus version 必须是 major.minor 字符串")
    match = re.fullmatch(
        r"\s*(\d+)\.(\d+)(?:\.\d+)?(?:[-+_][0-9A-Za-z][0-9A-Za-z._-]*)?\s*",
        cumulus_version,
    )
    if not match:
        raise ValueError(
            f"Cumulus version 无法识别：{cumulus_version!r}"
        )
    release = (int(match.group(1)), int(match.group(2)))
    policy = (
        _TERMINAL_L2_STP_CURRENT_POLICY
        if release >= (5, 15)
        else _TERMINAL_L2_STP_LEGACY_POLICY
    )
    return dict(policy)


def _terminal_l2_stp_shape_errors(document):
    """Reject non-mapping STP fragments before automatic mutation.

    A single generated ``stp:`` null placeholder is supported and replaced by
    the injector.  In a multi-``set`` interface/domain, however, a later null
    or scalar could override the injected mapping, so every explicit fragment
    must already be a mapping.
    """
    occurrences = {}
    for block in _nvue_set_operations(document):
        interfaces = block.get("interface")
        if not isinstance(interfaces, dict):
            continue
        for raw_selector, config in interfaces.items():
            if not isinstance(config, dict):
                continue
            bridge = config.get("bridge")
            domains = bridge.get("domain") if isinstance(bridge, dict) else None
            if not isinstance(domains, dict):
                continue
            for raw_domain, domain_config in domains.items():
                if not isinstance(domain_config, dict):
                    continue
                key = (str(raw_selector), str(raw_domain))
                occurrences.setdefault(key, []).append(domain_config)

    errors = []
    for (selector, domain_name), fragments in sorted(occurrences.items()):
        for fragment in fragments:
            if "stp" not in fragment:
                continue
            stp = fragment["stp"]
            if isinstance(stp, dict):
                continue
            if stp is None and len(fragments) == 1:
                continue
            errors.append(
                f"$.set.interface.{selector}.bridge.domain.{domain_name}.stp: "
                "必须是 mapping"
            )
    return errors


_ROCE_QOS_POLICY = {"mode": "lossless", "state": "enabled"}
_PFC_WATCHDOG_POLICY = {"state": "enable"}


def _nvue_set_operations(document):
    """Return every mapping-valued NVUE ``set`` operation."""
    documents = document if isinstance(document, list) else [document]
    return [
        item["set"] for item in documents
        if isinstance(item, dict) and isinstance(item.get("set"), dict)
    ]


def _interface_fragments(document):
    """Collect interface fragments across all set operations by name."""
    result = {}
    for block in _nvue_set_operations(document):
        interfaces = block.get("interface")
        if not isinstance(interfaces, dict):
            continue
        for raw_name, config in interfaces.items():
            if isinstance(config, dict):
                result.setdefault(str(raw_name), []).append(config)
    return result


def _inject_peerlink_breakout_parents(document, device_vars):
    """Ensure breakout parent `swpN` declarations exist when `peerlink_ports` uses `swpNsK` (`BUG-12`)."""
    pp = str(device_vars.get("peerlink_ports") or "").strip()
    profiles = device_vars.get("splitter_profiles") or {}
    if not pp or not isinstance(profiles, dict) or not profiles:
        return False
    members = _expand_swp_range(pp)
    parent_maxsub = {}
    for member in members:
        m = re.match(r"^swp(\d+)s(\d+)$", member)
        if m:
            p_name = f"swp{m.group(1)}"
            parent_maxsub[p_name] = max(parent_maxsub.get(p_name, 0), int(m.group(2)))
    if not parent_maxsub:
        return False
    docs = document if isinstance(document, list) else [document]
    if not docs or not isinstance(docs[0], dict) or not isinstance(docs[0].get("set"), dict):
        return False
    iface = docs[0]["set"].setdefault("interface", {})
    if not isinstance(iface, dict):
        return False
    changed = False
    for p_name, max_sub in sorted(parent_maxsub.items(), key=lambda x: _bond_sort_key(x[0])):
        if p_name not in profiles:
            continue
        count, lanes = _breakout_info(device_vars, p_name, max_sub)
        existing = iface.get(p_name)
        if not (isinstance(existing, dict) and isinstance(existing.get("link"), dict) and "breakout" in existing["link"]):
            iface[p_name] = {
                "link": {"breakout": {f"{count}x": {"lanes-per-port": lanes}}},
                "type": "swp",
            }
            changed = True
        for sub_idx in range(count):
            child = f"{p_name}s{sub_idx}"
            if child not in iface:
                iface[child] = {"link": {"state": {"down": {}}}, "type": "swp"}
                changed = True
    return changed


def _policy_template_class(template):
    """Return the physical-port QoS class for a supported template."""
    normalized = str(template or "").strip().casefold()
    if normalized == "border":
        return "parent"
    if normalized.startswith("tan-") and normalized != "tan-cp-1gleaf":
        return "breakout"
    return None


def _qos_interface_targets(document, template):
    """Select physical ports for the template-specific PFC watchdog policy."""
    policy_class = _policy_template_class(template)
    if policy_class is None:
        return {}, _interface_fragments(document)
    fragments = _interface_fragments(document)
    targets = {}
    for selector, configs in fragments.items():
        types = {
            str(item.get("type") or "").strip().casefold()
            for item in configs if item.get("type") is not None
        }
        types.discard("")
        if types != {"swp"}:
            continue
        expanded = set(expand_nvue_selector(selector))
        if not expanded:
            continue
        has_breakout_mode = any(
            isinstance(item.get("link"), dict)
            and isinstance(item["link"].get("breakout"), dict)
            for item in configs
        )
        if policy_class == "parent":
            selected = all(re.fullmatch(r"swp\d+", name) for name in expanded)
            selected = selected and not has_breakout_mode
        else:
            selected = all(re.fullmatch(r"swp\d+s\d+", name) for name in expanded)
        if selected:
            targets[selector] = configs
    return targets, fragments


def _mapping_policy_values(fragments, *path):
    values = []
    for fragment in fragments:
        current = fragment
        for key in path:
            if not isinstance(current, dict) or key not in current:
                break
            current = current[key]
        else:
            values.append(current)
    return values


def _merge_exact_policy(target, expected, label):
    """Merge a small generated policy without overwriting conflicting input."""
    if target is None:
        target = {}
    if not isinstance(target, dict):
        raise ValueError(f"{label} 必须是 mapping")
    for key, value in expected.items():
        if key in target and target[key] != value:
            raise ValueError(
                f"{label}.{key} 与生成策略冲突：{target[key]!r}，应为 {value!r}"
            )
        target.setdefault(key, value)
    return target


def _inject_qos_policy(document, template):
    """Inject global lossless RoCE and physical-port PFC watchdog settings."""
    policy_class = _policy_template_class(template)
    if policy_class is None:
        return False
    blocks = _nvue_set_operations(document)
    if not blocks:
        raise ValueError("NVUE YAML 缺少 set 操作，无法生成 QoS")
    changed = False
    qos_values = [block["qos"] for block in blocks if "qos" in block]
    if qos_values:
        qos = qos_values[0]
        if any(value is not qos and value != qos for value in qos_values[1:]):
            raise ValueError("qos 在多个 set 操作中存在冲突")
    else:
        qos = {}
        blocks[0]["qos"] = qos
        changed = True
    if not isinstance(qos, dict):
        raise ValueError("qos 必须是 mapping")
    before = copy.deepcopy(qos.get("roce"))
    qos["roce"] = _merge_exact_policy(qos.get("roce"), _ROCE_QOS_POLICY, "qos.roce")
    changed = changed or before != qos["roce"]

    targets, _fragments = _qos_interface_targets(document, template)
    for selector, configs in sorted(targets.items()):
        values = _mapping_policy_values(configs, "qos", "pfc-watchdog")
        for value in values:
            if value != _PFC_WATCHDOG_POLICY:
                raise ValueError(
                    f"interface.{selector}.qos.pfc-watchdog 与生成策略冲突"
                )
        if values:
            continue
        interface_qos = configs[0].get("qos")
        if interface_qos is None:
            interface_qos = {}
            configs[0]["qos"] = interface_qos
        if not isinstance(interface_qos, dict):
            raise ValueError(f"interface.{selector}.qos 必须是 mapping")
        interface_qos["pfc-watchdog"] = copy.deepcopy(_PFC_WATCHDOG_POLICY)
        changed = True
    return changed


def _qos_policy_errors(document, template):
    """Validate exact global/per-port QoS policy and reject wrong placement."""
    policy_class = _policy_template_class(template)
    if policy_class is None:
        return []
    blocks = _nvue_set_operations(document)
    errors = []
    roce_values = [
        block.get("qos", {}).get("roce")
        for block in blocks if isinstance(block.get("qos"), dict)
        and "roce" in block["qos"]
    ]
    if roce_values != [_ROCE_QOS_POLICY]:
        errors.append(f"$.set.qos.roce: 必须精确为 {_ROCE_QOS_POLICY!r}")
    targets, fragments = _qos_interface_targets(document, template)
    for selector, configs in sorted(targets.items()):
        values = _mapping_policy_values(configs, "qos", "pfc-watchdog")
        if values != [_PFC_WATCHDOG_POLICY]:
            errors.append(
                f"$.set.interface.{selector}.qos.pfc-watchdog: "
                f"必须精确为 {_PFC_WATCHDOG_POLICY!r}"
            )
    for selector, configs in sorted(fragments.items()):
        if selector in targets:
            continue
        values = _mapping_policy_values(configs, "qos", "pfc-watchdog")
        if values:
            errors.append(
                f"$.set.interface.{selector}.qos.pfc-watchdog: "
                f"该接口不得配置模板生成的 PFC watchdog"
            )
    return errors


def _document_bgp_interface_neighbors(document):
    """Return expanded interface-valued BGP neighbors across every VRF/set."""
    result = set()

    def walk(value, path=()):
        if not isinstance(value, dict):
            return
        for key, child in value.items():
            next_path = path + (str(key),)
            if str(key) == "neighbor" and isinstance(child, dict) and "bgp" in path:
                for selector in child:
                    if str(selector) == "peerlink.4094":
                        continue
                    expanded = expand_nvue_selector(str(selector))
                    if expanded and all(
                        re.fullmatch(r"swp\d+(?:s\d+)?", name)
                        for name in expanded
                    ):
                        result.update(expanded)
            walk(child, next_path)

    for block in _nvue_set_operations(document):
        walk(block)
    return result


def _requested_bgp_interfaces(document, bgp_neighbors=None):
    result = _document_bgp_interface_neighbors(document)
    for selector in bgp_neighbors or ():
        if str(selector) == "peerlink.4094":
            continue
        expanded = expand_nvue_selector(str(selector))
        if expanded and all(
            re.fullmatch(r"swp\d+(?:s\d+)?", name) for name in expanded
        ):
            result.update(expanded)
    return result


def _document_evpn_mh_enabled(document):
    """Return true when any set operation enables global EVPN multihoming."""
    for block in _nvue_set_operations(document):
        evpn = block.get("evpn")
        multihoming = evpn.get("multihoming") if isinstance(evpn, dict) else None
        if isinstance(multihoming, dict) and multihoming.get("state") == "enabled":
            return True
    return False


def _normalize_generated_redundancy_policy(document, *, expected_evpn_mh):
    """Remove template-global EVPN-MH state when no active MH bond exists.

    Several roles share a legacy global EVPN fragment.  Schema-v2 bond intent
    is now authoritative, so an empty or local-only profile must not inherit a
    global multihoming enable solely from that shared fragment.
    """
    if expected_evpn_mh:
        return False
    changed = False
    for index, block in enumerate(_nvue_set_operations(document)):
        evpn = block.get("evpn")
        if evpn is None:
            continue
        if not isinstance(evpn, dict):
            raise ValueError(f"set[{index}].evpn 必须是 mapping")
        if "multihoming" not in evpn:
            continue
        if not isinstance(evpn["multihoming"], dict):
            raise ValueError(f"set[{index}].evpn.multihoming 必须是 mapping")
        del evpn["multihoming"]
        changed = True
    return changed


def _evpn_uplink_targets(document, bgp_neighbors=None):
    requested = _requested_bgp_interfaces(document, bgp_neighbors)
    fragments = _interface_fragments(document)
    targets = {}
    covered = set()
    mixed = []
    for selector, configs in fragments.items():
        expanded = set(expand_nvue_selector(selector))
        selected = expanded & requested
        if not selected:
            continue
        if expanded - requested:
            mixed.append((selector, tuple(sorted(selected)), tuple(sorted(expanded - requested))))
            continue
        targets[selector] = configs
        covered.update(selected)
    return requested, targets, covered, mixed, fragments


def _inject_evpn_mh_uplinks(document, bgp_neighbors=None, expected_mh=False):
    """Mark all interface BGP neighbors as EVPN-MH uplinks for MH devices."""
    if not expected_mh:
        return False
    requested, targets, covered, mixed, _fragments = _evpn_uplink_targets(
        document, bgp_neighbors,
    )
    if mixed:
        selector, selected, others = mixed[0]
        raise ValueError(
            f"BGP uplink selector {selector} 同时包含 BGP 端口 "
            f"{','.join(selected)} 和非 BGP 端口 {','.join(others)}，必须拆分"
        )
    missing = sorted(requested - covered)
    if missing:
        raise ValueError(f"BGP uplink 接口未在 NVUE interface 中生成：{','.join(missing)}")
    changed = False
    expected = {"uplink": "enabled"}
    for selector, configs in sorted(targets.items()):
        values = _mapping_policy_values(configs, "evpn", "multihoming")
        for value in values:
            if not isinstance(value, dict):
                raise ValueError(f"interface.{selector}.evpn.multihoming 必须是 mapping")
            if "uplink" in value and value["uplink"] != "enabled":
                raise ValueError(f"interface.{selector}.evpn.multihoming.uplink 必须为 enabled")
        if any(isinstance(value, dict) and value.get("uplink") == "enabled" for value in values):
            continue
        evpn = configs[0].setdefault("evpn", {})
        if not isinstance(evpn, dict):
            raise ValueError(f"interface.{selector}.evpn 必须是 mapping")
        multihoming = evpn.setdefault("multihoming", {})
        evpn["multihoming"] = _merge_exact_policy(
            multihoming, expected, f"interface.{selector}.evpn.multihoming",
        )
        changed = True
    return changed


def _evpn_mh_uplink_errors(document, bgp_neighbors=None, expected_mh=False):
    requested, targets, covered, mixed, fragments = _evpn_uplink_targets(
        document, bgp_neighbors,
    )
    errors = []
    for selector, selected, others in mixed:
        errors.append(
            f"$.set.interface.{selector}: BGP selector 混合 BGP "
            f"{','.join(selected)} 与非 BGP {','.join(others)}"
        )
    uplink_selectors = set()
    for selector, configs in sorted(fragments.items()):
        values = _mapping_policy_values(configs, "evpn", "multihoming", "uplink")
        if values:
            uplink_selectors.add(selector)
            if values != ["enabled"]:
                errors.append(
                    f"$.set.interface.{selector}.evpn.multihoming.uplink: 必须为 'enabled'"
                )
    if not expected_mh:
        for selector in sorted(uplink_selectors):
            errors.append(
                f"$.set.interface.{selector}.evpn.multihoming.uplink: "
                "非 EVPN-MH 设备不得配置 uplink"
            )
        return errors
    for interface_name in sorted(requested - covered):
        errors.append(f"$.set.interface.{interface_name}: 缺少 BGP 接口")
    for selector in sorted(targets):
        values = _mapping_policy_values(
            targets[selector], "evpn", "multihoming", "uplink",
        )
        if values != ["enabled"]:
            errors.append(
                f"$.set.interface.{selector}.evpn.multihoming.uplink: "
                "EVPN-MH BGP 接口必须启用 uplink"
            )
    for selector in sorted(uplink_selectors - set(targets)):
        errors.append(
            f"$.set.interface.{selector}.evpn.multihoming.uplink: 非 BGP 接口不得启用 uplink"
        )
    return errors


def _bond_member_names(interface_fragments):
    """Return physical member names declared by every bond-like interface."""
    members = set()

    def add(value):
        if isinstance(value, dict):
            for name in value:
                add(str(name))
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                add(item)
        elif isinstance(value, str):
            for selector in re.split(r"\s+", value.strip()):
                if selector:
                    members.update(expand_nvue_selector(selector))

    for fragments in interface_fragments.values():
        for config in fragments:
            bond = config.get("bond")
            if isinstance(bond, dict):
                add(bond.get("member"))
    return members


def _terminal_l2_bridge_domains(document):
    """Find standalone L2 swp/bond bridge domains and their source mappings.

    Interface type, bond membership, and bridge configuration can be split
    across multiple ``set`` operations in an imported NVUE document.  Classify
    the whole device before selecting targets so a bond member is never
    mistaken for an independent terminal-facing bridge port.
    """
    fragments_by_name = _interface_fragments(document)
    bond_members = _bond_member_names(fragments_by_name)
    targets = {}
    mixed_selectors = []
    for name, fragments in fragments_by_name.items():
        types = {
            str(config.get("type") or "").strip().casefold()
            for config in fragments if config.get("type") is not None
        }
        types.discard("")
        if len(types) != 1:
            continue
        interface_type = next(iter(types))
        if interface_type not in {"swp", "bond"}:
            continue
        if interface_type == "swp":
            expanded_names = set(expand_nvue_selector(name))
            member_names = expanded_names & bond_members
            if member_names:
                if expanded_names - bond_members:
                    mixed_selectors.append((name, tuple(sorted(member_names))))
                continue
        for config in fragments:
            bridge = config.get("bridge")
            domains = bridge.get("domain") if isinstance(bridge, dict) else None
            if not isinstance(domains, dict):
                continue
            for raw_domain, domain_config in domains.items():
                if isinstance(domain_config, dict):
                    key = (name, str(raw_domain))
                    targets.setdefault(key, []).append(domain_config)
    return targets, fragments_by_name, bond_members, mixed_selectors


def _stp_values(domain_fragments, setting):
    values = []
    for domain_config in domain_fragments:
        stp = domain_config.get("stp")
        if isinstance(stp, dict) and setting in stp:
            values.append(stp[setting])
    return values


def _oobofoob_stp_transit_interfaces(template):
    """Return the fixed OOB-of-OOB switch transit bonds that run normal STP."""
    normalized = str(template or "").strip().casefold()
    if normalized == "oobofoob-leaf":
        return frozenset({"bond49b51"})
    if normalized == "oobofoob-spine":
        return frozenset(f"bond{index}" for index in range(1, 12))
    return frozenset()


def _peerlink_terminal_stp_conflicts(interface_fragments):
    """Find Edge/BPDU Guard settings that must never appear on peerlinks."""
    conflicts = []
    for selector, fragments in sorted(interface_fragments.items()):
        normalized = str(selector).strip().casefold()
        types = {
            str(fragment.get("type") or "").strip().casefold()
            for fragment in fragments if isinstance(fragment, dict)
        }
        if not (
            normalized == "peerlink"
            or normalized.startswith("peerlink.")
            or "peerlink" in types
        ):
            continue
        for fragment in fragments:
            bridge = fragment.get("bridge") if isinstance(fragment, dict) else None
            domains = bridge.get("domain") if isinstance(bridge, dict) else None
            if not isinstance(domains, dict):
                continue
            for domain_name, domain_config in domains.items():
                stp = domain_config.get("stp") if isinstance(domain_config, dict) else None
                if not isinstance(stp, dict):
                    continue
                forbidden = sorted(
                    set(stp) & _TERMINAL_L2_STP_SETTINGS
                )
                if forbidden:
                    conflicts.append((selector, str(domain_name), forbidden))
    return conflicts


def _select_terminal_l2_targets(document, template=None, bgp_neighbors=None):
    """Select automatic Edge ports and fixed OOB-of-OOB STP transit ports."""
    targets, fragments_by_name, bond_members, mixed_selectors = (
        _terminal_l2_bridge_domains(document)
    )
    if mixed_selectors:
        details = "; ".join(
            f"{selector} 同时包含独立端口和 bond member {','.join(members)}"
            for selector, members in mixed_selectors
        )
        raise ValueError(f"二层 swp selector 不能混合 bond member：{details}")

    transit_interfaces = _oobofoob_stp_transit_interfaces(template)
    bgp_interfaces = {
        str(name).casefold()
        for name in _requested_bgp_interfaces(document, bgp_neighbors)
    }
    selected = {}
    transit = {}
    for key, domain_fragments in targets.items():
        selector, _domain_name = key
        expanded = {
            str(name).casefold() for name in expand_nvue_selector(selector)
        }
        bgp_overlap = expanded & bgp_interfaces
        if bgp_overlap:
            raise ValueError(
                f"接口 selector {selector} 同时配置 BGP 和二层 bridge；"
                f"冲突接口 {','.join(sorted(bgp_overlap))}"
            )
        transit_overlap = expanded & transit_interfaces
        if transit_overlap:
            if transit_overlap != expanded:
                raise ValueError(
                    f"接口 selector {selector} 同时包含 OOB-of-OOB STP 互联端口 "
                    f"{','.join(sorted(transit_overlap))} 和终端端口；必须拆分 selector"
                )
            transit[key] = domain_fragments
        else:
            selected[key] = domain_fragments
    return (
        selected, transit, targets, fragments_by_name, bond_members,
        mixed_selectors,
    )


def _inject_terminal_l2_stp(
        document, template=None, bgp_neighbors=None, schema_version=2,
        cumulus_version=None):
    """Apply Edge + BPDU Guard to independent L2 ports except STP transits.

    Bond members and peerlink are excluded structurally.  The OOB-of-OOB
    Leaf-to-Spine logical bonds remain normal STP ports so BPDUs can traverse
    that topology.  Existing conflicting values are never overwritten.
    """
    if schema_version != 2:
        return False
    policy = _terminal_l2_stp_policy(cumulus_version)
    shape_errors = _terminal_l2_stp_shape_errors(document)
    if shape_errors:
        raise ValueError(shape_errors[0])
    targets, transit, _all_targets, fragments, _members, _mixed = (
        _select_terminal_l2_targets(document, template, bgp_neighbors)
    )
    peerlink_conflicts = _peerlink_terminal_stp_conflicts(fragments)
    if peerlink_conflicts:
        details = "; ".join(
            f"{selector}.{domain_name} 不得配置 {', '.join(forbidden)}"
            for selector, domain_name, forbidden in peerlink_conflicts
        )
        raise ValueError(f"peerlink STP 互联端口 {details}")
    for (interface_name, domain_name), domain_fragments in sorted(transit.items()):
        configured = sorted(
            setting for setting in _TERMINAL_L2_STP_SETTINGS
            if _stp_values(domain_fragments, setting)
        )
        if configured:
            raise ValueError(
                f"接口 {interface_name} bridge domain {domain_name} 是 "
                "OOB-of-OOB STP 互联端口，不得配置 "
                + ", ".join(configured)
            )
    changed = False
    for (interface_name, domain_name), domain_fragments in sorted(targets.items()):
        target_stp = domain_fragments[0].get("stp")
        if target_stp is None:
            # Some legacy Jinja templates render an empty ``stp:`` placeholder
            # when the global bridge has no inheritable per-port settings.
            # Treat that generated null as an absent mapping and replace it
            # before the general null-pruning pass.
            target_stp = {}
            domain_fragments[0]["stp"] = target_stp
            changed = True
        if not isinstance(target_stp, dict):
            raise ValueError(
                f"接口 {interface_name} bridge domain {domain_name} stp 必须是 mapping"
            )
        for setting, expected in policy.items():
            values = _stp_values(domain_fragments, setting)
            if any(value != expected for value in values):
                actual = ", ".join(repr(value) for value in values)
                raise ValueError(
                    f"接口 {interface_name} bridge domain {domain_name} "
                    f"{setting} 与终端二层端口策略冲突：{actual}"
                )
            if not values:
                target_stp[setting] = expected
                changed = True
    return changed


def _terminal_l2_stp_errors(
        document, template=None, bgp_neighbors=None, schema_version=2,
        cumulus_version=None):
    """Validate automatic Edge policy and OOB-of-OOB normal-STP exceptions."""
    if schema_version != 2:
        return []
    try:
        policy = _terminal_l2_stp_policy(cumulus_version)
        shape_errors = _terminal_l2_stp_shape_errors(document)
        if shape_errors:
            return shape_errors
        (targets, transit, _all_targets, fragments_by_name, bond_members,
         _mixed_selectors) = _select_terminal_l2_targets(
            document, template, bgp_neighbors,
        )
    except ValueError as exc:
        return [str(exc)]
    errors = []
    for selector, domain_name, forbidden in _peerlink_terminal_stp_conflicts(
            fragments_by_name):
        errors.append(
            f"$.set.interface.{selector}.bridge.domain.{domain_name}.stp: "
            f"peerlink STP 互联端口不得配置 {', '.join(forbidden)}"
        )
    for (interface_name, domain_name), domain_fragments in sorted(targets.items()):
        for setting, expected in policy.items():
            values = _stp_values(domain_fragments, setting)
            path = (
                f"$.set.interface.{interface_name}.bridge.domain."
                f"{domain_name}.stp.{setting}"
            )
            if not values:
                errors.append(f"{path}: 独立二层接口缺少 {setting}: {expected}")
            elif any(value != expected for value in values):
                errors.append(
                    f"{path}: 必须为 {expected!r}，实际为 "
                    + ", ".join(repr(value) for value in values)
                )

    for (interface_name, domain_name), domain_fragments in sorted(transit.items()):
        configured = sorted(
            setting for setting in _TERMINAL_L2_STP_SETTINGS
            if _stp_values(domain_fragments, setting)
        )
        if configured:
            errors.append(
                f"$.set.interface.{interface_name}.bridge.domain."
                f"{domain_name}.stp: OOB-of-OOB STP 互联端口"
                f"不得配置 {', '.join(configured)}"
            )

    for selector, configs in sorted(fragments_by_name.items()):
        selected_members = set(expand_nvue_selector(selector)) & bond_members
        if not selected_members:
            continue
        for config in configs:
            bridge = config.get("bridge")
            domains = bridge.get("domain") if isinstance(bridge, dict) else None
            if not isinstance(domains, dict):
                continue
            for domain_name, domain_config in domains.items():
                stp = domain_config.get("stp") if isinstance(domain_config, dict) else None
                if not isinstance(stp, dict):
                    continue
                forbidden = sorted(set(stp) & _TERMINAL_L2_STP_SETTINGS)
                if forbidden:
                    errors.append(
                        f"$.set.interface.{selector}.bridge.domain.{domain_name}.stp: "
                        f"bond member {','.join(sorted(selected_members))} 不得配置 "
                        f"{', '.join(forbidden)}"
                    )
    return errors


def _vrf_default_route_errors(document):
    """Validate that each VRF default next hop is a distinct connected host.

    The Border template historically derived its upstream next hop by adding
    three to the configured VRR address.  That happened to fit the original
    address plan, but it can leave the subnet (or collide with the anycast
    address) when schema v2 derives VRR from subnet minimum/maximum.  Validate
    the rendered result instead of accepting an invalid static route.
    """
    documents = document if isinstance(document, list) else [document]
    interface_fragments = {}
    route_blocks = []
    for index, item in enumerate(documents):
        block = item.get("set") if isinstance(item, dict) else None
        if not isinstance(block, dict):
            continue
        interfaces = block.get("interface")
        if isinstance(interfaces, dict):
            for name, config in interfaces.items():
                if isinstance(config, dict):
                    interface_fragments.setdefault(str(name), []).append(config)
        vrfs = block.get("vrf")
        if isinstance(vrfs, dict):
            route_blocks.append((index, vrfs))

    interface_vrfs = {}
    for name, fragments in interface_fragments.items():
        explicit = {
            str(fragment.get("vrf") or "").strip()
            for fragment in fragments if fragment.get("vrf") is not None
        }
        explicit.discard("")
        if len(explicit) == 1:
            interface_vrfs[name] = next(iter(explicit))
        elif not explicit:
            interface_vrfs[name] = "default"

    networks_by_vrf = {}
    local_by_vrf = {}
    errors = []
    for name, fragments in interface_fragments.items():
        vrf_name = interface_vrfs.get(name)
        if not vrf_name:
            continue
        for fragment in fragments:
            ipv4 = fragment.get("ipv4")
            if not isinstance(ipv4, dict):
                continue
            address_maps = []
            if isinstance(ipv4.get("address"), dict):
                address_maps.append(ipv4["address"])
            vrr = ipv4.get("vrr")
            if isinstance(vrr, dict) and isinstance(vrr.get("address"), dict):
                address_maps.append(vrr["address"])
            for address_map in address_maps:
                for raw_address in address_map:
                    try:
                        interface = ipaddress.ip_interface(str(raw_address))
                    except ValueError:
                        # The general generated-YAML validation reports the
                        # malformed interface address separately.
                        continue
                    if interface.version != 4:
                        continue
                    networks_by_vrf.setdefault(vrf_name, set()).add(
                        interface.network
                    )
                    local_by_vrf.setdefault(vrf_name, set()).add(interface.ip)

    for document_index, vrfs in route_blocks:
        for vrf_name, vrf_config in vrfs.items():
            router = (
                vrf_config.get("router") if isinstance(vrf_config, dict) else None
            )
            static = router.get("static") if isinstance(router, dict) else None
            default = static.get("default") if isinstance(static, dict) else None
            via = default.get("via") if isinstance(default, dict) else None
            if not isinstance(via, dict):
                continue
            networks = networks_by_vrf.get(str(vrf_name), set())
            local_addresses = local_by_vrf.get(str(vrf_name), set())
            for raw_next_hop in via:
                path = (
                    f"$[{document_index}].set.vrf.{vrf_name}.router.static."
                    f"default.via.{raw_next_hop}"
                )
                try:
                    next_hop = ipaddress.ip_address(str(raw_next_hop))
                except ValueError:
                    errors.append(f"{path}: 默认路由 next-hop 不是合法 IP")
                    continue
                if next_hop.version != 4:
                    errors.append(f"{path}: 默认路由目前只支持 IPv4 next-hop")
                    continue
                if next_hop in local_addresses:
                    errors.append(
                        f"{path}: next-hop {next_hop} 与本机 SVI/VRR 地址冲突"
                    )
                    continue
                connected = [
                    network for network in networks
                    if next_hop in network
                    and next_hop not in {
                        network.network_address, network.broadcast_address,
                    }
                ]
                if not connected:
                    expected = ", ".join(
                        str(network) for network in sorted(
                            networks, key=lambda item: (int(item.network_address), item.prefixlen)
                        )
                    ) or "无可用 SVI 网段"
                    errors.append(
                        f"{path}: next-hop {next_hop} 不在 VRF {vrf_name} 的"
                        f"直连接口网段 {expected}"
                    )
    return errors


def _merge_vrl_mapping(target, addition, path="set"):
    """Merge VRL config without overwriting a different existing NVUE value."""
    for key, value in addition.items():
        key_path = f"{path}.{key}"
        if key not in target:
            target[key] = copy.deepcopy(value)
        elif isinstance(target[key], dict) and isinstance(value, dict):
            _merge_vrl_mapping(target[key], value, key_path)
        elif target[key] != value:
            raise ValueError(f"VRL 配置与现有配置冲突：{key_path}")


def _merge_dhcp_relay_mapping(target, addition, path="set"):
    """Merge relay support nodes without creating duplicate top-level keys."""
    for key, value in addition.items():
        key_path = f"{path}.{key}"
        if key not in target:
            target[key] = copy.deepcopy(value)
        elif isinstance(target[key], dict) and isinstance(value, dict):
            _merge_dhcp_relay_mapping(target[key], value, key_path)
        elif target[key] != value:
            raise ValueError(f"DHCP relay 配置与现有配置冲突：{key_path}")


def _inject_dhcp_relay_support(document, device_vars):
    """Merge SVI/VRR loopbacks and version-specific MACs into one ``set``.

    Templates already own the top-level ``system`` and ``vrf`` mappings.  A
    second mapping with the same YAML key would either fail strict parsing or
    be silently ignored by a permissive loader, so the scenario-3 support
    nodes are merged into the parsed document before it is published.
    """
    support = device_vars.get("svi_vrr_support")
    if support is None:
        # Compatibility for direct callers/tests created before SVI/VRR
        # support was deliberately decoupled from DHCP relay enablement.
        support = [
            relay for relay in device_vars.get("dhcp_relays", [])
            if relay.get("mode") == "gateway"
        ]
    if not support or device_vars.get("source_yaml_b64"):
        return False
    set_operations = [
        item["set"] for item in document
        if isinstance(item, dict) and isinstance(item.get("set"), dict)
    ] if isinstance(document, list) else []
    if len(set_operations) != 1:
        raise ValueError(
            "DHCP relay 设备的生成 YAML 必须且只能包含一个 set，"
            f"实际为 {len(set_operations)} 个"
        )

    vrfs = {}
    snippets = {}
    svi_link_macs = {}
    for item in support:
        vrfs[item["vrf"]] = {"loopback": {"ip": {"address": {
            item["loopback_address"]: {},
        }}}}
        for interface, value in item.get("ifupdown_snippets", {}).items():
            previous = snippets.get(interface)
            if previous is not None and previous != value:
                raise ValueError(
                    f"DHCP relay {interface} 需要两个不同的 ifupdown2_eni 配置"
                )
            snippets[interface] = value
        for interface, value in item.get("svi_link_macs", {}).items():
            previous = svi_link_macs.get(interface)
            if previous is not None and previous != value:
                raise ValueError(
                    f"DHCP relay {interface} 需要两个不同的 SVI link MAC"
                )
            svi_link_macs[interface] = value

    addition = {"vrf": vrfs}
    if svi_link_macs:
        addition["interface"] = {
            interface: {"link": {"mac-address": mac}}
            for interface, mac in svi_link_macs.items()
        }
    if snippets:
        addition["system"] = {"config": {"snippet": {
            "ifupdown2_eni": snippets,
        }}}
    _merge_dhcp_relay_mapping(set_operations[0], addition)
    return True


def _inject_generated_vrr_global_state(document):
    """Complete generated active SVI VRR, without overriding declared state.

    The caller excludes imported receipts. Multiple operations are left alone
    unless this addition is needed: guessing which set owns a new router is
    not safe, and an existing enabled/disabled global state is operator input.
    """
    blocks = _nvue_set_operations(document)
    active = False
    for selector, configs in _interface_fragments(document).items():
        expanded = expand_nvue_selector(selector)
        vlan_selector = bool(expanded) and all(
            re.fullmatch(r"vlan\d+", name) for name in expanded
        )
        for config in configs:
            if not (config.get("type") == "svi" or ("type" not in config and vlan_selector)):
                continue
            ipv4 = config.get("ipv4")
            if ipv4 is None:
                continue
            if not isinstance(ipv4, dict):
                raise ValueError(f"VRR interface.{selector}.ipv4 必须是 mapping")
            vrr = ipv4.get("vrr")
            if vrr is None or vrr == {}:
                continue
            if not isinstance(vrr, dict):
                raise ValueError(f"VRR interface.{selector}.ipv4.vrr 必须是 mapping")
            if "state" in vrr and vrr["state"] not in ("enabled", "disabled"):
                raise ValueError(
                    f"VRR interface.{selector}.ipv4.vrr.state 必须是 enabled/disabled"
                )
            if vrr.get("state") != "disabled":
                active = True
    if not active:
        return False

    declared = False
    for block in blocks:
        if "router" not in block:
            continue
        router = block["router"]
        if not isinstance(router, dict):
            raise ValueError("VRR router 必须是 mapping")
        if "vrr" not in router:
            continue
        vrr = router["vrr"]
        if not isinstance(vrr, dict):
            raise ValueError("VRR router.vrr 必须是 mapping")
        if "state" in vrr:
            if vrr["state"] not in ("enabled", "disabled"):
                raise ValueError("VRR router.vrr.state 必须是 enabled/disabled")
            declared = True
    if declared:
        return False
    if len(blocks) != 1:
        raise ValueError(
            f"VRR 自动补全必须且只能包含一个 set，实际为 {len(blocks)} 个"
        )
    blocks[0].setdefault("router", {}).setdefault("vrr", {})["state"] = "enabled"
    return True


def _inject_vrl_into_document(document, device_vars, global_vars):
    """Merge route-leaking into the document's existing, single ``set``.

    NVUE ``nv config replace`` consumes one set operation from these generated
    files.  A second top-level ``- set`` may be accepted syntactically but is
    ignored, so VRL must be merged into the original operation.
    """
    if not device_vars.get("vrl") or device_vars.get("source_yaml_b64"):
        return False
    set_operations = [
        item["set"] for item in document
        if isinstance(item, dict) and isinstance(item.get("set"), dict)
    ] if isinstance(document, list) else []
    if len(set_operations) != 1:
        raise ValueError(
            f"VRL 设备的生成 YAML 必须且只能包含一个 set，实际为 {len(set_operations)} 个"
        )

    vrl = global_vars.get("vrl_render") or {}
    prefix_lists = {}
    for prefix_list in vrl.get("prefix_lists", []):
        rules = {}
        for index, rule in enumerate(prefix_list["rules"], 1):
            match_options = {}
            if rule["max_prefix_len"] is not None:
                match_options["max-prefix-len"] = rule["max_prefix_len"]
            if rule["min_prefix_len"] is not None:
                match_options["min-prefix-len"] = rule["min_prefix_len"]
            rules[str(index)] = {
                "action": "permit",
                "match": {rule["subnet"]: match_options},
            }
        rules[str(len(rules) + 1)] = {"action": "deny", "match": {"any": {}}}
        prefix_lists[prefix_list["name"]] = {"rule": rules}

    route_maps = {}
    for route_map in vrl.get("route_maps", []):
        route_maps[route_map["name"]] = {"rule": {
            "1": {
                "action": {"permit": {}},
                "match": {
                    "ip-prefix-list": route_map["prefix_list"],
                    "type": "ipv4",
                },
            },
            "2": {
                "action": {"deny": {}},
                "match": {"type": "ipv4"},
            },
        }}

    vrfs = {}
    for target in vrl.get("imports", []):
        source = target["sources"][0]
        vrfs[target["vrf"]] = {"router": {"bgp": {"address-family": {
            "ipv4-unicast": {"route-import": {"from-vrf": {
                "list": {source["from_vrf"]: {}},
                "route-map": source["route_map"],
                "state": "enabled",
            }}}
        }}}}

    addition = {
        "router": {"policy": {
            "prefix-list": prefix_lists,
            "route-map": route_maps,
        }},
        "vrf": vrfs,
    }
    _merge_vrl_mapping(set_operations[0], addition)
    return True


def _normalize_management_docker_config(document, *, cumulus_version):
    """Remove the Docker state leaf for Cumulus 5.17+ (>= 5.17)."""
    version_match = re.fullmatch(
        r"\s*(\d+)\.(\d+)(?:\.\d+)?(?:[-+_][0-9A-Za-z][0-9A-Za-z._-]*)?\s*",
        str(cumulus_version or ""),
    )
    if not version_match or (
        int(version_match.group(1)), int(version_match.group(2))
    ) < (5, 17):
        return False
    changed = False
    operations = document if isinstance(document, list) else []
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict) or "set" not in operation:
            continue
        set_block = operation["set"]
        if not isinstance(set_block, dict):
            raise ValueError(f"set[{index}] 必须是 mapping")
        system = set_block.get("system")
        if system is None:
            continue
        if not isinstance(system, dict):
            raise ValueError(f"set[{index}].system 必须是 mapping")
        docker = system.get("docker")
        if docker is None:
            continue
        if not isinstance(docker, dict):
            raise ValueError(f"set[{index}].system.docker 必须是 mapping")
        if "state" not in docker:
            continue
        if docker["state"] != "enabled":
            raise ValueError(
                f"set[{index}].system.docker.state 必须是 enabled 或省略"
            )
        del docker["state"]
        changed = True
    return changed


_DROP_NVUE_NODE = object()


def _prune_nvue_nulls(value):
    """Drop null placeholder operations while preserving explicit empty mappings."""
    if value is None:
        return _DROP_NVUE_NODE, 1
    if isinstance(value, dict):
        if not value:
            return {}, 0
        cleaned = {}
        removed = 0
        for key, child in value.items():
            key_text = str(key)
            if key is None or key_text.casefold() in {"none", "null", "vlannone"}:
                removed += 1
                continue
            new_child, child_removed = _prune_nvue_nulls(child)
            removed += child_removed
            if new_child is not _DROP_NVUE_NODE:
                cleaned[key] = new_child
        if not cleaned:
            return _DROP_NVUE_NODE, removed
        return cleaned, removed
    if isinstance(value, list):
        cleaned = []
        removed = 0
        for child in value:
            new_child, child_removed = _prune_nvue_nulls(child)
            removed += child_removed
            if new_child is not _DROP_NVUE_NODE:
                cleaned.append(new_child)
        return cleaned, removed
    return value, 0


def _build_ref_index(ref_dir: str) -> dict:
    """Build a case-insensitive name→path index of .yaml files under ref_dir."""
    index = {}
    for path in glob.glob(os.path.join(ref_dir, "**", "*.yaml"), recursive=True):
        index[os.path.splitext(os.path.basename(path))[0].casefold()] = path
    return index


def select_cumulus_generation_devices(
    devices, *, deployment_scope="all", air_source_hostnames=(),
):
    """Select Production render sources for one deployment scope."""
    if deployment_scope in {"all", "prod"}:
        return devices
    if deployment_scope != "air":
        raise ValueError(f"unsupported deployment scope: {deployment_scope!r}")
    requested_map = {}
    for item in air_source_hostnames:
        raw = str(item)
        requested_map.setdefault(raw.casefold(), raw)
    available = {str(name).casefold(): name for name in devices}
    missing = [requested_map[key] for key in sorted(set(requested_map) - set(available))]
    if missing:
        raise ValueError(
            "AIR 配置来源设备不存在: " + ", ".join(_compress_hostnames(missing))
        )
    return {
        available[key]: devices[available[key]] for key in sorted(requested_map)
    }


def _matches_cli_target(candidate_hostname, target):
    """Match CLI `target`: short selector via `same_device`, dotted FQDN via exact casefold."""
    raw_target = str(target or "").strip().rstrip(".")
    raw_candidate = str(candidate_hostname or "").strip().rstrip(".")
    if not raw_target or not raw_candidate:
        return False
    if "." in raw_target:
        return raw_candidate.casefold() == raw_target.casefold()
    return device_identity.same_device(candidate_hostname, target)


def _air_source_hostnames_for_devices(devices):
    """Derive exact Production sources represented by the active AIR JSON."""
    air_files = _topology_air_json_files()
    if not air_files:
        raise ValueError("AIR deployment scope 缺少当前 p2p-air.json")
    air_json = max(air_files, key=os.path.getmtime)
    try:
        document = json.loads(Path(air_json).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取 AIR JSON {air_json}: {exc}") from exc
    container = document.get("content", document) if isinstance(document, dict) else None
    nodes = container.get("nodes") if isinstance(container, dict) else None
    if not isinstance(nodes, dict):
        raise ValueError(f"AIR JSON 缺少 object 类型 content.nodes: {air_json}")
    air_info = {
        str(hostname).casefold(): {"hostname": str(hostname)}
        for hostname, node in nodes.items()
        if isinstance(node, dict)
        and (
            str(node.get("os") or "").strip().casefold().startswith("cumulus")
            or str(node.get("os") or "").strip().casefold() == "oob-mgmt-switch"
        )
    }
    prod_names = list(devices)
    selected = set()
    for name in prod_names:
        if _lookup_air_device(air_info, name, production_hostnames=prod_names) is not None:
            selected.add(name)
    return selected


def generate_all(
    target=None, verify=False, ref_dir=None, fail_on_diff=False,
    deployment_scope="all", verbose=False,
):
    global_vars, all_devices = load_devices()
    env = build_env()

    air_sources = (
        _air_source_hostnames_for_devices(all_devices)
        if deployment_scope == "air" else set()
    )
    devices = select_cumulus_generation_devices(
        all_devices,
        deployment_scope=deployment_scope,
        air_source_hostnames=air_sources,
    )

    if target:
        matches = [k for k in devices if _matches_cli_target(k, target)]
        if len(matches) > 1:
            raise ValueError(
                f"设备 '{target}' 在 91-devices.yaml 中匹配多台设备：{', '.join(matches)}"
            )
        match = matches[0] if matches else None
        if match is None:
            print(f"[ERROR] 设备 '{target}' 不在 91-devices.yaml 中")
            sys.exit(1)
        devices = {match: devices[match]}

    if len(devices) < len(all_devices):
        _attach_splitter_profiles(devices, known_hostnames=tuple(all_devices))
    else:
        _attach_splitter_profiles(devices)
    ref_index = _build_ref_index(ref_dir) if ref_dir else {}

    # Prove all generated bond intent before creating the staging directory.
    # In particular, two names can collapse to the same numeric MLAG/EVPN ID
    # (for example bond1s0 and bond10).  Such a project must leave no partial
    # output for a publisher to observe.
    expected_bonds_by_name = {}
    preflight_errors = 0
    for name, device_vars in devices.items():
        if device_vars.get("source_yaml_b64"):
            continue
        try:
            if device_vars.get("_project_schema_version", 1) == 2:
                expected_bonds_by_name[name] = (
                    _expected_active_bond_descriptors(device_vars)
                )
            else:
                preprocess_device(copy.deepcopy(device_vars))
        except ValueError as exc:
            print(f"[ERROR] {name}: bond intent 无效: {exc}")
            preflight_errors += 1
    if preflight_errors:
        print(
            f"[ABORT] bond intent 预检失败：错误 {preflight_errors} 台；"
            "未创建或发布输出目录"
        )
        sys.exit(1)

    if any(not device.get("source_yaml_b64") for device in devices.values()):
        # Only the local render context holds this snapshot. Do not serialize it
        # into 91-devices.yaml or accept a "cache" supplied by that file.
        global_vars = dict(global_vars)
        if os.path.isfile(_GLOBAL_FILE):
            helper = _default_sync_module()
            selected, _ = helper._effective_cumulus_default(
                os.path.dirname(SCRIPT_DIR), version=helper._target_cumulus_version(_GLOBAL_FILE),
            )
            by_name = _refresh_cumulus_defaults_from_global()
            rendered_default = (
                by_name.get(os.path.basename(selected))
                if isinstance(by_name, dict) else None
            )
            if isinstance(rendered_default, str):
                global_vars[_ETH_RENDER_MINIMUM] = _load_generated_yaml(rendered_default)
            else:
                global_vars[_ETH_RENDER_MINIMUM] = _eth_minimum_for_render(global_vars)
        else:
            global_vars[_ETH_RENDER_MINIMUM] = _eth_minimum_for_render(global_vars)

    stage_ctx = None
    staging_dir = None
    if not verify:
        parent_dir = os.path.dirname(os.path.abspath(OUTPUT_DIR))
        os.makedirs(parent_dir, exist_ok=True)
        stage_ctx = tempfile.TemporaryDirectory(
            prefix=f".{os.path.basename(os.path.abspath(OUTPUT_DIR))}.stage-",
            dir=parent_dir,
        )
        staging_dir = os.path.join(stage_ctx.name, "candidate")
        os.makedirs(staging_dir, exist_ok=True)

    try:
        ok = skipped = errors = diffs = 0
        validated_outputs = {}
        progress = _BoundedProgress(len(devices), "ETH")
        action_labels = (
            "CLEAN", "VRL", "DOCKER", "SVI/VRR", "VRR", "STP", "QOS", "EVPN-MH", "BOND",
        )
        action_counts = {label: 0 for label in action_labels}
        removed_null_total = 0

        for index, (name, device_vars) in enumerate(devices.items()):
            if index:
                progress.advance()  # The previous device has finished all checks.
            source_yaml_receipt = bool(device_vars.get("source_yaml_b64"))
            project_schema_version = device_vars.get("_project_schema_version", 1)
            device_template = device_vars.get("template")
            bgp_neighbors = device_vars.get("bgp_neighbors", ())
            expected_bonds = expected_bonds_by_name.get(name)
            try:
                rendered = render(env, global_vars, name, device_vars)
            except Exception as e:
                print(f"[ERROR] {name}: {e}")
                errors += 1
                continue

            try:
                cached_text, cached_doc = _LAST_RENDERED_DOCUMENT
                rendered_doc = cached_doc if cached_text is rendered else _load_generated_yaml(rendered)
            except yaml.YAMLError as e:
                print(f"[ERROR] {name}: 生成的 YAML 语法无效: {e}")
                errors += 1
                continue
            try:
                dhcp_relay_injected = _inject_dhcp_relay_support(
                    rendered_doc, device_vars,
                )
                vrl_injected = _inject_vrl_into_document(
                    rendered_doc, device_vars, global_vars,
                )
                docker_config_normalized = False
                terminal_l2_stp_injected = False
                qos_injected = False
                evpn_uplink_injected = False
                redundancy_policy_normalized = False
                vrr_global_injected = False
                peerlink_breakout_injected = False
                if not source_yaml_receipt and device_template != "mini":
                    peerlink_breakout_injected = _inject_peerlink_breakout_parents(
                        rendered_doc, device_vars,
                    )
                    vrr_global_injected = _inject_generated_vrr_global_state(rendered_doc)
                    docker_config_normalized = _normalize_management_docker_config(
                        rendered_doc,
                        cumulus_version=global_vars.get("version"),
                    )
                    if project_schema_version == 2:
                        terminal_l2_stp_injected = _inject_terminal_l2_stp(
                            rendered_doc, device_template, bgp_neighbors,
                            schema_version=project_schema_version,
                            cumulus_version=global_vars.get("version"),
                        )
                    qos_injected = _inject_qos_policy(
                        rendered_doc, device_template,
                    )
                    if project_schema_version == 2:
                        redundancy_policy_normalized = (
                            _normalize_generated_redundancy_policy(
                                rendered_doc,
                                expected_evpn_mh=any(
                                    item.get("type") == "evpn_multihoming"
                                    for item in expected_bonds
                                ),
                            )
                        )
                    evpn_uplink_injected = _inject_evpn_mh_uplinks(
                        rendered_doc,
                        bgp_neighbors,
                        "evpn_multihoming" in _device_bond_types(device_vars),
                    )
            except ValueError as e:
                print(f"[ERROR] {name}: {e}")
                errors += 1
                continue
            redundancy_errors = _redundancy_mode_errors(
                rendered_doc,
                expected_bond_types=_device_bond_types(device_vars),
                expected_bonds=expected_bonds,
            )
            if redundancy_errors:
                print(
                    f"[ERROR] {name}: 生成的 NVUE YAML 冗余模式冲突："
                    + ", ".join(redundancy_errors[:8])
                )
                errors += 1
                continue
            terminal_l2_stp_errors = (
                [] if (source_yaml_receipt or project_schema_version != 2)
                else _terminal_l2_stp_errors(
                    rendered_doc, device_template, bgp_neighbors,
                    schema_version=project_schema_version,
                    cumulus_version=global_vars.get("version"),
                )
            )
            if terminal_l2_stp_errors:
                print(
                    f"[ERROR] {name}: 终端二层接口 STP 配置无效："
                    + ", ".join(terminal_l2_stp_errors[:8])
                )
                errors += 1
                continue
            qos_errors = _qos_policy_errors(
                rendered_doc, device_vars.get("template"),
            )
            if qos_errors:
                print(
                    f"[ERROR] {name}: QoS 配置无效："
                    + ", ".join(qos_errors[:8])
                )
                errors += 1
                continue
            expected_evpn_mh = (
                _document_evpn_mh_enabled(rendered_doc)
                if device_vars.get("source_yaml_b64")
                else "evpn_multihoming" in _device_bond_types(device_vars)
            )
            evpn_uplink_errors = _evpn_mh_uplink_errors(
                rendered_doc,
                device_vars.get("bgp_neighbors", ()),
                expected_evpn_mh,
            )
            if evpn_uplink_errors:
                print(
                    f"[ERROR] {name}: EVPN-MH BGP uplink 配置无效："
                    + ", ".join(evpn_uplink_errors[:8])
                )
                errors += 1
                continue
            rendered_doc, removed_nulls = _prune_nvue_nulls(rendered_doc)
            if rendered_doc is _DROP_NVUE_NODE:
                print(f"[ERROR] {name}: 删除 null 占位后配置为空")
                errors += 1
                continue
            if (removed_nulls or vrl_injected or docker_config_normalized
                    or dhcp_relay_injected or vrr_global_injected
                    or peerlink_breakout_injected
                    or terminal_l2_stp_injected or qos_injected
                    or evpn_uplink_injected or redundancy_policy_normalized):
                rendered = _dump_generated_yaml(rendered_doc)
            null_paths = _nvue_null_paths(rendered_doc)
            if null_paths:
                print(
                    f"[ERROR] {name}: 生成的 NVUE YAML 包含 null："
                    + ", ".join(null_paths[:8])
                )
                errors += 1
                continue
            reference_errors = _interface_vrf_errors(rendered_doc)
            if reference_errors:
                print(
                    f"[ERROR] {name}: 生成的接口引用无效："
                    + ", ".join(reference_errors[:8])
                )
                errors += 1
                continue
            route_errors = _vrf_default_route_errors(rendered_doc)
            if route_errors:
                print(
                    f"[ERROR] {name}: 生成的 VRF 默认路由无效："
                    + ", ".join(route_errors[:8])
                )
                errors += 1
                continue

            actions = (
                ("CLEAN", removed_nulls,
                 f"已省略 {removed_nulls} 个 null NVUE 空操作"),
                ("VRL", vrl_injected, "已合并到原有单一 set 操作"),
                ("DOCKER", docker_config_normalized,
                 f"Cumulus {global_vars.get('version')} 已省略 docker.state"),
                ("SVI/VRR", dhcp_relay_injected,
                 "已合并 VRF loopback/版本化 SVI MAC 配置"),
                ("VRR", vrr_global_injected, "已补全 router.vrr.state=enabled"),
                ("STP", terminal_l2_stp_injected,
                 "已为独立二层 swp/bond 启用 Edge + BPDU Guard"),
                ("QOS", qos_injected,
                 "已生成全局 lossless RoCE 与物理端口 PFC watchdog"),
                ("EVPN-MH", evpn_uplink_injected,
                 "已为全部 BGP 物理接口启用 uplink tracking"),
                ("BOND", redundancy_policy_normalized,
                 "已移除无 active EVPN-MH bond 的全局 multihoming"),
            )
            for label, applied, detail in actions:
                if applied:
                    action_counts[label] += 1
                    if verbose:
                        print(f"  [{label}] {name}: {detail}")
            removed_null_total += removed_nulls

            if verify:
                ref_path = ref_index.get(name.casefold())
                if ref_path:
                    with open(ref_path, encoding="utf-8") as f:
                        ref = f.read()
                    diff = list(difflib.unified_diff(
                        ref.splitlines(keepends=True),
                        rendered.splitlines(keepends=True),
                        fromfile=f"reference/{name}.yaml",
                        tofile=f"generated/{name}.yaml",
                    ))
                    if diff:
                        diffs += 1
                        print(f"[DIFF] {name}:")
                        print("".join(diff[:40]))
                        if len(diff) > 40:
                            print(f"  ... (共 {len(diff)} 行差异)")
                    else:
                        if verbose:
                            print(f"[MATCH] {name}: 与参考文件一致")
                else:
                    print(f"[SKIP] {name}: 无参考文件可比对")
                    skipped += 1
                ok += 1
            else:
                out_file = os.path.join(staging_dir, f"{name}.yaml")
                with open(out_file, "w", encoding="utf-8") as f:
                    f.write(rendered)
                validated_outputs[os.path.basename(out_file)] = (
                    rendered, rendered_doc,
                )
                ok += 1

        if devices:
            progress.advance()

        if not verify:
            if errors == 0:
                directory_errors = _validate_cached_yaml_directory(
                    staging_dir, validated_outputs,
                )
                if directory_errors:
                    errors += len(directory_errors)
                    for detail in directory_errors:
                        print(f"[ERROR] 生成的 YAML 校验失败：{detail}")
            if errors == 0:
                _atomic_replace_directory(staging_dir, OUTPUT_DIR, stage_ctx.name)
                print(f"输出目录：{OUTPUT_DIR}")
            else:
                print(
                    f"[ABORT] 已检查 {len(devices)} 台，候选通过 {ok} 台，"
                    f"错误 {errors} 项；未写入输出目录"
                )
                sys.exit(1)
        else:
            if errors > 0 or (fail_on_diff and (diffs > 0 or skipped > 0)):
                print(
                    f"[ABORT] 核对未通过：已检查 {len(devices)} 台，"
                    f"差异 {diffs} 台，缺少参考 {skipped} 台，错误 {errors} 项"
                )
                sys.exit(1)
    finally:
        if stage_ctx is not None:
            stage_ctx.cleanup()

    if any(action_counts.values()):
        print("[SUMMARY] 已校验配置动作：")
        for label in action_labels:
            count = action_counts[label]
            if count:
                suffix = (
                    f"，共省略 {removed_null_total} 个 null"
                    if label == "CLEAN" else ""
                )
                print(f"  [{label}] {count} 台{suffix}")
    if verify:
        print(
            f"核对完成：匹配 {ok - diffs - skipped} 台，差异 {diffs} 台，"
            f"缺少参考 {skipped} 台，错误 {errors} 项"
        )
    else:
        print(f"\n完成：生成 {ok} 台，跳过 {skipped} 台，差异 {diffs} 台，错误 {errors} 台")


# ── ETH: patch_descriptions ───────────────────────────────────────────────────

_DOT_LINE_RE  = re.compile(r'"([^"]+)":"([^"]+)"\s+--\s+"([^"]+)":"([^"]+)"')
_SWP_KEY_RE   = re.compile(r'^(\s+)(swp\S+):\s*$')
_SWP_CHILD_RE = re.compile(r'^(swp\d+)s\d+$')
_SWP_PLAIN_RE = re.compile(r'^swp(\d+)$')
_SWP_SUB_RE   = re.compile(r'^(swp\d+)s(\d+)$')
_NO_DESC_SKIP_RE = re.compile(r'oobofoob.*leaf|oob.*leaf|tor|tan.*1gleaf', re.IGNORECASE)


def _compress_ports(ports):
    plain = {}
    sub   = {}
    for p in ports:
        m = _SWP_PLAIN_RE.match(p)
        if m:
            plain[int(m.group(1))] = True
            continue
        m = _SWP_SUB_RE.match(p)
        if m:
            sub.setdefault(m.group(1), []).append(int(m.group(2)))

    def make_ranges(nums):
        if not nums:
            return []
        nums = sorted(nums)
        s = e = nums[0]
        ranges = []
        for n in nums[1:]:
            if n == e + 1:
                e = n
            else:
                ranges.append((s, e)); s = e = n
        ranges.append((s, e))
        return ranges

    result = []
    for s, e in make_ranges(list(plain)):
        if s == e:             result.append(f"swp{s}")
        elif e == s + 1:       result.extend([f"swp{s}", f"swp{e}"])
        else:                  result.append(f"swp{s}-{e}")
    for prefix in sorted(sub, key=lambda p: int(re.search(r'\d+', p).group())):
        for s, e in make_ranges(sub[prefix]):
            if s == e:         result.append(f"{prefix}s{s}")
            elif e == s + 1:   result.extend([f"{prefix}s{s}", f"{prefix}s{e}"])
            else:              result.append(f"{prefix}s{s}-s{e}")
    return result


def _load_dot_lines(dot_file):
    with open(dot_file, encoding="utf-8") as f:
        return f.readlines()


def _load_dot_devices(dot_lines):
    devs = set()
    for line in dot_lines:
        m = _DOT_LINE_RE.match(line.strip())
        if m:
            for raw_dev in (m.group(1), m.group(3)):
                skey = device_identity.short_key(raw_dev)
                if skey:
                    devs.add(skey)
    return devs


def _dot_endpoint_matches_host(
    dot_dev, host, *, aliases=None, known_eth_skeys=None, owner_index=None,
):
    """Match one DOT/intent endpoint against its unique ETH switch owner."""
    host_skey = device_identity.short_key(host)
    if not host_skey:
        return False
    if owner_index is None:
        universe = list(known_eth_skeys or ())
        universe.append(host)
        owner_index = _build_eth_source_owner_index(universe, aliases=aliases)
    matched_owner = _resolve_eth_source_owner(
        dot_dev, owner_index, context="LLDPQ DOT",
    )
    return matched_owner == host_skey


def _grep_dot_descriptions(
    dot_lines, hostname, *, aliases=None, known_eth_skeys=None, owner_index=None,
):
    host_skey = device_identity.short_key(hostname)
    if not host_skey:
        return {}
    if owner_index is None:
        universe = list(known_eth_skeys or ())
        universe.append(hostname)
        owner_index = _build_eth_source_owner_index(universe, aliases=aliases)
    equiv_skeys = (
        owner_index["owner_equiv_skeys"].get(host_skey)
        or _eth_alias_short_keys(hostname, aliases)
    )
    if not equiv_skeys:
        return {}
    desc      = {}
    conflicts = set()
    for lineno, line in enumerate(dot_lines, 1):
        line_folded = line.casefold()
        if not any(sk in line_folded for sk in equiv_skeys):
            continue
        m = _DOT_LINE_RE.match(line.strip())
        if not m:
            continue
        src_dev, src_port, dst_dev, dst_port = m.group(1), m.group(2), m.group(3), m.group(4)
        for (dev, port), (peer_dev, peer_port) in [
            ((src_dev, src_port), (dst_dev, dst_port)),
            ((dst_dev, dst_port), (src_dev, src_port)),
        ]:
            if not _dot_endpoint_matches_host(
                dev, hostname,
                aliases=aliases,
                known_eth_skeys=known_eth_skeys,
                owner_index=owner_index,
            ):
                continue
            val = f"To:----{peer_dev}-----{peer_port}"
            if port in desc and desc[port] != val:
                print(f"[WARNING] dot 文件第 {lineno} 行发现重复连接（端口已有不同对端，将跳过 patch）："
                      f" {dev} {port}  旧对端={desc[port]}  新对端={val}", file=sys.stderr)
                conflicts.add(port)
            desc[port] = val
    for port in conflicts:
        del desc[port]
    return desc


_P2P_EMPTY_DESCRIPTION = "P2P:----UNUSED-----NO-PEER"
_DESCRIPTION_INTENT_SUFFIX = "-description-intent.json"


def _description_intent_path(dot_file):
    path = Path(dot_file)
    suffix = "-lldpq.dot"
    if not path.name.endswith(suffix):
        raise ValueError(f"LLDPQ filename must end with {suffix}: {path}")
    return path.with_name(path.name[:-len(suffix)] + _DESCRIPTION_INTENT_SUFFIX)


def _load_description_intent(dot_file):
    """Load an optional P2P empty-endpoint sidecar bound to this exact DOT."""
    path = _description_intent_path(dot_file)
    if not os.path.lexists(path):
        return []
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError(
            f"description intent must be a single-link regular file: {path}"
        )
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read description intent {path}: {exc}") from exc
    expected_keys = {
        "schema_version", "source_workbook", "lldpq_sha256", "empty_endpoints",
    }
    if not isinstance(document, dict) or set(document) != expected_keys:
        raise ValueError(f"invalid description intent document: {path}")
    if document["schema_version"] != 1:
        raise ValueError(f"unsupported description intent schema: {path}")
    if (not isinstance(document["source_workbook"], str)
            or not document["source_workbook"].strip()
            or Path(document["source_workbook"]).name
            != document["source_workbook"]):
        raise ValueError(f"invalid description intent source workbook: {path}")
    expected_sha256 = hashlib.sha256(Path(dot_file).read_bytes()).hexdigest()
    if document["lldpq_sha256"] != expected_sha256:
        raise ValueError(
            f"description intent does not match current LLDPQ DOT: {path}"
        )
    endpoints = document["empty_endpoints"]
    if not isinstance(endpoints, list):
        raise ValueError(f"description intent endpoints must be a list: {path}")
    validated = []
    seen = set()
    endpoint_keys = {"device", "port", "source_port", "sheet", "row"}
    for index, endpoint in enumerate(endpoints, start=1):
        if not isinstance(endpoint, dict) or set(endpoint) != endpoint_keys:
            raise ValueError(
                f"invalid description intent endpoint #{index}: {path}"
            )
        if (not all(isinstance(endpoint[key], str) and endpoint[key].strip()
                    for key in ("device", "port", "source_port", "sheet"))
                or isinstance(endpoint["row"], bool)
                or not isinstance(endpoint["row"], int)
                or endpoint["row"] < 1):
            raise ValueError(
                f"invalid description intent endpoint #{index}: {path}"
            )
        if any(
            any(character in endpoint[key] for character in ('"', "\\", "\r", "\n", "\0"))
            for key in ("device", "port")
        ):
            raise ValueError(
                f"unsafe description intent endpoint #{index}: {path}"
            )
        key = (device_identity.short_key(endpoint["device"]), endpoint["port"].casefold())
        if key in seen:
            raise ValueError(f"duplicate description intent endpoint: {path}")
        seen.add(key)
        validated.append(endpoint)
    return validated


def _empty_intent_descriptions(
    endpoints, hostname, *, aliases=None, known_eth_skeys=None, owner_index=None,
):
    descriptions = {}
    for endpoint in endpoints:
        if not _dot_endpoint_matches_host(
            endpoint["device"], hostname,
            aliases=aliases,
            known_eth_skeys=known_eth_skeys,
            owner_index=owner_index,
        ):
            continue
        port = endpoint["port"]
        if port in descriptions:
            raise ValueError(
                f"multiple P2P empty intents match {hostname}:{port}"
            )
        descriptions[port] = _P2P_EMPTY_DESCRIPTION
    return descriptions


def _load_csv_hostnames():
    csv_path = _CSV_FILE
    if not os.path.isfile(csv_path):
        return set()
    hosts = set()
    with open(csv_path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            # Only production ETH switches participate in Cumulus LLDP DOT
            # description checks; AIR rows reuse production YAML, and IB/NVL/
            # server/jump rows belong to other domains or have no switch YAML.
            raw_host = (row.get("hostname") or "").strip()
            if not raw_host:
                continue
            row_type = (row.get("type") or "").strip().lower()
            if not row_type:
                row_type = "ib" if raw_host.lower().startswith("ib") else "eth"
            if row_type not in ("eth", "eth_spx", "spx", "spx_leaf", "spx_spine"):
                continue
            h = device_identity.short_key(raw_host)
            if h:
                hosts.add(h)
    return hosts


def _patch_yaml(filepath, host_descriptions):
    with open(filepath, encoding="utf-8") as f:
        lines = f.readlines()

    all_swp_ports = set()
    in_iface = False
    for line in lines:
        s = line.rstrip("\n\r")
        if re.match(r'^    interface:\s*$', s):
            in_iface = True; continue
        if in_iface and s.strip() and len(s) - len(s.lstrip()) <= 4:
            in_iface = False
        if not in_iface:
            continue
        m = _SWP_KEY_RE.match(s)
        if m and len(m.group(1)) == 6:
            all_swp_ports.add(m.group(2))

    patched = False
    result  = []
    in_interface_block   = False
    interface_swp_indent = 6
    missing_in_dot       = []

    for i, line in enumerate(lines):
        stripped = line.rstrip("\n\r")
        if re.match(r'^    interface:\s*$', stripped):
            in_interface_block = True
            result.append(line); continue
        if in_interface_block and stripped.strip():
            if len(stripped) - len(stripped.lstrip()) <= 4:
                in_interface_block = False
        result.append(line)
        if not in_interface_block:
            continue
        m = _SWP_KEY_RE.match(stripped)
        if not m or len(m.group(1)) != interface_swp_indent:
            continue
        indent, port = m.group(1), m.group(2)
        if port in host_descriptions:
            result.append(f"{indent}  description: {host_descriptions[port]}\n")
            patched = True
        else:
            next_stripped = lines[i + 1].rstrip("\n\r") if i + 1 < len(lines) else ""
            if re.match(r'^\s+description:', next_stripped):
                continue
            has_child = any(
                _SWP_CHILD_RE.match(p) and _SWP_CHILD_RE.match(p).group(1) == port
                for p in all_swp_ports
            )
            if not has_child:
                missing_in_dot.append(port)

    if patched:
        with open(filepath, "w", encoding="utf-8") as f:
            f.writelines(result)
    return patched, missing_in_dot, all_swp_ports


def _count_exact_yaml_token(value, target):
    """Count an interface token in keys and scalar values without coercion."""
    if isinstance(value, dict):
        return sum(
            (1 if key == target else 0)
            + _count_exact_yaml_token(item, target)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return sum(_count_exact_yaml_token(item, target) for item in value)
    return 1 if value == target else 0


def _is_generated_breakout_filler_config(config):
    """Recognize only the minimal child config emitted for unused lanes."""
    if not isinstance(config, dict) or config.get("type") != "swp":
        return False
    extra = {key: value for key, value in config.items() if key != "type"}
    return not extra or extra == {
        "qos": {"pfc-watchdog": {"state": "enable"}},
    }


def _unused_breakout_filler_ports(filepath, candidates):
    """Return missing-DOT ports that only exist to complete a breakout mode.

    A port remains a warning unless it is a child of an explicitly configured
    2x/4x/8x parent, has only the generator's minimal filler configuration,
    and is not referenced anywhere else in the generated document.
    """
    try:
        with open(filepath, encoding="utf-8") as stream:
            document = _load_generated_yaml(stream.read())
    except (OSError, UnicodeError, yaml.YAMLError):
        return set()

    fragments = document if isinstance(document, list) else [document]
    interfaces = {}
    for fragment in fragments:
        if not isinstance(fragment, dict):
            continue
        set_fragment = fragment.get("set")
        if not isinstance(set_fragment, dict):
            continue
        interface_fragment = set_fragment.get("interface")
        if not isinstance(interface_fragment, dict):
            continue
        for name, config in interface_fragment.items():
            interfaces.setdefault(name, []).append(config)

    filler_ports = set()
    for port in candidates:
        child = _SWP_SUB_RE.fullmatch(port)
        if child is None:
            continue
        parent, sub_index = child.group(1), int(child.group(2))
        child_configs = interfaces.get(port, [])
        if (
            len(child_configs) != 1
            or not _is_generated_breakout_filler_config(child_configs[0])
            or _count_exact_yaml_token(document, port) != 1
        ):
            continue

        breakout_counts = set()
        for parent_config in interfaces.get(parent, []):
            if not isinstance(parent_config, dict):
                continue
            link = parent_config.get("link")
            breakout = link.get("breakout") if isinstance(link, dict) else None
            if not isinstance(breakout, dict):
                continue
            for mode in breakout:
                match = re.fullmatch(r"(2|4|8)x", str(mode))
                if match:
                    breakout_counts.add(int(match.group(1)))
        if any(sub_index < count for count in breakout_counts):
            filler_ports.add(port)
    return filler_ports


def _port_sort_key(p):
    return [int(c) if c.isdigit() else c for c in re.split(r'(\d+)', p)]


def _run_patch_descriptions(dot_file, output_dir):
    """Build descriptions privately and preserve the last accepted output on error."""
    published_dir = output_dir + "_with_desc"
    parent = os.path.dirname(os.path.abspath(published_dir))
    expected_intents = _load_description_intent(dot_file)
    expected_lines = _load_dot_lines(dot_file)
    expected_hosts = _load_csv_hostnames()
    with tempfile.TemporaryDirectory(prefix=".description-stage-", dir=parent) as stage:
        candidate = os.path.join(stage, "candidate")
        observed_intents, observed_lines, observed_hosts = _build_patch_descriptions(
            dot_file, output_dir, candidate, published_dir,
        )
        if (observed_intents != expected_intents
                or observed_lines != expected_lines
                or observed_hosts != expected_hosts):
            raise ValueError("description sources changed during generation")
        previous = os.path.join(stage, "previous")
        had_previous = os.path.lexists(published_dir)
        if had_previous:
            if not os.path.isdir(published_dir) or os.path.islink(published_dir):
                raise ValueError("previous description output is not a directory")
            os.replace(published_dir, previous)
        try:
            os.replace(candidate, published_dir)
        except BaseException:
            if had_previous:
                os.replace(previous, published_dir)
            raise
    print(f"Output:   {published_dir}")


def _build_patch_descriptions(dot_file, output_dir, dest_dir, published_dir):
    """Inline equivalent of patch_descriptions.main() in a private directory."""
    empty_intents = _load_description_intent(dot_file)
    shutil.copytree(output_dir, dest_dir)

    dot_lines   = _load_dot_lines(dot_file)
    dot_devices = _load_dot_devices(dot_lines)
    csv_hosts   = _load_csv_hostnames()
    aliases     = _load_eth_device_aliases(dot_file=dot_file)
    yaml_files  = [fname for fname in sorted(os.listdir(dest_dir)) if fname.endswith(".yaml")]
    yaml_host_list = [fname[:-5] for fname in yaml_files]
    known_eth_skeys = set(csv_hosts) | {
        sk for yh in yaml_host_list
        if (sk := device_identity.short_key(yh))
    }
    owner_index = _build_eth_source_owner_index(
        [*csv_hosts, *yaml_host_list], aliases=aliases,
    )
    for dot_dev in sorted(dot_devices):
        _resolve_eth_source_owner(dot_dev, owner_index, context="LLDPQ DOT")
    for endpoint in empty_intents:
        if isinstance(endpoint, dict) and "device" in endpoint:
            _resolve_eth_source_owner(
                endpoint["device"], owner_index, context="P2P description intent",
            )
    print(f"Loaded dot file: {dot_file}")

    if csv_hosts:
        absent = sorted(
            h for h in csv_hosts
            if not any(
                _dot_endpoint_matches_host(
                    d, h,
                    aliases=aliases,
                    known_eth_skeys=known_eth_skeys,
                    owner_index=owner_index,
                )
                for d in dot_devices
            )
        )
        if absent:
            print(f"\n[INFO] 以下 {len(absent)} 台设备在 CSV 中有配置，但在 dot 文件中无任何连接记录：")
            # Keep <=2 hosts plain (matching _compress_ports :6277 and WT-1B 2-host fixture).
            shown_absent = _compress_hostnames(absent) if len(absent) > 2 else absent
            for h in shown_absent:
                print(f"  {h}")

    patched_count    = 0
    skipped_count    = 0
    no_desc          = {}
    unused_breakout  = {}
    p2p_empty_patched = {}
    p2p_empty_missing = {}
    no_desc_skipped  = []
    yaml_swp_ports   = {}
    host_dot_ports   = {}

    for fname in yaml_files:
        hostname     = fname[:-5]
        fpath        = os.path.join(dest_dir, fname)
        physical_descs = _grep_dot_descriptions(
            dot_lines, hostname,
            aliases=aliases,
            known_eth_skeys=known_eth_skeys,
            owner_index=owner_index,
        )
        empty_descs = _empty_intent_descriptions(
            empty_intents, hostname,
            aliases=aliases,
            known_eth_skeys=known_eth_skeys,
            owner_index=owner_index,
        )
        overlap = sorted(set(physical_descs) & set(empty_descs), key=_port_sort_key)
        if overlap:
            raise ValueError(
                f"P2P port has both a physical peer and empty intent: "
                f"{hostname}:{overlap[0]}"
            )
        host_descs = dict(physical_descs)
        host_descs.update(empty_descs)
        patched, missing, swp_ports = _patch_yaml(fpath, host_descs)
        yaml_swp_ports[hostname.lower()] = swp_ports
        host_dot_ports[hostname.lower()] = set(physical_descs.keys())
        patched_empty = sorted(set(empty_descs) & swp_ports, key=_port_sort_key)
        missing_empty = sorted(set(empty_descs) - swp_ports, key=_port_sort_key)
        if patched_empty:
            p2p_empty_patched[hostname] = patched_empty
        if missing_empty:
            p2p_empty_missing[hostname] = missing_empty
        filler_ports = _unused_breakout_filler_ports(fpath, missing)
        if filler_ports:
            unused_breakout[hostname] = sorted(
                filler_ports, key=_port_sort_key,
            )
            missing = [port for port in missing if port not in filler_ports]
        if patched:
            patched_count += 1
        else:
            skipped_count += 1
        if missing:
            if _NO_DESC_SKIP_RE.search(hostname):
                access  = [p for p in missing
                           if _SWP_PLAIN_RE.match(p) and 1 <= int(_SWP_PLAIN_RE.match(p).group(1)) <= 48]
                uplinks = [p for p in missing if p not in access]
                if access:
                    no_desc_skipped.append(hostname)
                if uplinks:
                    no_desc[hostname] = uplinks
            else:
                no_desc[hostname] = missing

    extra_in_dot = {}
    for host_lower, dot_ports in host_dot_ports.items():
        if host_lower not in yaml_swp_ports:
            continue
        for port in dot_ports:
            if not re.match(r'^swp\d', port):
                continue
            if port not in yaml_swp_ports[host_lower]:
                extra_in_dot.setdefault(host_lower, []).append(port)

    # Report an empty-peer intent even when no YAML file exists for its
    # device.  Per-file checks above already cover a matching device whose
    # individual port is absent.
    for endpoint in empty_intents:
        if any(
            _dot_endpoint_matches_host(
                endpoint["device"], yh,
                aliases=aliases,
                known_eth_skeys=known_eth_skeys,
                owner_index=owner_index,
            )
            for yh in yaml_host_list
        ):
            continue
        hostname = endpoint["device"]
        ports = p2p_empty_missing.setdefault(hostname, [])
        if endpoint["port"] not in ports:
            ports.append(endpoint["port"])

    print(f"\nPatched:  {patched_count} files")
    print(f"Skipped:  {skipped_count} files (no matching descriptions)")

    if no_desc_skipped:
        print(f"\n[已忽略] swp1-48（1G 接入口）有部分未在 dot 文件中出现（端口未使用），已跳过（共 {len(no_desc_skipped)} 台）：")
        for h in _compress_hostnames(sorted(no_desc_skipped)):
            print(f"  {h}")

    if p2p_empty_patched or unused_breakout:
        print("\n[INFO] breakout 模式自动补齐的未使用子端口：")
    if p2p_empty_patched:
        print("  P2P 空对端，已添加 description：")
        for hostname, ports in sorted(p2p_empty_patched.items()):
            compressed = _compress_ports(ports)
            print(f"    {hostname}: {', '.join(compressed)}")
    if unused_breakout:
        print("  P2P 无记录，未添加 description：")
        for hostname, ports in sorted(unused_breakout.items()):
            compressed = _compress_ports(ports)
            print(f"    {hostname}: {', '.join(compressed)}")

    if p2p_empty_missing:
        print("\n[WARNING] P2P 标记为空的接口未出现在 yaml 中，无法添加 description：")
        for hostname, ports in sorted(p2p_empty_missing.items()):
            compressed = _compress_ports(ports)
            print(f"  {hostname}: {', '.join(compressed)}")

    if no_desc:
        print("\n[WARNING] yaml 中有此接口但 dot 中无连接记录，未添加 description：")
        for hostname, ports in sorted(no_desc.items()):
            if not any(
                _dot_endpoint_matches_host(
                    d, hostname,
                    aliases=aliases,
                    known_eth_skeys=known_eth_skeys,
                    owner_index=owner_index,
                )
                for d in dot_devices
            ):
                print(f"  {hostname}: （设备在 dot 文件中无任何连接记录）")
                continue
            compressed = _compress_ports(sorted(ports, key=_port_sort_key))
            print(f"  {hostname}: {', '.join(compressed)}")

    if extra_in_dot:
        print("\n[WARNING] dot 中有连接记录但 yaml 中无此接口，无法 patch（请检查 CSV 是否已同步 xlsx 新增线路）：")
        for host_lower, ports in sorted(extra_in_dot.items()):
            compressed = _compress_ports(sorted(ports, key=_port_sort_key))
            print(f"  {host_lower}: {', '.join(compressed)}")
    return empty_intents, dot_lines, csv_hosts


def _topology_dot_files(suffix):
    """优先使用固定输入 p2p.xlsx 所指真实文件名对应的 DOT。"""
    candidates = sorted(glob.glob(os.path.join(P2P_OUTPUT_DIR, f"*-{suffix}.dot")))
    input_file = os.path.realpath(os.path.join(P2P_INPUT_DIR, "p2p.xlsx"))
    input_stem = os.path.splitext(os.path.basename(input_file))[0]
    expected = os.path.join(P2P_OUTPUT_DIR, f"{input_stem}-{suffix}.dot")
    return [expected] if os.path.isfile(expected) else candidates


def _topology_air_json_files():
    """Return the AIR JSON export: only the fixed name p2p-air.json (I-031).

    An older <workbook>-air.json left in the project is ignored, whatever its mtime.
    """
    expected = os.path.join(P2P_OUTPUT_DIR, "p2p-air.json")
    return [expected] if os.path.isfile(expected) else []


def prompt_patch_descriptions(output_dir, *, require_descriptions=False):
    """Ask whether to patch swp descriptions using DOT files in P2P/output-p2p."""
    def _refuse(message):
        print(f"[ERROR] {message}")
        sys.exit(1)

    try:
        answer = _timed_input("\n是否要 patch swp 接口 description？[Y/n] ", default="y").strip().lower()
    except EOFError:
        if require_descriptions:
            _refuse("标准输入已关闭，无法确认 LLDP 描述补丁；--require-descriptions 拒绝退回基础配置")
        return
    if answer not in ("y", "yes"):
        if require_descriptions:
            _refuse("已指定 --require-descriptions，不能跳过 LLDP 描述补丁")
        return

    dot_files = _topology_dot_files("lldpq")

    if not dot_files:
        if require_descriptions:
            _refuse(
                f"P2P 输出目录 {P2P_OUTPUT_DIR} 下未找到 *-lldpq.dot 文件；"
                "--require-descriptions 拒绝退回未打描述补丁的基础配置"
            )
        print(f"[WARN] P2P 输出目录 {P2P_OUTPUT_DIR} 下未找到 *-lldpq.dot 文件，跳过 patch")
        return

    if len(dot_files) == 1:
        dot_file = dot_files[0]
        confirm = _timed_input(f"使用 dot 文件：{dot_file}\n确认？[Y/n] ", default="y").strip().lower()
        if confirm in ("n", "no"):
            if require_descriptions:
                _refuse("已指定 --require-descriptions，不能取消 LLDP 描述补丁")
            print("已取消。")
            return
    else:
        print("P2P 输出目录下找到以下 lldpq dot 文件：")
        for i, f in enumerate(dot_files, 1):
            print(f"  [{i}] {os.path.basename(f)}")
        choice = _timed_input(f"请选择 [1-{len(dot_files)}]，或回车取消：", default="1").strip()
        if not choice:
            if require_descriptions:
                _refuse("已指定 --require-descriptions，必须选择有效的 lldpq dot 文件")
            print("已取消。")
            return
        try:
            idx = int(choice) - 1
            if not (0 <= idx < len(dot_files)):
                raise ValueError
        except ValueError:
            if require_descriptions:
                _refuse("无效的 lldpq dot 选择；--require-descriptions 拒绝跳过描述补丁")
            print("[WARN] 无效选择，跳过 patch")
            return
        dot_file = dot_files[idx]

    dot_base = re.sub(r'-lldpq$', '', os.path.splitext(os.path.basename(dot_file))[0])
    selected_xlsx = os.path.realpath(os.path.join(P2P_INPUT_DIR, "p2p.xlsx"))
    selected_stem = os.path.splitext(os.path.basename(selected_xlsx))[0]
    xlsx_file = selected_xlsx if selected_stem == dot_base else ""
    if os.path.isfile(xlsx_file):
        dot_mtime  = os.path.getmtime(dot_file)
        xlsx_mtime = os.path.getmtime(xlsx_file)
        if xlsx_mtime > dot_mtime:
            dot_t  = datetime.fromtimestamp(dot_mtime).strftime("%Y-%m-%d %H:%M:%S")
            xlsx_t = datetime.fromtimestamp(xlsx_mtime).strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[WARNING] xlsx 文件比 dot 文件新，dot 文件可能已过期！")
            print(f"  dot  修改时间：{dot_t}")
            print(f"  xlsx 修改时间：{xlsx_t}")
            print(f"  建议先重新运行 P2P/b-xlsx_to_dot.py 生成新的 dot 文件。")
            cont = _timed_input("是否仍然使用此 dot 文件继续 patch？[Y/n] ", default="y").strip().lower()
            if cont not in ("y", "yes"):
                if require_descriptions:
                    _refuse("dot 文件过期且未确认继续；--require-descriptions 拒绝跳过描述补丁")
                print("已取消。")
                return

    try:
        _run_patch_descriptions(dot_file, output_dir)
    except (OSError, ValueError) as exc:
        print(f"[ABORT] LLDP 描述补丁生成失败：{exc}")
        sys.exit(1)


# ── ETH: air_configs ──────────────────────────────────────────────────────────

_AIR_NODE_RE = re.compile(r'"([^"]+)"\s+\[.*mgmt_ip="([^"]+)"')
_IP_CIDR_RE  = re.compile(r'^(\s+)(\d+\.\d+\.\d+\.\d+)(/\d+):\s*\{\}\s*$')
_IP_GW_RE    = re.compile(r'^(\s+)(\d+\.\d+\.\d+\.\d+):\s*\{\}\s*$')
_AIR_HOST_PREFIX = "AIR-"
_AIR_MGMT_PREFIX = 24
_AIR_MGMT_GATEWAY = "192.168.200.1"


def _load_air_info(air_file):
    """Return AIR node names, ports and management IPs from an AIR dot file."""
    info = {}
    with open(air_file, encoding="utf-8") as f:
        for line in f:
            m = _AIR_NODE_RE.search(line)
            if m:
                key = m.group(1).lower()
                info.setdefault(key, {
                    "hostname": m.group(1), "ports": set(), "mgmt_ip": None
                })
                info[key]["hostname"] = m.group(1)
                info[key]["mgmt_ip"] = m.group(2)
                continue
            m = _DOT_LINE_RE.match(line.strip())
            if m:
                for dev, port in [(m.group(1), m.group(2)), (m.group(3), m.group(4))]:
                    key = dev.lower()
                    info.setdefault(key, {
                        "hostname": dev, "ports": set(), "mgmt_ip": None
                    })
                    info[key]["ports"].add(port)
    return info


def _air_hostname(hostname):
    """Return the AIR hostname without adding the prefix more than once."""
    if hostname.casefold().startswith(_AIR_HOST_PREFIX.casefold()):
        return hostname
    return f"{_AIR_HOST_PREFIX}{hostname}"


def _match_air_production_device(air_hostname, production_hostnames):
    """1A: Match an AIR-* node name to one unambiguous production Ethernet switch hostname."""
    raw_air = str(air_hostname or "").strip()
    if (
        not raw_air.casefold().startswith(_AIR_HOST_PREFIX.casefold())
        or device_identity.short_key(raw_air) == "air-host"
    ):
        return None
    air_skey = device_identity.short_key(raw_air[len(_AIR_HOST_PREFIX):])
    if not air_skey:
        return None

    prod_candidates = [
        str(item).strip() for item in production_hostnames
        if str(item).strip()
    ]
    exact = [
        item for item in prod_candidates
        if device_identity.short_key(item) == air_skey
    ]
    if exact:
        best = exact
    else:
        suffix = [
            item for item in prod_candidates
            if (ps := device_identity.short_key(item))
            and len(air_skey) > len(ps) + 1
            and air_skey.endswith(f"-{ps}")
        ]
        if not suffix:
            return None
        longest = max(len(device_identity.short_key(item)) for item in suffix)
        best = [
            item for item in suffix
            if len(device_identity.short_key(item)) == longest
        ]
    if len(best) > 1:
        names = ", ".join(sorted(best))
        raise ValueError(
            f"AIR 设备 {raw_air} 匹配到多个 production 设备：{names}"
        )
    return best[0]


def _lookup_air_device(air_info, hostname, *, production_hostnames=None):
    """Match a production hostname to one unambiguous AIR DOT/JSON node (1A).

    Only ``AIR-*`` nodes (excluding placeholder ``AIR-host``) participate.
    Exact ``short_key`` match after removing ``AIR-`` takes priority over the
    longest ``-``-bounded site-prefix suffix match; equal-length ties raise
    ``ValueError``.
    """
    target = str(hostname or "").strip()
    target_skey = device_identity.short_key(target)
    if not target_skey:
        return None
    if production_hostnames is not None:
        prod_universe = [str(h).strip() for h in production_hostnames if str(h).strip()]
        if not any(h == target for h in prod_universe):
            prod_universe.append(target)
    else:
        prod_universe = [target]

    exact = []
    suffix = []
    for key, value in air_info.items():
        air_name = str(value.get("hostname") or key or "").strip()
        matched_prod = _match_air_production_device(air_name, prod_universe)
        if matched_prod is None:
            continue
        if production_hostnames is not None:
            if matched_prod != target:
                continue
        elif device_identity.short_key(matched_prod) != target_skey:
            continue
        air_skey = device_identity.short_key(air_name[len(_AIR_HOST_PREFIX):])
        if air_skey == target_skey:
            exact.append(value)
        else:
            suffix.append(value)

    candidates = exact or suffix
    if not candidates:
        return None
    if len(candidates) > 1:
        names = ", ".join(sorted(str(item.get("hostname") or "") for item in candidates))
        raise ValueError(
            f"AIR 设备名匹配不唯一：{hostname} 可匹配 {names}；"
            "请调整 *-air.dot 中的设备名"
        )
    return candidates[0]


def _replace_air_hostname(lines, hostname):
    """Replace the generated NVUE YAML system.hostname value."""
    result = []
    in_system = False
    system_indent = None
    replaced = 0

    for line in lines:
        stripped = line.rstrip("\n\r")
        indent = len(stripped) - len(stripped.lstrip()) if stripped.strip() else None

        system_match = re.match(r'^(\s*)system:\s*$', stripped)
        if system_match:
            in_system = True
            system_indent = len(system_match.group(1))
            result.append(line)
            continue

        if in_system and indent is not None and indent <= system_indent:
            in_system = False
            system_indent = None

        hostname_match = re.match(r'^(\s+)hostname:\s*.*$', stripped) if in_system else None
        if hostname_match:
            result.append(f"{hostname_match.group(1)}hostname: {hostname}\n")
            replaced += 1
            continue

        result.append(line)

    if replaced != 1:
        raise ValueError(
            f"expected exactly one system.hostname entry, found {replaced}"
        )
    return result


def _air_firewall_interface_fragment(ports, *, hostname):
    interfaces = {}
    for value in sorted({str(port).strip() for port in ports}, key=_port_sort_key):
        errors = []
        expanded = _csv_expand_ports(
            value, f"AIR {hostname} topology interface", errors,
        )
        if errors or expanded != [value] or not re.fullmatch(r"swp\d+(?:s\d+)?", value):
            detail = errors[0].strip() if errors else repr(value)
            raise ValueError(f"AIR {hostname} 的 P2P swp 接口无效: {detail}")
        interfaces[value] = {
            "link": {"state": {"up": {}}},
            "type": "swp",
        }
    return [{"set": {"interface": interfaces}}] if interfaces else []


_AIR_TEMPLATE_INTERFACE_RENDERERS = {
    "fw": _air_firewall_interface_fragment,
}


def _air_template_interface_fragment(template, ports, *, hostname):
    """Dispatch optional AIR interface policy through the CSV template value."""
    renderer = _AIR_TEMPLATE_INTERFACE_RENDERERS.get(
        str(template or "").strip().casefold()
    )
    return renderer(ports, hostname=hostname) if renderer is not None else []


def _reject_air_non_switch_splitters(templates, splitter_path):
    """Reject the reviewed no-breakout premise for data-driven AIR classes."""
    managed = {
        str(hostname).casefold(): str(template).strip().casefold()
        for hostname, template in templates.items()
        if str(template).strip().casefold() in _AIR_TEMPLATE_INTERFACE_RENDERERS
    }
    path = Path(splitter_path)
    if not managed or not path.is_file():
        return
    conflicts = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for raw_line in stream:
            if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                continue
            fields = next(csv.reader([raw_line]))
            if not fields:
                continue
            key = fields[0].strip().casefold()
            if key in managed:
                conflicts.add(key)
    if conflicts:
        names = ", ".join(sorted(
            hostname for hostname in templates
            if str(hostname).casefold() in conflicts
        ))
        raise ValueError(
            f"{names} 出现在 03-splitter.log；AIR 非交换机不得使用拆分口"
        )


def _filter_air_yaml(filepath, air_ports, mgmt_ip=None, hostname=None):
    """Filter AIR ports/address and optionally replace system.hostname."""
    with open(filepath, encoding="utf-8") as f:
        lines = f.readlines()

    SWP_INDENT = 6
    result = []
    in_interface = False
    skip_port = False
    in_eth0 = False
    in_eth0_ipv4 = False
    in_eth0_addr = False
    in_eth0_gw   = False

    for line in lines:
        s = line.rstrip("\n\r")

        if re.match(r"^    interface:\s*$", s):
            in_interface = True
            skip_port = False
            in_eth0 = in_eth0_ipv4 = in_eth0_addr = in_eth0_gw = False
            result.append(line)
            continue

        if not in_interface:
            result.append(line)
            continue

        if s.strip() and len(s) - len(s.lstrip()) <= 4:
            in_interface = False
            skip_port = False
            in_eth0 = in_eth0_ipv4 = in_eth0_addr = in_eth0_gw = False
            result.append(line)
            continue

        _iface_key = re.match(r'^(\s{6})(\S+):\s*$', s)
        if _iface_key:
            port = _iface_key.group(2)
            in_eth0 = (port == "eth0")
            in_eth0_ipv4 = in_eth0_addr = in_eth0_gw = False
            if port == "eth0":
                skip_port = False
                result.append(line)
            elif port.startswith("swp") and air_ports:
                skip_port = port not in air_ports
                if not skip_port:
                    result.append(line)
            else:
                # Non-front-panel interfaces (bond, vlan, lo, peerlink, ...)
                # must not inherit the skip state of the preceding swp.
                skip_port = False
                result.append(line)
            continue

        if skip_port:
            continue

        if in_eth0 and mgmt_ip:
            cur_indent = len(s) - len(s.lstrip()) if s.strip() else None

            if re.match(r"^\s{8}ipv4:\s*$", s):
                in_eth0_ipv4 = True
                in_eth0_addr = in_eth0_gw = False
                result.append(line)
                continue

            if in_eth0_ipv4:
                if re.match(r"^\s{10}address:\s*$", s):
                    in_eth0_addr = True
                    in_eth0_gw   = False
                    result.append(line)
                    continue
                if re.match(r"^\s{10}gateway:\s*$", s):
                    in_eth0_gw   = True
                    in_eth0_addr = False
                    result.append(line)
                    continue
                if cur_indent is not None and cur_indent <= 8:
                    in_eth0_ipv4 = in_eth0_addr = in_eth0_gw = False

            if in_eth0_addr:
                mm = _IP_CIDR_RE.match(s)
                if mm:
                    result.append(
                        f"{mm.group(1)}{mgmt_ip}/{_AIR_MGMT_PREFIX}: {{}}\n"
                    )
                    continue

            if in_eth0_gw:
                mm = _IP_GW_RE.match(s)
                if mm:
                    result.append(
                        f"{mm.group(1)}{_AIR_MGMT_GATEWAY}: {{}}\n"
                    )
                    continue

        result.append(line)

    if hostname is not None:
        result = _replace_air_hostname(result, hostname)

    # Validate before replacing the original file.  This checks the complete
    # post-filter document, including the rewritten hostname.
    filtered_doc = _load_generated_yaml("".join(result))
    removed_dependencies = _filter_air_interface_dependencies(filtered_doc, air_ports)
    null_paths = _nvue_null_paths(filtered_doc)
    if null_paths:
        raise ValueError("AIR NVUE YAML 包含 null: " + ", ".join(null_paths[:8]))
    dependency_errors = _air_dependency_errors(filtered_doc, air_ports)
    if dependency_errors:
        raise ValueError("AIR 接口依赖无效: " + ", ".join(dependency_errors[:8]))
    if result == lines and not removed_dependencies:
        return False
    with open(filepath, "w", encoding="utf-8") as f:
        if removed_dependencies:
            _dump_generated_yaml(filtered_doc, stream=f)
        else:
            f.writelines(result)
    return True


def _filter_air_interface_dependencies(document, air_ports):
    """Remove bonds/subinterfaces whose production members do not exist in AIR."""
    if not air_ports:
        return 0
    removed = 0
    docs = document if isinstance(document, list) else [document]
    for item in docs:
        if not isinstance(item, dict):
            continue
        block = item.get("set") if isinstance(item.get("set"), dict) else item
        interfaces = block.get("interface") if isinstance(block, dict) else None
        if not isinstance(interfaces, dict):
            continue

        removed_interfaces = set()
        for ifname in list(interfaces):
            if ifname.startswith("swp") and ifname not in air_ports:
                del interfaces[ifname]
                removed_interfaces.add(ifname)
                removed += 1
        for ifname, config in list(interfaces.items()):
            if not isinstance(config, dict):
                continue
            bond = config.get("bond")
            members = bond.get("member") if isinstance(bond, dict) else None
            if not isinstance(members, dict) or not members:
                continue
            kept = {name: value for name, value in members.items() if name in air_ports}
            if not kept:
                del interfaces[ifname]
                removed_interfaces.add(ifname)
                removed += 1
            elif len(kept) != len(members):
                bond["member"] = kept
                removed += len(members) - len(kept)

        # Subinterfaces based on a removed bond/peerlink cannot be applied.
        for ifname, config in list(interfaces.items()):
            if not isinstance(config, dict):
                continue
            if config.get("base-interface") in removed_interfaces:
                del interfaces[ifname]
                removed += 1

        # Remove interface-based BGP neighbors whose production links were
        # filtered out. IP-address neighbors and peer groups are unaffected.
        def clean_neighbors(value):
            nonlocal removed
            if isinstance(value, dict):
                for key, child in list(value.items()):
                    if key == "neighbor" and isinstance(child, dict):
                        for neighbor in list(child):
                            if (re.fullmatch(
                                    r"(?:swp\d+(?:s\d+)?|bond\d+(?:s\d+)?|peerlink(?:\.4094)?)",
                                    str(neighbor),
                                ) and neighbor not in interfaces):
                                del child[neighbor]
                                removed += 1
                        if not child:
                            del value[key]
                            removed += 1
                            continue
                    clean_neighbors(child)
            elif isinstance(value, list):
                for child in value:
                    clean_neighbors(child)

        clean_neighbors(block)
    return removed


def _interface_vrf_errors(document):
    """Return interfaces that reference undefined non-system VRFs."""
    errors = []
    docs = document if isinstance(document, list) else [document]
    for item in docs:
        if not isinstance(item, dict):
            continue
        block = item.get("set") if isinstance(item.get("set"), dict) else item
        interfaces = block.get("interface") if isinstance(block, dict) else None
        if not isinstance(interfaces, dict):
            continue
        configured_vrfs = (
            block.get("vrf") if isinstance(block.get("vrf"), dict) else {}
        )
        vrfs = set(configured_vrfs) | {"default", "mgmt"}
        for ifname, config in interfaces.items():
            if not isinstance(config, dict):
                continue
            vrf_name = config.get("vrf")
            if vrf_name and vrf_name not in vrfs:
                errors.append(f"{ifname} 引用的 VRF {vrf_name} 不存在")
    return errors


def _air_dependency_errors(document, air_ports):
    """Validate AIR physical ports and interface references after filtering."""
    # AIR DOT intentionally keeps network management links (eth0/mgmt/bmc),
    # while production NVUE YAML only models the switch-side front-panel ports
    # for topology trimming. Management endpoints therefore are not synthetic
    # production ports and must not participate in the strict swp dependency
    # gate.
    air_front_panel_ports = {
        str(port) for port in air_ports if str(port).startswith("swp")
    }
    errors = _interface_vrf_errors(document)
    docs = document if isinstance(document, list) else [document]
    for item in docs:
        if not isinstance(item, dict):
            continue
        block = item.get("set") if isinstance(item.get("set"), dict) else item
        interfaces = block.get("interface") if isinstance(block, dict) else None
        if not isinstance(interfaces, dict):
            continue
        names = set(interfaces)
        bridge = block.get("bridge") if isinstance(block.get("bridge"), dict) else {}
        bridge_domains = (
            bridge.get("domain") if isinstance(bridge.get("domain"), dict) else {}
        )
        valid_base_interfaces = names | set(bridge_domains)
        for missing in sorted(air_front_panel_ports - names, key=_bond_sort_key):
            errors.append(f"AIR DOT 端口 {missing} 在生产 YAML 中不存在")
        for ifname, config in interfaces.items():
            if ifname.startswith("swp") and ifname not in air_front_panel_ports:
                errors.append(f"{ifname} 不在 AIR DOT")
            if not isinstance(config, dict):
                errors.append(f"{ifname} 配置为空")
                continue
            bond = config.get("bond")
            members = bond.get("member") if isinstance(bond, dict) else None
            if isinstance(members, dict):
                for member in members:
                    if member not in air_front_panel_ports or member not in names:
                        errors.append(f"{ifname} 成员 {member} 不可用")
            base = config.get("base-interface")
            if base and base not in valid_base_interfaces:
                errors.append(f"{ifname} base-interface {base} 不存在")

        def check_neighbors(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key == "neighbor" and isinstance(child, dict):
                        for neighbor in child:
                            if (re.fullmatch(
                                    r"(?:swp\d+(?:s\d+)?|bond\d+(?:s\d+)?|peerlink(?:\.4094)?)",
                                    str(neighbor),
                                ) and neighbor not in names):
                                errors.append(f"BGP neighbor {neighbor} 接口不存在")
                    check_neighbors(child)
            elif isinstance(value, list):
                for child in value:
                    check_neighbors(child)

        check_neighbors(block)
    return errors


def prompt_air_configs(output_dir):
    """Ask user whether to generate an AIR config folder filtered by *-air.dot."""
    answer = _timed_input("\n是否要生成 AIR 配置文件夹（根据 *-air.dot 过滤接口）？[Y/n] ", default="y").strip().lower()
    if answer not in ("y", "yes"):
        return

    air_files = _topology_dot_files("air")

    if not air_files:
        print(f"[WARN] P2P 输出目录 {P2P_OUTPUT_DIR} 下未找到 *-air.dot 文件，跳过")
        return

    if len(air_files) == 1:
        air_file = air_files[0]
        confirm = _timed_input(f"使用 dot 文件：{air_file}\n确认？[Y/n] ", default="y").strip().lower()
        if confirm in ("n", "no"):
            print("已取消。")
            return
    else:
        print("P2P 输出目录下找到以下 air dot 文件：")
        for i, f in enumerate(air_files, 1):
            print(f"  [{i}] {os.path.basename(f)}")
        choice = _timed_input(f"请选择 [1-{len(air_files)}]，或回车取消：", default="1").strip()
        if not choice:
            print("已取消。")
            return
        try:
            idx = int(choice) - 1
            if not (0 <= idx < len(air_files)):
                raise ValueError
        except ValueError:
            print("[WARN] 无效选择，跳过")
            return
        air_file = air_files[idx]

    air_info = _load_air_info(air_file)
    print(f"已加载 {len(air_info)} 台设备的信息（来自 {os.path.basename(air_file)}）")

    # AIR is a strict derivative of production YAML: it may rename the host,
    # rewrite management addressing and remove interfaces/dependencies that do
    # not exist in AIR, but it must never synthesize a port missing from the
    # production configuration.  Validate this before creating/replacing the
    # AIR output directory so an invalid partial directory cannot be published.
    missing_from_production = []
    source_yaml_files = sorted(
        fname for fname in os.listdir(output_dir) if fname.endswith(".yaml")
    )
    source_hostnames = [fname[:-5] for fname in source_yaml_files]

    def _air_lookup(hostname):
        return _lookup_air_device(
            air_info, hostname, production_hostnames=source_hostnames,
        )
    for fname in source_yaml_files:
        hostname = fname[:-5]
        dev_info = _air_lookup(hostname)
        if dev_info is None:
            continue
        with open(os.path.join(output_dir, fname), encoding="utf-8") as stream:
            document = _load_generated_yaml(stream.read())
        docs = document if isinstance(document, list) else [document]
        configured = set()
        for item in docs:
            block = item.get("set") if isinstance(item, dict) else None
            interfaces = block.get("interface") if isinstance(block, dict) else None
            if isinstance(interfaces, dict):
                configured.update(name for name in interfaces if str(name).startswith("swp"))
        required_front_panel_ports = {
            str(port) for port in dev_info["ports"]
            if str(port).startswith("swp")
        }
        missing = sorted(
            required_front_panel_ports - configured, key=_bond_sort_key
        )
        if missing:
            missing_from_production.append((hostname, missing))
    if missing_from_production:
        details = "; ".join(
            f"{hostname}: {','.join(ports)}" for hostname, ports in missing_from_production
        )
        raise ValueError(
            "AIR 标准裁剪失败：AIR DOT 端口必须先存在于生产 YAML；" + details
        )

    dest_dir = output_dir + "_air"
    parent_dir = os.path.dirname(os.path.abspath(dest_dir))
    os.makedirs(parent_dir, exist_ok=True)
    modified = 0
    unchanged = 0
    renamed = 0
    not_in_dot = []

    yaml_files = source_yaml_files
    rename_targets = {}
    for fname in yaml_files:
        hostname = fname[:-5]
        dev_info = _air_lookup(hostname)
        if dev_info is None:
            continue
        target_hostname = dev_info["hostname"]
        target = f"{target_hostname}.yaml"
        target_key = target.casefold()
        if target_key in rename_targets and rename_targets[target_key] != fname:
            raise ValueError(
                f"AIR 配置文件名冲突：{rename_targets[target_key]} 和 {fname} -> {target}"
            )
        rename_targets[target_key] = fname

    with tempfile.TemporaryDirectory(
        prefix=f".{os.path.basename(os.path.abspath(dest_dir))}.stage-",
        dir=parent_dir,
    ) as stage_root:
        candidate = os.path.join(stage_root, "candidate")
        shutil.copytree(output_dir, candidate)
        print(f"已拷贝配置文件夹：{dest_dir}")

        for fname in yaml_files:
            hostname = fname[:-5]
            fpath = os.path.join(candidate, fname)
            dev_info = _air_lookup(hostname)
            if dev_info is None:
                not_in_dot.append(hostname)
                os.remove(fpath)
                continue
            # Use the complete node name from *-air.dot (for example
            # AIR-SITE01-OOB-Leaf01), rather than merely adding AIR- locally.
            air_hostname = dev_info["hostname"]
            air_ports = dev_info["ports"]
            mgmt_ip = dev_info["mgmt_ip"]

            if _filter_air_yaml(fpath, air_ports, mgmt_ip=mgmt_ip,
                                hostname=air_hostname):
                modified += 1
            else:
                unchanged += 1

            target_path = os.path.join(candidate, f"{air_hostname}.yaml")
            if os.path.normcase(fpath) != os.path.normcase(target_path):
                if os.path.exists(target_path):
                    raise ValueError(f"AIR 配置文件已存在，无法重命名：{target_path}")
                os.rename(fpath, target_path)
                renamed += 1

        _atomic_replace_directory(candidate, dest_dir, stage_root)

    print(f"\nAIR 配置完成：{modified} 台修改，{unchanged} 台无变化，"
          f"{renamed} 个文件改用 AIR DOT 节点名")
    if not_in_dot:
        print(f"[INFO] 以下 {len(not_in_dot)} 台设备不在 air dot 中，"
              "已从 AIR 输出中删除：")
        for h in _compress_hostnames(sorted(not_in_dot)):
            print(f"  {h}")
    print(f"输出目录：{dest_dir}")


def _air_link_real_endpoints(link, index):
    """Validate the AIR link protocol without treating a sentinel as a node."""
    label = f"AIR JSON link[{index}]"
    if not isinstance(link, list) or len(link) != 2:
        raise ValueError(f"{label} 必须包含两个 endpoint")
    endpoints = []
    for endpoint in link:
        if isinstance(endpoint, str) and endpoint in (AIR_UNCONNECTED_ENDPOINT, AIR_OUTBOUND_ENDPOINT):
            continue
        if not isinstance(endpoint, dict):
            raise ValueError(f"{label} endpoint 类型或协议标记非法")
        for field in ("node", "interface"):
            value = endpoint.get(field)
            if not isinstance(value, str) or not value.strip() or value != value.strip():
                raise ValueError(f"{label} endpoint.{field} 必须是非空字符串")
        endpoints.append(endpoint)
    if not endpoints:
        raise ValueError(f"{label} 必须包含至少一个真实 endpoint")
    return endpoints


def generate_air_hostname_configs(source_dir, output_dir):
    """Create the complete AIR YAML set from the authoritative AIR JSON.

    A node matching a Production hostname receives the Production full config
    with only ``set.system.hostname`` changed (``replace`` mode).  An AIR-only
    Cumulus node receives the effective version/global default plus hostname
    (``patch`` mode).  The latter deliberately contains no synthesized static
    management address.
    """
    # The canonical generator can still be copied into an isolated non-AIR
    # preflight fixture.  Resolve the shared AIR classifier only on the AIR
    # path so those existing schema checks remain self-contained.
    from dynamic_air_inventory import air_device_template

    inventory_path = _CSV_FILE
    inventory_templates = {}
    inventory_raw_names = {}
    if os.path.isfile(inventory_path):
        with open(inventory_path, newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            for row in reader:
                hostname = str(row.get("hostname") or "").strip()
                dev_type = str(row.get("type") or "").strip().casefold()
                if hostname and dev_type == "air":
                    key = hostname.casefold()
                    template = str(row.get("template") or "").strip()
                    previous = inventory_templates.get(key)
                    if previous is not None and previous.casefold() != template.casefold():
                        raise ValueError(f"AIR inventory template 冲突: {hostname}")
                    inventory_templates[key] = template
                    inventory_raw_names.setdefault(key, hostname)

    inventory_hosts = set(inventory_templates)

    air_json_files = _topology_air_json_files()
    if not air_json_files:
        if inventory_hosts:
            raise ValueError(
                f"AIR inventory 有 {len(inventory_hosts)} 台设备，但未找到 p2p-air.json；"
                "请先运行 P2P b-xlsx_to_dot.py"
            )
        print("[INFO] 当前项目没有 AIR inventory/p2p-air.json，不生成 AIR YAML")
        return None
    air_json = max(air_json_files, key=os.path.getmtime)
    try:
        document = json.loads(Path(air_json).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取 AIR JSON {air_json}: {exc}") from exc
    container = document.get("content", document) if isinstance(document, dict) else None
    nodes = container.get("nodes") if isinstance(container, dict) else None
    if not isinstance(nodes, dict):
        raise ValueError(f"AIR JSON 缺少 object 类型 content.nodes: {air_json}")

    air_info = {}
    mac_owners = {}
    for hostname, node in nodes.items():
        if not isinstance(node, dict):
            continue
        os_name = str(node.get("os") or "").strip().casefold()
        if not (os_name.startswith("cumulus") or os_name == "oob-mgmt-switch"):
            continue
        hostname = str(hostname).strip()
        if not _SAFE_HOSTNAME_RE.fullmatch(hostname):
            raise ValueError(
                f"AIR JSON hostname 含不安全字符，不能作为 YAML 文件名: {hostname!r}"
            )
        interfaces = node.get("management_interfaces")
        eth0 = interfaces.get("eth0", {}) if isinstance(interfaces, dict) else {}
        raw_mac = str(
            eth0.get("mac_address") or eth0.get("mac") or ""
        ).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", raw_mac):
            raise ValueError(f"AIR 节点 {hostname} 缺少有效 eth0 MAC: {raw_mac!r}")
        mac_plain = raw_mac.replace(":", "")
        owner = mac_owners.get(mac_plain)
        if owner is not None:
            raise ValueError(f"AIR JSON MAC 冲突: {raw_mac} 同时属于 {owner} / {hostname}")
        mac_owners[mac_plain] = hostname
        key = hostname.casefold()
        if key in air_info:
            raise ValueError(f"AIR JSON hostname 冲突: {hostname}")
        air_info[key] = {
            "hostname": hostname,
            "mac": raw_mac,
            "ports": set(),
            "mgmt_ip": None,
            "template": air_device_template(
                hostname, inventory_templates.get(key, ""),
            ),
        }

    links = container.get("links", [])
    if not isinstance(links, list):
        raise ValueError(f"AIR JSON content.links 必须是 list: {air_json}")
    for index, link in enumerate(links):
        for endpoint in _air_link_real_endpoints(link, index):
            key = str(endpoint.get("node") or "").strip().casefold()
            if key not in air_info:
                continue
            interface = str(endpoint.get("interface") or "").strip()
            if not interface.casefold().startswith("swp"):
                continue
            errors = []
            parsed = _csv_expand_ports(
                interface, f"AIR JSON link[{index}] {air_info[key]['hostname']}", errors,
            )
            if errors or parsed != [interface]:
                detail = errors[0].strip() if errors else repr(interface)
                raise ValueError(f"AIR JSON swp 接口不是已解析端口: {detail}")
            air_info[key]["ports"].add(interface)

    _reject_air_non_switch_splitters(
        {item["hostname"]: item["template"] for item in air_info.values()},
        Path(P2P_INPUT_DIR) / "03-splitter.log",
    )

    json_hosts = set(air_info)
    missing_inventory = [
        inventory_raw_names.get(key, key)
        for key in sorted(inventory_hosts - json_hosts)
    ]
    if missing_inventory:
        raise ValueError(
            "02-devices_config.csv 中的 AIR 设备不在 AIR JSON: "
            + ", ".join(_compress_hostnames(missing_inventory))
        )

    eth_global = load_global("eth")
    target_version = str(eth_global.get("version") or "").strip()
    service_dir = os.path.dirname(SCRIPT_DIR)
    version_default = os.path.join(service_dir, f"default_{target_version}.yaml")
    default_file = version_default if target_version and os.path.isfile(version_default) else os.path.join(service_dir, "default.yaml")
    if not os.path.isfile(default_file):
        raise ValueError(f"找不到 AIR baseline 默认配置: {default_file}")
    rendered_defaults = _refresh_cumulus_defaults_from_global()
    default_name = os.path.basename(default_file)
    try:
        default_text = rendered_defaults[default_name]
    except KeyError as exc:
        raise ValueError(
            f"AIR baseline 站点默认配置未生成: {default_name}"
        ) from exc
    default_document = _load_generated_yaml(default_text)
    if not isinstance(default_document, list):
        raise ValueError(f"AIR baseline 默认配置顶层必须是 list: {default_file}")
    for item in default_document:
        block = item.get("set") if isinstance(item, dict) else None
        system = block.get("system") if isinstance(block, dict) else None
        if isinstance(system, dict) and "hostname" in system:
            raise ValueError(
                f"AIR baseline 默认配置不得预设 hostname: {default_file}"
            )
        interfaces = block.get("interface") if isinstance(block, dict) else None
        if isinstance(interfaces, dict):
            for interface_name in ("eth0", "mgmt"):
                interface = interfaces.get(interface_name)
                ip_block = interface.get("ip") if isinstance(interface, dict) else None
                if isinstance(ip_block, dict) and ip_block.get("address"):
                    raise ValueError(
                        f"AIR baseline 默认配置不得预设 {interface_name} 静态地址: "
                        f"{default_file}"
                    )
    default_sha256 = hashlib.sha256(default_text.encode("utf-8")).hexdigest()

    def baseline_document(hostname):
        result = copy.deepcopy(default_document)
        systems = []
        for item in result:
            block = item.get("set") if isinstance(item, dict) else None
            system = block.get("system") if isinstance(block, dict) else None
            if isinstance(system, dict):
                systems.append(system)
        if len(systems) != 1:
            raise ValueError(
                f"{default_file}: 期望一个 set.system，实际 {len(systems)}"
            )
        systems[0]["hostname"] = hostname
        return result

    temporary = f"{output_dir}.tmp.{os.getpid()}"
    if os.path.lexists(temporary):
        shutil.rmtree(temporary)
    os.makedirs(temporary)
    generated = 0
    targets = set()
    manifest_devices = []
    try:
        artifact = Path(temporary, AIR_EFFECTIVE_DEFAULT_ARTIFACT)
        artifact.write_text(default_text, encoding="utf-8")
        shutil.copymode(default_file, artifact)
        source_files = [
            source for source in sorted(glob.glob(os.path.join(source_dir, "*.yaml")))
            if not os.path.islink(source)
        ]
        source_hostnames = [
            os.path.splitext(os.path.basename(source))[0]
            for source in source_files
        ]
        for source in source_files:
            production_hostname = os.path.splitext(os.path.basename(source))[0]
            device = _lookup_air_device(
                air_info,
                production_hostname,
                production_hostnames=source_hostnames,
            )
            if device is None:
                continue
            air_hostname = device["hostname"]
            target_name = f"{air_hostname}.yaml"
            target_key = air_hostname.casefold()
            if target_key in targets:
                raise ValueError(f"AIR 配置文件名冲突：{target_name}")
            targets.add(target_key)
            text = Path(source).read_text(encoding="utf-8")
            rewritten = "".join(_replace_air_hostname(text.splitlines(True), air_hostname))
            if rewritten == text:
                raise ValueError(
                    f"{production_hostname}.yaml 未找到 system.hostname，无法生成 {target_name}"
                )
            Path(temporary, target_name).write_text(rewritten, encoding="utf-8")
            shutil.copymode(source, Path(temporary, target_name))
            manifest_devices.append({
                "hostname": air_hostname,
                "mac": air_info[target_key]["mac"],
                "profile": "full",
                "apply_mode": "replace",
                "source_hostname": production_hostname,
            })
            generated += 1

        for target_key in sorted(json_hosts - targets):
            device = air_info[target_key]
            target_name = f"{device['hostname']}.yaml"
            baseline = baseline_document(device["hostname"])
            interface_fragment = _air_template_interface_fragment(
                device["template"], device["ports"], hostname=device["hostname"],
            )
            baseline.extend(interface_fragment)
            target_path = Path(temporary, target_name)
            target_path.write_text(
                yaml.dump(
                    baseline, allow_unicode=True, sort_keys=False,
                    default_flow_style=False, width=120,
                    Dumper=_YamlSafeDumperBase,
                ),
                encoding="utf-8",
            )
            shutil.copymode(default_file, target_path)
            manifest_devices.append({
                "hostname": device["hostname"],
                "mac": device["mac"],
                "profile": "baseline",
                "apply_mode": "patch",
                "source_default": os.path.basename(default_file),
                "source_default_sha256": default_sha256,
                "template": device["template"],
                "topology_ports": sorted(device["ports"], key=_port_sort_key)
                if interface_fragment else [],
            })
            targets.add(target_key)
            generated += 1

        missing = sorted(json_hosts - targets)
        unexpected = sorted(targets - json_hosts)
        if missing or unexpected:
            raise ValueError(
                "AIR JSON/生成 YAML hostname 集合不一致："
                f"缺少={missing or '无'}，多余={unexpected or '无'}"
            )
        validation_errors = _validate_yaml_directory(temporary)
        if validation_errors:
            raise ValueError("AIR YAML 严格校验失败: " + "; ".join(validation_errors))
        manifest = {
            "schema_version": 1,
            "environment": "air",
            "source_json": os.path.basename(air_json),
            "target_cumulus_version": target_version,
            "effective_default": default_name,
            "effective_default_artifact": AIR_EFFECTIVE_DEFAULT_ARTIFACT,
            "effective_default_sha256": default_sha256,
            "devices": sorted(manifest_devices, key=lambda item: item["hostname"].casefold()),
        }
        Path(temporary, "air-config-manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        backup = None
        if os.path.exists(output_dir):
            backup = f"{output_dir}.old.{os.getpid()}"
            if os.path.lexists(backup):
                shutil.rmtree(backup)
            os.replace(output_dir, backup)
        try:
            os.replace(temporary, output_dir)
        except Exception:
            if backup and os.path.exists(backup) and not os.path.exists(output_dir):
                os.replace(backup, output_dir)
            raise
        if backup:
            shutil.rmtree(backup)
    finally:
        if os.path.lexists(temporary):
            shutil.rmtree(temporary)
    print(
        f"[OK] AIR 配置：{generated} 份（full="
        f"{sum(item['profile'] == 'full' for item in manifest_devices)}，baseline="
        f"{sum(item['profile'] == 'baseline' for item in manifest_devices)}），"
        f"inventory={os.path.basename(air_json)} → {output_dir}"
    )
    return output_dir


# ══════════════════════════════════════════════════════════════════════════════
# IB-only: csv parsing, yaml generation
# ══════════════════════════════════════════════════════════════════════════════

# IB CSV column indices
_IB_COL_HOSTNAME = 0
_IB_COL_ETH0_IP  = 3
_IB_COL_ETH0_PFX = 4
_IB_COL_ETH0_GW  = 5
_IB_COL_ETH0_MAC = 6
_IB_COL_ETH1_IP  = 7
_IB_COL_ETH1_PFX = 8
_IB_COL_ETH1_GW  = 9
_IB_COL_ETH1_MAC = 10
_IB_NCOLS        = 11


def _na_ib(val):
    return not val or val.strip().upper() == "NA"

def _valid_ip_ib(val):
    try:
        ipaddress.ip_interface(val)
        return True
    except ValueError:
        return False

def _valid_mac_ib(val):
    return bool(re.fullmatch(r'[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}', val))


def _normalize_mac_ib(val):
    """读入时按 M4 规整（I-018）：缺（空或 NA 词）为 ""；认不出时留原值（小写），由 _validate_fields_ib 报格式无效。"""
    try:
        return device_identity.normalize_mac(val)
    except ValueError:
        return val.lower()


def _row_type_ib(row, type_col, hn_col=0):
    """按 type 列判断设备类型；无 type 列时按主机名兜底。"""
    if type_col is not None and len(row) > type_col:
        return row[type_col].strip().lower()
    raw_hn = row[hn_col] if hn_col < len(row) else ""
    return "ib" if raw_hn.strip().lower().startswith("ib") else "eth"


def _load_csv_ib():
    """读取 CSV，返回 ib/nvl 设备列表和错误列表。"""
    devices = []
    errors  = []
    skipped_excluded = {}
    _global_document, schema_version = _load_global_document()

    try:
        f = open(_CSV_FILE, newline="", encoding="utf-8-sig")
    except FileNotFoundError:
        print(f"[ERROR] 找不到配置文件：{_CSV_FILE}")
        sys.exit(1)

    with f:
        reader = csv.reader(f)
        header   = next(reader, [])
        h_lower  = [c.strip().lower() for c in header]
        if schema_version == 2:
            try:
                parse_device_csv_layout(h_lower, schema_version)
            except ValueError as exc:
                errors.append(f"  {exc}")
                return devices, errors
        try:
            hdr_ctx = parse_device_base_header(h_lower, min_base_columns=11)
        except ValueError as exc:
            errors.append(f"  {exc}")
            return devices, errors
        bidx = hdr_ctx["base_indices"]
        ext_idx = hdr_ctx["extension_indices"]
        hn_col = bidx["hostname"]
        type_col = bidx.get("type")
        eth0_ip_col = bidx["eth0_ip"]
        eth0_pfx_col = bidx["eth0_netmask"]
        eth0_gw_col = bidx["eth0_gw"]
        eth0_mac_col = bidx["eth0_mac"]
        eth1_ip_col = bidx["eth1_ip"]
        eth1_pfx_col = bidx["eth1_netmask"]
        eth1_gw_col = bidx["eth1_gw"]
        eth1_mac_col = bidx["eth1_mac"]
        min_ib_cols = eth1_mac_col + 1
        method_col = ext_idx.get("config_method")
        has_source_meta = bool(hdr_ctx["has_source_metadata"])

        for lineno, raw in enumerate(reader, start=2):
            row = [c.strip() for c in raw]
            if not any(row):
                continue
            early_type = _row_type_ib(row, type_col, hn_col)
            if early_type in _NO_EXECUTOR_CONFIG_TYPES and not has_source_meta and len(raw) < len(header):
                raw = list(raw) + [""] * (len(header) - len(raw))
                row = [c.strip() for c in raw]
            try:
                require_device_csv_row_width(
                    raw, len(header), schema_version, lineno=lineno,
                )
            except ValueError as exc:
                errors.append(f"  {exc}")
                continue
            raw_hn = row[hn_col] if hn_col < len(row) else ""
            dev_type = _row_type_ib(row, type_col, hn_col)
            if dev_type in _NO_EXECUTOR_CONFIG_TYPES:
                skipped_excluded[dev_type] = skipped_excluded.get(dev_type, 0) + 1
                continue
            config_method = None
            if method_col is not None:
                if len(row) <= method_col:
                    if dev_type == "eth_jump":
                        config_method = ""
                    else:
                        errors.append(f"  devices_config.csv 第 {lineno} 行 config_method 列缺失")
                        continue
                elif dev_type == "eth_jump" and row[method_col].strip().casefold() in {"", "na", "n/a", "-"}:
                    config_method = ""
                else:
                    try:
                        config_method = validate_device_config_method(dev_type, row[method_col])
                    except ValueError as exc:
                        errors.append(
                            f"  devices_config.csv 第 {lineno} 行 {raw_hn} {exc}"
                        )
                        continue
            if _exclude_config_type(dev_type):
                skipped_excluded[dev_type] = skipped_excluded.get(dev_type, 0) + 1
                continue
            if dev_type not in ("ib", "nvl"):
                continue
            if config_method is None:
                try:
                    config_method = resolve_device_config_method(dev_type)
                except ValueError as exc:
                    errors.append(
                        f"  devices_config.csv 第 {lineno} 行 {raw_hn} {exc}"
                    )
                    continue
            if len(row) < min_ib_cols:
                errors.append(f"  第 {lineno} 行列数不足（{len(row)} < {min_ib_cols}）：{raw}")
                continue
            eth1_valid = (not _na_ib(row[eth1_ip_col])
                          and not _na_ib(row[eth1_pfx_col])
                          and not _na_ib(row[eth1_gw_col]))
            devices.append({
                "type":       dev_type,
                "hostname":   row[hn_col],
                "config_method": config_method,
                "eth0_ip":    row[eth0_ip_col],
                "eth0_pfx":   row[eth0_pfx_col],
                "eth0_gw":    row[eth0_gw_col],
                "eth0_mac":   _normalize_mac_ib(row[eth0_mac_col]),
                "eth1_ip":    row[eth1_ip_col]  if eth1_valid else "",
                "eth1_pfx":   row[eth1_pfx_col] if eth1_valid else "",
                "eth1_gw":    row[eth1_gw_col]  if eth1_valid else "",
                "eth1_mac":   _normalize_mac_ib(row[eth1_mac_col]),
                "has_eth1":   eth1_valid,
            })

    if skipped_excluded:
        excluded_summary = ", ".join(
            f"type={device_type}: {count}"
            for device_type, count in sorted(skipped_excluded.items())
        )
        print(
            f"[INFO] 已忽略 {sum(skipped_excluded.values())} 行显式排除设备"
            f"（{excluded_summary}），不生成配置"
        )
    return devices, errors


def _check_duplicates_ib(devices):
    """检查关键字段的重复值（跳过空值和 NA），返回错误列表。"""
    fields = ("hostname", "eth0_ip", "eth0_mac", "eth1_ip", "eth1_mac")
    seen   = {f: {} for f in fields}
    errors = []

    for dev in devices:
        for field in fields:
            val = dev[field]
            if _na_ib(val):
                continue
            if field == "hostname":
                identity = device_identity.short_key(val)
            elif field in {"eth0_mac", "eth1_mac"}:
                identity = val.casefold()
            else:
                identity = val
            seen[field].setdefault(identity, []).append(dev["hostname"])

    for field, val_map in seen.items():
        for val, hosts in val_map.items():
            if len(hosts) > 1:
                errors.append(f"  重复 {field}={val!r}：{', '.join(hosts)}")

    return errors


def _validate_fields_ib(devices):
    """逐字段格式校验，返回错误列表。"""
    errors = []

    def chk(ok, hostname, field, val):
        if not ok:
            errors.append(f"  {hostname}: {field}={val!r} 格式无效")

    for dev in devices:
        hn = dev["hostname"]
        if not hn:
            errors.append(f"  hostname 为空")
            continue
        if not _SAFE_HOSTNAME_RE.fullmatch(hn):
            errors.append(
                f"  hostname 含不安全字符，不能作为 YAML 文件名: {hn!r}"
            )
            continue
        chk(_valid_ip_ib(f"{dev['eth0_ip']}/{dev['eth0_pfx']}"), hn, "eth0_ip/prefix",
            f"{dev['eth0_ip']}/{dev['eth0_pfx']}")
        chk(_valid_ip_ib(dev["eth0_gw"]),  hn, "eth0_gw",  dev["eth0_gw"])
        chk(_valid_mac_ib(dev["eth0_mac"]) if dev["eth0_mac"] else True,
            hn, "eth0_mac", dev["eth0_mac"])
        if dev["has_eth1"]:
            chk(_valid_ip_ib(f"{dev['eth1_ip']}/{dev['eth1_pfx']}"), hn, "eth1_ip/prefix",
                f"{dev['eth1_ip']}/{dev['eth1_pfx']}")
            chk(_valid_ip_ib(dev["eth1_gw"]),  hn, "eth1_gw",  dev["eth1_gw"])
        if dev["eth1_mac"]:
            chk(_valid_mac_ib(dev["eth1_mac"]), hn, "eth1_mac", dev["eth1_mac"])

    return errors


def _nvos_minimum_system(global_cfg, family):
    """Use the publisher's neutral document and renderer, with the selected project family."""
    if family not in {"ib", "nvl"}:
        raise ValueError(f"未知 NVOS default family: {family}")
    service = Path(SCRIPT_DIR).parent
    if service.name == "cumulus":  # Direct use of the shared generator, not its NVOS entry link.
        service = service.with_name("nvos")
    helper = _default_sync_module()
    with (service / "default.yaml").open(encoding="utf-8") as stream:
        neutral = helper._strict_yaml_load(stream)
    minimum = helper._default_document_with_global(neutral, global_cfg.get("system", {}), section=family)
    return minimum[0]["set"]["system"]


def _build_system_ib(hostname, global_cfg, *, minimum=None):
    if minimum is None:  # Direct helper callers already pass a family-specific global.
        minimum = _nvos_minimum_system(global_cfg, "ib")
    sys_block = copy.deepcopy(minimum)
    sys_block["hostname"] = hostname
    return sys_block


def _build_yaml_ib(dev, global_cfg, *, minimum=None):
    """根据设备参数和全局配置构建 YAML 数据结构。"""
    system = _build_system_ib(dev["hostname"], global_cfg, minimum=minimum)
    return management_document(dev["hostname"], dev, system, nvos=True)


def _write_yaml_ib(data, path):
    tmp = path + ".tmp"
    rendered = yaml.dump(
        data,
        default_flow_style=False,
        allow_unicode=True,
        sort_keys=False,
        width=120,
        Dumper=_GeneratedYamlDumper,
    )
    _load_generated_yaml(rendered)
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(rendered)
    os.replace(tmp, path)


def _generate_group_ib(
    devices, global_cfg, out_dir, target=None, *,
    family="ib", progress=None, verbose=False,
):
    """为一组同类型设备生成 YAML，写入 out_dir/<timestamp>/。

    返回 (generated, errors) 计数。out_dir 的最后一级即时间戳目录。
    """
    if target:
        devices = [d for d in devices if _matches_cli_target(d["hostname"], target)]
    if not devices:
        return 0, 0

    minimum = _nvos_minimum_system(global_cfg, family)
    # 99-output-ib_nvl 可能是 setup 创建的软链接目录。
    parent_dir = os.path.dirname(os.path.abspath(out_dir))
    os.makedirs(parent_dir, exist_ok=True)

    generated = errors = 0
    with tempfile.TemporaryDirectory(
        prefix=f".{os.path.basename(os.path.abspath(out_dir))}.stage-",
        dir=parent_dir,
    ) as stage_root:
        staging_dir = os.path.join(stage_root, "candidate")
        os.makedirs(staging_dir, exist_ok=True)
        for dev in devices:
            hostname = dev["hostname"]
            out_path = os.path.join(staging_dir, f"{hostname}.yaml")
            try:
                data = _build_yaml_ib(dev, global_cfg, minimum=minimum)
                _write_yaml_ib(data, out_path)
                if verbose:
                    eth1_info = (
                        f"  eth1={dev['eth1_ip']}/{dev['eth1_pfx']}"
                        if dev["has_eth1"] else ""
                    )
                    print(
                        f"[OK] {hostname}.yaml  "
                        f"(eth0={dev['eth0_ip']}/{dev['eth0_pfx']}{eth1_info})"
                    )
                generated += 1
            except Exception as e:
                print(f"[ERROR] {hostname}：{e}")
                errors += 1
            if progress is not None:
                progress.advance()

        if errors == 0:
            directory_errors = _validate_yaml_directory(staging_dir)
            if directory_errors:
                errors += len(directory_errors)
                for detail in directory_errors:
                    print(f"[ERROR] 生成的 YAML 校验失败：{detail}")
        if errors == 0:
            _atomic_replace_directory(staging_dir, out_dir, stage_root)
            print(f"输出目录：{out_dir}")
        else:
            dir_label = os.path.basename(os.path.dirname(out_dir))
            print(f"[ABORT] {dir_label} 存在 {errors} 个错误，未写入输出目录")

    return generated, errors


def _generate_all_ib(target=None, *, switch_scope="all", verbose=False):
    devices, parse_errors = _load_csv_ib()

    if parse_errors:
        print("[ERROR] CSV 格式错误，请修正后重新运行：")
        for e in parse_errors:
            print(e)
        sys.exit(1)

    selected = str(switch_scope or "all").strip().casefold()
    if selected not in {"all", "ib", "nvl"}:
        raise ValueError(f"unsupported NVOS switch scope: {switch_scope!r}")
    ib_devices = [
        d for d in devices if d["type"] == "ib" and selected in {"all", "ib"}
    ]
    nvl_devices = [
        d for d in devices if d["type"] == "nvl" and selected in {"all", "nvl"}
    ]

    # 按类型独立校验，互不干扰
    ib_errors  = _validate_fields_ib(ib_devices)  + _check_duplicates_ib(ib_devices)
    nvl_errors = _validate_fields_ib(nvl_devices) + _check_duplicates_ib(nvl_devices)

    if ib_errors:
        print("[ERROR] IB 设备 CSV 存在问题，请修正后重新运行：")
        for e in ib_errors:
            print(e)
    if nvl_errors:
        print("[ERROR] NVL 设备 CSV 存在问题，请修正后重新运行：")
        for e in nvl_errors:
            print(e)
    if target:
        all_devices = ib_devices + nvl_devices
        matched = [d for d in all_devices if _matches_cli_target(d["hostname"], target)]
        if not matched:
            print(f"[ERROR] 设备 '{target}' 不在 CSV 中")
            sys.exit(1)
        ib_devices  = [d for d in matched if d["type"] == "ib"]
        nvl_devices = [d for d in matched if d["type"] == "nvl"]

    total_gen = total_err = 0
    progress = _BoundedProgress(
        (len(ib_devices) if not ib_errors else 0)
        + (len(nvl_devices) if not nvl_errors else 0),
        "NVOS",
    )

    if ib_devices and not ib_errors:
        global_ib = load_global("ib")
        print(f"\n── 生成 IB 配置（{len(ib_devices)} 台）" + "─" * 40)
        gen, err = _generate_group_ib(
            ib_devices, global_ib, OUTPUT_IB_DIR, target,
            family="ib", progress=progress, verbose=verbose,
        )
        total_gen += gen
        total_err += err

    if nvl_devices and not nvl_errors:
        global_nvl = load_global("nvl")
        print(f"\n── 生成 NVL 配置（{len(nvl_devices)} 台）" + "─" * 39)
        gen, err = _generate_group_ib(
            nvl_devices, global_nvl, OUTPUT_NVL_DIR, target,
            family="nvl", progress=progress, verbose=verbose,
        )
        total_gen += gen
        total_err += err

    if total_err:
        print(f"[WARN] 共 {total_err} 台生成失败")
    if ib_errors or nvl_errors:
        print("[WARN] 部分设备因 CSV 校验失败而未生成")
    if total_err or ib_errors or nvl_errors:
        print(
            f"[ABORT] NVOS 生成未全部通过：已生成候选 {total_gen} 台，"
            f"设备错误 {total_err} 台，输入错误 {len(ib_errors) + len(nvl_errors)} 项"
        )
        sys.exit(1)
    print(f"\n完成：共生成 {total_gen} 台")
    return total_gen


def _production_handoff_rows(row, *, presentation_context="standalone"):
    """Narration only: no validation, publication or service authority."""
    if presentation_context == "load-parent":
        return [
            row(),
            row("生成阶段完成；父 load 将继续 MAC 发布、release 校验与服务门禁"),
            row("无需另开终端手工发布或重跑 load。"),
        ]
    if presentation_context != "standalone":
        raise ValueError("unsupported presentation context")
    return [
        row(),
        row("2. 本独立生成流程仅用于隔离开发预览，不激活生产发布或服务"),
        row("   生产不得逐步复制 DHCP/YAML，也不得手工重启服务"),
        row(),
        row("3. 生产请回到仓库根目录，按既定后端执行统一事务："),
        row("   Native/systemd："),
        row("     sudo python3 DAY0-Prepare/11-load.py DAY0-Prepare/<project> --host-role=management-server"),
        row("   Docker/Supervisor，首次部署或 source write 后："),
        row("     sudo ./infra/docker/deploy.sh deploy"),
        row("   已有与 live 来源身份链匹配且经验证的镜像："),
        row("     sudo ./infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>"),
        row("   没有 source write 且已有运行中的 inactive 控制容器："),
        row("     sudo ./infra/docker/deploy.sh load"),
    ]


def _print_info_block_ib(*, presentation_context="standalone"):
    ts = _TS
    W  = 72

    def _dlen(s):
        return sum(2 if ord(c) > 0x7F else 1 for c in s)

    def row(text=""):
        return f"║  {text}{' ' * max(0, W - 2 - _dlen(text))}║"

    generated_kinds = [
        kind for kind, path in (("ib", OUTPUT_IB_DIR), ("nvl", OUTPUT_NVL_DIR))
        if os.path.isdir(path)
    ]
    continued = len(generated_kinds) > 0
    publish_steps = [row("   python3 d-hostname2mac.py -y" + (" \\" if continued else ""))]
    for index, kind in enumerate(generated_kinds):
        suffix = " \\" if index < len(generated_kinds) - 1 else ""
        publish_steps.append(row(f"     template/99-output-ib_nvl/{ts}-{kind}{suffix}"))
    if len(generated_kinds) == 2:
        publish_steps.append(row(f"   两类完成后自动合并为 {ts}-combine/"))
    elif generated_kinds:
        publish_steps.append(row(f"   完成后直接发布 {ts}-{generated_kinds[0]}/"))

    if presentation_context == "load-parent":
        lines = [
            "╔" + "═" * W + "╗",
            row(f"已生成 {len(generated_kinds)} 个输出目录"),
            *[row(f"   template/99-output-ib_nvl/{ts}-{kind}/")
              for kind in generated_kinds],
            *_production_handoff_rows(row, presentation_context=presentation_context),
            "╚" + "═" * W + "╝",
        ]
        print("\n" + "\n".join(lines) + "\n")
        return
    lines = [
        "╔" + "═" * W + "╗",
        row("后续操作步骤"),
        "╠" + "═" * W + "╣",
        row("1. 执行共用 d-hostname2mac.py 生成 MAC 链接并完成发布"),
        row(f"   已生成 {len(generated_kinds)} 个输出目录"),
        row("   （在 nvos/ 目录下执行；"
            + ("两个目录放在同一条命令中" if len(generated_kinds) == 2
               else "一个目录作为命令参数" if len(generated_kinds) == 1
               else "当前没有生成目录") + "）："),
        *publish_steps,
        row("   并原子更新 99-output-ib_nvl/latest；未完成时保留上一版本"),
        *_production_handoff_rows(row),
        "╚" + "═" * W + "╝",
    ]
    print("\n" + "\n".join(lines) + "\n")


def eth_followup_text(ts, *, has_patch, target=None, presentation_context="standalone"):
    """Render an actionable next step without offering an impossible publish."""
    width = 72

    def display_len(value):
        return sum(2 if ord(character) > 0x7F else 1 for character in value)

    def row(text=""):
        padding = width - 2 - display_len(text)
        return f"║  {text}{' ' * max(0, padding)}║"

    lines = [
        "╔" + "═" * width + "╗",
        row("后续操作步骤"),
        "╠" + "═" * width + "╣",
    ]
    if target:
        lines.extend([
            row(f"仅生成了单台设备：{target}"),
            row("该输出不满足完整发布门禁，不能作为完整发布输入。"),
            row("请不带 HOSTNAME 重新运行 90-c2-generate_configs.py："),
            row("python3 90-c2-generate_configs.py -y"),
            row("完整生成成功后，再按该次输出显示的步骤发布。"),
            "╚" + "═" * width + "╝",
        ])
        return "\n" + "\n".join(lines) + "\n"

    if presentation_context == "load-parent":
        lines.extend([
            *_production_handoff_rows(row, presentation_context=presentation_context),
            "╚" + "═" * width + "╝",
        ])
        return "\n" + "\n".join(lines) + "\n"
    lines.extend([
        row("1. 执行 d-hostname2mac.py 生成 MAC 软链接并发布"),
        row("   （在 cumulus/ 目录下执行）："),
        row(f"   python3 d-hostname2mac.py template/99-output/{ts}"),
        row(f"   自动优先使用 patch：{'是' if has_patch else '否'}"),
        row("   Production/AIR 各自链接到独立 YAML；两份配置仅 hostname 不同"),
        row(f"   发布目录：{ts}_combine/；AIR 输入为 {ts}_air/"),
        row(f"   源目录归档为 {ts}_combine_sources.tar.gz 后删除"),
        *_production_handoff_rows(row),
        "╚" + "═" * width + "╝",
    ])
    return "\n" + "\n".join(lines) + "\n"


# ══════════════════════════════════════════════════════════════════════════════
# main
# ══════════════════════════════════════════════════════════════════════════════

def _activate_cli_exec_trace(argv=None):
    try:
        import tools.exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            sys.argv[0] if (sys.argv and sys.argv[0]) else __file__,
            argv,
            http_root=REPOSITORY_ROOT,
        )
    except Exception:
        pass


if __name__ == "__main__":
    if _BRANCH == "eth":
        # ── ETH argument parsing and main flow ──
        parsed = parse_generation_args(_SCRIPT_ARGS, branch="eth")
        _activate_cli_exec_trace(sys.argv[1:])
        if not _HAS_JINJA2:
            print("[ERROR] ETH 分支依赖 Jinja2，请先执行 pip install jinja2")
            sys.exit(1)
        _AUTO_YES = parsed.auto_yes
        if parsed.csv_file:
            _CSV_FILE = os.path.abspath(parsed.csv_file)
            print(f"[INFO] 使用指定 CSV: {_CSV_FILE}")
        _generate_devices_yaml()
        target = parsed.hostname
        generate_all(
            target=target, verify=parsed.verify, ref_dir=parsed.ref_dir,
            fail_on_diff=parsed.fail_on_diff,
            deployment_scope=parsed.deployment_scope,
            verbose=parsed.verbose,
        )
        if not parsed.verify:
            if should_prompt_descriptions(parsed):
                prompt_patch_descriptions(
                    OUTPUT_DIR,
                    require_descriptions=parsed.require_descriptions,
                )
            else:
                print("[INFO] --skip-descriptions：已显式跳过 LLDP 描述 patch")

            ts            = os.path.basename(OUTPUT_DIR)
            with_desc_dir = OUTPUT_DIR + "_with_desc"
            if os.path.lexists(with_desc_dir) and (
                os.path.islink(with_desc_dir) or not os.path.isdir(with_desc_dir)
            ):
                print(f"[ABORT] 描述补丁输出路径不是真实目录：{with_desc_dir}")
                sys.exit(1)
            has_patch     = os.path.isdir(with_desc_dir) and not os.path.islink(with_desc_dir)
            if parsed.require_descriptions and not has_patch:
                print(
                    f"[ABORT] 已要求描述补丁（--require-descriptions），"
                    f"但未生成有效目录：{with_desc_dir}"
                )
                sys.exit(1)
            try:
                _validate_final_yaml_outputs(
                    OUTPUT_DIR, with_desc_dir if has_patch else None,
                )
                air_source_dir = with_desc_dir if has_patch else OUTPUT_DIR
                if parsed.deployment_scope != "prod":
                    generate_air_hostname_configs(
                        air_source_dir, OUTPUT_DIR + "_air",
                    )
            except ValueError as exc:
                print(f"[ABORT] {exc}")
                sys.exit(1)

            print(eth_followup_text(
                ts, has_patch=has_patch, target=target,
                presentation_context=parsed.presentation_context,
            ))

    else:
        # ── IB argument parsing and main flow ──
        parsed = parse_generation_args(_SCRIPT_ARGS, branch="ib")
        _activate_cli_exec_trace(sys.argv[1:])
        _AUTO_YES = parsed.auto_yes
        target = parsed.hostname
        n = _generate_all_ib(
            target=target, switch_scope=parsed.switch_scope or "all",
            verbose=parsed.verbose,
        )
        if n > 0:
            _print_info_block_ib(presentation_context=parsed.presentation_context)
