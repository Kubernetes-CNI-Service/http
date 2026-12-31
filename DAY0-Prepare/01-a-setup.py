#!/usr/bin/env python3
"""
激活一个 DAY0 项目：让 DAY0-Prepare/activate-project 指向它，并核对树里经这个指针的固定链接。

树里所有用到项目文件的链接都经过同一个指针（R-016 §2），例如
ethernet/eth.csv → ../DAY0-Prepare/activate-project/eth.csv；切换项目只换指针这一个链接。

用法：
  python3 01-a-setup.py <项目名>                 # 只接受 DAY0-Prepare 的直接子目录（真实目录，不是 template）
  python3 01-a-setup.py -y|--yes <项目名>        # 从另一个项目切换过来时不再询问（--confirm-project-switch 同义）
  python3 01-a-setup.py --dry-run <...>          # 只显示操作，不实际创建
  python3 01-a-setup.py --strict --dry-run <...> # 部署前严格校验占位文件
  python3 01-a-setup.py --force <...>            # 校验错误降为警告，照样准备和切换
  python3 01-a-setup.py --p2p-file=<文件名> <...> # 多个 P2P XLSX 时明确选择 P2P 源
  python3 01-a-setup.py --create <项目名>        # 只初始化新项目，不激活
  python3 01-a-setup.py --status             # 只读：activate-project 与链接规格表的状态；有问题时退出码 1
  python3 01-a-setup.py --check-template     # 只读：template 是否带齐规格表的固定名；缺必需项时退出码 1
  python3 01-a-setup.py --list-projects

激活分 6 步，每一步都能重复执行（R-016 §4.2）；不回滚、不加切换标记，出了问题就再跑一次 setup：
  1. 校验目标项目，什么都不写；不通过以 2 退出。
  2. 准备目标项目（模板补齐、公钥、P2P 选择、输出目录、受管 initial-setup 的 infra-neutral.conf），
     只写这个项目；出错以 1 退出，不切换。
  3. 核对链接规格表（project_contract.SETUP_LINK_SPECS），错误只计数。
  4. 切换 activate-project：已指向目标就跳过；原来指向另一个项目时询问一次（-y/--yes 跳过）。
     随后按目标项目刷新 4 个公钥目录里逐把公钥的链接、latest_yaml、共享镜像、optimize sample、
     清理旧链接、绑定 infra/logs。
  5. 写派生记录 ztp/.setup_manifest（首行是项目真实路径；判断当前项目一律看指针）。
  6. 汇总：有错误以 1 退出，否则 0；第 3 步以后的错误不撤销切换。
切换那一刻正在运行的工具（采集、升级、手工脚本），结果不保证；ZTP/DHCP 服务在运行时请用 load 切换。
--csv-dir 已退役（R-016 Q1）：在项目里建 02-devices_config.csv → 外部文件 的链接代替（R-014 第 3 条）。

链接规则（R-014 第 1、2 条，R-016 §4.3）：已有的链接直接替换，不询问，并打印旧目标 → 新目标；
同名位置是真实文件或目录时只报错、计数，不删；补齐模板和准备输出时，不往项目里指向项目外的链接里写。

被 sudo 或 root 运行时同 load 按项目属主判身份（I-006）：其他用户经 sudo 在入口拒绝、什么都不动；代表 U 时由 U 的
身份按 U 的家目录准备 laptop.pub（U 没有 key 时只提示 U 执行 ssh-keygen），本次在项目里新建的条目交给 U；不加 sudo
运行与 v3.1.2 相同；管理服务器上切项目仍经 load。
"""

import argparse
import base64
from contextlib import contextmanager, nullcontext
import ctypes
import csv
from datetime import datetime
import errno
import fnmatch
import glob
import ctypes
import errno
import hashlib
import io
import ipaddress
import json
import os
import platform
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ZTP_TOOLS_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "ztp", "tools"))
if ZTP_TOOLS_DIR not in sys.path:
    sys.path.insert(0, ZTP_TOOLS_DIR)
from sample_links import (
    LINK_NAMES,
    comparison_output_directory,
    prepare_comparison_output,
    sample_directory,
    sample_link_targets,
)

# ── 路径 ──────────────────────────────────────────────────────────────────────

HERE         = os.path.dirname(os.path.realpath(__file__))   # DAY0-Prepare/
HTTP_BASE    = os.path.normpath(os.path.join(HERE, ".."))    # http/
TOOLS_DIR    = os.path.join(HTTP_BASE, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
from project_contract import (
    validate_spx_templates, validate_spx_inventory, normalize_minerva_policy,
    SETUP_ZTP_MAPPINGS, SETUP_WORKSPACE_INPUT_MAPPINGS,
    PROJECT_FILES_LINK_DIRS, PROJECT_FILES_LINK_NAME, project_files_link_target,
    infra_log_root_lock, infra_log_pending_state_names,
    P2P_INPUT_PATHS, P2P_OUTPUT_PATHS, P2P_AIR_PATH,
    BRINGUP_OUTPUT_SPECS, BRINGUP_INPUT_SPECS, BRINGUP_IMAGE_LINKS,
    ANALYZER_INPUT_SPECS, ANALYZER_OUTPUT_SPECS,
    NETWORK_MONITOR_SPECS, NETWORK_CSV_MAPPINGS, NETWORK_INVENTORY_LINKS,
    MONITOR_RUNTIME_MAPPINGS, LATEST_YAML_SPECS, PUBLICKEY_DIRECTORIES, SETUP_LINK_SPECS,
    ACTIVE_PROJECT_EXCLUDED_NAMES, ACTIVE_PROJECT_POINTER, RETIRED_SETUP_LINKS, SHARED_LINK_SPECS,
    active_project_dir, pointer_link_specs,
    pointer_link_target, setup_dynamic_link_patterns,
    detect_global_schema_version,
    normalize_bcm_policy,
    normalize_fabricstudio_web_url,
    normalize_issue_tracker_policy,
    normalize_redundancy_mac,
    normalize_switch_yaml_file_policy,
    normalize_v2_mlag_policy,
    normalize_v2_vrr_policy,
    parse_device_csv_layout,
    require_project_eligible,
    require_device_csv_row_width,
    safe_load_global_yaml,
    validate_cumulus_dns_domain,
    validate_dhcp_subnet_placements,
    validate_optional_ib_upgrade,
    validate_service_endpoint,
    validate_ztp_url_prefix,
    v2_vrr_ipv4_plan,
)
import cli_args
from deployment_lock import LOCK_FD_ENV, DeploymentLockError, deployment_lock
from project_pointer import assert_p2p_source_snapshot, p2p_source_snapshot
from _package_common import (
    P2PSelectionError,
    newest_project_p2p,
    read_project_input_links,
    select_project_p2p_source,
)
from ztp_service_runtime import (
    RUNTIME_BACKEND_ENV,
    RuntimeContractError,
    snapshot_subnet_csv_text,
    stop_native_ztp_monitors,
    subnet_csv_record_start_lines,
)
import ssh_key_preparation as ssh_keys
# M4 needs the repository root and the package name (P3b :162); tools/ stays for the flat imports above.
if HTTP_BASE not in sys.path:
    sys.path.insert(0, HTTP_BASE)
import tools.cumulus_aaa as cumulus_aaa
import tools.device_identity as device_identity
import tools.devices_csv as devices_csv
import tools.project_loader as project_loader
ZTP          = os.path.normpath(os.path.join(HERE, "..", "ztp"))
TEMPLATE_DIR = os.path.join(HERE, "template")                # DAY0-Prepare/template/
IMAGE_DIR    = os.path.join(HTTP_BASE, "image")               # 项目无关的共享系统镜像
# D-3（v3.1.2 WP-1）：准备步骤把代码树里这一份中性 DNS/NTP/TIMEZONE 写进受管 initial-setup 的缺省 tool 根。
INFRA_NEUTRAL_SOURCE = os.path.join(HTTP_BASE, "infra", "infra-neutral.conf")

# ── 固定映射：(ztp相对路径, 项目相对路径, 类型) ──────────────────────────────
# 类型：
#   "file"       - 源文件必须存在，建文件符号链接
#   "file_opt"   - 源文件不存在时只警告，不报错
#   "dir"        - 源目录必须存在（会自动创建），建目录符号链接
#   "output"     - 输出文件：在项目中创建空文件（若不存在），然后建文件符号链接

MAPPINGS = list(SETUP_ZTP_MAPPINGS)

# ZTP 目录之外、同样随当前部署项目切换的输入链接。
WORKSPACE_INPUT_MAPPINGS = list(SETUP_WORKSPACE_INPUT_MAPPINGS)
INFRA_LOG_REL = "infra/logs"

# 所有 P2P 消费工具只使用固定文件名 p2p.xlsx；setup 将同一个项目源文件
# 挂载到以下五个输入入口，并让两个转换流程共享同一个输出目录。
P2P_INPUT_LINKS = [os.path.join(HTTP_BASE, name) for name in P2P_INPUT_PATHS]
P2P_OUTPUT_LINKS = [os.path.join(HTTP_BASE, name) for name in P2P_OUTPUT_PATHS]
P2P_AIR_JSON_LINK = os.path.join(HTTP_BASE, P2P_AIR_PATH)

# InfiniBand bringup 工具的项目归档目录。工具仍使用自己目录下的固定名称，
# setup 负责将其切换到当前项目的统一 IB/NVLink 输出树。
BRINGUP_OUTPUT_MAPPINGS = [(os.path.join(HTTP_BASE, name), target)
                            for name, target in BRINGUP_OUTPUT_SPECS]

# P2P 校验工具读取当前项目监控采集原始数据的固定入口。
ANALYZER_INPUT_MAPPINGS = [(os.path.join(HTTP_BASE, name), target)
                            for name, target in ANALYZER_INPUT_SPECS]
ANALYZER_OUTPUT_MAPPINGS = [(os.path.join(HTTP_BASE, name), target)
                            for name, target in ANALYZER_OUTPUT_SPECS]

# ── 辅助 ──────────────────────────────────────────────────────────────────────

_AUTO_YES = False  # -y/--yes：跨项目切换和发布指针替换都不询问（R-016 Q4）
_DRY_RUN  = False
_FORCE    = False  # --force：校验错误降为警告，照样准备和切换（O13，独立于 -y）
_STRICT   = False  # --strict：把空公钥/xlsx/共享镜像占位文件视为错误
_NO_UPGRADE = False  # load --no-upgrade：不检查或发布升级镜像
_P2P_FILE = None   # --p2p-file 指定的项目根目录或 p2p/ 下的 XLSX
_SWITCH_SCOPE = None  # --switch 给定的设备族集合；None 时按 CSV 推断（_switch_families）
_P2P_SOURCE = None # 本次 setup 选定的唯一 P2P 源
_P2P_SOURCE_IDENTITY = None  # 本次 setup 选定 P2P 源及 p2p/ 链接的元数据快照
_LINK_ERRORS = 0   # 本次 setup 中所有固定/动态链接错误数
_INFRA_LOG_MIGRATION = None  # 待 manifest 成功后清理的原目录备份
_CONFIRM_PROJECT_SWITCH = False  # --confirm-project-switch：-y/--yes 的跨项目切换确认，load 使用
# R-035/P053 (v3.1.6 WP-NS2)：load 的 Native 管理服务器子进程（HTTP_SETUP_KEY_MODE=server-delegated-native）
# 可以没有电脑公钥：缺失或 0 字节的 laptop.pub 不挡 setup，只发布管理服务器公钥
_LAPTOP_KEY_OPTIONAL = False
NATIVE_NO_LAPTOP_KEY = "未提供电脑公钥，本次只发布管理服务器公钥"
_OPERATOR = None  # root 代表项目属主时 _setup_operator 的 Resolution（I-006）；其余 None，load 进程内也是 None
_IN_MAIN_CLI = False
_REAL_OS_GETEUID = os.geteuid
_REAL_OS_LCHOWN = os.lchown
_SCRIPT_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

MANIFEST_FILE = os.path.join(ZTP, ".setup_manifest")  # setup 创建的链接清单
MAX_DISCOVERY_METADATA_BYTES = 4 * 1024 * 1024
OUTPUT_USAGE_WARNING_BYTES = 10 * 1024 * 1024 * 1024

RESET = "\033[0m"
GREEN = "\033[32m"
YELLOW= "\033[33m"
RED   = "\033[31m"
CYAN  = "\033[36m"

def _c(color, s): return f"{color}{s}{RESET}"

def _confirm_overwrite(link_path):
    if _AUTO_YES:
        return True
    cur = os.readlink(link_path)
    print(_c(YELLOW, f"  [已存在] {link_path}"))
    print(f"         当前指向：{cur}")
    if not sys.stdin.isatty():
        print(_c(YELLOW, "  [SKIP] 非交互终端不覆盖；请使用 -y 明确确认"))
        return False
    try:
        ans = input("  覆盖？[y/N] ").strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


def _safe_target_path(root, path):
    """R-014 第 2 条 / I-027: return ``path`` when its real path stays inside ``root``, else report and None.

    realpath follows every link on the way, a dangling leaf included, so a link inside the project is fine
    and nothing is ever written through a link that leaves it (owner 2026-11-02: 「不向指向外部目录的链接
    里写东西」).  Skipping is a notice, not an error: such user links are allowed (R-014 第 3 条).
    """
    real_root = os.path.realpath(root)
    real = os.path.realpath(path)
    if real == real_root or real.startswith(real_root + os.sep):
        return path
    print(_c(YELLOW, f"  [SKIP] 跳过：{path} 是指向项目外的链接（→ {real}），不写入"))
    return None


def _prepare_project_dir(proj_dir, path):
    """Make a missing project directory of the preparation step; never through a link out of the project."""
    if os.path.isdir(path) or _safe_target_path(proj_dir, path) is None:
        return
    if _DRY_RUN:
        print(_c(CYAN, f"  [DRY] mkdir {os.path.relpath(path, HERE)}/"))
    else:
        os.makedirs(path, exist_ok=True)


def _link_text(link_path, target_path):
    """The relative text of a link at ``link_path`` to ``target_path``."""
    return os.path.relpath(target_path, os.path.dirname(link_path))


def _spec_link_text(row):
    """Expected text of a G12 table row (project_contract.SETUP_LINK_SPECS); the one place that names it.

    A project row goes through the pointer, relpath("DAY0-Prepare/activate-project/<name>", link dir), so its
    text never depends on the project (R-016 §2); a repository alias keeps its text.
    """
    if row.base == "repository":
        return _link_text(os.path.join(HTTP_BASE, row.path), os.path.join(HTTP_BASE, row.target))
    return pointer_link_target(row.path, row.target)


def _reconcile_links(links):
    """R-016 §4.3 / R-014 第 1 条: setup's one link reconcile engine.

    ``links`` are (tree link path, exact link text) pairs; the text is the caller's (table rows take it from
    _spec_link_text).  Each position is judged by its link text alone, never by realpath:
      nothing there                      -> temporary link + os.replace;
      a link with exactly this text      -> left alone;
      any other link (another target, an absolute or roundabout path) -> atomically replaced, old -> new printed;
      a real file or directory           -> error, counted, kept; the following entries still run.
    No prompt: every position is setup's (owner 2026-11-02: 「如果发现需要创建的链接已经存在，那么可以先解开
    再创建」).  Leftover ``.<name>.tmp.*`` links of any earlier process are removed first.
    Returns one result per entry: "linked", "skipped", "error" or "dry".
    """
    global _LINK_ERRORS
    results = []
    for link_path, text in links:
        link_dir, name = os.path.split(link_path)
        shown = os.path.relpath(link_path, HTTP_BASE)
        current = os.readlink(link_path) if os.path.islink(link_path) else None
        if current is None and name in {"ib.csv", "eth.csv", "nvsw.csv", "bcm.csv", "spx.csv", "minerva.csv"} and os.path.isfile(link_path):
            print(f"  [LOCAL] {link_path}")
            results.append("skipped")
            continue
        if _DRY_RUN:
            change = f"{current} → {text}" if current not in (None, text) else text
            print(_c(CYAN, f"  [DRY] {shown}  →  {change}"))
            results.append("dry")
            continue
        if os.path.isdir(link_dir):
            prefix = f".{name}.tmp."
            for leftover in os.listdir(link_dir):
                leftover_path = os.path.join(link_dir, leftover)
                if leftover.startswith(prefix) and os.path.islink(leftover_path):
                    os.remove(leftover_path)
        if current == text:
            print(f"  [SKIP] {shown} 已正确指向目标")
            results.append("skipped")
            continue
        if current is None and os.path.lexists(link_path):
            print(_c(RED, f"  [ERROR] {link_path} 是实际文件/目录，跳过（请手动处理）"))
            _LINK_ERRORS += 1
            results.append("error")
            continue
        os.makedirs(link_dir, exist_ok=True)
        temporary = os.path.join(link_dir, f".{name}.tmp.{os.getpid()}")
        os.symlink(text, temporary)
        os.replace(temporary, link_path)
        if current is None:
            print(_c(GREEN, f"  [LINK] {shown}  →  {text}"))
        else:
            print(_c(GREEN, f"  [LINK] {shown}: {current} → {text}"))
        results.append("linked")
    return results


def _make_exact_link(link_path, target_path):
    """Create an exact relative link even when an old link resolves identically.

    Only the publisher-owned pointers latest and latest_yaml use it (R-016 §3.4); every setup link goes
    through _reconcile_links.  Their link text is part of the layout contract, not merely an equivalent
    destination.
    """
    global _LINK_ERRORS
    link_dir = os.path.dirname(link_path)
    rel_target = os.path.relpath(target_path, link_dir)
    if _DRY_RUN:
        print(_c(CYAN, f"  [DRY] {os.path.relpath(link_path, HTTP_BASE)}  →  {rel_target}"))
        return "dry"
    if os.path.islink(link_path):
        if os.readlink(link_path) == rel_target:
            print(f"  [SKIP] {os.path.relpath(link_path, HTTP_BASE)} 已正确指向目标")
            return "skipped"
        if not _confirm_overwrite(link_path):
            print("  [SKIP] 保留原链接")
            return "skipped"
    elif os.path.lexists(link_path):
        print(_c(RED, f"  [ERROR] {link_path} 是实际文件/目录，跳过（请手动处理）"))
        _LINK_ERRORS += 1
        return "error"
    os.makedirs(link_dir, exist_ok=True)
    temp_link = os.path.join(link_dir, f".{os.path.basename(link_path)}.tmp.{os.getpid()}")
    try:
        if os.path.lexists(temp_link):
            os.remove(temp_link)
        os.symlink(rel_target, temp_link)
        os.replace(temp_link, link_path)
    finally:
        if os.path.lexists(temp_link):
            os.remove(temp_link)
    print(_c(GREEN, f"  [LINK] {os.path.relpath(link_path, HTTP_BASE)}  →  {rel_target}"))
    return "linked"


def _copy_glob_from_template(proj_dir, pattern):
    """把模板目录中匹配 pattern 的文件复制到 proj_dir（只补缺失文件）。
    返回实际复制（或 dry-run 模拟）的文件数。"""
    count = 0
    for tmpl_file in sorted(glob.glob(os.path.join(TEMPLATE_DIR, pattern))):
        fname = os.path.basename(tmpl_file)
        dest  = os.path.join(proj_dir, fname)
        if os.path.lexists(dest):
            continue
        count += 1
        if _DRY_RUN:
            print(_c(CYAN, f"  [DRY] 从模板创建 {fname}"))
        else:
            shutil.copy2(tmpl_file, dest)
            print(_c(GREEN, f"  [INIT] {os.path.relpath(dest, HERE)} ← 从模板复制"))
    return count


def _initialize_project_from_template(proj_dir):
    """递归同步完整项目模板：创建所有目录并复制缺失文件，绝不覆盖项目已有内容。

    setup 与 load 共用的唯一实现（v3.1.1 WP-2）：冲突报错并计入 _LINK_ERRORS；laptop.pub 不复制
    （由 ssh_key_preparation 负责）；.bin 占位照旧复制（R-013 第 2 条）；模板里的链接按原文复制；
    dry-run 只打印。项目里指向项目外的目录链接（例如 p2p/）不写入，只提示（R-014 第 2 条，I-027）。
    """
    global _LINK_ERRORS

    def _create_symlink(src, dest, rel_path):
        if os.path.lexists(dest):
            return
        target = os.readlink(src)
        if _DRY_RUN:
            print(_c(CYAN, f"  [DRY] 从模板创建链接 {rel_path} → {target}"))
        else:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            os.symlink(target, dest)
            print(_c(GREEN, f"  [INIT] {rel_path} → {target}（模板链接）"))

    for src_root, dirnames, filenames in os.walk(TEMPLATE_DIR, topdown=True, followlinks=False):
        rel_root = os.path.relpath(src_root, TEMPLATE_DIR)
        rel_root = "" if rel_root == "." else rel_root
        dest_root = os.path.join(proj_dir, rel_root)

        if os.path.lexists(dest_root) and not os.path.isdir(dest_root):
            label = rel_root or "."
            print(_c(RED, f"  [ERROR] 模板目录 {label}/ 与项目中的非目录路径冲突"))
            _LINK_ERRORS += 1
            dirnames[:] = []
            continue
        # One check per directory: below a project-internal directory every new name stays inside.
        if _safe_target_path(proj_dir, dest_root) is None:
            dirnames[:] = []
            continue
        if not os.path.isdir(dest_root):
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 从模板创建目录 {rel_root or '.'}/"))
            else:
                os.makedirs(dest_root, exist_ok=True)
                if rel_root:
                    print(_c(GREEN, f"  [INIT] {rel_root}/ ← 模板目录"))

        # os.walk 不跟随目录软链接；跳过 p2p/ 占位子目录，其余模板软链目录原样复制。
        dirnames[:] = [d for d in dirnames if not (rel_root == "" and d == "p2p")]
        for dirname in list(dirnames):
            src = os.path.join(src_root, dirname)
            if not os.path.islink(src):
                continue
            dirnames.remove(dirname)
            rel_path = os.path.join(rel_root, dirname) if rel_root else dirname
            _create_symlink(src, os.path.join(dest_root, dirname), rel_path)

        if rel_root == "p2p-rules" and any(
                os.path.lexists(os.path.join(dest_root, name)) for name in filenames):
            print(_c(CYAN, "  [INFO] 保留项目内已有 p2p-rules；如需模板中的新规则或 profile，"
                           "请比较后手动采纳。"))
        for filename in filenames:
            src = os.path.join(src_root, filename)
            dest = os.path.join(dest_root, filename)
            rel_path = os.path.join(rel_root, filename) if rel_root else filename
            if rel_path in {"laptop.pub", "p2p.xlsx"} or filename.lower().endswith(".bin"):
                # laptop.pub belongs to operator; empty .bin and p2p.xlsx placeholders are retired.
                continue
            if os.path.lexists(dest):
                if os.path.isdir(dest) and not os.path.islink(dest):
                    print(_c(RED, f"  [ERROR] 模板文件 {rel_path} 与项目目录冲突"))
                    _LINK_ERRORS += 1
                continue
            if os.path.islink(src):
                _create_symlink(src, dest, rel_path)
            elif _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 从模板复制 {rel_path}"))
            else:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copy2(src, dest)
                print(_c(GREEN, f"  [INIT] {rel_path} ← 模板文件"))


def _image_platform(filename):
    """按明确的文件名关键字识别共享镜像平台，未知镜像不做猜测。"""
    lower = filename.lower()
    if "cumulus" in lower:
        return "cumulus"
    if re.fullmatch(r"nvosv[0-9]+-[0-9]+-[0-9]+amd64[.]bin", filename):
        return "nvos"
    if re.fullmatch(r"nvos-amd64-[0-9]+[.][0-9]+[.][0-9]+[.]bin", filename):
        return "nvos"
    return None


def _shared_image_pairs():
    """返回 (ZTP 链接路径, http/image 源文件)；忽略无法识别的平台文件与 0 字节空文件。"""
    if _NO_UPGRADE:
        return []
    pairs = []
    for src in sorted(glob.glob(os.path.join(IMAGE_DIR, "*.bin"))):
        platform = _image_platform(os.path.basename(src))
        try:
            metadata = os.lstat(src)
            regular = stat.S_ISREG(metadata.st_mode) and metadata.st_size > 0
        except OSError:
            regular = False
        if platform and regular:
            pairs.append((os.path.join(ZTP, "image", platform, os.path.basename(src)), src))
    return pairs


def _process_bin_files():
    """把 http/image/ 中的共享镜像链接到 ztp/image/cumulus|nvos/。"""
    global _LINK_ERRORS
    if _NO_UPGRADE:
        print("  [SKIP] --no-upgrade：不检查或发布升级镜像")
        return
    bins = sorted(glob.glob(os.path.join(IMAGE_DIR, "*.bin")))
    if not bins:
        print(_c(YELLOW, f"  [MISS] {IMAGE_DIR}/ 下未找到 .bin 镜像文件"))
        return
    for src in bins:
        fname = os.path.basename(src)
        platform = _image_platform(fname)
        if not platform:
            print(_c(YELLOW, f"  [WARN] 无法识别镜像平台，跳过：image/{fname}"))
            continue
        try:
            metadata = os.lstat(src)
        except OSError as exc:
            print(_c(RED, f"  [ERROR] 无法检查共享镜像 image/{fname}：{exc}"))
            _LINK_ERRORS += 1
            continue
        if not stat.S_ISREG(metadata.st_mode):
            print(_c(RED, f"  [ERROR] 共享镜像必须是普通文件，跳过：image/{fname}"))
            _LINK_ERRORS += 1
            continue
        if metadata.st_size == 0:
            print(_c(YELLOW, f"  [WARN] 共享镜像为空，跳过发布：image/{fname}"))
            continue
        img_dir = os.path.join(ZTP, "image", platform)
        if not _DRY_RUN:
            os.makedirs(img_dir, exist_ok=True)
        link_path = os.path.join(img_dir, fname)
        _reconcile_links([(link_path, _link_text(link_path, src))])


def _select_p2p_source(proj_dir, *, plan_only=False):
    """Resolve the frozen project-root / p2p/ candidate set before changing runtime links.

    plan_only (setup step 1, R-016 §4.2) writes nothing: a non-empty real p2p.xlsx is the workbook the rescue
    would move aside and select again, unless --p2p-file pins another.
    """
    global _P2P_SOURCE_IDENTITY
    project_path = Path(proj_dir).resolve()
    canonical = project_path / "p2p.xlsx"
    try:
        if canonical.exists() and not canonical.is_symlink() and canonical.stat().st_size:
            if not canonical.is_file():
                raise P2PSelectionError("p2p.xlsx 必须是普通 XLSX 文件")
            if _DRY_RUN:
                print(_c(CYAN, "  [DRY] 将非空 p2p.xlsx 无覆盖归档后重新选择"))
                _P2P_SOURCE_IDENTITY = p2p_source_snapshot(project_path, canonical)
                return os.fspath(canonical)
            if not plan_only:
                rescued = _rescue_canonical_p2p(canonical)
                print(_c(GREEN, f"  [RESCUE] p2p.xlsx -> {rescued.name}"))
            elif _P2P_FILE is None:
                _P2P_SOURCE_IDENTITY = p2p_source_snapshot(project_path, canonical)
                return os.fspath(canonical)
        selected = select_project_p2p_source(project_path, _P2P_FILE)
        _P2P_SOURCE_IDENTITY = p2p_source_snapshot(project_path, selected)
        if _P2P_FILE and not plan_only:
            try:
                newest = newest_project_p2p(project_path)
            except P2PSelectionError:
                newest = None
            if newest is not None and newest != selected:
                newest_rel = newest.relative_to(project_path).as_posix()
                selected_rel = selected.relative_to(project_path).as_posix()
                print(_c(YELLOW, f"  [ADVISORY] 最新 P2P 是 {newest_rel}；"
                      f"本次固定使用 {selected_rel}。如需自动选择，可将所需文件重命名后不带 --p2p-file 重试"))
        return os.fspath(selected)
    except (OSError, P2PSelectionError) as exc:
        print(_c(RED, f"[ERROR] P2P 选择失败：{exc}"))
        return None


def _check_p2p_source_identity(proj_dir):
    """Recheck that the selected P2P workbook and optional p2p/ alias did not drift during step 1."""
    if _P2P_SOURCE_IDENTITY is None:
        return
    project_path = Path(proj_dir).resolve()
    assert_p2p_source_snapshot(
        project_path, project_path / _P2P_SOURCE_IDENTITY[0], _P2P_SOURCE_IDENTITY,
    )


def _atomic_rename_noreplace(source, destination):
    """Move one local file only if the OS offers an atomic no-replace primitive."""
    libc = ctypes.CDLL(None, use_errno=True)
    source_bytes = os.fsencode(source)
    destination_bytes = os.fsencode(destination)
    if sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        operation = libc.renamex_np
        operation.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        operation.restype = ctypes.c_int
        result = operation(source_bytes, destination_bytes, 0x00000004)  # RENAME_EXCL
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        operation = libc.renameat2
        operation.argtypes = (
            ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
        )
        operation.restype = ctypes.c_int
        result = operation(-100, source_bytes, -100, destination_bytes, 1)  # RENAME_NOREPLACE
    else:
        raise OSError(errno.ENOTSUP, "atomic no-replace rename is unavailable")
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def _rescue_canonical_p2p(canonical):
    metadata = canonical.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size == 0:
        raise P2PSelectionError("非空 p2p.xlsx 必须是普通文件才能归档")
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    for index in range(1000):
        suffix = "" if index == 0 else f"-{index}"
        destination = canonical.with_name(f"p2p-original-{timestamp}{suffix}.xlsx")
        try:
            _atomic_rename_noreplace(canonical, destination)
            return destination
        except OSError as exc:
            if exc.errno != errno.EEXIST:
                raise
    raise P2PSelectionError("p2p.xlsx 归档候选名称已全部被占用")


def _ensure_project_p2p_link(proj_dir, source):
    """Make project/p2p.xlsx the stable pointer to the selected real workbook."""
    proj_real = os.path.realpath(proj_dir)
    canonical = os.path.join(proj_dir, "p2p.xlsx")
    source_abs = os.path.abspath(source)
    if source_abs == os.path.abspath(canonical) or source_abs == os.path.join(proj_real, "p2p.xlsx"):
        return source
    source_parent = os.path.dirname(source_abs)
    if os.path.realpath(source_parent) == proj_real:
        relative = os.path.basename(source_abs)
    elif (
        os.path.basename(source_parent) == "p2p"
        and os.path.realpath(os.path.dirname(source_parent)) == proj_real
    ):
        relative = os.path.join("p2p", os.path.basename(source_abs))
    else:
        relative = os.path.relpath(source_abs, proj_real)
    allowed_relatives = {
        os.path.basename(source_abs),
        os.path.join("p2p", os.path.basename(source_abs)),
    }
    if relative not in allowed_relatives or relative in {".", "..", "p2p.xlsx"}:
        print(_c(RED, "[ERROR] P2P 链接目标必须是项目根目录或 p2p/ 下的普通文件"))
        return None
    if os.path.dirname(relative) == "p2p" and os.path.islink(canonical):
        # The selector reads the user's link by its path parts, so ./p2p/<workbook> is the same link (review A9).
        if PurePosixPath(os.readlink(canonical)).parts == PurePosixPath(relative).parts:
            print(f"  [SKIP] p2p.xlsx 是用户链接：{relative}")
            return canonical
    old_target = None
    if os.path.islink(canonical):
        old_target = os.readlink(canonical)
        if old_target == relative:
            print(f"  [SKIP] p2p.xlsx 已指向 {relative}")
            return canonical
        if _DRY_RUN:
            print(_c(CYAN, f"  [DRY] p2p.xlsx: {old_target} -> {relative}"))
            return canonical
    elif os.path.exists(canonical):
        if os.path.isfile(canonical) and os.path.getsize(canonical) == 0:
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 用链接替换空 p2p.xlsx → {relative}"))
                return canonical
        else:
            print(_c(RED, "[ERROR] 非空实际文件 p2p.xlsx 必须先无覆盖归档"))
            return None
    if not _DRY_RUN:
        temporary = canonical + f".tmp.{os.getpid()}.{os.urandom(4).hex()}"
        try:
            os.symlink(relative, temporary)
            os.replace(temporary, canonical)
        finally:
            if os.path.lexists(temporary):
                os.remove(temporary)
    if old_target is not None:
        print(_c(GREEN, f"  [LINK] p2p.xlsx: {old_target} -> {relative}"))
    else:
        print(_c(CYAN if _DRY_RUN else GREEN, f"  [{'DRY' if _DRY_RUN else 'LINK'}] p2p.xlsx → {relative}"))
    return canonical


def _process_xlsx_files(proj_dir, source):
    """报告本次的 P2P 源。

    P2P 的固定输入 p2p.xlsx、输出目录和 AIR JSON 固定入口（I-031：b-xlsx_to_dot.py 直接写
    99-output-p2p/p2p-air.json，R-016 §3.4 可选行）都是规格表行，由第 3 步的核对引擎经指针建立；
    旧版按工作簿名建的 *.xlsx 链接由 _remove_legacy_links 清理。
    """
    print(f"  P2P 源：{os.path.relpath(source, os.path.realpath(proj_dir))}")


def _bringup_link_pairs(proj_dir):
    """返回 InfiniBand bringup 的 (固定工作链接, 当前项目归档目录)。"""
    return [(link_path, os.path.join(proj_dir, project_rel))
            for link_path, project_rel in BRINGUP_OUTPUT_MAPPINGS]


def _bringup_input_pairs(_proj_dir):
    """返回 bringup 工具的 (自己目录下的固定输入, 当前清单/P2P 的仓库别名)。"""
    return [(os.path.join(HTTP_BASE, name), os.path.join(HTTP_BASE, alias))
            for name, alias, _project_target in BRINGUP_INPUT_SPECS]


def _bringup_image_pairs():
    """返回 bringup 工具指向共享 http/image 目录的固定链接（与项目无关）。"""
    return [(os.path.join(HTTP_BASE, name), IMAGE_DIR) for name in BRINGUP_IMAGE_LINKS]


def _process_bringup_image_links():
    """ufm-setup-upgrade 在自己目录的 image/ 里找 license；没有 http/image 时跳过，不留断链。"""
    for link_path, target_path in _bringup_image_pairs():
        if not os.path.isdir(target_path):
            print(_c(YELLOW, f"  [MISS] {os.path.relpath(target_path, HTTP_BASE)}/ 不存在，"
                             f"跳过 {os.path.relpath(link_path, HTTP_BASE)}"))
            continue
        _reconcile_links([(link_path, _link_text(link_path, target_path))])


def _analyzer_input_pairs(proj_dir):
    """返回拓扑分析器的 (固定输入链接, 当前项目监控采集目录)。"""
    return [(link_path, os.path.join(proj_dir, project_rel))
            for link_path, project_rel in ANALYZER_INPUT_MAPPINGS]


def _analyzer_output_pairs(proj_dir):
    """返回监控页面的 (固定拓扑报告入口, 当前项目 P2P 输出目录)。"""
    return [(link_path, os.path.join(proj_dir, project_rel))
            for link_path, project_rel in ANALYZER_OUTPUT_MAPPINGS]


MANAGEMENT_PUBKEY_MARKER = ".management-pubkeys"


def _prepare_laptop_public_key(proj_dir, *, generate=True):
    """Select the local public key and atomically bind this project's laptop.pub.

    Root acting for the project's operator (_OPERATOR, I-006) leaves this to the operator's own child
    process (--_prepare-laptop-key), which reads the operator's passwd home and never generates a key
    (generate=False; v3.1.3 guide 8.4 #3-4, D1S-O1/O4).
    """
    if os.path.islink(os.path.join(proj_dir, "laptop.pub")):
        # R-014 第 2、3 条：用户自己的 laptop.pub 链接已在 setup 入口按真实文件校验；
        # 不换成本机 ~/.ssh 的 key，也不顺着链接写。
        print("  [SKIP] laptop.pub 是用户链接，按链接目标使用")
        return
    if _OPERATOR is not None:
        operator = _OPERATOR.operator
        if _DRY_RUN:
            print(_c(CYAN, f"  [DRY] 将以 {operator.name} 的身份准备 laptop.pub（读 {operator.home}/.ssh）"))
            return
        import operator_identity
        code = operator_identity.run_as_operator(
            operator, os.path.realpath(__file__), ["--_prepare-laptop-key", os.path.realpath(proj_dir)])
        if code != 0:
            print(_c(RED, f"  [ERROR] 以 {operator.name} 的身份准备 laptop.pub 失败（退出码 {code}）"))
            raise SystemExit(1)
        return
    ssh_dir = Path.home() / ".ssh"
    try:
        if _DRY_RUN:
            selected = ssh_keys.select_public_key(ssh_dir)
            if selected is None:
                print(_c(CYAN, "  [DRY] 将生成本机 Ed25519 key 并准备 laptop.pub"))
                return
            print(_c(CYAN, f"  [DRY] 将准备 laptop.pub ← {selected}"))
            return
        if generate:
            selected = ssh_keys.ensure_public_key(ssh_dir, comment="operator@laptop")
        else:
            selected = ssh_keys.select_public_key(ssh_dir)
            if selected is None:
                print(_c(RED, "  [ERROR] 没有 SSH 公钥：请不加 sudo 执行 ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519，"
                              "再重跑 setup；setup 没有生成任何 key"))
                raise SystemExit(1)
        ssh_keys.prepare_project_public_key(Path(proj_dir), "laptop.pub", selected)
    except ssh_keys.SshKeyPreparationError as exc:
        print(_c(RED, f"  [ERROR] 本机 laptop.pub 准备失败：{exc}"))
        raise SystemExit(1) from exc


def _laptop_key_child(argv, *, euid=None, environ=None):
    """--_prepare-laptop-key <project>: the operator's child of a root setup prepares laptop.pub (I-006).

    Only for a non-root process a root parent started (operator_identity.ROOT_PARENT_MARKER); anything
    else exits 2 without writing.  No key in the operator's ~/.ssh exits 1 with the ssh-keygen hint.
    """
    import operator_identity
    environ = os.environ if environ is None else environ
    euid = os.geteuid() if euid is None else euid
    if operator_identity.ROOT_PARENT_MARKER not in environ or euid == 0 or len(argv) != 1:
        print(_c(RED, "[ERROR] --_prepare-laptop-key 只供 root 运行的 setup 以项目属主身份调用"))
        return 2
    _prepare_laptop_public_key(argv[0], generate=False)
    return 0


def _require_delegated_laptop_public_key(proj_dir):
    """Validate the two existing project keys without consulting this host's HOME.

    A server load may invoke setup as a child, but that child must never turn
    the server's own public key into the project's laptop identity.
    """
    project = Path(proj_dir)
    directory_fd = -1
    try:
        named = project.lstat()
        if not stat.S_ISDIR(named.st_mode):
            raise ssh_keys.SshKeyPreparationError("project root must be a no-follow directory")
        directory_fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        held = os.fstat(directory_fd)
        if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
            raise ssh_keys.SshKeyPreparationError("project root changed while opening")
        laptop = ssh_keys._read_project_leaf(directory_fd, "laptop.pub")
        management = ssh_keys._read_project_leaf(directory_fd, "mgmt-server.pub")
        # The Native child needs no laptop key (missing or exactly 0 bytes); management stays required and a
        # non-empty laptop key is still checked and must differ from it.
        no_laptop_key = _LAPTOP_KEY_OPTIONAL and (laptop is None or laptop[0] == b"")
        if (laptop is None and not no_laptop_key) or management is None:
            raise ssh_keys.SshKeyPreparationError("server-delegated setup requires both project public keys")
        if not no_laptop_key:
            laptop_identity = ssh_keys.public_key_identity_bytes(laptop[0])
        management_identity = ssh_keys.public_key_identity_bytes(management[0])
        if not no_laptop_key and laptop_identity == management_identity:
            raise ssh_keys.SshKeyPreparationError("management and laptop public keys must be distinct")
        rebound = project.lstat()
        if (rebound.st_dev, rebound.st_ino) != (held.st_dev, held.st_ino):
            raise ssh_keys.SshKeyPreparationError("project root rebound before setup")
        if (
            ssh_keys._read_project_leaf(directory_fd, "laptop.pub") != laptop
            or ssh_keys._read_project_leaf(directory_fd, "mgmt-server.pub") != management
        ):
            raise ssh_keys.SshKeyPreparationError("project public key changed before setup")
    except (OSError, ssh_keys.SshKeyPreparationError) as exc:
        print(_c(RED, f"  [ERROR] server-delegated public key check failed: {exc}"))
        raise SystemExit(1) from exc
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)


def _unused_empty_pubkeys(proj_dir):
    """Return legacy empty placeholders that are not part of the active key pair.

    ``11-load.py`` records injected management keys in ``.management-pubkeys``.
    Once the project has at least two non-empty keys and one of them is marked
    as the management key, any other unmarked empty ``*.pub`` is an obsolete
    placeholder and must not fail strict setup or be published at runtime.
    """
    marker = os.path.join(proj_dir, MANAGEMENT_PUBKEY_MARKER)
    try:
        with open(marker, encoding="utf-8") as stream:
            managed_names = {
                line.strip() for line in stream
                if line.strip().endswith(".pub")
            }
    except FileNotFoundError:
        managed_names = set()
    pubs = sorted(glob.glob(os.path.join(proj_dir, "*.pub")))
    nonempty = [path for path in pubs if os.path.getsize(path) > 0]
    has_static_key = any(
        os.path.basename(path) not in managed_names for path in nonempty
    )
    if not managed_names or not has_static_key:
        return set()
    return {
        path for path in pubs
        if os.path.getsize(path) == 0
        and os.path.basename(path) not in managed_names
    }


def _publickey_roots():
    """The four real public-key directories share the active project keys (R-016 §3.2, owner 11-04)."""
    return tuple(
        os.path.join(ZTP, name[len("ztp/"):]) if name.startswith("ztp/") else os.path.join(HTTP_BASE, name)
        for name in PUBLICKEY_DIRECTORIES
    )


def _process_pubkeys(proj_dir):
    """Link each non-empty project key in the four public-key directories, through the pointer.

    R-016 §2, §3.2 and R16-13: after the switch, by the target project's real path, one link per key
    relpath("DAY0-Prepare/activate-project/<key>", key directory); only obsolete links are removed.
    """
    pubs = glob.glob(os.path.join(proj_dir, "*.pub"))
    if not pubs:
        inited = _copy_glob_from_template(proj_dir, "*.pub")
        pubs = glob.glob(os.path.join(proj_dir, "*.pub"))
        if not pubs and not inited:
            print(_c(YELLOW, "  [MISS] 未找到 .pub 公钥文件"))
            return
        if not pubs:  # dry-run: 模板文件已记录，跳过后续链接
            return
    # Empty files are preparation placeholders, never deployable keys. Linux
    # load injects the management key before setup, so required keys are
    # non-empty by the time they are published.
    pubs = [path for path in pubs if os.path.getsize(path) > 0]
    expected_names = {os.path.basename(src) for src in pubs}
    for directory, key_dir in zip(PUBLICKEY_DIRECTORIES, _publickey_roots()):
        if not _DRY_RUN:
            os.makedirs(key_dir, exist_ok=True)
        # Public-key links project only active keys. Remove obsolete links,
        # but never touch an operator-managed regular file.
        for old in sorted(glob.glob(os.path.join(key_dir, "*.pub"))):
            if not os.path.islink(old) or os.path.basename(old) in expected_names:
                continue
            # R-035/P053: an old laptop.pub link goes only when its text is this tool's pointer target.
            if (os.path.basename(old) == "laptop.pub"
                    and os.readlink(old) != pointer_link_target(directory + "/laptop.pub", "laptop.pub")):
                print(_c(YELLOW, f"  [WARN] 保留不是本工具建立的公钥链接 {os.path.relpath(old, HTTP_BASE)}"
                                 f" → {os.readlink(old)}"))
                continue
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 删除旧公钥链接 {os.path.relpath(old, HTTP_BASE)}"))
            else:
                os.remove(old)
                print(_c(GREEN, f"  [DEL] 旧公钥链接 {os.path.relpath(old, HTTP_BASE)}"))
        _reconcile_links((os.path.join(key_dir, name), pointer_link_target(directory + "/" + name, name))
                         for name in sorted(expected_names))


def _latest_cumulus_publish_dir(parent):
    """返回最新的、由 hostname2mac 完成发布的 Cumulus 合并目录。

    生成过程中的 ``<timestamp>``、``*_with_desc`` 和 ``*_air`` 目录都不
    包含完整的生产/AIR MAC 映射，不能作为 ``latest_yaml`` 的目标。只认
    带有发布完成标记的 ``*_combine``，避免再次运行 setup/load 时把已
    发布链接回退到一个较新的中间目录。
    """
    candidates = []
    pattern = re.compile(r"^(\d{8}_\d{6})_combine$")
    for path in glob.glob(os.path.join(parent, "*")):
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        match = pattern.match(os.path.basename(path))
        if match and os.path.isfile(os.path.join(path, ".published-complete")):
            candidates.append((match.group(1), path))
    return max(candidates, default=(None, None))[1]


def _latest_nvos_publish_dir(parent):
    """返回最新的、已完成的 NVOS 发布目录，忽略尚未合并完成的批次。"""
    candidates = []
    pattern = re.compile(r"^(\d{8}_\d{6})-(ib|nvl|combine)$")
    for path in glob.glob(os.path.join(parent, "*")):
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        match = pattern.match(os.path.basename(path))
        if match and os.path.isfile(os.path.join(path, ".published-complete")):
            # 同一时间戳优先恢复 combine，避免退回只包含单一类型的目录。
            priority = 1 if match.group(2) == "combine" else 0
            candidates.append((match.group(1), priority, path))
    return max(candidates, default=(None, -1, None))[2]


# 网络类型目录下的 CSV 链接：(symlink路径, 项目中源文件名)
_NET_CSV_LINKS = [(os.path.join(HTTP_BASE, name), target)
                  for name, target in NETWORK_CSV_MAPPINGS]


def _monitor_inventory_link_pairs():
    """Return fixed collector aliases pointing at the active network CSV links."""
    return [(os.path.join(HTTP_BASE, name), os.path.join(HTTP_BASE, "DAY0-Prepare", "activate-project", target))
            for name, target in NETWORK_INVENTORY_LINKS]


def _monitor_link_paths(proj_dir):
    """Return the shared live monitor mappings: (tree link, project file or repository alias)."""
    return [(os.path.join(HTTP_BASE, name),
             os.path.join(HTTP_BASE, alias) if alias else os.path.join(proj_dir, target))
            for name, target, alias in MONITOR_RUNTIME_MAPPINGS]


def _process_latest_yaml(_proj_dir):
    """
    恢复两级发布指针：
      项目输出/latest → 最新且带 .published-complete 的发布目录
      cumulus/latest_yaml → template/99-output/latest
      nvos/latest_yaml    → template/99-output-ib_nvl/latest

    有完整发布目录时 ``latest_yaml`` 保持固定入口；没有对应设备或发布结果时
    删除 setup 管理的旧入口，避免留下指向不存在 ``latest`` 的断链。
    """
    resolvers = {"cumulus": _latest_cumulus_publish_dir, "nvos": _latest_nvos_publish_dir}
    pairs = [(os.path.join(ZTP, "config", platform), output, resolvers[platform])
             for platform, output in LATEST_YAML_SPECS]
    for ztp_dir, output_name, resolver in pairs:
        out_base = os.path.join(ztp_dir, "template", output_name)
        latest = resolver(out_base)
        output_latest = os.path.join(out_base, "latest")
        if latest:
            _make_exact_link(output_latest, latest)
            _make_exact_link(os.path.join(ztp_dir, "latest_yaml"), output_latest)
            continue

        label = os.path.relpath(out_base, ZTP)
        print(_c(YELLOW, f"  [WARN] {label}/ 暂无完整发布目录，不创建 latest_yaml"))
        for stale in (output_latest, os.path.join(ztp_dir, "latest_yaml")):
            if not os.path.islink(stale):
                continue
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 删除无效发布链接 {os.path.relpath(stale, HTTP_BASE)}"))
            else:
                os.remove(stale)
                print(_c(GREEN, f"  [DEL] 无效发布链接 {os.path.relpath(stale, HTTP_BASE)}"))


def _ensure_backup_output_dir(proj_dir):
    """Ensure project 99-output-backup is an owned 0700 directory for yaml-collect."""
    backup_dir = os.path.join(proj_dir, "99-output-backup")
    if _safe_target_path(proj_dir, backup_dir) is None:
        return
    if os.path.lexists(backup_dir):
        st = os.lstat(backup_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            return
        if not _DRY_RUN and stat.S_IMODE(st.st_mode) != 0o700:
            os.chmod(backup_dir, 0o700)
        return
    if _DRY_RUN:
        print(_c(CYAN, "  [DRY] mkdir 99-output-backup/"))
        return
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    os.chmod(backup_dir, 0o700)


def _process_optimize_sample(proj_dir):
    """Create <project>-sample and its managed comparison/input links."""
    _ensure_backup_output_dir(proj_dir)
    sample = sample_directory(os.path.join(ZTP, "optimize"), proj_dir)
    if _safe_target_path(proj_dir, comparison_output_directory(proj_dir)):
        prepare_comparison_output(
            sample,
            proj_dir,
            dry_run=_DRY_RUN,
            report=lambda message: print(_c(CYAN, f"  {message}")),
        )
    if _DRY_RUN:
        if not sample.is_dir():
            print(_c(CYAN, f"  [DRY] mkdir {os.path.relpath(sample, HTTP_BASE)}/"))
    else:
        sample.mkdir(parents=True, exist_ok=True)
        managed_names = set(LINK_NAMES.values())
        for old in sample.iterdir():
            if old.is_symlink() and old.name not in managed_names:
                old.unlink()
                print(_c(GREEN, f"  [DEL] 旧 sample 链接 {old.name}"))
    for name, target in sample_link_targets(proj_dir).items():
        link = sample / name
        if target is None:
            print(_c(YELLOW, f"  [WARN] {name}: 当前项目没有可用目标"))
            if not _DRY_RUN and link.is_symlink():
                link.unlink()
                print(_c(GREEN, f"  [DEL] 失效 sample 链接 {name}"))
            continue
        # macOS exposes /var through /private/var: both sides in the same canonical namespace, so a link
        # made from a temp/workspace path cannot resolve to /private/private/....
        _reconcile_links([(str(link), os.path.relpath(os.path.realpath(target), os.path.realpath(sample)))])


def _remove_legacy_links(proj_dir):
    """旧链接清理（R16-13，切换之后）：旧版 setup 建过、规格表里已经没有的链接，只删链接。

    3 条旧 NVOS 输出名和 cumulus AIR/output-p2p（O14 的旧名）、P2P 与 AIR 目录里按工作簿名建的 *.xlsx
    链接（保留 p2p.xlsx 和 NVOS 的固定 cvt-template.xlsx）、旧版建在项目 99-output-monitor/<网络>/
    下的 3 条 CSV 链接（WP-6 D6 交给 setup），
    以及 R-013 退出规格表的 RETIRED_SETUP_LINKS（monitor/99-output-ufm；http dev 2026-11-08：与上面 4 个旧名同样
    处理，WP-10 P1）。同名位置是真实文件或目录时只提示、不计错、不删（WP-3 D6）。
    """
    template = os.path.join(ZTP, "config")
    candidates = [os.path.join(template, "nvos", "template", name)
                  for name in ("99-output-ib", "99-output-nvl", "99-output-published")]
    candidates.append(os.path.join(template, "cumulus", "template", "AIR", "output-p2p"))
    active_cvt = os.path.join(template, "nvos", "template", "P2P", "cvt-template.xlsx")
    for directory in (os.path.join(template, "cumulus", "template", "P2P"),
                      os.path.join(template, "nvos", "template", "P2P"),
                      os.path.join(template, "cumulus", "template", "AIR")):
        candidates.extend(sorted(path for path in glob.glob(os.path.join(directory, "*.xlsx"))
                                 if os.path.basename(path) != "p2p.xlsx" and path != active_cvt))
    candidates.extend(os.path.join(proj_dir, "99-output-monitor", network, csv)
                      for network, csv, *_outputs in NETWORK_MONITOR_SPECS)
    candidates.extend(os.path.join(HTTP_BASE, name) for name in RETIRED_SETUP_LINKS)
    for path in candidates:
        if os.path.islink(path):
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 删除旧链接 {os.path.relpath(path, HTTP_BASE)}"))
            else:
                os.remove(path)
                print(_c(GREEN, f"  [DEL] 旧链接 {os.path.relpath(path, HTTP_BASE)}"))
        elif os.path.lexists(path):
            print(_c(YELLOW, f"  [WARN] 旧路径是实际文件或目录，未删除：{path}"))


# ── 合法性检查 ────────────────────────────────────────────────────────────────

def _vna(val):
    """判断 CSV 字段是否为空 / NA。"""
    return not val or val.strip().lower() in ("na", "n/a", "none", "-", "")


_ETH_JUMP_CONFIG_ONLY_FIELDS = frozenset({
    "lo_ip", "vrf_default", "vlan_id", "svi_ip", "vrr_ip", "vrr_mac",
    "vlan_ports", "bgp_asn", "bgp_ports", "bond_ports", "bond_type",
    "bond_mac", "peerlink_ports", "vrl", "evpn_vrf", "evpn_l3vni",
    "evpn_l3vlan", "dhcp_relay", "evpn_l2vni", "evpn_l2vlan",
})


def _eth_jump_inventory_errors(fields, row, is_na, *, skip_indices=(), schema_version=None):
    """Check supplied inventory cells without deriving configuration or doing IO.

    ``None`` is the standalone initial reader's schema-independent metadata
    mode: recognize only existing v1/v2 lexical spellings, not either dialect's
    configuration completeness. Setup/load pass their declared schema version.
    """
    errors = []
    totals = {field: fields.count(field) for field in fields}
    occurrences = {}

    def numeric_selector(value, maximum, *, native=False):
        if value.casefold().endswith("/native"):
            if not native or not re.fullmatch(r"[0-9]+", value[:-7]):
                return False
            value = value[:-7]
        for token in re.split(r"[/,]", value):
            match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", token.strip())
            if match is None:
                return False
            start = int(match.group(1))
            end = int(match.group(2) or start)
            if not 1 <= start <= end <= maximum:
                return False
        return True

    def port_selector(value, *, bond=False, peerlink=False):
        for group in value.split("|" if bond else "/"):
            if not group.strip():
                return False
            for token in group.split("/"):
                token = token.strip()
                if not peerlink and (
                    token == "peerlink.4094"
                    or re.fullmatch(r"(?:bond[0-9]+)+", token)
                    or (schema_version in (None, 2)
                        and re.fullmatch(r"bond[0-9]+(?:b[0-9]+)+", token))
                ):
                    continue
                prefix = "bond" if bond else "swp"
                pattern = (
                    r"([1-9][0-9]*)(?:-([1-9][0-9]*))?(?:s([0-9]+)(?:-s?([0-9]+))?)?"
                    if peerlink else
                    r"([0-9]+)(?:-([0-9]+))?(?:s([0-9]+)(?:-s?([0-9]+))?)?"
                )
                match = re.fullmatch(prefix + pattern, token)
                if match is None:
                    return False
                if int(match.group(2) or match.group(1)) < int(match.group(1)):
                    return False
                if match.group(3) is not None:
                    if int(match.group(4) or match.group(3)) < int(match.group(3)):
                        return False
        return True

    for index, field in enumerate(fields):
        occurrence = occurrences.get(field, 0) + 1
        occurrences[field] = occurrence
        if index in skip_indices:
            continue
        value = str(row[index] or "").strip() if index < len(row) else ""
        if is_na(value):
            continue
        label = field if totals[field] == 1 else f"{field}[{occurrence}]"
        valid = True
        try:
            if field in {"eth0_ip", "eth1_ip", "eth0_gw", "eth1_gw"}:
                ipaddress.IPv4Address(value)
            elif field in {"lo_ip", "svi_ip", "vrr_ip"}:
                ipaddress.ip_interface(value)
            elif field == "netmask":
                if value.isdigit():
                    valid = 1 <= int(value) <= 32
                else:
                    valid = str(ipaddress.IPv4Network("0.0.0.0/" + value).netmask) == value
            elif field == "bond_mac":
                valid = all(
                    is_na(token.strip()) or bool(re.fullmatch(
                        r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|"
                        r"(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}", token.strip(),
                    ))
                    for token in value.split("|")
                )
            elif field in {"eth0_mac", "eth1_mac"}:
                valid = _eth_mac(value) is not None
            elif field == "vrr_mac":
                valid = bool(re.fullmatch(
                    r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|"
                    r"(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}", value,
                ))
            elif field in {"vlan_id", "evpn_l3vlan", "evpn_l2vlan"}:
                valid = numeric_selector(
                    value, 4094,
                    native=(schema_version in (None, 2)
                            and field in {"vlan_id", "evpn_l2vlan"}),
                )
            elif field in {"evpn_l3vni", "evpn_l2vni"}:
                valid = numeric_selector(value, 16777215)
            elif field == "bgp_asn":
                valid = 1 <= int(value) <= 4294967295
            elif field in {"bgp_ports", "vlan_ports", "peerlink_ports", "bond_ports"}:
                valid = port_selector(
                    value, bond=(field == "bond_ports"),
                    peerlink=(field == "peerlink_ports"),
                )
            elif field == "bond_type":
                allowed = {"localbond", "mlag", "mlagbond", "evpn_multihoming"}
                if schema_version in (None, 2):
                    allowed |= {"local", "evpn"}
                valid = all(token.strip().casefold() in allowed for token in value.split("|"))
            elif field == "vrl":
                valid = value.casefold() in {"false", "0", "no", "n", "true", "1", "yes", "y"}
            # template, VRF labels and relay server-group selectors remain
            # inventory text: no template/global lookup or companion inference.
        except (ValueError, TypeError, OverflowError):
            valid = False
        if not valid:
            errors.append(f"{label}={value!r} 无效")
    return tuple(errors)


_V2_PEERLINK_PORT_TOKEN_RE = re.compile(
    r"^swp([1-9]\d*)(?:-([1-9]\d*))?(?:s(\d+)(?:-s?(\d+))?)?$"
)
_MAX_V2_PEERLINK_PORTS = 4096


def _expand_v2_peerlink_ports(spec):
    """Expand one strict slash-separated schema-v2 peerlink port list (including BUG-12 breakout subports)."""
    value = str(spec or "").strip()
    if not value:
        return []

    members = []
    seen = set()
    seen_plain_parents = set()
    seen_subport_parents = {}
    for raw_token in value.split("/"):
        token = raw_token.strip()
        if not token:
            raise ValueError("peerlink_ports 包含空 token")
        match = _V2_PEERLINK_PORT_TOKEN_RE.fullmatch(token)
        if match is None:
            raise ValueError(
                "peerlink_ports 仅支持 swpN、swpN-M 或分拆子口 swpNsM（如 swp63s0/swp64s0），以 / 分隔："
                f"{token!r}"
            )
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if end < start:
            raise ValueError(f"peerlink_ports 范围倒序：{token!r}")
        lane_start = int(match.group(3)) if match.group(3) is not None else None
        lane_end = (
            int(match.group(4))
            if match.group(4) is not None
            else lane_start
        )
        if lane_start is not None and lane_end < lane_start:
            raise ValueError(f"peerlink_ports 子口范围倒序：{token!r}")
        lane_span = 1 if lane_start is None else (lane_end - lane_start + 1)
        token_count = (end - start + 1) * lane_span
        if len(members) + token_count > _MAX_V2_PEERLINK_PORTS:
            raise ValueError(
                "peerlink_ports 展开后接口数量超过安全上限 "
                f"{_MAX_V2_PEERLINK_PORTS}"
            )
        for number in range(start, end + 1):
            parent = f"swp{number}"
            if lane_start is None:
                if parent in seen:
                    raise ValueError(f"peerlink_ports 接口重复：{parent}")
                if parent in seen_subport_parents:
                    raise ValueError(
                        f"peerlink_ports 物理母口与分拆子口冲突：{parent} 与 {seen_subport_parents[parent]}"
                    )
                seen.add(parent)
                seen_plain_parents.add(parent)
                members.append(parent)
            else:
                if parent in seen_plain_parents:
                    raise ValueError(
                        f"peerlink_ports 物理母口与分拆子口冲突：{parent} 与 {parent}s{lane_start}"
                    )
                for lane in range(lane_start, lane_end + 1):
                    member = f"{parent}s{lane}"
                    if member in seen:
                        raise ValueError(f"peerlink_ports 接口重复：{member}")
                    seen.add(member)
                    seen_subport_parents.setdefault(parent, member)
                    members.append(member)
    return members


def _peerlink_vs_bond_conflict_errors(peerlink_members, bond_ports_raw):
    """BUG-12: Check exact or parent/subport conflicts between peerlink_ports and bond_ports."""
    if not peerlink_members or _vna(bond_ports_raw):
        return []
    pl_set = set(peerlink_members)
    pl_plain = {m for m in pl_set if "s" not in m[3:]}
    pl_sub_parents = {}
    for m in pl_set:
        sub_m = re.fullmatch(r"(swp\d+)s\d+", m)
        if sub_m:
            pl_sub_parents.setdefault(sub_m.group(1), m)

    bond_swps = set()
    for grp in str(bond_ports_raw).split("|"):
        if _vna(grp):
            continue
        try:
            bnames = _v2_expand_bond_names(grp, allow_compact=True)
        except ValueError:
            continue
        for bname in bnames:
            if re.fullmatch(r"bond\d+(?:b\d+)+", bname) or re.fullmatch(r"(?:bond\d+){2,}", bname):
                bond_swps.update(f"swp{num}" for num in re.findall(r"\d+", bname))
            else:
                bond_swps.add(bname.replace("bond", "swp", 1))

    errs = []
    exact_overlap = sorted(pl_set & bond_swps)
    if exact_overlap:
        errs.append("peerlink_ports 与 bond_ports 物理成员重复：" + ",".join(exact_overlap))
    for swp in sorted(bond_swps):
        sub_m = re.fullmatch(r"(swp\d+)s\d+", swp)
        if sub_m and sub_m.group(1) in pl_plain:
            errs.append(f"peerlink_ports 物理母口 {sub_m.group(1)} 与 bond_ports 分拆子口 {swp} 冲突")
        elif sub_m is None and swp in pl_sub_parents:
            errs.append(f"peerlink_ports 分拆子口 {pl_sub_parents[swp]} 与 bond_ports 物理母口 {swp} 冲突")
    return errs


def _valid_ip(s, allow_prefix=False):
    """校验 IP 地址；allow_prefix=True 时允许 1.2.3.4/24 形式。"""
    s = s.strip()
    if allow_prefix and "/" in s:
        parts = s.split("/", 1)
        try:
            address = ipaddress.ip_address(parts[0])
            prefix = int(parts[1])
            return 0 <= prefix <= address.max_prefixlen
        except Exception:
            return False
    try:
        ipaddress.ip_address(s)
        return True
    except Exception:
        return False


def _valid_ip_prefix(s):
    """校验 IP/前缀长度，必须包含 /。"""
    s = s.strip()
    if "/" not in s:
        return False
    return _valid_ip(s, allow_prefix=True)


def _valid_mask(s):
    """校验 netmask：纯整数 1-32 或点分十进制。"""
    s = s.strip()
    if s.isdigit():
        return 1 <= int(s) <= 32
    try:
        network = ipaddress.IPv4Network(f"0.0.0.0/{s}")
        return str(network.netmask) == s
    except Exception:
        return False


def _eth_mac(s):
    """各行的 eth0_mac、eth1_mac 按 M4 规整（I-018；P3b 第 5～7 点；Q-026）：小写冒号写法，缺（空或 NA 词）返回 ""，认不出返回 None。"""
    try:
        return device_identity.normalize_mac(s)
    except ValueError:
        return None


def _valid_mac(s):
    """校验 MAC 地址（xx:xx:xx:xx:xx:xx 或 xx-xx-xx-xx-xx-xx）；vrr_mac、bond_mac、evpn_vrm 仍用它（H10b-O6）。"""
    s = s.strip().lower()
    return bool(re.fullmatch(r'[0-9a-f]{2}([:][0-9a-f]{2}){5}', s)
                or re.fullmatch(r'[0-9a-f]{2}([-][0-9a-f]{2}){5}', s))


def _valid_asn(s):
    """校验 BGP ASN (1–4294967295)。"""
    try:
        return 1 <= int(s.strip()) <= 4294967295
    except Exception:
        return False


def _valid_vlan(s):
    """校验 VLAN 单值、范围或 /、, 分隔组合 (1–4094)。"""
    return _valid_numeric_selector(s, 1, 4094)


def _valid_vni(s):
    """校验 VNI 单值、范围或 /、, 分隔组合。"""
    return _valid_numeric_selector(s, 1, 16777215)


def _v2_expand_bond_names(spec, *, allow_compact=False):
    """Expand one v2 bond selector exactly like the config generator."""
    names = []
    for raw_token in str(spec or "").split("/"):
        token = raw_token.strip().casefold()
        if not token:
            continue
        compact = bool(re.fullmatch(r"bond\d+(?:b\d+)+", token))
        concatenated = bool(re.fullmatch(r"(?:bond\d+){2,}", token))
        if compact or concatenated:
            if not allow_compact:
                raise ValueError(
                    f"多成员 bond {token} 只允许 bond_type=local"
                )
            names.append(token)
            continue
        match = re.fullmatch(
            r"bond(\d+)(?:-(\d+))?(?:s(\d+)(?:-(\d+))?)?", token,
        )
        if not match:
            raise ValueError(f"无法识别的 bond 端口表达式：{token!r}")
        port_start = int(match.group(1))
        port_end = int(match.group(2) or port_start)
        lane_start = int(match.group(3)) if match.group(3) is not None else None
        lane_end = int(match.group(4) or lane_start) if lane_start is not None else None
        if port_start > port_end or (
                lane_start is not None and lane_start > lane_end):
            raise ValueError(f"bond 范围起点大于终点：{token!r}")
        for port in range(port_start, port_end + 1):
            if lane_start is None:
                names.append(f"bond{port}")
            else:
                names.extend(
                    f"bond{port}s{lane}" for lane in range(lane_start, lane_end + 1)
                )
    return names


def _validate_v2_bond_contract(bond_ports, bond_types, bond_macs,
                               vlan_port_specs):
    """Validate aligned v2 bond declarations and their VLAN references."""
    errors, warnings = [], []
    declared = set()
    referenced = set()
    raw_ports = str(bond_ports or "").strip()
    raw_types = str(bond_types or "").strip()
    raw_macs = str(bond_macs or "").strip()

    port_specs = [] if _vna(raw_ports) else raw_ports.split("|")
    if port_specs and any(not item.strip() for item in port_specs):
        errors.append("bond_ports 的 | 分组不能为空")
        port_specs = []
    if not port_specs:
        if not _vna(raw_types):
            warnings.append("bond_type 已填写，但 bond_ports 为空")
        if not _vna(raw_macs):
            warnings.append("bond_mac 已填写，但 bond_ports 为空")
        normalized_types = []
        aligned_macs = []
    else:
        type_specs = raw_types.split("|")
        mac_specs = raw_macs.split("|")
        if _vna(raw_types):
            errors.append("bond_ports 已填写时 bond_type 必填")
        elif len(type_specs) not in (1, len(port_specs)):
            errors.append(
                f"bond_type 有 {len(type_specs)} 个分组，"
                f"bond_ports 有 {len(port_specs)} 个分组"
            )
        if len(mac_specs) not in (1, len(port_specs)):
            errors.append(
                f"bond_mac 有 {len(mac_specs)} 个分组，"
                f"bond_ports 有 {len(port_specs)} 个分组"
            )

        aliases = {
            "local": "localbond", "localbond": "localbond",
            "mlag": "mlag", "mlagbond": "mlag",
            "evpn": "evpn_multihoming",
            "evpn_multihoming": "evpn_multihoming",
        }
        normalized_types = []
        if not errors:
            for index in range(len(port_specs)):
                raw_type = (
                    type_specs[index] if len(type_specs) > 1 else type_specs[0]
                ).strip().casefold()
                normalized = aliases.get(raw_type)
                if normalized is None:
                    errors.append(f"bond_type 未知：{raw_type!r}")
                else:
                    normalized_types.append(normalized)
        if {"mlag", "evpn_multihoming"}.issubset(set(normalized_types)):
            errors.append("MLAG 与 EVPN multihoming 不能在同一设备同时启用")

        aligned_macs = []
        if len(mac_specs) in (1, len(port_specs)) and normalized_types:
            if len(mac_specs) == 1:
                shared_mac = mac_specs[0].strip()
                if not _vna(shared_mac):
                    redundancy_types = {
                        value for value in normalized_types
                        if value in {"mlag", "evpn_multihoming"}
                    }
                    if not redundancy_types:
                        errors.append(
                            "bond_mac 已填写，但设备没有 MLAG 或 EVPN multihoming bond"
                        )
                    aligned_macs = [
                        shared_mac if bond_type in redundancy_types else ""
                        for bond_type in normalized_types
                    ]
                else:
                    aligned_macs = ["" for _ in normalized_types]
            else:
                aligned_macs = [item.strip() for item in mac_specs]

        seen_members = set()
        if len(normalized_types) == len(port_specs):
            for index, spec in enumerate(port_specs):
                bond_type = normalized_types[index]
                mac = aligned_macs[index] if index < len(aligned_macs) else ""
                try:
                    names = _v2_expand_bond_names(
                        spec, allow_compact=(bond_type == "localbond"),
                    )
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                for name in names:
                    if len(name) > 15:
                        errors.append(f"bond interface 名称超过 15 字符：{name}")
                    if name in declared:
                        errors.append(f"bond_ports 重复定义：{name}")
                    declared.add(name)
                    if bond_type == "localbond" and (
                            re.fullmatch(r"bond\d+(?:b\d+)+", name)
                            or re.fullmatch(r"(?:bond\d+){2,}", name)):
                        members = {f"swp{number}" for number in re.findall(r"\d+", name)}
                    else:
                        members = {name.replace("bond", "swp", 1)}
                    overlap = sorted(seen_members.intersection(members))
                    if overlap:
                        errors.append(
                            "多个 bond 重复使用物理成员：" + ",".join(overlap)
                        )
                    seen_members.update(members)
                if bond_type in {"mlag", "evpn_multihoming"}:
                    try:
                        normalize_redundancy_mac(mac)
                    except ValueError:
                        label = (
                            "MLAG" if bond_type == "mlag"
                            else "EVPN multihoming"
                        )
                        errors.append(
                            f"{label} bond 必须配置非零 unicast bond_mac"
                        )
                elif not _vna(mac):
                    errors.append("local bond 的 bond_mac 必须为空或 NA")

        if normalized_types and aligned_macs:
            redundancy_macs = {
                mac.strip().lower()
                for bond_type, mac in zip(normalized_types, aligned_macs)
                if (bond_type in {"mlag", "evpn_multihoming"}
                    and not _vna(mac))
            }
            if len(redundancy_macs) > 1:
                errors.append(
                    "同一设备所有 MLAG 或 EVPN multihoming bond "
                    "必须使用相同 bond_mac"
                )

    for raw_spec in vlan_port_specs:
        if _vna(raw_spec):
            continue
        for raw_token in str(raw_spec).split("/"):
            token = raw_token.strip().casefold()
            if not token.startswith("bond"):
                continue
            if token in {"bond", "mlagbond", "evpnbond"}:
                errors.append(
                    "schema 2 的 vlan_ports 必须填写 bond_ports 中已定义的"
                    "显式 bond interface"
                )
                continue
            try:
                referenced.update(
                    _v2_expand_bond_names(token, allow_compact=True)
                )
            except ValueError as exc:
                errors.append(str(exc))

    missing = sorted(referenced - declared)
    if missing:
        errors.append(
            "vlan_ports 中的 bond 未在 bond_ports 定义：" + "/".join(missing)
        )
    unused = sorted(declared - referenced)
    if unused:
        warnings.append(
            "bond_ports 定义但未在任何 vlan_ports 使用：" + "/".join(unused)
        )
    return errors, warnings


def _valid_numeric_selector(s, minimum, maximum):
    try:
        for token in re.split(r'[/,]', s.strip()):
            match = re.fullmatch(r'(\d+)(?:-(\d+))?', token.strip())
            if not match:
                return False
            start = int(match.group(1))
            end = int(match.group(2) or start)
            if start > end or start < minimum or end > maximum:
                return False
        return True
    except Exception:
        return False


def _v2_border_svi_plan_error(svi_cidr, gateway_mode):
    """Return a Border /29 half-placement error, or an empty string."""
    try:
        interface = ipaddress.ip_interface(str(svi_cidr))
    except ValueError as exc:
        return str(exc)
    if interface.version != 4 or interface.network.prefixlen != 29:
        return ""
    try:
        plan = v2_vrr_ipv4_plan(interface.network, gateway_mode)
    except ValueError as exc:
        return str(exc)
    allowed = set(plan["device_ips"]) | {plan["gateway_ip"]}
    if str(interface.ip) in allowed:
        return ""
    return (
        f"Border 使用 {gateway_mode} 时，SVI 必须为 "
        f"{plan['device_ips'][0]}、{plan['device_ips'][1]}"
        f"（不同 SVI/VRR 场景）或 {plan['gateway_ip']}"
        f"（共享 SVI/snippet 场景），实际为 {interface.ip}"
    )


# 设备 CSV 每行的列位置
_COL_HOSTNAME   = 0
_COL_TYPE       = 1
_COL_TEMPLATE   = 2
_COL_ETH0_IP    = 3
_COL_ETH0_NM    = 4
_COL_ETH0_GW    = 5
_COL_ETH0_MAC   = 6
_COL_ETH1_IP    = 7
_COL_ETH1_NM    = 8
_COL_ETH1_GW    = 9
_COL_ETH1_MAC   = 10
_COL_LO_IP      = 11
_COL_VRF_DEF    = 12
_COL_VLAN_ID    = 13
_COL_SVI_IP     = 14
_COL_SVI_NM     = 15
_COL_VRR_IP     = 16
_COL_VRR_MAC    = 17
_COL_VLAN_PORTS = 18
_COL_BGP_ASN    = 19
_COL_BGP_PORTS  = 20
_COL_BOND_PORTS = 21
_COL_BOND_TYPE  = 22
_COL_BOND_MAC   = 23
_COL_PEERLINK   = 24
# Optional column 25 is ``vrl``; the first EVPN group is located from header so
# projects created before route-leaking support remain valid.
_EVPN_COLUMNS = (
    "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
    "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vrr_ip",
    "vrr_mac", "vlan_ports",
)
_EVPN_MAX_GROUPS  = 4

_VALID_BOND_TYPES = {"localbond", "evpnbond", "evpn_multihoming", "mlagbond", "mlag"}
_V2_MLAG_CAPABLE_TEMPLATES = frozenset({"border", "oobofoob-spine"})


def _v2_preflight_template_map(csv_path):
    """Load the generator's deprecated template fallback without mutating it."""
    matches = sorted(
        candidate for candidate in glob.glob(os.path.join(
            os.path.dirname(os.path.abspath(csv_path)),
            "*devices_template*.csv",
        ))
        if "deprecated" not in os.path.basename(candidate).casefold()
    )
    if not matches:
        return {}
    mapping = {}
    try:
        with open(matches[0], newline="", encoding="utf-8-sig") as stream:
            for row in csv.DictReader(stream):
                hostname = str(row.get("hostname") or "").strip()
                template = str(row.get("template") or "").strip()
                if hostname and template:
                    mapping[hostname.casefold()] = template
    except (OSError, csv.Error):
        return {}
    return mapping


def _v2_preflight_deep_merge(base, override):
    """Mirror the generator's common.switch plus switches.eth merge."""
    result = dict(base) if isinstance(base, dict) else {}
    for key, value in override.items():
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            result[key] = _v2_preflight_deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _v2_preflight_expand_selector(value, minimum, maximum, *, native=False):
    """Expand a validated v2 VLAN/VNI selector for cross-file comparison."""
    raw = str(value or "").strip()
    if _vna(raw):
        return []
    if native and raw.casefold().endswith("/native"):
        raw = raw[:-len("/native")].strip()
    values = []
    for token in re.split(r"[/,]", raw):
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", token.strip())
        if not match:
            raise ValueError(f"选择器格式无效：{value!r}")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start > end or start < minimum or end > maximum:
            raise ValueError(f"选择器超出范围 {minimum}-{maximum}：{value!r}")
        values.extend(range(start, end + 1))
    return sorted(set(values))


def _v2_preflight_ip(raw, netmask=None, *, loopback=False):
    """Return a normalized interface/address pair used by setup preflight."""
    text = str(raw or "").strip()
    if _vna(text) or text.casefold() == "dhcp-client":
        return None
    if "/" not in text:
        prefix = "32" if loopback else str(netmask or "").strip()
        if _vna(prefix):
            return None
        text = f"{text}/{prefix}"
    try:
        return ipaddress.ip_interface(text)
    except ValueError:
        return None


def _v2_preflight_bond_profiles(row, fixed_indices, hostname):
    """Return setup-safe normalized v2 bond profiles for one CSV row."""
    raw_ports = row[fixed_indices["bond_ports"]].strip()
    raw_types = row[fixed_indices["bond_type"]].strip()
    raw_macs = row[fixed_indices["bond_mac"]].strip()
    if _vna(raw_ports):
        return [], []

    errors = []
    port_specs = raw_ports.split("|")
    type_specs = raw_types.split("|")
    mac_specs = raw_macs.split("|")
    if (any(not item.strip() for item in port_specs)
            or len(type_specs) not in (1, len(port_specs))
            or len(mac_specs) not in (1, len(port_specs))):
        return [], [f"  [{hostname}] v2 bond 分组无法用于跨文件预检"]

    aliases = {
        "local": "localbond", "localbond": "localbond",
        "mlag": "mlag", "mlagbond": "mlag",
        "evpn": "evpn_multihoming",
        "evpn_multihoming": "evpn_multihoming",
    }
    normalized_types = []
    for index in range(len(port_specs)):
        value = (
            type_specs[index] if len(type_specs) > 1 else type_specs[0]
        ).strip().casefold()
        normalized = aliases.get(value)
        if normalized is None:
            errors.append(f"  [{hostname}] bond_type 未知：{value!r}")
        normalized_types.append(normalized)
    if errors:
        return [], errors

    if len(mac_specs) == 1:
        shared_mac = mac_specs[0].strip()
        aligned_macs = [
            shared_mac if bond_type in {"mlag", "evpn_multihoming"} else ""
            for bond_type in normalized_types
        ]
    else:
        aligned_macs = [value.strip() for value in mac_specs]

    profiles = []
    for index, port_spec in enumerate(port_specs):
        bond_type = normalized_types[index]
        try:
            names = set(_v2_expand_bond_names(
                port_spec, allow_compact=(bond_type == "localbond"),
            ))
        except ValueError as exc:
            errors.append(f"  [{hostname}] {exc}")
            continue
        mac = ""
        if bond_type in {"mlag", "evpn_multihoming"}:
            try:
                mac = normalize_redundancy_mac(aligned_macs[index])
            except ValueError as exc:
                errors.append(f"  [{hostname}] {exc}")
                continue
        profiles.append({"type": bond_type, "mac": mac, "bonds": names})
    return profiles, errors


def _validate_v2_mlag_project(global_path, csv_path):
    """Validate schema-v2 MLAG relationships before setup mutates any link.

    The per-file validators establish syntax and row alignment.  This gate
    owns the relationships that can only be known after reading both inputs:
    MAC-keyed pair membership, peer symmetry, active-active VNI symmetry,
    override ownership, automatic shared-address derivation, and collisions.
    """
    errors, warnings = [], []
    try:
        import yaml
        with open(global_path, encoding="utf-8") as stream:
            global_document = safe_load_global_yaml(stream)
        schema_version = detect_global_schema_version(global_document)
        normalize_issue_tracker_policy(global_document)
        if schema_version != 2:
            return errors, warnings
        eth_section = next((
            item.get("eth") for item in global_document.get("switches", [])
            if isinstance(item, dict) and isinstance(item.get("eth"), dict)
        ), None)
        if eth_section is None:
            return errors, warnings
        common_switch = global_document.get("common", {}).get("switch", {})
        eth_config = _v2_preflight_deep_merge(common_switch, eth_section)
        mlag_policy = normalize_v2_mlag_policy(eth_config)
        vrr_policy = normalize_v2_vrr_policy(eth_config)
    except (OSError, ValueError, yaml.YAMLError, TypeError) as exc:
        errors.append(f"  schema v2 MLAG 跨文件预检无法读取 global：{exc}")
        return errors, warnings

    try:
        with open(csv_path, newline="", encoding="utf-8-sig") as stream:
            reader = csv.reader(stream)
            header = next(reader, None)
            if header is None:
                return errors, warnings
            layout = parse_device_csv_layout(
                [item.strip().casefold() for item in header], 2,
            )
            rows = list(reader)
    except (OSError, csv.Error, ValueError) as exc:
        errors.append(f"  schema v2 MLAG 跨文件预检无法读取 CSV：{exc}")
        return errors, warnings

    template_map = _v2_preflight_template_map(csv_path)
    devices = {}
    project_vrf_values = {}
    svi_claims = {}
    owned_ips = {}

    def add_owned(hostname, field, interface):
        if interface is None:
            return
        owned_ips.setdefault(str(interface.ip), []).append(
            f"{hostname}.{field}"
        )

    bidx = layout.base_indices
    for lineno, raw_row in enumerate(rows, start=2):
        if not raw_row or all(_vna(value) for value in raw_row):
            continue
        try:
            row = devices_csv.pad_or_validate_csv_row(
                raw_row,
                header_width=len(header),
                has_source_metadata=(layout.metadata_start < len(header)),
                lineno=lineno,
            )
        except ValueError:
            # The direct CSV validator owns the canonical width diagnostic.
            continue
        row_type = row[bidx["type"]].casefold() or "eth"
        if row_type not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}:
            continue
        hostname = row[bidx["hostname"]]
        if not hostname:
            continue
        if (layout.metadata_start < len(header)
                and not _vna(row[layout.metadata_start])):
            errors.append(
                f"  [{hostname}] schema 2 不支持 source_yaml 无损回环行；"
                "请删除 source_yaml_* 元数据后使用规范化 v2 字段"
            )
            continue
        template = row[bidx["template"]]
        if _vna(template):
            template = template_map.get(hostname.casefold(), "")
        template = template.strip().casefold()

        profiles, profile_errors = _v2_preflight_bond_profiles(
            row, layout.fixed_indices, hostname,
        )
        errors.extend(profile_errors)
        modes = {
            profile["type"] for profile in profiles
            if profile["type"] in {"mlag", "evpn_multihoming"}
        }
        if {"mlag", "evpn_multihoming"}.issubset(modes):
            errors.append(
                f"  [{hostname}] MLAG 与 EVPN multihoming 不能同时启用"
            )

        device = {
            "hostname": hostname,
            "template": template,
            "peerlink": row[layout.fixed_indices["peerlink_ports"]],
            "profiles": profiles,
            "vrfs": {},
            "l2_inventory": set(),
        }
        devices[hostname] = device

        add_owned(hostname, "eth0_ip", _v2_preflight_ip(
            row[bidx["eth0_ip"]], row[bidx["eth0_netmask"]],
        ))
        add_owned(hostname, "eth1_ip", _v2_preflight_ip(
            row[bidx["eth1_ip"]], row[bidx["eth1_netmask"]],
        ))
        loopback = _v2_preflight_ip(row[bidx["lo_ip"]], loopback=True)
        device["loopback"] = loopback
        add_owned(hostname, "lo_ip", loopback)

        for start in layout.vlan_group_starts:
            values = row[start:start + 4]
            if len(values) != 4 or all(_vna(value) for value in values):
                continue
            try:
                vlan_ids = _v2_preflight_expand_selector(
                    values[0], 1, 4094, native=True,
                )
            except ValueError:
                continue
            device["vrfs"].setdefault("default", {
                "l3vni": set(), "l3vlan": set(),
            })
            if len(vlan_ids) == 1 and not _vna(values[1]):
                interface = _v2_preflight_ip(values[1], values[2])
                if interface is not None:
                    key = ("default", vlan_ids[0])
                    svi_claims.setdefault(key, []).append(
                        (hostname, interface)
                    )
                    add_owned(
                        hostname, f"vlan{vlan_ids[0]}.svi_ip", interface,
                    )

        for start in layout.evpn_group_starts:
            values = row[start:start + 9]
            if len(values) != 9 or _vna(values[0]):
                continue
            vrf = values[0]
            try:
                l3vni = None if _vna(values[1]) else int(values[1])
                l3vlan = None if _vna(values[2]) else int(values[2])
                l2vnis = _v2_preflight_expand_selector(
                    values[4], 1, 16777215,
                )
                l2vlans = _v2_preflight_expand_selector(
                    values[5], 1, 4094, native=True,
                )
            except (ValueError, TypeError):
                continue
            vrf_data = device["vrfs"].setdefault(vrf, {
                "l3vni": set(), "l3vlan": set(),
            })
            if l3vni is not None:
                vrf_data["l3vni"].add(l3vni)
                project_vrf_values.setdefault(vrf, {
                    "l3vni": set(), "l3vlan": set(),
                })["l3vni"].add(l3vni)
            if l3vlan is not None:
                vrf_data["l3vlan"].add(l3vlan)
                project_vrf_values.setdefault(vrf, {
                    "l3vni": set(), "l3vlan": set(),
                })["l3vlan"].add(l3vlan)
            if l2vnis and len(l2vnis) == len(l2vlans):
                device["l2_inventory"].update(
                    (vrf, vlan, vni)
                    for vlan, vni in zip(l2vlans, l2vnis)
                )
            if len(l2vlans) == 1 and not _vna(values[6]):
                interface = _v2_preflight_ip(values[6], values[7])
                if interface is not None:
                    key = (vrf, l2vlans[0])
                    svi_claims.setdefault(key, []).append(
                        (hostname, interface)
                    )
                    add_owned(
                        hostname, f"vlan{l2vlans[0]}.svi_ip", interface,
                    )

    # Reproduce the generated v2 VRR address only when the project-wide SVI
    # scenario is the generator's two-or-more unique-address VRR case.
    for (vrf, vlan), claims in svi_claims.items():
        networks = {str(interface.network) for _hostname, interface in claims}
        if len(networks) != 1:
            continue
        network = claims[0][1].network
        if not isinstance(network, ipaddress.IPv4Network):
            continue
        gateway = (
            network.network_address + 1
            if vrr_policy["gateway_ip"] == "subnet_minimum"
            else network.broadcast_address - 1
        )
        addresses = [interface.ip for _hostname, interface in claims]
        if len(addresses) > 1 and len(set(addresses)) == len(addresses) \
                and gateway not in set(addresses):
            for hostname, _interface in claims:
                owned_ips.setdefault(str(gateway), []).append(
                    f"{hostname}.vlan{vlan}.vrr_ip"
                )

    groups = {}
    mac_modes = {}
    for hostname, device in devices.items():
        for mode in ("mlag", "evpn_multihoming"):
            matching = [
                profile for profile in device["profiles"]
                if profile["type"] == mode
            ]
            if not matching:
                continue
            macs = {profile["mac"] for profile in matching if profile["mac"]}
            if len(macs) != 1:
                errors.append(
                    f"  [{hostname}] {'MLAG' if mode == 'mlag' else 'EVPN multihoming'} "
                    "bond 必须共用一个 bond_mac"
                )
                continue
            mac = next(iter(macs))
            mac_modes.setdefault(mac, set()).add(mode)
            if mode == "mlag":
                if device["template"] not in _V2_MLAG_CAPABLE_TEMPLATES:
                    errors.append(
                        f"  [{hostname}] schema v2 MLAG 模板 "
                        f"{device['template'] or '<empty>'!r} 不会生成完整 "
                        "peerlink/top-level MLAG 配置；只支持 border 或 "
                        "oobofoob-spine"
                    )
                groups.setdefault(mac, []).append(hostname)

    for mac, modes in sorted(mac_modes.items()):
        if len(modes) > 1:
            errors.append(
                f"  bond_mac {mac} 不能同时用于 MLAG 与 EVPN multihoming"
            )

    overrides = dict(mlag_policy.get("shared_addresses", {}))
    used_overrides = set()
    selected_shared = {}
    for mac, raw_members in sorted(groups.items()):
        members = sorted(set(raw_members), key=str.casefold)
        if len(members) != 2:
            errors.append(
                f"  MLAG bond_mac {mac} 必须恰好对应 2 台设备，实际为 "
                f"{len(members)}：{', '.join(members)}"
            )
            continue
        first, second = (devices[name] for name in members)
        for device in (first, second):
            if _vna(device["peerlink"]):
                errors.append(
                    f"  [{device['hostname']}] MLAG 设备必须配置 peerlink_ports"
                )
        first_bonds = set().union(*(
            profile["bonds"] for profile in first["profiles"]
            if profile["type"] == "mlag"
        ))
        second_bonds = set().union(*(
            profile["bonds"] for profile in second["profiles"]
            if profile["type"] == "mlag"
        ))
        if first_bonds != second_bonds:
            errors.append(
                f"  MLAG bond_mac {mac} 两端 bond 集合不一致："
                f"{members[0]}={sorted(first_bonds)}, "
                f"{members[1]}={sorted(second_bonds)}"
            )

        def inventory(device):
            result = {
                ("l2", vrf, vlan, vni)
                for vrf, vlan, vni in device["l2_inventory"]
            }
            has_l3_vni = False
            for vrf, values in device["vrfs"].items():
                project_values = project_vrf_values.get(vrf, {})
                l3vnis = values["l3vni"] or project_values.get("l3vni", set())
                l3vlans = values["l3vlan"] or project_values.get("l3vlan", set())
                l3vni = next(iter(l3vnis)) if len(l3vnis) == 1 else None
                l3vlan = next(iter(l3vlans)) if len(l3vlans) == 1 else None
                has_l3_vni = has_l3_vni or l3vni is not None
                if l3vni is not None or l3vlan is not None:
                    result.add(("l3", vrf, l3vlan, l3vni))
            return result, has_l3_vni or bool(device["l2_inventory"])

        first_inventory, first_active = inventory(first)
        second_inventory, second_active = inventory(second)
        active_flags = (first_active, second_active)
        if active_flags[0] != active_flags[1]:
            errors.append(
                f"  MLAG bond_mac {mac} 两端 VXLAN active-active 状态不一致"
            )
        active = active_flags[0] and active_flags[1]
        if active and first_inventory != second_inventory:
            errors.append(
                f"  MLAG bond_mac {mac} 两端 VLAN/VNI inventory 不一致："
                f"{members[0]}={sorted(first_inventory, key=repr)!r}, "
                f"{members[1]}={sorted(second_inventory, key=repr)!r}"
            )
        if active and {first["template"], second["template"]} != {"border"}:
            errors.append(
                f"  MLAG bond_mac {mac} 启用 VNI 时只支持 border 模板；"
                f"实际为 {', '.join(sorted({first['template'], second['template']}))}"
            )
        if not active:
            continue

        loopbacks = [first.get("loopback"), second.get("loopback")]
        if any(
                not isinstance(interface, ipaddress.IPv4Interface)
                or interface.network.prefixlen != 32
                for interface in loopbacks):
            errors.append(
                f"  MLAG bond_mac {mac} 的 VXLAN active-active 成员要求合法 "
                "IPv4 /32 loopback"
            )
            continue
        if mac in overrides:
            shared = overrides[mac]
            used_overrides.add(mac)
        else:
            try:
                shared = str(max(
                    (interface.ip for interface in loopbacks), key=int,
                ) + 1)
            except ipaddress.AddressValueError:
                errors.append(
                    f"  MLAG bond_mac {mac} 自动推导 shared-address 溢出"
                )
                continue
        if shared in owned_ips:
            errors.append(
                f"  MLAG bond_mac {mac} 的 anycast-ip {shared} 与现有地址冲突："
                + ", ".join(owned_ips[shared])
            )
        if shared in selected_shared:
            errors.append(
                f"  MLAG anycast-ip {shared} 被多个 bond_mac 使用："
                f"{selected_shared[shared]}, {mac}"
            )
        selected_shared[shared] = mac

    unused = sorted(set(overrides) - used_overrides)
    if unused:
        errors.append(
            "  mlag.shared-addresses 包含未对应 VXLAN active-active MLAG pair "
            "的 bond-mac：" + ", ".join(unused)
        )
    return errors, warnings


def _is_matching_production_air_pair(left_hostname, left_type,
                                     right_hostname, right_type,
                                     production_hostnames=None):
    """Allow one production/AIR pair to intentionally share eth0_ip."""
    left_type = str(left_type).strip().casefold()
    right_type = str(right_type).strip().casefold()
    left_air = left_type == "air"
    right_air = right_type == "air"
    if left_air == right_air:
        return False
    production_types = {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}
    if left_air and right_type not in production_types:
        return False
    if right_air and left_type not in production_types:
        return False

    air_hostname = left_hostname if left_air else right_hostname
    air_raw = str(air_hostname).strip()
    if not air_raw.casefold().startswith("air-") or air_raw.casefold() == "air-host":
        return False

    air_base = device_identity.short_key(air_raw[4:])
    production_hostname = right_hostname if left_air else left_hostname
    production_key = device_identity.short_key(str(production_hostname))
    if not air_base or not production_key:
        return False
    candidates = [
        device_identity.short_key(str(name)) for name in (production_hostnames or [])
        if device_identity.short_key(str(name))
    ]
    if not candidates:
        return air_base == production_key

    exact = [name for name in candidates if name == air_base]
    matches = exact
    if not matches:
        suffix_matches = [
            name for name in candidates
            if air_base.endswith(f"-{name}")
        ]
        if suffix_matches:
            longest = max(len(name) for name in suffix_matches)
            matches = [
                name for name in suffix_matches if len(name) == longest
            ]
    # Site-prefix matching is one-way, requires a hyphen boundary, and selects
    # the same longest unique Production identity as the DHCP generator.
    return len(matches) == 1 and matches[0] == production_key


# 设备 CSV type 列的取值集合
_ETH_TYPES  = frozenset({"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"})
_NVOS_TYPES = frozenset({"ib", "nvl"})
# server_mgmt 是 server 的新写法；server_ufm 只用前 7 列，由 ufm-setup-upgrade 读取（owner 2026-10-19）
_SERVER_TYPES = frozenset({"server", "server_mgmt"})
_UFM_TYPES = frozenset({"server_ufm"})
_AIR_TYPES = frozenset({"air"})
_JUMP_TYPES = frozenset({"eth_jump"})
_SUPPORTED_TYPES = (
    _ETH_TYPES | _NVOS_TYPES | _SERVER_TYPES | device_identity.MONITOR_SERVER_TYPES | _UFM_TYPES | _AIR_TYPES | _JUMP_TYPES
)
# 每个交换机族由哪些 type 构成；air 与 11-load 的 SWITCH_SCOPE_TYPES 一致算 eth 族。
# eth_jump、server 类不属于任何族（I-023）。
_SWITCH_FAMILY_TYPES = {
    "eth": _ETH_TYPES | _AIR_TYPES,
    "ib": frozenset({"ib"}),
    "nvl": frozenset({"nvl"}),
}


def _switch_families(csv_path):
    """返回本次严格校验 global 的交换机族集合（I-023）。

    给了 --switch 就按参数；没给时按 CSV type 列里实际出现的类型推断，口径与
    _validate_eth_csv 一致：跳过空行，没有 type 列或行太短时算 eth。只有 eth_jump
    的项目因此不按 Cumulus 的要求校验 eth 段。CSV 不存在或读不了时不推断任何族，
    读取错误由 02-devices_config.csv 的校验报告。
    """
    if _SWITCH_SCOPE is not None:
        return _SWITCH_SCOPE
    try:
        with open(csv_path, newline="", encoding="utf-8-sig") as stream:
            reader = csv.reader(stream)
            header = [cell.strip().lower() for cell in next(reader, [])]
            type_col = header.index("type") if "type" in header else None
            present = {
                row[type_col].strip().lower()
                if type_col is not None and len(row) > type_col else "eth"
                for row in reader
                if row and not all(_vna(cell) for cell in row)
            }
    except (OSError, UnicodeError, csv.Error):
        return frozenset()
    return frozenset(
        family for family, types in _SWITCH_FAMILY_TYPES.items() if present & types
    )


def _iter_csv_rows_with_start_line(reader):
    """Yield (1-based physical start line, row) for each CSV record, even across multiline cells."""
    while True:
        start_line = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            return
        yield start_line, row


def _validate_row_extensions(row, row_n, hn, row_type, eth0_mac_raw, layout, seen_sn, report_error):
    """REQ25 + REQ24: 校验尾部命名扩展列（config_method、sn 全局唯一性及 IB initial-setup eth0_mac 依赖）。"""
    ext_indices = getattr(layout, "extension_indices", {}) or {}
    cfg_method = ""
    if "config_method" in ext_indices:
        raw_cm = row[ext_indices["config_method"]]
        try:
            cfg_method = devices_csv._normalize_config_method_cell(
                raw_cm, row_type, declared_in_header=True, strict_declared=False,
            )
        except ValueError as exc:
            report_error(row_n, hn, f"config_method 无效：{exc}")

    if "sn" in ext_indices:
        raw_sn = row[ext_indices["sn"]]
        try:
            sn_norm = device_identity.normalize_sn(raw_sn, allow_empty=True)
        except ValueError as exc:
            report_error(row_n, hn, f"sn 无效：{exc}")
        else:
            if sn_norm:
                prev = seen_sn.get(sn_norm)
                if prev is not None:
                    report_error(
                        row_n,
                        hn,
                        f"sn={sn_norm!r} 全局唯一性冲突（首次在行{prev[0]} [{prev[1]}]）",
                    )
                else:
                    seen_sn[sn_norm] = (row_n, hn)

    if row_type == "ib" and cfg_method == "initial-setup" and not _eth_mac(eth0_mac_raw):
        report_error(
            row_n,
            hn,
            "config_method=initial-setup 依赖带外 EUI-64 链路本地地址盲登，必须填写 eth0_mac"
            "（仅填 sn 无法推导 EUI-64，请补齐 eth0_mac 或改用 ztp）",
        )


def _validate_eth_csv(path):
    """逐行校验统一设备 CSV；server/air 仅校验各自消费流程所需字段。

    schema 取 CSV 所在目录（按给出的路径，不跟随最后一级链接）的 01-global.yaml：项目检查传入的是
    <项目>/02-devices_config.csv，它可以是指向项目外文件的用户链接（R-014 第 3 条），schema 由项目声明。
    """
    errors, warnings = [], []

    schema_version = 1
    v2_vrr_gateway_mode = None
    global_path = os.path.join(
        os.path.realpath(os.path.dirname(os.path.abspath(path))), "01-global.yaml")
    try:
        import yaml
    except ImportError as exc:
        errors.append(f"  无法确定 devices_config.csv schema：PyYAML 不可用：{exc}")
        return errors, warnings
    try:
        with open(global_path, encoding="utf-8") as stream:
            global_document = safe_load_global_yaml(stream)
        schema_version = detect_global_schema_version(global_document)
    except FileNotFoundError as exc:
        if os.path.lexists(global_path):
            errors.append(f"  无法确定 devices_config.csv schema：01-global.yaml 无效：{exc}")
            return errors, warnings
        # Standalone CSV checks retain the legacy v1 contract.  The project
        # preflight separately requires 01-global.yaml before setup can run.
        global_document = None
    except (OSError, ValueError, yaml.YAMLError) as exc:
        # A malformed or unsupported global cannot silently select the v1
        # layout: doing so misdiagnoses a valid v2 inventory as a v1 CSV.
        errors.append(f"  无法确定 devices_config.csv schema：01-global.yaml 无效：{exc}")
        return errors, warnings

    if global_document is not None:
        try:
            normalize_issue_tracker_policy(global_document)
        except ValueError as exc:
            errors.append(f"  01-global.yaml issue tracker 策略无效：{exc}")

    # CSV layout is bound only to the declared schema.  ETH policy is relevant
    # to Cumulus setup, not to an IB/NVL-only setup of a mixed inventory.
    if schema_version == 2 and "eth" in _switch_families(path):
        switches = global_document.get("switches", [])
        eth_config = next((
            item["eth"] for item in switches
            if isinstance(item, dict) and isinstance(item.get("eth"), dict)
        ), None) if isinstance(switches, list) else None
        if eth_config is not None:
            common = global_document.get("common")
            common_switch = common.get("switch", {}) if isinstance(common, dict) else {}
            eth_config = _v2_preflight_deep_merge(common_switch, eth_config)
            try:
                v2_vrr_gateway_mode = normalize_v2_vrr_policy(eth_config)[
                    "gateway_ip"
                ]
            except ValueError as exc:
                errors.append(f"  {exc}")

    def e(row_n, hn, msg):
        errors.append(f"  行{row_n} [{hn}] {msg}")

    def w(row_n, hn, msg):
        warnings.append(f"  行{row_n} [{hn}] {msg}")

    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if header is None:
                errors.append("  文件为空（无 header 行）")
                return errors, warnings

            h_lower = [c.strip().lower() for c in header]

            try:
                layout = parse_device_csv_layout(h_lower, schema_version)
            except ValueError as exc:
                errors.append(f"  {exc}")
                return errors, warnings
            bidx = layout.base_indices
            hn_col = bidx["hostname"]
            type_col = bidx.get("type")
            tmpl_col = bidx["template"]
            eth0_ip_col = bidx["eth0_ip"]
            eth0_nm_col = bidx["eth0_netmask"]
            eth0_gw_col = bidx["eth0_gw"]
            eth0_mac_col = bidx["eth0_mac"]
            eth1_ip_col = bidx["eth1_ip"]
            eth1_nm_col = bidx["eth1_netmask"]
            eth1_gw_col = bidx["eth1_gw"]
            eth1_mac_col = bidx["eth1_mac"]
            lo_ip_col = bidx["lo_ip"]
            fixed_indices = layout.fixed_indices
            vrl_col = fixed_indices.get("vrl")
            evpn_group_width = 9 if schema_version == 2 else len(_EVPN_COLUMNS)
            evpn_starts = layout.evpn_group_starts

            data_rows = list(_iter_csv_rows_with_start_line(reader))
            production_hostnames = []
            for _row_n, candidate in data_rows:
                if not candidate or len(candidate) <= hn_col:
                    continue
                candidate_type = (
                    candidate[type_col].strip().casefold()
                    if type_col is not None and len(candidate) > type_col else "eth"
                )
                if candidate_type in _ETH_TYPES and candidate[hn_col].strip():
                    production_hostnames.append(candidate[hn_col].strip())

            # 按全局完整主机名及网络域分网短名去重（[t196u] & I-007 / v3.1.11 §6 P1-1 KEY）
            seen_full_hosts, seen_hosts, seen_eth0_mac, seen_sn = {}, {}, {}, {}
            seen_macs = {"prod": {}, "air": {}}
            # IP -> [(row, hostname, type)]. One matching production/AIR pair
            # may intentionally share an address; every other duplicate stays
            # invalid, including a third row using the same address.
            seen_eth0_addr = {}
            seen_lo_ip = {}

            def _record_env_mac(env_tag, mac_key, r_num, host_label, iface_name, *, eth0_already_flagged=False):
                env_map = seen_macs[env_tag]
                if mac_key in env_map:
                    prev_r, prev_h, prev_if = env_map[mac_key]
                    if iface_name == "eth0_mac" and eth0_already_flagged:
                        return
                    if prev_r == r_num:
                        e(r_num, host_label, f"{iface_name} 与同行 {prev_if} 重复（{mac_key}）")
                    else:
                        e(r_num, host_label, f"{iface_name} 重复（首次行{prev_r} [{prev_h}] {prev_if}）")
                else:
                    env_map[mac_key] = (r_num, host_label, iface_name)

            for row_n, row in data_rows:
                if not row or all(_vna(c) for c in row):
                    continue

                hn = row[hn_col].strip() if len(row) > hn_col else ""
                try:
                    row = devices_csv.pad_or_validate_csv_row(
                        row,
                        header_width=len(header),
                        has_source_metadata=(layout.metadata_start < len(header)),
                        lineno=row_n,
                    )
                except ValueError as exc:
                    e(row_n, hn or "?", str(exc))
                    continue
                if not hn:
                    e(row_n, "?", "hostname 为空")
                    continue

                # 确定设备类型（先于分网短名去重）
                row_type = row[type_col].strip().lower() if (type_col is not None and len(row) > type_col) else "eth"
                if row_type not in _SUPPORTED_TYPES:
                    e(row_n, hn, f"type 无效：'{row_type}'（仅支持 eth/eth_spx/spx/spx_leaf/spx_spine/ib/nvl/server/"
                                 f"server_mgmt/server_ufm/server_bcm/server_minerva/air/eth_jump）")
                    continue

                hn_full = hn.casefold()
                net = device_identity.device_network_from_type(row_type)
                try:
                    hn_key = device_identity.scoped_short_key(net, hn)
                except ValueError:
                    e(row_n, hn, "hostname 短名为空或无效")
                    continue
                if hn_full in seen_full_hosts:
                    prev_row, prev_hn = seen_full_hosts[hn_full]
                    e(row_n, hn, f"hostname 重复（首次在行{prev_row} [{prev_hn}]，大小写不敏感）")
                elif hn_key in seen_hosts:
                    prev_row, prev_hn = seen_hosts[hn_key]
                    e(row_n, hn, f"同网络({net})主机短名重复（首次在行{prev_row} [{prev_hn}]）")
                    seen_full_hosts.setdefault(hn_full, (row_n, hn))
                else:
                    seen_full_hosts[hn_full] = (row_n, hn)
                    seen_hosts[hn_key] = (row_n, hn)
                is_nvos  = row_type in _NVOS_TYPES
                is_server = row_type in _SERVER_TYPES
                is_ufm = row_type in _UFM_TYPES
                is_air = row_type in _AIR_TYPES
                is_jump = row_type in _JUMP_TYPES

                # ── 共有字段校验（eth0、eth1 管理接口、MAC）────────────────────
                if len(row) < eth0_ip_col + 1:
                    e(row_n, hn, f"列数不足（{len(row)} < {eth0_ip_col + 1}）")
                    continue

                eth0_ip_raw = row[eth0_ip_col].strip()
                eth0_nm     = row[eth0_nm_col].strip()  if len(row) > eth0_nm_col  else ""
                eth0_gw     = row[eth0_gw_col].strip()  if len(row) > eth0_gw_col  else ""
                eth0_mac    = row[eth0_mac_col].strip() if len(row) > eth0_mac_col else ""

                # 所有静态管理地址（含 eth_jump）按实际 IP 去重；只有匹配的生产/AIR
                # 二元组可共享地址，前缀写法不同也不能绕过重复检测。
                if not _vna(eth0_ip_raw) and eth0_ip_raw.lower() != "dhcp-client":
                    try:
                        parsed_eth0 = ipaddress.ip_interface(eth0_ip_raw).ip
                        eth0_addr = str(parsed_eth0)
                        previous = seen_eth0_addr.setdefault(eth0_addr, [])
                        allowed_pair = (
                            len(previous) == 1
                            and not is_jump
                            and previous[0][2] != "eth_jump"
                            and _is_matching_production_air_pair(
                                previous[0][1], previous[0][2], hn, row_type,
                                production_hostnames,
                            )
                        )
                        if previous and not allowed_pair:
                            e(
                                row_n, hn,
                                f"eth0_ip 重复（{eth0_addr}，首次行{previous[0][0]}）",
                            )
                        previous.append((row_n, hn, row_type))
                    except ValueError:
                        pass  # 各设备类型分支负责输出更具体的格式错误。

                _validate_row_extensions(
                    row, row_n, hn, row_type, eth0_mac, layout, seen_sn, e,
                )

                if is_jump:
                    jump_skip = tuple(sorted({
                        eth0_ip_col,
                        eth0_nm_col,
                        eth0_gw_col,
                        eth0_mac_col,
                        *layout.extension_indices.values(),
                    }))
                    for message in _eth_jump_inventory_errors(
                        h_lower, row, _vna,
                        skip_indices=jump_skip,
                        schema_version=schema_version,
                    ):
                        e(row_n, hn, message)
                    if not _vna(eth0_ip_raw):
                        try:
                            ipaddress.IPv4Address(eth0_ip_raw)
                        except ValueError:
                            e(row_n, hn, f"eth0_ip 无效：'{eth0_ip_raw}'")
                    if not _vna(eth0_nm) and not _valid_mask(eth0_nm):
                        e(row_n, hn, f"netmask[1] 无效：'{eth0_nm}'")
                    if not _vna(eth0_gw) and not _valid_ip(eth0_gw):
                        e(row_n, hn, f"eth0_gw 无效：'{eth0_gw}'")
                    key = _eth_mac(eth0_mac)
                    if key is None:
                        e(row_n, hn, f"eth0_mac 无效：'{eth0_mac}'")
                    elif key:
                        dup_e0 = key in seen_eth0_mac
                        if dup_e0:
                            e(row_n, hn, f"eth0_mac 重复（首次行{seen_eth0_mac[key]}）")
                        else:
                            seen_eth0_mac[key] = row_n
                        _record_env_mac("prod", key, row_n, hn, "eth0_mac", eth0_already_flagged=dup_e0)
                    jump_eth1_mac = row[eth1_mac_col].strip() if len(row) > eth1_mac_col else ""
                    key_j1 = _eth_mac(jump_eth1_mac)
                    if key_j1 is None:
                        e(row_n, hn, f"eth1_mac 无效：'{jump_eth1_mac}'")
                    elif key_j1:
                        _record_env_mac("prod", key_j1, row_n, hn, "eth1_mac")
                    continue

                if row_type in device_identity.MONITOR_SERVER_TYPES:
                    try:
                        ipaddress.IPv4Address(eth0_ip_raw)
                    except ValueError:
                        e(row_n, hn, f"eth0_ip 无效（{row_type} 必填 IPv4）：'{eth0_ip_raw}'")
                    if not _vna(eth0_mac) and not _eth_mac(eth0_mac):
                        e(row_n, hn, f"eth0_mac 无效：'{eth0_mac}'")
                    continue

                if is_ufm:
                    # ufm-setup-upgrade 读取前 7 列并做完整校验；这里只核对格式与重复。
                    # netmask 写前缀长度，也接受 /23 的写法。
                    try:
                        ipaddress.IPv4Address(eth0_ip_raw)
                    except ValueError:
                        e(row_n, hn, f"eth0_ip 无效（server_ufm 必填不带前缀的 IPv4）：'{eth0_ip_raw}'")
                    if _vna(eth0_nm) or not _valid_mask(eth0_nm.removeprefix("/")):
                        e(row_n, hn, f"netmask 无效（server_ufm 必填）：'{eth0_nm}'")
                    if _vna(eth0_gw) or not _valid_ip(eth0_gw):
                        e(row_n, hn, f"eth0_gw 无效（server_ufm 必填）：'{eth0_gw}'")
                    key = _eth_mac(eth0_mac)
                    if key is None:
                        e(row_n, hn, f"eth0_mac 无效：'{eth0_mac}'")
                    elif key:
                        dup_e0 = key in seen_eth0_mac
                        if dup_e0:
                            e(row_n, hn, f"eth0_mac 重复（首次行{seen_eth0_mac[key]}）")
                        else:
                            seen_eth0_mac[key] = row_n
                        _record_env_mac("prod", key, row_n, hn, "eth0_mac", eth0_already_flagged=dup_e0)
                    continue

                if is_server:
                    # infra/deploy_infra.py 以 eth0_ip 登录 server；允许裸 IPv4 或 CIDR。
                    if _vna(eth0_ip_raw):
                        e(row_n, hn, "eth0_ip 为空（server 必填）")
                    else:
                        try:
                            server_ip = ipaddress.ip_interface(eth0_ip_raw).ip
                            if not isinstance(server_ip, ipaddress.IPv4Address):
                                e(row_n, hn, f"eth0_ip 目前只支持 IPv4：'{eth0_ip_raw}'")
                        except ValueError:
                            e(row_n, hn, f"eth0_ip 无效：'{eth0_ip_raw}'")
                    key = _eth_mac(eth0_mac)
                    if key is None:
                        e(row_n, hn, f"eth0_mac 无效：'{eth0_mac}'")
                    elif key:
                        dup_e0 = key in seen_eth0_mac
                        if dup_e0:
                            e(row_n, hn, f"eth0_mac 重复（首次行{seen_eth0_mac[key]}）")
                        else:
                            seen_eth0_mac[key] = row_n
                        _record_env_mac("prod", key, row_n, hn, "eth0_mac", eth0_already_flagged=dup_e0)
                    continue

                if is_air:
                    # AIR 行由 DHCP 生成器从 p2p-air.json 同步，不参与交换机配置生成。
                    if _vna(eth0_ip_raw):
                        e(row_n, hn, "eth0_ip 为空（AIR 设备必填）")
                    elif "/" in eth0_ip_raw or not _valid_ip(eth0_ip_raw):
                        e(row_n, hn, f"eth0_ip 无效（应为不含前缀的 IPv4）：'{eth0_ip_raw}'")
                    if _vna(eth0_nm):
                        e(row_n, hn, "netmask 为空（AIR 设备必填）")
                    elif not _valid_mask(eth0_nm):
                        e(row_n, hn, f"netmask 无效：'{eth0_nm}'")
                    key = _eth_mac(eth0_mac)
                    if key == "":
                        e(row_n, hn, "eth0_mac 为空（AIR 设备必填）")
                    elif key is None:
                        e(row_n, hn, f"eth0_mac 无效：'{eth0_mac}'")
                    else:
                        dup_e0 = key in seen_eth0_mac
                        if dup_e0:
                            e(row_n, hn, f"eth0_mac 重复（首次行{seen_eth0_mac[key]}）")
                        else:
                            seen_eth0_mac[key] = row_n
                        _record_env_mac("air", key, row_n, hn, "eth0_mac", eth0_already_flagged=dup_e0)
                    air_eth1_mac = row[eth1_mac_col].strip() if len(row) > eth1_mac_col else ""
                    key_a1 = _eth_mac(air_eth1_mac)
                    if key_a1 is None:
                        e(row_n, hn, f"eth1_mac 无效：'{air_eth1_mac}'")
                    elif key_a1:
                        _record_env_mac("air", key_a1, row_n, hn, "eth1_mac")
                    continue

                if is_nvos:
                    # NVOS 设备：eth0_ip / netmask / eth0_gw 均为必填
                    if _vna(eth0_ip_raw):
                        e(row_n, hn, "eth0_ip 为空（NVOS 设备必填）")
                    elif not _valid_ip(eth0_ip_raw):
                        e(row_n, hn, f"eth0_ip 无效：'{eth0_ip_raw}'")
                    if _vna(eth0_nm):
                        e(row_n, hn, "netmask 为空（NVOS 设备必填）")
                    elif not _valid_mask(eth0_nm):
                        e(row_n, hn, f"netmask 无效：'{eth0_nm}'")
                    if _vna(eth0_gw):
                        e(row_n, hn, "eth0_gw 为空（NVOS 设备必填）")
                    elif not _valid_ip(eth0_gw):
                        e(row_n, hn, f"eth0_gw 无效：'{eth0_gw}'")
                else:
                    # ETH/SPX 设备
                    peerlink_index = fixed_indices["peerlink_ports"]
                    if len(row) < peerlink_index + 1:
                        e(row_n, hn, f"列数不足（{len(row)} < {peerlink_index+1}）")
                        continue
                    if not _vna(eth0_ip_raw):
                        if eth0_ip_raw.lower() == "dhcp-client":
                            pass  # 合法
                        elif "/" in eth0_ip_raw:
                            e(row_n, hn, f"eth0_ip 不应含前缀长度（放到 netmask 列）：'{eth0_ip_raw}'")
                        elif not _valid_ip(eth0_ip_raw):
                            e(row_n, hn, f"eth0_ip 无效：'{eth0_ip_raw}'")
                        if not _vna(eth0_nm) and not _valid_mask(eth0_nm):
                            e(row_n, hn, f"netmask(eth0) 无效：'{eth0_nm}'")
                    if not _vna(eth0_gw) and not _valid_ip(eth0_gw):
                        e(row_n, hn, f"eth0_gw 无效：'{eth0_gw}'")

                # eth0_mac（共有）
                key = _eth_mac(eth0_mac)
                if key is None:
                    e(row_n, hn, f"eth0_mac 无效：'{eth0_mac}'")
                elif key:
                    dup_e0 = key in seen_eth0_mac
                    if dup_e0:
                        e(row_n, hn, f"eth0_mac 重复（首次行{seen_eth0_mac[key]}）")
                    else:
                        seen_eth0_mac[key] = row_n
                    _record_env_mac("prod", key, row_n, hn, "eth0_mac", eth0_already_flagged=dup_e0)

                # eth1（可选三元组）
                eth1_ip  = row[eth1_ip_col].strip()  if len(row) > eth1_ip_col  else ""
                eth1_nm  = row[eth1_nm_col].strip()  if len(row) > eth1_nm_col  else ""
                eth1_gw  = row[eth1_gw_col].strip()  if len(row) > eth1_gw_col  else ""
                eth1_mac = row[eth1_mac_col].strip() if len(row) > eth1_mac_col else ""
                if not _vna(eth1_ip):
                    if not _valid_ip(eth1_ip):
                        e(row_n, hn, f"eth1_ip 无效：'{eth1_ip}'")
                    if not _vna(eth1_nm) and not _valid_mask(eth1_nm):
                        e(row_n, hn, f"netmask(eth1) 无效：'{eth1_nm}'")
                    if not _vna(eth1_gw) and not _valid_ip(eth1_gw):
                        e(row_n, hn, f"eth1_gw 无效：'{eth1_gw}'")
                key_e1 = _eth_mac(eth1_mac)
                if key_e1 is None:
                    e(row_n, hn, f"eth1_mac 无效：'{eth1_mac}'")
                elif key_e1:
                    _record_env_mac("prod", key_e1, row_n, hn, "eth1_mac")

                # ── ETH/SPX 专属字段（NVOS 设备跳过）────────────────────────
                if is_nvos:
                    continue

                # lo_ip
                lo_raw = row[lo_ip_col].strip() if len(row) > lo_ip_col else ""
                if not _vna(lo_raw):
                    lo_check = lo_raw if "/" in lo_raw else f"{lo_raw}/32"
                    if not _valid_ip_prefix(lo_check):
                        e(row_n, hn, f"lo_ip 无效：'{lo_raw}'")
                    else:
                        if lo_check in seen_lo_ip:
                            e(row_n, hn, f"lo_ip 重复（首次行{seen_lo_ip[lo_check]}）")
                        else:
                            seen_lo_ip[lo_check] = row_n

                if schema_version == 2:
                    # All v2 offsets come from the validated repeated layout;
                    # never reinterpret them through the legacy fixed indices.
                    v2_vlan_port_specs = []
                    for group_index, start in enumerate(layout.vlan_group_starts, 1):
                        values = row[start:start + 4]
                        values += [""] * (4 - len(values))
                        vlan_raw, svi_raw, netmask_raw, ports_raw = values
                        v2_vlan_port_specs.append(ports_raw)
                        if all(_vna(value) for value in values):
                            continue
                        if _vna(vlan_raw):
                            e(row_n, hn, f"VLAN[{group_index}].vlan_id 为空")
                            continue
                        native = vlan_raw.casefold().endswith("/native")
                        selector = vlan_raw[:-7] if native else vlan_raw
                        if (native and (not selector.isdigit()
                                        or not 1 <= int(selector) <= 4094)):
                            e(row_n, hn, f"VLAN[{group_index}].vlan_id native 只允许单个 VLAN：'{vlan_raw}'")
                        elif not native and not _valid_vlan(selector):
                            e(row_n, hn, f"VLAN[{group_index}].vlan_id 无效：'{vlan_raw}'")
                        if not _vna(svi_raw):
                            combined = f"{svi_raw}/{netmask_raw}" if not _vna(netmask_raw) else svi_raw
                            if not _valid_ip_prefix(combined):
                                e(row_n, hn, f"VLAN[{group_index}].svi_ip 无效：'{svi_raw}/{netmask_raw}'")
                            elif (row_type in _ETH_TYPES
                                  and row[tmpl_col].strip().casefold() == "border"
                                  and v2_vrr_gateway_mode is not None):
                                message = _v2_border_svi_plan_error(
                                    combined, v2_vrr_gateway_mode,
                                )
                                if message:
                                    e(row_n, hn, f"VLAN[{group_index}]: {message}")
                        elif not _vna(netmask_raw):
                            e(row_n, hn, f"VLAN[{group_index}].netmask 缺少 svi_ip")

                    bgp_asn = row[fixed_indices["bgp_asn"]].strip()
                    if not _vna(bgp_asn) and not _valid_asn(bgp_asn):
                        e(row_n, hn, f"bgp_asn 无效：'{bgp_asn}'")

                    peerlink_raw = row[
                        fixed_indices["peerlink_ports"]
                    ].strip()
                    peerlink_members = []
                    if not _vna(peerlink_raw):
                        try:
                            peerlink_members = _expand_v2_peerlink_ports(peerlink_raw)
                        except ValueError as exc:
                            e(row_n, hn, str(exc))
                    for conflict_msg in _peerlink_vs_bond_conflict_errors(
                        peerlink_members, row[fixed_indices["bond_ports"]],
                    ):
                        e(row_n, hn, conflict_msg)

                    if vrl_col is not None:
                        vrl_value = row[vrl_col].strip().casefold()
                        if vrl_value not in {
                            "", "na", "n/a", "false", "0", "no", "n",
                            "true", "1", "yes", "y",
                        }:
                            e(row_n, hn, "vrl 只允许 true/false/na/空")

                    for group_index, base in enumerate(evpn_starts, 1):
                        values = row[base:base + evpn_group_width]
                        values += [""] * (evpn_group_width - len(values))
                        v2_vlan_port_specs.append(values[8])
                        if all(_vna(value) for value in values):
                            continue
                        l3vni, l3vlan = values[1], values[2]
                        l2vni, l2vlan = values[4], values[5]
                        if not _vna(l3vni) and not _valid_vni(l3vni):
                            e(row_n, hn, f"EVPN[{group_index}].l3vni 无效：'{l3vni}'")
                        if not _vna(l3vlan) and not _valid_vlan(l3vlan):
                            e(row_n, hn, f"EVPN[{group_index}].l3vlan 无效：'{l3vlan}'")
                        if not _vna(l2vni) and not _valid_vni(l2vni):
                            e(row_n, hn, f"EVPN[{group_index}].l2vni 无效：'{l2vni}'")
                        if not _vna(l2vlan):
                            native = l2vlan.casefold().endswith("/native")
                            selector = l2vlan[:-7] if native else l2vlan
                            if (native and (not selector.isdigit()
                                            or not 1 <= int(selector) <= 4094)):
                                e(row_n, hn, f"EVPN[{group_index}].l2vlan native 只允许单个 VLAN：'{l2vlan}'")
                            elif not native and not _valid_vlan(selector):
                                e(row_n, hn, f"EVPN[{group_index}].l2vlan 无效：'{l2vlan}'")
                        svi_raw, netmask_raw = values[6], values[7]
                        if not _vna(svi_raw):
                            combined = f"{svi_raw}/{netmask_raw}" if not _vna(netmask_raw) else svi_raw
                            if not _valid_ip_prefix(combined):
                                e(row_n, hn, f"EVPN[{group_index}].svi_ip 无效：'{svi_raw}/{netmask_raw}'")
                            elif (row_type in _ETH_TYPES
                                  and row[tmpl_col].strip().casefold() == "border"
                                  and v2_vrr_gateway_mode is not None):
                                message = _v2_border_svi_plan_error(
                                    combined, v2_vrr_gateway_mode,
                                )
                                if message:
                                    e(row_n, hn, f"EVPN[{group_index}]: {message}")
                        elif not _vna(netmask_raw):
                            e(row_n, hn, f"EVPN[{group_index}].netmask 缺少 svi_ip")

                    bond_errors, bond_warnings = _validate_v2_bond_contract(
                        row[fixed_indices["bond_ports"]],
                        row[fixed_indices["bond_type"]],
                        row[fixed_indices["bond_mac"]],
                        v2_vlan_port_specs,
                    )
                    for message in bond_errors:
                        e(row_n, hn, message)
                    for message in bond_warnings:
                        w(row_n, hn, message)
                    continue

                v1_vlan = layout.v1_vlan_indices
                vlan_id_col = v1_vlan.get("vlan_id", _COL_VLAN_ID)
                svi_ip_col = v1_vlan.get("svi_ip", _COL_SVI_IP)
                svi_nm_col = v1_vlan.get("svi_netmask", _COL_SVI_NM)
                vrr_ip_col = v1_vlan.get("vrr_ip", _COL_VRR_IP)
                vrr_mac_col = v1_vlan.get("vrr_mac", _COL_VRR_MAC)

                # vlan_id
                vlan_id_raw = row[vlan_id_col].strip() if len(row) > vlan_id_col else ""
                if not _vna(vlan_id_raw) and not _valid_vlan(vlan_id_raw):
                    e(row_n, hn, f"vlan_id 无效：'{vlan_id_raw}'")

                # svi_ip / vrr_ip / vrr_mac（主 VRF）
                svi_nm_main = row[svi_nm_col].strip() if len(row) > svi_nm_col else ""
                for col, label in ((svi_ip_col, "svi_ip"), (vrr_ip_col, "vrr_ip")):
                    val = row[col].strip() if len(row) > col else ""
                    if not _vna(val):
                        combined = f"{val}/{svi_nm_main}" if not _vna(svi_nm_main) else val
                        if not _valid_ip_prefix(combined):
                            e(row_n, hn, f"{label} 无效：'{val}/{svi_nm_main}'")
                vrr_mac_main = row[vrr_mac_col].strip() if len(row) > vrr_mac_col else ""
                if not _vna(vrr_mac_main) and not _valid_mac(vrr_mac_main):
                    e(row_n, hn, f"vrr_mac(主) 无效：'{vrr_mac_main}'")

                # bgp_asn
                v1_bgp_col = fixed_indices.get("bgp_asn", _COL_BGP_ASN)
                bgp_asn = row[v1_bgp_col].strip() if len(row) > v1_bgp_col else ""
                if not _vna(bgp_asn) and not _valid_asn(bgp_asn):
                    e(row_n, hn, f"bgp_asn 无效：'{bgp_asn}'")

                # bond_type
                v1_btype_col = fixed_indices.get("bond_type", _COL_BOND_TYPE)
                bond_type = row[v1_btype_col].strip().lower() if len(row) > v1_btype_col else ""
                if not _vna(bond_type) and bond_type not in _VALID_BOND_TYPES:
                    w(row_n, hn, f"bond_type 未知：'{bond_type}'（允许：{', '.join(sorted(_VALID_BOND_TYPES))}）")

                # bond_mac
                v1_bmac_col = fixed_indices.get("bond_mac", _COL_BOND_MAC)
                bond_mac = row[v1_bmac_col].strip() if len(row) > v1_bmac_col else ""
                if not _vna(bond_mac) and not _valid_mac(bond_mac):
                    e(row_n, hn, f"bond_mac 无效：'{bond_mac}'")

                if vrl_col is not None:
                    vrl_value = row[vrl_col].strip().casefold() if len(row) > vrl_col else ""
                    if vrl_value not in {
                        "", "na", "n/a", "false", "0", "no", "n",
                        "true", "1", "yes", "y",
                    }:
                        e(row_n, hn, "vrl 只允许 true/false/na/空")

                # EVPN groups（动态组数）
                for gi, base in enumerate(evpn_starts):
                    if base >= len(row):
                        break
                    evpn_vrf = row[base].strip() if len(row) > base else ""
                    if _vna(evpn_vrf):
                        continue
                    l3vni  = row[base+1].strip() if len(row) > base+1 else ""
                    l3vlan = row[base+2].strip() if len(row) > base+2 else ""
                    l2vni_offset = 4
                    l2vlan_offset = 5
                    svi_offset = 6
                    netmask_offset = 7
                    vrr_offset = 8
                    vrr_mac_offset = 9
                    l2vni  = row[base+l2vni_offset].strip() if len(row) > base+l2vni_offset else ""
                    l2vlan = row[base+l2vlan_offset].strip() if len(row) > base+l2vlan_offset else ""
                    if not _vna(l3vni)  and not _valid_vni(l3vni):
                        e(row_n, hn, f"EVPN[{gi}].l3vni 无效：'{l3vni}'")
                    if not _vna(l3vlan) and not _valid_vlan(l3vlan):
                        e(row_n, hn, f"EVPN[{gi}].l3vlan 无效：'{l3vlan}'")
                    if not _vna(l2vni)  and not _valid_vni(l2vni):
                        e(row_n, hn, f"EVPN[{gi}].l2vni 无效：'{l2vni}'")
                    if not _vna(l2vlan) and not _valid_vlan(l2vlan):
                        e(row_n, hn, f"EVPN[{gi}].l2vlan 无效：'{l2vlan}'")
                    evpn_nm  = row[base+netmask_offset].strip() if len(row) > base+netmask_offset else ""
                    evpn_svi = row[base+svi_offset].strip() if len(row) > base+svi_offset else ""
                    evpn_vrr = row[base+vrr_offset].strip() if len(row) > base+vrr_offset else ""
                    evpn_vrm = row[base+vrr_mac_offset].strip() if len(row) > base+vrr_mac_offset else ""
                    for val, label in ((evpn_svi, f"EVPN[{gi}].svi_ip"),
                                       (evpn_vrr, f"EVPN[{gi}].vrr_ip")):
                        if not _vna(val):
                            combined = f"{val}/{evpn_nm}" if not _vna(evpn_nm) else val
                            if not _valid_ip_prefix(combined):
                                e(row_n, hn, f"{label} 无效：'{val}/{evpn_nm}'")
                    if not _vna(evpn_vrm) and not _valid_mac(evpn_vrm):
                        e(row_n, hn, f"EVPN[{gi}].vrr_mac 无效：'{evpn_vrm}'")

    except Exception as ex:
        errors.append(f"  读取失败：{ex}")

    return errors, warnings


def _r22_csv_file_identity(metadata):
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_size,
        metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


@contextmanager
def _open_bound_subnet_csv(path):
    """Keep one nofollow CSV FD bound to the checked pathname and metadata."""
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("DHCP subnet CSV 必须是非软链接单硬链接普通文件")
    if before.st_size == 0:
        raise ValueError("DHCP subnet CSV 大小为 0")
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise ValueError("当前平台无法安全拒绝 DHCP subnet CSV symlink")
    descriptor = os.open(path, os.O_RDONLY | nofollow | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or _r22_csv_file_identity(opened) != _r22_csv_file_identity(before)
        ):
            raise ValueError("DHCP subnet CSV 来源身份在打开前变化")
        with os.fdopen(descriptor, "r", newline="", encoding="utf-8-sig") as stream:
            descriptor = -1
            yield stream
            after = os.fstat(stream.fileno())
            current = os.lstat(path)
            if (
                not stat.S_ISREG(current.st_mode)
                or current.st_nlink != 1
                or _r22_csv_file_identity(after) != _r22_csv_file_identity(before)
                or _r22_csv_file_identity(current) != _r22_csv_file_identity(before)
            ):
                raise ValueError("DHCP subnet CSV 来源身份在读取中变化")
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _r22_subnet_source_fingerprint(path):
    """Hash a validated single-link source without following path changes."""
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("DHCP subnet CSV 必须是非软链接单硬链接普通文件")
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise ValueError("当前平台无法安全拒绝 DHCP subnet CSV symlink")
    descriptor = os.open(path, os.O_RDONLY | nofollow | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        if _r22_csv_file_identity(opened) != _r22_csv_file_identity(before):
            raise ValueError("DHCP subnet CSV 来源身份在哈希前变化")
        digest = hashlib.sha256()
        for block in iter(lambda: os.read(descriptor, 1024 * 1024), b""):
            digest.update(block)
        after = os.fstat(descriptor)
        current = os.lstat(path)
        if (
            _r22_csv_file_identity(after) != _r22_csv_file_identity(before)
            or _r22_csv_file_identity(current) != _r22_csv_file_identity(before)
        ):
            raise ValueError("DHCP subnet CSV 来源身份在哈希中变化")
        return (*_r22_csv_file_identity(before), digest.hexdigest())
    finally:
        os.close(descriptor)


def _validate_subnet_csv(path, *, dhcp_enabled=None, ztp_enabled=None):
    """校验 CSV；显式模式由项目入口提供，旧调用仅作行语义检查。"""
    errors, warnings = [], []
    if (dhcp_enabled is None) != (ztp_enabled is None):
        return ["  DHCP/ZTP 状态必须同时提供"], warnings
    mode_bound = dhcp_enabled is not None
    if mode_bound and (type(dhcp_enabled) is not bool or type(ztp_enabled) is not bool):
        return ["  DHCP/ZTP 状态必须是精确布尔值"], warnings
    if mode_bound and not dhcp_enabled and ztp_enabled:
        return ["  DHCP disabled + ZTP enabled 是非法组合"], warnings
    seen_networks = {}
    profile_services = {}
    nvos_service = None
    required_cols = {"shared_network", "subnet", "netmask", "range_start",
                     "range_end", "routers", "ztp_service_ip",
                     "cumulus_profile", "nvos_ztp"}
    legacy_cols = {"bootfile_name", "cumulus_provision_url"}
    try:
        with _open_bound_subnet_csv(path) as bound_stream:
            dup_stream = os.fdopen(
                os.dup(bound_stream.fileno()),
                "r",
                newline="",
                encoding="utf-8-sig",
            )
            with snapshot_subnet_csv_text(dup_stream) as f:
                try:
                    line_starts = subnet_csv_record_start_lines(f)
                except RuntimeContractError as exc:
                    empty_record = re.fullmatch(
                        r"DHCP subnet CSV line (\d+) \(行\1\) contains an empty delimiter/quote record",
                        str(exc),
                    )
                    if empty_record:
                        errors.append(f"  行{empty_record.group(1)} 仅含分隔符或引号的空字段记录")
                    else:
                        errors.append(f"  {exc}")
                    return errors, warnings
                reader = csv.DictReader(f)
                fields = [str(item or "").strip() for item in (reader.fieldnames or [])]
                if len(fields) != len(set(fields)):
                    errors.append("  CSV 存在重复列名")
                    return errors, warnings
                found_legacy = sorted(
                    field for field in fields if field.casefold() in legacy_cols
                )
                if found_legacy:
                    errors.append(
                        f"  包含已废弃 URL 列：{found_legacy}；"
                        "请改用 ztp_service_ip,cumulus_profile,nvos_ztp"
                    )
                    return errors, warnings
                missing = required_cols - set(fields)
                if missing:
                    errors.append(f"  缺少列：{sorted(missing)}")
                    return errors, warnings
                reader.fieldnames = fields
                row_count = 0
                active_ztp_rows = 0
                validated_rows = []
                for index, row in enumerate(reader):
                    if not any(str(value or "").strip() for value in row.values()):
                        continue
                    row_n = line_starts[index]
                    row_count += 1
                    row_valid_for_placement = True
                    shared_network = row.get("shared_network", "").strip()
                    subnet  = row.get("subnet", "").strip()
                    netmask = row.get("netmask", "").strip()
                    rs      = row.get("range_start", "").strip()
                    re_     = row.get("range_end",   "").strip()
                    routers = row.get("routers",     "").strip()
                    if not shared_network:
                        errors.append(f"  行{row_n} shared_network 为空")
                    elif shared_network in seen_networks:
                        errors.append(
                            f"  行{row_n} shared_network='{shared_network}' 重复"
                            f"（首次行{seen_networks[shared_network]}）；每个三层 subnet "
                            "必须使用独立名称"
                        )
                    else:
                        seen_networks[shared_network] = row_n
                    if not _valid_ip(subnet):
                        errors.append(f"  行{row_n} subnet 无效：'{subnet}'")
                        row_valid_for_placement = False
                    if not _valid_mask(netmask):
                        errors.append(f"  行{row_n} netmask 无效：'{netmask}'")
                        row_valid_for_placement = False
                    for label, val in (("range_start", rs), ("range_end", re_)):
                        if not val or not _valid_ip(val):
                            if val:
                                errors.append(f"  行{row_n} {label} 无效：'{val}'")
                            row_valid_for_placement = False
                    if not routers or not _valid_ip(routers):
                        if routers:
                            errors.append(f"  行{row_n} routers 无效：'{routers}'")
                        row_valid_for_placement = False
                    profile = str(row.get("cumulus_profile") or "").strip().casefold()
                    nvos_ztp = str(row.get("nvos_ztp") or "").strip().casefold()
                    service_ip = str(row.get("ztp_service_ip") or "").strip()
                    if profile not in {"oob", "oobofoob", "none"}:
                        errors.append(
                            f"  行{row_n} cumulus_profile='{profile}' 无效；"
                            "只允许 oob/oobofoob/none"
                        )
                    if nvos_ztp not in {"yes", "no"}:
                        errors.append(
                            f"  行{row_n} nvos_ztp='{nvos_ztp}' 无效；只允许 yes/no"
                        )
                    endpoint_enabled = profile in {"oob", "oobofoob"} or nvos_ztp == "yes"
                    if endpoint_enabled:
                        active_ztp_rows += 1
                    if mode_bound and endpoint_enabled and not ztp_enabled:
                        errors.append(
                            f"  行{row_n} 启用了平台 ZTP，但全局 ZTP disabled"
                        )
                    service_address = None
                    if service_ip:
                        try:
                            endpoint = validate_service_endpoint(
                                service_ip,
                                field=f"行{row_n} ztp_service_ip",
                            )
                            service_address = endpoint.address
                            service_ip = endpoint.host
                        except ValueError:
                            errors.append(
                                f"  行{row_n} ztp_service_ip='{service_ip}' 不是可用单播地址"
                            )
                            row_valid_for_placement = False
                    if endpoint_enabled and not service_ip:
                        errors.append(
                            f"  行{row_n} 启用了平台 ZTP，但 ztp_service_ip 为空"
                        )
                    if profile == "none" and nvos_ztp == "no" and service_ip:
                        errors.append(
                            f"  行{row_n} 未启用任何平台 ZTP，ztp_service_ip 必须为空"
                        )
                    if service_ip and profile in {"oob", "oobofoob"}:
                        previous = profile_services.setdefault(profile, (service_ip, row_n))
                        if previous[0] != service_ip:
                            errors.append(
                                f"  行{row_n} profile={profile} 使用 {service_ip}，"
                                f"但行{previous[1]} 使用 {previous[0]}"
                            )
                    if service_ip and nvos_ztp == "yes":
                        if nvos_service is None:
                            nvos_service = (service_ip, row_n)
                        elif nvos_service[0] != service_ip:
                            errors.append(
                                f"  行{row_n} NVOS 使用 {service_ip}，但行"
                                f"{nvos_service[1]} 使用 {nvos_service[0]}"
                            )
                    try:
                        network = ipaddress.IPv4Network(f"{subnet}/{netmask}", strict=True)
                        start = ipaddress.IPv4Address(rs)
                        end = ipaddress.IPv4Address(re_)
                        router = ipaddress.IPv4Address(routers)
                        if start not in network or end not in network or start > end:
                            errors.append(f"  行{row_n} 动态 range 不属于 {network} 或起止颠倒")
                            row_valid_for_placement = False
                        if router not in network:
                            errors.append(f"  行{row_n} routers={router} 不属于 {network}")
                            row_valid_for_placement = False
                        elif start <= router <= end:
                            errors.append(f"  行{row_n} routers={router} 落入动态 range")
                            row_valid_for_placement = False
                        if service_address is not None and service_address in network:
                            if service_address in (network.network_address, network.broadcast_address):
                                errors.append(
                                    f"  行{row_n} ztp_service_ip={service_address} 不是可用主机地址"
                                )
                                row_valid_for_placement = False
                            elif start <= service_address <= end:
                                errors.append(
                                    f"  行{row_n} ztp_service_ip={service_address} 落入动态 range"
                                )
                                row_valid_for_placement = False
                    except ValueError:
                        # The field-specific checks above already provide the useful error.
                        row_valid_for_placement = False
                    if row_valid_for_placement:
                        validated_rows.append((row_n, row))
                if validated_rows:
                    try:
                        validate_dhcp_subnet_placements(validated_rows)
                    except ValueError as exc:
                        errors.append(f"  {exc}")
                if mode_bound and row_count == 0 and (dhcp_enabled or ztp_enabled):
                    errors.append("  DHCP enabled 的 CSV 没有 subnet 记录")
                if mode_bound and ztp_enabled and row_count > 0 and active_ztp_rows == 0:
                    errors.append("  全局 ZTP enabled 但没有启用 ZTP 的 endpoint 行")
    except Exception as ex:
        errors.append(f"  读取失败：{ex}")
    return errors, warnings


def _r22_project_modes(proj_dir):
    """Read both explicit service modes from this project's current global."""
    global_path = Path(proj_dir) / "01-global.yaml"
    try:
        with global_path.open(encoding="utf-8") as stream:
            document = safe_load_global_yaml(stream)
        normalize_issue_tracker_policy(document)
        mgmt = document["common"]["mgmt"]
        raw_dhcp = mgmt["dhcp-server"]["status"]
        raw_ztp = mgmt["ztp"]["status"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"R22 global DHCP/ZTP 状态不可读：{exc}") from exc
    values = []
    for label, raw in (("dhcp-server", raw_dhcp), ("ztp", raw_ztp)):
        status = str(raw or "").strip().casefold()
        if status not in {"enabled", "disabled"}:
            raise ValueError(
                f"common.mgmt.{label}.status 必须是 enabled 或 disabled"
            )
        values.append(status == "enabled")
    dhcp_enabled, ztp_enabled = values
    if not dhcp_enabled and ztp_enabled:
        raise ValueError("DHCP disabled + ZTP enabled 是非法组合")
    return dhcp_enabled, ztp_enabled


def _require_r22_subnet_input(proj_dir):
    """Mandatory, non-bypassable input gate before setup side effects."""
    dhcp_enabled, ztp_enabled = _r22_project_modes(proj_dir)
    subnet = Path(proj_dir) / "02-dhcp-subnet_config.csv"
    try:
        source_before = _r22_subnet_source_fingerprint(subnet)
    except (OSError, ValueError) as exc:
        raise ValueError(f"R22 DHCP subnet 来源无效：{exc}") from exc
    errors, _warnings = _validate_subnet_csv(
        subnet, dhcp_enabled=dhcp_enabled, ztp_enabled=ztp_enabled,
    )
    if errors:
        raise ValueError("R22 DHCP subnet 输入无效：" + "；".join(errors))
    try:
        source_after = _r22_subnet_source_fingerprint(subnet)
    except (OSError, ValueError) as exc:
        raise ValueError(f"R22 DHCP subnet 来源无效：{exc}") from exc
    if source_after != source_before:
        raise ValueError("R22 DHCP subnet 来源在校验期间变化")
    return dhcp_enabled, ztp_enabled, source_before


def _validate_global_common(path):
    """01-global.yaml 的 common 段：YAML 根结构、schema_version、ztp_url_prefix、http.port、http.address。

    返回 (errors, warnings, data, schema_version)；data 为 None 表示文件为空、读不了或根不是 mapping，
    各交换机族的段无从校验。I-023 只放宽各族的段，_validate_project 不论族集合如何都校验这一段一次
    （review S4，http dev 2026-11-08；详细工作指导 A.12：不借机删除现有检查）。
    """
    errors, warnings = [], []
    try:
        import yaml
    except ImportError:
        warnings.append("  PyYAML 未安装，跳过 YAML 语法检查（pip install pyyaml）")
        return errors, warnings, None, None
    try:
        with open(path, encoding="utf-8") as f:
            data = safe_load_global_yaml(f)
        if data is None:
            warnings.append("  文件为空或仅含注释，跳过内容校验")
            return errors, warnings, None, None
        if not isinstance(data, dict):
            errors.append("  YAML 根节点应为 mapping，实际为其他类型")
            return errors, warnings, None, None
        schema_version = 1
        try:
            schema_version = detect_global_schema_version(data)
        except ValueError as exc:
            errors.append(f"  {exc}")
        if "schema_version" not in data:
            warnings.append("  缺少 schema_version；按旧版 schema 1 兼容校验")
        try:
            prefix = str(
                data["common"]["mgmt"]["ztp"]["ztp_url_prefix"]
            ).strip().rstrip("/")
        except (KeyError, TypeError):
            errors.append("  缺少 common.mgmt.ztp.ztp_url_prefix")
        else:
            try:
                validate_ztp_url_prefix(prefix)
            except ValueError as exc:
                errors.append(f"  {exc}")
        try:
            mgmt = data["common"]["mgmt"]
            http_policy = mgmt.get("http", {})
            if not isinstance(http_policy, dict):
                raise ValueError("common.mgmt.http 必须是 mapping")
            http_port = http_policy.get("port", 80)
            validate_service_endpoint(
                "192.0.2.1", http_port, field="common.mgmt.http.port"
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            errors.append(f"  common.mgmt.http.port 无效：{exc}")
        else:
            if (str(http_policy.get("status", "")).strip().casefold() == "enabled"
                    and "address" not in http_policy):
                errors.append(
                    "  common.mgmt.http.address 必须显式指定独立的 HTTP 服务 IPv4"
                )
            if "address" in http_policy:
                try:
                    validate_service_endpoint(
                        http_policy["address"], field="common.mgmt.http.address"
                    )
                except ValueError as exc:
                    errors.append(f"  common.mgmt.http.address 无效：{exc}")
            if "fabricstudio_web_url" in http_policy:
                try:
                    normalize_fabricstudio_web_url(data)
                except ValueError as exc:
                    errors.append(f"  {exc}")
        common_mapping = data.get("common")
        mgmt_mapping = common_mapping.get("mgmt") if isinstance(common_mapping, dict) else None
        if isinstance(mgmt_mapping, dict):
            if "issue-tracker" in mgmt_mapping:
                try:
                    normalize_issue_tracker_policy(data)
                except ValueError as exc:
                    errors.append(f"  {exc}")
            if "minerva" in mgmt_mapping:
                try:
                    normalize_minerva_policy(data)
                except ValueError as exc:
                    errors.append(f"  {exc}")
            if "bcm" in mgmt_mapping:
                try:
                    normalize_bcm_policy(data)
                except ValueError as exc:
                    errors.append(f"  {exc}")
    except Exception as ex:
        hint = ""
        if "expected alphabetic or numeric character" in str(ex):
            hint = "（提示：锁定密码 '*' 必须加引号，Cumulus 写 \"'*'\"，NVOS 写 '*'，不能写成裸 *）"
        errors.append(f"  YAML 语法错误：{ex}{hint}")
        return errors, warnings, None, None
    return errors, warnings, data, schema_version


def _validate_global_yaml(path, section_key="eth"):
    """YAML 语法检查 + 必要 key 存在性校验：先是 common 段（_validate_global_common），再是所选族的段。

    section_key: "eth"（Cumulus）、"ib" 或 "nvl"（NVOS）。
    """
    errors, warnings, data, schema_version = _validate_global_common(path)
    if data is None:
        return errors, warnings
    root_data = data
    try:
        # Support merged format: switches list with eth/spx/ib/nvl sections
        if "switches" in data:
            section = next((s[section_key] for s in data["switches"]
                            if isinstance(s, dict) and section_key in s), None)
            if section is None:
                errors.append(f"  合并格式缺少 '{section_key}' 部分")
                return errors, warnings
            if isinstance(section, dict) and "yaml-file" in section:
                try:
                    normalize_switch_yaml_file_policy(root_data, family=section_key)
                except ValueError as exc:
                    errors.append(f"  {exc}")
            if section_key == "eth" and isinstance(root_data.get("switches"), list):
                has_spx = any(
                    isinstance(s, dict) and "spx" in s for s in root_data["switches"]
                )
                if has_spx:
                    try:
                        normalize_switch_yaml_file_policy(root_data, family="spx")
                    except ValueError as exc:
                        errors.append(f"  {exc}")
            if section_key == "ib" and isinstance(section, dict) and "upgrade" in section:
                try:
                    validate_optional_ib_upgrade(root_data)
                except ValueError as exc:
                    errors.append(f"  {exc}")
            common = data.get("common", {}).get("switch", {})
            if common:
                import copy
                def _deep_merge(base, ov):
                    r = dict(base)
                    for k, v in ov.items():
                        r[k] = _deep_merge(r[k], v) if k in r and isinstance(r[k], dict) and isinstance(v, dict) else v
                    return r
                data = _deep_merge(common, section)
            else:
                data = section
        if section_key == "eth":
            # Cumulus(eth) 全局配置必须包含 bridge 和 system
            for key in ("bridge", "system"):
                if key not in data:
                    errors.append(f"  缺少顶层 key：'{key}'")
            if schema_version == 2:
                try:
                    normalize_v2_mlag_policy(data)
                    normalize_v2_vrr_policy(data)
                except ValueError as exc:
                    errors.append(f"  {exc}")
            try:
                validate_cumulus_dns_domain(data)
            except ValueError as exc:
                errors.append(f"  {exc}")
            sys_node = data.get("system", {})
            if isinstance(sys_node, dict):
                for key in ("aaa", "ntp", "dns"):
                    if key not in sys_node:
                        warnings.append(f"  system.{key} 缺失")
        else:
            # NVOS（ib / nvl）全局配置至少需要 system
            if "system" not in data:
                errors.append("  缺少顶层 key：'system'")
            sys_node = data.get("system", {})
            if isinstance(sys_node, dict) and "aaa" not in sys_node:
                warnings.append("  system.aaa 缺失")
    except Exception as ex:
        errors.append(f"  YAML 语法错误：{ex}")
    return errors, warnings


def _validate_pubkey(path):
    """校验 SSH 公钥文件：格式前缀、严格 base64 解码，并尝试 ssh-keygen -l -f 验证。"""
    errors, warnings = [], []
    _PUB_PREFIXES = ("ssh-rsa", "ssh-ed25519", "ssh-dss",
                     "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                     "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
                     "sk-ecdsa-sha2-nistp256@openssh.com")
    try:
        with open(path, encoding="utf-8") as f:
            first = f.readline().strip()
        if not first:
            errors.append("  文件为空")
            return errors, warnings
        parts = first.split()
        if not any(first.startswith(p) for p in _PUB_PREFIXES):
            errors.append(f"  不是有效的 SSH 公钥格式（首行：{first[:60]}）")
            return errors, warnings
        if len(parts) < 2:
            errors.append("  SSH 公钥缺少 base64 部分")
            return errors, warnings
        # 严格 base64 解码（validate=True 拒绝非法字符）
        try:
            decoded = base64.b64decode(parts[1], validate=True)
            if len(decoded) < 20:
                errors.append("  SSH 公钥 base64 数据过短（可能被截断）")
        except Exception:
            errors.append("  SSH 公钥 base64 部分无效（含非法字符或无法解码）")
            return errors, warnings
        # 用 ssh-keygen -l -f 做完整格式验证（有则用，无则跳过）
        try:
            r = subprocess.run(
                ["ssh-keygen", "-l", "-f", path],
                capture_output=True, text=True, timeout=5,
            )
            if r.returncode != 0:
                errors.append(f"  ssh-keygen 校验失败：{r.stderr.strip()[:120]}")
        except FileNotFoundError:
            warnings.append("  ssh-keygen 未找到，跳过完整公钥验证")
        except subprocess.TimeoutExpired:
            warnings.append("  ssh-keygen 超时，跳过完整公钥验证")
    except Exception as ex:
        errors.append(f"  读取失败：{ex}")
    return errors, warnings


_P2P_AUXILIARY_SHEETS = frozenset({"tan fabric", "oob fabric", "oob plan", "basicdata"})
_P2P_EMPTY_DEVICE_TOKENS = frozenset({
    "", "-", "na", "n/a", "#n/a", "none", "null", "empty", "unconnected", "outbound",
})
_P2P_NAME_HEADER_KEYS = frozenset({"name", "hostname", "devicename", "switchname"})
_P2P_ALIAS_HEADER_KEYS = frozenset({"aliasname"})
_P2P_EXTENDED_NAME_KEYS = _P2P_NAME_HEADER_KEYS | _P2P_ALIAS_HEADER_KEYS
_P2P_HEADER_PARENS_RE = re.compile(r"\([^)]*\)|\[[^\]]*\]")
_P2P_SIDE_PREFIX_RE = re.compile(
    r"^(?:source|src|destination|dest|dst)(?=(?:name|hostname|aliasname|devicename|switchname)$)"
)
_P2P_SUBROW_END_DEVICE_RE = re.compile(
    r"^(?:device|switch|host|node|peer)[12]?\s*\(\s*[az](?:[\s_-]*end)?\s*\)$",
    re.IGNORECASE,
)
_P2P_ROLE_TO_NETWORK = {
    "eth-sw": "eth",
    "ib-sw": "ib",
    "ufm": "ib",
    "nvl-sw": "nvl",
}


def _p2p_cell_text(value):
    if value is None:
        return ""
    if isinstance(value, float) and value == int(value):
        return str(int(value)).strip()
    return str(value).strip()


def _p2p_norm_header_key(value):
    return re.sub(r"[\s_-]+", "", _p2p_cell_text(value)).casefold()


def _p2p_is_port_header(value):
    text = _p2p_cell_text(value).casefold()
    return bool(text) and any(tok in text for tok in ("port", "hca", "nic", "iface", "interface"))


def _p2p_canonical_name_key(value):
    cleaned = _p2p_cell_text(value)
    if not cleaned or _p2p_is_port_header(cleaned):
        return ""
    no_parens = _P2P_HEADER_PARENS_RE.sub(" ", cleaned)
    compact = re.sub(r"[\s_-]+", "", no_parens).casefold()
    compact = re.sub(r"(name)[12]$", r"\1", compact)
    compact = _P2P_SIDE_PREFIX_RE.sub("", compact)
    return compact if compact in _P2P_EXTENDED_NAME_KEYS else ""


def _p2p_prefer_side_names(cols, row):
    primary = [
        c for c in cols
        if c < len(row) and _p2p_canonical_name_key(row[c]) in _P2P_NAME_HEADER_KEYS
    ]
    return tuple(primary if primary else cols)


def _p2p_is_subrow_device_header(value):
    cleaned = _p2p_cell_text(value)
    if not cleaned or _p2p_is_port_header(cleaned):
        return False
    return bool(_p2p_canonical_name_key(cleaned) or _P2P_SUBROW_END_DEVICE_RE.fullmatch(cleaned))


def _advance_p2p_dual_header_subrow(preview_rows, detected):
    data_start, header_row, (src_names, src_port), (dst_names, dst_port) = detected
    if data_start < len(preview_rows):
        sub_row = preview_rows[data_start]
        if (
            src_port < len(sub_row)
            and dst_port < len(sub_row)
            and _p2p_is_port_header(sub_row[src_port])
            and _p2p_is_port_header(sub_row[dst_port])
        ):
            sub_ok = True
            for side_cols in (src_names, dst_names):
                vals = [_p2p_cell_text(sub_row[c]) for c in side_cols if c < len(sub_row) and _p2p_cell_text(sub_row[c])]
                if not vals or not all(_p2p_is_subrow_device_header(v) for v in vals):
                    sub_ok = False
                    break
            if sub_ok:
                return data_start + 1, header_row, (src_names, src_port), (dst_names, dst_port)
    return detected


def _detect_p2p_sheet_endpoint_sides(preview_rows):
    """Detect (data_start_index, header_row, (src_name_cols, src_port), (dst_name_cols, dst_port))."""
    for idx, row in enumerate(preview_rows):
        sides = []
        for col_idx, cell in enumerate(row):
            if not _p2p_is_port_header(cell):
                continue
            names = []
            cand = col_idx - 1
            while cand >= 0 and _p2p_canonical_name_key(row[cand]):
                names.insert(0, cand)
                cand -= 1
            if names:
                sides.append((_p2p_prefer_side_names(names, row), col_idx))
        if len(sides) >= 2:
            return _advance_p2p_dual_header_subrow(
                preview_rows, (idx + 1, row, sides[0], sides[1])
            )

    for idx in range(len(preview_rows) - 1):
        r1 = [_p2p_cell_text(c).casefold() for c in preview_rows[idx]]
        r2 = preview_rows[idx + 1]
        src_start = next((i for i, v in enumerate(r1) if any(k in v for k in ("source", "src"))), None)
        dst_start = next((i for i, v in enumerate(r1) if any(k in v for k in ("dest", "dst"))), None)
        if src_start is not None and dst_start is not None and src_start < dst_start:
            width = max(len(r1), len(r2))
            src_port = next(
                (i for i in range(src_start, min(dst_start, len(r2))) if _p2p_is_port_header(r2[i])),
                None,
            )
            dst_port = next(
                (i for i in range(dst_start, min(width, len(r2))) if _p2p_is_port_header(r2[i])),
                None,
            )
            if src_port is not None and dst_port is not None:
                src_names = [
                    i for i in range(src_start, src_port)
                    if (bool(_p2p_canonical_name_key(r2[i])) or "name" in _p2p_cell_text(r2[i]).casefold())
                    and not _p2p_is_port_header(r2[i])
                ]
                dst_names = [
                    i for i in range(dst_start, dst_port)
                    if (bool(_p2p_canonical_name_key(r2[i])) or "name" in _p2p_cell_text(r2[i]).casefold())
                    and not _p2p_is_port_header(r2[i])
                ]
                if src_names and dst_names:
                    return _advance_p2p_dual_header_subrow(
                        preview_rows,
                        (
                            idx + 2,
                            r2,
                            (_p2p_prefer_side_names(src_names, r2), src_port),
                            (_p2p_prefer_side_names(dst_names, r2), dst_port),
                        ),
                    )
    return None


def _load_project_location_prefix_stripper(project_path):
    """Load optional `location_prefix_regex` from `<project>/03-air-topology-policy.json` (read-only)."""
    pol_path = Path(project_path) / "03-air-topology-policy.json"
    try:
        st = pol_path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 1024 * 1024:
            return None
        doc = json.loads(pol_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    raw_pat = None
    ms = doc.get("mini_sampling")
    if isinstance(ms, dict) and isinstance(ms.get("location_prefix_regex"), str):
        raw_pat = ms["location_prefix_regex"].strip()
    elif isinstance(doc.get("location_prefix_regex"), str):
        raw_pat = doc["location_prefix_regex"].strip()
    if not raw_pat:
        return None
    try:
        compiled = re.compile(raw_pat, re.IGNORECASE)
    except re.error:
        return None

    def _strip(name):
        val = str(name or "").strip()
        if not val:
            return val
        has_air = val.casefold().startswith("air-")
        core = val[4:] if has_air else val
        if "logical" in compiled.groupindex:
            m = compiled.fullmatch(core)
            if m is not None and m.group("logical"):
                core = m.group("logical")
        else:
            subbed = compiled.sub("", core, count=1)
            if subbed:
                core = subbed
        return f"AIR-{core}" if has_air else core

    return _strip


def _choose_p2p_side_name_col(name_cols, header_row, sample_rows, known_tokens, *, strip_fn=None):
    if len(name_cols) == 1 or not known_tokens:
        return name_cols[-1]
    best_col = name_cols[-1]
    best_score = -1
    for col in name_cols:
        score = 0
        for row in sample_rows:
            if col >= len(row):
                continue
            raw = _p2p_cell_text(row[col])
            if not raw or raw.casefold() in _P2P_EMPTY_DEVICE_TOKENS:
                continue
            candidates = [raw]
            if strip_fn is not None:
                stripped = strip_fn(raw)
                if stripped and stripped != raw:
                    candidates.append(stripped)
            if any(
                device_identity.short_key(cand) in known_tokens
                or device_identity.normalize_alias_token(cand) in known_tokens
                for cand in candidates
            ):
                score += 1
        if score > best_score or (score == best_score and col == name_cols[-1]):
            best_score = score
            best_col = col
    return best_col


def _compress_host_list(names):
    try:
        import tools.hostname_ranges as _setup_ranges
        return _setup_ranges.compress(names)
    except Exception:
        return sorted(names)


def _cross_check_p2p_workbook_against_csv(wb, proj_dir):
    """按网络域 short_key + 04-device-aliases.csv 交叉核对 P2P XLSX 与 02-devices_config.csv。"""
    warnings = []
    if not proj_dir:
        return warnings
    project_path = Path(proj_dir)
    csv_path = project_path / "02-devices_config.csv"
    try:
        if not csv_path.is_file() or csv_path.stat().st_size == 0:
            return warnings
    except OSError:
        return warnings

    csv_candidates = []
    csv_switches_by_net = {"eth": {}, "ib": {}, "nvl": {}}
    switch_types_to_net = {
        "eth": "eth", "eth_spx": "eth", "spx": "eth", "spx_leaf": "eth", "spx_spine": "eth",
        "ib": "ib",
        "nvl": "nvl",
    }
    try:
        with open(csv_path, newline="", encoding="utf-8-sig") as stream:
            reader = csv.reader(stream)
            header = [str(c or "").strip().casefold() for c in next(reader, [])]
            if not header:
                return warnings
            hn_col = header.index("hostname") if "hostname" in header else _COL_HOSTNAME
            type_col = header.index("type") if "type" in header else None
            for row in reader:
                if not row or all(_vna(c) for c in row):
                    continue
                hn = row[hn_col].strip() if len(row) > hn_col else ""
                if not hn:
                    continue
                row_type = (
                    row[type_col].strip().casefold()
                    if type_col is not None and len(row) > type_col else "eth"
                )
                if row_type not in _SUPPORTED_TYPES:
                    continue
                net = device_identity.device_network_from_type(row_type)
                skey = device_identity.short_key(hn)
                if not skey:
                    continue
                csv_candidates.append((net, hn))
                sw_net = switch_types_to_net.get(row_type)
                if sw_net is not None:
                    csv_switches_by_net[sw_net].setdefault(skey, hn)
    except Exception:
        return warnings

    if not csv_candidates:
        return warnings

    alias_file = project_path / device_identity.DEVICE_ALIASES_FILENAME
    try:
        aliases = device_identity.read_device_aliases(alias_file, allow_missing=True)
    except (OSError, ValueError) as exc:
        warnings.append(f"  {device_identity.DEVICE_ALIASES_FILENAME} 读取失败：{exc}")
        aliases = None
    else:
        for diag in aliases.diagnostics:
            warnings.append(
                f"  {device_identity.DEVICE_ALIASES_FILENAME} 第 {diag.lineno} 行忽略：{diag.message}"
            )

    inv_sections = ()
    try:
        import ztp.tools.topology_rules as _topology_rules
        proj_inv = project_path / "p2p-rules" / "01-inventory.log"
        tmpl_inv = Path(TEMPLATE_DIR) / "p2p-rules" / "01-inventory.log"
        inv_source = proj_inv if proj_inv.is_file() else (tmpl_inv if tmpl_inv.is_file() else None)
        if inv_source is not None:
            inv_sections = _topology_rules.load_inventory_sections(inv_source)
    except Exception:
        inv_sections = ()

    strip_loc_fn = _load_project_location_prefix_stripper(project_path)
    role_cache = {}

    def _classify_role(dev_name):
        cached = role_cache.get(dev_name)
        if cached is not None:
            return cached
        if not inv_sections:
            role_cache[dev_name] = "unknown"
            return "unknown"
        name_variants = [dev_name]
        if strip_loc_fn is not None:
            stripped_dev = strip_loc_fn(dev_name)
            if stripped_dev and stripped_dev != dev_name:
                name_variants.append(stripped_dev)
        for cand_name in name_variants:
            role = _topology_rules.resolve_inventory_device_type(cand_name, inv_sections)
            if role != "unknown":
                role_cache[dev_name] = role
                return role
        if aliases is None:
            role_cache[dev_name] = "unknown"
            return "unknown"
        for cand_name in name_variants:
            for tok in (device_identity.normalize_alias_token(cand_name), device_identity.short_key(cand_name)):
                if not tok:
                    continue
                canon = aliases.alias_to_canonical.get(tok)
                if canon:
                    cand_role = _topology_rules.resolve_inventory_device_type(canon, inv_sections)
                    if cand_role != "unknown":
                        role_cache[dev_name] = cand_role
                        return cand_role
                for mapped in aliases.canonical_to_aliases.get(tok, ()):
                    cand_role = _topology_rules.resolve_inventory_device_type(mapped, inv_sections)
                    if cand_role != "unknown":
                        role_cache[dev_name] = cand_role
                        return cand_role
        role_cache[dev_name] = "unknown"
        return "unknown"

    csv_unclassified_nets = set()
    for net, sw_map in csv_switches_by_net.items():
        if any(_classify_role(raw_hn) == "unknown" for raw_hn in sw_map.values()):
            csv_unclassified_nets.add(net)

    csv_by_net_skey = {}
    csv_by_net_alias_tok = {}
    for c_idx, (c_net_raw, c_host) in enumerate(csv_candidates):
        c_net, c_skey = device_identity.scoped_short_key(c_net_raw, c_host)
        csv_by_net_skey.setdefault((c_net, c_skey), []).append((c_net, c_host))
        c_norm = device_identity.normalize_alias_token(c_host)
        csv_by_net_skey_dummy = c_norm
        csv_by_net_alias_tok.setdefault((c_net, c_skey), []).append((c_idx, c_net, c_host))
        if c_norm and c_norm != c_skey:
            csv_by_net_alias_tok.setdefault((c_net, c_norm), []).append((c_idx, c_net, c_host))
        _ = csv_by_net_skey_dummy

    def _resolve_single_name_in_net(cand_name, target_net):
        skey = device_identity.short_key(cand_name)
        if skey:
            direct_hits = csv_by_net_skey.get((target_net, skey), ())
            if len(direct_hits) > 1:
                formatted = ", ".join(f"{n}:{h}" for n, h in direct_hits)
                raise device_identity.AmbiguousNameError(
                    f"{cand_name!r} matches {len(direct_hits)} candidates: {formatted}"
                )
            if len(direct_hits) == 1:
                return direct_hits[0]
        if aliases is None:
            return None
        norm_name = device_identity.normalize_alias_token(cand_name)
        matched_canonicals = set()
        for tok in (norm_name, skey):
            if not tok:
                continue
            owner = aliases.alias_to_canonical.get(tok)
            if owner is not None:
                matched_canonicals.add(owner)
            if tok in aliases.canonical_to_aliases:
                matched_canonicals.add(tok)
        if not matched_canonicals:
            return None
        equiv_group = set()
        for canon in matched_canonicals:
            equiv_group.add(canon)
            equiv_group.update(aliases.canonical_to_aliases.get(canon, ()))
        hits_by_idx = {}
        for eq_tok in equiv_group:
            for c_idx, c_net, c_host in csv_by_net_alias_tok.get((target_net, eq_tok), ()):
                hits_by_idx[c_idx] = (c_net, c_host)
        if not hits_by_idx:
            return None
        if len(hits_by_idx) > 1:
            ordered = [hits_by_idx[i] for i in sorted(hits_by_idx)]
            formatted = ", ".join(f"{n}:{h}" for n, h in ordered)
            raise device_identity.AmbiguousNameError(
                f"{cand_name!r} matches {len(ordered)} candidates via aliases: {formatted}"
            )
        return next(iter(hits_by_idx.values()))

    def _resolve_in_net(dev_name, target_net):
        hit = _resolve_single_name_in_net(dev_name, target_net)
        if hit is not None or strip_loc_fn is None:
            return hit
        stripped_dev = strip_loc_fn(dev_name)
        if stripped_dev and stripped_dev != dev_name:
            return _resolve_single_name_in_net(stripped_dev, target_net)
        return None

    known_tokens = {device_identity.short_key(hn) for _net, hn in csv_candidates}
    known_tokens.update(device_identity.normalize_alias_token(hn) for _net, hn in csv_candidates)
    if aliases is not None:
        known_tokens.update(aliases.alias_to_canonical.keys())
        known_tokens.update(aliases.canonical_to_aliases.keys())
    known_tokens.discard("")

    active_csv_nets = [net for net, sw_map in csv_switches_by_net.items() if sw_map]
    parsed_nets = set()
    matched_csv_skeys = set()
    p2p_missing_by_net = {}

    for sheet_name in wb.sheetnames:
        if sheet_name.strip().casefold() in _P2P_AUXILIARY_SHEETS:
            continue
        ws = wb[sheet_name]
        all_rows = list(ws.iter_rows(values_only=True))
        if not all_rows:
            continue
        detected = _detect_p2p_sheet_endpoint_sides(all_rows[:25])
        if detected is None:
            continue
        data_start, header_row, (src_names, src_port), (dst_names, dst_port) = detected
        data_rows = all_rows[data_start:]
        src_col = _choose_p2p_side_name_col(src_names, header_row, data_rows[:200], known_tokens, strip_fn=strip_loc_fn)
        dst_col = _choose_p2p_side_name_col(dst_names, header_row, data_rows[:200], known_tokens, strip_fn=strip_loc_fn)

        s_upper = sheet_name.strip().upper()
        if s_upper.startswith(("TAN", "OOB")):
            sheet_net = "eth"
        elif "NVL" in s_upper:
            sheet_net = "nvl"
        elif any(tok in s_upper for tok in ("IB", "CL", "CS")):
            sheet_net = "ib"
        else:
            sheet_net = active_csv_nets[0] if len(active_csv_nets) == 1 else None

        for row in data_rows:
            if not row or all(cell is None for cell in row):
                continue
            if len(row) > 1 and _p2p_cell_text(row[1]).casefold() == "#n/a":
                continue
            for dev_col, port_col in ((src_col, src_port), (dst_col, dst_port)):
                dev = _p2p_cell_text(row[dev_col]) if dev_col < len(row) else ""
                port = _p2p_cell_text(row[port_col]) if port_col < len(row) else ""
                if dev.casefold() in _P2P_EMPTY_DEVICE_TOKENS or port.casefold() in _P2P_EMPTY_DEVICE_TOKENS:
                    continue
                if not device_identity.short_key(dev):
                    continue
                role = _classify_role(dev)
                role_key = role.casefold()
                if role_key in _P2P_ROLE_TO_NETWORK:
                    ep_net = _P2P_ROLE_TO_NETWORK[role_key]
                elif role != "unknown":
                    continue
                elif sheet_net is not None:
                    try:
                        probe = _resolve_in_net(dev, sheet_net)
                    except device_identity.AmbiguousNameError:
                        ep_net = sheet_net
                    else:
                        if probe is not None or sheet_net in csv_unclassified_nets:
                            ep_net = sheet_net
                        else:
                            continue
                else:
                    continue

                if _SWITCH_SCOPE is not None and ep_net not in _SWITCH_SCOPE:
                    continue
                parsed_nets.add(ep_net)
                try:
                    matched = _resolve_in_net(dev, ep_net)
                except device_identity.AmbiguousNameError as exc:
                    warnings.append(
                        f"  P2P 设备 {dev!r} ({ep_net}) 与 02-devices_config.csv 匹配存在歧义：{exc}"
                    )
                    continue
                if matched is not None:
                    matched_csv_skeys.add((ep_net, device_identity.short_key(matched[1])))
                else:
                    p2p_missing_by_net.setdefault(ep_net, set()).add(dev)

    for net in ("eth", "ib", "nvl"):
        missing_p2p = p2p_missing_by_net.get(net)
        if missing_p2p:
            shown = ", ".join(_compress_host_list(missing_p2p))
            warnings.append(
                f"  P2P 拓扑({net})设备未在 02-devices_config.csv 登记：{shown}"
            )
        if net in parsed_nets and csv_switches_by_net.get(net):
            unseen_csv = [
                raw_hn for skey, raw_hn in csv_switches_by_net[net].items()
                if (net, skey) not in matched_csv_skeys
            ]
            if unseen_csv:
                shown = ", ".join(_compress_host_list(unseen_csv))
                warnings.append(
                    f"  02-devices_config.csv({net})设备未出现在 P2P 拓扑：{shown}"
                )
    return warnings


def _scan_p2p_unknown_devices(wb, proj_dir, *, max_samples=15):
    """REQ12: 预扫 p2p.xlsx 设备名与 p2p-rules/01-inventory.log，提取落入 unknown 分类的设备样本（纯只读）。"""
    empty_result = {
        "count": 0,
        "samples": [],
        "compressed": [],
        "by_sheet": {},
        "inventory_rules": None,
    }
    if not proj_dir or not wb.sheetnames:
        return empty_result, []

    project_path = Path(proj_dir)
    warnings = []
    inv_sections = ()
    inv_used = None
    try:
        import ztp.tools.topology_rules as _topology_rules
        proj_inv = project_path / "p2p-rules" / "01-inventory.log"
        tmpl_inv = Path(TEMPLATE_DIR) / "p2p-rules" / "01-inventory.log"
        inv_source = proj_inv if proj_inv.is_file() else (tmpl_inv if tmpl_inv.is_file() else None)
        if inv_source is not None:
            inv_used = os.fspath(inv_source)
            inv_sections = _topology_rules.load_inventory_sections(inv_source)
    except Exception as exc:
        warnings.append(f"  p2p-rules/01-inventory.log 读取失败：{exc}")
        return empty_result, warnings

    aliases = None
    alias_file = project_path / device_identity.DEVICE_ALIASES_FILENAME
    try:
        aliases = device_identity.read_device_aliases(alias_file, allow_missing=True)
    except Exception:
        aliases = None

    known_tokens = set()
    csv_path = project_path / "02-devices_config.csv"
    try:
        if csv_path.is_file():
            with open(csv_path, newline="", encoding="utf-8-sig") as stream:
                reader = csv.reader(stream)
                hdr = [str(c or "").strip().casefold() for c in next(reader, [])]
                hn_col = hdr.index("hostname") if "hostname" in hdr else _COL_HOSTNAME
                for r in reader:
                    if r and len(r) > hn_col and r[hn_col].strip():
                        known_tokens.add(device_identity.short_key(r[hn_col]))
                        known_tokens.add(device_identity.normalize_alias_token(r[hn_col]))
    except Exception:
        pass
    if aliases is not None:
        known_tokens.update(aliases.alias_to_canonical.keys())
        known_tokens.update(aliases.canonical_to_aliases.keys())
    known_tokens.discard("")

    strip_loc_fn = _load_project_location_prefix_stripper(project_path)
    role_cache = {}

    def _classify_role(dev_name):
        cached = role_cache.get(dev_name)
        if cached is not None:
            return cached
        if not inv_sections:
            role_cache[dev_name] = "unknown"
            return "unknown"
        name_variants = [dev_name]
        if strip_loc_fn is not None:
            stripped_dev = strip_loc_fn(dev_name)
            if stripped_dev and stripped_dev != dev_name:
                name_variants.append(stripped_dev)
        for cand_name in name_variants:
            role = _topology_rules.resolve_inventory_device_type(cand_name, inv_sections)
            if role != "unknown":
                role_cache[dev_name] = role
                return role
        if aliases is None:
            role_cache[dev_name] = "unknown"
            return "unknown"
        for cand_name in name_variants:
            for tok in (device_identity.normalize_alias_token(cand_name), device_identity.short_key(cand_name)):
                if not tok:
                    continue
                canon = aliases.alias_to_canonical.get(tok)
                if canon:
                    cand_role = _topology_rules.resolve_inventory_device_type(canon, inv_sections)
                    if cand_role != "unknown":
                        role_cache[dev_name] = cand_role
                        return cand_role
                for mapped in aliases.canonical_to_aliases.get(tok, ()):
                    cand_role = _topology_rules.resolve_inventory_device_type(mapped, inv_sections)
                    if cand_role != "unknown":
                        role_cache[dev_name] = cand_role
                        return cand_role
        role_cache[dev_name] = "unknown"
        return "unknown"

    unknown_ordered = []
    unknown_seen = set()
    by_sheet = {}

    for sheet_name in wb.sheetnames:
        folded_sheet = sheet_name.strip().casefold()
        if folded_sheet in _P2P_AUXILIARY_SHEETS:
            continue
        ws = wb[sheet_name]
        all_rows = list(ws.iter_rows(values_only=True))
        if not all_rows:
            continue
        detected = _detect_p2p_sheet_endpoint_sides(all_rows[:25])
        if detected is None:
            continue
        data_start, header_row, (src_names, src_port), (dst_names, dst_port) = detected
        data_rows = all_rows[data_start:]
        src_col = _choose_p2p_side_name_col(src_names, header_row, data_rows[:200], known_tokens, strip_fn=strip_loc_fn)
        dst_col = _choose_p2p_side_name_col(dst_names, header_row, data_rows[:200], known_tokens, strip_fn=strip_loc_fn)

        sheet_unknown = []
        sheet_seen = set()
        for row in data_rows:
            if not row or all(cell is None for cell in row):
                continue
            if len(row) > 1 and _p2p_cell_text(row[1]).casefold() == "#n/a":
                continue
            for dev_col, port_col in ((src_col, src_port), (dst_col, dst_port)):
                dev = _p2p_cell_text(row[dev_col]) if dev_col < len(row) else ""
                port = _p2p_cell_text(row[port_col]) if port_col < len(row) else ""
                if not dev or "*" in dev:
                    continue
                if dev.casefold() in _P2P_EMPTY_DEVICE_TOKENS or port.casefold() in _P2P_EMPTY_DEVICE_TOKENS:
                    continue
                if not device_identity.short_key(dev):
                    continue
                if _classify_role(dev) == "unknown":
                    key = dev.casefold()
                    if key not in sheet_seen:
                        sheet_seen.add(key)
                        sheet_unknown.append(dev)
                    if key not in unknown_seen:
                        unknown_seen.add(key)
                        unknown_ordered.append(dev)
        if sheet_unknown:
            by_sheet[sheet_name] = sheet_unknown[:max_samples]

    samples = unknown_ordered[:max_samples]
    compressed = _compress_host_list(unknown_ordered) if unknown_ordered else []
    if unknown_ordered:
        more = f" 等共 {len(unknown_ordered)} 台" if len(unknown_ordered) > len(samples) else f"（共 {len(unknown_ordered)} 台）"
        warnings.append(
            f"  [UNKNOWN-ROLE] P2P 拓扑中有设备在 01-inventory.log 落入 unknown 分类"
            f"样本：{', '.join(samples)}{more}；请核对设备命名或在 p2p-rules/01-inventory.log 补充规则"
        )
    return {
        "count": len(unknown_ordered),
        "samples": samples,
        "compressed": compressed,
        "by_sheet": by_sheet,
        "inventory_rules": inv_used,
    }, warnings


def _validate_global_aaa_and_project_refs(global_data, proj_dir, families):
    """REQ12: 检查 01-global.yaml 锁定密码引号/哈希格式及 yaml-file/issue-tracker/bcm 引用文件状态。"""
    errors, warnings = [], []
    if not isinstance(global_data, dict):
        return errors, warnings

    project_path = Path(proj_dir)
    switches = global_data.get("switches", [])
    sections_by_fam = {}
    if isinstance(switches, list):
        for entry in switches:
            if isinstance(entry, dict) and len(entry) == 1:
                fam, cfg = next(iter(entry.items()))
                if isinstance(cfg, dict):
                    sections_by_fam[fam] = cfg

    # 1) Cumulus (eth / spx) 锁定密码引号与哈希检查
    for fam in ("eth", "spx"):
        if fam == "eth" and "eth" not in families and "eth" not in sections_by_fam:
            continue
        sec = sections_by_fam.get(fam)
        if not isinstance(sec, dict):
            continue
        sys_node = sec.get("system")
        aaa_node = sys_node.get("aaa") if isinstance(sys_node, dict) else None
        users_node = aaa_node.get("user") if isinstance(aaa_node, dict) else None
        if not isinstance(users_node, dict):
            continue
        try:
            decoded_users = cumulus_aaa.normalized_eth_users(users_node)
        except ValueError as exc:
            errors.append(f"  switches.{fam}.system.aaa.user 无效：{exc}")
            continue
        for uname, raw_acc in users_node.items():
            if not isinstance(raw_acc, dict) or "hashed-password" not in raw_acc:
                continue
            raw_hp = raw_acc["hashed-password"]
            if raw_hp == "*":
                errors.append(
                    f"  switches.{fam}.system.aaa.user.{uname}.hashed-password 写成了单层引号 '*'；"
                    "Cumulus 锁定密码必须写为双层引号 \"'*'\"（否则渲染后变成非法裸 *），"
                    "或运行 tools/password-update.py 写入加密哈希"
                )
                continue
            dec_hp = decoded_users.get(uname, {}).get("hashed-password", "")
            if dec_hp in {"*", "!", "!!"}:
                warnings.append(
                    f"  switches.{fam}.system.aaa.user.{uname}.hashed-password 仍为默认锁定占位符 {dec_hp!r}；"
                    "正式部署前请通过 tools/password-update.py 生成密码哈希"
                )
            elif not str(dec_hp).startswith("$"):
                errors.append(
                    f"  switches.{fam}.system.aaa.user.{uname}.hashed-password 必须是加密哈希（如 $6$... / $y$...）"
                    "或锁定占位符 \"'*'\"，禁止填写明文密码"
                )

    # 2) NVOS (ib / nvl) admin.password 检查
    for fam in ("ib", "nvl"):
        if fam not in families:
            continue
        sec = sections_by_fam.get(fam)
        if not isinstance(sec, dict):
            continue
        sys_node = sec.get("system")
        aaa_node = sys_node.get("aaa") if isinstance(sys_node, dict) else None
        users_node = aaa_node.get("user") if isinstance(aaa_node, dict) else None
        admin_node = users_node.get("admin") if isinstance(users_node, dict) else None
        if not isinstance(admin_node, dict):
            continue
        present_pw_keys = [k for k in ("password", "hashed-password") if k in admin_node]
        if "hashed-password" in present_pw_keys:
            errors.append(f"  switches.{fam}.system.aaa.user.admin 应使用 password 字段而非 hashed-password")
        if "password" in admin_node:
            raw_pw = admin_node["password"]
            if not isinstance(raw_pw, str) or not raw_pw.strip():
                errors.append(f"  switches.{fam}.system.aaa.user.admin.password 必须是非空字符串")
            elif raw_pw in {"'*'", '"*"'}:
                errors.append(
                    f"  switches.{fam}.system.aaa.user.admin.password 包含多余内层引号 {raw_pw!r}；"
                    "NVOS 锁定密码直接写 '*' 即可"
                )
            elif raw_pw.strip() in {"*", "!"}:
                warnings.append(
                    f"  switches.{fam}.system.aaa.user.admin.password 仍为默认锁定占位符 {raw_pw.strip()!r}；"
                    "正式部署前请通过 tools/password-update.py 生成密码哈希"
                )
            elif not raw_pw.strip().startswith("$"):
                errors.append(
                    f"  switches.{fam}.system.aaa.user.admin.password 必须是加密哈希（如 $6$...）或锁定值 '*'，禁止填写明文密码"
                )

    # 3) yaml-file 全族检查与 fabricstudio 输入文件核查
    if "switches" in global_data:
        try:
            yf_policies = normalize_switch_yaml_file_policy(global_data)
        except ValueError as exc:
            errors.append(f"  {exc}")
        else:
            for fam, pol in yf_policies.items():
                if pol["source"] == "fabricstudio" and pol.get("input"):
                    inp_path = project_path / str(pol["input"])
                    if not inp_path.is_file():
                        errors.append(
                            f"  switches.{fam}.yaml-file.input 指定的文件不存在：{pol['input']}"
                        )
                    for opt_key in ("cluster_config", "group_contract"):
                        if pol.get(opt_key) and not (project_path / str(pol[opt_key])).is_file():
                            errors.append(
                                f"  switches.{fam}.yaml-file.{opt_key} 指定的文件不存在：{pol[opt_key]}"
                            )

    # 4) issue-tracker enabled 时核验 cre.json 文件与 0600 权限
    try:
        it_pol = normalize_issue_tracker_policy(global_data)
    except ValueError:
        it_pol = None
    if isinstance(it_pol, dict) and it_pol.get("status") == "enabled":
        cred_name = it_pol.get("credentials") or "cre.json"
        cred_path = project_path / cred_name
        if not os.path.lexists(cred_path):
            errors.append(f"  common.mgmt.issue-tracker 已启用，但项目缺少凭据文件 {cred_name}")
        else:
            st = cred_path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                errors.append(f"  {cred_name} 必须是单硬链接普通文件（严禁软链接）")
            elif stat.S_IMODE(st.st_mode) != 0o600:
                errors.append(
                    f"  {cred_name} 权限必须为 0600（当前 {oct(stat.S_IMODE(st.st_mode))}）"
                )

    # 5) Enabled server integrations use their own project credentials.
    for service, normalize in (("bcm", normalize_bcm_policy), ("minerva", normalize_minerva_policy)):
        try:
            policy = normalize(global_data)
        except ValueError:
            policy = None
        if isinstance(policy, dict) and policy.get("status") == "enabled":
            for attr, require_0600 in (("cert", False), ("key", True)):
                fname = policy.get(attr)
                if not fname:
                    continue
                fpath = project_path / str(fname)
                if not os.path.lexists(fpath):
                    warnings.append(f"  common.mgmt.{service} 已启用，但项目下尚未放置 {fname}")
                else:
                    st = fpath.lstat()
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                        errors.append(f"  {service.upper()} {attr} 文件 {fname} 必须是单硬链接普通文件")
                    elif require_0600 and (stat.S_IMODE(st.st_mode) & 0o077):
                        errors.append(
                            f"  {service.upper()} 私钥 {fname} 权限过宽（当前 {oct(stat.S_IMODE(st.st_mode))}，须为 0600）"
                        )

    return errors, warnings


def _check_ib_csv_subset_readonly(project_path):
    """纯内存校验项目 ib.csv 与主表 02-devices_config.csv 的设备行对齐，不写任何临时文件。"""
    ib_csv = project_path / "ib.csv"
    master_csv = project_path / "02-devices_config.csv"
    from tools.inventory_subset import generated
    if not os.path.lexists(ib_csv) or not master_csv.is_file() or generated(ib_csv):
        return
    try:
        resolved_ib = ib_csv.resolve(strict=True)
        resolved_master = master_csv.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"项目 ib.csv 软链接无效或目标缺失：{ib_csv}") from exc
    if os.path.samefile(resolved_ib, resolved_master):
        return
    ib_rows = devices_csv.read_columns(resolved_ib.read_text(encoding="utf-8-sig"))
    master_rows = devices_csv.read_columns(resolved_master.read_text(encoding="utf-8-sig"))
    master_by_host = {r.hostname.casefold(): r for r in master_rows}
    compare_cols = ("type", "eth0_ip", "eth0_netmask", "eth0_gw", "eth0_mac", "sn")
    for ib_r in ib_rows:
        m_r = master_by_host.get(ib_r.hostname.casefold())
        if m_r is None:
            raise ValueError(
                f"项目 ib.csv 第 {ib_r.lineno} 行 [{ib_r.hostname}] 未在 02-devices_config.csv 中登记"
            )
        for col in compare_cols:
            if getattr(ib_r, col) != getattr(m_r, col):
                raise ValueError(
                    f"项目 ib.csv 与 02-devices_config.csv 不一致（第 {ib_r.lineno} 行 [{ib_r.hostname}] {col}）"
                )


def _read_devices_tolerant_for_validate(csv_path, schema_version):
    """通过 devices_csv.read_columns 读取结构化设备行；若部分行报错则逐行降级提取其余合法行以便继续跨表检查。"""
    try:
        csv_text = Path(csv_path).read_text(encoding="utf-8-sig")
    except Exception:
        return []
    try:
        return devices_csv.read_columns(csv_text, schema_version=schema_version)
    except ValueError:
        pass
    try:
        raw_records = list(devices_csv._iter_physical_csv_records(csv_text))
    except Exception:
        return []
    if not raw_records:
        return []
    _, hdr = raw_records[0]
    recovered = []
    for lineno, raw_row in raw_records[1:]:
        if not raw_row or all(_vna(c) for c in raw_row):
            continue
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(hdr)
        w.writerow(raw_row)
        try:
            one = devices_csv.read_columns(buf.getvalue(), schema_version=schema_version)
        except ValueError:
            continue
        if one:
            row_item = one[0]
            object.__setattr__(row_item, "lineno", lineno)
            recovered.append(row_item)
    return recovered


def _extract_cumulus_target_versions(global_data):
    """提取 switches[].eth.version 与可选独立 switches[].spx.version。"""
    if not isinstance(global_data, dict):
        return "", ""
    switches = global_data.get("switches", [])
    if not isinstance(switches, list):
        return "", ""
    eth_ver = ""
    spx_ver = ""
    has_spx = False
    for entry in switches:
        if not isinstance(entry, dict) or len(entry) != 1:
            continue
        fam, cfg = next(iter(entry.items()))
        if not isinstance(cfg, dict):
            continue
        if fam == "eth" and cfg.get("version") is not None:
            eth_ver = str(cfg["version"]).strip()
        elif fam == "spx":
            has_spx = True
            if cfg.get("version") is not None:
                spx_ver = str(cfg["version"]).strip()
    return eth_ver, spx_ver


def _validate_subnet_coverage_and_mixed_spx(
    proj_dir,
    global_data,
    *,
    schema_version=2,
    dhcp_enabled=None,
    check_ip_coverage=True,
):
    """REQ12 + REQ24: 核验交换机 eth0_ip 子网覆盖率，并拦截同生产子网 ETH/SPX 异版本 + 纯 SN Cumulus 冲突。"""
    errors, warnings = [], []
    csv_path = Path(proj_dir) / "02-devices_config.csv"
    subnet_path = Path(proj_dir) / "02-dhcp-subnet_config.csv"
    if not csv_path.is_file() or not subnet_path.is_file():
        return errors, warnings

    parsed_subnets = []
    try:
        text = subnet_path.read_text(encoding="utf-8-sig")
        if text.strip():
            reader = csv.DictReader(text.splitlines())
            if reader.fieldnames:
                reader.fieldnames = [str(f or "").strip() for f in reader.fieldnames]
                for row in reader:
                    if not row or None in row:
                        continue
                    sub = str(row.get("subnet") or "").strip()
                    nm = str(row.get("netmask") or "").strip()
                    if not sub or not nm:
                        continue
                    try:
                        net = ipaddress.IPv4Network(f"{sub}/{nm}", strict=False)
                    except ValueError:
                        continue
                    rs = str(row.get("range_start") or "").strip()
                    re_ = str(row.get("range_end") or "").strip()
                    has_valid_range = False
                    try:
                        ip_s = ipaddress.IPv4Address(rs)
                        ip_e = ipaddress.IPv4Address(re_)
                        has_valid_range = ip_s in net and ip_e in net and ip_s <= ip_e
                    except ValueError:
                        has_valid_range = False
                    parsed_subnets.append({
                        "shared_network": str(row.get("shared_network") or "").strip() or str(net),
                        "network": net,
                        "cumulus_profile": str(row.get("cumulus_profile") or "").strip().casefold(),
                        "nvos_ztp": str(row.get("nvos_ztp") or "").strip().casefold(),
                        "has_valid_range": has_valid_range,
                    })
    except OSError:
        return errors, warnings

    dev_rows = _read_devices_tolerant_for_validate(csv_path, schema_version)
    if not dev_rows:
        return errors, warnings

    switch_types = {"eth", "eth_spx", "spx", "ib", "nvl", "air"}
    prod_cumulus_by_subnet = {idx: [] for idx in range(len(parsed_subnets))}
    transit_dynamic_by_type = {"nvl": [], "ib": []}

    for dev in dev_rows:
        if dev.type not in switch_types:
            continue
        if not dev.eth0_ip or dev.eth0_ip.casefold() == "dhcp-client":
            continue
        try:
            ip_obj = ipaddress.IPv4Address(dev.eth0_ip)
        except ValueError:
            continue

        matched_indices = [
            idx for idx, s in enumerate(parsed_subnets) if ip_obj in s["network"]
        ]
        if check_ip_coverage and dhcp_enabled is not False:
            if not matched_indices:
                if dev.type in {"nvl", "ib"}:
                    transit_dynamic_by_type[dev.type].append(dev)
                else:
                    errors.append(
                        f"  行{dev.lineno} [{dev.hostname}] (type={dev.type}) eth0_ip={dev.eth0_ip} "
                        "未被 02-dhcp-subnet_config.csv 中任何子网覆盖"
                    )
            else:
                cov = parsed_subnets[matched_indices[0]]["network"]
                if cov.prefixlen <= 30 and ip_obj in (cov.network_address, cov.broadcast_address):
                    errors.append(
                        f"  行{dev.lineno} [{dev.hostname}] eth0_ip={dev.eth0_ip} "
                        f"是子网 {cov} 的网络地址或广播地址，不可用作交换机管理 IP"
                    )
                if dev.type in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"} and dev.sn and not dev.eth0_mac:
                    s_info = parsed_subnets[matched_indices[0]]
                    if not s_info["has_valid_range"]:
                        errors.append(
                            f"  行{dev.lineno} [{dev.hostname}] 仅配置 sn 未填 eth0_mac，"
                            f"但所属子网 {s_info['shared_network']} ({cov}) 缺少有效的动态地址池 range"
                        )

        if dev.type in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}:
            for idx in matched_indices:
                prod_cumulus_by_subnet[idx].append(dev)

    for dtype in ("nvl", "ib"):
        td_items = transit_dynamic_by_type[dtype]
        if not td_items:
            continue
        compressed_hosts = _compress_host_list([d.hostname for d in td_items])
        sample_hosts = ", ".join(compressed_hosts[:6])
        if len(compressed_hosts) > 6:
            sample_hosts += f" 等共 {len(td_items)} 台"
        sample_ips = ", ".join(f"{d.hostname}({d.eth0_ip})" for d in td_items[:3])
        warnings.append(
            f"  [transit_dynamic] {len(td_items)} 台 type={dtype} 交换机（{sample_hosts}；示例 {sample_ips}）"
            "的 eth0_ip 未在 02-dhcp-subnet_config.csv 子网内，将按外部 DHCP / transit_dynamic 处理"
        )

    # REQ24 硬门禁：同生产子网混用目标 Cumulus 版本不同的 eth/eth_spx 与独立 spx，且存在无 eth0_mac 的纯 sn Cumulus 设备
    eth_ver, spx_ver = _extract_cumulus_target_versions(global_data)
    if eth_ver and spx_ver and eth_ver != spx_ver:
        for idx, members in prod_cumulus_by_subnet.items():
            if not members:
                continue
            eth_hosts = [d for d in members if d.type in {"eth", "eth_spx"}]
            spx_hosts = [d for d in members if d.type in device_identity.SPX_TYPES]
            sn_only_hosts = [d.hostname for d in members if d.sn and not d.eth0_mac]
            if eth_hosts and spx_hosts and sn_only_hosts:
                s_info = parsed_subnets[idx]
                errors.append(
                    f"  [REQ24 子网冲突] 生产 DHCP 子网 {s_info['shared_network']} ({s_info['network']}) "
                    f"同时包含 Cumulus 版本不同的 eth/eth_spx（{eth_ver}）与独立 spx（{spx_ver}）交换机"
                    f"（此时 DHCP 对未知 MAC 不下发默认启动 URL），但子网内存在未填 eth0_mac 的纯 sn 设备："
                    f"{', '.join(sn_only_hosts)}。"
                    "请执行以下任一操作修复：① 为这些设备补齐 eth0_mac；"
                    "② 将 eth 与 spx 拆分子网（划分至不同 DHCP 子网）；"
                    "③ 统一 eth 与 spx 的目标 Cumulus 版本"
                )

    return errors, warnings


def _cumulus_template_requires_lo_ip(templates_dir: Path, template_hint: str) -> bool:
    """Return True if a built-in Cumulus `.yaml.j2` template unconditionally renders `d.lo_ip`."""
    if not templates_dir.is_dir():
        return False
    cleaned = str(template_hint or "").strip().casefold()
    if not cleaned:
        return False
    cand = templates_dir / f"{cleaned}.yaml.j2"
    if not cand.is_file():
        # Match case-insensitively or by token overlap if non-exact hint was used
        avail = sorted(p for p in templates_dir.glob("*.yaml.j2") if not p.name.startswith("_"))
        exact_ci = [p for p in avail if p.stem.removesuffix(".yaml").casefold() == cleaned]
        if exact_ci:
            cand = exact_ci[0]
        else:
            hint_toks = {t for t in re.findall(r"[a-z]+", cleaned) if t}
            best = None
            best_score = (-1, 0)
            for p in avail:
                stem_toks = {t for t in re.findall(r"[a-z]+", p.stem.removesuffix(".yaml").casefold()) if t}
                hit = len(stem_toks & hint_toks)
                if hit > 0:
                    sc = (hit, -len(stem_toks - hint_toks))
                    if sc > best_score:
                        best_score = sc
                        best = p
            if best is None:
                return False
            cand = best
    try:
        txt = cand.read_text(encoding="utf-8")
    except OSError:
        return False
    return "d.lo_ip" in txt and not bool(re.search(r"\{%-?\s*if\s+[^%]*\bd\.lo_ip\b", txt))


def _extract_cumulus_yaml_sources(global_data) -> dict[str, str]:
    """Return effective `yaml-file.source` for `eth` and `spx` (defaulting to `'built-in'`)."""
    eth_src = "built-in"
    spx_src = ""
    if isinstance(global_data, dict) and isinstance(global_data.get("switches"), list):
        for entry in global_data["switches"]:
            if not isinstance(entry, dict) or len(entry) != 1:
                continue
            fam, cfg = next(iter(entry.items()))
            if not isinstance(cfg, dict):
                continue
            yf = cfg.get("yaml-file")
            if isinstance(yf, dict) and isinstance(yf.get("source"), str) and yf["source"].strip():
                src_val = yf["source"].strip().casefold()
                if fam == "eth":
                    eth_src = src_val
                elif fam == "spx":
                    spx_src = src_val
    return {"eth": eth_src, "spx": spx_src or "built-in"}


def _validate_cumulus_template_and_lo_ip_for_validate(proj_dir, global_data, *, schema_version=2):
    """Ensure Cumulus rows specify `template` and provide `lo_ip` when `built-in` template requires it."""
    errs = []
    csv_path = Path(proj_dir) / "02-devices_config.csv"
    if not csv_path.is_file():
        return errs
    dev_rows = _read_devices_tolerant_for_validate(csv_path, schema_version)
    if not dev_rows:
        return errs
    try:
        validate_spx_templates(global_data, [(d.hostname, str(d.template or "").strip(), d.type)
                                             for d in dev_rows if d.type in device_identity.SPX_TYPES])
    except ValueError as exc:
        errs.append(str(exc))
    yaml_sources = _extract_cumulus_yaml_sources(global_data)
    templates_dir = Path(ZTP) / "config/cumulus/template/03-templates-j2"

    for dev in dev_rows:
        if dev.type not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air"}:
            continue
        tmpl_val = str(dev.template or "").strip()
        if not tmpl_val or tmpl_val.casefold() in {"na", "n/a", "none", "null", "-"}:
            errs.append(
                f"  行{dev.lineno} [{dev.hostname}] (type={dev.type}) 必须显式指定 template，不允许 NA 或空值"
            )
            continue
        if dev.type == "air" or tmpl_val == "mini":
            continue
        fam_key = "spx" if dev.type in device_identity.SPX_TYPES else "eth"
        if yaml_sources.get(fam_key, "built-in") == "built-in":
            if _cumulus_template_requires_lo_ip(templates_dir, tmpl_val):
                lo_val = str(dev.lo_ip or "").strip()
                if not lo_val or _vna(lo_val):
                    errs.append(
                        f"  行{dev.lineno} [{dev.hostname}] (type={dev.type}, template={tmpl_val}) "
                        "built-in 模板要求填写有效的 lo_ip（不允许为空或 NA）"
                    )
    return errs


_EXCEL_SN_HEADER_KEYS = frozenset({
    "sn",
    "s/n",
    "serial number",
    "serial_number",
    "serial-number",
    "serial no",
    "serial no.",
    "serial_no",
    "序列号",
})


def _excel_col_letter(col_idx_1based: int) -> str:
    idx = max(1, int(col_idx_1based))
    chars = []
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        chars.append(chr(ord("A") + rem))
    return "".join(reversed(chars))


def _validate_workbook_sn_text_cells_loaded(wb, workbook_label: str) -> list[str]:
    """Check an opened openpyxl Workbook for numeric `data_type == 'n'` SN cells (`OBS-4b` / `U7`)."""
    sn_errors: list[str] = []
    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        header_row_num = None
        sn_columns: list[tuple[int, str]] = []  # (0-based col_idx, raw_header)

        for row_num, row_cells in enumerate(ws.iter_rows(values_only=False), start=1):
            if header_row_num is None:
                if row_num <= 10:
                    matched_cols: list[tuple[int, str]] = []
                    for col_idx, cell in enumerate(row_cells):
                        raw_val = getattr(cell, "value", None)
                        if raw_val is None:
                            continue
                        norm_hdr = re.sub(r"\s+", " ", str(raw_val).strip()).casefold()
                        if norm_hdr in _EXCEL_SN_HEADER_KEYS:
                            matched_cols.append((col_idx, str(raw_val).strip()))
                    if matched_cols:
                        header_row_num = row_num
                        sn_columns = matched_cols
                continue

            for col_idx, col_header in sn_columns:
                if col_idx >= len(row_cells):
                    continue
                cell = row_cells[col_idx]
                if cell is None:
                    continue
                val = getattr(cell, "value", None)
                if val is None:
                    continue
                val_text = str(val).strip()
                if not val_text or val_text.casefold() in {"na", "n/a", "-"}:
                    continue
                if re.sub(r"\s+", " ", val_text).casefold() in _EXCEL_SN_HEADER_KEYS:
                    continue
                cell_dtype = getattr(cell, "data_type", None)
                is_numeric = (cell_dtype == "n") or (
                    isinstance(val, (int, float)) and not isinstance(val, bool)
                )
                if is_numeric:
                    col_letter = _excel_col_letter(col_idx + 1)
                    sn_errors.append(
                        f"{workbook_label} 工作表 '{sheet_name}' 第 {row_num} 行列 '{col_header}' "
                        f"({col_letter}{row_num}) 为数值格式 (data_type='n', 值={val!r})，"
                        "会导致序列号前导 0 静默丢失；请将该列单元格格式改为文本 (@) 后重新填写"
                    )
    return sn_errors


def validate_excel_sn_text_cells(workbook_path) -> list[str]:
    """Validate that non-empty `SN` / `Serial Number` / `S/N` cells in `workbook_path` use text format (`OBS-4b` `U7`)."""
    import openpyxl

    target = Path(workbook_path)
    wb = openpyxl.load_workbook(target, read_only=True, data_only=True)
    try:
        return _validate_workbook_sn_text_cells_loaded(wb, target.name)
    finally:
        wb.close()


def _validate_xlsx(path, proj_dir=None):
    """检查 xlsx 文件能否被正常打开，并按分网 short_key + 04-device-aliases.csv 交叉核对 CSV。"""
    errors, warnings = [], []
    try:
        import openpyxl
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        try:
            if not wb.sheetnames:
                warnings.append("  xlsx 无工作表")
            else:
                effective_proj = proj_dir or os.path.dirname(os.path.abspath(path))
                for sn_err in _validate_workbook_sn_text_cells_loaded(wb, os.path.basename(path)):
                    errors.append(f"  {sn_err}")
                warnings.extend(_cross_check_p2p_workbook_against_csv(wb, effective_proj))
        finally:
            wb.close()
    except ImportError:
        warnings.append("  openpyxl 未安装，跳过 xlsx 检查（pip install openpyxl）")
    except Exception as ex:
        errors.append(f"  xlsx 读取失败：{ex}")
    return errors, warnings


def _validate_project(proj_dir, *, expected_r22_source=None):
    """
    在创建软链接前对项目文件做合法性检查。
    返回 True 表示可继续（错误为 0），False 表示有错误。
    用户可以选择忽略错误强行继续（-y 模式下自动继续）。
    """
    all_errors   = []
    all_warnings = []
    try:
        dhcp_enabled, ztp_enabled, r22_source = _require_r22_subnet_input(proj_dir)
        if expected_r22_source is not None and r22_source != expected_r22_source:
            raise ValueError("R22 DHCP subnet 来源在 setup 阶段间变化")
    except ValueError as exc:
        print(_c(RED, f"  [ERR] {exc}"))
        return False

    def _run(label, path, fn):
        if not os.path.exists(path):
            return  # 不存在的文件不校验：第 2 步从模板补齐
        errs, warns = fn(path)
        if errs or warns:
            print(_c(YELLOW if not errs else RED, f"  {label}"))
            for msg in errs:
                print(_c(RED, f"  [ERR]{msg}"))
            for msg in warns:
                print(_c(YELLOW, f"  [WRN]{msg}"))
        else:
            print(f"  [OK]  {label}")
        all_errors.extend(errs)
        all_warnings.extend(warns)

    print("── 文件合法性检查 ────────────────────────────────────────────")

    # YAML 全局配置（合并格式）只严格校验有效族：给了 --switch 按参数，否则按
    # CSV 里实际出现的交换机类型推断（I-023），避免纯 IB/NVL 或只有 eth_jump 的
    # 项目被未使用的 Cumulus 策略阻断。
    csv_path = os.path.join(proj_dir, "02-devices_config.csv")
    families = _switch_families(csv_path)
    # I-023 只放宽各族的段：common 段（根结构、ztp_url_prefix、http.port、http.address）不论族集合
    # 如何都校验一次，各族的段不再重复报它（review S4，http dev 2026-11-08；A.12 不删现有检查）。
    global_path = os.path.join(proj_dir, "01-global.yaml")
    if not os.path.isfile(global_path):
        print(_c(RED, f"  [ERR] 缺少必需项目配置：{global_path}"))
        return False
    common_errors, common_warnings, global_data, _schema_version = _validate_global_common(global_path)
    _run("01-global.yaml (common)", global_path,
         lambda _path: (common_errors, common_warnings))

    def _family_section(path, family):
        # _validate_global_yaml 先报 common 段、再报本族的段；common 段上面已报过一次，这里只报其后的部分。
        errors, warnings = _validate_global_yaml(path, section_key=family)
        if errors[:len(common_errors)] == common_errors:
            errors = errors[len(common_errors):]
        if warnings[:len(common_warnings)] == common_warnings:
            warnings = warnings[len(common_warnings):]
        return errors, warnings

    if global_data is not None:
        for family in ("eth", "ib", "nvl"):
            if family in families:
                _run(f"01-global.yaml ({family})", global_path,
                     lambda path, family=family: _family_section(path, family))

    # 设备 CSV（eth/eth_spx/spx/ib/nvl/server 共用一个文件，按 type 列区分）
    _run("02-devices_config.csv", csv_path, _validate_eth_csv)

    # v2 MLAG membership and shared-address ownership span both project inputs.
    # Keep this inside step 1 (R-016 §4.2), before anything is written, so an
    # invalid pair can never switch the project.
    global_path = os.path.join(proj_dir, "01-global.yaml")
    if ("eth" in families
            and os.path.isfile(global_path) and os.path.isfile(csv_path)):
        _run(
            "schema v2 MLAG 跨文件合同",
            global_path,
            lambda path: _validate_v2_mlag_project(path, csv_path),
        )

    # DHCP subnet CSV
    try:
        if _r22_subnet_source_fingerprint(
            Path(proj_dir) / "02-dhcp-subnet_config.csv"
        ) != r22_source:
            raise ValueError("R22 DHCP subnet 来源在二次校验前变化")
    except (OSError, ValueError) as exc:
        print(_c(RED, f"  [ERR] {exc}"))
        return False
    _run("02-dhcp-subnet_config.csv",
         os.path.join(proj_dir, "02-dhcp-subnet_config.csv"),
         lambda path: _validate_subnet_csv(
             path, dhcp_enabled=dhcp_enabled, ztp_enabled=ztp_enabled,
         ))
    try:
        if _r22_subnet_source_fingerprint(
            Path(proj_dir) / "02-dhcp-subnet_config.csv"
        ) != r22_source:
            raise ValueError("R22 DHCP subnet 来源在二次校验期间变化")
    except (OSError, ValueError) as exc:
        print(_c(RED, f"  [ERR] {exc}"))
        return False

    if global_data is not None and os.path.isfile(csv_path):
        def check_spx(path):
            try:
                validate_spx_inventory(global_data, path)
            except ValueError as exc:
                return [str(exc)], []
            return [], []
        _run("SPX 版本和模板", csv_path, check_spx)
        # REQ24 同生产子网异版本 ETH+SPX 纯 SN 冲突硬门禁
        _run(
            "REQ24 同子网异版本 ETH/SPX 纯 SN 门禁",
            csv_path,
            lambda _path: _validate_subnet_coverage_and_mixed_spx(
                proj_dir,
                global_data,
                schema_version=_schema_version or 2,
                dhcp_enabled=dhcp_enabled,
                check_ip_coverage=False,
            ),
        )

    def _empty_artifact(label, kind="占位文件"):
        message = f"{label} 大小为 0（{kind}）"
        if _STRICT:
            all_errors.append(message)
            print(_c(RED, f"  [ERR] {message}"))
        else:
            all_warnings.append(message)
            print(_c(YELLOW, f"  [WRN] {message}"))

    # SSH 公钥
    unused_empty_pubkeys = _unused_empty_pubkeys(proj_dir)
    if _LAPTOP_KEY_OPTIONAL and not os.path.lexists(os.path.join(proj_dir, "laptop.pub")):
        message = f"laptop.pub：{NATIVE_NO_LAPTOP_KEY}"
        all_warnings.append(message)
        print(_c(YELLOW, f"  [WRN] {message}"))
    for pub in sorted(glob.glob(os.path.join(proj_dir, "*.pub"))):
        label = os.path.basename(pub)
        if os.path.getsize(pub) == 0:
            if pub in unused_empty_pubkeys:
                message = f"{label} 大小为 0（未使用的旧占位文件，跳过发布）"
                all_warnings.append(message)
                print(_c(YELLOW, f"  [WRN] {message}"))
            elif _LAPTOP_KEY_OPTIONAL and label == "laptop.pub":
                message = f"{label}：{NATIVE_NO_LAPTOP_KEY}"
                all_warnings.append(message)
                print(_c(YELLOW, f"  [WRN] {message}"))
            else:
                _empty_artifact(label)
        else:
            _run(label, pub, _validate_pubkey)

    # 只校验 setup 选定的唯一 P2P 源；其他项目 XLSX 不会被运行时脚本读取。
    if _P2P_SOURCE:
        label = f"p2p.xlsx → {os.path.basename(_P2P_SOURCE)}"
        if os.path.getsize(_P2P_SOURCE) == 0:
            _empty_artifact(label)
        else:
            _run(label, _P2P_SOURCE, lambda p: _validate_xlsx(p, proj_dir=proj_dir))

    # 共享系统镜像：http/image/ 是唯一来源，不再读取项目目录中的旧 .bin 文件。
    # --no-upgrade has no image dependency, including on empty legacy files.
    shared_bins = [] if _NO_UPGRADE else sorted(glob.glob(os.path.join(IMAGE_DIR, "*.bin")))
    if not _NO_UPGRADE and not shared_bins:
        message = f"共享镜像目录 {IMAGE_DIR}/ 下没有 .bin 文件"
        all_warnings.append(message)
        print(_c(YELLOW, f"  [WRN] {message}"))
    for bn in shared_bins:
        size = os.path.getsize(bn)
        label = f"image/{os.path.basename(bn)}"
        if not _image_platform(os.path.basename(bn)):
            message = f"{label} 无法按文件名识别为 Cumulus 或 NVOS 镜像"
            all_warnings.append(message)
            print(_c(YELLOW, f"  [WRN] {message}"))
            continue
        if size == 0:
            _empty_artifact(label, "可能是占位文件")
        else:
            print(f"  [OK]  {label}（{size:,} 字节）")

    # 汇总
    nerr  = len(all_errors)
    nwarn = len(all_warnings)
    if nerr == 0 and nwarn == 0:
        print(_c(GREEN, "  校验通过，未发现问题"))
        return True

    print()
    if nerr:
        print(_c(RED, f"  共 {nerr} 个错误，{nwarn} 个警告"))
    else:
        print(_c(YELLOW, f"  共 {nwarn} 个警告（无错误）"))

    if nerr == 0:
        return True  # 只有警告，继续

    if _FORCE:
        print(_c(YELLOW, "  --allow-validation-warnings (--force) 模式：忽略错误，强行继续…"))
        return True

    if _DRY_RUN:
        print(_c(RED, "  --dry-run 校验失败：请修复错误，或明确使用 --allow-validation-warnings (--force) 绕过"))
        return False

    if _AUTO_YES:
        # -y 仅自动确认无害操作；校验错误必须用 --allow-validation-warnings / --force 才能绕过
        print(_c(RED, "  -y 模式不忽略校验错误，请加 --allow-validation-warnings (--force) 强行继续或修复后重试"))
        return False

    if not sys.stdin.isatty():
        print(_c(RED, "  非交互终端拒绝绕过校验；请修复输入或显式使用 --allow-validation-warnings (--force)"))
        return False
    try:
        ans = input("  发现错误，仍要继续创建软链接？[y/N] ").strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


# ── 跨项目切换的确认 ──────────────────────────────────────────────────────────

def _authorize_project_switch(proj_dir, affected_count):
    """One confirmation before ``proj_dir`` takes over from another project (R-016 Q4).

    -y/--yes skips the question (owner 2026-11-03「好的」); --confirm-project-switch stays its synonym, which
    load passes after naming and validating its target.  An interactive operator must type the complete word
    ``yes``; without a terminal and without either flag the switch is refused.
    """
    if _DRY_RUN:
        print(_c(
            CYAN,
            "  [DRY] 跨项目切换需要确认（yes、-y/--yes 或 --confirm-project-switch）；当前仅预览",
        ))
        return True
    if _AUTO_YES or _CONFIRM_PROJECT_SWITCH:
        print(_c(
            YELLOW,
            "已确认跨项目切换（-y/--yes 或 --confirm-project-switch）；"
            f"将为 {os.path.basename(proj_dir)} 更新 {affected_count} 个链接",
        ))
        return True
    if not sys.stdin.isatty():
        print(_c(
            RED,
            "非交互终端拒绝跨项目切换；请加 -y/--yes"
            "（load 传 --confirm-project-switch）",
        ))
        return False
    try:
        answer = input(
            f"\n确认切换到 {os.path.basename(proj_dir)} 并更新 "
            f"{affected_count} 个其他项目链接？请输入 yes："
        ).strip().casefold()
    except EOFError:
        answer = ""
    if answer != "yes":
        print(_c(RED, "未输入完整 yes，已取消跨项目切换"))
        return False
    return True


# ── 共享链接（I-024）────────────────────────────────────────────────────────────

def _shared_link_points_under_image(link_path):
    """I-024: whether ``link_path`` is a shared link of the link table whose text leads where its row says.

    project_contract.SHARED_LINK_SPECS names the tree paths and the http/image targets of the links that belong
    to no project (the ZTP images, the UFM tool's image/ directory).  Setup makes them and --status accepts them
    by this one rule (owner 2026-11-02: setup 建链接与 --status 校验用同一张名单).  Judged by the link text,
    like every link (R-016 §4.3).
    """
    if not os.path.islink(link_path):
        return False
    target = os.path.normpath(os.path.join(os.path.dirname(link_path), os.readlink(link_path)))
    link_parts = os.path.relpath(link_path, HTTP_BASE).split(os.sep)
    target_parts = os.path.relpath(target, HTTP_BASE).split(os.sep)

    def matches(parts, pattern):
        names = pattern.split("/")
        return len(parts) == len(names) and all(map(fnmatch.fnmatchcase, parts, names))

    return any(matches(link_parts, row.path) and matches(target_parts, row.target) for row in SHARED_LINK_SPECS)


# 项目下需要预先创建的输出目录（99- 前缀，用户一般不会手动建）
OUTPUT_DIRS = [
    "99-output-eth",
    "99-output-ib_nvl",
    "99-output-dhcp",
    "99-output-backup",
    "99-output-p2p",
    "99-output-monitor",
    "99-output-ztp",
    "99-output-infra",
]

IMPORT_CONFIGS_SUBDIRS = (
    "import-configs/eth",
    "import-configs/spx",
    "import-configs/ib",
    "import-configs/nvl",
)


def _prepare_import_configs_dirs(proj_dir):
    """P1 §1.1: 为项目建立 import-configs/{eth,spx,ib,nvl} 四族骨架子目录（不穿过指向项目外的软链）。"""
    global _LINK_ERRORS
    parent = os.path.join(proj_dir, "import-configs")
    if os.path.lexists(parent) and not os.path.isdir(parent):
        print(_c(RED, "  [ERROR] import-configs 与项目中的非目录路径冲突"))
        _LINK_ERRORS += 1
        return
    if _safe_target_path(proj_dir, parent) is None:
        return
    for subdir in IMPORT_CONFIGS_SUBDIRS:
        target = os.path.join(proj_dir, subdir)
        if os.path.lexists(target) and not os.path.isdir(target):
            print(_c(RED, f"  [ERROR] {subdir} 与项目中的非目录路径冲突"))
            _LINK_ERRORS += 1
            continue
        _prepare_project_dir(proj_dir, target)


def _process_project_files_links():
    """REQ19: 在 PROJECT_FILES_LINK_DIRS 中每个已存在的非软链目录下建立/刷新 project-files 相对软链。"""
    pairs = []
    for link_dir in PROJECT_FILES_LINK_DIRS:
        dir_path = os.path.join(HTTP_BASE, link_dir)
        if os.path.islink(dir_path) or not os.path.isdir(dir_path):
            continue
        link_path = os.path.join(dir_path, PROJECT_FILES_LINK_NAME)
        pairs.append((link_path, project_files_link_target(link_dir)))
    if pairs:
        _reconcile_links(pairs)


def _preflight_infra_log_filesystems(source, destination):
    """Migration is supported only within one filesystem, including subtrees."""
    source_info = os.lstat(source)
    device = source_info.st_dev
    for root in (source, os.path.dirname(source), destination):
        info = os.lstat(root)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"日志迁移路径必须是真实目录：{root}")
        if info.st_dev != device:
            raise OSError(errno.EXDEV, "日志迁移仅支持同文件系统，拒绝跨设备", root)
    pending = [source, destination]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as children:
            for item in children:
                info = os.lstat(item.path)
                if info.st_dev != device:
                    raise OSError(errno.EXDEV, "日志迁移仅支持同文件系统，拒绝跨设备", item.path)
                # Never traverse links; the existing object/collision preflight
                # rejects unsafe entries before publishing a recovery receipt.
                if stat.S_ISDIR(info.st_mode):
                    pending.append(item.path)


def _preflight_infra_log_tree(source, destination, receipt=None):
    """Prove the entire real source tree is safe before any transfer occurs."""
    pending = [source]
    entries = []
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as children:
            for item in children:
                item_path = item.path
                relative = os.path.relpath(item_path, source)
                target_path = os.path.join(destination, relative)
                source_mode = item.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(source_mode):
                    if os.path.lexists(target_path) and not stat.S_ISDIR(os.lstat(target_path).st_mode):
                        raise ValueError(f"日志迁移目录冲突：{relative}")
                    pending.append(item_path)
                    entries.append((relative, "dir"))
                elif stat.S_ISREG(source_mode):
                    if os.path.lexists(target_path):
                        expected = (receipt or {}).get("entries", {}).get(relative)
                        source_info = os.lstat(item_path)
                        target_info = os.lstat(target_path)
                        if (expected is None or not stat.S_ISREG(target_info.st_mode)
                                or (source_info.st_dev, source_info.st_ino)
                                != (target_info.st_dev, target_info.st_ino)
                                or _infra_log_file_signature(item_path) != expected
                                or _infra_log_file_signature(target_path) != expected):
                            raise ValueError(f"日志迁移文件重名，拒绝覆盖：{relative}")
                    entries.append((relative, "file"))
                else:
                    raise ValueError(f"日志迁移源含链接或特殊对象：{relative}")
    return tuple(sorted(entries))


def _infra_log_receipt_path():
    return os.path.join(HTTP_BASE, "infra", ".logs-migration.json")


def _infra_log_file_signature(path):
    """Hash one regular file through a no-follow descriptor and detect growth."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"日志迁移源不是普通文件：{path}")
        digest = hashlib.sha256()
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        after = os.fstat(descriptor)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise ValueError(f"日志迁移源在校验中变化：{path}")
        return {"size": before.st_size, "sha256": digest.hexdigest()}
    finally:
        os.close(descriptor)


def _infra_log_receipt_document(source, destination, inventory):
    source_info = os.lstat(source)
    if not stat.S_ISDIR(source_info.st_mode):
        raise ValueError(f"日志迁移源必须是真实目录：{source}")
    files = {
        relative: _infra_log_file_signature(os.path.join(source, relative))
        for relative, kind in inventory if kind == "file"
    }
    return {
        "schema_version": 1,
        "source": {"path": source, "dev": source_info.st_dev, "ino": source_info.st_ino},
        "destination": {"path": destination},
        "directories": [relative for relative, kind in inventory if kind == "dir"],
        "entries": files,
    }


def _publish_infra_log_receipt(document):
    """Publish a durable, private no-clobber receipt before any transfer."""
    path = _infra_log_receipt_path()
    payload = (json.dumps(document, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            stream.write(payload)
            stream.flush()
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    parent_fd = os.open(os.path.dirname(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _read_infra_log_receipt():
    path = _infra_log_receipt_path()
    if not os.path.lexists(path):
        return None
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 32 * 1024 * 1024:
            raise ValueError(f"日志迁移凭据类型/大小不安全：{path}")
        with os.fdopen(os.dup(descriptor), "r", encoding="utf-8") as stream:
            document = json.load(stream)
    finally:
        os.close(descriptor)
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ValueError(f"日志迁移凭据格式不正确：{path}")
    if document.get("phase", "pending") not in ("pending", "finalizing"):
        raise ValueError(f"日志迁移凭据阶段不正确：{path}")
    if (not isinstance(document.get("entries"), dict)
            or not isinstance(document.get("directories"), list)):
        raise ValueError("日志迁移凭据含不安全的清单")
    def safe_relative(value):
        return (isinstance(value, str) and bool(value) and not os.path.isabs(value)
                and value not in (".", "..") and os.path.normpath(value) == value
                and not value.startswith(".." + os.sep))
    for relative, signature in document["entries"].items():
        if (not safe_relative(relative) or not isinstance(signature, dict)
                or not isinstance(signature.get("size"), int)
                or signature["size"] < 0
                or not isinstance(signature.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", signature["sha256"])):
            raise ValueError("日志迁移凭据含不安全的文件路径或签名")
    if any(not safe_relative(relative) for relative in document["directories"]):
        raise ValueError("日志迁移凭据含不安全的目录路径")
    return document


def _mark_infra_log_receipt_finalizing(receipt):
    """Durably mark commit before deleting even one original backup entry."""
    path = _infra_log_receipt_path()
    updated = dict(receipt, phase="finalizing")
    parent = os.path.dirname(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".logs-migration.", dir=parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write((json.dumps(updated, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        current = _read_infra_log_receipt()
        if current != receipt:
            raise ValueError("日志迁移凭据在提交前发生变化")
        os.replace(temporary, path)
        parent_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def _verify_infra_log_receipt(document, source, destination):
    source_info = os.lstat(source)
    expected_source = {"path": source, "dev": source_info.st_dev, "ino": source_info.st_ino}
    if (not stat.S_ISDIR(source_info.st_mode)
            or document.get("source") != expected_source
            or document.get("destination") != {"path": destination}
            or not isinstance(document.get("entries"), dict)
            or not isinstance(document.get("directories"), list)
            or document.get("phase", "pending") != "pending"):
        raise ValueError("日志迁移凭据与当前源/项目身份不符")
    for relative, signature in document["entries"].items():
        if (not isinstance(relative, str) or not relative or relative.startswith("/")
                or os.path.normpath(relative) != relative
                or relative == ".." or relative.startswith(".." + os.sep)
                or not isinstance(signature, dict)
                or not isinstance(signature.get("size"), int)
                or not isinstance(signature.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", signature["sha256"])):
            raise ValueError("日志迁移凭据含不安全的条目")


def _preflight_empty_log_destination(destination):
    """No receipt means existing project log bytes have ambiguous provenance."""
    for directory, subdirs, files in os.walk(destination, followlinks=False):
        for name in subdirs:
            path = os.path.join(directory, name)
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                raise ValueError(f"项目日志目录含不安全的路径：{path}")
        for name in files:
            path = os.path.join(directory, name)
            if directory == destination and name == ".gitkeep" and stat.S_ISREG(os.lstat(path).st_mode):
                continue
            raise ValueError(f"项目日志目标已有未登记内容，拒绝归属推断：{path}")


def _infra_log_backup_path(destination):
    return os.path.join(destination, ".logs-migration-source")


def _rename_infra_log_dir_noreplace(source, destination):
    """Atomically rename a directory only when the destination is absent."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        if not hasattr(libc, "renamex_np"):
            raise OSError(errno.ENOTSUP, "atomic no-replace rename is unavailable", destination)
        libc.renamex_np.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        libc.renamex_np.restype = ctypes.c_int
        result = libc.renamex_np(os.fsencode(source), os.fsencode(destination), 0x00000004)
    elif sys.platform.startswith("linux"):
        if not hasattr(libc, "renameat2"):
            raise OSError(errno.ENOTSUP, "atomic no-replace rename is unavailable", destination)
        libc.renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        libc.renameat2.restype = ctypes.c_int
        result = libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(destination), 1)
    else:
        raise OSError(errno.ENOTSUP, "atomic no-replace rename is unavailable", destination)
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def _restore_pending_infra_log_backup(source, destination):
    """Undo an interrupted link publication before setup snapshots links."""
    receipt = _read_infra_log_receipt()
    if receipt is None:
        return
    if (receipt.get("source", {}).get("path") != source
            or receipt.get("destination") != {"path": destination}):
        raise ValueError("待恢复日志凭据不属于所选项目")
    if receipt.get("phase") == "finalizing":
        _complete_infra_log_finalization(source, destination, receipt)
        return
    backup = _infra_log_backup_path(destination)
    if not os.path.lexists(backup):
        if not os.path.lexists(source) or not stat.S_ISDIR(os.lstat(source).st_mode):
            raise ValueError("日志迁移凭据存在，但原目录和可恢复备份均不存在")
        return
    info = os.lstat(backup)
    if (not stat.S_ISDIR(info.st_mode)
            or (info.st_dev, info.st_ino)
            != (receipt.get("source", {}).get("dev"), receipt.get("source", {}).get("ino"))):
        raise ValueError("日志迁移备份与原目录凭据身份不符")
    restore_parent = os.path.dirname(source)
    parent_info = os.lstat(restore_parent)
    if not stat.S_ISDIR(parent_info.st_mode):
        raise ValueError(f"日志恢复目标父路径必须是真实目录：{restore_parent}")
    if parent_info.st_dev != info.st_dev:
        raise OSError(errno.EXDEV, "日志恢复仅支持同文件系统，拒绝跨设备", restore_parent)
    if os.path.islink(source):
        if not _infra_log_link_reaches(source, destination):
            raise ValueError("待恢复日志链接不是所选项目的规范链接")
        os.remove(source)
    elif os.path.lexists(source):
        raise ValueError("日志迁移备份与现存日志根冲突")
    _rename_infra_log_dir_noreplace(backup, source)


def _migrate_infra_log_tree(source, destination, relative_target):
    """Copy by no-clobber hardlink, verify, retain the original dir to commit."""
    global _INFRA_LOG_MIGRATION
    _preflight_infra_log_filesystems(source, destination)
    backup = _infra_log_backup_path(destination)
    if os.path.lexists(backup):
        raise ValueError("日志迁移备份位置冲突")
    receipt = _read_infra_log_receipt()
    if receipt is None:
        _preflight_empty_log_destination(destination)
        inventory = _preflight_infra_log_tree(source, destination)
        receipt = _infra_log_receipt_document(source, destination, inventory)
        _publish_infra_log_receipt(receipt)
    else:
        _verify_infra_log_receipt(receipt, source, destination)
        inventory = _preflight_infra_log_tree(source, destination, receipt)
        if (set(receipt["entries"]) != {rel for rel, kind in inventory if kind == "file"}
                or set(receipt["directories"]) != {rel for rel, kind in inventory if kind == "dir"}):
            raise ValueError("日志迁移凭据与当前源目录清单不符")

    for relative, kind in sorted(inventory, key=lambda row: (row[0].count(os.sep), row[0])):
        if kind == "dir":
            target = os.path.join(destination, relative)
            if not os.path.lexists(target):
                os.mkdir(target)
            elif not stat.S_ISDIR(os.lstat(target).st_mode):
                raise ValueError(f"日志迁移目录冲突：{relative}")
    for relative in sorted(receipt["entries"]):
        source_file = os.path.join(source, relative)
        target_file = os.path.join(destination, relative)
        expected = receipt["entries"][relative]
        if _infra_log_file_signature(source_file) != expected:
            raise ValueError(f"日志迁移源内容已变化：{relative}")
        if not os.path.lexists(target_file):
            os.link(source_file, target_file, follow_symlinks=False)
        source_info, target_info = os.lstat(source_file), os.lstat(target_file)
        if ((source_info.st_dev, source_info.st_ino)
                != (target_info.st_dev, target_info.st_ino)
                or _infra_log_file_signature(target_file) != expected):
            raise ValueError(f"日志迁移目标校验失败：{relative}")

    identity = os.lstat(source)
    if ((identity.st_dev, identity.st_ino)
            != (receipt["source"]["dev"], receipt["source"]["ino"])):
        raise ValueError("日志迁移原目录身份发生变化")
    if os.path.lexists(backup):
        raise ValueError("日志迁移备份位置冲突")
    _rename_infra_log_dir_noreplace(source, backup)
    try:
        moved = os.lstat(backup)
        if (moved.st_dev, moved.st_ino) != (identity.st_dev, identity.st_ino):
            raise ValueError("日志迁移备份未保留原目录身份")
        os.symlink(relative_target, source)
    except BaseException:
        if not os.path.lexists(source) and os.path.lexists(backup):
            _rename_infra_log_dir_noreplace(backup, source)
        raise
    _INFRA_LOG_MIGRATION = (source, backup, destination, receipt)
    return "linked"


def _rollback_infra_log_migration():
    global _INFRA_LOG_MIGRATION
    state = _INFRA_LOG_MIGRATION
    if state is None:
        return
    source, backup, destination, receipt = state
    if (_read_infra_log_receipt() or {}).get("phase") == "finalizing":
        # The manifest has committed and backup cleanup may already be partial.
        # The complete project copy is the source of truth; retry finishes it.
        _INFRA_LOG_MIGRATION = None
        return
    if not os.path.lexists(backup):
        raise ValueError("日志迁移回滚时原目录备份已消失")
    backup_info = os.lstat(backup)
    restore_parent = os.path.dirname(source)
    parent_info = os.lstat(restore_parent)
    if not stat.S_ISDIR(parent_info.st_mode):
        raise ValueError(f"日志恢复目标父路径必须是真实目录：{restore_parent}")
    if parent_info.st_dev != backup_info.st_dev:
        raise OSError(errno.EXDEV, "日志恢复仅支持同文件系统，拒绝跨设备", restore_parent)
    if os.path.islink(source):
        if not _infra_log_link_reaches(source, destination):
            raise ValueError("日志迁移回滚拒绝删除非所选项目链接")
        os.remove(source)
    elif os.path.lexists(source):
        raise ValueError("日志迁移回滚时日志根已被占用")
    _rename_infra_log_dir_noreplace(backup, source)
    restored = os.lstat(source)
    if (restored.st_dev, restored.st_ino) != (receipt["source"]["dev"], receipt["source"]["ino"]):
        raise ValueError("日志迁移回滚未恢复原目录身份")
    _INFRA_LOG_MIGRATION = None


def _complete_infra_log_finalization(source, destination, receipt):
    """Idempotently discard only receipt-bound backup entries after commit."""
    backup = _infra_log_backup_path(destination)
    if not _infra_log_link_reaches(source, destination):
        raise ValueError("日志迁移提交恢复时规范链接缺失")
    has_backup = os.path.lexists(backup)
    if has_backup:
        info = os.lstat(backup)
        if (not stat.S_ISDIR(info.st_mode)
                or (info.st_dev, info.st_ino)
                != (receipt.get("source", {}).get("dev"), receipt.get("source", {}).get("ino"))):
            raise ValueError("日志迁移提交恢复时备份身份改变")
    # Verify the entire committed tree before deleting any remaining original.
    for relative, expected in sorted(receipt["entries"].items()):
        committed = os.path.join(destination, relative)
        if _infra_log_file_signature(committed) != expected:
            raise ValueError(f"日志迁移提交内容变化：{relative}")
        from_backup = os.path.join(backup, relative)
        if has_backup and os.path.lexists(from_backup):
            old, new = os.lstat(from_backup), os.lstat(committed)
            if ((old.st_dev, old.st_ino) != (new.st_dev, new.st_ino)
                    or _infra_log_file_signature(from_backup) != expected):
                raise ValueError(f"日志迁移提交备份内容变化：{relative}")
    if has_backup:
        for relative in sorted(receipt["entries"]):
            from_backup = os.path.join(backup, relative)
            if os.path.lexists(from_backup):
                os.unlink(from_backup)
        for relative in sorted(receipt["directories"], key=lambda name: (-name.count(os.sep), name)):
            directory = os.path.join(backup, relative)
            if os.path.lexists(directory):
                os.rmdir(directory)
        os.rmdir(backup)
    os.unlink(_infra_log_receipt_path())


def _finalize_infra_log_migration():
    global _INFRA_LOG_MIGRATION
    state = _INFRA_LOG_MIGRATION
    if state is None:
        return
    source, _, destination, receipt = state
    _mark_infra_log_receipt_finalizing(receipt)
    _complete_infra_log_finalization(source, destination, dict(receipt, phase="finalizing"))
    _INFRA_LOG_MIGRATION = None


def _infra_log_link_reaches(source, destination):
    """Whether infra/logs is setup's link to ``destination``: the pointer form (R-016 §2) or, written before
    v3.1.1, the direct ../DAY0-Prepare/<project>/99-output-infra; either way it must reach ``destination``."""
    try:
        return (os.path.islink(source)
                and os.readlink(source) in {pointer_link_target(INFRA_LOG_REL, "99-output-infra"),
                                            os.path.relpath(destination, os.path.dirname(source))}
                and Path(source).resolve(strict=True) == Path(destination).resolve(strict=True))
    except (OSError, RuntimeError):
        return False


def _bind_infra_logs(proj_dir):
    """Bind infra/logs through the pointer: bind an absent root, migrate a real root, or re-point a link.

    The link text is the table's pointer form (R-016 §2), so once bound it never changes with the project.
    A pre-v3.1.1 direct link to a DAY0 project's real 99-output-infra is replaced (R-016 §8); any other link
    fails closed (REQ-19).  Runs after the switch (R16-13), so the pointer already names ``proj_dir``.
    """
    path = os.path.join(HTTP_BASE, INFRA_LOG_REL)
    target = os.path.join(proj_dir, "99-output-infra")
    relative = pointer_link_target(INFRA_LOG_REL, "99-output-infra")
    if _DRY_RUN and not os.path.lexists(target):
        # A fresh project: step 2 only printed its mkdir (R-016 §4.1, --dry-run only prints; 第二轮审查 A5).
        print(_c(CYAN, f"  [DRY] {INFRA_LOG_REL} → {relative}"))
        return "dry"
    if (not stat.S_ISDIR(os.lstat(proj_dir).st_mode)
            or not stat.S_ISDIR(os.lstat(target).st_mode)):
        raise ValueError("项目及其 99-output-infra 必须是真实目录")
    if _DRY_RUN:
        print(_c(CYAN, f"  [DRY] {INFRA_LOG_REL} → {relative}"))
        return "dry"
    if not os.path.lexists(path):
        if _read_infra_log_receipt() is not None:
            raise ValueError("日志迁移凭据存在，但原目录与备份均不可用")
        os.symlink(relative, path)
        return "linked"
    if not os.path.islink(path):
        if stat.S_ISDIR(os.lstat(path).st_mode):
            return _migrate_infra_log_tree(path, target, relative)
        raise ValueError(f"{INFRA_LOG_REL} 不是实际目录或规范链接")
    if _read_infra_log_receipt() is not None:
        raise ValueError("日志迁移凭据尚未结清，拒绝重新绑定")
    text = os.readlink(path)
    if text == relative:
        return "skipped"
    legacy = os.path.normpath(os.path.join(os.path.dirname(path), text))
    previous_project = Path(os.path.dirname(legacy))
    try:
        legacy_ok = (not os.path.isabs(text) and os.path.basename(legacy) == "99-output-infra"
                     and previous_project.parent == Path(os.path.abspath(HERE))
                     and text == os.path.relpath(legacy, os.path.dirname(path))
                     and stat.S_ISDIR(previous_project.lstat().st_mode)
                     and stat.S_ISDIR(os.lstat(legacy).st_mode)
                     and Path(path).resolve(strict=True) == Path(legacy).resolve(strict=True))
    except (OSError, RuntimeError):
        legacy_ok = False
    if not legacy_ok:
        raise ValueError(f"{INFRA_LOG_REL} 不是规范 DAY0 项目日志链接")
    if previous_project != Path(proj_dir):
        if not _authorize_project_switch(proj_dir, 1):
            raise ValueError(f"未授权切换 {INFRA_LOG_REL} 的归属")
    identity = os.lstat(path)
    temporary = os.path.join(os.path.dirname(path),
                             f".logs.setup.{os.getpid()}.{time.monotonic_ns()}")
    try:
        os.symlink(relative, temporary)
        current = os.lstat(path)
        if ((current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino)
                or not stat.S_ISLNK(current.st_mode)
                or os.readlink(path) != text):
            raise ValueError(f"{INFRA_LOG_REL} 在切换前发生变化")
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.remove(temporary)
    return "linked"


# ── 主流程（R-016 §4.2：6 步，每一步都能重复执行）──────────────────────────────

class _TargetInvalid(ValueError):
    """R-016 §4.2 第 1 步: the target failed validation before anything was written; main exits 2."""


def _reconcile_table_links():
    """Step 3: the reconcile engine, once, over every row of the link table setup writes.

    A project row's text goes through DAY0-Prepare/activate-project, so it does not depend on the project and
    this step runs before the switch (R-016 §4.2 第 3 步).  Rows written elsewhere: the publisher's latest_yaml
    (R-016 §3.4, _process_latest_yaml); infra/logs, the same pointer text but bound by REQ-19's receipt-backed
    _bind_infra_logs (a real log directory there is migrated, not reported).  The AIR json row has the fixed
    name 99-output-p2p/p2p-air.json since I-031 and is reconciled here like any optional row.  A tools/ row is
    skipped while its tool directory is absent: an offline analyzer is not recreated on a management server.
    Returns the engine's results.
    """
    pairs = []
    for row in SETUP_LINK_SPECS:
        link_path = os.path.join(HTTP_BASE, row.path)
        if (row.writer != "setup" or row.path == INFRA_LOG_REL
                or row.path.startswith("tools/") and not os.path.isdir(os.path.dirname(link_path))):
            continue
        pairs.append((link_path, _spec_link_text(row)))
    return _reconcile_links(pairs)


def _switch_active_project(proj_dir, *, server_delegated=False):
    """Step 4: point DAY0-Prepare/activate-project at ``proj_dir``; False when the switch is refused.

    Already naming it: skip.  Naming another project: one confirmation (Q4, _authorize_project_switch).  Then
    leftover .activate-project.*.tmp links go, .activate-project.<pid>.tmp is made and os.replace'd over the
    pointer, and DAY0-Prepare is fsynced.  No lock and no marker (R-016 §1 第 3 条): a crash leaves the old or
    the new pointer, and running setup again finishes the work.
    """
    day0 = os.path.join(HTTP_BASE, "DAY0-Prepare")
    name = os.path.basename(proj_dir)
    if os.path.realpath(os.path.dirname(proj_dir)) != os.path.realpath(day0):
        print(_c(RED, f"[ERROR] {proj_dir} 不是 DAY0-Prepare 的直接子目录，不能切换"))
        return False
    pointer = os.path.join(day0, "activate-project")
    current = os.readlink(pointer) if os.path.islink(pointer) else None
    if current == name:
        print(f"  [SKIP] activate-project 已指向 {name}")
        return True
    if current is None and os.path.lexists(pointer):
        print(_c(RED, f"[ERROR] {pointer} 是实际文件/目录，不能切换（请手动处理）"))
        return False
    if current is not None:
        print(_c(YELLOW, f"  当前激活项目：{current}；目标：{name}"))
        if not server_delegated:
            # R16-16: a warning, never a refusal.
            print(_c(YELLOW, "  [WARN] 若 ZTP/DHCP 服务正在运行，只用 setup 切换会让发布内容混用两个项目；"
                             "请用 load 切换"))
        if not _authorize_project_switch(proj_dir, 1):
            return False
    if _DRY_RUN:
        print(_c(CYAN, f"  [DRY] activate-project → {name}"))
        return True
    for leftover in glob.glob(os.path.join(day0, ".activate-project.*.tmp")):
        if os.path.islink(leftover):
            os.remove(leftover)
    temporary = os.path.join(day0, f".activate-project.{os.getpid()}.tmp")
    os.symlink(name, temporary)
    os.replace(temporary, pointer)
    descriptor = os.open(day0, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    print(_c(GREEN, f"  [SWITCH] activate-project → {name}" + (f"（原来是 {current}）" if current else "")))
    return True


def _setup_impl(proj_dir, *, server_delegated=False):
    """Activate ``proj_dir`` in the six steps of R-016 §4.2; each one is safe to repeat.

    1 validate, writing nothing: failure exits 2 (with --force validation errors are only warnings, O13);
    2 prepare the target, writing only the project: an error exits 1 before the switch; 3 reconcile the link
    table, errors counted; 4 switch the pointer, then what follows it (R16-13); 5 write the derived
    ztp/.setup_manifest (Q5); 6 exit 1 when errors were counted, the switch kept.  No rollback (O6, owner
    2026-11-07): running setup again repairs a failed run.
    """
    global _LINK_ERRORS, _P2P_SOURCE
    _dhcp_enabled, _ztp_enabled, r22_source = _require_r22_subnet_input(proj_dir)
    if _r22_subnet_source_fingerprint(
        Path(proj_dir) / "02-dhcp-subnet_config.csv"
    ) != r22_source:
        raise ValueError("R22 DHCP subnet 来源在 setup 写入前变化")
    _LINK_ERRORS = 0
    print(f"\n项目目录：{proj_dir}")
    print(f"ZTP 目录：{ZTP}\n")

    print("── 1/6 校验目标项目（不写任何东西）──────────────────────────────")
    if server_delegated:
        # Load's server child checks the two project keys first, as before any P2P work (exit 1, REQ-16).
        _require_delegated_laptop_public_key(proj_dir)
    # R-014 第 3 条：用户建的输入链接在入口解析一次、按真实文件校验；目标不存在或不是非空普通文件时
    # 停止，绝不顺着链接写（R-014 第 2 条）。
    try:
        linked_inputs = read_project_input_links(Path(proj_dir))
    except (OSError, ValueError) as exc:
        print(_c(RED, f"[ERROR] {exc}"))
        sys.exit(2)
    for item in linked_inputs:
        print(f"  [LINK-INPUT] {item.name} 来自链接 → {item.real_path}（sha256 {item.sha256}）")
    _P2P_SOURCE = _select_p2p_source(proj_dir, plan_only=True)
    if not _P2P_SOURCE:
        sys.exit(2)
    if not _validate_project(proj_dir, expected_r22_source=r22_source):
        sys.exit(2)
    try:
        _check_p2p_source_identity(proj_dir)
    except (OSError, P2PSelectionError) as exc:
        print(_c(RED, f"[ERROR] P2P 来源校验失败：{exc}"))
        sys.exit(2)

    print("\n── 2/6 准备目标项目（只写这个项目）──────────────────────────────")
    _initialize_project_from_template(proj_dir)
    if not server_delegated:
        _prepare_laptop_public_key(proj_dir)
    _P2P_SOURCE = _select_p2p_source(proj_dir)
    canonical_p2p = _P2P_SOURCE and _ensure_project_p2p_link(proj_dir, _P2P_SOURCE)
    if not canonical_p2p:
        sys.exit(1)
    if not _DRY_RUN:
        from tools.inventory_subset import refresh_classifications
        root = Path(proj_dir)
        legacy = root / "ib.csv"
        from tools.inventory_subset import generated
        if legacy.is_file() and legacy.resolve() != (root / "02-devices_config.csv").resolve() and not generated(legacy):
            print(f"[WARN] {legacy} 为旧清单，正式 load 前请将手工范围移至操作目录")
            refresh_classifications(root / "02-devices_config.csv", ("eth", "nvsw", "bcm", "spx", "minerva"), p2p_file=canonical_p2p)
        else:
            refresh_classifications(root / "02-devices_config.csv", p2p_file=canonical_p2p)
    local_history = Path(HTTP_BASE) / "ethernet/monitor/spx-link"
    if (Path(proj_dir) / "99-output-monitor/ethernet/spx-link").is_dir() or (
            local_history.is_dir() and not local_history.is_symlink()
            and (local_history.parent / "project-files").resolve() == Path(proj_dir).resolve()):
        from monitor.tools.switch_collection_gate import migrate_link_history
        migrated = migrate_link_history(Path(proj_dir), dry_run=_DRY_RUN)
        print(f"[LINK] 历史快照按网络拆分 {migrated}")
    for d in OUTPUT_DIRS:
        path = os.path.join(proj_dir, d)
        if os.path.exists(path):
            print(f"  [OK]    {d}/")
        elif _safe_target_path(proj_dir, path) is None:
            continue
        elif _DRY_RUN:
            print(_c(CYAN, f"  [DRY] mkdir {d}/"))
        else:
            os.makedirs(path, exist_ok=True)
            print(_c(GREEN, f"  [MKDIR] {d}/"))
    _prepare_import_configs_dirs(proj_dir)
    # What the table says preparation makes (R-016 §3.4 "prepared"): directories and empty output files.
    for row in SETUP_LINK_SPECS:
        if row.base != "project" or row.role != "prepared":
            continue
        target = os.path.join(proj_dir, row.target)
        if row.kind == "dir":
            _prepare_project_dir(proj_dir, target)
            if (
                row.target == "99-output-bringup"
                and not _DRY_RUN
                and os.path.isdir(target)
                and not os.path.islink(target)
                and _safe_target_path(proj_dir, target) is not None
            ):
                os.chmod(target, 0o700)
        elif not os.path.exists(target) and _safe_target_path(proj_dir, target):
            _prepare_project_dir(proj_dir, os.path.dirname(target))
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] touch {row.target}"))
            else:
                open(target, "a").close()
                print(f"  [TOUCH] {row.target}")
    # D-3 (v3.1.2 WP-1, O1 ①): the default managed initial-setup tool root's only neutral-service source
    # (ztp/tools/config_sync_authority.py::ManagedInitialMethodCycle._neutral_image) is the tree's infra/infra-neutral.conf:
    # equal bytes are left alone, other bytes are replaced atomically by a 0644 file.  Never through a link out of the
    # project; a directory or other non-file there is an error, kept.  --tool-inputs roots stay the operator's.
    tool_root = os.path.join(proj_dir, "infiniband", "bringup", "xdr-initial-setup")
    neutral = os.path.join(tool_root, "infra-neutral.conf")
    shown = os.path.relpath(neutral, proj_dir)
    if not os.path.isfile(INFRA_NEUTRAL_SOURCE) or os.path.islink(INFRA_NEUTRAL_SOURCE):
        print(_c(RED, f"  [ERROR] 中性默认值来源不是普通文件：{INFRA_NEUTRAL_SOURCE}"))
        _LINK_ERRORS += 1
    elif _safe_target_path(proj_dir, neutral) is not None:
        with open(INFRA_NEUTRAL_SOURCE, "rb") as handle:
            wanted = handle.read()
        current = os.lstat(neutral) if os.path.lexists(neutral) else None
        if current is not None and not (stat.S_ISREG(current.st_mode) or stat.S_ISLNK(current.st_mode)):
            print(_c(RED, f"  [ERROR] {shown} 是目录或特殊文件，跳过（请手动处理）"))
            _LINK_ERRORS += 1
        elif current is not None and stat.S_ISREG(current.st_mode) and Path(neutral).read_bytes() == wanted:
            print(f"  [OK]    {shown}")
        elif _DRY_RUN:
            print(_c(CYAN, f"  [DRY] 写入 {shown} ← infra/infra-neutral.conf"))
        else:
            # The consumer refuses a group- or world-writable tool root: its mode does not follow the umask.
            os.makedirs(tool_root, mode=0o755, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix=".infra-neutral.conf.", dir=tool_root)
            with os.fdopen(descriptor, "wb") as handle:
                os.fchmod(handle.fileno(), 0o644)
                handle.write(wanted)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, neutral)
            directory = os.open(tool_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            print(_c(GREEN, f"  [WRITE] {shown} ← infra/infra-neutral.conf"))
    if _LINK_ERRORS:
        print(_c(RED, f"准备目标项目有 {_LINK_ERRORS} 个错误：没有切换，处理后重跑 setup"))
        sys.exit(1)

    print("\n── 3/6 核对链接规格表（错误只计数）──────────────────────────────")
    results = _reconcile_table_links()

    print("\n── 4/6 切换 activate-project ─────────────────────────────────────")
    if not _switch_active_project(proj_dir, server_delegated=server_delegated):
        sys.exit(1)
    # R16-13: what follows the switch, by the target project's real path.
    print("\n── 切换之后：公钥链接、project-files、发布指针、共享镜像、optimize、旧链接、infra/logs ──")
    _process_pubkeys(proj_dir)
    _process_project_files_links()
    _process_latest_yaml(proj_dir)
    _process_bin_files()
    _process_bringup_image_links()
    _process_optimize_sample(proj_dir)
    _remove_legacy_links(proj_dir)
    _process_xlsx_files(proj_dir, canonical_p2p)
    if not _DRY_RUN:
        _restore_pending_infra_log_backup(
            os.path.join(HTTP_BASE, INFRA_LOG_REL),
            os.path.join(proj_dir, "99-output-infra"),
        )
    _bind_infra_logs(proj_dir)

    print("\n── 5/6 派生记录 ztp/.setup_manifest ───────────────────────────────")
    if not _DRY_RUN:
        _write_manifest(proj_dir)
        _finalize_infra_log_migration()
        _advance_monitor_publication_identity(proj_dir)

    errors = _LINK_ERRORS
    print(f"\n── 6/6 完成：链接规格表 {len(results)} 行，新建或改写 {results.count('linked')} 个、"
          f"已正确 {results.count('skipped')} 个；全部错误 {errors} 个")
    try:
        usage = measure_output_usage(Path(proj_dir))
        print(format_output_usage(proj_dir, usage))
    except ValueError as exc:
        print(_c(YELLOW, f"[WARN] 无法安全统计 99-output-* 容量：{exc}"))
    if errors:
        print(_c(RED, f"已切换到 {os.path.basename(proj_dir)}，但有 {errors} 个错误：处理后重跑 setup"))
        sys.exit(1)
    if not _DRY_RUN:
        _print_next_steps(proj_dir)


def setup(proj_dir, *, server_delegated=False):
    """Run the six activation steps (R-016 §4.2) under the infra-log root lock.

    Links are never rolled back (O6): running setup again repairs a failed run.  Only REQ-19's
    receipt-backed infra/logs migration is undone when this run fails before finalizing it.
    """
    require_project_eligible(Path(proj_dir))
    _require_r22_subnet_input(proj_dir)
    if _INFRA_LOG_MIGRATION is not None:
        raise ValueError("前次日志迁移仍在当前进程中待结清")
    lock = nullcontext() if _DRY_RUN else infra_log_root_lock(HTTP_BASE)
    with lock:
        try:
            if not _DRY_RUN:
                # A crash before receipt replace can leave a newer fsynced
                # temp alongside the old receipt.  Never infer a phase or
                # delete ambiguous bytes; report exact names for offline
                # preservation before entering any mutable setup stage.
                orphans = tuple(name for name in infra_log_pending_state_names(HTTP_BASE)
                                if name != ".logs-migration.json")
                if orphans:
                    preview = ", ".join(orphans[:3])
                    extra = f"（另有 {len(orphans) - 3} 个）" if len(orphans) > 3 else ""
                    raise ValueError(
                        f"日志迁移临时凭据未结清：{preview}{extra}；请离线保全并核对后重试"
                    )
            return _setup_impl(proj_dir, server_delegated=server_delegated)
        except BaseException:
            _rollback_infra_log_migration()
            raise


def _write_manifest(proj_dir):
    """Step 5 (R-016 §4.2, Q5): the derived record ztp/.setup_manifest, derived from the link table (review A8).

    First line names the real project directory; then every link of the table in place: each SETUP_LINK_SPECS
    row, the shared section (SHARED_LINK_SPECS) and the dynamic section (setup_dynamic_link_patterns(): per-key
    links, optimize samples), the last two by their globs.  A record only: the active project is the pointer
    (project_contract.active_project_dir).
    """
    candidates = [os.path.join(HTTP_BASE, row.path) for row in SETUP_LINK_SPECS]
    for pattern in (*(row.path for row in SHARED_LINK_SPECS), *setup_dynamic_link_patterns()):
        candidates.extend(glob.glob(os.path.join(glob.escape(HTTP_BASE), pattern)))
    links = sorted({path for path in candidates if os.path.islink(path)})
    manifest_dir = os.path.dirname(MANIFEST_FILE)
    os.makedirs(manifest_dir, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=".setup_manifest.", dir=manifest_dir, text=True
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as f:
            f.write(f"# setup manifest — proj: {proj_dir}\n")
            for lp in links:
                f.write(lp + "\n")
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
        os.replace(temporary, MANIFEST_FILE)
        print(_c(CYAN, f"  [MANIFEST] 已写入 {MANIFEST_FILE}（{len(links)} 条实际链接）"))
    except BaseException:
        if os.path.lexists(temporary):
            os.remove(temporary)
        raise


def _advance_monitor_publication_identity(proj_dir):
    """R25-14: Advance monitor activation_epoch under .summary-publish.lock and purge stale *.bin chunks."""
    if _DRY_RUN:
        return
    mon_dir = Path(HTTP_BASE) / "monitor"
    if not _IN_MAIN_CLI:
        if not mon_dir.is_dir() or mon_dir.is_symlink():
            return
        try:
            with os.scandir(mon_dir) as it:
                if not any(not entry.is_symlink() for entry in it):
                    return
        except OSError:
            return
    cand_root = HTTP_BASE if (Path(HTTP_BASE) / "monitor/tools/domain_bundle_store.py").is_file() else _SCRIPT_REPO_ROOT
    if cand_root not in sys.path:
        sys.path.insert(0, cand_root)
    from monitor.tools import domain_bundle_store

    project_name = os.path.basename(os.path.normpath(proj_dir))
    domain_bundle_store.activate_publication_identity(
        mon_dir,
        project=project_name,
        scope="prod",
    )
    op = getattr(_OPERATOR, "operator", None) if getattr(_OPERATOR, "action", None) == "represent" else None
    if op is not None and _REAL_OS_GETEUID() == 0:
        for rel_p in (
            Path("."),
            Path("data"),
            Path("status"),
            Path(".summary-publish.lock"),
            Path(".bundle-generations.json"),
            Path("data/summary.json"),
            Path("status/active-identity.json"),
            Path("monitor.html"),
        ):
            cand = mon_dir / rel_p
            if os.path.lexists(cand):
                try:
                    _REAL_OS_LCHOWN(cand, op.uid, op.gid)
                except OSError:
                    pass


# 文件名关键字 → 说明（用于 size-0 文件提示）
_FILE_HINTS = [
    ("id_rsa",   ".pub", "SSH 公钥（将部署到交换机 authorized_keys）"),
    (".pub",     "",     "SSH 公钥文件（将部署到交换机 authorized_keys）"),
    (".xlsx",    "",     "P2P 拓扑 Excel 文件（AIR、LLDPq、CVT 共用）"),
]


def _file_hint(fname):
    """根据文件名返回操作提示。"""
    fl = fname.lower()
    for key, ext, hint in _FILE_HINTS:
        if key.startswith("."):
            if fl.endswith(key):
                return hint
        else:
            if key in fl and (not ext or fl.endswith(ext)):
                return hint
    return "请提供真实文件内容（当前为占位空文件）"


def _file_needs_initial_edit(fpath, fname, proj_dir):
    """Return True only when `01*.yaml` / `02*.csv` still matches `template/` or carries placeholder markers."""
    try:
        raw_bytes = Path(fpath).read_bytes()
    except OSError:
        return True
    if not raw_bytes.strip():
        return True

    fl = fname.lower()
    # If DHCP is disabled in 01-global.yaml, 02-dhcp-subnet_config.csv does not need manual population.
    if fl == "02-dhcp-subnet_config.csv":
        gpath = Path(proj_dir) / "01-global.yaml"
        if gpath.is_file():
            try:
                import yaml as _y_mod
                gdoc = _y_mod.safe_load(gpath.read_text(encoding="utf-8"))
                d_st = str((((gdoc or {}).get("common") or {}).get("mgmt") or {}).get("dhcp-server", {}).get("status") or "").strip().casefold()
                if d_st == "disabled":
                    return False
            except Exception:
                pass

    tmpl_cand = Path(TEMPLATE_DIR) / fname
    if tmpl_cand.is_file():
        try:
            if raw_bytes == tmpl_cand.read_bytes():
                return True
        except OSError:
            pass

    text = raw_bytes.decode("utf-8", errors="ignore")
    if fl.endswith(".csv"):
        non_empty_data_rows = 0
        try:
            reader = csv.reader(io.StringIO(text))
            next(reader, None)  # skip header
            for r in reader:
                if r and any(str(c or "").strip() for c in r):
                    non_empty_data_rows += 1
        except Exception:
            pass
        if non_empty_data_rows == 0:
            return True
        if re.search(r"\b(?:EXAMPLE-|CHANGE_ME|REPLACE_ME|TODO)\b", text):
            return True
        return False

    if fl.endswith(".yaml"):
        # Check for active (non-comment) placeholder credentials or markers
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            code_part = stripped.split("#", 1)[0].strip()
            if re.search(r"""(?:hashed-password|password)\s*:\s*(?:["']\*["']|"'\\*'"|'\\*'|"\*"|\*)\s*$""", code_part):
                return True
            if re.search(r"<Google_Spreadsheet_ID|CHANGE_ME|REPLACE_ME|\bTODO\b", code_part):
                return True
    return False


def _print_next_steps(proj_dir):
    """setup 完成后扫描项目目录，提示用户需要填写的文件。"""
    need_edit  = []   # 01*.yaml / 02*.csv（仅仍为模板/占位内容时提示）
    need_fill  = []   # 其他 size-0 文件
    unused_empty_pubkeys = _unused_empty_pubkeys(proj_dir)
    laptop_pub = os.path.join(proj_dir, "laptop.pub")
    no_laptop_key = _LAPTOP_KEY_OPTIONAL and (
        not os.path.lexists(laptop_pub) or os.path.getsize(laptop_pub) == 0
    )

    for fname in sorted(os.listdir(proj_dir)):
        fpath = os.path.join(proj_dir, fname)
        if not os.path.isfile(fpath) or os.path.islink(fpath):
            continue
        fl = fname.lower()
        if fl == "02-air-devices_config.csv":
            # Derived and maintained by c1-generate_dhcp.py from p2p-air.json;
            # users should not be told to populate it manually.
            continue
        if (fl.startswith("01") and fl.endswith(".yaml")) or \
           (fl.startswith("02") and fl.endswith(".csv")):
            if _file_needs_initial_edit(fpath, fname, proj_dir):
                need_edit.append(fname)
        elif fl.endswith(".bin"):
            continue  # 兼容旧项目遗留文件；共享镜像只从 http/image/ 读取
        elif fl.endswith(".xlsx") and _P2P_SOURCE and \
                os.path.realpath(fpath) != os.path.realpath(_P2P_SOURCE):
            continue  # 非选定 XLSX 不参与当前运行时流程，不提示填写。
        elif (os.path.getsize(fpath) == 0 and fpath not in unused_empty_pubkeys
              and not (no_laptop_key and fname == "laptop.pub")):
            need_fill.append(fname)

    if no_laptop_key:
        print(_c(YELLOW, f"\n  [KEY] {NATIVE_NO_LAPTOP_KEY}；之后放入有效的电脑公钥 laptop.pub 并重跑 load 即会发布"))
    if not need_edit and not need_fill:
        return

    print("\n── 后续操作提示 ─────────────────────────────────────────────────")

    if need_edit:
        print(_c(YELLOW, "  以下文件需要填入本项目的实际配置信息："))
        for fname in need_edit:
            print(f"    {fname}")

    if need_fill:
        print(_c(YELLOW, "  以下文件当前为空（占位），请提供真实内容："))
        for fname in need_fill:
            hint = _file_hint(fname)
            print(f"    {fname}")
            print(f"      → {hint}")

    if need_edit or need_fill:
        print(_c(CYAN, "\n  填写完成后，请再次执行 01-a-setup.py 确保所有项目文件被正确链接。"))


def _read_bounded_regular_text(path, label, maximum=MAX_DISCOVERY_METADATA_BYTES):
    """Read one stable single-link regular file without following aliases."""
    descriptor = -1
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0),
        )
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > maximum
        ):
            raise ValueError(
                f"{label} 必须是 single-link 普通文件且不超过 {maximum} 字节"
            )
        remaining = before.st_size
        chunks = []
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_size,
            getattr(item, "st_mtime_ns", int(item.st_mtime * 1_000_000_000)),
        )
        if remaining or identity(before) != identity(after):
            raise ValueError(f"{label} 在读取期间发生变化")
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label} 不是 UTF-8 文本") from exc
    except OSError as exc:
        raise ValueError(f"无法安全读取 {label} {path}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _require_project_contract(project):
    """Return one direct real DAY0 project with the three canonical inputs."""
    day0 = Path(HERE)
    candidate = Path(project)
    try:
        day0_meta = day0.lstat()
        project_meta = candidate.lstat()
        canonical_day0 = day0.resolve(strict=True)
        canonical = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"项目合同无效：{candidate}: {exc}") from exc
    if not stat.S_ISDIR(day0_meta.st_mode):
        raise ValueError(f"DAY0-Prepare 必须是真实目录：{day0}")
    if (
        not stat.S_ISDIR(project_meta.st_mode)
        or canonical.parent != canonical_day0
        or candidate.absolute() != canonical
        or canonical.name == "template"
    ):
        raise ValueError(f"项目必须是 DAY0-Prepare 的直接真实子目录：{candidate}")
    # R-014 第 3 条 (第二轮审查 S2): an input of PROJECT_MATERIALIZED_INPUTS -- of the three, 02-devices_config.csv
    # -- may be the user's link; it is judged as setup's step 1 judges it, by read_project_input_links.  The R22
    # inputs stay in-project single-link regular files.
    try:
        linked = {item.name for item in read_project_input_links(canonical)}
    except OSError as exc:
        raise ValueError(f"项目合同无效：{candidate}: {exc}") from exc
    for name in (
        "01-global.yaml", "02-devices_config.csv",
        "02-dhcp-subnet_config.csv",
    ):
        if name in linked:
            continue
        path = canonical / name
        try:
            metadata = path.lstat()
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"项目缺少安全核心输入 {name}: {exc}") from exc
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or resolved.parent != canonical
        ):
            raise ValueError(f"项目核心输入必须是目录内 single-link 普通文件：{path}")
    return canonical


def inspect_active_project():
    """R-016 §4.5: the active project's state, read-only and lock-free, judged by the link table.

    ztp/.setup_manifest is never read (it is only a record, Q5).  The pointer DAY0-Prepare/activate-project names
    the project (project_contract.active_project_dir); every row of the link table is judged by its link text
    against the canonical text (pointer_link_specs), as the reconcile engine judges it (R-016 §4.3).  Returns:
      project   the real project directory, or None without a valid pointer;
      pointer   one line on the pointer: 没有 / 有效 / 无效 (with the reason);
      links     {tree path: state} of each checked table row, shared link and public-key link; a state is
                正确, 缺失, 指向别处, 真实文件冲突, 目标缺失, 不适用 or 多余;
      problems  the lines that make --status exit 1: the pointer not valid, a required or prepared row not right,
                missing derived contents (§3.3), a public-key link not right, an unreadable user link input;
      listed    the lines only listed: optional rows and shared links (§3.4), rows of a tool this host lacks;
      shared    「<path> → <text>」 of each shared link that leads under http/image (I-024);
      inputs    「<name> 来自链接 → <real path>」 of each user link input (WP-11, R-014 第 3 条).
    Publisher-owned rows (latest_yaml) are not checked.  Without a valid pointer only link texts are judged.
    """
    problems, listed, shared, inputs, links = [], [], [], [], {}
    try:
        project = active_project_dir(HTTP_BASE)
    except ValueError as exc:  # ActiveProjectPointerError names the reason
        project, pointer = None, f"{ACTIVE_PROJECT_POINTER}：无效（{exc}）"
        problems.append(pointer)
    else:
        if project is None:
            pointer = f"{ACTIVE_PROJECT_POINTER}：没有（没有激活的项目）"
            problems.append(pointer)
        else:
            pointer = f"{ACTIVE_PROJECT_POINTER} → {project.name}：有效（{project}）"

    def judge(link, text, kind):
        if (not os.path.islink(link) and os.path.isfile(link)
                and os.path.basename(link) in {"ib.csv", "eth.csv", "nvsw.csv", "bcm.csv", "spx.csv", "minerva.csv"}):
            return "正确", "本地清单"
        if os.path.islink(link):
            actual = os.readlink(link)
            if actual != text:
                return "指向别处", f"{actual}，应为 {text}"
            if project is not None and not (os.path.isdir(link) if kind == "dir" else os.path.isfile(link)):
                return "目标缺失", f"{text} 不是存在的{'目录' if kind == 'dir' else '文件'}"
            return "正确", text
        if os.path.lexists(link):
            return "真实文件冲突", "同名的真实文件或目录，setup 不替换"
        return "缺失", f"应为 {text}"

    def record(path, state, detail, only_listed):
        links[path] = state
        if state != "正确":
            (listed if only_listed else problems).append(f"{path}：{state}（{detail}）")

    canonical = dict(pointer_link_specs())
    tools_root = os.path.join(HTTP_BASE, "tools") + os.sep
    for row in SETUP_LINK_SPECS:
        if row.role == "publisher":
            continue
        link = os.path.join(HTTP_BASE, row.path)
        if link.startswith(tools_root) and not os.path.isdir(os.path.dirname(link)):
            # Offline analyzers are not deployed; setup leaves their links alone there (_analyzer_output_pairs).
            record(row.path, "不适用", "本机没有这个工具目录，setup 不建", True)
            continue
        record(row.path, *judge(link, canonical[row.path], row.kind), row.role == "optional")

    for row in SHARED_LINK_SPECS:
        found = sorted(glob.glob(os.path.join(glob.escape(HTTP_BASE), row.path)))
        if not found and "*" not in row.path and os.path.isdir(IMAGE_DIR):
            record(row.path, "缺失", "http/image 存在时 setup 建这条共享链接", True)
        for link in found:
            path = os.path.relpath(link, HTTP_BASE)
            if _shared_link_points_under_image(link):
                present = os.path.isdir(link) if row.kind == "dir" else os.path.isfile(link)
                state, detail = ("正确" if present else "目标缺失"), os.readlink(link)
            elif os.path.islink(link):
                state, detail = "指向别处", f"{os.readlink(link)}，应在 http/image 下"
            else:
                state, detail = "真实文件冲突", "同名的真实文件或目录"
            record(path, state, detail, True)
            if state == "正确":
                shared.append(f"{path} → {detail}")

    if project is not None:
        # R-016 §3.3: what the preparation step makes in the project.
        derived = dict.fromkeys(OUTPUT_DIRS, "dir")
        derived.update((row.target, row.kind) for row in SETUP_LINK_SPECS
                       if row.base == "project" and row.role == "prepared")
        derived["p2p.xlsx"] = "file"
        for name, kind in sorted(derived.items()):
            target = project / name
            if not (target.is_dir() if kind == "dir" else target.is_file()):
                problems.append(f"派生内容缺失：{project.name}/{name}（准备步骤负责建）")
        # R-016 §3.2: each real public-key directory holds one canonical link per non-empty project key.
        keys = sorted(os.path.basename(path) for path in glob.glob(os.path.join(glob.escape(str(project)), "*.pub"))
                      if os.path.isfile(path) and os.path.getsize(path) > 0)
        for directory in PUBLICKEY_DIRECTORIES:
            key_dir = os.path.join(HTTP_BASE, directory)
            if keys and (os.path.islink(key_dir) or not os.path.isdir(key_dir)):
                problems.append(f"{directory}：不是真实目录（4 个公钥目录都是真实目录）")
                continue
            for name in keys:
                path = directory + "/" + name
                record(path, *judge(os.path.join(key_dir, name), pointer_link_target(path, name), "file"), False)
            for link in sorted(glob.glob(os.path.join(glob.escape(key_dir), "*.pub"))):
                if os.path.islink(link) and os.path.basename(link) not in keys:
                    record(directory + "/" + os.path.basename(link), "多余",
                           "项目里没有这把 key，setup 会删掉这条链接", False)
        try:
            for item in read_project_input_links(project):
                inputs.append(f"{item.name} 来自链接 → {item.real_path}（链接原文 {item.link}）")
        except ValueError as exc:
            problems.append(f"用户链接输入：{exc}")

    return {"project": project, "pointer": pointer, "links": links, "problems": problems,
            "listed": listed, "shared": shared, "inputs": inputs}


def _measure_directory(descriptor, display, result):
    with os.scandir(descriptor) as entries:
        for entry in entries:
            relative = f"{display}/{entry.name}" if display else entry.name
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                result["unsafe"].append(f"{relative}: {exc}")
                continue
            if stat.S_ISLNK(metadata.st_mode):
                result["skipped_links"] += 1
            elif stat.S_ISREG(metadata.st_mode):
                if metadata.st_nlink != 1:
                    result["unsafe"].append(f"{relative}: hardlink count={metadata.st_nlink}")
                else:
                    result["bytes"] += metadata.st_size
                    result["files"] += 1
            elif stat.S_ISDIR(metadata.st_mode):
                child = -1
                try:
                    child = os.open(
                        entry.name,
                        os.O_RDONLY
                        | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                        | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=descriptor,
                    )
                    _measure_directory(child, relative, result)
                except OSError as exc:
                    result["unsafe"].append(f"{relative}: {exc}")
                finally:
                    if child >= 0:
                        os.close(child)
            else:
                result["unsafe"].append(f"{relative}: special file")


def measure_output_usage(project):
    """Measure 99-output-* trees via no-follow directory descriptors."""
    canonical = _require_project_contract(Path(project))
    result = {"bytes": 0, "files": 0, "skipped_links": 0, "unsafe": []}
    for child in sorted(canonical.iterdir(), key=lambda item: item.name.casefold()):
        if not child.name.startswith("99-output"):
            continue
        try:
            metadata = child.lstat()
        except OSError as exc:
            result["unsafe"].append(f"{child.name}: {exc}")
            continue
        if stat.S_ISLNK(metadata.st_mode):
            result["skipped_links"] += 1
            continue
        if not stat.S_ISDIR(metadata.st_mode):
            result["unsafe"].append(f"{child.name}: not a real directory")
            continue
        descriptor = -1
        try:
            descriptor = os.open(
                child,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            _measure_directory(descriptor, child.name, result)
        except OSError as exc:
            result["unsafe"].append(f"{child.name}: {exc}")
        finally:
            if descriptor >= 0:
                os.close(descriptor)
    return result


def _human_bytes(value):
    if value < 1024:
        return f"{value} B"
    for suffix in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024
        if value < 1024 or suffix == "TiB":
            return f"{value:.1f} {suffix}"
    raise AssertionError("unreachable")


def format_output_usage(project, usage):
    level = "WARN" if usage["bytes"] >= OUTPUT_USAGE_WARNING_BYTES else "INFO"
    message = (
        f"[{level}] {Path(project).name} 的 99-output-* 累计 "
        f"{_human_bytes(usage['bytes'])} / {usage['files']} files；"
        f"跳过 {usage['skipped_links']} 个链接。"
    )
    if usage["unsafe"]:
        message += " 未计入不安全对象：" + "；".join(usage["unsafe"])
    if level == "WARN":
        message += (
            f" 已超过容量提示阈值 {_human_bytes(OUTPUT_USAGE_WARNING_BYTES)}；"
            "本工具不会自动删除任何历史输出。"
        )
    return message


def discover_projects():
    """List only direct real children satisfying the runtime project contract."""
    active = None
    try:
        active = inspect_active_project()["project"]
    except ValueError:
        pass
    projects = []
    with os.scandir(HERE) as iterator:
        entries = sorted(iterator, key=lambda item: item.name.casefold())
    for entry in entries:
        if entry.name == "template" or entry.name.startswith("."):
            continue
        if not entry.is_dir(follow_symlinks=False):
            continue
        try:
            project = _require_project_contract(Path(entry.path))
            usage = measure_output_usage(project)
        except ValueError:
            continue
        projects.append({
            "name": project.name,
            "project": project,
            "active": project == active,
            "output_usage": usage,
        })
    return projects


def _print_active_status():
    """--status (R-016 §4.5): print inspect_active_project(); any problem raises ValueError, so main exits 1."""
    report = inspect_active_project()
    project = report["project"]
    if project is not None:
        print(_c(GREEN, f"[ACTIVE] {report['pointer']}"))
    counts = {}
    for state in report["links"].values():
        counts[state] = counts.get(state, 0) + 1
    print("[LINKS] " + "，".join(f"{state} {count}" for state, count in sorted(counts.items()))
          + "（发布器所有的 latest_yaml 不检查）")
    for line in report["shared"]:
        print(f"  [SHARED] {line}（共享，http/image 下）")
    for line in report["inputs"]:
        print(f"  [LINK-INPUT] {line}")
    for line in report["listed"]:
        print(f"  [LIST] {line}")
    for line in report["problems"]:
        print(_c(RED, f"  [ERROR] {line}"))
    if project is not None:
        try:
            print(format_output_usage(project, measure_output_usage(project)))
        except ValueError as exc:
            print(_c(YELLOW, f"[WARN] 无法安全统计 99-output-* 容量：{exc}"))
    if report["problems"]:
        raise ValueError(f"当前状态有 {len(report['problems'])} 个问题，见上方 [ERROR] 行")
    print(_c(GREEN, "[OK] activate-project 与链接规格表一致"))


def _print_active_status_json():
    """--status --json: emit structured read-only active project status."""
    report = inspect_active_project()
    project = report["project"]
    usage = None
    usage_error = None
    if project is not None:
        try:
            usage = measure_output_usage(project)
        except ValueError as exc:
            usage_error = str(exc)
    payload = {
        "mode": "status",
        "ok": len(report["problems"]) == 0,
        "project": project.name if project is not None else None,
        "project_dir": os.fspath(project) if project is not None else None,
        "pointer": report["pointer"],
        "links": report["links"],
        "shared": report["shared"],
        "inputs": report["inputs"],
        "listed": report["listed"],
        "problems": report["problems"],
        "output_usage": usage,
    }
    if usage_error:
        payload["output_usage_warning"] = usage_error
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return 0 if payload["ok"] else 1


def check_template():
    """R-016 §4.6 (B 方案): which fixed names of the link table template carries, by class.

    Read-only; no link is touched.  As if DAY0-Prepare/activate-project pointed at template, each project row's
    fixed name must be there as its kind; a link member counts when it leads to one (classified network files are created by setup).  Returns {"required": {...}, "prepared": {...}, "optional": {...}}, each
    mapping a fixed name to whether template has it.  Repository aliases and publisher rows name no project file.
    """
    report = {"required": {}, "prepared": {}, "optional": {}}
    for row in SETUP_LINK_SPECS:
        if row.base == "project" and row.role in report:
            role = "prepared" if row.target in {"p2p.xlsx", "eth.csv", "ib.csv", "nvsw.csv", "bcm.csv", "spx.csv", "minerva.csv"} else row.role
            path = os.path.join(TEMPLATE_DIR, row.target)
            report[role][row.target] = os.path.isdir(path) if row.kind == "dir" else os.path.isfile(path)
    return report


def _print_template_check(as_json=False):
    """--check-template: print check_template(); 0 when template has every required name, else 1."""
    if os.path.islink(TEMPLATE_DIR) or not os.path.isdir(TEMPLATE_DIR):
        if as_json:
            sys.stdout.write(json.dumps({
                "mode": "check-template",
                "ok": False,
                "template_dir": TEMPLATE_DIR,
                "error": f"template 不是真实目录：{TEMPLATE_DIR}",
            }, ensure_ascii=False, indent=2) + "\n")
            return 1
        print(_c(RED, f"[ERROR] template 不是真实目录：{TEMPLATE_DIR}"))
        return 1
    report = check_template()
    missing = sorted(name for name, present in report["required"].items() if not present)
    if as_json:
        sys.stdout.write(json.dumps({
            "mode": "check-template",
            "ok": len(missing) == 0,
            "template_dir": TEMPLATE_DIR,
            "required": report["required"],
            "prepared": report["prepared"],
            "optional": report["optional"],
            "missing_required": missing,
        }, ensure_ascii=False, indent=2) + "\n")
        return 0 if not missing else 1
    titles = {"required": "必需（缺了是错误）", "prepared": "准备步骤建（setup 会建，template 可以没有）",
              "optional": "可选（允许缺）"}
    for role, names in report.items():
        print(f"[{role.upper()}] {titles[role]}：template 有 {sum(names.values())}/{len(names)} 项")
        for name, present in sorted(names.items()):
            if role == "required":
                print(f"  [OK] {name}" if present else _c(RED, f"  [MISSING] {name}"))
            elif not present:
                print(f"  [ABSENT] {name}")
    if missing:
        print(_c(RED, f"[ERROR] template 缺必需项：{', '.join(missing)}"))
        return 1
    print(_c(GREEN, "[OK] template 不缺必需项"))
    return 0


def _print_project_list():
    projects = discover_projects()
    if not projects:
        print("[INFO] 未发现满足完整项目合同的目录")
        return
    for item in projects:
        marker = " [ACTIVE]" if item["active"] else ""
        print(f"{item['name']}{marker}")
        print("  " + format_output_usage(item["project"], item["output_usage"]))


def _print_project_list_json():
    projects = discover_projects()
    payload = {
        "mode": "list-projects",
        "ok": True,
        "projects": [
            {
                "name": item["name"],
                "project_dir": os.fspath(item["project"]),
                "active": item["active"],
                "output_usage": item["output_usage"],
            }
            for item in projects
        ],
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _select_p2p_readonly(project_path, p2p_file=None):
    """纯只读定位项目 P2P XLSX 工作簿（绝不移动、归档或改写任何文件）。"""
    canonical = project_path / "p2p.xlsx"
    if p2p_file is None and canonical.is_file() and canonical.stat().st_size > 0:
        return canonical
    return select_project_p2p_source(project_path, p2p_file)


def validate_project_static(proj_dir, *, p2p_file=None, switch_scope=None, strict=False):
    """REQ12: 纯只读、免锁、零磁盘写入静态体检器，单遍汇总返回全部错误与警告。"""
    project_path = Path(proj_dir).resolve()
    errors = []
    warnings = []
    checks = []

    def _add_check(section, errs, warns):
        clean_e = list(dict.fromkeys(str(m).strip() for m in errs if str(m).strip()))
        clean_w = list(dict.fromkeys(str(m).strip() for m in warns if str(m).strip()))
        checks.append({
            "section": section,
            "ok": len(clean_e) == 0,
            "errors": clean_e,
            "warnings": clean_w,
        })
        errors.extend(clean_e)
        warnings.extend(clean_w)

    prev_scope = _SWITCH_SCOPE
    try:
        globals()["_SWITCH_SCOPE"] = frozenset({switch_scope}) if switch_scope else None

        # 1) 项目输入链接校验
        try:
            read_project_input_links(project_path)
            _add_check("input_links", [], [])
        except (OSError, ValueError) as exc:
            _add_check("input_links", [str(exc)], [])

        csv_path = project_path / "02-devices_config.csv"
        global_path = project_path / "01-global.yaml"
        subnet_path = project_path / "02-dhcp-subnet_config.csv"
        families = _switch_families(os.fspath(csv_path))

        # 2) 01-global.yaml 语法、schema、锁定密码引号及 v3.1.22 新块契约
        global_data = None
        schema_version = 2
        dhcp_enabled = None
        ztp_enabled = None
        if not global_path.is_file():
            _add_check("01-global.yaml", [f"缺少必需全局配置文件：{global_path}"], [])
        else:
            g_errs, g_warns, global_data, detected_schema = _validate_global_common(os.fspath(global_path))
            if detected_schema is not None:
                schema_version = detected_schema
            if global_data is not None:
                for fam in ("eth", "ib", "nvl"):
                    if fam in families:
                        fe, fw = _validate_global_yaml(os.fspath(global_path), section_key=fam)
                        if fe[:len(g_errs)] == g_errs:
                            fe = fe[len(g_errs):]
                        if fw[:len(g_warns)] == g_warns:
                            fw = fw[len(g_warns):]
                        g_errs.extend(fe)
                        g_warns.extend(fw)
                aaa_e, aaa_w = _validate_global_aaa_and_project_refs(global_data, project_path, families)
                g_errs.extend(aaa_e)
                g_warns.extend(aaa_w)
                try:
                    mgmt = global_data["common"]["mgmt"]
                    raw_d = str(mgmt["dhcp-server"]["status"] or "").strip().casefold()
                    raw_z = str(mgmt["ztp"]["status"] or "").strip().casefold()
                    if raw_d not in {"enabled", "disabled"}:
                        g_errs.append("common.mgmt.dhcp-server.status 必须是 enabled 或 disabled")
                    if raw_z not in {"enabled", "disabled"}:
                        g_errs.append("common.mgmt.ztp.status 必须是 enabled 或 disabled")
                    if raw_d in {"enabled", "disabled"} and raw_z in {"enabled", "disabled"}:
                        dhcp_enabled = raw_d == "enabled"
                        ztp_enabled = raw_z == "enabled"
                        if not dhcp_enabled and ztp_enabled:
                            g_errs.append("DHCP disabled + ZTP enabled 是非法组合")
                except (KeyError, TypeError, AttributeError):
                    g_errs.append("01-global.yaml 缺少 common.mgmt.dhcp-server.status 或 common.mgmt.ztp.status")
            _add_check("01-global.yaml", g_errs, g_warns)

        # 3) 02-dhcp-subnet_config.csv 语法与地址规划
        if not os.path.lexists(subnet_path):
            _add_check("02-dhcp-subnet_config.csv", [f"缺少必需 DHCP 子网配置文件：{subnet_path}"], [])
        else:
            s_errs, s_warns = _validate_subnet_csv(
                subnet_path, dhcp_enabled=dhcp_enabled, ztp_enabled=ztp_enabled,
            )
            _add_check("02-dhcp-subnet_config.csv", s_errs, s_warns)

        # 4) 02-devices_config.csv（含短行补齐、BUG-12、REQ24 SN/initial-setup、ib.csv 对齐、别名表、子网覆盖及同子网异版本冲突）
        if not csv_path.is_file():
            _add_check("02-devices_config.csv", [f"缺少必需设备清单文件：{csv_path}"], [])
        else:
            d_errs, d_warns = _validate_eth_csv(os.fspath(csv_path))
            if "eth" in families and global_path.is_file() and schema_version == 2:
                mlag_e, mlag_w = _validate_v2_mlag_project(os.fspath(global_path), os.fspath(csv_path))
                d_errs.extend(mlag_e)
                d_warns.extend(mlag_w)
            try:
                _check_ib_csv_subset_readonly(project_path)
            except ValueError as exc:
                d_errs.append(str(exc))
            alias_file = project_path / device_identity.DEVICE_ALIASES_FILENAME
            if alias_file.is_file():
                try:
                    device_identity.read_device_aliases(alias_file, allow_missing=True, strict_header=True)
                except ValueError as exc:
                    d_errs.append(f"{device_identity.DEVICE_ALIASES_FILENAME} 无效：{exc}")
            cov_e, cov_w = _validate_subnet_coverage_and_mixed_spx(
                project_path,
                global_data,
                schema_version=schema_version,
                dhcp_enabled=dhcp_enabled,
                check_ip_coverage=True,
            )
            d_errs.extend(cov_e)
            d_warns.extend(cov_w)
            d_errs.extend(
                _validate_cumulus_template_and_lo_ip_for_validate(
                    project_path,
                    global_data,
                    schema_version=schema_version,
                )
            )
            _add_check("02-devices_config.csv", d_errs, d_warns)

        # 5) SSH 公钥文件
        pub_e, pub_w = [], []
        unused_empty = _unused_empty_pubkeys(os.fspath(project_path))
        for pub in sorted(glob.glob(os.path.join(os.fspath(project_path), "*.pub"))):
            label = os.path.basename(pub)
            if os.path.getsize(pub) == 0:
                if pub in unused_empty:
                    pub_w.append(f"{label} 大小为 0（未使用的旧占位文件）")
                elif strict:
                    pub_e.append(f"{label} 大小为 0（占位文件）")
                else:
                    pub_w.append(f"{label} 大小为 0（占位文件）")
            else:
                pe, pw = _validate_pubkey(pub)
                pub_e.extend(f"{label}: {m.strip()}" for m in pe)
                pub_w.extend(f"{label}: {m.strip()}" for m in pw)
        _add_check("ssh_pubkeys", pub_e, pub_w)

        # 6) p2p.xlsx 与 01-inventory.log 交叉检查及 unknown 样本高亮
        p2p_unknown = {
            "count": 0,
            "samples": [],
            "compressed": [],
            "by_sheet": {},
            "inventory_rules": None,
        }
        p2p_e, p2p_w = [], []
        try:
            selected_p2p = _select_p2p_readonly(project_path, p2p_file)
        except (OSError, P2PSelectionError) as exc:
            p2p_e.append(f"P2P 选择失败：{exc}")
            selected_p2p = None
        scanned_xlsx_realpaths: set[str] = set()
        if selected_p2p is not None:
            if selected_p2p.stat().st_size == 0:
                msg = f"p2p.xlsx → {selected_p2p.name} 大小为 0（占位文件）"
                (p2p_e if strict else p2p_w).append(msg)
            else:
                try:
                    scanned_xlsx_realpaths.add(os.path.realpath(selected_p2p))
                    import openpyxl
                    wb = openpyxl.load_workbook(selected_p2p, read_only=True, data_only=True)
                    try:
                        if not wb.sheetnames:
                            p2p_w.append(f"{selected_p2p.name}: xlsx 无工作表")
                        else:
                            p2p_e.extend(_validate_workbook_sn_text_cells_loaded(wb, selected_p2p.name))
                            p2p_w.extend(_cross_check_p2p_workbook_against_csv(wb, project_path))
                            p2p_unknown, unk_warns = _scan_p2p_unknown_devices(wb, project_path)
                            p2p_w.extend(unk_warns)
                    finally:
                        wb.close()
                except ImportError:
                    p2p_w.append("openpyxl 未安装，跳过 xlsx 检查")
                except Exception as exc:
                    p2p_e.append(f"xlsx 读取失败（{selected_p2p.name}）：{exc}")

        # OBS-4b (U7): Also scan any auxiliary device planning .xlsx workbooks in <project> or <project>/p2p
        extra_xlsx_candidates: list[Path] = []
        for scan_dir in (project_path, project_path / "p2p"):
            if not scan_dir.is_dir():
                continue
            for entry in sorted(scan_dir.glob("*.xlsx")):
                if entry.name.startswith("~$") or not entry.is_file() or entry.stat().st_size == 0:
                    continue
                real_p = os.path.realpath(entry)
                if real_p in scanned_xlsx_realpaths:
                    continue
                scanned_xlsx_realpaths.add(real_p)
                extra_xlsx_candidates.append(entry)
        for extra_xlsx in extra_xlsx_candidates:
            try:
                p2p_e.extend(validate_excel_sn_text_cells(extra_xlsx))
            except ImportError:
                break
            except Exception as exc:
                p2p_e.append(f"xlsx 读取失败（{extra_xlsx.name}）：{exc}")

        _add_check("p2p.xlsx", p2p_e, p2p_w)
    finally:
        globals()["_SWITCH_SCOPE"] = prev_scope

    return {
        "mode": "validate",
        "ok": len(errors) == 0,
        "project": project_path.name,
        "project_dir": os.fspath(project_path),
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "p2p_unknown_devices": p2p_unknown,
        "checks": checks,
    }


def _run_validate_mode(args):
    """执行 REQ12 --validate 只读体检，支持文本与 --json 双输出格式。"""
    as_json = bool(getattr(args, "json", False))
    try:
        resolved_proj = project_loader.resolve_project_dir(
            cli_project=args.project,
            caller_file=__file__,
            http_root=HTTP_BASE,
        )
    except project_loader.ProjectResolutionError as exc:
        if as_json:
            sys.stdout.write(json.dumps({
                "mode": "validate",
                "ok": False,
                "project": args.project,
                "project_dir": None,
                "error_count": 1,
                "warning_count": 0,
                "errors": [str(exc)],
                "warnings": [],
                "p2p_unknown_devices": {"count": 0, "samples": [], "compressed": [], "by_sheet": {}, "inventory_rules": None},
                "checks": [],
            }, ensure_ascii=False, indent=2) + "\n")
        else:
            print(_c(RED, f"[ERROR] {exc}"))
        return 1

    report = validate_project_static(
        resolved_proj,
        p2p_file=getattr(args, "p2p_file", None),
        switch_scope=getattr(args, "switch_scope", None),
        strict=bool(getattr(args, "strict", False)),
    )
    if as_json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return 0 if report["ok"] else 1

    print(f"── REQ12 项目静态体检（纯只读）：{report['project']} ({report['project_dir']}) ──")
    for chk in report["checks"]:
        sec = chk["section"]
        if chk["errors"] or chk["warnings"]:
            color = RED if chk["errors"] else YELLOW
            print(_c(color, f"  [{sec}]"))
            for item in chk["errors"]:
                print(_c(RED, f"    [ERR] {item}"))
            for item in chk["warnings"]:
                print(_c(YELLOW, f"    [WRN] {item}"))
        else:
            print(_c(GREEN, f"  [OK]  {sec}"))

    unk = report["p2p_unknown_devices"]
    if unk["count"] > 0:
        print(_c(
            YELLOW,
            f"\n  [HIGHLIGHT] p2p.xlsx 落入 unknown 分类设备共 {unk['count']} 台"
            f"（样本：{', '.join(unk['samples'])}）",
        ))

    if report["ok"]:
        suffix = f"（含 {report['warning_count']} 个警告）" if report["warning_count"] else ""
        print(_c(GREEN, f"\n[OK] 静态体检通过，0 个错误{suffix}"))
        return 0
    print(_c(RED, f"\n[FAIL] 静态体检发现 {report['error_count']} 个错误、{report['warning_count']} 个警告"))
    return 1


def _parse_args(argv=None):
    parser = cli_args.create_parser(
        description=("校验并激活一个 DAY0 项目：让 DAY0-Prepare/activate-project 指向它，并核对树里经这个指针的"
                     "固定链接（R-016）。分 6 步，每一步都能重复执行，出了问题就重跑：校验不通过以 2 退出、"
                     "什么都不改；准备目标项目出错以 1 退出、不切换；之后的错误以 1 退出、已经切换。"
                     "已有链接直接替换（打印旧目标 → 新目标）；同名真实文件或目录只报错、不删；"
                     "不往项目里指向项目外的链接里写。切换那一刻正在运行的工具，结果不保证。"),
        epilog="完整、受支持的操作流程见仓库根目录 user-manual.html 与 docs/scripts/README.md。",
    )
    parser.add_argument(
        "project_pos",
        nargs="?",
        metavar="project",
        help=(
            "DAY0-Prepare 的直接子目录（项目名或目录路径）。"
            "取值格式：真实目录名或路径（不能是 template）。"
            "未传时只读 --validate 默认检查当前激活项目。约束：与 -p/--project 互斥。"
        ),
    )
    cli_args.add_project_arg(parser, dest="project_opt")
    discovery = parser.add_mutually_exclusive_group()
    discovery.add_argument(
        "--status",
        action="store_true",
        help="只读、不拿锁：报告 activate-project 指针、链接规格表逐行状态和项目派生内容。取值格式：布尔开关。默认关闭。约束：有问题时退出码 1，可配合 --json。",
    )
    discovery.add_argument(
        "--check-template",
        action="store_true",
        help="只读：检查 DAY0-Prepare/template 是否具备链接规格表要求的全部必需固定名。取值格式：布尔开关。默认关闭。约束：缺必需项时退出码 1，可配合 --json。",
    )
    discovery.add_argument(
        "--list-projects",
        action="store_true",
        help="只读列出满足完整项目合同的 DAY0 项目及输出目录占用。取值格式：布尔开关。默认关闭。约束：不修改任何文件，可配合 --json。",
    )
    discovery.add_argument(
        "--validate",
        action="store_true",
        help=(
            "REQ12 纯只读静态体检：一次性检查 01-global.yaml、02-devices_config.csv、02-dhcp-subnet_config.csv、"
            "同子网异版本纯 SN 冲突与 p2p.xlsx unknown 样本。"
            "取值格式：布尔开关。默认关闭（省略项目名时自动检查当前激活项目）。"
            "约束：不抢部署锁、不跑单测、不改磁盘文件；存在错误时返回非零退出码，可配合 --json。"
        ),
    )
    cli_args.add_json_arg(
        parser,
        help_extra="仅适用于 --status、--check-template、--list-projects、--validate 四种只读模式。",
    )
    parser.add_argument(
        "--create",
        action="store_true",
        help="只从模板初始化一个尚不存在的新项目并退出，不创建或切换运行时链接。取值格式：布尔开关。默认关闭。约束：目标目录已存在时报错退出。",
    )
    parser.add_argument(
        "--host-role",
        choices=("workstation", "management-server"),
        help="声明当前主机角色。可选值：workstation（工作站）；management-server（管理服务器）。Darwin 默认 workstation；Linux 写入操作必须显式指定。约束：只读检查无需此参数。",
    )
    cli_args.add_yes_arg(
        parser,
        dest="auto_yes",
        help_extra="跨项目切换和发布指针（latest、latest_yaml）替换时不再交互询问。",
    )
    parser.add_argument(
        "--confirm-project-switch",
        action="store_true",
        help="确认跨项目切换（同 -y/--yes 的切换授权语义，供 11-load.py 委派调用）。取值格式：布尔开关。默认关闭。约束：不跳过输入校验错误。",
    )
    parser.add_argument(
        "--allow-validation-warnings",
        action="store_true",
        dest="allow_validation_warnings",
        help=(
            "允许在存在非致命输入校验告警/可绕过校验问题时继续准备目标项目并切换链接。"
            "取值格式：布尔开关。默认关闭（遇校验错误以 2 退出）。约束：独立于 -y/--yes，不可用于只读模式。"
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        dest="legacy_force",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="将 0 字节空公钥、空 XLSX 与空共享镜像占位文件视为错误而非警告。取值格式：布尔开关。默认关闭。约束：部署上线前严格核验时启用。",
    )
    parser.add_argument(
        "--no-upgrade",
        action="store_true",
        help="跳过检查与发布 http/image 共享升级镜像（供 load --no-upgrade 委派使用）。取值格式：布尔开关。默认检查并发布镜像。约束：仅影响共享镜像链接步骤。",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="只预览将执行的目录、文件与软链接操作，不实际写入磁盘。取值格式：布尔开关。默认关闭。约束：不修改任何项目或仓库状态。",
    )
    parser.add_argument(
        "--p2p-file",
        help="指定项目根目录或 p2p/ 子目录下的 P2P XLSX 工作簿文件名。取值格式：XLSX 文件名字符串。默认自动选择唯一或最新工作簿。约束：存在多份工作簿消除歧义时使用。",
    )
    parser.add_argument(
        "--switch",
        choices=("eth", "ib", "nvl"),
        dest="switch_scope",
        help="只严格校验指定交换机网络族的 global 配置段。可选值：eth；ib；nvl。默认按 02-devices_config.csv 中实际出现的设备类型推断。约束：不影响 common 公共段校验。",
    )
    arguments = sys.argv[1:] if argv is None else argv
    if any(item == "--csv-dir" or item.startswith("--csv-dir=") for item in arguments):
        parser.error("--csv-dir 已退役（R-016 Q1）：在项目里建 02-devices_config.csv → 外部文件 的链接代替"
                     "（R-014 第 3 条）")
    args = parser.parse_args(argv)
    if args.project_pos is not None and args.project_opt is not None:
        parser.error("位置参数 project 与 -p/--project 不能同时指定")
    args.project = args.project_opt if args.project_opt is not None else args.project_pos
    args.force = bool(args.allow_validation_warnings or args.legacy_force)
    args.allow_validation_warnings = args.force

    if args.status or args.list_projects or args.check_template:
        if args.project is not None or any((
            args.create, args.auto_yes, args.confirm_project_switch,
            args.force, args.strict, args.dry_run, args.p2p_file,
            args.host_role, getattr(args, "no_upgrade", False), getattr(args, "switch_scope", None),
        )):
            parser.error("--status/--list-projects/--check-template 是独立只读动作，不能组合变更参数")
    elif args.validate:
        if any((
            args.create, args.auto_yes, args.confirm_project_switch,
            args.force, args.dry_run, args.host_role, getattr(args, "no_upgrade", False),
        )):
            parser.error("--validate 是纯只读静态体检动作，不能组合变更参数")
    else:
        if args.json:
            parser.error("--json 仅支持只读模式（--status / --check-template / --list-projects / --validate）")
        if args.project is None:
            parser.error("必须指定 project（或 -p/--project），或使用 --status/--list-projects/--check-template/--validate")
    return args


def _setup_operator(proj_dir, *, server_delegated, euid=None, environ=None, getpwuid=None, getpwnam=None,
                    stat=None):
    """I-006 for a standalone setup (v3.1.3 guide 8.2, 8.4 #1): None runs as before, else a Resolution or "refuse".

    load's server-delegated child, the supervisor (Docker) backend and every non-root run are unchanged and
    never import operator_identity.  A root run prints operator_identity's identity line; a refusal prints
    [ERROR] and returns "refuse"; root acting for the project's operator returns the represent Resolution.
    The keyword inputs pass through to operator_identity.resolve_operator (tests play root through them).
    """
    environ = os.environ if environ is None else environ
    if server_delegated or environ.get(RUNTIME_BACKEND_ENV, "systemd") != "systemd":
        return None
    if (os.geteuid() if euid is None else euid) != 0:
        return None
    import operator_identity
    if (
        stat is None
        and not os.path.exists(proj_dir)
        and "SUDO_USER" not in environ
        and os.path.isdir(HTTP_BASE)
    ):
        identity = operator_identity.resolve_tree_operator(
            HTTP_BASE, euid=euid, environ=environ, getpwuid=getpwuid, getpwnam=getpwnam,
        )
    else:
        identity = operator_identity.resolve_operator(
            proj_dir, euid=euid, environ=environ, getpwuid=getpwuid, getpwnam=getpwnam, stat=stat,
        )
    print(identity.banner)
    if identity.refusal is not None:
        print(_c(RED, f"[ERROR] {identity.refusal}"))
        return "refuse"
    return identity if identity.action == "represent" else None


def _project_entry_names(proj_dir):
    """Project-relative names of everything under proj_dir, links not followed; empty when it is absent."""
    names = set()
    for current, directories, files in os.walk(proj_dir):
        relative = os.path.relpath(current, proj_dir)
        names.update(name if relative == "." else os.path.join(relative, name) for name in (*directories, *files))
    return names


def _load_module():
    """Load 11-load.py once (its name has hyphens) for its operator handover, as its _setup_module loads setup."""
    import importlib.util
    path = os.path.join(HERE, "11-load.py")
    name = f"_http_setup_load_{abs(hash(os.path.realpath(path)))}"
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def _hand_to_operator(proj_dir, names):
    """Hand ``names`` (created this run) to the operator with v3.1.2 load's one implementation (O11 ②④)."""
    _load_module()._hand_new_entries_to_operator(Path(proj_dir), sorted(names), _OPERATOR)


def _main_locked(args):
    global _P2P_FILE, _OPERATOR
    _P2P_FILE = args.p2p_file

    proj = args.project
    if not os.path.isabs(proj):
        # 去掉用户误带的 "DAY0-Prepare/" 前缀，避免二次拼接
        here_name = os.path.basename(HERE)
        if proj.startswith(here_name + os.sep) or proj.startswith(here_name + "/"):
            proj = proj[len(here_name) + 1:]
        proj = os.path.join(HERE, proj)
    # N4 (R-016 §4.2 细节): only a direct subdirectory of DAY0-Prepare, under the one-level name the pointer
    # will hold (project_contract.active_project_dir), and never template.
    proj = os.path.normpath(proj)
    name = os.path.basename(proj)
    if (os.path.realpath(os.path.dirname(proj)) != os.path.realpath(HERE)
            or name.startswith(".") or name in ACTIVE_PROJECT_EXCLUDED_NAMES):
        print(_c(RED, "[ERROR] 项目只接受 DAY0-Prepare 的直接子目录（不能是 "
                      f"{'、'.join(sorted(ACTIVE_PROJECT_EXCLUDED_NAMES))} 或以 . 开头的名字）：{args.project}"))
        return 2
    proj_dir = os.path.join(os.path.realpath(HERE), name)
    if os.path.lexists(proj_dir) and not stat.S_ISDIR(os.lstat(proj_dir).st_mode):
        print(_c(RED, f"[ERROR] 项目必须是 DAY0-Prepare 下的真实目录，不能是链接或文件：{proj_dir}"))
        return 2
    # I-006 (v3.1.3 guide 8.4 #2): the identity is decided once, under the deployment lock, before any write.
    operator = _setup_operator(proj_dir, server_delegated=getattr(args, "_server_delegated", False))
    if operator == "refuse":
        return 1
    _OPERATOR = operator
    # Root acting for the operator: what this run creates in the project goes to the operator (8.4 #5).
    handing = _OPERATOR is not None and not _DRY_RUN
    existing = _project_entry_names(proj_dir) if handing else set()
    if not os.path.isdir(proj_dir):
        if not getattr(args, "create", False):
            print(_c(
                RED,
                f"[ERROR] 项目目录不存在：{proj_dir}；"
                "请核对拼写，或显式使用 --create 只初始化新项目",
            ))
            return 1
        try:
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] mkdir {proj_dir}"))
            else:
                os.makedirs(proj_dir, exist_ok=False)
                print(_c(GREEN, f"[MKDIR] 项目目录已创建：{proj_dir}"))
                if handing:
                    _hand_to_operator(proj_dir, [""])   # so the operator's child can write in it
            _initialize_project_from_template(proj_dir)
            _prepare_import_configs_dirs(proj_dir)
            _prepare_laptop_public_key(proj_dir)
            if _DRY_RUN:
                print(_c(
                    CYAN,
                    "[DRY] 实际 --create 将初始化项目后退出，不会激活或切换任何链接",
                ))
            else:
                print(_c(
                    GREEN,
                    f"[CREATED] 项目已创建但未激活：{proj_dir}",
                ))
                print(_c(
                    CYAN,
                    "请补齐并验证项目输入，然后不带 --create 再次运行 01-a-setup.py。",
                ))
        finally:
            if handing:
                _hand_to_operator(proj_dir, _project_entry_names(proj_dir) - existing)
        return 0
    if getattr(args, "create", False):
        print(_c(
            RED,
            f"[ERROR] --create 只接受不存在的项目；目录已经存在：{proj_dir}",
        ))
        return 1

    # A restored project's local commit must be durable before stopping a
    # monitor or entering setup's steps. Recheck in setup() for callers that
    # bypass this CLI entry point.  Both are step 1 validation: exit 2.
    try:
        require_project_eligible(Path(proj_dir))
        _require_r22_subnet_input(proj_dir)
    except ValueError as exc:
        raise _TargetInvalid(str(exc)) from exc
    if not _DRY_RUN and args.host_role == "management-server":
        stop_native_ztp_monitors(HTTP_BASE)
    try:
        if getattr(args, "_server_delegated", False):
            setup(proj_dir, server_delegated=True)
        else:
            setup(proj_dir)
    finally:
        if handing:
            _hand_to_operator(proj_dir, _project_entry_names(proj_dir) - existing)
    return 0


def main(argv=None):
    global _AUTO_YES, _DRY_RUN, _FORCE, _STRICT, _CONFIRM_PROJECT_SWITCH
    global _SWITCH_SCOPE, _NO_UPGRADE, _LAPTOP_KEY_OPTIONAL, _IN_MAIN_CLI

    args = _parse_args(argv)
    try:
        import tools.exec_trace as _exec_trace
        _exec_trace.install_entrypoint_trace(
            __file__,
            [__file__, *(sys.argv[1:] if argv is None else argv)],
            http_root=HTTP_BASE,
        )
    except Exception:
        pass
    use_json = bool(getattr(args, "json", False))
    if getattr(args, "validate", False):
        return _run_validate_mode(args)
    if getattr(args, "check_template", False):
        return _print_template_check(as_json=True) if use_json else _print_template_check()
    if getattr(args, "status", False) or getattr(args, "list_projects", False):
        try:
            if getattr(args, "status", False):
                if use_json:
                    return _print_active_status_json()
                _print_active_status()
            else:
                if use_json:
                    _print_project_list_json()
                else:
                    _print_project_list()
            return 0
        except (OSError, RuntimeError, ValueError) as exc:
            if use_json:
                sys.stdout.write(
                    json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2) + "\n"
                )
            else:
                print(_c(RED, f"[ERROR] 只读项目发现失败：{exc}"))
            return 1
    # Resolve role before acquiring a writer lock, creating a project, or
    # entering either the ordinary or the private delegated key path.
    host_os = platform.system().casefold()
    if host_os == "darwin":
        if getattr(args, "host_role", None) not in (None, "workstation"):
            print(_c(RED, "[ERROR] Darwin host role must be workstation"))
            return 1
        args.host_role = "workstation"
    elif host_os == "linux":
        if getattr(args, "host_role", None) is None:
            print(_c(RED, "[ERROR] Linux requires explicit --host-role before any write"))
            return 1
    else:
        print(_c(RED, f"[ERROR] unsupported host role platform: {host_os}"))
        return 1
    _DRY_RUN = args.dry_run
    _AUTO_YES = args.auto_yes
    _FORCE = args.force
    _STRICT = args.strict
    _NO_UPGRADE = bool(getattr(args, "no_upgrade", False))
    _CONFIRM_PROJECT_SWITCH = args.confirm_project_switch
    _SWITCH_SCOPE = (
        frozenset({args.switch_scope}) if getattr(args, "switch_scope", None) else None
    )
    key_mode = os.environ.get("HTTP_SETUP_KEY_MODE", "")
    if key_mode not in ("", "server-delegated", "server-delegated-native"):
        print(_c(RED, "[ERROR] invalid private setup key-preparation mode"))
        return 1
    # R-035/P053: server-delegated-native is load's Native management child; both delegated values share
    # every check below and differ only in _LAPTOP_KEY_OPTIONAL.
    delegated = key_mode != ""
    _LAPTOP_KEY_OPTIONAL = key_mode == "server-delegated-native"
    if delegated and (
        args.create or args.dry_run or not args.confirm_project_switch
        or not os.environ.get(LOCK_FD_ENV)
    ):
        print(_c(RED, "[ERROR] server-delegated setup requires the inherited deployment lock and load confirmation"))
        return 1
    if delegated != (args.host_role == "management-server"):
        print(_c(RED, "[ERROR] host role contradicts delegated setup key mode"))
        return 1
    args._server_delegated = delegated
    try:
        with deployment_lock(HTTP_BASE, dry_run=_DRY_RUN):
            _IN_MAIN_CLI = True
            try:
                return _main_locked(args)
            finally:
                _IN_MAIN_CLI = False
    except _TargetInvalid as exc:
        print(_c(RED, f"[ERROR] 目标项目校验失败：{exc}"))
        return 2
    except (DeploymentLockError, RuntimeContractError, ValueError) as exc:
        print(_c(RED, f"[ERROR] 部署/Monitor 写前保护失败：{exc}"))
        return 1


if __name__ == "__main__":
    # Private child entry of a root setup acting for the project's operator (I-006); not an option of main.
    if sys.argv[1:2] == ["--_prepare-laptop-key"]:
        raise SystemExit(_laptop_key_child(sys.argv[2:]))
    raise SystemExit(main())
