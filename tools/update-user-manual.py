#!/usr/bin/env python3
"""Generate the slimmed operator file and CLI reference in user-manual.html (v3.1.22 REQ14 / REQ23)."""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
import html
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import warnings


ROOT = Path(__file__).resolve().parents[1]
MANUAL = ROOT / "user-manual.html"
FILE_BEGIN = "        <!-- BEGIN GENERATED USER MANUAL FILE CATALOG -->"
FILE_END = "        <!-- END GENERATED USER MANUAL FILE CATALOG -->"
SCRIPT_BEGIN = "        <!-- BEGIN GENERATED USER MANUAL SCRIPT REFERENCE -->"
SCRIPT_END = "        <!-- END GENERATED USER MANUAL SCRIPT REFERENCE -->"
SCRIPT_SUFFIXES = {".py", ".sh", ".cgi"}

# Map `cli_args.add_<key>_arg` helper names -> (default_flags, no_short_flags)
CLI_ARGS_HELPER_FLAGS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "add_project_arg": (("-p", "--project"), ("--project",)),
    "add_expect_project_arg": (("--expect-project",), ("--expect-project",)),
    "add_project_dir_arg": (("--project-dir",), ("--project-dir",)),
    "add_deployment_scope_arg": (("--deployment-scope",), ("--deployment-scope",)),
    "add_ztp_monitor_scope_arg": (("--ztp-monitor-scope",), ("--ztp-monitor-scope",)),
    "add_scope_arg": (("--scope",), ("--scope",)),
    "add_device_type_arg": (("--device-type",), ("--device-type",)),
    "add_component_type_arg": (("--component-type",), ("--component-type",)),
    "add_devices_arg": (("--devices",), ("--devices",)),
    "add_devices_file_arg": (("--devices-file",), ("--devices-file",)),
    "add_inventory_rules_arg": (("--inventory-rules",), ("--inventory-rules",)),
    "add_jobs_arg": (("--jobs",), ("--jobs",)),
    "add_connect_timeout_arg": (("--connect-timeout",), ("--connect-timeout",)),
    "add_since_minutes_arg": (("--since-minutes",), ("--since-minutes",)),
    "add_monitor_interval_arg": (("--monitor-interval",), ("--monitor-interval",)),
    "add_yes_arg": (("-y", "--yes"), ("--yes",)),
    "add_output_dir_arg": (("--output-dir",), ("--output-dir",)),
    "add_output_file_arg": (("-o", "--output"), ("--output",)),
    "add_json_arg": (("--json",), ("--json",)),
}

# Retired aliases skipped when co-registered alongside their canonical REQ23 flag
RETIRED_CO_REGISTERED_FLAGS = frozenset({
    "-v", "--verbose", "--csv", "--devices-config", "--max-workers",
    "--ssh-timeout", "--since", "--ztp-monitor-interval", "--type", "--force",
    "--legacy-columns", "--exit-on-complete", "--generate-json-only",
    "--strict-lldp", "--device-aliases", "--eth-info", "--bond0-ip",
    "--xlsx-output", "--node", "--finish-transaction", "--full-workspace",
    "--include-images", "--include-apps", "--include-firmware", "--max-file-size-mib",
})

VALIDATION_ENTRYPOINTS = frozenset({
    "test_cases/run_related_tests.py",
    "test_cases/run_vm_validation.py",
    "test_cases/validation_unittest.py",
    "test_cases/audit_public_tree.py",
})

TEST_CASES_MAINTAINED_DOCS = VALIDATION_ENTRYPOINTS | frozenset({
    "test_cases/README.md",
    "test_cases/CHANGE_AWARE_TESTING.md",
    "test_cases/CASE_TEMPLATE.md",
    "test_cases/REAL_ENVIRONMENT.md",
    "test_cases/script_test_manifest.json",
    "test_cases/script_test_approved_hashes.json",
    "test_cases/full_shard_plan.json",
    "test_cases/user_manual_contract.json",
})

INTERNAL_LIBRARY_BASENAMES = frozenset({
    "__init__.py", "_package_common.py", "alias_extractor.py",
    "bringup_family_ibsw.py", "bringup_family_ufm.py", "bringup_state.py",
    "cli_args.py", "collection_archive.py", "collection_ufm_run_binding.py",
    "config_sync_authority.py", "control_auth.py", "credentials_fd.py",
    "cumulus_aaa.py", "deployment_lock.py", "deployment_prewrite_guard.py",
    "device_identity.py", "devices_csv.py", "dhcp_runtime_inventory.py",
    "dynamic_air_inventory.py", "environment_probe.py", "etc_hosts.py",
    "fleet_distribution.py", "fleet_engine.py", "fleet_fetch_helper.py",
    "fleet_link.py", "fleet_probe.py", "fleet_ssh.py", "fs_atomic.py",
    "h4_host_role.py", "hostname_ranges.py", "ib_bringup_runtime_guard.py",
    "ib_topology_provenance.py", "ibsw_device.py", "ibsw_upgrade_access.py",
    "ibsw_upgrade_component.py", "ibsw_upgrade_contract.py",
    "ibsw_upgrade_executor.py", "ibsw_upgrade_observer.py",
    "ibsw_upgrade_schedule.py", "infra_components.py", "inventory_subset.py",
    "issue_tracker_activity_source.py", "issue_tracker_cycle_source.py",
    "load_invocation.py", "load_record_store.py", "log_rotation.py",
    "login_path.py", "mini_inventory_scope.py", "ntp_servers.py",
    "ntpb_eth_merge.py", "nvue_normalizer.py", "operator_identity.py",
    "os_image_transfer.py", "p2p_project_rules.py", "p2p_standardize.py",
    "project_contract.py", "project_loader.py", "project_pointer.py",
    "sample_links.py", "spx_integration.py", "ssh_key_preparation.py",
    "switch_collection_gate.py", "switch_status_xlsx.py",
    "topology_miswire_attribution.py", "topology_rules.py",
    "ubuntu24_host.py", "ztp_service_runtime.py",
    "_bounded_process.py", "_bounded_process_launcher.py",
})

NON_OPERATOR_RUNTIME_SCRIPTS = frozenset({
    "docker/entrypoint.py",
    "docker/healthcheck.py",
    "ethernet/monitor/post-collect.py",
    "infiniband/monitor/post-collect.py",
    "nvlink/monitor/post-collect.py",
    "ethernet/monitor/sw-info.sh",
    "ethernet/monitor/sw-link.sh",
    "infiniband/monitor/sw-info.sh",
    "infiniband/monitor/sw-link.sh",
    "nvlink/monitor/sw-info.sh",
    "nvlink/monitor/sw-link.sh",
    "infiniband/monitor/ufm-info.sh",
    "infiniband/monitor/ufm-ibdiagnet.sh",
    "infiniband/bringup/xdr-upgrade/ibsw-check.sh",
    "infiniband/bringup/xdr-upgrade/upgrade-component.sh",
    "infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh",
    "ztp/templates/ztp-bootstrap.sh",
})

RUNTIME_PATTERNS = (
    (
        "DAY0-Prepare/<project>/",
        "项目部署输入与项目级生成结果。01-global、devices/subnet CSV、04-host-interfaces.csv、fabricstudio/、P2P 和策略是输入；"
        "99-output-*、marker、receipt 与 latest 链接由事务生成，禁止手工拼接。",
    ),
    (
        "DAY0-Prepare/activate-project",
        "活动项目指针：符号链接，指向当前激活的 DAY0 项目目录；由 01-a-setup.py 建立和切换，02-unsetup.py 删除，"
        "树里的受管链接都经它解析到项目。被 .gitignore 忽略，不进归档或镜像。",
    ),
    (
        "**/project-files",
        "REQ19 受管脚本目录下的单条活动项目软链（指向 DAY0-Prepare/activate-project），支持脚本免参直接运行与查看项目输入；"
        "严禁出现在 Apache Alias 公开目录内，02-unsetup.py 同步清理。",
    ),
    (
        "image/*",
        "共享交换机 OS、UFM、NetQ 等大制品。通用 Docker 模式下双路径强制 :ro 内核级只读挂载；必须按平台、版本、大小和 SHA-256 管理。",
    ),
    (
        "apps/ubuntu-24.04/<arch>/",
        "Ubuntu 24.04 离线 APT 仓库，按 amd64/arm64 分架构；repository.meta、Packages、Packages.gz 和依赖闭包必须一致。",
    ),
    (
        "outputs/*",
        "本机生成的交付表格、审计报告和 review evidence。用于人工交付或复核，不是运行态部署输入。",
    ),
    (
        "download/*",
        "管理服务器 tar-for-download.py 导出的全景项目归档暂存区。交由 import-from-download.py 校验 archive-manifest.json 后导入。",
    ),
    (
        "package-imports/*",
        "download 导入后的 review 快照和 import report。保留来源身份用于比较，不能直接作为生产发布根。",
    ),
    (
        "firmware/*",
        "交换机/平台固件 payload（BIOS/CPLD 等）。通用 Docker 模式下双路径强制 :ro 只读挂载，按受控流程校验交付。",
    ),
    (
        "monitor/status/*",
        "采集 worker、持续任务、冷却、请求队列与状态 JSON。由锁和 worker 管理；浏览器刷新不会主动重采设备。",
    ),
    (
        "test_cases/test_*.py",
        "开发与全量门禁回归测试模块（含测试夹具），仅在开发工作树由 run_related_tests.py 执行，不进入生产部署，亦不在本手册逐条展开。",
    ),
    (
        "ztp/tools/spx_config/*",
        "原样零修改引入的 Fabric Studio 双网（SPX + ETH site_network）离线配置生成引擎包，由 ztp/tools/spx_integration.py / 11-load.py 调用。",
    ),
)

TOP_LEVEL_PURPOSE = {
    ".github": "GitHub CI、公开仓库维护与贡献说明",
    "DAY0-Prepare": "项目创建、1 秒静态校验（--validate）、统一 load、监控与 unload 生命周期",
    "docker": "Ubuntu 24.04 通用容器入口、健康检查与 Supervisor 配置",
    "docs": "架构、部署与迁移、运维、参考与验证文档",
    "ethernet": "Ethernet 拓扑数据、主机信息辅助采集与交换机监控",
    "examples": "不含客户秘密的公开项目示例",
    "host-tools": "宿主机通用容器生命周期部署入口 deploy.sh",
    "infiniband": "InfiniBand 采集、分析、初始化与一站式开局升级",
    "infra": "Native 基础设施、Apache 动态白名单与离线依赖管理",
    "monitor": "Switch/Link/ZTP 网页、collector-cron.py 统一采集编排、CGI、worker 与工单同步",
    "nvlink": "NVLink/NVOS 交换机采集、单层接力升级与 NMX 集群开局",
    "test_cases": "全量测试门禁、公开树审计、VM 只读验收与真机验证卡片",
    "tools": "热修、体检、全景备份导入、BCM 同步、诊断、密码与拓扑分析工具",
    "ztp": "设备 bootstrap（MAC/SN 三态核验）、配置生成、DHCP、手工 ZTP 与配置备份",
}

FILE_PURPOSE_OVERRIDES = {
    ".dockerignore": "通用 Docker 构建上下文排除合同，防止项目数据、测试、凭据和运行输出进入镜像。",
    ".gitattributes": "Git 文本属性和换行规范；不承担秘密脱敏或加密。",
    ".gitignore": "公开仓库边界，隔离客户项目、**/project-files、生成物、运行状态、凭据和大制品。",
    "AGENTS.md": "仓库级测试治理合同，规定 tests-first、direct/workflow、manifest、full proof 与真机证据要求。",
    "Dockerfile": "Ubuntu 24.04 linux/amd64 通用 HTTP-ZTP 容器镜像定义，固定运行依赖与成对鉴权模块。",
    "README.md": "仓库首页与受支持入口索引，帮助用户先选择 Native 或通用 Docker 生命周期。",
    "user-manual.html": "可离线打开、支持卡片级搜索与关键词高亮的版本化网页用户手册。",
    "index.html": "HTTP 文档入口页，链接 Switch Status、ZTP Status、User Manual 及可选 Fabric Studio Web 入口。",
    "PUBLIC_REPOSITORY.md": "公开仓库内容、敏感信息和发布边界说明。",
    "SECURITY.md": "安全报告、凭据、制品和漏洞处理要求。",
    "requirements-dev.txt": "开发和测试依赖清单，不是管理服务器运行时安装清单。",
    "host-tools/deploy.sh": "Ubuntu 24.04 通用容器唯一宿主入口（up/load/status/health/restart/archive/unload/down/logs），强制双路径 :ro 挂载与宿主 load 回执。",
    "tools/hotfix.py": "Native 模式轻量单入口热修工具，全批预检、备份原子替换并按静态四类消费者与在途队列保护提示生效。",
    "tools/http-doctor.py": "纯只读全局状态体检工具，一屏输出活动项目漂移、服务/worker 心跳、持续采集状态、持锁 PID 与 venv 健康度。",
    "tools/bcm-device-sync.py": "REQ26 BCM 设备接口增量拉取与离线导入工具，幂等维护 8 列 04-host-interfaces.csv。",
    "monitor/collector-cron.py": "三网统一 Python 采集编排器（15s/10s 轮询取回、局部 --devices 保真归档、UFM HA 与在线同步门禁）。",
    "nvlink/bringup/nmx-setup/nmx-setup.py": "NVLink 交换机机柜级 NMX-C/NMX-T 集群发现与首节点 fm_config 初始化工具。",
    "infra/requirements-issue-tracker-engine.txt": "在线工单同步引擎 cabletracker-v3.0 的锁定 Python 依赖清单。",
    "test_cases/script_test_manifest.json": "生产脚本到 direct 测试、workflow 和 canonical target 的影响矩阵。",
    "test_cases/script_test_approved_hashes.json": "正式 runner 成功后原子更新的批准字节身份；禁止手工编辑。",
    "test_cases/full_shard_plan.json": "两阶段并行分片全量回归的车道分配与运行时基线合同。",
    "test_cases/REAL_ENVIRONMENT.md": "无法在本机安全自动化的 VM、AIR、通用 Docker、服务和物理设备验收案例。",
    "test_cases/CASE_TEMPLATE.md": "新增真机/破坏性验证案例时必须填写的证据模板。",
    "DAY0-Prepare/template/ib.csv": (
        "InfiniBand（含 UFM）设备清单默认值：指向同目录 02-devices_config.csv 的链接；拆清单时须保持为总表合法子集。"
    ),
}

OPERATOR_EXAMPLES = {
    "DAY0-Prepare/01-a-setup.py": "python3 -B DAY0-Prepare/01-a-setup.py --validate <project>",
    "DAY0-Prepare/02-unsetup.py": "python3 -B DAY0-Prepare/02-unsetup.py --expect-project <project> --dry-run",
    "DAY0-Prepare/11-load.py": "python3 -B DAY0-Prepare/11-load.py DAY0-Prepare/<project> --host-role=workstation --deployment-scope prod --switch eth",
    "DAY0-Prepare/12-ztp-monitor.py": "python3 -B DAY0-Prepare/12-ztp-monitor.py -p <project> --watch 30 --scope prod",
    "DAY0-Prepare/13-unload.py": "sudo python3 -B DAY0-Prepare/13-unload.py --expect-project <project> --dry-run",
    "host-tools/deploy.sh": "./host-tools/deploy.sh up --project-dir DAY0-Prepare/<project> --deployment-scope prod",
    "tools/hotfix.py": "sudo python3 -B tools/hotfix.py <new-file> -p <project>",
    "tools/http-doctor.py": "python3 -B tools/http-doctor.py --json",
    "tools/bcm-device-sync.py": "python3 -B tools/bcm-device-sync.py -p <project>",
    "tools/tar-for-download.py": "sudo python3 -B tools/tar-for-download.py -p <project>",
    "tools/import-from-download.py": "python3 -B tools/import-from-download.py ~/Downloads/<bundle.tar.gz> --review-only",
    "tools/collect-ztp-diagnostics.py": "sudo python3 -B tools/collect-ztp-diagnostics.py -p <project> --scope prod",
    "tools/password-update.py": "python3 -B tools/password-update.py -p <project> --platform all --dry-run",
    "tools/os-image-download.py": "sudo python3 -B tools/os-image-download.py --check --component-type eth",
    "tools/load-record.py": "python3 -B tools/load-record.py show --json",
    "tools/generation_report.py": "python3 -B tools/generation_report.py --project-dir DAY0-Prepare/<project> --json",
    "tools/monitor-loopback-proxy.py": "python3 -B tools/monitor-loopback-proxy.py --service-ip 192.0.2.40 --bastion operator@bastion.example",
    "monitor/collector-cron.py": "python3 -B monitor/collector-cron.py --entry-path ethernet/monitor/cron.sh --scope prod --devices <expr>",
    "monitor/generate-monitor-html.py": "python3 -B monitor/generate-monitor-html.py --scope prod",
    "monitor/issue-tracker/switch-status.py": "python3 -B monitor/issue-tracker/switch-status.py --project-dir DAY0-Prepare/<project> --device-type nvl --scope prod",
    "monitor/issue-tracker/issue-tracker-sync.py": "python3 -B monitor/issue-tracker/issue-tracker-sync.py -p <project> --dry-run",
    "infiniband/bringup/bringup.py": "python3 -B infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --devices <expr> --plan",
    "infiniband/bringup/xdr-initial-setup/initial-setup.py": "python3 -B infiniband/bringup/xdr-initial-setup/initial-setup.py --project-dir DAY0-Prepare/<project> --plan",
    "infiniband/bringup/xdr-upgrade/upgrade.py": "python3 -B infiniband/bringup/xdr-upgrade/upgrade.py --project-dir DAY0-Prepare/<project> --plan",
    "infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py": "python3 -B infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py check --devices <ufm-node>",
    "nvlink/bringup/initial-setup/initial-setup.py": "python3 -B nvlink/bringup/initial-setup/initial-setup.py --project-dir DAY0-Prepare/<project> --plan",
    "nvlink/bringup/upgrade/upgrade.py": "python3 -B nvlink/bringup/upgrade/upgrade.py --project-dir DAY0-Prepare/<project> --plan",
    "nvlink/bringup/nmx-setup/nmx-setup.py": "python3 -B nvlink/bringup/nmx-setup/nmx-setup.py -p <project> --devices <nvlsw-expr> --plan",
    "infra/deps.py": "python3 -B infra/deps.py check --json",
    "infra/check_infra.py": "python3 -B infra/check_infra.py --host <management-server> --json",
    "infra/deploy_infra.py": "python3 -B infra/deploy_infra.py --help",
    "infra/infra-setup.py": "sudo python3 -B infra/infra-setup.py --mgmt",
    "infra/infra-teardown.sh": "sudo bash infra/infra-teardown.sh --help",
    "ztp/manual-ztp.py": "sudo python3 -B ztp/manual-ztp.py <device> -p <project> --scope prod",
    "ztp/manual-reset.py": "sudo python3 -B ztp/manual-reset.py <device> -p <project> --scope prod --dry-run",
    "ztp/backup/yaml-collect.py": "sudo python3 -B ztp/backup/yaml-collect.py --scope prod",
    "ztp/config/cumulus/template/90-c2-generate_configs.py": "python3 -B ztp/config/cumulus/template/90-c2-generate_configs.py --deployment-scope prod --switch eth -y",
    "ztp/config/nvos/template/90-c2-generate_configs.py": "python3 -B ztp/config/nvos/template/90-c2-generate_configs.py --deployment-scope prod --switch ib -y",
    "ztp/config/cumulus/d-hostname2mac.py": "python3 -B ztp/config/cumulus/d-hostname2mac.py --deployment-scope prod --switch eth --help",
    "ztp/config/nvos/d-hostname2mac.py": "python3 -B ztp/config/nvos/d-hostname2mac.py --deployment-scope prod --switch ib --help",
    "test_cases/run_related_tests.py": "PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py -v",
    "test_cases/run_vm_validation.py": "sudo python3 -B test_cases/run_vm_validation.py <project> --full-systemd",
    "test_cases/audit_public_tree.py": "python3 -B test_cases/audit_public_tree.py",
}


def repository_inventory(root: Path) -> tuple[str, ...]:
    """Return the deterministic Git tracked + untracked/nonignored inventory."""
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    paths = result.stdout.decode("utf-8").split("\0")
    inventory = tuple(sorted(path for path in paths if path))
    for relative in inventory:
        candidate = Path(relative)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise RuntimeError(f"unsafe Git inventory path: {relative!r}")
    return inventory


def is_internal_library_script(relative: str) -> bool:
    path = Path(relative)
    return (
        path.name in INTERNAL_LIBRARY_BASENAMES
        or "/lib/" in f"/{relative}"
        or relative.startswith(("ztp/tools/", "monitor/tools/"))
    )


def catalog_file_inventory(root: Path, inventory: tuple[str, ...]) -> tuple[str, ...]:
    """Filter Ch. 2 file catalog to operator-relevant files (REQ14 -80% slimming)."""
    del root
    selected: list[str] = []
    for relative in inventory:
        path = Path(relative)
        suffix = path.suffix.lower()
        if "/" not in relative:
            # Always keep root-level repository files (and synthetic single-dir test fixtures).
            selected.append(relative)
            continue
        if path.name == ".gitkeep":
            continue
        if relative.startswith("test_cases/"):
            if relative in TEST_CASES_MAINTAINED_DOCS:
                selected.append(relative)
            continue
        if relative.startswith((
            "ztp/tools/spx_config/",
            "monitor/issue-tracker/cabletracker/",
            "ztp/config/cumulus/template/03-templates-j2/",
            "monitor/templates/",
        )):
            continue
        if relative.startswith(("ztp/config/cumulus/template/P2P/", "ztp/config/nvos/template/P2P/")) and suffix in {".log", ".json", ".dot"}:
            continue
        if suffix == ".cgi" or path.name.endswith(("-worker.py", "_worker.py")):
            continue
        if relative in NON_OPERATOR_RUNTIME_SCRIPTS and relative != "ztp/templates/ztp-bootstrap.sh":
            continue
        if suffix == ".py" and is_internal_library_script(relative):
            continue
        selected.append(relative)
    return tuple(selected)


def operator_script_inventory(root: Path, inventory: tuple[str, ...]) -> tuple[str, ...]:
    """Filter Ch. 3 script reference to operator-facing CLIs & governance entrypoints (REQ14)."""
    del root
    selected: list[str] = []
    for relative in inventory:
        path = Path(relative)
        suffix = path.suffix.lower()
        if suffix not in SCRIPT_SUFFIXES:
            continue
        if "/" not in relative:
            # Keep synthetic root-level test fixtures (e.g. main.py, ops.sh, item.py) intact.
            if suffix in {".py", ".sh"}:
                selected.append(relative)
            continue
        if relative.startswith("test_cases/"):
            if relative in VALIDATION_ENTRYPOINTS:
                selected.append(relative)
            continue
        if relative.startswith((
            "ztp/tools/spx_config/",
            "monitor/issue-tracker/cabletracker/",
            "infra/docker/",
        )):
            continue
        if suffix == ".cgi" or path.name.endswith(("-worker.py", "_worker.py")):
            continue
        if relative in NON_OPERATOR_RUNTIME_SCRIPTS or is_internal_library_script(relative):
            continue
        selected.append(relative)
    return tuple(selected)


class _InvocationSources:
    """One render's text/AST facts only; never retained between invocations."""

    def __init__(self) -> None:
        self._texts: dict[Path, tuple[str | None, Exception | None]] = {}
        self._trees: dict[Path, ast.Module | None] = {}

    def text(self, path: Path) -> str:
        if path not in self._texts:
            try:
                self._texts[path] = (path.read_text(encoding="utf-8"), None)
            except (OSError, UnicodeError) as error:
                self._texts[path] = (None, error)
        text, error = self._texts[path]
        if error is not None:
            raise error
        assert text is not None
        return text

    def tree(self, path: Path, text: str) -> ast.Module | None:
        if path not in self._trees:
            try:
                self._trees[path] = ast.parse(text)
            except SyntaxError:
                self._trees[path] = None
        return self._trees[path]


def source_summary(path: Path, *, _facts: _InvocationSources | None = None) -> str | None:
    """Extract a short checked-in title/docstring without reading binary payloads."""
    if path.is_symlink():
        return f"相对软链接入口，canonical target 为 {os.readlink(path)}。"
    suffix = path.suffix.lower()
    if suffix not in {".py", ".sh", ".cgi", ".md", ".txt"}:
        return None
    try:
        text = path.read_text(encoding="utf-8") if _facts is None else _facts.text(path)
    except (OSError, UnicodeError):
        return None
    if suffix in {".py", ".cgi"}:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                warnings.simplefilter("ignore", SyntaxWarning)
                module = ast.parse(text) if _facts is None else _facts.tree(path, text)
        except SyntaxError:
            module = None
        if module is not None:
            doc = ast.get_docstring(module, clean=True)
            if doc:
                return doc.splitlines()[0].strip().rstrip(".。") + "。"
    if suffix in {".md", ".txt"}:
        for line in text.splitlines():
            title = line.strip().lstrip("#").strip()
            if title and not title.startswith(("<!--", "```")):
                return f"文档：{title.rstrip('.。')}。"
    for line in text.splitlines()[:40]:
        stripped = line.strip()
        if stripped.startswith("#") and not stripped.startswith("#!"):
            summary = stripped.lstrip("#").strip()
            if summary:
                return summary.rstrip(".。") + "。"
    return None


def file_category(relative: str) -> str:
    path = Path(relative)
    suffix = path.suffix.lower()
    if suffix in SCRIPT_SUFFIXES:
        return "脚本/程序"
    if path.name.startswith("README") or suffix == ".md":
        return "文档"
    if suffix in {".yaml", ".yml", ".j2", ".nv", ".conf"}:
        return "配置/模板"
    if suffix in {".json", ".csv", ".xlsx", ".log"}:
        return "数据/合同"
    if suffix in {".html"}:
        return "Web 页面"
    if suffix in {".bin", ".tar", ".gz", ".cab", ".vme", ".qcow2"}:
        return "制品/占位"
    if path.name in {"Dockerfile", ".dockerignore", ".gitignore", ".gitattributes"}:
        return "构建/仓库配置"
    return "仓库支持文件"


def generic_file_purpose(relative: str) -> str:
    path = Path(relative)
    name = path.name
    suffix = path.suffix.lower()
    top = path.parts[0]
    area = TOP_LEVEL_PURPOSE.get(top, "HTTP ZTP 仓库根级支持")
    if name == ".gitkeep":
        return f"保留 {path.parent.as_posix()} 空目录结构；不代表运行数据或发布成功。"
    if suffix == ".j2":
        role = path.stem.replace("_", " ").replace("-", " ")
        return f"Cumulus NVUE Jinja 模板片段，负责 {role} 角色或共享配置块，由统一生成器渲染。"
    if suffix in {".yaml", ".yml", ".nv", ".conf"}:
        return f"{area}使用的声明式配置或模板；由所属模块校验后消费，不能脱离对应事务随意覆盖。"
    if suffix == ".json":
        return f"{area}使用的机器可读合同、状态或夹具；字段身份由生产脚本或测试严格验证。"
    if suffix == ".csv":
        return f"{area}使用的表格输入、映射或测试夹具；保留表头、类型和来源语义。"
    if suffix == ".log":
        return f"{area}使用的受管日志/输入夹具；是否可编辑取决于所属 README 与生成流程。"
    if suffix == ".xlsx":
        return f"{area}使用的 Excel 输入或空模板；正式项目源需要经过 parser、图片剥离和摘要校验。"
    if suffix in {".bin", ".cab", ".vme", ".tar", ".gz", ".qcow2"}:
        return f"{area}使用的二进制制品或受控空占位；不能仅凭文件名判断为可部署 payload。"
    if suffix == ".html":
        return f"{area}的本地/HTTP 页面；由相应生成器或文档流程维护并接受链接与发布测试。"
    return f"属于“{area}”的 {name}；具体边界由当前文件、已跟踪的上层入口和测试合同共同约束。"


def file_responsibility(relative: str) -> str:
    path = Path(relative)
    if path.parts[0] == "test_cases":
        return "开发者维护；批准 ledger 仅由正式 runner 更新。"
    if path.parts[0] == "docs" or path.name.startswith("README") or path.suffix == ".md":
        return "随行为变更同步更新；勿手改生成块。"
    if ".gitkeep" == path.name:
        return "目录骨架文件；保留为空。"
    if "template" in path.parts or path.parts[0] == "examples":
        return "模板/示例维护；运行输出勿反向覆盖。"
    if path.parts[0] in {"DAY0-Prepare", "monitor", "ztp"}:
        return "项目输入由维护者编辑；发布态由事务生成。"
    if path.parts[0] in {"infra", "tools", "ethernet", "infiniband", "nvlink", "docker", "host-tools"}:
        return "按 tests-first 维护；经受支持入口调用。"
    return "按公开边界与测试治理维护。"


def render_file_catalog(root: Path, inventory: tuple[str, ...], *, _facts: _InvocationSources | None = None) -> str:
    filtered = catalog_file_inventory(root, inventory)
    groups: dict[str, list[str]] = defaultdict(list)
    for relative in filtered:
        groups[Path(relative).parts[0]].append(relative)
    lines = [
        "        <div class=\"catalog-summary\">",
        f"          <span><strong>{len(filtered)}</strong> 个核心受维护文件</span>",
        f"          <span><strong>{len(groups)}</strong> 个根级分组</span>",
        "          <span>已剔除单测与第三方内嵌子文件噪音（REQ14）</span>",
        "        </div>",
        "        <h4 id=\"v2-runtime-data\" data-nav-title=\"运行与大型数据目录\">被忽略与聚合归档的目录模式</h4>",
        "        <table class=\"file-catalog\"><thead><tr><th>路径模式</th><th>作用与边界</th></tr></thead><tbody>",
    ]
    for pattern, description in RUNTIME_PATTERNS:
        lines.append(
            "          <tr data-path-pattern=\"{}\"><td><code>{}</code></td><td>{}</td></tr>".format(
                html.escape(pattern, quote=True), html.escape(pattern), html.escape(description)
            )
        )
    lines += [
        "        </tbody></table>",
        "        <h4 id=\"v2-maintained-files\" data-nav-title=\"受维护文件目录\">受维护文件逐项说明</h4>",
    ]
    for group in sorted(groups, key=lambda value: (value.startswith("."), value.lower())):
        members = groups[group]
        group_id = re.sub(r"[^a-z0-9]+", "-", group.lower()).strip("-")
        nav_attribute = ""
        if any("/" in relative for relative in members):
            nav_attribute = f' data-nav-title="{html.escape(group, quote=True)}/ 文件"'
        lines += [
            f"        <details id=\"v2-file-group-{group_id}\"{nav_attribute} class=\"catalog-group\">",
            f"          <summary><code>{html.escape(group)}/</code> — {len(members)} 个文件</summary>",
            "          <div><table class=\"file-catalog\"><thead><tr><th>文件</th><th>说明</th></tr></thead><tbody>",
        ]
        for relative in members:
            source = root / relative
            purpose = FILE_PURPOSE_OVERRIDES.get(relative) or source_summary(source, _facts=_facts) or generic_file_purpose(relative)
            category = file_category(relative)
            responsibility = file_responsibility(relative)
            lines.append(
                "            <tr data-file-path=\"{}\"><td><code>{}</code></td>"
                "<td><strong>类别：</strong>{}；<strong>作用：</strong>{} "
                "<strong>维护/生成责任：</strong>{}</td></tr>".format(
                    html.escape(relative, quote=True), html.escape(relative),
                    html.escape(category), html.escape(purpose), html.escape(responsibility),
                )
            )
        lines += ["          </tbody></table></div>", "        </details>"]
    return "\n".join(lines)


def _is_suppressed_help(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg != "help":
            continue
        val = kw.value
        if isinstance(val, ast.Attribute) and val.attr == "SUPPRESS":
            return True
        if isinstance(val, ast.Name) and val.id == "SUPPRESS":
            return True
    return False


def _branch_condition(test: ast.AST) -> str | None:
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and len(test.comparators) == 1
        and isinstance(test.left, ast.Name)
        and test.left.id == "branch"
        and isinstance(test.comparators[0], ast.Constant)
        and isinstance(test.comparators[0].value, str)
    ):
        return test.comparators[0].value
    return None


def _collect_ast_cli_options(
    node: ast.AST,
    options: list[str],
    *,
    branch: str | None,
    filter_retired: bool,
) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.If):
            cond_branch = _branch_condition(child.test)
            if branch is not None and cond_branch is not None:
                chosen = child.body if cond_branch == branch else child.orelse
                for stmt in chosen:
                    _collect_ast_cli_options(stmt, options, branch=branch, filter_retired=filter_retired)
                continue
        if isinstance(child, ast.Call):
            func_name = child.func.attr if isinstance(child.func, ast.Attribute) else (
                child.func.id if isinstance(child.func, ast.Name) else ""
            )
            if func_name == "add_argument" and not _is_suppressed_help(child):
                raw_flags = [
                    arg.value for arg in child.args
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("-")
                ]
                if filter_retired and len(raw_flags) > 1:
                    kept = [f for f in raw_flags if f not in RETIRED_CO_REGISTERED_FLAGS]
                    raw_flags = kept or raw_flags
                elif filter_retired:
                    raw_flags = [f for f in raw_flags if f not in {"-v", "--verbose"}]
                for flag in raw_flags:
                    if flag not in options:
                        options.append(flag)
            elif func_name in CLI_ARGS_HELPER_FLAGS and not _is_suppressed_help(child):
                default_flags, no_short_flags = CLI_ARGS_HELPER_FLAGS[func_name]
                allow_short = True
                for kw in child.keywords:
                    if kw.arg == "allow_short" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        allow_short = False
                for flag in (default_flags if allow_short else no_short_flags):
                    if flag not in options:
                        options.append(flag)
        _collect_ast_cli_options(child, options, branch=branch, filter_retired=filter_retired)


def _extract_usage_string_options(tree: ast.Module) -> list[str]:
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            if not any(marker in text for marker in ("Usage:", "usage:", "用法：")):
                continue
            for flag in re.findall(r"(?<![\w-])(?:-[a-zA-Z]\b|--[a-z][a-z0-9-]*)", text):
                if flag in RETIRED_CO_REGISTERED_FLAGS:
                    continue
                if flag not in found:
                    found.append(flag)
    return found


def _extract_shell_options(text: str) -> tuple[str, ...]:
    usage_match = re.search(
        r"usage\s*\(\)\s*\{\s*cat\s*<<['\"]?EOF['\"]?(.*?)\nEOF",
        text,
        flags=re.DOTALL,
    )
    target = usage_match.group(1) if usage_match else text
    options: list[str] = []
    pattern = r"(?<![\w-])(?:-[a-zA-Z](?=[,\s\]|])|--[a-z][a-z0-9-]*)" if usage_match else r"(?<![\w-])--[a-z][a-z0-9-]*"
    for option in re.findall(pattern, target):
        if option not in options:
            options.append(option)
    return tuple(options)


def script_options(
    path: Path,
    *,
    _facts: _InvocationSources | None = None,
    branch: str | None = None,
) -> tuple[str, ...]:
    if path.is_symlink():
        return ()
    try:
        text = path.read_text(encoding="utf-8") if _facts is None else _facts.text(path)
    except (OSError, UnicodeError):
        return ()
    if path.suffix.lower() in {".py", ".cgi"}:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(text) if _facts is None else _facts.tree(path, text)
        except SyntaxError:
            tree = None
        if tree is None:
            return ()
        options: list[str] = []
        filter_retired = path.name != "run_related_tests.py" and path.name != "validation_unittest.py"
        if branch is None and path.as_posix().endswith("ztp/config/cumulus/template/90-c2-generate_configs.py"):
            branch = "eth"
        _collect_ast_cli_options(tree, options, branch=branch, filter_retired=filter_retired)
        if not options and ("__main__" in text):
            options = _extract_usage_string_options(tree)
            if not options and path.name == "manual-reset.py":
                sibling = path.with_name("manual-ztp.py")
                if sibling.is_file():
                    sib_opts = script_options(sibling, _facts=_facts)
                    excluded = {"--operation", "--replace-config", "--url"}
                    options = [opt for opt in sib_opts if opt not in excluded]
        return tuple(options)
    return _extract_shell_options(text)


def is_python_main(path: Path, *, _facts: _InvocationSources | None = None) -> bool:
    if path.is_symlink() or path.suffix.lower() not in {".py", ".cgi"}:
        return False
    try:
        text = path.read_text(encoding="utf-8") if _facts is None else _facts.text(path)
        return '__name__ == "__main__"' in text or "__name__ == '__main__'" in text
    except (OSError, UnicodeError):
        return False


def _symlink_branch_profile(
    root: Path,
    relative: str,
    target_rel: str,
    *,
    _facts: _InvocationSources | None = None,
) -> dict[str, str] | None:
    """Render specialized cards for Cumulus/NVOS `--branch` & NVLink bringup symlinks (REQ23 §7.3 #2)."""
    canonical = (root / relative).parent.joinpath(target_rel).resolve()
    if not canonical.is_file():
        return None
    if relative == "ztp/config/nvos/template/90-c2-generate_configs.py":
        opts = script_options(canonical, _facts=_facts, branch="ib")
        return {
            "purpose": "NVOS（IB / NVLink）配置生成软链入口，自动按路径启用 --branch ib 生成 NVOS YAML。",
            "direct": "是，开发预览或独立生成可用；正式生产发布统一经 DAY0-Prepare/11-load.py 调用。",
            "environment": "canonical 项目电脑或管理服务器受管目录（通过同路径推导 --branch ib）。",
            "scenario": "按 CSV 与模板独立渲染 IB/NVLink 交换机的 NVOS YAML 配置（不包含 Cumulus 专属 --verify/--ref-dir 参数）。",
            "prerequisite": f"相对软链指向 {target_rel}；--switch 仅接受 ib 或 nvl。",
            "syntax": f"python3 -B {relative} [--deployment-scope all|prod] [--switch ib|nvl] [-y]",
            "parameters": ", ".join(opts) if opts else "--deployment-scope, --switch, --devices-file, -y, --yes",
            "inputs": "激活项目或指定 --devices-file 的 02-devices_config.csv、01-global.yaml 与 P2P 衍生规则。",
            "outputs": "ztp/config/nvos/generated/ 下的时间戳候选 NVOS YAML 目录。",
            "success": "退出码 0 且目标设备 NVOS YAML 完整生成；未运行 d-hostname2mac.py / 11-load.py 前不更新 latest_yaml。",
            "recovery": "输入或角色冲突在写入发布指针前停止；修复 CSV/YAML 后重跑。",
            "example": OPERATOR_EXAMPLES[relative],
        }
    if relative == "ztp/config/nvos/d-hostname2mac.py":
        opts = script_options(canonical, _facts=_facts)
        return {
            "purpose": "NVOS（IB / NVLink）ZTP 发布链接生成器软链入口，绑定 MAC 与 sn-<SN>.yaml 及 .id 侧车。",
            "direct": "是，独立核验可用；正式生产发布由 DAY0-Prepare/11-load.py 统一调用。",
            "environment": "管理服务器或工作站 ztp/config/nvos/ 目录。",
            "scenario": "为生成的 NVOS YAML 建立 MAC/SN 软链、写入含 yaml_sha256 的 .id 侧车并原子切换 nvos/latest_yaml。",
            "prerequisite": f"相对软链指向 {target_rel}；NVOS 分支不接受 --deployment-scope air 或 --require-descriptions。",
            "syntax": f"python3 -B {relative} [options] <generated_dir...>",
            "parameters": ", ".join(opt for opt in opts if opt != "--require-descriptions"),
            "inputs": "NVOS 生成目录、02-devices_config.csv（含 eth0_mac / sn 扩展列）与默认回退模板。",
            "outputs": "ztp/config/nvos/latest_yaml 下的主机名/MAC/sn-<SN> 链接及 .mode/.id 侧车。",
            "success": "退出码 0，身份唯一性与 yaml_sha256 核验全部通过并完成原子切换。",
            "recovery": "MAC/SN 重复或缺失时零切换退出；修正 02-devices_config.csv 后重跑。",
            "example": OPERATOR_EXAMPLES[relative],
        }
    if relative in {
        "nvlink/bringup/initial-setup/initial-setup.py",
        "nvlink/bringup/upgrade/upgrade.py",
    }:
        opts = script_options(canonical, _facts=_facts)
        is_init = relative.endswith("initial-setup.py")
        return {
            "purpose": (
                "NVLink 交换机（type=nvl）带外初始化软链入口（自动使用 NVSW eth0 ip address/gateway 命令树）。"
                if is_init else
                "NVLink 交换机（type=nvl）固件升级软链入口（首发 NVOS/BIOS/CPLD1..3、BMC/FPGA/ERoT 只读台账与 <10G 同 Rack 单层接力）。"
            ),
            "direct": "是；可直接按 --plan / --apply（或 --upgrade）执行 NVSW 开局与升级，亦可由 nvlink/bringup/bringup.py 编排。",
            "environment": "具备 NVLink 交换机（如 N5500_LD）或 eth_jump 跳板访问权限的管理端。",
            "scenario": (
                "对 CSV 中 type=nvl 的液冷 NVSW 执行管理口、主机名、公钥与基础配置预检或写入。"
                if is_init else
                "基于 p2p.xlsx Intra-Rack 绑定执行 NVSW 系统镜像单层 Rack SCP 接力或直连升级及 CPLD1 整组刷写，纯 SN 设备自动走 nv show platform 核验。"
            ),
            "prerequisite": f"相对软链指向 {target_rel}；先执行 --plan 核对目标设备、Intra-Rack 组与只读固件台账。",
            "syntax": f"python3 -B {relative} [options]",
            "parameters": ", ".join(opts),
            "inputs": "激活项目（或 --project-dir / 同目录 project-files）的 nvsw.csv、01-global.yaml 与 p2p.xlsx。",
            "outputs": "预检计划、升级/初始化报告 JSON 及 readonly-firmware.json 台账。",
            "success": "退出码 0 且目标 NVSW 配置或 NVOS/BIOS/CPLD 版本回读达标。",
            "recovery": "任一预检冲突或首跳失败自动回退直连/中止单台，保留证据目录排障后断点重跑。",
            "example": OPERATOR_EXAMPLES[relative],
        }
    return None


def script_profile(root: Path, relative: str, *, _facts: _InvocationSources | None = None) -> dict[str, str]:
    path = Path(relative)
    source = root / relative
    purpose = FILE_PURPOSE_OVERRIDES.get(relative) or source_summary(source, _facts=_facts) or generic_file_purpose(relative)
    top = path.parts[0]
    is_test = top == "test_cases"
    is_validation_entrypoint = relative in {
        "test_cases/run_related_tests.py",
        "test_cases/run_vm_validation.py",
    }
    is_validation_report_helper = relative == "test_cases/validation_unittest.py"
    is_public_audit = relative == "test_cases/audit_public_tree.py"
    is_library = is_internal_library_script(relative)
    is_cgi = path.suffix.lower() == ".cgi"
    is_worker = path.name.endswith("-worker.py") or path.name.endswith("_worker.py")
    is_docker_operator = relative == "host-tools/deploy.sh"
    is_docker_internal = relative.startswith("docker/")
    is_bootstrap = relative.startswith("ztp/templates/") or path.name.startswith("ztp-bootstrap")
    is_alias = source.is_symlink()

    if is_validation_entrypoint:
        direct = "是；这是开发治理或只读验收入口，不是生产服务依赖。"
        if relative == "test_cases/run_related_tests.py":
            environment = "canonical 开发工作树；使用当前仓库 Python、平台身份和 /tmp 下的 pycache。"
            scenario = ("开发时选择受影响的 direct/workflow，或在正式 load 前签发并复核绑定当前字节的 full proof。"
                        "--validation-only 仅供 owner 授权的 AIR/prod 验证，非 dry-run，绝非最终生产发布许可。")
            prerequisite = ("工作树暂时冻结；manifest 映射完整；测试预期已独立评审；禁止手工修改批准 ledger。"
                            "REQ10C 窄例外已随 --auto 退役（v3.1.3），AIR/prod 验证同样要求全部通过。")
            syntax = "python3 -B test_cases/run_related_tests.py [options]"
            parameters = ", ".join(script_options(source, _facts=_facts))
            inputs = "当前生产脚本、测试、script_test_manifest.json、批准状态以及 Python/平台身份。"
            outputs = ("选测清单、unittest 结果和退出码；普通 related/full 成功后可按合同原子更新批准状态。"
                       "验证模式只签发与普通发布证明严格区分的验证证明。")
            success = ("普通模式要求零 failure/error；正式发布还必须让 --all 成功，并让普通 --check --require-full 返回 0。"
                       "--validation-only 只接受全部通过：跳过集合恰好是基线项，"
                       "无其他 failure/error/新增 skip；普通发布证明检查必须拒绝该验证证明。")
            recovery = "按首个失败区分实现、测试、夹具或平台问题；修复后完整重跑，禁止弱化断言或手改 ledger。"
        else:
            environment = "已完成 Native load 的 Ubuntu 管理服务器；full-systemd 需要读取 systemd、DHCP、Apache 和 HTTP 状态。"
            scenario = "load 完成后只读核对 release、source、服务、worker、DHCP 监听、HTTP 发布边界和项目 scope。"
            prerequisite = "目标项目已部署且身份明确；参数与实际 prod/air/mini 场景一致；测试脚本单独安全传入 VM。"
            syntax = "sudo python3 -B test_cases/run_vm_validation.py <project> [options]"
            parameters = ", ".join(script_options(source, _facts=_facts))
            inputs = "目标 VM 的项目、parent/child release、source receipt、运行配置、systemd 状态和可选 HTTP 响应。"
            outputs = "终端检查结果及可选 JSON 报告；工具只读，但主动 HTTP GET 会正常写 Apache access log。"
            success = "退出码 0，选择的 strict/full-systemd 检查全部通过；mock 或局部 HTTP 成功不能替代设备验收。"
            recovery = "保留 JSON/终端证据，在受支持的 load 流程修复根因后重跑；不要由验收器修改服务、NIC 或项目。"
        example = OPERATOR_EXAMPLES[relative]
    elif is_validation_report_helper:
        direct = "是，仅供开发验证；这是治理 runner 的内部全量发现助手，不是普通 unittest 测试模块或生产入口。"
        environment = "canonical 开发工作树；由 --validation-only 治理 runner 提供一次性报告路径和当前 Python 环境。"
        scenario = "对当前测试树做完整 unittest discovery，并产生精确机器可读报告。"
        prerequisite = "REPORT_PATH 必须是尚不存在的受控文件；只在授权的 AIR/prod 验证流程中解释其结果。"
        syntax = "python3 -B -m test_cases.validation_unittest REPORT_PATH [-v]"
        parameters = "必填 REPORT_PATH；可选 -v 输出详细测试结果。"
        inputs = "当前测试树及独立断言；由父治理 runner 校验报告身份，不从实现复制预期。"
        outputs = "标准 unittest 结果照常显示；另将 tests_run、failures、errors、skipped 等写入机器可读 JSON 报告。"
        success = "仅全部通过、跳过恰好是基线项、无任何失败或新增跳过时返回 0；不签发普通发布证明。"
        recovery = "报告不精确或路径不安全时停止验证；保留原始 FAIL，勿改断言或手工修改批准 ledger。"
        example = "PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B -m test_cases.validation_unittest REPORT_PATH"
    elif is_public_audit:
        direct = "是；公开发布前必跑的只读安全与脱敏边界审计器。"
        environment = "canonical 开发工作树（检查 Git 已跟踪及未忽略候选文件）。"
        scenario = "扫描全仓候选文件，阻断私网真实 IP、客户凭据、大体积二进制制品或越界软链接进入仓库。"
        prerequisite = "在提交或合流前执行；不修改任何工作树文件。"
        syntax = "python3 -B test_cases/audit_public_tree.py"
        parameters = ", ".join(script_options(source, _facts=_facts)) or "默认扫描当前 Git 仓库全部候选路径。"
        inputs = "Git 索引与未忽略工作树文件、模板占位白名单及受控第三方包哈希清单。"
        outputs = "扫描统计与违规项定位（不回显敏感凭据明文）；零违规返回退出码 0。"
        success = "退出码 0（PASS），全部候选文件符合公开仓库边界。"
        recovery = "移除或脱敏违规文件、更新 .gitignore 后重新运行审计直至退出码为 0。"
        example = OPERATOR_EXAMPLES[relative]
    elif is_test:
        direct = "是，仅在开发/验证工作树运行；不得把 test_cases 作为生产服务依赖。"
        environment = "canonical 开发工作树；使用仓库 Python 和 /tmp 下的 pycache。"
        scenario = "修改相关生产行为后运行 direct/workflow 回归，或由 change-aware/full runner 选择。"
        prerequisite = "测试夹具完整、当前工作树已冻结；需要外部环境的案例只能使用 mock 或 REAL_ENVIRONMENT 计划。"
        module = relative.removesuffix(".py").replace("/", ".")
        syntax = f"python3 -B -m unittest -v {module}"
        parameters = "unittest 的模块、类或方法选择；正式治理另使用 run_related_tests.py。"
        inputs = "被测源码、独立固定夹具、manifest 以及必要的临时目录；预期值不得从实现生成。"
        outputs = "测试进度与退出码；普通 unittest 不签发批准证明，也不应修改生产数据。"
        success = "退出码 0，testsRun 与选择一致，零 failure/error；跳过项必须有明确理由。"
        recovery = "保留第一个失败和最小复现，判断实现/测试/夹具/平台原因；禁止弱化断言或手改 ledger。"
        example = f"PYTHONPYCACHEPREFIX=/tmp/http-test-pyc {syntax}"
    elif is_alias:
        target = os.readlink(source)
        specialized = _symlink_branch_profile(root, relative, target, _facts=_facts)
        if specialized is not None:
            return specialized
        direct = "否；这是兼容/平台发布别名，应使用其 canonical target 或上层统一入口。"
        environment = "与 canonical target 相同；路径存在是为了多 fabric/历史入口兼容。"
        scenario = "上层代码按别名路径发现模块时复用同一实现，保证行为和治理映射一致。"
        prerequisite = f"软链接必须保持相对、位于仓库内并解析到 {target}；manifest canonical 映射必须匹配。"
        syntax = f"由上层入口解析 {relative} -> {target}"
        parameters = "继承 canonical target；别名本身不定义独立参数。"
        inputs = "继承 canonical target 的输入，并保留调用方的 fabric/路径上下文。"
        outputs = "与 canonical target 相同；不得产生一份分叉实现或不同状态。"
        success = "链接身份、canonical target、direct test 和 workflow 映射全部一致。"
        recovery = "链接断裂或目标变化时停止发布；按 manifest 和 setup 合同修复，禁止复制文件替代链接。"
        example = f"readlink {relative}  # 预期解析到 {target}"
    elif relative in {"ztp/tools/_bounded_process.py", "ztp/tools/_bounded_process_launcher.py"}:
        direct = "否；这是备份命令的固定内部进程边界，不是操作员入口。"
        environment = "随 yaml-collect.py 的受管备份流程运行，不单独取得设备访问或发布权限。"
        scenario = "collector 通过 ztp/tools/ 下的固定原件加载边界；固定 launcher 监督单次命令并分别报告原命令与锚点状态。"
        prerequisite = "ztp/tools/ 下的辅助原件、摘要、调用者和私有管道身份有效；内部 launcher 固定使用 -I -B，禁止独立拼装调用。"
        syntax = "仅由 ztp/backup/yaml-collect.py 从 ztp/tools/ 加载并通过固定同目录 launcher 编排。"
        parameters = "无独立 CLI；内部 FD、nonce 和期限参数不是操作员输入。"
        inputs = "collector 已核验的命令、环境、期限和私有 FD；不接收操作员替换的辅助脚本。"
        outputs = "有界输出、真实命令状态与独立锚点收尾事实；未知或收尾失败不得报告成功。"
        success = "上层备份流程完成原件与收尾检查；单个内部返回码不是备份完成或发布证明。"
        recovery = "保留原始失败和日志，由 collector 失败关闭；不单独执行 launcher 或按裸 PID 清理。"
        example = "python3 -B -m unittest -v test_cases.test_backup_bounded_process_workflow  # 仅本地开发验证"
    elif relative == "tools/os-image-download.py":
        opts = script_options(source, _facts=_facts)
        direct = "是；只准备项目缺失的 OS 镜像，不执行 load 或升级。"
        environment = "Native Ubuntu 管理端，检查与准备均需 root。"
        scenario = "先离线核对缺包；确认来源和许可后，选择 HTTPS 获取或本地导入。"
        prerequisite = "核对当前项目及站点清单；仅使用获准来源，登录或许可受限的包须先自行取得。"
        syntax = "sudo python3 -B tools/os-image-download.py --check --component-type eth [--project-dir <目录>] [--catalog <站点清单>]"
        parameters = ", ".join(opts) if opts else "--check, --component-type, --project-dir, -p, --project, --import, --catalog"
        inputs = "激活项目或指定项目、01-global.yaml、设备 CSV、随附来源和站点覆盖。关闭的类型不准备镜像；IB 和 NVL 同时适用时核对共名。"
        outputs = "检查发现缺包时返回非零。实际取得后记录大小和 SHA-256，不覆盖已有镜像。"
        success = "检查返回 0 不等于所有类型均已启用，也不是厂商认证；核对目标版本、类型和结果记录。"
        recovery = "部署占用时保留已校验暂存，锁空闲后重试。站点配置、代理和 CA 见 docs/operations/README.md。"
        example = OPERATOR_EXAMPLES[relative]
    elif relative == "tools/load-record.py":
        direct = "是；操作员只读核验当前 Native load 回执。"
        environment = "Native 安装目录，用已有读权限运行；Docker 模式回执请通过 host-tools/deploy.sh status 查看。"
        scenario = "load 后确认上一次成功回执是否匹配当前激活项目和所选发布。"
        prerequisite = "使用实际安装中的工具；查询不创建回执，不重放部署。"
        syntax = "python3 -B tools/load-record.py show [--json]"
        parameters = "show 查看；--json 输出机器可读结果。"
        inputs = "当前项目、已提交回执、发布清单和当前选择器。"
        outputs = "文本或 JSON。退出码：0 匹配，3 缺记录或项目，4 无法核验，5 部署忙。"
        success = "0 只表示回执与当前发布匹配，不证明服务或 monitor 正在运行。"
        recovery = "忙时待部署结束再查；无法核验时检查项目和发布记录，不手工改回执。"
        example = "python3 -B tools/load-record.py show --json"
    elif is_docker_operator:
        opts = script_options(source, _facts=_facts)
        direct = "是；Ubuntu 24.04 linux/amd64 通用 Docker 容器的唯一宿主生命周期管理入口。"
        environment = "具备 rootful Linux Docker 与根目录 SHA256SUMS 的 Ubuntu 24.04 amd64 管理宿主（与 Native 互斥）。"
        scenario = "执行通用容器 up、load、status、health、restart、archive（含 --stop-services）、unload、down、logs 全生命周期操作。"
        prerequisite = "宿主项目目录属主 UID 与发起操作员一致；根目录 SHA256SUMS 与完整镜像 sha256: ID 校验通过；宿主 Apache/DHCP 未占用同端口。"
        syntax = "./host-tools/deploy.sh <up|load|status|health|restart|archive|unload|down|logs> [options]"
        parameters = ", ".join(opts) if opts else "--project-dir, --deployment-scope, --ztp-monitor-scope, --no-upgrade, --stop-services, --json, -y, --yes"
        inputs = "宿主项目目录（--project-dir）、根目录 SHA256SUMS、通用镜像及可选 --no-upgrade / --stop-services 参数。"
        outputs = "受管 http-ztp 容器状态（image/firmware 双路径强制 :ro 挂载）、0600 宿主回执 ~/.local/state/http-ztp/docker-load-receipt.json 及 0600 备份包。"
        success = "退出码 0，docker/healthcheck.py 动态 Apache 边界与鉴权校验通过，双路径 :ro 挂载生效。"
        recovery = "首个校验或健康检查失败即停；通过 deploy.sh status --json 与 deploy.sh logs 排障，不触碰宿主 /etc/hosts 或预存服务。"
        example = OPERATOR_EXAMPLES[relative]
    elif is_library:
        direct = "否；这是共享库/安全边界，由其列出的生产入口导入。"
        environment = "随所属 Native、Docker、打包、监控或分析流程运行，不单独取得运行权限。"
        scenario = "上层入口需要路径校验、锁、解析、事务、状态投影或分析算法时调用。"
        prerequisite = "调用者已建立正确 root、权限、锁、输入身份和失败处理；不得绕过上层 preflight。"
        syntax = f"由上层 Python 模块导入 {relative} 中的公开函数/类"
        opts = script_options(source, _facts=_facts)
        parameters = "无受支持的独立 CLI" + (f"；源码中出现的内部选项包括 {', '.join(opts)}" if opts else "。")
        inputs = "调用者已验证的数据结构、文件描述符或路径；具体 schema 由模块 direct 测试锁定。"
        outputs = "返回值、受控异常或调用者事务内的状态变化；库自身不构成完整部署。"
        success = "调用者完成后置校验且整个上层事务提交；单个函数返回不等于部署成功。"
        recovery = "让异常向上层 fail closed；保留锁、marker 和原始输入证据，不在库外手工补写。"
        example = f"rg -n \"{path.stem}\" DAY0-Prepare infra monitor tools ztp  # 查找受支持调用者"
    elif is_cgi:
        direct = "否；由 Apache CGI 环境调用，不能在 shell 中伪造为生产成功。"
        environment = "Native Apache 或通用 Docker 容器 Apache，以受限请求方法和非 root 权限运行。"
        scenario = "Switch/ZTP 页面提交手工收集、备份、持续任务或 manual-ZTP 控制请求。"
        prerequisite = "当前 release、CGI 发布边界、请求 schema、互斥/冷却锁和 worker 状态均有效。"
        syntax = f"由网页通过 HTTP 请求已发布的 {path.name} CGI；开发测试调用 main() 并注入环境。"
        parameters = "HTTP method、Content-Length、表单/JSON 字段和 CSRF/身份边界由对应测试固定。"
        inputs = "经过大小、编码、字段和状态机校验的 HTTP 请求；敏感字段不得进入 URL 或日志。"
        outputs = "HTTP 状态、JSON/文本响应以及受锁保护的 request/control 文件；不直接执行长任务。"
        success = "返回预期 HTTP/JSON，request 原子发布，worker 接收且没有越过冷却或互斥边界。"
        recovery = "根据响应 reason 和 worker 状态等待/重试；禁止手工编辑队列、锁或 PID 文件。"
        example = f"python3 -B -m unittest -v test_cases.test_monitor_stack_review  # 验证 {relative} 的 CGI 合同"
    elif is_worker or is_docker_internal or is_bootstrap:
        direct = "否；由 systemd、Supervisor、容器 entrypoint、浏览器控制面或设备 bootstrap 流程编排。"
        environment = "所属 runtime 的受管用户、目录、网络和 capability 环境；以下 load 示例仅适用于 Native 管理服务器，Docker 由 host-tools/deploy.sh 编排。"
        scenario = "上层生命周期启动后执行后台采集、恢复、健康检查、配置应用或容器激活。"
        prerequisite = "上层入口已验证 release/receipt、路径类型、权限、锁和依赖服务；当前身份必须匹配。"
        syntax = f"由所属上层配置调用 {relative}；人工只使用对应 deploy.sh/load/status/CGI 入口"
        opts = script_options(source, _facts=_facts)
        parameters = ", ".join(opts) if opts else "无公开操作员参数；参数由上层配置固定。"
        inputs = "已发布 release、受管配置/请求、日志或设备端 HTTP 资源。"
        outputs = "受管状态、日志、配置、health 或设备应用回执；所有写入留在规定根目录。"
        success = "上层 health/status、PID/退出码、receipt 与输出身份同时满足合同。"
        recovery = "使用上层 status/health/logs 或事务恢复；不要脱离 supervisor/systemd 手工重启子进程。"
        example = (
            "./host-tools/deploy.sh status --json"
            if relative.startswith("docker/")
            else "python3 -B DAY0-Prepare/11-load.py DAY0-Prepare/<project> --host-role=management-server --prod"
        )
    else:
        direct = (
            "生产由 switch-collection-worker.py 或各网络目录 cron.sh 编排；排障局部重采可按本节参数手工运行。"
            if relative == "monitor/collector-cron.py"
            else "是；操作前先运行 --help、--validate、dry-run 或 --plan（若提供）。"
        )
        environment = {
            "DAY0-Prepare": "项目电脑、Native 管理服务器或通用容器内部。",
            "tools": "项目电脑或管理服务器（hotfix.py 仅限 Native；tar-for-download.py 在管理端）。",
            "infra": "项目电脑或 Linux 管理服务器；Native 与通用 Docker 互斥。",
            "monitor": "管理服务器或通用容器受管 monitor 根。",
            "ztp": "管理服务器、通用容器或独立生成预览环境。",
            "ethernet": "管理服务器 Ethernet 采集/分析或主机信息采集终端。",
            "infiniband": "具备 IB/UFM 设备访问权限的受控主机。",
            "nvlink": "具备 NVOS/NVLink 交换机访问权限的受控主机。",
        }.get(top, "受控工作树或模块 README 指定主机。")
        scenario = f"执行“{TOP_LEVEL_PURPOSE.get(top, 'HTTP ZTP 维护')}”中的受控步骤。"
        prerequisite = "项目（-p/--project、--project-dir 或 project-files）、范围与权限已确认；CLI 启用 allow_abbrev=False。"
        syntax = f"bash {relative} [options]" if source.suffix.lower() == ".sh" else f"python3 -B {relative} [options]"
        opts = script_options(source, _facts=_facts)
        parameters = ", ".join(opts) if opts else "该入口没有可静态提取的长选项；以文件头、所属 README 和实际 --help 为准。"
        inputs = "项目输入（01-global.yaml、02-devices_config.csv、04-host-interfaces.csv、p2p.xlsx）或采集归档。"
        outputs = "标准输出、退出码（用法/退役参数错误返回 2）及配置、报告、0600 归档或状态文件。"
        success = "退出码 0，后置校验、archive-manifest.json、receipt 或状态全部通过。"
        recovery = "遇错即停并保留原日志与回执；可用 tools/http-doctor.py 排查后重试。"
        example = OPERATOR_EXAMPLES.get(relative)
        if relative == "DAY0-Prepare/11-load.py":
            environment = (
                "以下示例仅在 canonical 项目电脑运行；Linux 项目电脑须声明 "
                "--host-role=workstation。Native 管理服务器须另用 "
                "--host-role=management-server；通用 Docker 由 host-tools/deploy.sh load 编排。"
            )
        if not example:
            if is_python_main(source, _facts=_facts):
                example = f"python3 -B {relative} --help"
            elif source.suffix.lower() == ".sh":
                example = f"bash {relative} --help"
            else:
                example = f"python3 -B -m py_compile {relative}  # 仅语法验证；实际运行由上层流程负责"
    return {
        "purpose": purpose,
        "direct": direct,
        "environment": environment,
        "scenario": scenario,
        "prerequisite": prerequisite,
        "syntax": syntax,
        "parameters": parameters,
        "inputs": inputs,
        "outputs": outputs,
        "success": success,
        "recovery": recovery,
        "example": example,
    }


def render_script_reference(root: Path, inventory: tuple[str, ...], *, _facts: _InvocationSources | None = None) -> str:
    scripts = operator_script_inventory(root, inventory)
    groups: dict[str, list[str]] = defaultdict(list)
    for relative in scripts:
        groups[Path(relative).parts[0]].append(relative)
    lines = [
        "        <div class=\"catalog-summary\">",
        f"          <span><strong>{len(scripts)}</strong> 个面向操作员与治理入口脚本</span>",
        f"          <span><strong>{len(groups)}</strong> 个功能分组</span>",
        "          <span>已剔除单测与内部私有库（支持顶部搜索框按卡片过滤与关键词高亮）</span>",
        "        </div>",
        "        <div class=\"callout warning\"><strong>统一 CLI 规范（REQ23）</strong>全部用户侧脚本统一启用 <code>allow_abbrev=False</code>、移除冗余 <code>-v/--verbose</code>，并支持同目录 <code>project-files</code> 自动定位活动项目；操作前先运行 <code>--help</code>、<code>--validate</code> 或 <code>--plan</code>。</div>",
    ]
    labels = (
        ("作用：", "purpose"), ("是否直接运行：", "direct"),
        ("运行环境：", "environment"), ("使用场景：", "scenario"),
        ("前置条件：", "prerequisite"), ("语法/调用方式：", "syntax"),
        ("主要参数：", "parameters"), ("输入：", "inputs"),
        ("输出/状态：", "outputs"), ("成功判据：", "success"),
        ("失败恢复：", "recovery"),
    )
    for group in sorted(groups, key=lambda value: (value.startswith("."), value.lower())):
        group_id = re.sub(r"[^a-z0-9]+", "-", group.lower()).strip("-")
        lines.append(
            f"        <h4 id=\"v2-script-group-{group_id}\" "
            f"data-nav-title=\"{html.escape(group, quote=True)}/ 脚本\">"
            f"{html.escape(group)}/ — {len(groups[group])} 个脚本</h4>"
        )
        for relative in groups[group]:
            profile = script_profile(root, relative, _facts=_facts)
            dl_items = "".join(
                f"<dt>{label}</dt><dd>{html.escape(profile[key])}</dd>"
                for label, key in labels
            )
            lines += [
                f"        <details data-script-reference=\"{html.escape(relative, quote=True)}\" class=\"script-reference\">",
                f"          <summary><code>{html.escape(relative)}</code> — {html.escape(profile['purpose'])}</summary>",
                f"          <div class=\"script-body\"><dl>{dl_items}</dl>",
                f"          <p><strong>示例：</strong></p><pre><code>{html.escape(profile['example'])}</code></pre></div>",
                "        </details>",
            ]
    return "\n".join(lines)


def replace_block(text: str, begin: str, end: str, generated: str) -> str:
    if text.count(begin) != 1 or text.count(end) != 1:
        raise RuntimeError(f"manual must contain exactly one marker pair: {begin}")
    prefix, remainder = text.split(begin, 1)
    _old, suffix = remainder.split(end, 1)
    return f"{prefix}{begin}\n{generated}\n{end}{suffix}"


def render_manual(root: Path = ROOT) -> str:
    manual = root / "user-manual.html"
    current = manual.read_text(encoding="utf-8")
    inventory = repository_inventory(root)
    facts = _InvocationSources()
    rendered = replace_block(
        current, FILE_BEGIN, FILE_END, render_file_catalog(root, inventory, _facts=facts),
    )
    return replace_block(
        rendered, SCRIPT_BEGIN, SCRIPT_END,
        render_script_reference(root, inventory, _facts=facts),
    )


def atomic_write(path: Path, text: str) -> None:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise RuntimeError(f"refusing unsafe manual target: {path}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, stat.S_IMODE(before.st_mode))
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary.exists():
            temporary.unlink()


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Regenerate the operator file & CLI catalog blocks in user-manual.html.",
        allow_abbrev=False,
    )
    result.add_argument(
        "--check", action="store_true",
        help="验证已检入的 user-manual.html 与当前仓库清单逐字节一致（只读，不修改文件）。取值格式：布尔开关。默认关闭。约束：不一致返回退出码 1。",
    )
    return result


def main(argv: list[str] | None = None) -> int:
    effective = list(argv) if argv is not None else None
    check_tokens = effective if effective is not None else os.sys.argv[1:]
    for bad in ("-v", "--verbose"):
        if bad in check_tokens and "-h" not in check_tokens and "--help" not in check_tokens:
            os.sys.stderr.write(
                f"update-user-manual.py: error: 冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除（收到 {bad}）\n"
            )
            return 2
    args = parser().parse_args(effective)
    current = MANUAL.read_text(encoding="utf-8")
    rendered = render_manual(ROOT)
    if args.check:
        if current != rendered:
            print("user-manual.html is stale; run tools/update-user-manual.py")
            return 1
        print("user-manual.html exhaustive catalog is current")
        return 0
    if current == rendered:
        print("user-manual.html is already current")
        return 0
    atomic_write(MANUAL, rendered)
    print("updated user-manual.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
