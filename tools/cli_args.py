#!/usr/bin/env python3
"""Single-source stdlib CLI parameter dictionary and parser helpers (v3.1.22 REQ23).

Centralizes cross-script parameter semantics, allowed enum descriptions, numeric
range validators, strict `allow_abbrev=False` parser construction, `-v/--verbose`
prohibition, and retired-flag migration diagnostics (exit code 2).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Optional, Sequence
import sys


@dataclass(frozen=True)
class CliParamSpec:
    """Canonical specification for one shared CLI parameter."""

    key: str
    flags: tuple[str, ...]
    summary: str
    value_format: str
    default_behavior: str
    constraints: str
    enum_descriptions: Mapping[str, str] = MappingProxyType({})


ENUM_VALUE_DESCRIPTIONS: Mapping[str, Mapping[str, str]] = MappingProxyType({
    "deployment_scope": MappingProxyType({
        "all": "同时生成/覆盖生产环境（prod）与仿真环境（air）配置制品",
        "prod": "仅针对生产物理网络环境（prod）生成或部署",
        "air": "仅针对 AIR 仿真环境（air）生成或部署",
    }),
    "ztp_monitor_scope": MappingProxyType({
        "auto": "按项目激活拓扑与运行环境自动选择监控范围",
        "prod": "仅监控生产环境（prod）交换机 ZTP 状态",
        "air": "仅监控 AIR 仿真环境（air）交换机 ZTP 状态",
    }),
    "scope": MappingProxyType({
        "auto": "按当前环境与已发布配置自动识别目标运行域",
        "all": "同时覆盖 prod 与 air 两个运行域",
        "prod": "仅操作或采集生产物理环境（prod）设备",
        "air": "仅操作或采集 AIR 仿真环境（air）设备",
    }),
    "device_type": MappingProxyType({
        "eth": "标准以太网管理/带内交换机（Cumulus Linux）",
        "eth_spx": "以太网兼 SPX 角色交换机（Cumulus Linux）",
        "spx": "独立 SPX 计算网以太网交换机（Cumulus Linux）",
        "air": "AIR 仿真环境 Cumulus VX 交换机",
        "eth_jump": "以太网带外跳板设备",
        "ib": "InfiniBand 交换机（NVOS）",
        "server_ufm": "UFM 管理节点服务器（归属 IB 采集通道）",
        "nvl": "NVLink 交换机（NVOS）",
        "server": "通用基础设施服务器（兼容旧名）",
        "server_mgmt": "管理基础设施服务器",
    }),
    "component_type": MappingProxyType({
        "all": "全部受支持镜像/固件组件",
        "os": "交换机操作系统镜像（Cumulus Linux / NVOS）",
        "cumulus": "Cumulus Linux 操作系统镜像",
        "nvos": "NVOS 操作系统镜像",
        "bios": "交换机主板 BIOS 固件包",
        "cpld": "交换机 CPLD 固件包",
        "ufm": "UFM 软件/升级制品包",
    }),
})


CLI_PARAMETER_SPECS: Mapping[str, CliParamSpec] = MappingProxyType({
    "project": CliParamSpec(
        key="project",
        flags=("-p", "--project"),
        summary="指定本次操作的 DAY0 项目名称（位于 DAY0-Prepare/<project>）或项目目录路径。",
        value_format="非空项目名或目录路径字符串",
        default_behavior="未传时按三级优先级自动解析（入口同目录 project-files -> DAY0-Prepare/activate-project）。",
        constraints="若脚本同时兼容历史位置参数 project，严禁与位置参数重复同传。",
    ),
    "expect_project": CliParamSpec(
        key="expect_project",
        flags=("--expect-project",),
        summary="卸载/停服防误操作保护：要求当前激活项目名必须与该值完全一致才允许继续。",
        value_format="非空 DAY0 项目目录名",
        default_behavior="未传时卸载当前活动项目（交互模式下提示确认）。",
        constraints="与可选位置项目名参数互斥；若与 activate-project 不一致则在停服务前立即拒绝退出。",
    ),
    "project_dir": CliParamSpec(
        key="project_dir",
        flags=("--project-dir",),
        summary="为独立/离线工具显式指定读取输入的项目目录路径。",
        value_format="已存在的项目目录路径",
        default_behavior="未传时优先使用独立文件参数或入口同目录 project-files / activate-project。",
        constraints="显式传入时直接绑定该目录，不依赖先运行 01-a-setup.py。",
    ),
    "deployment_scope": CliParamSpec(
        key="deployment_scope",
        flags=("--deployment-scope",),
        summary="指定配置生成、镜像准备或部署发布的环境范围。",
        value_format="枚举值",
        default_behavior="默认按脚本声明的默认部署范围执行。",
        constraints="仅控制生成/部署目标环境，不等同于后台监控 --ztp-monitor-scope 或设备类型 --device-type。",
        enum_descriptions=ENUM_VALUE_DESCRIPTIONS["deployment_scope"],
    ),
    "ztp_monitor_scope": CliParamSpec(
        key="ztp_monitor_scope",
        flags=("--ztp-monitor-scope",),
        summary="指定 11-load.py 联动启动后台 ZTP 监控服务的观察环境范围。",
        value_format="枚举值",
        default_behavior="默认 auto 自动匹配当前发布环境。",
        constraints="仅作用于后台 ZTP 监控进程，不影响主配置生成范围（主生成范围请用 --deployment-scope）。",
        enum_descriptions=ENUM_VALUE_DESCRIPTIONS["ztp_monitor_scope"],
    ),
    "scope": CliParamSpec(
        key="scope",
        flags=("--scope",),
        summary="指定运行期状态查看、数据采集、诊断或手工操作的目标环境范围。",
        value_format="枚举值",
        default_behavior="按各工具默认策略自动探测或取默认域。",
        constraints="替代已退役的混义 --type；按设备类别过滤请使用 --device-type。",
        enum_descriptions=ENUM_VALUE_DESCRIPTIONS["scope"],
    ),
    "device_type": CliParamSpec(
        key="device_type",
        flags=("--device-type",),
        summary="按 02-devices_config.csv 的 type 列筛选目标设备类别。",
        value_format="设备类型枚举值",
        default_behavior="未传时包含当前通道支持的全部设备类别。",
        constraints="仅过滤设备类别；指定 prod/air 运行环境请使用 --scope。",
        enum_descriptions=ENUM_VALUE_DESCRIPTIONS["device_type"],
    ),
    "component_type": CliParamSpec(
        key="component_type",
        flags=("--component-type",),
        summary="指定下载、校验或操作的软件包/固件组件类别。",
        value_format="组件类别枚举值",
        default_behavior="未传时处理全部已声明组件。",
        constraints="替代镜像工具旧混义 --type。",
        enum_descriptions=ENUM_VALUE_DESCRIPTIONS["component_type"],
    ),
    "devices": CliParamSpec(
        key="devices",
        flags=("--devices",),
        summary="按主机名列表或范围表达式选择目标设备子集（由 tools/hostname_ranges.py 解析，如 sw[01-04],sw08）。",
        value_format="非空主机名范围表达式 EXPR",
        default_behavior="未传时默认作用于当前范围内的全部受管设备。",
        constraints="严禁传空字符串；与单机位置选择器或 --host 互斥；局部采集不触发全网在线工单关单同步。",
    ),
    "devices_file": CliParamSpec(
        key="devices_file",
        flags=("--devices-file",),
        summary="显式指定设备清单 CSV 文件路径（如 02-devices_config.csv 或子网设备表）。",
        value_format="可读 CSV 文件路径 PATH",
        default_behavior="未传时从当前绑定项目目录自动定位设备清单。",
        constraints="专表示 CSV 文件路径（收编原 --csv / --devices-config）；按设备名筛选请用 --devices。",
    ),
    "inventory_rules": CliParamSpec(
        key="inventory_rules",
        flags=("--inventory-rules",),
        summary="指定拓扑设备角色分类规则文件（01-inventory.log）路径。",
        value_format="可读规则文件路径 PATH",
        default_behavior="未传时读取项目 p2p-rules/01-inventory.log。",
        constraints="文件须符合 [Role] 段优先匹配语法。",
    ),
    "jobs": CliParamSpec(
        key="jobs",
        flags=("--jobs",),
        summary="指定单层并发执行工作线程/子进程上限。",
        value_format="正整数（>= 1）",
        default_behavior="使用各工具预设的安全并发度。",
        constraints="收编原 --max-workers；数值须在工具允许区间内。",
    ),
    "connect_timeout": CliParamSpec(
        key="connect_timeout",
        flags=("--connect-timeout",),
        summary="指定单次 SSH/网络建连超时时间（秒）。",
        value_format="正数秒数（>= 1）",
        default_behavior="使用各工具默认建连超时秒数。",
        constraints="收编原 --ssh-timeout；仅控制建连握手超时。",
    ),
    "since_minutes": CliParamSpec(
        key="since_minutes",
        flags=("--since-minutes",),
        summary="指定日志或事件回溯的时间窗口长度（分钟）。",
        value_format="正整数分钟数（>= 1）",
        default_behavior="使用工具默认回溯时间窗。",
        constraints="收编原 --since。",
    ),
    "monitor_interval": CliParamSpec(
        key="monitor_interval",
        flags=("--monitor-interval",),
        summary="指定监控轮询间隔时间（秒）。",
        value_format="正整数秒数（>= 1）",
        default_behavior="使用默认轮询周期。",
        constraints="收编原 --ztp-monitor-interval。",
    ),
    "yes": CliParamSpec(
        key="yes",
        flags=("-y", "--yes"),
        summary="自动确认交互式提示（非交互批处理模式）。",
        value_format="布尔开关（无参数值）",
        default_behavior="默认关闭，涉及状态变更的操作在终端交互确认。",
        constraints="不会跳过输入合法性、权限或活动项目匹配硬门禁。",
    ),
    "output_dir": CliParamSpec(
        key="output_dir",
        flags=("--output-dir",),
        summary="指定生成结果或诊断产物的输出目录路径。",
        value_format="目录路径 DIR",
        default_behavior="使用脚本默认受管输出目录。",
        constraints="专用于目录输出；单文件输出请使用 -o / --output。",
    ),
    "output_file": CliParamSpec(
        key="output_file",
        flags=("-o", "--output"),
        summary="指定单个输出文件或归档包的目标路径。",
        value_format="文件路径 FILE",
        default_behavior="按脚本默认命名规则生成输出路径。",
        constraints="专用于单文件输出；目录输出请使用 --output-dir。",
    ),
    "json": CliParamSpec(
        key="json",
        flags=("--json",),
        summary="以结构化 JSON 格式输出检查或状态结果（便于自动化解析）。",
        value_format="布尔开关（无参数值）",
        default_behavior="默认输出面向操作员的可读文本。",
        constraints="仅改变输出编码格式，不改变退出码语义。",
    ),
})


STANDARD_RETIRED_FLAGS: Mapping[str, tuple[Optional[str], str]] = MappingProxyType({
    "-v": (None, "冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除；默认输出标准清晰日志"),
    "--verbose": (None, "冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除；默认输出标准清晰日志"),
    "--type": ("--scope / --deployment-scope / --device-type", "混义参数 --type 已在 v3.1.22 退役拆分"),
    "--force": ("--allow-validation-warnings / --allow-unhealthy / --resync / --overwrite", "歧义参数 --force 已在 v3.1.22 按真实语义拆分"),
    "--csv": ("--devices-file", "参数 --csv 已统一更名为 --devices-file"),
    "--devices-config": ("--devices-file", "参数 --devices-config 已统一更名为 --devices-file"),
    "--max-workers": ("--jobs", "并发参数 --max-workers 已统一更名为 --jobs"),
    "--ssh-timeout": ("--connect-timeout", "建连超时参数 --ssh-timeout 已统一更名为 --connect-timeout"),
    "--since": ("--since-minutes", "时间窗参数 --since 已统一更名为 --since-minutes"),
    "--ztp-monitor-interval": ("--monitor-interval", "轮询间隔参数 --ztp-monitor-interval 已统一更名为 --monitor-interval"),
    "--exit-on-complete": ("--collect-on-complete", "误导性参数 --exit-on-complete 已退役"),
    "--generate-json-only": ("--generate-json", "重复别名 --generate-json-only 已合并至 --generate-json"),
    "--strict-lldp": (None, "无作用历史开关 --strict-lldp 已退役"),
    "--device-aliases": (None, "旧 JSON 别名参数 --device-aliases 已退役；请维护项目 04-device-aliases.csv"),
    "--eth-info": ("--archive-dir", "旧参数 --eth-info 已统一为 --archive-dir"),
    "--bond0-ip": ("--http-server-ip", "硬编码旧名 --bond0-ip 已统一为 --http-server-ip"),
    "--xlsx-output": ("-o / --output", "重复输出参数 --xlsx-output 已统一为 -o / --output"),
    "--node": ("--devices", "设备选择参数 --node 已统一为 --devices"),
    "--finish-transaction": (None, "finish-project 内部参数 --finish-transaction 已随 REQ27 退役"),
    "--full-workspace": (None, "整仓打包参数 --full-workspace 已随 REQ22-B 退役"),
    "--include-images": (None, "旧打包参数 --include-images 已随 REQ22-B 退役"),
    "--include-apps": (None, "旧打包参数 --include-apps 已随 REQ22-B 退役"),
    "--include-firmware": (None, "旧打包参数 --include-firmware 已随 REQ22-B 退役"),
    "--max-file-size-mib": (None, "旧打包参数 --max-file-size-mib 已随 REQ22-B 退役"),
})


def format_param_help(
    spec: CliParamSpec,
    *,
    choices: Optional[Sequence[str]] = None,
    default: object = None,
    help_extra: str = "",
) -> str:
    """Build deterministic unified `--help` prose containing all 4 required elements."""
    parts: list[str] = [spec.summary]
    if choices:
        choice_items: list[str] = []
        for choice in choices:
            desc = spec.enum_descriptions.get(str(choice), "")
            choice_items.append(f"{choice}（{desc}）" if desc else str(choice))
        parts.append("可选值：" + "；".join(choice_items) + "。")
    else:
        parts.append(f"取值格式：{spec.value_format}。")

    if default is not None and default is not False and default != "":
        parts.append(f"默认值：{default}。")
    else:
        parts.append(spec.default_behavior)

    parts.append(f"约束：{spec.constraints}")
    if help_extra.strip():
        parts.append(help_extra.strip())
    return " ".join(parts).replace("%", "%%")


def _format_retired_message(
    prog: str,
    flag: str,
    replacement: Optional[str],
    reason: Optional[str],
) -> str:
    default_repl, default_reason = STANDARD_RETIRED_FLAGS.get(flag, (None, f"参数 {flag} 已退役"))
    eff_repl = replacement if replacement is not None else default_repl
    eff_reason = reason if reason else default_reason
    hint = f"；请改用 {eff_repl}" if eff_repl else ""
    prefix = f"{prog}: error: " if prog else "error: "
    return f"{prefix}{eff_reason}（收到 {flag}）{hint}\n"


def _scan_argv_for_retired(
    argv: Sequence[str],
    retired_rules: Mapping[str, tuple[Optional[str], Optional[str]]],
) -> Optional[tuple[str, Optional[str], Optional[str]]]:
    tokens = list(argv)
    head: list[str] = []
    for tok in tokens:
        if tok == "--":
            break
        head.append(tok)
    if "-h" in head or "--help" in head:
        return None
    for tok in head:
        if tok in retired_rules:
            repl, rsn = retired_rules[tok]
            return tok, repl, rsn
        if tok.startswith("--") and "=" in tok:
            opt = tok.split("=", 1)[0]
            if opt in retired_rules:
                repl, rsn = retired_rules[opt]
                return opt, repl, rsn
    return None


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser enforcing `allow_abbrev=False`, no `-v/--verbose`, and retired-flag hints."""

    def __init__(self, *args, **kwargs) -> None:
        if kwargs.get("allow_abbrev", False):
            raise ValueError("v3.1.22 REQ23 forbids allow_abbrev=True on CLI parsers")
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)
        self._retired_flags: dict[str, tuple[Optional[str], Optional[str]]] = {
            "-v": STANDARD_RETIRED_FLAGS["-v"],
            "--verbose": STANDARD_RETIRED_FLAGS["--verbose"],
        }

    def add_argument(self, *args, **kwargs):  # type: ignore[override]
        if "-v" in args or "--verbose" in args:
            raise ValueError("v3.1.22 REQ23 forbids registering -v / --verbose on managed CLI parsers")
        return super().add_argument(*args, **kwargs)

    def add_subparsers(self, **kwargs):  # type: ignore[override]
        kwargs.setdefault("parser_class", _StrictArgumentParser)
        return super().add_subparsers(**kwargs)

    def parse_known_args(self, args=None, namespace=None):  # type: ignore[override]
        effective_argv = sys.argv[1:] if args is None else list(args)
        hit = _scan_argv_for_retired(effective_argv, self._retired_flags)
        if hit is not None:
            flag, repl, rsn = hit
            self.exit(2, _format_retired_message(self.prog, flag, repl, rsn))
        return super().parse_known_args(effective_argv, namespace)


def create_parser(
    *,
    prog: Optional[str] = None,
    description: Optional[str] = None,
    epilog: Optional[str] = None,
    formatter_class: type[argparse.HelpFormatter] = argparse.RawDescriptionHelpFormatter,
    add_help: bool = True,
    allow_abbrev: bool = False,
    **kwargs,
) -> argparse.ArgumentParser:
    """Create a standard `allow_abbrev=False` CLI parser with `-v/--verbose` rejection."""
    if allow_abbrev:
        raise ValueError("create_parser requires allow_abbrev=False (REQ23)")
    return _StrictArgumentParser(
        prog=prog,
        description=description,
        epilog=epilog,
        formatter_class=formatter_class,
        add_help=add_help,
        allow_abbrev=False,
        **kwargs,
    )


def reject_retired_flag(
    target: argparse.ArgumentParser | Sequence[str],
    flag: str | Iterable[str],
    replacement: Optional[str] = None,
    *,
    reason: Optional[str] = None,
    prog: str = "",
) -> None:
    """Register retired flag(s) on a parser OR validate an argv sequence immediately (exit 2)."""
    flags = (flag,) if isinstance(flag, str) else tuple(flag)
    if not flags or any(not isinstance(f, str) or not f.startswith("-") for f in flags):
        raise ValueError(f"invalid retired flag specification: {flag!r}")

    if isinstance(target, argparse.ArgumentParser):
        registry = getattr(target, "_retired_flags", None)
        if registry is None:
            registry = {}
            setattr(target, "_retired_flags", registry)
            orig_parse_known = target.parse_known_args

            def _wrapped_parse_known(args=None, namespace=None):
                eff = sys.argv[1:] if args is None else list(args)
                hit = _scan_argv_for_retired(eff, registry)
                if hit is not None:
                    f_hit, repl_hit, rsn_hit = hit
                    target.exit(2, _format_retired_message(target.prog, f_hit, repl_hit, rsn_hit))
                return orig_parse_known(eff, namespace)

            target.parse_known_args = _wrapped_parse_known  # type: ignore[method-assign]
        for item in flags:
            registry[item] = (replacement, reason)
        return

    rules = {item: (replacement, reason) for item in flags}
    hit = _scan_argv_for_retired(list(target), rules)
    if hit is not None:
        f_hit, repl_hit, rsn_hit = hit
        sys.stderr.write(_format_retired_message(prog, f_hit, repl_hit, rsn_hit))
        raise SystemExit(2)


def _non_empty_expr(label: str) -> Callable[[str], str]:
    def _validator(raw: str) -> str:
        cleaned = str(raw or "").strip()
        if not cleaned:
            raise argparse.ArgumentTypeError(f"{label} 不能为空字符串")
        return cleaned
    return _validator


def _bounded_int(label: str, min_value: int, max_value: Optional[int] = None) -> Callable[[str], int]:
    def _validator(raw: str) -> int:
        try:
            val = int(str(raw).strip(), 10)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"{label} 必须是整数：{raw!r}") from exc
        if val < min_value:
            raise argparse.ArgumentTypeError(f"{label} 必须 >= {min_value}（收到 {val}）")
        if max_value is not None and val > max_value:
            raise argparse.ArgumentTypeError(f"{label} 必须 <= {max_value}（收到 {val}）")
        return val
    return _validator


def _bounded_number(
    label: str,
    type_fn: Callable[[str], int | float],
    min_value: int | float,
    max_value: Optional[int | float] = None,
) -> Callable[[str], int | float]:
    def _validator(raw: str) -> int | float:
        try:
            val = type_fn(str(raw).strip())
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"{label} 数值无效：{raw!r}") from exc
        if val < min_value:
            raise argparse.ArgumentTypeError(f"{label} 必须 >= {min_value}（收到 {val}）")
        if max_value is not None and val > max_value:
            raise argparse.ArgumentTypeError(f"{label} 必须 <= {max_value}（收到 {val}）")
        return val
    return _validator


def _target_container(parser: argparse.ArgumentParser, mutex_group: object = None):
    return mutex_group if mutex_group is not None else parser


def add_project_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    allow_short: bool = True,
    dest: str = "project",
    metavar: str = "PROJECT",
    mutex_group: object = None,
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["project"]
    flags = ("-p", "--project") if allow_short else ("--project",)
    return _target_container(parser, mutex_group).add_argument(
        *flags,
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--project"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_expect_project_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    dest: str = "expect_project",
    metavar: str = "PROJECT",
    mutex_group: object = None,
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["expect_project"]
    return _target_container(parser, mutex_group).add_argument(
        "--expect-project",
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--expect-project"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_project_dir_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    dest: str = "project_dir",
    metavar: str = "DIR",
    mutex_group: object = None,
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["project_dir"]
    return _target_container(parser, mutex_group).add_argument(
        "--project-dir",
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--project-dir"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_deployment_scope_arg(
    parser: argparse.ArgumentParser,
    *,
    choices: Sequence[str] = ("all", "prod", "air"),
    default: Optional[str] = "all",
    required: bool = False,
    dest: str = "deployment_scope",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["deployment_scope"]
    return parser.add_argument(
        "--deployment-scope",
        dest=dest,
        choices=tuple(choices),
        default=default,
        required=required,
        help=format_param_help(spec, choices=choices, default=default, help_extra=help_extra),
    )


def add_ztp_monitor_scope_arg(
    parser: argparse.ArgumentParser,
    *,
    choices: Sequence[str] = ("auto", "prod", "air"),
    default: Optional[str] = "auto",
    required: bool = False,
    dest: str = "ztp_monitor_scope",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["ztp_monitor_scope"]
    return parser.add_argument(
        "--ztp-monitor-scope",
        dest=dest,
        choices=tuple(choices),
        default=default,
        required=required,
        help=format_param_help(spec, choices=choices, default=default, help_extra=help_extra),
    )


def add_scope_arg(
    parser: argparse.ArgumentParser,
    *,
    choices: Sequence[str] = ("auto", "all", "prod", "air"),
    default: Optional[str] = None,
    required: bool = False,
    dest: str = "scope",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["scope"]
    return parser.add_argument(
        "--scope",
        dest=dest,
        choices=tuple(choices),
        default=default,
        required=required,
        help=format_param_help(spec, choices=choices, default=default, help_extra=help_extra),
    )


def add_device_type_arg(
    parser: argparse.ArgumentParser,
    *,
    choices: Optional[Sequence[str]] = ("eth", "eth_spx", "spx", "ib", "server_ufm", "nvl", "air"),
    default: Optional[str] = None,
    required: bool = False,
    dest: str = "device_type",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["device_type"]
    kwargs: dict[str, object] = {
        "dest": dest,
        "default": default,
        "required": required,
        "help": format_param_help(spec, choices=choices, default=default, help_extra=help_extra),
    }
    if choices is not None:
        kwargs["choices"] = tuple(choices)
    return parser.add_argument("--device-type", **kwargs)


def add_component_type_arg(
    parser: argparse.ArgumentParser,
    *,
    choices: Optional[Sequence[str]] = ("all", "os", "cumulus", "nvos", "bios", "cpld", "ufm"),
    default: Optional[str] = None,
    required: bool = False,
    dest: str = "component_type",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["component_type"]
    kwargs: dict[str, object] = {
        "dest": dest,
        "default": default,
        "required": required,
        "help": format_param_help(spec, choices=choices, default=default, help_extra=help_extra),
    }
    if choices is not None:
        kwargs["choices"] = tuple(choices)
    return parser.add_argument("--component-type", **kwargs)


def add_devices_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    dest: str = "devices",
    metavar: str = "EXPR",
    mutex_group: object = None,
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["devices"]
    return _target_container(parser, mutex_group).add_argument(
        "--devices",
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--devices"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_devices_file_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    dest: str = "devices_file",
    metavar: str = "PATH",
    mutex_group: object = None,
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["devices_file"]
    return _target_container(parser, mutex_group).add_argument(
        "--devices-file",
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--devices-file"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_inventory_rules_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    dest: str = "inventory_rules",
    metavar: str = "PATH",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["inventory_rules"]
    return parser.add_argument(
        "--inventory-rules",
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--inventory-rules"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_jobs_arg(
    parser: argparse.ArgumentParser,
    *,
    default: Optional[int] = None,
    min_value: int = 1,
    max_value: Optional[int] = 256,
    required: bool = False,
    dest: str = "jobs",
    metavar: str = "N",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["jobs"]
    return parser.add_argument(
        "--jobs",
        dest=dest,
        required=required,
        default=default,
        type=_bounded_int("--jobs", min_value, max_value),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_connect_timeout_arg(
    parser: argparse.ArgumentParser,
    *,
    default: Optional[int | float] = None,
    min_value: int | float = 1,
    max_value: Optional[int | float] = 3600,
    type_fn: Callable[[str], int | float] = int,
    required: bool = False,
    dest: str = "connect_timeout",
    metavar: str = "SECONDS",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["connect_timeout"]
    return parser.add_argument(
        "--connect-timeout",
        dest=dest,
        required=required,
        default=default,
        type=_bounded_number("--connect-timeout", type_fn, min_value, max_value),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_since_minutes_arg(
    parser: argparse.ArgumentParser,
    *,
    default: Optional[int] = None,
    min_value: int = 1,
    max_value: Optional[int] = 525600,
    required: bool = False,
    dest: str = "since_minutes",
    metavar: str = "MINUTES",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["since_minutes"]
    return parser.add_argument(
        "--since-minutes",
        dest=dest,
        required=required,
        default=default,
        type=_bounded_int("--since-minutes", min_value, max_value),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_monitor_interval_arg(
    parser: argparse.ArgumentParser,
    *,
    default: Optional[int] = None,
    min_value: int = 1,
    max_value: Optional[int] = 86400,
    required: bool = False,
    dest: str = "monitor_interval",
    metavar: str = "SECONDS",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["monitor_interval"]
    return parser.add_argument(
        "--monitor-interval",
        dest=dest,
        required=required,
        default=default,
        type=_bounded_int("--monitor-interval", min_value, max_value),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_yes_arg(
    parser: argparse.ArgumentParser,
    *,
    allow_short: bool = True,
    dest: str = "yes",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["yes"]
    flags = ("-y", "--yes") if allow_short else ("--yes",)
    return parser.add_argument(
        *flags,
        dest=dest,
        action="store_true",
        help=format_param_help(spec, help_extra=help_extra),
    )


def add_output_dir_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    dest: str = "output_dir",
    metavar: str = "DIR",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["output_dir"]
    return parser.add_argument(
        "--output-dir",
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--output-dir"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_output_file_arg(
    parser: argparse.ArgumentParser,
    *,
    required: bool = False,
    default: Optional[str] = None,
    allow_short: bool = True,
    dest: str = "output",
    metavar: str = "FILE",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["output_file"]
    flags = ("-o", "--output") if allow_short else ("--output",)
    return parser.add_argument(
        *flags,
        dest=dest,
        required=required,
        default=default,
        type=_non_empty_expr("--output"),
        metavar=metavar,
        help=format_param_help(spec, default=default, help_extra=help_extra),
    )


def add_json_arg(
    parser: argparse.ArgumentParser,
    *,
    dest: str = "json",
    help_extra: str = "",
):
    spec = CLI_PARAMETER_SPECS["json"]
    return parser.add_argument(
        "--json",
        dest=dest,
        action="store_true",
        help=format_param_help(spec, help_extra=help_extra),
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = create_parser(
        prog="python3 -m tools.cli_args",
        description="Inspect the v3.1.22 single-source CLI parameter dictionary (REQ23).",
    )
    add_json_arg(parser)
    args = parser.parse_args(argv)
    if args.json:
        import json

        payload = {
            key: {
                "flags": list(spec.flags),
                "summary": spec.summary,
                "value_format": spec.value_format,
                "default_behavior": spec.default_behavior,
                "constraints": spec.constraints,
            }
            for key, spec in CLI_PARAMETER_SPECS.items()
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    else:
        for key, spec in CLI_PARAMETER_SPECS.items():
            sys.stdout.write(f"{key} ({'/'.join(spec.flags)}): {spec.summary}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
