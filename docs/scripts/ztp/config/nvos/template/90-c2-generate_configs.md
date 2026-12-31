# `ztp/config/nvos/template/90-c2-generate_configs.py` 脚本架构与功能说明（NVOS 软链生成入口）

> 返回索引：[可执行功能脚本说明总索引](../../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../../user-manual.html)
>
> **软链接入口声明**：`ztp/config/nvos/template/90-c2-generate_configs.py` 是指向统一真实源码 [`ztp/config/cumulus/template/90-c2-generate_configs.py`](../../cumulus/template/90-c2-generate_configs.md) 的受管符号链接（Canonical Target：`../../cumulus/template/90-c2-generate_configs.py`）。本文专门说明软链路径如何自动触发 `--branch ib`、如何无 Jinja2 合成 IB 与 NVLink 交换机 NVOS YAML，以及与 Cumulus 入口的参数契约差异。

## 1. 在整个项目中的位置与上下游关系

`ztp/config/nvos/template/90-c2-generate_configs.py` 是 InfiniBand（`type=ib`）与 GB200 NVLink（`type=nvl`）交换机的**标准 NVOS ZTP 配置生成器入口**。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在正常发布与 `--diff` 预览流程中（当范围覆盖 `ib` 或 `nvl` 时）调用本软链入口生成候选 NVOS YAML；
  - **操作员/实施工程师 CLI**：独立预渲染并审阅 IB 或 NVLink 交换机的管理网与系统底座配置。
- **下游消费方与协作模块**：
  - **[`ztp/config/nvos/d-hostname2mac.py`](../d-hostname2mac.md)**：读取本入口产出的 `99-output-ib_nvl/<timestamp>-ib/` 与 `<timestamp>-nvl/` 目录，创建 `<mac>.yaml`、`sn-<SN>.yaml` 与 `.id` 侧车并原子切换 `nvos/latest_yaml`；
  - **同源系统底座复用**：内部动态加载 `d-hostname2mac.py` 的 `_strict_yaml_load` 与 `_default_document_with_global`，以 `ztp/config/nvos/default.yaml` 为中性骨架叠加 `01-global.yaml` 的 `ib` / `nvl` 家族策略，保证专属 YAML 与默认回退 YAML 的 `system` 段 100% 同源一致。

## 2. 核心职责、运行环境与适用场景

选择 `template=mini` 的交换机先按所属网络和版本生成管理配置。内置来源可以直接使用。第三方候选在副本中合入管理项并验证，保留原始业务输入。若第三方生成失败，查看 `99-output-ztp/mini/` 和日志，上次发布保持有效。管理配置本身不提供业务转发。 旧 NVOS 的空模板与 NA 仍可读取。

- **解决的核心工程问题**：
  1. **基于软链目录后缀的 `--branch ib` 自动路由**：脚本通过 `SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))` 保留软链所在的逻辑路径 `.../ztp/config/nvos/template`；`_parse_branch()` 检测到后缀为 `/config/nvos/template` 时自动启用 **`branch = "ib"`**，同时切换专属 CLI 解析器与输出根目录 `99-output-ib_nvl/`。
  2. **零 Jinja2 依赖的结构化字典直构合成（IB + NVLink 双族隔离生成）**：不同于 Cumulus 复杂的 EVPN/BGP Jinja2 模板渲染，IB 与 NVLink 交换机的数据面拓扑分别由 UFM OpenSM 与 NMX-Controller 动态编排，因此 NVOS ZTP YAML 聚焦于确定性的管理平面（`eth0`/`eth1` 地址与网关、`lo` 默认控制面入向 IPv4/IPv6 ACL）与系统平面（主机名、AAA 口令哈希、SSH 公钥、NTP、DNS、时区、ZTP 状态），直接通过 Python 结构化字典构建并按 `ib`、`nvl` 分目录独立校验与原子落盘。
  3. **与 Cumulus 生成入口的参数与范围差异对照**：

| 维度 | Cumulus 入口（`cumulus/template/...`） | NVOS 软链入口（`nvos/template/...`） |
|---|---|---|
| 自动推导分支 | `--branch eth` | `--branch ib`（同时覆盖 `type=ib` 与 `type=nvl`） |
| 模板引擎依赖 | 依赖 `Jinja2` + `03-templates-j2/*.j2` | **无需 Jinja2**，基于 `nvos/default.yaml` + Python 字典直构 |
| `--switch` 允许值 | 仅 `eth`（或省略） | 仅 **`ib`** 或 **`nvl`**（传入 `eth` 立即由 `parser.error` 退出码 `2` 拒绝） |
| `--deployment-scope` | `all`、`prod`、`air` | `all`、`prod`（传入 `air` 且未配 `eth` 立即拒绝；NVOS 不生成 AIR 目录） |
| Cumulus 专属参数 | 包含 `--verify`、`--fail-on-diff`、`--ref-dir`、`--skip-descriptions`、`--require-descriptions` | **完全隐藏且不接受上述 5 个 Cumulus 专属参数**（保持 CLI 干净无歧义） |
| 输出目录结构 | `99-output/<ts>[_with_desc]` + `<ts>_air` | `99-output-ib_nvl/<ts>-ib/` 与 `99-output-ib_nvl/<ts>-nvl/` |

## 3. 脚本自身架构与核心数据结构

1. **分家族系统底座构造函数 `_nvos_minimum_system(global_cfg, family)`**：
   - 读取已跟踪的 `ztp/config/nvos/default.yaml`，按 `family="ib"` 或 `family="nvl"` 注入 `01-global.yaml` 对应的 `common.switch.system`、账户口令哈希及公钥配置，返回经过严格校验的 `set.system` 字典，随后由 `_build_system_ib()` 填入单机 `hostname`。
2. **单机 NVOS 配置树 `_build_yaml_ib(dev, global_cfg)`**：
   - 生成顶层单元素列表 `[{"set": {"interface": ..., "system": ...}}]`：
     - `interface.eth0`：`ipv4.address.<ip>/<prefix>`、`ipv4.gateway.<gw>`、`type: eth`；
     - `interface.eth1`（当 CSV 配置了有效第二管理口时）：同构写入 `eth1` CIDR 与网关；
     - `interface.lo`：绑定 `acl-default-loopback` 与 `acl-default-loopback-ipv6` 入向 `control-plane` 默认保护策略。
3. **分组原子暂存器 `_generate_group_ib()`**：
   - 在 `99-output-ib_nvl/.<ts>-{ib,nvl}.stage-*/candidate/` 临时目录内逐台调用 `_write_yaml_ib()`（写出 `.tmp` 前先回读验证生成的 YAML 无语法/类型畸变），全组零错误并通过 `_validate_yaml_directory()` 复核后，调用 `_atomic_replace_directory()` 原子发布目录。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 软链路径识别与 `branch="ib"` 参数解析**：`_parse_branch()` 根据 `/config/nvos/template` 锁定 `ib` 分支，使用精简版 `generation_parser("ib")` 解析命令行参数。
2. **阶段 2 — 表头感知 CSV 解析与双族分桶（`_load_csv_ib`）**：读取 `02-devices_config.csv`（支持任意非重复扩展列 `sn`、兼容 `server_ufm` 短行自动跳过），将目标设备拆分为 `ib_devices`（`type == "ib"`）与 `nvl_devices`（`type == "nvl"`），并根据 `--switch ib|nvl` 过滤。
3. **阶段 3 — 独立字段与重复性预检**：分别执行 `_validate_fields_ib()`（校验必填 `eth0_ip`、前缀长度、`eth0_gw` 与主机名字符集）与 `_check_duplicates_ib()`（拦截重复主机名、管理 IP 或 MAC）；任一族存在输入缺陷时打印完整错误清单并零写入退出。
4. **阶段 4 — 外部导入或内置结构化合成**：若 `01-global.yaml` 将 `ib` 或 `nvl` 的 `yaml-file.source` 设为 `external`，走受控原字节保真导入校验；默认 `built-in` 模式则分别生成 `<timestamp>-ib/` 和/或 `<timestamp>-nvl/` 目录。

## 5. 命令行参数、输入源与输出产物契约

- **支持的命令行参数**：
  - `[HOSTNAME]`：可选目标设备名或通配模式，仅渲染匹配设备；
  - `-y, --yes`：非交互自动确认；
  - `--deployment-scope all|prod`：部署范围；
  - `--switch ib|nvl`：仅生成 IB 交换机或仅生成 NVLink 交换机配置（不传则同时生成项目中存在的两族）；
  - `--devices-file <CSV>`（别名 `--csv`）：指定设备清单 CSV 路径；
  - `--presentation-context standalone|load-parent`：输出提示上下文；
  - **已退役/拒绝参数（`D-01`）**：启用 `allow_abbrev=False` 严格参数匹配，历史冗余参数 `-v` / `--verbose` 已退役并显式拒绝（传入即返回退出码 `2`）；脚本内置 [`tools/exec_trace.py`](../../../../tools/exec_trace.md) 执行追踪支持（`D-03`）。
- **输入源**：`ztp/config/nvos/template/{01-global.yaml,02-devices_config.csv}`、`ztp/config/nvos/default.yaml`（及 `external` 模式下的 `import-configs/{ib,nvl}/`）。
- **输出产物**：`<project>/99-output-ib_nvl/<YYYYMMDD_HHMMSS>-ib/<hostname>.yaml` 与 `<YYYYMMDD_HHMMSS>-nvl/<hostname>.yaml`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - `ib` 与 `nvl` 采用同一时间戳前缀分别写入独立目录，任一目录出现单台校验错误均触发整组 `[ABORT]` 销毁临时暂存，绝不留下部分生成的残缺目录；
  - 针对 NVOS 25.02+ 的 GB200 NVLink 交换机，若不走 ZTP 而通过带外跳板运行 [`nvlink/bringup/initial-setup/initial-setup.py`](../../../../nvlink/bringup/initial-setup/initial-setup.md) 初始化管理口，初始化器会自动适配 `nv set interface eth0 ip address/gateway` 命令树；而在 ZTP 整份 YAML 烧写链路中由本脚本与 `nvos/d-hostname2mac.py` 统一签发。
- **排障要点**：
  - 若误在 NVOS 软链入口传入 `--verify` 或 `--require-descriptions` 报 `unrecognized arguments`，属预期的分支参数隔离行为；NVOS 配置与实机运行态对比请使用 [`ztp/optimize/feedback.py`](../../../optimize/feedback.md) 或 [`ztp/manual-ztp.py`](../../../manual-ztp.md)。
