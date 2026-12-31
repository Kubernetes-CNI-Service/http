# `ztp/config/cumulus/template/90-c2-generate_configs.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/config/cumulus/template/90-c2-generate_configs.py` 是本项目的**核心交换机配置编译与合成引擎**。它在 Cumulus 路径下承担 Ethernet（`eth` / `eth_spx`）、独立 Spectrum-X（`spx`、`spx_leaf`、`spx_spine`）与 NVIDIA AIR（`air`）的 NVUE YAML 渲染，同时作为软链入口 [`ztp/config/nvos/template/90-c2-generate_configs.py`](../../nvos/template/90-c2-generate_configs.md) 的统一真实源码。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在正常发布与 `--diff` 只读影响面预览阶段调用本脚本生成候选 YAML；
  - **开发者/网络架构师 CLI**：在修改 Jinja2 模板、`02-devices_config.csv` 或 `fabricstudio/` 输入后，配合 `--verify --ref-dir <DIR> --fail-on-diff` 做离线回归对账。
- **上游输入依赖与下游衔接**：
  - **依赖拓扑前序产物**：消费 [`P2P/b-xlsx_to_dot.py`](P2P/b-xlsx_to_dot.md) 生成的 `*-lldpq.dot`（端口 LLDP 描述补丁来源）、`*-splitter-profiles.json`（硬件 `1to2`/`1to4`/`1to8` 拆分唯一规则源）与 `p2p-air.json`；
  - **内置子引擎**：当 `01-global.yaml` 将 `eth` 或 `spx` 的 `yaml-file.source` 设为 `fabricstudio` 时，调用 `ztp/tools/spx_integration.py` 驱动零修改内置 `ztp/tools/spx_config/` 引擎并用 `tools/ntpb_eth_merge.py` 合并受管系统底座；
  - **下游发布器**：生成的 `99-output/<timestamp>[_with_desc]` 与 `<timestamp>_air` 目录交由 [`ztp/config/cumulus/d-hostname2mac.py`](../d-hostname2mac.md) 签发 `.id`/`.mode` 侧车并切换 `latest_yaml`。

## 2. 核心职责、运行环境与适用场景

选择 `template=mini` 的交换机先按所属网络和版本生成管理配置。内置来源可以直接使用。第三方候选在副本中合入管理项并验证，保留原始业务输入。若第三方生成失败，查看 `99-output-ztp/mini/` 和日志，上次发布保持有效。管理配置本身不提供业务转发。

SPX 单独设置 `switches[].spx.version`。省略来源时默认 built-in，要求 mini。Fabric Studio 的显式角色也要求 mini。系统配置合并 `common.switch.system` 与本网络 system，eth_spx 仍归 ETH。

- **解决的核心工程问题**：
  1. **三源统一配置生成（`built-in` / `fabricstudio` / `external`）**：
     - `built-in`：解析表头感知 `02-devices_config.csv`（含多组 VLAN、V1/V2 EVPN VRF、MLAG `peerlink`、VRR、BGP/OSPF 与拆分口），先构建结构化中间态 `91-devices.yaml`，再经 `03-templates-j2/` Jinja2 `StrictUndefined` 模板渲染每台 `<hostname>.yaml`；
     - `fabricstudio`：分别从 `fabricstudio/eth-inventory.xlsx`（ETH Control）或 `fabricstudio/spx-two-tier.yaml`（独立 SPX，支持 `planes` 过滤）生成拓扑配置，再深度合并本项目的受管 AAA 账户哈希、NTP、DNS、公钥与 ZTP 状态；
     - `external` / CSV 行级 `source_yaml_b64`：逐字节保真校验 SHA-256 并透传外部验证过的 YAML（不擅自注入硬件拆分声明）。
  2. **P2P 硬件拆分强绑定与端口描述自动补丁**：严格核验 `*-splitter-profiles.json` 绑定的工作簿与规则文件 SHA-256（拒绝过期或手动伪造 sidecar，超出拆分通道上限立即阻断），并从 LLDPQ DOT 将对端设备与端口关系写入 `*_with_desc` 候选目录。
  3. **Production 与 AIR 双轨配置派生**：根据 `03-air-topology-policy.json` 与 `effective-default.runtime` 生成配对的 `<timestamp>_air` 目录（支持 `full` 同构配置与 `baseline` 精简基线）。
- **运行环境**：macOS / Linux 工作站、Ubuntu Native 管理服务器或通用 Docker 容器内部（需安装 `PyYAML` 与 `Jinja2`）。

## 3. 脚本自身架构与核心数据结构

1. **路径感知双分支分发器 `_parse_branch(argv)`**：
   - 检查命令行显式 `--branch eth|ib` 或未解引用的 `SCRIPT_DIR` 后缀：位于 `/config/cumulus/template` 时自动进入 **`eth` 分支**，位于 `/config/nvos/template` 时自动进入 **`ib` 分支**；在两目录之外直接调用且未传 `--branch` 时立即报错拒绝猜测。
2. **表头感知宽表解析与策略模型**：
   - 使用 `project_contract.parse_device_csv_layout()` 支持任意非重复单值列位置的 `sn` 与 `config_method`，解析 `schema_version: 2` 的全局 MLAG / VRR / Bond MAC 策略（`normalize_v2_mlag_policy`、`v2_vrr_ipv4_plan`）及 `04-device-aliases.csv` 第 3 列 `Generator Name` 主机名映射。
3. **原子暂存目录写入与生成的 YAML 二次解析验证**：
   - 所有候选目录均先在同父目录临时 `.stage-*` 目录中渲染，每份 YAML 写出前经 `_GeneratedYamlDumper` 保留十六进制 MAC 字符串引号并回读验证语法无损，全部零错误后才原子替换至正式时间戳目录。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 分支判定与严格参数校验**：确定 `branch="eth"`，构建含 `--verify` / `--require-descriptions` 的专属解析器（拦截 `--require-descriptions` 与 `--skip-descriptions` 或 `--verify` 互斥组合，拒绝 `--switch ib|nvl`）。
2. **阶段 2 — 全局配置、P2P 拆分 sidecar 与 CSV 布局校验**：读取 `01-global.yaml` 与 `02-devices_config.csv`，校验 DNS 域名、AAA 哈希、IP/网段合法性及 `*-splitter-profiles.json` 血统摘要；跳过 `server_ufm`、`eth_jump` 等无交换机配置执行器的行。
3. **阶段 3 — 按来源合成 `eth` / `spx` 候选配置**：
   - 内置模式产出 `91-devices.yaml` 并用 Jinja2 `StrictUndefined`（任何未定义模板变量立即报错，绝不渲染成空串）生成 `<timestamp>/<hostname>.yaml`；
   - Fabric Studio 或外部导入模式执行对应合成与系统段合并。
4. **阶段 4 — LLDP 端口描述注入与 AIR 派生**：按需基于 DOT 拓扑生成 `<timestamp>_with_desc/`，并在 `all` 或 `air` 范围下生成 `<timestamp>_air/`。
5. **阶段 5 — 可选参考配置差异校验（`--verify`）**：若指定 `--verify --ref-dir <DIR>`，经 NVUE 选择器归一化后逐台输出差异并在 `--fail-on-diff` 下返回非零退出码。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数（Cumulus `eth` 分支）**：
  - `[HOSTNAME]`：可选单台主机名或通配选择，用于单机快速调试渲染；
  - `-y, --yes`：非交互自动确认；
  - `--deployment-scope all|prod|air`、`--switch eth`、`--devices-file <CSV>`、`--presentation-context standalone|load-parent`；
  - `--skip-descriptions` / `--require-descriptions`：显式跳过或强制要求完成 LLDP 端口描述补丁生成 `*_with_desc`；
  - `--verify`、`--ref-dir <DIR>`、`--fail-on-diff`：Cumulus 专属生成结果与参考目录归一化比对开关；
  - **已退役/拒绝参数（`D-01`）**：启用 `allow_abbrev=False` 严格参数匹配，历史冗余参数 `-v` / `--verbose` 已退役并显式拒绝（传入即返回退出码 `2`）；脚本内置 [`tools/exec_trace.py`](../../../../tools/exec_trace.md) 执行追踪支持（`D-03`，可通过 `HTTP_TRACE=verbose` 采集详细追踪）。
- **输入源**：`01-global.yaml`、`02-devices_config.csv`、`04-device-aliases.csv`（第 3 列 `Generator Name`）、`03-templates-j2/*.j2`、`output-p2p/*-{lldpq.dot,splitter-profiles.json}` 及可选 `fabricstudio/*`。
- **输出产物**：`<project>/99-output-eth/<timestamp>/`、`<timestamp>_with_desc/`、`<timestamp>_air/` 及调试中间文件 `91-devices.yaml`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 模板引擎强制启用 `StrictUndefined`，杜绝因 CSV 缺字段或拼写错误生成残缺的 BGP/MLAG/VLAN 配置；
  - 任一设备渲染报错或目录级复核失败时，`.stage-*` 临时目录自动销毁，不产生残缺时间戳目录。
- **排障要点**：
  - 若报错提示缺少或过期的 `*-splitter-profiles.json`，请先运行 `python3 -B tools/topology_refresh.py -p <project>` 或 [`P2P/b-xlsx_to_dot.py`](P2P/b-xlsx_to_dot.md) 重新从当前 `p2p.xlsx` 生成拓扑 sidecar；
  - 修改了 `bond_mac` 时请注意 `11-load.py --diff` 的 VXLAN `anycast-ip` 联动告警，避免现网 MLAG 双机热改震荡。
