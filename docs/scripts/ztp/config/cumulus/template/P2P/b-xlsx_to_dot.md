# `ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py` 是以太网与 NVIDIA AIR 拓扑管线的**源头标准化与多形态制品转换器**。它将现场维护的物理连线工作簿 `p2p.xlsx`（`TAN*` / `OOB*` / `SPX*` 工作表）转化为下游配置渲染、LLDP 物理核线与 AIR 仿真所需的全部权威拓扑基准。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在配置生成前序阶段调用本脚本生成 DOT、拆分 sidecar 与 `p2p-air.json`；
  - **`tools/topology_refresh.py`**：在 2 秒免 `sudo` 拓扑热刷新流程中重跑本脚本，即时更新本地核线基准与机柜位置映射；
  - **[`monitor/generate-monitor-html.py`](../../../../../monitor/generate-monitor-html.md)**：在未指定 `--no-p2p-convert` 且源工作簿更新时按需触发转换。
- **下游消费方**：
  - **[`90-c2-generate_configs.py`](../90-c2-generate_configs.md)**：强绑定读取 `<workbook>-splitter-profiles.json`（硬件口拆分唯一来源）与 `*-lldpq.dot`（端口描述注入来源）；
  - **[`c1-generate_dhcp.py`](../../../isc-dhcp-server/c1-generate_dhcp.md)**：读取 `99-output-p2p/p2p-air.json` 派生 AIR 虚拟交换机节点清单与仿真管理口 MAC；
  - **`tools/lldp-analyze-tool/analyze_lldp.py` & `ethernet/monitor/post-collect.py`**：使用 `*-lldpq.dot` 对现网采集的 LLDP 邻居与 `04-host-interfaces.csv` 执行逐端口错线定位与成对换线推理（`Fix_Group`）。

## 2. 核心职责、运行环境与适用场景

三种前缀的连线共用同一表头和 DOT。管理线与计算网数据线的归属由下游核线按设备类型及物理口判定，工作表名称不决定网络。

- **解决的核心工程问题**：
  1. **双行表头自动识别与端点状态严格分类**：依托 `ztp/tools/p2p_standardize.py` 自动定位 `Source` / `Dest` 区段及 `name` / `port` 列（拒绝静默回退旧固定列，除非显式传 `--legacy-columns`），精确识别双端真实物理链路以及 AIR 专用的合法单端标记 `unconnected`（未连接）与 `outbound`（外部出口），拦截拼写变体或残缺端点。
  2. **全局一致的硬件端口拆分（Breakout）推断**：跨越工作簿所有 `TAN`/`OOB`/`SPX` 行（包含对端标为 `NA` 的预留拆分行）按 `设备 + 基础父口` 全局聚合全部观察到的子通道后缀，唯一推导 `1to1`、`1to2`、`1to4`、`1to8` 拆分模式，并生成带四重 SHA-256 血统绑定的 `<workbook>-splitter-profiles.json`。
  3. **Production LLDPQ DOT 与 NVIDIA AIR 拓扑同步生成**：一次解析同时产出生产核线用 `*-lldpq.dot`、AIR 仿真用 `*-air.dot` 以及固定命名的 `99-output-p2p/p2p-air.json`（支持 `--mini` 小拓扑裁剪与 `03-air-topology-policy.json` 策略绑定）。
- **运行环境**：macOS / Linux 工作站、Ubuntu Native 管理服务器或通用 Docker 容器内部（依赖 `openpyxl`）。

## 3. 脚本自身架构与核心数据结构

1. **四级端口解析管线（Port Resolution Pipeline）**：
   - **第 1 级（设备型号分类）**：通过 `ztp/tools/topology_rules.py` 读取项目 `p2p-rules/01-inventory.log` 的通配规则（不区分大小写），将设备名映射为标准设备型号（未命中型号记录至 `ib_topology_provenance` 未知设备提示）；
   - **第 2 级（直查映射）**：在 `02-port-mapping.log` 中查找 `<type>:<raw_port>` 精确网卡名（例如主机侧业务口/管理口映射）；
   - **第 3 级（交换机拆分模板代换）**：结合全局推导的拆分率构造 `<1toN>#<port_suffix>` 模板键，匹配 `02-port-mapping.log` 与 `03-splitter.log` 生成标准 `swpXsY` 接口名；
   - **第 4 级（原样兜底）**：无需映射的标准接口名保持原值输出。
2. **血统绑定的拆分配置 Sidecar（`<workbook>-splitter-profiles.json`）**：
   - 内含源 `p2p.xlsx` 真实文件、`01-inventory.log`、`02-port-mapping.log` 与生成的 `*-lldpq.dot` 四项 SHA-256 摘要，任何上游规则或工作簿改动后未重跑本脚本均会被 `90-c2-generate_configs.py` Fail-Closed 拦截。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 项目与规则源绑定**：定位显式 `--project` 或当前活动项目 `DAY0-Prepare/activate-project`，读取 `p2p.xlsx`、`04-device-aliases.csv` 与 `p2p-rules/{01-inventory.log,02-port-mapping.log,03-splitter.log}`。
2. **阶段 2 — 工作表扫描与标准化提取**：遍历全部以 `TAN`、`OOB` 或 `SPX` 开头的工作表（自动跳过 `BasicData`、`Nodes`、`Summary` 等元数据表及无链路表头的辅助表），调用 `standardize_p2p_workbook(..., sheet_scope="eth")` 完成表头校验与链路提取。
3. **阶段 3 — 全局拆分推断与端口映射**：汇总全部交换机父口子通道分布，推导 `1to2` / `1to4` / `1to8` profile，完成双端端口名转换与去重校验。
4. **阶段 4 — 原子落盘 DOT、Splitter Sidecar 与 AIR JSON**：在临时文件渲染并通过校验后，原子替换写入 `<project>/99-output-p2p/` 下的 `*-lldpq.dot`、`*-splitter-profiles.json`、`*-air.dot`、`p2p-air.json` 与机柜位置索引。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `-y`：非交互自动确认默认选项；
  - `--project <ABSOLUTE_PROJECT_DIR>`：指定目标 DAY0 项目绝对路径（省略时读取当前激活项目）；
  - `--deployment-scope all|prod|air`：按部署范围控制生产与 AIR 拓扑产物生成；
  - `--air-template <FILE>`、`--os-version <VERSION>`、`--air-link-policy <FILE>`：AIR 仿真模板、OS 版本与单端链路策略覆盖；
  - `--mini`：按 `04-air-mini-devices.txt` 裁剪生成代表性最小 AIR 仿真拓扑。
- **输入源**：`<project>/p2p.xlsx`、`<project>/p2p-rules/{01-inventory.log,02-port-mapping.log,03-splitter.log}`、`<project>/04-device-aliases.csv` 及可选 `03-air-topology-policy.json`。
- **输出产物**：`<project>/99-output-p2p/` 下的 `<stem>-lldpq.dot`、`<stem>-splitter-profiles.json`、`<stem>-air.dot`、`p2p-air.json` 与 `location.json`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 面对表头缺失或列移位的异常工作簿默认立即报错退出（不静默猜测固定列号），防止错列数据生成错误的拆分配置导致交换机物理口断链；
  - 单端链路仅接受精确的 `unconnected` 或 `outbound` 标记，任何未知占位符或两端同时为空标记均在写盘前拒绝。
- **幂等性与排障要点**：
  - 同一输入重复执行生成的 DOT 与拆分 JSON 确定性一致；
  - 日常仅调整 `01-inventory.log` / `02-port-mapping.log` 或更新 `p2p.xlsx` 查看最新连线核验结果时，推荐直接运行免 `sudo` 的 `python3 -B tools/topology_refresh.py -p <project>` 一键串联本脚本与核线报告刷新。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
