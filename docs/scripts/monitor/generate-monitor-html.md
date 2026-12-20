# `monitor/generate-monitor-html.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`monitor/generate-monitor-html.py` 是整个监控与可观测平面的**统一数据聚合与单页零外部依赖离线 Web 大盘（`/monitor/monitor.html`）静态渲染引擎**。同时，它内部的设备信息解析函数也作为权威标准被 [`monitor/issue-tracker/switch-status.py`](issue-tracker/switch-status.md) 直接加载复用，确保页面展示与工单判定 100% 口径一致。

- **上游触发方**：
  - **[`monitor/collector-cron.py`](collector-cron.md) & `post-collect.py`**：每轮采集或拓扑核线完成后加 `--no-p2p-convert` 刷新最新大盘；
  - **`tools/topology_refresh.py`**：在 2 秒免 `sudo` 拓扑热刷新末尾重渲染页面，即时呈现最新错线归因与机柜坐标；
  - **`DAY0-Prepare/12-ztp-monitor.py` & `DAY0-Prepare/11-load.py`**：ZTP 状态更新或项目首次发布时刷新 `ZTP Status` 视图；
  - **操作员人工 CLI**：在管理服务器或本地审阅环境直接运行重建 `monitor.html`。
- **下游消费方**：
  - **运维人员浏览器（`/monitor/monitor.html`）**：通过 Apache 受控白名单与 Basic 双角色鉴权（`nvis` 读写控制、`admin` 只读查看）访问 `Switch Status`、`SPX Link`、`IB Link`、`NVLink`、`Eth/IB Topology Validation`、`Topology Diagrams` 与 `ZTP Status` 全功能面板；
  - **[`monitor/issue-tracker/switch-status.py`](issue-tracker/switch-status.md)**：通过 `importlib` 私有加载本脚本的 `parse_info_file`、`parse_ufm_info_file`、`temperature_status_class` 等解析器，保证温度/风扇/电源/健康状态判定完全同源。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **三网设备全景状态与局部重采无损合并渲染**：聚合 Ethernet（`eth`/`eth_spx`/`spx`/`air`）、InfiniBand（`ib` + `server_ufm`）与液冷 NVLink（`nvl`，如 `N5500_LD`）最新全量归档与局部 `subset: true` 补充归档，支持分类型自定义「显示列」（7 个公共核心列固定）、`Data Hall -> Pod/SU -> Row -> Rack` 自然序分组及 22 列（`分类` + 21 列）全文本 `.xlsx` 导出。
  2. **液冷 NVSW 专项指标、三网光功率 `Signal` 与主机错线指引**：
     - NVSW 表完整呈现 `ASIC LID`、液冷漏液检测 `Leaking`（`nv show platform environment leakage` 全 `ok` 显绿 `NO`，异常显红 `YES`）、`NMX-C` / `NMX-T` 控制面状态（`Yes`/`No`/`—`）及独立分离的只读 `BMC` / `FPGA` / `ERoT` 固件列；
     - `SPX Link` / `IB Link` / `NVLink` 链路页解析多通道 `RX/TX dBm` 光功率，渲染 `Signal` 列（绿 `N` / 红 `H`/`L`/`H/L` 悬停通道明细）与顶部 `Bad Signal` 筛选按钮；
     - `Eth Link Validation` 展示结合 `04-host-interfaces.csv` 推导的成对错线 `Fix_Group` 与 `Suggested_Action` 物理换线建议。
  3. **UFM `Unhealthy Port` 双页联动与 `FB10-N6` 代次失步横幅保护**：
     - 在 `Switch Status`（`UFM` 表 Active 主节点可展开明细，Standby 显 `— (Standby)`；`IB 交换机` 表默认勾选 `Unhealthy Port` 列，严格区分本机口红标 `N (sw)` 与对端主机 HCA 琥珀标 `N (peer-host)` 而不把健康交换机误判标红为 `NOT OK`）与 `IB Link`（`Unhealthy Port (<count>)` 筛选按钮，支持 `sessionStorage` 持久化与 CSV 导出 `UFM_Unhealthy` / `UFM_Condition` 列）同源展示，且遵守规范**不展示冗余 `PKey` 列**；
     - 当检测到 `switch-status` 的设备历史文件与问题状态文件 `generation` 印章不一致时，在页面顶部显式渲染**「历史与问题状态不同步，请执行拓扑/状态重算」**告警横幅（`FB10-N6`），绝不静默显示假绿色。
- **运行环境**：Ubuntu Native 管理服务器、Ubuntu 24.04 通用 Docker 容器或 macOS/Linux 本地审阅环境。

## 3. 脚本自身架构与核心数据结构

1. **非阻塞/排他页面生成锁 `GENERATION_LOCK`（`.generate-monitor-html.lock`）**：
   - 串行化并发 HTML 渲染请求，配合同目录临时文件 + `os.replace()` 原子替换 `monitor/monitor.html`，确保 Apache 并发读取的永远是完整闭合的 HTML 文档，绝不返回半截页面。
2. **模板与内联资产合成层**：
   - 从 `monitor/templates/`（如 `monitor_app.js` 等）与 `monitor/tools/{dot_to_html.py,switch_status_xlsx.py}` 合成完全离线自包含的 HTML/CSS/JS（零外部 CDN 请求），自动将采集归档的 UTC 时间戳转换为项目 `01-global.yaml` 配置的 `DISPLAY_TZ`（默认 `Asia/Shanghai`）。
3. **跨模块状态源核验**：
   - 交叉读取 `release_inventory_for_csv()`、`*-device-status.json`（S8 持久化设备历史）、`*-switch-status.json`、`ztp-status/`（含 `.ztp-monitor-watch-state.json` 守护健康度）与 `99-output-p2p/` 最新验证工作簿及交互拓扑图。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数解析与生成锁获取**：通过 `cli_args` 解析 `--scope all|prod|air`（或 `--prod`/`--air`）与 `--no-p2p-convert`，获取 `.generate-monitor-html.lock` 并轮转 `generate-monitor.log`。
2. **阶段 2 — 清单、时区与可选 P2P DOT 图更新**：读取活动项目 `01-global.yaml`、`02-devices_config.csv`、`ib.csv`、`04-device-aliases.csv` 与机柜位置映射；未传 `--no-p2p-convert` 时按需调用 `dot_to_html.py` 更新 `*-lldpq` / `*-air` 交互拓扑 HTML。
3. **阶段 3 — 三网状态、链路趋势、UFM 观测与 ZTP 进度聚合**：
   - 解析三网最新采集归档与 S8 历史状态（核对历史与问题文档 `generation` 一致性）；
   - 汇总近 3 天 `SPX` / `IB` / `NVLink` 端口状态与光功率 `Signal`，关联 UFM `unhealthy_ports` 三口径数据；
   - 解析最新以太网 LLDP 与 IB/NVL CVT 验证工作簿及 `ztp-status` 单机时间线。
4. **阶段 4 — 单文件 HTML 与 XLSX 载荷嵌入原子发布**：将结构化 JSON 数据与前端交互脚本内联渲染至临时文件，原子替换 `monitor/monitor.html` 后释放锁。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `--scope all|prod|air`（或 `--prod`、`--air`）：控制渲染到面板中的环境范围（默认 `all` 同时包含可用环境页签）；
  - `--no-p2p-convert`：跳过源 `p2p.xlsx` 到 DOT 的重转换检查，直接消费现有 `99-output-p2p/` 产物极速渲染（由 `collector-cron.py` 与 `topology_refresh.py` 标准传入）。
- **输入源**：`monitor/{ethernet,infiniband,nvlink}/` 软链指向的采集归档与状态文件、`monitor/99-output-p2p/`、`monitor/ztp-status/`、`01-global.yaml`、`02-devices_config.csv`。
- **输出产物**：`<HTTP_ROOT>/monitor/monitor.html`、`<project>/99-output-p2p/` 下的拓扑图 HTML 及 `monitor/generate-monitor.log`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 所有嵌入 HTML 与内联 `<script>` 的设备名、端口描述、日志摘要均经过严格 HTML 转义与 JSON 安全序列化，杜绝反射/存储型 XSS；
  - 本脚本绝不将 `01-global.yaml` 口令哈希、`cre.json` 或私钥读入前端载荷。
- **幂等性与排障要点**：
  - 同一组磁盘归档重复执行无数次均无副作用且幂等；
  - 若页面顶部出现「历史与问题状态不同步，请执行拓扑/状态重算」横幅，直接运行免 `sudo` 的 `python3 -B tools/topology_refresh.py -p <project>` 或 [`switch-status.py`](issue-tracker/switch-status.md) 即可重新对齐双文件 `generation` 消除告警。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
