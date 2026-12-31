# `monitor/issue-tracker/switch-status.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`monitor/issue-tracker/switch-status.py` 是连接「四网原始采集包」与「监控大盘设备历史 + 在线 Google Sheet `ETH&IB Switch` 故障工单表」的**状态持久化与硬件故障分级汇总核心枢纽**。

- **上游调用方**：
  - **[`monitor/collector-cron.py`](../collector-cron.md)**：每轮四网采集后传入当轮精确归档 `--archive <tar.gz>`（或 `--no-archive`）与计划列表 `--planned <file>` 调用本脚本；
  - **`tools/topology_refresh.py`**：在免 `sudo` 拓扑/状态热刷新时重算最新设备状态与双文件同代 `generation`；
  - **`tools/device_lifecycle.py`**：在 DOA/RMA 换机清障第 4 步中调用本模块的换机重置接口，按精确完整域名重置旧备件在线缓存并建立 `effective_at` 历史截止线。
- **下游消费方**：
  - **[`monitor/generate-monitor-html.py`](../generate-monitor-html.md)**：读取 `<type>-device-status.json`（`switch-device-history-v1`）渲染 `Switch Status` 各设备在线时长、上次成功快照、UFM `Unhealthy Port` 三口径计数，并核对与 `<type>-switch-status.json` 的 `generation` 一致性；
  - **[`monitor/issue-tracker/issue-tracker-sync.py`](issue-tracker-sync.md)**：读取生产环境 `<type>-switch-status.json`（`switch-status-v1`）的 21 列标准候选行，增量同步至在线 Google Sheet 的 `ETH&IB Switch` 工作表。

## 2. 核心职责、运行环境与适用场景

独立计算网从 `spectrumX/spx-info` 投影到 `spx-status`。服务器状态分别存入 `ethernet/bcm-status` 和 `spectrumX/minerva-status`。BCM 的本机接口与 cmsh 受管节点独立统计。双机 HA 显示本机 Active 或 Passive 角色及健康结论。服务器缺少交换机 BGP、端口规划或目标版本不会触发对应告警。

- **解决的核心工程问题**：
  1. **S8 设备级持久状态机（严格区分 `Never collected` 与 `Offline`）**：为清单内全部设备（含零故障健康设备）维护 `<type>-device-status.json`，持久化 `first_success_at`、`last_success_at`、最近一次有效结构化快照与独立 `current_attempt`；采集失败或掉线绝不覆盖上次成功快照或推进 `last_success_at`，且仅当 `(project, network, environment)` 与权威硬件身份（`SN` / 管理 `MAC`）匹配时才允许继承历史。
  2. **整轮全局 1 对 1 唯一快照认领（`FB13-M3` 防别名双认领）**：在将归档包内 `.info` 快照匹配给清单设备（尤其是存在 `04-device-aliases.csv` 跨域同短名映射的 `server_ufm` 或交换机，如 `ufm01.site-a` 与 `ufm01.site-b`）时，**先执行全轮全局唯一归属求解：精确完整域名（FQDN）优先绑定，短名或别名回退仅在该未认领快照与唯一候选设备呈严格 1 对 1 关系时才放行**；若单份快照命中多个候选别名或存在歧义，拒绝共享认领且绝不推进冲突节点的 `last_success_at` 或串写硬件 `SN`。
  3. **按完整规范域名（Exact FQDN）精确隔离换机截止线与历史重置（`FB13-N1`）**：维护 `device-replacements.json` 换机截止时间 `effective_at` 并重置旧机历史状态时，严格绑定 `(project, environment, network, canonical_hostname)` 四元组，禁止将两个不同的完整域名（如 `sw01.eth.example` 与 `sw01.ib.example`）回退折叠为裸短名 `sw01`；更换以太网 `sw01.eth.example` 时，同短名的 InfiniBand `sw01.ib.example` 的 `ib-device-status.json` 在线状态与历史 100% 保持原样。
  4. **同源故障判定、优先级收敛与 `FB10-D1` UFM `Unhealthy Port` 聚合**：直接复用 `generate-monitor-html.py` 的解析函数评判失联、PSU/FAN 异常、ASIC/PSU 超温与系统健康度，单机多故障合并为一行并取最高优先级（`Critical` > `High` > `Medium`），保留第 5 列 `RU` 与第 9 列 `Model` 为空交由在线表 `VLOOKUP` 公式填充；对 UFM `unhealthy_ports` 精确输出 `total_records`、`dedup_unhealthy_ports`、`resolved_link_ports` 三种口径，且仅对端主机 HCA 口异常时不把健康的本端 IB 交换机误判为硬件故障。
- **运行环境**：Ubuntu Native 管理服务器或 Ubuntu 24.04 通用 Docker 容器内部（纯本地计算，绝不发起任何外部 Google 网络请求）。

## 3. 脚本自身架构与核心数据结构

1. **四大设备种类映射表 `TYPES`**：
   - `eth`（`ethernet/eth-info` → `eth-status`，纳管生产 `eth`/`eth_spx` 及独立 `air` 历史）、`ib`（`infiniband/ib-info` → `ib-status`）、`ufm`（`infiniband/ufm-info` → `ufm-status`，纳管 `server_ufm`）、`nvl`（`nvlink/nvsw-info` → `nvsw-status`，纳管 `nvl`）；注意 AIR 仿真设备仅维护本地状态历史，绝不进入在线 Issue Tracker 候选行。
2. **双输出同代绑定契约（`BundleGenerationMismatchError` 防护）**：
   - 每次更新同一 `kind` 时生成统一的 `generation` 标识，同时原子写入 `99-output-monitor/<network>/<status_dir>/<kind>-device-status.json`（`switch-device-history-v1`）与 `99-output-monitor/<network>/issue-tracker/<kind>-switch-status.json`（`switch-status-v1`），保证前端大盘与工单同步器看到完全一致的同一代状态。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 项目定位与参数校验**：按显式 `--project-dir` → 同目录受管 `project-files` 软链（交叉校验 `activate-project` 一致性）→ `DAY0-Prepare/activate-project` 三级规则定位项目；校验 `--archive` / `--no-archive` 仅在指定单一 `--device-type` 时使用（违例返回退出码 `2`）。
2. **阶段 2 — 表头感知清单、别名与计划列表加载**：读取 `02-devices_config.csv`（及 `ib.csv`、`04-device-aliases.csv`、`device-replacements.json`），按 `(domain, environment)` 严格划分同域清单集合 `_scoped_inventory_names()`。
3. **阶段 3 — 归档解析与全局 1 对 1 快照唯一认领**：解压目标 `.tar.gz`（跳过早于该机换机 `effective_at` 的陈旧归档），提取设备指标、MAC/GUID 线索与 UFM HA/观测快照，按「精确 FQDN 优先 → 唯一无冲突短名/别名 1 对 1 回退」完成归属匹配。
4. **阶段 4 — S8 历史合并、21 列故障行构建与双文件同代原子落盘**：更新每台设备的在线可用性与最后成功快照，筛选生产环境故障设备构造 `ETH&IB Switch` 标准行（若为 `subset: true` 局部重采，结合 `previous_reports` 保真合并未采设备既有状态），最后通过临时文件原子替换双 JSON 输出。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `--project-dir <DIR>`：指定 DAY0 项目目录；
  - `--device-type eth|spx|bcm|minerva|ib|ufm|nvl ...`：指定处理一个或多个设备类别（省略时处理全部适用类别）；
  - `--scope prod|air`：指定环境范围（默认 `prod`）；
  - `--archive <TAR_GZ>` | `--no-archive`：绑定单轮采集的精确归档包或声明本轮无成功归档（须配合单一 `--device-type`）；
  - `--planned <FILE>`：传入采集器出发前计划采集的设备列表文件，使中途掉线未回包的设备准确记为未采集告警。
- **输入源**：`<project>/02-devices_config.csv`、`04-device-aliases.csv`、`99-output-monitor/**/{*-info,ufm-info}/*.tar.gz`、`99-output-ztp/device-replacements.json`。
- **输出产物**：
  - `<project>/99-output-monitor/<network>/<status_dir>/<type>[-air]-device-status.json`；
  - `<project>/99-output-monitor/<network>/issue-tracker/<type>-switch-status.json`（仅 `prod`）。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 严格离线纯文件处理，零网络外联、零凭据接触；
  - 遇到同域同短名歧义（I-007 规则 5）或单快照多别名争抢（`FB13-M3`）时一律拒绝猜测匹配，并在终端打印清晰诊断提示。
- **排障要点**：
  - 若某台已修复的交换机在 `Switch Status` 仍显示历史告警，可先运行 `python3 -B monitor/collector-cron.py --network <net> --scope prod --devices <fqdn>` 单台重采，本脚本会即时刷新其最新健康状态。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
