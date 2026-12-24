# `monitor/issue-tracker/issue-tracker-sync.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`monitor/issue-tracker/issue-tracker-sync.py` 是监控与验收闭环最末端的**在线 Google Sheet 三表无损增量同步门禁与调度器**。它在本地校验完备后驱动逐字节锁定的内置引擎 `monitor/issue-tracker/cabletracker/`（`cabletracker-v3.0`）将现场问题同步至协作工单表。

- **上游调用方**：
  - **[`monitor/collector-cron.py`](../collector-cron.md) & `post-collect.py`**：当 `01-global.yaml` 启用 `common.mgmt.issue-tracker.status: enabled`、本轮为**非 `--devices` 局部采集的全量合格生产轮次**且命中 `publish_every_cycles` 周期门禁时自动调用；
  - **驻场工程师 CLI**：在首次接入在线表格时运行 `--precheck-only` 只读核验远端 Google Sheet 工作表与表头格式，或运行 `--convert-only` 本地预生成待同步载荷审阅。
- **上游权威输入源**：
  - **ETH 链路核线完成点 B**：`<project>/99-output-monitor/ethernet/eth-status/latest-b.json`（`eth-post-collect-b-v1`）→ 校验血统后投影为 `ethernet/issue-tracker/eth-lldpq.json`；
  - **IB 链路核线完成点 B**：`<project>/99-output-monitor/infiniband/ib-status/latest-b.json`（`ib-post-collect-b-v1`）→ 校验血统后投影为 `infiniband/issue-tracker/ib-cvt.json`；
  - **三网交换机与 UFM 状态汇总**：[`switch-status.py`](switch-status.md) 生成的 `{eth,ib,ufm,nvl}-switch-status.json`（`switch-status-v1`）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **严格限定三张业务表 + 两张导入底表范围（保护在线公式与人工列）**：仅增量同步 **`ETH&IB Switch`**、**`ETH Cabling`**、**`IB Cabling`** 三张核心业务表（以及配套导入底表 `LLDPQ_Import` / `CVT_Import_GMI`），在代码中通过 `FORBIDDEN_ENGINE_FLAGS` 硬编码禁止任何会改写汇总统计页、BCM 页或 AI 推荐列的危险引擎参数，100% 保护业务表第 5 列 `RU`、第 9 列 `Model` 的 `VLOOKUP` 公式以及合作伙伴/NV 工程师手工填写的排障备注列。
  2. **在线工作簿只读前置格式契约核验（`format_precheck.py`）**：每次调用同步引擎写入之前，必先运行只读 `format_precheck.py` 核对远端 Google Sheet 已具备标准工作表名与精确表头行；若在线文档被人误删列或改表头，立即以退出码 `2` 零写入中止，绝不破坏远端表格结构。
  3. **五元组血统去重与超时重试幂等（`FB10-N9`）**：同步状态文件 `issue-tracker-sync-state-v1` 绑定 `(collection_archive_sha256, topology_sha256, alias_snapshot_sha256, target_env, verified_state)` 五元组及 `run_id` / `collected_epoch`，同一份证据绝不重复刷写建单，新一轮采集则正常刷新在线 `Last Update (UTC)` 时间戳。
  4. **局部采集硬阻断防误关单**：严格校验输入 `latest-b.json` 与状态归档的完整性标记，任何 `--devices` 局部采集轮次或未验证血统快照一律拒绝进入在线同步，防止未采集设备的存量故障单被误标为已恢复。
- **运行环境**：已由执行 11-load.py 的用户安装 `~/.venvs/http/cabletracker`（`python3 infra/deps.py install --target venv-cabletracker`，setup 与 load 不安装宿主 crontab，由 `11-load.py` 拉起的常驻 worker 运行 `collector-cron.py`）的 Ubuntu Native 管理服务器，或内置 `/opt/http-ztp/venv/bin/python` 的 Ubuntu 24.04 通用 Docker 容器内部。

## 3. 脚本自身架构与核心数据结构

1. **凭据与代理安全隔离边界**：
   - `cre.json`（Google Service Account JSON 密钥）仅允许存放在项目根目录 `<project>/cre.json`：强制校验其为**无组/其他权限（`0600`）、硬链接数为 `1` 的非符号链接普通文件**，且包含标准 Service Account 字段集合 `STANDARD_SERVICE_ACCOUNT_KEYS`；仅向子进程传递路径，文件内容绝不进入日志或 Web 树；
   - 支持 `01-global.yaml` 配置 `google_proxy`（如 `socks5h://192.0.2.100:1080`），所有日志经 `_redact_log_text()` 强制剥离代理 URL 内嵌账密。
2. **项目级非阻塞同步互斥锁**：
   - 获取项目专属同步锁，若同一项目已有另一同步进程在运行，立即返回退出码 `75` 避免并发写表冲突。
3. **三域独立状态机（`eth` / `ib` / `switch`）**：
   - 各域独立校验输入血统、转换投影载荷、执行 `format_precheck.py` 与调用锁定版 `cabletracker/cabletracker_runner.py`（单步限时 `1800s`，引擎限时 `3600s`），单域网络抖动不影响其余域状态账本的原子提交。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 配置、虚拟环境与 `cre.json` 权限门禁**：解析 `-p/--project`、`--only`、`--precheck-only`、`--convert-only`、`--resync`；读取 `01-global.yaml` 的 `common.mgmt.issue-tracker`（若 `status` 未启用则安全返回 `0`）；校验 `spreadsheet_id` 格式、`cre.json` `0600` 单链接普通文件属性及引擎 Python 环境。
2. **阶段 2 — 完成点 B 与 `switch-status` 血统核验及本地投影（`--convert-only` 终点）**：核对 `latest-b.json` 与 `*-switch-status.json` 的 schema、全量采集证明及拓扑/别名 SHA-256（若 IB 输入来自 `900s` 超时但留有可用产物的 `ibdiagnet`，在本地 `issue-tracker-sync.log` 记录一行提示且绝不将该内部提示发往线上表格）；投影生成 `eth-lldpq.json`、`ib-cvt.json` 与合并后的交换机候选载荷。
3. **阶段 3 — 远端表格格式只读预检（`--precheck-only` 终点）**：通过 `format_precheck.py` 连接 Google Sheet API 只读核验目标工作表与列头完全符合 v2/v3.0 模板规范。
4. **阶段 4 — 五元组去重比对与 `cabletracker_runner.py` 无损增量同步**：跳过未变化且无需强制重推（`--resync`）的域，对有新采集证据的域调用锁定引擎完成增量新增、状态更新与跨日自动归档保护；默认只读生成本地 `ETH Cabling` `A-SU` 待确认建议清单 `eth-cabling-asu-suggestions.json` 并在双端资格与冲突隔离校验通过后导出 `fault-id-map.json`（仅在操作员显式传入 `--backfill-eth-asu` 时回填线上为空的 `A-SU` 并执行写后回读核验），成功后原子更新 `*-sync-state.json`。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `-p, --project <NAME>` / `--project-dir <DIR>`：指定目标 DAY0 项目；
  - `--only ib|eth|switch`：仅执行指定单域的预检/转换/同步；
  - `--convert-only`：仅在本地校验完成点 B 输入并生成待同步 JSON 载荷，不访问网络；
  - `--precheck-only`：仅连接远端表格执行只读工作表与表头格式校验，零数据写入；
  - `--resync`：忽略本地五元组去重缓存，强制用当前最新合格全量数据重新同步一次；
  - `--backfill-eth-asu`：显式授权向远端 Google Sheet `ETH Cabling` 表回填为空的 `A-SU` 单元格（默认关闭，定时任务与常规同步仅生成本地 `eth-cabling-asu-suggestions.json` 建议清单并导出通过校验的 `fault-id-map.json`，不自动写共享人工列）；
  - `--engine-python <PATH>`：显式指定运行 `cabletracker` 的 Python 解释器路径（默认自动选用 `~/.venvs/http/cabletracker/bin/python` 或容器 `/opt/http-ztp/venv/bin/python`）。
- **输入源**：`<project>/{01-global.yaml,cre.json}`、`99-output-monitor/{ethernet/eth-status,infiniband/ib-status}/latest-b.json`、`99-output-monitor/**/issue-tracker/*-switch-status.json`。
- **输出产物**：`<project>/99-output-monitor/{ethernet,infiniband}/issue-tracker/` 下的投影 JSON、`eth-cabling-asu-suggestions.json`、`fault-id-map.json`、同步状态文件 `*-sync-state.json` 及轮转日志 `<project>/99-output-monitor/issue-tracker-sync.log`（退出码：`0` 成功/未启用/无变化，`1` 引擎或远端 API 失败，`2` 配置/凭据/血统/远端表头契约错误，`75` 同项目同步锁忙）。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 修改 `01-global.yaml` 的 `common.mgmt.issue-tracker` 属于 `independent_ops_sha256` 豁免域，开启、关闭或调整 `google_proxy` / `publish_every_cycles` 均无需重跑 `11-load.py`；
  - 若 `cre.json` 权限宽于 `0600`（如 `0644`）或为软链接/多硬链接，脚本在任何网络调用前立即以退出码 `2` 阻断，提示执行 `chmod 0600`。
- **排障要点**：
  - 新项目首次开启在线同步前，务必先运行 `python3 -B monitor/issue-tracker/issue-tracker-sync.py -p <project> --precheck-only` 验证 Service Account 已获目标 Google Sheet 编辑授权、代理连通且模板表头完全匹配。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
