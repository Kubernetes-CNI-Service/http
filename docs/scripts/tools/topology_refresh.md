# `tools/topology_refresh.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/topology_refresh.py` 是日常“边部署边改”运维闭环中的 **2 秒免 `sudo` 拓扑转换与连线验证基准热刷新引擎（`DYN-1`）**。在现场实施过程中，工程师经常需要微调 `p2p.xlsx` 中的服务器/UFM 连线预期、机柜位置表（`BasicData`）、`p2p-rules/` 映射规则、`04-device-aliases.csv` 显示别名或 `04-host-interfaces.csv` 主机网卡表——本脚本使这类**纯拓扑/验证基准更新**无需获取 `sudo`、无需重跑耗时的完整 `11-load.py`、零触碰线上 DHCP/Apache/`latest_yaml` 服务即可在 1~2 秒内重算本地验证报告并刷新 `monitor.html`。

- **上游调用方**：
  - **操作员人工 CLI**：普通操作员直接执行 `python3 tools/topology_refresh.py [-p <project>] [--scope auto|all|prod|air] [--json]`；
  - **`DAY0-Prepare/11-load.py --refresh-topology`**：通过冻结的跨模块接口 `run_topology_refresh()` 直接委派执行（注意：`11-load.py --refresh-topology` 严禁与 `--dry-run` 组合）。
- **下游调用的转换器、分析器与公共模块**：
  - **P2P 拓扑转换与血统重签**：内存加载 `ztp/config/nvos/template/P2P/p2p-to-validation.py`（重生成 IB/NVL `*-cvt.xlsx` 并通过 `ztp/tools/ib_topology_provenance.py` 重签 provenance sidecar）、`ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py`（重生成 Ethernet `*-lldpq.dot`、`*-description-intent.json`、`*-splitter-profiles.json` 及可选 `*-air.dot` / `p2p-air.json`）、`ztp/tools/p2p_standardize.py`（提取 `BasicData` 生成 `*-location.json`）；
  - **本地最新采集归档重验证**：按需调用子进程 `ethernet/monitor/post-collect.py`、`infiniband/monitor/post-collect.py`、`nvlink/monitor/post-collect.py`（均注入 `HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY=1`，**绝不调用 `issue-tracker-sync.py` 在线同步外部工单**）；
  - **监控大屏重渲染**：调用 `monitor/generate-monitor-html.py --no-p2p-convert`；
  - **实时通知采集守护进程**：原子更新 `<project>/99-output-p2p/active-topology-snapshot.json`，供常驻 `monitor/switch-collection-worker.py` 自动感知最新拓扑基准。

## 2. 核心职责、运行环境与适用场景

发现 `spectrumX/spx-info` 中的生产归档后，SPX 与 Ethernet 从同一 DOT 分别重算。交换机所属网络进入输入摘要，主机接线改网后需要两份新报告。核对项目输出中 `*-ethernet-topology-validation.xlsx`、`*-spx-topology-validation.xlsx` 和各自的 `latest-b.json`。正式主机接口来源保留原名，空来源和未经允许的模拟来源应先修正。

- **解决的核心工程问题**：
  1. **零服务中断、免 `sudo` 秒级刷新**：不获取系统级 `/run/http-ztp/deployment.lock`，不触碰 `/etc/dhcp`、Apache、`ztp/config/*/latest_yaml` 或 `current-release.json`，仅利用磁盘已有的最新合格 ETH / SPX / IB / NVLink 采集归档在本地重跑拓扑比对与 `monitor.html` 渲染；
  2. **严格区分“仅影响验证展示”与“影响交换机配置生成”的改动（`[CONFIG-DRIFT-NOTICE]`）**：自动对比刷新前后的 `04-device-aliases.csv` 第 3 列（`Generator Name`）、`p2p.xlsx` SHA-256、Ethernet 配置向产物（`*-lldpq.dot`、`*-splitter-profiles.json`、`*-description-intent.json`）及 `splitter_provenance` 拆分模式；一旦检测到影响交换机生成配置的实质漂移，在完成本地验证刷新的同时显式打印 `[CONFIG-DRIFT-NOTICE]` 并在 `--json` 中置 `"config_drift_notice": true`，提醒管理员随后执行 `11-load.py` 更新配置发布物；
  3. **非激活项目安全渲染隔离**：当通过 `-p <other-project>` 刷新非当前激活项目时，自动将 HTML 渲染到 `<other-project>/99-output-monitor/monitor.html`，绝不覆盖线上活动项目的 `monitor/monitor.html`。
- **支持的运行环境与权限要求**：
  - 支持 macOS / Linux 工作站、Ubuntu Native 管理服务器及 Ubuntu 24.04 通用 Docker 容器；
  - **全程普通操作员权限运行（零 `sudo` 要求）**。

## 3. 脚本自身架构与核心数据结构

1. **双锁协同与锁降级机制（`_acquire_refresh_locks`）**：
   - 在 `<project>/99-output-p2p/` 下同时打开两个 `0600` 普通文件锁：
     - `.topology-refresh.lock`：全程保持 `LOCK_EX` 排他锁，串行化并发 `topology_refresh` 请求；
     - `.report-writer.lock`：在 P2P 转换与快照写入阶段持有 `LOCK_EX` 排他锁；进入下游 `post-collect.py` 子进程重算报告前，**原地降级为 `LOCK_SH` 共享锁**（`downgrade_report_lock()`），既阻止其他拓扑写入者插队，又允许内部同样申请 `LOCK_SH` 的 `post-collect.py` 无死锁并发执行！
2. **核心持久化快照与输出契约**：
   - `<project>/99-output-p2p/active-topology-snapshot.json`（Schema `http-active-topology-snapshot-v1`，权限 `0640`）：记录 `p2p`、`p2p_rules` 三项规则哈希、`device_aliases`、`host_interfaces`、全部转换产物路径/SHA-256 及按 `release_id` 索引的 `release_baselines`；
   - JSON 终端输出结构（Schema `http-topology-refresh-v1`）：包含 `ok`、`project`、`scope`、`target_environments`、`elapsed_ms`、`topology_artifacts`、`validation_reports`、`monitor_html`、`issue_tracker_sync_invoked: false`、`config_drift_notice` 与 `config_drift_details`。

## 4. 核心逻辑与端到端执行流程

1. **项目上下文加载与输入预检（`load_and_validate_inputs`）**：
   - 解析目标项目并加载 `project_loader.load_project_context(..., allow_missing_subnets=True)`；
   - 严格校验 `04-device-aliases.csv`（拦截非法表头、列数错误、空字段、别名碰撞规范主机名或跨设备归属冲突）与 `04-host-interfaces.csv`（若存在则须为包含 `hostname, interface, mac` 的普通文件）；
   - 只读读取 `99-output-ztp/current-release.json`（若已发布），结合清单设备类型自动推导 `--scope auto` 对应的目标环境（`prod`、`air` 或 `all`）。
2. **持双排他锁转换 P2P 与评估配置漂移（`convert_p2p_and_provenance`）**：
   - 快照转换前的旧 `active-topology-snapshot.json` 与 Ethernet 配置向产物哈希；
   - 用纯标准库读取 `p2p.xlsx` 的 `xl/workbook.xml` 判定工作表类型：
     - 含 `CL`/`CS` 工作表时重生成 `<stem>-cvt.xlsx` 并以操作员安全属主重签 `ib_topology_provenance` sidecar；
     - 含 Ethernet 工作表时重生成 `<stem>-lldpq.dot`、`*-description-intent.json`、`*-splitter-profiles.json`（并在 `all`/`air` 范围下按需更新 `<stem>-air.dot` 与 `p2p-air.json`）；
     - 提取 `BasicData` 生成 `<stem>-location.json`；
   - 调用 `_evaluate_config_drift()` 对比 `Generator Name` 映射、Ethernet P2P 产物哈希及 `splitter_provenance` 拆分配置是否偏离 `current-release.json`；
   - 原子发布 `active-topology-snapshot.json`。
3. **锁降级与四网最新采集归档本地重算（`recompute_validation_reports`）**：
   - 将 `.report-writer.lock` 从 `LOCK_EX` 降级为 `LOCK_SH`；
   - 在 `<project>/99-output-monitor/` 下分别查找目标环境（`prod` / `air`）最新的 Ethernet 采集包（`eth-info`）、InfiniBand `ibdiagnet2.tgz` / `iblinkinfo.log`（`ufm-ibdiagnet`）与 NVLink 采集包（`nvsw-info`），依次调用各自 `post-collect.py`（带 `--no-p2p-convert` 与本地限流环境变量）刷新 `latest-b.json` 与验证工作簿。
4. **刷新 `monitor.html` 并输出汇总（`refresh_monitor_html`）**：
   - 对当前激活项目更新 `monitor/monitor.html`（非激活项目写入 `<project>/99-output-monitor/monitor.html`）；释放双锁并输出文本或 `--json` 报告（若存在配置漂移则附带 `[CONFIG-DRIFT-NOTICE]`）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `-p, --project <PROJECT>`：目标 DAY0 项目名或目录路径（省略时默认取当前激活项目）。
- `--scope {auto,all,prod,air}`：刷新的目标运行域（默认 `auto` 自动根据项目设备与已发布域推导；已替代退役参数 `--type`）。
- `--json`：输出 `http-topology-refresh-v1` 结构化 JSON 报告。

### 5.2 输入源与输出产物
- **输入源**：`<project>/{p2p.xlsx,01-global.yaml,02-devices_config.csv,04-device-aliases.csv,04-host-interfaces.csv,p2p-rules/*}`、`<project>/99-output-ztp/current-release.json`（只读比对）及 `<project>/99-output-monitor/` 下已有的四网采集归档包。
- **输出产物**：`<project>/99-output-p2p/` 下的 `*-cvt.xlsx`（及 provenance sidecar）、`*-lldpq.dot`、`*-description-intent.json`、`*-splitter-profiles.json`、`*-location.json`、`active-topology-snapshot.json`，三网 `*-status/latest-b.json` 与验证报告，以及刷新的 `monitor.html`。
- **标准退出码**：`0`（刷新成功，无论是否触发 `[CONFIG-DRIFT-NOTICE]` 提示）、`1`（输入校验、P2P 转换或报告重算失败）、`2`（CLI 参数或 `--scope` 取值非法）。

## 6. 安全边界、幂等性与排障要点

- **严格零越界承诺**：
  1. 绝不修改 `current-release.json`、`ztp/config/{cumulus,nvos}/latest_yaml`、`/etc/dhcp` 或 Apache 服务配置；
  2. 绝不向交换机发起任何 SSH/网络采集请求，也绝不触发 `issue-tracker-sync.py` 外部在线工单同步。
- **重跑幂等性**：支持高频并发/重复执行；转换期间若检测到 `p2p.xlsx` 或 `p2p-rules` 被并发修改（`_guard` 哈希校验），立即拒绝写入半成品。
- **常见报错排查**：
  - **输出出现 `[CONFIG-DRIFT-NOTICE]`**：表示本次修改不仅涉及连线验证或显示别名，还改变了 `Generator Name`、交换机互联端口或 Splitter 拆分模式——本地验证报告已即时生效，若需同步更新交换机待刷 YAML 请在维护窗口运行 `11-load.py`；
  - **报 `ETH P2P 转换要求项目 p2p.xlsx 软链接指向工作簿文件`**：先运行 `python3 DAY0-Prepare/01-a-setup.py -y <project>`（必要时带 `--p2p-file`）建立规范的 `p2p.xlsx` 绑定。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
