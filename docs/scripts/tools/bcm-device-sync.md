# `tools/bcm-device-sync.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/bcm-device-sync.py` 是专用于同步 **NVIDIA Base Command Manager（BCM）纳管计算节点、管理节点与电源框（Power Shelf）网卡清单**的独立工具（`REQ26`），负责将在线 BCM REST v2 接口或离线导出快照幂等合并写入 `<project>/04-host-interfaces.csv`。该文件与非 BCM 主机辅助采集脚本 `ethernet/monitor/helper-host-info-collect.py` 共用同一套固定 8 列契约，为下游 Ethernet LLDP 拓扑主机连线核验提供权威主机侧接口 MAC/IP/Bond 基准。

- **上游调用方**：
  - **操作员人工 CLI**：在管理服务器或工作站执行 `python3 tools/bcm-device-sync.py -p <project> [--from-file <PATH>] [--dry-run] [--json]`。
- **下游消费方与依赖模块**：
  - **下游拓扑核验消费者**：`tools/topology_refresh.py`（校验并记录 `04-host-interfaces.csv` SHA-256 快照）与 `ethernet/monitor/post-collect.py` / LLDP 分析器（读取主机接口 `hostname, sn, interface, mac, ip, bond_master` 核对服务器与 Leaf 交换机连线）；
  - **解耦设计**：与交换机周期采集器（`monitor/collector-cron.py`）和配置发布器（`DAY0-Prepare/11-load.py`）完全解耦；`01-global.yaml` 中 `common.mgmt.bcm` 段属于独立运维配置域，修改它无需重跑 `11-load.py`；
  - **依赖公共模块**：`tools/cli_args.py`、`tools/device_identity.py`、`tools/fs_atomic.py`、`tools/project_contract.py`、`tools/project_loader.py`、`tools/exec_trace.py`。

## 2. 核心职责、运行环境与适用场景

`source` 按去除首尾空白后的值处理，非空正式来源可以使用 `data`、`site-import` 等标记。同步只管理自己的 bcm 行。全量更新时保留总表中 `server_bcm` 节点自身的接口。SSH 主机采集与 BCM REST 同步分别配置。

- **解决的核心工程问题**：
  1. **双源接入（在线双向 mTLS REST v2 + 多格式离线文件导入）**：既支持按项目 `01-global.yaml` 的 `common.mgmt.bcm` 配置与项目目录内客户端证书/私钥向 `https://<headnode>:8081/rest/v2/entities/Device` 发起在线 mTLS 拉取，也支持在网络隔离或工作站环境通过 `--from-file` 离线解析保存的 BCM REST v2 JSON、终端会话捕获日志（自动用 `JSONDecoder.raw_decode` 从混杂终端文本中提取最后一个有效 `Device` 实体数组）或 8 或 9 列 CSV 文件；
  2. **100% 保护手工/辅助采集行（`source=manual`）**：对账合并时严格隔离 `source=manual`（如由 `helper-host-info-collect.py` 采集或人工维护的非 BCM 节点）与 `source=bcm` 行，全量 BCM 快照更新只增删改 `source=bcm` 行，手工行原样保留；
  3. **首次发现时间戳保留与实质无变更零改写（Zero-Rewrite）**：当 `(source, hostname, interface)` 对应的六元组属性 `(hostname, sn, interface, mac, ip, bond_master)` 未发生变化时，完整保留首次记录的 `timestamp`；当整表 `added == 0`、`updated == 0` 且 `removed == 0` 时，**绝不触碰磁盘上的 `04-host-interfaces.csv`**，保持文件 `inode`、`mtime` 与 `sha256` 完全不变。
- **支持的运行环境与权限要求**：
  - 支持 macOS / Linux 工作站、Ubuntu Native 管理服务器及通用 Docker 容器；
  - 普通操作员权限直接运行（无需 `sudo`）。

接口表可在 timestamp 后加第九列 `guid`。增量或全量 BCM 同步保留其他来源、已有 GUID 和原有九列表头。使用 `--dry-run` 先核对增删。模拟来源仅供隔离的离线验证，显式指定 `--allow-sim-sources` 或仅对当前命令设置 `HTTP_ALLOW_SIM_SOURCES=1` 才可启用。正式核线与交付不启用模拟数据。

## 3. 脚本自身架构与核心数据结构

1. **兼容 8 列与 9 列的行模型（`HostInterfaceRow`）**：
   - 前八列为 `source,hostname,sn,interface,mac,ip,bond_master,timestamp`；
   - 主键 `identity_key()`：大小写不敏感三元组 `(source, hostname, interface)`；
   - 属性对比键 `attribute_tuple()`：`(hostname, sn, interface, mac, ip, bond_master)`；
   - 排序规则：输出时 `source=manual` 行保持原有相对顺序在前，`source=bcm` 行按 `(hostname, interface)` 自然数序（`_natural_key`，如 `eth2` 排在 `eth10` 前）稳定排列在后。
2. **字段清洗与空壳接口过滤器（`_validate_and_normalize_row`）**：
   - 自动剥离 IP 掩码后缀（如 `/24`），过滤全零未指定地址与全零/全 FF 广播 MAC、回环口 `lo` 以及标记 `to_be_removed: true` 的废弃实体；
   - 自动从 `NetworkBondInterface` 的 `interfaces` 成员列表反向推导成员物理口的 `bond_master` 归属；
   - 非 `bond*` 物理口必须具备有效规范化 MAC（如 `02:00:00:00:00:11`），`bond*` 聚合口允许仅具备有效 IP 或有效 MAC；MAC 与 IP 均为空的未纳管空壳槽位在 BCM 导入时自动静默跳过。
3. **项目内凭据防逃逸加载器（`_build_bcm_ssl_context`）**：
   - 客户端证书（`cert`）、私钥（`key`）及可选自定义 CA 文件（当 `verify_tls` 为文件名字符串时）必须使用 `lstat` 核验为**直接位于 `<project>/` 根目录下的非符号链接普通文件**，严禁通过软链接指向项目外私钥。

## 4. 核心逻辑与端到端执行流程

1. **项目定位与目标 CSV 安全预读**：
   - 通过 `-p/--project` 或 `--project-dir`（省略时取当前激活项目）解析项目路径；
   - 检查 `<project>/04-host-interfaces.csv`：若为符号链接立即报 `BcmSyncError` 拒绝覆盖；若已存在则解析现有 8 或 9 列记录（兼容 UTF-8 BOM、`#` 注释行与省略尾部空逗号的短行，拦截超过表头宽度或非法表头）。
2. **获取输入接口集合**：
   - **离线模式（`--from-file <PATH>`）**：若首个非注释行以 `source,hostname,` 开头则按 8 或 9 列 CSV 解析（若文件内混有 `source=manual` 行则按增量合并处理，不删除未出现的旧 `bcm` 行；纯 `source=bcm` 文件则视为全量快照）；否则调用 `extract_bcm_entities_from_text()` 提取 BCM JSON `Device` 实体并转为 `source=bcm` 行；
   - **在线模式（默认）**：解析 `<project>/01-global.yaml` 的 `common.mgmt.bcm` 策略（要求 `status: enabled` 且配置了 `endpoint`），构建 mTLS `SSLContext` 请求 `<endpoint>/rest/v2/entities/Device`（默认超时 `30` 秒，最大响应上限 `256 MiB`）；若 BCM 返回 `'REST v2 is disabled'`，精准输出在 BCM 头节点启用 `RestV2Enabled=1` 的修复命令。
3. **幂等对账与按需原子写入（`reconcile_host_interfaces`）**：
   - 对比现有行与输入行，统计 `added`、`updated`、`removed`、`unchanged`、`manual_preserved`、`bcm_total` 与 `total_rows`；
   - 仅当存在实质增删改（或目标文件尚不存在且有有效行）且未传 `--dry-run` 时，调用 `fs_atomic.atomic_write_text(..., mode=0o644)` 原子替换 `04-host-interfaces.csv`。
4. **输出报告与后续联动**：
   - 打印 `[UPDATED]` / `[UNCHANGED]` / `[DRY-RUN]` 单行统计或 `--json` 结构化摘要（Schema 1，含文件最新 `sha256`）；若文件有更新，后续可运行 `python3 tools/topology_refresh.py -p <project>` 立即刷新主机连线验证报告。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `-p, --project <PROJECT>` / `--project-dir <DIR>`（二者互斥）：指定目标 DAY0 项目名或项目目录路径；均未传时默认使用当前激活项目。
- `--from-file <PATH>`：从本地 JSON、终端捕获日志或 8 或 9 列 CSV 离线导入，发起零网络请求。
- `--dry-run`：纯内存预演对账统计，不创建或修改磁盘上的 `04-host-interfaces.csv`。
- `--json`：向标准输出打印结构化 JSON 结果。

### 5.2 输入源与输出产物
- **输入源**：`<project>/01-global.yaml`（`common.mgmt.bcm`：`status`、`endpoint`、`cert`、`key`、`verify_tls`、`timeout`）、`<project>/<bcm-cert.pem>` 与 `<project>/<bcm-key.key>`（在线模式），或 `--from-file` 指定的本地文件，以及已有的 `<project>/04-host-interfaces.csv`。
- **输出产物**：`<project>/04-host-interfaces.csv`（普通文件，权限 `0644`，UTF-8 LF 换行，8 列或含 guid 的 9 列表头）。
- **标准退出码**：`0`（同步成功、无变更跳过或 `--dry-run` 预演完成）、`2`（CLI 参数错误、配置未启用、证书缺失/软链违规、网络/TLS 失败或输入格式错误）。

## 6. 安全边界、幂等性与排障要点

- **凭据与目标文件防软链攻击**：客户端证书、客户端私钥、自定义 CA 以及输出文件 `04-host-interfaces.csv` 全部拒绝符号链接；项目内的 `bcm-*.pem` / `bcm-*.key` 均受 `.gitignore` 保护不会进入公开代码库。
- **严格幂等性**：对同一份 BCM 数据源连续运行多次，第二次起恒为 `added=0, updated=0, removed=0`（`[UNCHANGED]`），磁盘文件零写入。
- **常见报错排查**：
  - **报 `BCM REST v2 未启用 (收到 'REST v2 is disabled')`**：按错误提示登录 BCM 头节点执行 `/cm/local/apps/cmd/sbin/cm-manipulate-advanced-config.py RestV2Enabled=1 && systemctl restart cmd` 后重试；
  - **报 `加载 BCM 客户端证书/私钥失败`**：确认证书与私钥为无口令保护的 PEM 普通文件且直接放在 `<project>/` 目录下，权限收紧为 `0600`。
