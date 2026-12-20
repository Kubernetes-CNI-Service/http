# `ztp/optimize/feedback.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/optimize/feedback.py` 是配置生命周期闭环中的**多来源配置一致性审计、实机 `startup.yaml` 逆向转表（YAML → CSV）与差异演进追踪分析器**。

- **上游输入来源**：
  - **[`ztp/backup/yaml-collect.py`](../backup/yaml-collect.md)** 采集的现网运行备份目录（`*-prod-backup/` 或 `*-air-backup/`）；
  - **项目规划输入与生成产物**：`<project>/02-devices_config.csv`、`<project>/01-global.yaml` 以及 [`90-c2-generate_configs.py`](../config/cumulus/template/90-c2-generate_configs.md) 生成的期望 YAML 目录；
  - **操作员手工传入的 1～5 个配置来源**（单 YAML、目录或 `.tar.gz`/`.zip` 归档）。
- **下游消费方与协作模块**：
  - **交付验收与设计复盘**：产出的时间戳 Markdown 差异对比报告（自动对照上一份报告追踪「已修复 / 仍存在 / 新发现」差异项）与反向还原的 CSV（含 `source_yaml_b64`、`source_yaml_sha256`、`source_fields_sha256` 元数据列），供架构师对账现网手工变更与规划基线；
  - **内部依赖**：`ztp/tools/nvue_normalizer.py`（NVUE 选择器展开与深度合并）、`ztp/tools/sample_links.py`、`tools/project_contract.py`、`tools/deployment_lock.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **实机 NVUE `startup.yaml` 结构化逆向还原**：将交换机运行态 YAML（列表结构的 `set` 树）逆向解析映射回标准宽表 CSV（基础管理口、BGP ASN/Router-ID、MLAG/Peerlink、VRR、多组 VLAN 与 EVPN VRF），并嵌入 gzip+Base64 编码的源 YAML 及双 SHA-256 血统列，支持无损字节级回溯。
  2. **2～5 来源横向一致性对比与历史趋势追踪**：支持同时比对「设计 CSV vs 模板生成 YAML vs 实机备份 YAML」等多个来源，按 `prod` 与 `air` 环境严格隔离输出字段级与配置节级差异报告，绝不将 AIR 与 Production 数据混表评判。
  3. **受控 CAS 全局配置回写与奔溃恢复边界**：在受管 sample/优化工作流显式请求回写全局参数时，强制持有部署锁、校验单链接普通文件 CAS（Compare-And-Swap）身份与无 anchor/alias 安全字节补丁，并通过 `.feedback-global-writeback-state.json` 拦截未决状态下的盲目自动重试（`PublicationIndeterminateError`）。
- **运行环境**：macOS / Linux 工作站或 Ubuntu 管理服务器。

## 3. 脚本自身架构与核心数据结构

1. **有界安全诊断异常边界 `FeedbackError` & `_feedback_boundary()`**：
   - 所有 YAML 解析、归档解包、路径核验与 CAS 写回异常均通过白名单消息集合 `_SAFE_FEEDBACK_MESSAGES` 归一化封装为 `feedback-error category=<cat> published=<bool> ...`，严禁在异常回显中泄漏客户配置片段或敏感口令哈希。
2. **有界压缩包读取门禁**：
   - 处理 `.tar`/`.tar.gz`/`.zip` 输入源时强制执行成员数 `<= 20,000`、总展开字节 `<= 4 GiB`、全局配置 `<= 8 MiB` 及无路径越界检查，并校验备份文件读取权限与当前执行者身份一致（`collector/feedback identity mismatch` 明确诊断）。
3. **逆向提取与归一化比对管道**：
   - 调用 `safe_load_yaml_preserving_mac()`（防止未加引号的紧凑或冒号十六进制 MAC 被 YAML 1.1 误解析为六十进制数值）与 `normalize_nvue_selectors()` 消除写法差异（如合并选择器 `swp1-4` 与逐口展开的等价性）。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数与模式自动识别**：解析 `--scope prod|air`（或 `--prod`/`--air`）、`--compare`、`-o/--output`、`--devices-file`、`--global-config` 及位置输入源；传入单来源进入「逆向转 CSV 模式」，传入 2～5 个来源或比较目录自动进入「多来源横向对比模式」。
2. **阶段 2 — 安全加载与环境隔离**：校验输入源类型与归档体积上限，按 `prod` 与 `air` 分离设备集合（通过 `is_air_comparison_source()` 与 CSV `type` 严格隔离）。
3. **阶段 3 — NVUE 归一化与字段抽取**：逐台展开 NVUE `set` 字典，提取接口、路由、VLAN、EVPN、MLAG 与系统配置，生成标准化设备记录并计算 `source_fields_sha256`。
4. **阶段 4 — 差异计算、历史报告比对与结果原子落盘**：在对比模式下对照同环境上一份 Markdown 报告分类统计「已修复 / 持续存在 / 新增差异」，原子写出目标 CSV 与分析报告。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `[SOURCE ...]`：可选 1～5 个输入路径（单 YAML、备份目录、生成目录或归档包；省略时默认选取脚本关联的最新 `*-backup/` 子目录）；
  - `--scope prod|air`、`--prod`、`--air`：限定只分析生产环境或 AIR 仿真环境；
  - `--compare`：显式指定多来源比较模式；
  - `-o, --output <FILE>`、`--output-dir <DIR>`：指定输出 CSV 文件或报告输出目录；
  - `--format-file` / `--format`、`--devices-file`、`--global-file` / `--global-config`：指定目标表头模板、参考设备 CSV 与全局 YAML；
  - `--recover-global-writeback-state`：人工核实 live SHA-256 后显式恢复中断的全局写回状态标记。
- **输入源**：[`yaml-collect.py`](../backup/yaml-collect.md) 备份批次、候选生成 YAML 目录、`02-devices_config.csv`、`01-global.yaml`。
- **输出产物**：逆向生成的设备 CSV（兼容 Excel `<= 32,000` 字符单元格上限，超限自动安全处理）及带时间戳的多来源一致性对比 Markdown 报告。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 默认比较与逆向转表全程纯只读，不改动任何源备份或项目生效输入；
  - 若备份目录由 `root` 采集而当前以无读取权限的其他账号运行，立即返回清晰的 `category=backup-identity-mismatch` 提示以相同身份运行，绝不静默漏读设备伪报无差异。
- **排障要点**：
  - 交付结项前建议先运行 `sudo python3 -B ztp/backup/yaml-collect.py --scope prod` 抓取最新实机 `startup.yaml`，再运行 `feedback.py` 与当前 `latest_yaml` 对账，确保现场临时调试改动均已纳入版本化规划或清理收敛。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
