# `tools/generation_report.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/generation_report.py` 是项目的**发布代次管理公钥审计报告构建器与只读核验 CLI（`REQ-16 R16-9`）**。它在每次 `DAY0-Prepare/11-load.py` 发布时记录实际对外发布到 `<HTTP_ROOT>/ztp/config/publickey/` 并注入本轮 Release 的 SSH 管理公钥身份（角色、文件名、算法与 `SHA256:...` 指纹），并提供独立 `inspect` 命令行用于事后交叉审计 `<project>/99-output-ztp/generation-report.json` 与 `current-release.json` 及线上实际公钥软链是否严丝合缝。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`（库调用）**：在发布事务中依次调用 `build_report()` → `prepare_generation_report()` → `commit_prepared_generation_report()`（异常分支调用 `discard_prepared_generation_report()`），以及在冻结上一代 Release `A` 时调用 `inspect_published_report_links()`；
  - **操作员/审计员人工 CLI**：运行 `python3 tools/generation_report.py inspect [<project> | --project-dir <dir>] [--json]` 只读核查当前项目的公钥发布报告。
- **下游依赖模块**：
  - `tools/project_contract.py`（读取并校验 `active_project_dir` 单指针绑定）；
  - `tools/ssh_key_preparation.py`（调用有界公钥解析器 `public_key_identity_bytes` 与 `PUBLIC_KEY_LIMIT` 提取规范公钥算法与二进制公钥体）；
  - `tools/operator_identity.py`、`tools/cli_args.py`、`tools/project_loader.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **可证明的公钥来源与防混用校验**：确保发布的 `laptop.pub`（项目电脑公钥）与 `mgmt-server.pub`（管理服务器公钥）均通过 `DAY0-Prepare/activate-project/<name>` 规范符号链接指向当前激活项目的单硬链普通公钥文件，强制校验两把公钥指纹互不相同（严禁把同一把公钥同时冒充 `laptop` 与 `management` 两个角色）；
  2. **兼容 Native 管理服务器无电脑公钥场景（`R-035 / P053`）**：当直接在 Native 管理服务器上拉取代码并部署项目，且项目内 `laptop.pub` 缺失或为 `0` 字节占位、未发布 `laptop.pub` 链接时，在 `laptop_key_optional=True` 策略下合法产出仅含 `management` 单条记录的报告；一旦存在非空 `laptop.pub` 则仍严格要求按序包含 `laptop` 与 `management` 两条记录；
  3. **父清单与公钥报告分离提交的 Fail-Closed 检测**：由于 `current-release.json` 与 `generation-report.json` 是两个独立文件的原子替换，若进程在两者之间崩溃导致报告缺失或 `release_id` 陈旧，`inspect_generation_report()` 立即报错阻断，直到重跑完整 `11-load.py` 重建一致状态。
- **支持的运行环境与权限要求**：
  - 支持在 Ubuntu Native 管理服务器、通用 Docker 容器及工作站上运行；
  - CLI `inspect` 为纯只读操作，项目属主普通操作员或 `root` 均可直接执行（绝不读取任何 SSH 私钥文件）。

## 3. 脚本自身架构与核心数据结构

1. **报告 Schema v3 数据契约（`RECORD_TYPE = "http-v3-public-key-generation-report"`）**：
   - 文件路径：`<project>/99-output-ztp/generation-report.json`（普通文件，模式 `0644`，上限 `64 KiB`）；
   - 顶层固定 6 个字段：`schema_version`（固定 `3`）、`record_type`、`project`、`release_id`（20 位十六进制，与父 `current-release.json` 严格一致并复算 `PARENT_BASIS` SHA-256 前缀核验）、`generated_at`（带时区 ISO-8601 时间戳）、`public_keys`；
   - `public_keys` 数组元素固定 4 个字段：`role`（`"laptop"` 或 `"management"`）、`name`（`"laptop.pub"` 或 `"mgmt-server.pub"`）、`algorithm`（受支持的 7 种 OpenSSH 公钥类型如 `ssh-ed25519`、`ssh-rsa`、`ecdsa-sha2-*` 等）、`fingerprint`（标准 `SHA256:<43位Base64无填充>`）。
2. **两阶段暂存提交句柄（`PreparedGenerationReport`）**：
   - 记录目标路径、随机隐藏临时文件路径 `.generation-report.<32hex>.tmp`、父目录 `(st_dev, st_ino)` 身份、临时文件 9 元组身份 `temporary_identity`、旧报告 9 元组身份 `old_identity` 与旧内容 `old_payload_sha256`、新内容 `payload_sha256`；
   - 提交（`commit_prepared_generation_report`）与丢弃清理（`discard_prepared_generation_report`）均通过持有的父目录 FD 二次复核全部 9 元组身份与字节 SHA-256，防止同 inode 覆写（ABA 竞态）或目录重绑。
3. **两级核验接口区分**：
   - `inspect_generation_report()`（CLI `inspect` 使用）：重读 `current-release.json`、`ztp/config/publickey/*.pub` 软链与项目内 `*.pub` 实时公钥字节，重新计算期望报告并与磁盘 `generation-report.json` 逐字段全等比对；
   - `inspect_published_report_links()`（`11-load.py` 冻结旧代次 `A` 时使用）：仅核验报告与父清单及已发布软链集合一致，不重读项目根公钥叶子字节，从而允许操作员在修改/轮换项目 `*.pub` 后顺利重跑 `11-load.py` 发布新公钥。

## 4. 核心逻辑与端到端执行流程

### 4.1 CLI `inspect` 只读审计流程
1. 解析必填动作 `inspect`、可选项目路径（`project` 位置参数或 `--project-dir`，省略时通过 `project_loader` 解析当前激活项目）、`--published-dir`（默认 `<HTTP_ROOT>/ztp/config/publickey`）与 `--json`。
2. 校验 `<project>` 与 `<project>/99-output-ztp` 为非符号链接且属主合规（当前 `euid` 或 Native 项目属主 `<operator>`）的真实目录，打开并固定目录描述符 `directory_fd`。
3. 通过 `_read_regular()` 有界无跟随读取 `current-release.json`（上限 `1 MiB`）与 `generation-report.json`（上限 `64 KiB`），拒绝任何重复 JSON 键，复算并校验父清单 20 位 `release_id` 基线哈希合法且为 Schema 2。
4. 调用 `build_report()` 实时检查 `ztp/config/publickey/` 下的软链接是否经过 `DAY0-Prepare/activate-project` 指向本项目同名公钥，解析公钥算法与 `SHA256:...` 指纹，核对与磁盘上的 `generation-report.json` 完全一致。
5. 一致时按默认行格式（`<role>: <algorithm> <fingerprint>`）或 `--json` 打印报告并以 `0` 退出；任何失配、断链、篡改或缺失均向 `stderr` 打印 `generation report invalid: ...` 并以退出码 `2` 失败关闭（Fail-Closed）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `action`（必填位置参数，固定值 `inspect`）：执行只读公钥发布报告校验。
- `project` / `--project-dir <DIR>`（互斥）：指定待校验的 DAY0 项目目录；均省略时默认取当前激活项目。
- `--published-dir <DIR>`：指定对外发布的公钥软链目录（默认 `<HTTP_ROOT>/ztp/config/publickey`）。
- `--json`：输出完整 Schema 3 JSON 报告对象。

### 5.2 输入源与输出契约
- **读取文件**：`<project>/99-output-ztp/{current-release.json,generation-report.json}`、`DAY0-Prepare/activate-project`、`<HTTP_ROOT>/ztp/config/publickey/{laptop.pub,mgmt-server.pub}`、`<project>/{laptop.pub,mgmt-server.pub}`。
- **写入产物**：CLI `inspect` 模式下**零磁盘写入**（库模式下由 `11-load.py` 原子写入 `<project>/99-output-ztp/generation-report.json`）。
- **标准退出码**：`0`（报告、父清单与已发布公钥指纹完全一致）、`2`（CLI 参数错误，或任何报告缺失、陈旧、指纹失配、目录属主异常等校验失败）。

## 6. 安全边界、幂等性与排障要点

- **明确证明边界**：本报告仅证明管理服务器本地已对外发布的公钥文件身份，**绝不读取或接触任何私钥文件**，也不等同于远端交换机 `authorized_keys` 已实际写入证明（设备侧落盘需结合 `12-ztp-monitor.py` 的 `ssh_keys` 阶段核实）。
- **常见报错排查**：
  - **报 `owned no-follow directory required ... fix: sudo chown ...`**：项目或 `99-output-ztp` 目录属主异常，按报错提示中的精确 `sudo chown <uid>:<gid> <path>` 修复；
  - **报 `report is stale relative to parent or published keys` 或 `no active project`**：说明当前活动项目已切换或项目下的 `.pub` 文件在 `load` 后被改动但尚未重新发布，执行 `DAY0-Prepare/01-a-setup.py` / `DAY0-Prepare/11-load.py` 重新同步发布后即可恢复一致。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
