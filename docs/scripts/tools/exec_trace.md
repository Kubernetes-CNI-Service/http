# `tools/exec_trace.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/exec_trace.py` 是贯穿整个仓库生产脚本体系的**脚本执行自证黑匣子（Execution Blackbox）管理 CLI 与零依赖可重入追踪引擎（`ET-1` / `ET-2`）**。它采用纯 Python 标准库实现，兼顾两重身份：一是作为**被导入的公共运行库**挂载在各生产入口脚本顶部，自动记录耗时、内存峰值、阶段轨迹、子进程调用与异常崩溃现场；二是作为**独立运维 CLI 工具**，供现场工程师无需改动 `01-global.yaml` 或重跑 `11-load.py` 即可热启停追踪、查看性能统计并导出零凭据脱敏支持包。

- **上游调用方**：
  - **操作员人工 CLI**：在管理服务器或工作站执行 `python3 tools/exec_trace.py on|off|status|report|export`；
  - **全仓非 `helper-` 受管生产 Python 脚本（`D-03` 库调用）**：除 `helper-*` 人工辅助脚本及 `exec_trace.py` 自身外，仓库内全部非 `helper-` 受管生产 Python 脚本（涵盖 `DAY0-Prepare/`、`tools/`、`ztp/`、`infiniband/`、`nvlink/`、`monitor/`、`infra/`、`docker/` 下的全部操作员 Python CLI、守护 worker 与后处理脚本）均统一通过 `install_entrypoint_trace(__file__, argv)`、`stage()` 与 `record_subprocess()` 懒加载接入。
- **下游依赖模块**：
  - 仅使用 Python 标准库与仓库轻量参数模块 `tools/cli_args.py`、按需懒加载 `tools/project_loader.py`（即使 `PyYAML` 未安装也内置缩进感知纯标准库 YAML 回退解析器 `_parse_global_trace_policy_fallback`）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **三档追踪模式与三级热优先级决策**：支持 `off`（默认零写入）、`light`（记录 `metrics-30d.jsonl` 指标、阶段耗时、子进程摘要与崩溃快照）与 `verbose`（附加 `DEBUG` 日志与实时脱敏终端输出镜像）；按 **`HTTP_TRACE` 环境变量（Tier 1） > `<trace_dir>/.trace-mode` 热开关文件（Tier 2） > `01-global.yaml` `common.mgmt.execution-trace`（Tier 3）** 严格判定，最高激活层显式设为 `off`/`0` 时无条件关闭落盘。
  2. **落盘前流式凭据擦除（Pre-Disk Credential Scrubbing）**：所有命令行参数、日志、终端流和异常栈在写入磁盘前必须经过 `StreamingTraceScrubber` / `scrub_trace_text` / `scrub_argv` 过滤（跨分块边界缓冲防截断漏网、绝不触碰或读取 `--credentials-fd` 描述符内容、擦除器内部异常时自动降级替换为 `[SCRUB-DROPPED]`）。
  3. **四池 `200MB` 配额自轮转与活跃写者保护**：在 `0700` 私有目录内维护四类存储池，总容量超限（默认 `200MB`）时按安全优先级自动淘汰旧数据，且通过 `.active.lock`（`flock` + PID 存活双重探测）确保**绝不删除正在运行脚本所持有的会话目录**。
  4. **严格 Fail-Open 不阻断主业务**：任何磁盘满、权限受限或 I/O 异常最多向 `stderr` 打印单行 `[TRACE-WARN]` 并自动退化为空操作，绝不导致业务生产脚本崩溃。
- **支持的运行环境与权限要求**：
  - 适用于 macOS / Linux 工作站、Ubuntu Native 管理服务器与 Ubuntu 24.04 通用 Docker 容器；
  - 普通操作员权限即可运行（项目存在时默认落盘于 `<project>/99-output-trace/`，无项目时落盘于 `/var/tmp/http-trace-<uid>`）。

## 3. 脚本自身架构与核心数据结构

1. **核心类分层**：
   - `StreamingTraceScrubber`：维护跨块尾部重叠窗口的流式脱敏器，自动抹除密码标志参数、Basic/Bearer Token、URL 内嵌口令、加密哈希与敏感键值；
   - `TeeTextStream`：100% 透明包装 `sys.stdout` / `sys.stderr`（完整透传 `.fileno()`、`.isatty()`、`.encoding`、`.buffer`、`.flush()`），在不改变交互终端与子进程 TTY 行为的前提下将脱敏文本同步镜像至会话日志；
   - `TraceSession`：可重入单进程会话上下文（子脚本在同一进程内被父脚本导入调用时自动复用父会话或挂载到父会话目录，不重复包装流），持有会话级 `.active.lock`；
   - `_TraceAnonymizer`：用于 `export --anonymize` 的确定性单向匿名化转换器，将项目名映射为 `anon-project`、清单主机名映射为 `host-001`、IPv4 映射至 RFC 5737 `192.0.2.x`、MAC 映射至本地管理地址 `02:00:aa:bb:xx:xx`。
2. **四池私有目录结构（目录 `0700`，文件 `0600`）**：
   - `metrics-30d.jsonl`：每次脚本退出的单行 JSONL 摘要（脚本名、耗时 `elapsed_ms`、峰值内存 `rss_kb`、退出码 `rc`）；
   - `sessions/`：人工或编排器单次运行会话详情目录；
   - `periodic/`：高频周期性守护/定时任务（如 `collector-cron`、`12-ztp-monitor`）会话池；
   - `crashes/`：非零退出或未捕获异常的崩溃现场快照（含 `crash.json`）；
   - 控制与互斥文件：`.trace-mode`（`0600` 热开关）与 `.trace.lock`（配额清理与导出互斥锁）。

## 4. 核心逻辑与端到端执行流程

1. **策略解析（`resolve_trace_policy`）**：
   - 定位目标项目目录与 `trace_dir`（校验路径无符号链接逃逸），依次读取 `HTTP_TRACE`、`<trace_dir>/.trace-mode` 与 `01-global.yaml` 的 `common.mgmt.execution-trace`（含 `status`、`mode`、`max_mb`、`dir`），得出当前生效档位与来源。
2. **运行时钩子执行流（当其他生产脚本调用 `install_entrypoint_trace` 时）**：
   - 若生效模式为 `off` 或为 `--help` 调用，立即零开销返回；
   - 创建 `0700` 四池目录与当前会话目录，写入并锁定 `.active.lock`；`verbose` 模式下挂载 `TeeTextStream` 与 `_ScrubbedTraceLogHandler`；
   - 脚本运行期间记录各 `stage()` 耗时与 `record_subprocess()` 子进程退出码/超时；
   - 进程退出（`atexit` / 异常钩子）时：若发生未捕获异常或异常退出则生成 `crashes/<id>/crash.json`，向 `metrics-30d.jsonl` 追加单行指标，释放 `.active.lock`，并在 `.trace.lock` 保护下执行 `enforce_trace_quota()`（按 `periodic -> 旧 sessions -> metrics-30d.jsonl 头部截断 -> 最老 crashes` 顺序回收超额空间）。
3. **运维管理子命令执行流（`main`）**：
   - `on [--mode light|verbose]`：确保四池目录就绪并以 `0600` 原子写入 `<trace_dir>/.trace-mode`，即时对后续或新轮次脚本生效；
   - `off`：若 `01-global.yaml` Tier 3 已开启则向 `.trace-mode` 原子写入 `off\n` 显式压制，否则直接移除 `.trace-mode` 恢复默认 `off`；
   - `status` / `report`：纯只读统计四池文件数、总字节数，或聚合 `metrics-30d.jsonl` 计算每个脚本的运行次数、`P50`/`Max` 耗时、最大 RSS 内存、失败次数及近期 `crashes` 列表；
   - `export [-o FILE] [--anonymize]`：在 `.trace.lock` 下遍历四池普通文件（自动跳过 `.active.lock`、`*.tmp` 及 `cre.json`/`*.key`/`*.pem` 等一切凭据文件名），执行二次 `scrub_trace_text`（及可选 `_TraceAnonymizer`），生成含逐文件 SHA-256 与 `"contains_project_credentials": false` 声明的 `trace-manifest.json`，原子打包为 `0600` 权限的 `.tar.gz`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 子命令与参数
- `on`：`[--mode {light,verbose}] [-p, --project <PROJECT>] [--json]`（默认 `--mode light`）。
- `off`：`[-p, --project <PROJECT>] [--json]`。
- `status`：`[-p, --project <PROJECT>] [--json]`。
- `report`：`[-p, --project <PROJECT>] [--json]`。
- `export`：`[-o, --output <FILE>] [--anonymize] [-p, --project <PROJECT>] [--json]`。
- **环境变量契约**：`HTTP_TRACE={off,light,verbose,0,1}`（最高优先级单次覆盖）。

### 5.2 输入源与输出产物
- **读取配置与数据**：`<project>/01-global.yaml`（`common.mgmt.execution-trace` 段，属于独立运维域，修改无需重跑 `11-load.py`）、`<trace_dir>/.trace-mode`、`<trace_dir>/{metrics-30d.jsonl,sessions,periodic,crashes}`、`<project>/02-devices_config.csv`（仅 `export --anonymize` 用于建立主机名匿名映射表）。
- **输出产物**：`<project>/99-output-trace/`（`0700`）及其下 `0600` 追踪记录，`export` 产出的 `trace-bundle-<project>-<UTC时间戳>.tar.gz`（`0600`）。
- **标准退出码**：`0`（子命令执行成功）、`1`（路径校验或 I/O 失败）、`2`（CLI 参数语法错误）。

## 6. 安全边界、幂等性与排障要点

- **零凭据入包与二次脱敏**：入盘流式脱敏 + `export` 导出时文件名黑名单过滤与二次全文脱敏双重兜底；导出包内固定写入 `trace-manifest.json`（`contains_project_credentials: false`），对外发包排障推荐追加 `--anonymize` 同时脱敏现场主机名、IP 与 MAC。
- **热开关幂等性**：重复执行 `exec_trace.py on` 或 `off` 均为原子覆盖幂等操作，且完全不影响 `11-load.py` 已发布的 `ztp_delivery_sha256` 配置基线。
- **常见排障技巧**：
  - **单次临时抓包排障某条命令**：无需全局开启，直接运行 `HTTP_TRACE=verbose python3 tools/topology_refresh.py -p <project>` 即可仅针对该次调用采集详细黑匣子；
  - **热开关 `off` 后仍看到追踪写入**：运行 `python3 tools/exec_trace.py status` 检查 `active_source` 是否为 `env`（当前 Shell 环境变量 `HTTP_TRACE` 优先级高于 `.trace-mode`）。
