# `tools/load-record.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/load-record.py` 是专用于**无锁只读查询并核验最近一次 Native（`systemd`）`DAY0-Prepare/11-load.py` 成功回执与当前活动项目发布状态是否严格一致**的轻量级审计工具。它在执行期间自动开启 `sys.dont_write_bytecode = True`（绝不在生产部署树 `tools/` 下产生 `__pycache__`），且在读取回执期间不长期持有排他锁，供管理员或自动化验收脚本快速确认当前管理服务器是否已完成合规的正式 `load`。

- **上游写入方与调用方**：
  - **回执写入方**：`DAY0-Prepare/11-load.py`（在 Linux Native `--host-role=management-server` 正式运行时通过 `tools/load_record_store.py` 维护 `<project>/99-output-ztp/load-records/` 下的 `attempt-<32hex>.json` 与 `current_success.json`）；
  - **查询调用方**：管理员/操作员人工 CLI 执行 `sudo python3 -B tools/load-record.py show [--json]`（或具备读取权限的操作员执行；`11-load.py` 结束提示也会输出该核验命令）。
- **下游依赖模块**：
  - 仅依赖 `tools/deployment_lock.py`（用于入口非阻塞探测锁是否正忙）与 `tools/project_pointer.py`（读取 `active_project_dir`），其余全部采用基于 `dir_fd` 的纯 Python 标准库实现。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **多平面交叉绑定核验（防半途失败或手工篡改冒充已发布）**：不仅检查 `<project>/99-output-ztp/load-records/current_success.json` 是否存在，还同时交叉核验：
     - 当前 `DAY0-Prepare/activate-project` 指向的项目名与回执 `project` 一致；
     - `<project>/99-output-ztp/current` 代次选择器软链接指向 `generations/<release_id>` 且与回执 `selector_target` 一致；
     - `<project>/99-output-ztp/current-release.json` 的实际字节 SHA-256 与回执 `release_manifest_sha256` 逐字节相等，且与 `generations/<release_id>/current-release.json` 封存副本完全一致；
     - `rollback-receipts/<release_id>.restore-pending` 待恢复标记**不存在**（若存在则明确返回 `restore-pending` 退出码 `4`，阻止把被打断的半成品状态误判为正常）；
     - 扫描全部 `attempt-<32hex>.json` 序列号，若在最近一次成功回执之后又发生过 `committed_then_failed` 或 `committed_not_started` 尝试，在输出消息与 `latest_attempt_result` 字段中如实追加警示！
  2. **明确区分“历史发布回执匹配”与“实时服务存活”**：每次输出固定附带边界声明 `回执是历史记录，不证明服务或 monitor 当前在运行`（实时进程与服务健康请配合 `tools/http-doctor.py` 查看）。
- **支持的运行环境与权限要求**：
  - 专用于 **Ubuntu Native（`systemd`）管理服务器**（通用 Docker 容器的宿主侧回执通过 `./host-tools/deploy.sh status` 查看 `~/.local/state/http-ztp/docker-load-receipt.json`）；
  - 由于 `load-records/` 目录固定为 `root` 属主 `0700`、内部记录文件固定为 `root` 属主 `0600`（`RECORD_UID = 0`），在 Native 管理服务器上需使用 `sudo`（或 `root`）运行以获得完整读取权限（无权限时安全返回退出码 `4` `permission-denied`）。

## 3. 脚本自身架构与核心数据结构

1. **防 TOCTOU 目录描述符绑定读取器（`_read_bound`）**：
   - 全程通过 `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` 层层打开 `project_fd` → `99-output-ztp` (`output_fd`) → `load-records` (`record_fd`)、`generations`、`rollback-receipts`；
   - 读取每个文件前先用 `os.stat(..., dir_fd=..., follow_symlinks=False)` 校验单硬链普通文件、字节上限与（针对私有记录的）`uid == 0` 及 `mode == 0600`，打开文件描述符后校验 `fstat` 7 元组身份 `(st_dev, st_ino, st_mode, st_uid, st_nlink, st_size, st_ctime_ns)`，读完再次校验身份未变，并在全流程末尾复核 `current` 软链、`current-release.json`、`current_success.json` 与 `activate-project` 在核验期间零并发切换！
2. **严格 JSON 去重解析（`_unique`）**：
   - 所有 JSON 解析均挂载 `object_pairs_hook=_unique`，一旦出现重复键立即判为非法篡改。
3. **非阻塞部署锁忙探测（`_busy`）**：
   - 入口先以非阻塞方式试探部署锁（Linux 下使用 `flock(LOCK_SH | LOCK_NB)` 试探后立即在 `finally` 关闭 FD 释放，不持锁读文件），若发现正在执行部署写入，直接返回退出码 `5`（`busy`），避免读取正在切换中的瞬态文件。

## 4. 核心逻辑与端到端执行流程

1. **CLI 解析**：仅接受必选子命令 `show` 及可选开关 `--json`。
2. **入口锁忙探测与激活项目定位（`_inspect`）**：
   - 调用 `_busy(root)`：若锁正被排他占用，立即返回 `(5, "busy", "部署锁正被独占；等待本次部署结束后重查。")`；
   - 检查 `DAY0-Prepare` 为真实目录且 `active_project_dir(root)` 非空；若无激活项目或不存在 `99-output-ztp/load-records` 目录，返回 `(3, "missing", ...)`。
3. **回执、父清单、封存代次与恢复标记全链路核对（`_check_current` & `_check_success`）**：
   - 校验 `load-records` 目录属主与模式为 `0:0700`；
   - 读取 `current_success.json`：若不存在且目录内仅有合法 `attempt-*.json` 则返回退出码 `3`（`missing`），含未知杂项文件则返回退出码 `4`（`unverified`）；
   - 校验 `current_success.json` Schema v1 字段（`backend == "native"`、`result == "committed_serving"`、20 位十六进制 `release_id`、32 位 `attempt_id`）；
   - 核对 `current` 选择器软链、`current-release.json` 原始字节 SHA-256、`generations/<release_id>/current-release.json` 逐字节相等，以及 `rollback-receipts/<release_id>.restore-pending` 不存在；
   - 扫描全部 `attempt-*.json` 按写入序号 `sequence` 取最大项，提取 `latest_attempt_result` 与可选外部导入批次时间戳 `import_source_timestamp`（刻意不回显记录中的原始 `argv`，防历史命令行敏感信息外泄）。
4. **渲染文本或 JSON 并按状态返回精确退出码**：
   - 默认输出简洁中文结论、匹配 `release_id` 与边界说明；`--json` 输出纯 ASCII 安全转义的结构化字典。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `show`（必填子命令）：查询当前激活项目的 Native `11-load.py` 回执匹配状态。
- `--json`：以单行结构化 JSON 输出核验状态（含 `state`、`message`、`note`、匹配时的 `project` / `release_id` / `release_manifest_sha256` / `selector_target` / `backend` / `result` / `latest_attempt_result`）。

### 5.2 只读输入源与精确退出码契约
- **只读输入源**：`<HTTP_ROOT>/.deployment.lock`、`DAY0-Prepare/activate-project`、`<project>/99-output-ztp/{current,current-release.json,generations/<rid>/current-release.json,rollback-receipts/}`、`<project>/99-output-ztp/load-records/{current_success.json,attempt-*.json}`。
- **磁盘写入产物**：**零磁盘写入**（连 `.pyc` 字节码缓存亦显式禁止生成）。
- **标准退出码（严格四态契约）**：
  - `0`（`matched`）：当前成功 Native `load` 回执与活动项目、`current-release.json` 字节摘要及 `generations/` 选择器完全匹配；
  - `3`（`missing`）：当前无激活项目，或该项目尚未产生成功的 `committed_serving` Native `load` 回执；
  - `4`（`mismatch` / `restore-pending` / `permission-denied` / `unverified` / `unsupported`）：存在失配、待恢复标记未结清、当前用户无读取权限或回执文件被篡改/无法核验；
  - `5`（`busy`）：部署锁正被正在运行的部署进程排他占用，需等待结束后重查；
  - `2`：CLI 参数语法错误。

## 6. 安全边界、幂等性与排障要点

- **零字节码与零锁持有**：只读核验既不污染生产目录也不阻塞任何并发生产工具，且从不打印历史记录中的 `argv` 参数列表。
- **常见非零退出码排查**：
  - **退出码 `4` 且 `state=permission-denied`**：改用 `sudo python3 -B tools/load-record.py show --json` 执行；
  - **退出码 `4` 且 `state=restore-pending` 或提示 `committed_then_failed`**：说明最近一次 `11-load.py` 在中途异常中断，先运行 `sudo python3 tools/http-doctor.py` 查看服务与漂移详情，修复根因后完整重跑一次 `sudo python3 DAY0-Prepare/11-load.py --host-role=management-server ...`；
  - **退出码 `3`（`missing`）**：若上次运行 `11-load.py` 时未启动服务（`committed_not_started`）或仅执行了 `--dry-run`，不会生成 `committed_serving` 成功回执，带 `--start-services` 正式发布后即变为 `0`。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
