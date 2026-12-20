# `tools/import-from-download.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/import-from-download.py` 是 `tools/tar-for-download.py` 的配对**本地安全审阅与无覆盖增量导入工具（`REQ22-B / REQ27`）**。当工程师将管理服务器打包的 `<project>-<YYYYMMDD-HHMMSS>-download.tar.gz` 下载回本地工作站后，通过本工具校验归档内 `archive-manifest.json` 逐文件 SHA-256 完整性，先安全解压到独立的 `0700` 审核快照目录 `package-imports/<archive>-<timestamp>/`，再按“**只补齐缺失新文件、同名同哈希跳过、同名异内容记入 `conflicts` 且绝不覆盖本地文件**”的铁律将远端产生的新增监控/ZTP/备份证据合并回本地 `DAY0-Prepare/<project>/`。

- **上游数据来源与调用方**：
  - **数据来源**：由 `tools/tar-for-download.py`（或 `host-tools/deploy.sh archive`）生成的单项目 download 归档包；
  - **调用方**：操作员在本地工作站人工 CLI 执行 `python3 tools/import-from-download.py <archive.tar.gz> [--review-only] [-p <project>]`。
- **下游联动与依赖模块**：
  - 导入完成后自动扫描新增的完整 ZTP `report.json` 快照，若比当前 `99-output-ztp/latest` 更新，则在报告与终端给出原子切换 `latest` 软链并调用 `monitor/generate-monitor-html.py` 刷新本地监控视图的可选命令；
  - 依赖内部归档公共规则层与 `tools/cli_args.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **防恶意/损坏归档的安全隔离审阅（`--review-only`）**：在触碰本地 `DAY0-Prepare/` 之前，严格检查归档单硬链身份、成员数上限（`500,000`）、展开总字节上限（默认 `20 GiB`）、路径穿越（`..` / 绝对路径）、特殊设备文件、硬链接、越界软链接与链式软链接，并对包内 `archive-manifest.json` 逐成员复算校验字节大小与 SHA-256；
  2. **零覆盖无损合并保障**：刻意不提供任何强制覆盖本地文件的危险开关——远端新增的采集包、ZTP 轮次报告或日志自动拷入本地项目，而已存在的本地输入（如正在编辑的 `01-global.yaml` 或 `02-devices_config.csv`）一旦与归档端字节不同，100% 保留本地版本并在 `import-report.md` / `import-report.json` 中详列冲突明细与双端 SHA-256，供人工 `diff` 审阅后精准选择；
  3. **跨项目名防串台确认门禁**：默认匹配同名 `DAY0-Prepare/<project>`；若通过 `-p` 指向不同名称的本地项目目录，交互模式下必须手输大写 `IMPORT`（非交互必须显式传 `-y/--yes`），且若目标目录已有 `current-release.json` 其项目身份不兼容则直接硬阻断。
- **支持的运行环境与权限要求**：
  - 主要运行于 macOS 或 Linux 工作站（普通操作员权限，无需 `sudo`）。

## 3. 脚本自身架构与核心数据结构

1. **稳定归档描述符守卫（`stable_tar_archive`）**：
   - 使用 `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` 打开归档文件，拒绝符号链接或多硬链文件（`st_nlink != 1`）；在解压前后两次计算整包 SHA-256 并比对 9 元组 `stat` 身份，若归档在校验解压期间被并发修改立即报错并清理审核目录。
2. **清单与成员安全校验层**：
   - `verify_download_archive_manifest()`：若归档包含根 `archive-manifest.json`（Schema 1），强制校验无未登记注入成员、无缺失成员、每个普通文件流式读取长度与 SHA-256 严格一致；
   - `validate_members()`：仅提取 `DAY0-Prepare/<project>/` 下的合规项目成员（忽略包内的 `runtime-tree/`、`service-snapshot/`、重建型 `99-output-*/latest` 软链及非项目脚本文件；对包外较新仓库文件仅在 `newer_non_project_files` 中只读列出时间对比，绝不解压覆盖代码树）；
   - `safe_extract()`：先在新建的唯一 `0700` 审核目录下创建目录（`0700`）与普通文件（`xb` 独占创建后设 `0600`），最后创建经校验不越界、非链式的项目内相对软链。
3. **无覆盖合并与审计报告结构（Schema 5）**：
   - `sanitized_import_mode()`：去除所有特殊位与组/其他人写权限（`mode & 0o755`，目录保底 `0700`，文件保底 `0600`）；
   - 输出报告文件：`package-imports/<archive>-<timestamp>/{import-report.json,import-report.md}`，记录 `added`、`identical`、`conflicts`、`errors`、`global_sync`（本地与归档端 `01-global.yaml` SHA-256 对比分类）及 `post_import_actions`。

## 4. 核心逻辑与端到端执行流程

1. **参数解析与前置检查**：校验归档文件存在且扩展名为 `.tar`/`.tar.gz`/`.tgz`，校验 `--max-expanded-gib > 0`；拒绝已退役的旧归档标志（退出码 `2`）。
2. **持描述符整包哈希与 `archive-manifest.json` 自证核验**：
   - 打开 `stable_tar_archive`，拦截已退役旧格式归档；
   - 执行 `verify_download_archive_manifest()` 逐成员核验大小与 SHA-256；
   - 识别包内包含 `02-devices_config.csv` 的唯一 DAY0 项目名（多项目或零项目包直接报错拒绝，确保单项目导入语义明确）。
3. **目标项目解析与安全解压至 `package-imports/`**：
   - 解析本地目标目录 `DAY0-Prepare/<target>`，核验其为真实目录且已有 `current-release.json`（若存在）身份无冲突；
   - 校验全部项目成员与软链边界，在 `package-imports/<label>-<YYYYMMDD_HHMMSS>/` 下完成 `safe_extract`（若解压中途异常，自动清理半成品审核目录）。
4. **`01-global.yaml` 对比、跨名确认与无覆盖增量合并**：
   - 计算审核快照与本地项目的 `01-global.yaml` SHA-256 差异分类；
   - 若为 `--review-only`，跳过合并，直接写入 `import-report.{json,md}` 并打印审核路径；
   - 否则在源/目标项目名不一致时执行 `IMPORT`（或 `--yes`）确认；确认通过后调用 `merge_projects()` 递归将本地缺失条目拷入 `DAY0-Prepare/<target>`，同名同内容计入 `identical`，同名异内容计入 `conflicts` 原样保留本地文件；
   - 生成 `post_import_actions` 提示与导入汇总统计，返回 `0`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `archive`（必填位置参数）：由 `tools/tar-for-download.py` 生成的 `.tar` / `.tar.gz` / `.tgz` 归档路径。
- `-p, --project <PROJECT>`：显式指定本地 `DAY0-Prepare/` 下的目标项目子目录（省略时默认与归档内源项目同名）。
- `--review-only`：仅安全解压至审核目录并生成对比报告，完全不修改本地 `DAY0-Prepare/`。
- `--review-root <DIR>`：自定义审核快照根目录（默认 `<HTTP_ROOT>/package-imports`）。
- `-y, --yes`：当归档源项目名与 `-p` 指定的本地目标目录名不同时，允许非交互继续合并（仍然绝不覆盖已有冲突文件）。
- `--max-expanded-gib <FLOAT>`：允许解压的最大总字节数上限（单位 GiB，默认 `20.0`）。

### 5.2 输入源与输出产物
- **输入源**：单项目 download `.tar.gz` 备份包与本地 `DAY0-Prepare/<target>/`。
- **输出产物**：
  - 隔离审核快照：`package-imports/<label>-<YYYYMMDD_HHMMSS>/`（目录 `0700`、快照文件 `0600`，含 `import-report.json` 与 `import-report.md`）；
  - 本地项目增量补充（非 `--review-only`）：仅向 `DAY0-Prepare/<target>/` 写入原本不存在的新文件/子目录。
- **标准退出码**：`0`（审阅或增量合并完成，即使存在安全保留的 `conflicts` 也返回 `0` 并在报告中列出）、`1`（`archive-manifest.json` 哈希校验失败、不安全路径/软链、多项目包或 I/O 错误）、`2`（CLI 参数错误）。

## 6. 安全边界、幂等性与排障要点

- **绝不覆盖本地文件与代码树**：归档中的 `runtime-tree/`、`service-snapshot/` 与任何仓库脚本概不解压至工作区；`package-imports/` 已受 `.gitignore` 与 Docker 构建忽略规则隔离，不会混入公开提交或镜像。
- **重跑幂等性**：对同一个 download 归档重复执行导入，首次新增的文件在第二次运行时全部命中 `identical`（`added=0`），仅生成新的时间戳审核报告目录，对本地项目零重复改动。
- **常见冲突与排障处理**：
  - **导入报告提示 `conflicts > 0`**：运行 `diff -ruN DAY0-Prepare/<project> package-imports/<本次目录>/DAY0-Prepare/<project>` 逐项审阅差异，确认需采纳远端某文件后再手工精确复制；
  - **报 `--all-day0` 多项目归档不支持直接导入**：`import-from-download.py` 仅接收单项目归档，日常单项目导回请使用 `tar-for-download.py -p <project>` 生成的单项目包。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
