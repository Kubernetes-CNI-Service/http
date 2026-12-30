# `infra/deps.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infra/deps.py` 是围绕仓库单一依赖权威表 [`infra/dependencies.json`](../../../infra/dependencies.json) 构建的 **Python 虚拟环境、系统软件包与离线 Wheelhouse 锁定哈希检查及安装管理器**。它统一纳管仓库内各类运行环境（macOS 开发测试环境、Ubuntu Native 管理机系统依赖、通用 Docker 容器 `/opt/http-ztp/venv` 以及按需独立虚拟环境 `venv-cabletracker`、`venv-ibsw-upgrade`、`venv-fabricstudio`），杜绝跨文件版本漂移与离线环境误连公网 PyPI。

- **上游调用方**：
  - **操作员/管理员人工 CLI**：在管理服务器或工作站执行 `python3 infra/deps.py check`、`python3 infra/deps.py install --target venv-cabletracker [--wheelhouse <dir>]` 或 `python3 infra/deps.py bundle --wheelhouse <dir>`；
  - **`tools/http-doctor.py`（模块调用）**：在全局体检第 4 节动态加载 `infra/deps.py`，调用 `validate_table()` 与 `check_venv_target(..., import_probe=False)` 只读核验受管虚拟环境健康度；
  - **开发门禁与 CI**：通过 `deps.py check --target files` 核验 `Dockerfile`、`requirements*.txt` 与代码内硬编码常量是否与 `infra/dependencies.json` 逐字对齐。
- **下游服务对象与依赖模块**：
  - 创建并校验 `~/.venvs/http/cabletracker`（供 `monitor/switch-collection-worker.py` / `issue-tracker-sync.py` 使用）、`~/.venvs/http/ibsw-upgrade`（供 `infiniband/bringup/xdr-upgrade/upgrade.py` 使用）及 `fabricstudio` 虚拟环境；
  - 仅依赖 Python 标准库、`tools/cli_args.py` 与按需项目解析 `tools/project_loader.py`。

优先复用目标已有的兼容解释器和带哈希锁的依赖。可显式使用 --prepare-python 查找兼容 Python，必要时通过已安装的 uv 准备用户级解释器。仅对同架构且不受支持的旧环境保留 .previous-平台 后缀备份，安装失败恢复原目录。此过程不改变系统 Python。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **单一真值源跨平面一致性校验（`check`）**：一次性核对 `infra/dependencies.json` 与仓库内的 `Dockerfile` APT 列表、`requirements-*.txt` 哈希锁文件、本机已装 `dpkg` 包、系统命令与受管虚拟环境内已安装的 `.dist-info` 版本是否完全匹配；
  2. **隔离防污染的锁定哈希 / 纯离线安装（`install`）**：调用 `pip` 时固定注入 `-I --isolated --no-cache-dir --disable-pip-version-check --only-binary=:all: --no-deps`（屏蔽 `PYTHONPATH`、`PIP_*` 环境变量、用户级 `pip.conf` 与缓存写入）；在线模式强制 `--require-hashes` 核验 SHA-256，传入 `--wheelhouse <DIR>`（或 `--find-links <DIR>`）时强制启用 **`--no-index` 纯离线安装**，缺包立即报错阻断，**绝不静默回连 PyPI 或公网**；
  3. **离线交付包预核验（`bundle --wheelhouse <DIR>`）**：在将离线 Wheel 目录拷入隔离机房前，提前扫描核对所有目标集合（含 `toplevel-5`、`fabricstudio` 的 `passlib==1.7.4`、`ibsw-upgrade` 与 `issue-tracker-engine`）所需的精确版本 `.whl` 文件齐全无缺。
- **支持的运行环境与权限要求**：
  - 支持 macOS 工作站（含 Apple CLT Python 与 Python 3.9–3.13 离线工作站模式）、Ubuntu Native 管理服务器、通用 Docker 容器及 CI 环境；
  - **重要用户身份约定**：`install` 应由**实际运行对应下游工具的操作员账号**直接运行（不加 `sudo`），使其创建在操作员自己的 `~/.venvs/http/<name>` 下；脚本内置 `root_home_problem()` 检查，阻止在 `sudo` 下因保留原用户 `HOME` 而把 `root` 属主文件写进普通用户家目录。

## 3. 脚本自身架构与核心数据结构

1. **权威依赖表校验层（`validate_table` & `load_table`）**：
   - 严格校验 `infra/dependencies.json`（Schema 1，纯 ASCII 规范化 JSON）：包含 `platforms`、`apt_sets`、`python_distributions`（精确固定版本号）、`python_sets` 与 `targets`（含平台专属 `variants` 与 `system_site_packages` 布尔策略）。
2. **多目标检查器与诊断报告类 `Report`**：
   - `Report`：按目标分组收集每项检查条目（`status` 为 `ok` / `missing` / `mismatch` / `broken`，附带精确修复建议命令）；
   - 支持七类检查目标：`files`（源码树同步一致性）、`local-test`（macOS 本地测试依赖）、`container`（容器内 `/opt/http-ztp/venv`）、`native`（Ubuntu 原生 `dpkg` 包、系统模块与外部命令）、`venv-ibsw-upgrade`、`venv-cabletracker`、`ci`。
3. **虚拟环境解释器平台指纹守卫（`probe_platform` & `half_built`）**：
   - 已存在 `~/.venvs/http/<name>` 时，先探测其内部 `bin/python` 的精确 OS、架构与 CPython 版本标签：若与当前请求的基础解释器 `--python` 不一致，明确拒绝混用覆盖并给出清理重装提示；若创建失败产生半成品目录，`half_built()` 自动标注损坏原因避免被误认为可用。

## 4. 核心逻辑与端到端执行流程

1. **子命令分发与项目参数校验**：
   - 解析顶层或子命令级的 `-p/--project`（禁止前后重复同时指定），若传入项目名则校验项目路径有效；未传子命令时打印帮助并以退出码 `2` 退出。
2. **`check` 执行流**：
   - 未传 `--target` 时按当前运行环境自动选择默认目标集（macOS 默认 `files + local-test`；容器内默认 `container`；原生 Linux 默认 `native` 加当前用户已存在的各个受管 `venv-*`）；
   - 逐目标核验包版本、可执行命令与源码锁文件一致性，输出逐行文本或 `--json` 报告；全部 `ok` 返回 `0`，任一项缺失或不符返回 `1`。
3. **`install` 执行流**：
   - 校验 `--target`（`venv-ibsw-upgrade` / `venv-cabletracker` / `fabricstudio`）或 `--set <python_set>`（使用 `--set` 或 `fabricstudio` 时强制要求提供 `--wheelhouse`）；
   - 检查无 `sudo` 污染家目录风险，探测 `--python` 基础解释器平台兼容性；
   - 若指定 `--wheelhouse`，在写盘前先调用 `find_missing_wheels()` 扫描本地 `.whl` 文件，缺任何固定版本包立即打印缺失列表并以退出码 `1` 停止；
   - 创建 `~/.venvs/http/<name>`（父目录 `0700`；`--dry-run` 仅打印完整命令零写入），执行隔离的 `pip install`；
   - 安装完成后**立即自动调用一次 `check_venv_target` / `check_set_venv` 自检**，确保全部依赖实际可被发现且版本精确吻合后才返回 `0`。
4. **`bundle` 与 `fmt` 执行流**：
   - `bundle --wheelhouse <DIR>`：只读扫描目录内 `.whl` 文件核对所选 `--target` / `--set` 覆盖率，输出文本或 `--json` 报告；
   - `fmt`：校验并将 `infra/dependencies.json` 重写为规范缩进排序的 ASCII JSON（开发维护辅助动作）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 子命令与受支持参数
- `check`：`[--target <NAME_OR_all> ...] [-p, --project <PROJECT>] [--json]`。
- `install`：
  - `--target {venv-ibsw-upgrade,venv-cabletracker,venv-fabricstudio,fabricstudio}`；
  - `--set <PYTHON_SET>`（可重复，如 `fabricstudio`；须配合 `--wheelhouse`）；
  - `--wheelhouse <DIR>`（同义别名 `--find-links <DIR>`）：启用纯离线 `--no-index` 本地 Wheel 目录安装；
  - `--python <INTERPRETER_PATH>`：指定基础 Python 解释器（默认当前 `sys.executable`）；
  - `--venv <DIR>`：覆盖默认输出虚拟环境目录路径；
  - `--dry-run`：仅做前置校验并打印将执行的 `venv` 与 `pip` 命令；
  - `[-p, --project <PROJECT>]`。
- `bundle`：`--wheelhouse <DIR> [--target <NAME> ...] [--set <SET> ...] [-p, --project <PROJECT>] [--json]`。
- `fmt`：规范化重写 `infra/dependencies.json`。

### 5.2 输入源、输出产物与标准退出码
- **输入源**：`infra/dependencies.json`、`infra/requirements-*.txt`、可选本地 `--wheelhouse` 目录下的 `*.whl` 二进制包。
- **输出产物**：当前操作员家目录下的 `~/.venvs/http/<name>/` 隔离虚拟环境（父目录 `0700`）。
- **标准退出码**：`0`（检查全部通过、安装并后置复核成功、或 `--dry-run` 完成）、`1`（存在缺失/版本不符依赖、离线目录缺 `.whl` 或 `pip`/`venv` 执行失败）、`2`（CLI 用法错误、不支持的平台/Python 版本或 `sudo` 家目录属主冲突）。

## 6. 安全边界、幂等性与排障要点

- **纯二进制与零隐式依赖漂移**：`pip install` 固定启用 `--only-binary=:all: --no-deps`，绝不在管理服务器上触发不可控的源码包 `setup.py` 编译执行，也绝不拉取未在锁表声明的传递依赖。
- **重跑幂等性**：对同一平台解释器已创建好的 `~/.venvs/http/<name>` 重复执行 `deps.py install`，会复用已有合规虚拟环境完成幂等校验并返回 `0`。
- **常见报错排查**：
  - **Ubuntu 报 `python -m venv failed ... install python3-venv first`**：先运行 `sudo python3 infra/infra-setup.py --mgmt --apply`（或 `sudo apt-get install python3-venv`）补齐系统模块后重试；
  - **离线安装报 `offline wheelhouse ... is missing required distribution(s)`**：使用 `python3 infra/deps.py bundle --wheelhouse <dir>` 查看完整缺失包与精确版本号，补齐对应平台架构的 `.whl` 后重跑。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
