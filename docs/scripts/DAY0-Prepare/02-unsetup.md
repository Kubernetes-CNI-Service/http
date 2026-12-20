# `DAY0-Prepare/02-unsetup.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`DAY0-Prepare/02-unsetup.py` 是 `DAY0-Prepare/01-a-setup.py` 的配对反向解绑工具，负责**安全撤销当前激活项目指针 `DAY0-Prepare/activate-project` 并清理动态派生软链**。依据 `R-016 §4.4` 与 `Q7` 架构约定，仓库内的固定跨目录链接（如 `ethernet/eth.csv -> ../DAY0-Prepare/activate-project/02-devices_config.csv`）在 `unsetup` 后**刻意保留**，由于 `activate-project` 已被移除，这些固定链接自然处于悬空状态，直观表达“当前无激活项目”，下次运行 `01-a-setup.py` 即可无缝恢复。

- **上游调用方**：
  - **操作员人工 CLI**：在工作站上结束某项目编辑、恢复干净无激活项目状态时直接运行；
  - **`DAY0-Prepare/13-unload.py`**：在卸载管理服务器运行态（停止受管服务、清理 DHCP 副本与自定义 URL prefix 后），携带已持有的部署锁文件描述符调用 `02-unsetup.py -y [<project>]` 完成项目指针与动态链接解绑。
- **下游调用的公共模块**：
  - `tools/project_contract.py`（读取 `active_project_dir`、`PROJECT_FILES_LINK_DIRS`、`RETIRED_SETUP_LINKS`、`setup_dynamic_link_patterns` 及 `infra_log_root_lock`）；
  - `tools/deployment_lock.py`（获取或复用全局部署互斥锁）；
  - `tools/operator_identity.py`（Native 模式下校验项目属主与 `sudo` 发起人身份）；
  - `tools/ztp_service_runtime.py`（在确认执行后、删除指针前安全停止 Native `12-ztp-monitor.py`）；
  - `ztp/tools/config_sync_authority.py`（撤销目标项目 `99-output-ztp/manual-config-sync` 与 `configuration-methods` 下的配置同步权威标记）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. 在不触碰任何 `DAY0-Prepare/<project>/` 真实项目输入、生成产物或 `99-output-bringup` 历史升级台账的前提下，原子解除当前活动项目绑定；
  2. 精确清理 `ztp/.setup_manifest`、各工作目录下的 `project-files` 便捷软链、4 个公钥目录内逐把公钥的动态软链、`ztp/optimize/*-sample/*` 软链以及旧版本遗留的废弃软链名；
  3. 同步撤销已激活项目的手工配置同步（`manual-config-sync`）与配置方式权威状态，防止失活项目的旧权威标记被后续操作误用。
- **支持的运行环境与权限要求**：
  - **macOS / Linux 工作站**：普通操作员权限直接运行；
  - **Ubuntu Native 管理服务器**：若管理服务器已启动 Apache/DHCP/Worker，应调用完整的 `sudo python3 DAY0-Prepare/13-unload.py`（内部自动委派本脚本），而非单独运行 `02-unsetup.py`；单独在 Native 环境以 `root` 运行时，严格执行操作员身份校验；
  - **Ubuntu 24.04 通用 Docker 容器**：通过宿主机 `./host-tools/deploy.sh unload` 触发容器内 `13-unload.py` 间接调用。

## 3. 脚本自身架构与核心数据结构

1. **双域动态软链枚举器**：
   - `_known_ztp_project_links()`：汇总 `ztp/` 下的 4 条历史遗留旧名链接（`LEGACY_ZTP_LINKS`）、`ztp/*/project-files` 软链及 `setup_dynamic_link_patterns()` 命中的 `ztp/` 动态链接；
   - `_known_workspace_links()`：汇总 `ztp/` 之外的逐把公钥软链、`RETIRED_SETUP_LINKS`、各子系统目录下的 `project-files` 软链，以及非标准指针形式的遗留 `infiniband/bringup/99-output-bringup` 直连软链（仅解绑非标准软链，绝不删除真实目录或标准指针链接）。
2. **前置过滤与安全预检器（`_preflight_and_confirm`）**：
   - 遵循 `FB3-03` 契约，在停止任何后台 `12-ztp-monitor.py` 进程之前，先完成目标项目匹配核对、`infra/.logs-migration.json` 未结清迁移凭据检查、`infra/logs` 链接规范性核验、同名实文件占用扫描以及用户交互确认。
3. **原子回滚保护器（`_restore_deleted_links`）**：
   - 删除阶段维护内存列表 `deleted = [(path, target), ...]`；一旦中途发生 `OSError`，按逆序创建临时同目录符号链接并通过 `os.replace()` 原子恢复已删软链。
4. **锁层级**：
   - 外层持有 `deployment_lock(HTTP_BASE, dry_run=_DRY_RUN)`；
   - 内层（非 `--dry-run`）持有 `infra_log_root_lock(HTTP_BASE)`（`infra/.logs.lock`），保证日志链接检查与 `01-a-setup.py` 严格串行化。

## 4. 核心逻辑与端到端执行流程

1. **参数解析与互斥校验**：解析位置参数 `project`、`--expect-project`、`-y/--yes` 与 `--dry-run`；若同时传入位置参数 `project` 与 `--expect-project`，立即以退出码 `2` 报错退出。
2. **获取部署锁与操作员身份核验（`_entry_identity`）**：
   - 进入 `deployment_lock`（`--dry-run` 不加写锁）；
   - 单次读取 `DAY0-Prepare/activate-project` 解析当前激活项目；若指针损坏或指向非法目标，报错并以 `1` 退出；
   - 在 `systemd` 后端下解析项目或代码树属主并打印身份横幅；若非项目属主经 `sudo` 调用，立即在停监控前以 `1` 拒绝退出。
3. **停止监控前的安全预检与交互确认（`_preflight_and_confirm`）**：
   - **项目过滤门禁**：
     - 若传入 `--expect-project <name>`：当前无激活项目或激活项目非 `<name>` 时，均报 `[ERROR]` 并以 `1` 退出；
     - 若传入位置参数 `<project>`：当前无激活项目时打印提示并以 `0` 幂等退出；激活的是其他项目时以 `1` 退出；
   - **日志迁移门禁**：若存在未结清的 `infra/.logs-migration.json`，或 `infra/logs` 是非规范外部/断链符号链接，立即以 `1` 拒绝执行，保护恢复现场；
   - **同名非软链占用扫描**：检查废弃链接位与 `project-files` 位是否存在普通文件或真实目录，若存在则逐项打印 `[ERROR]` 标记最终状态码为 `1`，但将其排除出删除列表；
   - 汇总待删链接清单（将 `DAY0-Prepare/activate-project` 置于首位）与 `ztp/.setup_manifest`；非 `-y` 且非 `--dry-run` 时提示用户确认 `[y/N]`，取消则零改动返回 `0`。
4. **停止 Native ZTP Monitor**：确认通过后（非 `--dry-run`），调用 `stop_native_ztp_monitors(HTTP_BASE)` 终止关联的后台监控进程。
5. **撤销配置同步权威与顺序解绑（`_main_locked`）**：
   - 获取 `infra_log_root_lock`；
   - 调用 `config_sync_authority.withdraw_all()` 撤销该项目的 `manual-config-sync` 与 `configuration-methods` 权威状态（若失败则保留全部指针与链接并以 `1` 退出）；
   - **首先删除 `DAY0-Prepare/activate-project`**（确保从这一刻起系统明确处于“无激活项目”状态），随后逐条删除动态派生软链，最后删除 `ztp/.setup_manifest`；
   - 若删除过程中发生文件系统异常，调用 `_restore_deleted_links()` 逆序原子回滚已删链接并以 `1` 退出。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `project`（可选位置参数）：目标 DAY0 项目名或路径。仅当当前激活的正是该项目时执行卸载；若当前无激活项目则以 `0` 退出；若激活的是其他项目则以 `1` 退出。与 `--expect-project` 互斥。
- `--expect-project <NAME_OR_PATH>`：严格要求当前存在激活项目且必须匹配指定项目；无激活项目或不匹配均以 `1` 退出，零改动。
- `-y, --yes`：跳过交互确认提示，自动执行删除。
- `--dry-run`：只读预览将删除的链接清单，不抢写锁、不停止监控进程、不修改任何文件。

### 5.2 输入源与状态变更契约
- **读取状态**：`DAY0-Prepare/activate-project`、`ztp/.setup_manifest`、`infra/.logs-migration.json`、`infra/logs` 及受管子目录下的动态软链。
- **删除/变更对象**：
  - 移除 `DAY0-Prepare/activate-project` 符号链接与 `ztp/.setup_manifest`；
  - 移除 4 个公钥目录中的 `.pub` 软链（保留目录内普通文件）、各目录 `project-files` 软链、`ztp/optimize/*-sample/*` 软链与历史遗留软链；
  - 撤销 `<project>/99-output-ztp/{manual-config-sync,configuration-methods}` 下的活动权威标记。
- **严格保留对象**：`DAY0-Prepare/<project>/` 内所有输入文件与 `99-output-*` 历史记录、树内固定软链、共享镜像文件。
- **标准退出码**：`0`（成功解绑、用户取消或无待删项）、`1`（项目不匹配、身份拒绝、迁移未结清、存在同名实文件占用或 I/O 失败）、`2`（CLI 参数互斥/语法错误）。

## 6. 安全边界、幂等性与排障要点

- **零误删实文件铁律**：所有候选路径均经 `_inside(cand, HTTP_BASE)` 与 `os.path.islink()` 双重过滤；任何位置上若已被用户放入真实文件或真实目录，脚本只报错保留，绝不执行 `unlink` 或递归删除。
- **先核验确认、后停进程（`FB3-03`）**：项目过滤（`--expect-project`）与交互确认均前置在 `stop_native_ztp_monitors()` 之前，避免误输项目名时中断正在运行的线上监控进程。
- **重跑幂等性**：对已无激活项目的环境再次运行不带 `--expect-project` 的 `02-unsetup.py`，会继续清理可能残留的派生软链并以 `0` 安全返回。
- **常见报错排查**：
  - **报 `日志迁移凭据未结清，拒绝 unsetup`**：说明上一次 `01-a-setup.py` 迁移 `infra/logs` 时被中断，应先重跑一次 `01-a-setup.py` 完成恢复结清后再执行 `unsetup`。
  - **报 `当前激活的项目是 <A>，不是 <B>`**：核对 `readlink DAY0-Prepare/activate-project`，确认目标项目无误后再指定正确项目名。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
