# `tools/hotfix.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/hotfix.py` 是针对 **Ubuntu Native（`systemd`）管理服务器**设计的**现场轻量单入口应急微修工具（`v3.1.22 P5 / REQ5 / R22-1`）**。当隔离现场管理服务器需要紧急替换一至数个经过验证的脚本或模板补丁，但又不希望手工 `cp` 破坏文件属主权限、遗漏原件备份或粗暴重启正在执行任务的常驻守护进程时，统一通过本脚本完成整批只读预检、锁内二次哈希复核、私有目录 `0600` 原件备份、保留元数据的原子替换以及在途请求队列感知的安全重启引导。

- **上游调用方**：
  - **获授权管理员人工 CLI**：在 Native 管理服务器上执行 `sudo python3 tools/hotfix.py [-p <project>] [-y] [--force-restart] <源文件>:<仓库相对目标路径> [...]`。
- **下游交互的服务、脚本与公共模块**：
  - **系统服务控制**：通过 `systemctl` 检查并在队列空闲时安全重启第 2 类常驻服务（`http-ztp-monitor.service`、`http-ztp-collection-worker.service`、`http-ztp-manual-worker.service`）；
  - **可选联动重跑发布**：当微修命中第 3/4 类（配置生成器、模板、CGI 或项目输入）时，读取匹配当前 `current-release.json` 的成功回执参数提示（或在交互确认后调用）`DAY0-Prepare/11-load.py`；
  - **审计联动**：产出的 `<状态根>/hotfix-backup/<batch_id>/event.json` 会被 `tools/http-doctor.py`（检查是否存在中断/回滚失败批次）与 `tools/tar-for-download.py`（纳入 `service-snapshot/host-summary.txt`）自动读取审计；
  - **依赖公共模块**：`tools/cli_args.py`、`tools/deployment_lock.py`、`tools/fs_atomic.py`、`tools/operator_identity.py`、`tools/project_loader.py`、`tools/ztp_service_runtime.py`、`tools/exec_trace.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **杜绝猜测目标路径与越界覆盖**：强制使用 `<源文件路径>:<仓库相对目标路径>` 显式映射（或在补丁暂存根传入至少两级的完整仓库相对路径），严禁仅凭单个文件名猜测目标目录，严禁将项目名当作位置参数误传，且拒绝穿过任何符号链接父目录或触碰 `99-output-*`、`.deployment.lock`、`.setup_manifest`；
  2. **整批原子性与失败自动回滚**：在全局部署锁内再次复核所有线上目标文件的 SHA-256 与权限模式相对预检时刻零漂移；先将全部旧文件备份至 `0700` 私有 `hotfix-backup/<YYYYMMDD_HHMMSS>/files/` 并落盘 `in_progress` 台账，再逐个通过同目录临时文件 + `fchown`/`fchmod`/`fsync` + `os.replace` 原子替换；若中途任一文件替换异常，自动从备份逆序回滚并逐字节校验恢复完整性；
  3. **四类消费者静态分级与在途请求队列保护（`R3-05`）**：替换完成后自动识别目标文件所属消费者层级；对关联常驻 Worker 的文件，深度检查 `monitor/status/` 下的排队与活动状态文件——**存在排队/在途请求或状态不明时一律默认延迟重启（`等待重启`）且绝不清空请求队列文件**。
- **支持的运行环境与权限要求**：
  - **仅支持 Ubuntu Native（`systemd`）管理服务器**（检测到 `supervisor` 后端或 `/.dockerenv` 容器环境时直接报错拒绝；通用 Docker 容器环境应通过重建并更新不可变镜像发布）；
  - 线上替换与服务重启通常通过 `sudo` 执行（遵循 `operator_identity` 代码树与活动项目属主校验，原子替换严格保留目标文件原有的 `uid`、`gid` 与 `mode`）。

## 3. 脚本自身架构与核心数据结构

1. **四类目标消费者静态分类器（`classify_target_consumer`）**：
   - **第 1 类（下次调用自动生效）**：如 `ethernet/monitor/post-collect.py`、`tools/*` 单次 CLI 脚本等，替换后下一轮采集或下次运行自动加载新代码，无需重启任何服务；
   - **第 2 类（常驻守护服务 `TIER2_RESIDENT_MAP`）**：`DAY0-Prepare/12-ztp-monitor.py`（对应 `ztp-monitor` / `http-ztp-monitor.service`）、`monitor/switch-collection-worker.py` 及其门禁/发射器模块（对应 `switch-collection-worker` / `http-ztp-collection-worker.service`）、`monitor/manual-ztp-worker.py` 与 `config_sync_authority.py`（对应 `manual-ztp-worker` / `http-ztp-manual-worker.service`）；
   - **第 3 类（生成器/模板/Web 发布项 `TIER3_LOAD_PREFIXES` 及 `*.cgi`）**：如 `01-a-setup.py`、`11-load.py`、`ztp/config/`、`ztp/templates/`、`infra/apache/`、`*.cgi` 等，需重新执行 `11-load.py` 发布生效；
   - **第 4 类（项目输入文件）**：`DAY0-Prepare/<project>/...` 下的输入文件，同样提示重新执行 `11-load.py`。
2. **常驻 Worker 忙闲核验器（`inspect_worker_busy_state`）**：
   - `manual-ztp-worker`：读取 `manual-ztp.request.json` 排队列表与 `manual-ztp.status.json` 中处于 `MANUAL_ZTP_ACTIVE_REQUEST_STATES`（如 `queued`、`running`、`ztp_running`、`previewing`、`config_sync_running` 等 11 种活动态）的设备，并校验 `updated_at` 未超过 24 小时陈旧阈值；
   - `switch-collection-worker`：读取 `switch-collection.request`、`switch-collection.status.json`、`yaml-backup.status.json` 以及持续采集/持续备份开关状态；
   - `ztp-monitor`：检查是否有正在等待监控确认的在途手工 ZTP 操作。
3. **私有备份与事件台账结构**：
   - 默认根目录：Linux `root` 下为 `/var/lib/http-ztp-hotfix/hotfix-backup/<YYYYMMDD_HHMMSS>/`（普通用户测试或覆盖环境变量 `HTTP_ZTP_PRIVATE_STATE_ROOT` 时使用对应 `0700` 目录）；
   - `event.json`（`0600`，Schema 1）：记录 `batch_id`、`state`（`in_progress` → `completed` / `rolled_back` / `rollback_failed`）、`operator`、`files`（新旧 SHA-256 与权限模式）、`service_states` 及 `forced_restart_affected_requests`。

## 4. 核心逻辑与端到端执行流程

1. **运行后端与操作员身份核验**：确认当前为 Native `systemd` 且不在容器内；校验代码树与活动项目的操作员属主权限。
2. **全批无副作用只读预检（`_resolve_one_spec`）**：
   - 逐项解析文件映射，拦截目录/项目名误传、重复目标路径、路径穿越、软链父目录、软链目标文件及源目同 inode 自替换；
   - 使用 `O_NOFOLLOW` 读取全部待替换新文件与线上旧文件字节、计算 SHA-256 并记录旧文件的 `(mode, uid, gid)`；打印预检变更清单与所属消费者类别，非 `-y` 时交互确认（取消则未拿锁、零写入返回 `0`）。
3. **持全局部署锁备份与原子替换**：
   - 获取 `deployment_lock(root)`；
   - **锁内二次复核**：逐文件重读线上目标文件核对 `old_sha256` 与 `old_mode` 未发生并发漂移；
   - 创建 `0700` 备份批次目录，将原文件逐一原子写入 `files/<target_rel>`（`0600`）并写入初始 `event.json`（`state: "in_progress"`）；
   - 调用 `_atomic_swap_preserving_meta()` 在目标父目录 `dir_fd` 下创建随机临时文件、恢复原 `uid:gid` 与 `mode`、`fsync` 文件后 `os.replace()` 覆盖目标并 `fsync` 父目录；
   - 若任一文件替换失败，立即逆序从 `files/` 备份原子回滚已触碰目标并调用 `_verify_target_matches_original()` 逐项核实字节与属主权限，将 `event.json` 更新为 `rolled_back`（全部恢复）或 `rollback_failed`（若有未恢复项，提示立即运行 `http-doctor.py`）后报错退出；全部成功则置 `state: "completed"` 并释放部署锁。
4. **队列感知重启与 `11-load.py` 重放提示**：
   - 对命中的第 2 类运行中服务执行 `inspect_worker_busy_state`：
     - 若处于 `busy` 或 `uncertain`：默认打印 `[等待重启]` 保留队列不中断；仅当显式传入 `--force-restart`（交互模式还须手动输入大写 `FORCE`，非交互须同时带 `--force-restart -y`）才强制重启并将受影响请求 ID 记入 `event.json`；
     - 若处于 `idle`：交互确认（或 `-y`）后，在执行 `systemctl restart <unit>` 前做**最后一次队列二次复核**，重启后再执行 `systemctl is-active` 验证服务存活并记为 `已验证`；
   - 若包含第 3/4 类文件，核对 `load-records/current_success.json` 与 `current-release.json` 摘要，打印匹配的 `11-load.py` 命令提示（交互非 `-y` 模式可选择直接调用）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `REPLACEMENT_FILE [REPLACEMENT_FILE ...]`（必填位置参数，1 个或多个）：推荐格式 `<待替换新文件路径>:<仓库相对目标路径>`（如 `/tmp/patches/post-collect.py:ethernet/monitor/post-collect.py`）。
- `-p, --project <PROJECT>`：显式指定关联 DAY0 项目（省略时自动读取 `activate-project`）。
- `-y, --yes`：非交互自动确认替换与空闲 Worker 重启（在途繁忙 Worker 若未加 `--force-restart` 仍默认安全延迟重启）。
- `--force-restart`：允许在常驻 Worker 存在排队/在途请求时强制重启（交互模式须输入 `FORCE` 二次确认；请求队列文件依然保留不清空）。

### 5.2 输入源与输出产物
- **输入源**：本地补丁源文件、仓库内线上目标文件、`monitor/status/*` 队列与状态文件、`<project>/99-output-ztp/{current-release.json,load-records/current_success.json}`。
- **输出产物**：原位保留 `uid:gid:mode` 更新后的仓库目标文件，以及 `/var/lib/http-ztp-hotfix/hotfix-backup/<YYYYMMDD_HHMMSS>/{event.json,files/...}`（目录 `0700`，文件 `0600`）。
- **标准退出码**：`0`（替换成功或交互取消；若交互触发 `11-load.py` 则透传其退出码）、`1`（预检失败、哈希漂移、容器环境拒绝、回滚或服务重启失败）、`2`（CLI 参数语法错误）。

## 6. 安全边界、幂等性与排障要点

- **权限与符号链接防逃逸**：全程使用 `O_NOFOLLOW` 与父目录文件描述符（`dir_fd`）绑定操作，绝不跟随任何父级或末级符号链接，且替换后自动继承原文件的精确属主与可执行位（如 `.cgi` 或 `.py` 的 `0755`/`0644`）。
- **幂等性与可追溯回退**：备份目录每次生成唯一时间戳批次（同秒冲突自动追加 `_1`、`_2`），需要人工回退某次热修时，可直接将对应 `hotfix-backup/<batch_id>/files/<rel_path>` 作为源文件再次传给 `tools/hotfix.py` 安全换回！
- **常见报错排查**：
  - **报 `严禁仅凭绝对路径文件名猜测仓库目标目录`**：将参数改为 `/tmp/fix.py:tools/fix.py` 形式的冒号显式映射；
  - **报 `[等待重启] ... 存在排队或在途请求`**：等待 Web 监控页面上的当前采集或手工 ZTP 任务自然结束后，执行 `sudo systemctl restart <unit>` 即可加载新代码。
