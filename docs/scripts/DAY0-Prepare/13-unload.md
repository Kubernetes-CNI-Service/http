# `DAY0-Prepare/13-unload.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`DAY0-Prepare/13-unload.py` 是 `DAY0-Prepare/11-load.py` 的配对**管理服务器运行态安全卸载入口**。它负责按受控顺序停止 `11-load.py` 拉起的监控/采集守护进程与受管网络服务、移除受管 `/etc/dhcp` 配置副本与自定义 ZTP URL prefix 发布态，并委派 `02-unsetup.py` 解绑当前活动项目指针，同时**完整保留 `DAY0-Prepare/<project>/` 下的项目输入、历史生成制品、ZTP 证据与共享镜像**。

- **上游调用方**：
  - **操作员人工 CLI**：在 Ubuntu Native 管理服务器上完成一轮验证、维护停服、切换运行模式或下线归档前，通过 `sudo python3 DAY0-Prepare/13-unload.py` 执行运行态卸载或 `--stop-only` 仅停服；
  - **`host-tools/deploy.sh unload`**：在 Ubuntu 24.04 通用 Docker 容器内以 `13-unload.py <project> --yes` 卸除容器内活动运行态，同时保持容器自身存活且绝不触碰宿主机原生服务。
- **下游调用的脚本与公共模块**：
  - **项目指针解绑**：携带已持有的全局部署锁描述符调用 `DAY0-Prepare/02-unsetup.py -y [<project>]`；
  - **可选基础设施回滚**（仅限显式 `--teardown-infra` 且为 `systemd` 后端）：调用 `infra/infra-teardown.sh --non-interactive --yes [--log-dir <project>/99-output-infra]`；
  - **核心公共模块**：`tools/deployment_lock.py`（独占部署锁与跨子进程锁 FD 继承）、`tools/ztp_service_runtime.py`（统一抽象 `systemd` 与 `supervisor` 服务后端及 Native `12-ztp-monitor.py` 停止逻辑）、`tools/project_contract.py`（读取 `activate-project`、`ztp_prefix_publication_relative` 与 `01-global.yaml`）、`tools/operator_identity.py`（Native 操作员身份核验）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **将“卸除线上受管服务状态”与“销毁项目资产”严格解耦**：默认只撤除线上运行进程、受管 `/etc/dhcp` 文件和项目激活软链，100% 保留项目目录数据与已装软件，支持随时重新执行 `11-load.py` 秒级恢复；
  2. **尊重已发布 `dhcp_status=disabled` 边界（`FB13` 核心契约）**：当活动项目已发布的 `99-output-ztp/current-release.json` 明确记录 `dhcp_status: "disabled"`（或在无 Release 时 `01-global.yaml` 声明 `common.mgmt.dhcp-server.status: disabled`），`13-unload.py` **绝不停止宿主机上的 `isc-dhcp-server` 服务**，且跳过 `/etc/dhcp` 运行文件的一致性检查与删除，防止误停宿主机上非本项目纳管的外部 DHCP 服务；
  3. **自定义 ZTP URL Prefix 所有权成对校验**：仅当 `ZTP_PREFIX_PUBLICATION_MARKER` 与对应软链接的设备/inode/字节身份在删除前后完全匹配且解析目标确为仓库 `ztp/` 目录时，才成对删除该软链与 marker（删除 marker 失败会自动恢复软链）。
- **支持的运行环境与权限要求**：
  - **Ubuntu Native 管理服务器（`systemd` 后端）**：实际执行必须使用 `root` / `sudo`（遵循项目属主身份核验 `I-006`）；`--dry-run` 只读预览不要求 `root`；
  - **Ubuntu 24.04 通用 Docker 容器（`supervisor` 后端）**：由宿主机 `./host-tools/deploy.sh unload` 驱动；容器后端严禁使用 `--stop-only` 或 `--teardown-infra`（容器停启统一由宿主机 `host-tools/deploy.sh` 管理）。

## 3. 脚本自身架构与核心数据结构

1. **多后端服务控制层（`ServiceRuntimeBackend`）**：
   - 通过 `runtime_backend_from_environment(os.environ)` 识别 `systemd`（默认 Native）或 `supervisor`（Docker 容器）；
   - 常驻 Worker 管理表 `MONITOR_WORKERS`：绑定 `(monitor/status/switch-collection.pid, "switch-collection-worker.py")` 与 `(monitor/status/manual-ztp.pid, "manual-ztp-worker.py")`，Native 模式下读取 PID 后必须核验 `/proc/<pid>/cmdline` 确含目标脚本名才发送 `SIGTERM` 并等待最多 5 秒退出，绝不盲杀复用 PID 的无关进程。
2. **DHCP 托管状态与文件内容核验器**：
   - `project_dhcp_disabled(project)`：以已提交权威 `<project>/99-output-ztp/current-release.json` 的 `dhcp_status` 字段为第一优先级（`"disabled"` 直接判定禁用；`"enabled"` 且含 `components.dhcp` 直接判定启用），缺失时回退解析 `<project>/01-global.yaml` 的 `common.mgmt.dhcp-server.status`；
   - `dhcp_file_is_load_managed()`：逐文件（`dhcpd.conf`、`dhcpd_eth.hosts`、`dhcpd_ib.hosts`、`dhcpd_nvl.hosts`）调用 `filecmp.cmp(..., shallow=False)` 比对 `/etc/dhcp/<name>` 与 `ztp/config/isc-dhcp-server/<name>` 字节内容（或检查指向仓库内的符号链接），识别非 `load` 写入的手工配置。
3. **锁契约**：
   - 全程持有 `deployment_lock(HTTP_ROOT, dry_run=args.dry_run)`，并通过 `inherited_lock_subprocess_kwargs(lock_descriptor)` 将锁描述符传递给子进程 `02-unsetup.py`，避免子进程二次死锁。

## 4. 核心逻辑与端到端执行流程

1. **CLI 解析与互斥门禁**：校验位置参数 `project` 与 `--expect-project` 互斥，以及 `--stop-only` 与 `--force-dhcp`、`--clear-ztp-status`、`--teardown-infra` 互斥；对已退役的 `--finish-transaction` 直接报错退出（退出码 `2`）。
2. **锁前预解析、权限与操作员身份核验**：
   - 初次解析目标项目并核对与 `DAY0-Prepare/activate-project` 是否一致；非 `--dry-run` 时强制检查 `euid == 0`；
   - `systemd` 后端下解析项目或代码树属主并输出身份说明，非项目属主经 `sudo` 调用立即报错拒绝；
   - 弹出交互确认提示（需显式输入完整 `yes`，传 `-y/--yes` 或 `--dry-run` 时跳过），校验容器后端禁用选项。
3. **加锁后二次核验与 DHCP 一致性前置闸门（`FB3-03`）**：
   - 获取全局 `deployment_lock`；
   - **在锁内重新解析并复核当前激活项目与 `project_dhcp_disabled(project)`**（消除交互等待期间项目被并发切换的竞态）；
   - 若非 `--stop-only` 且项目未禁用 DHCP（`dhcp_disabled == False`），预先扫描 `/etc/dhcp/{dhcpd.conf,dhcpd_*.hosts}`：一旦发现与当前 `load` 输出字节不一致且未传 `--force-dhcp`，**在停止任何服务之前直接报错中止**，保护现场未知 DHCP 配置与运行服务。
4. **有序停止受管进程与系统服务**：
   - 停止 `12-ztp-monitor.py`（Supervisor 停 `ztp-monitor`，Native 通过 canonical PID authority 停止全部受管实例）；
   - 停止常驻 Worker（`switch-collection-worker.py` 与 `manual-ztp-worker.py`）；
   - **按 `dhcp_disabled` 状态受控停止系统服务（`FB13`）**：
     - 当 `dhcp_disabled == False` 时，依次检查并停止活跃的 `isc-dhcp-server` 与 `apache2`；
     - 当已发布 `dhcp_status == "disabled"`（`dhcp_disabled == True`）时，**绝不触碰或停止宿主机 `isc-dhcp-server`**，仅检查并停止受管的 `apache2`！
   - 若指定了 `--stop-only`，至此打印完成信息并以 `0` 退出。
5. **清理受管运行态文件与解绑项目指针**：
   - 调用 `remove_ztp_prefix_publication()` 双重核验 inode 与字节未变后成对清理自定义 ZTP URL prefix 软链与 marker；
   - 若 `dhcp_disabled == True`，打印提示跳过 `/etc/dhcp` 清理；否则删除通过字节核验（或带 `--force-dhcp`）的 `/etc/dhcp` 四项运行文件；
   - 调用 `02-unsetup.py -y` 移除 `DAY0-Prepare/activate-project` 与动态派生链接；
   - 若显式传入 `--clear-ztp-status`，清空 `<project>/99-output-ztp/` 下所有历史状态条目；
   - 若显式传入 `--teardown-infra`，调用 `infra/infra-teardown.sh` 回滚基础设施，并在回滚后再次确保受管服务处于停止状态。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `project`（可选位置参数）：期望卸载的 DAY0 项目名或路径；传入时必须与当前 `activate-project` 完全一致，否则拒绝停服。与 `--expect-project` 互斥。
- `--expect-project <NAME_OR_PATH>`：显式断言当前激活项目名称，不匹配或无激活项目时零副作用报错退出。
- `-y, --yes`：跳过交互输入 `yes` 确认提示。
- `--dry-run`：只读预览全部停服与文件清理步骤（含向 `02-unsetup.py` 透传 `--dry-run` 枚举精确待删软链），不要求 `root`，零系统改动。
- `--stop-only`：仅停止受管监控、Worker 与系统服务，完整保留 `/etc/dhcp` 文件、自定义 URL prefix、项目激活指针与数据（仅支持 Native `systemd`，不可与 `--force-dhcp`、`--clear-ztp-status`、`--teardown-infra` 组合）。
- `--force-dhcp`：即使 `/etc/dhcp` 下文件与当前 `load` 生成字节不一致也强制删除。
- `--clear-ztp-status`：额外永久清空当前项目 `<project>/99-output-ztp` 监控状态历史（默认保留）。
- `--teardown-infra`：额外调用 `infra/infra-teardown.sh` 回滚基础设施配置与受管安装包（仅支持 Native `systemd`）。

### 5.2 输入源与影响面契约
- **读取状态**：`DAY0-Prepare/activate-project`、`<project>/99-output-ztp/current-release.json`、`<project>/01-global.yaml`、`ztp/status/ztp-monitor.pid`、`monitor/status/{switch-collection,manual-ztp}.pid`、`ztp/config/isc-dhcp-server/dhcpd*`。
- **清理/停止对象**：受管监控与 Worker 进程、`apache2`、仅在 `dhcp_status` 未禁用时的 `isc-dhcp-server` 与 `/etc/dhcp/dhcpd*`、自定义 ZTP URL prefix 软链与 marker、`activate-project` 与 setup 动态链接。
- **标准退出码**：`0`（卸载/停服成功或交互取消）、`1`（权限不足、激活项目不匹配、`/etc/dhcp` 内容冲突未加 `--force-dhcp`、PID 身份异常或子命令失败）、`2`（CLI 参数组合或退役标志错误）。

## 6. 安全边界、幂等性与排障要点

- **宿主机外部 DHCP 零误伤保护（`FB13` + 字节比对双保险）**：
  1. 若项目自身发布为 `dhcp_status=disabled`（纯 HTTP / IB 静态开局或监控场景），`13-unload.py` 完全不碰宿主机 `isc-dhcp-server` 进程与 `/etc/dhcp` 目录；
  2. 即便项目启用了 DHCP，只要 `/etc/dhcp/dhcpd.conf` 等文件被外部改写导致与仓库生成件字节不同，默认也在停服前直接阻断，防止误删他人维护的 DHCP 配置。
- **PID 防误杀保护**：终止常驻 Worker 前强制核对 `/proc/<pid>/cmdline` 包含脚本文件名；若陈旧 PID 文件指向已复用的系统其他进程，立即抛出 `UnloadError` 拒绝发送信号。
- **重跑幂等性**：对已卸载完成的管理服务器再次执行不带 `--expect-project` 的 `13-unload.py -y`，各步骤均检测到“未运行 / 不存在”并安全以 `0` 完成。
- **常见报错排查**：
  - **报 `DHCP 运行文件与当前 load 输出不一致`**：用 `diff -u /etc/dhcp/dhcpd.conf ztp/config/isc-dhcp-server/dhcpd.conf` 核查差异来源；确认无需保留 `/etc/dhcp` 改动后加 `--force-dhcp` 重跑。
  - **报容器环境不支持 `--stop-only` / `--teardown-infra`**：Docker 容器部署请回到宿主机使用 `./host-tools/deploy.sh unload` 或 `./host-tools/deploy.sh down`。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
