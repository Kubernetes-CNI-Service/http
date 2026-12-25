# `tools/hotfix.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/hotfix.py` 是针对 **Ubuntu Native（`systemd`）管理服务器**设计的**现场轻量单入口应急微修与原子回退工具（`v3.1.22 P5` + `v3.1.25 R25-31` 七项加固）**。当隔离现场管理服务器需要紧急替换一至数个经过验证的脚本、CGI 端点或前端模板补丁，但又不希望手工 `cp` 破坏文件属主权限、遗漏系统镜像路径、触发硬编码哈希锚点熔断或粗暴重启正在执行任务的常驻守护进程时，统一通过本脚本完成整批静态语法与 Pin-Integrity Guard 预检、锁内二次哈希复核、私有目录 `0600` 原件备份、`HOST_MIRROR_MAP` 系统运行端点同步替换、队列感知安全重启以及 `--list` / `--rollback` 一键可审计回退。

- **上游调用方**：
  - **获授权管理员人工 CLI**：在 Native 管理服务器上执行正向热修、只读预演（`--dry-run`）、批次查询（`--list [--json]`）或一键原子回滚（`--rollback {latest|<BATCH_ID>}`）。
- **下游交互的服务、脚本与公共模块**：
  - **宿主系统端点同步（`HOST_MIRROR_MAP`）**：当 `/usr/lib/cgi-bin/{ztp-monitor-control,switch-collection-control,manual-ztp-control}`（`0755`）或 `/usr/local/lib/http-ztp/{control_auth.py,control-auth.py}`（`0644`/`0755`）已安装时，在同一部署锁与备份批次内同步原子替换（CGI 补丁 `0.1s` 立即生效，免跑 `11-load.py`）；
  - **系统服务控制**：通过 `systemctl` 检查并在队列空闲时安全重启关联的一个或多个常驻服务（`http-ztp-monitor.service`、`http-ztp-collection-worker.service`、`http-ztp-manual-worker.service`）；
  - **可选联动重跑或局部刷新**：命中 `monitor/{generate-monitor-html.py,templates/*,tools/dot_to_html.py}` 时提示直接执行 `generate-monitor-html.py --no-p2p-convert`；命中 `ztp/config/*` 等渲染器时从匹配当前 `current-release.json` 的成功回执 `effective` 字典重建完整 `DAY0-Prepare/11-load.py` 参数提示；
  - **审计联动**：产出的 `<状态根>/hotfix-backup/<batch_id>/event.json` 会被 `tools/http-doctor.py`（核查 `completed` / `rolled_back` 健康终态）与 `tools/tar-for-download.py`（纳入 `service-snapshot/host-summary.txt`）自动读取审计；
  - **依赖公共模块**：`tools/cli_args.py`、`tools/deployment_lock.py`、`tools/fs_atomic.py`、`tools/operator_identity.py`、`tools/project_contract.py`、`tools/project_loader.py`、`tools/ztp_service_runtime.py`、`tools/exec_trace.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **杜绝猜测目标路径与越界覆盖**：强制使用 `<源文件路径>:<仓库相对目标路径>` 显式映射（或在补丁暂存根传入至少两级的完整仓库相对路径），严禁仅凭单个文件名猜测目标目录，严禁将项目名当作位置参数误传，且拒绝穿过任何符号链接父目录或触碰 `99-output-*`、`.deployment.lock`、`.setup_manifest`（若误传活动项目输入文件则在写前拦截并分流引导至 `11-load.py --diff` 或 `device_lifecycle.py replace`）；
  2. **锁前静态语法编译与 Pin-Integrity Guard 硬编码锚点联动守卫（`HF-3`）**：
     - 触碰线上文件前对候选字节做零副作用内存自检：`.py`/`.cgi` 执行 UTF-8 解码与内置 `compile(..., "exec", dont_inherit=True)`；`.sh` 拦截 `\r\n` CRLF 行尾并调用 `/bin/bash -n`；`.json`/`.yaml` 执行严格结构解析；
     - 在虚拟叠加视图上精确核验双组硬编码 SHA-256 锚点：`tools/control_auth.py`（Core）与 `tools/control-auth.py`（Helper）精确核对 **4 个真实持锚文件**（`DAY0-Prepare/11-load.py`、`infra/infra-setup.py`、`infra/infra-teardown.sh`、`monitor/ztp-monitor-control.cgi`——绝不误拒未定义该常量的 `manual-ztp-control.cgi` 与 `switch-collection-control.cgi`）；`ztp/tools/_bounded_process*.py` 精确核对 `ztp/backup/yaml-collect.py` 的 `_BOUNDED_SOURCE_SHA256`。漏传配套持锚脚本时在加锁前零写盘阻断；
  3. **`HOST_MIRROR_MAP` 系统端点同锁热替换与逆序回滚（`HF-2`）**：核验活动仓库根与 `sudo`（`euid == 0`）权限后，将 `/usr/lib/cgi-bin/*-control` 与 `/usr/local/lib/http-ztp/*` 原件同步备份至 `backup_dir/host_mirrors/` 并原子替换；中途异常时仓库文件与宿主镜像同步逆序回滚并逐字节复核；
  4. **一对多常驻服务映射、多频调度忙闲识别与内存口令保护（`HF-4` / `HF-5`）**：公共基础库热修自动去重关联全部受影响常驻服务；适配 `auto-schedule.status.json`（允许两轮间空闲 `Scheduled` 状态安全重启，仅在 `Running`、`ufm_slow == "running"` 或排队非空时判 `busy`），且检测到内存自动备份口令非空时安全延迟或交互预警；
  5. **`--list` 审计查询与 `--rollback` 三重强核验原子回退（`HF-7`）**：无需手工拼接备份文件路径，一键核验批次类型、线上当前哈希与备份原件完整性后安全回退。
- **支持的运行环境与权限要求**：
  - **仅支持 Ubuntu Native（`systemd`）管理服务器**（检测到 `supervisor` 后端或 `/.dockerenv` 容器环境时直接报错拒绝；通用 Docker 容器环境应通过重建并更新不可变镜像发布）；
  - 正向替换与 `--rollback` 通常通过 `sudo` 执行（`--list` 与未触碰特权路径的 `--dry-run` 支持只读运行）。

## 3. 脚本自身架构与核心数据结构

1. **宿主系统镜像表（`HOST_MIRROR_MAP`）与五级消费者分类器（`classify_target_consumer`）**：
   - **`HOST_MIRROR_MAP`**：映射 `monitor/{ztp-monitor,switch-collection,manual-ztp}-control.cgi` → `/usr/lib/cgi-bin/*-control`（`0755`），`tools/control_auth.py` → `/usr/local/lib/http-ztp/control_auth.py`（`0644`），`tools/control-auth.py` → `/usr/local/lib/http-ztp/control-auth.py`（`0755`）；
   - **Tier 1（下次调用/请求自动生效）**：单次执行的采集/分析/备份脚本及已同步 `HOST_MIRROR_MAP` 的 `monitor/*.cgi`；
   - **Tier 1B（监控页面渲染项）**：`monitor/{generate-monitor-html.py,templates/*,tools/dot_to_html.py}`，提示直接运行 `generate-monitor-html.py --no-p2p-convert` 立即刷新页面，无需 `11-load.py`；
   - **Tier 2（一对多常驻守护服务 `TIER2_RESIDENT_DEPS`）**：除常驻 Worker 入口外，覆盖启动即驻留内存的公共模块（`tools/{project_contract,operator_identity,credentials_fd,control_auth,fs_atomic}.py` 与 `monitor/tools/{auto_schedule_contract,domain_bundle_store,health_classifier}.py`），按服务独立跟踪 `disk_sha256`、`running_code_state` 与 `restart_pending`；
   - **Tier 3 / Tier 4（配置生成器与输入分流）**：纯监控态下改 `ztp/tools/p2p_standardize.py` 提示跑 `topology_refresh.py`；其余 `ztp/config/*`、`infra/apache/*` 从真机回执 `rec["effective"]`（兼容 `invocation.argv == null` 脱敏回执，若显式钉选的 `--p2p-file` 缺失或漂移则返回 `None` 拒拼残缺命令）重建 `11-load.py` 参数。
2. **常驻 Worker 忙闲核验器（`inspect_worker_busy_state`）**：
   - 检查 `manual-ztp.request.json` / `manual-ztp.status.json`、`switch-collection.request`、`switch-collection.status.json`、`yaml-backup.status.json` 及 `auto-schedule.status.json`（含 `categories.*.status == "Running"` 与异步慢任务 `ufm_slow.status == "running"`）与内存口令槽位。
3. **私有备份与事件台账结构（100% 兼容 `http-doctor.py`）**：
   - 默认根目录：`/var/lib/http-ztp-hotfix/hotfix-backup/<YYYYMMDD_HHMMSS>/`（`0700`），含 `files/`、`host_mirrors/` 与 `event.json`（`0600`）；
   - 正向批次记 `kind: "apply", state: "completed"`（被回退后补充 `reverted_by_batch`）；回滚新建独立审计批次 `kind: "rollback", rollback_of: "<batch_id>", state: "completed"`。

## 4. 核心逻辑与端到端执行流程

1. **运行后端、CLI 模式分流与操作员身份核验**：校验 Native `systemd` 环境与参数互斥；若为 `--list [--json]`，只读扫描历史 `event.json` 输出批次摘要与 `"等待重启"` 服务列表后直接返回 `0`。
2. **全批无副作用只读预检（正向或 `--rollback` 准备）**：
   - 正向模式执行路径映射、`_validate_candidate_syntax` 静态编译及 `_verify_pin_integrity_across_batch` 锚点联动守卫，探测已安装的 `HOST_MIRROR_MAP` 系统端点；
   - `--rollback` 模式在写盘前强制执行**三重核验**：① 目标批次 `kind == "apply"`、`state == "completed"` 且未被回退；② 当前线上文件（含 `host_mirrors`）实时 SHA-256 严格等于目标批次 `new_sha256`（防乱序回滚抹除更新批次修改）；③ 备份原件实时 SHA-256 严格等于 `old_sha256`（任一损坏整批零写盘中止）；
   - 若指定 `--dry-run`，输出完整文本或 `--json` 执行计划后零加锁、零写盘返回 `0`。
3. **持全局部署锁备份、双端原子替换与异常逆序回滚**：
   - 获取 `deployment_lock(root)`，二次复核全部仓库目标与 `host_mirrors` 未发生并发漂移；
   - 将旧仓库文件与旧宿主镜像分别写入 `files/` 与 `host_mirrors/`（`0600`）并落盘 `in_progress` `event.json`；
   - 逐项通过父目录 `dir_fd` 临时文件 + `fchown`/`fchmod`/`fsync` + `os.replace()` 完成原子交换；中途异常自动逆序恢复全部仓库文件与 `host_mirrors` 并逐字节校验。
4. **多服务队列感知重启与后续指引输出**：逐个检查受影响常驻服务的忙闲与内存口令状态，空闲则二次复核后 `systemctl restart` 并验证 `is-active`，繁忙或含未授权清空的内存口令则安全标记 `[等待重启]` 写入台账。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `REPLACEMENT_FILE [REPLACEMENT_FILE ...]`：正向热修待替换文件映射列表（推荐 `<源文件路径>:<仓库相对目标路径>`；与 `--list`、`--rollback` 互斥）。
- `--list`：只读列出历史热修批次、宿主镜像状态及待重启常驻服务（与 `files`、`--rollback`、`--force-restart`、`--dry-run` 互斥）。
- `--rollback <BATCH_ID>`：按 `latest` 或精确批次号 `YYYYMMDD_HHMMSS[_N]` 执行三重核验原子回滚（与 `files`、`--list` 互斥）。
- `--dry-run`：执行完整静态语法编译、Pin 锚点守卫、路径与忙闲预检后零加锁零写盘退出（与 `--list` 互斥）。
- `--json`：配合 `--list` 或 `--dry-run` 输出结构化 JSON 摘要。
- `-p, --project <PROJECT>`：显式指定关联 DAY0 项目（省略时自动读取 `activate-project`）。
- `-y, --yes`：非交互自动确认替换/回滚与空闲无口令 Worker 重启。
- `--force-restart`：允许在常驻 Worker 存在排队/在途请求或持有内存备份口令时强制重启（交互模式须输入 `FORCE` 二次确认）。

### 5.2 输入源与输出产物
- **输入源**：本地补丁源文件（或 `hotfix-backup` 原件）、仓库目标文件与 `HOST_MIRROR_MAP` 宿主端点、`monitor/status/*`（含 `auto-schedule.status.json`）、`<project>/99-output-ztp/{current-release.json,load-records/current_success.json}`。
- **输出产物**：原位保留 `uid:gid:mode` 更新后的仓库文件与宿主系统端点，以及 `/var/lib/http-ztp-hotfix/hotfix-backup/<YYYYMMDD_HHMMSS>/{event.json,files/...,host_mirrors/...}`（目录 `0700`，备份与台账 `0600`）。
- **标准退出码**：`0`（查询、`--dry-run`、正向热修、回滚成功或交互取消）、`1`（语法/锚点守卫阻断、哈希漂移、备份校验失败、容器环境拒绝或服务重启失败）、`2`（CLI 参数互斥或格式错误）。

## 6. 安全边界、幂等性与排障要点

- **权限、符号链接防逃逸与 Pin 锚点不断链**：全程使用 `O_NOFOLLOW` 与父目录 `dir_fd` 原子操作，保留可执行位（即使 `/tmp/fix.py` 为 `0644`，替换 `0755` 目标仍保持 `0755`），并在加锁前拦截任何会导致 `control_auth` 或 `yaml-collect` SHA-256 锚点断链的单边替换。
- **防乱序与防套娃回滚**：若文件先后经历 `B1 -> B2` 两次热修，直接 `--rollback B1` 会因当前哈希不等于 `B1.new_sha256` 被安全拒绝，按提示依次执行 `--rollback latest` 即可无损退回最初状态。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
