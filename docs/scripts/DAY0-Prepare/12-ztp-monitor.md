# `DAY0-Prepare/12-ztp-monitor.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`DAY0-Prepare/12-ztp-monitor.py` 是 ZTP 开局阶段的**实时多源证据关联引擎与生命周期交接守护进程**。它将管理服务器侧的 ISC-DHCP 指纹与租约日志、Apache HTTP 访问日志以及交换机设备侧的 SSH 实测状态与 ZTP 执行回执做跨源因果对齐，输出逐设备的 9 阶段 ZTP 时间线、未认领未知设备队列与结构化修复指引。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在管理服务器服务启动后（`--start-ztp-monitor` 或交互确认），以项目属主 `<operator>` 身份拉起常驻 `--watch <interval> --generate-html` 守护进程（Docker 容器内由 Supervisor 托管 `ztp-monitor` 服务）；
  - **Web 监控控制台 CGI**：通过改写 `ztp/status/ztp-monitor.control` 控制守护进程暂停（`paused`）与恢复（`running`）；
  - **操作员人工 CLI / 排障工具**：支持单次运行、`--devices <expr>` 局部设备独立沙盒分析，或 `--offline --no-ssh` 基于归档日志的纯离线回放诊断。
- **下游调用的脚本与公共模块**：
  - **监控页面渲染**：每轮报告落盘后（当启用 `--generate-html`），调用 `monitor/generate-monitor-html.py` 刷新 `/monitor/monitor.html`；
  - **100% 完成自动交接（Handoff）**：当某网络族（`prod-ethernet`、`prod-infiniband`、`prod-nvlink`、`air-ethernet`）内受管设备 ZTP 进度全部达到 100% 时，按配置向 `monitor/switch-collection-worker.py` 投递采集请求（`--request-collection-on-complete`）或调用 `ethernet/monitor/cron.sh` 等采集入口（`--collect-on-complete`）；
  - **核心公共模块**：`ztp/tools/ztp_event_timeline.py`、`ztp/tools/dynamic_air_inventory.py`、`ztp/tools/dhcp_runtime_inventory.py`、`ztp/tools/nvue_normalizer.py`、`ztp/tools/config_sync_authority.py`、`monitor/tools/switch_collection_gate.py`、`tools/ztp_service_runtime.py`、`tools/operator_identity.py`、`tools/devices_csv.py`、`tools/device_identity.py`、`tools/hostname_ranges.py`、`tools/project_loader.py`、`tools/exec_trace.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **DHCP 六项 Option 指纹 + HTTP + 设备回执全链路关联**：增量解析 DHCP 日志中的六项安全指纹（Option `12` Hostname、`43` ZTP Provision URL、`60` Vendor Class、`61` Client ID、`77` User Class、`93` Client System Architecture）与硬件序列号，结合 `/var/lib/dhcp/dhcpd.leases`、Apache 访问记录（`ztp-bootstrap_*.sh`、`<mac>.yaml` / `sn-<SN>.yaml`、OS `.bin` 下载）及 SSH 登录设备读取的 `/var/lib/nvidia-ztp/logs/latest-log` 与运行态身份，精准定位每台设备处于 9 个标准阶段（`dhcp` → `bootstrap` → `config_http` → `ssh` → `network` → `version` → `config_apply` → `ssh_keys` → `complete`）中的哪一步。
  2. **未认领未知设备队列与异构身份防串台**：自动识别现场已发起 DHCP 请求但尚未登记入 `02-devices_config.csv` 的新上架裸机（`UNMANAGED_DHCP_DEVICE` / `ZTP_MANAGED_IDENTITY_PENDING`），并对 MAC/SN/Hostname 不一致触发 `IDENTITY_MISMATCH` / `MANAGEMENT_MAC_MISMATCH` 告警；同时明确跳过 `server` / `server_mgmt` / `server_ufm` 主机行，绝不以交换机账号对其发起 SSH。
  3. **`current-release.json` 代次热感知（`DYN-2`）**：常驻 `--watch` 循环实时监测项目 `current-release.json` 的 `release_id` 演进；当管理员执行增量 `load` 或 `device_lifecycle.py replace` 提交新代次时，进程无需重启即可通过 `_is_valid_release_hot_reload()` 校验清单摘要并平滑合并监控状态；若检测到活动项目已切换至其他项目，则优雅以 `0` 退出交由新 `load` 接管。
- **支持的运行环境与权限要求**：
  - **Ubuntu Native 管理服务器**：常驻进程由 `11-load.py` 降权以代码树/项目属主 `<operator>` 身份运行（拥有读取系统日志与项目状态目录权限，使用操作员 `~/.ssh/id_ed25519` 登录交换机）；
  - **Ubuntu 24.04 通用 Docker 容器**：由容器 Supervisor 常驻托管；
  - **离线回放环境（macOS / Linux 工作站）**：通过 `--offline --no-ssh` 传入显式日志与快照文件做无网络、零副作用事后复盘。

## 3. 脚本自身架构与核心数据结构

1. **有界读取与容错限流模型**：
   - `TailRead`：携带 `source_bytes`、`read_bytes`、`dropped_bytes` 与 `truncated` 元数据的有界日志尾部快照结构，防止超大系统日志撑爆内存并如实向报告暴露截断信息；
   - `MonitorTransientCycleError` 与 `WatchFailureLogLimiter`：区分单轮瞬态采集异常与永久性配置错误；`--watch` 模式下连续瞬态失败低于 `WATCH_FAILURE_LIMIT = 5` 次时自动退避重试并写入脱敏的 `.ztp-monitor-watch-state.json`（消息截断在 `1024` 字节内且自动抹除 `Authorization`、URL 凭据与口令键值对）。
2. **治理身份元组（`_governed_watch_identity`）**：
   - 绑定项目名、监控范围、`release_id`、`activate-project` 指针身份、`ztp/.setup_manifest`、`01-global.yaml` 摘要、`02-devices_config.csv` 摘要与可选 AIR 拓扑摘要；若发现未经过 `11-load.py` 发布的裸 `02-devices_config.csv` 改动，立即报输入漂移拒绝混合观测。
3. **关键运行态与持久化文件**：
   - **PID 锁与记录**：通过 `ztp_service_runtime.monitor_pid_lock` 维护 `ztp/status/ztp-monitor.pid` 与 `<project>/99-output-ztp/ztp-monitor.pid`；
   - **控制与健康侧车**：`ztp/status/ztp-monitor.control`（`running` / `paused`）、`<output_root>/.ztp-monitor-watch-state.json`（Schema 1 守护健康度）、`<output_root>/.ztp-completion-handoff.json`（Schema 2 完成交接幂等签名，防重启重复触发全量采集）、`<output_root>/.collection-attribution.json`；
   - **轮次报告目录**：`<project>/99-output-ztp/<YYYYMMDD_HHMMSS>/`（含 `report.json` 与 `report.md`，自动保留最近 `SNAPSHOT_RETENTION = 3` 个快照并原子更新最新状态引用）。

## 4. 核心逻辑与端到端执行流程

1. **参数解析、信号注册与模式隔离校验（`validate_monitor_mode`）**：
   - 注册 `SIGINT`（转 `130` 退出）与 `SIGTERM`（转 `143` 退出）信号处理器，安装 `exec_trace` 钩子；
   - 解析目标项目并强制隔离三种运行模式：
     - **在线常驻/单次模式**：要求项目为当前激活项目，默认读取 `/var/log/apache2/access.log`、系统 DHCP 日志与 `/var/lib/dhcp/dhcpd.leases`，写入 `<project>/99-output-ztp`；
     - **`--devices <EXPR>` 局部诊断模式**：支持主机名列表或范围表达式（如 `eth-leaf-[01-04]`），强制与 `--watch`、`--generate-html`、完成交接互斥，且输出目录严禁落入在线 `ztp/status` 或 `<project>/99-output-ztp`（未传 `--output-dir` 时自动分配临时目录并在退出时清理）；
     - **`--offline` 离线分析模式**：强制要求 `--no-ssh`、`--apache-log`、`--air-json`、`--output-dir`（以及 `dhcp_status=enabled` 时的 `--dhcp-log`、`--dhcp-leases`），且所有证据文件必须是单硬链（`st_nlink == 1`）普通文件。
2. **操作员身份核验与历史交接签名恢复**：
   - 在 Native 在线模式下调用 `operator_identity.resolve_operator()` 核验执行身份并默认绑定 `<operator>/.ssh/id_ed25519`；加载 `.ztp-completion-handoff.json` 已完成的网络族轮次签名。
3. **单轮全链路关联分析（`monitor_once`）**：
   - 核验当前 `current-release.json` 与生成制品摘要，筛选当前 `--scope`（`all` / `prod` / `air`）内的目标交换机清单（合并动态 AIR 拓扑设备与静态租约回退）；
   - 增量读取并解析时间窗口（`--since-minutes`，默认 `1440` 分钟）内的 DHCP 日志、活动租约表与 Apache 访问记录，将请求按 MAC（如 `02:00:00:00:00:11`）与硬件 SN 归属到受管设备或未知未认领设备队列；
   - 若未启用 `--no-ssh`，通过有界并发线程池（`--jobs`，默认 `12`，单机连接超时 `--connect-timeout` 默认 `8` 秒）SSH 探测可达交换机，核对远端实测主机名、管理口 MAC、序列号、系统版本、公钥注入状态、NVUE 应用配置与 `latest-log` 时间戳；
   - 计算每台设备的 9 阶段状态、停滞告警（超过 `--stall-warning-minutes` 默认 `60` 分钟标记 `PROGRESS_STALLED`）与 `ISSUE_REMEDIATIONS` 修复建议，持久化生成 `report.json` 与 `report.md`。
4. **下游联动与守护循环**：
   - 若启用 `--json`，向标准输出打印完整 JSON 报告；
   - 更新 `.ztp-monitor-watch-state.json` 为 `healthy`；若启用 `--generate-html` 则调用 `monitor/generate-monitor-html.py`；
   - 若启用完成交接且某网络族首次达到 100% 完成，向 `switch-collection-worker` 提交采集请求或执行采集脚本，并持久化交接签名；
   - 单次模式以 `0` 退出；`--watch` 模式按受控睡眠间隔进入下一轮并轮询 `ztp-monitor.control` 与代次热重载。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `project` / `-p, --project <PROJECT>`：目标 DAY0 项目名或路径（互斥；省略时自动解析当前激活项目）。
- `--scope {all,prod,air}` / `--prod` / `--air`：监控环境范围（默认 `all`）。
- `--watch <SECONDS>`：持续轮询间隔秒数（正整数，内部下限保护 `5` 秒；与 `--devices`、`--offline` 互斥）。
- `--since-minutes <MINUTES>`：日志回溯时间窗口分钟数（默认 `1440`，即 24 小时）。
- `--stall-warning-minutes <MINUTES>`：设备进度停滞告警阈值（默认 `60` 分钟，仅记 warning 不中断运行）。
- `--devices <EXPR>`：一次性筛选指定主机名/范围分析（禁止写入正式发布目录）。
- `--output-dir <DIR>`：自定义报告输出目录（`--offline` 必传；`--devices` 传入时不得位于正式状态目录内）。
- `--no-ssh`：仅分析管理机侧 DHCP/Apache 日志，不向交换机发起 SSH（`--offline` 必传）。
- `--connect-timeout <SECONDS>` / `-j, --jobs <N>`：SSH 连接超时秒数（默认 `8`）与并发度（默认 `12`；已替代退役参数 `--ssh-timeout`）。
- `--identity <KEY_PATH>` / `--known-hosts <PATH>`：显式指定只读 SSH 私钥路径与 `known_hosts` 路径。
- `--generate-html` / `--html-script <PATH>`：每轮完成后调用 `monitor/generate-monitor-html.py` 刷新监控页。
- `--request-collection-on-complete` / `--collect-on-complete` / `--collector-timeout <SECONDS>`：各网络族 ZTP 达 100% 后的采集交接模式（二者互斥，已替代退役参数 `--exit-on-complete`；超时默认 `1200` 秒）。
- `--offline` 及配套参数 `--apache-log`、`--dhcp-log`、`--dhcp-leases`、`--air-json`：纯离线本地证据单次分析。
- `--initial-target-cache` / `--initial-device-csv` / `--initial-p2p` / `--initial-tool-inputs`：供 `initial-setup` 联动传入当轮目标缓存与只读输入路径。
- `--json`：向 `stdout` 输出结构化 JSON 报告。

### 5.2 输入源与输出产物
- **输入源**：`<project>/99-output-ztp/current-release.json`、`02-devices_config.csv`、`01-global.yaml`、`ztp/config/isc-dhcp-server/p2p-air.json`、`/var/log/apache2/access.log`、系统 `journalctl`/syslog DHCP 日志、`/var/lib/dhcp/dhcpd.leases`、远端交换机 SSH 只读命令与 `/var/lib/nvidia-ztp/logs/latest-log`。
- **输出产物**：`<output_root>/<YYYYMMDD_HHMMSS>/{report.json,report.md}`、`.ztp-monitor-watch-state.json`、`.ztp-completion-handoff.json` 及刷新的 `monitor/monitor.html`。
- **标准退出码**：`0`（正常完成或检测到活动项目切换后优雅退出）、`2`（参数校验错误、永久性周期错误或 `--watch` 连续瞬态失败达 5 次上限）、`130`（`SIGINT`）、`143`（`SIGTERM`）。

## 6. 安全边界、幂等性与排障要点

- **在线与离线严格物理隔离**：`--devices` 与 `--offline` 从路径解析层硬性禁止写入 `ztp/status` 或 `<project>/99-output-ztp`（含拒绝符号链接逃逸的 `_diag_state` 检查），彻底杜绝局部调试污染大屏全局状态。
- **零凭据泄漏保障**：写入 `.ztp-monitor-watch-state.json` 与错误日志的所有异常消息均经 `_bounded_watch_message()` 自动脱敏与 UTF-8 边界安全截断，绝不落盘明文密码、Token 或私钥路径内容。
- **重跑与热更新幂等性**：`current-release.json` 代次前进时自动热重载；100% 完成交接签名按项目与设备集合持久化在 `.ztp-completion-handoff.json`，进程重启不触发重复全网采集。
- **常见报错排查**：
  - **报 `同一监控进程的 governed identity 已变化` 或 `02-devices_config.csv` 漂移**：说明手工改了项目清单但尚未运行 `11-load.py` 提交新 Release，执行正式 `11-load.py` 后会自动拉起对齐新代次的监控进程；
  - **设备卡在 `SSH_HOST_KEY_CHANGED`**：切勿盲目清空全部 `known_hosts`，先核实是否现场换机（换机应走 `device_lifecycle.py replace` 自动清理旧指纹），确认新设备指纹无误后再按报告提示更新。
