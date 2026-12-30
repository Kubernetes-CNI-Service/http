# `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` 是 InfiniBand 控制平面 **UFM Enterprise 主备高可用服务器（`type=server_ufm`）的网络/IPMI 初始化、软件版本升级与双机 HA 集群组建专用执行器**。

- **上游调用方**：
  - **[`infiniband/bringup/bringup.py`](../bringup.md)**：在一站式编排的 UFM 通道（`config -> upgrade -> ha`）中调用本脚本执行预检与变更；
  - **实施与运维工程师 CLI**：在管理服务器上独立运行 `--inputs-only`（离线输入核查）、默认只读预检（不带 `--apply`）或 `--apply`（正式初始化/升级）。
- **下游消费与协作模块**：
  - **共享宿主与路径规则库**：复用 `infra/ubuntu24_host.py`（Ubuntu 24.04 主机基础网络、NTP、DNS、时区收敛逻辑）、`tools/inventory_subset.py`（运行前首先比对 `ib.csv` 与主表 `02-devices_config.csv` 一致性）、`tools/login_path.py`（与 `initial-setup.py` 同源的带外跳板与直连路径规则）以及 `tools/credentials_fd.py`；
  - **监控与全量观测衔接**：UFM HA 与 VIP（如 `192.0.2.250`）就绪后，由 [`monitor/collector-cron.py`](../../../monitor/collector-cron.md) 与 [`monitor/issue-tracker/switch-status.py`](../../../monitor/issue-tracker/switch-status.md) 持续采集双机状态、`ibdiagnet` 及 6 类 UFM REST / Telemetry 快照。

已有 HA 双机使用 ha-upgrade。先只读核对实时主备、VIP、版本和同步状态，再在维护窗口使用 ha-upgrade --apply。先升级备用节点并检查版本及 HA。仅在原主节点仍需升级时执行一次切换。确认接管且 DRBD 同步后升级新的备用节点，结束时不自动切回。状态不明、失去 quorum 或版本未达标时停止。新建集群仍使用先升级后配置 HA 的原流程。 复用或新下载 tar 文件都在解包前检查服务器提供的 .sha256。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **完整兼容表头感知任意列 `sn` 与 8 列 `server_ufm` 短行（`CSV-EXT-ANY`）**：`server_ufm` 设备在 CSV 中无需填写交换机专属的 `eth1`、VLAN、BGP 列，脚本完全按表头名寻址，无缝支持 7 列基础短行、第 2 列插入 `sn` 的 8 列短行（`hostname,sn,type,template,eth0_ip,netmask,eth0_gw,eth0_mac`）或任意单值扩展列布局。
  2. **带外跳板穿透、PAM 过期改密与主机基础环境收敛**：支持经 `eth_jump` 跳板或 `--direct-access` 管理网直连登录出厂 UFM Appliance/服务器，自动识别并安全处理首次登录 PAM 口令过期强制改密（拦截弱口令 `BAD PASSWORD` 即时报错），配置管理网静态 IP/网关、主机名、DNS/NTP/时区、管理公钥及可选 IPMI/BMC 带外网络。
  3. **在途升级防重入检测与双节点 DRBD/HA 组建校验**：内置 `UpgradeInProgress` 检测（若发现远端已有正在运行或未收尾的 UFM 升级进程，绝不并发启动第二个升级实例），在双机齐备时自动完成 Primary / Secondary 角色配对、VIP 绑定、DRBD 同步有界等待与主备状态核验。
- **运行环境**：运行于 **Ubuntu Native 管理服务器**（纯 Python 3 标准库即可驱动，无需第三方 SSH 库）。

## 3. 脚本自身架构与核心数据结构

1. **统一规划模型 `Plan` & `UfmNode`**：
   - 汇聚 `01-global.yaml` 的 `servers[].ufm` 策略（`version`、`vip`、`interfaces.{alias,primary,secondary}`、升级包参数）、`ib.csv` 中的全部 `server_ufm` 节点（自动按 `-ufm-01` 等命名或显式配置映射 `primary` / `secondary` 角色）、`p2p.xlsx` 管理口与 BMC/iDRAC 连线关系以及全局 `publickey/*.pub`；
   - 严格区分单节点自身输入缺项（记入 `Plan.incomplete`，如初始化部署时缺必填 `eth0_mac`）与全局策略阻断错误（记入 `Plan.errors`）。
2. **精细化异常与单节点文件锁体系**：
   - 定义 `IdentityMismatch`（登录后核对实机 MAC/身份与 CSV 不符立即中断且绝不发送后续口令）、`HostKeyConflict`、`SwitchUnreachable`（仅跳板网络不可达才尝试该跳板下一候选地址，认证拒绝或身份失配绝不盲跳）、`HaWaitTimeout` 与 `UfmLocked`（单台 UFM 锁忙时在任何写动作前直接退出）。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — `ib.csv` 主从清单对账与离线输入校验（`--inputs-only` 终点）**：首先比对 `ib.csv` 与 `02-devices_config.csv` 无漂移，解析 `01-global.yaml`、`p2p.xlsx` 与公钥，校验 IP/VIP/网关无跨机冲突；若传入 `--inputs-only` 则直接输出校验结论退出。
2. **阶段 2 — 单机锁检查与在线只读探测（默认无 `--apply` 终点）**：获取所选 UFM 节点的本地操作锁，按直连或 OOB 跳板路径登录探测实机网卡 MAC、当前 OS/UFM 版本、服务状态与 HA 角色，生成详细预检计划而不修改远端任何配置。
3. **阶段 3 — 首次变更授权与节点配置/软件包升级（`--apply`）**：经操作员确认（或 `-y`）后，完成管理口持久化、主机系统项收敛、管理公钥部署及目标版本 UFM 安装包拉取与升级。
4. **阶段 4 — 双机 HA 组建与健康收敛等待**：当主备双节点均就绪且配置了 `vip` 时，执行 HA 集群配置或状态恢复，按 `--wait-initial` / `--wait-interval` / `--wait-max` 有界轮询 DRBD 同步与 `ufm-enterprise` 主备服务达标，落盘完整运行报告。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `--project-dir <DIR>` / `--input-dir <DIR>`：指定项目或输入目录；
  - `--devices <EXPR>`：筛选特定 `server_ufm` 节点；
  - `--inputs-only`（仅校验本地输入文件）、默认无标志（在线只读预检）、`--apply`（执行初始化、升级与 HA 收敛）、`-y, --yes`；
  - `--direct-access [EXPR|all]`、`--oob-spines`、`--ignore-cable-check`、`--ufm-user`、`--eth-user`、`--connect-timeout`；
  - `--credentials-fd <FD>`、`--ask-factory-password`、`--refresh-host-key`；
  - `--ipmi-user`、`--ipmi-channel`、`--wait-initial`、`--wait-interval`、`--wait-max`。
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,ib.csv,p2p.xlsx}`、`publickey/*.pub`、`image/`（UFM 安装/升级包）。
- **输出产物**：`<project>/99-output-ib_nvl/bringup/ufm-setup-upgrade-logs/` 下的结构化执行日志与节点结果摘要。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - **纯监控 vs 初始化部署的 `eth0_mac` 边界**：在纯监控/链路校验场景下不运行本脚本时，`02-devices_config.csv` 中的 `server_ufm` 允许同时留空 `eth0_mac` 与 `sn`；但一旦运行本脚本执行 UFM 初始化开局，必须为目标 `server_ufm` 提供真实 `eth0_mac` 以通过硬件身份强绑定核验；
  - 修改 `01-global.yaml` 的 `ufm.upgrade` 目标版本属于 `independent_ops_sha256` 豁免域，无需重跑 `11-load.py`。
- **幂等性与排障要点**：
  - 已完成网络初始化、处于目标 UFM 版本且 HA 状态健康的集群重跑 `--apply` 会幂等识别当前状态，不会重复拆建 HA 或重装软件包；
  - 若报 `UPGRADE_IN_PROGRESS` 或 `HaWaitTimeout`，脚本会安全保留当前集群现场而不强行二次覆盖，请登录主备节点核查 `/opt/ufm/files/log/` 与 DRBD 同步进度后再重试。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
