# `infiniband/bringup/xdr-initial-setup/initial-setup.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infiniband/bringup/xdr-initial-setup/initial-setup.py` 是面向 XDR InfiniBand（`QM9700` / `Q3400`）与 GB200 NVLink（`N5500_LD`）NVOS 交换机的**零第三方依赖管理网首次纳管、双路径登录（OOB 跳板 IPv6 EUI-64 + 管理网 IPv4 直连）与受控整份配置替换核心引擎**。它同时也是软链入口 [`nvlink/bringup/initial-setup/initial-setup.py`](../../../nvlink/bringup/initial-setup/initial-setup.md) 的唯一真实源码。

- **上游调用方**：
  - **[`infiniband/bringup/bringup.py`](../bringup.md)**：在一站式开局流程的 `initial_setup` 阶段调用本脚本；
  - **实施工程师 CLI**：独立执行 `--plan`（离线计划）、默认在线只读检查（不带 `--apply`）或 `--apply`（支持 `--config-mode patch` 与 `--config-mode replace`），亦可经 `--target-cache` 拷至以太网 OOB Leaf 本地运行。
- **下游消费与系统协同**：
  - **`replace` 模式消费 ZTP 发布权威**：通过桥接软链 `infiniband/bringup/xdr-initial-setup/latest_yaml -> ztp/config/nvos/latest_yaml` 读取 [`nvos/d-hostname2mac.py`](../../../ztp/config/nvos/d-hostname2mac.md) 发布的 `<hostname>.yaml` 与 `.published-complete`；
  - **Native 管理机 `/etc/hosts` 同步（`H4`）**：当以 `sudo` 在具备 `/etc/http-ztp-native/h4-host-role.json` 声明的 Linux 原生管理服务器上完成 `--apply` 时，将本次 `verified_complete` 的交换机安全写入 `/etc/hosts` 受管块；
  - **本机互斥守卫**：与 [`xdr-upgrade/upgrade.py`](../xdr-upgrade/upgrade.md) 共享持久 inode 内核非阻塞文件锁 `/tmp/http-ib-bringup.runtime.lock`（绝不在释放时 `unlink` 锁文件）。

显式路径优先。手工限定范围时，在操作目录放置经总表校验的对应 CSV。缺项从 project-files 读同名分类表。不要删除或覆写项目总表及其兼容链接。分类脚本仅把本网络管理上联在分类副本中标为 eth_jump。管理连接由 P2P 决定，支持别名，NVSwitch 还可使用项目机柜模板。初始化按跳板规则登录，--direct-access 指定直连。常规升级和采集直接连接目标设备。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **出厂无管理 IPv4 状态下的带外跳板自动寻址**：在交换机尚未获取 DHCP 或未配置固定管理 IP 时，登录 CSV 中类型以 `jump` 结尾的以太网 OOB 跳板交换机（如 `eth_jump`），自动关联 `p2p.xlsx` 物理端口号、`ip -d link show`、`bridge fdb show` 与 `ip neighbor`（若无邻居表项则用匹配的 FDB MAC 结合对应 VLAN SVI/VRF 推导 Modified EUI-64 IPv6 link-local 候选地址），精准穿透登录出厂 NVOS 交换机。
  2. **`patch` 增量补齐与管理端 `replace` 整份替换双模式**：
     - 模式选择：默认使用 `--config-mode patch`（仅 patch 缺失配置；在管理服务器上独立运行时可显式选择 `--config-mode replace` 整份替换）；`--plan` 为纯只读离线预览，逐台展示是仅 patch 还是整份替换（会清掉 yaml 以外的配置），全程不写设备配置。
     - **默认 `--config-mode patch`**：仅补齐缺失的主机名、`eth0`/`eth1` 地址网关、账户密码、NTP/DNS/时区、关闭 ZTP 与管理公钥；`--force` 与默认相同，遇到与 CSV 真实冲突在写入前拒绝该台，绝不盲目覆盖；
     - **管理服务器 `--config-mode replace`**：通过 `--project-dir` 或 `<脚本目录>/latest_yaml` 解析 `99-output-ib_nvl/latest`，核验 `.published-complete`、`release-manifest.json` 与父 `current-release.json` 发布血统完整性；单台缺少或损坏 YAML 时记 `YAML_MISSING_OR_INVALID` 且不回退到 patch；未带 `--apply` 的在线只读 replace 检查逐台输出 `WOULD_REPLACE`、`CHECK_ONLY` 或 `INCOMPLETE`（不完备时返回退出码 2，全程不写设备配置）；实际 `--apply` 时严格遵守「**核对身份 → 备份 → 关闭并核对 ZTP → 整份替换 → 应用并保存并核对完成回执 → 补回缺项 → 再核对 ZTP → 公钥 → IPv4 就绪**」闭环（若整份替换应用异常，安全尝试回滚分离并记录 `FAILED_DETACHED` 或 `FAILED_DETACH_FAILED`，不自动重放）。
  3. **多进程隔离并发与 Coordinator 单点授权**：采用 `min(16, ceil(N / 16))` 动态工作槽位，多台并发时每台设备任务在独立子进程中隔离执行 PTY/SSH 会话，仅父协调进程负责密码交互、写授权门禁、完整设备日志块输出与汇总报告落盘。
- **运行环境**：纯 Python 3 标准库实现（无需 `paramiko`、`pexpect`、`sshpass` 或 `openpyxl`），运行于 Ubuntu Native 管理服务器、通用 Docker 容器内部或 OOB 跳板交换机。

## 3. 脚本自身架构与核心数据结构

1. **主机级持久实例锁 `_runtime_instance_guard()`**：
   - 使用 `O_NOFOLLOW | O_CLOEXEC` 打开 `/tmp/http-ib-bringup.runtime.lock`，校验单硬链接普通文件且无组/其他写权限后加 `flock(LOCK_EX | LOCK_NB)`，退出时仅 `close(fd)` 而不删除文件，确保 root 与普通操作员跨 UID 锁定同一 inode 代次。
2. **输入与拓扑关联模型**：
   - 表头感知读取 `ib.csv`（或 `nvsw.csv`）并与主表 `02-devices_config.csv` 核对一致（兼容任意单值列位置的 `sn`）；`eth0_ip`、第一组 netmask 和 `eth0_gw` 是每台 IB 必填，`eth1` 可选（未填写网关时只配置地址，无效的 eth1 项只记非阻断提示），不是唯一或合法的全局主机名时拒绝，同网段 `eth0_gw` 不一致或与设备 IP 撞车在预检期硬阻断；
   - 标准库 ZIP/XML 解析 `p2p.xlsx` 提取跳板端口连线关系：只有类型以 jump 结尾才是跳板候选；没有邻居条目不预先阻断，按 EUI-64 推导候选地址，只有符合重试条件的网络失败才改试 CSV IPv4。
3. **远端配置事实提取与双语法兼容层**：
   - 解析 `nv config show` 提取已生效与待生效的 `eth0`/`eth1` CIDR、网关（同时识别 `ipv4` 与 `ip` 关键字）、主机名、AAA 与 ZTP 状态，执行写入前后双重事实比对。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数、运行锁与角色声明预检**：获取 `/tmp/http-ib-bringup.runtime.lock`，校验输入表、全局配置（存在 `01-global.yaml` 时绑定目标密码哈希）与管理公钥；`--plan` 模式直接输出离线逐台计划并零网络零写退出。
2. **阶段 2 — OOB 跳板快照与目标路径规划**：采集关联以太网跳板的链路、VLAN/VRF、FDB 与 IPv6 邻居快照（或按 `--direct-access` 走管理网 IPv4 直连），通过 `--credentials-fd` 或安全终端收集一次认证口令。
3. **阶段 3 — 默认在线只读预检（无 `--apply`）**：登录每台目标交换机核验硬件 `MAC`/`SN` 身份与当前配置状态（`replace` 只读模式逐台输出 `WOULD_REPLACE` / `CHECK_ONLY` / `INCOMPLETE`，缺件返回退出码 `2`，全程不写设备配置）。
4. **阶段 4 — 受控写入（`--apply`）与管理机 IPv4 直连复验**：确认后在隔离工作进程执行 `patch` 或 `replace` 闭环（若整份替换应用异常，安全尝试回滚分离并明确记录 `FAILED_DETACHED` / `FAILED_DETACH_FAILED`，绝不自动盲目重放），最后从管理服务器直接向目标 `eth0_ip` 发起公钥免密 SSH 探针，确认带外管理 IPv4 真正端到端就绪。

## 5. 命令行参数、输入源与输出产物契约

- **核心命令行参数**：
  - `--project-dir <DIR>`、`--devices <EXPR>`、`--device-type ib|nvl`、`--devices-file` / `--ib-csv`、`--p2p`；
  - `--plan`（纯离线计划预览）、无标志默认模式（在线只读检查）、`--apply`（执行初始化或替换）、`--yes`；
  - `--config-mode patch|replace`：选择增量补齐（默认）或管理端整份 YAML 替换；
  - `--direct-access [EXPR|all]`、`--oob-spines`、`--ignore-cable-check`、`--eth-user`、`--ib-user`、`--factory-default-admin`、`--credentials-fd <FD>`、`--refresh-host-key`、`--connect-timeout`、`--jobs`、`--task-timeout`；
  - `--report`、`--snapshot-dir`、`--target-cache`、`--generate-json`、`--execution-mode`、`--local-ethernet-hostname`、`--version`；
  - **已退役/拒绝参数（`D-01`）**：启用 `allow_abbrev=False` 严格参数匹配，历史冗余参数 `-v` / `--verbose` 已退役并显式拒绝（传入即返回退出码 `2`）；脚本内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 执行追踪黑匣子支持（`D-03`）。
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,ib.csv,p2p.xlsx}`、`publickey/*.pub` 及 `replace` 模式下的 `latest_yaml/`。
- **输出产物**：`<project>/99-output-ib_nvl/bringup/xdr-initial-setup-logs/` 下的时间戳详细报告、结构化 JSON 结果（含 `verdict`、`file`、`sha256`、`reason`、`writes_attempted`、`verified_complete`）与替换前备份快照。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 只有 CSV `type` 以 `jump` 结尾的行才被允许作为跳板候选；登录目标设备后任何硬件 `MAC`/`SN` 失配或非出厂主机名冲突均在首次写入前硬拒绝；
  - 明文密码全程驻留内存并通过 PTY 会话安全投递，绝不写入命令行参数、临时文件或报告日志。
- **幂等性与排障要点**：
  - 已完成初始化且配置与目标完全一致的交换机再次运行 `--apply` 判定为已收敛（`writes_attempted=false, verified_complete=true`），零重复刷写；
  - 关于 GB200 NVLink 交换机（`type=nvl`）软链入口的自动路由与 `ip address`/`gateway` 语法适配，请参见 [`nvlink/bringup/initial-setup/initial-setup.md`](../../../nvlink/bringup/initial-setup/initial-setup.md)。
