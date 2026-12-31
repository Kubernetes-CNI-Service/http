# `ztp/backup/yaml-collect.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/backup/yaml-collect.py` 是 ZTP 与运维闭环中的**全网交换机运行态 `startup.yaml` 并行 SSH 备份与硬件身份盘点采集器**。

- **上游调用方**：
  - **操作员人工 CLI**：在重大变更、固件升级或项目结项前手工执行全网运行配置快照备份；
  - **Web 监控控制面周期/即时备份**：由常驻备份调度器或 `/monitor/monitor.html` 的 `nvis` 控制动作触发。
- **下游消费方与协作模块**：
  - **[`ztp/optimize/feedback.py`](../optimize/feedback.md)**：直接读取本脚本产出的 `<timestamp>-{prod,air}-backup/` 批次目录，将实机 `startup.yaml` 与项目 CSV、模板生成 YAML 做多来源一致性审计或反向生成标准 CSV；
  - **`tools/tar-for-download.py` & `tools/http-doctor.py`**：备份产物归档于 `<project>/99-output-backup/`（权限收紧保护），由 `storage_budget.py` 按 `(st_dev, st_ino)` 统计占盘并随全景备份包封存；
  - **内部依赖**：`ztp/tools/environment_probe.py`（自动探测当前可达 `prod` / `air` 环境）、`ztp/tools/dynamic_air_inventory.py`（AIR 动态租约与静态过渡地址回退 `static_air_lease_fallbacks`）、`tools/device_identity.py` 与 `tools/devices_csv.py`。

手动 Backup 与周期 Backup 按项目操作员身份使用 SSH 密钥。管理服务器启动 Worker 前核查两个受管进程模块的内容及属主。不要把私钥复制到 root。按当前轮次核对日志、成功数和已发布的 startup.yaml。

## 2. 核心职责、运行环境与适用场景

手动与周期 Backup 将 ETH、SPX、IB、NVLink 凭据分开。eth_spx 使用 ETH 凭据。独立计算网的 cumulus 密码需在 SPX 栏单独填写，不使用 ETH 或共享密码。SSH 密钥可用时优先使用密钥。

- **解决的核心工程问题**：
  1. **多候选地址韧性连接**：针对每台交换机（`eth` / `eth_spx` / `spx` / `spx_leaf` / `spx_spine` / `air` / `ib` / `nvl`），按 `eth0_ip → 同网段 SVI → eth1_ip → DHCP 过渡租约地址 → hostname` 顺序探测首个可达 SSH 端点，分别采集 Cumulus `/etc/nvue.d/startup.yaml` 或 NVOS `/etc/sonic/nvue.d/startup.yaml`、`eth0`/`eth1` 实测 IP/网关/MAC 以及硬件序列号 `SN`。
  2. **静态与过渡路径一致的 Fail-Closed 身份防串写（含 `FB13` `M4a` + `M5` 加固）**：
     - **静态地址路径（`FB13-M4a`）**：凡 CSV 为该设备明确填写了预期 `eth0_mac` 或硬件 `sn`，实机 SSH 读取失败、返回空值、返回无效占位词（如 `UNKNOWN` / `NA` / `Default string`）或与预期值不一致时，**一律判定身份核验失败并拒绝将 `<hostname>.yaml` 正文写入备份目录**（仅在 `backup.log` 记录明确失败原因），彻底杜绝因取证命令失败而静默落盘错误设备配置；
     - **DHCP 租约过渡与动态回退路径（`FB13-M5`）**：当配置了静态 `sn` 约束的交换机通过 `dhcp-lease-transition` 过渡地址（或动态候选地址）连接时，即使 `eth0_mac` 已匹配，**仍强制继续核验实机硬件 `sn` 与 CSV 静态 `sn` 完全一致**（双填设备须 `MAC + SN` 双重满足，绝不在匹配 MAC 后跳过 `SN` 校验；纯动态且 CSV 未配置 `sn` 的设备维持原动态 MAC 规则）。
  3. **有界批次保留与重复配置去重（`BACKUP_RETENTION_CAP = 100`）**：对历史备份批次按精确时间戳解析并校验目录 `(st_dev, st_ino, uid, gid, mode)` 权威与 `O_NOFOLLOW` 文件描述符哈希，安全维护保留上限与历史旧批次环境迁移清单。
- **运行环境**：运行于 **Ubuntu Native 管理服务器**或 **Ubuntu 24.04 通用 Docker 容器内部**。

## 3. 脚本自身架构与核心数据结构

1. **安全 SSH 与无落盘明文凭据层**：
   - 使用受保护的临时私有目录与 `SSH_ASKPASS` 内存/受控通道传递交互密码，配合独立命名的 `<sha256>.known_hosts` 主机密钥钉死机制：首次连接（First-Use）安全记录主机公钥，若已钉死目标发生 `SSH host key changed` 则立即报错阻断该台采集，防中间人或未清障换机串写。
2. **分家族备份目录布局**：
   - 批次根目录 `<project>/99-output-backup/<YYYYMMDD_HHMM>-{prod,air}-backup/`；
   - 按家族拆分子目录：`eth/<hostname>.yaml`（含 `eth` / `eth_spx` / `air`）、`spx/<hostname>.yaml`（独立 `spx`、`spx_leaf`、`spx_spine`）、`ib/<hostname>.yaml`、`nvl/<hostname>.yaml`；
   - 元数据文件：`collection.json`（记录环境、输入清单摘要、采集器版本与带时区时间戳）、`devices_config.csv`（回填实测 IP/MAC/SN 快照）与 `backup.log`。
3. **存量无环境标签批次迁移状态**：
   - 针对早期仅有 `<YYYYMMDD>_<HHMMSS>` 命名的历史批次，拒绝按字典序盲猜环境，提供显式 `--prepare-retention-migration-inventory` 与 `--approve-retention-migration-inventory` 两阶段人工确认状态机。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数解析与可达环境锁定**：解析 `--scope prod|air`（或 `--prod` / `--air`）；未显式指定时调用 `detect_environment()` 自动探测当前管理机可达环境。
2. **阶段 2 — 表头感知设备清单加载与过滤**：通过表头感知解析器读取 `02-devices_config.csv`（兼容任意非重复单值列位置的 `sn`），剔除 `server` / `server_mgmt` / `server_ufm` / `server_bcm` / `server_minerva` / `eth_jump` 非交换机行，并合并对应环境的动态/过渡租约候选地址。
3. **阶段 3 — 认证模式探测与线程池并发采集**：先验证 SSH 公钥免密可用性，对需口令的设备族按平台获取密码；随后通过 `ThreadPoolExecutor` 并行连接各交换机：
   - 逐候选地址探测可达性并校验 `hostname -s`；
   - 读取实机 `eth0`/`eth1` MAC 与平台硬件 `SN`，执行 **Fail-Closed 身份门禁**（静态与过渡路径均强制兑现 CSV 声明的全部 `MAC`/`SN` 证据，缺证据或失配直接跳过正文写入）；
   - 通过 `sudo -n cat`（或受控 `sudo -S`）读取 `startup.yaml`，以敏感权限原子写入对应家族子目录。
4. **阶段 4 — 汇总清单写出与 `100` 批保留治理**：写出 `devices_config.csv`、`collection.json` 与 `backup.log`，并在同一文件系统边界内按 `BACKUP_RETENTION_CAP` 执行旧批次安全裁剪。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `-y, --yes`：自动确认交互提示（若远端需密码仍由交互终端安全输入）；
  - `--scope prod|air`、`--prod`、`--air`：显式锁定采集环境范围；
  - `--prepare-retention-migration-inventory`、`--legacy-environment prod|air`、`--approve-retention-migration-inventory`：存量未带环境后缀旧备份目录的盘点与审批迁移开关。
- **输入源**：`ztp/backup/02-devices_config.csv`（由 `01-a-setup.py` 指向活动项目 `02-devices_config.csv`）、DHCP 活跃租约（AIR 动态/过渡回退）及管理端 SSH 密钥。
- **输出产物**：`<project>/99-output-backup/<YYYYMMDD_HHMM>-{prod,air}-backup/{eth,spx,ib,nvl,devices_config.csv,collection.json,backup.log}`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 备份的 `startup.yaml` 内含加密口令哈希与控制面配置，输出目录与 YAML 文件均以受限权限写入且严禁暴露在任何 Apache `Alias` 公开路径下；
  - 凡遇主机密钥冲突或 `MAC`/`SN` 取证失败/失配，单机立即跳过且绝不覆盖或污染其他正常设备的备份结果。
- **排障要点**：
  - 若 `backup.log` 提示「SSH 公钥可用，但 sudo 需要密码」，重新运行并在提示处输入对应平台账户密码即可完成 `sudo -S` 提权读取；
  - 若报身份不匹配或 `SN` 读取失败跳过，请核查目标 IP 是否因插错线连到了其他设备，或换机后是否尚未执行 `device_lifecycle.py replace`。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
