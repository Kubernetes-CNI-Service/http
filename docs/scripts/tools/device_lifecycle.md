# `tools/device_lifecycle.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/device_lifecycle.py` 是日常硬件运维闭环中的**单机/多机 DOA/RMA 故障换机、零漂移设备身份补录与 `< 2s` 官方 20 位封存微发布引擎（`DYN-3` + `FB10-D4` + `FB13` + `v3.1.25 R25-29`）**。在 `v3.1.25` 双轨架构下：
- **轨道 A（纯监控态 `ztp: disabled` 且 `dhcp-server: disabled`）**：常规补录/纠偏直接编辑保存 `02-devices_config.csv` 即可经双域哈希 `0s` 免 `load` 生效；仅当物理坏件原位换新机需清理旧 SSH `known_hosts` 与历史状态时，运行本工具 `--intent rma --apply` 轻量清障；
- **轨道 B（开局交付态 `ztp: enabled` 或 `dhcp-server: enabled`）**：管理员无需提前手改线上活动 CSV 制造漂移窗口，直接通过 `--new-mac` / `--new-sn` / `--new-eth1-mac` 或 `--from-csv <draft.csv>` 发起 `< 2s` 微发布——100% 复用已验证的 `<hostname>.yaml`，推进标准 **20 位 `generations/<release_id>` 封存代次**，完成系统 DHCP `dhcpd -t` 预检安装与 `isc-dhcp-server` 重载，并按 `--intent {auto,enroll,rma}` 精细执行保留或五步清障，**全程零重启 Apache 服务**。

- **上游调用方**：
  - **操作员人工 CLI**：执行 `python3 tools/device_lifecycle.py replace --devices <expr> [--new-mac <mac>] [--intent enroll|rma] --plan` 只读预览，或 `sudo python3 tools/device_lifecycle.py replace ... --apply` 正式执行；
  - **`DAY0-Prepare/11-load.py --replace-device <HOSTS>`**：通过冻结接口委派调用，完整透传 `--new-mac`、`--new-sn`、`--new-eth1-mac`、`--from-csv`、`--intent`、`--plan`、`--reset-state`、`--json`（拒绝冲突的 `--switch` / `--deployment-scope` 参数，并在传入 `--expected-input-digest` 时于部署锁内强制核验输入摘要）。
- **下游协同模块与操作面**：
  - **全局互斥、封存发布器与租约审计**：`tools/deployment_lock.py`（独占部署锁）、`tools/release_publisher.py`（共用官方 20 位封存代次构建、5 大真实下游读取器隔离预检与系统 DHCP 原子安装重载）、`ztp/tools/dhcp_lease_audit.py`（单 IP 活跃租约冲突门禁）；
  - **配置发布、系统 DHCP 与活动 CSV 切换层**：复用既有 `<hostname>.yaml` 同源生成受影响平台的身份映射目录（统一 `eth0`/`eth1` `expected_mac` 语义），写出标准 `generations/<20位id>/{current-release.json,inputs/*[,dhcp/*]}`（外层 `generation-report.json` 严格置于 `99-output-ztp/generation-report.json`），在 `dhcp-server: enabled` 时同步 `/etc/dhcp/{dhcpd.conf,dhcpd_*.hosts}` 并重载 `isc-dhcp-server`，最后与活动 `02-devices_config.csv` 同步原子提交；
  - **SSH 指纹与跳板机清理**：备份并精确过滤本机操作员 `~/.ssh/known_hosts`、`<project>/99-output-ztp/ztp-known-hosts` 及可达 `type=eth_jump` 跳板机上的 `known_hosts`；
  - **监控与开局台账重置**：调用 `monitor/issue-tracker/switch-status.py` 重置目标交换机缓存并写入 `device-replacements.json` `effective_at` 截止线，调用 `tools/bringup_state.py` 单点更新 `<project>/99-output-bringup/device-state.json`。

Linux 原生管理机以 root 启用系统 DHCP 时，切换前须确认 `/etc/dhcp/dhcpd.conf` 可读、`dhcpd` 与 `systemctl` 可用且 `isc-dhcp-server` 正在运行。预检或重载失败时保留原 `current`，排除故障后重新执行并核对服务状态。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **零编辑漂移窗口输入与单字段可选保留原值（`R25-29`）**：
     - `--new-mac`、`--new-sn`、`--new-eth1-mac` 三项各自独立可选（单台操作至少提供一项或使用 `--from-csv`；未传入的省略字段自动保留封存基准中的原值，原生支持首次仅传 `--new-mac 02:00:00:00:02:01` 补录！）；
     - 支持 `--from-csv /tmp/devices-candidate.csv` 同批多台校验提交，兼容直接改活动 CSV 的传统方式。
  2. **`--intent {auto,enroll,rma}` 四态精细区分（杜绝一刀切清状态）**：
     - **场景 ① 空值首次补录（`blank -> value`，`auto|enroll`）**：原字段为空现补填新值——即使设备已有 IP 采集或 Bringup 历史，只要未改已有非空 `SN` 且无硬件冲突证据，仅更新身份映射与 20 位封存代次，**完整保留既有 `known_hosts` 与开局/采集记录**；
     - **场景 ② 同 `SN` 补录第二标识或未上线抄错纠偏（`auto|enroll`）**：`SN` 不变补第二 MAC 或设备零上线历史时纠偏，保留健康密钥与状态（除非显式加 `--reset-state`）；
     - **场景 ③ `auto|enroll` 下与已上线异机证据冲突**：设备已存在绑定旧非空 `SN/MAC` 的可信回执或采集证据，却以 `enroll` 传入冲突硬件身份（或 `auto` 下单边改动与实测身份矛盾）→ **立即 Fail-Closed 拒绝**，提示核实后显式指定 `--intent rma`；
     - **场景 ④ 确认整机故障换新（`--intent rma`，或 `auto` 下已上线设备 `SN+MAC` 同步换新）**：完整执行双管理口映射、系统 DHCP 重载、`known_hosts` 旧密钥清理、旧 ZTP 回执归档与状态待验证标记（`identity_published_pending_verify`）。
  3. **73+ 列按位置下标全表差分严检与 `(env, network, short_key)` 作用域隔离（`FB13` + `R25-29`）**：
     - 以封存基准 `generations/<cur_id>/inputs/devices` 为唯一权威旧基准，按列下标逐行逐格比对全部列（含重复同名 `vlan_id` / `evpn_vrf` 组）：严禁表头、行数、行序变化，严禁非目标行差异，严禁目标行除 `(sn, eth0_mac, eth1_mac)` 外的任何列变化（夹带 `bgp_asn`、`eth0_ip` 等修改立即指明列名阻断）；
     - 全程按 `(env, network, short_key)` 寻址，杜绝跨网络或 `prod`/`air` 同短名串改。
  4. **双端冻结日志、5 路下游预检与连续换机自愈（`FB10-D4`）**：候选封存代次在隔离候选根上依次通过 `open_release_inventory`、`open_selected_dhcp_release`、`12-ztp-monitor`、`manual-ztp` 与 `generation_report` 五大真实下游读取器预检后，持 `0600` `replace-journal.json` 推进提交；单台全链路耗时 **`< 2s`**。
- **支持的运行环境与权限要求**：
  - `--plan` 只读预览支持工作站与管理服务器普通操作员免 `sudo` 运行；
  - `--apply` 正式执行在 Native 管理服务器上使用 `sudo` 运行（获取全局部署锁并在 `dhcp-server: enabled` 时安装/重载 `/etc/dhcp`）。

## 3. 脚本自身架构与核心数据结构

1. **核心计划与证据模型**：
   - `_ReceiptEvidence`：扫描 `99-output-ztp/` 与采集归档中实机观测到的 `(mac, sn)` 绑定证据，支撑 `--intent {auto,enroll,rma}` 四态冲突判定；
   - `_DeviceReplacePlan`：承载单台设备的 `_scoped_device_key`、新旧 `eth0_mac`/`eth1_mac`/`sn`、`intent`、`mode`（`mode_a`~`mode_d`）、`needs_5step`、关联 SSH 端点集合及待续跑/待取代的 journal 列表。
2. **持久化状态与官方 20 位封存结构**：
   - **标准 20 位封存代次**：`<project>/99-output-ztp/generations/<20位release_id>/{current-release.json,inputs/*[,dhcp/*]}`（遵循封存成员白名单，外层公钥报告仅写于 `99-output-ztp/generation-report.json`，且绝不回写篡改历史旧代）；
   - **换机事务日志**：`<project>/99-output-ztp/replaced-history/<UTC时间戳>-<host>/replace-journal.json`（`0600`，Schema 1，冻结旧身份与新目标，逐步骤独立核验落盘）；
   - **换机截止线台账**：`<project>/99-output-ztp/device-replacements.json`（按 `(env, network, short_key)` 记录 `effective_at`，屏蔽旧坏件历史告警）。
3. **锁与并发守卫**：
   - 全程持有全局 `deployment_lock`；若检测到 `.bringup.lock` 被占用且本次需重置 `device-state.json`，在写入前直接拒绝。

## 4. 核心逻辑与端到端执行流程

1. **CLI 解析、候选身份合成与 73+ 列差分预检（`_prepare_and_validate_plans`）**：
   - 解析 `--devices`（拒绝跨网歧义裸短名）及候选来源（`--new-mac`/`--new-sn`/`--new-eth1-mac` 单机合成，或 `--from-csv` 候选表读取）；若目标身份相对封存基准零变化且无未结 `replace-journal`，立即幂等短路返回 `0`；
   - 对照封存基准执行全表唯一性检查与 73+ 列位置下标逐格差分，结合历史回执与 `--intent` 产出执行计划；`--plan` 模式下输出文本或 `--json` 计划后零写入返回 `0`。
2. **交互确认、获取部署锁与锁内防漂移复核**：
   - 获取独占 `deployment_lock`，复核可选 `--expected-input-digest` 并重跑计划构建防 TOCTOU 篡改；
   - 当 `dhcp-server: enabled` 且目标设备固定绑定变化时，先核验活跃 `dhcpd.leases` 无跨机租约冲突。
3. **5 大读取器隔离预检、冻结 `replace-journal.json` 与五步幂等提交**：
   - **Step 1 — 官方 20 位封存代次、系统 DHCP 重载与活动 CSV 原子切换**：复用封存 `<hostname>.yaml` 构建新映射目录与候选 `generations/<20位id>/`，经隔离候选根通过 5 大真实下游读取器预检；若启用系统 DHCP 则执行 `dhcpd -t -cf` 语法校验、原子安装 `/etc/dhcp` 并重载确认 `isc-dhcp-server` `active`；随后持 `replace-journal` 原子切换活动 `02-devices_config.csv`、子目录 `latest`、`current` 与外层 `current-release.json` / `generation-report.json`（`enroll` 补录且未传 `--reset-state` 时到此完成）；
   - **Step 2 — 备份并精确清理本机与 `eth_jump` 跳板机 `known_hosts`**（跳板暂离线记 `jump_pending: true` 支持重入续清）；
   - **Step 3 — 归档旧硬件 ZTP 回执**；
   - **Step 4 — 重置 `switch-status` 缓存并写入 `device-replacements.json` `effective_at` 截止线**；
   - **Step 5 — 单点重置 `device-state.json` 目标设备状态**，终态收敛为完整新代（中断恢复仅允许落于完整旧代或完整新代）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- 子命令：`replace`（必填）。
- `--devices <EXPR>`（必填）：目标交换机明确主机名、逗号列表或范围表达式（如 `eth-leaf-01,ib-leaf-0[1-2]`）。
- `-p, --project <PROJECT>`：目标 DAY0 项目名或路径（省略时默认取当前激活项目）。
- `--plan` / `--apply`（互斥）：`--plan` 为纯只读预览（零磁盘写入）；`--apply`（或默认）执行变更。
- `--new-mac <MAC>`：指定单台目标的新 `eth0_mac`（如 `02:00:00:00:01:99`，省略时保留原值，与 `--from-csv` 互斥）。
- `--new-sn <SN>`：指定单台目标的新硬件 `sn`（省略时保留原值，与 `--from-csv` 互斥）。
- `--new-eth1-mac <MAC>`：指定单台目标的新第二管理口 `eth1_mac`（省略时保留原值，与 `--from-csv` 互斥）。
- `--from-csv [CSV_PATH]`：从外部草稿 CSV（省略路径时读项目 `02-devices_config.csv`）读取变更并执行 73+ 列差分核验（与 `--new-*` 互斥）。
- `--intent {auto,enroll,rma}`：声明身份变更意图（默认 `auto`；`enroll` 补录纠偏保留状态；`rma` 整机换新五步清障）。
- `--reset-state`：在补录形态下显式强制清理 `known_hosts` 并重置开局/监控状态。
- `-y, --yes`：非交互自动确认执行。
- `--json`：输出 `http-device-lifecycle-replace-v1` 结构化 JSON 报告。

### 5.2 输入源与输出产物
- **输入源**：封存基准 `generations/<cur_id>/inputs/devices`、候选 CLI 参数或 `--from-csv`、`<project>/{01-global.yaml,02-dhcp-subnet_config.csv,04-device-aliases.csv}`、`/var/lib/dhcp/dhcpd.leases`、本机及跳板机 `known_hosts`。
- **输出产物**：同步更新的活动 `02-devices_config.csv`、新 20 位 `generations/<release_id>/`、子发布映射、`99-output-dhcp/` 与 `/etc/dhcp/`（DHCP 启用时）、外层 `current-release.json` 与 `generation-report.json`、`replace-journal.json`（`0600`）、`device-replacements.json`、清理后的 `known_hosts` 及按需更新的 `device-state.json`。
- **标准退出码**：`0`（`--plan` 成功、零变化幂等返回或 `--apply` 完成含 `jump_pending`）、`1`（重复 MAC/SN、`auto/enroll` 异机证据冲突、73+ 列非身份漂移、DHCP 租约/语法阻断或步骤异常）、`2`（CLI 参数互斥或格式错误）。

## 6. 安全边界、幂等性与排障要点

- **硬件身份冲突与半表篡改零容忍**：重复 MAC/SN、`enroll` 下与已上线硬件证据矛盾的修改、或夹带 `bgp_asn`/`eth0_ip`/`vlan_id` 等非身份列改动的 CSV 全部在写盘前硬阻断（零磁盘副作用）。
- **断点续跑与重入幂等性**：中途断电或跳板机离线返回 `jump_pending` 后，重跑同一命令自动按 `replace-journal.json` 幂等收敛；且微发布不覆盖最近一次完整 `11-load.py` 的 `load-records/current_success.json` 重放参数回执。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
