# `tools/device_lifecycle.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/device_lifecycle.py` 是日常硬件运维闭环中的**单机/多机 DOA/RMA 故障换机与设备身份纠错五步幂等清障引擎（`DYN-3` + `FB10-D4` + `FB13`）**。在集群开局或运行期发生交换机返修换机（更换物理 MAC、硬件序列号 SN 或双键齐换）以及同机补录第二身份标识时，管理员只需更新 `02-devices_config.csv` 对应行的 `eth0_mac` / `eth1_mac` / `sn`，即可通过本工具在持锁状态下完成映射与 DHCP 热更新、`known_hosts` 手术刀清理、旧设备 ZTP 回执归档、监控异常历史截止线打标及开局状态单点重置，**全程无需重跑全量配置生成，且零重启 Apache 服务**。

- **上游调用方**：
  - **操作员人工 CLI**：执行 `python3 tools/device_lifecycle.py replace --devices <expr> --plan` 只读预览，或 `sudo python3 tools/device_lifecycle.py replace --devices <expr> -p <project> --apply` 正式执行；
  - **`DAY0-Prepare/11-load.py --replace-device <HOSTS>`**：通过冻结接口 `run_replace_device()` 委派调用（拒绝冲突的 `--switch` / `--deployment-scope` 参数，并在传入 `--expected-input-digest` 时于部署锁内强制核验项目输入摘要一致性）。
- **下游协同模块与操作面**：
  - **全局互斥与租约审计**：`tools/deployment_lock.py`（独占部署锁）、`ztp/tools/dhcp_lease_audit.py`（换机前单 IP 活跃租约冲突门禁）；
  - **配置发布与 DHCP 清单层**：增量更新子发布目录（`99-output-eth` / `99-output-ib_nvl`）的 `<stem>.{yaml,id,mode,spx}`、`release.id`、`release-manifest.json`、`.published-complete`，同步更新 `99-output-dhcp/{dhcpd_*.hosts,dhcp-release-manifest.json}` 与父清单 `99-output-ztp/current-release.json`；
  - **SSH 指纹与跳板机清理**：备份并精确过滤本机操作员 `~/.ssh/known_hosts`、`<project>/99-output-ztp/ztp-known-hosts` 及可达 `type=eth_jump` 跳板机上的 `known_hosts`；
  - **监控与开局台账重置**：调用 `monitor/issue-tracker/switch-status.py` 重置目标交换机缓存状态并写入 `device-replacements.json` 截止线，调用 `tools/bringup_state.py` 仅重置 `<project>/99-output-bringup/device-state.json` 中该台设备的状态记录。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **四类身份变更自动识别与防误伤（Mode A / B / C / D）**：
     - **形态 A（`MAC_A -> MAC_B` 纯 MAC 换机）**、**形态 B（`SN_A -> SN_B` 纯 SN 换机）**、**形态 C（`MAC_A+SN_A -> MAC_B+SN_B` 双键换机）**：自动判定为物理硬件更换，完整执行五步清障流水线；
     - **形态 D（同机补录第二标识 `SN_A -> MAC_A+SN_A` / `MAC_A -> MAC_A+SN_A` 或零运行历史录入纠错）**：默认**仅执行第 1 步**更新 `latest_yaml`、DHCP 与 `current-release.json`，完整保留健康的 `known_hosts` 与 `device-state.json`（除非显式传入 `--reset-state`）。
  2. **全程 `(env, network, short_key)` 作用域隔离与全语义 CSV 行漂移阻断（`FB13` 核心契约）**：
     - **五步全链路 `(env, network, short_key)` 三元组寻址**：从清单匹配、Step 1 子发布/DHCP/父清单更新、Step 2 `known_hosts` 与日志定位、Step 3 旧回执归档、Step 4 `switch-status` 与 `device-replacements.json` 截止线到 Step 5 `device-state.json` 重置，统一以 `(env, network, short_key)` 精确作用域匹配，彻底杜绝跨网络（如 ETH 与 IB）或 `prod` 与 `air` 同短名设备互相串改；
     - **全语义 CSV 行漂移硬阻断**：由于换机流程不重渲染交换机 YAML，预检与锁内复核会对选中与未选中行做**完整语义行对比**——不仅阻断未选中设备新增/删除/身份改动或选中设备的 `eth0_ip`/`eth1_ip` 变更，凡检测到掩码、网关、设备类型、Bond/MLAG 或任意扩展列等非硬件身份字段相对已发布基线发生漂移，一律硬阻断并引导执行完整 `DAY0-Prepare/11-load.py`；
     - **`dhcp-release-manifest.json` 完整契约保持**：更新 `99-output-dhcp/dhcp-release-manifest.json` 时完整保留并同步 `c1-generate_dhcp.py` 生成的 `counts`（及 `host_declarations_by_family`）与 `transit_dynamic` 字段，并以已发布 `current-release.json` 的 `dhcp_status` 作为 DHCP 启用/禁用的唯一权威依据。
  3. **双端冻结日志与 `B -> C` 连续换机自愈（`FB10-D4`）**：在修改任何发布文件前先写入 `0600` 的 `replace-journal.json`，同时冻结旧身份 `(old_mac, old_sn, old_gen)` 与新目标 `(new_mac, new_sn, target_csv_sha256, target_release_id, effective_at)`；每步仅在独立磁盘后置条件核验通过后才落盘置 `True`；若 `A -> B` 处于 `jump_pending` 期间又换为 `C`，自动将旧日志标为 `superseded_by_new_target` 且绝不误清 `C` 的新映射或回执。
- **支持的运行环境与权限要求**：
  - `--plan` 只读预览支持工作站与管理服务器普通操作员免 `sudo` 运行；
  - `--apply` 正式执行在 Native 管理服务器上建议使用 `sudo` 运行（获取全局部署锁并具备受管文件写权限）。

## 3. 脚本自身架构与核心数据结构

1. **核心计划与证据模型**：
   - `_ReceiptEvidence`：扫描项目 `99-output-ztp/` 下设备 ZTP 回执与实机观测到的 `(mac, sn)` 绑定对，用于拦截与在线实机硬件证据矛盾的半边错误修改；
   - `_DeviceReplacePlan`：承载单台设备的 `_scoped_device_key`、新旧 `eth0_mac`/`eth1_mac`/`sn`、`mode`（`mode_a`~`mode_d`）、`apply_mode`、`needs_5step`、关联 SSH 端点集合及待续跑/待取代的 journal 列表。
2. **持久化状态与审计台账**：
   - **换机事务日志**：`<project>/99-output-ztp/replaced-history/<UTC时间戳>-<host>/replace-journal.json`（`0600`，Schema 1，含 `published_mapping`、`local_known_hosts_cleaned`、`jump_known_hosts_cleaned`、`jump_pending`、`receipts_archived`、`switch_status_reset`、`bringup_state_reset` 状态位及 `known_hosts` 原始备份与归档旧回执）；
   - **换机截止线台账**：`<project>/99-output-ztp/device-replacements.json`（记录 `(env, network, short_key)` 维度的 `effective_at` 时间线，供 `12-ztp-monitor.py` 与 `switch-status.py` 屏蔽旧坏件历史故障告警）。
3. **锁与并发守卫**：
   - 全程持有全局 `deployment_lock`；若检测到 `bringup.py` 正在运行（`.bringup.lock` 被占用）且本次需执行第 5 步重置 `device-state.json`，在写入前直接拒绝，防止与升级进程并发写冲突。

## 4. 核心逻辑与端到端执行流程

1. **CLI 解析、项目定位与只读预检分类（`_prepare_and_validate_plans`）**：
   - 解析主机名选择器 `--devices`（拒绝跨网络/跨环境歧义裸短名，强制使用明确主机名或 FQDN）；
   - 全表扫描 `02-devices_config.csv`：硬阻断重复主机名、同网短名冲突、重复 MAC（如 `02:00:00:00:00:11`）或重复 SN；
   - 对比 `current-release.json` 与冻结代次基线：阻断任何未选中行的增删改以及选中行除 `eth0_mac`/`eth1_mac`/`sn` 以外的全语义字段漂移；结合历史回执与开放 journal 判定每台设备属于 `mode_a`/`mode_b`/`mode_c`/`mode_d`；
   - 若为 `--plan` 模式，输出人类可读或 `--json` 计划及推荐下一步命令后零写入返回 `0`。
2. **交互确认、获取部署锁与锁内二次防漂移复核**：
   - 非 `-y` 时交互确认；获取独占 `deployment_lock`；
   - 在锁内若存在 `--expected-input-digest`（由 `11-load.py --replace-device` 传入）先强制复核项目输入摘要，随后重跑 `_prepare_and_validate_plans` 防止确认等待期间的 TOCTOU 篡改；
   - 以已发布 `current-release.json` 的 `dhcp_status` 为权威：当 DHCP 启用时执行 `_enforce_replace_dhcp_lease_gate` 单 IP 活跃租约冲突门禁。
3. **冻结双端 `replace-journal.json` 与五步幂等可重入流水线**：
   - 将目标已变更的旧未结 journal 标为 `superseded_by_new_target`，为需五步清障的设备落盘初始 `0600` `replace-journal.json`；
   - **Step 1 — 原子更新发布映射、DHCP 与父清单**：写入新 `<stem>.{yaml,id,mode,spx}`，同步推进同目录所有邻居 `<stem>.id` 与 `release.id` 的 `generation` 代次号，移除退役旧 stem 文件，更新子 `release-manifest.json`、`.published-complete`、`99-output-dhcp/{dhcpd_*.hosts,dhcp-release-manifest.json}`（完整保留 `counts` 与 `transit_dynamic`）及父 `current-release.json`，逐台执行 `_verify_step1_postconditions` 后置位 `published_mapping = True`（形态 D 不带 `--reset-state` 时到此完成）；
   - **Step 2 — 备份并精确清理本机与跳板机 `known_hosts`**：将修改前文件备份至 journal 目录（`0600`），按目标设备 IP、规范主机名、短名与别名精确剔除旧 SSH 公钥记录；若 `eth_jump` 跳板机暂时不可达，本地步骤照常完成并将该台标为 `jump_pending: true`（给出精确重试命令，不回滚已完成步骤）；
   - **Step 3 — 归档旧硬件 ZTP 回执**：将绑定旧 MAC/SN 的历史回执移入 journal 归档目录（绝不触碰匹配新目标的身份回执），核验通过后置位 `receipts_archived = True`；
   - **Step 4 — 重置 `switch-status` 历史并写入截止线**：按 `(env, network, short_key)` 与 `effective_at` 刷新监控状态缓存与 `device-replacements.json`，核验通过后置位 `switch_status_reset = True`；
   - **Step 5 — 单点重置 `device-state.json`**：仅清除或归档 `<project>/99-output-bringup/device-state.json` 中目标设备的旧开局/升级完成标记（其余设备进度原封保留），核验通过后置位 `bringup_state_reset = True`，终态更新为 `completed`（或 `jump_pending`）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- 子命令：`replace`（必填）。
- `--devices <EXPR>`（必填）：目标交换机主机名、逗号分隔列表或范围表达式（如 `eth-leaf-01,ib-leaf-0[1-2]`）。
- `-p, --project <PROJECT>`：目标 DAY0 项目名或路径（省略时默认取当前激活项目）。
- `--plan` / `--apply`（互斥）：`--plan` 为纯只读分类与步骤预览；`--apply`（或默认）进入执行流。
- `--reset-state`：在形态 D（同机补录第二标识或零历史纠错）下显式强制执行完整五步状态清理。
- `-y, --yes`：非交互自动确认执行。
- `--json`：输出 `http-device-lifecycle-replace-v1` 结构化 JSON 报告。

### 5.2 输入源与输出产物
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,02-dhcp-subnet_config.csv,04-device-aliases.csv}`、`<project>/99-output-ztp/current-release.json`、子发布目录与 `99-output-dhcp/`、`/var/lib/dhcp/dhcpd.leases`、本机及跳板机 `known_hosts`。
- **输出产物**：更新后的子发布映射、`99-output-dhcp/`、`current-release.json`、`<project>/99-output-ztp/replaced-history/<ts>-<host>/replace-journal.json`（`0600`）、`device-replacements.json`、清理后的 `known_hosts` 及单点重置后的 `99-output-bringup/device-state.json`。
- **标准退出码**：`0`（`--plan` 成功，或 `--apply` 完成——含本地五步全部成功仅跳板机待重试的 `jump_pending` 状态）、`1`（MAC/SN 冲突、非身份列 CSV 漂移、租约冲突、取消执行或步骤异常）、`2`（CLI 语法或 `--devices` 选择器格式错误）。

## 6. 安全边界、幂等性与排障要点

- **硬件身份冲突与半表篡改零容忍**：重复 MAC/SN、与在线实机回执矛盾的单边错改、或夹带 IP/掩码/网关/扩展列改动的 CSV 变更全部在写盘前硬阻断（零磁盘副作用）。
- **断点续跑与重入幂等性**：若进程在中途断电或跳板机离线返回 `jump_pending`，待恢复后直接重跑同一条 `replace --apply` 命令即可自动读取未结 `replace-journal.json`，跳过已通过后置核验的步骤并补齐剩余动作。
- **常见报错排查**：
  - **报非身份字段漂移或新增/移除设备**：说明 `02-devices_config.csv` 改动超出了纯硬件换机范畴，改用 `sudo python3 DAY0-Prepare/11-load.py --host-role=management-server -p <project>` 执行完整发布；
  - **Native 环境 DHCP 生效提醒**：`Step 1` 更新了 `99-output-dhcp/` 与发布清单，若启用了宿主 `isc-dhcp-server` 静态绑定，按终端输出的 `next_command` 同步或触发新设备上线（纯 HTTP / IB `initial-setup` 换机则直接按提示执行单机 `initial-setup.py --hosts <host>`）。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
