# `infiniband/bringup/bringup.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infiniband/bringup/bringup.py` 是面向 InfiniBand 交换机（`type=ib`）与 UFM Enterprise HA 主备服务器（`type=server_ufm`）的**状态感知一站式开局、多组件固件升级与首轮采集总编排器**。

- **上游调用方**：
  - **实施与运维工程师 CLI**：在管理服务器上通过 `--plan`（纯只读预览）、`--apply`（并行编排执行）与 `--status`（无锁查看进度）统一推进整网或分批 IB + UFM 交付。
- **下游编排的真实子脚本与核心模块**：
  - **IB 交换机通道（IBSW Channel）**：依次编排 [`xdr-initial-setup/initial-setup.py`](xdr-initial-setup/initial-setup.md)（`initial_setup` 阶段）→ [`xdr-upgrade/upgrade.py`](xdr-upgrade/upgrade.md)（`os -> bios -> cpld` 升级阶段）→ `infiniband/monitor/cron.sh`（底层转发 [`monitor/collector-cron.py`](../../monitor/collector-cron.md)，执行首轮 `collect` 验收）；
  - **UFM 双机通道（UFM Channel）**：编排 [`ufm-setup-upgrade/ufm-setup-upgrade.py`](ufm-setup-upgrade/ufm-setup-upgrade.md)（`config -> upgrade -> ha` 阶段）→ 首轮 UFM 状态与观测采集；
  - **状态与凭据核心库**：`tools/bringup_state.py`（维护 `schema_version: 2` 的 `device-state.json` 单写者状态机）、`tools/bringup_family_ibsw.py`、`tools/credentials_fd.py`（一次性匿名管道传密）与 `tools/inventory_subset.py`（核验 `ib.csv` 与主表 `02-devices_config.csv` 一致性）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **单次凭据收集与双通道并行推进**：启动时在 P2 阶段一次性收集（或从 `--credentials-fd` 匿名管道读取并立即关闭描述符）所需 SSH/初始密码，随后通过安全内存管道向下游子脚本分发，避免批量开局反复提示输入口令。
  2. **`device-state.json`（`schema_version: 2`）身份与目标版本双绑定智能重入（`DYN-4`）**：
     - **硬件更换精准单机重入（DOA/RMA）**：每台设备绑定 `bound_identity: {"identity_mode": "mac|sn|mac+sn", "eth0_mac": ..., "sn": ..., "ufm_role": ...}`；当 CSV 中某台设备的有效 `eth0_mac` 或 `sn` 发生变化时，仅将该单台所有阶段重置回 `ready`（若更换的是 UFM 双机之一，同步将对端节点的 `ha` 与 `collect` 阶段回退等待新备件就绪），其余已完成交换机 100% 保持 `finished` 不重跑；
     - **目标固件调高精准阶段重入（金丝雀扩面）**：当 `01-global.yaml` 调高某组件（如 `os` 或 `cpld`）目标版本使其高于已记录的 `completed_target_version` 时，仅将该升级阶段置回 `ready`，下游阶段置 `recheck_required: true`，**完整保留前置 `initial_setup` 为 `finished`（绝不重刷基础管理网配置）**。
  3. **当前轮确定性收敛退出与可选 `--watch` 守护**：默认执行完当前轮（瞬态网络错误最多短重试 1 次）即打印 `Completed / Incomplete / Manual-Required` 汇总并退出；人工锁占用的设备自动标记 `deferred` 礼让，避免与手工单机操作死锁竞争。
- **运行环境**：具备以太网 OOB 跳板或管理网直连可达性的 **Ubuntu Native 管理服务器**（若包含固件升级阶段，需就绪 `~/.venvs/http/ibsw-upgrade`）。

## 3. 脚本自身架构与核心数据结构

1. **五阶段编排流水线（P1 → P2 → P3 → P4 → E/C/R）**：
   - **P1（本地与锁预检）**：校验项目路径、操作员身份、`ib.csv` 相对 `02-devices_config.csv` 子集一致性，并尝试非阻塞获取 `<project>/99-output-bringup/.bringup.lock`（锁忙立即返回退出码 `75`）；
   - **P2（统一凭据获取）**：TTY 隐藏读取或 `--credentials-fd` 单次 JSON 读取；
   - **P3（并行只读预检与状态对账）**：并发运行 `initial-setup` 在线只读检查、`upgrade.py --plan` 与 `ufm-setup-upgrade` 预检，在内存中完成旧版 `v1 -> v2` 状态兼容升级与重入推导；
   - **P4（执行计划落盘与确认）**：输出 `plan.json` 与终端计划表，在 `--apply` 且未传 `-y` 时等待显式输入 `yes`；
   - **E/C/R（并行执行、采集交接与单写者落盘）**：通过线程安全单写者原子更新 `device-state.json`。
2. **退出码契约**：
   - `0`（`EXIT_OK`）：所选范围内全部阶段成功收敛（或 `--plan` / `--status` 正常完成）；
   - `1`（`EXIT_INCOMPLETE_OR_MANUAL`）：存在未就绪、延迟避让或需人工介入的设备；
   - `2`（`EXIT_USAGE_OR_PRECHECK`）：命令行参数非法或 P1 本地输入预检阻断；
   - `75`（`EXIT_LOCK_BUSY`）：另一 `bringup.py` 实例正持有 `.bringup.lock`；
   - `130`（`EXIT_INTERRUPTED`）：收到 `SIGINT` 安全中断保存当前状态后退出。

## 4. 核心逻辑与端到端执行流程

1. **只读进度巡检（`--status`）**：零加锁、零问密、零网络探测，直接读取 `<project>/99-output-bringup/device-state.json` 与 `.bringup.lock` 存活状态，输出每台设备的 `bound_identity`、各阶段状态与 `completed_target_version`。
2. **只读重入与升级规划（`--plan`）**：执行 P1～P3 在线只读探测，计算每台设备哪些阶段复用 `finished`、哪些阶段因换机或升版置为 `ready`/`recheck_required`，写出预览 `plan.json`；**全程绝对禁止改写磁盘上的 `device-state.json`**（纯 `SN` 设备仅比对有效 `sn`，绝不因 `eth0_mac` 为空误触发重检）。
3. **正式并行编排（`--apply`）**：经确认后，IB 通道按 `initial_setup -> os -> bios -> cpld -> collect` 推进，UFM 通道按 `config -> upgrade -> ha -> collect` 推进；每完成一个阶段立即持单写者锁原子刷盘 `device-state.json`，中断后重跑同一命令自动从断点阶段继续。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `--project-dir <PATH>`：指定 DAY0 项目目录（默认读取 `DAY0-Prepare/activate-project`）；
  - `--devices <EXPR>`：主机名范围表达式（如 `ib-leaf-0[1-8]`），按清单顺序过滤目标；
  - `--plan` | `--apply` | `--status`：互斥主运行模式；
  - `-y, --yes`：在 P4 阶段自动确认计划（不跳过任何身份、锁或健康预检）；
  - `--watch`：配合 `--apply` 对暂未上电（`not-ready`）或退避设备执行有界周期轮询（最多 64 轮）；
  - `--only ib|ufm`、`--skip-upgrade`、`--skip-ha`、`--config-mode patch|replace`、`--direct-access <EXPR|all>`、`--ignore-cable-check`、`--connect-timeout <1..60>`、`--credentials-fd <FD>`、`--json`。
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,ib.csv,p2p.xlsx}`、`image/`、`firmware/`。
- **输出产物**：`<project>/99-output-bringup/device-state.json`（`schema_version: 2`）、`plan.json` 及各子阶段详细日志目录。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 修改 `01-global.yaml` 中的 `switches[].ib.upgrade` 或 `ufm.upgrade` 属于 `independent_ops_sha256` 独立运维豁免域，无需重跑 `11-load.py` 即可直接执行 `bringup.py --plan` / `--apply`；
  - 当底层单机锁（如 `/tmp/http-ib-bringup.runtime.lock` 或单台 UFM 锁）正被独立手工命令占用时，`bringup.py` 自动避让标 `deferred` 而不强拆锁文件。
- **排障要点**：
  - 现场更换坏件修改 CSV `MAC`/`SN` 后，若项目已发布 ZTP/DHCP，建议先执行 `sudo python3 -B tools/device_lifecycle.py replace --devices <fqdn> -p <project> --apply` 完成五步清障，再运行 `bringup.py --devices <fqdn> --apply` 单台续跑开局。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
