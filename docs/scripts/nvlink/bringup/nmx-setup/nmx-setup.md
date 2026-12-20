# `nvlink/bringup/nmx-setup/nmx-setup.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`nvlink/bringup/nmx-setup/nmx-setup.py` 是 GB200 NVLink 计算域（NVSW，`type=nvl`）的**机柜级 NMX-Controller（`NMX-C`）与 NMX-Telemetry（`NMX-T`）自动发现、防双主冲突校验与唯一主控节点（Leader）幂等启用工具**。

- **上游前置条件与调用方**：
  - 在机柜内全部 NVLink 交换机完成管理网初始化（ZTP 或 [`nvlink/bringup/initial-setup/initial-setup.py`](../initial-setup/initial-setup.md)）及固件对齐（[`nvlink/bringup/upgrade/upgrade.py`](../upgrade/upgrade.md)）后，由实施或驻场工程师通过 CLI 运行 `--plan`（全机柜只读扫描）与 `--apply`（幂等收敛控制面）。
- **下游消费方**：
  - 启用收敛后，[`monitor/collector-cron.py`](../../../monitor/collector-cron.md) 在每轮 `--network nvlink` 采集中读取各台 NVSW 的集群与应用运行状态，由 [`monitor/generate-monitor-html.py`](../../../monitor/generate-monitor-html.md) 在 `Switch Status` 的 NVSW 表渲染 `NMX-C` / `NMX-T` 状态列（`Yes` / `No` / `—`）与 `ASIC LID`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **整机柜自动扩展只读预检（防局部视角导致双主脑裂）**：即使操作员在 `--devices` 中仅传入机柜内单台交换机，脚本也会从主机名自动推导所属机柜域键 `rack_domain_key` 与物理槽位序号 `physical_switch_index`（`derive_rack_and_index`），**强制将该机柜在 `02-devices_config.csv` 中的全部 `type=nvl` 成员纳入并发只读预检**；若机柜内有任何一台成员不可达或身份失配，立即 Fail-Closed 拒绝写入，绝不在盲区状态下盲目选主。
  2. **四种机柜控制面态势精确裁决**：
     - **已有唯一健康 Leader**：检测到机柜内恰好 1 台交换机启用了 `cluster` 且 `nmx-controller` 处于 `ok` + `CONTROL_PLANE_STATE_CONFIGURED`、`nmx-telemetry` 处于 `ok`，直接判定**零写幂等复用**并返回退出码 `0`；
     - **多主冲突（`>= 2` 台配置或运行了 cluster/apps）**：立即以非零退出码报错阻断，列出全部冲突节点，零写入保护现场；
     - **已有单 Leader 但应用异常或存在外部域连接冲突（`nmxc-conn` 异常）**：Fail-Closed 拒绝覆盖并输出诊断明细；
     - **整机柜全新未配置且全部通过硬件 `MAC`/`SN` 核验**：自动选定机柜内物理序号最小的交换机（如 `sw01`，或经校验属于该机柜的显式 `--leader`），配置 `cluster`、导入可选 `fm_config` 并启动 `nmx-controller` 与 `nmx-telemetry`。
  3. **应用态闭环轮询验证**：下发配置后按 `--poll-interval` 在 `--verify-timeout` 窗口内持续轮询 `nv show cluster apps running`，直至确认 `nmx-controller` 进入 `CONTROL_PLANE_STATE_CONFIGURED`（且不含 `UNCONFIGURED`）且 `nmx-telemetry` 达 `ok`。
- **运行环境**：具备目标 NVSW SSH 访问权限的 Ubuntu Native 管理服务器或通用 Docker 容器内部。

## 3. 脚本自身架构与核心数据结构

1. **七段单次 SSH 聚合只读探针 `PROBE_SECTIONS`**：
   - 对每台机柜成员采集 `hostname`、`/sys/class/net/eth0/address`、`nv show platform`、`nv config show`、`nv show cluster`、`nv show cluster apps`、`nv show cluster apps running` 及 `nv show sdn config app nmx-controller type fm_config files`；
   - 结果封装为 `SwitchProbeResult` 与 `AppStatusRow`，内建 `is_leader_configured` 与 `is_leader_healthy` 布尔判定属性。
2. **机柜域与物理槽位推导器 `derive_rack_and_index(hostname)`**：
   - 基于正则 `_SWITCH_SUFFIX_RE` 剥离末尾 `nvlsw`/`nvsw`/`nvl`/`sw` + 数字编号，提取机柜前缀与十进制物理序号，确保多机柜批量执行时各机柜独立选主、互不串扰。
3. **URI 凭据自动脱敏 `_redact_uri()`**：
   - 当使用 `--fm-config-url` 传入携带用户信息的 URL 时，所有终端输出与 JSON 报告自动剥离密码段，保障日志零凭据残留。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数解析与 `type=nvl` 清单加载**：通过 `cli_args` 严格解析参数（`--plan` / `--dry-run` 与 `--apply` 互斥），调用 `devices_csv.read_columns(..., types=("nvl",))` 读取表头感知 CSV，展开 `--devices` 并补齐所涉机柜全部成员。
2. **阶段 2 — 线程池并发全机柜只读探测与身份核验**：并发登录全部机柜成员，校验实机 `eth0` MAC 和/或 `nv show platform` 硬件序列号与 CSV 一致，解析集群与 NMX 应用表。
3. **阶段 3 — 机柜级选主裁决（`--plan` / `--dry-run` 终点）**：逐机柜执行单主/双主/未配置态势判定；只读模式下打印人类可读表格或 `--json` 摘要后零写退出。
4. **阶段 4 — 唯一首主 NVUE 配置下发与收敛轮询（`--apply`）**：对需要初始化的机柜提示确认（或 `-y`），仅在选定的唯一 Leader 上执行 `cluster` 启用、（可选）`fm_config` 拉取绑定及应用激活，`nv config apply` + `save` 后轮询直至 `NMX-C` 与 `NMX-T` 双双健康达标。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `-p, --project <NAME>` / `--project-dir <DIR>`、`--devices-file <CSV>`、`--devices <EXPR>`；
  - `--plan` / `--dry-run`（纯只读全机柜扫描） | `--apply`（执行单主收敛）、`-y, --yes`、`--json`；
  - `--leader <HOSTNAME>`：显式指定单机柜期望的 Leader 交换机（必须属于目标机柜且不可与现存其他 Leader 冲突）；
  - `--fm-config-url <URL>`（支持 `scp`/`https`/`http`/`file`）、`--enable-manager` / `--no-enable-manager`；
  - `--user`（默认 `admin`）、`--credentials-fd <FD>`、`--known-hosts`、`--refresh-host-key`、`--connect-timeout`、`--jobs`、`--verify-timeout`、`--poll-interval`。
- **输入源**：`<project>/02-devices_config.csv`（`type=nvl` 行）及可选外部 `fm_config` 资源。
- **输出产物**：标准输出人类可读汇总表或 `--json` 机柜级结构化状态报告（退出码：`0` 成功或幂等复用，`1` 预检/冲突/收敛失败，`2` 参数用法错误）。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - **全员可达与身份闭合门禁**：若同机柜 9 台 NVSW 中有 1 台离线未探测到状态，脚本绝不假设离线机未配主控，而是直接阻断写入，彻底防止离线机恢复上电后出现同柜双 `NMX-C` 冲突；
  - `--plan` 路径下绝不下发任何 `nv set` 或 `nv action` 写指令。
- **幂等性与排障要点**：
  - 对已收敛机柜重复执行 `--apply` 100% 零写入秒级返回 `0`；
  - 若报双主冲突，请先使用 `--plan --json` 查看哪两台交换机的 `config_cluster_enabled` / `oper_cluster_enabled` 为 `true`，在非预期节点受控停用 `cluster` 后再重跑 `--plan` 复核。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
