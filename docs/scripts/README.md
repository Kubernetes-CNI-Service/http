# 用户可执行功能脚本详细说明（60 篇总索引）

- 全景架构与数据流图：[以 `11-load.py` 为核心的全链路架构与数据流规范 (`architecture-flow.md`)](../../architecture-flow.md) · [首页可视化架构总览 (`index.html`)](../../index.html)
- 部署与运维操作手册：[离线完整版用户手册 (`user-manual.html`)](../../user-manual.html) · [第 7 章 CLI 速查索引](../../user-manual.html#sec-cli-reference)

## 文档定位与统一结构

本目录覆盖 `v3.1.28` 面向操作员开放的全部 **60** 个受支持可执行脚本（横跨 **10** 个模块域，已剔除仅供内部 `import` 的私有公共库与开发期测试脚本）。与侧重场景闭环与命令速查的 [`user-manual.html`](../../user-manual.html) 互补，每篇脚本说明统一按以下 **6 个标准章节** 展开深度技术说明：

1. **在整个项目中的位置与上下游关系**（触发方、调用链、互斥锁与共享模块依赖）
2. **核心职责、运行环境与适用场景**（工作站 / Native 管理机 / Ubuntu 24.04 通用 Docker / 软链入口路由或 `helper-*` 辅助定位）
3. **脚本自身架构与核心数据结构**（模块分层、关键类/状态机、落盘 JSON/侧车/台账 schema）
4. **核心逻辑与端到端执行流程**（预检门禁、阶段状态流转、原子替换与异常回退闭环）
5. **命令行参数、输入源与输出产物契约**（`allow_abbrev=False` 参数规范、权威输入源、退出码与产物路径）
6. **安全边界、幂等性与排障要点**（Fail-Closed 门禁、重入/断点恢复保证与现场高频故障定位）

> **全仓统一 CLI、软链接入口与执行追踪黑匣子契约（`D-01` / `D-03`）**：
> - **参数契约（`D-01`）**：全部操作员入口统一启用 `allow_abbrev=False`（禁止前缀缩写猜测），并统一退役/拒绝历史冗余 `-v` / `--verbose` 参数（传入即返回退出码 `2`）。
> - **执行追踪黑匣子（`D-03`）**：除 `helper-*` 辅助脚本外的全部非 `helper-` 受管生产 Python 脚本统一内置 [`tools/exec_trace.py`](tools/exec_trace.md)（`install_entrypoint_trace`）可重入黑匣子支持，默认 `off` 零写入开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `common.mgmt.execution-trace` 后自动采集脱敏运行轨迹、阶段耗时与崩溃现场。
> - **软链入口**：表中标注 **「软链入口」** 的 9 个脚本（`spectrumX/monitor/` 下的 5 个入口及 `ztp/config/nvos/d-hostname2mac.py`、`ztp/config/nvos/template/90-c2-generate_configs.py`、`nvlink/bringup/initial-setup/initial-setup.py`、`nvlink/bringup/upgrade/upgrade.py`）通过 `sys.argv[0]` / 未解析路径自动识别对应的网络和采集任务，其独立文档重点剖析软链路由机制及与主入口的参数/行为差异。
> - **`helper-*` 辅助脚本**：以 `helper-` 开头的 4 个脚本（`tools/helper-info-collect.py`、`tools/helper-nv-verify.py`、`infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh`、`ethernet/monitor/helper-host-info-collect.py`）为纯人工准备或只读采证小工具，不被任何自动部署/监控流程调用，不挂载 `exec_trace`，也不改写受管项目输入或运行台账。

---

## 1. `DAY0-Prepare/` — 项目初始化、配置发布与生命周期（6 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `DAY0-Prepare/01-a-setup.py` | 独立脚本 | [`DAY0-Prepare/01-a-setup.md`](DAY0-Prepare/01-a-setup.md) | 创建、1 秒静态体检（`--validate`，含 Excel 数值 `SN` 前导零拦截）与激活 DAY0 项目指针。 |
| `DAY0-Prepare/02-unsetup.py` | 独立脚本 | [`DAY0-Prepare/02-unsetup.md`](DAY0-Prepare/02-unsetup.md) | 撤销当前激活项目指针 `DAY0-Prepare/activate-project` 并清理 `project-files` 便捷软链。 |
| `DAY0-Prepare/11-load.py` | 独立脚本 | [`DAY0-Prepare/11-load.md`](DAY0-Prepare/11-load.md) | 统一配置生成、`--diff` 复合差异预览（保留 `--host-role`/`--p2p-file`）、单 IP 租约门禁、Apache 零断流发布与 `--replace-device`（`--new-mac`/`--from-csv`/`--intent`）转发。 |
| `DAY0-Prepare/12-ztp-monitor.py` | 独立脚本 | [`DAY0-Prepare/12-ztp-monitor.md`](DAY0-Prepare/12-ztp-monitor.md) | 增量关联 DHCP 六项 Option 指纹、Apache 访问与设备回执，输出单机 ZTP 时间线、热感知状态与未认领队列。 |
| `DAY0-Prepare/13-unload.py` | 独立脚本 | [`DAY0-Prepare/13-unload.md`](DAY0-Prepare/13-unload.md) | 安全停止并卸除 `11-load.py` 创建的 Native/容器内受管运行态服务（纯监控禁用 DHCP 时绝不触碰宿主外部活动 DHCP），完整保留项目数据。 |
| `DAY0-Prepare/devices-classify.py` | 独立脚本 | [DAY0-Prepare/devices-classify.md](DAY0-Prepare/devices-classify.md) | 按总表及管理连线生成网络分类表 |

---

## 2. `host-tools/` — Ubuntu 24.04 通用 Docker 宿主生命周期（1 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `host-tools/deploy.sh` | 独立脚本 | [`host-tools/deploy.md`](host-tools/deploy.md) | Ubuntu 24.04 `linux/amd64` 通用 Docker 容器唯一宿主生命周期入口（`--require-manifest` 镜像 ID 钉死、双路径 `:ro` 挂载、`runtime-env.json` 持久化与 `0600` 宿主回执）。 |

---

## 3. `tools/` — Day-2 运维、诊断、备份与资产同步（17 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `tools/exec_trace.py` | 独立脚本 | [`tools/exec_trace.md`](tools/exec_trace.md) | 生产部署脚本运行自证黑匣子管理工具（`off/light/verbose` 热开关、`200MB` 四池报表与 `0600` 零凭据脱敏导出）。 |
| `tools/topology_refresh.py` | 独立脚本 | [`tools/topology_refresh.md`](tools/topology_refresh.md) | 2 秒免 `sudo` 拓扑转换与主机连线验证基准热刷新工具（零服务中断、重签血统并输出 `[CONFIG-DRIFT-NOTICE]`）。 |
| `tools/device_lifecycle.py` | 独立脚本 | [`tools/device_lifecycle.md`](tools/device_lifecycle.md) | 支持 `--new-mac`/`--new-sn`/`--new-eth1-mac`/`--from-csv` 与 `--intent {auto,enroll,rma}` 的 `< 2s` 20 位封存发布、系统 DHCP 重载及五步幂等换机清障引擎。 |
| `tools/hotfix.py` | 独立脚本 | [`tools/hotfix.md`](tools/hotfix.md) | Native 管理机单点微修工具（语法与 Pin 锚点守卫、`HOST_MIRROR_MAP` 同步更新 `/usr/lib/cgi-bin/*-control`、`--list`/`--dry-run`/`--rollback` 三重核验回退）。 |
| `tools/http-doctor.py` | 独立脚本 | [`tools/http-doctor.md`](tools/http-doctor.md) | 1 秒纯只读全局状态体检工具（分域配置漂移、DHCP 池余量、`st_blocks` 硬链去重占盘、服务/worker/锁 PID 与 venv）。 |
| `tools/bcm-device-sync.py` | 独立脚本 | [`tools/bcm-device-sync.md`](tools/bcm-device-sync.md) | 对接 BCM REST v2（或离线 JSON 快照）幂等增量更新 8 列 `04-host-interfaces.csv`（保留 `source=manual` 行）。 |
| `tools/tar-for-download.py` | 独立脚本 | [`tools/tar-for-download.md`](tools/tar-for-download.md) | 管理服务器三大层项目全景备份与结项静止封存工具（`0600` 权限 + `archive-manifest.json` 逐文件 SHA-256 自证）。 |
| `tools/import-from-download.py` | 独立脚本 | [`tools/import-from-download.md`](tools/import-from-download.md) | 校验 `archive-manifest.json` 并在本地安全审阅（`--review-only`）或无覆盖增量导入 download 备份包。 |
| `tools/collect-ztp-diagnostics.py` | 独立脚本 | [`tools/collect-ztp-diagnostics.md`](tools/collect-ztp-diagnostics.md) | 只读收集有界、自动脱敏的 DHCP / Apache / release / monitor 排障支持包（兼容单管理口缺 `eth1` 硬件取证）。 |
| `tools/password-update.py` | 独立脚本 | [`tools/password-update.md`](tools/password-update.md) | 交互式生成平台合规口令哈希并原子轮换 `01-global.yaml` 中的 Cumulus / NVOS 账户密码。 |
| `tools/os-image-download.py` | 独立脚本 | [`tools/os-image-download.md`](tools/os-image-download.md) | 按站点获准清单只读核查（`--check`）、本地导入（`--import`）或受控获取缺失交换机 OS 镜像（不触发 load/升级）。 |
| `tools/load-record.py` | 独立脚本 | [`tools/load-record.md`](tools/load-record.md) | 无锁只读查询最近一次 Native `11-load.py` 成功回执与当前活动项目的匹配状态。 |
| `tools/generation_report.py` | 独立脚本 | [`tools/generation_report.md`](tools/generation_report.md) | 只读输出当前项目发布代次实际注入并对外发布的管理公钥报告。 |
| `tools/helper-prepare-ssh.py` | 独立脚本 | [tools/helper-prepare-ssh.md](tools/helper-prepare-ssh.md) | 为选中的交换机准备并验证 SSH 公钥登录 |
| `tools/helper-extract-snmac.py` | 独立脚本 | [`tools/helper-extract-snmac.md`](tools/helper-extract-snmac.md) | 从四网监控 `.info` 归档及备份 CSV 自动提取硬件 `sn`、`eth0_mac`、`eth1_mac` 并安全对账回填 `02-devices_config.csv`。 |
| `tools/helper-nv-verify.py` | `helper-*` 辅助脚本 | [`tools/helper-nv-verify.md`](tools/helper-nv-verify.md) | 现场交换机只读 NVUE 文本与 `-o json` 双格式对账、车队耗时对比及 `--probe-batch` 批量命令验证工具。 |
| `tools/helper-info-collect.py` | `helper-*` 辅助脚本 | [`tools/helper-info-collect.md`](tools/helper-info-collect.md) | 按同目录 `.sh` 清单对交换机与服务器执行只读信息批量抓取（支持 NVSW `acp*` 口与 `--full` 预设）。 |

---

## 4. `ztp/` — 配置渲染、DHCP/身份发布、手工触发与备份比对（11 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `ztp/manual-ztp.py` | 独立脚本 | [`ztp/manual-ztp.md`](ztp/manual-ztp.md) | 对明确选中的交换机先只读比对 `nv config show` 差异，确认后受控触发手工 ZTP 或 `--replace-config` 配置同步。 |
| `ztp/manual-reset.py` | 独立脚本 | [`ztp/manual-reset.md`](ztp/manual-reset.md) | 按设备家族执行受控重置并重新进入 ZTP（Cumulus 执行 `factory-default force`，NVOS 执行 `ztp force`）。 |
| `ztp/backup/yaml-collect.py` | 独立脚本 | [`ztp/backup/yaml-collect.md`](ztp/backup/yaml-collect.md) | 自动识别可达环境并并行 SSH 备份交换机运行 `startup.yaml`、MAC 与硬件序列号（静态/过渡路径均强校验已声明 MAC/SN）。 |
| `ztp/config/cumulus/d-hostname2mac.py` | 独立脚本 | [`ztp/config/cumulus/d-hostname2mac.md`](ztp/config/cumulus/d-hostname2mac.md) | 为 Cumulus（ETH / SPX / AIR）生成 YAML 建立 `<mac>` 与 `sn-<SN>` 链接、写入含 `yaml_sha256` 的 `.id`/`.mode` 侧车并原子切换 `latest_yaml`。 |
| `ztp/config/nvos/d-hostname2mac.py` | 软链入口 → `cumulus/d-hostname2mac.py` | [`ztp/config/nvos/d-hostname2mac.md`](ztp/config/nvos/d-hostname2mac.md) | NVOS（IB / NVLink）配置发布链接与 `.id` 侧车生成器入口（双族合并切换 `99-output-ib_nvl/latest`，不支持 `air` 范围或 `--require-descriptions`）。 |
| `ztp/config/cumulus/template/90-c2-generate_configs.py` | 独立脚本 | [`ztp/config/cumulus/template/90-c2-generate_configs.md`](ztp/config/cumulus/template/90-c2-generate_configs.md) | Cumulus（ETH / SPX / AIR）NVUE YAML 配置生成器（支持内置 Jinja2 模板、Fabric Studio 合并、外部导入与端口描述校验）。 |
| `ztp/config/nvos/template/90-c2-generate_configs.py` | 软链入口 → `cumulus/template/90-c2-generate_configs.py` | [`ztp/config/nvos/template/90-c2-generate_configs.md`](ztp/config/nvos/template/90-c2-generate_configs.md) | NVOS（IB / NVLink）YAML 配置生成器软链入口（按路径自动启用 `--branch ib` 直接合成结构化配置，不含 Cumulus 专属 `--verify` 参数）。 |
| `ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py` | 独立脚本 | [`ztp/config/cumulus/template/P2P/b-xlsx_to_dot.md`](ztp/config/cumulus/template/P2P/b-xlsx_to_dot.md) | 将项目 `p2p.xlsx` 转换为以太网 LLDPQ DOT、拆分配置 sidecar、AIR DOT 与 `p2p-air.json`。 |
| `ztp/config/nvos/template/P2P/p2p-to-validation.py` | 独立脚本 | [`ztp/config/nvos/template/P2P/p2p-to-validation.md`](ztp/config/nvos/template/P2P/p2p-to-validation.md) | 纯标准库解析 `p2p.xlsx` 中的 CL/CS 工作表并转换为带血统摘要的 InfiniBand / NVLink CVT 标准验证工作簿。 |
| `ztp/config/isc-dhcp-server/c1-generate_dhcp.py` | 独立脚本 | [`ztp/config/isc-dhcp-server/c1-generate_dhcp.md`](ztp/config/isc-dhcp-server/c1-generate_dhcp.md) | 读取表头感知设备清单与子网表，生成 `dhcpd.conf`、分网络 `hosts` 及六项 Option（`12/43/60/61/77/93`）安全指纹日志模板。 |
| `ztp/optimize/feedback.py` | 独立脚本 | [`ztp/optimize/feedback.md`](ztp/optimize/feedback.md) | 对比项目 CSV、生成 YAML 与实机采集备份的多来源配置一致性并输出差异报告或反向导出标准 CSV。 |

---

## 5. `infiniband/` — XDR IB 交换机与 UFM HA 开局升级（5 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `infiniband/bringup/bringup.py` | 独立脚本 | [`infiniband/bringup/bringup.md`](infiniband/bringup/bringup.md) | IB 交换机与 UFM 双机一站式开局升级编排器（`device-state.json` `schema_version: 2` 身份与版本双绑定智能重入）。 |
| `infiniband/bringup/xdr-initial-setup/initial-setup.py` | 独立脚本 | [`infiniband/bringup/xdr-initial-setup/initial-setup.md`](infiniband/bringup/xdr-initial-setup/initial-setup.md) | XDR IB（及 NVLink）交换机管理网首次初始化与整份配置替换工具（跳板 EUI-64 / 直连双路径）。 |
| `infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh` | `helper-*` 辅助脚本 | [`infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.md`](infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.md) | 人工准备以太网 OOB 跳板交换机 SSH 公钥与 `PATH` 环境辅助脚本（不被自动流程调用）。 |
| `infiniband/bringup/xdr-upgrade/upgrade.py` | 独立脚本 | [`infiniband/bringup/xdr-upgrade/upgrade.md`](infiniband/bringup/xdr-upgrade/upgrade.md) | IB 交换机车队级多跳 OS / BIOS（含 `BIOS_AUTO` 四字段复读）/ CPLD 金丝雀升级引擎。 |
| `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` | 独立脚本 | [`infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.md`](infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.md) | UFM Enterprise HA 主备服务器网络/IPMI 初始化、集群组建与版本升级工具（兼容任意列 `sn` 与 8 列短行）。 |

---

## 6. `nvlink/` — GB200 NVLink 交换机开局、接力升级与 NMX 控制面（3 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `nvlink/bringup/initial-setup/initial-setup.py` | 软链入口 → `xdr-initial-setup/initial-setup.py` | [`nvlink/bringup/initial-setup/initial-setup.md`](nvlink/bringup/initial-setup/initial-setup.md) | GB200 NVLink 交换机（`type=nvl`）管理网初始化入口（软链复用统一内核，自动适配 NVOS 25.02+ `ip address`/`gateway` 语法）。 |
| `nvlink/bringup/upgrade/upgrade.py` | 软链入口 → `xdr-upgrade/upgrade.py` | [`nvlink/bringup/upgrade/upgrade.md`](nvlink/bringup/upgrade/upgrade.md) | GB200 NVLink 交换机固件升级入口（支持 `<10G` `Intra-Rack` 1 拖 8 单层 SCP 接力、`CPLD1` 整组更新与 `readonly-firmware.json` 只读台账）。 |
| `nvlink/bringup/nmx-setup/nmx-setup.py` | 独立脚本 | [`nvlink/bringup/nmx-setup/nmx-setup.md`](nvlink/bringup/nmx-setup/nmx-setup.md) | NVLink 机柜级 NMX-Controller / NMX-Telemetry 自动发现、防双主校验与物理首台 `fm_config` 启用工具。 |

---

## 7. `ethernet/` — 以太网监控与 BCM 节点采集（3 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `ethernet/monitor/bcm-info.sh` | 独立脚本 | [`ethernet/monitor/bcm-info.md`](ethernet/monitor/bcm-info.md) | 采集 BCM 管理节点的 Ubuntu 健康、双版本、HA 和受管设备统计。 |
| `ethernet/monitor/cron.sh` | 独立脚本 | [`ethernet/monitor/cron.md`](ethernet/monitor/cron.md) | 以太网（ETH / Eth_SPX / AIR）监控采集兼容转发壳，补齐系统 `PATH` 并 `exec` 移交统一编排器 `monitor/collector-cron.py`。 |
| `ethernet/monitor/helper-host-info-collect.py` | `helper-*` 辅助脚本 | [`ethernet/monitor/helper-host-info-collect.md`](ethernet/monitor/helper-host-info-collect.md) | 非 BCM 纳管 CPU/管理主机网卡、Bond 与序列号只读辅助采集工具（输出标准 8 列 `source=manual` CSV）。 |

---

## 8. `spectrumX/` — 独立 SPX 计算网与 Minerva 节点（5 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `spectrumX/monitor/cron.sh` | 软链入口 | [`spectrumX/monitor/cron.md`](spectrumX/monitor/cron.md) | 按独立 SPX 清单调度 Device 和 Link 采集。 |
| `spectrumX/monitor/sw-info.sh` | 软链入口 | [`spectrumX/monitor/sw-info.md`](spectrumX/monitor/sw-info.md) | 读取 SPX 交换机的软硬件状态、端口与邻居信息。 |
| `spectrumX/monitor/sw-link.sh` | 软链入口 | [`spectrumX/monitor/sw-link.md`](spectrumX/monitor/sw-link.md) | 采集 SPX 端口链路状态和计数器。 |
| `spectrumX/monitor/minerva-info.sh` | 软链入口 | [`spectrumX/monitor/minerva-info.md`](spectrumX/monitor/minerva-info.md) | 采集 Minerva 节点的 Ubuntu 版本、资源和物理接口。 |
| `spectrumX/monitor/post-collect.py` | 软链入口 | [`spectrumX/monitor/post-collect.md`](spectrumX/monitor/post-collect.md) | 从 SPX 归档生成独立核线报告和状态记录。 |

---

## 9. `monitor/` — 四网统一采集、大盘渲染与在线工单同步（4 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `monitor/collector-cron.py` | 独立脚本 | [`monitor/collector-cron.md`](monitor/collector-cron.md) | ETH / IB / NVLink / UFM 统一采集编排器（15s/10s 快速取回、`COL-ID-GUARD` 严格头部身份核验 + `nohup` 前 VIP 复核、UFM 全量观测归档与 `--devices` 局部重采）。 |
| `monitor/generate-monitor-html.py` | 独立脚本 | [`monitor/generate-monitor-html.md`](monitor/generate-monitor-html.md) | 锁外构建无自指纯数据 `MDB1` 分块并经 `.summary-publish.lock` 原子发布自包含 `monitor.html`（`<= 8 MiB`）与增量摘要 `data/summary.json`（`<= 8 KiB`）。 |
| `monitor/issue-tracker/switch-status.py` | 独立脚本 | [`monitor/issue-tracker/switch-status.md`](monitor/issue-tracker/switch-status.md) | 汇总四网交换机与 UFM 健康状态、全局 1 对 1 唯一快照认领、聚合 `FB10-D1` 三口径 `Unhealthy Port` 并按精确 FQDN 维护换机历史截止线与工单候选行。 |
| `monitor/issue-tracker/issue-tracker-sync.py` | 独立脚本 | [`monitor/issue-tracker/issue-tracker-sync.md`](monitor/issue-tracker/issue-tracker-sync.md) | 基于 `cre.json` 与 `cabletracker-v3.0` 将全量合格采集结果无损增量同步至在线 Google Sheet 三张目标业务表。 |

---

## 10. `infra/` — 管理端与受管服务器基础设施部署与校验（5 篇）

| 脚本路径 | 入口形态 | 详细架构与流程文档 | 核心职责摘要 |
|---|---|---|---|
| `infra/infra-setup.py` | 独立脚本 | [`infra/infra-setup.md`](infra/infra-setup.md) | Ubuntu Native 管理服务器（`--mgmt`）与受管客户端节点基础设施初始化、动态 Apache `Alias` 白名单与双角色鉴权部署入口。 |
| `infra/deps.py` | 独立脚本 | [`infra/deps.md`](infra/deps.md) | 基于 `infra/dependencies.json` 锁定哈希检查与安装 `venv-cabletracker` / `venv-ibsw-upgrade`（支持离线 `--wheelhouse`）。 |
| `infra/deploy_infra.py` | 独立脚本 | [`infra/deploy_infra.md`](infra/deploy_infra.md) | 按项目 `01-global.yaml` 生成 `infra-runtime.conf` 并批量向 CSV 中 `type=server` 客户端推送执行基础设施初始化。 |
| `infra/check_infra.py` | 独立脚本 | [`infra/check_infra.md`](infra/check_infra.md) | 只读收集并汇总管理机与 CSV `type=server` 客户端的软件、服务及基础设施日志状态。 |
| `infra/infra-teardown.sh` | 独立脚本 | [`infra/infra-teardown.md`](infra/infra-teardown.md) | 按 `infra-setup` 安装记录安全回滚受管配置与软件包。 |
