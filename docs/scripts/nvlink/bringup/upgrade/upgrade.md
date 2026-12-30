# `nvlink/bringup/upgrade/upgrade.py` 脚本架构与功能说明（NVLink 软链升级入口）

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)
>
> **软链接入口声明**：`nvlink/bringup/upgrade/upgrade.py` 是指向统一车队升级引擎 [`infiniband/bringup/xdr-upgrade/upgrade.py`](../../../infiniband/bringup/xdr-upgrade/upgrade.md) 的受管符号链接（Canonical Target：`../../../infiniband/bringup/xdr-upgrade/upgrade.py`）。本文专门说明 `type=nvl` 自动路由、`Intra-Rack` 1 拖 8 单层 SCP 镜像接力、单入口整组 `CPLD1` 更新与 `readonly-firmware.json` 只读固件台账机制。

## 1. 在整个项目中的位置与上下游关系

`nvlink/bringup/upgrade/upgrade.py` 是 GB200 液冷机柜 NVLink 交换机（NVSW，如 `N5500_LD`，`type=nvl`）的**车队级 OS、BIOS 与 CPLD 固件升级专用入口**。

- **上游前置与调用方**：
  - 在 NVSW 通过 ZTP 或 [`nvlink/bringup/initial-setup/initial-setup.py`](../initial-setup/initial-setup.md) 完成管理网纳管后，由实施/运维工程师在管理服务器上先执行 `--plan` 审阅机柜接力分组与升级跳数，再执行 `--upgrade` 批量滚动升级。
- **下游核心特化类与衔接流向**：
  - 共享入口通过 `_launched_via_nvlink()` 识别 `nvlink` 路径组件，自动绑定 `tools/ibsw_device.py` 中的 **`NvswFamily`（`nvl-sw`）** 与 **`NvswEngine`**（搭载 **`SingleTierRackRelayScheduler`**）；
  - 升级完成后，下游衔接 [`nvlink/bringup/nmx-setup/nmx-setup.py`](../nmx-setup/nmx-setup.md) 收敛机柜级 NMX 控制面，并由 [`monitor/collector-cron.py`](../../../monitor/collector-cron.md) 采集最新 OS/BIOS/CPLD 及 BMC/FPGA/ERoT 版本渲染至 `Switch Status`。

显式路径优先。手工限定范围时，在操作目录放置经总表校验的对应 CSV。缺项从 project-files 读同名分类表。不要删除或覆写项目总表及其兼容链接。分类脚本仅把本网络管理上联在分类副本中标为 eth_jump。管理连接由 P2P 决定，支持别名，NVSwitch 还可使用项目机柜模板。初始化按跳板规则登录，--direct-access 指定直连。常规升级和采集直接连接目标设备。

预检先读取设备状态，按实际升级路线选择所需镜像。可先作只读版本比较。只要部署服务器提供同名 .sha256，目标端在使用复用或新传输镜像前必须校验。缺少校验文件保留原传输检查。校验失败时停止当前设备升级，核实源文件、目标文件和传输记录。指定 --skip-canary 时进度显示 canary=SKIPPED。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题（NVSW 四大专属机制）**：
  1. **`< 10G` 机柜内 1 拖 8 单层 SCP 镜像接力（`SingleTierRackRelayScheduler` + `Intra-Rack`）**：
     - GB200 机柜通常包含多达 9 台液冷 NVSW，当远端管理机带宽 `< 10G` 时，若全部交换机跨网直拉数 GB 的 NVOS `.bin` 镜像极易拥塞链路；
     - 引擎自动解析 `p2p.xlsx` 中的可选 **`Intra-Rack`** 机柜内管理连线工作表，按 `<rack_id>@<oob_short_key>` 组建同机柜接力组，默认将 `--relay-fanout` 提升为 **`8`**（1 拖 8）：每柜选定首台健康交换机作为唯一单层 Holder 从 HTTP 管理端拉取镜像并校验大小与 SHA-256，随后同机柜其余最多 8 台交换机并发通过高速机柜内管理网从该首跳 SCP 拉取（**严格单层架构，无二级链式动态晋升**；若 `p2p.xlsx` 无 `Intra-Rack` 表或首跳异常，自动平滑回退至管理端 HTTP 错峰直拉）。
  2. **NVSW 无 `files` 关键字系统镜像拉取语法适配**：针对 NVSW NVOS CLI 规范，系统镜像获取自动采用无 `files` 关键字的 `nv action fetch system image <URL>` 语法，并在存在备用槽自动升 BIOS（`BIOS_AUTO`）清理前同样强制执行 `nv show system image` 四字段无条件复读核验。
  3. **单入口 `CPLD1` 整组固件更新与 `CPLD1..CPLD3` 全槽复验**：不同于 IB 交换机的 `BURN + REFRESH` 双包流程，NVSW 的 CPLD 采用单包整组更新契约——通过 `nv action fetch/install platform firmware CPLD1 ...` 单一入口刷写整组固件（若误配 IB 的 burn/refresh 结构立即报错拒绝），并在预检与重启复验阶段强制校验 **`CPLD1`、`CPLD2`、`CPLD3` 三个槽位观测值齐全且达标**。
  4. **`BMC` / `FPGA` / `ERoT` 绝对只读观测台账（`readonly-firmware.json`）**：在预检与采集阶段从 `nv show platform firmware` 提取 NVSW 的 `BMC`、`FPGA` 与 `ERoT` 固件版本，写入单机运行日志下的 `readonly-firmware.json`（显式标记 `{"mode": "READ_ONLY_NOT_FLASHED", "versions": ...}`），**严禁由本升级器对上述三类底层安全/带外控制器发起任何刷写动作**。
- **运行环境**：已安装 `~/.venvs/http/ibsw-upgrade` 的 Ubuntu Native 管理服务器或受支持开发机。

## 3. 脚本自身架构与核心数据结构

1. **`NvswFamily` 与 `NvswEngine` 特化层**：
   - 继承 `IbFamily` / `IbEngine` 的全部安全基座（虚拟环境权限审计、`/tmp/http-ib-bringup.runtime.lock` 互斥锁、纯 `SN` / `MAC` 硬件身份核验、口令三次预验与金丝雀门禁），在 `packages()` / `steps()` 中将 `cpld` 映射为单步 `CPLD1` 计划（目标串形如 `CPLD1_<v1>+CPLD2_<v2>+CPLD3_<v3>`），并在 `_open_sessions()` 中启用 `SingleTierRackRelayScheduler`。
2. **与 IB 升级入口的核心差异速查**：

| 维度 | IB 主入口（`xdr-upgrade/upgrade.py`） | NVLink 软链入口（`nvlink/bringup/upgrade/upgrade.py`） |
|---|---|---|
| 默认设备家族 | `type=ib`（读取 `switches[].ib.upgrade`） | **`type=nvl`**（读取 `switches[].nvl.upgrade`） |
| `<10G` 接力调度器 | 按 OOB Leaf 常规 `RelayScheduler`（默认 fanout `4`） | **`SingleTierRackRelayScheduler`**（结合 `Intra-Rack` 按 `<rack_id>@<oob_short_key>` 1 拖 **`8`** 单层接力） |
| CPLD 升级契约 | `BURN` + `REFRESH` 包序列 | **单入口 `CPLD1` 整组包** + 必检 `CPLD1..CPLD3` 全槽回读 |
| 只读固件台账 | 标准 SSD 信息记录 | 额外生成 **`readonly-firmware.json`**（只读记录 `BMC`/`FPGA`/`ERoT`，绝不刷写） |

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 软链路由识别与环境自检**：检测到 `nvlink` 调用路径后自动设定 `--device-type nvl` 与默认 `--relay-fanout 8`，完成 `ibsw-upgrade` venv 审计与本机实例锁获取。
2. **阶段 2 — 策略、固件包与 `Intra-Rack` 分组构建**：读取 `01-global.yaml` 的 `switches[].nvl.upgrade`（属 `independent_ops_sha256` 豁免域，改版本免重跑 `11-load.py`）、`nvsw.csv`/`02-devices_config.csv` 与 `p2p.xlsx` `Intra-Rack` 表，校验 `image/` 与 `firmware/` 包摘要并生成机柜接力分组。
3. **阶段 3 — 并行预检与 `readonly-firmware.json` 落盘（默认 `--plan` 终点）**：并发采集每台 NVSW 的硬件 `SN`/`MAC`、健康态、OS/BIOS/`CPLD1..3` 版本及只读 `BMC`/`FPGA`/`ERoT` 台账；`--plan` 模式展示完整路线与接力组后零写退出。
4. **阶段 4 — 金丝雀验证与 1 拖 8 机柜滚动升级（`--upgrade`）**：先跑通首台金丝雀，随后各机柜首跳拉包校验、同柜从节点单层 SCP 接力暂存，依次完成 `os -> bios -> cpld` 安装与双队列重启探针复核。

## 5. 命令行参数、输入源与输出产物契约

- **常用命令行参数**：
  - `--plan`（默认只读预览） | `--upgrade`（执行升级）、`-y, --yes`、`--json`；
  - `--project-dir` / `--project`、`--devices <EXPR>`（如 `nvl-sw-0[1-9]`）、`--p2p <XLSX>`；
  - `--relay-fanout <1..8>`（NVLink 入口默认 `8`）、`--relay-transfers`、`--server-link`、`--in-flight`、`--skip-canary`、`--allow-unhealthy`；
  - `--credentials-fd <FD>`、`--pin-unknown-host-keys`、`--refresh-host-key <SWITCH>`。
- **输入源**：`01-global.yaml`（`switches[].nvl.upgrade`）、`02-devices_config.csv` / `nvsw.csv`、`p2p.xlsx`（含可选 `Intra-Rack` 表）、`image/*`、`firmware/*`。
- **输出产物**：`<project>/99-output-ib_nvl/bringup/xdr-upgrade-logs/<run_id>/`（含每台 NVSW 的 `readonly-firmware.json`、阶段日志与 JSON 汇总）及 `canary-routes.jsonl`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 严守 `BMC` / `FPGA` / `ERoT` 零刷写红线；若某台 NVSW 返回的 `CPLD1..CPLD3` 槽位不完整，预检直接拦截报 `NVSW CPLD1..3 slot observations incomplete`；
  - 机柜内 SCP 接力严格核验首跳已知主机公钥与目标文件字节大小 + SHA-256，绝不安装半截或篡改包。
- **排障要点**：
  - 若 `--plan` 显示回退为直拉而非机柜接力，请检查管理端链路速率是否已 `>= 10G`，或 `p2p.xlsx` 中是否包含规范命名的 `Intra-Rack` 管理连线表。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
