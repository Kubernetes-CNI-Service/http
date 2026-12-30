# `nvlink/bringup/initial-setup/initial-setup.py` 脚本架构与功能说明（NVLink 软链初始化入口）

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)
>
> **软链接入口声明**：`nvlink/bringup/initial-setup/initial-setup.py` 是指向统一真实源码 [`infiniband/bringup/xdr-initial-setup/initial-setup.py`](../../../infiniband/bringup/xdr-initial-setup/initial-setup.md) 的受管符号链接（Canonical Target：`../../../infiniband/bringup/xdr-initial-setup/initial-setup.py`）。本文专门说明该软链入口如何自动锁定 `type=nvl` 设备域，以及针对 GB200 NVLink 交换机（NVOS 25.02+）的 `ip address` / `ip gateway` 管理网语法适配机制。

## 1. 在整个项目中的位置与上下游关系

`nvlink/bringup/initial-setup/initial-setup.py` 是 GB200 机柜液冷 NVLink 交换机（NVSW，如 `N5500_LD`，CSV `type=nvl`）的**带外管理网首次纳管与受控配置替换标准入口**。

- **上游调用方**：
  - **实施与驻场工程师 CLI**：在 GB200 机柜不启用带外 DHCP/ZTP 或需要通过以太网 OOB 跳板首次配置 NVSW 管理 IP、账户口令与 SSH 公钥时直接调用（先 `--plan` 或默认只读检查，再 `--apply`）。
- **下游衔接流向**：
  - 完成管理口 `eth0` IPv4 纳管与公钥注入后，下游依次衔接 [`nvlink/bringup/upgrade/upgrade.py`](../upgrade/upgrade.md)（执行 NVOS 系统镜像、BIOS 与 `CPLD1` 升级）→ [`nvlink/bringup/nmx-setup/nmx-setup.py`](../nmx-setup/nmx-setup.md)（机柜级 NMX-Controller / NMX-Telemetry 单主收敛）→ [`monitor/collector-cron.py`](../../../monitor/collector-cron.md)（`--network nvlink` 常态化液冷、光模块与链路监控采集）。

显式路径优先。手工限定范围时，在操作目录放置经总表校验的对应 CSV。缺项从 project-files 读同名分类表。不要删除或覆写项目总表及其兼容链接。分类脚本仅把本网络管理上联在分类副本中标为 eth_jump。管理连接由 P2P 决定，支持别名，NVSwitch 还可使用项目机柜模板。初始化按跳板规则登录，--direct-access 指定直连。常规升级和采集直接连接目标设备。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **软链路径感知自动锁定 `type=nvl` 与 `nvsw.csv` 对账**：
     - `_launched_via_nvlink()` 检查未解引用的 `sys.argv[0]` 与 `_RAW_SELF_PATH` 路径组件是否包含 `"nvlink"`；
     - `_resolve_target_device_type()` 在经由本软链启动时**自动将目标设备类型锁定为 `nvl`**，若用户显式误传 `--device-type ib` 立即抛出 `SetupError("nvlink/bringup/initial-setup/initial-setup.py only supports --device-type nvl")` 硬阻断；
     - 自动定位项目 `nvsw.csv`（并通过 `_compare_nvl_csv_bytes` 与主表 `02-devices_config.csv` 中的 `type=nvl` 子集强校验一致）。
  2. **NVOS 25.02+ NVLink 交换机 `ip address` / `ip gateway` 命令树自动适配**：
     - XDR IB 交换机旧版 NVOS 使用 `nv set interface eth0 ipv4 address ...` 与 `nv set interface eth0 ipv4 gateway ...`；而 GB200 NVLink 交换机搭载的 NVOS 25.02+ 管理接口命令树统一迁移为 **`ip`** 族关键字；
     - 在 `type=nvl` 模式下，配置合成器自动切换生成：
       - 地址：`nv set interface eth0 ip address <eth0_ip>/<prefix>`（及可选 `eth1`）；
       - 网关：双口同网关时合成 `nv set interface eth0-1 ip gateway <gw>`，单口或异网关时合成 `nv set interface eth0 ip gateway <eth0_gw>`（及 `eth1`）；
     - 同时，配置读取解析器（`nv config show` 事实提取）在预检与写后复验阶段兼容识别 `ip` 与 `ipv4` 两种回显格式，确保跨小版本零误判。
- **与 IB 主入口的关键差异对照**：

| 维度 | IB 主入口（`xdr-initial-setup/initial-setup.py`） | NVLink 软链入口（`nvlink/bringup/initial-setup/initial-setup.py`） |
|---|---|---|
| 默认目标 `type` | `ib`（可显式传 `--device-type nvl`） | **强制锁定 `nvl`**（传非 `nvl` 立即报错拒绝） |
| 默认子集清单 | `<project>/ib.csv` | `<project>/nvsw.csv`（回退或校验主表 `02-devices_config.csv` `type=nvl` 行） |
| 全局配置读取节 | `01-global.yaml` → `switches[].ib` | `01-global.yaml` → `switches[].nvl` |
| NVUE 管理口命令字 | `nv set interface eth0 ipv4 address/gateway` | **`nv set interface eth0 ip address/gateway`** |

## 3. 脚本自身架构与核心数据结构

1. **共享内核 + 家族策略注入架构**：
   - 完整复用共享内核的 `/tmp/http-ib-bringup.runtime.lock` 实例守卫、`min(16, ceil(N / 16))` 进程隔离并发池、`--credentials-fd` 单次匿名管道传密以及以太网跳板端口/FDB/EUI-64 穿透登录栈；
   - 在命令构造与白名单审计层通过 `ip_kw = "ip" if device.dev_type == "nvl" else "ipv4"` 精确控制允许下发的 NVUE 命令行集合（`allowed` 元组白名单校验，任何不在白名单内的命令均拒绝下发）。
2. **`patch` 与 `replace` 双模式契约保持一致**：
   - 默认 `--config-mode patch` 最小化补齐管理口、主机名、AAA、NTP/DNS、关闭 ZTP 与公钥；
   - 显式 `--config-mode replace` 读取 `ztp/config/nvos/latest_yaml/<hostname>.yaml`（含 `type=nvl` 发布文件）执行完整九步闭环替换与复验。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 软链身份判定与 `nvl` 清单校验**：识别 `nvlink` 调用路径，锁定 `device_type="nvl"`，读取表头感知 `nvsw.csv` / `02-devices_config.csv`（兼容第 2 列或任意单值扩展列 `sn`），核查 IP/掩码/网关唯一性与合法性。
2. **阶段 2 — 跳板拓扑关联或管理网直连探测**：结合 `p2p.xlsx` 中的 OOB 连线关系定位每台 NVSW 所连的以太网跳板端口（或通过 `--direct-access` 直接连接管理 IPv4）。
3. **阶段 3 — 硬件 `MAC` / `SN` 强核验与只读预检**：登录后校验实机 `eth0` MAC 与 `nv show platform` 硬件序列号匹配 CSV 预期；未传 `--apply` 时输出逐台检查报告并零写退出。
4. **阶段 4 — `ip address/gateway` 写入、保存与管理机直连 SSH 复验**：在 `--apply` 确认后下发 NVSW 适配语法并执行 `nv config apply` / `save`，最后由管理服务器直接探测目标 `eth0_ip` 免密 SSH 就绪（Linux 原生管理服务器具备 `h4-host-role.json` 且以 `sudo` 运行时同步更新 `/etc/hosts`）。

## 5. 命令行参数、输入源与输出产物契约

- **常用命令行参数**：
  - `--project-dir <DIR>`、`--devices <EXPR>`（如 `nvl-sw-0[1-8]`）、`--devices-file` / `--ib-csv <NVSW_CSV>`、`--p2p <XLSX>`；
  - `--plan`（离线预览）、无标志（在线只读检查）、`--apply`（执行初始化）、`--yes`；
  - `--config-mode patch|replace`、`--direct-access [EXPR|all]`、`--credentials-fd <FD>`、`--refresh-host-key`、`--connect-timeout`、`--jobs`；
  - **已退役/拒绝参数（`D-01`）**：启用 `allow_abbrev=False` 严格参数匹配，历史冗余参数 `-v` / `--verbose` 已退役并显式拒绝（传入即返回退出码 `2`）；脚本内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 执行追踪黑匣子支持（`D-03`）。
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,nvsw.csv,p2p.xlsx}`、`publickey/*.pub` 及 `replace` 模式下的 `ztp/config/nvos/latest_yaml/`。
- **输出产物**：`<project>/99-output-ib_nvl/bringup/xdr-initial-setup-logs/` 下的 NVLink 初始化报告与 JSON 结果文件。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 严禁跨家族混改：经本入口运行时所有非 `type=nvl` 设备自动排除，且显式传 `--device-type ib` 立即报错；
  - 在写入前若检测到实机已存在与 CSV 不一致的管理 IP、网关或非默认主机名，自动判定冲突停机保护现网状态。
- **幂等性与排障要点**：
  - 对已完成初始化的 NVSW 重跑 `--apply` 零写入幂等通过；
  - 初始化完成后请紧接着使用 [`nvlink/bringup/upgrade/upgrade.py --plan`](../upgrade/upgrade.md) 检查固件版本，并在机柜全部 NVSW 升级收敛后运行 [`nvlink/bringup/nmx-setup/nmx-setup.py`](../nmx-setup/nmx-setup.md) 启用控制面。
