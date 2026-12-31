# `ethernet/monitor/cron.sh` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ethernet/monitor/cron.sh` 是以太网监控域（覆盖 `eth`、`eth_spx`、`server_bcm` 与 `air`）的**轻量级无分支 Bash 兼容转发壳（5-Line Thin Exec Wrapper）**。自 `v3.1.22`（`ARCH-B2`）将四网采集逻辑统一收编至 Python 编排器后，本脚本与 `infiniband/monitor/cron.sh`、`nvlink/monitor/cron.sh` 保持完全同构，承担历史入口兼容与网络域自动声明职责。

- **上游调用方**：
  - **操作员人工 CLI**：在管理服务器或通用容器内习惯性执行 `bash ethernet/monitor/cron.sh --scope prod [--devices <expr>]` 触发以太网全量或局部重采；
  - **`monitor/switch-collection-worker.py` & `DAY0-Prepare/12-ztp-monitor.py`**：常驻采集守护进程或 ZTP 完结自动交接流程按网络目录调用本入口。
- **下游唯一移交目标**：
  - 通过 `exec python3 -B "${_d}/../../monitor/collector-cron.py" --entry-path "${BASH_SOURCE[0]}" "$@"` **零额外子进程开销（`exec` 原位替换进程映像）**移交给统一编排器 [`monitor/collector-cron.py`](../../monitor/collector-cron.md)。

## 2. 核心职责、运行环境与适用场景

Ethernet 的 Link 只采集 eth_spx。BCM 由独立清单 `bcm.csv` 参加 Device。独立计算网使用 [SPX 入口](../../spectrumX/monitor/cron.md)。

- **解决的核心工程问题**：
  1. **消除非交互/定时任务极简 `PATH` 导致的工具缺失**：在入口第 2 行显式追加 `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`，确保无论从交互 Shell、systemd worker 还是受限 cron 环境启动，`ssh`、`scp`、`tar`、`runuser` 等系统二进制始终可被下游定位。
  2. **注入精确入口路径实现自动网络域路由**：将 `${BASH_SOURCE[0]}` 通过 `--entry-path` 传给 `collector-cron.py`，使编排器无需用户额外记忆 `--network ethernet`，自动绑定 `ethernet/monitor/` 下的项目软链、设备清单与输出目录（`eth-info/`、`eth_spx-link/`、`eth-status/`）。
  3. **100% 透传退出码、信号与文件描述符**：使用 `exec` 与 `"$@"` 原样保留全部命令行参数、已继承锁/凭据文件描述符（如 `--preheld-lock-fd`、`--credentials-fd`）及进程 PID，确保父进程信号投递与退出码判断完全透明。
- **运行环境**：Ubuntu Native 管理服务器或 Ubuntu 24.04 通用 Docker 容器内部。

## 3. 脚本自身架构与核心数据结构

脚本整体固定为精炼的 5 行结构，不维护任何独立状态文件或复杂分支：

1. **标准系统 `PATH` 补齐**：保留调用方原有 `PATH` 前缀并追加六大系统标准目录；
2. **相对目录自定位 `_d`**：使用纯 Bash 参数展开 `${BASH_SOURCE[0]%/*}`（无外部 `dirname` 子进程开销）推导 `ethernet/monitor` 目录，直接同目录调用时安全回退 `.`；
3. **无字节码 `exec` 移交**：固定传入 `python3 -B`（禁止在受管代码树生成 `__pycache__` 污染），并将 `--entry-path` 与用户原始 `"$@"` 一并移交 `collector-cron.py`。

## 4. 核心逻辑与端到端执行流程

1. **步骤 1**：调用方启动 `ethernet/monitor/cron.sh [OPTIONS]`（包括 `-h/--help`，同样直接移交 `collector-cron.py` 零副作用打印完整帮助并退出 `0`）。
2. **步骤 2**：补齐 `PATH`，计算自身相对路径 `_d`，执行 `exec` 将当前进程替换为 `collector-cron.py --entry-path .../ethernet/monitor/cron.sh ...`。
3. **步骤 3**：由 [`monitor/collector-cron.py`](../../monitor/collector-cron.md) 识别 `ethernet` 通道，依次执行操作员身份核验/`cron.lock` 加锁、`COL-ID-GUARD` 交换机三级身份核验（`MAC` / `SN` / `Hostname`）、`ETH`（系统与硬件状态）+ `SPX`（链路与光模块 `Signal`）并发触发与 `15s/10s` 轮询取回、`ethernet/monitor/post-collect.py` LLDP 核线（结合 `04-host-interfaces.csv`）、[`switch-status.py`](../../monitor/issue-tracker/switch-status.md)、[`generate-monitor-html.py`](../../monitor/generate-monitor-html.md) 及条件化 [`issue-tracker-sync.py`](../../monitor/issue-tracker/issue-tracker-sync.md)。

## 5. 命令行参数、输入源与输出产物契约

- **常用透传参数**（完整参数契约由 [`monitor/collector-cron.py`](../../monitor/collector-cron.md) 解析）：
  - `--scope prod|air|auto`（或 `--prod` / `--air`）：指定采集生产以太网或 AIR 仿真环境；
  - `--devices <EXPR>`：指定 1～N 台以太网交换机执行局部快速重采（如 `eth-leaf-0[1-2]`，标记 `subset: true`，与全量展示平滑合并且硬阻断在线关单）；
  - `--wait-lock`、`--credentials-fd <FD>`、`-h, --help`。
- **关联输入源**：`ethernet/monitor/{01-global.yaml,02-devices_config.csv,04-device-aliases.csv}` 及活动项目下的 `04-host-interfaces.csv`、`99-output-p2p/*-lldpq.dot`。
- **关联输出产物**：`<project>/99-output-monitor/ethernet/{eth-info,eth_spx-link,eth-status,issue-tracker}/` 及刷新后的 `/monitor/monitor.html`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 即使外层误以 `root` 手工调用 `sudo bash ethernet/monitor/cron.sh`，下游 `collector-cron.py` 也会自动识别代码树/项目属主 `<operator>` 并通过 `runuser` 降权切换回 `<operator>` 执行 SSH 与文件落盘，绝不把监控产物写成 `root` 属主阻塞常驻 worker；
  - 同一环境存在并发采集时由 `cron.lock` 保护互斥，不发生归档竞态覆盖。
- **排障要点**：
  - 日常定位采集耗时、单台身份失配（`[ETH0-MAC-MISMATCH]` / `[SN-MISMATCH]` / `[HOSTNAME-MISMATCH]`）或后处理状态，请直接查看项目监控日志及 [`monitor/collector-cron.md`](../../monitor/collector-cron.md) 的详细排障指南。
