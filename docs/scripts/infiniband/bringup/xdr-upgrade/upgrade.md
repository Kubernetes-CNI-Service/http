# `infiniband/bringup/xdr-upgrade/upgrade.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infiniband/bringup/xdr-upgrade/upgrade.py` 是面向 XDR InfiniBand 交换机（`type=ib`）与 GB200 NVLink 交换机（`type=nvl`）的**车队级（Fleet Engine v2）多跳 OS、BIOS 与 CPLD 金丝雀受控升级引擎**。它同时也是 NVLink 升级软链入口 [`nvlink/bringup/upgrade/upgrade.py`](../../../nvlink/bringup/upgrade/upgrade.md) 的唯一真实源码。

- **上游调用方**：
  - **[`infiniband/bringup/bringup.py`](../bringup.md)**：在一站式编排的 `os`、`bios`、`cpld` 阶段按需调用本引擎（`--plan` 预检与 `--upgrade` 执行）；
  - **运维工程师 CLI**：在管理服务器或受支持开发机上独立执行升级路线预览（默认 `--plan`）或正式批量升级（`--upgrade`）。
- **下游核心组件与环境依赖**：
  - **锁定哈希专用运行虚拟环境**：自动审计并切换至 `~/.venvs/http/ibsw-upgrade`（由 `infra/deps.py install --target venv-ibsw-upgrade` 离线或在线安装，校验 `SSH_RUNTIME_PINS` 与 `PyYAML` 精确版本及目录 `uid/mode` 安全性）；
  - **车队调度与设备驱动库**：`tools/fleet_engine.py`、`tools/fleet_ssh.py`、`tools/ibsw_device.py`、`tools/ibsw_upgrade_contract.py`、`tools/ibsw_upgrade_component.py` 以及远端受控执行脚本 `infiniband/bringup/xdr-upgrade/upgrade-component.sh`；
  - **本机实例互斥**：与 [`initial-setup.py`](../xdr-initial-setup/initial-setup.md) 共用 `/tmp/http-ib-bringup.runtime.lock` 非阻塞内核锁（冲突时返回退出码 `75`）。

若输入 YAML 语法有误，`--json` 仅报告错误类型及定位信息，避免回显可能含有凭据的原文。请在受控环境中按提示核对源文件。

显式路径优先。手工限定范围时，在操作目录放置经总表校验的对应 CSV。缺项从 project-files 读同名分类表。不要删除或覆写项目总表及其兼容链接。分类脚本仅把本网络管理上联在分类副本中标为 eth_jump。管理连接由 P2P 决定，支持别名，NVSwitch 还可使用项目机柜模板。初始化按跳板规则登录，--direct-access 指定直连。常规升级和采集直接连接目标设备。

预检先读取设备状态，按实际升级路线选择所需镜像。可先作只读版本比较。只要部署服务器提供同名 .sha256，目标端在使用复用或新传输镜像前必须校验。缺少校验文件保留原传输检查。校验失败时停止当前设备升级，核实源文件、目标文件和传输记录。指定 --skip-canary 时进度显示 canary=SKIPPED。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **批准路径多跳升级与金丝雀（Canary）先验放行**：严格按 `01-global.yaml` 中 `switches[].ib.upgrade` 声明的目标版本、批准中间跳（含 `alternatives` 候选跳）推导每台交换机的 `os -> bios -> cpld` 升级计划；未传 `--skip-canary` 时先抽取首台健康金丝雀跑通完整升级与重启复验（写入 `canary-routes.jsonl`），金丝雀成功后才向车队其余批次放量。
  2. **带宽感知智能分发（`<10G` 按跳板分组接力 vs `>=10G` 错峰直拉）**：管理端出口低于 `10G` 时按关联以太网 OOB Leaf 自动编排首跳交换机从 HTTP 拉包校验 SHA-256、组内同叶其余交换机并发 SCP 接力拉取；`>=10G` 时采用有界窗口错峰 HTTP 直拉（亦支持 `--push` 管理端主动推送模式），所有安装包均在交换机 `/home/admin` 完成大小与 SHA-256 二次核验后才允许安装。
  3. **`BIOS_AUTO` 卸载旧镜像前四字段无条件复读保护（`FB8/FB9-N1`）**：针对无独立 BMC、随 NVOS 系统镜像内置固件自动升级 BIOS 的交换机，`upgrade-component.sh` 在卸载备用槽旧镜像释放空间前，**无条件重新执行 `nv show system image` 实时复读当前运行槽、备用槽及精确版本四字段并与 `UNINSTALL_APPROVED` 许可比对**：若备用槽已空则安全跳过；若出现任何槽位或版本漂移则立即零卸载、零重启安全退出，彻底杜绝误删当前运行分区。
  4. **双队列重启探针追踪**：通过独立的探测工作线程池顺序验证 `ICMP ping -> TCP/22 -> SSH Linux boot_id 更新 -> nvued 就绪 -> nv show system version / firmware 达标`，精准区分正常重启收敛与卡死故障。
- **运行环境**：已安装 `~/.venvs/http/ibsw-upgrade` 的 Ubuntu Native 管理服务器或受支持开发工作站。

## 3. 脚本自身架构与核心数据结构

1. **自审计虚拟环境重执行器 `_audited_runtime_venv()` & `_reexec_in_runtime_venv()`**：
   - 在执行实质连接前核查虚拟环境从家目录到 `site-packages` 每一级目录均属于当前 UID 或 `root` 且无组/其他用户写权限（防止不可信目录代码注入）；若当前系统 Python 缺少固定版本 SSH 库则自动 `os.execve`（携带 `--credentials-fd` 时通过安全子进程传递单个管道 FD）切换至合规 venv 执行一次。
2. **三池车队状态机（`check_workers` / `upgrade_workers` / `probe_workers`）**：
   - 将只读预检、文件暂存/组件安装、重启后存活探测解耦为三组有界并发队列，辅以全局 `--in-flight` 在途升级台数上限控制机房爆炸半径；
   - 支持纯 `SN`、纯 `MAC` 与 `MAC+SN` 双填身份强核验（通过 `nv show platform` 实测硬件序列号与管理口 MAC），失配或设备硬件不健康（未加 `--allow-unhealthy`）均在暂存写入前拦截。
3. **升级日志与凭证回滚保护**：
   - 运行目录 `<project>/99-output-ib_nvl/bringup/xdr-upgrade-logs/<run_id>/`，记录锁定的运行时包清单、每台设备的 `access-backup.json` / `authorized_keys.before`（保障密码转临时密钥引导可回溯）、各阶段命令回执与最终 JSON 汇总。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — CLI 解析、venv 自审计与主机实例锁获取**：校验参数合法性（错误返回退出码 `2`），确保运行在锁定的 `ibsw-upgrade` 环境并获取 `/tmp/http-ib-bringup.runtime.lock`。
2. **阶段 2 — 策略、镜像包与拓扑分组加载**：读取 `01-global.yaml`（属于 `independent_ops_sha256` 豁免域，改升级版本无需重跑 `11-load.py`）、`ib.csv`、`02-devices_config.csv` 与 `p2p.xlsx`，核验本地 `image/` 与 `firmware/` 中所有声明包的大小与 SHA-256。
3. **阶段 3 — 并行只读预检与计划生成（默认 `--plan` 终点）**：登录所有目标交换机采集当前 OS、BIOS、CPLD、SSD 版本与系统健康态，校验硬件 `MAC`/`SN`；若未指定 `--upgrade`，完整打印升级路线、接力分组与阻断问题后零写退出。
4. **阶段 4 — 口令预验、金丝雀验证与分批滚动升级（`--upgrade`）**：对需要口令的操作先通过单次零写入登录验证密码正确（最多允许 3 次重试，防批量刷爆账户锁定）；随后按 `os -> bios -> cpld`（IB CPLD 采用 `BURN + REFRESH` 包流程）经金丝雀验证后滚动升级并实时复核新版本。

## 5. 命令行参数、输入源与输出产物契约

- **核心命令行参数**：
  - `--plan`（默认只读规划） | `--upgrade`（正式执行升级）、`-y, --yes`、`--json`、`--version`；
  - `--project-dir` / `--project`、`--devices <EXPR>`、`--device-type ib|nvl`、`--devices-file` / `--ib-csv`、`--global-file`、`--p2p`、`--package-dir`、`--local-dir`；
  - `--all-components`、`--skip-canary`、`--allow-unhealthy`；
  - `--method http|scp`、`--push`、`--server-link`、`--in-flight`、`--check-workers`、`--upgrade-workers`、`--probe-workers`、`--relay-fanout`（`1..8`）、`--relay-transfers`、`--progress-seconds`；
  - `--user`、`--identity`、`--management-public-key`、`--password`、`--credentials-fd <FD>`、`--known-hosts`、`--pin-unknown-host-keys`、`--refresh-host-key <SWITCH>`、`--mgmt-server`（例如 `--mgmt-server 192.0.2.10`）、`--mgmt-user`、`--mgmt-port`、`--scp-known-hosts`；禁用参数缩写且拒绝已退役 `-v` / `--verbose`（退出码 `2`）。
- **输入源**：`01-global.yaml`、`ib.csv`、`02-devices_config.csv`、`p2p.xlsx`、`image/*`、`firmware/*`。
- **输出产物**：`<project>/99-output-ib_nvl/bringup/xdr-upgrade-logs/<run_id>/` 及跨轮次金丝雀证明 `canary-routes.jsonl`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 首次出现的未知 SSH 主机密钥默认拒绝连接，需显式传 `--pin-unknown-host-keys` 首次注册；单台换机或重装后密钥变更需单独运行 `--refresh-host-key <switch>` 定点刷新；
  - 任一组件预检不健康或不在批准升级起始版本集合内时，仅精确挂起受影响设备/组件并给出原因码，绝不强行跨跳盲升。
- **幂等性与排障要点**：
  - 已处于目标版本的交换机在 `--plan` 与 `--upgrade` 中均判定无需动作零写跳过；已成功暂存到 `/home/admin` 且 SHA-256 匹配的安装包在中断续跑时直接复用不重复传输；
  - 关于 GB200 NVLink 交换机（`type=nvl`）软链入口的 `Intra-Rack` 1 拖 8 单层接力、`CPLD1` 整组更新与 `readonly-firmware.json` 台账，请参见 [`nvlink/bringup/upgrade/upgrade.md`](../../../nvlink/bringup/upgrade/upgrade.md)。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
