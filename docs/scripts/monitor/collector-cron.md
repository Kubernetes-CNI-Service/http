# `monitor/collector-cron.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`monitor/collector-cron.py` 是四网监控体系的**统一采集、身份核验、归档保留与后处理总编排器**。它完整收编了 Ethernet（ETH、Eth_SPX、AIR、BCM）、SPX（交换机和 Minerva）、InfiniBand（`IB` + `IBL` + `UFM` 全量观测）与 NVLink（`NV` + `NVL`）四个网络的全部采集状态机。

- **上游调用方**：
  - **常驻守护进程 `monitor/switch-collection-worker.py`**：通过 `--worker-context-fd` 与 `--preheld-lock-fd` 驱动周期性或 Web 即时请求采集；
  - **四网 `cron.sh` 兼容转发壳**：[`ethernet/monitor/cron.sh`](../ethernet/monitor/cron.md)、[SPX 入口](../spectrumX/monitor/cron.md)、`infiniband/monitor/cron.sh`、`nvlink/monitor/cron.sh` 均通过 `exec` 转发至本脚本；
  - **[`infiniband/bringup/bringup.py`](../infiniband/bringup/bringup.md) & `DAY0-Prepare/12-ztp-monitor.py`**：在开局/升级收尾后触发首轮采集验收；
  - **操作员人工 CLI**：支持全网采集或通过 `--devices <expr>` 对指定 1～N 台设备做秒级局部重采。
- **下游调用与数据消费链路**：
  - **远端设备侧探针**：向交换机与主备 UFM 投递对应网络目录下的只读采集脚本（`sw-info.sh`、`sw-link.sh`、`bcm-info.sh`、`minerva-info.sh`、`ufm-info.sh` + `tools/ufm_rest_snapshot.py`、`nvsw-info.sh`、`nvsw-link.sh`）；
  - **后处理与状态聚合**：调用 `ethernet/monitor/post-collect.py` / `infiniband/monitor/post-collect.py`（核线分析与 `latest-b.json` 发布）、[`monitor/issue-tracker/switch-status.py`](issue-tracker/switch-status.md)（设备健康历史与异常行生成）、[`monitor/generate-monitor-html.py`](generate-monitor-html.md)（渲染 `/monitor/monitor.html`）以及在满足全量条件时按 `publish_every_cycles` 触发 [`monitor/issue-tracker/issue-tracker-sync.py`](issue-tracker/issue-tracker-sync.md)。

`ufm_slow` 回执携带 `bound_link_seq` 和 `attempt_seq` 两个整数。Worker 核对两者以及目标数、成功数和失败数，拒绝过期或计数不一致的回执。

## 2. 核心职责、运行环境与适用场景

独立计算网可执行 `python3 monitor/collector-cron.py --network spx --category device`。BCM 和 Minerva 分别使用 root SSH 身份从目标取回本机快照。管理接口的客户端证书与 SSH 身份分开维护。两网链路分别存入 `ethernet/eth_spx-link` 与 `spectrumX/spx-link`。

- **解决的核心工程问题**：
  1. **`COL-ID-GUARD` 采集期统一身份防串写核验（含 `FB13` `M2` + `M5` 深度加固）**：
     - **交换机与 UFM 三级身份铁律**：① CSV 填了 `eth0_mac` 则强核验实机管理口 MAC（失配记 `[ETH0-MAC-MISMATCH][ERROR]` 跳过该台）；② 填了 `sn` 则强核验实机硬件序列号（失配或未读出有效序列号记 `[SN-MISMATCH][ERROR]` 跳过该台；双填须 `MAC + SN` 同时匹配）；③ 纯监控免抄码模式（`eth0_mac` 与 `sn` 均留空）核验实机短主机名与 CSV 短名一致（失配记 `[HOSTNAME-MISMATCH][ERROR]` 跳过该台）；
     - **DHCP 租约过渡地址静态 `SN` 继承（`FB13-M5`）**：在 `prepare_ssh_host_resilient` 韧性连接准备阶段，当设备命中 `dhcp-lease-transition` 动态过渡地址时，若 CSV 为该设备配置了静态 `sn`，**继续严格核验实机硬件 `SN` 与静态 `sn` 一致**，绝不在动态 MAC 匹配后漏检静态 `SN`（失败时禁止写入密钥、禁止进入采集列表，其余健康设备继续运行）；
     - **UFM 严格权威头部身份提取与 `nohup` 前 VIP 持有人核验（`FB13-M2`）**：`_extract_ufm_remote_identities()` **仅采信明确的本机身份头部与受控命令回显块**（`Device:`、`Short Host:`、`(vip_)short_hostname=`、`(vip_)serial=` 以及 `# Execute Command: hostname [-s]` / `dmidecode -s system-serial-number`），**严禁把集群状态或日志正文里出现的对端主机名收入身份集合**，且当头部自身出现身份冲突时直接拒绝；在 UFM HA 路径向 VIP 部署并启动后台 `nohup ufm-info.sh` 之前，先在 VIP 上核定当前真实持有人与候选节点唯一匹配，彻底杜绝 HA 故障切换窗口把 `ufm02` 快照错打进 `ufm01.info` 归档包。
  2. **六路交换机异步触发 + `15s/10s` 快速取回 + UFM 全量观测归档（`OBS-1`）**：远端后台异步启动采集后，首等 `15s` 即按 `10s` 间隔轮询取回已完结设备（UFM `ibdiagnet` 按上轮结果独立调整超时并支持连续失败退避与 `iblinkinfo` 回退）；活动主 UFM 同时只读拉取 6 类 UFM REST JSON、两路 Telemetry CSV（`9001`/`9002`）及 4 份核心日志有界脱敏尾部（`<= 256 KiB`/文件）归入 `ufm-info/*.tar.gz` 的 `ufm-obs/`。
  3. **局部快速重采（`--devices`）与在线工单关单硬隔离**：指定 `--devices` 时仅连接目标子集并在归档 `collection.json` 标记 `subset: true`，前端大盘平滑合并展示，同时**硬性禁止局部轮次触发 `issue-tracker-sync.py`**，防止子集归档把未采设备在线工单误判关单。
- **运行环境**：Ubuntu Native 管理服务器或 Ubuntu 24.04 通用 Docker 容器内部（若以 `root` 启动会自动经 `operator_identity.py` + `runuser` 切换至代码树属主 `<operator>` 执行）。

## 3. 脚本自身架构与核心数据结构

1. **十二大能力域模块化编排器**：
   - 内聚封装操作员降权自切换与 `cron.lock` 互斥、冻结清单解析（过滤正在由 `bringup_state` 升级中的设备免受干扰）、一次性 `--credentials-fd` / `SSH_ASKPASS` 私有通道、六路交换机并发触发与取回、完整 UFM HA/VIP/`ibdiagnet` 状态机、不可变 `collection.json` 与 `plans/` 归档、`168h`（`RETAIN_DAYS=8`）滚动保留与 `log_rotation.py`（`10 MiB` × 7）、`.report-writer.lock` 读写锁协同以及尾行标准 `[HTTP_ZTP_TASK_RESULT]` JSON 协议输出。
2. **归档与元数据契约**：
   - 每轮产出 `<YYYYMMDD-HHMM>-{prod,air}.tar.gz`（内含各设备 `<hostname>.info` 与包含 `subset`、`planned_devices`、`scope`、`run_id` 的 `collection.json`）及链路汇总 CSV。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 入口识别、操作员身份对齐与 `cron.lock` 获取**：从 `--network` 或 `--entry-path` 确定网络通道（`ethernet` / `spx` / `infiniband` / `nvlink`），对齐 `<operator>` 身份并获取网络专属 `cron.lock`。
2. **阶段 2 — 目标清单构建与韧性 SSH/身份预检**：加载对应网络 CSV（IB 通道同时纳管 `ib` 交换机与 `server_ufm`），应用 `--scope`、`--device-type`、`--devices` 过滤并避让活跃 bringup 设备；并行探测可达性并执行 **`COL-ID-GUARD`（含过渡路径静态 `SN` 校验）**，失配单机记录明确错误并剔除出本轮列表。
3. **阶段 3 — 远端脚本投递与异步轮询取回**：
   - 交换机侧并发部署探针脚本、异步启动并按 `15s` 首等 + `10s` 轮询取回结果，打包为 `.tar.gz` 与链路 CSV；
   - UFM 侧（`infiniband` 通道）执行双机 `ufm-info.sh`、VIP 持有人前置权威头部核验、HA 状态采集、主节点 `ufm-obs/`（REST + Telemetry + 日志尾部）及 `ibdiagnet` 采集，归档前二次校验头部身份严防串包。
4. **阶段 4 — 持 `.report-writer.lock` 后处理、页面刷新与条件同步**：调用 `post-collect.py`、`switch-status.py` 与 `generate-monitor-html.py`，执行 `8` 天超龄归档清理；仅在全量合格生产轮次且达到 `publish_every_cycles` 步长时触发 `issue-tracker-sync.py`，最后输出 `[HTTP_ZTP_TASK_RESULT]` 结构化回执。

默认 IB 轮次并行启动 UFM 与交换机，交换机内部仍按 sw-info、sw-link 顺序。ibdiagnet 初始上限 900 秒，成功后取实际耗时的 1.5 倍并向上取整到分钟，限制在 900 至 3600 秒。退出码 124 或 137 加 300 秒，其他异常与 iblinkinfo 保持上次上限。首查默认 300 秒，有记录后取上次成功耗时的 80% 向上取整，限制为 60 至 300 秒。随后每 30 秒轮询，管理端等待上限比执行上限长 120 秒。Worker 默认 4200 秒。

普通 UFM 快照经身份核验且归档成功后，管理端按别名映射到规划名，在同项目 `04-host-interfaces.csv` 中用 `source=ufm` 登记物理端口。排除虚拟接口、IPoIB、HA VIP 和内部 idrac。仅从本机 `ipmitool lan print 1` 的 MAC Address 行登记 mgmt。已有相同值跳过，不一致保留原值并告警。不会额外登录或补采。生成页面和查看历史归档不写接口表。

## 5. 命令行参数、输入源与输出产物契约

- **公开命令行参数**：
  - `--network ethernet|spx|infiniband|nvlink`：显式指定采集网络（经各目录 `cron.sh` 调用时由 `--entry-path` 自动推导）；
  - `--scope prod|air|auto`、`--prod`、`--air`：目标环境范围；
  - `--category all|device|link|ufm_slow` 选择本轮任务。默认 `all`，Auto 分别使用 `device` 和 `link`，UFM 独立扫描用 `ufm_slow`。
  - `--device-type <TYPE>`：收窄设备子类型（如在 `infiniband` 通道仅采 `ib` 或 `server_ufm`）；
  - `--devices <EXPR>`：主机名选择器局部快速重采（如 `nvl-sw-01,nvl-sw-02`）；
  - `--wait-lock`：遇 `cron.lock` 忙碌时等待而非立即退出；
  - `--credentials-fd <FD>`：从已打开文件描述符单次读取 JSON 凭据并立即关闭。
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,eth.csv,ib.csv,nvsw.csv,bcm.csv,spx.csv,minerva.csv,04-device-aliases.csv,04-host-interfaces.csv}`、`99-output-p2p/` 拓扑基准及各网络采集探针脚本。
- **输出产物**：`<project>/99-output-monitor/{ethernet,infiniband,nvlink}/` 下的 `*-info/*.tar.gz`、`*-link/*.{tar.gz,csv}`、`ufm-ibdiagnet/*`、`*-status/*` 及更新后的 `/monitor/monitor.html`。

### v3.1.28 清单和输出选择

`11-load.py` 用项目总表 `02-devices_config.csv` 生成六张分类表。管理员直接改动总表后，在仓库根执行以下命令刷新当前活动项目。自动更新总表的维护流程会同步刷新分类表。

```bash
python3 -B DAY0-Prepare/devices-classify.py
```

| 任务目录 | 分类表 | 实际目标 | 默认输出 |
| --- | --- | --- | --- |
| `ethernet/monitor` | `eth.csv`、`bcm.csv` | Device 采集 ETH 和 BCM，Link 仅 eth_spx，AIR 遵循发布范围 | `project-files/99-output-monitor/ethernet/` |
| `spectrumX/monitor` | `spx.csv`、`minerva.csv` | Device 采集计算网交换机和 Minerva，Link 只采集交换机 | `project-files/99-output-monitor/spectrumX/` |
| `infiniband/monitor` | `ib.csv` | IB 交换机。UFM 任务单列 | `project-files/99-output-monitor/infiniband/` |
| `nvlink/monitor` | `nvsw.csv` | NVSwitch | `project-files/99-output-monitor/nvlink/` |

各入口逐项选择文件与输出目录。优先采用本级已有的独立普通文件和实际输出目录，缺项再走 `project-files/`。原有受管链接按项目入口处理。子集清单须通过当前项目总表与发布范围校验。错误、空表、越界或异项目应先修正，避免误采全网。升级目录的局部清单不影响四网监控。只在项目内维护总表，测试小范围采集优先用 `--devices`。

`eth_jump` 只供初始化使用。交换机采集继续直连，UFM 和跳板均不计入交换机数量。有效 UFM 归档在确认所属项目后，可把接口信息合并到项目 `04-host-interfaces.csv`。该动作不改设备总表。

### v3.1.28 手动和 Auto 运行观察

在 Switch Status 的进度区展开当前任务，查看触发方式、类别、状态、开始时间、各网计划、成功、失败、剩余、当前阶段、耗时和更新时间。查看日志时使用页面显示的部署服务器实际路径。以下命令适用于默认入口。

```bash
cd /srv/http-ztp
sudo tail -n 30 -F ethernet/monitor/cronjob.log infiniband/monitor/cronjob.log nvlink/monitor/cronjob.log
```

单次 Backup 和 Auto Config 共用下面的实时日志。已发布批次保持其内部 `backup.log`、`diff.log` 以及独立的清理策略。

```bash
cd /srv/http-ztp
sudo tail -n 30 -F monitor/status/yaml-backup.log
```

计划阶段退出码为 0 仅表示已生成目标。登录通过、文件暂存都不能证明本轮完成。剩余等于计划减去成功和失败，同一台设备只计一次。以最终 `[HTTP_ZTP_TASK_RESULT]` 回执和发布结果为准。启动即失败时先看页面原因，再查 `monitor/status/switch-collection.log`。

手动全量采集由 IB 分支发起一轮 UFM 扫描。Auto Link 可独立调度 UFM。扫描忙碌跳过不会新增连续失败次数。ETH 验证归档和计划后先更新设备状态，后台核线成功且有新报告时再刷新页面。核对设备时看 Collection，核对布线时看相应验证报告的时间。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 单台交换机或 UFM 离线、SSH 超时或触发 `COL-ID-GUARD` 身份拦截时，**严格限制在单机粒度报错跳过，绝不中断同轮其余数百台健康设备的正常采集与页面刷新**；
  - `ufm_discard()` 删除不合格临时文件前强制校验路径位于 `ufm-info/` 或 `ufm-ibdiagnet/` 子目录内且不含 `..`，杜绝越界删除。
- **排障要点**：
  - 看到 `[ETH0-MAC-MISMATCH]` / `[SN-MISMATCH]` / `[HOSTNAME-MISMATCH]` 时，说明该管理 IP 背后的物理设备与 CSV 台账不一致；若为正常 RMA 换机，请运行 `sudo python3 -B tools/device_lifecycle.py replace --devices <fqdn> -p <project> --apply` 后再用 `collector-cron.py --network <net> --scope prod --devices <fqdn>` 单台快速复验。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
