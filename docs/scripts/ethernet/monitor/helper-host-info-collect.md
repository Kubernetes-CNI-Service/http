# `ethernet/monitor/helper-host-info-collect.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../README.md) ｜ [用户部署手册 user-manual.html](../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ethernet/monitor/helper-host-info-collect.py` 是满足 `AGENTS.md` **`helper-*` 辅助脚本三条窄例外规范**的**非 BCM 纳管 Linux 主机网卡 MAC、IPv4、Bond 主从关系与系统序列号只读辅助采集工具**。

- **定位与上下游衔接**：
  - 在集群中，由 NVIDIA Base Command Manager（BCM）纳管的 GPU/计算节点通过 `tools/bcm-device-sync.py` 自动增量同步至项目 `<project>/04-host-interfaces.csv`（标记 `source=bcm`）；而**未被 BCM 纳管的独立存储节点、CPU 管理节点或基础设施服务器**，则由现场工程师手工运行本脚本只读抓取标准 8 列 `source=manual` CSV 暂存文件，经人工审阅确认后合入 `04-host-interfaces.csv`；
  - 合入 `04-host-interfaces.csv` 后，`tools/bcm-device-sync.py` 在后续增量同步中**100% 原样保留所有 `source=manual` 行**，并由 `tools/lldp-analyze-tool/analyze_lldp.py` 与 `tools/topology_refresh.py` 消费该表定位交换机下行口错线与物理换线建议（`Fix_Group` / `Suggested_Action`）。
- **严格隔离承诺**：
  1. 仓库内没有任何其他生产脚本调用或 `import` 本脚本，本脚本仅导入 Python 标准库及 `tools/` 下纯标准库零写盘公共模块（`cli_args`、`device_identity`、`hostname_ranges`）；
  2. `-h` / `--help` 在任何文件或网络动作之前零副作用返回；
  3. **绝对拒绝写入 `DAY0-Prepare/` 或受管代码树内的任何文件**（仅输出至 `stdout` 或操作员指定的仓库外临时路径如 `/tmp/host-ifaces.csv`）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **一次只读探测还原主机物理口与 Linux Bond 拓扑**：在目标 Linux 主机上通过内联只读 Python 探针（`REMOTE_PROBE_PY`，每条子命令限时 `15s`）收集 `hostname -s`、`/sys/class/dmi/id/product_serial`、`ip -j -d link show` 与 `ip -j -4 addr show`（无 `ip -j` 环境自动回退只读扫描 `/sys/class/net/*/{address,master}`），无需在远端安装任何代理。
  2. **虚拟接口与脏占位符自动清洗**：自动剔除 `lo`、`docker*`、`virbr*`、`veth*`、`br-*`、`cni*`、`flannel*`、`cali*`、`tunl*`、`kube-ipvs*` 等容器/虚拟网桥接口及全零/广播 MAC，清洗 `To be filled by O.E.M.`、`Default string`、`0123456789` 等无效 DMI 序列号占位词。
  3. **与 `04-host-interfaces.csv` 同构的确定性输出**：输出固定 8 列（`source,hostname,sn,interface,mac,ip,bond_master,timestamp`），按「`bond*` 聚合口在前、物理成员口在后」字典序排列并固定 `source="manual"`。
- **运行环境**：可免密或交互 SSH 登录目标 Linux 服务器的运维终端，或直接在目标服务器本机使用 `--local` 运行。

## 3. 脚本自身架构与核心数据结构

1. **标准 8 列主机接口记录契约 `HOST_INTERFACES_COLUMNS`**：
   - 字段顺序固定为 `("source", "hostname", "sn", "interface", "mac", "ip", "bond_master", "timestamp")`；
   - `extract_host_interface_rows()` 负责将单机 JSON 原始探针载荷归一化为标准字典列表：对 `bond` 自身行将 `bond_master` 置空，对从属于聚合口的物理网卡填入对应 `bond0` 等主接口名。
2. **输出路径安全护栏**：
   - 若指定 `-o / --output <PATH>`，在发起任何采集前先解析目标真实路径，一旦检测到目标位于仓库根目录或 `DAY0-Prepare/` 项目目录内（尤其是试图直接覆写 `04-host-interfaces.csv`），立即报错阻断退出。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 零副作用参数解析与目标源归一化**：解析互斥/组合目标源（`--local` 本机、`--hosts` 逗号列表、`--hosts-file` 清单文件或 `--from-probe-json` 离线探针快照），配合 `--devices` 范围选择器过滤目标，并校验 `-o` 输出路径位于受管仓库之外。
2. **阶段 2 — 并发 SSH 只读探测（或本机/离线读取）**：通过 `ThreadPoolExecutor`（默认并发度可控，带 `--connect-timeout`）向 `user@host` 发起只读 SSH 执行 `python3 -c REMOTE_PROBE_PY`，汇总各主机的网卡与序列号 JSON。
3. **阶段 3 — 接口过滤、Bond 关联与格式化输出**：调用 `extract_host_interface_rows()` 清洗虚拟网卡与占位序列号，按 `--json` 输出结构化对象或默认输出带表头的 CSV（加 `--no-header` 可省去表头以便追加合并）。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `--local`：直接采集当前本机网卡与序列号（免 SSH）；
  - `--hosts <HOST1,HOST2,...>` / `--hosts-file <FILE>` / `--from-probe-json <FILE>`：指定远端主机列表（例如 `192.0.2.61,192.0.2.62`）或离线探针 JSON；
  - `--devices <EXPR>`：使用主机名范围表达式进一步过滤目标；
  - `--user <USER>`、`--port <PORT>`、`--connect-timeout <SEC>`、`--jobs <N>`：SSH 连接与并发控制；
  - `-o, --output <OUTSIDE_FILE>`：写入仓库外部的临时文件（省略时输出到 `stdout`）；
  - `--no-header`：CSV 模式下省略首行表头；
  - `--json`：输出 JSON 格式结果；
  - `-h, --help`：零副作用打印帮助并退出 `0`。
- **输入源**：目标 Linux 主机的 `/sys/class/dmi/id/product_serial`、内核网络接口状态（只读）。
- **输出产物**：`stdout` 或外部临时 CSV 文件（人工核对无误后手工追加至 `<project>/04-host-interfaces.csv`，并运行 `python3 -B tools/topology_refresh.py -p <project>` 秒级刷新核线报告）。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 远端与本机均只读查询网络接口与 DMI 信息，不加载内核模块、不修改任何网卡状态、不触碰项目受管文件；
  - 单台主机不可达或 `/sys/class/dmi/id/product_serial` 无普通用户读权限（此时 `sn` 安全留空）不会中断其余主机采集。
- **排障要点**：
  - 若采集结果中 `sn` 为空，通常是因为普通 SSH 用户在目标内核上无权读取 `/sys/class/dmi/id/product_serial`，可改用具备读取权限的运维账户连接；
  - 将审核后的记录并入 `04-host-interfaces.csv` 时，请保持 `source` 列为 `manual`，以防被后续 `bcm-device-sync.py` 增量同步当作陈旧 `bcm` 记录清理。
