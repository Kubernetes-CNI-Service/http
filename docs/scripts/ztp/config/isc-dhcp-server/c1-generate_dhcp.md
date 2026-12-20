# `ztp/config/isc-dhcp-server/c1-generate_dhcp.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/config/isc-dhcp-server/c1-generate_dhcp.py` 是 ZTP 网络引导层的**ISC-DHCP 配置、分家族固定/过渡 Host 声明、六项客户端指纹日志模板及 `dhcp-release-manifest.json` 权威子清单编译器**。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在每次正式发布与 `--diff` 预览中，通过 `--candidate-dir` + `--preserve-input-csv`（以及 `--inventory-output` 派生清单模式）在项目私有 `0700` 候选目录生成完整五件套，经 `dhcpd -t` 语法校验与单 IP 租约冲突门禁（`ztp/tools/dhcp_lease_audit.py`）通过后才原子切换至运行态；
  - **`tools/device_lifecycle.py`**：在 DOA/RMA 换机（含双管理口 `eth0`/`eth1` 增删与 `transit_dynamic` 过渡动态策略保持，`FB13` `N5/N6`）时复用同一套接口规划、分族 `counts` 统计与子清单签名逻辑。
- **下游消费方**：
  - **ISC-DHCP 服务（`isc-dhcp-server`）**：加载生成的 `dhcpd.conf` 及其 `include` 的 `dhcpd_{eth,ib,nvl}.hosts` 响应交换机 DHCP DORA 请求并输出结构化指纹日志；
  - **`DAY0-Prepare/12-ztp-monitor.py` & `ztp/tools/ztp_event_timeline.py`**：解析 `dhcpd.conf` 定制日志模板输出的 Option `12/43/60/61/77/93` 字段，构建单机 ZTP 六阶段时间线与未认领请求队列（Unassociated Requests）；
  - **[`ztp/manual-ztp.py`](../../manual-ztp.md) & `tools/http-doctor.py`**：读取 `dhcp-release-manifest.json` 校验设备固定保留、地址池余量与发布代次一致性。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **多厂商客户端精确 Option 引导分流**：
     - 识别 Cumulus 交换机（Option 60）下发 Option 239 `cumulus-provision-url`（当 `01-global.yaml` 中独立 `spx` 系统镜像版本与 `eth` 不同时，自动为 `type=spx` 设备分流至专属 `ztp-bootstrap_spx_{oob,oobofoob}.sh`）；
     - 识别 NVOS 交换机（Option 61 / Option 77）下发 Option 67 ZTP 引导 URL（原生支持纯硬件 `SN` Option 61 `dhcp-client-identifier` 固定保留与纯动态地址池引导）；
     - 对未知非交换机客户端仅在允许范围内分配地址，**绝不误发交换机重装引导 URL**。
  2. **安全有界的六项 DHCP Option 指纹日志合同（`FB10-D3`）**：在 `dhcpd.conf` 中生成统一安全转义与单字段 `<= 128B` 截断的 `on commit / expiry / release` 日志表达式，同源记录 Option `12`（`host-name`）、`43`、`60`（`vendor-class-identifier`）、`61`（原始十六进制与安全 ASCII 归一化 `SN`）、`77`（`user-class`）与 `93`（client arch）。
  3. **固定保留（`fixed`）与非服务子网过渡动态（`transit_dynamic`）精确区分**：对位于受管 DHCP 子网内的 `eth0` / `eth1` 生成 `fixed-address` 静态保留；对规划管理 IP 位于当前 DHCP 服务子网之外的设备自动标记为 `transit_dynamic`（仅声明硬件身份或走过渡池引导，不生成非法跨网段 `fixed-address`），并在 `dhcp-release-manifest.json` 中完整记录 `planned_ip`、`fixed_address`、`dhcp_assignment` 与 `counts` 分族统计。
- **运行环境**：macOS / Linux 工作站、Ubuntu Native 管理服务器或通用 Docker 容器内部（本脚本仅写项目候选文件，绝不直接改写 `/etc/dhcp`）。

## 3. 脚本自身架构与核心数据结构

1. **三表交叉校验模型**：
   - `load_project_global()`：校验 `01-global.yaml` 的 `ztp_url_prefix`、`http.address/port`、`dhcp-server.status` 与 `ztp.status`（拦截 `DHCP disabled + ZTP enabled` 非法组合，支持 `HTTP_EXPECTED_GLOBAL_SHA256` 父进程权威锁死）；
   - 子网表解析（`02-dhcp-subnet_config.csv`）：解析 `shared-network`、子网掩码、网关、动态 `range` 与各网段 Service IP；
   - 表头感知设备清单（`02-devices_config.csv` + 可选 `p2p-air.json`）：按表头名解析任意单值列位置的 `sn` 与双管理口 `eth0`/`eth1`，自动过滤 `server` / `server_mgmt` / `server_ufm` 行。
2. **五件套输出与 `dhcp-release-manifest.json` 结构**：
   - 五份核心产物：`dhcpd.conf`、`dhcpd_eth.hosts`（含 `eth`/`eth_spx`/`spx`/`air`/`eth_jump`）、`dhcpd_ib.hosts`（`ib`）、`dhcpd_nvl.hosts`（`nvl`）以及绑定全部输入输出 SHA-256、接口分配策略明细与分族 `counts` 的 `dhcp-release-manifest.json`。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 模式与安全边界核验**：解析 `--deployment-scope`、`--switch`、`--candidate-dir`、`--inventory-output`、`--inventory-only`、`--preserve-input-csv`；若指定 `--candidate-dir`，强制核验目标为项目 `99-output-dhcp/` 下预建为空的 `0700` `.load-dhcp-candidate-*` 真实目录。
2. **阶段 2 — 全局策略、子网表与设备表联合校验**：校验所有 IPv4、掩码、网关、MAC、硬件 `SN` 格式与跨行唯一性；若存在 `p2p-air.json` 且范围包含 AIR，合并派生 AIR 节点清单（`--inventory-only` 模式在此原子写出 `0600` 派生 CSV 后直接返回）。
3. **阶段 3 — 接口级 DHCP 分配策略规划（`plan_dhcp_assignments`）**：逐台评估 `eth0` 与 `eth1` 所属子网，判定 `fixed`、`transit_dynamic`、纯 `SN`（Option 61 匹配）或 `identity_pending`，汇总精确的分族声明计数 `counts`。
4. **阶段 4 — 渲染 `dhcpd.conf`（含六项 Option 指纹日志）与三份分族 `.hosts`**：生成标准 ISC-DHCP 语法块与子网池配置，为每条合格主机接口写出 `host` 声明。
5. **阶段 5 — 原子写出五件套与 `dhcp-release-manifest.json`**：通过临时文件 + `os.replace()` 原子落盘并重算各文件字节摘要写入子清单。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `-y`：非交互自动确认；
  - `--deployment-scope all|prod|air`：控制生成 Host 范围（`shared-network`/`subnet` 声明保持完整管理网络合同）；
  - `--switch eth|ib|nvl`：仅保留指定交换机家族的 Host 条目；
  - `--candidate-dir <ABS_DIR>`：供 `11-load.py` 使用的私有候选生成目录；
  - `--inventory-output <ABS_CSV>`、`--inventory-only`：安全派生合入 AIR 行的临时 `0600` 清单而不触碰客户源 CSV；
  - `--preserve-input-csv`：禁止向输入 `02-devices_config.csv` 执行任何回写。
- **输入源**：`01-global.yaml`、`02-dhcp-subnet_config.csv`、`02-devices_config.csv` 及可选 `p2p-air.json`。
- **输出产物**：候选或脚本目录下的 `dhcpd.conf`、`dhcpd_eth.hosts`、`dhcpd_ib.hosts`、`dhcpd_nvl.hosts` 与 `dhcp-release-manifest.json`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 本脚本绝不直接触碰宿主机 `/etc/dhcp/` 或重启 `isc-dhcp-server`，独立运行仅用于候选配置预览；生产生效必须经过 `DAY0-Prepare/11-load.py` 或 `tools/device_lifecycle.py` 的 `dhcpd -t` 校验与活跃租约冲突门禁；
  - 所有注入 `dhcpd.conf` 的主机名、URL 前缀与序列号均经过严格白名单正则（`_SAFE_DHCP_NAME_RE`、`validate_ztp_url_prefix`）校验，彻底阻断 DHCP 配置注入风险。
- **排障要点**：
  - 若纯 `SN` Cumulus 设备未生成静态 `host` 保留属预期设计（`_is_host_declared` 仅对 `ib`/`nvl` 生成 Option 61 ASCII `SN` 静态 `host` 块，Cumulus 纯 `SN` 设备先从动态池取址拉取 `ztp-bootstrap.sh`，再在 bootstrap 内用实机 DMI/EEPROM `SN` 拉取 `sn-<SN>.yaml` 应用固定管理 IP）。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
