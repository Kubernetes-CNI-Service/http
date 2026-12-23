# `tools/helper-nv-verify.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/helper-nv-verify.py` 是面向现场管理服务器的 **只读 NVUE 命令集双格式（文本 vs `-o json`）对账、耗时基准与批量替代命令实机探针验证脚本**（纳入完整 direct / workflow 自动化单测与 `REAL_ENVIRONMENT.md` 真机卡治理，不适用 `helper-*` 无测试窄例外）。默认仅执行纯 NVUE 只读查询命令（非 NV 探针须显式传 `--allow-non-nv-probes` 放行），用于在真机环境验证 Cumulus（ETH / SPX）、NVOS InfiniBand 与 NVOS NVLink 交换机的采集命令等价性、并发墙钟耗时以及单次批量命令替代逐口查询的可行性，不修改任何受管项目文件或运行台账。

- **上游触发方**：驻场或研发工程师人工 CLI 执行（不被任何自动部署、监控或 `11-load.py` 脚本调用或导入）。
- **输入来源**：显式指定的设备参数（`--cumulus` / `--ib` / `--nvlink`）、`--csv <02-devices_config.csv>` 只读设备表，或 `--replay <capture-dir>` 离线采集包。
- **输出产物**：写入用户指定独立目录（默认 `./nv-full-evidence/`，不触碰项目 `99-output-*` 或配置表），纯标准库实现。

## 2. 核心职责、运行环境与适用场景

- **双格式全字段对账（`verify` 模式）**：在同一台交换机上成对执行传统 NV 文本命令与候选 `-o json` 命令（偶数轮反转顺序消除缓存偏置），逐字段核验设备信息与端口指标的一致性。
- **A/B 车队耗时基准对比（`compare` / `legacy` / `candidate` 模式）**：从 CSV 只读筛选交换机（自动跳过 `server` / `server_ufm` / `air`），通过单机 SSH `ControlMaster` 复用连接串行执行命令、跨设备受控并发（`--jobs 1..32`），输出 `phases.csv`、`devices.csv`、`comparison.csv` 与 P50/P95 统计。
- **批量替代逐口命令探针（`--probe-batch`）**：在实机上额外抓取零循环开销的批量候选命令（Cumulus 顶层 `nv show interface -o json`、`nv show qos roce -o json`、`/sbin/ip -j -s -d link show`、单次 Shell 循环 `ethtool -S swp*`；IB/NVLink 顶层接口树、`link-diagnostics -o json` 与 `perfquery -x`），验证对 `Carrier-Transitions`、`ECN-Marked`、`PFC-Rx/Tx` 与 `QP1-Drops` 逐口命令的等价覆盖。

## 3. 脚本自身架构与核心数据结构

1. **只读 CSV 筛选器（`inventory`）**：兼容任意业务列与大小写表头，仅提取 `eth` / `eth_spx` / `spx` / `ib` / `nvl` 交换机，校验唯一主机名与有效管理 IP。
2. **单机连接复用执行器**：每台设备建立独立 `ControlMaster` 套接字，同设备命令严格串行并记录单调时钟 `wall_ms`、退出码、原始字节 SHA-256 与 `raw.zip` 证据包。
3. **离线回放分析器（`--replay`）**：支持在不连交换机的情况下对已采回的双格式解压目录执行字段覆盖率与消费函数对账。

## 4. 核心逻辑与端到端执行流程

1. **零副作用参数解析**：`--help` 在任何文件读取或网络连接前立即退出返回 `0`；`--dry-run` 仅打印目标与命令计划不发起 SSH。
2. **采集或对比轮次执行**：按 `--mode` 执行双格式核对或新旧命令集耗时对比；若附加 `--probe-batch`，同步采集底层批量计数器原始输出并记入 `commands.csv`。
3. **汇总归档**：生成 `summary.md`、`report.json`、`timing.csv` 并打包为 `0600` 权限 `.tar.gz` 证据包（存在待复核差异返回 `1`，完全一致返回 `0`）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数（`allow_abbrev=False`，无 `-v/--verbose`）
- `--csv <PATH>`：只读指定 `02-devices_config.csv`（未传目标参数时默认读取当前目录 `device_config.csv`）。
- `--mode {compare,legacy,candidate,verify}`：指定运行模式（CSV 默认 `compare`）。
- `--cumulus <USER@IP>` / `--ib <USER@IP>` / `--nvlink <USER@IP>` / `--targets-from <FILE>`：按平台单机指定测试目标。
- `--all`：包含 `sw-link` 全端口双格式核对；`--samples <N>`、`--ranges`、`--projection` 控制采样与视图探测。
- `--probe-batch`：额外执行纯 NV 批量替代逐口候选探针命令并独立记录探针耗时与字节数（若需一并采集 `ip` / `ethtool` / `perfquery` 等非 NV 底层探针，须显式传 `--allow-non-nv-probes`）。
- `--skip-config`：跳过敏感的 `nv config show`；`--dry-run`：只读预览命令计划。
- `--cumulus-user` / `--nvos-user`、`--jobs <1..32>`、`--rounds <1..10>`、`--timeout <SEC>`、`--delay <SEC>`、`--out <DIR>`、`--replay <DIR>`、`--http-root <DIR>`、`--ber-threshold <FLOAT>`。

### 5.2 标准退出码
- `0`：预览完成或全部已核对项无异常；`1`：存在采集错误或待人工复核的字段差异；`2`：CLI 参数或输入清单校验失败。

## 6. 安全边界、幂等性与排障要点

- **严格只读与主机密钥核验**：SSH 强制启用 `BatchMode=yes` 与主机密钥检查，设备端仅执行只读查询命令，绝不下发任何写配置指令。
- **敏感配置保护**：未加 `--skip-config` 时产物包含 `nv config show` 输出，脚本自动设置 `umask 0077` 收紧产物权限。
