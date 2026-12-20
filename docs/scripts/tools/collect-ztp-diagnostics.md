# `tools/collect-ztp-diagnostics.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/collect-ztp-diagnostics.py` 是面向 ZTP 管理栈的**纯只读、有界、自动脱敏排障支持包收集器**。当现场开局遇到 DHCP 未分配、Apache 403/404、交换机 ZTP 中断或监控状态异常时，管理员应在尝试重启、清理或重跑发布之前优先执行本脚本，一次性冻结管理服务器配置/日志/运行态及可选目标交换机的实测只读状态，打包为安全的 `.tar.gz` 诊断证据包。

- **上游调用方**：
  - **管理员/操作员人工 CLI**：在管理服务器上执行 `sudo python3 tools/collect-ztp-diagnostics.py [-p <project>] [--scope prod|air] [--devices <expr> | --host <h>]`。
- **下游只读采集数据源与依赖模块**：
  - **本机只读命令**：`ip`、`ss`、`df`、`timedatectl`、`apache2ctl`、`dhcpd -t`、`systemctl` / `journalctl`（或 Docker 容器内 `ServiceRuntimeBackend` Supervisor 状态与日志）、`ssh-keygen -lf`（仅提取公钥指纹）以及 `ztp/tools/dhcp_runtime_inventory.py`；
  - **可选交换机侧只读探测**：使用硬编码只读探测脚本 `REMOTE_PROBE` 通过 `BatchMode=yes` + `StrictHostKeyChecking=yes` SSH 连接指定交换机（绝不执行任何调用方传入的任意命令）；
  - **依赖公共模块**：`tools/cli_args.py`、`tools/hostname_ranges.py`、`tools/operator_identity.py`、`tools/project_loader.py`、`tools/ztp_service_runtime.py`、`tools/device_identity.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **100% 纯只读零副作用取证承诺**：绝不调用 `11-load.py`、不启停 `apache2`/`isc-dhcp-server`/Worker、不触发 ZTP 重置或 `nv config apply/save`、不修改 `known_hosts`；
  2. **多级边界控制与结构化凭据擦除**：所有子命令均受严格超时、无 core dump（`RLIMIT_CORE=0`）与单成员字节上限约束；YAML/JSON 配置（含交换机 `nv config show` 与项目 `01-global.yaml`）通过 `structured_redaction()` 结构化抹除密码哈希、Token、密钥与 URL 内嵌口令（无法安全解析的敏感 YAML 仅记录字节数与 SHA-256 省略摘要，绝不裸存原文），且绝不采集私钥或 `.ssh` 私密文件；
  3. **免疫缺失 `eth1` 的 `key=value` 交换机身份探针门禁（`FB13` 核心契约）**：连接目标交换机采集证据前，远端 `REMOTE_PROBE` 在 `IDENTITY` 段以显式 **`key=value` 键值格式**（如 `hostname=...`、`eth0=...`、`eth1=...`、`sn=...`）返回实测身份，彻底免疫单管理口交换机不存在 `eth1` 接口时的空行/缺行错位问题；只有同时通过 `hostname` + 管理口 `MAC`（如 `02:00:00:00:00:11`）+ 硬件 `SN` 一致性门禁的设备，才允许保存其运行态配置与 ZTP 日志。
- **支持的运行环境与权限要求**：
  - 支持 Ubuntu Native（`systemd`）管理服务器与 Ubuntu 24.04 通用 Docker 容器（`supervisor`）；
  - 建议使用 `sudo` 运行以完整读取系统级 `journalctl`、`/var/lib/dhcp/dhcpd.leases` 与服务状态（Native 方式 A 下自动解析项目属主 `<operator>` 的 `~/.ssh/id_ed25519` 与 `known_hosts` 用于交换机只读 SSH）。

## 3. 脚本自身架构与核心数据结构

1. **防逃逸目录描述符构建器**：
   - `BoundOutputDirectory` 与 `_private_bound_child()`：全程通过 `O_DIRECTORY | O_NOFOLLOW` 文件描述符绑定输出根目录（默认 `/var/tmp/ztp-diagnostics`，权限强制 `0700` 且严禁位于仓库 Web 根内）及私有暂存子目录，进程入口固定设置 `os.umask(0o077)`；
   - `BundleBuilder`：统一负责脱敏文件写入、有界命令捕获（`run_bounded_command`）、超限/不可解析敏感项的 `omissions.json` 记录、警告收集（`warnings`）以及最终 `manifest.json` 封口。
2. **多层脱敏引擎**：
   - 文本层：`sanitize_text()`、`sanitize_url()`、`redact_apache_setenv_line()`、`redact_authorized_key_fingerprints()`；
   - 结构化层：`structured_redaction()` 与 `redact_object()` 对 JSON/YAML 树内命中 `is_sensitive_key()`（如 `password`、`hashed-password`、`secret`、`token`、`private_key` 等）的键值统一替换为脱敏占位符。
3. **归档重核发布器（`_create_archive_bound`）**：
   - 仅通过目录描述符 `_bound_staged_members()` 遍历单硬链普通文件打包为 `.tar.gz`，并在 `os.replace` 发布前重新打开归档校验所有成员路径安全、无符号链接/特殊文件且不覆盖已有同名输出包。

## 4. 核心逻辑与端到端执行流程

1. **参数解析与安全边界校验（`parse_args`）**：
   - 校验 `--host` 与 `--devices` 互斥、选中设备总数不超过 `MAX_HOSTS` 上限，且一旦指定 `--host` 或 `--devices` 必须明确传入 `--scope prod|air`（或 `--prod` / `--air`）；
   - 解析目标项目并定位操作员只读 SSH 密钥与 `known_hosts` 路径。
2. **初始化绑定输出目录与收集服务端证据**：
   - 打开 `0700` 输出目录并创建唯一暂存区 `ztp-diagnostics-<UTC时间戳>-<project>-<scope>`；
   - 依次执行：
     - `collect_project_inputs()`：脱敏采集项目 `01-global.yaml`、`02-devices_config.csv`、`02-dhcp-subnet_config.csv` 等输入与状态摘要；
     - `collect_runtime_files()` & `collect_selected_published_configs()`：采集 `current-release.json`、DHCP 配置、bootstrap 脚本及所选设备的发布 YAML / `.id` 侧车；
     - `collect_server_commands()`：执行有界网络/路由/端口监听/Apache 与 DHCP 语法检查及 `--since-minutes` 时间窗内的系统日志（或 Supervisor 运行态证据）；
     - `collect_public_key_fingerprints()`、`collect_monitor_state()` 与 `collect_switch_archives()`（脱敏提取已有采集包关键信息）。
3. **可选受控交换机在线只读取证（`collect_live_device`）**：
   - 仅当指定了目标设备、未传 `--server-only` 且请求项目确为当前激活项目（`active_project == project`）时执行；
   - 校验 `identity` 与 `known_hosts` 均为非符号链接普通文件；
   - 对每台目标设备的候选管理地址发起严格只读 `BatchMode=yes` + `StrictHostKeyChecking=yes` SSH 探测，解析 `IDENTITY` 段的 `key=value` 字段核验 `hostname`、接口 `MAC` 与 `SN`；核验通过后脱敏保存 `state.txt`、`ztp-result.log`、`last-success.yaml` 与 `nv-config-show.yaml`，并记录 `connection-attempts.json`。
4. **封口打包与退出码返回**：
   - 写入包内总清单与告警列表，生成最终 `.tar.gz` 并计算 SHA-256，支持终端文本或 `--json` 输出；
   - 完全无警告返回 `0`；包已成功生成但包含部分降级/不可达警告返回 `2`；致命参数或 I/O 错误返回 `1`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `-p, --project <PROJECT>`：目标 DAY0 项目名或路径（省略时自动解析当前激活项目）。
- `--scope {air,prod}` / `--air` / `--prod`（互斥）：证据收集环境范围（未指定设备时默认为 `all`；指定 `--host` 或 `--devices` 时必传 `prod` 或 `air`；已替代退役参数 `--type`）。
- `--devices <EXPR>` / `--host <HOSTNAME>`（互斥）：指定需采集设备侧证据的目标交换机（支持范围表达式如 `eth-leaf-[01-04]` 或重复 `--host`）。
- `--server-only`：即使指定了目标交换机也仅提取管理服务器本地与项目已有归档证据，不发起任何 SSH 连接。
- `--since-minutes <1..10080>`：采集 `journalctl` 与 DHCP 日志的回溯分钟数（默认 `1440`，已替代退役参数 `--since`）。
- `--output-dir <DIR>`：诊断包输出目录（默认 `/var/tmp/ztp-diagnostics`，必须位于 Web 根之外且为 `0700` 目录）。
- `--identity <PATH>` / `--known-hosts <PATH>`：显式指定只读 SSH 私钥与 `known_hosts` 普通文件路径。
- `--json`：向 `stdout` 输出包含 `archive`、`sha256`、`selected_hosts` 与 `warnings` 的 JSON 结果。

### 5.2 输出产物与标准退出码
- **输出产物**：`/var/tmp/ztp-diagnostics/ztp-diagnostics-<UTC时间戳>-<project>-<scope>.tar.gz`（内含 `server/`、`project/`、`monitor/`、可选 `devices/<hostname>/`、`omissions.json` 与 `manifest.json`）。
- **标准退出码**：`0`（诊断包成功生成且零警告）、`2`（诊断包已成功生成但存在部分只读采集警告，详见 `warnings`；或 CLI 用法错误）、`1`（前置安全校验或打包失败）。

## 6. 安全边界、幂等性与排障要点

- **严格已知主机指纹与身份双重门禁**：SSH 固定开启 `StrictHostKeyChecking=yes` 与 `BatchMode=yes`，绝不自动信任未知主机密钥，且在 `key=value` 探针发现远端主机名、管理 MAC 或 SN 不匹配时立即丢弃连接结果、拒绝抓取配置。
- **幂等与不覆盖保护**：每次运行按 UTC 秒级时间戳生成独立文件名，若同秒目标文件已存在则拒绝覆盖，对线上运行态零干扰。
- **常见告警排查**：
  - **告警 `live SSH collection is allowed only for the active runtime project`**：仅允许对当前激活项目发起在线设备探测，非激活历史项目自动降级保留服务端与本地历史证据；
  - **告警 `no SSH candidate passed hostname+MAC/SN identity gates`**：查看包内 `devices/<host>/connection-attempts.json` 核对是 `known_hosts` 未收录、网络不通还是实机 MAC/SN 与 `02-devices_config.csv` 不一致。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
