# `infra/check_infra.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infra/check_infra.py` 是基础设施子系统的**集中式纯只读状态巡检与执行日志归集工具**。它同时检查管理服务器本机（`mgmt`）与 `02-devices_config.csv` 中所有 `type=server` / `server_mgmt` 客户端服务器节点的操作系统版本、关键系统服务存活、DNS/NTP/Timezone 实际生效值、本地 APT 源可达性、`/var/lib/http-infra` 已记录包完整性及最近一次 `setup`/`teardown` 状态，并将各节点的 `infra-setup-*.log` / `infra-teardown-*.log` 安全拉回本地汇总为 `report.md` 与 `summary.json`。

- **上游调用方**：
  - **管理员/操作员人工 CLI**：在运行 `infra-setup.py`、`deploy_infra.py` 或 `infra-teardown.sh` 之后，执行 `python3 infra/check_infra.py [--clients-only] [--host <h>] [--json]` 验收各节点收敛结果。
- **下游复用的模块与系统接口**：
  - 复用同目录 `infra/deploy_infra.py` 的 `load_servers()`、`load_neutral_defaults()`、`run_with_log()`、`key_login_works()` 与 `sudo_password_works()`；
  - 复用 `tools/project_contract.py` 的 `infra_log_pending_state_names()` 与 `managed_infra_log_project()`（严格核验 `infra/logs` 项目归属与目录描述符一致性）；
  - 依赖 `tools/cli_args.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **管理机 + 批量客户端一站式只读健康分级（`OK` / `WARN` / `ERROR`）**：自动比对每个节点的 `/var/lib/http-infra/run-info` 期望值与 `/etc/systemd/resolved.conf`、`/etc/systemd/timesyncd.conf`、`timedatectl` 实际生效值是否一致，检查 `installed-packages` 中记录的软件包是否有缺失，检查 Ubuntu 版本是否为受支持的 `22.04` / `24.04`；
  2. **100% 纯只读不改远端密钥承诺**：与 `deploy_infra.py` 不同，`check_infra.py` 仅使用已有 SSH 免密公钥登录远端客户端（若默认用户名免密失败，交互终端允许改输其他已配好公钥的用户名重试最多 3 次，但**绝不提示 SSH 登录密码，也绝不向远端写入 `authorized_keys`**）；
  3. **按 IP 字面量探测本地 APT 源可达性**：从 `infra-status` 提取 `http_server` 地址后，强制校验主机部分为 IPv4/IPv6 字面量（防不可信主机名 DNS 重绑定），用 `wget --spider` 或 `curl -fsSIL` 实测 `/Packages.gz` 当前可达性。
- **支持的运行环境与权限要求**：
  - 运行于已激活 DAY0 项目的管理服务器上（默认同时检查本机与远端客户端；传 `--clients-only` 可仅检查远端客户端）；
  - 普通操作员即可运行（对于无免密 `sudo` 的节点，交互终端支持输入一次共用 `sudo` 密码以读取 `/var/lib/http-infra/*` 特权记录，未提供密码时自动降级完成普通用户范围检查并标为 `WARN`）。

## 3. 脚本自身架构与核心数据结构

1. **统一只读探针脚本（`remote_probe_script`）**：
   - 同一段内嵌 Shell 探针同时复用于本机（`INFRA_BASE=infra`）与远端客户端（`INFRA_BASE=~/http-infra`）：
     - 先核查无未结日志迁移标记 `.logs-migration.*`，并严格校验 `logs` 软链词法目标与 `DAY0-Prepare/activate-project` 真实项目输出目录匹配，输出 `log.owner.kind`（`project` / `unassigned` / `absent`）与 `log.owner.project`；
     - 输出 `public.*`（来自 `infra-status`）、`repository.reachable`、`system.{os_id,os_version,hostname}`、五项系统服务 `service.{systemd-resolved,systemd-timesyncd,lldpd,apache2,isc-dhcp-server}` 状态；
     - 若具备 `sudo -n`（或通过安全单次 `sudo -S -k` 包装器以 `root` 运行整个只读探针并在结束时立即 `sudo -k` 清票据），输出 `effective.{dns,ntp,timezone}`、`run_info.*` 及 `packages.{recorded,names,missing}`。
2. **状态分级引擎（`classify`）**：
   - 判定 **`ERROR`**：`public.status == "failed"` 或非零 `exit_code`、OS 非 Ubuntu `22.04`/`24.04`、`setup` 后 `run_info.status != "completed"`、记录的包缺失、DNS/NTP/Timezone 实测值与期望值不匹配、或 `teardown` 后仍残留非零 `recorded_packages`；
   - 判定 **`WARN`**：尚未运行（`not_run` / `started`）、上次 `teardown` 被用户取消（`aborted`）、或缺少免密/共用密码 `sudo` 仅完成非特权范围检查；
   - 其余全部匹配判定 **`OK`**。
3. **防目录穿越与防软链结果归档结构**：
   - 默认在 `infra/collected/<UTC微秒时间戳>/` 下为本机创建 `mgmt-<hostname>/`，并通过 `safe_server_output_dir()` 为每台客户端创建 `0700` 非软链实体子目录 `server-<label>-<ip-with-dashes>/`（保存 `status.txt` 与经过 `LOG_NAME` 正则白名单校验及 `O_DIRECTORY | O_NOFOLLOW` 防调包复制的 `infra-*.log`），顶层生成 `summary.json` 与 `report.md`。

## 4. 核心逻辑与端到端执行流程

1. **CLI 前置解析与执行日志绑定**：在创建执行日志前解析并校验 CLI 参数（`--help` 零副作用退出），随后通过 `run_with_log("check_infra", ...)` 将本次巡检过程记录至当前项目 `99-output-infra/check_infra-*.log`。
2. **服务器列表加载与 `--host` 精确核对**：读取 `02-devices_config.csv` 中的 `server` / `server_mgmt` 节点；若显式传入 `--host` 未命中任何合法节点则立即报错；若开启 `--clients-only` 且无匹配服务器则打印提示安全返回 `0`。
3. **本机 `mgmt` 检查（未传 `--clients-only` 时）**：
   - 调用 `collect_local()` 核验本机 `infra/logs` 归属状态，运行只读探针并通过目录文件描述符树（拒绝任何嵌套符号链接）安全复制本机基础设施日志至 `mgmt-<hostname>/`。
4. **远端客户端免密检查、可选共用 Sudo 验证与日志拉取**：
   - 逐台执行 `prepare_check_access()` 核实 SSH 免密登录与是否需要 `sudo` 密码；
   - 若存在需密码 `sudo` 的客户端且当前为交互终端，最多尝试 3 次验证共用 `sudo` 密码（验证失败或非交互终端不中断，自动回退为非特权检查）；
   - 逐台执行 `collect_server()` 运行远端探针、使用 `scp -q` 拉回匹配的 `infra-setup-*.log` / `infra-teardown-*.log` 并打印单机详情。
5. **汇总报告生成与退出码返回**：
   - 写入 `summary.json` 与 Markdown 表格报告 `report.md`（`--json` 模式向 `stdout` 输出包含 `total`、`counts`、`output_dir` 与 `results` 的完整 JSON）；
   - 若存在任意一台节点为 `ERROR` 返回退出码 `1`，否则返回 `0`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `--devices-file <PATH>`：设备清单 CSV 路径（默认读取 `infra/02-devices_config.csv`）。
- `--host <HOSTNAME_OR_IPV4>`（可重复）：仅检查匹配的指定客户端服务器（未传 `--clients-only` 时仍同时检查管理本机）。
- `--clients-only`：跳过管理服务器本机检查，仅检查 CSV 中的远端客户端节点。
- `--user <USERNAME>` / `--identity <KEY_PATH>`：SSH 登录用户名与只读私钥（或对应 `.pub`）路径。
- `--output-dir <DIR>`：本地归集结果输出根目录（默认 `infra/collected`，已受 `.gitignore` 隔离）。
- `--json`：向标准输出打印结构化 JSON 巡检汇总。

### 5.2 输入源与输出产物
- **输入源**：`infra/02-devices_config.csv`、`infra/infra-neutral.conf`、本机及远端 `infra-status`、`/var/lib/http-infra/{run-info,installed-packages}`、系统网络/时间/服务配置与 `infra-*.log`。
- **输出产物**：`infra/collected/<UTC时间戳>/{summary.json,report.md,mgmt-*/,server-*/}` 以及 `<project>/99-output-infra/check_infra-*.log`。
- **标准退出码**：`0`（所有被检节点均为 `OK` 或 `WARN`）、`1`（任一节点状态为 `ERROR`、无激活项目或 `--host` 未匹配）、`2`（CLI 参数错误）。

## 6. 安全边界、幂等性与排障要点

- **探针与密码通道严格分离**：当使用共用 `sudo` 密码在远端运行特权只读探针时，探针脚本本身作为引号转义后的 `bash -c` 命令参数传入，而 `stdin` **仅传入单行密码**，既防止 `sudo` 误吞探针代码字节，又保证完成后立即执行 `sudo -k` 清空凭据缓存。
- **日志文件名与符号链接双重防注入**：拉取远端日志前强制匹配 `LOG_NAME` 严格时间戳正则，本机日志拷贝全程使用 `O_DIRECTORY | O_NOFOLLOW` 描述符遍历，遇到符号链接立即报错中止。
- **常见巡检结果排查**：
  - **报告 `WARN: 无免密 sudo，仅完成普通用户范围检查`**：在交互终端重跑 `python3 infra/check_infra.py` 并按提示输入客户端 `sudo` 密码即可补齐 DNS/NTP/包记录深层核对；
  - **报告 `ERROR: DNS/NTP/timezone 生效值不匹配`**：说明节点配置在 `setup` 后被外部修改或尚未对最新 `01-global.yaml` 执行重新推送，重跑 `infra/deploy_infra.py`（或本机 `sudo python3 infra/infra-setup.py --mgmt --apply`）收敛。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
