# `ztp/manual-ztp.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/manual-ztp.py` 是 ZTP 控制面面向**已可达交换机的受控人工重触发与在线整份配置同步（`--replace-config`）核心执行器**，同时作为 [`ztp/manual-reset.py`](manual-reset.md) 的共享底层引擎。

- **上游调用方**：
  - **操作员终端交互 CLI**：在管理服务器或通用 Docker 容器内对指定设备执行手工 ZTP 重触发或 `11-load.py` 配置更新后的现网 `--replace-config` 补推；
  - **`ztp/manual-ztp-worker.py`（Web 控制面后台 Worker）**：当读写账号 `nvis` 在 `/monitor/monitor.html` 的 `Switch Status` 页面触发手工 ZTP 或「配置同步」请求时，由受管 worker 异步调用；
  - **[`ztp/manual-reset.py`](manual-reset.md)**：通过 `importlib` 加载本模块并锁定 `--operation reset` 注入 `_LOCKED_RESET_ENTRY = True`。
- **下游依赖与协作边界**：
  - **部署代次与锁协同**：通过 `tools/deployment_lock.py` 获取共享部署锁（`exclusive=False`），确保执行期间 `DAY0-Prepare/11-load.py` 不会并发切换父子 Release；
  - **输入与发布权威校验**：调用 `tools/project_contract.py` 核对 `current-release.json` 输入摘要、`ztp/config/isc-dhcp-server/dhcp-release-manifest.json` 固定/动态映射以及 `ztp/tools/config_sync_authority.py` 上次完整配置收据；
  - **NVUE 归一化比对与有界子进程**：使用 `ztp/tools/nvue_normalizer.py` 对 `nv config show` 与候选 YAML 做语义对齐差异展示，并通过 `ztp/tools/_bounded_process.py` 限定远端 SSH / HTTP 超时与输出体积。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **受控手工触发 ZTP（`trigger`）**：针对因首次上电错过窗口或需要重新拉取引导脚本的交换机，先通过 SSH 强核验设备真实身份（`eth0` MAC、硬件 `SN` 与主机名）及 bootstrap URL 可达性，经二次确认后下发 `ztp -s` / `nv action run system ztp` 并校验返回日志指纹（同时包含 `provision complete` 与 `ZTP FINISH`）。
  2. **已上线设备无重装配置同步（`--replace-config`）**：当 `DAY0-Prepare/11-load.py --diff` 报告 `provisioned_config_drifted` 时，无需重置交换机系统，先只读抓取实机 `nv config show` 并与最新 `latest_yaml/<hostname>.yaml` 规范化比对差异，拦截管理口 `interface.eth0.*`、`system.ssh-server.*` 及 `system.aaa.user.*`（含口令哈希与上次应用基线比对）高危变更，确认后执行 `nv config replace`、`nv config apply` 与 `nv config save`。
  3. **运行记录保留期治理（48 次终态保留 + 24h `.retention-trash/`）**：每次非 `--dry-run` 运行在 `<project>/99-output-ztp/manual-{trigger,reset,config-sync}/` 下创建独立运行目录，并在持锁窗口内自动将超出最近 48 次终态且非当前权威引用的历史目录移入 `.retention-trash/`（满 24 小时后物理清理），防止 inode 立即复用干扰并发读取方。
- **运行环境与适用场景**：
  - 运行于 **Ubuntu Native 管理服务器**（普通操作员持部署锁时加 `sudo`）或 **Ubuntu 24.04 通用 Docker 容器内部**；
  - 仅接受交换机类型（`eth`、`eth_spx`、`spx`、`air`、`ib`、`nvl`），显式排除 `server`、`server_mgmt`、`server_ufm` 与 `eth_jump` 行。

## 3. 脚本自身架构与核心数据结构

1. **发布与目标解析层**：
   - `validate_parent_release_input_hashes()`：强校验项目当前 `01-global.yaml`、`02-devices_config.csv`、`02-dhcp-subnet_config.csv`、`p2p.xlsx`（含符号链接目标真实文件 SHA-256）与已提交父 Release 完全一致，防止拿着未发布的半改输入去操作现网设备；
   - 支持静态 CSV 清单与 AIR 动态租约设备（`dynamic_air_inventory.py`），按 `--scope prod|air` 与 `tools/hostname_ranges.py` 展开设备选择器。
2. **预检与配置差异模型**：
   - 远端只读探针采集实机 `hostname`、`eth0` MAC、硬件 `SN`、当前 `nv config show` 以及通过受控 helper `http-manual-ztp-applied-config` 读取的上次完整应用配置基线（上限 `8 MiB`）；
   - `nvue_normalizer` 将选择器语法展开并深度合并后生成统一可读 unified diff，校验保护前缀不变性。
3. **运行目录与保留期状态文件**：
   - `<project>/99-output-ztp/manual-<op>/<run_id>/summary.json` 与每台设备 `<fqdn>/result.json`（记录 `preflight` / `triggered` / `success` / `failed` 终态、时间戳、目标身份与日志 SHA-256）；
   - 同目录 `.retention-trash/`、`*.retention.json` 标记与只读审计用的 `.retention-report.json`。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数解析与共享部署锁获取**：通过 `allow_abbrev=False` 严格解析命令行参数；`--dry-run` 仅解析目标与候选配置零写退出；正式预检/执行先获取 `.deployment.lock` 共享锁与单设备操作锁。
2. **阶段 2 — 父子 Release 与 HTTP 引导可达性复核**：核验项目源输入哈希与当前生效 Release 无漂移，确认目标专属 YAML、`.id` 侧车及 HTTP bootstrap URL 返回正常且代次匹配。
3. **阶段 3 — 远端身份核验与只读配置比对（Preflight）**：SSH 登录目标交换机核验 `eth0_mac` / `sn` 与期望身份一致；若为 `--replace-config`，核对上次 full-replace 权威收据，比对当前运行配置、上次已应用配置与新候选 YAML，输出详细差异摘要。
4. **阶段 4 — 交互确认与受控动作下发**：在终端展示目标清单、操作模式与差异行（未传 `-y/--yes` 时要求显式确认；确认前后复核 Release 与指纹未变）：
   - `trigger` 模式：下发平台对应的 ZTP 重跑指令，并用 `ztp_command_log_evidence()` 提取结构化时间戳日志计算 SHA-256 与完成标志；
   - `replace-config` 模式：上传新配置并原子执行 `nv config replace` → `apply` → `save`，更新配置同步权威收据。
5. **阶段 5 — 结果落盘与历史目录滚动回收**：原子写入 `result.json` 与 `summary.json`，执行单轮最多 48 条历史运行目录的 `.retention-trash/` 归档与超 24 小时旧目录回收，最后释放设备锁与部署共享锁。

## 5. 命令行参数、输入源与输出产物契约

- **核心命令行参数**：
  - 位置参数或 `--devices <EXPR>`：明确选中的目标交换机主机名或范围表达式（必填目标，绝不全网盲扫）；
  - `--operation trigger|reset|replace-config` / `--replace-config`：指定手工 ZTP 重触发或在线整份配置同步；
  - `-p, --project <NAME>`、`--scope prod|air`（或 `--prod` / `--air`）、`--device-type <TYPE>`：绑定项目与环境范围；
  - `--dry-run`：只读预览解析到的目标、连接地址与 URL，不建运行目录、不连设备写操作；
  - `-y, --yes`：跳过交互确认提示（仍完整执行全部预检与保护前缀门禁）；
  - `--identity`、`--ssh-password`、`--sudo-password`、`--no-sudo-password`、`--refresh-host-key`、`--connect-timeout`、`--command-timeout`、`--http-timeout`：SSH/HTTP 连接与凭据控制。
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,02-dhcp-subnet_config.csv,p2p.xlsx}`、当前父子 Release 清单、`ztp/config/{cumulus,nvos}/latest_yaml/`。
- **输出产物**：
  - `<project>/99-output-ztp/manual-trigger/<run_id>/` 或 `manual-config-sync/<run_id>/` 下的 `summary.json` 与 `<fqdn>/result.json`（供 `DAY0-Prepare/11-load.py --diff` 按完整 FQDN 判定已上线证据，以及 `tools/device_lifecycle.py` 换机时按完整 FQDN 归档旧机回执）。

## 6. 安全边界、幂等性与排障要点

- **核心安全红线**：
  - **拒绝未发布输入**：只要项目 CSV/YAML 相对 `current-release.json` 有任何未执行 `11-load.py` 的改动，立即报错拒绝，强制先走正式发布；
  - **`--replace-config` 保护前缀不可变**：严禁通过在线配置同步修改 `interface.eth0.*`、`system.ssh-server.*` 或 `system.aaa.user.*`（此类底层访问变更必须走带外管控或完整重开局），且缺失上次完整 replace 收据（如仅做过 `patch` 或 `baseline`）时一律 Fail-Closed 拒绝；
  - **注意整份替换语义**：确认执行 `nv config replace` 会清除交换机上未写入生成 YAML 的手工临时配置，首次操作建议配备带外 Console。
- **幂等性与排障要点**：
  - 当候选 YAML 与实机运行配置一致时，`--replace-config` 清晰展示无实质差异；
  - 若报「无法安全取得部署共享锁」，说明管理机正在运行 `11-load.py` 或 `device_lifecycle.py`，等待写锁释放后重试即可；
  - 若因 DOA/RMA 更换硬件导致 SSH 主机密钥变化，切勿手工删整份 `known_hosts`，应先执行 `sudo python3 tools/device_lifecycle.py replace --devices <fqdn> -p <project> --apply` 清理旧机身份与旧回执。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
