# `ztp/manual-reset.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/manual-reset.py` 是面向已纳管交换机的**高风险单机/小批量受控恢复与强制重入 ZTP 专用入口**。它在架构上作为 [`ztp/manual-ztp.py`](manual-ztp.md) 的**动作锁定安全薄封装（Locked Operation Wrapper）**，将操作模式硬编码锁定为 `reset`，从入口层杜绝参数混传误操作。

- **上游调用方**：
  - **操作员人工 CLI**：在管理服务器或通用 Docker 容器内经过授权审批后手工执行（始终遵循先 `--dry-run` 核验目标、再正式执行的规程）；
  - **`ztp/manual-ztp-worker.py`**：响应 Web 监控面 `nvis` 读写控制角色的受控重置请求。
- **下游委托与依赖关系**：
  - 在完成前置禁用参数扫描后，通过 `importlib.util.spec_from_file_location` 加载同目录 [`ztp/manual-ztp.py`](manual-ztp.md)，注入模块级标志 `_LOCKED_RESET_ENTRY = True`，并以 `module.main(["--operation", "reset", *sys.argv[1:]])` 复用其全部部署共享锁、父子 Release 校验、SSH 身份核验与保留期管理管线。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **跨操作系统家族命令零误发隔离**：Cumulus Linux 与 NVOS 的恢复命令语义截然不同——本入口根据设备在 `02-devices_config.csv` 中的 `type` 家族严格分派：
     - **Cumulus（`eth` / `eth_spx` / `spx` / `air`）**：执行受控出厂重置（`factory-default` 流程）使其重启后重新发起完整 DHCP + ZTP；
     - **NVOS（`ib` / `nvl`）**：映射为安全的 `nv action run system ztp force` 强制重新执行 ZTP，**绝不向 NVOS 设备下发 Cumulus 出厂擦除指令**。
  2. **专用高危入口防混淆保护**：与常规配置补推入口 `manual-ztp.py` 物理分离，显式拒绝传入 `--operation`、`--replace-config`、`--url` 等可能改变动作语义的参数。
- **运行环境与适用场景**：
  - 运行于 **Ubuntu Native 管理服务器**（需 `sudo` 获取部署共享锁）或 **Ubuntu 24.04 通用 Docker 容器内部**；
  - 适用于开局异常残留、实验台架回归测试或经现场确认需推倒重跑完整 DHCP/ZTP 闭环的指定交换机。

## 3. 脚本自身架构与核心数据结构

1. **前置零副作用参数守卫 `_validate_locked_reset_argv(argv)`**：
   - 在触碰任何文件系统、锁或导入重型模块之前扫描 ` `--` ` 之前的命令行选项；
   - 遇到 `-h` / `--help` 直接透传打印专用帮助并以退出码 `0` 返回；
   - 遇到已统一移除的 `-v` / `--verbose` 或禁止覆盖动作的 `_FORBIDDEN_RESET_FLAGS = ("--operation", "--replace-config", "--url", ...)` 时，立即向 `stderr` 输出中文迁移提示并以退出码 `2` 终止。
2. **受锁定的底层执行状态 `_LOCKED_RESET_ENTRY`**：
   - 注入 `http_manual_ztp_impl._LOCKED_RESET_ENTRY = True` 后，底层 `manual-ztp.py` 的帮助文案、确认提示词与运行归档子目录固定绑定至 `manual-reset` 通道（`<project>/99-output-ztp/manual-reset/<run_id>/`）。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 锁定参数静态拦截**：执行 `_validate_locked_reset_argv(sys.argv[1:])`，拦截任何试图覆盖 `--operation`、`--replace-config`、`--url` 或 `-v/--verbose` 的非法参数组合。
2. **阶段 2 — 动态绑定共享内核并获取部署共享锁**：加载同目录 `manual-ztp.py`，前置插入 `["--operation", "reset"]`，获取 `.deployment.lock` 共享锁并校验当前项目输入与 `current-release.json` 完全一致。
3. **阶段 3 — 目标解析与硬件身份强核验**：按 `--devices` 与 `--scope` 解析目标交换机（拒绝非交换机行），SSH 登录核实实机 `eth0` MAC、硬件 `SN` 与主机名完全匹配，并验证管理端 HTTP ZTP 引导脚本就绪（确保重置后设备能正常拉回配置，避免「重置变砖」）。
4. **阶段 4 — 高危二次确认与分家族重置下发**：未指定 `-y/--yes` 时在交互终端清晰列出将被重置重启的交换机及家族命令；确认后向 Cumulus 或 NVOS 下发各自受支持的恢复动作（重置动作触发后远端 SSH 连接按预期断开）。
5. **阶段 5 — 回执写入与 `.retention-trash/` 归档**：在 `<project>/99-output-ztp/manual-reset/<run_id>/` 下记录 `summary.json` 与单机 `result.json`，并按 48 次终态保留策略滚动维护历史目录。

## 5. 命令行参数、输入源与输出产物契约

- **支持的命令行参数**：
  - 位置选择器或 `--devices <EXPR>`：目标交换机主机名或范围表达式；
  - `-p, --project <NAME>`、`--scope prod|air`（`--prod` / `--air`）、`--device-type <TYPE>`、`--dhcp-leases <PATH>`；
  - `--dry-run`：仅只读列出拟重置的目标设备、家族分类与预检状态，零远端变更；
  - `-y, --yes`：非交互自动确认；
  - `--identity`、`--ssh-password`、`--sudo-password`、`--no-sudo-password`、`--refresh-host-key`、`--connect-timeout`、`--command-timeout`、`--http-timeout`；
  - **显式禁用参数（退出码 `2`）**：`--operation`、`--replace-config`、`--url`、`-v`、`--verbose`。
- **输入源**：当前已发布项目的 `01-global.yaml`、`02-devices_config.csv`、`current-release.json`、`dhcp-release-manifest.json`。
- **输出产物**：`<project>/99-output-ztp/manual-reset/<run_id>/{summary.json,<fqdn>/result.json}`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - **先验引导服务可用性再重置**：若管理服务器 Apache 或对应 ZTP bootstrap 脚本未就绪，预检阶段即阻断重置，防止设备清空配置后无法重新入网；
  - **破坏性影响面提醒**：Cumulus 执行 `factory-default` 会擦除设备本地配置并触发系统重启，生产环境严禁不带精确设备名运行，且首次执行前务必先运行 `--dry-run` 核对主机清单。
- **排障要点**：
  - 重置指令成功发出后，应立即通过 `python3 -B DAY0-Prepare/12-ztp-monitor.py -p <project> --scope prod --watch 15` 观察目标交换机重新进入 `DHCP Discover/Ack -> GET ztp-bootstrap -> GET .id/.yaml -> Applied Receipt` 时间线；
  - 若重置后 SSH 主机密钥更新，下一次连接可配合 `--refresh-host-key` 或等待 ZTP 闭环重新收敛。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
