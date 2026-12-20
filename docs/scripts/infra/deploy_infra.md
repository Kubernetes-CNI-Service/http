# `infra/deploy_infra.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infra/deploy_infra.py` 是基础设施子系统的**主机运行参数渲染器与批量远端客户端服务器（`type=server` / `server_mgmt`）并行部署编排器**。它一方面根据当前激活项目的 `01-global.yaml`（及权威中性基线 `infra/infra-neutral.conf`）渲染生成受管配置文件 `infra/infra-runtime.conf`，另一方面通过 SSH/SCP 将经语法和 SHA-256 双重校验的基础设施套件批量推送至 `02-devices_config.csv` 中登记的受管客户端服务器，并行执行初始化（`setup`）或回滚卸载（`--teardown`）。

- **上游调用方**：
  - **管理员/操作员人工 CLI**：在管理服务器上运行 `python3 infra/deploy_infra.py --http-server-ip 192.0.2.10 [--host <h>] [--dry-run | --prepare-only | --teardown]`；
  - **`DAY0-Prepare/11-load.py`（`prepare_infra` 阶段）**：以 `--prepare-only --http-server-ip <service_ip>` 调用本脚本在本地生成并验证 `infra/infra-runtime.conf` 与基础设施入口脚本语法，供随后本机 `infra-setup.py --mgmt` 消费。
- **下游调用的远端脚本与协同模块**：
  - **推送并远端激活执行的套件**：`infra/infra-setup.py`、同目录共享宿主库 `infra/ubuntu24_host.py`、`infra/infra-teardown.sh`、`infra/infra-runtime.conf`、`infra/infra-neutral.conf`；
  - **被配对复用的模块接口**：`infra/check_infra.py` 直接复用本脚本的 `load_servers()`、`load_neutral_defaults()`、`run_with_log()` 与 SSH/sudo 验证辅助函数；
  - **依赖公共模块**：`infra/ubuntu24_host.py`、`tools/cli_args.py`、`tools/infra_components.py`、`tools/ntp_servers.py`、`tools/project_contract.py`、`tools/operator_identity.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **严格逐键回退的 `infra-runtime.conf` 受控生成**：解析 `01-global.yaml` 的 `common.switch.system`（`dns`、`ntp`、`date-time`）与 `common.mgmt.http.port`，仅在整个可选键缺席时回退到 `infra/infra-neutral.conf` 中性值（键一旦存在但为空或格式非法立即 Fail-Closed，绝不静默拼凑），探测管理机本地 APT 仓库 `http://<http_server_ip>:<port>/apps/.../Packages.gz` 是否可达，经 `bash -n` 语法校验后以 `0600` 权限原子更新 `infra/infra-runtime.conf`；
  2. **严格过滤部署目标类型**：从 `02-devices_config.csv` 中**仅筛选 `type=server` 或 `type=server_mgmt` 的主机行**，明确排除交换机行与 `server_ufm`（UFM 设备由专用的 `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` 纳管）；
  3. **交互前置统一建权 + 远端版本化原子发布 + 多线程并行执行**：在进入并发线程池前，先在主线程串行完成各节点的 SSH 免密探测（缺失时支持单次输入共用密码通过匿名管道 FD 调用 `sshpass -d` + `ssh-copy-id` 安全铺设公钥，密码绝不出现在命令行参数中）与共用 `sudo` 密码预验证；随后按 `--jobs`（默认 `8`）并发上传至远端 `~/http-infra/releases/<ts>-<pid>/`，在远端完成 AST/`bash -n` 语法检查与 `sha256sum -c` 校验后原子切换 `current` 软链并执行。
- **支持的运行环境与权限要求**：
  - 运行于已激活 DAY0 项目的管理服务器（或工作站 `--prepare-only` / `--dry-run`）；
  - 推荐以项目属主普通操作员身份直接运行（避免在 `sudo` 下找不到操作员自己的 SSH 私钥；脚本拒绝在 `sudo` 下替 `root` 生成密钥）。

## 3. 脚本自身架构与核心数据结构

1. **项目归属感知的双流日志器（`_bound_log_root` & `run_with_log`）**：
   - 在极短持有的 `infra/.logs.lock` 内检查无未结日志迁移标记，绑定 `infra/logs` 指向的真实目录（激活项目下为 `<project>/99-output-infra`），通过 `TeeStream` 将终端输出同步写入 `0600` 的 `deploy_infra-<UTC时间戳>-<pid>.log`，并为每轮并发客户端任务创建独立的 `0700` 子目录 `clients/<run_id>/<host>-<ip>.log`。
2. **显式服务地址与本地 APT 探测层**：
   - `determine_http_source_ip()`：**强制要求显式提供 `--http-server-ip`** 并通过 `validate_local_service_endpoint()` 校验该地址确为本机已配置的可用服务 IPv4（如 `192.0.2.10`），严禁靠目标路由猜测管理端服务 IP；
   - `http_service_works()`：对 `/apps/ubuntu-{22.04,24.04}/{amd64,arm64}/Packages.gz` 发起 `HEAD` 探测以设置 `local_http_enabled=true|false`。
3. **远端版本化发布结构（`~/http-infra/`）**：
   - 远端目录结构包含 `releases/<release_name>/{infra-setup.py,ubuntu24_host.py,infra-teardown.sh,infra-runtime.conf,infra-neutral.conf}`，经哈希校验与权限收紧（`infra-runtime.conf` `0600`，脚本 `0755`）后通过 `mv -Tf` 原子切换 `~/http-infra/current` 软链。

## 4. 核心逻辑与端到端执行流程

1. **CLI 参数前置解析与日志挂载**：先在写任何日志前完成 `parse_args()`（确保 `--help` 与退役参数 `--bond0-ip` / `--max-workers` 拦截零磁盘副作用），再进入 `run_with_log`。
2. **目标列表筛选与本地准备校验**：
   - 调用 `load_servers()` 读取 CSV 中有效的 IPv4 `server` / `server_mgmt` 节点，核对所有显式 `--host` 参数均已命中（未匹配或普通部署零目标直接报错）；
   - `setup` 模式下读取 `01-global.yaml` 与 `infra-neutral.conf`，校验 `--http-server-ip`，探测本地 APT 服务并原子更新 `infra/infra-runtime.conf`；
   - 对待上传的 Python 脚本做内存 `compile()` AST 语法校验（零 `.pyc` 落盘），对 Shell 脚本做 `bash -n` 校验；
   - 若指定 `--prepare-only` 或 `--dry-run`，打印计划后直接以 `0` 退出。
3. **回滚确认与串行 SSH / Sudo 预检**：
   - 若指定 `--teardown`，展示目标服务器列表并进行 15 秒倒计时确认；
   - 逐台执行 `prepare_server_access()` 确保免密公钥可用，对需要 `sudo` 密码的客户端统一验证一次共用 `sudo` 密码（验证后立即 `sudo -k` 清除远端缓存票据）。
4. **多线程并行推送与执行（`deploy_server`）**：
   - 并发将套件上传至各客户端 `~/http-infra/releases/<id>/`，在远端执行 `ast.parse`、`bash -n` 与 `sha256sum -c` 后原子更新 `current` 软链；
   - 远端执行 `./current/infra-setup.py --client --non-interactive --enable-bluefield-nic --apply --yes`（或 `./infra-teardown.sh --non-interactive --yes`）；若远端返回非零，自动抓取远端最新日志末尾 80 行回传写入对应客户端独立日志并在主终端展示最后 24 行摘要；
   - 立即清空内存密码变量，全部节点成功返回 `0`，任一节点失败汇总清单并返回 `1`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `--http-server-ip <IPV4>`：管理服务器本机可用 HTTP 服务 IPv4 地址（如 `192.0.2.10`；`setup` 与零目标 `--prepare-only` 必传，已替代退役参数 `--bond0-ip`）。
- `--global-file <PATH>` / `--devices-file <PATH>`：全局配置与设备 CSV 路径（默认读取 `infra/01-global.yaml` 与 `infra/02-devices_config.csv` 软链）。
- `--setup-script <PATH>` / `--teardown-script <PATH>`：本地待上传脚本路径（注：单独传 `--teardown-script` 仅指定文件路径，必须配合 `--teardown` 才会执行回滚）。
- `--teardown`：对选中客户端节点执行基础设施回滚卸载动作（默认执行 `setup`）。
- `--host <HOSTNAME_OR_IPV4>`（可重复）：仅针对 CSV 中匹配的指定服务器执行。
- `--user <USERNAME>` / `--identity <KEY_PATH>`：SSH 登录用户名（默认当前用户）与密钥路径。
- `-j, --jobs <N>`：最大并行部署线程数（默认 `8`，已替代退役参数 `--max-workers`）。
- `--prepare-only` / `--dry-run`（互斥）：`--prepare-only` 仅在本地生成并校验 `infra-runtime.conf` 与脚本语法，不连远端；`--dry-run` 纯只读打印将变更内容与并发计划。

### 5.2 输入源与输出产物
- **输入源**：`infra/01-global.yaml`、`infra/02-devices_config.csv`、`infra/infra-neutral.conf`、`infra/{infra-setup.py,ubuntu24_host.py,infra-teardown.sh}`。
- **输出产物**：本地 `infra/infra-runtime.conf`（`0600`）、`<project>/99-output-infra/deploy_infra-*.log` 与 `clients/<run_id>/*.log`，以及远端节点 `~/http-infra/` 发布树与日志。
- **标准退出码**：`0`（全部目标执行成功、`--prepare-only`/`--dry-run` 完成或用户取消 `--teardown`）、`1`（无激活项目、参数/配置校验不通过、本机无对应服务 IP 或任一远端节点执行失败）、`2`（CLI 语法或已退役标志错误）。

## 6. 安全边界、幂等性与排障要点

- **零命令行密码暴露**：首次铺设公钥使用 `os.pipe()` 文件描述符配合 `sshpass -d <fd>`，远端密码 `sudo` 通过进程标准输入 `stdin` 传递并紧接 `sudo -k` 销毁票据，任何密码均不进入 `ps` 参数或日志文件。
- **重跑幂等性**：`update_runtime_config()` 在内容未变时零磁盘写入；远端 `infra-setup.py` 本身按幂等收敛设计，部分节点失败修复后可加 `--host <失败节点>` 精准重跑。
- **常见报错排查**：
  - **报 `没有激活的项目 (DAY0-Prepare/activate-project 不存在)`**：先运行 `python3 DAY0-Prepare/01-a-setup.py <project>` 激活目标项目后再运行本脚本；
  - **报 `--http-server-ip 不是本机可用服务 IPv4`**：通过 `ip -4 addr` 核实当前机器网卡上已绑定的真实管理服务 IPv4 地址。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
