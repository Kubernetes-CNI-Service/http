# `infra/infra-setup.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infra/infra-setup.py` 是 **Ubuntu 22.04 / 24.04 Native 管理服务器（`--mgmt`）与受管客户端服务器节点（`--client`）的唯一宿主机基础设施检查与初始化入口**。它采用与 `ufm-setup-upgrade`、`initial-setup` 一致的 **Check / Apply 二阶段契约**（默认只读检查列出 `WOULD APPLY` 并以退出码 `0`/`3` 报告；仅在传入 `--apply` 后才执行实际修改），同时将所装软件包与修改前配置备份精确登记到 `/var/lib/http-infra/`，供配对回滚脚本 `infra/infra-teardown.sh` 消费。

- **上游调用方**：
  - **管理员人工 CLI**：在 Native 管理服务器上运行 `sudo python3 infra/infra-setup.py --mgmt [--offline] [--all] [--apply] [--yes]`，或执行 Monitor 缓存权威显式恢复 `sudo ./infra/infra-setup.py --recover-monitor-authority --apply`；
  - **`DAY0-Prepare/11-load.py`**：在 Native 管理服务器正式 `load` 阶段携带 `--mgmt --defer-services --load-components-v1 <packet> --apply --yes` 按需准备基础设施并推迟服务激活至 Release 提交后；
  - **`infra/deploy_infra.py`**：将本脚本与同目录共享宿主模块 `infra/ubuntu24_host.py`、`infra-runtime.conf`、`infra-neutral.conf` 一并推送至远端 `type=server` / `server_mgmt` 节点并以 `--client --non-interactive --enable-bluefield-nic --apply --yes` 执行。
- **下游调用的组件与共享模块**：
  - `infra/ubuntu24_host.py`（统一解析 `infra-neutral.conf` 并驱动宿主机 DNS、NTP、Timezone 与 `/etc/hosts` 本机解析检查/应用）；
  - `infra/dependencies.json`（动态读取 `apt_sets.{base,common,ztp,optional-services}` 作为软件包权威来源）；
  - `infra/apache/boundary.py`（动态渲染绑定当前 `HTTP_ROOT` 与项目 `ztp_url_prefix` 的 `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf` V2 白名单）；
  - `tools/control-auth.py` & `tools/control_auth.py`（校验固定 SHA-256 成对安装至 `/usr/local/lib/http-ztp/`，初始化/校验 `/etc/http-ztp/control-users.htpasswd` 并将旧 `cumulus` 网页账号平滑迁移为只读账号 `admin`）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **只读预检与受控变更分离（Check vs Apply）**：不带 `--apply` 时 100% 只读评估全部步骤并汇总 `WOULD APPLY`（已是目标状态返回 `0`，存在待应用改动返回 `3`）；带 `--apply` 时在首次改动前仅交互确认一次（`--yes` 免问）；
  2. **Native 管理机离线 APT 仓库构建与复用（`--mgmt` / `--offline`）**：在线 `--mgmt --apply` 自动将必需 DEB 包及可选 Mellanox DOCA 缓存至 `<HTTP_ROOT>/apps/ubuntu-<ver>/<arch>/` 并生成 `Packages.gz` 与 `repository.meta` 本地源元数据；`--mgmt --offline` 严格校验本地 `apps/` 仓库 `Packages.gz` 与 `repository.meta` 匹配当前 OS/架构且完备，全程零公网连接；
  3. **Docker CE 共存保护（`docker_engine_state`）**：安装通用工具前用 `dpkg-query` 严格检查本机 `docker-ce`、`docker-ce-cli`、`containerd.io` 与 `docker.io` 四包状态——若三项受支持 Docker CE 已完整安装，自动跳过 `docker.io` 且绝不停止现有容器；若发现混装或半装异常状态则立即在 `apt` 前停止报错（HOLD）；
  4. **Apache V2 动态 `Alias` 白名单、成对鉴权部署与 BlueField DPU->NIC 模式切换**：关闭 `/var/www` 默认站点与全网卡通配监听，部署 `nvis`（读写）/`admin`（只读）Basic 鉴权边界；在客户端或管理节点按策略检测 Mellanox BlueField PCI/MST 设备并将 `INTERNAL_CPU_OFFLOAD_ENGINE` 切换为 NIC 模式（提示冷重启生效）。
- **支持的运行环境与权限要求**：
  - 仅支持 **Ubuntu 22.04 / 24.04** 原生宿主机，必须以 `root`（`sudo`）运行，且入口开启 `sys.dont_write_bytecode = True` 不污染代码树。

## 3. 脚本自身架构与核心数据结构

1. **核心编排类 `InfraSetup`**：
   - 统一管理策略表 `POLICIES`（`client` / `interactive` / `all`）、待变更项队列 `self.pending`、已应用队列 `self.applied`、`/usr/sbin/policy-rc.d` 服务延迟启动守卫（`--defer-services` 期间阻止 `apt` 安装包时擅自拉起未配置好的 `apache2`/`isc-dhcp-server`）以及异常退出时的状态文件回写。
2. **三级配置输入优先级（仅读取脚本自身目录）**：
   - `01-global.yaml`（setup 创建的项目链接）存在时：以其 `common.switch.system.{dns,ntp,date-time}` 为最高权威，缺省键逐键回退至 `infra-neutral.conf`；
   - 无 `01-global.yaml` 时（远端客户端节点）：读取 `deploy_infra.py` 生成的 `infra-runtime.conf` 受管块（惰性解析键值，绝不作为 Shell 执行）；
   - 权威中性基线：`infra/infra-neutral.conf`（严格三行 `DNS=`、`NTP=`、`TIMEZONE=`）。
3. **锁与持久化台账结构**：
   - **互斥锁**：`/run/lock/http-infra.lock`（全局 infra 排他锁）与 `infra/.logs.lock`（绑定 `infra/logs` 归属时的短锁）；
   - **私有回滚状态目录 `/var/lib/http-infra/`**：
     - `installed-packages`：仅记录**原本未安装、由本脚本新安装**的软件包名、版本与时间（原本已装的包绝不记入，防止回滚误删宿主既有软件）；
     - `managed-files` 与 `<file>.http-infra.bak.*`：记录修改过的系统配置文件（如 `/etc/hosts`、`/etc/systemd/resolved.conf`、`/etc/systemd/timesyncd.conf`、`/etc/apache2/ports.conf` 等）及首次修改前原件备份；
     - `original-timezone`、`original-timesyncd-unit-state`、`apache-default-site-enabled`、`run-info`；
   - **公开只读状态摘要**：`infra/infra-status`（供 `check_infra.py` 读取 `last_action`、`status`、`exit_code`、`http_server` 等）。

## 4. 核心逻辑与端到端执行流程

1. **参数校验与特殊恢复分支**：
   - 解析策略标志与组件开关（拦截退役 `-v/--verbose`、互斥组合如 `--offline` 不配 `--mgmt`、`--yes` 不配 `--apply`）；
   - 若指定 `--recover-monitor-authority`（仅允许配合 `--apply`/`--yes`）：确认 Apache 已停止后调用受管例程重置受损的 Monitor 缓存权威 breaker 状态并打印固定警告，保持服务停止供管理员复核。
2. **加锁、日志目录绑定与系统预检**：
   - 获取 `/run/lock/http-infra.lock`，安全绑定日志目录（激活项目存在时写入 `<project>/99-output-infra/infra-setup-*.log`，否则写入本地 `infra/logs/`）；
   - 核验当前 OS 为 Ubuntu 22.04 或 24.04，解析 `infra-neutral.conf`、`01-global.yaml` / `infra-runtime.conf` 与 `dependencies.json`。
3. **多阶段幂等检查与应用（Step 1 ~ Step 8）**：
   - **本地/离线 APT 源准备**：`--mgmt` 核查或构建 `apps/ubuntu-<ver>/<arch>/Packages.gz`；客户端检测管理机 `http://<service-ip>/apps` 可达性并配置临时源；
   - **基础包、时区、DNS（`systemd-resolved`）、NTP（`systemd-timesyncd`）与 `lldpd` 对账**：对比当前系统生效值与目标值，差异项在检查模式记入 `WOULD APPLY`，应用模式先备份原文件再原子写入并重启对应系统服务；
   - **通用工具与 ZTP Python 依赖安装**：先通过 `docker_engine_state()` 检查 Docker CE 共存状态，再按需安装缺失包并登记入 `installed-packages`；
   - **DOCA 与 BlueField NIC 模式处理**：检测 Mellanox/BlueField PCI 设备，按策略缓存/安装 DOCA，查询 `mlxconfig` 若发现 BlueField 处于 DPU 模式则切换为 NIC 模式并在末尾输出 `ipmitool chassis power cycle` 指引；
   - **Apache 鉴权边界与 ISC-DHCP 配置**：成对校验 SHA-256 安装 `/usr/local/lib/http-ztp/{control-auth.py,control_auth.py}`，迁移旧 `cumulus -> admin` 账号，动态渲染并经 `apache2ctl configtest` 校验发布 `http-ztp-public-boundary.conf`（失败自动回滚并停 Apache）；安装 `isc-dhcp-server` 并默认置于停止禁用态（交由 `11-load.py` 提交配置后再精确启动）；
   - **写入 `run-info` 与 `infra-status` 汇总**：输出已安装包、备份文件与变更清单。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- 策略组（三选一，互斥）：`--client`（默认：不装 Apache/DHCP，启用 BlueField NIC 转换，不自动断电重启）、`--interactive`（逐项交互询问）、`--all`（确认全部可选组件）。
- `--non-interactive`：从不交互提问，直接按所选策略与显式动作开关执行。
- `--mgmt` / `--offline`：`--mgmt` 启用管理服务器模式（缓存 DEB 并构建 `apps/` 本地源）；`--offline` 配合 `--mgmt` 强制仅用本地 `apps/` 离线源。
- `--install-apache` / `--install-dhcp` / `--download-doca` / `--skip-doca` / `--enable-bluefield-nic` / `--power-cycle`：单项动作显式覆盖开关。
- `--defer-services`：仅安装与写入配置而不启动服务（供 `11-load.py` 事务调用）。
- `--recover-monitor-authority`：独立恢复动作，修复 Monitor 缓存权威状态（仅可与 `--apply`、`--yes` 组合）。
- `--apply` / `-y, --yes`：不带 `--apply` 为纯只读检查模式；带 `--apply` 执行实际写入，`--yes` 跳过首次变更前确认。

### 5.2 输入源、输出产物与标准退出码
- **输入源**：`infra/infra-neutral.conf`、`infra/dependencies.json`、可选 `infra/01-global.yaml` 或 `infra/infra-runtime.conf`、`infra/apache/boundary.py`、`tools/control-auth.py`、`tools/control_auth.py`。
- **输出产物**：系统配置与备份（`*.http-infra.bak.*`）、`/var/lib/http-infra/*` 台账、`infra/infra-status`、`<HTTP_ROOT>/apps/` 离线包缓存及 `infra-setup-*.log`。
- **标准退出码（严格四码契约）**：
  - `0`：检查模式发现系统已完全处于期望状态，或 `--apply` 成功完成全部变更；
  - `3`（`EXIT_PENDING`）：只读检查模式发现存在待应用改动（已列出 `WOULD APPLY`）；
  - `1`：权限不足、环境冲突（如 Docker 混装、Apache `configtest` 失败、离线源缺包）或执行错误；
  - `2`：CLI 参数互斥或未知选项。

## 6. 安全边界、幂等性与排障要点

- **既有软件与容器零破坏**：宿主机预装的软件包（含 Docker CE 及其运行中容器）绝不写入 `installed-packages`，后续执行 `infra-teardown.sh` 亦绝不会卸载它们。
- **Apache 边界失败即停（Fail-Closed）**：若 `http-ztp-public-boundary.conf` 渲染或 `apache2ctl configtest` 失败，立即恢复上一版配置并强制停止 `apache2`，绝不裸奔暴露未受控目录。
- **项目 `infra/logs` -> `99-output-infra` 同文件系统迁移边界**：激活项目前 `infra/logs` 为真实目录（归属 `unassigned`），setup/load 将其迁入当前项目 `99-output-infra` 并绑定 `log.owner.project`；真实目录迁移**仅支持同文件系统**，跨设备在凭据发布和首次转移前明确返回 `EXDEV` 拒绝，绝不覆盖或静默删改源日志。
- **Monitor 缓存权威 N=3 熔断与显式恢复契约**：当同一污染 inode 触发 `same-identity breaker N=1→2→3` 时，`N=3 is not proof of an attacker`，但 `automatic repair loops are forbidden`；确认 Apache 已停止后，Native 唯一受支持恢复入口为 `sudo ./infra/infra-setup.py --recover-monitor-authority --apply`（打印 `exactly one fixed warning` 且保持服务停止；操作员必须 `never manually unlink/chmod/rewrite` 权威文件、breaker 或恢复标记，且须知若根因未除 `re-wedging remains possible`）。
- **执行追踪黑匣子接入（`D-03`）**：脚本入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪支持（默认 `off` 零开销）。
- **常见报错排查**：
  - **检查模式返回退出码 `3`**：属于正常待变更提示，审阅终端 `WOULD APPLY` 列表无误后追加 `--apply`（及 `--yes`）执行即可；
  - **报 Docker 包状态 HOLD 错误**：运行 `dpkg -l docker-ce docker-ce-cli containerd.io docker.io` 清理半卸载残留或混装冲突后重试。
