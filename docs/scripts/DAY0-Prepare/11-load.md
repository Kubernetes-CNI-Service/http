# `DAY0-Prepare/11-load.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`DAY0-Prepare/11-load.py` 是整个仓库的**核心端到端编排与受控发布事务总入口**。它将项目输入校验、项目激活、基础设施对账、四网拓扑转换、交换机配置生成、DHCP 配置渲染与租约冲突门禁、统一父子 Release 签名提交、Apache 零断流保活发布、常驻监控/采集守护进程拉起以及日常增量运维转发（`--diff`、`--refresh-topology`、`--replace-device`）整合在单一可审计状态机中。

- **上游调用方**：
  - **操作员人工 CLI**：在 macOS / Linux 工作站执行配置准备与全量门禁校验，或在 Ubuntu Native 管理服务器上通过 `sudo` 执行 `--diff` 预览、正式发布（含历史缺封存基线项目在 `ztp/dhcp` 禁用下的一次性 `--no-upgrade` 纯监控基准初始化）、`--refresh-topology` 拓扑热刷新与 `--replace-device` `< 2s` 20 位封存换机微发布；
  - **`host-tools/deploy.sh load`**：在 Ubuntu 24.04 通用 Docker 容器内以 `--skip-infra --host-role=management-server` 调用本脚本完成容器内配置生成、Release 发布与 Supervisor 服务编排。
- **下游编排的生产脚本与核心模块**：
  - **开发测试门禁**（仅 macOS 正式非 `--dry-run` 运行）：调用 `test_cases/run_related_tests.py --check --require-full`（需要时自动执行一次 `--all` 并复核精确源码证明）；
  - **项目激活与基础设施**：`DAY0-Prepare/01-a-setup.py`（继承部署锁 FD 切换 `activate-project` 并推进监控共享根 `activation_epoch`）、`infra/infra-setup.py`（Native 管理服务器环境检查/安装）与 `infra/apache/boundary.py`（动态渲染 Apache 公开白名单与监听端口配置）；
  - **P2P 拓扑与配置生成管线**：`ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py`、`ztp/config/nvos/template/P2P/p2p-to-validation.py`、`ztp/config/cumulus/template/90-c2-generate_configs.py`（及 NVOS 软链入口）、`ztp/config/cumulus/d-hostname2mac.py`（及 NVOS 软链入口）、`ztp/config/isc-dhcp-server/c1-generate_dhcp.py`；
  - **守护进程与运维子工具**：`DAY0-Prepare/12-ztp-monitor.py`、`monitor/switch-collection-worker.py`、`ztp/manual-ztp-worker.py`、`tools/topology_refresh.py`（`--refresh-topology` 委派）、`tools/device_lifecycle.py` + `tools/release_publisher.py`（`--replace-device` 委派）、`tools/password-update.py`（`--update-passwords`）、`tools/generation_report.py`、`tools/load_record_store.py`、`tools/dhcp_lease_audit.py`、`tools/etc_hosts.py`（Native `H4` `/etc/hosts` 同步）。

Linux 原生管理机以 root 启用系统 DHCP 时，切换前须确认 `/etc/dhcp/dhcpd.conf` 可读、`dhcpd` 与 `systemctl` 可用且 `isc-dhcp-server` 正在运行。预检或重载失败时保留原 `current`，排除故障后重新执行并核对服务状态。

在正式 load 进入 setup 后，先确认本轮 P2P 及项目，再生成 eth.csv、ib.csv、nvsw.csv、bcm.csv、spx.csv、minerva.csv，随后启用本次项目。操作员手工修改 02-devices_config.csv 后可执行 `python3 DAY0-Prepare/devices-classify.py` 更新分类。旧版指向总表的分类链接由真实文件替代。发现独立手工清单时，先保留副本并移至相应脚本工作目录。保留显式项目和有效发布范围。 使用 --diff 的下一步命令保留 --no-upgrade。

## 2. 核心职责、运行环境与适用场景

选择 `template=mini` 的交换机先按所属网络和版本生成管理配置。内置来源可以直接使用。第三方候选在副本中合入管理项并验证，保留原始业务输入。若第三方生成失败，查看 `99-output-ztp/mini/` 和日志，上次发布保持有效。管理配置本身不提供业务转发。

显式选择 `--import-configs` 时默认只覆盖 Ethernet 和 eth_spx。指定 `--import-network spx` 才覆盖独立计算网。配置来源与版本分别从本网络读取。AIR 抽样参数 `--mini` 与逐台模板无关。

- **解决的核心工程问题**：
  1. **边部署边改只读复合影响面预览（`--diff`，`R25-30` 四项修正）与摘要绑定（`--expected-input-digest`）**：
     - 免 `sudo` 在内存沙盒中预渲染候选配置并与当前 `current-release.json` 比对，显式 `--p2p-file` 同步透传至输入摘要计算与候选沙盒渲染，且对 `04-device-aliases.csv` 等辅助表按有效规则条目计算规范化摘要（忽略纯空行与 `#` 注释增删）；
     - 同一台交换机同时修改身份（`eth0_mac` / `eth1_mac` / `sn`）与配置/DHCP 列（如 `bgp_asn`、`eth0_ip`）时，不再跳过后续检查，而是在 `identity_changed`、`config_changes`、`dhcp_changes` 中**并存完整展示**并明确禁止误走 `--replace-device` 快通道（仅 `eth1_mac` 单改亦精确识别）；
     - 末尾生成的 `next_apply_command` 完整携带当前有效的 `--host-role`、`--deployment-scope` / `--prod` / `--air`、`--switch` 及 `--p2p-file` 参数，正式执行时在部署锁内双重校验 64 位 SHA-256 摘要。
  2. **原子父子 Release 与被中断事务自愈（Schema v4 A-回执）**：在触碰 `/etc/dhcp` 前先冻结上一代已提交 Release `A` 并写入 `.restore-pending` 标记，准备标准 20 位候选代次 `B` 与独立 DHCP 候选目录；发布前执行单 IP 活跃租约冲突门禁（`enforce_prepublish_dhcp_lease_gate`）；若中途失败或进程被中断，自动回退或在下一次 `load` 时按 `A` 回执精确恢复。
  3. **Apache 零断流保活（`reconcile_apache_keepalive`）**：逐字节比对 `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf`、监听配置、禁用默认站点与必需模块；当边界配置未变且 `apache2` 已处于活跃态时，跳过 `reload`/`restart`，保障现场交换机正在下载的数 GB OS 镜像零断流。
  4. **统一日常运维转发入口**：提供 `--refresh-topology`（2 秒免 `sudo` 拓扑热刷新）与 `--replace-device`（支持 `--new-mac` / `--new-sn` / `--new-eth1-mac` / `--from-csv` / `--intent {auto,enroll,rma}` 的 `< 2s` 20 位封存换机微发布）快捷入口。
- **支持的运行环境与角色铁律**：
  - **macOS 工作站**：默认 `--host-role=workstation`（不可声明 `management-server`），仅做配置生成与全量测试门禁核验，不安装或启停服务；
  - **Linux 工作站**：正式 `load` 必须显式指定 `--host-role=workstation`，禁止携带 `--start-services` 或 `--start-ztp-monitor`；
  - **Ubuntu Native 管理服务器**：正式发布必须以 `root`（普通操作员加 `sudo`）运行并显式指定 `--host-role=management-server`；`--diff`、`--dry-run`、`--refresh-topology`、`--replace-device --plan` 无需 `root`；
  - **Ubuntu 24.04 通用 Docker 容器**：由 `host-tools/deploy.sh load` 受控驱动（`HTTP_ZTP_RUNTIME_BACKEND=supervisor`，SSH 权威固定为 `/root/.ssh`）。

## 3. 脚本自身架构与核心数据结构

1. **核心配置与分域哈希数据类**：
   - `GlobalSettings`：解析 `01-global.yaml` 的服务开关（`http_enabled` / `dhcp_enabled` / `ztp_enabled`）、`service_ips`、`http_listener_ips`、`ztp_prefix`、各平台目标版本与外部 YAML 导入策略；计算 `ztp_delivery_sha256` 与 `independent_ops_sha256` 分域哈希（`issue-tracker`、`bcm`、`execution-trace`、`ber-threshold`、`switches[].{ib,nvl}.upgrade` 及 `servers[].ufm` 整块配置均在 `independent_ops_sha256` 免 `load` 域内）。
   - `ProjectInputs` / `DerivedInventory`：绑定 `01-global.yaml`、`02-devices_config.csv`（同步维护 `devices_core_sha256` 与 `devices_identity_sha256` 支撑纯监控态轨道 A 免 `load` 直通）、`02-dhcp-subnet_config.csv`、`p2p.xlsx` 与公钥的精确身份字典（`source_identities`）及辅助表规范化摘要。
2. **事务与代次封存状态机**：
   - `PreparedParentRelease`：在 `<project>/99-output-ztp/` 下暂存已校验父清单（`current-release.json` 候选文件），支持单次 `os.replace()` 原子提交与目录 `fsync`；
   - **代次封存与回滚回执**：`<project>/99-output-ztp/generations/<release_id>/`（封存当轮输入、公钥与配置快照）、`<project>/99-output-ztp/current`（代次选择器软链）、外层 `99-output-ztp/generation-report.json`、`rollback-receipts/<release_id>`（Schema 4 运行态回执及 `.restore-pending` 待恢复标记）；
   - **Native Load 回执台账**：通过 `tools/load_record_store.py` 维护 `load-records/current_success.json`（为防敏感参数落盘将 `invocation.argv` 记为 `null`，真实生效参数保存在 `effective` 字典供 `hotfix.py` 与 `load-record.py` 重建核验）。
3. **锁契约**：
   - **全局部署独占锁**：Native 管理服务器统一锁定 `/run/http-ztp/deployment.lock`（工作站使用仓库内 `.deployment.lock`），并通过打开的文件描述符与 `/proc/self/fdinfo` 守卫（`_require_runtime_lock_guard`）贯穿全部子进程调用。

## 4. 核心逻辑与端到端执行流程

### 4.1 特殊模式分流（`_dispatch_delegated_or_diff`，遵循 `FB13` + `R25-29/30` 严格参数契约）
- **`--diff` 模式**：免锁、免 `sudo` 解析指定范围（`--deployment-scope` / `--prod` / `--air` / `--switch` / `--p2p-file`），按 `(env, network, short_key)` 三元组对齐候选清单与基线 `current-release.json`，在临时沙盒预渲染 YAML 并执行 `dhcp_lease_audit`，并存输出复合差异桶、`input_digest_sha256` 及携带 `--host-role`、范围与 `--p2p-file` 的 `next_apply_command`。
- **`--refresh-topology` 模式**：**禁止与 `--dry-run` 组合使用**（以及拒绝其他主发布流专属标志），核验部署范围后直接委派 `tools/topology_refresh.py` 在 2 秒内免 `sudo` 本地重算拓扑验证报告、重签血统并刷新 `monitor.html`。
- **`--replace-device <HOSTS>` 模式**：**拒绝冲突的 `--switch` 或 `--deployment-scope`（含 `--prod`/`--air`）范围参数**；支持配套 `--new-mac`、`--new-sn`、`--new-eth1-mac`、`--from-csv`（与 `--new-*` 互斥）、`--intent {auto,enroll,rma}`、`--plan`（或 `--dry-run`）、`--reset-state`、`--expected-input-digest <SHA256>`（在部署锁内强制核验）、`-y/--yes` 与 `--json`，委派 `tools/device_lifecycle.py` 在 `< 2s` 内完成 20 位封存代次发布、系统 DHCP 重载与五步清障。

### 4.2 正式 `load` 主事务执行顺序
1. **前置门禁与测试证明核验**：校验主机角色与参数互斥；macOS 正式运行先通过 `run_related_tests.py --check --require-full` 全量测试证明门禁；Linux Native 管理服务器核验 `root` 身份并获取独占 `deployment_lock`，检查无未结清 DHCP 事务。
2. **输入摘要核验、操作员身份与权限首轮收敛**：若传入 `--expected-input-digest`，在锁内首次核验输入快照摘要；解析项目目录属主 `<operator>`，收紧并修正项目目录及操作员 `~/.ssh/{id_ed25519,id_ed25519.pub}` 权限，执行 HTTP 公开源可读性前置闸门（`require_http_project_source_access`）。
3. **停止旧监控与冻结上一代 Release `A`**：停止旧 Native `12-ztp-monitor.py`；若为空项目则从模板初始化后以退出码 `2` 引导用户填写输入；否则冻结当前代次 `A` 并生成 Schema 4 回滚回执（若发现上次中断遗留的 `.restore-pending`，在停服后先按 `A` 回执完整恢复）。
4. **模板补齐、可选密码轮换与输入/制品全量校验**：补齐模板约定目录；若传 `--update-passwords` 则交互更新 `01-global.yaml` 口令哈希；校验全部 CSV/YAML/公钥与声明的交换机 OS `.bin` / 固件包（除非显式传入 `--no-upgrade`；输入豁免规则绝不隐式跳过升级镜像检查），规划本机 HTTP/DHCP 监听接口并停妥旧运行态服务。
5. **项目激活、ZTP 引导渲染与基础设施对账**：写入 `.restore-pending` 后委派 `01-a-setup.py` 切换 `activate-project`（同步推进监控共享根 `activation_epoch` 清理旧分块），配置自定义 `ztp_url_prefix` 软链与 marker，渲染 `ztp.json` 与四套 `ztp-bootstrap_*.sh`；Native 管理服务器按需调用 `infra/infra-setup.py` 并只读核验 Monitor cache authority。
6. **四网配置生成、租约冲突门禁与原子提交**：在私有临时目录与独立 DHCP 候选目录生成 P2P、Cumulus/NVOS YAML 及 DHCP 配置；组装父 `current-release.json` 候选与外层公钥报告候选；在锁内二次复核 `--expected-input-digest` 并执行 **`enforce_prepublish_dhcp_lease_gate` 单 IP 活跃租约冲突门禁**；调用 `dhcpd -t` 校验并原子安装 `/etc/dhcp`、提交父 Release、外层 `generation-report.json` 与 `generations/` 指针，发布 `99-output-dhcp`。
7. **Apache 零断流发布、服务与常驻 Worker 拉起及收尾**：动态渲染并核验 Apache 监听与公开白名单（含 `/monitor/data/summary.json` 与分块精确正则；配置未变则 `keepalive_noop` 不断流保活），启动 `apache2` / `isc-dhcp-server`；将新生成的项目文件属主交还 `<operator>`；按范围依次启动 `12-ztp-monitor.py`、`switch-collection-worker.py` 与 `manual-ztp-worker.py`；Native 管理服务器按绑定主清单更新受管 `/etc/hosts`（`H4`），记录 `load-records` 回执并释放部署锁。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `project` / `-p, --project <PROJECT>`：目标 DAY0 项目名或路径（省略时默认取 `activate-project`）。
- `--host-role {workstation,management-server}`：Linux 正式运行必填角色；macOS 固定 `workstation`。
- `--deployment-scope {all,prod,air}` / `--prod` / `--air`：端到端生成与发布环境范围（默认 `all`）。
- `--switch {eth,ib,nvl}`：仅校验、生成并发布单个网络族（`eth` 含 `eth`/`eth_spx`/`spx`/`spx_leaf`/`spx_spine`/`air`）。
- `--ztp-monitor-scope {auto,prod,air}`：后台 ZTP 监控与采集环境范围（默认 `auto`；已替代退役参数 `--type`）。
- `--monitor-interval <SECONDS>`（兼容别名 `--ztp-monitor-interval`）：ZTP 监控轮询间隔（默认 `30` 秒，最小 `5` 秒）。
- `--start-services` / `--start-ztp-monitor` / `-y, --yes`：非交互明确启动 Apache+DHCP 服务、后台监控及自动确认提示。
- `--no-upgrade`：跳过 `.bin` 镜像存在性检查并将引导脚本设为仅刷配置不升级系统（亦用于纯监控历史缺基准项目首次建立封存基准）。
- `--diff`：纯只读免 `sudo` 复合变更影响面六桶预览（可配合 `--json`、`--p2p-file` 及范围参数）。
- `--expected-input-digest <SHA256>`：绑定 `--diff` 产出的 64 位十六进制输入快照摘要，在部署锁内强制核验（同样支持配合 `--replace-device` 在锁内校验）。
- `--refresh-topology`：委派 `tools/topology_refresh.py` 执行 2 秒免 `sudo` 拓扑热刷新（不可与 `--dry-run` 组合，支持 `--json`）。
- `--replace-device <HOSTS>`：委派 `tools/device_lifecycle.py` 执行 `< 2s` 20 位封存微发布与换机清障（拒绝冲突的 `--switch`/`--deployment-scope`；支持配套 `--new-mac <MAC>`、`--new-sn <SN>`、`--new-eth1-mac <MAC>`、`--from-csv [CSV_PATH]`、`--intent {auto,enroll,rma}`、`--plan`、`--reset-state`、`--dry-run`、`--expected-input-digest`、`-y`、`--json`）。
- `--json`：配合 `--diff`、`--refresh-topology` 或 `--replace-device` 输出结构化 JSON。
- `--p2p-file <XLSX>` / `--p2p-legacy-columns` / `--mini [DEVICES.txt]`：显式选择 P2P 工作簿、兼容旧固定列表头、裁剪最小 AIR 代表拓扑。
- `--import-configs [BATCH_OR_DIR]` / `--import-network {eth,spx,ib,nvl}` / `--credentials-fd <FD>`：单次覆盖使用外部导入交换机配置（仅限 `--prod` 且匹配 `--switch`）及非交互验密管道。
- `--update-passwords`：在 `load` 开始前交互轮换 `01-global.yaml` 中的设备账户口令哈希。
- `--skip-infra` / `--skip-doca` / `--download-doca` / `--skip-generate`（仅限 `--dry-run` 调试）/ `--validation-only` / `--dry-run`。

### 5.2 输入源与输出产物
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv,02-dhcp-subnet_config.csv,04-device-aliases.csv,04-host-interfaces.csv,p2p.xlsx,*.pub}`、操作员 `~/.ssh/id_ed25519(.pub)`、共享或项目内 `image/` 与 `firmware/`、宿主 `/var/lib/dhcp/dhcpd.leases`。
- **输出产物**：
  - 项目内发布物：`<project>/99-output-{p2p,eth,ib_nvl,dhcp,ztp}/`、`current-release.json`、`generations/<20位release_id>/`、外层 `generation-report.json`；
  - 仓库与系统发布态：`ztp/ztp.json`、`ztp/ztp-bootstrap_*.sh`、`ztp/config/{cumulus,nvos}/latest_yaml`、`/etc/dhcp/{dhcpd.conf,dhcpd_*.hosts}`、`/etc/apache2/conf-enabled/http-ztp-*.conf`、`/var/lib/http-ztp/load-records/`。
- **标准退出码**：`0`（成功完成）、`1`（门禁阻断、租约冲突、缺升级镜像、校验或运行态错误，执行追踪 `session.json` 与 `metrics-30d.jsonl` 精确记录真实 `rc=1`）、`2`（CLI 参数错误，或首次初始化空项目模板后等待用户填表）、`130`（`SIGINT` 中断并完成清理）。

## 6. 安全边界、幂等性与排障要点

- **防呆与安全铁律**：
  - 严禁在实际 `load` 中使用 `--skip-generate`（防旧制品被伪造重签为当前输入）；
  - 活跃 DHCP 租约冲突门禁一旦发现目标静态 IP（如 `192.0.2.21`）正被其他在线 MAC（如 `02:00:00:00:00:99`）持有，立即阻断切换并保留旧配置，**严禁手工删除运行中的 `/var/lib/dhcp/dhcpd.leases` 强闯门禁**；
  - 历史旧项目在纯监控态（`ztp` 与 `dhcp-server` 均 `disabled`）下若缺失封存输入基准报 `baseline_insufficient`，只需显式加 `--no-upgrade` 运行一次本脚本建立 20 位封存基准，后续设备身份补录即享 `0s` 免 `load` 直通；
  - 若中途失败且服务停止清理未能确认，脚本绝不谎报 `[SAFE]`，而是在末尾明确打印 `[HOLD] 无法确认受管服务已停止：…`。
- **重跑幂等性**：支持任意次数重跑收敛；配置与边界未变时 Apache 保持连接不断流，上次被 `SIGKILL` 中断留下的 `.restore-pending` 或 `.latest.retired` 均在下一次重跑锁内自动自愈。
- **标准角色命令示例与存量 `/var/www/html` 5 步安全迁移要点（`FB8/FB9-N5`）**：
  - 入口统一内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 执行追踪黑匣子钩子（`D-03`），并严格禁用参数缩写与已退役 `-v` / `--verbose`（`D-01`）。Linux 工作站与 Native 管理服务器必须显式绑定对应 `--host-role`：

```bash
# Linux / macOS 工作站离线配置生成预检
python3 DAY0-Prepare/11-load.py --dry-run --host-role=workstation DAY0-Prepare/<project>

# Ubuntu Native 管理服务器差异预览、单台换机微发布与正式启动发布
python3 DAY0-Prepare/11-load.py --diff --prod -p <project>
sudo python3 DAY0-Prepare/11-load.py --replace-device <hosts> --new-mac 02:00:00:00:01:99 --intent rma -p <project> --plan
sudo python3 DAY0-Prepare/11-load.py --dry-run --host-role=management-server DAY0-Prepare/<project>
sudo python3 DAY0-Prepare/11-load.py --host-role=management-server --start-services DAY0-Prepare/<project>
```

  - 从旧 `/var/www/html` 迁移至 `/home/<operator>/http` 时：第 1 步先执行 `sudo install -d -m 0700 -o <operator> -g <operator> /tmp/http-migrate-<operator>` 创建操作员私有目录，将旧树备份包写入该目录并立即 `chmod 0600` 后运行 `13-unload.py -y`；第 2 步配置 `/home/<operator>` `0750` 与 `u:www-data:x` ACL；第 3 步复制项目后执行 `sudo chown -R <operator>:<operator> /home/<operator>/http/DAY0-Prepare/<project>` 递归修正属主并核查外部软链与自定义 `ztp_url_prefix`；第 4/5 步在新树运行 `infra-setup.py --mgmt --apply`、`01-a-setup.py` 与上述 `management-server` `11-load.py`。
