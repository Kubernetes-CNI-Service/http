# `DAY0-Prepare/01-a-setup.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`DAY0-Prepare/01-a-setup.py` 是整个 `DAY0-Prepare` 准备与发布子系统的**项目契约入口、静态体检门禁与单指针激活器**。仓库内所有网络族（Ethernet / SPX / AIR / InfiniBand / NVLink）与监控子目录对当前活动项目文件的引用，统一经过单点符号链接 `DAY0-Prepare/activate-project`（遵循 `R-016` 单指针架构，例如 `ethernet/eth.csv -> ../DAY0-Prepare/activate-project/02-devices_config.csv`），从而将跨项目切换收敛为单次原子指针替换。

- **上游调用方**：
  - **操作员人工 CLI**：在工作站（macOS / Linux Workstation）或 Native 管理服务器上新建项目（`--create`）、执行 1 秒纯只读静态体检（`--validate`）、查看项目与模板状态（`--status` / `--list-projects` / `--check-template`）或手工切换当前激活项目；
  - **`DAY0-Prepare/11-load.py`**：在正式发布事务停止旧服务后、生成配置前，携带已持有的全局部署锁描述符（`HTTP_DEPLOYMENT_LOCK_FD`）与私有密钥准备模式环境变量（`HTTP_SETUP_KEY_MODE=server-delegated` 或 `server-delegated-native`）受控委派调用本脚本完成项目激活与共享制品链接。
- **下游依赖模块与协同组件**：
  - 公共契约与基础库：`tools/project_contract.py`（维护 `SETUP_LINK_SPECS` 链接规格表、`ACTIVE_PROJECT_POINTER`、`PROJECT_FILES_LINK_DIRS` 与 `infra/logs` 同文件系统迁移锁）、`tools/devices_csv.py`（支持任意扩展列布局与列顺序感知解析）、`tools/device_identity.py`（主机名/MAC/SN 与 `04-device-aliases.csv` 校验）、`tools/p2p_project_rules.py`（P2P 工作簿选择规则）、`tools/operator_identity.py`（项目属主与 `sudo` 发起人身份核验）、`tools/deployment_lock.py`（全局部署互斥锁）、`tools/ztp_service_runtime.py`（切换前安全停止 Native `12-ztp-monitor.py`）以及 `tools/exec_trace.py`（脚本运行自证追踪）。
  - 反向复用关系：当以 `root` 代表普通操作员（方式 A）新建项目条目时，按需加载 `DAY0-Prepare/11-load.py` 的属主交接实现将新建条目归还给操作员 UID/GID。

在正式 load 进入 setup 后，先确认本轮 P2P 及项目，再生成 eth.csv、ib.csv、nvsw.csv、bcm.csv、spx.csv、minerva.csv，随后启用本次项目。操作员手工修改 02-devices_config.csv 后可执行 `python3 DAY0-Prepare/devices-classify.py` 更新分类。旧版指向总表的分类链接由真实文件替代。发现独立手工清单时，先保留副本并移至相应脚本工作目录。保留显式项目和有效发布范围。

## 2. 核心职责、运行环境与适用场景

新增计算网设备时核对 `spx_leaf`、`spx_spine`、`spx` 的独立版本。SPX 内置配置指定 `template=mini`。两种服务器 `server_bcm`、`server_minerva` 按主机名和管理 IPv4 登记，模板留空。激活后检查项目内的六张分类表和 `spectrumX/monitor/project-files`。

- **解决的核心工程问题**：
  1. **项目脚手架安全初始化（`--create`）**：从 `DAY0-Prepare/template/` 初始化标准目录骨架、输出目录与 `p2p-rules/`，自动从操作员本机 `~/.ssh` 提取或准备 `laptop.pub`（绝不直接照搬模板占位公钥），杜绝多项目混用模板测试密钥。
  2. **1 秒免锁纯只读全量静态体检（`--validate`，`REQ12` + `OBS-4b`）**：在不抢占部署锁、不跑单测、零磁盘写入的前提下，单遍扫描 `01-global.yaml`、`02-dhcp-subnet_config.csv`、`02-devices_config.csv`、SSH 公钥及项目根与 `p2p/` 下的全部 `.xlsx` 工作簿，精准拦截 **Excel 数值型序列号（SN）丢失前导零**、同子网异版本纯 SN 冲突、`DHCP disabled + ZTP enabled` 非法组合、MLAG/Bond v2 拓扑违规以及落入 `01-inventory.log` `unknown` 分类的设备样本。
  3. **可重入 6 步项目激活与派生链接收敛**：校验并原子切换 `DAY0-Prepare/activate-project`，同步更新 4 个公钥发布目录、共享镜像目录、各工作目录 `project-files` 便捷入口及同文件系统 `infra/logs` 归属。
- **支持的运行环境与权限要求**：
  - **macOS 工作站**：默认 `--host-role workstation`，无需 `sudo`；用于项目创建、输入体检与本地生成准备。
  - **Linux 工作站**：写操作必须显式传入 `--host-role workstation`，无需 `sudo`。
  - **Ubuntu Native 管理服务器**：只读模式（`--validate` / `--status` / `--list-projects` / `--check-template` / `--dry-run`）无需 `sudo`；实际激活写操作需显式声明 `--host-role` 并遵循操作员目录属主规则（ZTP/DHCP 服务运行期间切换项目应优先通过 `11-load.py` 统一编排）。
  - **Ubuntu 24.04 通用 Docker 容器**：由 `host-tools/deploy.sh load` 触发容器内 `11-load.py` 自动委派执行，无需人工单独调用。

## 3. 脚本自身架构与核心数据结构

脚本内部按职责划分为四大功能层：

1. **静态规则校验层（Validators）**：
   - `_validate_global_common()` / `_validate_global_yaml()` / `_validate_global_aaa_and_project_refs()`：校验 `01-global.yaml` 语法、Schema 版本、加密口令哈希引号保护、管理服务开关及各交换机族版本段。
   - `_validate_subnet_csv()` / `_validate_subnet_coverage_and_mixed_spx()`：校验 `02-dhcp-subnet_config.csv` 网段、掩码、`service_ip`、地址池边界，以及设备静态 IP 覆盖率与同子网混合 Cumulus/SPX 版本冲突。
   - `_validate_eth_csv()` / `_validate_v2_bond_contract()` / `_validate_v2_mlag_project()`：校验 `02-devices_config.csv` 表头与扩展列、`eth0_mac`（如 `02:00:00:00:00:11`）/ `sn` / `identity_mode` 三种身份组合、`ib.csv` 子集一致性及 MLAG 配对完整性。
   - `validate_excel_sn_text_cells()` / `_validate_workbook_sn_text_cells_loaded()`：检查 `p2p.xlsx` 与辅助规划 `.xlsx` 中的序列号单元格数据类型，若发现数值类型（`int`/`float`）立即报错阻断，防止前导 `0` 被 Excel 吞没。
   - `validate_project_static()`：纯只读聚合器，输出包含 `mode`、`ok`、`error_count`、`warning_count`、`p2p_unknown_devices` 与分节 `checks` 数组的统一字典结构。
2. **模板初始化与密钥准备层**：
   - `_initialize_project_from_template()`、`_prepare_laptop_public_key()` 及子进程入口 `--_prepare-laptop-key`（当 `root` 代理操作员运行时降权到操作员身份访问其 `~/.ssh`）。
   - 向项目内 `infiniband/bringup/xdr-initial-setup/infra-neutral.conf` 同步写入经核验的 `infra/infra-neutral.conf` 中性 DNS/NTP/时区基线。
3. **单指针切换与派生链接同步层**：
   - 维护固定链接规格表（`SETUP_LINK_SPECS`）、`PROJECT_FILES_LINK_DIRS` 下的 `project-files` 软链、4 个公钥目录逐把 `.pub` 软链、共享镜像软链，以及同文件系统 `infra/logs` 目录原子迁移（带 `.logs-migration.json` 崩溃恢复凭据）。
4. **锁与持久化状态契约**：
   - **部署互斥锁**：写模式通过 `deployment_lock(HTTP_BASE, dry_run=...)` 获取系统级锁（Native 为 `/run/http-ztp/deployment.lock`，工作站为仓库锁；`11-load.py` 委派时复用继承的锁 FD）。
   - **日志迁移锁**：迁移 `infra/logs` 时额外持有 `infra/.logs.lock`。
   - **核心持久化产物**：`DAY0-Prepare/activate-project`（唯一权威活动项目指针）与 `ztp/.setup_manifest`（派生记录清单，首行为激活项目真实路径）。

## 4. 核心逻辑与端到端执行流程

### 4.1 纯只读分支（`--validate` / `--status` / `--list-projects` / `--check-template`）
1. 解析 CLI 参数并安装 `exec_trace` 轻量入口钩子；确认未混入任何变更型参数。
2. `--validate` 解析目标项目（未传项目名时自动取 `activate-project` 当前指向的项目），依次执行：`input_links` 外部软链合法性核查 → `01-global.yaml` 校验 → `02-dhcp-subnet_config.csv` 校验 → `02-devices_config.csv` 与 `04-device-aliases.csv` 校验 → `*.pub` 公钥格式校验 → `p2p.xlsx` 与辅助工作簿 SN 文本类型检查及 `unknown` 设备样本统计。
3. 按文本高亮或 `--json` 结构化输出报告；`error_count == 0` 返回 `0`，否则返回 `1`。

### 4.2 项目激活 6 步幂等主流程（写模式）
1. **平台角色与部署锁门禁**：核验 `--host-role`（Linux 必填，macOS 固定 `workstation`）与 `HTTP_SETUP_KEY_MODE` 一致性，获取 `deployment_lock` 并在 Native 下核验操作员身份（`I-006`）。若带 `--create`，仅创建新目录、拷贝模板骨架并准备 `laptop.pub` 后以 `0` 退出，不激活指针。
2. **Step 1 — 目标项目只读预检**：核对项目位于 `DAY0-Prepare/<project>` 直接子目录且非隐藏目录或 `template`，校验项目输入合法性；不通过则零写入并以退出码 `2` 退出（加 `--allow-validation-warnings` 时可降级可绕过项）。
3. **Step 2 — 准备目标项目内部条目**：在管理服务器角色下先停止旧 Native `12-ztp-monitor.py`；补齐缺失模板目录、`99-output-*` 子目录、P2P 工作簿链接 `p2p.xlsx` 与中性 `infra-neutral.conf`；若失败以 `1` 退出且不切换活动指针。
4. **Step 3 — 核对固定链接规格表**：扫描仓库内所有经过 `activate-project` 的固定软链接；若目标位置被同名普通文件或真实目录占用，记录错误但绝不覆盖删除。
5. **Step 4 — 原子切换 `activate-project` 并刷新动态派生链接**：若此前指向另一项目，交互询问确认（`-y`/`--yes` 或 `--confirm-project-switch` 自动确认）；原子替换 `DAY0-Prepare/activate-project` 后，刷新 4 个公钥目录链接、`latest_yaml`、共享 `image/` 链接、`project-files` 便捷链接，清理历史遗留旧名软链，并在同文件系统下将未归属 `infra/logs` 迁入 `<project>/99-output-infra`。
6. **Step 5 & Step 6 — 写入 `.setup_manifest` 与权限归还**：更新派生记录 `ztp/.setup_manifest`；若以 `root` 代理普通操作员执行，在 `finally` 块将新建项目条目 chown 归还操作员；汇总全流程计数，零错误返回 `0`，存在链接占用等非致命错误返回 `1`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `project` / `-p, --project <NAME_OR_PATH>`：目标 DAY0 项目名或路径（位置参数与 `-p` 互斥；`--validate` 省略时默认取当前激活项目）。
- `--validate`：纯只读 1 秒静态体检模式（免锁、零写入，支持 `--json`、`--strict`、`--p2p-file`、`--switch`）。
- `--status` / `--check-template` / `--list-projects`：三种独立纯只读查询模式（均支持 `--json`，不可与变更参数混用）。
- `--json`：为上述四种只读模式输出结构化 JSON。
- `--create`：仅从 `DAY0-Prepare/template` 初始化不存在的新项目并退出，不切换活动指针。
- `--host-role {workstation,management-server}`：主机角色声明（Linux 写操作必传；macOS 默认且固定为 `workstation`）。
- `-y, --yes` / `--confirm-project-switch`：跨项目切换与发布链接替换时免交互确认。
- `--strict`：将 `0` 字节空公钥、空 XLSX 工作簿与空镜像占位文件升级为阻断错误。
- `--allow-validation-warnings`：允许存在非致命校验告警时继续准备与切换。
- `--no-upgrade`：跳过检查与链接共享 OS 升级镜像（供无镜像升级场景或 `11-load.py --no-upgrade` 委派使用）。
- `--p2p-file <FILENAME>`：项目存在多个 `.xlsx` 时显式指定 P2P 源文件名。
- `--switch {eth,ib,nvl}`：仅严格校验指定交换机网络族的 `01-global.yaml` 配置段。
- `--dry-run`：只预览目录、文件与软链动作，零磁盘写入。

### 5.2 输入源与输出产物
- **核心输入**：`DAY0-Prepare/template/`、`DAY0-Prepare/<project>/{01-global.yaml,02-devices_config.csv,02-dhcp-subnet_config.csv,04-device-aliases.csv,*.pub,p2p.xlsx}`、操作员 `~/.ssh/id_ed25519.pub`（或 `id_rsa.pub`）及 `infra/infra-neutral.conf`。
- **核心输出**：
  - 活动指针：`DAY0-Prepare/activate-project -> <project>`；
  - 派生清单：`ztp/.setup_manifest`；
  - 树内固定与动态软链接：`ethernet/`、`infiniband/`、`nvlink/`、`monitor/`、`infra/`、`ztp/` 下的输入映射链接、`project-files` 软链及公钥/镜像链接。
- **标准退出码**：`0`（成功或体检零错误）、`1`（运行时/环境/体检发现错误或同名实文件冲突）、`2`（命令行用法错误或写模式 Step 1 目标项目校验未通过）。

## 6. 安全边界、幂等性与排障要点

- **只读与写前防呆边界**：
  - `--validate` 与 `--dry-run` 严格承诺零磁盘副作用、不停止运行中监控进程；
  - 绝不删除或覆盖固定软链位置上已存在的同名真实文件/目录（仅报 `[ERROR]` 留给操作员人工核查）；
  - 绝不向项目内指向项目目录外部的符号链接目标写入模板补齐内容；
  - `infra/logs` 真实目录迁移严格限制在**同一文件系统**内，跨设备（`EXDEV`）在写凭据前直接拒绝，绝不半途复制或删除源日志。
- **重跑幂等性**：激活 6 步均按幂等原子替换设计（不依赖脆弱回滚链）；若中途因权限或外部中断退出，修复原因后原命令重跑即可收敛至完整状态。
- **常见报错排查**：
  - **报 Excel 序列号数值格式错误**：打开对应 `.xlsx` 工作簿，将序列号列单元格格式设为文本（或添加前导文本引号）并补齐丢失的前导 `0` 后重新运行 `--validate`。
  - **Linux 报 `Linux requires explicit --host-role before any write`**：按本机实际定位补充 `--host-role=workstation` 或 `--host-role=management-server`。
  - **报 `p2p.xlsx 落入 unknown 分类设备`**：核对工作簿内设备主机名命名是否匹配项目 `p2p-rules/01-inventory.log` 分类规则或 `02-devices_config.csv` 清单。
