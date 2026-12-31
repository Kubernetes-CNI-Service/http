# `tools/helper-extract-snmac.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/helper-extract-snmac.py` 是面向存量已上线机房或纯监控模式项目的 **硬件序列号（`sn`）与管理网口 MAC（`eth0_mac`、`eth1_mac`）自动提取回填工具**。在现场前期未逐台抄录几百台交换机条码（以 `COL-ID-GUARD` 空 MAC/空 SN 模式先行完成首轮监控采集与配置备份）后，操作员手工运行本工具即可从已采回的 `.info` 监控归档包（及可选 `99-output-backup/` 备份清单）中一次性提取真实硬件 `SN` 与双管理口 `MAC`，安全回填或核对 `<project>/02-devices_config.csv`。

- **上游触发方**：
  - **驻场工程师人工 CLI**：在管理服务器或本地工作站执行 `python3 tools/helper-extract-snmac.py [-p <project>] [--check] [--json]`（不被任何自动采集或 `11-load.py` 脚本隐式调用）。
- **上游数据来源**：
  - `<project>/99-output-monitor/ethernet/eth-info/*.tar.gz`（Cumulus 以太网与 SPX 交换机 `.info` 快照）；
  - `<project>/99-output-monitor/infiniband/ib-info/*.tar.gz`（InfiniBand 交换机 `.info` 快照）；
  - `<project>/99-output-monitor/infiniband/ufm-info/*.tar.gz`（UFM Appliance 服务器 `.info` 快照）；
  - `<project>/99-output-monitor/nvlink/nvsw-info/*.tar.gz`（NVLink 交换机 `.info` 快照）；
  - 可选补充源：`<project>/99-output-backup/*-backup/devices_config.csv`（配置备份提取的 `sn`、`eth0_mac`、`eth1_mac`）。
- **下游消费方与依赖模块**：
  - 更新后的 `<project>/02-devices_config.csv` 经 `DAY0-Prepare/11-load.py` 提交后，正式锁定三级身份守卫（`MAC + SN` 双因子强校验）与 DHCP/ZTP 静态绑定；
  - 仅依赖 Python 标准库及只读公共规范模块 `tools/device_identity.py`、`tools/cli_args.py`、`tools/fs_atomic.py`。

写回正式设备总表后自动刷新六张分类表。只读检查或另存普通输出不修改活动项目。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **告别数百台设备人工抄录条码与 MAC**：4K/8K 集群常有数百台 Ethernet、IB、NVLink 交换机与 UFM 节点，手工收集 `sn` 与 `eth0_mac`/`eth1_mac` 极易填串或遗漏；本工具直接解析已验证主机名的设备自报硬件信息，数秒内完成上千个字段精确回填；
  2. **多平台异构输出统一解析**：自动适配 Cumulus（`decode-syseeprom` TLV `0x23` + `nv show platform` + `ip -o link`/`ip addr`）、NVOS IB/NVLink（`nv show platform` + `eth0`/`eth1`）以及 UFM Appliance（`dmidecode` System Serial Number + `01-global.yaml` `interfaces.alias` 映射的 `eno8303`/`eno8403` 物理口 MAC）；
  3. **冲突零静默覆盖（Fail-Safe）**：当 CSV 中已填有非空 `sn` 或 `MAC` 且与实机采集值不一致时，默认报告 `[CONFLICT]` 拒绝覆盖并以退出码 `1` 告警，仅在显式传入 `--overwrite-conflicts` 时才用实机值修正。
- **运行环境与权限要求**：
  - 纯 Python 标准库实现（零第三方依赖），支持 macOS / Linux 工作站与 Ubuntu 管理服务器，普通操作员权限直接运行（无需 `sudo`）。

## 3. 脚本自身架构与核心数据结构

1. **单机硬件身份记录（`ExtractedIdentity`）**：
   - 归一化存储 `(hostname, sn, eth0_mac, eth1_mac, source_member)`；
   - 所有提取出的 `sn` 经 `device_identity.normalize_sn()` 过滤占位词（`NA`/`TBD`/`UNKNOWN` 等）与 MAC 形态误填串；所有 `MAC` 经 `device_identity.normalize_mac()` 统一为小写冒号分隔 `aa:bb:cc:dd:ee:ff` 并剔除全零/广播地址。
2. **双阶段主机名对齐器**：
   - 优先按完整域名（FQDN，大小写不敏感）1 对 1 精确匹配 `02-devices_config.csv` 的 `hostname`；
   - 次选在同作用域（`prod` 排除 `type=air`，`air` 仅选 `type=air`）内按无歧义短名 `short_key` 唯一匹配，杜绝跨环境同名串写。

## 4. 核心逻辑与端到端执行流程

1. **参数解析与项目定位**：`--help` 在任何文件读取前零副作用返回；未传 `--csv` 时通过 `-p/--project` 或 `DAY0-Prepare/activate-project` 自动定位 `<project>/02-devices_config.csv`。
2. **自动发现最新采集源**：未显式传 `--info` 时，自动选取项目四类 `*-info` 目录下最新的合格 `.tar.gz` 归档及最新备份批次 `devices_config.csv`。
3. **流式解析与字段对账**：逐成员提取 `sn`、`eth0_mac`、`eth1_mac`，对比目标 CSV 对应列，分类统计 `to_fill`（原为空待填入）、`already_matching`（原值与实机一致）与 `conflicts`（原值与实机不符）。
4. **按需原子写回**：`--check` 模式仅打印差异并返回校验码；默认写模式下有冲突且未加 `--overwrite-conflicts` 时保留冲突字段并返回 `1`，其他空字段仍可写入。总表变更后自动刷新分类表；无变更时零磁盘写入保持原文件 `inode`/`mtime` 不变；有更新时通过 `fs_atomic` 原子替换 CSV，随后提醒操作员运行 `11-load.py` 生效。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数（`allow_abbrev=False`，无 `-v/--verbose`）
- `-p, --project <PROJECT>`：指定目标 DAY0 项目名或路径（默认读取当前激活项目）。
- `--csv <FILE>`：显式指定待更新/核对的 `02-devices_config.csv` 文件路径。
- `--info <PATH>`（可多次传入）：指定 `.tar.gz`/`.tgz` 归档、`.info` 文件或包含它们的目录；省略时自动扫描项目最新四网归档与备份 CSV。
- `--scope {prod,air,all}`：限定匹配的 CSV 设备范围（默认 `prod`）。
- `--check`：只读核对预览模式，不修改 CSV（存在冲突返回 `1`，零冲突返回 `0`）。
- `--overwrite-conflicts`：允许用实机采集到的权威硬件值覆盖 CSV 中不一致的旧值。
- `--json`：输出结构化 JSON 对账与更新摘要。

### 5.2 输入源与输出产物
- **输入源**：`<project>/02-devices_config.csv`、`<project>/01-global.yaml`（可选读取 UFM 网口别名）、监控 `.info` 归档包及备份 CSV。
- **输出产物**：原位原子更新 `<project>/02-devices_config.csv`（保留全部原有列顺序与其余业务列内容不变）。
- **标准退出码**：`0`（成功更新、无变更幂等完成或 `--check` 零冲突）、`1`（检测到字段冲突未授权覆盖或运行期错误）、`2`（CLI 参数或输入路径错误）。

## 6. 安全边界、幂等性与排障要点

- **严格幂等性**：回填完成后再次运行，全部命中 `already matching`（`to fill: 0`），不触发任何磁盘写入。
- **与 `open_release_inventory` 的衔接**：写回新的 `sn`/`MAC` 会改变 `02-devices_config.csv` 的 SHA-256，属于正式库存变更；回填核对无误后请执行一次 `DAY0-Prepare/11-load.py` 刷新 `current-release.json` 快照。
