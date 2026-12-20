# `tools/http-doctor.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/http-doctor.py` 是面向 HTTP-ZTP 管理服务器的 **1 秒纯只读全局状态体检仪（`v3.1.22 REQ13` + `REQ20` + `OBS-4` + `FB13`）**。它将分散在文件系统、发布台账、systemd 服务、后台 Worker PID、请求队列、系统部署锁、Python 虚拟环境、DHCP 地址池租约以及磁盘硬链去重空间中的关键健康指标汇聚到一屏报告（或 `--json` 结构化字典），且**严格承诺免锁阻塞、零磁盘写入、无权限读取项显式标为 `UNKNOWN` 而绝不崩溃或误报 `OK`**。

- **上游调用方**：
  - **操作员或管理员人工 CLI**：日常巡检、`11-load.py` 发布前后体检、存量 `/var/www/html` 迁移验收、`hotfix.py` 异常后核查，运行 `python3 tools/http-doctor.py [-p <project>] [--json]`（或加 `sudo` 以获取跨用户持锁进程与 root 私有回执完整视图）。
- **下游只读复用的检查模块**：
  - `tools/project_contract.py` & `tools/project_loader.py`（解析活动项目指针与 `01-global.yaml` 分域哈希 `compute_global_yaml_domain_hashes`）；
  - `ztp/tools/dhcp_lease_audit.py`（审计各 DHCP 子网池容量、利用率 `>=90%` 预警与单 IP 租约冲突）；
  - `tools/storage_budget.py`（基于 `st_blocks` 与 `(st_dev, st_ino)` 硬链去重统计真实磁盘占用及挂载点剩余空间）；
  - `tools/deployment_lock.py`（非阻塞 `LOCK_SH | LOCK_NB` 探测部署锁占用并通过 `/proc/<pid>/fd` 或 `lsof` 反查持锁进程）；
  - `tools/hotfix.py`（定位私有 `hotfix-backup/` 目录检查中断的热修批次）；
  - `infra/deps.py`（按需动态加载以只读核验 `infra/dependencies.json` 与 `~/.venvs/http/*` 虚拟环境完整性）；
  - `tools/exec_trace.py`（轻量运行追踪接入）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **智能区分“需重跑 `11-load` 的配置漂移”与“免重跑 `11-load` 的独立运维改动”**：通过对比 `01-global.yaml` 的 `ztp_delivery_sha256` 与 `independent_ops_sha256` 双域哈希，当操作员仅修改了独立固件升级策略、`issue-tracker`、`bcm` 或 `execution-trace` 段时，明确报告 `OK`（`independent_ops_ready`：“运行期动态配置已就绪，无需重跑 11-load”）；同时自动检测新增/变更的 `*.pub` 公钥并给出存量交换机免重装补推指引。
  2. **准确识别 `DHCP disabled` 预期状态（`FB13` 核心契约）**：当项目已发布 `current-release.json`（`dhcp_status=disabled`）或 `01-global.yaml`（`common.mgmt.dhcp-server.status: disabled`）明确禁用 DHCP 时，系统服务与第 5 节 DHCP 地址池/租约核验均显式呈现为 **`DISABLED (expected)`**（健康状态计为 `OK`），绝不因 `isc-dhcp-server` 未运行或 `/var/lib/dhcp/dhcpd.leases` 不存在而误报 `WARN` / `ERROR`；同理 `ztp.status=disabled` 时未运行的 `ztp-monitor` / `manual-ztp-worker` 也识别为预期关闭。
  3. **秒级透视锁争用与硬链去重真实占盘**：当部署锁忙时，不阻塞等待，直接定位持锁进程的 `PID`、运行时长 `elapsed` 与完整命令行；统计 `generations/` 等大量使用硬链接的目录时按真实物理块去重计算，避免虚高误判磁盘告急。
- **支持的运行环境与权限要求**：
  - 支持在 Ubuntu Native 管理服务器、Linux/macOS 工作站及容器内只读运行；
  - 普通用户可直接运行（涉及 `root` 私有目录如 `load-records` 或其他用户 `/proc/<pid>/fd` 无权限时自动标 `UNKNOWN`）；使用 `sudo python3 tools/http-doctor.py` 可获得 100% 完整核验结果。

## 3. 脚本自身架构与核心数据结构

脚本围绕核心纯函数 `inspect_health()` 构建六大只读检查域，汇总生成 Schema v1 体检字典：

1. **`deployment`（部署树、项目漂移与历史残留域）**：
   - 检查 `DAY0-Prepare/activate-project`、`current-release.json` 输入摘要与双域哈希、`load-records/current_success.json`、新增 `*.pub` 公钥、旧 `/var/www/html` 迁移残留、`hotfix-backup/*/event.json` 未完成批次（状态非 `completed`/`rolled_back` 判 `ERROR`）及 `/var/lib/http-ztp-finish/finish-pending.json` 遗留标记。
2. **`services`（系统服务、常驻 Worker、队列与持续模式域）**：
   - 通过 `systemctl show` 检查 `apache2.service` 与 `isc-dhcp-server.service`；
   - 通过 PID 文件 + `os.kill(pid, 0)` + `/proc/<pid>/cmdline` 核验 `ztp_monitor`、`switch_collection_worker`、`manual_ztp_worker`（防止陈旧 PID 或进程名不符伪装存活）；
   - 读取 `monitor/status/` 下的 `switch-collection.status.json`、`yaml-backup.status.json`、`manual-ztp.request.json` 排队数，以及 `continuous-collection.status.json` / `continuous-backup.status.json` 是否处于 `stopped` 待恢复状态。
3. **`deployment_lock`（非阻塞部署锁与持锁进程域）**：
   - 以 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` 打开锁文件并尝试 `flock(LOCK_SH | LOCK_NB)`，探测成功后立即解锁释放；若返回 `EWOULDBLOCK` 则只读遍历 `/proc/<pid>/fd` 匹配 `(st_dev, st_ino)`（回退 `lsof -F pc`）提取持锁进程详情。
4. **`dependencies`（Python 依赖表与受管 venv 域）**：
   - 校验 `infra/dependencies.json` Schema 并在内存中调用 `infra/deps.py` 的 `check_venv_target(..., import_probe=False)` 检查 `~/.venvs/http/` 下 `venv-cabletracker` 与 `venv-ibsw-upgrade` 的 `pyvenv.cfg`、`bin/python` 及锁定包状态。
5. **`dhcp_pools`（DHCP 地址池余量与活跃租约冲突域）**：
   - 当 DHCP 禁用时直接标为 `DISABLED (expected)`（状态 `OK`）；当 DHCP 启用时调用 `dhcp_lease_audit.audit_project_dhcp_leases()` 计算每个 `shared_network` 的总池容量、池内静态保留、池内活跃动态租约、预计剩余数、利用率百分比（`>=90%` 标 `WARN`）及单 IP 冲突详情。
6. **`storage_budget`（分目录硬链去重占盘与挂载点空间域）**：
   - 调用 `storage_budget.collect_project_storage_report()` 输出各分类目录真实分配字节数、硬链去重计数及所在挂载点可用空间百分比。

## 4. 核心逻辑与端到端执行流程

1. **CLI 参数解析与追踪挂载**：解析可选 `-p/--project` 与 `--json`，挂载 `exec_trace` 轻量入口。
2. **六大域顺序无副作用探测**：
   - 解析代码树根 `HTTP_ROOT` 与目标项目，依次执行部署与漂移核查 → 系统服务、Worker、队列与持续采集核查（应用 `dhcp_disabled` / `ztp_disabled` 预期状态规则） → 非阻塞部署锁探测 → 受管 Python venv 核验 → DHCP 地址池审计（或 `DISABLED (expected)` 短路） → `st_blocks` 存储预算统计。
3. **全局状态聚合规则（`overall_status`）**：
   - 汇总全部子项状态，按严重度优先级聚合：**存在任一 `ERROR` 则全局为 `ERROR` > 存在任一 `WARN` 则为 `WARN` > 存在任一 `UNKNOWN` 则为 `UNKNOWN` > 全部正常则为 `OK`**。
4. **渲染输出与退出码判定**：
   - `--json` 输出排序良好的完整 JSON；默认终端模式输出分节对齐的 6 大板块体检摘要；
   - **仅当 `overall_status == "ERROR"` 时返回退出码 `1`**，`OK` / `WARN` / `UNKNOWN` 均返回退出码 `0`（避免日常巡检因无权限 `UNKNOWN` 或轻度提示告警中断自动化脚本，结构化判断可直接读取 JSON 的 `overall_status`）。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `-p, --project <PROJECT>`：指定要检查的 DAY0 项目名或路径（省略时默认检查 `DAY0-Prepare/activate-project` 当前激活项目）。
- `--json`：以结构化 JSON 格式输出全部六大体检域数据（Schema `schema_version: 1`）。

### 5.2 只读输入源与输出契约
- **读取文件与系统接口**：`DAY0-Prepare/activate-project`、`<project>/{01-global.yaml,02-devices_config.csv,02-dhcp-subnet_config.csv,*.pub,99-output-ztp/*}`、`monitor/status/*`、`/run/http-ztp/deployment.lock`、`infra/dependencies.json`、`~/.venvs/http/*`、`/var/lib/dhcp/dhcpd.leases`、`/var/lib/http-ztp-hotfix/hotfix-backup/`、`systemctl show`。
- **磁盘写入产物**：**零磁盘写入**（纯标准输出报告）。
- **标准退出码**：`0`（`overall_status` 为 `OK`、`WARN` 或 `UNKNOWN`）、`1`（检测到损坏的 `current-release.json`、服务 `failed`、PID 进程篡改、中断的热修批次或损坏的 venv 等明确 `ERROR`）、`2`（CLI 参数错误）。

## 6. 安全边界、幂等性与排障要点

- **绝不阻塞线上事务**：探测部署锁仅使用非阻塞共享锁试探并立即释放（微秒级），即使后台正在运行大型 `11-load.py` 或 `tar-for-download.py`，`http-doctor.py` 也能在 1 秒内立即返回并精确展示持锁进程 PID 与运行时长。
- **不以猜测代替核验**：凡因非 `root` 权限无法读取的文件或进程信息一律如实标记 `UNKNOWN` 并提示 `sudo`，绝不静默伪装成 `OK`。
- **常见体检告警处置速查**：
  - **`11-load 漂移检查: [WARN] load_required`**：先运行 `python3 DAY0-Prepare/11-load.py --diff -p <project>` 查看具体哪几台设备或策略发生了变化，确认后执行正式 `11-load.py`；
  - **`continuous/collection: [WARN] stopped`**：说明持续采集因服务重启或同步进入安全暂停态，登录 `/monitor/monitor.html` 用 `nvis` 账号重新开启周期采集即可；
  - **`热修批次完整性: [ERROR]`**：检查 `/var/lib/http-ztp-hotfix/hotfix-backup/<batch_id>/event.json` 中的 `unrestored_targets` 并用备份文件恢复。
