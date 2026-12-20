# `infra/infra-teardown.sh` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infra/infra-teardown.sh` 是 `infra/infra-setup.py` 的配对**宿主机基础设施精准回滚与受管软件包卸载脚本**。它严格依据 `/var/lib/http-infra/` 下由 `infra-setup.py` 记录的增量状态台账（`installed-packages`、`managed-files`、`original-timezone`、`original-timesyncd-unit-state`、`apache-default-site-enabled`），仅卸载当年由 `infra-setup` 新安装的软件包并恢复首次修改前的系统配置文件备份，**绝不误删宿主机原有的预装软件，且在保留既有 Apache 时严格守护 V2 鉴权公开边界不退化**。

- **上游调用方**：
  - **`DAY0-Prepare/13-unload.py --teardown-infra`**：在 `02-unsetup.py` 已移除 `activate-project` 指针后，显式传入 `--non-interactive --yes --log-dir DAY0-Prepare/<project>/99-output-infra` 调用本脚本完成管理机基础设施回滚；
  - **`infra/deploy_infra.py --teardown`**：将本脚本推送至远端 `type=server` / `server_mgmt` 客户端节点并以 `bash ./infra-teardown.sh --non-interactive --yes` 执行客户端回滚；
  - **管理员人工 CLI**：在管理服务器或客户端以 `sudo bash infra/infra-teardown.sh [--yes]` 直接运行。
- **下游交互的受管组件**：
  - 读取并核验 `infra/apache/boundary.py`（计算预期 V2 边界配置 SHA-256）、`/usr/local/lib/http-ztp/control-auth.py` 与 `/usr/local/lib/http-ztp/control_auth.py`（核验固定 SHA-256 并通过有界超时 FIFO 管道调用 `monitor-authority-attest-decision` 与 `validate`）；
  - 调用系统 `systemctl`、`apt-get remove --purge`、`timedatectl`、`a2ensite`/`a2dissite`、`apache2ctl configtest`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **只卸载增量安装软件（Ownership-Only Removal）**：逐行核验 `/var/lib/http-infra/installed-packages`——只有登记在该台账中且当前仍已安装的包才会执行 `apt-get remove --purge`；宿主机在运行 `infra-setup.py` 之前早已预装的 `apache2`、`docker-ce`、`python3` 等软件完全保留；
  2. **存留 Apache 的 V2 鉴权边界防裸奔保护（`preserve_apache_control_boundary`）**：若管理服务器上存在受保护的监控页面/控制 CGI，或 `apache2` 系宿主机预装因而不随本次 `teardown` 卸载，脚本在改动任何包/配置之前、卸载包之后以及重启保留的 `apache2` 之前，**三次强制核验** `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf` SHA-256、`control-auth.py`/`control_auth.py` 成对哈希、Monitor 缓存权威状态（`attest-valid`）及 `/etc/http-ztp/control-users.htpasswd` 有效性，并在 `apt purge` 前后快照保护该边界文件不被误删——一旦任何鉴权项异常，立即强制 `systemctl stop apache2` 拒绝裸奔重启；
  3. **兼容 `unsetup` 后的受控项目日志落盘（`--log-dir`）**：当 `13-unload.py` 先执行了 `02-unsetup.py` 使 `DAY0-Prepare/activate-project` 消失、`infra/logs` 处于预期的悬空链接态时，允许且仅允许在这种精确状态下通过 `--log-dir DAY0-Prepare/<project>/99-output-infra` 将回滚日志安全写入原项目的输出目录。
- **支持的运行环境与权限要求**：
  - 运行于 Ubuntu 22.04 / 24.04 原生宿主机（管理服务器或受管客户端；Docker 容器不支持且无需此脚本）；
  - 必须以 `root`（`EUID == 0` / `sudo`）执行。

## 3. 脚本自身架构与核心数据结构

1. **双锁与日志目录安全绑定层**：
   - 全程持有 `/run/lock/http-infra.lock`（FD 9，`flock -x`）与日志目录解析期间的 `infra/.logs.lock`（FD 8，`flock -x`）；
   - 检查无 `.logs-migration.*` 未结迁移标记，严格验证 `infra/logs` 或 `--log-dir` 路径每一级均非符号链接且位于合法的 `DAY0-Prepare/<project>/99-output-infra`（或客户端本地 `logs/`），打开回滚日志文件描述符 FD 3。
2. **有界子进程与孤儿描述符清理器（`capture_monitor_authority_decision`）**：
   - 调用 `control-auth.py monitor-authority-attest-decision` 时，在 `/run/http-ztp-monitor-decision.*` 下创建命名管道，配合 11 秒 `/usr/bin/timeout --signal=KILL`、4097 字节读取上限与 `/proc/<pid>/fd` 持有者精确清理函数 `terminate_monitor_authority_capture_holders()`，确保异常卡死子进程绝不泄漏挂起管道。
3. **状态台账与公开回执更新器（`write_public_status`）**：
   - 注册 `EXIT` trap（`on_teardown_exit`），无论正常完成（`completed`）、用户取消（`aborted`）还是中途报错（`failed`），均原子更新 `infra/infra-status` 记录 `last_action=teardown`、`status`、`exit_code`、`log_file` 与剩余 `recorded_packages` 数量。

## 4. 核心逻辑与端到端执行流程

1. **参数解析、Root 校验与加锁绑定日志**：
   - 解析 `--non-interactive`、`--yes`、`--log-dir <DIR>`、`-h/--help`；校验 `EUID == 0`，获取 `/run/lock/http-infra.lock` 并绑定本次 `infra-teardown-<YYYYMMDD_HHMMSS>-<pid>.log`。
2. **预检盘点与交互倒计时确认**：
   - 读取 `/var/lib/http-infra/run-info` 与 `installed-packages`（严格校验包名符合 Debian 命名规范），区分“当前仍安装的待卸载包”与“已不在系统的陈旧条目”；
   - 若未传 `--yes`：在 `--non-interactive` 或非 TTY 下直接以退出码 `2` 拒绝；在交互终端展示待卸载列表并等待 `15` 秒确认（超时或输入非 `y/yes` 自动置 `aborted` 并以 `0` 安全退出）。
3. **写前 Apache 鉴权边界预核验与快照**：
   - 若检测到本机存在 Apache 控制面或受保护 Monitor 内容，先执行 `preserve_apache_control_boundary` 核验全部哈希与凭据，并将 `http-ztp-public-boundary.conf` 快照备份至 `/tmp/http-ztp-apache-boundary.*`（`0600`）。
4. **三步核心回滚流水线**：
   - **Step 1 — 停止受管包服务并恢复原始时区**：对 `installed-packages` 中登记的 `lldpd`、`apache2`、`isc-dhcp-server` 先停止 systemd 服务；在 `tzdata` 可能被第 2 步卸载前，提前按 `original-timezone` 恢复系统原始时区；
   - **Step 2 — 精确卸载记录软件包**：以 `DPkg::Lock::Timeout=600` 执行 `apt-get remove --purge -y`，逐包用 `dpkg -s` 核实确已移除后才从 `installed-packages` 中销账（`forget_package`）；清理已缺失包的陈旧记录；
   - **Step 3 — 恢复系统配置文件与服务状态**：恢复并复核保护的 `http-ztp-public-boundary.conf`（始终保留持久 V2 鉴权边界不被删除或退化）；按 `managed-files` 白名单将 `/etc/hosts`、`/etc/systemd/resolved.conf`、`/etc/systemd/timesyncd.conf`、`/etc/lldpd.d/lldpcli.conf`、`/etc/apache2/ports.conf`、`http-ztp-listeners.conf` 等恢复至最早的 `.http-infra.bak.*` 原件（或删除无原件的新建配置）并恢复 `000-default` 原始启停状态；重启活跃的 `systemd-resolved` / `systemd-timesyncd`（或恢复其原始 `masked` 状态）；若宿主机预存 `apache2` 未被卸载，再次复核边界与 `apache2ctl configtest` 后安全重启 `apache2`。
5. **收尾清理与状态封口**：当 `installed-packages` 已全部清空且 `managed-files` 已处理完毕时，移除 `/var/lib/http-infra` 空目录，写入 `teardown_status=completed` 并以 `0` 退出。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `--yes`：确认执行配置回滚与已记录软件包卸载。
- `--non-interactive`：禁止交互提示（必须同时传入 `--yes`，否则以退出码 `2` 拒绝执行）。
- `--log-dir <DIR>`：**仅当** `02-unsetup.py` 已删除 `DAY0-Prepare/activate-project` 且 `infra/logs` 仍为 setup 创建的规范项目软链时可用，显式指定日志目录为 `DAY0-Prepare/<project>/99-output-infra`（供 `13-unload.py --teardown-infra` 传入；其他状态下传入会报错拒绝）。
- `-h, --help`：打印帮助说明并零副作用返回 `0`。

### 5.2 输入源与输出产物
- **输入源**：`/var/lib/http-infra/{installed-packages,managed-files,original-timezone,original-timesyncd-unit-state,apache-default-site-enabled,run-info}`、`*.http-infra.bak.*`、`infra/apache/boundary.py`、`/usr/local/lib/http-ztp/{control-auth.py,control_auth.py}`、`/etc/http-ztp/control-users.htpasswd`。
- **输出产物**：恢复至初始状态的系统配置文件、`infra/infra-status`（`last_action=teardown`）与 `infra-teardown-<YYYYMMDD_HHMMSS>-<pid>.log`。
- **标准退出码**：`0`（回滚完成或交互取消/15 秒超时自动取消）、`1`（非 `root` 运行、锁或日志路径异常、Apache 鉴权边界校验失败导致安全停服、或包卸载后仍残留）、`2`（未知选项、缺少 `--log-dir` 参数值或 `--non-interactive` 未配合 `--yes`）。

## 6. 安全边界、幂等性与排障要点

- **受管文件路径严格白名单**：`restore_managed_files` 仅允许操作硬编码白名单内的 9 条系统配置路径，若 `/var/lib/http-infra/managed-files` 出现任何白名单外路径立即报错退出，杜绝状态文件被污染引发任意文件覆盖/删除。
- **重跑幂等性**：若中途因 APT 锁超时中断，已成功卸载的包已逐个销账，再次运行 `sudo bash infra/infra-teardown.sh --yes` 会继续处理剩余条目直至清空台账；全部回滚完成后重复运行为空操作并安全返回 `0`。
- **常见报错排查**：
  - **报 `Authenticated Apache boundary V2 is missing/unsafe ... Apache remains stopped`**：说明在回滚前 Apache 公开边界或控制鉴权组件已被外部破坏，脚本已将 `apache2` 紧急停止保护现场；按报错提示先运行 `sudo python3 infra/infra-setup.py --mgmt --install-apache --apply` 修复边界后再重试回滚；
  - **报 `classification=recovery-in-progress`**：按提示先运行 `sudo ./infra/infra-setup.py --recover-monitor-authority --apply` 结清恢复状态后再执行回滚。
