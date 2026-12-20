# `tools/tar-for-download.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/tar-for-download.py` 是管理服务器上统一的**三大层项目全景备份、排障快照与结项停服静止封存工具（`v3.1.22 REQ22-B / REQ27`）**。它将项目完整输入与生成历史（含敏感凭据与外部输入软链物化）、仓库运行态发布树与宿主机系统服务快照一次性打包为自包含、`0600` 权限且附带逐文件 SHA-256 自检清单（`archive-manifest.json`）的 `<project>-<YYYYMMDD-HHMMSS>-download.tar.gz`，供工程师下载回本地安全留档、审计或通过配对工具无损导回。

- **上游调用方**：
  - **操作员/管理员人工 CLI**：在 Ubuntu Native 管理服务器上执行在线热备（`sudo python3 tools/tar-for-download.py -p <project>`）或结项停服封存（`sudo python3 tools/tar-for-download.py -p <project> --stop-services --yes`）；
  - **`host-tools/deploy.sh archive`**：在通用 Docker 容器部署模式下，由宿主机持锁调用容器内 `tar-for-download.py` 生成归档并拷回宿主机。
- **下游配对消费方与协同模块**：
  - **配对导回与审阅工具**：`tools/import-from-download.py`（严格校验包内 `archive-manifest.json` 逐成员大小与 SHA-256，支持 `--review-only` 本地只读审阅或无覆盖增量导回 `DAY0-Prepare/<project>`）；
  - **停服联动脚本**：当指定 `--stop-services` 时，在全程持有的全局部署锁内继承锁 FD 调用 `DAY0-Prepare/13-unload.py <project> --stop-only --yes` 先停止受管服务再执行静止态打包；
  - **依赖公共模块**：内部归档公共规则层、`tools/cli_args.py`、`tools/deployment_lock.py`、`tools/operator_identity.py`、`tools/ztp_service_runtime.py`、`tools/exec_trace.py`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **三大层全景自包含留档 + 外部软链安全物化**：
     - **第一层 `DAY0-Prepare/<project>/`**：完整收录项目输入、`99-output-*` 生成与监控证据、项目凭据（`cre.json`、`bcm-*.pem/key`），自动排除体积庞大的共享 OS `.bin` 镜像、离线 APT 缓存与固件（以及管理服务器本地公钥与非规范临时文件），并将符合白名单的外部项目输入软链接自动物化为普通文件，同时生成 `symlink-manifest.json` 记录原始链接来源与哈希；
     - **第二层 `runtime-tree/`**：收录当前活动项目在仓库树内发布的 `dhcpd*.conf`、`dhcpd_*.hosts`、`ztp.json`、`ztp-bootstrap_*.sh`、`cumulus/nvos generated`、`ztp/status`、`monitor/status`、`monitor.html` 与 `infra/logs`；
     - **第三层 `service-snapshot/`**：采集宿主机 `/etc/dhcp/dhcpd.conf`、`/var/lib/dhcp/dhcpd.leases`、Apache 站点与日志、`ip addr`/`ip route`/`ss -tulnp`/`df -h`/`systemctl status`/`journalctl` 快照、Git HEAD 与热修台账至 `host-summary.txt`（非 `root` 运行遇到无权限日志不崩溃，自动记入 `collection-notes.json`）。
  2. **归档内逐成员 SHA-256 闭环自验证（`archive-manifest.json`）**：写完临时 `.tar.gz` 并 `fsync` 后，立即通过同一底层文件描述符重新解压打开，逐一核对每个普通文件成员的存在性、字节长度与重新流式计算的 SHA-256 与 `archive-manifest.json` 100% 吻合后，才允许原子发布到最终路径！
  3. **结项停服静止封存全程单锁闭环（`FB7-C2` + `FB9-J5`）**：`--stop-services` 先拿系统部署排他锁，在停服前完成激活项目 inode/属主复核、外部输入软链可读性预检与目标挂载点剩余磁盘空间检查，再调用 `13-unload.py --stop-only` 停服并在同一把锁内完成打包发布。
- **支持的运行环境与权限要求**：
  - 在线热备支持 Native 管理服务器、工作站与容器内运行（推荐加 `sudo` 以完整采集 root 级 DHCP 租约与 Apache 日志；经 `sudo` 生成的 `0600` 归档会自动 `fchown` 移交给 `SUDO_UID` 发起操作员，方便直接 `scp` 下载）；
  - `--stop-services` 仅支持 Native `systemd` 管理服务器上的当前激活项目，且必须以 `sudo` / `root` 运行（Docker 容器停服归档统一在宿主机执行 `./host-tools/deploy.sh archive --stop-services`）。

## 3. 脚本自身架构与核心数据结构

1. **三层采集与清洗管线**：
   - `sanitize_project_archive()`：过滤传输排除项、重建型 `latest` 软链、非规范私有 `load-records` 条目（仅保留合规的 `current_success.json` 与 `attempt-<32hex>.json`），并将管理服务器公钥位置置为空占位；
   - `_precheck_project_archive_inputs()`：在停服与写盘前预扫描项目树与白名单外部输入软链，精确估算物化后总字节数与成员数；
   - `check_free_disk_space()`：要求输出父目录所在挂载点可用空间大于 `估算源字节 + tar 头部开销 + max(10%, 1 MiB)` 安全余量。
2. **防竞态目录描述符与单链接原子发布模型**：
   - 使用 `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` 锁定输出父目录 `parent_fd`，在其下以 `O_CREAT | O_EXCL | O_NOFOLLOW` 和 `0600` 权限创建随机隐藏临时文件 `.{label}-{hex}.tar.gz`；
   - 重打开自检通过、移交操作员属主并计算整包最终 SHA-256 前后，反复比对 `(st_dev, st_ino, st_mode, st_nlink==1, st_size, st_mtime_ns, st_ctime_ns)` 未被外部硬链或调包；
   - 未传 `--overwrite` 时使用 `os.link(..., dir_fd=parent_fd)` + `os.unlink` 保证绝不覆盖并发刚创建的文件；传 `--overwrite` 时核验旧目标为普通文件后执行 `os.replace`。
3. **包内自证清单结构**：
   - `archive-manifest.json`（Schema 1，格式标识 `http-ztp-download-v3.1.22`）：记录 `project`、`projects`、`all_day0`、`git_head`、`created_at`、`services_stopped_before_archive` 及按路径排序的 `files: [{"path", "size", "sha256"}, ...]`；
   - `DAY0-Prepare/<project>/symlink-manifest.json`（当存在物化外链时生成）：记录物化前的相对/绝对软链目标、真实源路径与 SHA-256。

## 4. 核心逻辑与端到端执行流程

1. **参数解析与范围门禁**：解析位置参数 `PROJECT` 或 `-p/--project`（互斥）、`-o/--output`、`--all-day0`、`--stop-services`、`--overwrite`、`-y/--yes`；显式拒绝已退役的旧整仓大包参数（退出码 `2`）；校验 `--all-day0` 不与 `--project` 或 `--stop-services` 混用。
2. **`--stop-services` 锁前确认（如启用）**：确认后端为 Native `systemd`、`euid == 0`、目标即为当前 `activate-project` 且操作员身份合规；非 `-y` 时要求交互输入完整 `yes` 确认。
3. **预检、可选停服与流式构建（`_build_locked_or_online`）**：
   - 若启用 `--stop-services`，先获取全局 `deployment_lock`，在锁内二次复核激活项目的真实路径、`(st_dev, st_ino)` 与属主未变，完成 `runtime-tree` / `service-snapshot` 预采集与目标磁盘剩余空间校验后，继承锁 FD 调用 `13-unload.py <project> --stop-only --yes` 停妥服务；
   - 在绑定 `parent_fd` 内流式写入第一层项目目录（自动物化合法外部输入软链并生成 `symlink-manifest.json`）、第二层 `runtime-tree/`、第三层 `service-snapshot/` 与顶层 `archive-manifest.json`。
4. **重打开逐文件哈希自检与 `0600` 原子发布**：
   - `lseek(0)` 重打开临时归档，核验核心归档文件齐全并调用 `_verify_reopened_archive_manifest()` 逐个普通成员复算 SHA-256；
   - 将文件属主移交给 `sudo` 发起操作员、强制 `0600` 权限、计算整包 SHA-256 并原子发布至输出路径（默认 `/tmp/<project>-<YYYYMMDD-HHMMSS>-download.tar.gz`）；
   - 打印归档范围、大小、整包 SHA-256、省略条目分类统计，以及 `[NON-DEPLOYABLE]` 与敏感凭据保管安全提示。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `PROJECT` / `-p, --project <PROJECT>`（互斥）：目标 DAY0 项目名或目录路径；省略时默认打包当前激活项目。
- `-o, --output <FILE>`：输出 `.tar.gz` 路径（默认 `/tmp/<project>-<YYYYMMDD-HHMMSS>-download.tar.gz`；禁止位于待打包源目录内部）。
- `--all-day0`：一次性打包 `DAY0-Prepare/` 下全部合格项目目录，并仅附带当前激活项目的 `runtime-tree/` 快照（不可与 `--project` 或 `--stop-services` 同用）。
- `--stop-services`：结项停服静止封存模式，持部署锁先执行 `13-unload.py --stop-only` 再打包（仅限 Native `systemd` 当前激活项目）。
- `--overwrite`：允许原子替换已存在的同名普通归档文件（拒绝替换符号链接或目录）。
- `-y, --yes`：跳过 `--stop-services` 交互确认提示。

### 5.2 输入源与输出产物
- **输入源**：`DAY0-Prepare/<project>/`（或全部合格项目）、仓库已发布运行态目录、宿主机 DHCP/Apache/systemd/网络状态与热修台账。
- **输出产物**：权限固定为 `0600` 的 `<label>-<YYYYMMDD-HHMMSS>-download.tar.gz`（内含 `DAY0-Prepare/`、`runtime-tree/`、`service-snapshot/` 与 `archive-manifest.json`）。
- **标准退出码**：`0`（打包与内部哈希自检全部通过并成功发布）、`1`（空间不足、外链断裂、锁冲突、停服失败或自检异常，自动清理临时残包）、`2`（CLI 参数互斥或使用已退役参数）。

## 6. 安全边界、幂等性与排障要点

- **敏感凭据最小权限保护**：由于下载包内包含完整项目配置与 `cre.json`、`bcm-*.pem/key` 等凭据，归档从创建那一刻起即为 `0600` 权限，且绝不允许放入公开代码仓或 Web 暴露目录；同时终端明确打印 `[NON-DEPLOYABLE]` 提醒该备份包专用于留档、排障与 `import-from-download.py` 导回。
- **无残包保证**：无论中途因磁盘写满、软链损坏还是校验失败退出，`finally` 块均通过 `(st_dev, st_ino)` 精确清理临时文件，目标路径不会留下半成品 `.tar.gz`。
- **常见报错排查**：
  - **报 `输出已存在；确认后使用 --overwrite`**：更换 `-o` 文件名或显式追加 `--overwrite`；
  - **报 `受管服务已停止但归档生成失败`**：检查 `/tmp`（或 `-o` 所在分区）空间及损坏外链后重跑；如需立即恢复线上服务，按错误提示执行 `sudo python3 DAY0-Prepare/11-load.py --host-role=management-server -p <project> --start-services`。
