# `host-tools/deploy.sh` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`host-tools/deploy.sh` 是 **Ubuntu 24.04 `linux/amd64` 通用 Docker 容器部署模式（`P2` / `P4` / `REQ23`）在宿主机侧的唯一受支持生命周期入口**。它将宿主机的镜像摘要验证、操作员目录属主核验、固定双路径 `:ro` 只读制品挂载、容器内配置发布、健康核验、在线/停服全景归档备份以及宿主侧极简回执写入封装为九个标准子命令（`up | load | status | health | restart | archive | unload | down | logs`），严格保证**只管理受管 `http-ztp` 容器，绝不修改宿主机原生 `apache2`、`isc-dhcp-server` 或宿主机 `/etc/hosts`**。

- **上游调用方**：
  - **操作员人工 CLI**：在已安装 Docker Engine 的 Linux 管理服务器宿主机上（由项目目录属主普通账号直接运行或经 `sudo` 运行）管理容器全生命周期。
- **下游调用的容器内脚本与宿主模块**：
  - **容器内入口与探针**：`/srv/http-ztp/docker/entrypoint.py`（`prepare-load`、`post-load`、`precheck-archive`、`stop-control-services`、`verify-stopped`）与 `/srv/http-ztp/docker/healthcheck.py`（动态 Apache 边界、鉴权与冷启动 `STARTING` 有界轮询核验）；
  - **容器内核心业务脚本**：`/srv/http-ztp/DAY0-Prepare/11-load.py`（`load` 子命令）、`/srv/http-ztp/DAY0-Prepare/13-unload.py`（`unload` 子命令）、`/srv/http-ztp/tools/tar-for-download.py`（`archive` 子命令）以及 `supervisorctl`（`status` / `logs`）；
  - **宿主侧引用的仓库模块**：`up` 预检时按需导入 `tools/devices_csv.py` 解析项目 `02-devices_config.csv` 设备类型（同时内置纯标准库缩进感知 YAML 解析回退，兼容未安装宿主 `python3-yaml` 的极简 Docker 宿主机）。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **不可变镜像摘要钉死与严格清单门禁（`--require-manifest` + `FB13` 契约）**：校验交付包根目录 `SHA256SUMS` 文件完整性、按需 `docker load` 离线镜像归档，并提取 `# image-id: sha256:<64hex>` 头部声明；在 `--require-manifest` 严格审计模式下，**一旦 `SHA256SUMS` 缺少镜像摘要头或出现多行重复且相互冲突的 `# image-id:` 声明立即报错拒绝**，随后 `docker run` **直接以精确不可变摘要 `$RESOLVED_IMAGE_ID`（而非可变 tag）启动容器**，并在启动后立即通过 `docker inspect --format '{{.Image}}'` 二次复核运行镜像摘要零漂移；
  2. **双路径 `:ro` 内核级只读制品保护**：将宿主机 `<project>` 读写挂载至 `/srv/http-ztp/DAY0-Prepare/<project>` 的同时，将 `<project>/image` 与 `<project>/firmware` 同时以 `:ro` 只读挂载到 `/srv/http-ztp/{image,firmware}` 及覆盖挂载到 `/srv/http-ztp/DAY0-Prepare/<project>/{image,firmware}`，从 Linux VFS 层彻底封堵任何容器进程从项目子路径篡改交换机 OS 镜像或固件；
  3. **零跨容器握手的宿主极简 `load` 回执（`P4`）与父进程全程持锁（`K5`/`K7`）**：写操作由独立 Python 父进程全程持有 `fcntl.flock` 独占锁且保持原终端 `stdin` 不变；`load` 成功后在宿主机 `~/.local/state/http-ztp/docker-load-receipt.json`（`0600`）写入脱敏命令回执；`archive --stop-services` 在停服前完成全部宿主路径、外链与双份暂存磁盘空间预检，验证服务全停后流式重写 `archive-manifest.json` 标记。
- **支持的运行环境与权限要求**：
  - 运行于具备 `docker` CLI 与 `python3` 的 Linux `amd64` 管理服务器宿主机；
  - **禁止以纯 `root`（操作员数值 UID 为 `0`）或针对 `root` 属主的项目目录执行 `up`**：必须由拥有 `<project>` 目录的非 root 操作员账号运行（若需访问 Docker socket 可由该操作员执行 `sudo ./host-tools/deploy.sh ...`，脚本自动通过 `SUDO_UID`/`SUDO_GID` 识别真实操作员身份）。

## 3. 脚本自身架构与核心数据结构

1. **零副作用前置解析与退役标志拦截层**：
   - 在触碰 Docker daemon、文件系统或锁之前先处理 `-h`/`--help`（退出码 `0`），并显式拦截 `-v/--verbose`、`-p/--project`、`--type`、`--scope`、`--force`、`--ztp-monitor-interval` 及旧整仓打包参数，给出精确替代参数指引并以退出码 `2` 退出；
   - `mark_seen()` 禁止同一单值选项重复传入，防止参数覆盖歧义。
2. **父进程 `flock` 宿主独占锁包装器**：
   - 对六个写/状态变更子命令（`up | load | restart | archive | unload | down`），自动定位锁路径（`root` 默认 `/run/lock/http-ztp-deploy-locks/deploy.lock`，普通用户默认 `~/.local/state/http-ztp/deploy.lock`；非默认 `DOCKER_HOST` 或容器名时带 16 位 SHA-256 后缀），通过 `exec python3` 持有 `0600` 普通文件 `LOCK_EX` 锁，注入 `HTTP_ZTP_HOST_LOCK_HELD=1`、`HTTP_ZTP_HOST_LOCK_FD` 与 `st_dev:st_ino` 身份后调用自身子进程，子进程入口通过 `verify_held_host_lock` 复核 FD 与路径 inode 一致。
3. **受管容器身份与交互二次快照防调包（`confirm_container_action`）**：
   - 仅操作携带 `com.nvidia.http-ztp.managed=true` 标签的容器（拒绝触碰同名外来容器）；
   - 交互确认前后分别执行 `snapshot_managed_container_identity()` 采集容器 ID、镜像 ID、运行状态、挂载表与宿主项目目录 `(st_dev, st_ino, st_uid)`，若等待用户输入期间容器或项目目录被并发替换，立即零副作用中止。
4. **核心持久化文件**：
   - 容器内运行环境持久化：`/var/lib/http-ztp/runtime-env.json`（`0600`，由 `entrypoint.py post-load` 写入 `worker_scope` 与轮询间隔，跨 `restart` 自动恢复）；
   - 宿主侧极简回执：`~/.local/state/http-ztp/docker-load-receipt.json`（`0600`，含 `schema_version: 1`、`cwd`、`argv_redacted`、`command_hint`、`project_dir`、`project_name`、`container_name`、`image_sha256`、`timestamp`）。

## 4. 核心逻辑与端到端执行流程

1. **`up`（校验交付包、项目属主并启动双 `:ro` 挂载容器）**：
   - `validate_project_and_packages`：核验操作员 `UID != 0`、`--project-dir` 为真实目录且属主 `UID == OPERATOR_UID`，检查 `01-global.yaml` 与 `02-devices_config.csv` 为普通文件，`image`/`firmware` 非符号链接；除非传 `--no-upgrade`，否则按当前 `--deployment-scope` 校验声明的全部 Cumulus / SPX / NVOS `.bin` 与 BIOS/CPLD 固件包均非空就绪；补齐缺失的 `image/`、`firmware/` 空目录（归属操作员）；
   - `verify_bundle_sha256sums_and_image`（含 **`FB13` 严格清单契约**）：拒绝符号链接 `SHA256SUMS`；若存在 `SHA256SUMS` 则执行 `sha256sum -c`，扫描全部 `# image-id: sha256:<64hex>` 头部注释——**若存在多个不一致的 `# image-id:` 头立即报错拒绝**；`--require-manifest` 强制要求存在经校验的 `SHA256SUMS` 与唯一固定的 `sha256:` 镜像 ID，并与 `HTTP_ZTP_EXPECTED_IMAGE_ID`（若设置）及本地加载镜像的实际 `{{.Id}}` 严格比对，得出 `$RESOLVED_IMAGE_ID`；
   - 若同名旧容器已存在，先核验其具备 `com.nvidia.http-ztp.managed=true` 标签再移除；随后以 `--network host`、最小 Linux Capabilities 集合（`--cap-drop ALL` + `CHOWN/DAC_OVERRIDE/FOWNER/SETGID/SETUID/NET_BIND_SERVICE/NET_RAW/NET_ADMIN/KILL`）、四个受管 Label、五条固定挂载（1 条 `:rw` + 4 条 `:ro`）及**精确固定摘要 `$RESOLVED_IMAGE_ID`** 执行 `docker run -d`；启动后立即复核容器实际 `Image` 等于 `$RESOLVED_IMAGE_ID` 并运行 `docker/healthcheck.py`。
2. **`load`（容器内配置生成、发布与宿主回执记录）**：
   - 核验受管容器运行中且可选 `--project-dir` 与挂载标签一致；若 `--start-ztp-monitor` 且 `--deployment-scope all` 而 `--ztp-monitor-scope auto` 则明确要求指定 `prod|air`；
   - 依次执行 `entrypoint.py prepare-load` → 容器内 `/opt/http-ztp/venv/bin/python -u /srv/http-ztp/DAY0-Prepare/11-load.py`（固定传 `--skip-infra --host-role=management-server`）→ `entrypoint.py post-load` → `healthcheck.py`（启动服务时带 `--require-active`）；
   - 自动对密码/Token/URL 凭据参数脱敏后，原子写入宿主 `0600` 文件 `docker-load-receipt.json`。
3. **`archive`（在线热备或停服静止封存）**：
   - **停服前全量预检**：核验输出路径不在项目目录内、父目录祖先无断链且可写、已存在目标仅在 `--overwrite` 且为普通文件时允许替换、项目内外部软链符合白名单且目标存在、宿主机可用空间满足 `stage_raw` 与重写归档双倍余量，并执行容器 `entrypoint.py precheck-archive`；
   - 若带 `--stop-services`，经交互快照确认后执行 `stop-control-services` 与 `verify-stopped`；
   - 调用容器内 `tools/tar-for-download.py` 生成暂存包并 `docker cp` 回宿主机，流式重写包内 `archive-manifest.json` 注入 `services_stopped_before_archive`、`archive_mode`（`online-hot-backup` 或 `stopped-services`）与 `container_runtime: "docker"`，最终以 `0600` 权限与操作员属主原子落盘。
4. **`status` / `health` / `restart` / `unload` / `down` / `logs`**：
   - `status` 与 `health`、`logs` 免抢宿主写锁只读运行；`unload` 核对可选 `--expect-project` 后仅卸载容器内运行态而保持容器存活；`down` 经快照确认后仅移除受管容器，100% 保留宿主机项目数据。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 子命令与受支持选项
- **九大子命令**：`up`、`load`、`status`、`health`、`restart`、`archive`、`unload`、`down`、`logs [SERVICE]`。
- **核心选项**：
  - `--project-dir <DIR>`：宿主机 DAY0 项目真实目录（`up` 必传；`load`/`archive` 传入时校验与当前挂载一致）；
  - `--deployment-scope {all,prod,air}` / `--ztp-monitor-scope {auto,prod,air}` / `--switch {all,eth,ib,nvl}` / `--monitor-interval <5..86400>`；
  - `--no-upgrade`：免检 OS `.bin` 与固件文件，仅做配置生成与引导；
  - `--start-services` / `--start-ztp-monitor` / `--import-configs <SEL>` / `--import-network {eth,spx,ib,nvl}`（用于 `load`）；
  - `--require-manifest`（用于 `up`）：强制要求经校验的 `SHA256SUMS` 与唯一不可变 `sha256:` 镜像 ID；
  - `--stop-services` / `-o, --output <FILE>` / `--overwrite`（用于 `archive`）；
  - `--expect-project <NAME>`（用于 `unload`）；`--require-active` / `--serving-only`（用于 `health`）；`--json`（用于 `status`）；`--tail <N>` / `-f, --follow`（用于 `logs`）；`-y, --yes`；`-h, --help`。
- **受支持的环境变量**：`HTTP_ZTP_CONTAINER_NAME`（默认 `http-ztp`）、`HTTP_ZTP_IMAGE`（默认 `http-ztp:ubuntu-24.04`）、`HTTP_ZTP_BUNDLE_ROOT`、`HTTP_ZTP_EXPECTED_IMAGE_ID`、`HTTP_ZTP_IMAGE_ARCHIVE`、`HTTP_ZTP_REQUIRE_MANIFEST`、`HTTP_ZTP_HOST_STATE_DIR`、`HTTP_ZTP_LOCK_TIMEOUT`。

### 5.2 输出产物与标准退出码
- **输出产物**：受管 `http-ztp` 容器实例、`~/.local/state/http-ztp/docker-load-receipt.json`（`0600`）、`archive` 产出的 `<project>-<UTC时间戳>-download.tar.gz`（`0600`）。
- **标准退出码**：`0`（子命令执行成功或 `--help`）、`1`（镜像/摘要核验失败、目录属主不符、缺少包文件、容器非受管、健康检查未过或锁忙）、`2`（未知子命令、缺少必填参数、重复标志或使用已退役参数）。

## 6. 安全边界、幂等性与排障要点

- **绝不污染宿主机边界**：不安装/启停宿主 systemd 服务、不改写宿主机 `/etc/hosts`、绝不强制删除缺少 `com.nvidia.http-ztp.managed=true` 标签的同名容器。
- **重跑幂等性**：`deploy.sh up --project-dir <DIR>` 支持对同一或新项目重复执行以重建干净受管容器并刷新挂载；`deploy.sh down` 在容器已不存在时幂等返回 `0`。
- **常见报错排查**：
  - **报 `refusing root operator UID 0` 或 `project directory owner UID mismatch`**：切勿在 `root` 登录 shell 下直接创建并运行项目；切换到拥有该项目目录的普通操作员账号执行 `./host-tools/deploy.sh ...`（或在该账号下加 `sudo`）。
  - **报 `--require-manifest` 校验失败或重复冲突的 `# image-id:`**：检查发布根目录 `SHA256SUMS` 是否存在重复冲突的 `# image-id:` 注释行，并运行 `sha256sum -c SHA256SUMS` 与 `docker image inspect --format '{{.Id}}' http-ztp:ubuntu-24.04` 对齐摘要。
  - **停服归档失败恢复**：若 `archive --stop-services` 在停服后因外部存储写入失败报错，按错误提示运行 `./host-tools/deploy.sh load --start-services` 即可恢复容器服务。
