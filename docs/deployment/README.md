# 部署模式与受控发布

本指南给出 `v3.1.23` 管理服务器的两种受支持运行模式（**Native/systemd** 与 **Ubuntu 24.04 通用 Docker 容器**）、日常交付与边部署边改运维闭环、以及存量 `/var/www/html` 管理服务器的 5 步安全人工迁移规范。

## 先选运行模式（CUX-01）

运行模式一经选择，同一轮部署不得混用。两种后端共享同一套项目输入、`infra/apache/boundary.py` 动态公开边界和 release 合同，但生命周期入口严格分离：

| 模式 | 唯一生命周期入口 | 服务管理 | 宿主与挂载边界 |
|---|---|---|---|
| Native/systemd | `DAY0-Prepare/11-load.py`、`13-unload.py` | 宿主 systemd + 常驻 worker | 由 `infra/infra-setup.py` 管理宿主 Apache（`Alias` 白名单）/ ISC-DHCP；代码树默认位于 `/home/<operator>/http`（root 专属主机为 `/srv/http-ztp`） |
| 通用 Docker 容器（`P2` / `P4`） | `host-tools/deploy.sh`（`up \| load \| status \| health \| restart \| archive \| unload \| down \| logs`） | 容器内 Supervisor | 单一 Ubuntu 24.04 `linux/amd64` 通用镜像；固定三挂载（项目目录读写，`<project>/{image,firmware}` 双路径 `:ro` 只读保护）；绝不触碰宿主预存服务或 `/etc/hosts` |

Native infra 的 DNS、NTP 与 timezone 中性值只有一个权威：
[`infra/infra-neutral.conf`](../../infra/infra-neutral.conf)。该文件是严格的惰性 `KEY=VALUE`
数据，不可执行也不可 `source`：恰好三行，依次是 `DNS=`、`NTP=`、`TIMEZONE=`，每行以 LF 结尾——末行也必须有
换行，不接受 CRLF、注释或空行；DNS 是单个 IPv4 地址（不带前导零），NTP 是单个主机名，TIMEZONE 是安全的 IANA
名称。`deploy_infra.py` 与 `infra-setup.py` 共用 `infra/ubuntu24_host.py` 的同一个解析，不合格时前者报
`DeployError`、后者以 1 退出。setup 的准备步骤把这份文件写成项目里受管 initial-setup 的缺省 tool 根
`infiniband/bringup/xdr-initial-setup/infra-neutral.conf`（内容不同就原子替换）。`infra-setup.py`（唯一宿主基础环境入口）不加 `--apply` 时只检查并列出 `WOULD APPLY`，加 `--apply` 后在第一次改动前确认一次（`--yes` 跳过）；退出码 0 = 已是期望状态，3 = 检查发现需改动，1 = 失败或未授权，2 = 用法错误。`--mgmt`（非 `--offline`）检查时只读核对 `apps/ubuntu-<ver>/<arch>/Packages.gz`：仓库缺失或不可读、或缺少任一必需顶层包才算待改动（只核对顶层包名，不核对依赖闭包）；`--apply` 仍每次刷新离线缓存。Step 6 通用工具：本机已装受支持的
Docker CE（`docker-ce`、`docker-ce-cli`、`containerd.io` 三个包都已安装）时不再安装 `docker.io`，不记
ownership，也不替换、停止 CE 或现有容器；只装了 `docker.io` 或四个都没装时照旧；其它组合（两套都装、CE 不全、
包状态异常或读不到）在这一批 apt 之前停止并列出四个包的 dpkg 状态。离线缓存仍含 `docker.io`，供没有 CE 的
离线客户端使用。load 因 infra 失败而清理时，先报主错误再逐条报清理错误；服务停止没能确认时不打印
`[SAFE]`/`[STATE]`，改为最后一行 `[HOLD] 无法确认受管服务已停止：…`。它默认只读取脚本自身目录：存在 `01-global.yaml`
（setup 建立的项目链接）时以其 `common.switch.system` 为准，缺席的键回退到中性值；没有 global 时
使用 `deploy_infra.py` 写入的 `infra-runtime.conf` 管理块（只解析、不执行），二者都没有时使用
`8.8.8.8`、`ntp.ubuntu.com`、`Etc/UTC`；`deploy_infra.py` 读取同一文件，并只在 global
中的整个 `dns`、`ntp` 或 `date-time` 可选键缺席时逐键回退。键一旦存在，其列表或值会完整
替换中性值，不做追加、并集或逐元素补齐；存在但为空或结构错误会 fail closed。
主机侧 NTP 只消费服务器名或 IP，按身份去重并保留首次拼写。站点给交换机指定的
`iburst`、`state` 会校验，但不会写成主机的 NTP 参数；未知参数也不会被静默忽略。
零目标的普通部署和显式 `--host` 未匹配均失败。仅 `--prepare-only` 可不选设备，但此时必须
给出 `--http-server-ip`，并仍会校验 global、写入且验证 `infra-runtime.conf`。

两种后端都默认保护 `/monitor/monitor.html` 并由 `infra/apache/boundary.py` 动态渲染 Apache 公开白名单：
**`nvis` 为读写控制账号**（允许访问静态监控页与控制 CGI 的 `GET`/`HEAD`/`POST`），**`admin` 为只读查看账号**（仅允许访问静态监控页、P2P 报告与控制状态 `GET`/`HEAD`，所有控制 CGI 的 `POST` 写操作在 Apache 与 `tools/control_auth.py` 双层实拒并返回 `403 Forbidden`）；旧版网页账号 `cumulus` 在运行 `sudo python3 infra/infra-setup.py --mgmt --apply` 时自动迁移为 `admin` 并继承原密码哈希（不重置为出厂口令；交换机设备侧 SSH 登录账号 `cumulus` 保持不变）。canonical 控制 URL 与页面同在 `/monitor/` protection path，支持的浏览器会复用凭据，
因此后续操作不再弹出登录框。Apache 仍认证每个控制请求，旧 `/cgi-bin/*-control` 只是受认证的
升级兼容入口。Basic over HTTP 仅限隔离、ACL 保护的可信管理网，不等于完成 TLS。

## 部署位置 × 运行后端 × 日常交付闭环

macOS 只做配置准备和全量测试，不安装或启动 Apache/ISC DHCP；即使 Mac 已连接 USB/UTP
adapter，也不能把 macOS 本身当作受支持的管理服务器。需要在本机接真实交换机时，adapter
必须直通给 Ubuntu VM，Service IP 也配置在该 VM 的 Linux 接口上。

Linux `11-load.py` 必须显式声明 `--host-role=workstation` 或
`--host-role=management-server`，不能从 OS、HOME 或 Service IP 是否已配置推断角色。
`workstation` 只用于配置准备，不能启动本地 ZTP 服务或 Monitor，也不能从该 HOME
生成管理服务器公钥；`management-server` 保持服务器公钥与原有项目笔记本公钥的角色边界。
真实管理服务器的 Service IP 暂缺是服务就绪失败，不能改报 workstation 求通过。
缺少角色在公钥、模板或服务写入前停止。macOS 默认 workstation，不能声明服务器角色。
命令行声明不是物理角色证明，隔离 VM 和实际环境仍须按
[`test_cases/REAL_ENVIRONMENT.md`](../../test_cases/REAL_ENVIRONMENT.md) 的 `TC-REAL-REQ16-HOST-ROLE-001` 验证。

自 `v3.1.22` / `v3.1.23` 起，代码交付、边部署边改、线上微修与项目备份封存统一收敛为以下清晰闭环：
- **标准部署与更新**：通过已通过本机全量门禁（`run_related_tests.py --check --require-full`）的受控 `git clone` / Release 代码树加独立维护的 `DAY0-Prepare/<project>/` 项目输入目录交付（离线 Python 依赖支持 `python3 infra/deps.py install --target <target> --wheelhouse <dir>` 本地安装）；`DAY0-Prepare/11-load.py` 支持 `--diff` 六类影响面只读预览、`--expected-input-digest` 摘要绑定及 Apache 配置未变零重启在途大文件保活；
- **2 秒免 `sudo` 拓扑热刷新与 DOA/RMA 单机换机（`DYN-1` / `DYN-3`）**：微调 `p2p-rules`、别名或主机接口后直接运行 `python3 tools/topology_refresh.py -p <project>`（或 `11-load.py --refresh-topology`）2 秒本地刷新验证报告与 `monitor.html`；现场换机（`MAC` / `SN` / `MAC+SN`）使用 `sudo python3 tools/device_lifecycle.py replace --devices <expr> -p <project> --apply`（或 `sudo python3 DAY0-Prepare/11-load.py --replace-device <expr> -p <project>`）执行五步双端冻结幂等清障；
- **Native 现场应急微修（`P5`）**：使用单入口 `sudo python3 tools/hotfix.py <待替换文件...> -p <project>`（先全批只读预检，再持锁备份至 `<状态根>/hotfix-backup/<YYYYMMDD_HHMMSS>/` 并原子替换，按静态四类消费者提示并在请求队列空闲时安全重启对应 worker）；
- **全局只读体检与脚本运行自证黑匣子（`REQ13` / `REQ20` / `OBS-4`）**：运行 `python3 tools/http-doctor.py [--json]` 一屏核对活动根/项目分域漂移（独立固件升级、`issue-tracker`、`bcm`、`execution-trace` 改动免重跑 `load`）、DHCP 地址池余量、`st_blocks` 硬链去重真实占盘、服务与常驻 worker 心跳、持续采集状态、持锁进程 `PID` 与 Python venv 健康度；驻场排障可通过 `python3 tools/exec_trace.py on|off|status|report|export [--anonymize]` 管理 `200MB` 四池脱敏黑匣子；
- **全景项目备份与结项封存（`REQ22-B` / `REQ27`）**：统一使用 `sudo python3 tools/tar-for-download.py [-p <project>] [--stop-services]` 一键产出 `0600` 权限的三大层 `<project>-<YYYYMMDD-HHMMSS>-download.tar.gz`（含 `DAY0-Prepare/<project>/` 全量输入与凭据物化、`runtime-tree/`、`service-snapshot/` 及 `archive-manifest.json` 逐文件 SHA-256 自证，支持 `import-from-download.py` 完整性校验导回）。

## Native/systemd 部署、权限与回执

Native 管理服务器上的实际 load 以 root 运行（普通用户加 `sudo`，或 root 直接登录）。
普通用户直接运行会在加锁之前被拒绝，并给出完整的 `sudo` 命令；`--dry-run`、macOS 和 workstation
不检查。load 把项目目录的属主当作操作员，开头打印一行身份说明，例如
`操作员：<user>（项目目录属主）；当前：root 经 sudo（发起人 <user>）→ 项目侧以 <user> 执行`：

- root 代表普通用户运行时，管理服务器 key 取操作员 passwd 家目录下的 `.ssh/id_ed25519`，不读 root 的；
  key 不存在时 load 停下，给出由操作员自己（不加 `sudo`）执行的 `ssh-keygen` 命令，不替操作员生成。
  root 跑 root 自己的项目时照旧自动生成。
- 项目目录、项目公钥和操作员 `~/.ssh` 的属主按操作员的 uid 和 passwd 主组检查；不对时报出路径、
  实际和期望的 uid:gid，并给出 `sudo chown` 命令。
- 本次 load 从模板新建的项目条目（含新项目目录和 `laptop.pub` 空占位）交给操作员；root 私有状态
  （如 `99-output-backup`、`99-output-ztp/generations`、`99-output-ztp/rollback-receipts`）保持 root。
- 直接在管理服务器上 clone 后 load：项目 `laptop.pub` 可以缺失或为 0 字节，load 打印
  `[KEY] 本项目没有电脑公钥 laptop.pub：…`，本次只发布管理服务器公钥，公钥报告只记 management 一条；
  非空的 `laptop.pub` 仍须是有效公钥且与管理服务器公钥不同；以后放入有效的电脑公钥并重跑 load 即会发布。
- `~/.ssh` 是共用目录：load 准备公钥期间别的用户在里面新建文件或 touch 它，load 不再中止；
  key 文件内容变化或目录被换掉仍会中止。

权限检查与改正：root 运行的 load 在 HTTP 公开源闸门之前、服务启动门禁之后 monitor
重启之前、以及 load 结束时（成功或失败）各检查并改正一次项目权限，属主改为操作员的 uid 和 passwd 主组：

- 范围是项目目录下的全部条目，加上操作员 `~/.ssh` 目录、`id_ed25519`、`id_ed25519.pub` 三项；
  `~/.ssh` 里别的文件和代码树（活动项目指针、树内链接、`ztp/config/publickey` 等）都不改。
  遇到链接只跳过，不跟随、不改、不报错。
- 模式只收紧不放宽：去掉组和其他人的写权限；固定的几项是项目目录 0755、项目根的 `*.pub` 0644、
  `~/.ssh` 0700、`id_ed25519` 0600、`id_ed25519.pub` 0644。原来是 0600 的文件（如 `cre.json`）保持 0600。

Native 管理服务器标准激活命令（开启前可先运行 `python3 DAY0-Prepare/01-a-setup.py --validate <project>` 做 1 秒静态体检）：

```bash
cd /home/<operator>/http
python3 DAY0-Prepare/01-a-setup.py --validate <project>
sudo python3 DAY0-Prepare/11-load.py --dry-run --host-role=management-server DAY0-Prepare/<project>
sudo python3 DAY0-Prepare/11-load.py --host-role=management-server --start-services DAY0-Prepare/<project>
```

**核对 Native load 回执**：由已有读取权限的操作员在管理端代码根目录运行
`python3 -B tools/load-record.py show`，加 `--json` 可读取结构化结果（退出码：`0` 匹配，`3` 缺活动项目或成功回执，`4` 失配或无法核验，`5` 部署锁忙）。日常动作选择见 [`docs/operations/README.md`](../operations/README.md)。

Native load 不传范围参数时默认同时生成并发布 Production 与 AIR（`--deployment-scope all`）。本轮只部署一侧时使用
`--air` 或 `--prod`（或 `--deployment-scope air|prod`）；`--mini` 进一步裁剪 AIR 拓扑和 AIR 设备配置，并自动推导 AIR + Ethernet。
后台 ZTP 监控范围通过 `--ztp-monitor-scope auto|prod|air` 指定（旧混义参数 `--type` 已于 `v3.1.22` 退役）。平台范围使用 `--switch eth|ib|nvl`。

## Ubuntu 24.04 通用 Docker 容器部署工作流（`P2` / `P4`：`host-tools/deploy.sh`）

`v3.1.22` 提供单一项目无关的 Ubuntu 24.04 `linux/amd64` 通用镜像（仓库根 [`Dockerfile`](../../Dockerfile)）与宿主生命周期入口 [`host-tools/deploy.sh`](../../host-tools/deploy.sh)，仅支持全新标准部署，完整支持九个标准子命令：**`up | load | status | health | restart | archive | unload | down | logs`**。

### 1. 镜像完整性核验与固定双路径 `:ro` 挂载启动（`deploy.sh up`）

发布目录根目录放置单份标准 `SHA256SUMS`。`host-tools/deploy.sh` 在导入或启动前执行 `sha256sum -c SHA256SUMS` 与完整镜像 `sha256:` ID 核验，并核对宿主 `<项目>` 目录数值 UID 与发起操作员 UID 一致（若 `<项目>/image/` 或 `<项目>/firmware/` 缺失则自动补齐空目录）：

- **读写项目挂载**：将宿主 `<项目>` 挂载至容器内 `/srv/http-ztp/DAY0-Prepare/<项目名>`；
- **双路径制品内核级只读保护（`:ro`）**：将 `<项目>/image/` 与 `<项目>/firmware/` **同时以 `:ro` 只读挂载至 `/srv/http-ztp/{image,firmware}` 以及覆盖挂载 `/srv/http-ztp/DAY0-Prepare/<项目名>/{image,firmware}`**，确保两条路径均真正内核级只读，彻底封堵从项目子路径改写交换机镜像与固件；
- **动态 Apache 边界渲染**：容器启动与重载时统一调用 `infra/apache/boundary.py` 按容器 `/srv/http-ztp` 与项目 `01-global.yaml` 实际 `ztp_url_prefix` 动态渲染并校验 Apache 配置；
- **宿主隔离保证**：容器内严禁修改宿主机 `/etc/hosts`，不触碰宿主预存 Docker CE、无关容器或宿主原生 `apache2`/`isc-dhcp-server`。

```bash
# 1) 构建或导入 Ubuntu 24.04 linux/amd64 通用镜像并校验根目录 SHA256SUMS
sha256sum -c SHA256SUMS
./host-tools/deploy.sh up --project-dir /path/to/<project> --deployment-scope prod

# 2) 在容器内执行 11-load.py (--host-role=management-server)、核验健康检查并写入宿主回执
./host-tools/deploy.sh load --deployment-scope prod --start-services --start-ztp-monitor

# 3) 查看容器状态、双路径 :ro 挂载、Supervisor 进程与最近一次宿主 load 回执
./host-tools/deploy.sh status --json
./host-tools/deploy.sh health --require-active
```

默认校验 `01-global.yaml` 声明的全部 OS/固件包（含独立 `spx`）；若本轮只配不升，在 `up` / `load` 追加 `--no-upgrade`。

### 2. 宿主侧极简 `load` 回执（`P4`）与容器备份/卸载（`archive` / `unload` / `down`）

- **宿主 `load` 回执与 worker 参数同源持久化（`K8`）**：`deploy.sh load` 调用容器内 `11-load.py` 返回 `0` 且 `docker/healthcheck.py`（依据显式 `mode` 与 `expected_services` 独立核验，冷启动有界轮询 `STARTING` 终态，`K6`）通过后，容器将 `worker_scope` 与轮询间隔原子写入 `/var/lib/http-ztp/runtime-env.json`（`0600`，跨 `deploy.sh restart` 自动恢复），同时宿主机 `deploy.sh` 将调用时的宿主 `cwd`、脱敏参数、项目路径与时间戳原子写入宿主私有状态文件 `~/.local/state/http-ztp/docker-load-receipt.json`（权限 `0600`，仅供操作员查看上次命令提示，不自动重放）；
- **正式离线交付包与本地开发构建边界（`K4` / `K9`）**：正式交付目录包含根目录 `SHA256SUMS`（可附 `# image-id: sha256:<64hex>` 注释头或镜像归档包，亦可通过 `HTTP_ZTP_EXPECTED_IMAGE_ID` 指定；严格审计场景按 `--require-manifest` 门禁准则在动旧容器前先验 `SHA256SUMS` 与精确不可变镜像 ID），本地开发 `docker build --no-cache`（`Dockerfile` 独立提取并锁定 `passlib` 版本）则在启动前后 `docker inspect` 复核同一精确 `sha256:` ID；
- **在线热备与结项静止封存（`K5` / `K7`）**：`./host-tools/deploy.sh archive [-o /path/to/<project>-download.tar.gz]` 在父进程全程持有的宿主独占锁内调用容器 `tar-for-download.py` 产出 `0600` 归档（默认在线热备；结项下线追加 `--stop-services --yes` 时，先在停服前完成宿主输出父目录、覆盖策略、磁盘空间与外链物化预检，验证真实全停状态后再流式写入 `archive-manifest.json` 标记）；
- **安全卸载与移除容器**：`./host-tools/deploy.sh unload --expect-project <project> --yes` 仅卸除容器内活动运行态并保持容器存活；`./host-tools/deploy.sh down --yes` 仅停止并移除受管 `http-ztp` 容器（交互模式保留原终端 `stdin` 并二次复核容器 ID 与挂载项目未变），宿主项目目录与历史数据 100% 保留。

## 存量 `/var/www/html` 管理服务器 5 步标准人工迁移指南（v3.1.18 `K4 MIGRATE` + `FB8/FB9-N5`）

自 `v3.1.21+` 起，Native 管理服务器不再将代码树放在 `/var/www/html` 下充当 Apache `DocumentRoot`：
普通操作员管理服务器统一迁至 **`/home/<operator>/http`**（无普通操作员的纯 root 维护主机使用 **`/srv/http-ztp`**，严禁置于 `/root` 下）；
部署互斥锁统一收敛为单系统锁 **`/run/http-ztp/deployment.lock`**；常驻守护进程（`12-ztp-monitor.py`、`switch-collection-worker.py`、`manual-ztp-worker.py`）与控制 CGI 子进程统一以代码树属主 `<operator>` 非 root 身份运行；Apache 改为由 `infra/apache/boundary.py` 渲染动态 `<HTTP_ROOT>` 的精确 `Alias` / `ScriptAliasMatch` 白名单。

遵循仓库安全治理铁律（`R-020`），**本仓库不提供自动搬迁或自动删除旧目录的破坏性迁移脚本**。存量 `/var/www/html` Native 管理服务器请由获授权管理员在维护窗口内严格按以下 **5 步标准人工命令** 完成迁移：

### 第 1 步：在 `0700` 私有目录完整备份活动项目（`tar-for-download.py`）并卸载旧 `/var/www/html` 运行态（`FB8/FB9-N5`）

> **安全注意（`FB8/FB9-N5`）**：旧 `v3.1.16` 树的 `tar-for-download.py` 默认生成 `0644` 归档（`v3.1.21+` 才收紧为 `0600`），且包内包含 `cre.json`、`bcm-*.pem/key` 等敏感凭据。因此在旧树执行备份前，**必须先创建仅 `<operator>` 可进入的 `0700` 私有目录 `/tmp/http-migrate-<operator>`**，直接将备份包写入该私有目录并立即收紧归档权限为 `0600`，随后执行 `13-unload.py` 停止旧服务：

```bash
# 1) 创建 0700 操作员私有迁移目录并完整备份旧树活动项目，立即收紧归档为 0600
readlink -f /var/www/html/DAY0-Prepare/activate-project
sudo install -d -m 0700 -o <operator> -g <operator> /tmp/http-migrate-<operator>
cd /var/www/html
sudo python3 tools/tar-for-download.py DAY0-Prepare/<project> \
  -o /tmp/http-migrate-<operator>/<project>-pre-v3121-migrate.tar.gz
sudo chown <operator>:<operator> /tmp/http-migrate-<operator>/<project>-pre-v3121-migrate.tar.gz
sudo chmod 0600 /tmp/http-migrate-<operator>/<project>-pre-v3121-migrate.tar.gz
sudo -u <operator> sha256sum /tmp/http-migrate-<operator>/<project>-pre-v3121-migrate.tar.gz

# 2) 停止旧树 ZTP monitor、采集/手工 worker、isc-dhcp-server 与 apache2，并清理旧 setup 动态软链
sudo python3 DAY0-Prepare/13-unload.py -y
```

### 第 2 步：准备 `<operator>` 属主的 `/home/<operator>/http` 代码树并配置家目录 `0750` + `www-data:x` ACL

确保操作员家目录 `/home/<operator>` 属主为 `<operator>:<operator>`、权限收紧为 `0750`（防同机其他普通用户遍历），并仅授予 `www-data` 最小目录穿越权限 `x`（无 `r` 列目录权限）；随后将已通过全量证明的 `v3.1.22` 代码树部署至 `/home/<operator>/http`（若旧树存有共享 `image/`、`apps/`、`firmware/` 大制品，一并迁入新树对应目录并保持 `<operator>:<operator>` 属主）：

```bash
sudo chown <operator>:<operator> /home/<operator>
sudo chmod 0750 /home/<operator>
sudo setfacl -m u:www-data:x /home/<operator>
getfacl -p /home/<operator> | grep '^user:www-data:--x$'
mkdir -p /home/<operator>/http
```

### 第 3 步：迁移活动项目目录至 `/home/<operator>/http/DAY0-Prepare/<project>`（递归修正属主并核查外链与 `ztp_url_prefix`）

将旧树下的目标项目完整复制到新树 `DAY0-Prepare/<project>`，**执行 `chown -R <operator>:<operator>` 递归修正整个项目目录树属主**，收紧敏感凭据权限，并完成两项关键核查（`FB8/FB9-N5`）：
1. **外部软链接核查**：检查项目内是否存在仍指向旧 `/var/www/html/...` 的绝对软链接（如 `find /home/<operator>/http/DAY0-Prepare/<project> -type l -ls`），若有则重指至新路径或真实受控文件；
2. **自定义 `ztp_url_prefix` 核查**：检查项目 `01-global.yaml` 的 `common.mgmt.ztp.ztp_url_prefix` 是否配置了非默认前缀——第 5 步运行 `11-load.py` 时会自动调用 `infra/apache/boundary.py` 按该项目实际 `ztp_url_prefix` 重渲染并核验动态 Apache 白名单配置。

同时确认 `<operator>` 本人 `~/.ssh/id_ed25519` 与 `id_ed25519.pub` 已就绪（若此前仅 `/root/.ssh` 有密钥，由 `<operator>` 本人不加 `sudo` 执行 `ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519` 生成）：

```bash
sudo cp -a /var/www/html/DAY0-Prepare/<project> \
  /home/<operator>/http/DAY0-Prepare/<project>
sudo chown -R <operator>:<operator> /home/<operator>/http/DAY0-Prepare/<project>
sudo -u <operator> chmod 0600 /home/<operator>/http/DAY0-Prepare/<project>/cre.json 2>/dev/null || true
find /home/<operator>/http/DAY0-Prepare/<project> -type l -ls
ls -ld /home/<operator>/.ssh /home/<operator>/http/DAY0-Prepare/<project>
```

### 第 4 步：执行 `sudo python3 infra/infra-setup.py --mgmt --apply` 安装动态 Apache `Alias` 边界、成对 `control_auth` 并迁移 `cumulus -> admin`

在新代码树下先只读检查、再应用宿主基础配置（离线环境且 `apps/` 已就绪时追加 `--offline --all`）：

```bash
cd /home/<operator>/http
sudo python3 infra/infra-setup.py --mgmt
sudo python3 infra/infra-setup.py --mgmt --apply
```

本步会原子完成四项关键切换：
1. 生成绑定 `HTTP_ROOT=/home/<operator>/http` 的 `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf`（`# HTTP-ZTP-PUBLIC-BOUNDARY-V2`），关闭 `/var/www` 默认授权，仅通过显式 `Alias` / `ScriptAliasMatch` 发布 ZTP 引导脚本、YAML（含 `.mode`/`.spx`/`.id`）、公钥、镜像、离线 APT 与受控监控端点；
2. 复核 `/home/<operator>` 的 `0750` 权限与 `user:www-data:--x` 穿越 ACL；
3. 核验 SHA-256 并成对安装 `/usr/local/lib/http-ztp/control-auth.py`（CLI 壳）与 `/usr/local/lib/http-ztp/control_auth.py`（核心鉴权模块）；
4. 将 `/etc/http-ztp/control-users.htpasswd` 中的旧网页账号 `cumulus` 平滑迁移为只读账号 `admin`（保留原加密口令哈希不重置，`nvis` 保持读写控制权限）。

### 第 5 步：执行 `01-a-setup.py` + `sudo python3 DAY0-Prepare/11-load.py` 激活新树并完成核验

以 `<operator>` 身份建立新树活动项目指针与受管 `project-files` 软链，先做 `--validate` 与 `--dry-run` 预检，再正式执行管理服务器 `11-load.py` 启动服务（双环境项目按现场实际追加 `--prod` / `--air` 或 `--ztp-monitor-scope`）：

```bash
cd /home/<operator>/http
python3 DAY0-Prepare/01-a-setup.py --validate <project>
python3 DAY0-Prepare/01-a-setup.py -y <project>
sudo python3 DAY0-Prepare/11-load.py --dry-run --host-role=management-server DAY0-Prepare/<project>
sudo python3 DAY0-Prepare/11-load.py --host-role=management-server --start-services DAY0-Prepare/<project>
```

迁移后逐项核验（全部通过后再将闲置的 `/var/www/html` 移至 `/var/www` 之外的归档备份位置留存观察，切勿在未核验前删除 `/tmp/http-migrate-<operator>/<project>-pre-v3121-migrate.tar.gz`）：
- 运行 `python3 -B tools/http-doctor.py` 与 `python3 -B tools/load-record.py show --json` 返回退出码 `0`，确认成功回执绑定 `/home/<operator>/http` 且无旧树残留告警；
- 检查 `ps -eo user:20,pid,args | grep -E '12-ztp-monitor|switch-collection-worker|manual-ztp-worker'`，确认常驻进程均以 `<operator>`（非 `root`）运行且路径指向 `/home/<operator>/http`；
- 检查 `crontab -l` 与 `sudo crontab -l`，确认无残留指向 `/var/www/html` 的旧定时任务；
- 用 `curl` 对管理服务器 Service IP（如 `192.0.2.10`）实测：`/ztp/ztp.json`（或自定义 `ztp_url_prefix`）返回 `200`；`/DAY0-Prepare/01-a-setup.py`、`/01-global.yaml`、`/eth-status/eth-device-status.json`、`/99-output-bringup/device-state.json` 均返回 `403`；`admin` 访问 `GET /monitor/monitor.html` 返回 `200`、发起控制 `POST` 返回 `403`；`nvis` 携带同源 `Origin` 发起 `POST` 返回 `200`。
