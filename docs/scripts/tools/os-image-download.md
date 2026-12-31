# `tools/os-image-download.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/os-image-download.py` 是专用于**按项目 `01-global.yaml` 声明与站点私有白名单清单，只读核查（`--check`）、本地原名导入（`--import`）或受控 HTTPS 获取缺失交换机/UFM 操作系统镜像包**的独立镜像准备工具。它严格恪守职责边界：**只负责准备和核验 `<HTTP_ROOT>/image/` 下的系统镜像文件，绝不自动触发 `DAY0-Prepare/11-load.py`、绝不启停服务，也绝不连接交换机执行系统升级**。

- **上游调用方**：
  - **管理员人工 CLI**：在管理服务器上以 `sudo` 运行 `sudo python3 tools/os-image-download.py --check --component-type eth`、`--import <本地包路径>` 或受控在线拉取。
- **下游协同模块与消费方**：
  - **共享传输与范围规则复用**：调用 `tools/os_image_transfer.py` 执行带速率下限、重定向白名单与大小上限控制的 HTTPS 流式传输；调用 `tools/ibsw_upgrade_contract.py` 与 `tools/project_contract.py` 解析 IB 多跳 OS 升级阶段路径；只读复用 `DAY0-Prepare/11-load.py` 的设备类型筛选、共享制品回执检查与镜像文件名规范（绝不执行 `load` 主流程）；
  - **下游镜像消费者**：准备就绪的 `<HTTP_ROOT>/image/*` 被后续 `DAY0-Prepare/11-load.py`、`infiniband/bringup/xdr-upgrade/upgrade.py`（及 NVLink 入口）与 `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` 消费。

## 2. 核心职责、运行环境与适用场景

计算网三种类型 `spx_leaf`、`spx_spine` 和 `spx` 使用独立的 `switches[].spx.version`。Ethernet 的 `eth_spx` 使用 ETH 版本。缺少计算网版本时先完善配置再检查对应镜像。

- **解决的核心工程问题**：
  1. **部署前零副作用缺包盘点（`--check`）**：不发起任何网络请求、不创建暂存目录、不修改任何文件，对照项目 `01-global.yaml` 与 `02-devices_config.csv` 实际启用的设备家族（`eth`、`spx`、`ib`、`nvl`、`ufm`），逐项核查 `<HTTP_ROOT>/image/` 或项目目录中是否已有合规镜像（校验非 `0` 字节占位、单硬链、交换机 `.bin` 具备 `#!/bin/sh` 头且 `>= 1 MiB`、UFM `.tar` 具备合法 tar 头），并提示站点清单是否已登记对应版本来源；
  2. **需要许可/登录制品的安全本地导入（`--import`）**：对于需人工登录官网或签署 EULA 获取的镜像包，先复制到管理服务器临时路径，再通过 `--import` 校验原文件名精确匹配、校验文件头与流式复制期间文件未变，在全局部署锁内无覆盖（`renameat2` `RENAME_NOREPLACE` / `os.link`）发布至 `<HTTP_ROOT>/image/` 并记入私有 `0600` 台账 `/var/lib/http-ztp-images/records.jsonl`；
  3. **白名单受控 HTTPS 拉取与部署锁忙暂存保留**：在线下载前强制验证公共 DNS 探测与 TLS 证书（支持经安全校验的 `HTTPS_PROXY` HTTP CONNECT 代理与 `SSL_CERT_FILE` / `SSL_CERT_DIR`），仅允许连接 `allowed_hosts` 白名单主机；若下载完成提交瞬间恰逢部署锁被 `11-load.py` 占用，自动将已校验暂存文件以 `<sha256>` 硬链保留在 `/var/lib/http-ztp-images/` 下供稍后秒级重试，绝不丢弃已下载大文件。
- **支持的运行环境与权限要求**：
  - 运行于 Linux 管理服务器（要求以 `root` / `sudo` 身份执行，非 `root` 调用直接以退出码 `2` 拒绝，以匹配 `/var/lib/http-ztp-images` `0700` 与 `/etc/http-ztp/os-image-sources.json` 私有治理边界）。

## 3. 脚本自身架构与核心数据结构

1. **双层来源清单合并模型（`_switch_selection` & `_site_catalog`）**：
   - **随仓基础清单**：`tools/os-image-sources.json`（仅含公开示例元数据，严禁设置 `enabled` 开关）；
   - **站点私有清单**：默认读取 `/etc/http-ztp/os-image-sources.json`（可通过 `--catalog` 指定，**严禁放置在仓库 `HTTP_ROOT` 或项目目录内部**），按 `enabled.{eth,ib,nvl,spx,ufm}` 布尔开关控制启用范围（默认开启 `eth`、`ib`，关闭 `nvl`、`spx`、`ufm`），并登记各版本的 `url`、`size`、`max_bytes`、`allowed_hosts` 与 `public_dns`。
2. **多家族镜像规则与防冲突检查器**：
   - 自动检测 **IB 与 NVL 共名冲突（`R6-10`）**：当项目同时适用 `ib` 与 `nvl` 且两者推导出的 `nvosv<ver>amd64.bin` 文件名相同时，明确报错拒绝自动准备，交由人工确认；
   - **IB 多跳阶段感知（`_ib_os_status`）**：解析 `switches[].ib.upgrade.packages.os` 阶段链，自动检查中间跳与最终目标镜像，若某阶段已存在任一备选版本则保持现有路线不重复填充；
   - **单硬链与共享回执守卫**：`_require_single_public_link()` 拒绝 `st_nlink != 1` 的多硬链共享镜像；`_receipt_manages()` 检测到已有受管共享制品回执纳管该镜像时只报告、不擅自覆盖。
3. **私有暂存与提交目录契约**：
   - 暂存与台账根：`/var/lib/http-ztp-images`（必须是位于 `HTTP_ROOT` 之外、与 `<HTTP_ROOT>/image` 同文件系统的 `root` 自有 `0700` 真实目录）；
   - 导入/下载记录：`/var/lib/http-ztp-images/records.jsonl`（`0600` 单硬链追加日志，记录 `key`、`sha256`、`size`、`path`、`uid`、`time`）。

## 4. 核心逻辑与端到端执行流程

1. **CLI 解析、Root 门禁与项目定位**：拦截已退役参数 `--type`（提示改用 `--component-type`），验证 `os.geteuid() == 0`，解析 `--project-dir` / `-p` 或当前 `activate-project`，将 `--component-type`（支持 `os`、`cumulus`、`nvos` 等聚合名）展开为具体家族集合。
2. **加载清单并按部署/设备范围收敛目标镜像**：
   - 合并随仓清单与 `/etc/http-ztp/os-image-sources.json`，剔除 `enabled` 开关关闭的类型；
   - 解析项目 `01-global.yaml` 与 `02-devices_config.csv`，按 `--deployment-scope`（`all`/`prod`/`air`）与 `--switch`（`eth`/`ib`/`nvl`）过滤实际需要的镜像家族（传 `--all-declared` 时检查全局配置声明的全部启用项），核查无 IB/NVL 共名冲突。
3. **分模式执行检查、本地导入或批量下载**：
   - **已有镜像核查**：检查 `<HTTP_ROOT>/image` 与项目目录是否已有非空合规镜像（若两边同时存在同名镜像，逐字节比对内容必须完全一致，不一致直接报错）；
   - **`--check` 模式**：对缺失项仅打印缺包与来源登记状态，缺包返回 `1`，全部就绪返回 `0`；
   - **`--import <FILE>` 模式**：要求源文件名与项目声明目标名逐字一致（不改名导入），通过 `stage_local_switch()` 校验大小与文件头、流式复制至 `/var/lib/http-ztp-images/img-part-*` 并复核复制期间源文件未变，再进入 `_commit_staged()`；
   - **在线拉取模式（未传 `--check` / `--import`）**：先对全部待下载任务做一次统一公共 DNS + HTTPS TLS 握手连通性预检与同文件系统剩余空间检查（`>= 文件大小 + max(64 MiB, 10%)`），再流式下载至 `img-part-*`、校验文件头后进入 `_commit_staged()`。
4. **持全局部署锁无覆盖原子提交（`_commit_staged`）**：
   - 获取 `deployment_lock(HTTP_ROOT)`（若锁正忙，将已校验暂存硬链为 `/var/lib/http-ztp-images/<sha256>` 后返回 `1`）；
   - 清理无锁残留旧 `img-part-*` 碎片，通过目录描述符调用 `_rename_noreplace_at()` 原子发布至 `<HTTP_ROOT>/image/<name>`（`0644`），同步写入 `records.jsonl` 并对文件与双侧目录执行 `fsync`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `--component-type {all,os,cumulus,nvos,bios,cpld,ufm,ib,eth,spx,nvl}`（可重复传入，默认 `all`）：筛选目标组件类型（`bios`/`cpld` 属于 `firmware/`，在本脚本中自动安全跳过；已替代退役参数 `--type`）。
- `-p, --project <PROJECT>` / `--project-dir <DIR>`（互斥）：指定目标 DAY0 项目；省略时默认取 `activate-project`。
- `--deployment-scope {all,prod,air}` / `--prod` / `--air`（互斥，默认 `all`）与 `--switch {eth,ib,nvl}`：按部署范围与交换机网络族收窄所需镜像。
- `--all-declared`：忽略 CSV 设备存在性过滤，检查 `01-global.yaml` 声明且站点清单已启用的全部镜像类型。
- `--check` / `--import <LOCAL_FILE_PATH>`（互斥）：`--check` 纯本地只读检查；`--import` 从本地同名文件校验导入；二者均不传时尝试从已登记 HTTPS 来源下载缺失包。
- `--catalog <JSON_PATH>`：显式指定站点私有来源清单 JSON（默认自动读取存在的 `/etc/http-ztp/os-image-sources.json`）。
- **受支持的代理与证书环境变量**：`https_proxy` / `HTTPS_PROXY`（仅接受合法的 `http://` CONNECT 代理，报错绝不回显代理凭据内容）、`no_proxy` / `NO_PROXY`、`SSL_CERT_FILE`、`SSL_CERT_DIR`。

### 5.2 输入源与输出产物
- **输入源**：`<project>/{01-global.yaml,02-devices_config.csv}`、`tools/os-image-sources.json`、`/etc/http-ztp/os-image-sources.json`、可选 `--import` 本地镜像包。
- **输出产物**：`<HTTP_ROOT>/image/<镜像文件名>`（`0644` 单硬链普通文件）与 `/var/lib/http-ztp-images/records.jsonl`（`0600`）。
- **标准退出码**：`0`（所选启用类型的全部目标镜像已存在或成功导入/下载）、`1`（存在缺失镜像、需要登录/EULA、锁忙保留暂存或共名冲突）、`2`（非 `root` 执行、CLI 参数错误、YAML/清单格式无效或显式请求的 `spx`/`ufm` 未在 `01-global.yaml` 声明版本）。

## 6. 安全边界、幂等性与排障要点

- **永不覆盖已有镜像与永不改名导入**：目标位置已有任何文件（含 `0` 字节占位）时绝不自动覆盖；`--import` 文件名与目标文件名不一致时立即拒绝，防止误将错版系统镜像重命名刷入交换机。
- **重跑幂等性**：已就绪的镜像在重跑时直接打印“已存在，跳过下载”并返回 `0`；因锁忙暂存在 `/var/lib/http-ztp-images/<sha256>` 的镜像在下次重跑时复核 SHA-256 后直接秒级硬链发布。
- **常见报错排查**：
  - **提示 `SPX 开关关闭` / `NVL 开关关闭`**：编辑管理机私有清单 `/etc/http-ztp/os-image-sources.json`，在 `"enabled"` 映射中将对应键设为 `true`（切勿修改随仓公开文件 `tools/os-image-sources.json`）；
  - **报 `暂存与实际 image 目录不在同一文件系统`**：确认 `/var/lib/http-ztp-images` 与 `<HTTP_ROOT>/image` 位于同一挂载分区，以支持零拷贝原子硬链发布。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
