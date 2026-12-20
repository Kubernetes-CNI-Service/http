# `infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh` 是符合仓库 `AGENTS.md` **`helper-*` 辅助脚本窄例外规则**的**纯人工前置环境准备小脚本**。

- **上游调用方**：
  - **仅限获授权现场工程师手工运行**：在首次执行 [`initial-setup.py`](initial-setup.md) 或 [`ufm-setup-upgrade.py`](../ufm-setup-upgrade/ufm-setup-upgrade.md) 之前，若现场充当带外跳板的 Cumulus 以太网交换机（`type=eth_jump`）尚未走受管 ZTP 注入管理公钥或缺少标准系统命令搜索路径 `PATH`，可手工运行本脚本快速批量准备。
- **与自动化主流程的严格隔离关系**：
  - **绝对不被任何仓库脚本调用或导入**：`DAY0-Prepare/11-load.py`、[`bringup.py`](../bringup.md)、[`initial-setup.py`](initial-setup.md) 与 [`ufm-setup-upgrade.py`](../ufm-setup-upgrade/ufm-setup-upgrade.md) 均不调用本脚本；
  - **零项目台账写入**：仅只读解析指定的 CSV 与公钥目录，**绝不创建或改写任何受管项目文件、部署锁、状态台账或配置输出**。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **批量向 `type=eth_jump` 跳板交换机幂等分发管理 SSH 公钥**：读取 `./publickey/*.pub`（用 `ssh-keygen -lf` 逐个校验合法单行公钥），登录所有 `type=eth_jump` 交换机的 `cumulus` 账户，安全备份并去重追加至 `~/.ssh/authorized_keys`（强制设置 `~/.ssh` 为 `0700`、`authorized_keys` 为 `0600`）。
  2. **修复跳板机非交互 SSH 会话 `PATH` 并验证网桥/邻居命令可用性**：在默认完整模式（未加 `--keys-only`）下，确保远端 `~/.bashrc` 首行包含标准系统路径 `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`，并实测 `bridge`、`ip`、`ifquery` 三个核心探测工具均在 `PATH` 中可执行，避免后续 `initial-setup.py` 非登录 SSH 探测报命令缺失。
  3. **按需补齐本机 `sshpass`**：若管理终端尚未安装 `sshpass`，在 Debian/Ubuntu 环境下通过 `apt-get install -y --no-install-recommends sshpass`（支持 `DPkg::Lock::Timeout=60`）受控补齐。
- **运行环境**：Ubuntu / Debian 管理服务器或运维终端（要求存在 `awk`、`ssh`、`ssh-keygen`）。

## 3. 脚本自身架构与核心数据结构

1. **零副作用前置 `--help` 守卫**：
   - 脚本最顶部优先扫描全部入参，一旦发现 `-h` 或 `--help` 立即打印用法并以退出码 `0` 返回，在帮助路径下不检查文件、不触发 `sudo`、不发起任何网络连接。
2. **表头感知 `awk` 目标提取器**：
   - 自动剥离 UTF-8 BOM 与 `\r`，按列名（不区分大小写）动态定位 `hostname`、`type`、`eth0_ip` 三列（兼容 `sn` 在第 2 列的新版表头），仅筛选 `tolower(type) == "eth_jump"` 且具备非空 IPv4 的设备并按 IP 去重。
3. **远端原子幂等 Shell 载荷 `send_setup()`**：
   - 内置 `check_file()`（拒绝任何符号链接或非常规文件，防软链劫持）、`backup_file()`（首次修改前保留 `.prepare_eth_jump.bak` 原权限备份）、`install_public_keys()`（按密钥类型+Base64 主体比对去重）与 `repair_path()`（通过 `mktemp` + `chmod --reference` + `mv` 原子更新 `~/.bashrc`）。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数与本地公钥预检**：解析可选位置参数 `[ib.csv]`、`[publickey_dir]` 与 `--keys-only`；校验至少存在 1 个非空且通过 `ssh-keygen -lf` 校验的 `.pub` 文件，并从 CSV 提取 `type=eth_jump` 目标列表。
2. **阶段 2 — 本机 `sshpass` 就绪确认**：调用 `ensure_sshpass()` 检查本机是否已具备 `sshpass`，缺失时通过 `root`/`sudo` 调用 `apt-get` 安装。
3. **阶段 3 — 逐台免密优先探测与受控初始化**：
   - 对每台 `cumulus@<ip>` 先以 `BatchMode=yes` 公钥模式测试连接与 `bridge`/`ip`/`ifquery` 可用性，已完全就绪的跳板直接计入 `verified` 零写跳过；
   - 未就绪跳板提示输入口令（支持选择是否复用于同批其余 `eth_jump`），通过 `sshpass` 投递 `send_setup()` 完成公钥注入与 `PATH` 修复，随后再次以纯公钥免密模式复验通过才计为成功。
4. **阶段 4 — 汇总报告**：输出总目标数、免密复验通过数与未完成数，存在未完成目标时返回非零退出码。

## 5. 命令行参数、输入源与输出产物契约

- **命令行用法与参数**：
  - `bash infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh [ib.csv] [publickey_dir] [--keys-only]`
  - `ib.csv`（可选第 1 位置参数）：默认 `./ib.csv`（包含 `hostname`、`type`、`eth0_ip` 列的 CSV）；
  - `publickey_dir`（可选第 2 位置参数）：默认 `./publickey`（存放待注入 `.pub` 公钥文件的目录）；
  - `--keys-only`：仅安装 SSH 公钥，跳过远端 `~/.bashrc` `PATH` 修复与 `bridge`/`ip`/`ifquery` 工具核验；
  - `-h, --help`：零副作用打印帮助并退出 `0`。
- **输入源**：指定 CSV 中的 `type=eth_jump` 行与公钥目录下的 `*.pub`。
- **本地输出产物**：无本地受管文件产出（仅向终端打印执行摘要；在远端跳板交换机 `cumulus` 家目录维护 `~/.ssh/authorized_keys` 与可选 `~/.bashrc`）。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 开头即执行 `set +x` 关闭命令回显，密码通过环境变量/标准输入安全传给 `sshpass` 而不进入进程命令行列表；
  - 远端遇到 `~/.ssh`、`authorized_keys` 或 `~/.bashrc` 为符号链接时立即拒绝写入，防止本地提权或越界覆写。
- **幂等性与排障要点**：
  - 重复对同一批跳板运行完全幂等（已存在的公钥不会重复追加，`PATH` 已在首行时不再重写 `~/.bashrc`，免密已通且工具齐全时零写入秒过）；
  - 若报 `No type=eth_jump device found`，请确认项目 CSV 中充当带外跳板的以太网交换机 `type` 列已按规范填写为 `eth_jump`。
