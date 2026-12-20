# `tools/password-update.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/password-update.py` 是专用于**交互式生成平台合规加密口令哈希并原位精准轮换 `<project>/01-global.yaml` 中交换机登录密码**的安全凭据工具。它同时解决了跨操作系统密码哈希算法差异（Cumulus Linux 要求 `SHA-512 crypt` `$6$`，NVIDIA NVOS 要求 `yescrypt` `$y$`）与手改 YAML 容易破坏引号转义、注释排版或锚点结构的问题。

- **上游调用方**：
  - **操作员人工 CLI**：在工作站或管理服务器上独立运行 `python3 tools/password-update.py [-p <project>] [--platform all|cumulus|eth|spx|ib|nvl|nvos] [--same-password] [--dry-run]`；
  - **`DAY0-Prepare/11-load.py --update-passwords`**：在正式 `load` 持有全局部署锁期间调用模块接口 `rotate_project_passwords(..., lock_already_held=True)` 交互完成密码更新后再进入配置生成。
- **下游消费方与依赖模块**：
  - 更新后的 `<project>/01-global.yaml` 被 `DAY0-Prepare/01-a-setup.py --validate`、`DAY0-Prepare/11-load.py` 及 `90-c2-generate_configs.py` 读取，渲染进各交换机专属 NVUE YAML 配置；
  - 依赖模块：`tools/cli_args.py`、`tools/deployment_lock.py`、`tools/project_loader.py`、`tools/ztp_service_runtime.py`，以及系统底层 `mkpasswd`、`libxcrypt`（Linux `libcrypt` / macOS Homebrew `libxcrypt`）、`passlib` 或 `openssl` 哈希后端。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **严格匹配目标 NOS 原生哈希算法与随机独立盐值**：
     - `eth`（Cumulus Linux，含 `eth` / `eth_spx` / `spx` / `air` 共享 AAA 段）：生成 `SHA-512 crypt`（`$6$...`）；
     - `ib`（NVOS InfiniBand）与 `nvl`（NVOS NVLink）：生成 `yescrypt`（`$y$...`）；即使开启 `--same-password` 输入同一串明文口令，`eth`、`ib`、`nvl` 也会各自使用加密级随机盐（`secrets`）生成**彼此独立的不同哈希串**，并立即调用 `verify_password()` 双向反验哈希有效性后才允许写盘！
  2. **保留注释与排版的精准标量切片重写（`rewrite_global_passwords`）**：通过 PyYAML AST 节点位置精确定位目标密码标量在原文中的起止偏移（拦截锚点/别名共用引用与重复键），仅将目标值替换为单引号包裹的哈希字面量（防止 `$6$`/`$y$` 被误解析），100% 保留 `01-global.yaml` 其余注释、缩进与无关配置字节不变；
  3. **零明文残留与先验后端防呆**：在提示操作员输入任何明文密码之前，先完成 `01-global.yaml` 结构校验、NVOS 密码强化策略兼容性检查及本机 `yescrypt` / `SHA-512` 哈希后端自检（`validate_hash_backend`），输入并生成哈希后立即在 `finally` 中清空内存明文字典。
- **支持的运行环境与权限要求**：
  - 支持 macOS 工作站（需具备支持 `yescrypt` 的 `mkpasswd` 或 Homebrew `libxcrypt`）、Linux 工作站与 Ubuntu Native 管理服务器；
  - 工作站普通操作员直接运行；在运行有后台监控的 Native 管理服务器上单独执行写操作时按需配合相应权限以获取部署锁并暂停 `12-ztp-monitor.py`。

## 3. 脚本自身架构与核心数据结构

1. **YAML AST 精确定位层**：
   - `ScalarTarget`：记录目标密码字段的 YAML 路径、起止字符偏移与引号风格；
   - `locate_password_targets()`：使用自定义 Loader 扫描 `_node_reference_counts`（禁止密码节点通过 YAML `&anchor` / `*alias` 复用），定位 Cumulus `common.switch.aaa`（或 `switches[].eth`）与 NVOS `switches[].{ib,nvl}` 下的加密口令字段，同时校验口令长度、ASCII 可打印字符集与账户名回避策略（`validate_plaintext_password`）。
2. **多后端自适应密码哈希与自验证层**：
   - `yescrypt` 优先级：`mkpasswd` 可执行程序 → `ctypes` 加载经过符号校验的 `libxcrypt`（Linux 系统库或 macOS Homebrew 路径）；
   - `SHA-512 crypt` 优先级：`mkpasswd` → `libxcrypt` → `passlib` → 标准库/系统 `libcrypt` → `openssl passwd -6`；
   - 每次生成哈希后强制执行 `_validate_backend_hash()` 与 `verify_password()` 正反双向验证（正确密码必通过、篡改密码必拒绝），杜绝残缺库产出损坏哈希。
3. **防并发篡改快照与原子替换层**：
   - `FileSnapshot` & `_read_regular_snapshot()`：使用 `O_NOFOLLOW` 读取单硬链普通文件 `01-global.yaml` 并记录 `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` 与原始 SHA-256；
   - `_atomic_replace()`：在持锁且 `_assert_unchanged()` 确认原文件在输入密码期间未被并发改动后，同目录创建随机临时文件、恢复原文件模式、`fsync` 后 `os.replace` 原子覆盖并 `fsync` 父目录。

## 4. 核心逻辑与端到端执行流程

1. **项目与 `01-global.yaml` 安全定位（`resolve_global_file`）**：
   - 解析 `-p/--project` 或位置参数（省略时自动解析当前激活项目），强制核验项目位于 `DAY0-Prepare/<project>`（排除 `template`）且包含普通文件 `02-devices_config.csv` 与 `01-global.yaml`。
2. **输入密码前的无副作用预检**：
   - 根据 `--platform` 解析目标区段集合 `sections`（`all` -> `("eth", "ib", "nvl")`；`cumulus`/`eth`/`spx` -> `("eth",)`；`nvos` -> `("ib", "nvl")`）；
   - 解析 `01-global.yaml` 定位全部待更新标量目标，校验若选单平台则禁止传 `--same-password`；
   - 调用 `validate_hash_backend(sections)` 对所选算法做一次空跑自检（若本机缺 `yescrypt` 支持则立即给出清晰安装指引，不让用户白输密码）。
3. **无回显交互输入与双次恒定时间比对（`_prompt_password`）**：
   - 使用 `getpass.getpass` 读取新口令，执行复杂度与禁用字符校验，再次读取确认口令并用 `hmac.compare_digest` 恒定时间比对；生成各平台独立加盐哈希后立即擦除明文缓存。
4. **持部署锁原子写入（或 `--dry-run` 演练）**：
   - `--dry-run` 仅在内存生成新文本并二次解析验证重写后的 YAML 结构合法，打印前后预期 SHA-256 后零写入退出；
   - 正式写入时获取 `deployment_lock`、停止 Native `12-ztp-monitor.py`、复核 `01-global.yaml` 快照未变后原子替换落盘，输出算法类型与前后 SHA-256，并提示随后执行 `DAY0-Prepare/11-load.py`（或通用容器 `host-tools/deploy.sh load`）重新生成发布配置。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `-p, --project <PROJECT>` / `project`（可选位置参数，二者互斥）：目标 DAY0 项目名或路径；省略时默认解析 `project-files` 或 `DAY0-Prepare/activate-project`。
- `--platform {all,cumulus,eth,spx,ib,nvl,nvos}`：指定轮换密码的目标系统范围（默认 `all`）。
- `--same-password`：仅交互输入一次明文口令并同时应用于所选的多个系统（各自独立随机加盐；仅在选中 `>=2` 个系统如 `all` 或 `nvos` 时可用）。
- `--dry-run`：完整执行项目检查、口令输入校验、哈希后端自检与内存重写 AST 复核，但不停止监控、不改写磁盘上的 `01-global.yaml`。

### 5.2 输入源与输出产物
- **输入源**：终端 TTY 交互输入的明文新口令（绝不接受命令行参数传明文密码）与 `<project>/01-global.yaml`。
- **输出产物**：原位原子更新加密口令哈希后的 `<project>/01-global.yaml`（保留原有注释、格式与权限）。
- **标准退出码**：`0`（更新成功或 `--dry-run` 校验通过）、`1`（口令不符合策略、两次输入不一致、缺少哈希后端、YAML 结构异常或锁冲突）、`2`（CLI 参数错误）、`130`（`Ctrl-C` 或 `EOF` 取消输入）。

## 6. 安全边界、幂等性与排障要点

- **零命令行/日志明文暴露**：CLI 刻意不设 `--password` 参数，防止口令落入 Shell 历史、进程表 `ps` 或 `exec_trace`；哈希重写后自动复验提取出的哈希与刚生成的目标哈希逐一相等。
- **存量已上线交换机生效边界说明**：更新 `01-global.yaml` 并重跑 `11-load.py` 会更新服务器侧待刷 YAML 发布库；对于已完成开局上线的存量交换机，新口令需在维护窗口通过 `ztp/manual-ztp.py` 或设备侧受控配置同步下发后才会在实机生效。
- **常见报错排查**：
  - **macOS 报缺少 `yescrypt` 哈希后端**：在 macOS 工作站执行 `brew install libxcrypt`（或安装带 `yescrypt` 支持的 `mkpasswd`）后重试，或仅先指定 `--platform cumulus` 更新以太网口令；
  - **报 YAML 锚点/别名引用错误**：解除 `01-global.yaml` 中密码字段上的 YAML `&anchor` / `*alias` 共享语法，改为独立字面量字段后再运行本工具。
