# `tools/helper-info-collect.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`tools/helper-info-collect.py` 是符合仓库 `helper-` 辅助脚本治理规范的**多网络族交换机与服务器批量只读信息采集辅助工具**。它与同目录下的命令定义清单 `tools/helper-info-collect.sh` 成对工作，并支持在 `ethernet/`、`infiniband/`、`nvlink/` 等工作目录下通过同名符号链接运行，自动感知所在目录对应的网络家族与设备清单，供现场工程师在开局前后快速核对设备型号、OS/固件版本、序列号、接口状态（含 NVLink 交换机 `acp*` 管理口等）或抓取 `--full` 全量只读样本。

- **上游调用关系**：
  - **纯人工 CLI 工具**：仅由现场工程师按需手工执行；**仓库内没有任何其他生产脚本调用或导入本脚本**。
- **下游依赖与隔离边界**：
  - 仅导入 `tools/` 下纯标准库实现的 `tools/hostname_ranges.py`（复用统一的 `--devices` 主机名通配与范围选择器语法，如 `eth-leaf-[01-04]`）；
  - 读取同目录下的 `tools/helper-info-collect.sh`（解析 `#@group`、`#@item`、`#@family`、`#@type`、`#@pick`、`#@compare`、`#@meta`、`#@timeout` 注解块）；
  - 普通采集、`--commands` 和 `--full` 默认写入 `tools/project-files/99-output-info/`，其中 `project-files` 指向活动项目。不会使用旧的 `tools/99-output-info`。清单优先取 `--devices-file` 显式路径，其次取当前入口目录适用的家族清单或 `02-devices_config.csv`，最后读 `tools/project-files/02-devices_config.csv`。显式文件不存在会报错。

从仓库根目录进入 tools 后可以直接执行以下命令。将设备选择器替换为现场名称。

```bash
cd tools
python3 helper-info-collect.py --list
python3 helper-info-collect.py --devices 'leaf01' --commands 'bridge fdb show'
python3 helper-info-collect.py --devices 'leaf01' --full
```

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **入口目录自适应家族与账号映射**：根据调用路径所在目录名自动识别家族——在 `ethernet/` 下默认读 `eth.csv`（筛选 `eth,eth_spx,spx,air`，默认用户 `cumulus`）、在 `infiniband/` 下默认读 `ib.csv`（筛选 `ib`，默认用户 `admin`）、在 `nvlink/` 下默认读 `nvsw.csv`（筛选 `nvl`，默认用户 `admin`）、在其他目录默认读 `02-devices_config.csv`（`eth_jump` 默认 `cumulus`，`server_ufm` 等其他类型默认 `root`）；
  2. **公钥优先 + 按设备类型单次口令回退重试**：首轮使用并发线程池（默认 `--jobs 16`）以 `BatchMode=yes` 免交互 SSH 公钥登录；若某类 `type` 存在公钥认证失败的设备，按设备类型仅提示输入**一次**密码并自动并发重试该类失败节点，免去逐台手工输密码的繁琐；
  3. **`--full` 全量只读样本模式与登录前只读语法门禁**：传入 `--full`（或选择 `full-*` 组）时，在发起任何 SSH 连接之前，先通过内置 AST/词法静态检查器 `readonly_problems()` 逐行审查所有 `full-*` 命令块（拦截重定向写、危险写命令或修改性标志，违者直接以退出码 `2` 停止且零登录），随后按每台设备的实际 `type`/`family` 精确下发适用项并产出带 `meta.json` 自证摘要的样本包。
- **支持的运行环境与权限要求**：
  - 运行于可网络直连目标交换机/服务器的管理服务器或跳板工作站；
  - 普通操作员权限直接运行（无需 `sudo`；`--help` 与 `--list` 在触碰任何清单或网络前零副作用返回 `0`）。

## 3. 脚本自身架构与核心数据结构

1. **声明式 `.sh` 条目解析器（`load_items`）**：
   - 解析 `tools/helper-info-collect.sh` 中的 `#@` 元数据指令，将每项采集命令封装为包含 `group`、`item`、`desc`、`family`、`types`、`pick`（值提取正则）、`compare`（与 CSV 期望列对比规则）、`meta`（提取 `model` / `os_version`）与 `timeout` 的字典结构。
2. **`full-*` 静态只读安全守卫（`readonly_problems` / `shell_commands` / `words_problem`）**：
   - 在本地对 Shell 语句做词法切分与管道/子命令拆解，校验每个命令字与短长选项均属于只读观测白名单（防止误在 `helper-info-collect.sh` 的 `full-*` 组内混入写文件或改配置指令）。
3. **远端单连接多条目打包执行器（`build_script` & `run_device`）**：
   - 每台设备仅建立**一次** SSH 会话，将适用于该设备的全部采集项组装为带唯一随机边界标记、远端 `setsid` / GNU `timeout` 单项限时保护（`full` 默认单项 `60s`，普通模式默认 `120s`，整机总超时为各项之和加 `30s` 余量）及 `ServerAliveInterval=15` 半死连接自动断开保护的单段 Shell 脚本执行，随后通过 `split_output()` 精确切分还原每项输出与退出码 `rc`。
4. **双模式输出结构**：
   - 普通采集模式（`info-<YYYYMMDD-HHMMSS>-<label>`）：生成 `<stem>/` 逐机 `.out` 原始输出、`<stem>.csv` 10 列汇总对比表（`hostname,type,target,item,rc,status,value,expected,compare,detail`）与 `<stem>.log`；
   - 全量样本模式（`full-<YYYYMMDD-HHMMSS>-<label>`）：落盘于 `99-output-info/full/`，除逐机 `.out`、`.csv`、`.log` 外，额外原子写入 `meta.json`（Schema `http.helper-info-collect.full/v1`，记录清单与脚本 SHA-256、远端时间、实测型号/OS 版本、每项耗时与状态统计）。

## 4. 核心逻辑与端到端执行流程

1. **前置退役标志拦截与参数解析**：拦截已移除的 `-v/--verbose`（返回退出码 `2`），解析选择项 `selection`、`--list`、`--full`、`--commands`、`--devices-file`、`--device-type`、`--devices`、`--all`、`--user`、`--jobs`、`--timeout`、`--quiet`；若传 `--list`，打印全部组与条目说明后立即返回 `0`。
2. **条目选择与静态只读门禁**：
   - 校验 `--full`（或 `full-*` 条目）不与普通条目或 `--commands` 混用；
   - 若涉及 `full-*` 条目，执行 `readonly_problems()` 静态只读校验，不通过则打印行号与原因并以退出码 `2` 退出。
3. **设备清单读取与目标过滤（`read_inventory` & `choose_devices`）**：
   - 读取对应 CSV（支持主机管理 IP 如 `192.0.2.31`），按 `--all`、`--device-type` 或入口默认家族筛选设备行，并应用 `--devices` 范围表达式过滤。
4. **两阶段并发 SSH 采集与落盘汇总**：
   - 创建唯一输出目录 `host_dir`；第一轮并发免密公钥采集，对 `auth_failed` 的设备按 `type` 分组交互提示一次密码并并发补采；
   - 写入逐机 `<hostname>.out`、`<stem>.csv`、`<stem>.log`（及 `--full` 模式的 `meta.json`）；
   - 在终端打印对齐的状态对比简表（`--quiet` 可隐去）与状态计数汇总；全部条目均无 `FAILED` / `CUT`（超时截断）返回 `0`，否则返回 `1`。

## 5. 命令行参数、输入源与输出产物契约

### 5.1 受支持的 CLI 参数
- `selection`（可选位置参数）：逗号分隔的 `<group>` 或 `<group>.<item>`（如 `identity`、`version.os`；通过 `--list` 查看完整目录）。
- `--list`：只读列出 `helper-info-collect.sh` 中定义的全部采集组、条目、适用家族与说明并退出。
- `--full`：执行全部 `full-*` 只读基准样本采集组（不可与位置 `selection` 或 `--commands` 同用）。
- `--commands <CMD>`（可重复）：在每台选中设备上附加执行自定义命令（记为 `cmd.1`、`cmd.2`…；不可与 `--full` 同用）。
- `--devices-file <PATH>`：显式指定设备清单 CSV 路径（默认优先取当前目录家族 CSV 如 `eth.csv`/`ib.csv`/`nvsw.csv`，否则回退 `02-devices_config.csv`）。
- `--device-type <TYPE[,TYPE...]>`：按 CSV `type` 列逗号列表筛选设备（默认取当前入口家族类型）。
- `--devices <EXPR>` / `--all`：按主机名通配/范围表达式筛选设备，或选中 CSV 内全部设备。
- `--user <SSH_USER>`：覆盖默认 SSH 登录用户名。
- `--jobs <N>` / `--timeout <SECONDS>` / `--quiet`：并发登录数（默认 `16`）、单项默认超时秒数与静默终端明细表开关。

### 5.2 输入源与输出产物
- **输入源**：`tools/helper-info-collect.sh` 与目标设备清单 CSV。
- **输出产物**：`tools/project-files/99-output-info/[full/]<info|full>-<YYYYMMDD-HHMMSS>-<label>/`（含 `<hostname>.out`、可选 `meta.json`）及同级 `<stem>.csv`、`<stem>.log`。
- **标准退出码**：`0`（`--help`/`--list` 完成，或所有设备采集条目均未出现 `FAILED`/`CUT`）、`1`（清单缺失、无匹配设备，或部分设备/条目连接失败、非零退出、超时截断）、`2`（CLI 用法错误或 `full-*` 只读安全检查未通过）。

## 6. 安全边界、幂等性与排障要点

- **辅助脚本严格无副作用隔离**：不读取或改写任何生产锁、Release 清单或监控状态；SSH 开启 `UserKnownHostsFile=/dev/null` 与 `ServerAliveInterval=15`，既不污染操作员正式 `known_hosts`，也不会被半死挂起的异常设备永久卡住并发槽位。
- **重跑安全性**：每次运行均生成带秒级时间戳（同秒自动递增 `-2`、`-3`）的全新结果目录，历史采集结果完整保留。
- **常见使用与排障提示**：
  - **终端提示 `note: no usable timeout on ...`**：表示个别极简系统缺少 GNU `timeout` 命令，脚本已自动跳过单项限时回退为整机 SSH 超时保护；
  - **使用 `--commands` 注意事项**：`--commands` 执行操作员手工传入的任意 Shell 语句，不受 `full-*` 静态只读规则限制，请务必自行确认传入命令仅做只读查询。
