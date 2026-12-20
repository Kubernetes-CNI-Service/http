# `ztp/config/nvos/d-hostname2mac.py` 脚本架构与功能说明（NVOS 软链发布入口）

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)
>
> **软链接入口声明**：`ztp/config/nvos/d-hostname2mac.py` 是指向统一真实源码 [`ztp/config/cumulus/d-hostname2mac.py`](../cumulus/d-hostname2mac.md) 的受管符号链接（Canonical Target：`../cumulus/d-hostname2mac.py`）。本文重点说明 NVOS 软链路径的自动路由机制、IB + NVLink 双族合并发布流程以及与 Cumulus 入口的严格范围差异。

## 1. 在整个项目中的位置与上下游关系

`ztp/config/nvos/d-hostname2mac.py` 是 InfiniBand（`type=ib`）与 GB200 NVLink（`type=nvl`）交换机 NVOS 配置的**专属身份映射绑定、`.id` 侧车签发与 `nvos/latest_yaml` 原子发布入口**。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在 [`ztp/config/nvos/template/90-c2-generate_configs.py`](template/90-c2-generate_configs.md) 产出 `99-output-ib_nvl/<timestamp>-ib` 和/或 `<timestamp>-nvl` 候选目录后调用本入口完成统一 NVOS 发布；
  - **`tools/device_lifecycle.py`**：在 IB / NVLink 交换机 DOA/RMA 换机时更新 `nvos/latest_yaml` 下的 `<mac>.*` 与 `sn-<SN>.*` 映射。
- **下游消费方**：
  - **NVOS ZTP 引导脚本与 Apache 白名单**：NVOS 交换机（如 `QM9700`、`Q3400`、`N5500_LD`）通过 DHCP Option 61（纯 `SN`）或管理口 `MAC` 请求 `sn-<SN>.yaml` / `<12hex_mac>.yaml` 及配对 `.id` 侧车完成四重闭合校验烧写；
  - **[`infiniband/bringup/xdr-initial-setup/initial-setup.py`](../../../infiniband/bringup/xdr-initial-setup/initial-setup.md)（及 NVLink 软链入口）**：通过桥接软链 `infiniband/bringup/xdr-initial-setup/latest_yaml -> ztp/config/nvos/latest_yaml`，在 `--config-mode replace` 整份替换模式下校验 `.published-complete` 并读取目标 `<hostname>.yaml`。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **保留软链逻辑位置实现零重复代码分流**：脚本使用 `os.path.abspath(__file__)`（故意不做 `Path.resolve()` 解引用）获取 `_SCRIPT_DIR = .../ztp/config/nvos`，从而自动在 `ztp/config/nvos/template/` 下定位 `02-devices_config.csv` 与 `99-output-ib_nvl/`，无需维护两套易漂移的发布源码。
  2. **IB 与 NVLink 统一命名空间合并发布**：由于 IB 交换机与 NVLink 交换机均运行 NVOS 并共享同一套 ZTP Option 67/61 引导路径，当项目同时包含 `type=ib` 与 `type=nvl` 设备时，本入口将同时间戳的 `<ts>-ib` 与 `<ts>-nvl` 两个目录合并校验并发布至统一的 `99-output-ib_nvl/<ts>-ib_nvl_combine`（更新 `99-output-ib_nvl/latest` 与 `ztp/config/nvos/latest_yaml`）。
  3. **NVOS 专属范围约束（对比 Cumulus 入口的核心差异）**：

| 维度 | Cumulus 入口（`cumulus/d-hostname2mac.py`） | NVOS 软链入口（`nvos/d-hostname2mac.py`） |
|---|---|---|
| 纳管 CSV `type` | `eth`、`eth_spx`、`spx`、`air` | `ib`、`nvl` |
| `--deployment-scope` | 支持 `all`、`prod`、`air` | 仅支持 `all`、`prod`；传入 **`air` 立即报错拒绝**（NVOS 无 AIR 仿真发布目录） |
| `--switch` 过滤 | 仅接受 `all` 或 `eth` | 仅接受 `all`、`ib`、`nvl`；传入 **`eth` 立即以退出码 `2` 拒绝** |
| `--require-descriptions` | 支持（强制选用 `*_with_desc`） | **不支持，传入立即以退出码 `2` 拒绝**（退出信息：`--require-descriptions 仅适用于 Cumulus 发布`） |
| 生成侧车类型 | `.id` + `.mode`（及 SPX `.spx`） | `.id`（含 `yaml_sha256`、`expected_mac`、`expected_sn`、`release_id`）+ `default.yaml` 同步校验 |
| 发布指针目标 | `cumulus/template/99-output/latest` ← `cumulus/latest_yaml` | `nvos/template/99-output-ib_nvl/latest` ← `nvos/latest_yaml` |

## 3. 脚本自身架构与核心数据结构

1. **软链感知路径与 NVOS 上下文识别 `_nvos_dir_context()`**：
   - 解析输入目录名后缀（`<timestamp>-ib`、`<timestamp>-nvl`）与父目录 `99-output-ib_nvl`，建立网络家族（`ib` / `nvl`）、时间戳与期望 CSV 设备子集的精确映射；
   - `find_csv()` 优先从 `yaml_dir` 所属的 `ztp/config/nvos/template/02-devices_config.csv` 定位设备表，天然兼容软链入口调用与直接传路径调用。
2. **双族合并与侧车签发结构**：
   - `_publish_single_nvos()` / `_publish_combined_nvos()`：校验同一时间戳下 `ib` 与 `nvl` 主机名、MAC、`SN` 跨族全局无冲突，构建 `<12hex_mac>.yaml` 与 `sn-<SN>.yaml` 软链，签发绑定 `yaml_sha256` 的 `.id` JSON 侧车，并校验 `ztp/config/nvos/default.yaml` 系统段与当前 `01-global.yaml` 一致。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — CLI 严格校验与 NVOS 禁参拦截**：通过 `cli_args` 共享解析器（不含 Cumulus 专属 `--require-descriptions` 暴露；若在共享实现收到 `--require-descriptions`、`--switch eth` 或 `--deployment-scope air` 立即拒绝退出）。
2. **阶段 2 — 表头感知 CSV 读取与 IB/NVL 过滤**：读取 `02-devices_config.csv`（支持第 2 列或任意单值扩展列 `sn`，兼容纯 `MAC`、纯 `SN`、`MAC+SN` 双填），按 `--switch` 筛选 `ib` 和/或 `nvl` 交换机行。
3. **阶段 3 — 候选 YAML 严格语法校验与全集核对**：用 `_StrictSafeLoader` 逐份校验 `<hostname>.yaml` 无重复键、主机名一致且无遗漏 CSV 登记设备；若有单台缺失或语法异常，保持现有 `nvos/latest_yaml` 不变并非零退出。
4. **阶段 4 — 单族或 `IB + NVL` 合并构建与 `.id` 签发**：在候选/合并目录内创建 `<mac>.yaml`、`sn-<SN>.yaml` 及全套 `.id` 侧车，写入 `<dir_name> nvos` 格式的 `.published-complete` 完成标记。
5. **阶段 5 — 两级 `latest` 软链原子切换**：原子切换 `ztp/config/nvos/template/99-output-ib_nvl/latest` 与 `ztp/config/nvos/latest_yaml`（在双族合并模式下将源 `<ts>-ib` / `<ts>-nvl` 打包留存后清理）。

## 5. 命令行参数、输入源与输出产物契约

- **支持的命令行参数**（NVOS 入口契约）：
  - `[YAML_DIR ...]`：1 个（单 `ib` 或单 `nvl`）或 2 个同时间戳目录（`<ts>-ib` 与 `<ts>-nvl`）；
  - `-y, --yes`：非交互自动确认；
  - `--devices-file <CSV>`：指定自定义设备 CSV；
  - `--deployment-scope all|prod`：部署范围（禁止 `air`）；
  - `--switch all|ib|nvl`：限定只发布 `ib` 或 `nvl` 家族；
  - `--presentation-context standalone|load-parent`：控制独立或父流程日志上下文。
- **输入源**：`ztp/config/nvos/template/99-output-ib_nvl/<ts>-{ib,nvl}/`、`02-devices_config.csv`、`01-global.yaml`、`ztp/config/nvos/default.yaml`。
- **输出产物**：
  - `99-output-ib_nvl/latest` 与 `ztp/config/nvos/latest_yaml` 指向的已发布目录（含 `<hostname>.yaml`、`<mac>.yaml`、`sn-<SN>.yaml`、对应 `.id` 侧车及 `.published-complete`）。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 纯 `SN` 开局的 IB / NVLink 交换机不生成虚构 MAC 链接，仅生成 `sn-<SN>.yaml` 与 `sn-<SN>.id`（其中 `expected_mac` 为空、`expected_sn` 为大写归一化序列号）；双填设备同时生成两套全字段一致的 `.id`，实机硬件若出现 `MAC` 属 A 机、`SN` 属 B 机则在 bootstrap 阶段触发 `IDENTITY_MISMATCH` 硬阻断；
  - 未写入 `.published-complete` 的半成品目录会被下游 `initial-setup.py --config-mode replace` 拒绝（报 `YAML_MISSING_OR_INVALID` 且不静默回退到 `patch`）。
- **排障要点**：
  - 若 `initial-setup.py --config-mode replace` 提示找不到合格发布配置，请先检查 `ztp/config/nvos/latest_yaml/.published-complete` 是否存在，并通过 `DAY0-Prepare/11-load.py` 重新完整生成与发布。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
