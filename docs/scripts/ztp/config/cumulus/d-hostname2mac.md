# `ztp/config/cumulus/d-hostname2mac.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/config/cumulus/d-hostname2mac.py` 是配置发布管线中的**身份映射绑定、`.id`/`.mode` 防篡改侧车签发与 `latest_yaml` 两级符号链接原子切换发布器**。该文件同时也是 NVOS 软链入口 [`ztp/config/nvos/d-hostname2mac.py`](../nvos/d-hostname2mac.md) 的唯一真实源码（Canonical Target）。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在 [`90-c2-generate_configs.py`](template/90-c2-generate_configs.md) 生成候选 YAML 目录后，以 `--presentation-context load-parent` 调用本脚本完成身份链接构建与 `latest_yaml` 原子切换；
  - **`tools/device_lifecycle.py`**：在 DOA/RMA 单机换机阶段，更新或校验目标交换机的新旧 `<mac>.*` / `sn-<SN>.*` 映射并淘汰旧备件残留链接；
  - **开发者/操作员独立核验**：在工作站独立验证 YAML 目录与 CSV 身份映射完整性。
- **下游消费方**：
  - **Apache 静态发布与交换机 `ztp-bootstrap.sh`**：交换机在 ZTP 引导期通过 HTTP 拉取 `<12hex_mac>.yaml` 或 `sn-<SN>.yaml`、配对的 `.id` 侧车（含 `yaml_sha256`、`expected_mac`、`expected_sn`、`release_id`、`apply_mode`）及 Cumulus 专属 `.mode` / `.spx` 侧车，执行四重闭合身份与代次校验；
  - **`DAY0-Prepare/12-ztp-monitor.py` & `infiniband/bringup/xdr-initial-setup/initial-setup.py`**：读取 `latest_yaml` 与 `.published-complete` 标记消费当前生效专属配置。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **支持 `MAC`、`SN` 与 `MAC+SN` 三种硬件寻址映射**：为每台交换机的 `<hostname>.yaml` 创建紧凑 12 位小写十六进制 `<eth0_mac>.yaml`（及可选 `<eth1_mac>.yaml`）与 `sn-<SN>.yaml` 相对符号链接，使纯 `SN` 免抄 MAC 设备、纯 `MAC` 设备与双填设备均能精准命中专属配置。
  2. **签发防篡改 `.id` / `.mode` / `.spx` 侧车（`FB9-J1/J2` + `FB10-K1`）**：为每个发布的访问键生成 JSON 侧车 `.id`（绑定精确 `yaml_sha256`、`hostname`、`expected_mac`、`expected_sn`、`release_id` 与 `apply_mode`），并为 Cumulus 生成 `.mode`（`replace` / `patch`）及独立 SPX 标识 `.spx`，确保 `ztp-bootstrap.sh` 遇到双键冲突或跨代篡改时以 `IDENTITY_MISMATCH` 零副作用拒绝。
  3. **Production + AIR 合并验证与两级指针原子切换**：在 Cumulus 双环境模式下严格验证 `full` / `baseline` AIR 配置差异边界（`full` 仅允许 `system.hostname` 与配对 Production 文件不同），合并生成 `*_combine` 目录、归档源目录为 `*_combine_sources.tar.gz`，写入 `.published-complete` 后原子更新 `template/99-output/latest` 与 `cumulus/latest_yaml`，并清理退役旧身份链接。
- **运行环境**：项目电脑（macOS / Linux 工作站）、Ubuntu Native 管理服务器或通用 Docker 容器内部。

## 3. 脚本自身架构与核心数据结构

1. **无覆盖严格 YAML 解析器 `_StrictSafeLoader`**：
   - 自定义 `yaml.SafeLoader` 映射构造器 `_construct_strict_mapping()`，拒绝任何包含重复键（Duplicate Mapping Keys）或超深嵌套的畸形 YAML，防止静默后键覆盖前键漏掉安全配置。
2. **表头感知设备清单加载 `load_csv()`**：
   - 调用 `parse_device_base_header()` 与 `device_identity.normalize_mac()` / `normalize_sn()`，支持 `sn` 位于第 2 列（`hostname,sn,type,...`）或任意非重复扩展列位置，检查全局主机名、同环境短名、MAC 与硬件 `SN` 零重复，自动跳过 `server` / `server_mgmt` / `server_ufm` 行。
3. **目录上下文识别与侧车结构**：
   - `_cumulus_dir_context()`：自动识别同时间戳下的基础生成目录、`*_with_desc`（含 LLDP 端口描述补丁，默认优先选用）与 `*_air` 目录；
   - `_write_identity_sidecars()`：计算目标 `<hostname>.yaml` 真实字节 SHA-256，为 `<hostname>`、`<mac>`、`sn-<SN>` 同步写出全字段一致的 `.id` 与 `.mode` 文件。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数与目标目录解析**：解析 `-y`、`--require-descriptions`、`--devices-file`、`--deployment-scope`、`--switch` 及 1～2 个输入 YAML 目录（未传目录时自动定位最新候选时间戳目录）。
2. **阶段 2 — Cumulus 描述补丁与范围门禁核验**：在 Cumulus 路径下校验 `--switch` 仅允许 `all` 或 `eth`；若指定 `--require-descriptions` 则强制要求存在合法的 `*_with_desc` 目录，缺失立即报错终止。
3. **阶段 3 — 逐台 YAML 严格加载、完整性对账与链接构建**：对目录内全部 `<hostname>.yaml` 执行 `_strict_yaml_load` 语法/重键检查，核对 CSV 中所有应发布交换机均具备对应 YAML（缺失应有设备配置时保持原 `latest_yaml` 不变并报错退出）；在候选目录内建立 `<mac>.yaml` 与 `sn-<SN>.yaml` 软链。
4. **阶段 4 — Production + AIR 合并（`all` 范围）与侧车签发**：当同时发布 Production 与 AIR 时，校验 AIR 文件合规性后构建 `*_combine` 目录，写出全部 `.id`、`.mode`、`.spx` 侧车与 `.published-complete` 完成标记。
5. **阶段 5 — 两级符号链接原子切换**：通过同目录临时符号链接 + `os.replace()` 原子更新 `template/99-output/latest` 及 `ztp/config/cumulus/latest_yaml`，并将已被 `*_with_desc` 替代的基础目录或合并源目录归档清理。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `[YAML_DIR ...]`：1 个（如 `--deployment-scope prod`）或 2 个同时间戳目录（Production + `_air`）；
  - `-y, --yes`：自动确认交互提示；
  - `--require-descriptions`：Cumulus 专属，强制要求使用含端口描述补丁的 `*_with_desc` 目录；
  - `--devices-file <CSV>`：显式指定设备清单路径（默认自动查找对应 `template/02-devices_config.csv`）；
  - `--deployment-scope all|prod|air`、`--switch all|eth|ib|nvl`、`--presentation-context standalone|load-parent`。
- **输入源**：[`90-c2-generate_configs.py`](template/90-c2-generate_configs.md) 产出的候选 YAML 目录、`02-devices_config.csv`、`01-global.yaml`。
- **输出产物**：
  - 发布目录内 `<hostname>.{yaml,id,mode}`、`<12hex_mac>.{yaml,id,mode}`、`sn-<SN>.{yaml,id,mode}`（SPX 另带 `.spx`）与 `.published-complete`；
  - 原子指针 `ztp/config/cumulus/template/99-output/latest` 与 `ztp/config/cumulus/latest_yaml`。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 任何 YAML 语法错误、重复键、MAC/SN 跨设备冲突、缺失预期设备 YAML 或 AIR 越界改动，均在切换 `latest` 指针**之前**中止，线上正在服务的上一代 `latest_yaml` 100% 保持原状；
  - 严禁手工在 `latest_yaml/` 下增删改符号链接或手改 YAML（会导致 `.id` 内的 `yaml_sha256` 校验失败并被 `ztp-bootstrap.sh` 拦截）。
- **排障要点**：
  - 若独立运行报「Cumulus 发布需要同时间戳的 Production 和 `_air` 两个目录」，而当前项目仅需发布生产环境，请显式加上 `--deployment-scope prod`；
  - 关于 NVOS（IB / NVLink）软链入口的路由与范围差异，请参见 [`ztp/config/nvos/d-hostname2mac.md`](../nvos/d-hostname2mac.md)。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
