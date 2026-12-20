# `ztp/config/nvos/template/P2P/p2p-to-validation.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../../../../../README.md) ｜ [用户部署手册 user-manual.html](../../../../../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`ztp/config/nvos/template/P2P/p2p-to-validation.py` 是 InfiniBand 与 NVLink 计算网络拓扑核线的**零第三方依赖 CVT（Cluster Validation Tool）标准工作簿生成器**。

- **上游调用方**：
  - **`DAY0-Prepare/11-load.py`**：在发布准备阶段将项目的 `p2p.xlsx` 转换为带输入血统签名的 `*-cvt.xlsx`；
  - **`tools/topology_refresh.py`**：在免 `sudo` 拓扑热刷新流程中重生成 `*-cvt.xlsx` 并重签 `ib_topology_provenance.py` 血统清单。
- **下游消费方**：
  - **`infiniband/monitor/post-collect.py` & `tools/ibdiagnet-analyze-tool/`**：读取 `*-cvt.xlsx` 与对应的 provenance 清单，同实机采集的 `ibdiagnet2.tgz`（或 `iblinkinfo.log`）比对端口连接、速率、光模块信号与 UFM `Unhealthy Port`，生成 22 列（`分类` + 21 列）核线报告与 `latest-b.json`；
  - **[`monitor/generate-monitor-html.py`](../../../../../monitor/generate-monitor-html.md) & [`monitor/issue-tracker/issue-tracker-sync.py`](../../../../../monitor/issue-tracker/issue-tracker-sync.md)**：分别在 `IB Link` / `NVLink` 页面展示核线结果并增量同步至在线 `IB Cabling` 表。

## 2. 核心职责、运行环境与适用场景

- **解决的核心工程问题**：
  1. **纯 Python 标准库 ZIP/XML 解析与生成（零 `openpyxl` 依赖）**：直接以 `zipfile` + `xml.etree.ElementTree` 安全解析 `.xlsx` 压缩包（内置 ZIP 炸弹与 XML 实体体积上限门禁），在极简系统环境或隔离服务器上无需任何外部 Excel 库即可稳定转换大型集群连线表。
  2. **`CL` / `CS` 计算链路工作表提取与四表 CVT 标准封装**：自动识别名称包含 `CL`（Compute-Leaf）或 `CS`（Compute-Spine）的工作表，结合机柜物理坐标（`Floor` / `Rack` / `Unit`）、`01-inventory.log` 型号分类、`02-port-mapping.log` HCA/交换机端口映射及 `03-splitter.log` 拆分规则，合成包含 `Links`、`Nodes`、`DC Floor Layout`、`Server Profile` 标准结构的 CVT 验证工作簿。
  3. **密码学输入血统绑定（`ib_topology_provenance.py`）**：输出工作簿的同时原子签发血统侧车文件，精确绑定源 `p2p.xlsx`、`01-inventory.log`、`02-port-mapping.log`、`03-splitter.log` 与 `04-device-aliases.csv` 的 SHA-256，防止拿陈旧拓扑基准评判最新实机采集数据。
- **运行环境**：macOS / Linux 工作站、Ubuntu Native 管理服务器或通用 Docker 容器内部（仅需 Python 3 标准库）。

## 3. 脚本自身架构与核心数据结构

1. **有界安全 XLSX 解包器 `validate_xlsx_archive()`**：
   - 解析前强制检查 ZIP 成员总数 `<= 20,000`、解压总字节数 `<= 512 MiB`、单个 XML 部件 `<= 128 MiB`、无重复成员且无 `..` 路径穿越关系（`unsafe XLSX worksheet relationship` 立即抛 `ConversionError`）。
2. **不可变链路提取模型 `ExtractedLink`**：
   - 精确保存每条链路的源工作表名、行号、源/目的设备名与端口，以及紧邻名称列前方的 `Floor` / `Rack` / `Unit` 机房位置属性（自动推导 `DataHall` 如 `1F` 与机柜 U 位）。
3. **规则与服务器 Profile 映射表**：
   - 通过 `load_inventory_sections()` 与 `resolve_inventory_device_type()` 区分交换机与 GPU/计算服务器（如 `smc-b300 -> SMC_B300_CX8`、`gb300-gpu -> GB300_CX8`），结合 `cvt-template.xlsx` 种子填充 `ServerProfile` 物理端口与 RDMA/PCIe 对应表。
4. **血统证明写入器 `write_cvt_provenance()`**：
   - 支持 `--expect-p2p-sha256` 与 `--expect-inventory-sha256` 调用方前置锁死校验；若转换期间底层输入文件被并发修改，立即抛 `ProvenanceError` 拒绝发布。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数解析与输入源摘要冻结**：解析 `-p/--project`、`-o/--output` 与规则路径，调用 `capture_sources()` 一次性锁定 `p2p.xlsx`、三份规则 `.log`、模板工作簿与设备别名表的字节摘要（若传入 `--expect-*-sha256` 则立即比对）。
2. **阶段 2 — 有界 ZIP/XML 读取与 `CL`/`CS` 工作表抽取**：校验压缩包边界后解析 `sharedStrings.xml` 与 `workbook.xml`，筛选 `CL`/`CS` 表，自动定位双端设备名、端口与机架坐标列，提取全部 `ExtractedLink`。
3. **阶段 3 — 别名对齐、型号识别与拆分/HCA 端口归一化**：应用 `04-device-aliases.csv` 规范化节点名称，按 inventory 规则匹配型号并转换双端端口格式与光纤模块/MPO 属性，汇总未知型号清单。
4. **阶段 4 — 标准 CVT 工作簿合成与血统侧车原子写出**：在同目录临时文件构造完整的 OOXML `.xlsx` 结构，校验无误后 `os.replace()` 原子写入目标 `*-cvt.xlsx` 并落盘配对 provenance JSON。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `-p, --project <PROJECT>`：指定项目名或路径；
  - `-o, --output <XLSX_PATH>`：显式指定输出 CVT 工作簿路径（默认写入项目 `99-output-p2p/<stem>-cvt.xlsx`）；
  - `--fabric-id <ID>`：设置 CVT `FabricId` 标识；
  - `--inventory-rules` / `--inventory`、`--port-map`、`--splitter`：显式指定规则文件路径；
  - `--devices-file` / `--devices`、`--report-only-inventory-hints`：结合设备清单做交叉提示校验；
  - `--expect-p2p-sha256 <HEX64>`、`--expect-inventory-sha256 <HEX64>`：父编排器传入的输入防篡改摘要断言。
- **输入源**：`<project>/p2p.xlsx`（`CL`/`CS` 工作表）、`<project>/p2p-rules/{01-inventory.log,02-port-mapping.log,03-splitter.log,cvt-template.xlsx}`、`<project>/04-device-aliases.csv`。
- **输出产物**：`<project>/99-output-p2p/<stem>-cvt.xlsx` 及同目录 CVT provenance JSON 与未知型号诊断记录。

## 6. 安全边界、幂等性与排障要点

- **安全边界**：
  - 全程纯标准库只读解析源工作簿，绝不执行宏或外部实体，且对超大/畸形压缩包在内存分配前硬阻断；
  - 输入文件在转换前后若发生任何字节变动，血统二次校验立即拒绝落盘。
- **排障要点**：
  - 若报未找到 `CL`/`CS` 有效链路列，请检查 `p2p.xlsx` 对应工作表名是否含 `CL` 或 `CS` 且第 1/2 行表头包含明确的 `Name` 与 `Port`（如 `HCA/port`）标识；
  - 若核线报告出现未映射原始端口号，通常是新机型主机名未命中 `p2p-rules/01-inventory.log` 通配符，补入规则后执行 `python3 -B tools/topology_refresh.py -p <project>` 即可在 2 秒内生效。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../../../../../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
