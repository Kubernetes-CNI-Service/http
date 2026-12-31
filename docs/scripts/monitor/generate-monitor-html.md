# `monitor/generate-monitor-html.py` 脚本架构与功能说明

> 返回索引：[可执行功能脚本说明总索引](../README.md) ｜ [用户部署手册 user-manual.html](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

`monitor/generate-monitor-html.py` 是整个监控与可观测平面的**统一多域数据聚合、无自指纯数据 `MDB1`（`deflate-raw`）二进制分块构建与离线/在线双模 Web 大盘（`/monitor/monitor.html` + `/monitor/data/summary.json`）原子发布引擎（`v3.1.25 R25-12`～`R25-16` / `R25-32` / `R25-33`）**。同时，它与 `monitor/tools/health_classifier.py` 提供的设备及端口判定规则被 [`monitor/issue-tracker/switch-status.py`](issue-tracker/switch-status.md) 同源复用，确保页面展示、XLSX/CSV 导出与工单状态 100% 口径一致。

- **上游触发方**：
  - **[`monitor/collector-cron.py`](collector-cron.md)、`switch-collection-worker.py` & `post-collect.py`**：每轮分频采集（`Device` / `Link` / `Config` / `ufm_slow`）或拓扑核线完成后加 `--no-p2p-convert` 锁外构建变更域并短锁原子发布；
  - **`tools/topology_refresh.py`**：在免 `sudo` 拓扑热刷新末尾重算 `eth_val / ib_val / topology` 域分块并刷新页面，即时呈现最新错线归因、`Loose_Matching_Links` 与机柜坐标；
  - **`DAY0-Prepare/12-ztp-monitor.py`、`DAY0-Prepare/01-a-setup.py` & `DAY0-Prepare/11-load.py`**：ZTP 状态更新或项目切换激活（推进 `activation_epoch` 清空旧分块）时刷新面板；
  - **操作员人工 CLI**：在管理服务器或本地审阅环境直接运行重建 `monitor.html` 与 `monitor/data/*`。
- **下游消费方**：
  - **运维人员浏览器（在线 `/monitor/monitor.html` 与离线 `file:///.../monitor.html`）**：在线模式通过 Apache 精确白名单（`^/monitor/data/(summary\.json|[a-z0-9_]+-[0-9a-f]{16}\.bin)$`）与 Basic 双角色鉴权（`nvis` 读写控制、`admin` 只读查看），首屏直解内嵌 `MDB1` 块零重复请求，后续轻量轮询 `monitor/data/summary.json`（未压缩 `<= 8,192 B`、gzip `<= 2,048 B`）按需增量拉取变化域 `.bin` 零整页刷新；离线下载单文件 `monitor.html`（严格 **`<= 8 MiB`［`8,388,608 B`］**）零网络请求完整浏览全部 9 个 Tab；
  - **[`tools/http-doctor.py`](../tools/http-doctor.md) & [`tools/tar-for-download.py`](../tools/tar-for-download.md)**：只读核验 `monitor/monitor.html` 与 `monitor/data/summary.json` 的 `bundle_generation_id` 及引用 `.bin` 分块完整性配对一致。

四网 Link CSV 支持 `Attention`、`Current Filter`、`Problems` 和 `All`。SPX 和 IB 在温度后增加 PN、FW，基础列分别为 50、42 列，NVLink 保持 29 列。Switch Status 从当前快照导出关注、筛选或全部设备的 XLSX。在线缺测、未适用和失权状态不会回退到旧内嵌快照。首屏和切页共用 8,000 个表格单元格上限。

## 2. 核心职责、运行环境与适用场景

十一页中 `#eth_spx` 和旧 `#spx` 同指 Eth_SPX Link Monitor。计算网使用 `#spx-val` 与 `#spx-link`。两页独立管理排序、展开、筛选和刷新时间。Switch Status 中 BCM 在 TAN 前，Minerva 在 SPX 首组。无 SPX 交换机时仍保留两个页面并显示未配置。

核线先确认报告网络和规划摘要。未确认的计划内连接在 Unconfirmed 展示原始状态和原因，Undefined 只收录计划外的 UP 口。旧报告保留原分类。下载 XLSX 查看原表，或导出当前筛选的 CSV。

- **解决的核心工程问题**：
  1. **无自指纯数据 `MonitorDomainBundle v1` 与 `MDB1` `deflate-raw` 内容寻址（`R25-12`）**：
     - 11 个监控数据域（`switch_status`、`spx`、`spx_val`、`spx_link`、`ibl`、`nvl`、`eth_val`、`ib_val`、`topology`、`ztp`、`bringup`）包内剔除原归档哈希与生成时间戳，仅按纯业务数据 UTF-8 字节计算 `content_sha256` 命名 `monitor/data/<dom>-<sha16>.bin`（封装 16 字节 `MDB1` 头与 CRC32）；同值新轮次采集分块哈希逐字节不变，浏览器 `0` 分块下载仅刷新核验时间；
     - 搭配前端 `VirtualTableController`（全页实时 `<td> <= 8,000`）将 4K 集群 6 万+ 端口单文件离线 `monitor.html` 从 `~144 MB` 压降至 **`<= 8 MiB`（`8,388,608 B`）**。
  2. **四级语义分类、SPX 50 列导出与三网 Link Validation 统一列契约（`R25-32` / `R25-33` / `R25-35`）**：
     - 统一区分 `PROBLEM`、`ATTENTION`、`UNVERIFIED`（如缺测设备导出 `Record_Type="device_unverified"` 绝不混入 `Good`）与 `GOOD`（含 `GOOD_UNUSED_DOWN`）；
     - `SPX Link` 展示与 CSV 导出移除冗余对端两列（增加 PN、FW 后基础业务列为 50 列，保留磁盘原 CSV 字节与全部 QoS/PFC 独有指标）；
     - `Eth/SPX/IB Link Validation` 新报告采用六类顺序（`Matching / Loose_Matching / Miswired / Down / Unconfirmed / Undefined`）与 **15 核心列**（ETH 和 SPX `19` 列 = 15 核心 + 4 扩展，IB `17` 列 = 15 核心 + 2 扩展；`Loose_Matching` 行保留实测占位名不伪造预期名，并支持独立 `Loose Match (N)` 筛选芯片）。
  3. **液冷 NVSW 专项指标、光功率 `Signal`、UFM `Unhealthy Port` 双页联动与 `FB10-N6` 代次守卫**：
     - NVSW 表完整呈现 `ASIC LID`、液冷漏液 `Leaking`、`NMX-C` / `NMX-T` 及只读 `BMC` / `FPGA` / `ERoT` 列，支持 22 列（`分类` + 21 列）Switch Status 全文本 `.xlsx` 导出；
     - `Switch Status` 与 `IB Link` 同源展示 UFM `Unhealthy Port`（区分本机口红标 `N (sw)` 与对端主机 HCA 琥珀标 `N (peer-host)`，不做冗余 `PKey` 列展示），并在检测到历史与问题状态 `generation` 印章失步时显式渲染顶部告警横幅。
- **运行环境**：Ubuntu Native 管理服务器、Ubuntu 24.04 通用 Docker 容器或 macOS/Linux 本地审阅环境。

## 3. 脚本自身架构与核心数据结构

1. **活动身份隔离（`active-identity.json`）与共享根短锁（`.summary-publish.lock`）**：
   - 启动瞬间快照绑定 `bound_identity = (project, scope, activation_epoch)`；全部受验证归档解析（L1/L2 `content_sha256` 血统缓存）、`MDB1` 压缩与 `<script id="bundle-<dom>">` Base64 片段预编码均在**锁外**完成；
   - 进入 `<http_root>/monitor/.summary-publish.lock` 后第一时间重读 `active-identity.json`：若项目已切换或 `02-unsetup.py` 已解绑导致任一分量不匹配，立即丢弃共享层写入（写入 `0` 字节），严防后台旧任务污染新项目页面！
2. **`monitor/data/summary.json` 摘要契约与中断前滚自愈（`.publish-journal.json`）**：
   - `summary.json`（权限 `0644`，原始未压缩 `<= 8,192 B`、Apache gzip `<= 2,048 B`）携带与 `monitor.html` 完全一致的 `bundle_generation_id`、各域 `content_sha256`、`sources_effective`（同时记录最近全成功 `published_seq` 与包含部分成功轮次新告警/缺测的 `effective_observed_seq`）及独立刷新源 `state_inputs`（`ztp` / `bringup` / `topology_plan`）；
   - 锁内先落盘 `.publish-journal.json`（`fsync`），再依次执行单一权威提交点 `os.replace(summary_tmp, summary_path)` 与 `os.replace(html_tmp, html_path)`；若进程在两次替换间崩溃，下一轮同身份获锁发布者自动前滚补齐 `monitor.html`，并仅回收退至 `<= N-2` 代的无引用历史 `.bin`。
3. **模板合成层**：
   - 从 `monitor/templates/{monitor_shell.html,monitor_styles.css,monitor_app.js,topology_viewer.html}` 与 `monitor/tools/{domain_bundle_store.py,health_classifier.py,dot_to_html.py,switch_status_xlsx.py}` 合成完全零外部 CDN 请求的离线/在线同构单文件页面。

## 4. 核心逻辑与端到端执行流程

1. **阶段 1 — 参数解析与活动身份快照**：解析 `--scope all|prod|air`（或 `--prod`/`--air`）与 `--no-p2p-convert`，读取当前活动项目配置与 `active-identity.json` 的 `(project, scope, activation_epoch)`。
2. **阶段 2 — 可选拓扑图更新与 L1/L2 受验证缓存加载**：`--no-p2p-convert` 控制源工作簿到 DOT 的转换。已有 DOT 或绘图模板变化时按需更新交互拓扑 HTML 和 SVG；按受验证归档 `content_sha256` + 别名/主机接口/阈值全血统摘要命中或增量重算各监控域。
3. **阶段 3 — 锁外构建 `MDB1` 纯数据分块与 Base64 片段**：对 11 个域执行规范化序列化、`deflate-raw` 压缩、CRC32/SHA-256 校验与 HTML 内嵌片段预拼装，校验候选 `monitor.html <= 8,388,608 B` 且 `summary.json <= 8,192 B`。
4. **阶段 4 — 持 `.summary-publish.lock` 身份复核、混合域收敛与双文件原子发布**：核对 `active-identity.json` 未变（若并发发布推进了更新依赖序号则锁外重算不倒退 `ui_version/config_warnings`），经 `.publish-journal.json` 原子发布 `monitor/data/<dom>-<sha16>.bin`、`monitor/data/summary.json` 与 `monitor/monitor.html`，安全回收 `<= N-2` 旧分块后释放锁。

## 5. 命令行参数、输入源与输出产物契约

- **命令行参数**：
  - `--scope all|prod|air`（或 `--prod`、`--air`）：控制汇总发布的环境范围（默认 `all`）；
  - `--no-p2p-convert`：跳过源 `p2p.xlsx` 到 DOT 的重转换检查，直接消费现有 `99-output-p2p/` 产物极速渲染（由 `collector-cron.py` 与 `topology_refresh.py` 标准传入）。
- **输入源**：`monitor/{ethernet,spectrumX,infiniband,nvlink}/` 采集归档与状态文件、`monitor/99-output-p2p/`、`monitor/ztp-status/`、`99-output-bringup/device-state.json`、`01-global.yaml`、`02-devices_config.csv`、`04-device-aliases.csv`、`04-host-interfaces.csv`。
- **输出产物**：`<HTTP_ROOT>/monitor/monitor.html`（`<= 8 MiB`）、`<HTTP_ROOT>/monitor/data/summary.json`（`<= 8 KiB`）、`<HTTP_ROOT>/monitor/data/<dom>-<sha16>.bin`、`<project>/99-output-p2p/` 交互拓扑图 HTML 及 `monitor/generate-monitor.log`。

### v3.1.27 Switch Status 控制

常驻表按 **Cronjob / Status / Last-Run** 显示 Device、Link、Backup。Backup 对应 Auto Config。Last-Run 只使用该类别有来源记录的 Auto 实际开始时间，并按页面时区显示。尚未启动及升级前来源不明的时间显示 `—`。手动任务不改 Auto 起点。

| 操作 | 结果 |
| --- | --- |
| Auto 勾选 Device 或 Link，填写周期并 Apply | 该类别进入 Scheduled 或 Running。任一类别已启用或仍有在途轮次，Collect Now 置灰 |
| Auto 勾选 Backup 并 Apply | Backup Config 单次按钮置灰。采集按钮仍按 Device 与 Link 独立判断 |
| 手动任务执行中再 Apply 相应类别 | Auto 显示 Scheduled，等待手动结束后启动首轮。等待时不写入新的 Last-Run |
| 选择类别并 Stop | 取消相应的待启动轮次。若仍有在途任务，结束后解除相应限制，既有冷却时间继续生效 |

等待首次取得调度状态时单次按钮暂时不可用。Auto 设置仍可打开。Scheduled 表示下一次计划已安排，上一次是否成功请在任务进度区查看。具体命令见[采集和备份实时日志](collector-cron.md)。

### v3.1.27 图形与刷新

生成服务器需要 Node.js。Ethernet Diagram 以项目 DOT 与绘图模板生成默认布局和端口标签，按需加载 `99-output-p2p/ethernet-lldpq.html`，同目录保存 `ethernet-lldpq.svg`。有 AIR 图时入口为 `topology-air.html`。原始图名仍显示在页面，带空格的工作簿无需重命名。拓扑和模板未变时复用已有图。浏览器已保存的个人布局优先，重置后可重新使用默认布局。项目目录及原始日志不会通过这些图形入口公开。

页面局部更新只在采用相应数据后更新时间。Generated 为本次页面发布时间，Switch Status 摘要取设备采集时间，每行 Collection 则反映该设备的实际状态。只更新 Link 时设备采集时间可保持不变。ETH 新一轮状态先发布，核线结果在后台完成后再发布。规划不可用时未使用端口标为 `Unused (Unknown)`。

## 6. 安全边界、幂等性与排障要点

- **安全与隔离边界**：
  - 所有文本与 JSON 载荷严格转义防 XSS，绝不将口令哈希、`cre.json` 或私钥读入前端分块；前端遇 `401/403`、登录主体变化或 `activation_epoch` 切换时立即全清内存/DOM/导出缓存；
  - `http-doctor.py` 与 `tar-for-download.py` 全程保持 100% 纯只读校验代次配对，绝不在体检中暗改线上文件。
- **幂等性与排障要点**：
  - 同一组磁盘归档重复执行分块 `content_sha256` 恒等；若出现「历史与问题状态不同步」横幅或中断代次提示，执行一次 `python3 -B tools/topology_refresh.py -p <project>` 或本脚本即可前滚对齐。
- **全仓统一 CLI 与执行追踪黑匣子契约（`D-01` / `D-03`）**：启用 `allow_abbrev=False` 严格参数匹配并显式拒绝已退役 `-v` / `--verbose`（退出码 `2`）；入口内置 [`tools/exec_trace.py`](../tools/exec_trace.md) 可重入执行追踪钩子（默认 `off` 零开销，开启 `HTTP_TRACE`、`.trace-mode` 或 `01-global.yaml` `execution-trace` 后自动采集脱敏耗时、阶段轨迹与异常现场）。
