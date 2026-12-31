# HTTP-ZTP v3.1.28 全景系统架构与端到端数据/控制流规范

> 导航入口：[服务器总览与可视化架构页 (`index.html`)](index.html) · [离线完整版部署与运维手册 (`user-manual.html`)](user-manual.html) · [60 篇可执行功能脚本深度详解总索引 (`docs/scripts/README.md`)](docs/scripts/README.md)

本文档以 **`DAY0-Prepare/11-load.py`（`load` 全链路总控编排与零断流发布中枢）** 为核心坐标，完整刻画仓库内全部 **60 个面向操作员的可执行脚本**、**静态模板与规则底座**、**`DAY0-Prepare/<project>/` 项目输入与共享介质**、**10 类 `99-output-*` 运行产物目录** 以及 **Day-0 / Day-1 / Day-2 全生命周期闭环（含 `v3.1.28` 轨道 A 纯监控 0s 免 `load` 直通与轨道 B `< 2s` 20 位封存换机微发布）** 的数据流与控制流边界。文档中出现的每一个可执行脚本均带有指向 `docs/scripts/` 下 6 章节深度规范文档的超链接，点击即可查阅其内部状态机、锁契约、CLI 参数与排障细节。

---

## 目录

1. [全景核心架构图（Mermaid 流程图 + 分层 ASCII 全景框图）](#overview-diagrams)
2. [上游第 1 层 — 静态模板与规则底座（Templates & Defaults）](#layer-1-templates)
3. [上游第 2 层 — 项目输入文件、共享制品与前置准备工具（Project Inputs & Pre-Load Tools）](#layer-2-project-inputs)
4. [核心中枢层 — `DAY0-Prepare/11-load.py` 六步生成发布流水线与三大 Day-2 增量分支](#core-hub-load)
5. [下游第 1 层 — 自动 ZTP 与 IB / NVLink / UFM 开局升级平面（Provisioning & Bringup）](#downstream-1-provisioning)
6. [下游第 2 层 — 持续采集、核线分析、监控面板与在线工单同步平面（Monitoring & Issue Tracker）](#downstream-2-monitoring)
7. [横切与收尾层 — 运行黑匣子、体检诊断、配置备份与停服卸载（Cross-Cutting & Closure）](#cross-cutting-closure)
8. [`99-output-*` 运行产物目录全景契约表](#runtime-outputs-contract)
9. [全仓 50 个可执行功能脚本流水线归属速查总表](#all-50-scripts-matrix)

---

<a id="overview-diagrams"></a>
## 1. 全景核心架构图（Mermaid 流程图 + 分层 ASCII 全景框图）

监控生成器并行读取四网快照与核线结果，在发布锁外建立十一个数据分块。页面先读内嵌快照，在线轮询摘要，只在当前域需要更新时拉取新分块。加载完成前再次核对会话和序号，避免迟到响应覆盖新数据。虚拟列表只挂载视口附近的行，CSV 与 XLSX 从已安装的数据分块导出。`ufm_slow` 的链路轮次、尝试序号和计数均通过校验后才推进发布序号。

Linux 原生管理机以 root 启用系统 DHCP 时，切换前须确认 `/etc/dhcp/dhcpd.conf` 可读、`dhcpd` 与 `systemctl` 可用且 `isc-dhcp-server` 正在运行。预检或重载失败时保留原 `current`，排除故障后重新执行并核对服务状态。

### 1.1 Mermaid 端到端数据流与控制流全景图

```mermaid
flowchart TB
    %% ==================== 上游第 1 层：静态模板与规则底座 ====================
    subgraph L1["上游第 1 层：静态模板与不可变规则底座 (Templates & Defaults)"]
        direction LR
        TPL_DAY0["DAY0-Prepare/template/<br/>01-global.yaml · 02-devices_config.csv<br/>02-dhcp-subnet_config.csv · README.txt<br/>p2p-rules/{01..03.log, lldpq-template.dot,<br/>cvt-template.xlsx, air-template*.json}"]
        TPL_ZTP["交换机与引导不可变模板<br/>ztp/config/cumulus/default*.yaml + 03-templates-j2/<br/>ztp/config/nvos/{default.yaml, disable-password-hardening.nv}<br/>ztp/templates/{ztp-bootstrap.sh, ztp.json}"]
        TPL_MON_INFRA["监控前端与依赖锁定底座<br/>monitor/templates/{monitor_shell.html, *.css, *.js}<br/>infra/{dependencies.json, infra-neutral.conf}"]
    end

    %% ==================== 上游第 2 层：项目输入与前置准备 ====================
    subgraph L2["上游第 2 层：项目输入文件、共享介质与前置准备工具 (Project Inputs & Pre-Load Tools)"]
        direction TB
        PRE_TOOLS["前置准备与基础设施工具<br/>01-a-setup.py (--validate / activate-project / project-files)<br/>password-update.py · bcm-device-sync.py · helper-host-info-collect.py<br/>os-image-download.py · infra-setup.py · deps.py · deploy_infra.py · check_infra.py"]
        PROJ_IN["DAY0-Prepare/&lt;project&gt;/ 核心输入<br/>01-global.yaml · 02-devices_config.csv (支持第2列或任意列 sn)<br/>02-dhcp-subnet_config.csv · p2p.xlsx (或 p2p/*.xlsx)<br/>04-device-aliases.csv (含第3列 Generator Name) · 04-host-interfaces.csv<br/>laptop.pub / mgmt-server.pub · import-configs/{eth,spx,ib,nvl}/<br/>fabricstudio/* · cre.json · bcm-admin.{pem,key}"]
        SHARED_MEDIA["共享镜像 / 固件 / 离线源 (:ro 保护)<br/>image/*.bin · firmware/*.cab/*.vme · apps/ubuntu-24.04/"]
        PRE_TOOLS --> PROJ_IN
        PRE_TOOLS --> SHARED_MEDIA
    end

    %% ==================== 核心中枢层：11-load.py ====================
    subgraph HUB["核心中枢层：DAY0-Prepare/11-load.py（全链路总控编排与零断流发布中枢）+ 容器宿主壳 host-tools/deploy.sh"]
        direction TB
        DEPLOY_SH["Ubuntu 24.04 通用 Docker 宿主入口<br/>host-tools/deploy.sh (up | load | status | health | restart | archive | unload | down)"]
        LOAD_ENTRY[["DAY0-Prepare/11-load.py<br/>持独占部署锁 .deployment.lock / /run/http-ztp/deployment.lock<br/>冻结上一代 Release A (.restore-pending)"]]

        subgraph LOAD_PIPE["完整发布六步主干流水线 (Atomic Generation & Zero-Interruption Release)"]
            direction LR
            S1["Step 1: 输入门禁与摘要核验<br/>--expected-input-digest 双重校验<br/>管理公钥校验与注入"]
            S2["Step 2: P2P 拓扑与验证基准转换<br/>b-xlsx_to_dot.py + p2p-to-validation.py<br/>──▶ 99-output-p2p/"]
            S3["Step 3: 四网设备 YAML 渲染合成<br/>cumulus &amp; nvos 90-c2-generate_configs.py<br/>──▶ 99-output-eth/ &amp; 99-output-ib_nvl/"]
            S4["Step 4: 身份映射与防篡改侧车切换<br/>cumulus &amp; nvos d-hostname2mac.py<br/>&lt;mac&gt;.yaml / sn-&lt;SN&gt;.yaml + .id/.mode/.spx<br/>原子切换 latest_yaml"]
            S5["Step 5: DHCP 生成与单 IP 租约门禁<br/>c1-generate_dhcp.py (6-Option 指纹)<br/>+ dhcp_lease_audit.py ──▶ 99-output-dhcp/"]
            S6["Step 6: 原子提交与零断流保活发布<br/>提交 99-output-ztp/current-release.json<br/>Apache 动态白名单保活 + DHCP 重载<br/>拉起采集 Worker / 12-ztp-monitor.py + /etc/hosts"]
            S1 --> S2 --> S3 --> S4 --> S5 --> S6
        end

        subgraph LOAD_BRANCH["三大高频 Day-2 增量转发分支"]
            direction LR
            B_DIFF["11-load.py --diff<br/>免 sudo 内存沙盒六类变更预览<br/>输出 input_digest_sha256 + next_apply_command"]
            B_TOPO["11-load.py --refresh-topology<br/>──▶ tools/topology_refresh.py<br/>2s 免 sudo 热刷新 99-output-p2p/、核线报告与 monitor.html"]
            B_RMA["11-load.py --replace-device<br/>──▶ tools/device_lifecycle.py<br/>五步幂等 RMA 换机清障 + replace-journal.json 冻结"]
        end

        DEPLOY_SH ==> LOAD_ENTRY
        LOAD_ENTRY ==> S1
        LOAD_ENTRY -.-> B_DIFF
        LOAD_ENTRY -.-> B_TOPO
        LOAD_ENTRY -.-> B_RMA
        B_DIFF -. "摘要绑定 --expected-input-digest" .-> S1
    end

    %% ==================== 下游第 1 层：自动 ZTP 与开局升级 ====================
    subgraph D1["下游第 1 层：自动 ZTP 与 IB / NVLink / UFM 开局升级平面 (Provisioning & Bringup)"]
        direction LR
        ZTP_PLANE["自动/受控 ZTP 闭环<br/>12-ztp-monitor.py (ztp_event_timeline.py 六阶段时间线)<br/>ztp/manual-ztp.py · ztp/manual-reset.py"]
        IB_PLANE["IB 交换机与 UFM HA 编排<br/>infiniband/bringup/bringup.py (device-state.json v2)<br/>──▶ xdr-initial-setup/initial-setup.py (辅: helper-prepare-eth-jump.sh)<br/>──▶ xdr-upgrade/upgrade.py · ufm-setup-upgrade.py"]
        NVL_PLANE["GB200 NVLink 开局与机柜接力<br/>nvlink/bringup/initial-setup/initial-setup.py<br/>nvlink/bringup/upgrade/upgrade.py (同机柜 1 拖 8 接力)<br/>nvlink/bringup/nmx-setup/nmx-setup.py"]
    end

    %% ==================== 下游第 2 层：持续采集、核线分析与监控工单 ====================
    subgraph D2["下游第 2 层：四网与 UFM、BCM、Minerva 持续采集、核线分析、监控大盘与在线工单同步 (Monitoring & Issue Tracker)"]
        direction LR
        COL["monitor/collector-cron.py (+ ethernet/monitor/cron.sh 与 spectrumX/monitor/cron.sh)<br/>COL-ID-GUARD 三级身份守卫<br/>+ ufm_rest_snapshot.py (6-REST / Telemetry / 日志)<br/>──▶ 99-output-monitor/"]
        ANA["{ethernet,spectrumX,infiniband,nvlink}/monitor/post-collect.py<br/>──▶ lldp-analyze-tool &amp; ibdiagnet-analyze-tool<br/>──▶ switch-status.py (三口径 Unhealthy Port + 换机截止线)"]
        RENDER_SYNC["monitor/generate-monitor-html.py ──▶ monitor/monitor.html<br/>monitor/issue-tracker/issue-tracker-sync.py ──▶ Google Sheets"]
        COL --> ANA --> RENDER_SYNC
    end

    %% ==================== 横切与收尾层 ====================
    subgraph XC["横切治理、诊断采证、实机备份对比与停服封存收尾层 (Cross-Cutting & Closure)"]
        direction LR
        TRACE_DOC["运行黑匣子与全局体检诊断<br/>tools/exec_trace.py (覆盖全部非 helper- Python 脚本 ──▶ 99-output-trace/)<br/>http-doctor.py (storage_budget.py) · load-record.py<br/>generation_report.py · collect-ztp-diagnostics.py · helper-info-collect.py"]
        BAK_ARCHIVE["实机备份对比与全景归档回传<br/>ztp/backup/yaml-collect.py ──▶ 99-output-backup/ · ztp/optimize/feedback.py<br/>tools/tar-for-download.py [--stop-services] ◄──► tools/import-from-download.py"]
        HOTFIX_TEAR["轻量热修与生命周期卸除<br/>tools/hotfix.py · DAY0-Prepare/13-unload.py<br/>DAY0-Prepare/02-unsetup.py · infra/infra-teardown.sh"]
    end

    %% 跨层主干连线
    L1 --> PRE_TOOLS
    L1 --> LOAD_ENTRY
    L2 ==> LOAD_ENTRY
    S6 ==> ZTP_PLANE
    S6 ==> IB_PLANE
    S6 ==> NVL_PLANE
    S6 ==> COL
    B_TOPO -. "2s 原地刷新核线报告与大盘" .-> RENDER_SYNC
    B_RMA -. "重置缓存 + 写入换机截止线与状态回退" .-> ANA
    B_RMA -. "单机状态重入" .-> IB_PLANE
    D1 --> COL
    S6 -. "发布态审计 / 备份 / 封存 / 卸载" .-> XC
    D2 -. "采集与健康产物纳入体检及全景归档" .-> XC
```

---

### 1.2 高可读性分层 ASCII 全景框图

```text
========================================================================================================================
                        HTTP-ZTP v3.1.28 全景系统架构与数据/控制流图（以 DAY0-Prepare/11-load.py 为中枢）
========================================================================================================================

  ┌──────────────────────────────────────────────────────┐   ┌──────────────────────────────────────────────────────┐
  │ [上游第 1 层] 静态模板与不可变规则底座               │   │ [上游第 2 层] 项目输入、共享介质与前置准备工具       │
  │                                                      │   │                                                      │
  │ • DAY0-Prepare/template/                             │──▶│ • DAY0-Prepare/<project>/                            │
  │   ├─ 01-global.yaml / 02-devices_config.csv          │   │   ├─ 01-global.yaml ◄── tools/password-update.py     │
  │   ├─ 02-dhcp-subnet_config.csv / README.txt          │   │   ├─ 02-devices_config.csv (第2列或任意列 sn)        │
  │   └─ p2p-rules/{01-inventory.log,02-port-mapping.log,│   │   ├─ 02-dhcp-subnet_config.csv / p2p.xlsx            │
  │      03-splitter.log,lldpq-template.dot,             │   │   ├─ 04-device-aliases.csv (含第3列 Generator Name)  │
  │      cvt-template.xlsx,air-template*.json}           │   │   ├─ 04-host-interfaces.csv ◄── bcm-device-sync.py   │
  │ • 交换机与引导不可变模板                             │   │   │     & ethernet/monitor/helper-host-info-collect  │
  │   ├─ ztp/config/cumulus/default*.yaml + j2 模板      │   │   └─ *.pub / import-configs/* / fabricstudio/* /     │
  │   ├─ ztp/config/nvos/{default.yaml,                  │   │      cre.json / bcm-admin.{pem,key}                  │
  │   │                   disable-password-hardening.nv} │   │ • 共享介质: image/*.bin (os-image-download.py)       │
  │   └─ ztp/templates/{ztp-bootstrap.sh,ztp.json}       │   │   firmware/*.cab/*.vme · apps/ubuntu-24.04/          │
  │ • 监控与依赖模板: monitor/templates/*                │   │ • 前置与基础设施: 01-a-setup.py (--validate)         │
  │   infra/{dependencies.json,infra-neutral.conf}       │   │   infra-setup.py / deps.py / deploy_infra / check    │
  └──────────────────────────┬───────────────────────────┘   └──────────────────────────┬───────────────────────────┘
                             │                                                          │
                             └────────────────────────────┬─────────────────────────────┘
                                                          ▼
  ╔════════════════════════════════════════════════════════════════════════════════════════════════════════════════╗
  ║ [核心中枢层] DAY0-Prepare/11-load.py  ◄══ (Ubuntu 24.04 容器宿主唯一生命周期壳: host-tools/deploy.sh)          ║
  ║              全局独占锁: /run/http-ztp/deployment.lock (工作站: .deployment.lock) + Schema 4 A-回执自愈        ║
  ╠════════════════════════════════════════════════════════════════════════════════════════════════════════════════╣
  ║  【完整发布六步原子流水线】                                                                                    ║
  ║   [Step 1] 输入门禁 + --expected-input-digest 锁内双重核验 + 管理公钥注入 + 冻结旧代次 A (.restore-pending)    ║
  ║      │                                                                                                         ║
  ║      ▼                                                                                                         ║
  ║   [Step 2] P2P 拓扑转换: b-xlsx_to_dot.py + p2p-to-validation.py                                               ║
  ║            ──▶ 99-output-p2p/ (LLDPQ/AIR DOT · 拆分描述 sidecar · p2p-air.json · IB/NVL *-cvt.xlsx)            ║
  ║      │                                                                                                         ║
  ║      ▼                                                                                                         ║
  ║   [Step 3] 设备配置渲染: ztp/config/{cumulus,nvos}/template/90-c2-generate_configs.py                          ║
  ║            ──▶ 99-output-eth/ (ETH/SPX/AIR NVUE YAML) & 99-output-ib_nvl/ (IB/NVLink NVOS YAML)                ║
  ║      │                                                                                                         ║
  ║      ▼                                                                                                         ║
  ║   [Step 4] 身份绑定发布: ztp/config/{cumulus,nvos}/d-hostname2mac.py                                           ║
  ║            ──▶ 建立 <mac>.yaml / sn-<SN>.yaml + .id(yaml_sha256)/.mode/.spx 侧车，原子切换 latest_yaml         ║
  ║      │                                                                                                         ║
  ║      ▼                                                                                                         ║
  ║   [Step 5] DHCP 渲染与租约门禁: c1-generate_dhcp.py (6-Option 指纹) + dhcp_lease_audit.py 单 IP 活跃租约门禁   ║
  ║            ──▶ 99-output-dhcp/ & 原子安装 /etc/dhcp/{dhcpd.conf,dhcpd_*.hosts}                                 ║
  ║      │                                                                                                         ║
  ║      ▼                                                                                                         ║
  ║   [Step 6] 父清单提交与服务保活: 原子提交 99-output-ztp/current-release.json + generation-report.json          ║
  ║            ──▶ Apache 动态白名单零断流保活 + DHCP 重载 + 拉起采集/ZTP Worker & 12-ztp-monitor.py + /etc/hosts  ║
  ╟────────────────────────────────────────────────────────────────────────────────────────────────────────────────╢
  ║  【三大 Day-2 增量转发分支】                                                                                   ║
  ║   • 11-load.py --diff             ──▶ 免 sudo 沙盒六类变更桶预览 + input_digest_sha256 + next_apply_command    ║
  ║   • 11-load.py --refresh-topology ──▶ tools/topology_refresh.py (2s 免 sudo 刷新 99-output-p2p/ 与 monitor.html)║
  ║   • 11-load.py --replace-device   ──▶ tools/device_lifecycle.py (五步幂等 RMA 换机清障 + replace-journal.json) ║
  ╚══════════════════════════╦══════════════════════════════════════════════════════════╦══════════════════════════╝
                             │                                                          │
                             ▼                                                          ▼
  ┌──────────────────────────────────────────────────────┐   ┌──────────────────────────────────────────────────────┐
  │ [下游第 1 层] 自动 ZTP 与 IB/NVLink/UFM 开局升级平面 │   │ [下游第 2 层] 持续采集、核线分析、监控大盘与工单同步 │
  │                                                      │   │                                                      │
  │ • 自动/受控 ZTP 闭环:                                │   │ • 统一采集编排: monitor/collector-cron.py            │
  │   ├─ DAY0-Prepare/12-ztp-monitor.py (六阶段时间线)   │──▶│   (+ 兼容转发壳 ethernet/monitor/cron.sh)            │
  │   └─ ztp/manual-ztp.py · ztp/manual-reset.py         │   │   COL-ID-GUARD 三级身份核验 + ufm_rest_snapshot.py   │
  │ • IB 交换机与 UFM HA 一站式编排:                     │   │   ──▶ 99-output-monitor/                             │
  │   ├─ infiniband/bringup/bringup.py                   │   │ • 后处理与核线状态汇总:                              │
  │   │   (99-output-bringup/device-state.json v2)       │   │   ├─ {ethernet,spectrumX,infiniband,nvlink}/monitor/           │
  │   ├─ xdr-initial-setup/initial-setup.py              │   │   │   post-collect.py ──▶ lldp / ibdiagnet 分析器    │
  │   │   (辅助: helper-prepare-eth-jump.sh)             │   │   └─ monitor/issue-tracker/switch-status.py          │
  │   ├─ xdr-upgrade/upgrade.py (BIOS_AUTO 四字段复读)   │   │      (三口径 Unhealthy Port + 换机 effective_at 截止)│
  │   └─ ufm-setup-upgrade/ufm-setup-upgrade.py          │   │ • 离线大盘与在线工单双出口:                          │
  │ • GB200 NVLink 开局升级与 NMX 控制面:                │   │   ├─ monitor/generate-monitor-html.py                │
  │   ├─ nvlink/bringup/initial-setup/initial-setup.py   │   │   │   ──▶ monitor/monitor.html                       │
  │   ├─ nvlink/bringup/upgrade/upgrade.py (1拖8接力)    │   │   └─ monitor/issue-tracker/issue-tracker-sync.py     │
  │   └─ nvlink/bringup/nmx-setup/nmx-setup.py           │   │       ──▶ 在线 Google Sheets (cabletracker-v3.0)     │
  └──────────────────────────┬───────────────────────────┘   └──────────────────────────┬───────────────────────────┘
                             │                                                          │
                             └────────────────────────────┬─────────────────────────────┘
                                                          ▼
  ┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
  │ [横切与收尾层] 运行自证黑匣子、全局体检诊断、实机配置备份对比、全景归档回传与停服卸载                          │
  │                                                                                                                │
  │ • 横切执行黑匣子: tools/exec_trace.py (全量挂载于 44 个非 helper- Python 生产入口 ──▶ 99-output-trace/)        │
  │ • 只读体检与采证: tools/http-doctor.py (storage_budget.py) · tools/load-record.py · tools/generation_report.py │
  │                   tools/collect-ztp-diagnostics.py · tools/helper-info-collect.py                              │
  │ • 备份比对与归档: ztp/backup/yaml-collect.py (──▶ 99-output-backup/) · ztp/optimize/feedback.py                │
  │                   tools/tar-for-download.py [--stop-services] ◄──► tools/import-from-download.py               │
  │ • 热修与安全卸除: tools/hotfix.py · DAY0-Prepare/13-unload.py · DAY0-Prepare/02-unsetup.py · infra-teardown.sh │
  └────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

<a id="layer-1-templates"></a>
## 2. 上游第 1 层 — 静态模板与规则底座（Templates & Defaults）

静态模板与规则底座随代码库版本化受控维护，不携带任何现场私有凭据或客户拓扑地址，为新项目骨架创建、拓扑规则映射、交换机基础配置合成、前端离线渲染及虚拟环境哈希锁定提供唯一权威模板源。

| 分类 | 静态模板 / 规则路径 | 核心作用与下游消费方 |
|---|---|---|
| **项目骨架模板** | `DAY0-Prepare/template/01-global.yaml`<br/>`DAY0-Prepare/template/02-devices_config.csv`<br/>`DAY0-Prepare/template/02-dhcp-subnet_config.csv`<br/>`DAY0-Prepare/template/README.txt`<br/>`DAY0-Prepare/template/.management-pubkeys`<br/>`DAY0-Prepare/template/{laptop.pub,mgmt-server.pub}` | 由 [`DAY0-Prepare/01-a-setup.py`](docs/scripts/DAY0-Prepare/01-a-setup.md) 与首次运行 [`DAY0-Prepare/11-load.py`](docs/scripts/DAY0-Prepare/11-load.md) 初始化新项目骨架与 `99-output-*` 空目录结构；`setup` 绝不从模板复制空白 `.pub` 占位文件覆盖操作员公钥。 |
| **P2P 拓扑转换规则种子** | `DAY0-Prepare/template/p2p-rules/01-inventory.log`<br/>`DAY0-Prepare/template/p2p-rules/02-port-mapping.log`<br/>`DAY0-Prepare/template/p2p-rules/03-splitter.log`<br/>`DAY0-Prepare/template/p2p-rules/lldpq-template.dot`<br/>`DAY0-Prepare/template/p2p-rules/cvt-template.xlsx`<br/>`DAY0-Prepare/template/p2p-rules/{air-template.json,air-template-no-oob.json}` | 拷贝至 `<project>/p2p-rules/` 后，供 [`ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py`](docs/scripts/ztp/config/cumulus/template/P2P/b-xlsx_to_dot.md) 与 [`ztp/config/nvos/template/P2P/p2p-to-validation.py`](docs/scripts/ztp/config/nvos/template/P2P/p2p-to-validation.md) 解析机型端口映射、一分二/一分四拆分规则、AIR 仿真仿真拓扑及 CVT 工作簿表头。 |
| **Cumulus 不可变底座与 J2 模板** | `ztp/config/cumulus/default.yaml`<br/>`ztp/config/cumulus/default_5.16.5.yaml`<br/>`ztp/config/cumulus/ar_profile_custom.conf`<br/>`ztp/config/cumulus/template/03-templates-j2/*.yaml.j2` | 供 [`ztp/config/cumulus/template/90-c2-generate_configs.py`](docs/scripts/ztp/config/cumulus/template/90-c2-generate_configs.md) 渲染 ETH / SPX / AIR 交换机 NVUE 配置，并在 `source: fabricstudio` 模式下合并受管底座参数。 |
| **NVOS 不可变底座与密码策略** | `ztp/config/nvos/default.yaml`<br/>`ztp/config/nvos/disable-password-hardening.nv` | 供 [`ztp/config/nvos/template/90-c2-generate_configs.py`](docs/scripts/ztp/config/nvos/template/90-c2-generate_configs.md) 合成 IB / NVLink 结构化 YAML，以及在 ZTP 阶段通过 Apache 白名单向 NVOS 设备下发口令策略配置片段。 |
| **ZTP 引导脚本与描述符模板** | `ztp/templates/ztp-bootstrap.sh`<br/>`ztp/templates/ztp.json` | 供 [`DAY0-Prepare/11-load.py`](docs/scripts/DAY0-Prepare/11-load.md) 按 `01-global.yaml` 渲染 `ztp/ztp-bootstrap_{oob,oobofoob}.sh`、独立 SPX `ztp-bootstrap_spx_{oob,oobofoob}.sh` 及 NVOS `ztp/ztp.json`。 |
| **监控大盘离线前端模板** | `monitor/templates/monitor_shell.html`<br/>`monitor/templates/monitor_styles.css`<br/>`monitor/templates/monitor_app.js`<br/>`monitor/templates/topology_viewer.html` | 供 [`monitor/generate-monitor-html.py`](docs/scripts/monitor/generate-monitor-html.md) 与 [`tools/topology_refresh.py`](docs/scripts/tools/topology_refresh.md) 内联组装零外部 CDN 依赖的单文件 `monitor/monitor.html` 及拓扑可视化视图。 |
| **基础设施与依赖锁定清单** | `infra/dependencies.json`<br/>`infra/infra-neutral.conf` | 供 [`infra/infra-setup.py`](docs/scripts/infra/infra-setup.md) 与 [`infra/deps.py`](docs/scripts/infra/deps.md) 执行 APT 包集合校验及 `cabletracker` / `ibsw-upgrade` 双 Python 虚拟环境的 SHA-256 锁定安装。 |

---

<a id="layer-2-project-inputs"></a>
## 3. 上游第 2 层 — 项目输入文件、共享制品与前置准备工具（Project Inputs & Pre-Load Tools）

每个工程现场的数据严格隔离在 `DAY0-Prepare/<project>/`（受 `.gitignore` 与 `audit_public_tree.py` 双重私有边界保护）。在进入 `11-load.py` 之前，前置准备脚本负责完成项目骨架初始化、1 秒静态体检、口令轮换、主机网卡资产同步、OS 镜像核查与服务器基础设施就绪。

### 3.1 项目核心输入文件与共享介质契约

| 输入路径 | 维护/生成方式 | 核心数据结构与消费链路 |
|---|---|---|
| `<project>/01-global.yaml` | 人工编辑（全段 16 区块内置 `[LOAD 规则：...]` 前置注释）；设备口令哈希由 [`tools/password-update.py`](docs/scripts/tools/password-update.md) 交互轮换 | `schema_version: 2` 全局权威配置。拆分为 `ztp_delivery_sha256`（HTTP/DHCP/ZTP/AAA/`yaml-file` 及开局态 `version`，变更须重跑 `11-load.py`）与 `independent_ops_sha256`（`issue-tracker`、`bcm`、`execution-trace`、`ber-threshold`、`switches[].{ib,nvl}.upgrade` 及 `servers[].ufm` 整块配置，热生效免重跑 `load`）。 |
| `<project>/02-devices_config.csv` | 人工维护或由 [`tools/helper-extract-snmac.py`](docs/scripts/tools/helper-extract-snmac.md) 批量回填 | 全网设备主清单（ETH / SPX / AIR / IB / NVLink / UFM / Server）。表头感知解析，支持第 2 列或任意列 `sn`；轨道 A（`ztp` 与 `dhcp-server` 均 `disabled`）下仅改 `(sn, eth0_mac, eth1_mac)` 经 `devices_core_sha256` 双域哈希核验 **0 秒免 `load` 直通**，轨道 B 下经 [`tools/device_lifecycle.py`](docs/scripts/tools/device_lifecycle.md) `< 2s` 发布 20 位封存代次。 |
| `<project>/02-dhcp-subnet_config.csv` | 人工维护 | 管理网 shared-network、子网掩码、动态池起止、网关、`ztp_service_ip`、`cumulus_profile` 与 `nvos_ztp` 策略，供 [`c1-generate_dhcp.py`](docs/scripts/ztp/config/isc-dhcp-server/c1-generate_dhcp.md) 规划子网与静态保留。 |
| `<project>/p2p.xlsx`（或 `p2p/*.xlsx`） | 人工维护点对点布线表 | 物理连线唯一真相源。在 `11-load.py` 与 [`tools/topology_refresh.py`](docs/scripts/tools/topology_refresh.md) 中驱动以太网 DOT/拆分配置与 IB/NVLink CVT 标准验证工作簿生成。 |
| `<project>/04-device-aliases.csv` | 人工维护（可选） | 前 2 列定义监控核线拓扑设备别名映射，第 3 列 `Generator Name` 为 Fabric Studio 配置生成提供精确主机名对齐映射。 |
| `<project>/04-host-interfaces.csv` | 由 [`tools/bcm-device-sync.py`](docs/scripts/tools/bcm-device-sync.md) 与 [`ethernet/monitor/helper-host-info-collect.py`](docs/scripts/ethernet/monitor/helper-host-info-collect.md) 生成/增量合并 | 8 列标准主机网卡与序列号台账（自动幂等同步 `source=bcm` 行并无损保留非 BCM 主机的 `source=manual` 行），供以太网服务器侧错连核线分析消费。 |
| `<project>/{laptop.pub,mgmt-server.pub}` | 本机 `~/.ssh` 或管理机准备并校验 | 经 [`DAY0-Prepare/11-load.py`](docs/scripts/DAY0-Prepare/11-load.md) 强校验后注入生成 YAML 与 `ztp/config/publickey/`，并写入 `generation-report.json` 供 [`tools/generation_report.py`](docs/scripts/tools/generation_report.md) 审计。 |
| `<project>/import-configs/{eth,spx,ib,nvl}/`<br/>`<project>/fabricstudio/*` | 外部预生成配置或 Fabric Studio 输入表 | 当 `01-global.yaml` `yaml-file.source` 设为 `external` 或 `fabricstudio`（或 `11-load.py --import-configs` 单次覆盖）时，进入受管凭证核验与底座合并流水线。 |
| `<project>/cre.json`<br/>`<project>/bcm-admin.{pem,key}` | 现场放置 `0600` 单链接凭据文件 | `cre.json` 供 [`monitor/issue-tracker/issue-tracker-sync.py`](docs/scripts/monitor/issue-tracker/issue-tracker-sync.md) 访问在线 Google Sheets；`bcm-admin.{pem,key}` 供 [`tools/bcm-device-sync.py`](docs/scripts/tools/bcm-device-sync.md) 对接 BCM REST v2（例如 `https://198.51.100.10:8081`）。 |
| `image/*.bin` · `firmware/*.cab/*.vme` · `apps/ubuntu-24.04/` | `image/` 由 [`tools/os-image-download.py`](docs/scripts/tools/os-image-download.md) 核查/导入 | 交换机 OS 镜像、BIOS/CPLD 固件包与离线 APT 仓库；在通用 Docker 模式由 [`host-tools/deploy.sh`](docs/scripts/host-tools/deploy.md) 执行双路径内核级 `:ro` 只读挂载保护。 |

### 3.2 前置准备与基础设施可执行脚本（9 个）

- **项目创建、激活与 1 秒静态体检**：
  - [`DAY0-Prepare/01-a-setup.py`](docs/scripts/DAY0-Prepare/01-a-setup.md)：创建项目目录、执行 `--validate` 1 秒静态输入体检（含拦截 Excel 数值格式吞噬 `SN` 前导零、重复 IP/MAC/SN、子网越界等），并原子建立 `DAY0-Prepare/activate-project` 与各模块目录下的 `project-files` 便捷软链。
- **凭据、主机资产与镜像准备**：
  - [`tools/password-update.py`](docs/scripts/tools/password-update.md)：交互式生成符合平台规则的密码哈希并原子轮换 `01-global.yaml` 中的 Cumulus / NVOS 账户口令。
  - [`tools/bcm-device-sync.py`](docs/scripts/tools/bcm-device-sync.md)：对接 BCM REST v2 或离线快照，幂等增量更新 `04-host-interfaces.csv`（保留 `source=manual` 记录）。
  - [`ethernet/monitor/helper-host-info-collect.py`](docs/scripts/ethernet/monitor/helper-host-info-collect.md)：`helper-*` 辅助脚本，对非 BCM 纳管的 CPU/管理主机执行只读网卡、Bond 与序列号采集，输出可直接合入 `04-host-interfaces.csv` 的 `source=manual` 行。
  - [`tools/os-image-download.py`](docs/scripts/tools/os-image-download.md)：按获准清单只读核查（`--check`）、本地导入（`--import`）或受控下载缺失的交换机 OS `.bin` 镜像。
- **管理机与受管服务器基础设施初始化**：
  - [`infra/infra-setup.py`](docs/scripts/infra/infra-setup.md)：Ubuntu Native 管理机（`--mgmt --apply`）与受管客户端节点软件包安装、Apache 动态 `Alias` 公开白名单（`# HTTP-ZTP-PUBLIC-BOUNDARY-V2`）及 HTTP Basic 双角色鉴权（`nvis` 读写 / `admin` 只读）配置入口。
  - [`infra/deps.py`](docs/scripts/infra/deps.md)：按 `infra/dependencies.json` 锁定哈希校验并离线/在线安装 `~/.venvs/http/{cabletracker,ibsw-upgrade}`。
  - [`infra/deploy_infra.py`](docs/scripts/infra/deploy_infra.md)：根据 `01-global.yaml` 渲染 `infra-runtime.conf` 并批量向 CSV 中 `type=server` 节点推送执行基础设施初始化（输出至 `99-output-infra/`）。
  - [`infra/check_infra.py`](docs/scripts/infra/check_infra.md)：只读巡检管理机与 CSV `type=server` 客户端的软件、服务与基础设施日志健康度。

---

<a id="core-hub-load"></a>
## 4. 核心中枢层 — `DAY0-Prepare/11-load.py` 六步生成发布流水线与三大 Day-2 增量分支

[`DAY0-Prepare/11-load.py`](docs/scripts/DAY0-Prepare/11-load.md) 是衔接上游静态/项目输入与下游所有开局、监控、运维平面的**唯一配置生成与受控发布事务总中枢**。在 Ubuntu 24.04 通用 Docker 部署模式下，宿主侧唯一生命周期入口 [`host-tools/deploy.sh`](docs/scripts/host-tools/deploy.md)（支持 `up | load | status | health | restart | archive | unload | down | logs`）在完成 `SHA256SUMS` 镜像 ID 钉死核验与双路径 `:ro` 挂载后，同样在容器内受控调起 `DAY0-Prepare/11-load.py` 执行完全一致的发布状态机，并将运行参数持久化至 `/var/lib/http-ztp/runtime-env.json` 与宿主 `0600` `docker-load-receipt.json`。

### 4.1 持锁完整发布主干（6 步原子流水线）

正式发布全程持有独占部署锁（Native 管理服务器为 `/run/http-ztp/deployment.lock`，工作站为仓库根 `.deployment.lock`，并通过打开的文件描述符与 `/proc/self/fdinfo` 守卫贯穿全部子进程）：

1. **Step 1 — 输入门禁、`--expected-input-digest` 锁内双重校验与管理公钥注入**
   - 核验 `--host-role`（`workstation` / `management-server`）；macOS 正式运行自动执行全量测试证明只读核验；
   - 在锁内首次核对 `--expected-input-digest`（防止 `--diff` 预览后输入被并发修改），冻结上一代已提交 Release `A` 并写入 Schema 4 回滚回执与 `.restore-pending` 自愈标记；
   - 校验 CSV / YAML / XLSX / 镜像固件完整性，委派 [`DAY0-Prepare/01-a-setup.py`](docs/scripts/DAY0-Prepare/01-a-setup.md) 切换 `activate-project`，校验并注入管理公钥，渲染 `ztp/ztp.json` 与 `ztp/ztp-bootstrap_*.sh`。
2. **Step 2 — P2P 拓扑与标准验证工作簿转换（产出 `99-output-p2p/`）**
   - 调起 [`ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py`](docs/scripts/ztp/config/cumulus/template/P2P/b-xlsx_to_dot.md)：将 `p2p.xlsx` 转换为以太网 LLDPQ `.dot`、端口一分二/一分四拆分描述 sidecar、AIR `.dot` 与 `p2p-air.json`；
   - 调起 [`ztp/config/nvos/template/P2P/p2p-to-validation.py`](docs/scripts/ztp/config/nvos/template/P2P/p2p-to-validation.md)：纯标准库解析 `p2p.xlsx` 中的 CL/CS 工作表，生成带输入血统摘要的 InfiniBand / NVLink `*-cvt.xlsx` 标准验证工作簿。
3. **Step 3 — 四网交换机配置渲染与合成（产出 `99-output-eth/` 与 `99-output-ib_nvl/`）**
   - 显式 `template=mini` 时按网络和版本生成本机管理配置。内置来源可直接使用，第三方来源先合并到副本并通过校验再发布。失败时保留 `99-output-ztp/mini/` 中的最小配置及上次有效发布。SPX 来源省略时独立采用 built-in。单次外部导入默认 ETH，SPX 需显式选择 `--import-network spx`。
   - 调起 [`ztp/config/cumulus/template/90-c2-generate_configs.py`](docs/scripts/ztp/config/cumulus/template/90-c2-generate_configs.md)：按 `built-in`（Jinja2 + P2P 端口描述）、`fabricstudio`（零修改 Fabric Studio 引擎 + 受管底座合并）或 `external`（`import-configs/` 双盐验密保真导入）生成 ETH / SPX / AIR NVUE YAML 至 `99-output-eth/`；
   - 调起软链入口 [`ztp/config/nvos/template/90-c2-generate_configs.py`](docs/scripts/ztp/config/nvos/template/90-c2-generate_configs.md)：自动路由至 `--branch ib`，生成 IB / NVLink 结构化配置至 `99-output-ib_nvl/`。
4. **Step 4 — 设备身份映射、防篡改侧车签发与 `latest_yaml` 原子切换**
   - 调起 [`ztp/config/cumulus/d-hostname2mac.py`](docs/scripts/ztp/config/cumulus/d-hostname2mac.md) 与软链入口 [`ztp/config/nvos/d-hostname2mac.py`](docs/scripts/ztp/config/nvos/d-hostname2mac.md)；
   - 为每台目标设备建立 `<mac>.yaml` 与 `sn-<SN>.yaml` 发布链接，写入绑定精确 `yaml_sha256` 的 `.id`、`.mode`、`.spx` 防篡改侧车（及可选 `fabricstudio_web.id`），并原子切换 `ztp/config/{cumulus,nvos}/latest_yaml`。
5. **Step 5 — DHCP 配置生成与单 IP 活跃租约冲突门禁（产出 `99-output-dhcp/`）**
   - 调起 [`ztp/config/isc-dhcp-server/c1-generate_dhcp.py`](docs/scripts/ztp/config/isc-dhcp-server/c1-generate_dhcp.md)：生成 `dhcpd.conf`、分网络 `dhcpd_{eth,ib,nvl}.hosts`（混合版本未知 MAC 仅分配租约不下发默认 bootstrap URL）及六项 DHCP Option（`12/43/60/61/77/93`）安全指纹日志模板；
   - 在锁内二次复核 `--expected-input-digest`，并调用 `ztp/tools/dhcp_lease_audit.py` 执行**单 IP 活跃租约冲突门禁**（拦截 `/var/lib/dhcp/dhcpd.leases` 中异构在线 MAC/SN 抢占目标静态 IP 如 `192.0.2.21` 或地址池耗尽），通过 `dhcpd -t` 语法核验后原子安装 `/etc/dhcp/` 并输出 `99-output-dhcp/`。
6. **Step 6 — 父清单原子提交、Apache 零断流保活与后台守护进程拉起**
   - 原子提交父发布清单 `99-output-ztp/current-release.json`、代次快照 `99-output-ztp/generations/<release_id>/` 与公钥审计报告 `generation-report.json`；
   - 比对 Apache 动态公开白名单与监听配置：若边界配置未变且 `apache2` 已活跃则执行 `keepalive_noop` **零断流保活**（确保正在拉取数 GB OS `.bin` 的交换机连接不断开），按需重载 `isc-dhcp-server`；
   - 按范围拉起 `switch-collection-worker.py`、`manual-ztp-worker.py` 及可选 [`DAY0-Prepare/12-ztp-monitor.py`](docs/scripts/DAY0-Prepare/12-ztp-monitor.md)，在 Native 管理机按主清单同步 `/etc/hosts` 受管段并落盘 `load-records` 成功回执。

### 4.2 三大高频 Day-2 增量转发分支

| 增量分支命令 | 委派执行脚本 | 锁与权限要求 | 解决的工程场景与产物边界 |
|---|---|---|---|
| `11-load.py --diff [-p <proj>]` | `11-load.py` 内置沙盒比对器 + `dhcp_lease_audit.py` | **免锁、免 `sudo`、零落盘副作用** | 边部署边改前在内存沙盒预渲染候选配置并与 `current-release.json` 对齐，输出**六类变更桶**（新增、移除、身份变更、未上线更新、已上线漂移预警、分域策略变化）、`input_digest_sha256` 及完整保留范围参数的 `next_apply_command`。 |
| `11-load.py --refresh-topology [-p <proj>]` | [`tools/topology_refresh.py`](docs/scripts/tools/topology_refresh.md) | **免 `sudo`**（持 `.topology-refresh.lock` 与 `.report-writer.lock`；拒接 `--dry-run`） | 现场仅调整 `p2p.xlsx`、`04-device-aliases.csv` 或 `04-host-interfaces.csv` 时，**2 秒内原地热刷新** `99-output-p2p/`、重签拓扑血统、基于磁盘最新合格采集包重算核线报告并更新 `monitor.html`；绝不触碰 Apache/DHCP/`latest_yaml`，若交换机端口描述需同步则醒目输出 `[CONFIG-DRIFT-NOTICE]`。 |
| `11-load.py --replace-device <hosts>` | [`tools/device_lifecycle.py`](docs/scripts/tools/device_lifecycle.md) | 持全局 `deployment_lock`（`--dry-run` 映射为只读 `--plan`；支持锁内校验 `--expected-input-digest`） | DOA / RMA 故障换机或同机补录 `MAC`/`SN`：在 `99-output-ztp/replaced-history/<ts>-<host>/replace-journal.json` 冻结新旧双端目标，幂等执行 **① 撤旧建新 `latest_yaml` 与双管理口同代 DHCP → ② 剔除该机 `known_hosts` 旧主机密钥 → ③ 归档旧 ZTP 回执 → ④ 重置 `switch-status.py` 缓存并写入 `effective_at` 换机截止线 → ⑤ 单台回退 `device-state.json` 重入位**。 |

---

<a id="downstream-1-provisioning"></a>
## 5. 下游第 1 层 — 自动 ZTP 与 IB / NVLink / UFM 开局升级平面（Provisioning & Bringup）

`11-load.py` 提交 `current-release.json` 并就绪 Apache / DHCP 后，四网交换机与 UFM 控制节点进入自动化开局与多跳固件升级闭环（共 **11 个可执行脚本**）：

### 5.1 自动 ZTP 进度追踪与受控人工重置/重入（3 个）
- [`DAY0-Prepare/12-ztp-monitor.py`](docs/scripts/DAY0-Prepare/12-ztp-monitor.md)：增量解析 DHCP 6-Option 指纹日志、Apache 访问日志、设备 SSH 探活与完成回执，借助 `ztp_event_timeline.py` 输出每台设备的**六阶段 ZTP 时间线**、重启等待热感知状态及未知/未认领 MAC/SN 队列（写入 `monitor/ztp-status` 供大盘 `#panel-ztp` 实时消费）。
- [`ztp/manual-ztp.py`](docs/scripts/ztp/manual-ztp.md)：面向已在线但需对齐最新 YAML 的交换机，先通过 SSH 只读拉取并比对 `nv config show` 配置差异，经操作员确认后受控触发手工 ZTP 或 `--replace-config` 整份配置同步。
- [`ztp/manual-reset.py`](docs/scripts/ztp/manual-reset.md)：按设备家族执行受控恢复出厂并重新拉起 ZTP（Cumulus 执行 `nv action reset system factory-default force`，NVOS 执行 `nv action reset system ztp force`）。

### 5.2 InfiniBand XDR 交换机与 UFM Enterprise HA 一站式编排（5 个）
- [`infiniband/bringup/bringup.py`](docs/scripts/infiniband/bringup/bringup.md)：IB 交换机与 UFM 主备服务器一站式开局升级总编排器，在 `<project>/99-output-bringup/device-state.json` 维护 `schema_version: 2`（同时绑定硬件身份与目标软件版本）智能断点重入状态机，按序编排以下子入口：
  - [`infiniband/bringup/xdr-initial-setup/initial-setup.py`](docs/scripts/infiniband/bringup/xdr-initial-setup/initial-setup.md)：支持以太网 OOB 跳板 IPv6 EUI-64 邻居发现与管理网 IPv4 直连双路径，执行首次管理网初始化（`--config-mode patch`）或基于 `99-output-ib_nvl/latest` 血统强校验的整份配置替换（`--config-mode replace`）。
  - [`infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh`](docs/scripts/infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.md)：`helper-*` 辅助脚本，人工一键准备以太网跳板交换机的 SSH 免密公钥与命令 `PATH` 环境。
  - [`infiniband/bringup/xdr-upgrade/upgrade.py`](docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md)：车队级多跳 OS / BIOS（含 `BIOS_AUTO` 四字段复读校验）/ CPLD 金丝雀分批升级引擎（日志归档至 `99-output-ib_nvl/bringup/xdr-upgrade-logs/`）。
  - [`infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py`](docs/scripts/infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.md)：UFM Enterprise HA 主备节点网络/IPMI 初始化、双机 HA 集群组建（VIP 如 `192.0.2.250`）与版本升级工具（日志归档至 `99-output-ib_nvl/bringup/ufm-setup-upgrade-logs/`）。

### 5.3 GB200 NVLink 交换机开局、机柜内接力升级与 NMX 控制面（3 个）
- [`nvlink/bringup/initial-setup/initial-setup.py`](docs/scripts/nvlink/bringup/initial-setup/initial-setup.md)：软链复用 `xdr-initial-setup/initial-setup.py` 统一内核，按路径自动锁定 `type=nvl` 并适配 NVOS 25.02+ 管理口 `ip address` / `gateway` 语法。
- [`nvlink/bringup/upgrade/upgrade.py`](docs/scripts/nvlink/bringup/upgrade/upgrade.md)：软链复用 `xdr-upgrade/upgrade.py`，针对 `<10G` 跨机房窄带宽场景支持同机柜 **`Intra-Rack` 1 拖 8 单层 SCP 镜像接力分发**、`CPLD1` 整组更新与 `readonly-firmware.json` 只读固件台账。
- [`nvlink/bringup/nmx-setup/nmx-setup.py`](docs/scripts/nvlink/bringup/nmx-setup/nmx-setup.md)：机柜级 NMX-Controller / NMX-Telemetry 自动拓扑发现、防双主冲突核验与物理首台交换机 `fm_config` 启用工具（支持 `--plan` 只读预演与 `--apply` 执行）。

---

<a id="downstream-2-monitoring"></a>
## 6. 下游第 2 层 — 持续采集、核线分析、监控面板与在线工单同步平面（Monitoring & Issue Tracker）

开局过程中与投产运行后，监控核线流水线按周期或按 Web 控制按钮触发，持续验证物理布线、光模块收发光功率、端口健康度与设备身份一致性（含管理端入口、设备端探针和后处理分析器）：

1. **四网与 UFM、BCM、Minerva 统一快速采集（产出 `99-output-monitor/`）**
   - [`monitor/collector-cron.py`](docs/scripts/monitor/collector-cron.md)（以及以太网兼容转发壳 [`ethernet/monitor/cron.sh`](docs/scripts/ethernet/monitor/cron.md)）：统一调度 ETH / SPX / AIR、IB、NVLink 交换机与 UFM 节点并发采集（支持 `--scope`、`--device-type`、`--devices` 单台/局部重采）。
   - **`COL-ID-GUARD` 三级身份守卫**：采集包落盘合入前严格比对实机 `eth0` MAC、硬件 `SN` 与主机名，一旦发现张冠李戴立即打标隔离并输出 `[ETH0-MAC-MISMATCH]`、`[SN-MISMATCH]` 或 `[HOSTNAME-MISMATCH]`，严禁脏快照污染正常设备状态；后台 `nohup` 采集前二次复核 UFM VIP 角色。
   - **IB 采集与接口表**　[采集器](docs/scripts/monitor/collector-cron.md) 并行启动 UFM 和交换机，ibdiagnet 依据上轮结果调整 15 至 60 分钟上限。UFM 节点身份核验和归档成功后才增量登记接口到活动项目。ETH 核线按来源排除重复 MAC，IB 保留独立 GUID 校验。页面只读报告，Down 中明确缺测的行单独显示 NO DATA。
   - **UFM 全量观测快照（`ufm_rest_snapshot.py`）**：同步归档 UFM 6 类 REST API 资源、主备 Telemetry CSV 快照及关键运行日志至 `99-output-monitor/infiniband/{ufm-info,ufm-ibdiagnet}/`。
   - **独立计算网**　`eth`、`eth_spx` 使用 Ethernet 版本和采集路径。显式 `spx_leaf`、`spx_spine` 及原有 `spx` 保留各自类型，统一使用 `switches[].spx.version` 和 `spectrumX/monitor/`。两个网络分别写入 `ethernet/eth_spx-link/` 和 `spectrumX/spx-link/`。首次升级由清单分类过程按归属拆分旧历史，原目录只读保留。页面 `#eth_spx` 绑定 `spx` 数据域，旧 `#spx` 仍兼容。计算网的 `#spx-val` 和 `#spx-link` 分别绑定 `spx_val`、`spx_link`。
   - **管理节点**　`server_bcm` 与 `server_minerva` 分别生成 `bcm.csv`、`minerva.csv`，Device 通过 SSH 采集独立快照。Switch Status 将 BCM 计入 Ethernet，Minerva 计入 SPX。两类服务器不参与交换机升级、链路或 YAML 备份。备份按 ETH、SPX、IB、NVLink 独立取用凭据。
2. **分网后处理、LLDP / ibdiagnet 拓扑核线与状态聚合**
   - ETH 与 SPX 读取同一份 TAN、OOB 和 SPX 规划，按物理线归属生成各自的 XLSX。SPX 管理线由 ETH 负责。设备网络映射进入报告输入摘要，改变归属后重算两份报告。新报告在 Down 和 Undefined 之间列出 Unconfirmed，保留原始证据。旧报告仍使用原始分类。
   - 采集完成后自动触发 `{ethernet,spectrumX,infiniband,nvlink}/monitor/post-collect.py`，调用 `tools/lldp-analyze-tool`（结合 `99-output-p2p/`、`04-device-aliases.csv` 与 `04-host-interfaces.csv`）及 `tools/ibdiagnet-analyze-tool`（结合 `*-cvt.xlsx`）产出 22 列（`分类` + 21 列）全文本拓扑核线 `.xlsx` / `.json` 报告与 `Fix_Group` / `Suggested_Action` 修复建议。
   - [`monitor/issue-tracker/switch-status.py`](docs/scripts/monitor/issue-tracker/switch-status.md)：执行全局 1 对 1 唯一快照认领，汇总四网交换机和适用服务器的运行版本、温度/漏液告警、光功率 `Bad Signal`、**`FB10-D1` 三口径 `Unhealthy Port`**，并按精确 FQDN 遵守 `device_lifecycle.py` 写入的换机历史 `effective_at` 截止线生成工单候选行。
3. **双出口呈现：单页离线监控大盘与在线 Google Sheets 工单同步**
   - [`monitor/generate-monitor-html.py`](docs/scripts/monitor/generate-monitor-html.md)：锁外构建无自指纯数据 `MDB1`（`deflate-raw`）分块，经共享根 `.summary-publish.lock` 原子发布自包含单页 `monitor/monitor.html`（`<= 8 MiB`）与增量轮询摘要 `monitor/data/summary.json`（`<= 8 KiB`）及 `monitor/data/<dom>-<sha16>.bin`。
   - [`monitor/issue-tracker/issue-tracker-sync.py`](docs/scripts/monitor/issue-tracker/issue-tracker-sync.md)：基于项目内 `0600` `cre.json` 与 `cabletracker-v3.0` 虚拟环境，将合格采集与核线结果无损增量同步至在线 Google Sheet 三张业务工作表。

---

<a id="cross-cutting-closure"></a>
## 7. 横切与收尾层 — 运行黑匣子、体检诊断、配置备份与停服卸载（Cross-Cutting & Closure）

围绕 `11-load.py` 全生命周期，以下 **13 个可执行脚本** 提供跨模块执行自证追踪、秒级只读体检、排障取证、实机配置回采比对、项目全景封存回传与安全停服卸除：

1. **全仓横切执行追踪黑匣子（1 个）**
   - [`tools/exec_trace.py`](docs/scripts/tools/exec_trace.md)：通过 `install_entrypoint_trace` 统一挂载于除 `helper-*` 外的全部 **44 个受管 Python 生产入口**。默认 `off` 零磁盘写入；通过 `exec_trace.py on`、`HTTP_TRACE` 或 `01-global.yaml` `common.mgmt.execution-trace` 开启 `light` / `verbose` 后，在 `<project>/99-output-trace/`（`0700`）维护 `200MB` 预算四池台账，并支持 `--anonymize` 导出 `0600` 零凭据脱敏审计包。
2. **只读全局体检、发布审计与现场取证（5 个）**
   - [`tools/http-doctor.py`](docs/scripts/tools/http-doctor.md)：1 秒纯只读全局体检，输出 `01-global.yaml` 分域漂移判定、DHCP 地址池余量、`storage_budget.py` `st_blocks` 硬链去重真实磁盘占用、Apache/DHCP/Worker/锁 PID 及双 venv 状态。
   - [`tools/load-record.py`](docs/scripts/tools/load-record.md)：无锁只读查询 `/var/lib/http-ztp/load-records/` 中最近一次 Native `11-load.py` 提交回执及与当前 `activate-project` 的一致性。
   - [`tools/generation_report.py`](docs/scripts/tools/generation_report.md)：只读输出当前发布代次实际通过校验并对外发布的管理公钥指纹清单。
   - [`tools/collect-ztp-diagnostics.py`](docs/scripts/tools/collect-ztp-diagnostics.md)：只读收集有界、自动脱敏的 Apache / DHCP / `current-release.json` / 监控日志排障包（兼容单管理口缺 `eth1` 硬件取证）。
   - [`tools/helper-info-collect.py`](docs/scripts/tools/helper-info-collect.md)：`helper-*` 辅助脚本，按同目录 `.sh` 预设清单批量 SSH 只读抓取交换机与服务器现场诊断信息（支持 NVSW `acp*` 接口与 `--full` 模式）。
3. **实机配置备份、多源偏差比对与项目全景归档回传（4 个）**
   - [`ztp/backup/yaml-collect.py`](docs/scripts/ztp/backup/yaml-collect.md)：并行 SSH 连接在线交换机备份运行 `startup.yaml`、管理口 MAC 与硬件 SN 至 `<project>/99-output-backup/`（静态与过渡登录路径均强核验已声明 MAC/SN）。
   - [`ztp/optimize/feedback.py`](docs/scripts/ztp/optimize/feedback.md)：交叉比对项目 `02-devices_config.csv`、`99-output-{eth,ib_nvl}/` 生成 YAML 与 `99-output-backup/` 实机备份三方一致性，输出差异报告或反向导出修正 CSV。
   - [`tools/tar-for-download.py`](docs/scripts/tools/tar-for-download.md)：管理服务器在线快照或结项停服静止封存（`--stop-services`）唯一打包入口，生成权限 `0600`、内含逐文件 SHA-256 `archive-manifest.json` 的全景备份包。
   - [`tools/import-from-download.py`](docs/scripts/tools/import-from-download.md)：在本地工作站校验 `archive-manifest.json`，支持 `--review-only` 只读审阅或无覆盖安全增量导入管理机回传归档。
4. **单点轻量热修与安全停服/卸除闭环（4 个）**
   - [`tools/hotfix.py`](docs/scripts/tools/hotfix.md)：Native 管理机单入口补丁热修工具，支持静态语法与 Pin 哈希锚点预检、`HOST_MIRROR_MAP` 同步更新 `/usr/lib/cgi-bin/*-control` 宿主端点、多服务队列感知重启，以及 `--list [--json]` 查询与 `--rollback latest|<BATCH_ID>` 三重核验原子回退。
   - [`DAY0-Prepare/13-unload.py`](docs/scripts/DAY0-Prepare/13-unload.md)：安全停止并卸除 `11-load.py` 创建的受管服务与后台 Worker（纯监控禁用 DHCP 模式下绝不触碰宿主外部活动 DHCP），100% 保留 `<project>/` 项目数据。
   - [`DAY0-Prepare/02-unsetup.py`](docs/scripts/DAY0-Prepare/02-unsetup.md)：清理 `DAY0-Prepare/activate-project` 活动指针与各模块目录下的 `project-files` 软链。
   - [`infra/infra-teardown.sh`](docs/scripts/infra/infra-teardown.md)：按 `infra-setup.py` 安装记录安全回滚受管配置与软件包。

---

<a id="runtime-outputs-contract"></a>
## 8. `99-output-*` 运行产物目录全景契约表

所有动态生成与运行采证产物均归口在 `DAY0-Prepare/<project>/99-output-*/` 下，不混入源码目录，在 `tar-for-download.py` 全景封存时按契约完整纳入：

| 运行产物目录 | 写入生产者脚本 | 下游读取消费方 | 关键落盘文件与 Web 公开边界 |
|---|---|---|---|
| `99-output-p2p/` | [`11-load.py`](docs/scripts/DAY0-Prepare/11-load.md) → [`b-xlsx_to_dot.py`](docs/scripts/ztp/config/cumulus/template/P2P/b-xlsx_to_dot.md)、[`p2p-to-validation.py`](docs/scripts/ztp/config/nvos/template/P2P/p2p-to-validation.md)；热刷：[`topology_refresh.py`](docs/scripts/tools/topology_refresh.md) | `90-c2-generate_configs.py`、`lldp-analyze-tool`、`ibdiagnet-analyze-tool`、`generate-monitor-html.py` | LLDPQ/AIR `.dot`、拆分器 sidecar、`p2p-air.json`、IB/NVL `*-cvt.xlsx`、`location.json`；仅脱敏拓扑 HTML 与验证 `.xlsx` 经 `/monitor/99-output-p2p/` 受控鉴权暴露。 |
| `99-output-eth/` | [`cumulus/template/90-c2-generate_configs.py`](docs/scripts/ztp/config/cumulus/template/90-c2-generate_configs.md)、[`cumulus/d-hostname2mac.py`](docs/scripts/ztp/config/cumulus/d-hostname2mac.md) | Apache `latest_yaml/` Alias、[`manual-ztp.py`](docs/scripts/ztp/manual-ztp.md)、[`feedback.py`](docs/scripts/ztp/optimize/feedback.md) | 批次目录、`<hostname>.yaml`、`<mac>.yaml`、`sn-<SN>.yaml` 及含 `yaml_sha256` 的 `.id`/`.mode`/`.spx` 侧车。 |
| `99-output-ib_nvl/` | [`nvos/template/90-c2-generate_configs.py`](docs/scripts/ztp/config/nvos/template/90-c2-generate_configs.md)、[`nvos/d-hostname2mac.py`](docs/scripts/ztp/config/nvos/d-hostname2mac.md) 及 IB/NVL `bringup` 子脚本 | Apache `nvos/latest_yaml/`、[`initial-setup.py`](docs/scripts/infiniband/bringup/xdr-initial-setup/initial-setup.md)、[`upgrade.py`](docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md)、[`ufm-setup-upgrade.py`](docs/scripts/infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.md) | NVOS 设备 YAML、`latest` 指针及 `bringup/{xdr-initial-setup-logs,xdr-upgrade-logs,ufm-setup-upgrade-logs,ndr-upgrade-logs}/` 私有日志。 |
| `99-output-dhcp/` | [`c1-generate_dhcp.py`](docs/scripts/ztp/config/isc-dhcp-server/c1-generate_dhcp.md) + [`11-load.py`](docs/scripts/DAY0-Prepare/11-load.md) / [`device_lifecycle.py`](docs/scripts/tools/device_lifecycle.md) | `/etc/dhcp/` 原子安装、[`http-doctor.py`](docs/scripts/tools/http-doctor.md)、[`collect-ztp-diagnostics.py`](docs/scripts/tools/collect-ztp-diagnostics.md) | `dhcpd.conf`、`dhcpd_{eth,ib,nvl}.hosts`、`dhcp-release-manifest.json`（Apache 严格 `403` 禁止访问）。 |
| `99-output-ztp/` | [`11-load.py`](docs/scripts/DAY0-Prepare/11-load.md)、[`device_lifecycle.py`](docs/scripts/tools/device_lifecycle.md) | [`12-ztp-monitor.py`](docs/scripts/DAY0-Prepare/12-ztp-monitor.md)、[`http-doctor.py`](docs/scripts/tools/http-doctor.md)、[`generation_report.py`](docs/scripts/tools/generation_report.md)、[`initial-setup.py`](docs/scripts/infiniband/bringup/xdr-initial-setup/initial-setup.md) | 父清单 `current-release.json`、`generations/<release_id>/`、`rollback-receipts/`、`generation-report.json`、`replaced-history/*/replace-journal.json`（私有）。 |
| `99-output-bringup/` | [`infiniband/bringup/bringup.py`](docs/scripts/infiniband/bringup/bringup.md)、[`nvlink/bringup/upgrade/upgrade.py`](docs/scripts/nvlink/bringup/upgrade/upgrade.md)、[`device_lifecycle.py`](docs/scripts/tools/device_lifecycle.md) | 重跑 `bringup.py` / `upgrade.py` 断点续跑判定、[`http-doctor.py`](docs/scripts/tools/http-doctor.md) | `device-state.json`（`schema_version: 2` 身份+目标版本双绑定）与 `readonly-firmware.json`（私有）。 |
| `99-output-monitor/` | [`collector-cron.py`](docs/scripts/monitor/collector-cron.md)、`post-collect.py`、[`switch-status.py`](docs/scripts/monitor/issue-tracker/switch-status.md) | [`generate-monitor-html.py`](docs/scripts/monitor/generate-monitor-html.md)、[`issue-tracker-sync.py`](docs/scripts/monitor/issue-tracker/issue-tracker-sync.md)、[`topology_refresh.py`](docs/scripts/tools/topology_refresh.md) | `ethernet/`、`infiniband/{ufm-info,ufm-ibdiagnet}/`、`nvlink/` 采集归档包与状态汇总表（原始归档包严格私有）。 |
| `99-output-backup/` | [`ztp/backup/yaml-collect.py`](docs/scripts/ztp/backup/yaml-collect.md) | [`ztp/optimize/feedback.py`](docs/scripts/ztp/optimize/feedback.md)、[`tar-for-download.py`](docs/scripts/tools/tar-for-download.md) | 在线交换机实机 `startup.yaml`、MAC 与硬件 SN 备份快照（私有）。 |
| `99-output-infra/` | [`infra/deploy_infra.py`](docs/scripts/infra/deploy_infra.md)、[`infra/check_infra.py`](docs/scripts/infra/check_infra.md) | 运维排障与 [`tar-for-download.py`](docs/scripts/tools/tar-for-download.md) | 管理机与受管 `type=server` 节点基础设施部署及健康检查结果（私有）。 |
| `99-output-trace/` | [`tools/exec_trace.py`](docs/scripts/tools/exec_trace.md)（及挂载钩子的 44 个 Python 脚本） | `exec_trace.py status/report/export`、[`http-doctor.py`](docs/scripts/tools/http-doctor.md) | 默认 `0700` 权限，含 `metrics-30d.jsonl`、`sessions/`、`periodic/`、`crashes/` 四池，与 Web 发布路径严格零重叠。 |

---

<a id="all-50-scripts-matrix"></a>
在正式 load 进入 setup 后，先确认本轮 P2P 及项目，再生成 eth.csv、ib.csv、nvsw.csv、bcm.csv、spx.csv、minerva.csv，随后启用本次项目。操作员手工修改 02-devices_config.csv 后可执行 `python3 DAY0-Prepare/devices-classify.py` 更新分类。旧版指向总表的分类链接由真实文件替代。发现独立手工清单时，先保留副本并移至相应脚本工作目录。保留显式项目和有效发布范围。

显式路径优先。手工限定范围时，在操作目录放置经总表校验的对应 CSV。缺项从 project-files 读同名分类表。不要删除或覆写项目总表及其兼容链接。分类脚本仅把本网络管理上联在分类副本中标为 eth_jump。管理连接由 P2P 决定，支持别名，NVSwitch 还可使用项目机柜模板。初始化按跳板规则登录，--direct-access 指定直连。常规升级和采集直接连接目标设备。

以太网后处理先发布设备状态，再触发页面更新。核线完成后检查报告是否已被采用。Diagram 在服务器预生成 SVG。部署时核对 Apache 允许图形、镜像及固件，且拒绝项目私有输入。

## 9. 全仓 60 个可执行功能脚本流水线归属速查总表

下表按端到端架构层次完整索引全部 **60 个面向操作员开放的受支持可执行脚本**（点击文档链接直达对应 6 章节深度规范）：

| 序号 | 所属架构层 | 脚本路径 | 入口形态 | 深度说明文档 | 在 `11-load.py` 全景流中的角色定位 |
|---:|---|---|---|---|---|
| 1 | 上游准备 | `DAY0-Prepare/01-a-setup.py` | 独立脚本 | [`01-a-setup.md`](docs/scripts/DAY0-Prepare/01-a-setup.md) | 创建项目、`--validate` 1s 静态体检、建立 `activate-project` 与 `project-files`（亦被 `11-load.py` 锁内调用）。 |
| 2 | 收尾卸载 | `DAY0-Prepare/02-unsetup.py` | 独立脚本 | [`02-unsetup.md`](docs/scripts/DAY0-Prepare/02-unsetup.md) | 移除 `activate-project` 指针并清理各模块目录 `project-files` 软链。 |
| 3 | **核心中枢** | **`DAY0-Prepare/11-load.py`** | **核心总控** | [**`11-load.md`**](docs/scripts/DAY0-Prepare/11-load.md) | **六步配置生成与零断流发布总中枢，兼管 `--diff`、`--refresh-topology`、`--replace-device` 三大分支。** |
| 4 | 下游 ZTP | `DAY0-Prepare/12-ztp-monitor.py` | 独立脚本 | [`12-ztp-monitor.md`](docs/scripts/DAY0-Prepare/12-ztp-monitor.md) | 由 `11-load.py` 拉起或手工运行，关联 6-Option DHCP 指纹与 Apache/回执输出六阶段 ZTP 时间线。 |
| 5 | 收尾卸载 | `DAY0-Prepare/13-unload.py` | 独立脚本 | [`13-unload.md`](docs/scripts/DAY0-Prepare/13-unload.md) | 安全停止 `11-load.py` 拉起的受管服务与 Worker，保留全部项目数据与宿主外部 DHCP。 |
| 6 | **核心中枢（容器壳）** | **`host-tools/deploy.sh`** | **宿主入口** | [**`deploy.md`**](docs/scripts/host-tools/deploy.md) | **Ubuntu 24.04 通用 Docker 容器唯一宿主生命周期入口（双 `:ro` 挂载并调容器内 `11-load.py`）。** |
| 7 | 横切治理 | `tools/exec_trace.py` | 独立脚本 | [`exec_trace.md`](docs/scripts/tools/exec_trace.md) | 全量非 `helper-` Python 脚本运行黑匣子控制、四池预算统计与 `0600` 脱敏导出。 |
| 8 | 中枢分支（Day-2） | `tools/topology_refresh.py` | 独立脚本 | [`topology_refresh.md`](docs/scripts/tools/topology_refresh.md) | 被 `11-load.py --refresh-topology` 委派或直调，2s 免 `sudo` 热刷新 `99-output-p2p/`、核线报告与 `monitor.html`。 |
| 9 | 中枢分支（Day-2） | `tools/device_lifecycle.py` | 独立脚本 | [`device_lifecycle.md`](docs/scripts/tools/device_lifecycle.md) | 被 `11-load.py --replace-device` 委派或直调，五步幂等 RMA 换机清障与 `replace-journal.json` 冻结。 |
| 10 | 横切热修 | `tools/hotfix.py` | 独立脚本 | [`hotfix.md`](docs/scripts/tools/hotfix.md) | Native 管理机单入口全批预检补丁热修、`hotfix-backup` 原子替换与在途队列保护重启。 |
| 11 | 横切体检 | `tools/http-doctor.py` | 独立脚本 | [`http-doctor.md`](docs/scripts/tools/http-doctor.md) | 1s 纯只读全局健康检查（分域漂移、DHCP 余量、`st_blocks` 硬链去重占盘、进程与锁）。 |
| 12 | 上游准备 | `tools/bcm-device-sync.py` | 独立脚本 | [`bcm-device-sync.md`](docs/scripts/tools/bcm-device-sync.md) | 从 BCM REST v2 或快照幂等同步主机网卡与序列号至 `04-host-interfaces.csv`。 |
| 13 | 封存归档 | `tools/tar-for-download.py` | 独立脚本 | [`tar-for-download.md`](docs/scripts/tools/tar-for-download.md) | 在线快照或 `--stop-services` 结项停服封存，产出 `0600` + `archive-manifest.json` 全景归档。 |
| 14 | 封存归档 | `tools/import-from-download.py` | 独立脚本 | [`import-from-download.md`](docs/scripts/tools/import-from-download.md) | 校验 `archive-manifest.json` 并在工作站安全审阅或无覆盖导入管理机回传归档。 |
| 15 | 横切诊断 | `tools/collect-ztp-diagnostics.py` | 独立脚本 | [`collect-ztp-diagnostics.md`](docs/scripts/tools/collect-ztp-diagnostics.md) | 只读收集有界自动脱敏的 DHCP / Apache / release / monitor 现场排障支持包。 |
| 16 | 上游准备 | `tools/password-update.py` | 独立脚本 | [`password-update.md`](docs/scripts/tools/password-update.md) | 交互生成合规哈希并原子轮换 `01-global.yaml` 账户口令（亦可通过 `11-load.py --update-passwords` 触发）。 |
| 17 | 上游准备 | `tools/os-image-download.py` | 独立脚本 | [`os-image-download.md`](docs/scripts/tools/os-image-download.md) | 在 `11-load.py` 前只读核查（`--check`）、导入（`--import`）或受控获取交换机 OS `.bin` 镜像。 |
| 18 | 横切审计 | `tools/load-record.py` | 独立脚本 | [`load-record.md`](docs/scripts/tools/load-record.md) | 无锁只读查询最近一次 Native `11-load.py` 提交回执与活动项目匹配状态。 |
| 19 | 横切审计 | `tools/generation_report.py` | 独立脚本 | [`generation_report.md`](docs/scripts/tools/generation_report.md) | 只读输出 `11-load.py` 当前发布代次对外注入的管理公钥指纹报告。 |
| 20 | 运维准备 | `DAY0-Prepare/devices-classify.py` | 独立脚本 | [DAY0-Prepare/devices-classify.md](docs/scripts/DAY0-Prepare/devices-classify.md) | 按总表及管理连线生成网络分类表 |
| 21 | 运维准备 | `tools/helper-prepare-ssh.py` | 独立脚本 | [tools/helper-prepare-ssh.md](docs/scripts/tools/helper-prepare-ssh.md) | 为选中的交换机准备并验证 SSH 公钥登录 |
| 22 | 资产回填 | `tools/helper-extract-snmac.py` | 独立脚本 | [`helper-extract-snmac.md`](docs/scripts/tools/helper-extract-snmac.md) | 从四网监控 `.info` 归档及备份 CSV 提取硬件 `sn`/`eth0_mac`/`eth1_mac` 并安全对账回填 `02-devices_config.csv`。 |
| 23 | 横切辅助 | `tools/helper-nv-verify.py` | `helper-*` 辅助 | [`helper-nv-verify.md`](docs/scripts/tools/helper-nv-verify.md) | 现场交换机只读 NVUE 文本/`-o json` 双格式字段对账、并发耗时对比与 `--probe-batch` 探针。 |
| 24 | 横切辅助 | `tools/helper-info-collect.py` | `helper-*` 辅助 | [`helper-info-collect.md`](docs/scripts/tools/helper-info-collect.md) | 人工按同目录 `.sh` 清单对交换机与服务器批量执行只读现场信息抓取。 |
| 25 | 下游 ZTP | `ztp/manual-ztp.py` | 独立脚本 | [`manual-ztp.md`](docs/scripts/ztp/manual-ztp.md) | 先只读比对在线交换机 `nv config show` 差异，确认后受控触发手工 ZTP 或配置替换。 |
| 26 | 下游 ZTP | `ztp/manual-reset.py` | 独立脚本 | [`manual-reset.md`](docs/scripts/ztp/manual-reset.md) | 按 Cumulus / NVOS 家族受控执行恢复出厂/ZTP 重置以重新进入自动开局。 |
| 27 | 备份对比 | `ztp/backup/yaml-collect.py` | 独立脚本 | [`yaml-collect.md`](docs/scripts/ztp/backup/yaml-collect.md) | 并行 SSH 强核验身份并备份实机 `startup.yaml`、MAC 与硬件 SN 至 `99-output-backup/`。 |
| 28 | 中枢流水线（Step 4） | `ztp/config/cumulus/d-hostname2mac.py` | 独立脚本 | [`cumulus/d-hostname2mac.md`](docs/scripts/ztp/config/cumulus/d-hostname2mac.md) | 被 `11-load.py` 调用，为 Cumulus YAML 建立 `<mac>`/`sn-<SN>` 链接与 `.id`/`.mode`/`.spx` 侧车并切换 `latest_yaml`。 |
| 29 | 中枢流水线（Step 4） | `ztp/config/nvos/d-hostname2mac.py` | 软链入口 | [`nvos/d-hostname2mac.md`](docs/scripts/ztp/config/nvos/d-hostname2mac.md) | 被 `11-load.py` 调用，为 IB / NVLink NVOS YAML 建立身份链接与 `.id` 侧车并合并切换 `99-output-ib_nvl/latest`。 |
| 30 | 中枢流水线（Step 3） | `ztp/config/cumulus/template/90-c2-generate_configs.py` | 独立脚本 | [`cumulus/.../90-c2-generate_configs.md`](docs/scripts/ztp/config/cumulus/template/90-c2-generate_configs.md) | 被 `11-load.py` 调用，三源（内置 J2 / Fabric Studio / 外部导入）生成 `99-output-eth/` NVUE YAML。 |
| 31 | 中枢流水线（Step 3） | `ztp/config/nvos/template/90-c2-generate_configs.py` | 软链入口 | [`nvos/.../90-c2-generate_configs.md`](docs/scripts/ztp/config/nvos/template/90-c2-generate_configs.md) | 被 `11-load.py` 调用，自动路由 `--branch ib` 生成 `99-output-ib_nvl/` NVOS 结构化 YAML。 |
| 32 | 中枢流水线（Step 2） | `ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py` | 独立脚本 | [`b-xlsx_to_dot.md`](docs/scripts/ztp/config/cumulus/template/P2P/b-xlsx_to_dot.md) | 被 `11-load.py` 与 `topology_refresh.py` 调用，将 `p2p.xlsx` 转为 LLDPQ/AIR DOT、拆分描述与 `p2p-air.json`。 |
| 33 | 中枢流水线（Step 2） | `ztp/config/nvos/template/P2P/p2p-to-validation.py` | 独立脚本 | [`p2p-to-validation.md`](docs/scripts/ztp/config/nvos/template/P2P/p2p-to-validation.md) | 被 `11-load.py` 与 `topology_refresh.py` 调用，将 `p2p.xlsx` CL/CS 表转为带血统摘要的 IB/NVL CVT 工作簿。 |
| 34 | 中枢流水线（Step 5） | `ztp/config/isc-dhcp-server/c1-generate_dhcp.py` | 独立脚本 | [`c1-generate_dhcp.md`](docs/scripts/ztp/config/isc-dhcp-server/c1-generate_dhcp.md) | 被 `11-load.py` 调用，生成 `dhcpd.conf`、`dhcpd_*.hosts` 与 6-Option 指纹日志配置。 |
| 35 | 备份对比 | `ztp/optimize/feedback.py` | 独立脚本 | [`feedback.md`](docs/scripts/ztp/optimize/feedback.md) | 对比项目 CSV、生成 YAML 与 `99-output-backup/` 实机备份一致性并导出差异报告或修正 CSV。 |
| 36 | 下游开局（IB/UFM） | `infiniband/bringup/bringup.py` | 独立脚本 | [`bringup.md`](docs/scripts/infiniband/bringup/bringup.md) | IB 交换机与 UFM HA 一站式开局升级总编排器（维护 `99-output-bringup/device-state.json` v2）。 |
| 37 | 下游开局（IB） | `infiniband/bringup/xdr-initial-setup/initial-setup.py` | 独立脚本 | [`xdr-initial-setup/initial-setup.md`](docs/scripts/infiniband/bringup/xdr-initial-setup/initial-setup.md) | IB（及 NVLink）交换机跳板 EUI-64 / 直连管理网初始化与 `replace` 整份配置替换。 |
| 38 | 下游辅助（IB） | `infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.sh` | `helper-*` 辅助 | [`helper-prepare-eth-jump.md`](docs/scripts/infiniband/bringup/xdr-initial-setup/helper-prepare-eth-jump.md) | 人工准备以太网 OOB 跳板交换机 SSH 公钥与 `PATH` 环境辅助脚本。 |
| 39 | 下游升级（IB） | `infiniband/bringup/xdr-upgrade/upgrade.py` | 独立脚本 | [`xdr-upgrade/upgrade.md`](docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md) | IB 交换机车队级多跳 OS / BIOS（`BIOS_AUTO` 四字段复读）/ CPLD 金丝雀升级引擎。 |
| 40 | 下游开局（UFM） | `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` | 独立脚本 | [`ufm-setup-upgrade.md`](docs/scripts/infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.md) | UFM Enterprise HA 双机网络/IPMI 初始化、集群组建与版本升级工具。 |
| 41 | 下游开局（NVLink） | `nvlink/bringup/initial-setup/initial-setup.py` | 软链入口 | [`nvlink/.../initial-setup.md`](docs/scripts/nvlink/bringup/initial-setup/initial-setup.md) | GB200 NVLink 交换机（`type=nvl`）管理网初始化软链入口（适配 NVOS 25.02+ 语法）。 |
| 42 | 下游升级（NVLink） | `nvlink/bringup/upgrade/upgrade.py` | 软链入口 | [`nvlink/.../upgrade.md`](docs/scripts/nvlink/bringup/upgrade/upgrade.md) | GB200 NVLink 固件升级入口（同机柜 `Intra-Rack` 1 拖 8 SCP 接力 + `CPLD1` + `readonly-firmware.json`）。 |
| 43 | 下游控制面（NVLink） | `nvlink/bringup/nmx-setup/nmx-setup.py` | 独立脚本 | [`nmx-setup.md`](docs/scripts/nvlink/bringup/nmx-setup/nmx-setup.md) | 机柜级 NMX-Controller / NMX-Telemetry 自动发现、防双主核验与物理首台 `fm_config` 启用。 |
| 44 | 下游监控 | `ethernet/monitor/cron.sh` | 独立脚本 | [`ethernet/monitor/cron.md`](docs/scripts/ethernet/monitor/cron.md) | 以太网监控采集兼容转发壳，补齐系统 `PATH` 并 `exec` 移交 `monitor/collector-cron.py`。 |
| 45 | 上游准备（辅助） | `ethernet/monitor/helper-host-info-collect.py` | `helper-*` 辅助 | [`helper-host-info-collect.md`](docs/scripts/ethernet/monitor/helper-host-info-collect.md) | 非 BCM 纳管主机网卡、Bond 与序列号只读辅助采集工具（产出 8 列 `source=manual` CSV）。 |
| 46 | 下游监控 | `monitor/collector-cron.py` | 独立脚本 | [`collector-cron.md`](docs/scripts/monitor/collector-cron.md) | 四网与 UFM、BCM、Minerva 统一采集编排器（`COL-ID-GUARD` 身份守卫 + UFM 6-REST/Telemetry 快照 → `99-output-monitor/`）。 |
| 47 | 下游监控 | `monitor/generate-monitor-html.py` | 独立脚本 | [`generate-monitor-html.md`](docs/scripts/monitor/generate-monitor-html.md) | 聚合四网状态、核线报告、光功率、UFM 不健康端口与 ZTP 时间线，渲染离线 `monitor/monitor.html`。 |
| 48 | 下游监控 | `monitor/issue-tracker/switch-status.py` | 独立脚本 | [`switch-status.md`](docs/scripts/monitor/issue-tracker/switch-status.md) | 1 对 1 快照认领、聚合三口径 `Unhealthy Port` 并按换机截止线维护设备健康汇总与工单候选行。 |
| 49 | 下游工单 | `monitor/issue-tracker/issue-tracker-sync.py` | 独立脚本 | [`issue-tracker-sync.md`](docs/scripts/monitor/issue-tracker/issue-tracker-sync.md) | 基于 `cre.json` 与 `cabletracker-v3.0` 将合格采集与核线结果无损增量同步至在线 Google Sheets。 |
| 50 | 上游基础设施 | `infra/infra-setup.py` | 独立脚本 | [`infra-setup.md`](docs/scripts/infra/infra-setup.md) | Native 管理机（`--mgmt`）与客户端初始化、Apache 动态 `Alias` 白名单与双角色鉴权配置（亦被 `11-load.py` 调用）。 |
| 51 | 上游基础设施 | `infra/deps.py` | 独立脚本 | [`deps.md`](docs/scripts/infra/deps.md) | 基于 `infra/dependencies.json` 哈希锁检查与安装 `cabletracker` / `ibsw-upgrade` 双虚拟环境。 |
| 52 | 上游基础设施 | `infra/deploy_infra.py` | 独立脚本 | [`deploy_infra.md`](docs/scripts/infra/deploy_infra.md) | 渲染 `infra-runtime.conf` 并批量向 CSV `type=server` 客户端推送执行基础设施初始化。 |
| 53 | 上游基础设施 | `infra/check_infra.py` | 独立脚本 | [`check_infra.md`](docs/scripts/infra/check_infra.md) | 只读收集并汇总管理机与 CSV `type=server` 节点的软件、服务与基础设施日志状态。 |
| 54 | 收尾卸载 | `infra/infra-teardown.sh` | 独立脚本 | [`infra-teardown.md`](docs/scripts/infra/infra-teardown.md) | 按 `infra-setup.py` 安装记录安全回滚受管配置与软件包。 |
| 55 | 下游监控 | `ethernet/monitor/bcm-info.sh` | 独立脚本 | [`ethernet/monitor/bcm-info.md`](docs/scripts/ethernet/monitor/bcm-info.md) | 采集 BCM 管理节点的 Ubuntu 健康、双版本、HA 和受管设备统计。 |
| 56 | 下游监控 | `spectrumX/monitor/cron.sh` | 软链入口 | [`spectrumX/monitor/cron.md`](docs/scripts/spectrumX/monitor/cron.md) | 按独立 SPX 清单调度 Device 和 Link 采集。 |
| 57 | 下游监控 | `spectrumX/monitor/sw-info.sh` | 软链入口 | [`spectrumX/monitor/sw-info.md`](docs/scripts/spectrumX/monitor/sw-info.md) | 读取 SPX 交换机的软硬件状态、端口与邻居信息。 |
| 58 | 下游监控 | `spectrumX/monitor/sw-link.sh` | 软链入口 | [`spectrumX/monitor/sw-link.md`](docs/scripts/spectrumX/monitor/sw-link.md) | 采集 SPX 端口链路状态和计数器。 |
| 59 | 下游监控 | `spectrumX/monitor/minerva-info.sh` | 软链入口 | [`spectrumX/monitor/minerva-info.md`](docs/scripts/spectrumX/monitor/minerva-info.md) | 采集 Minerva 节点的 Ubuntu 版本、资源和物理接口。 |
| 60 | 下游监控 | `spectrumX/monitor/post-collect.py` | 软链入口 | [`spectrumX/monitor/post-collect.md`](docs/scripts/spectrumX/monitor/post-collect.md) | 从 SPX 归档生成独立核线报告和状态记录。 |
