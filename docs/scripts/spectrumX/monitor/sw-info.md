# `spectrumX/monitor/sw-info.sh` 脚本架构与功能说明

> [脚本索引](../../README.md) ｜ [用户手册](../../../../user-manual.html#sec-cli-reference)

## 1. 在整个项目中的位置与上下游关系

本入口链接到 `ethernet/monitor/sw-info.sh`。SPX 采集器向交换机投递此脚本，回收的快照分别用于状态汇总和 LLDP 核线。

## 2. 核心职责、运行环境与适用场景

由 Device 任务在 Cumulus 交换机执行。管理端重采使用 `bash spectrumX/monitor/cron.sh --category device`。

## 3. 脚本自身架构与核心数据结构

脚本检查主机名并申请本机 `sw-info.lock`。输出包含采集时间、设备身份及命令结果，提供版本、端口、BGP、HA 和收发器观测。

## 4. 核心逻辑与端到端执行流程

先读取平台身份，按平台运行设备命令。管理端以清单匹配实机，验证快照后归档。页面按 `switches[].spx.version` 比较版本。

## 5. 命令行参数、输入源与输出产物契约

支持 `--category all` 或 `--category device`，可选 `--json-fast`。交换机写入 `./monitor/<hostname>.info`，管理端归档到 `99-output-monitor/spectrumX/spx-info/`。

```bash
bash spectrumX/monitor/sw-info.sh --help
```

## 6. 安全边界、幂等性与排障要点

身份异常时先核对主机名、管理地址、MAC 与 SN。采集时间与上次成功时间分开查看。在途任务持锁时等待完成，保留已有证据。
