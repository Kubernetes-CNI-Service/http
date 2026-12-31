# `spectrumX/monitor/sw-link.sh` 脚本架构与功能说明

> [脚本索引](../../README.md) ｜ [用户手册](../../../../user-manual.html#sec-cli-reference)

## 1. 在整个项目中的位置与上下游关系

本入口链接到 `ethernet/monitor/sw-link.sh`。由 SPX 采集器调度，供 SPX Link Monitor 展示历史差值、抖动和端口状态。

## 2. 核心职责、运行环境与适用场景

在 Cumulus 交换机侧运行。管理端使用 `bash spectrumX/monitor/cron.sh --category link` 采集本网络交换机。Minerva 仅参加 Device。

## 3. 脚本自身架构与核心数据结构

本机 `sw-link.lock` 避免并发写快照。采集结果按主机与端口标识，含链路状态、误码、载波变化、ECN 和 PFC 计数。

## 4. 核心逻辑与端到端执行流程

脚本识别平台后执行只读命令。管理端核验身份并合并为分网 CSV。页面先按当前网络过滤端口，再选择历史基线。

## 5. 命令行参数、输入源与输出产物契约

支持 `--category link` 或 `--category all`，可选 `--json-fast`。交换机写 `./monitor/<hostname>.link`，管理端写 `99-output-monitor/spectrumX/spx-link/<批次>.csv`。

```bash
bash spectrumX/monitor/sw-link.sh --help
```

## 6. 安全边界、幂等性与排障要点

历史基线不足时差值不可用。同一批次优先使用新快照。若端口出现在 Eth_SPX 页面，先检查总表类型和归档目录。避免把旧混合 CSV 直接复制进新目录。
