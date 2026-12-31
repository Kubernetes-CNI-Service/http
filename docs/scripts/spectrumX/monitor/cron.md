# `spectrumX/monitor/cron.sh` 脚本架构与功能说明

> [脚本索引](../../README.md) ｜ [用户手册](../../../../user-manual.html#sec-cli-reference)

## 1. 在整个项目中的位置与上下游关系

本入口链接到 `ethernet/monitor/cron.sh`。脚本用调用路径将 SPX 网络传给 [统一采集器](../../monitor/collector-cron.md)，再由采集器选择交换机与 Minerva 任务。

## 2. 核心职责、运行环境与适用场景

在活动项目的管理服务器或容器内执行。设备状态与链路计数可独立重采。需要采集 Ethernet 中的 `eth_spx` 时使用 Ethernet 入口。

## 3. 脚本自身架构与核心数据结构

转发脚本补齐 PATH，保留 `BASH_SOURCE[0]` 与全部参数。采集器据此选择 `spectrumX/monitor/`、网络锁及本网络的归档目录。

## 4. 核心逻辑与端到端执行流程

加载 `spx.csv` 及 `minerva.csv`，按类型与名称筛选。Device 处理交换机和 Minerva，Link 只处理交换机。身份验证通过后归档并更新状态与页面。

## 5. 命令行参数、输入源与输出产物契约

默认 `--category all`。可用 `--category link --devices 'fabric-lf*'` 或 `--category device --device-type server_minerva`。项目输出在 `99-output-monitor/spectrumX/`。等价 Python 入口为 `python3 monitor/collector-cron.py --network spx`。

```bash
bash spectrumX/monitor/cron.sh --category device
```

## 6. 安全边界、幂等性与排障要点

用原入口路径运行，避免解析到 Ethernet 后再执行。返回码由采集器透传。若无目标，核对当前项目及本地子清单，避免误把 `eth_spx` 归入 SPX。
