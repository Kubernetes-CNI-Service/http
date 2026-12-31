# `spectrumX/monitor/minerva-info.sh` 脚本架构与功能说明

> [脚本索引](../../README.md) ｜ [用户手册](../../../../user-manual.html#sec-cli-reference)

## 1. 在整个项目中的位置与上下游关系

本入口链接到 `ethernet/monitor/bcm-info.sh`。脚本根据执行文件名选择 Minerva 模式。管理端从 `minerva.csv` 中选择 `server_minerva`。

## 2. 核心职责、运行环境与适用场景

由 SPX Device 任务在已授权的 Ubuntu 节点以 root 执行。管理端单独采集可用 `bash spectrumX/monitor/cron.sh --category device --device-type server_minerva`。

## 3. 脚本自身架构与核心数据结构

快照记录系统版本、内核、CPU、磁盘、内存、NTP、网卡与可用传感器。此任务只依赖 SSH，独立于 `common.mgmt.minerva` 的管理接口配置。

## 4. 核心逻辑与端到端执行流程

脚本持有节点锁并逐项执行限时查询，写完成标志后原子替换快照。管理端核验本机身份，更新 SPX 下的 Minerva 分组。

## 5. 命令行参数、输入源与输出产物契约

无需参数。输出为节点 `./monitor/<hostname>.info`，项目归档和状态分别位于 `99-output-monitor/spectrumX/minerva-info/` 与 `minerva-status/`。

```bash
bash spectrumX/monitor/minerva-info.sh --help
```

## 6. 安全边界、幂等性与排障要点

保持 `minerva-info.sh` 文件名，不传 BCM 的 `--pair`。此模式不执行 cmsh 或 cmha。排障先查节点 SSH 和本机身份，无需设置 BCM 客户端证书。
