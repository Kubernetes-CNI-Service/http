# `ethernet/monitor/bcm-info.sh` 脚本架构与功能说明

> [脚本索引](../../README.md) ｜ [用户手册](../../../../user-manual.html#sec-cli-reference)

## 1. 在整个项目中的位置与上下游关系

Ethernet 的 Device 任务从 `bcm.csv` 选择 `server_bcm`。管理端通过 SSH 向目标投递本脚本，取回本机快照并交给 `switch-status.py`。

## 2. 核心职责、运行环境与适用场景

在已授权的 Ubuntu BCM 节点上由管理端以 root 执行。常规巡检在管理端运行 `bash ethernet/monitor/cron.sh --category device --device-type server_bcm`，无需登录节点逐台执行。

## 3. 脚本自身架构与核心数据结构

快照按命令分段。系统、网卡和传感器段描述本机。`/etc/cm-install-release` 和 Ubuntu 发行信息分别提供版本。`cmsh -c 'device;list'` 只提供受管设备统计。

## 4. 核心逻辑与端到端执行流程

取得本机互斥锁后逐段运行带超时的只读查询。双机清单触发 `--pair`，增加 `cmha status`。末尾写入完成标志并用临时文件替换正式快照。管理端核对本机身份后才接收。

## 5. 命令行参数、输入源与输出产物契约

默认单机，两个 BCM 节点使用 `--pair`。节点输出 `./monitor/<hostname>.info`。项目中的归档及状态分别保存在 `99-output-monitor/ethernet/bcm-info/` 和 `bcm-status/`。

```bash
bash ethernet/monitor/bcm-info.sh --help
```

## 6. 安全边界、幂等性与排障要点

按主机名检查最新成功时间。HA 的 Active 或 Passive 表示角色，健康结论单独显示。托管设备记录不能作为本机身份凭据。命令缺失或失败时查看对应分段，不能把 Managed Nodes 的缺测解读成零台。
