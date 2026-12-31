# `spectrumX/monitor/post-collect.py` 脚本架构与功能说明

> [脚本索引](../../README.md) ｜ [用户手册](../../../../user-manual.html#sec-cli-reference)

## 1. 在整个项目中的位置与上下游关系

本入口链接到 `ethernet/monitor/post-collect.py`。调用路径默认选择 `--network spx`。采集任务和 [拓扑刷新](../../tools/topology_refresh.md) 复用同一分析流程。

## 2. 核心职责、运行环境与适用场景

在管理端处理独立计算网归档。常规重算由 `11-load.py --refresh-topology` 调度。仅刷新拓扑时不向交换机发起新采集。

## 3. 脚本自身架构与核心数据结构

输入包括 `spx-info/` 归档、共享 DOT、设备总表、别名和主机接口表。核线依据物理线所属网络，报告同时记录网络和规划规则摘要。

## 4. 核心逻辑与端到端执行流程

定位本项目归档后分配规划线。交换机数据口间的连接只计一次，ETH 管理连接归 ETH。分析器对照邻居和主机证据生成六类明细，回写核线状态。

## 5. 命令行参数、输入源与输出产物契约

可通过 `--archive` 指定批次，`--project-dir` 明确项目。内部刷新使用 `--topology-only`。报告位于 `99-output-p2p/<批次>-spx-topology-validation.xlsx`，回执位于 `99-output-monitor/spectrumX/spx-status/latest-b.json`。

```bash
python3 spectrumX/monitor/post-collect.py --help
```

## 6. 安全边界、幂等性与排障要点

入口通过 [`tools/exec_trace.py`](../../tools/exec_trace.md) 注册周期任务追踪。排查报告未更新时，先核对项目、归档环境和回执的校验状态。没有 SPX 规划时核对工作表前缀和总表网络。重新分配交换机后重算 ETH 和 SPX 两份报告，避免复用旧分类。
