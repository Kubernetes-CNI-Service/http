# DAY0-Prepare/devices-classify.py

[脚本索引](../README.md) · [用户手册](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

11-load.py 进入 01-a-setup.py 后先确定本次项目的 P2P，再生成清单和切换项目。手工修改总表后也可独立执行。

## 2. 核心职责、运行环境与适用场景

在工作站或管理服务器上用 Python 3 运行。分类只读取项目输入，无需登录交换机。默认输入为 DAY0-Prepare/activate-project/02-devices_config.csv。

## 3. 脚本自身架构与核心数据结构

保留表头和原字段。eth.csv 包含 eth、eth_spx 和 AIR。spx.csv 包含 spx、spx_leaf、spx_spine，保留原始类型。bcm.csv、minerva.csv 分别仅含 server_bcm、server_minerva。ib.csv 包含 IB 设备与 UFM。nvsw.csv 包含 NVSwitch。显式 eth_jump 在两张管理清单中共享。

## 4. 核心逻辑与端到端执行流程

按主机名、别名和管理端口匹配两端。缺少 NVSwitch 管理行时读机柜模板。只在对应分类表将管理对端标为 eth_jump。初始化可用 --direct-access 指定直连。升级及采集仍直连。

## 5. 命令行参数、输入源与输出产物契约

--input-file 指定总表。--output-types 取 eth、ib、nvsw、bcm、spx、minerva 或逗号分隔的组合。省略时生成全部六张表。输出与总表同目录，.devices-classified.json 记录生成结果摘要。

## 6. 安全边界、幂等性与排障要点

不会改写总表。手工操作范围放在操作目录，勿编辑生成表。旧项目独立清单先备份和核对再迁移。执行追踪使用 exec_trace。升级时先核对原 ethernet/spx-link 中的数据。旧快照按主机所属网络拆分到 ethernet/eth_spx-link/history 与 spectrumX/spx-link/history，保留原始数据。

```bash
python3 -B DAY0-Prepare/devices-classify.py --output-types ib,nvsw
```
