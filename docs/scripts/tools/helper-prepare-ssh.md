# tools/helper-prepare-ssh.py

[脚本索引](../README.md) · [用户手册](../../../user-manual.html)

## 1. 在整个项目中的位置与上下游关系

在管理服务器手工执行。准备免密后再运行采集或备份。此命令不会自动启动任务。

## 2. 核心职责、运行环境与适用场景

操作账号需有 ssh 和对应私钥。首次安装需要 sshpass。执行前核对活动项目的 mgmt-server.pub 与目标范围。

## 3. 脚本自身架构与核心数据结构

使用 hostname、type、eth0_ip。以太网和跳板使用 cumulus，IB 与 NVSwitch 使用 admin。排除 UFM 与其他服务器。

## 4. 核心逻辑与端到端执行流程

并发检查 BatchMode。未通过的设备按账号提示密码，安装公钥后再次验证。密码从终端读取，经文件描述符交给 sshpass。

## 5. 命令行参数、输入源与输出产物契约

--devices-file 优先于当前目录和 tools/project-files 下的总表。--device-type 取 eth、eth_jump、eth_spx、spx、ib 或 nvl。--devices 支持列表、通配符和编号范围。二者取交集。--jobs 默认 8，--per-device 逐台提示。

## 6. 安全边界、幂等性与排障要点

会更新目标账号的 authorized_keys。已通过的设备不重复安装。失败时核对可达性和登录账号，检查末尾失败清单后再重试。

```bash
python3 -B tools/helper-prepare-ssh.py --device-type ib --devices leaf001
```
