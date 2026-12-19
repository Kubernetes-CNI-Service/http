# 验证与验收

不同证据层不能互相冒充。报告结论时应明确写出证据类型、运行平台、源码/制品身份和未覆盖项。

| 证据层 | 能证明 | 不能证明 |
|---|---|---|
| 静态/contract | `cli_args` 参数规范、路径隔离、事务回滚与 fail-closed 分支 | Docker daemon、真实服务或网络可用 |
| mock/workflow | 跨脚本协议、5 输入摘要去重、局部重采展示合并与锁恢复 | 宿主内核挂载、真实进程和物理报文行为 |
| Ubuntu VM | Native systemd / 通用 Docker `deploy.sh` 双路径 `:ro`、Supervisor、HTTP 边界与重启恢复 | 真实交换机硬件 EEPROM/固件与物理 DHCP 广播路径 |
| 物理环境 | host-network DHCP/HTTP、MAC/SN ZTP、NVSW 液冷探针/单层接力与光功率闭环 | 未执行的平台或未保留的证据 |

## 本地发布门禁

开发时先运行变更感知 direct/workflow 测试。正式打包或部署前固定顺序是：

```bash
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --all -v
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --check --require-full
```

本机 macOS 正式 `DAY0-Prepare/11-load.py` 会先只读核对已有证明：当前精确证明有效就复用，没有当前精确证明时才执行一次
全量并复核。分类 suite 和原始 unittest discovery 只用于开发定位，不能替代上述批准门禁。完整规则见
[`test_cases/README.md`](../../test_cases/README.md)。

## 通用 Docker 与 Ubuntu VM 验收边界

至少记录源码 `git rev-parse HEAD`、根目录 `SHA256SUMS`、完整不可变镜像 `sha256:` ID、`host-tools/deploy.sh status --json`（容器 ID、宿主项目 UID、`/srv/http-ztp/{image,firmware}` 与 `/srv/http-ztp/DAY0-Prepare/<project>/{image,firmware}` 双路径内核级 `:ro` 写拒绝证据）、动态 DHCP listener 接口、Supervisor 业务进程、`infra/apache/boundary.py` 公开/拒绝 HTTP 状态码矩阵、宿主 `~/.local/state/http-ztp/docker-load-receipt.json`（`0600`）以及 `deploy.sh restart` / `archive` / `unload` / `down` 前后宿主服务零受影响证据。

Native VM 只读验证器（`test_cases/run_vm_validation.py`）与全局体检工具（`tools/http-doctor.py`）使用边界见 [`test_cases/README.md`](../../test_cases/README.md)。未实际跑过的 Docker/VM 项不得写成 PASS。

## 物理 ZTP、NVSW Bringup 与在线同步验收边界

物理验收还要证明 DHCP DORA 经过预期宿主逻辑接口、Cumulus（ETH vs 独立 SPX）/ NVOS Option 61 分流、纯 `MAC` / 纯 `SN` / `MAC+SN` 双向身份互验与跨代 `.id` `yaml_sha256` 校验、液冷 NVSW（`N5500_LD`）漏液/NMX-C/T/光模块 `Signal` 指标、`<10G` 同机柜单层 SCP 镜像接力、`nmx-setup.py` 控制面收敛以及 `cabletracker-v3.0` 三表无损增量同步。真实环境步骤、风险、清理与证据要求统一登记在 [`REAL_ENVIRONMENT.md`](../../test_cases/REAL_ENVIRONMENT.md)；自动化测试不连接或重置真实交换机。
