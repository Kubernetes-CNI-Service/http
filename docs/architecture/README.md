# 架构与数据边界

## 一条端到端链路

项目电脑维护受管源码与站点规划输入（`DAY0-Prepare/<project>/`，支持内置模板、Fabric Studio `eth`+`spx` 双网离线引擎或 `import-configs/<net>/` 外部导入）；管理服务器在统一系统部署锁 `/run/http-ztp/deployment.lock` 内完成项目激活、配置生成、parent/child release 校验与服务收敛；交换机凭 `MAC`、硬件 `SN` 或 `MAC+SN` 双向互验经 DHCP/HTTP 获取 bootstrap 与专属配置；`monitor/collector-cron.py` 与 `tools/bcm-device-sync.py` 将设备、主机接口及拓扑校验结果写回项目输出（可选增量同步至在线 Google Sheet 三张业务表）；`tools/tar-for-download.py` / `tools/import-from-download.py` 将完整项目备份与诊断快照安全回流至本地审阅。代码交付与结果回流保持严格单向分离。

## 五类权威对象

| 对象 | 权威位置 | 规则 |
|---|---|---|
| 公共源码 | 受控 Git 工作树 | 必须通过全量测试门禁（`--check --require-full`）；Native 应急微修统一经 `tools/hotfix.py` 备份并原子替换，不由现场下载包反向覆盖 |
| 项目输入 | `DAY0-Prepare/<project>/` | 经 `01-a-setup.py --validate` 与 `11-load.py` 校验后消费；受管脚本目录通过单条 `project-files` 软链只读访问，严禁进入公开 Web 目录 |
| 共享制品 | `image/`、`apps/`、`firmware/` | 以大小、摘要、平台和元数据绑定；通用 Docker 模式下双路径强制内核级 `:ro` 只读挂载 |
| 运行发布 | release manifest、`MAC`/`sn-<SN>`/`latest` 链接与 `.id` 侧车、DHCP staging | 只能由统一事务原子提交；跨代或双键冲突立即拒绝，失败保持旧代际或安全停止状态 |
| 项目证据 | `99-output-*`、`runtime-tree/`、`service-snapshot/` | 统一通过 `tools/tar-for-download.py`（含 `archive-manifest.json` SHA-256 自证）打包备份或结项封存 |

## 两种服务后端

配置生成、`infra/apache/boundary.py` 公开白名单和 release 合同由公共生产代码共享，但服务生命周期只能选择一个后端：

- **Native/systemd**：宿主运行 `DAY0-Prepare/11-load.py`、`13-unload.py`、Apache、ISC DHCP 及以代码树属主 `<operator>` 非 root 身份运行的常驻 worker；日常只读体检使用 `tools/http-doctor.py`，微修使用 `tools/hotfix.py`。
- **通用 Docker 容器（Ubuntu 24.04 `linux/amd64`）**：宿主只运行 `host-tools/deploy.sh`（`up | load | status | health | restart | archive | unload | down | logs`），固定挂载宿主 `<project>` 目录（`<project>/{image,firmware}` 双路径 `:ro` 只读覆盖），容器内由 Supervisor 管理业务服务并由宿主维护 20 行极简 `docker-load-receipt.json` 回执。

同一轮部署不得混用两套生命周期命令。通用容器绝不修改宿主 `/etc/hosts`、NIC/Netplan 或宿主原生服务。详细选择、挂载与迁移规则见[部署模式与受控发布](../deployment/README.md)。

## 身份与发布边界

IP 是传输端点，不是设备或环境身份。Production/AIR 可能复用地址；发布、bootstrap 与采集同时绑定 `--deployment-scope` / `--scope`、全局唯一 `hostname`、`eth0_mac` 与硬件 `sn`（双填强互验，不符报 `IDENTITY_MISMATCH` 零烧写退出）以及发布代际 `yaml_sha256`。HTTP `Alias` 白名单与角色鉴权（`nvis` 读写、`admin` 只读实拒 `POST`）共同收敛控制面边界；Basic HTTP 仅限隔离、ACL 保护的可信管理网，不等同于完成 TLS。
