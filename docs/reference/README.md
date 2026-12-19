# 参考索引

## 稳定入口

| 工作 | 入口 |
|---|---|
| 项目创建/激活与 1 秒静态体检 | `DAY0-Prepare/01-a-setup.py`（含 `--validate <project>`） |
| 项目指针撤销 | `DAY0-Prepare/02-unsetup.py` |
| Native/systemd 部署与卸载 | `DAY0-Prepare/11-load.py` / `13-unload.py` |
| Ubuntu 24.04 通用 Docker 部署 | `host-tools/deploy.sh`（`up \| load \| status \| health \| restart \| archive \| unload \| down \| logs`） |
| Native 现场轻量热修 | `tools/hotfix.py` |
| 全局只读状态体检 | `tools/http-doctor.py` |
| 全景项目备份与结项停服封存 | `tools/tar-for-download.py [--stop-services]` / `tools/import-from-download.py` |
| BCM 主机接口增量同步 | `tools/bcm-device-sync.py` / `ethernet/monitor/helper-host-info-collect.py` |
| 三网统一采集与局部重采 | `monitor/collector-cron.py`（含 `ethernet`/`infiniband`/`nvlink` `cron.sh` 转发壳） |
| IB / NVLink 一站式开局与升级 | `infiniband/bringup/bringup.py`、`nvlink/bringup/{initial-setup,upgrade,nmx-setup}/` |
| 在线工单三表同步与状态汇总 | `monitor/issue-tracker/issue-tracker-sync.py` / `switch-status.py` |
| 离线 Python 依赖与 OS 镜像准备 | `infra/deps.py`（支持 `--wheelhouse`） / `tools/os-image-download.py` |
| 只读 ZTP 诊断收集 | `tools/collect-ztp-diagnostics.py` |
| 本地测试治理与公开树审计 | `test_cases/run_related_tests.py` / `test_cases/audit_public_tree.py` |
| VM 只读验收 | `test_cases/run_vm_validation.py` |

完整参数由单一真源词典 `tools/cli_args.py` 统一约束（全部用户入口启用 `allow_abbrev=False`，无 `-v/--verbose`）；操作前先运行 `<script> --help` 或在离线网页 [`user-manual.html`](../../user-manual.html) 搜索参数与错误码。

## 支持平台

- 项目电脑配置准备：Python 3.9～3.13；macOS 不运行 Apache、ISC DHCP 或 systemd。
- Native 管理服务器：受支持 Ubuntu 版本/架构以 `infra/infra-setup.py` 与脚本门禁为准，代码树默认位于 `/home/<operator>/http`。
- 通用 Docker 管理服务器宿主：Linux `amd64` rootful Docker；通用容器镜像固定 Ubuntu 24.04 `linux/amd64`。
- 离线 APT 仓库与本地 Wheelhouse：`apps/ubuntu-24.04/<arch>/` 与 `--wheelhouse <dir>` 须与目标 OS/Python ABI 精确匹配，缺包直接报错绝不静默回连公网。

## 制品身份合同

- **通用容器发布**：根目录 `SHA256SUMS`、完整不可变镜像 `sha256:` ID、宿主项目 UID、双路径 `:ro` 制品挂载与动态 `infra/apache/boundary.py` 摘要逐项校验。
- **离线 APT**：同目录 `.deb`、`Packages`、`Packages.gz`、`repository.meta` 及依赖闭包共同构成可用仓库。
- **ZTP 发布**：parent/child release、输入摘要、DHCP staging、`hostname` / `<12hex_mac>` / `sn-<SN>` YAML、`.id` 侧车（含预期 `mac`/`sn` 与 `yaml_sha256`）和 published marker 必须属于同一代际。
- **下载归档**：`<project>-<YYYYMMDD-HHMMSS>-download.tar.gz` 内置 `archive-manifest.json` 逐文件大小与 SHA-256 清单，导回时由 `import-from-download.py` 逐项复验。

缺少任一身份记录时立即 fail closed 停止，不凭文件名、可变镜像 tag、容器名或最近 `mtime` 猜测等价性。
