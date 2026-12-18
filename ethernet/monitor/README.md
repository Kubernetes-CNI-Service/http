# 交换机监控采集

本目录是 Ethernet、InfiniBand 和 NVLink 监控共用的采集实现。其他网络目录中的
`cron.sh`、`sw-info.sh` 和 `sw-link.sh` 通常是指向这里的固定软链接。

## 在整体架构中的位置

本目录属于状态采集面：读取 setup 激活的统一设备清单，通过 SSH 在设备侧生成原始信息，再
将带环境和时区元数据的归档交给链路验证器及 `monitor/generate-monitor-html.py`。它不生成 ZTP 配置，也
不决定当前项目；项目、scope 和输出链接由 setup/load 管理。用户操作入口见
根目录 `USER_MANUAL.md`“场景七”。

## 工作流

1. `cron.sh` 根据所在目录选择 `eth.csv`、`ib.csv` 或 `nvsw.csv`。Ethernet 默认先用
   同 IP 设备的实际 hostname 与 eth0 MAC 自动判断当前可达的是 Production 还是 AIR，
   再只读取该环境清单；IP 本身不代表环境。手工运行 `bash cron.sh` 不带环境参数时，若清单只有
   Production 一边或只有 AIR 一边有有效行（hostname 与 eth0_ip 都有值），直接选这一边，日志写
   `[ENV] single valid inventory selected: <prod|air> (单一有效清单选择; …)`；选环境不是身份核验，
   之后每台仍按下面第 2 步核对 hostname / eth0 MAC，不符即拒绝（I-067）。`type` 为空的行同时算两边，
   两边都空、两边都有行但没有同 IP 设备时仍拒绝，提示用 `--prod` / `--air`。worker 总带
   `--prod` / `--air`，显式参数和 YAML 备份（`ztp/backup/yaml-collect.py`）都不走这条规则。Ethernet 清单中
   `eth` 只采集 info；`eth_spx`（inband/OOB）和 `spx`（独立 SPX 网络）同时采集
   info 与 SPX link。AIR 批次还调用 `ztp/tools/dynamic_air_inventory.py`，从当前 AIR JSON 与
   `/var/lib/dhcp/dhcpd.leases` 追加已取得 active lease 的 AIR-only Cumulus 节点；没有租约的
   节点逐台告警、跳过 SSH，但不令整轮静态设备采集失败。Production 批次还调用
   `ztp/tools/dhcp_runtime_inventory.py`（`--prod`、`--type ethernet` 或自动识别为 Production
   的整环境采集），只把 DHCP 事件已识别为 `platform=cumulus`、具有
   `active/observed` lease 和有效 IP、且 MAC 尚未绑定到项目清单的设备加入 ETH info 采集。
   临时稳定名为 `DISCOVERED-CUMULUS-<完整12位MAC大写>`；它们不会加入 SPX。平台为 `nvos`
   或 `unknown` 的租约不会误入 Cumulus collector。尚未完成 bootstrap 的设备 hostname 可能
   仍为 `cumulus`；采集器必须先严格匹配 DHCP chaddr/远端 eth0 MAC，匹配后才允许 hostname
   处于过渡状态，普通静态设备仍要求 hostname 完全一致。
2. 验证 SSH 公钥登录，必要时在交互模式下使用密码安装共享公钥（owner 2026-10-21）。
   - 先用部署服务器公钥登录；失败时按设备类型提示「Ethernet 交换机 / InfiniBand 交换机 /
     NVLink 交换机 / UFM 服务器 <用户> 密码 (attempt N/3)」，登录后部署公钥。
   - 同一步用管理口 MAC 核对身份：交换机远端 `eth0` 的 MAC 必须等于清单的 `eth0_mac`；
     UFM 的管理口 MAC 必须出现在该设备上。`eth0_mac` 认冒号、短横线、点分、无分隔和大小写混合的写法，
     与 `tools/device_identity.py` 同一规则（I-018，共用夹具 `test_cases/fixtures/mac_spellings.tsv`）；
     有值但认不出时报 `[KEY][ETH0-MAC-INVALID]`，在任何 ssh 之前拒绝该设备。清单没有 MAC（空或 NA）时
     退回 hostname 核对，两边都只比短名（第一个「.」之前、不分大小写，I-007 规则 4、6，v3.1.7 起）；
     不符就跳过该设备。身份不符的标签是 `[KEY][IDENTITY-MISMATCH]`。
   - 汇总日志和结果 JSON 的 `failed_devices[].reason` 写每台的具体原因：`hostname identity mismatch`、
     `management MAC identity mismatch`、`eth0_mac not recognised`、`authentication rejected`、
     `SSH transport or remote preparation failed` 等（I-018）。
3. 把采集脚本复制到设备并异步执行；下发脚本的 scp 只丢掉进度条，出错信息照常输出（I-018）。设备端脚本把临时文件写在输出目录 `./monitor/` 下的
   隐藏目录（`.sw-info.XXXXXX`、`.sw-link.XXXXXX`、`.ufm-info.XXXXXX`）里，写完后在同一文件系统内
   `mv` 成 `.info`/`.link`，因此文件一出现就是完整的；`.info` 结尾还有 `# Collect complete`。
   未知平台、非法 hostname 或 NVLink 没有可解析端口时不会发布空快照，也不会留下空的 `./monitor/`。
4. 取回（`retrieve_when_ready`，owner 2026-10-21 统一）：触发后先等 `RETRIEVE_FIRST_WAIT=60` 秒，
   再每 `RETRIEVE_POLL=5` 秒检查一次，哪台的文件出现就取回哪台，直到各阶段原有上限
   （info 120 秒、IB/NV link 180 秒、SPX 300 秒）。UFM 的 ibdiagnet/iblinkinfo 单独一组：启动后 5 分钟
   第一次检查，之后每 30 秒一次，最长 17 分钟（owner 2026-10-22）。部署服务器侧也先写到目标目录下的隐藏子目录，
   `.info` 核对 `# Collect complete` 后再改名。到上限仍没有完整文件的设备从本轮剔除并记录，
   其余设备不受影响。之后写入带时区的 `collection.json`，归档为含 `-prod` 或 `-air` 环境后缀的时间戳文件。
5. Ethernet info 归档成功后，`post-collect.py` 把本轮归档作为明确的 `--archive` 输入，
   AIR 明确使用当前 P2P 的 `*-air.dot`，Production 使用 `*-lldpq.dot`，调用 LLDP analyzer
   生成同名 `*-ethernet-topology-validation.xlsx`，再按本轮
   AIR/Production scope 刷新 `monitor.html`。它不会按目录中的“最新文件”猜测输入。
6. IB 车道（`infiniband/monitor/cron.sh`）同时采集清单中 `type=server_ufm` 的 UFM
   （`ufm-info.sh` 与 IB `sw-info.sh` 并行，`ufm-ibdiagnet.sh` 与 IB `sw-link.sh` 并行，HA 状态经 VIP
   在主机上采集）。ibdiagnet、iblinkinfo 在 UFM 的 `ufm` 容器里执行；UFM 直接安装（没有 `ufm` 容器）时
   在宿主执行，两种都先用 `/opt/ufm/opensm` 下的固定路径，没有再按 PATH（R-037）。UFM 结果与交换机结果隔离：UFM 的问题只记日志，最后一行为
   `cron finish with UFM warnings`，退出码和机器结果不变；同时有设备警告时最后一行为
   `cron finish with device warnings and UFM warnings`，两个出错结尾（`cron finish with errors`、
   `cron finish: every selected device failed`）在 UFM 有问题时也带 ` and UFM warnings`（I-018）。
   公钥准备把全部 UFM 都拒掉时，这一轮仍写一份 `skipped` 运行记录
   （`ufm-ibdiagnet/<run-id>.ufm-run.json`），`reason` 写各台的具体原因。详见 `infiniband/monitor/UFM-MONITOR.md`。
7. IB 链路校验闭环（owner 2026-10-21，参考 Ethernet）：本轮从 UFM 取回 ibdiagnet 归档
   （或降级时的 iblinkinfo 日志）后，`infiniband/monitor/post-collect.py` 用这个确切文件和当前 P2P 的
   `<p2p>-cvt.xlsx` 调用 `tools/ibdiagnet-analyze-tool/analyze.py`，生成
   `<run-id>_<节点>-{ibdiagnet|iblinkinfo}-topology-validation.xlsx`，页面的 IB Link Validation 读取它。
   报告必须带有指向本轮输入和 CVT 的 provenance，旁边再写一份收据。分析失败只算 UFM 告警。
   ibdiagnet 连续失败 3 次后改采 iblinkinfo，每 6 轮再试一次 ibdiagnet（owner 2026-10-22）。
8. 只要本轮采到了任何数据（info/link 归档或 UFM 数据），就刷新 `monitor.html`，不要求整轮成功
   （owner 2026-10-21）。IB/NVLink 的 info 归档以及 SPX/IB/NVLink link CSV 是统一页面的直接输入。
9. 清理超出保留期的数据（v3.1.17 E1 N24：采集历史默认保留 8 个 UTC 日历天以覆盖完整 168h / 7 天基准比较窗口，当天散放、此前 7 天按天打包为 `YYYYMMDD-daily.tar.gz`，链路 CSV 在保留期内保持散放供页面差值读取并受容量上限保护，页面 10 分钟刷新周期不改变后台采集频率或保留计算；由 `tools/collection_archive.py` 处理，数据目录可以是链接）。`cronjob.log` 到 10 MB 压缩，
   最多 7 个：cron.sh 每轮末尾轮转它；worker（页面的信息收集、持续收集）持有本 lane 的 `cron.lock` 时
   也把 cron.sh 的输出追加进来，追加后由 worker 用同一模块轮转（谁写谁转，I-053）。
   本 lane 的采集锁被占用时（上一轮还在跑），日志写明后本轮跳过。Ethernet 归档在持有采集锁时将本轮
   不可变 `planned_devices` 名单、环境、`subset`/`partial`/`planned_count`/`failed_count` 直接写入
   `collection.json`（全失败无归档时在 `eth-status/plans/` 写持久副本），有归档时由后台单实例
   `post-collect.py` 唯一发布状态并在确认接收快照后即释放采集锁；局部（`subset`）或部分失败（`partial`）
   轮次不更新自动别名、不覆盖正式全网 `latest-b.json` 同步指针（仅写独立诊断回执 `latest-diag-b.json`）。

## 文件

- `cron.sh`：调度、并发 SSH/SCP、归档和保留期清理。
- `post-collect.py`：Ethernet 采集闭环；只分析 `cron.sh` 本轮刚发布的归档，确认 XLSX
  已实际更新后才刷新 HTML。分析器返回 `1` 表示报告中存在链路不匹配，仍会刷新页面；
  分析器/依赖异常、报告未发布或 HTML 生成失败才使 cron 返回非零。
- `infiniband/monitor/post-collect.py`（真实文件，不是链接）：IB 链路校验闭环。
  - 只接受本轮的 `<run-id>_<节点>_ibdiagnet2.tgz` 或 `<run-id>_<节点>_iblinkinfo.log`；
  - 选当前 P2P 的 CVT，调用 ibdiagnet 分析器，用报告的 provenance 确认它属于本轮输入和 CVT，再写收据；
  - 不刷新 HTML，由 `cron.sh` 随后统一刷新。
- `infiniband/monitor/ufm-info.sh`、`ufm-ibdiagnet.sh`、`UFM-MONITOR.md`：UFM 采集脚本与需求、流程、交接文档。
- `sw-info.sh`：采集平台、温度、接口和协议状态，输出 `<hostname>.info`。
- `sw-link.sh`：采集 SPX/IB/NVLink 链路，输出 `<hostname>.link`。SPX 的
  `Oper-Status` 取自 `nv show interface` 的 `Oper Status` 列，而不是
  `Admin Status`；因此管理状态为 `up`、物理链路为 `down` 时会正确记录为
  `down`。
- `eth.csv`：由 `DAY0-Prepare/01-a-setup.py` 建立的 Production 设备清单链接。
- `eth.csv` 同时包含 Production 与 AIR；`--type` 根据统一清单的 type 过滤环境。
- `DHCP_LEASES_FILE`：测试或非标准 ISC 路径时可覆盖 ISC lease 文件；AIR 动态设备和
  Production 未绑定设备发现都会读取它。
- `DHCP_RUNTIME_LOG_FILE`：测试或非标准日志路径时，指定包含 `ZTP_DHCP_EVENT_V1` 的单个
  DHCP 日志；未设置时 Production runtime resolver 读取标准 syslog/daemon.log 并补读
  `isc-dhcp-server` journal。
- `eth-info/`、`spx-link/`、`cronjob.log`：项目专属输出链接。
- `helper-info-collect.py`：三个目录各一个链接，指向 `tools/helper-info-collect.py`（采集项在 `tools/` 下
  同名的 `.sh`）；人工临时采集，见下文「人工临时采集」。

## 运行

```bash
bash cron.sh
```

setup 和 load 都**不安装 crontab**。周期采集由页面上的「持续采集」控制（switch-collection worker，
10–240 分钟一轮，worker 或 load 重启后需要重新开启）。需要额外的 crontab 时手工添加，例如：

```cron
0 * * * * bash /var/www/html/ethernet/monitor/cron.sh >> /var/www/html/ethernet/monitor/cronjob.log 2>&1
```

### 运行身份（v3.1.2 起，K4 之前）

有当前项目（`DAY0-Prepare/activate-project`）时，`cron.sh` 先认操作员：操作员是项目目录的属主（规则在
`tools/operator_identity.py`），然后按谁在运行处理：

| 谁在运行 | 怎么处理 |
|---|---|
| 操作员本人（不加 sudo） | 采集照常；ETH post-collect 和页面刷新经 sudo 完成，需要密码时在终端提示，没有终端时打出要执行的命令（R-038，v3.1.6 起；代码树属于 root，`monitor.html` 的刷新含 Ethernet 的 `post-collect.py`，它分析之后刷新页面） |
| 其他普通用户 | 拒绝，提示项目属于谁、当前是谁 |
| root 在终端里直接运行；`sudo bash cron.sh` | 建临时文件和加锁之前，用 `runuser -u <操作员>` 以操作员身份重新执行（环境只保留 `PATH`、`LANG`、`LC_ALL`、`TERM`，`HOME` 取操作员的家目录），之后同第一行：ETH post-collect 和页面刷新经 sudo 完成（同一终端的 sudo 时效内通常不再要密码；没有 sudo 权限时按「未通过」处理并打出命令） |
| switch-collection worker、`12-ztp-monitor` 起的（load 以 root 启动它们，它们设置「由 root 父进程启动」标记 `HTTP_ZTP_ROOT_PARENT`）；root 的 crontab（没有 `SUDO_USER`、标准输入不是终端） | 仍以 root 运行；登录交换机时先用操作员的 `~/.ssh/id_ed25519`，root 自己的 key 作后备 |

- 每次运行在 stderr 打印一行 `[IDENTITY] 操作员：…；当前：…`。
- 没有当前项目时不认操作员，照原样运行。Docker 容器里（`HTTP_ZTP_RUNTIME_BACKEND=supervisor` 或设了
  `HTTP_ZTP_ASKPASS_TMPDIR`）也不做身份处理，与 v3.1.1 相同：以 root 运行、用 `/root/.ssh`，项目属主的 uid
  不在容器的 passwd 里也照常采集。
- 操作员模块载入失败（例如 PyYAML 坏了）时打印一行 `[IDENTITY] WARN`，本次不核对身份、不降权，照原方式采集；
  指针存在但无效时报错退出。
- 采集锁 `cron.lock` 在代码树里，由 load 预先建好并交给操作员；打不开时提示「无法打开采集锁 <路径>：<原因>」，
  不再说「上一轮采集仍在运行」。
- 代码树里的 `cron.sh-<时间>.log` 写不了时只输出到终端。
- 上面的 crontab 示例放进操作员自己的 crontab 时：操作员有免密 sudo 时刷新页面，否则只采集并在日志里留要执行的命令；
  放进 root 的 crontab 时以 root 运行，并刷新页面。
- 经 sudo 的那一步（R-038，v3.1.6 指导 8.24）：只在上表第一、三行（操作员身份只采集）时发生，root、worker、
  `12-ztp-monitor`、root 的 crontab、没有当前项目和 Docker 容器都不调用 sudo。只运行代码树里的两个程序（Ethernet 的
  `post-collect.py`、`monitor/generate-monitor-html.py`），参数只有本轮的归档和环境；程序的真实路径在项目目录里或代码树之外时
  拒绝。命令是 `sudo -n -- python3 -B <程序> <参数>`；只有 sudo 自己说要密码时才在终端用 `sudo -v` 提示一次，再执行一次；
  没有终端时不等待，日志打出 `[ROOT-STEP] 需要 sudo 密码但没有终端：monitor.html 未刷新；请执行：sudo python3 -B …`；
  密码被拒或取消时打出「未刷新（sudo 未通过）」。这两种都不影响采集产物和退出码；程序本身失败时与 root 运行同样报错、
  算本轮失败，不重试。

### load 之后的自动链路（owner 2026-10-23）

`DAY0-Prepare/11-load.py` 成功后，ZTP 后台监控（`12-ztp-monitor.py`）每轮刷新 `monitor.html`。
每个采集类型（air-ethernet、prod-ethernet、prod-infiniband、prod-nvlink）的 ZTP 设备全部达到 100% 时，
监控自动交接一次「采集 → 分析 → 页面」：

| 运行环境 | 交接方式 | 包含 |
|---|---|---|
| 本机（native） | `--collect-on-complete`：直接运行对应的 `cron.sh` | 采集；ETH 由 `post-collect.py` 做 LLDP 分析；IB 由 `infiniband/monitor/post-collect.py` 做链路校验（需要 CVT 和 UFM）；刷新页面 |
| Docker | `--request-collection-on-complete`：向 switch-collection worker 写一个与页面「采集」按钮相同的请求，并等待这一轮结束 | worker 按自己的 scope 跑通道（ETH、IB 加 UFM、NVL）；Production 只跑清单里有设备的通道，没有这类设备的通道记 `no_devices`、worker 日志写一行 `[SKIP] <通道>: 清单里没有这类设备`，不算失败（I-052）；完成分析、刷新页面、Issue Tracker 发布 |

- 交接成功的完成轮次会被记住，单独重启监控不会重复采集。**每次 load 成功都会清除这份记录**，
  所以重新 load 之后，已经达到 100% 的类型会立即再采集一轮，未达到的在达到时采集。
- 交接失败（采集出错、worker 正忙、超时）只重试该类型；Docker 下未被处理的请求保留在请求文件中。
- IB 链路校验需要 load 生成的 CVT（`99-output-p2p/` 下与当前 `p2p.xlsx` 同名的 `<名>-cvt.xlsx`，非 air 且含 `ib` 设备时生成）和
  `servers.ufm.vip`；缺少时采集照常，分析记为 UFM 警告。
- 采集 worker（v3.1.2，I-028）：Native 管理服务器上，非 `--dry-run` 的 load 总会启动 switch-collection worker，
  不要求项目启用 ZTP、DHCP 或 HTTP。worker 的 `--scope` 取部署范围：`--prod`/`--air`（含 `--mini`）直接使用；
  默认双环境时用 `--ztp-monitor-scope air|prod`，没有给出时在交互终端问一次（同时启动 ZTP 监控时共用这次回答），
  非交互终端不启动 worker 并打印 WARN，加 `--prod`、`--air` 或 `--ztp-monitor-scope` 重新 load 即可。worker 起来时
  请求是 `idle`，load 之后不会自动采集。页面控制端点（CGI、control auth）只在启用 HTTP 时安装；没有 HTTP 时页面
  不可用，由 root 写请求文件触发一轮：`echo collect | sudo tee /var/www/html/monitor/status/switch-collection.request >/dev/null`
  （即下表「页面按钮等价操作」）。Docker 部署不变，worker 仍随 ZTP 监控启动。

### 单独运行每一步

| 步骤 | 命令 | 说明 |
|---|---|---|
| 采集 | `bash ethernet/monitor/cron.sh --air\|--prod`；`bash infiniband/monitor/cron.sh [--type ib\|server_ufm]`；`bash nvlink/monitor/cron.sh` | 会连接交换机、修改其 `authorized_keys`；`--wait-lock` 等待其他采集；`--devices <名单>` 只采名单里的设备 |
| ETH 分析 | `python3 ethernet/monitor/post-collect.py --archive <归档> --environment air\|prod` | LLDP 分析后刷新页面 |
| IB 分析 | `python3 infiniband/monitor/post-collect.py [--archive <ibdiagnet 或 iblinkinfo 文件>]` | 不带参数时取最新的一份 |
| CVT | `python3 ztp/config/nvos/template/P2P/p2p-to-validation.py` | load 时自动生成；可单独重建 |
| 归档清理 | `python3 tools/collection_archive.py [--retain-days N] <目录>...` | cron.sh 每轮末尾自动运行 |
| 页面 | `python3 monitor/generate-monitor-html.py [--type all\|prod\|air]` | |
| ZTP 状态（只读） | `python3 DAY0-Prepare/12-ztp-monitor.py <项目> --offline --no-ssh` | 不连设备 |
| 页面按钮等价操作 | 向 `monitor/status/switch-collection.request` 写入 `collect` | worker 认领后跑一轮 |

受管父进程直接采集交换机时，可传 `--credentials-fd N`。N 是父进程传给子进程的匿名管道读端编号（至少 3），不是口令或文件名。cron 读一次含 `switch_password` 的 JSON 后关闭管道；仍先试公钥，仅在认证被明确拒绝时使用传入的口令，不再提示。手工运行不必加这个选项：有终端时仍走原有共享提示，无终端时被拒设备仍记为不可用。不要把口令放进命令行、环境变量或 crontab。

此选项仅用于 Native 直连采集。请由已选定的项目操作员或既有受管 root 父进程启动；若还需切换到项目属主，脚本会以状态码 2 拒绝。Docker/supervisor worker 也不接受此选项，请沿用上表的采集请求方式。

首次在管理服务器启用 Ethernet 验证前，安装报表生成器依赖（infra 通常已完成）：

```bash
sudo apt-get install python3-xlsxwriter
```

闭环成功后，本轮归档、validation XLSX 和 `monitor.html` 会在同一次 cron 日志中依次出现；
任一步失败均以 `[ETH-CLOSED-LOOP] ERROR` 记录并返回非零，不会静默保留旧页面作为本轮结果。

### 人工临时采集：`helper-info-collect.py`（owner 2026-11-20，R-041）

排查、升级前核对版本、核对 eth0 MAC 等临时需要时，用这个辅助脚本从交换机同步取回信息。它不进
监控页面，`sw-info.sh`、`cron.sh` 和页面都不因它改变：`sw-info.sh` 由 cron/worker 定时采集、整个脚本
发到交换机后台运行再取回 `.info` 喂页面，登录后按 `nv show platform` 定类型；本脚本只做人工临时
采集，按清单的 `type` 定类型，可挑项、可自加项。两边的命令列表各自维护。

在入口目录里运行（清单从当前目录读）：

```bash
cd infiniband/monitor                     # 或 ethernet/monitor、nvlink/monitor
python3 helper-info-collect.py --list     # 列出全部组和项，不写任何文件
python3 helper-info-collect.py identity   # 整组；identity.eth0-mac 与清单 eth0_mac 比对
python3 helper-info-collect.py version.ssd,health.system --devices 'leaf[001-004]'
python3 helper-info-collect.py --commands "nv show system" --type ib
python3 helper-info-collect.py --full --all     # 全量只读样本：每台按类型跑对应的 full-* 组
```

- 采集项：`tools/` 下与程序同名的 `.sh`，两级分组：`#@group <组> <说明>` 开组，`#@item <项> <说明>` 开项，
  下面的命令到下一个 `#@item`/`#@group` 为止；可选 `#@family ib,nvl`（只在这些设备族上跑，其他记
  SKIPPED）、`#@pick <正则>`（汇总里显示的值）、`#@compare <清单列> <mac|text>`（与清单那一列比对，MAC
  多种写法规整后比）、`#@type <CSV 类型,…>`（只在这些清单类型上跑；与 `#@family` 任一命中即跑）、
  `#@timeout <秒>`（这一项自己的超时）、`#@origin <文件:函数>`（full 项的出处，可多行；自加的写
  `#@origin none <理由>`）、`#@meta model|os_version <正则>`（full 项从输出抽型号、版本写进 meta.json）。
  现有 9 组 30 项，另有 6 组 full 项（131 项，见下），用户可按同样格式自加。每次只把选中的项拼起来经
  `ssh … bash -s` 发到设备上执行，设备上不留文件；`.sh` 本身不单独运行（`--help` 只打印说明）。
  位置参数写 `组` 或 `组.项`，逗号分隔；`--commands "命令行"` 可写多次，每条作为 `cmd.1`、`cmd.2`… 在每台
  设备上照原样执行，可单独用，也可与组/项一起用；命令以登录用户身份执行，是否只读由操作员负责。
- 清单与设备：默认当前目录的族清单（`ethernet` → `eth.csv`，`infiniband` → `ib.csv`，`nvlink` → `nvsw.csv`），
  没有就用 `02-devices_config.csv`，`--csv` 可指定；主机名重复只取第一行，`#` 开头的行跳过。默认选本族
  类型（eth：eth、eth_spx、spx、air；ib：ib；nvl：nvl），`--type` 另指定；`--devices` 与其他脚本同一写法
  （逗号名单、`*`、`leaf[001-039]`、`pod[a-d]`，写错或有一项没匹配上即用法错误退出 2）；`--all` 选清单里
  所有行，含 server_ufm 等非交换机行。先按 `--type`/`--all` 定范围，再按 `--devices` 选。
- 登录：用户默认 eth 为 cumulus、ib/nvl 为 admin、eth_jump 为 cumulus（Cumulus 跳板，04 Q-150）、其他类型为
  root（与 cron.sh 登 UFM 一致），`--user` 可改；
  地址用清单的 eth0_ip，没有就用主机名。先用密钥；某类型有设备因认证被拒，就对这一类型问一次密码，只
  重试被拒的设备，连不上的不问。密码经 0700 临时目录里的 SSH_ASKPASS 交给 ssh，用完即删，不写日志。
  并发 `--jobs`（默认 16）；ssh 带 `ServerAliveInterval=15`、`ServerAliveCountMax=4`，网络半断的设备约 60 秒
  判为断开。
- 条目互不影响（owner 04 Q-151「对了，任何类型设备的信息采集和任何命令的采集都不能互相影响，这个要确认」，
  full、非 full 与 `--commands` 一样）：每项的 stdin 是 /dev/null（读 stdin 的命令只读到结尾，不会吞掉后面的
  项）；每项在自己的进程组里、有自己的超时（`#@timeout`，没写取 `--timeout`，都没给时 full 项 60 秒、其他项
  与 `--commands` 120 秒），超时记 rc 124（.csv 的 detail 写超时秒数），下一项照常执行；这一项留下的后台
  进程随后被清理；`exit`、`cd`、`export`、`set -e` 不带到下一项；输出末尾没有换行也不会与下一项粘在一起。
  `--timeout` 是未注明超时的条目的默认秒数（须为正整数）。每台的上限是发给它的各项超时之和加 30 秒；
  若显式给的 `--timeout` 更长，就取该值。例如，唯一条目注明 300 秒、命令行给 `--timeout 600` 时，
  条目仍限 300 秒，整台上限为 600 秒。设备之间本来就各自一条 ssh、各自超时，一台挂住或一类认证失败不影响
  别的设备。已知限制：非 full 项与 `--commands` 里的 `kill`、`pkill`、`killall` 可能杀掉这台的外层 shell，
  使后面的项丢失（full 项由只读检查禁止）；设备上没有可用的 `timeout` 时各项不限时、只受整台上限约束，
  `.log` 记一行、结尾提示、full 的 meta.json 记 `item_timeout: unavailable`；既没有 `setsid` 也没有 GNU
  `timeout` 时残留的后台进程清理不了。
- 结果：写到入口目录下的 `99-output-info` 链接，第一次运行时自动建，指向
  `DAY0-Prepare/activate-project/99-output-info`（目录不在就建，切换项目后同样在新项目里建）。每次运行
  `info-<YYYYMMDD-HHMMSS>-<选项>/<主机>.out`（每项一段，带说明和退出码）、`info-….csv`（hostname、type、
  target、item、rc、status、value、expected、compare、detail；默认最后打印到屏幕，`--quiet` 不打印）、
  `info-….log`（选中的命令、登录方式、耗时、ssh 错误）。status 为 OK、RC_NONZERO、CUT（超时或断开）、
  SKIPPED、FAILED（没登上或没有输出）；有 FAILED 或 CUT 时退出 1。
- 运行身份：必须是 `activate-project` 指向的项目目录的属主，否则报错退出，不要用 sudo（整棵目录归 root
  的服务器上用 root 运行仍允许）。
- 全量样本 `--full`（04 Q-149）：为以后页面展示与取值留真机样例。`.sh` 里每种设备类型一组 full 项：
  `full-eth`（eth、eth_spx、spx、air）、`full-eth_jump`、`full-ib`、`full-nvl`、`full-ufm`（server_ufm）、
  `full-server`（server、server_mgmt；默认 root，可用 `--user` 改为操作员），列出该类设备上可采的全部只读
  命令（生产采集命令管道的第一段，`#@origin` 指到出处；逐口命令只抽 up 的前 4 口加非 up 的前 4 口）。
  `--full` 选全部 full 组，也可以位置参数只选某个 full 组或项；`--type`、`--all`、`--devices` 照旧，每台
  只发它适用的项。full 项不能与非 full 项或 `--commands` 混用（用法错误，退出 2）。载入时 full 项要过只读
  检查（`.py` 里的规则表：nv 只许 show 与 config show/diff/history，禁 systemctl 写操作、写文件的重定向、
  rm/mv/cp/tee、kill、后台 `&`、scp/ssh/wget、eval/bash -c、改主机名、sysctl -w、modprobe、防火墙改动（含
  iptables-restore）、ifconfig/route 改动、vtysh 写配置与 -b/-f、chattr、busybox、带参数的 mount、umount、
  python -m 与执行脚本文件等；规则版本记进 meta.json），任一项违规整次不运行、不登录任何设备、
  不建目录，退出 2；这是防误写的护栏，不是沙箱，自加命令的有效与安全由用户负责。不放进 full 的生产命令
  （ibdiagnet、mst start、ha_check_script 等）和理由写在 `.sh` 的注释里。
  结果在 `99-output-info/full-<YYYYMMDD-HHMMSS>-<范围>/`：每台一个 `<主机>.out`（只含发给它的项，每段是
  命令原样输出）加一份 `meta.json`（工具版本与哈希、选择、清单哈希、只读检查的规则版本、每台的类型、
  登录用户、型号与系统版本、每项的命令原文、退出码、设备时钟、字节数、sha256 与在 `.out` 里的行区间；
  设备输出有不是 UTF-8 的字节时换成 U+FFFD、这台记 `decoded_lossy: true`，其段不再是设备原字节）；
  `<范围>` 是 `all`、`--type` 的值（逗号换成 `+`）或本族默认类型，带 `--devices` 时加 `-dev`；同级的
  `.csv`、`.log` 照旧。原始样本含口令哈希、密钥与公钥（`nv config show`、`-o commands`、startup.yaml、
  applied-config、authorized_keys、netplan），只留在项目的 `99-output-info`；取回用 `tar-for-download`
  的默认项目包，要放进 test_cases 前须先脱敏并过私有扫描与公开审计。在 UFM 上跑时避开 cron 的
  ibdiagnet 运行窗口（同时跑 iblinkinfo 多占资源）。
- Ethernet、InfiniBand、NVLink 三个监控入口下的 `99-output-info` 是本机运行时链接。
  full 开始前会核对入口链接确实指向当前活动项目，并拒绝项目内再次重定向的输出目录；
  遇到此错误请核对活动项目和链接，不要以 sudo 或写进其他项目的方式绕过。
  代码上传包和 `sync-code` 按这三个确切路径排除，不必在打包前手工移走链接。
  这条规则不放宽其他归档成员或符号链接的部署校验。

## 安全边界

- 逐项超时会清理该条目原进程组；命令主动用 `setsid` 或 `systemd-run` 脱组后不受它管理。不要给采集条目添加这类后台任务。

- 脚本会连接并修改交换机的 `authorized_keys` 和远端监控目录。
- 设备 CSV 应视为受信任配置，hostname 和管理 IP 必须先做严格格式校验。
- 首次部署先手工执行，确认 SSH 用户、公钥、目录和等待时间后再加入 cron。

## 内部架构与数据契约

`cron.sh` 是控制面，三个采集脚本/模式是数据面，`post-collect.py` 是 Ethernet 派生数据发布面。
控制面先把统一 CSV 拆成临时 host 文件，
对 hostname/IP 做字符校验，再通过有限并发的 SSH/SCP job 执行。SSH 准备会区分认证拒绝与
网络不可达：只有 `Permission denied` 类错误才提示共享密码；无路由、超时或拒绝连接的设备
从本轮临时清单移除，其余可达设备继续采集。取回阶段到上限仍没有完整文件的设备同样从临时清单
剔除并记录，其余设备照常归档；完整项目清单不会被修改，页面会把本轮未采集设备显示为 Missing。
页面触发的自动采集（worker 冻结目标计划）与手工运行走同一套阶段；目标计划自 2026-10-21 起
为 6 个键 `{eth, spx, ib, nv, dynamic_identities, ufm}`，`ufm` 只在 infiniband 槽位非空。Ethernet AIR 批次使用
`YYYYMMDD-HHMM-air.tar.gz`，Production 使用 `YYYYMMDD-HHMM-prod.tar.gz`；SPX/IB/NVL 链路
CSV 使用 UTC 文件名，页面显示时转换为本地时区。

AIR-only 动态节点不写回 `eth.csv`：AIR JSON 的 hostname/eth0 MAC 是身份权威，active lease
只是本轮传输地址。load 会为它生成“effective default + AIR hostname”的 baseline YAML 和
完整 12 位 MAC 链接；已解析节点进入与普通 AIR Ethernet 相同的 key/SSH/采集闭环，未解析
节点仍由 HTML 生成器以 Missing 占位显示在 AIR“其他”类，避免因为暂时没有 IP 而从页面消失。
bootstrap 成功后 hostname 应为 AIR JSON hostname；在 bootstrap 尚未完成的过渡窗口才可暂时
看到 `cumulus`。SSH 准备阶段读取 `/sys/class/net/eth0/address`，只有它与 AIR JSON 的权威
MAC 完全一致才放宽 hostname 门禁。MAC 不一致时立即拒绝目标，不能通过可达 IP 或临时
hostname 猜测设备身份。
节点后来进入完整静态 AIR 清单时，resolver 按 hostname/MAC 消除旧动态别名。若它仍持有与
计划地址不同的 active lease，本轮采集临时使用该 lease，但输出仍写在静态 canonical hostname
下；实际设备 MAC 必须匹配。lease 消失后自动恢复清单 eth0_ip，不修改 `eth.csv`。

SSH 准备 worker 使用 `ssh -n` 与 host-list 标准输入隔离。该选项不能删除：worker 从
`while read` 循环启动时，未隔离的 OpenSSH 可能吞掉下一条设备记录，表现为清单数量正确，
但某台设备既没有成功日志也没有失败日志，并从归档中消失。

Ethernet 连接目标按 `eth0_ip → 同网段 SVI` 排序。生成临时 host-list 时，脚本从每个
Production 行的重复 EVPN 字段组中寻找与 eth0 使用相同 IP 子网的 `svi_ip`；统一清单末尾的
AIR 行继承共享 eth0 IP 的 Production 备选地址。只有 eth0 失败才尝试 SVI，连接成功后仍严格
核对实际 hostname；备选地址返回其他设备身份时立即拒绝，不会采集错误设备。

`sw-info.sh` 根据 `nv show platform` 的 system-type 选择 ETH、IB 或 NVLink 专属命令。
`VX` 作为虚拟 Ethernet 交换机，按 ETH 规则采集和解析接口、BGP、CPU、内存及磁盘信息。
其 `nv show system health` 结果保持原值，即虚拟硬件服务使其返回 `Not OK` 时页面仍如实显示；
VX 不支持 SPX 链路命令，因此仍会从 `sw-link.sh` 采集目标中跳过。
ETH 专属采集还包含 `clagctl` 和 `nv show evpn multihoming esi`，供 Switch Status 在 BGP 后
分别汇总 MLAG 与 EVPN multihoming bond。EVPN-only 设备出现
`Unable to communicate with clagd`、或未配置 ESI 时出现 `No Data`，都表示该机制未使用，页面
显示 `—` 而不是采集失败；旧归档没有这两个 section 时也保持兼容。
命令输出都有 `# Execute Command:` 分节，`generate-monitor-html.py` 按该稳定边界解析。采集头
包含 hostname、switch type 和本机时间；`timedatectl` 提供时区解释依据。
CPU 使用 `top -bn2 -d 1` 的第二个样本；页面的 Disk Use 过滤
`/dev/loop*`、tmpfs、devtmpfs、`/mnt/cl-etc` 和 `/mnt/cl-system-2` 等虚拟或
系统内部挂载。

`sw-link.sh` 使用 `/tmp` 锁防止同设备重入，在临时目录生成完整 CSV 后 `mv` 发布。SPX、IB、
NVLink 分别有固定表头；修改字段时必须同步 monitor 的行规范化、watch fields 和测试。六类批次
归档名都以 UTC 生成，CSV 中 AIR 行即使排在共用地址的 Production 行之前，也会在完整扫描后
继承同网段 SVI，不再依赖人工行顺序。

三个平台的 CSV 列名仍是 `Effective-Error`，解析设备输出中的复数 `effective-errors`。
IB 的 QP1 Receive、Transmit 保持分列且顺序不变；SPX 的 IPv4/IPv6 Summary 不算 LLDP，
没有邻居时 Peer 两列留空，PFC 仍取 QoS Port Statistics 的 Pause Frames。
IB 和 NVLink 的采集入口是上述 Ethernet 脚本的发布别名。NVLink 的端口名使用 `acp`、
Type 为 `nvl`，已有 ASIC 信息由 `nv show ib device` 采集，不增加卡片栏目。
NVLink Link 表关注 Effective-Error、Link-Downed、QP1-Drops，沿用原快照选择和保留策略。

普通 ETH/IB/NVL 设备的列表只有解析后的 `ok` 显示 `OK`，其余均显示
`NOT OK`；这是显示标签，不改变采集原值、配色、未采集状态或告警口径。UFM 不适用
此标签规则。PSU 仅在同设备本行 Model、Serial 都是 N/A 且另一 PSU 有至少一个真实
身份字段时判 absent；全 N/A 仍按原 State，风扇或硬件元数据不能证明 PSU 存在。
IB `swNpN` 和 NVLink `acpN` 接口只有 State up 且 Active 才计 Up，其余有效接口计入
“Down接口”。总数完整，名称最多显示 20 个并提示剩余数。固件列表保留 Actual FW 整列；
只有 BIOS 的 Not Specified 显示 NA。不为显示旧 NVLink 归档绕过当前清单。

Switch Status 默认显示饼图，另有列表视图；卡片视图已去掉（v3.1.6 R-027）。分类以当前
`02-devices_config.csv` 为准：`type` 定环境和设备族（air→AIR，eth/eth_spx/spx→Ethernet，
ib→InfiniBand，nvl→NVLink，UFM→InfiniBand/UFM）；子类 Ethernet 按 template（OOBofOOB、
OOB / Border、TAN，spx 类型或 template 为 SPX），InfiniBand 按主机名（Spine、Leaf），NVLink
按主机名的 POD。采集头只用于健康、版本和接口，接口口名规则也按 CSV 的设备族选。三色：
`ok` 绿；未采集黄（Offline，仍留在自己的子类）；其余已采得值红，悬停显示采集原值。CSV
归不了类的主机名在饼图上方红字列出；不在 CSV 的动态或未绑定设备只出现在列表的「未绑定 /
未归类设备（不计入饼图）」段。列表按「环境 / 设备族」分组，每组一行按钮（全部、SW/BIOS/
SSD/CPLD 不一致、需升级、需检查），数字是本组总数、不随搜索变化；点饼图某块切到列表并只筛
该子类该状态。视图、各组按钮、饼图标签和搜索词写在地址栏 `#eth?…`，刷新和分享后恢复。
「CPLD 版本」列按固件表的 Actual FW 整列逐槽读 `CPLD<n>` 行：短串按槽号把「型号去前导 0
_版本去 REV」用「/」连接，型号与版本都相同的槽只写一次，N/A 槽写成 `CPLD<n>=N/A`；点击
展开逐槽明细并可复制完整逐槽串（v3.1.6 R-028）。升级器的严格固件判断不受影响。
「组件需升级」列按项目 `01-global.yaml` 的版本目标比较：各族 `version`、IB 的
`upgrade.packages` 中 bios/ssd 的 `version` 与 CPLD burn 文件名逐段（第 i 段对应 CPLD<i>）、
`servers.ufm.version`（只比较 `/etc/ufm-release` 的 UFM_APPLIANCE）。不一致的组件橙色；
当前值读不出（含部分 CPLD 槽 N/A）显示橙色「<组件> Unknown」，不计需升级；未采集显示
橙色 Unknown；全部有目标的组件一致才显示绿色 NA；CPLD 槽数或型号与包不对应只注「型号与包
不匹配」。这些目标只用于显示，不是升级许可（v3.1.6 R-029）。
接口列显示「实际可用 / P2P 规划 / 总口数」：规划数只读当前 P2P 已生成且来源校验有效的
产物（IB 的 `<stem>-cvt.xlsx` 及其 provenance，Ethernet 的 `<stem>-lldpq.dot` 及其
`-splitter-profiles.json`），按（网络，短名）两端去重只数业务口；缺失、过期或设备不在 P2P
里时显示「—」并在悬停里写原因，UFM 与 NVLink 固定为「—」。只给可用数上色：有 Down 时橙色
加「(n↓)」，否则等于规划数绿、不等黄。

**刷新页面会不会改规划文件？** 页面优先读取已有的有效产物。默认刷新时，如果当前活动项目的输入、输出绑定正确，
且所选范围内有 Ethernet 设备时，页面可在部署锁内补齐或重建缺失、过期的 LLDPQ DOT、description intent 和 splitter profiles。
对 IB，生产范围内有 IB 设备时，规划产物缺失或来源过期需要按当前项目重新生成 CVT 和出处。有效 CVT 不重写；
替换旧 CVT 时，备份保存旧内容，原有属主、组和权限按目标继承。旧 CVT 没有模板来源记录的，按 P1 约定先重新 load；
规划数无法验证时看悬停原因，不把「—」当零。页面持部署锁时另起 load 可能因锁忙被拒，待刷新结束后重试。

人工提权只想刷新显示时，从仓库根运行 `sudo python3 monitor/generate-monitor-html.py --no-p2p-convert`。
这个开关停用上述 Excel 转换，不停用已有产物的读取，也不是整个目录只读：已有 DOT 对应的拓扑 HTML 缺失或落后时仍可刷新。
普通账号的 cron 经 sudo 执行页面或 post-collect 时已带此开关。

**生成中断后、打包前：**

1. 确认 load、页面生成和转换器均已停止，部署锁与页面生成锁都空闲。先保全需要恢复的旧件：重新生成可能清掉同名 ETH 产物，也可能替换 IB 的 `<stem>-cvt.xlsx.bak`。这个备份只保留上一次的内容，不保证有效。
2. 检查原项目 `99-output-p2p/`，包括隐藏文件。`monitor/generate-monitor.log` 的 `[ETH-DOT]` 和 `[IB-CVT]` 只提供线索，中断时可能没有记录。不要只凭文件名或日志删除文件。
3. 按原工作簿和对应范围重新运行原项目的 `11-load.py`。确认实际生成成功、锁已释放，再核对 ETH 的 DOT、description intent、splitter profiles 三件及输入摘要，或 IB 的 CVT 和 `.provenance.json`。新出处只能证明当前产物，不能证明旧残件。
4. 仅清理已逐一确认不再需要的同名目标暂存件（`.keep.tmp`、`.new.tmp`、IB 的 `.backup.tmp` 及出处文件的隐藏暂存件）。保留正式 `.bak`，不要批量删除 `.tmp`。标准上传包排除项目结果，但保留项目输出的下载包或归档包可能带出残件；打包前复查，无法确认时保留旧件、暂停打包。

ZTP Status 每个环境行头（AIR、Production、Unknown / 未归类）和 wave 行头显示三行（v3.1.6 R-045）：
「<名> Total: N – 完成 a 未完成 b」「完成: a – 成功 x 警告 y」「未完成: b – 进行中 p 等待 q 失败 r 未知 u」。
按每台设备的总体状态 overall 计，与工具栏统计同源：完成＝成功＋警告，未完成＝进行中＋等待＋失败＋
未知（不是这五种值的都算未知）；行头不再用九阶段完成判断，每行「完成」列和机器交接不变。数字为 0
也显示、不可点；只有成功、警告、进行中、等待、失败五个数字可点，「未知」只显示计数。点一个数字只留下
该范围（环境，或环境＋wave）该状态的设备，工具栏下出现可删标签「范围 · 状态 n ×」；点多个取并集，
再点同一数字或点 × 取消，另有「清除全部」；与搜索框取交集。按状态筛选时行头照常显示、数字是总数不随
筛选变，只因搜索没有命中的分组隐藏。标签和搜索词写在地址栏 `#ztp?…`，刷新和分享后恢复。

当前 `cron.sh` 为兼容频繁 rebuild 的 AIR 仿真，SSH/SCP 仍使用
`StrictHostKeyChecking=no` 与临时 known-hosts。后续 hostname/MAC 校验只能防止普通地址串线；
因为值来自同一个未认证 SSH 会话，它不是密码学主机认证，不能抵御主动中间人。Production 应
优先在隔离管理网运行，并规划 root-owned 持久 `known_hosts`/SSH CA；AIR rebuild 应通过明确的
重建操作刷新单台 key，而不是永久关闭校验。这是当前采集链路的已知高优先级信任边界。

### 自动分析边界

- Ethernet `*.info` 包含 `nv show interface` 和 LLDP 邻居，且已有 `*-lldpq.dot` 设计输入，
  因此自动运行 `lldp-analyze-tool`。
- Switch Status 的 Ethernet/IB/NVLink `*.info` 由 HTML 生成器直接解析，不需要再生成中间报告。
- SPX、IB 和 NVLink 的 `*.link` 已是监控页差异引擎的标准 CSV；页面直接比较多轮快照，
  不调用 LLDP 或 ibdiagnet 分析器。
- `ibdiagnet-analyze-tool` 需要完整 `ibdiagnet2` 快照或原始 `iblinkinfo` 日志以及 CVT；日常
  `sw-link.sh` 的 CSV 不包含这些数据，不能互换。
  - 自 2026-10-21 起，IB 车道从 UFM 取回的 ibdiagnet 归档由 `infiniband/monitor/post-collect.py`
    自动分析（见工作流第 7 步），与 Ethernet 的 LLDP 闭环对应。
  - 用户手工放入项目的诊断文件仍应显式运行该工具。生成的 IB validation XLSX 会在下一次 HTML 刷新时自动展示。
  - CVT（`<P2P 源文件名>-cvt.xlsx` 加 `.provenance.json`）放在项目的 `99-output-p2p`，与 Ethernet 的
    `<p2p>-lldpq.dot` 并列（owner 2026-10-21）。生成方式和 dot 一样：load 在设备类型含 `ib` 时运行
    `ztp/config/nvos/template/P2P/p2p-to-validation.py` 并校验 provenance；也可以在该目录下不带参数单独运行。
    缺失时 IB 闭环报错并记为 UFM 告警。详见 `infiniband/monitor/UFM-MONITOR.md` 第 13 节「CVT 的来源」。
- 页面对 IB、NVLink、UFM 的清单对齐与 Ethernet 相同：归档里已不在当前清单的设备不显示；
  清单中有、本批次没返回的设备显示为 Missing。

## 场景与排障

```bash
bash cron.sh --air            # 只采集 AIR Ethernet 状态（推荐）
bash cron.sh --prod           # 只采集 Production（等价于 --type prod）
bash cron.sh --type air       # 明确限定 AIR
bash cron.sh --type prod      # 明确限定 Production
bash cron.sh --type ethernet  # eth + eth_spx + spx
bash cron.sh --type eth       # 只采集普通 Ethernet info
bash cron.sh --type eth_spx   # inband/OOB SPX：info + link
bash cron.sh --type spx       # 独立 SPX 网络：info + link
bash cron.sh                  # 自动判断当前可达环境（清单只有一边有效时直接选该边），再采集该环境 Ethernet
bash cron.sh --type eth --devices 'ew-leaf[001-012],ew-spine*'   # 只采名单里的设备（v3.1.7）
```

`--devices <名单>`（v3.1.7，R-003；三条 lane 共用 `cron.sh`，写法同 upgrade v2、initial-setup 的 `--devices` 和 UFM 的
`--node`，`tools/hostname_ranges.py`）：逗号名单，每一项由固定文字加 `*`、两端位数相同的数字范围、单个字母的范围
（区分大小写）自由组合；不带「.」的项按短名比。读完清单之后、输出冻结计划之前只过滤一次：ETH、SPX、IB、NV、UFM
五份目标都只留选中的行，`--type` 留下的行之外的名字算没匹配上。写法错误或有项没匹配上时打一行 `[CSV] ERROR …`
（一次列出全部没匹配上的项），在任何登录之前以 2 退出。可与 `--type` 同时用；`--devices` 不收窄以太网 lane 的环境
探测（不带 `--type` 时探测可能登录名单外地址重叠的设备），需要时同时给 `--type`。名单只含一对 UFM 中的一台时，
HA 状态和 ibdiagnet 记 SKIPPED（见 `infiniband/monitor/UFM-MONITOR.md` 4.1）。以 root 运行、重新执行为操作员时，
`--devices` 原样带过去。

显式限定环境时，清单没有 `eth0_mac` 的普通静态设备在 SSH 准备阶段仍要求实际 hostname 与清单的短名一致
（第一个「.」之前、不分大小写；清单写全名、交换机报短名也算一致，v3.1.7 起）；
不再接受 `AIR-X` 清单连接到 hostname 为 `X` 的设备。清单有 `eth0_mac` 时按 MAC 核对：MAC 一致而 hostname
第一段不同只告警（`[KEY][MAC-VERIFIED-HOSTNAME-TRANSITION][WARN]`），不拒绝。AIR-only 动态设备和刚从动态状态
转成静态清单的过渡设备同样凭权威 eth0 MAC 通过，可保留默认 hostname。任何 MAC 不一致的目标都不会进入本轮归档。

Production 未绑定 Cumulus 也使用同一条 MAC 身份门禁，但与 AIR 计划节点的语义不同：它没有
被自动绑定到任何客户 hostname，采集文件始终保存为稳定的
`DISCOVERED-CUMULUS-<完整12位MAC大写>.info`。完整 MAC 是物理身份键，可避免不同 OUI 的
设备发生别名碰撞。管理页面可以用这个名称/MAC 关联对应的“动态待绑定 DHCP 设备”行。租约 IP
仅用于 SSH 传输，远端 `/sys/class/net/eth0/address` 必须与 DHCP runtime
记录完全一致；默认 hostname `cumulus` 只有在 MAC 校验成功后才接受。公钥认证失败时，cron
等非交互执行将其标记 unavailable，不猜默认密码、不触发初始改密，也不会因此采集到同 IP 的
错误设备。操作员完成物理/链路识别并把 MAC 写入 `02-devices_config.csv` 属于 source write，
必须按当前后端重新发布：Native/systemd 执行 `DAY0-Prepare/11-load.py`；Docker/Supervisor
执行 `infra/docker/deploy.sh deploy`，或对与 live 来源身份链匹配且经验证的镜像执行
`infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>`；source write 后不得 load。发布完成后，
runtime helper 会按 MAC 去重，该临时行消失，后续归档使用正式 hostname。

`dhcp_runtime_inventory.py` 同时识别 Cumulus、NVOS 和真正 unknown，但本 Ethernet collector
只接收 Cumulus；NVOS 的运行时设备由 ZTP/NVOS 流程处理。NVOS 可能从 eth0 或 eth1 发出 DHCP，
转正时必须用观察到的完整 MAC 唯一匹配清单的 `eth0_mac`/`eth1_mac`，不能把所有 lease 都当成
eth0。服务端 release/free 一条 ISC lease 也不会主动通知客户端停止使用地址；采集端始终只读
日志和 lease，不把服务端记录变化当作设备重新 DHCP 的证据。

先检查 `cronjob.log` 的 CSV、KEY、deploy、trigger、retrieve 和 count 阶段。设备缺文件时到远端
`monitor/` 查看脚本及 `.info/.link`；页面状态错误时先比较原始 `nv show` 与 CSV 列，避免在
HTML 层掩盖采集错误。worker 驱动的轮次（页面的信息收集、持续收集）在 `cronjob.log` 里是
`[SWITCH-COLLECTION][RUN] slot=<slot> cycle=<序号> phase=plan|collect <命令>` 到
`[SWITCH-COLLECTION][EXIT] <返回码>` 的一段（规划、正式各一段，stderr 行前有 `[stderr]`）；清单里
没有这类设备而跳过的 slot 是一行 `[SWITCH-COLLECTION][SKIP]`。只在 worker 持有本 lane 的 `cron.lock`
时写；lane 的 `cronjob.log` 不是普通文件、也不是 setup 写的链接时，worker 不写不转（I-053）。
