# 运行与恢复

## Native 管理服务器如何启用项目 hosts 更新（H4）

IB initial-setup 没有 LOAD 的显式主机角色参数。仅当这台机器确实是 **Linux 原生管理服务器**，才由管理员在本机为 initial-setup 放置
`/etc/http-ztp-native/h4-host-role.json`。这是主机声明，不随项目、发布包或容器分发。
文件内容示例（UTF-8，字段必须正好是这三个，不能重复）：

```json
{"schema_version":1,"runtime":"native","host_role":"management-server"}
```

从 `/`、`/etc` 到 `/etc/http-ztp-native` 必须都是 root 所有、非符号链接的目录，
组和其他用户不可写；声明本身必须是同样不可由组/其他用户写的 root 普通文件，
非链接、硬链接数为 1、大小 1 至 4096 字节。例如专用目录可用 0755、文件 0644。
这不是修改既有系统目录权限的要求。不在工作站或 Docker 放置声明；
`--host-role`、`--execution-mode`、环境变量和项目里的同名文件都不能替代它。

无需额外运行 hosts 命令。普通 Linux Native LOAD 以 root 运行，按其显式 `--host-role management-server` 识别管理端，不要求上述声明文件。在本次 release 已提交、权限修复完成后，
释放部署锁前，按本次绑定的 `02-devices_config.csv` 更新；dry-run、导入和失败路径不更新。
普通 IB initial-setup 需由 root（可通过 sudo）启动实际 APPLY；父进程核对本次子进程交回的
summary 与绑定的主清单、IB 子清单。退出 0 或 2 都只取本次 `verified_complete` 的设备，
不使用“最新”旧报告。直接以操作员身份运行不写。initial-setup 在写前重核管理员声明；
缺声明、权限不符或运行中被调换时不应改 hosts。不要把父命令成功当作 hosts 已写。
验证按[现场卡 TC-REAL-H4-ETC-HOSTS-001](../../test_cases/REAL_ENVIRONMENT.md#tc-real-h4-etc-hosts-001)。

通用 Docker 容器首次部署通过宿主入口 `host-tools/deploy.sh` 完成（自动核验根目录 `SHA256SUMS`、操作员 UID 与双路径 `:ro` 制品挂载）：

```bash
./host-tools/deploy.sh up --project-dir /path/to/<project> --deployment-scope prod
./host-tools/deploy.sh load --deployment-scope prod --start-services --start-ztp-monitor
./host-tools/deploy.sh status --json
```

无 Internet 的目标服务器先将预构建的 Ubuntu 24.04 `linux/amd64` 镜像包与同版代码目录整体传输至目标主机，执行 `sha256sum --check SHA256SUMS` 与 `docker load`，再使用 `host-tools/deploy.sh up --project-dir ...` 启动容器（不得手工向容器只读路径改写文件）。完整部署与 5 步旧树迁移流程见
[《部署模式与受控发布》](../deployment/README.md)。

## 生命周期速查

Monitor 运维入口是 `/monitor/monitor.html`。首次访问使用 `nvis`（读写控制）或 `admin`（只读查看，旧 `cumulus` 网页账号在 `infra-setup.py --mgmt --apply` 时自动迁移为 `admin`）登录；页面后续
刷新、采集、暂停和手工 ZTP 请求都在同一 `/monitor/` protection path 自动复用凭据，不再提示
第二次登录，但 Apache 会继续认证每个控制请求。Native 使用
`/usr/local/lib/http-ztp/control-auth.py rotate --user USER` 轮换口令；不得把密码放入 argv、env、日志或项目文件。
Basic HTTP 只允许位于隔离、ACL 保护的可信管理网。

| 目标 | Native/systemd | 通用 Docker（`host-tools/deploy.sh`） |
|---|---|---|
| 输入静态体检 / 全局体检 | `01-a-setup.py --validate <project>` / `tools/http-doctor.py` | `01-a-setup.py --validate <project>` / `deploy.sh status` |
| 变更影响面预览 / 预检 | `11-load.py --diff -p <project>` / `11-load.py --dry-run --host-role=management-server ...` | `deploy.sh health` |
| 首次启动与激活 | `11-load.py --host-role=management-server --start-services ...` | `deploy.sh up --project-dir <dir>` → `deploy.sh load --start-services` |
| 2 秒免 `sudo` 拓扑与验证热刷新 | `tools/topology_refresh.py -p <project>`（或 `11-load.py --refresh-topology`） | 容器或宿主对项目执行 `tools/topology_refresh.py -p <project>` |
| DOA / RMA 换机五步幂等清障 | `sudo python3 tools/device_lifecycle.py replace --devices <expr> -p <project> --apply` | 容器内受控执行 `device_lifecycle.py`（或重跑 `deploy.sh load`） |
| 脚本运行自证黑匣子 | `tools/exec_trace.py on \| off \| status \| report \| export [--anonymize]` | 同左（默认输出至 `<project>/99-output-trace/`，`0700`） |
| Native 现场轻量热修 | `sudo python3 tools/hotfix.py <文件...> -p <project>` | 重建或替换同版通用镜像后重新 `up` + `load` |
| 项目全景备份 / 结项封存 | `sudo python3 tools/tar-for-download.py [-p <project>] [--stop-services]` | `deploy.sh archive [--stop-services] [-o <path>]` |
| 健康与状态 | `tools/http-doctor.py --json` / `run_vm_validation.py --full-systemd ...` | `deploy.sh health --require-active` / `deploy.sh status --json` |
| 日志 | systemd/Apache/DHCP 与项目日志 | `deploy.sh logs [--tail N] [-f]` |
| 撤销本轮发布 | `13-unload.py --expect-project <project>` | `deploy.sh unload --expect-project <project>` |
| 删除控制容器 | 不适用 | `deploy.sh down`（宿主项目数据完整保留） |

命令中的脚本路径和完整参数以对应模块 README/`--help` 为准。不要跨列执行服务控制命令。
Linux Native 管理服务器执行表中 `11-load.py` 时必须带
`--host-role=management-server`；Linux 工作站的配置准备必须带
`--host-role=workstation`，且不得启动服务。Docker 的受管 `hostctl` 子调用固定传递
管理服务器角色，不依赖操作员环境变量。Service IP 暂缺不会改变真实服务器角色：保持
服务安全停止，修复隔离测试网络后按原角色完整重跑。角色或公钥冲突不得靠覆盖旧公钥、
换 HOME、修改私钥或跳过测试解决。上述行为尚需独立 REAL_ENV 验证。

## Docker root 管理 SSH identity

Docker 管理面的日常账号固定为 `root`。宿主 authority 只能是
`/root/.ssh/id_ed25519`（及 `.pub`），容器持久副本只能是
`/var/lib/http-ztp-container/ssh/id_ed25519`（及 `.pub`）；容器只 bind 后者到 `/root/.ssh`。
四个写动作 `deploy`、`deploy-preloaded`、`deploy-project-preloaded`、`load` 都在同一个 lock 内、
第一项容器 lifecycle/image/project/activation/service mutation 之前 reconcile。`doctor` 只读 check；
Supervisor `11-load.py` 永不生成 key。

reconcile 只接受三类安全结果：两侧都不存在时在 host 生成再复制到 service；仅一侧有完整有效
Ed25519 pair 时复制到缺失侧；两侧 fingerprint 相同则零写入。半对、加密/RSA、owner/mode/link
错误、private/public mismatch 或两侧 fingerprint 冲突全部停止且不覆盖。本流程不执行 key rotation、
revoke 或 delete。

出现冲突时保存路径 metadata，仅通过公钥计算并比较 fingerprint，确认备份与来源后走批准的恢复
流程。不得手工复制或删除私钥，也不得改权限来“修好”检查。upload、sync、image 和诊断/evidence
均排除所有大小写形式的 `.ssh` 目录；支持包、日志和 receipt 不得包含 private key 内容。

这里的 trust boundary 只覆盖由 `hostlock` 串行化的官方 writer 与 root:root、`0700`、随机命名的
generation staging。helper 在 pre-publication、两次 leaf publication 之间及 pre-cleanup 都会重验
held stage 的 exact set/identity。Linux 没有 conditional unlink-by-inode API；non-cooperating
concurrent root 在边界之外，因为它 already has strictly stronger capabilities：可绕过 hostlock、
ptrace/改写 canonical authority、mount 或删除任意文件，所以最终 stat→unlink nanorace adds no
capability。private mount namespace is not used；不要把该边界解释为可抵抗恶意 concurrent root。

## Monitor cache authority N3 处置

已受损或有缺陷的 `www-data` 可反复放入同一碰撞 contaminant inode；
`same-identity breaker N=1→2→3` 会使 cache 发布 fail closed 并造成可用性拒绝。
`N=3 is not proof of an attacker`，也不是允许自动修复的信号。`automatic repair loops are forbidden`：
日常 provision/setup/load/health/guardian/CGI 只能 attest 且不清 breaker。取证只保存安全时间戳、
classification、stopped state 和 inode/type/mode/owner/hash metadata；绝不保存 payload、credential 或
Authorization bytes。确认 Apache 已停止后，Native 唯一入口是
`sudo ./infra/infra-setup.py --recover-monitor-authority --apply`；Docker 唯一入口是
`sudo ./infra/docker/deploy.sh recover-monitor-authority`，成功后仍保持容器停止，只能按其打印的
`sudo ./infra/docker/deploy.sh deploy` 后续指令恢复。操作员必须
`never manually unlink/chmod/rewrite` authority、breaker 或 recovery marker；若再次 wedging，保持
服务停止并调查 `www-data`/CGI，不得盲目重复 recovery。每次隔离验收只做一次 stopped-writer
recovery，并要求 `exactly one fixed warning`；随后重复同一个 N=1→2→3 注入，以证明
`re-wedging remains possible`，而不是把一次恢复误报成永久修复。

## 运行操作轴

### 项目 infra 日志归属与迁移

管理机的 `infra/logs` 在项目前是真实目录，归属报告为 `unassigned`；项目 setup/load
将其内容校验迁入当前项目的 `99-output-infra`，再建立规范链接。已有规范项目链接只重指，
绝不把旧项目日志移到新项目。报告保留词法 `logs/<basename>`，并另行绑定
`log.owner.project` 和真实项目输出目录，不能只凭这个相对路径推断归属。

2026-10-07 owner 裁定：真实目录迁移**仅支持同文件系统**。源根、源父目录、目标根及
两侧嵌套对象须位于同一文件系统；跨设备返回明确的 `EXDEV`，在凭据发布和首次转移之前
拒绝，不建项目日志链接、不复制或删除源日志。空源目录也执行该检查。拒绝后日志仍保留
为未归属的真实目录，项目前的写者和采集者可以继续使用；不能手工复制或删除待决凭据
来冒充成功迁移。中断迁移仍按既有恢复凭据处理，不能覆盖目标重名或未核验的日志。
本地设备身份注入测试不是真实挂载卷或断电证明，真实环境卡仍为 NOT RUN。

### P2P 拆分模式与生成配置

P2P 推断出的 splitter profile 是硬件拆分模式的唯一来源：`1to2 → 2x/4 lanes`、
`1to4 → 4x/2 lanes`、`1to8 → 8x/1 lane`。只接一部分支路不能缩小父口模式。
direct VLAN、bond、BGP 和混合角色共用该规则；仅生成实际配置使用的父口，未使用的子口保持
最小声明，不增加虚假物理链路。超过 profile 范围的 lane 会阻止生成。

运行项目 P2P 生成器后，`output-p2p/<实际工作簿名>-splitter-profiles.json` 与 LLDPQ DOT
一起生成。它绑定 workbook、`01-inventory.log`、`02-port-mapping.log` 和 LLDPQ DOT 的 SHA256。
配置生成器只接受固定输入 `p2p.xlsx` 所指真实文件名的 sidecar，不会选择最新或其他同类文件。
输入变化、缺失 profile、无效 schema、重复条目或设备归属歧义都要求先重新生成 P2P，再生成配置；
不要手工填写 sidecar 或用 `03-splitter.log` 的静态示例代替它。

带有经过校验的 `source_yaml_*` receipt 的导入行仍逐字节透传，不会自动增加拆分声明。
改变硬件模式可能导致链路中断；规则验收不是设备侧测试结果，真机证据与风险见
`test_cases/REAL_ENVIRONMENT.md` 中的 `TC-REAL-SPLITTER-PROFILE-001`。

AIR JSON 单端链路可使用精确的 `unconnected`（未连接）或 `outbound`（外部出口）标记。
consumer 仍校验并收集另一端的真实端口；这些标记不生成虚假对端或配置。只接受两个真实
endpoint，或一个真实 endpoint 加一个合法标记；未知字符串、空白/大小写变体、两个标记及
缺失 node/interface 的 endpoint 会在创建输出目录前失败。不得手工删去合法单端链路来绕过
失败；应重新生成输入并核对 producer/consumer 版本。离线对比应显式绑定 AIR JSON 的 SHA256，
不能把目录中最新 mtime 当作来源证明；当前 AIR JSON 选择的 glob/mtime 回退尚属未关闭残留项。

### ZTP 后配置同步

设备已由受管 full-replace ZTP 成功配置、随后项目输入重新生成 latest 专属 YAML 时，可在 Monitor
的交换机状态页选择“配置同步”，或在管理服务器交互运行：

```bash
sudo python3 ztp/manual-ztp.py <完整主机名> --replace-config --scope prod
```

这个入口要拿代码树的部署锁 `.deployment.lock`：项目属于普通用户、用 sudo 运行 load 的方式（方式 A，见用户手册「两种运行方式」）
下必须加 `sudo`；root 直接登录（方式 B）时直接运行。

该入口先只读采集 `nv config show`、核对身份/release/上次完整 replace receipt，并显示规范化差异；
确认前不会修改设备。`interface.eth0.*`、`system.ssh-server.*`、所有
`system.aaa.user.*` 必须保持不变，其中不可观测的 `hashed-password` 使用上次已应用完整配置与新配置
比较。patch/AIR baseline receipt、缺失 AAA、运行态漂移或 preview 后任一指纹变化都会拒绝。

确认后执行整份 `nv config replace`、apply、save；这会删除任何未出现在新生成 YAML 中的现场手工
配置。control-plane ACL 按 owner 已接受风险不属于保护前缀，仍可能中断当前 SSH。首次真机验证只能
在有 console/OOB 和可回滚快照的实验设备进行，见 `TC-REAL-CONFIG-SYNC-001`。不得用 patch、伪造
prior full config、跳过 receipt，或在设备 ZTP/其他人工操作正在运行时强行同步。

### 运行目录与采集周期台账的保留期

v3.1.10 起（N11/N23）两个写者各自清理自己的历史，保留值按 04 Q-122 OD-1 的默认执行（非 owner 原话）。

- 人工 ZTP 运行目录：`<项目>/99-output-ztp/` 下 `manual-trigger`、`manual-reset`、`manual-config-sync` 里每次运行一个目录。
  `ztp/manual-ztp.py` 每新建一个运行目录（预检、预览、执行都算；`--dry-run` 不建目录也不清理），在仍持有本设备锁和部署锁时
  清一次这个操作目录：按各运行 `summary.json` 的终态时间 `generated_at`（不看目录名和 mtime）保留最近 48 个终态运行，
  同刻并列的全部保留。本次运行、每台设备最近一次运行、每台设备最近一次被接受（`triggered`）的运行、配置同步当前 authority
  指向的运行永远保留；运行中或状态未知的、读不了的、属于别的项目的、链接、属主不是 root 或项目属主的目录不动；
  另一台设备正持有操作锁时，它的旧运行这次跳过。每次最多挪走 48 个，积压分几次清完。
  CLI 在确认处被 Ctrl-C 或输入结束打断的运行会停在 `preflight`，按「运行中」保留，不会被清理。
  `manual-time-sync` 不在本次范围内。
  清掉的运行先整个挪进该操作目录的 `.retention-trash/`，并在旁边写一份同名的 `.retention.json` 标记；
  挪走满 24 小时后才真正删除。网页配置同步在执行前记下已有回执的文件身份、执行后再比对（命令超时 1200 秒），
  挪走而不立即删除，保证这段时间里旧回执的 inode 不会被释放、被新回执复用。`.retention-trash/` 里没有
  对应标记、或标记与目录对不上的条目一律不动。
- 采集周期台账：`monitor/status/collection-cycles/<project_key>/<scope>/switch_collection/` 下的 `records/` 与
  `artifacts/<轮序号>/`。`monitor/switch-collection-worker.py` 每分配新一轮后、仍持有采集 gate 时清一次：按轮序号保留
  最近 48 个已完成的轮次和当前轮；最近一次成功的轮次和最近一次合格（qualifying）的轮次永远保留；别的项目、别的 scope 的
  台账不动；`artifacts/<轮序号>` 是链接或不是目录的轮次保留，不跟随。删到的轮序号下界和保留下来的旧轮次写在同目录的
  `retention.json`，worker 的连续性检查从这个下界之后接着核对。
- 清理报告：操作目录的 `.retention-report.json`、台账目录的 `retention-report.json`，只记录删了、跳过了、出错了哪些；
  任何程序都不拿它作下一次运行的依据。
- 失败与恢复：清理出错只打一行 `[WARN]` 并记进报告，本次预检、执行或采集照常进行；下一次运行把没删完的接着删完
  （人工 ZTP 挪走的运行在 24 小时内仍在 `.retention-trash/` 里，可以自行拷出；读者看不到半个运行目录）。
  采集台账每轮最多删 48 轮。删掉的历史不能恢复，
  需要长期留存的运行证据请在它超出最近 48 次之前自行复制保存。不要手工删改 `retention.json`、`high-water.json` 或
  `records/` 里的文件：worker 会拒绝分配新一轮（record gap），只能从备份恢复这几个文件。
- 现场验收见 `test_cases/REAL_ENVIRONMENT.md` 中的 `TC-REAL-N11-RETENTION-001`。

### 同一 Service IP 换接口

这里的“换接口”只表示地址值、项目输入和源码均未变化，宿主网络工具已把同一个地址从接口 A
唯一移动到接口 B，且新接口、地址和全表 IPv4 route 在观察窗口内稳定。

- Native：重新执行完整 `11-load.py`，由统一事务重新收敛 Apache、DHCP、release 和 worker。
- Docker：`reload-network → health → status`，只重建动态 listener plan 和服务 authority。

不要只重启宿主 `isc-dhcp-server`，也不要直接执行容器 `supervisorctl restart dhcpd`。

### Service IP 地址值改变

Service IP 地址值改变属于 source write，因为权威值来自项目 DHCP subnet 输入。必须回到项目电脑
修改输入、执行正式 load 和全量测试，再走受控 upload/sync；Native 随后完整 load，Docker 随后
`deploy`，或使用通过当前 live manifest、runtime contract 与 image-coupled 记录核验的既有
`deploy-preloaded <IMAGE_ID>`。不得用 `reload-network` 掩盖输入漂移。

### 宿主或容器重启恢复

Native 保存并核对 systemd unit、DHCP/Apache listener、worker 和 parent release；Docker 先执行
`health → status`，自动 resume 未通过时保存 activation/quarantine、runtime plan、Supervisor 和
日志证据，再按原因选择无 source write 的 `load`、网络专用 `reload-network` 或 source write 后的
`deploy`。不得先删除容器或手工拉起单个进程。

### 部署事务中断恢复

从最后一个已验证 checkpoint 继续：已验证 upload 不重复覆盖，已验证 `docker load` 不重复导入，
已验证 immutable image ID 不回退到 tag。任何 archive/manifest/source/container 身份不一致均
fail closed；只上传未部署时使用 `--deploy-uploaded`，可信中转使用 server-side installer，禁止
手工解压 live root。

### 多 Service IP、VLAN 子接口与 DHCP relay

每个 listener 都必须由项目 subnet、当前 Linux 地址/前缀和 ifindex 唯一推导。Docker allowlist
只能收窄，不能扩大；可能漂移到接口 A/B 时应在首次配置中同时允许，或留空继续按权威输入动态
推导。relay-only 网段必须显式配置 ingress，管理口、NAT 口和 `docker0` 不得被自动加入。

### amd64 与 arm64 预构建镜像

预构建 generic image bundle 只能部署到相同 CPU 架构；每个架构都独立保存 image tar、
`image-metadata.json`、`SHA256SUMS` 和完整 immutable image ID。upload archive 与外部 installer
属于另一个独立目录，也必须完整保存。跨架构导入、仅凭 tag 或只复制任一目录中的部分文件都必须
拒绝。

### 最终物理交换机验收

本地 contract、Ubuntu VM 与 AIR simulation 通过不等于物理设备通过。最终还要保存真实 DHCP
DORA、bootstrap HTTP、eth0/前面板接口身份、YAML apply receipt、SSH、必要的系统升级和 Service IP
换接口后的再次 ZTP 证据；没有执行的层级不得写成 PASS。

## 更新后怎么做

- Docker tar/sync 成功写入会停止精确受管容器并提交 `stop + rebuild-required` 状态；下一步必须执行
  `deploy` 重新 build/recreate。若已有与当前 live 源码身份链匹配且经验证的预加载镜像，则重新执行
  `deploy-preloaded <IMAGE_ID>`。不得在 source write 后执行 `load`。
- 单独的 `load → health/status` 仅用于没有 source write 且受管容器仍在运行，例如
  `unload` 后重新激活或失败恢复。
- Service IP 从接口 A 移到接口 B 后使用 `reload-network → health/status`。Docker 的网络移动恢复
  只核对并重写动态 listener plan，不重新运行 load 或生成项目制品，然后在 Supervisor 下重启服务；
  不得运行宿主 `systemctl restart isc-dhcp-server`，不得直接执行 `supervisorctl restart dhcpd`。项目或源码有写入
  时仍必须 `deploy` 或使用新鲜、匹配当前 source authority 的 `deploy-preloaded`。
- 配置、代码或接口发生漂移：运行态必须保持 inactive/quarantine，修复权威输入后显式重试；
  不允许跳过 receipt、identity、health 或 content 校验。

## 先保留证据

故障时先保存当前命令退出码、完整 stderr、source/image/container identity、activation/quarantine、
Supervisor 和服务日志，再决定是否重试。只读支持包入口是
`tools/collect-ztp-diagnostics.py`。不要以重建或清理容器作为第一步，
尤其不要删除标签或 bind 不匹配的同名 foreign container。

交换机上的 `/var/lib/nvidia-ztp/logs/ztp-last-run.log` 是当前一次 ZTP 时间戳日志的固定名硬链接，
可直接 `tail -f` 查看正在追加的内容；下一次运行会原子切换到新的日志 inode，旧时间戳文件仍保留。
`latest-log` 仍是监控和诊断脚本使用的单行文件名指针，不得改成链接或手工重写。固定名目标若为
符号链接/目录等不安全类型，bootstrap 只告警并保持原样，不能为了便利入口阻断配置应用。

## 只准备缺失 OS 镜像（不运行 load、升级或部署）

先以管理员身份执行 `sudo python3 tools/os-image-download.py --check --component-type eth`。缺省使用当前激活项目的
`01-global.yaml` 和设备 CSV；可改用 `--project-dir <目录>`（或 `-p <项目>`），按 `--prod`、`--air`、`--deployment-scope` 或
`--switch` 收窄，或显式 `--all-declared`。检查缺包会返回非零，但不会联网、创建暂存或改写镜像。
ETH 包含传统 SPX 设备；独立 SPX 默认关闭，只在站点启用并声明其版本后单独准备。IB 只补合同能在同一
`image/` 找到的阶段；不同落点和 IB/NVL 共名只报告，不自行移动或覆盖。

随附清单只登记 ETH 的 Cumulus Linux 5.18.1 和 IB 的 NVOS 25.03.1015。
这不是项目的升级目标；只匹配项目声明的版本和文件名，不用 IB 来源下载 NVL。
其他版本和 IB 中间阶段需逐项配置来源或本地导入。站点清单按类型、版本覆盖；
如指定 `allowed_hosts`，它替换默认白名单，应包含所用来源和获准跳转的主机。

有来源时去掉 `--check` 才做连通性、空间检查并获取；需要接受许可或登录的制品先自行取得，再执行
`sudo python3 tools/os-image-download.py --project-dir <目录> --component-type <类型> --import <本地原名文件>`。
两种方式使用同一部署锁。锁忙返回非零，已校验暂存按摘要保留；不要绕锁手动覆盖。
共享镜像有额外硬链接时，检查和准备均拒绝，不自动删除别名。由管理员确认部署和下载均已停止，
核实目标与暂存的身份和来源，仅清理已确认的冗余暂存名，恢复单链接后重试；不能确认时保留原件。
站点私有清单默认 `/etc/http-ztp/os-image-sources.json`（可用 `--catalog` 指定），
不得放在源码、项目或 Web 根。未登记实际来源或公共 DNS 探测地址时请配置真实站点信息或改为本地导入。
站点清单为 JSON。顶层 `enabled` 按类型设置布尔开关：默认开启 `eth`、`ib`，关闭 `nvl`、`ufm`、`spx`。
本地导入也要启用对应类型。独立 SPX 若未登记 URL，须在 `spx` 下以完整版本号为键，用 `file` 指定原始文件名。
关闭的类型不准备镜像，返回 0 不代表该类已就绪。项目同时适用 IB 和 NVL 时，选择其中一类仍会核对两者的目标文件名，避免共名冲突。
在线获取时，以类型和确切版本为两级键，条目中填 `url`，可选 `size`、`max_bytes`（字节）；
文件名须匹配目标。顶层 `allowed_hosts` 列出初始及每次跳转允许的主机名，`public_dns` 可覆盖随附的公共 DNS 探测地址。
升级/迁移保留该私有清单与 `/var/lib/http-ztp-images/`（私有记录和暂存）；不要提交到源码仓。

只向允许的 HTTPS 主机取包。可用 `HTTPS_PROXY` 指定可信 HTTP CONNECT 代理，
`NO_PROXY` 指定直连主机；小写同名变量优先。客户端按系统信任库和显式 `SSL_CERT_FILE` /
`SSL_CERT_DIR` 验证目标证书，代理不能关闭校验。公共 DNS 预检仍需直连。不要在命令行、日志、
文档或项目文件中填写代理凭据或带签名的 URL；用受管环境提供值。使用 sudo 时只保留经批准的这些
变量，不要无条件 `sudo -E` 继承整个环境。

## 恢复原则

统一事务失败后，从第一个未通过的 checkpoint 恢复；已经证明且不可变的 upload、OCI tar、image
ID 不重复写入。服务异常由所选后端恢复：Native/systemd 查宿主 unit，Docker/Supervisor 查容器
PID 1、受管 program 和 guardian。网络地址缺失只报告给宿主管理员，本项目不修改 NIC/Netplan。
