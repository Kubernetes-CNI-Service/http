# Real-environment acceptance cases

## TC-REAL-P10-RULE-UPDATE-001 — 项目规则更新与 A/B 选择

**NOT RUN / REAL_ENV REQUIRED**（WP‑7 第一步）。由 owner 或授权现场人员在获准的测试项目和变更窗口执行；验证 AI 只读。备份项目输入与原产物，记录实际版本、项目代号及受影响文件原摘要，不上传客户工作簿或清单。

在活动项目 A 与显式项目 B 使用可独立识别的规则及工作簿，按正常 setup/load、双转换和 worker 流程核对：所选项目缺失的规则从模板补齐，已有自定义规则原样保留；模板新增内容仅提示。显式 B 不读写 A，旧固定入口随活动项目切换，无活动项目不能回退模板。对照任务冻结的规则摘要、DOT/CVT 与原产物归属；任一跨项目读写或用户内容被覆盖，留证停止，不报通过。AIR/prod 未实跑的分支分别记未覆盖。

### 现场步骤与通过条件

1. 由现场负责人在获准的项目副本记录 A、B 原规则和已有产物摘要，选择一个模板已有、B 尚缺的规则和一个 B 已自定义的规则。先激活 A，再按标准 setup/load 显式选 B；补齐者须与所选模板同字节，已有者仍是 B 的原摘要，模板新增规则不得悄悄覆盖。第二次针对同一输入运行，已有规则仍不改；拟采纳的模板更新由用户自行决定。（出处：指导 WP-7 :557–559、573。）
2. 按相同输入走 ETH/IB 相应真实转换和 worker。核 B 的 DOT/CVT、冻结的 01（AIR/prod）和适用时的 02（prod）归属；A 的原规则及产物不得因显式 B 改写。在可恢复的副本验证旧入口随活动项目选择，无活动时必须明确拒绝，不取仓库模板。若冻结后换绑则不能以新输入冒充原冻结组。未具备的环境不代验。（出处：指导 WP-7 :558–559、573、577。）
3. 有覆盖、串项目或冻结不符，记录失败步骤、项目代号和脱敏摘要，停止该组；由负责人还原副本中原规则、原活动选择和原合格产物，再对照步骤 1 的摘要。核验通过也同样还原；不对真实项目回写测试规则，不外发原始工作簿或项目路径。（出处：指导 WP-7 :558–559、573、581 与 §5.3 :864。）

## TC-REAL-P10-CVT-PROFILES-001 — 三个 Server Profile 的真实口名

**NOT RUN / REAL_ENV REQUIRED**（WP‑7 第二步，非第一步实现或验收）。须在有相应服务器和 IB 交换机的授权环境，不从默认 AIR 推定有设备。先从管理人员核准的真实口名、RDMA/NIC OS 名与 PCI 清点独立记录预期，再以同版本项目模板经正常 CVT 生成和既有 IB 分析器核验。

按 SMC_B300_CX8（8 行）、GIGABYTE_B300_CX8（8 行）、GB300_CX8（4 行）分别记 Template/CVT 摘要、相符或不符的口数和报告标识，核大小写、PCI 文本、按设备映射；不得以模板自产结果替代清点，不把缺少实机的一型记为通过。无需为取证改动设备配置。

### 现场步骤与通过条件

1. 由 owner 或其授权人员在有 IB-SW 和相应机型的现场，用批准的只读清点材料为每台设备独立列真实 P2P 口、RDMA 名、NIC OS 名及 PCI 文本。按 SMC_B300_CX8 8、GIGABYTE_B300_CX8 8、GB300_CX8 4 分别记录；不能用本次 CVT 或另一设备的成功表填写预期，缺机型只记该型 NOT RUN。（出处：指导 WP-7 :560、574、581 与 §5.3 :864。）
2. 使用同一个选定项目模板经原 P2P→CVT→IB 分析器→锁定引擎逐台对表。Nodes、DC Floor Layout、Links、Server Profile 四表齐，前三表无 EXAMPLE，Server Profile 完整；按 01 首个匹配选 profile，RDMA 与 NIC OS 名逐口对照真实清点，大小写不折叠，PCI 保持 `dddd:bb:ss.f` 文本。先严格直配，否则只在本设备作自然序一一映射（如 IB2 先于 IB10），不跨设备借口；三型分别核满 8/8/4。（出处：指导 WP-7 :560、566、574。）
3. 在获准副本放入一个预先记下的不等数量或歧义的口集合，再走相同转换：应拒绝该输入，不按别的 profile 猜配。保留独立清点与拒绝原因的脱敏计数，恢复原副本后同输入应重现步骤 2；遇实际布线/命名差异保留报告交现场核实，不改设备、profile 或已有发布产物来凑通过。（出处：指导 WP-7 :560、562、574、581。）

## TC-REAL-P10-UNCLASSIFIED-001 — 未归类端点与未检查链路计数

**NOT RUN / REAL_ENV REQUIRED**（WP‑7 第三步，非第一步实现或验收）。在获准项目副本，从原始工作簿记录去重前链路实例，并按既有 01 规则独立标注端点，分别记录双端未知的同一条、多条共享设备的边、无 CSV 设备及适用的 RDMA 不匹配；不在生产现场制造误接。

经正常 load、两转换和核验报告，把列出的未归类设备、仅提示的 CSV 建议及“未归类 N 条，未检查”的 N 同独立原始链路逐条比对。双端未知同一条只算一次，其他不同链路分别计；检查提示未自动生效、重复运行不扩大且保留用户规则及产物来源。保存去标识的输入摘要、计数、报告 ID 与未覆盖场景；原始链路或现场证据不足则保持 NOT RUN。

### 现场步骤与通过条件

1. 在获准的现场副本冻结原始 P2P 工作簿、01 有效规则、建议注释区与旧产物摘要。由现场人员从原始行独立编号，记录同一条双端未知、同设备出现在不同边、没有 CSV 条目及 RDMA 对不上的实例。计数单位是原始链路，不是设备、CSV 行、端点或诊断消息。只在授权副本使用脱敏已知输入，不为取证制造生产错接。（出处：指导 WP-7 :561–562、567、575、581 与 §5.3 :864。）
2. 从同一副本运行正常 load 与两条转换，核 DOT/CVT、来源记录、报告及网页。只有 01 的有效规则授予分类；无 CSV 的设备照列，有 CSV 的类型也只作建议，B 的建议只能进 B 的整行注释区。一次链接即便有双未知或多条诊断也只计一次；同设备不同原始链接分开计。在有相应输入的授权副本，8 个缺口属于 8 条链路、另 1 个缺口属于另 1 条，报告及网页须为 **9 条未检查**，不是通过。若一条恢复为可比较但实测映射错误，须归 Miswired；其余相同 8 条仍未检查，不把错接加进未检查、也不为个别主机改全组表。（出处：指导 WP-7 :561–562、567、575；问题文件 §35.4。）
3. 对同一未改输入重复核验，条数、去重键与建议区域不得膨胀，有效 01 规则不被覆盖；仅在用户明确接受后才用新规则重做并单记新来源。若计数、建议或实际归类不符，保留脱敏摘要、逐实例差异和原报告编号，停止接收，由现场负责人恢复原副本及产物。无可核验的真实场景只记未覆盖，不从合成例推定现场通过。（出处：指导 WP-7 :561–562、575、581 与 §5.3 :864。）

## TC-REAL-H4-ETC-HOSTS-001

**NOT RUN / REAL_ENV REQUIRED** — 普通 Native LOAD、IB initial-setup 成功后更新项目 hosts。
环境分别记录 prod Ubuntu 24.04 和 AIR Ubuntu 22.04 原生管理服务器；IB APPLY 仅在有授权
IB 设备时执行。AIR 没有 IB 设备时该项记未执行，不得以 LOAD 或其他环境的回执代替。
执行人是 owner 或授权现场人员，验证 AI 只读；本卡不是 sudo、设备操作或重跑的授权。

### 步骤与预期

1. 管理员按[用户部署手册 `user-manual.html`](../user-manual.html)核对 LOAD 的显式管理端角色，以及 IB initial-setup 所需的固定角色声明。选用获准的项目、
   设备和维护窗口，保留已核备份。现场记录版本、项目代号、hosts 原摘要、属主/权限和
   项目段外字节摘要。使用不同、已获准且可区分的输入验证两个入口；不要为造证删改现场行。（出处：指导 WP-2 :388–389、402（guide-v3.1.10-approved-r1164）；`user-manual.html` 的 H4 本机角色声明。）
2. 用既有生产操作步骤由 sudo 执行带 `--host-role management-server` 的普通 Native LOAD。成功后核对本次权威清单：段标为
   `# BEGIN http-ztp devices <项目名>` 和相应的 END。合法 eth0 IP 去掉前缀，配完整名及
   适用的短名；已有 IP/名字不重复写，段外逐字不变，属主和权限不变。（出处：指导 WP-2 :387–388、393–394（guide-v3.1.10-approved-r1164），LOAD 成功路径与权威清单。）
3. 由 sudo 启动普通 IB initial-setup APPLY；以本次回执而不是目录最新报告核对：
   退出 0/2 都仅纳入本次确证完成的设备，失败设备不得新增。退出 1/75/130、无有效回执
   时不写。未实际发生的分支记录未覆盖，不在现场人为制造设备故障。（出处：指导 WP-2 :389、395（guide-v3.1.10-approved-r1164），OD-8 父子回执与已确证完成的范围。）
4. 在获准的重复操作中，对同一输入核对二次零写（内容、inode、修改时间不变）；
   如设备操作不可安全重复，保留未验证项。记录两次命令退出码、脱敏结果计数、
   目标文件前后摘要/元数据与本次回执标识；不外带项目清单、完整 hosts 或凭据。
   任一段外变动、失败设备新增或父结果与实写不符均先留证，交现场负责人决定恢复。（出处：指导 WP-2 :387、393、402（guide-v3.1.10-approved-r1164），段外不动和重复零写。）

### 本机证据边界

本机合成覆盖在 `test_cases/test_etc_hosts.py`、`test_cases/test_load_permission_repair_contract.py`
与 `test_cases/test_initial_setup_operator_reexec.py`，覆盖固定角色、父成功后的调用和回执筛选；
它们不构成本卡的任何现场通过项。

## TC-REAL-IBSW225-INTEGRATION-001 — IB2.25 成套运行、组件恢复及共同运行锁

- Case ID：`TC-REAL-IBSW225-INTEGRATION-001`；类型：direct / integration / scenario / real-environment。
  对应 IBSW-UPGRADE；状态 **NOT RUN / REAL_ENV REQUIRED**。适用 Linux 管理服务器及 NVOS。
- 风险与目标：防止错误设备写入、来源漂移、无备份覆盖、失败设备被重试、状态文件冒授权、
  初始化与升级并发写入及未验证固件放行。边界包含真实 entry/input/observer/executor/
  scheduler/pipeline、独立组件状态、管理端备份和初始化/升级共同内核锁。
- 本地证据：`test_ibsw225_http_initializer_guard_protocol.py`、
  `test_ibsw225_runtime_guard_exception_priority.py`、
  `test_ibsw225_initializer_report_finally_direct.py` 及
  `test_ibsw225_three_component_workflow.py` 的定向用例；设备 IO 使用合成替身，
  私有 inode 的互斥并不证明真实多 UID、跨进程、设备升级或断电验收。full 未执行。
- 前置：另行获得精确测试设备、隔离项目、维护窗口、SSH 信任和升级/恢复权限；固定整套
  入口/模块/shell/依赖的 SHA、Python/平台及实际版本，保留原 CSV/global 和包摘要。
  不从本卡推定生产、root、真实 PID/cron 或当前升级任务的管理授权。
- 步骤：先只读核对真实 hostname/管理 MAC/主机密钥、当前 OS 和配置健康；验证 HTTP 来源
  与全部实际所需包。逐组件验证成功、已达目标、OS 有序链、独立金丝雀失败/UNKNOWN、
  普通设备隔离以及 `--os-only`/固件单选的现场 OS 前置条件和未选组件零状态写入。
  可靠管理端备份完成后才允许安装；重启后新 boot、NVUE/实际版本/配置/健康/密钥均独立核验。
- 故障：保留断线、非零安装、未重启、服务未就绪、取回失败、报告/状态提交失败、来源变化、
  权限错误以及代表性中断/冷恢复。UNKNOWN 保留原请求和证据，不自动重发；共同来源、归属或
  可靠记录异常整批停止。SIGKILL/正常重启和模拟恢复不能替代断电。
- 共同运行锁：在另行授权的同机隔离入口验证双向互斥、完整收尾期间仍持锁、跨 UID 可安全
  参与及不安全类型/链接/权限拒绝；不删除持久锁 inode，不以 PID 文件清理未知进程。
- 预期与证据：逐目标/组件报告事实、PASS/FAIL/UNKNOWN/NOT_EXECUTED 和批次部分结果，
  保存脱敏完整命令/输出/退出码、状态与日志前后 stat/inode/SHA、包来源、备份、恢复见证。
  无法保存可靠记录不得宣称成功；不得保存口令/私钥，也不得把夹具结果回填为现场 PASS。
- 清理/回滚：仅由获授权操作者在隔离目标按确认恢复方案执行；核对配置/服务/密钥及管理端
  原始证据保留，失败设备人工复核。重跑先观察真实状态，不删除原失败记录或用新 run 重置授权。
- SFTP 已取得 client 后的中断清理补充（**NOT RUN / REAL_ENV REQUIRED**）：现场另行核验固定
  Paramiko 版本下，通道获取/超时设置失败或操作者中断时先显式关闭已取得的 client，再由原
  signed-session 收尾 transport/socket；外层 transport 关闭不冒称 client/channel 自有资源的
  显式关闭。保留原 Shared/resource 停止分类，以及已有操作者中断的对象和 cause；清理中的
  第二次中断不能替换原中断。没有原异常时的新中断仍传播，普通关闭失败仍安全 HOLD。
  本地 direct 与真实 driver→signed-session→SFTP 所有者流程仅替换底层设备 IO，不证明真实
  SDK/设备 FD 回收、断电或现场恢复。原期限、失败记录、重试及上述全部场景不变；没有省略
  场景、新增风险接受确认人或现场操作授权。
- v3.1.6 A4b/U2 扩展（R-024，**NOT RUN / REAL_ENV REQUIRED**）：每次真实重启（OS 每一跳、BIOS、CPLD 各一次）
  在新 boot 上 nvued 运行且 `nv show system version` 可用（`NVUE_READY`）之后，固定再等 30 秒才开始
  版本/配置/健康核对（预期出处：需求 R-024、指导 8.12；控制路径
  `tools/ibsw_upgrade_pipeline.py::NativeAdapter.advance` 先发 `NVUE_READY` 并记
  `POST_READY_SETTLE_STARTED`，到点记 `POST_READY_SETTLE_ENDED` 后才记 `VERIFY_COLLECTION_STARTED`）。
  这 30 秒计入该组件原期限、不重置不延长，跨期限按原 `COMPONENT_DEADLINE_EXCEEDED`；同一 boot 的再次
  就绪不再等，不重启的 NO_WRITE、只读检查和 `--verify-only` 不等。前置同本卡；执行人 owner 或其授权的
  现场人员，验证 AI 只读。证据：`run-report.json` 的 `verification_timeline`（每个 stage 的 boot_id、
  NVUE_READY、等待开始/结束、首个核对时刻与 deadline_remaining_seconds）及原始 health 输出。清理/回滚
  同本卡。风险：30 秒不保证现场健康都可用，N/A 仍按原 UNAVAILABLE/UNKNOWN 报告，不把等待当作健康通过。

## TC-REAL-IBSW-UPGRADE-USABILITY-001 — 固定 venv 切换、进程内 FD 软限制与检查后升级

- Case ID：`TC-REAL-IBSW-UPGRADE-USABILITY-001`；类型：direct / workflow / real-environment。
  对应 owner 2026-10-23 现场可用性三项；状态 **NOT RUN / REAL_ENV REQUIRED**。适用 Ubuntu 24.04
  管理服务器及 NVOS。
- 风险与目标：防止系统 Python 误跑、切换到不可信解释器、口令进入 argv/环境、FD 预算误拒或
  误放、并发提高后健康查询未完成被当作健康通过，以及把检查结论当成升级授权。
- 本地证据：`test_ibsw_upgrade_usability.py`（direct）与 `test_ibsw_upgrade_usability_workflow.py`
  （真实 entry/driver/observer/executor/pipeline，设备 IO 为合成替身；rlimit 为内存模拟；venv 为只含
  dist-info 的合成目录与记录脚本）。不证明真实 Ubuntu venv、真实 RLIMIT、真实 TTY 或设备行为。
  full 未执行。
- 前置：另行取得维护窗口与升级授权；记录入口/模块 SHA、`python3 --version`、`ulimit -Sn`、
  `ulimit -Hn`、`~/.venvs/http/ibsw-upgrade` 与 `~/.venv-upgrade` 的 `pyvenv.cfg`、`pip freeze`
  及目录属主/权限。不从本卡推定任何设备写入授权。
- 步骤：
  1. 历史 V1 步骤（v3.1.9 A6 已退役，现行 V2 不运行此命令；v3.1.9 指导 WP-4a）：
     当时不激活 venv，运行 `python3 upgrade.py --devices '<单台测试交换机>' --inspect-only` 的原预期是先出现一行
     `[RUNTIME] … Re-running once with fixed venv …`，随后检查正常；新进程 argv 与原参数一致，
     `/proc/<pid>/environ` 只多 `IBSW_UPGRADE_VENV_REEXEC=1`。
  2. 在临时 `HOME` 下放置不合格候选（其他用户可写、缺 paramiko 元数据、`pyvenv.cfg` 缺失）：应不切换并
     `HOLD [SSH_RUNTIME]`，列出两个候选、拒绝原因和创建命令；不得修改真实 venv 的权限。
  3. shell 中 `ulimit -Sn 1024` 后做小批次检查：应出现 `[FD] Raised … 1024 -> N`，同一 shell 的
     `ulimit -Sn` 仍为 1024。在硬限制较低的子 shell 中应出现 `[FD] Open-file hard limit … below` 及
     原有 `HOLD [FD_BUDGET_INSUFFICIENT]`。
  4. 交互终端默认检查（不带模式参数）：在提示处回车、输入 no 或等待 300 秒，均不升级且不问口令；
     再次运行并输入 yes：只问一次交换机口令，新 run 只含确认设备，`inspection_handoff` 指向检查 run。
  5. 大批量分别以默认并发和 `--parallel-limit 8`、`--parallel-limit 16` 做默认检查，对比
     `HEALTH_QUERY_FAILED` 数量及其 `query_diagnostic`（elapsed、budget、stream-complete、exit）。
- 预期与证据：保存脱敏完整终端输出、两个 run 目录、`run-report.json`（`readiness_scheduler.soft_limit`、
  `inspection_handoff`）、去除秘密后的进程 argv/环境快照和 `ulimit` 前后值。夹具结果不得回填为现场 PASS。
- 风险：提高软限制后预检并发回到设计值，可能增加 `HEALTH_QUERY_FAILED`（2026-10-23 现场并发 32 时多出
  7 台）；健康门不放宽、不自动重试，大批量需显式 `--parallel-limit`。venv 审核只覆盖有界目录，不是
  逐文件审计。
- 清理/回滚：删除临时 `HOME` 与测试副本；不删除原 run 证据；设备回滚按 TC-REAL-IBSW225-INTEGRATION-001
  的已授权方案执行。
- v3.1.6 A4b/U6 扩展（R-032，**NOT RUN / REAL_ENV REQUIRED**）：默认检查或 `--inspect-only` 的逐台
  `[READY i/n]` 块每个组件两行：组件名补齐 4 列，第一行 `current=<原值>` 后按工具已有 action 标
  `= target`（AT_TARGET_NO_FLASH、PREREQUISITE_VERIFIED）、`!= target=<原 target>`（UPGRADE_REQUIRED）或
  `? target=<原 target>`（REVIEW_REQUIRED 及其它 action），第二行原 `action=…`，OS 有非冗余路径时同行接
  `, OS path: …`（预期出处：问题文件 §21.2 owner 样例、需求 R-032、指导 8.20；控制路径
  `upgrade.py::_collect_readiness` → `_print_ready_device`）。CPLD 逐槽 current 全量显示、不截断；
  `[OS PLAN]` 等汇总与 `run-report.json` 的 `version_plan` 不变。只读检查，无设备写入；执行人 owner 或授权
  人员，验证 AI 只读终端输出。证据：脱敏终端输出与同一 run 的 `version_plan` 逐台比对。清理：无设备变更。
  风险：只是显示改动，不作为升级判断依据。

## TC-REAL-BACKUP-BOUNDED-ANCHOR-001 — 固定辅助脚本与原进程组监督

- 类型：direct / integration / scenario / real-environment；对应 backup bounded-process
  修复及 REQ7 当前完整验证的安全前置。现场状态 **NOT RUN / REAL_ENV REQUIRED**。
  本卡不授权真实 SSH、设备、服务、root、cron 或生产项目操作，不替代已有 host-key/
  BACKUP-AUTH 现场案例；普通发布门禁与 validation-only 判定均不变。
- 模块：`ztp/backup/yaml-collect.py`、`ztp/tools/_bounded_process.py` 与
  `ztp/tools/_bounded_process_launcher.py`，以及真实 worker 到 collector 的交付与执行路径。
  本地 direct/protocol/FD-alias、原六个 core 场景和 staged-worker workflow 是开发替代证据，
  不能冒称当前 full/check、设备升级、真实备份成功或断电验收。
- 前置：另行取得精确目标、维护窗口、凭据与现场操作授权及必要研发确认；先具备当前精确
  源码/测试/manifest/Python/平台的完整验证证据。实际安装的两个辅助脚本必须是正确目录中的
  single-link regular 原件，和 collector 固定源码摘要配对；缺失、变更或来源不明先拒绝命令。
  使用默认 SIGCHLD、无竞争 reaper、无并发 FD 替换的受支持上下文；不把有限前置称为任意
  native 线程/信号下的普遍证明。当前 macOS UID501 开发见证不等于 Linux/容器或其他 UID 验收。
- 正常步骤：验证 standalone 与实际 worker 的逐文件交付；依次验证正确退出码（包括非零17）
  与完整 stdout/stderr、原 argv/env/stdin、仅外层两个私有 FD/内层零继承，以及完整原件 alias
  census（逐文件交付与原件 alias census 的核对：`ztp/backup/yaml-collect.py::_run_bounded_process` 每条命令前调 `ztp/backup/yaml-collect.py::_verify_bounded_sources`，由它对两个原件各调一次 `ztp/backup/yaml-collect.py::_read_bounded_source`，核 single-link regular 与固定 sha256；控制路径：`ztp/tools/_bounded_process.py::run_bounded_anchored` 以 `ztp/tools/_bounded_process.py::outer_kwargs` 起固定 launcher，只经 `pass_fds` 交请求读端和状态写端；launcher 以 `ztp/tools/_bounded_process_launcher.py::command_kwargs` 起真实命令（原 env、原 stdin/stdout/stderr、`close_fds=True`、`pass_fds=()`）；退出码取 `ztp/tools/_bounded_process.py::effective_returncode`）。真实命令退出状态和持有组号的 anchor 状态分别记录，先信号原有未回收组，再回收原
  anchor；不得通过 PID 文件、getpgid 或已回收组号重新取得清理权限（控制路径：`ztp/tools/_bounded_process.py::finish` 先调 `ztp/tools/_bounded_process.py::signal_original_group`（发信号前先置标记，不 poll、不 getpgid、不按数字重新认领），再调 `ztp/tools/_bounded_process.py::wait_original_anchor`（未发信号不等待）；两种状态由 `ztp/tools/_bounded_process.py::run_bounded_anchored` 分开返回）。
- 保留故障：原始短期限与64KiB输出界、洪泛、成功 leader 后仍持管道或分离 stdio 的后代；
  原始构造前失败、读取普通异常/操作者中断和 cause 身份；部分初始化/丢失 anchor/收尾失败；
  请求错序/截断/尾随、缺真实状态帧、单独 EOF、父进程丢失、源码或 inode 换件。失败、UNKNOWN
  或未确认终止不得报成功；清理必须继续尝试其他确证自有资源，不能接管未知 FD/PID。
- 现场补证：实际管理服务器/容器、正常真实备份及10 worker并发、代表性中断、独立冷恢复与失败
  安全状态。保留关键命令提交及最后来源核验边界。SIGKILL/正常重启/模拟恢复不冒充断电；
  断电等高成本实验若暂缓，须另记保留/省略、理由、替代证据、残余风险与确认人，未验证不记 PASS。
- 证据：精确 HEAD/tree/dirty/diff/manifest、安装来源、Python及依赖身份、命令/退出码、完整
  日志的前后 stat/inode/旧前缀及完整 SHA/物理 BEGIN/END；原 command wait status、anchor
  signal-before-wait、原 FD/stream关闭、源文件身份、正常输出与脱敏错误。中间 stdlib FD 关闭
  历史若未观察必须标 `OMITTED_NOT_OBSERVED`，最终完整 FD 集合等价不能伪称逐次关闭见证。
- 清理/幂等性：只清理本轮仍强持有且来源/身份确证的进程、FD与私有目录；保留 UNKNOWN 与
  失败原件，不自动重试信号或覆盖现场证据。独立重读安装原件后再开始下一轮，不复用已删除
  路径的可执行缓存。现有正常、核心恢复及现场场景无删除、跳过、弱化或合并；没有新增剩余
  风险接受确认人，全部现场项继续 NOT RUN。

## TC-REAL-F02-LOCAL-GENERATION-001 — 本地配置代次的持久化与部分回放拒绝

- 方法 V2 后端补充（NOT RUN）：在另行授权的隔离存储中验证 ZTP/initial-setup 的
  私有 method receipt 与 replace-config V1 来源/schema 不能互借；非法方法来源必须
  在目录、锁及 journal 写入前拒绝。核对 V2 本地 pending → success/failed、旧观察
  不能撤销新代、receipt/replaceable pair 回放拒绝、10 个 fsync 故障点的 pending/HOLD
  和原像保留；独立 2270/14134 B canonical 最大正例接受、16 KiB 有限 wire 上界及
  任意低于正例的退化界不能通过 ACCEPTED。ZTP monitor 方法接入已补本地 direct 和
  真实周期流程，但 initial-setup 接入与完整方法生命周期仍 OPEN，不将本机
  合成 writer/reader 或 collector 边界 fixture 当作真机完成。
- ZTP 方法周期补充（NOT RUN）：在另行授权的隔离项目/设备核对所有采集任务
  提交前已持久发布本设备 pending/veto 严格整数代次；当前 parent、child
  manifest/marker、global/CSV 和本设备 YAML 的哈希/身份在同一次非交互 BatchMode
  采集前后仍相同。实际变更 DNS/NTP/timezone/key、替换当前发布 YAML 或 latest
  后，旧日志/收据不得晋升 config_apply、overall 或 handoff。保存完整命令/退出码、
  身份与受限 live/source 摘要、前后目录/文件身份及 journal/receipt 原像；恢复
  隔离项目与设备配置并确认无残留写者。本卡仍 NOT RUN，不授权真实设备写入。

- 类型：transaction / real-environment / isolated management filesystem；状态：**OPEN / NOT RUN**。本机先决为 `test_config_sync_authority.py` direct 与 `test_config_sync_authority_workflow.py` 的真实 manual writer → generation journal 流程；它们不证明真实设备、断电或整卷恢复。
- 前置：另行授权的可恢复隔离管理 VM/卷、脱敏项目和唯一受管写者；冻结 HEAD/tree、源码/测试/manifest、Python/平台身份、文件系统、UID/mode 与输入 SHA。禁止使用 live/AIR/prod、实际设备或真实服务。独立 S5 后端按 owner 窄豁免保持 owner-waived，不计 PASS。
- 步骤：执行真实配置写入前观察 pending/veto 及严格递增整数；确认后以同会话 BatchMode 身份和 live digest 产生本代回执，再使下一轮预检失败、交互身份不足或 teardown，旧成功不得重新成为当前。只读 preview 不得铸造或撤销代次。分别重放 journal、witness、writer witness 或旧 replaceable pair，必须拒绝并保留原像；合法 schema-v1 最大 journal 正例为独立 1852 B，有限读取上界 2048 B，低于正例的退化界必须拒绝，不能截断。
- 故障与证据：在受控临时文件 fsync、rename、目录 fsync、HOLD 删除及最终目录同步边界注入崩溃/错误/名称交换；重启后只能保留 HOLD/未知，不补造成功。记录完整 argv/exit、原始 traceback、物理日志顺序、前后 inode/size/SHA、owner/mode、目录清单和清理路径。最终同步时替换 journal/witness 也必须拒绝、保留外来对象并重新保留 HOLD。
- 消费端步骤：真实 worker 接纳后再撤销或启动下一代 pending，旧回执字节虽保留也不得继续晋升；篡改自身 generation/命名空间/摘要或 summary/target generation 均拒绝。读取 summary 期间换代必须在最终代次复核时撤销正向返回；移走本地历史后只读查询不得重建历史。保存 writer → worker 两端身份、回执原像和每次查询结果；本机 workflow 不替代本卡现场执行。
- 项目 teardown：在另行授权的隔离副本执行正式 unsetup，确认 V1/V2 旧成功在托管链接/清单删除前撤销，代次不增加且原回执保留；dry-run 不改动，缺失或不安全历史、HOLD、新写者/设备集合变动必须拒绝并保留链接/清单。保存前后完整目录身份、journal/witness/锁摘要、argv/退出码与服务/cron 清理见证；故障时保留隔离项目并按已授权恢复流程处理，不重放旧成功。本机 backend → unsetup 临时目录流程仅替代 runtime/cron 前提，不代替现场执行；本卡保持 NOT RUN。
- 同连接观察：在精确授权的隔离设备上验证 post-apply 的 hostname、所选 endpoint MAC 与 live NVUE 由同一次 BatchMode SSH 返回；两次连接之间的目标替换不得通过旧身份探针授权。缺少协议头、MAC/hostname 不符或 NVUE 非零退出使当前代 failed/veto，旧成功不得回放恢复。保存原始受限证据、同连接 argv/退出码和 journal 前后像；本机私有 shell 与 writer workflow 不等于现场执行，本卡仍 NOT RUN。
- 九阶段传输观察：在授权隔离设备核对 monitor 原 BatchMode SSH 的 live NVUE v1 frame 与实际命令退出，保留尾部换行及原始文本 SHA256；缺失、重复、截断、非零和不同连接的输出不得提供成功摘要。无 NVUE 的适用设备保留 unavailable/failed 诊断，不因此伪造配置收据或更改健康分类。该传输字段不是本地代次或完成权威；现场卡仍 NOT RUN，本机仅执行私有 fake SSH/remote shell。
- 配置 result v1：成功对象为闭合 23 字段，失败对象为闭合 16 字段且不携带成功证明；独立最大 canonical 正例 14331 B、固定有限读取预算 16384 B。在现场副本检查未知版本/成员、非严格类型和超限原始文件（含空白填充）拒绝且保留；退化预算小于最大合法正例时不得声称接受。保存 writer/worker 原始像与 journal 对应摘要，本机最大正例和真实 writer → worker 测试不替代本卡 NOT RUN 状态。
- 后台状态：成功状态保存自身证明后，使回执丢失或本地权威撤销，再重启 worker 并恢复原回执；该代旧成功须保持持久撤销。下一合法同源更高代次才可替代否决，不受旧状态未来墙钟影响。记录状态与 journal/receipt 三方原像、撤销记录及重启后结果；断电期间未持久化的状态不得猜作成功，本卡仍 NOT RUN。
- 观察者撤销竞态：在 worker 读取旧权威后、持写锁比较之前，让唯一受管配置写者启动新代次；旧代 compare-and-revoke 必须不改动新代次。旧状态仍精确绑定当前代时，撤销须持久写入本地 journal；回放旧状态与旧回执仍不得恢复成功。仅在本卡隔离副本故障注入，保留三方前后像和锁内比较结果。
- 状态发布耐久性：在隔离卷对 worker 状态的文件 fsync、原子替换、目录 fsync 边界注入断电或错误；已有像保留原字节/权限，首次发布失败不得遗留新成功。同步期间置换暂存文件为符号链接、硬链接、其他文件或改变权限，或置换最终状态，必须拒绝并保留外来对象，不回退覆盖它。本机 direct 与真实 writer → worker 的 I/O 故障注入已覆盖这些拒绝路径，但本卡断电执行仍 NOT RUN；留存持有 FD 与命名对象的前后身份、原始故障和恢复后状态。
- writer 发布耐久性：同样在 result/summary 的持有 FD、暂存命名对象、rename 和目录 fsync 边界注入置换/失败；不得采用或清除外来对象，已有像回退须保留原字节和权限，新建父目录项必须逐级同步。真实 result stage 被换成外来链接后，journal 只能维持 pending/veto，不得晋升成功。记录目录链、各持有/命名对象身份、前后像及拒绝路径；断电现场仍 NOT RUN。
- 发布权限边界：在隔离副本把旧 result/worker 状态或最终父目录改为 group/other 可写，或由另一受授权测试 UID 持有；发布必须拒绝并保留旧字节、inode 与权限，不得 chown/chmod 修补证据。文件同步后才改变父目录权限也须拒绝；worker 不允许请求可被其他主体写入的新状态 mode。本机以私有目录、真实 chmod 与模拟当前主体覆盖这些边界，不等于现场多 UID 验收；本卡仍 NOT RUN。
- 范围与清理：journal、witness 和持锁 writer witness 在同一恢复域；**不抵御三份镜像一起或整机/整卷回滚**，不得宣称独立防回滚后端。仅恢复隔离卷与自建对象，保留故障证据，核对原像与无残留写者。此卡 NOT RUN 不阻断 owner 授权的本地开发，但不构成发布证明或 F02 整体完成。

## TC-REAL-ISSUE-0007-ROLE-LINK-001 — J2 模板不强制物理链路 FEC/MTU

- Case ID：`TC-REAL-ISSUE-0007-ROLE-LINK-001`；类型：real-environment / Cumulus NVUE / link behavior；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。本机先决为 `test_cases.test_issue0007_role_link_contract` 的独立 direct 和 `test_cases.test_issue0007_role_link_workflow` 的真实生成器→发布脚本工作流 GREEN；本机合成通过不证明设备对省略字段的行为。
- 前置条件：仅在 owner 另行授权的可恢复隔离 Cumulus VM/交换机和脱敏项目副本执行。冻结精确 HEAD/tree、输入、生成 YAML、设备 NVUE/链路前像、平台及端口能力、服务状态、快照和回滚责任人；不得连接生产网络、真实客户设备、live 项目或真实 crontab。先确认验证端口允许短时中断。
- 步骤与预期：对八种角色各生成至少一份配置，分别覆盖普通 SWP、bond 成员、BGP 口、适用的非 localbond 分支和 breakout 父口；核对 23 个原纯 `fec: auto`/`mtu: 9216` 的模板块均不再产生 `link`，其 `type` 保留，12 个 breakout 模板块及渲染后的 `lanes-per-port` 保留。用真实发布入口验证 MAC 链接，再在隔离设备检查 `nv config show`、NVUE apply 退出码及链路状态；记录省略后的实际设备行为，不预设设备默认 FEC/MTU，也不把某个设备平台结论推广到其他型号。
- 证据、清理与风险：保存脱敏命令/退出码、配置与发布文件 SHA、端口和设备型号、应用前后 NVUE/链路状态、快照和恢复核验；仅回滚隔离对象并核对前像。任一角色/分支缺失、设备行为不明、无法恢复或未真机执行时保持 OPEN，不授权 AIR/prod 发布。

这里保存不能在本机隔离测试中安全、真实地完成的验收案例。它们不是自动化回归的替代品；
对应解析、事务和失败分支仍应在 `test_*.py` 中使用 fixture 自动覆盖。

部署模式、通用容器与迁移边界见
[用户部署手册 `user-manual.html`](../user-manual.html)；下面只登记必须在
Ubuntu、Docker、adapter、网络隔离或真实设备上取得的证据。

## TC-REAL-RUNNER-PREFLIGHT-001 — 操作系统 loopback 限制与选测早拒绝

- 类型：scenario / real-environment；对应 PF1–4；完整真实 OS 矩阵是 macOS 与 Linux 各自一份
  loopback 允许证据和一份拒绝证据；单一 OS 的两种权限状态不能关闭另一 OS 的行。
- Status: OPEN / NOT RUN（真实 sandbox/namespace 权限切换；合成 audit-hook 拒绝不冒充 OS 证据）。
- 自动化：`test_runner_preflight.py`，固定历史 Git blob、真实 throwaway Git 和 runner CLI，
  clean/staged/unstaged/untracked/ledger-only、Git 失败、bind 成功/拒绝/关闭、只读/suite/fallback/watch。
- 风险与目标：防止长测试运行后才发现必需的 loopback 权限缺失；涉及 runner → shared authority →
  unittest → ledger 边界。不连接设备、远端、生产服务；不创建持久 listener 或 sshd。
- 前置条件：双方绑定的已审阅干净候选、受管 Python/依赖环境、独立临时 clone；记录候选/测试/
  manifest/ledger SHA256。由操作员提供一份拒绝 AF_INET bind 和一份允许 loopback 的本机环境，
  不修改生产防火墙或全局安全策略；不得用 skip/force、ledger-only 例外或削弱断言代替。
- 步骤：分别在两种环境对相同候选执行 `--suite ztp-runtime --preflight`；记录完整 argv、平台/
  sandbox 身份、exit/stdout/stderr。拒绝环境再执行该 suite 的实际 runner；必须在 unittest 子进程
  出现前报 EFF E-1。对 `--list-suites`、`--all --list`、`--check --require-full` 记录无新增 bind。
- 预期与证据：允许环境只完成一次 `127.0.0.1:0` AF_INET/TCP bind 后关闭；预检不启动测试，
  ledger 前后逐字节一致。拒绝环境退出 2、明确 scoped rerun，不算通过/skip；子进程与 socket
  观察证据由本机外部观察器提供。check 的原证明结果独立保留；能力通过不能关闭 full/check、H 或 R2。
- linked-worktree 行：在真实 `git worktree` 运行会以独立 EFF E-3 要求回到 main checkout；不把
  authority 的 `.git/index` 合同改写为 linked-worktree 支持，也不以此结果冒充 clean PASS。
- 故障注入与清理：分别使用 OS 权限拒绝与允许，不连接/监听；检查探针 FD 无残留，仅清理本案
  自建临时 clone、外部观察记录与缓存。保留哈希绑定证据；重复执行不改变源码或批准文件。

## TC-REAL-IMAGE-CONTEXT-001 — 镜像 COPY 成员与物理树拒绝边界

- 类型：integration / real-environment；对应 IMAGE-CONTEXT-SAFETY H1–H4 / AM-1–AM-9。
- Status: OPEN / NOT RUN（legacy builder、Ubuntu 双架构正式镜像；本机最小合成 BuildKit 证据另记，不能代替准入）。
- 自动化：`test_image_context_safety.py` 独立 literal ALLOWED controls、producer 表驱动的 runtime
  fixture（与实际 setup/activation 消费者核对）、镜像专用 physical guard、
  Dockerfile → activate CLI、live 项目允许、preloaded 内嵌树检查。禁止从实现选择结果生成预期。
- 前置：只允许专用本机 Docker context 的 Unix socket 与内建 docker driver；权限不足、远端
  context、缺少 buildx 必须失败，不回退真实仓库构建。不得提供私钥、项目输入或生产目录。
- 本机步骤：显式执行 `HTTP_TEST_SYNTHETIC_DOCKER=1 python3 -B -m unittest -v
  test_cases.test_image_context_safety.SyntheticDockerMembershipTests`。测试临时生成无害文件名
  marker，分别读取三份 ignore 规则；每份各测试全部声明运行时绑定的普通文件、指向合成
  项目的 resolving symlink 和 dangling symlink 三种形态，名字/目标字符串来自 producer
  表，不读取 live project/target 内容。同时放入模板 `99-output*`、lock、history、多层/
  混合大小写凭据与空 `.ssh`、`*-sample`、日志/状态子树。
  generated 边界：同一 image-only host-state 词表驱动 ignore 和 gate；`.setup_manifest`、
  container/desired/runtime state、DHCP hosts、monitor/monitor.html、REFERENCE_ONLY_SUBTREES
  及 zip 均拒绝。named 子树入口和后代均拒绝，中性父目录不算 manifest 成员；无项目身份
  的空 `__pycache__` 壳是 directory-only residual，文件/链接不能借后缀不入选而获豁免。
  真实 package helper → activate 生成该合成 live tree 的 manifest；外置 Dockerfile 仅
  `FROM scratch` 和 `COPY . /`。本地输出 terminal（文件/软链接对象，不含目录壳）扣除
  唯一载体 `infra/docker/deployment-source-manifest.json` 后，必须同时精确等于 package
  manifest 的路径集合与独立 ALLOWED；空 `.ssh` 及所有 named 禁止子树入口也不得保留。
  随后真实 activate CLI
  必须通过 physical + manifest 检查，且 manifest 字节不变。任一额外成员都失败。
  BuildKit 专用 ignore 分支故意把 root ignore 设置为全排除，验证专用文件确实生效。
- legacy：在支持 legacy builder 的专用本机复用同一合成目录与两份 root ignore 副本；使用
  `DOCKER_BUILDKIT=0`，记录 builder/engine/OS/架构、构建及导出退出码和实际成员清单。
  不支持 legacy 的新引擎不是 PASS；不得为验证它而改宿主配置或降级 Docker。
- 正式 Ubuntu：经授权的干净公开 source tree 构建必须通过镜像专用 gate；另在合成镜像树中
  加入 manifest 未列出的项目目录或凭据名，要求 physical gate 在 live 比较之前拒绝。
  live 同路径中合法 DAY0 项目不能被 image-only 规则误拒绝。两架构、镜像/source exact digest
  及验证日志必须独立绑定；本机合成 COPY 不证明正式依赖安装、服务或真实设备工作。
- 证据：完整命令/退出码、三份 ignore 与 candidate SHA256、输入 literal 清单、实际导出清单、
  engine/buildx/平台身份、拒绝与正向结果。默认 unittest skip 明确是未执行，不是准入证据。
- 历史本机记录（2026-09-17；仅旧 clean-shaped fixture，不证明上述 live-shaped 矩阵）：
  Docker Desktop Engine 29.4.2，buildx v0.33.0-desktop.1，内建
  docker driver / BuildKit v0.29.0，Unix socket context `desktop-linux`；三个合成上下文的
  精确文件成员断言通过（1 test / 3 subtests）。原始证据由双日志绑定，不作为 legacy、Ubuntu
  双架构正式镜像或服务准入 PASS。上下文名选择错误、inspect 不支持 format 的两次前置失败
  已单独保留，未放宽任何文件成员断言。
- 历史本机修订记录（2026-09-18；仅旧 17 路径 fixture，不证明 producer 完整性或 AM-7–AM-9）：
  独立 17 路径普通文件/软链接矩阵共六组，真实 COPY 成员与
  导出树 physical + manifest 校验均通过。首次发现 `finished-history/**` 留下空目录导致
  六组 gate 拒绝；补充目录本身拒绝后重跑，保留失败与成功原始日志。
  大小写 marker 使用不同父目录，先断言全部 75 个 literal 输入真实存在，防止 macOS
  大小写别名合并；该 fixture 断言曾复现 75 对 71 的碰撞，修正后须重新测量 COPY。
  最终矩阵证据不关闭
  legacy、Ubuntu 双架构正式镜像或生产服务门禁，exact candidate 与证据 hash 由双日志绑定。
- 清理/风险：临时上下文和 local export 由 TemporaryDirectory 回收；不启动容器、不打业务 tag、
  不使用网络。可能留下本机仅含合成 marker 的 build cache；不得执行全局 prune。
  历史 image/export 的潜在污染仍待逐对象清点，任何重建、删除或撤回另需精确授权。

## TC-REAL-DHCP-001 — AppArmor 与 DHCP 事务安装

- Ubuntu 管理服务器启用 AppArmor enforcement。
- 确认首次 `dhcpd -t` 使用 `/etc/dhcp/.load-dhcp-transaction-*/staged/`。
- staged 与 final 两次语法检查均通过；无 AppArmor DENIED。
- 四个最终文件 hash 与 DHCP manifest 一致，临时事务目录已清理。
- 任一步失败时 parent release 未提交，旧 DHCP 与 YAML latest 已恢复。

## TC-REAL-DHCP-002 — Cumulus/NVOS/未知平台 DORA

- 抓包验证 option 60 Cumulus 获得 option 239。
- 验证 option 61 `NVOS##` 与 option 77 `NVOS-ZTP` 获得 option 67。
- 真正未知平台只能获得 lease，不得收到 ZTP URL/bootfile。
- DHCP release、expiry、地址重分配后旧身份不得继续有效。

## TC-REAL-OOB-001 — OOB 双路径与 transit 身份

- OOB Leaf 用前面板 swp 从 ZTP server transit 网段取得 bootstrap。
- bootstrap 使用 eth0 MAC 下载唯一专属 YAML。
- apply 后 transit 路径消失，监控只用最终 eth0 地址 SSH，并再次核对管理 MAC。
- 同 IP 重分配、跨 AIR/Production 或伪造 HTTP GET 均不得冒认 canonical 身份。

## TC-REAL-ZTP-001 — Cumulus 完整 ZTP

- 验证版本、网络、专属/default 配置、`nv config apply/save`、SSH key、持久日志和 receipt。
- 日志从第一行写入 `/var/lib/nvidia-ztp/logs/`，latest pointer 指向本轮文件。
- `/run/nvidia-ztp.*` 私有工作区在退出后清理。
- apply/save/key 任一步失败时页面阶段、证据和回退状态准确。

## TC-REAL-NVOS-001 — NVOS 完整 ZTP

- 分别验证 IB/NVLink、eth0/eth1 身份、option 61/77、apply/save 和重启。
- 未绑定 NVOS 不得进入正式 IB/NVLink 完成状态或触发错误 SSH。
- factory reset、强制 ZTP 和 image/version 分支均形成新的轮次证据。

## TC-REAL-REQ10B-DAY0-KEYS-001 — Day-0 服务与公钥的真实管理边界

- 类型：scenario / real-environment；对应需求 10B.5–10B.8、10B.11 及 B10-8。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。这张卡只登记 owner AIR/prod 验证阶段需要取得的证据；本卡、离线 direct/workflow 通过或草稿本身均不授权现在连接、配置、重置任何设备、服务、Docker 或生产环境。
- 自动化先决：本卡现场验证前，必须先取得当前 exact candidate（同一逐字节未变整树）的 `test_req10b_services_keys_contract.py`、`test_req10b_services_keys_workflow.py`、`test_req10b_global_link_contract.py`、`test_req10b_global_link_workflow.py` 和完整 manifest 映射的 Codex 落地整树 full/check 证明，以及 Claude 在该逐字节未变整树上的 `--no-approve` full 结果；任一证明缺失、过期或树字节不一致即 STOP。真实测试不代替这些门禁。记录 HEAD/tree、全受管路径清单与摘要、平台/Python/NVOS 版本、命令选择、两轮 full 证明身份，不以旧候选或项目目录名代替逐字节绑定。
- 风险与目标：证明项目切换时 setup/unsetup 的两层 IB 公钥链接不会遗留旧项目 key，管理端 P1 生成的 v4 target cache 对每把 key 的内容、指纹和来源有约束；OOB Leaf 上的 Ethernet P2 不需要 PyYAML、`01-global.yaml` 或 `ssh-keygen`；真实 `NestedResponder` 只安装到目标 IB 的 `authorized_keys`，不改写项目 `mgmt-server.pub` 或笔记本 key，也不把单把私钥的回连结果冒称所有 key 可回连。
- 前置条件：owner 对**精确**隔离 AIR simulation 或可恢复的测试交换机、管理服务器、OOB Leaf、目标 IB、项目输入快照及操作窗口另行书面 go；不得默认指向生产设备。先冻结设备身份、当前管理连通性、`nv config show -o commands`、IB `~/.ssh` 和 `authorized_keys` 的安全元数据/指纹、setup manifest、两层链接 `lstat/readlink`、target cache 元数据、审计日志与恢复点。使用本案临时生成的管理和笔记本测试 key；私钥只留在各自受控主机，原始私钥、公钥全文、完整 cache 和 `authorized_keys` 不回传，只回传允许的 SHA-256/SSH 指纹、mode、owner、计数及脱敏差异。事前确认独立恢复路径、保留现有登录方式与断连回退责任人；不满足即 BLOCKED，不尝试破坏性负例。
- 正向步骤 1（setup/切换）：在已授权的测试项目 A 中经正式 load/`01-a-setup.py` 注入、发布非空 `laptop.pub`、`mgmt-server.pub` 与一把额外 `.pub`，保留一个 0 字节占位。记录 `ztp/config/publickey` 与 `infiniband/publickey` 中同名链接的来源、目标和 manifest；`infiniband/bringup/xdr-initial-setup/publickey` 必须是 Git 跟踪的相对桥 `../../publickey`。切到独立项目 B（不同 key 集）后，两处 setup 托管目录都只保留 B 的非空 key 链接，A 的过期链接消失；运维自建普通文件/非本轮托管对象保持原样。缺少一级项目链接或公钥时，公钥阶段明确记 skipped，不妨碍合法 Day-0/服务阶段。只读确认 `mgmt-server.pub` 仍由 load 准备、initial-setup 未写该项目文件。
- 正向步骤 2（P1/cache）：在管理端通过受支持入口生成 v4 target cache；逐个源 `.pub` 以独立 `ssh-keygen -l` 校验其**每一行**，再比较 cache 中的 key 内容摘要/指纹与冻结源，不回传 key 全文。替换或新增任一 `.pub`（在隔离测试项目）后，证明旧 cache 被判 stale 并重建，目标只得到新 key 集；0 字节、格式坏、混合一条有效加一条 `ssh-keygen` 无效的 key，以及旧版本/篡改 cache，均须在任何 IB 授权文件写入前拒绝或明确跳过，不能借另一行有效而通过。删除 `01-global.yaml` 只使服务阶段按合同跳过，不使 Day-0 或可用公钥安装崩溃。
- 正向步骤 3（真实 P2/安装）：在已授权隔离 OOB Leaf 使用由管理端生成并验证的 v4 cache 走真实 Ethernet P2；该叶无项目 `01-global.yaml`、PyYAML 和 `ssh-keygen` 可用时仍须按 cache 完成受支持服务命令与 key 安装，且以受控命令审计证明确实未调用 `ssh-keygen`（不能仅凭 PATH 声称未调用）。对一台已完成 Day-0 的 IB 重跑：Day-0 不重写，服务阶段仍补齐缺失的 DNS/NTP/timezone；服务阶段作为独立 apply/save 事务，失败仅记该设备并继续其他设备，且不回滚已生效的 Day-0 地址/hostname。对全清/仅服务项清除两种恢复状态分别留证；设备差异值按 B10-9 只报告，不以 `--force` 覆盖。真实 `NestedResponder` 进入正确 IB 用户会话，把两把固定 key 和额外 key 按 key identity 装入 `authorized_keys`，`.ssh` 为 0700、文件为 0600、既有未知行/注释/选项保留。重复运行和只改注释不得产生重复 identity；原子发布中断不得留下部分文件或临时文件。
- 验证边界：只有本机确有对应私钥的管理 key 可从管理服务器执行真实纯公钥回连并比较目标身份；笔记本 key 与其他无本地私钥的 key 只能判“已安装、未验证”，除非 owner 另在持有其私钥的主机明确授权独立回连。不得为做验证复制笔记本私钥到管理服务器、OOB Leaf、cache、日志或证据包。连接失败、错误目标身份、未按 identity 去重、权限错误或原有授权行丢失均 FAIL/BLOCKED，不得用报告文本降格为 PASS。
- 负例及恢复：在隔离项目分别测试错项目链接、悬空/恶意链接、普通文件占位、旧 key 残留、cache 摘要/版本/源 mtime 不匹配、单行坏 key、IB 登录中断、`authorized_keys` stage/rename 故障及重复运行；每一例保存操作前后允许的文件身份/摘要、命令退出码、设备身份和事务日志，证明错误时不改写其他项目、其他设备或既有授权文件。不得对生产 key 或真实保留登录路径注入故障。最后以正式 `02-unsetup.py`/受支持恢复流程清理本案 setup 托管两侧链接和测试 key，保留运维自建对象；逐项复核 manifest、cache、IB 授权文件、设备配置、连通性和恢复点。无法确认恢复则保留隔离并报告 BLOCKED，不做盲目删除。
- 判定与证据：分别列出 setup双目录、cache P1、Ethernet P2、真实 NestedResponder、管理私钥回连、笔记本安装但未验证、负例、unsetup/恢复的 PASS/FAIL/NOT RUN；任一子项未运行不得汇总整卡 PASS。保存完整 argv/exit、脱敏 stdout/stderr、时间线、前后 SHA-256/SSH 指纹和权限、设备/NVOS/平台身份、cache 版本、源和目标项目绑定、独立见证签名；不保存密钥材料。此卡不关闭 AIR/prod 其他服务、ZTP、Docker、H、F01 或 release 门禁。

## TC-REAL-REQ10C-AUTO-001 — 自动部署与同 UID crontab 静默验证

- 随 D1 退役（v3.1.3，O3）：initial-setup 已没有 `--auto` 和 `--credentials-file`，本卡的安装、自动移除与持续轮次不再可执行，ISSUE-0016 窄例外同时退役（O2）。本卡保留作历史记录，标题与状态不改；原「`02-unsetup.py` 清理」的要求移到 `TC-REAL-D1-AUTO-RESIDUE-001`（旧 auto 残留的只读普查与清理）。
- Type: real-environment / owner-authorized isolated AIR-management validation; requirement REQ10C §10C.1–10C.9, dependent on REQ10B key/service stage.
- Status: OPEN / NOT RUN. Hermetic tests do not satisfy real cron UID, OOB Leaf, or IB device claims.
- Risk: `--auto` can install a 10-minute user crontab and retain `auto.env` containing credentials; it can modify a test IB switch and OOB Leaf. Never run against production or uncontrolled user crontab.
- Preconditions: owner explicitly selects an isolated management host, test project, OOB Leaf and IB devices; records authorized user/uid, rollback access, exact CSV/P2P hashes, current device states, and a protected evidence directory. First confirm the landed whole-tree Codex and same-byte Claude validation-only full proofs plus the local REQ10B stage tests. For AIR/prod validation only, the owner-authorized ISSUE-0016 exception may show exactly three executed FAILs in the non-cooperating same-UID writer tests; all other failures/errors/new skips or a missing/stale validation-only full proof STOP. This exception does not assert concurrent crontab safety or authorize final production publication. The **real** REQ10B service/key stage remains part of this owner-run validation, not a pre-validated fact. Preserve initial user crontab, project state, device config, and credential-file metadata without copying secret values into evidence. One intentionally foreign crontab line is preserved as a negative control.
- Same-user crontab writer exclusion: before **each** REQ10C install, unattended auto-removal, and `02-unsetup.py` cleanup, inventory every other process, automation, service, and operator session that can invoke `crontab` for the same UID. For an unattended run, keep the external exclusion continuously in force from enrollment until its auto-removal completes; a one-time check at setup cannot witness an unknown future cleanup instant. Record writer owners, identities, quiescence start, and a witness that their crontab **writes remain fully silent for every entire read–modify–write interval**; keep the exclusion in force through the final `crontab -` completion and before/after byte comparison. The project-owned `auto-crontab.lock` only serializes this project's three operations and cannot exclude noncooperating writers. If any other writer cannot be held silent, becomes active, or its state is unknown, STOP before the operation (or mark an in-flight result unproven and preserve evidence); do not infer exclusivity from a second `crontab -l` read or a post-write check. For the unattended mode, release the external exclusion only after the final auto-removal and foreign-entry comparison are recorded; for separately authorized unsetup, release it only after that cleanup transaction and comparison.
- Positive sequence: first interactive `--auto` handles currently ready IB; if all CSV IB are already configured it exits without cron or secret file. Otherwise it prints forced-password-change and credential-retention warnings, installs exactly one own `*/10` line under the invoking UID and creates one owner-only `0600` `auto.env`. During subsequent no-TTY invocation, a newly available OOB Leaf is key-installed using its first-login password; later logins prefer key and use the authorized password fallback only on key failure. An IB device becoming reachable is configured Day-0, then services, then key; every round takes fresh OOB interface/network and candidate/cache provenance. When all CSV IB are configured, only the own cron line and own `auto.env` are removed, foreign crontab entries and unrelated files remain unchanged.
- Fail-closed sequence: inject symlink/hardlink/wrong-owner/world-readable/oversized/duplicate/unknown-key `auto.env`; each stops before network or device mutation. Inject one transient port/key failure (later round retries) and one partial/terminal Day-0 state (same input does not repeat unsafe mutation; changed CSV/P2P bytes trigger re-evaluation). Launch two overlapping rounds and prove one cannot perform any device operation while the other holds the lock. Induce crontab write/cleanup failure and prove visible non-success with recoverable owned state. Inject no valid `O_NOFOLLOW`/`O_CLOEXEC` support only in the hermetic environment, because changing a real host's OS flags is not a safe physical action.
- Evidence: exact command/exit-time/PID/uid, redacted stdout/stderr and cron log with no secret values, before/after `crontab -l` byte hashes and own-line count, the three separate same-user writer-inventory/quiescence/restore receipts, `auto.env` `lstat` type/mode/uid/nlink/size/hash only, CSV/P2P and cache origin hashes, OOB/IB nonsecret fingerprints and config diffs, stage-order receipt, lock contention trace, negative-control foreign-entry byte equality, clean-up receipt. Bind each to the same landed candidate and selected device identities.
- Cleanup: stop own watcher and remove only the own crontab entry; invoke real `02-unsetup.py` scoped to the test project, verify owned state deletion and foreign retention; restore isolated device config and original crontab from the protected baseline; destroy test credential file without publishing its contents. Any cleanup failure remains OPEN and blocks validation.
- Automated coverage intended: REQ10C direct `test_req10c_auto_contract.py` plus multi-real-script `test_req10c_auto_workflow.py`; candidate direct/workflow tests are locally ported; exact landed full proofs and owner real-environment execution remain OPEN.

## TC-REAL-D1-AUTO-RESIDUE-001 — 旧 auto 定时任务与 auto.env 残留的只读普查和清理

### 基本信息

- Case ID：`TC-REAL-D1-AUTO-RESIDUE-001`。
- 名称：部署 v3.1.3 后，用过 DEV `--auto` 的管理服务器上旧 auto cron 行与 `auto.env` 等残留的只读普查和清理。
- 类型：real-environment。
- 对应需求：`--auto` 退役（owner 2026-11-02，需求文档 :557；O3）；`02-unsetup.py` 的旧 watch 清理保留到 K6r（O11）；
  步骤取自指导 5.5「要手工处理的」（指导 :1380-1392）。原 `TC-REAL-REQ10C-AUTO-001` 的「`02-unsetup.py` 清理」要求移到本卡。
- 自动化文件与测试方法：`test_req10c_auto_workflow`（`02-unsetup.py` 旧 watch 清理：非协作同 UID 写者、跨进程串行化、
  无链接清理、只剩标记的清理、不安全 `auto.env` 保留、两条 paused-watch 用例）；`test_unsetup_operator_crontab`
  （root 代表操作员时的 `crontab -u`）；`test_ibsw225_initializer_help_guard` 的
  `test_retired_auto_and_credentials_file_are_unknown_before_guard_or_report`（两个参数按未知参数以 2 退出）。
- 适用平台：management-server（Ubuntu 24.04）。
- 状态：**NOT RUN / REAL_ENV REQUIRED**

### 风险与目标

- 要防止的故障：残留的 auto cron 行部署后每 10 分钟以参数错误退出、往 `auto-cron.log` 追加报错，明文 `auto.env`
  一直留着（指导 :617）；用管道 `crontab -l | … | crontab -` 手工删行时，`crontab -l` 出错会装进空表、删掉这个用户
  全部 cron 行（指导 :618）。
- 涉及的边界：操作员与 root 各自的 crontab；状态目录 `xdr-initial-setup-logs`（经链接落在
  `<项目>/99-output-ib_nvl/bringup/xdr-initial-setup-logs`）。
- 成功标准：两类旧 auto 行（带 `# http-v3-req10c-auto` 标记的和旧写法）计数为 0，其他 cron 行逐字保留（指导 :1389）；
  残留文件按步骤删除（指导 :1391）；证据不含 `auto.env` 内容（指导 :1392）。

### 前置条件与输入

- 只在用过 DEV `--auto` 的服务器上执行（现场经 v15 不可能用过，O3）；已部署 v3.1.3，`--version` 打印本版版本串。
- 没有 initial-setup 或升级在跑；操作员身份与项目路径已记录；要清 root 自己的 crontab 时由 owner 授权 root 执行。
- 在没有其他同 UID crontab 写者的窗口里执行。

### 步骤

1. 只读普查，只出行数和元数据（指导 :1382）：`crontab -l 2>/dev/null | grep -c -F '# http-v3-req10c-auto'`；root 下另查
   `crontab -u <操作员> -l 2>/dev/null | grep -c -F '# http-v3-req10c-auto'`；旧写法用
   `grep -c -E 'initial-setup\.py --auto --apply --yes --credentials-file'`；文件用
   `find <状态目录> -maxdepth 1 \( -name auto.env -o -name 'auto-*' -o -name auto.lock \) -printf '%p %u %m %s\n'`；
   不用 `cat`、`less`、`head`、`cp` 碰 `auto.env`。
2. 确认没有轮次在跑（指导 :1383）：`<状态目录>/auto.lock` 存在时用 `fuser -v` 或 `lsof` 只读查看，不用 `flock` 探测。
3. 先删 cron 行、再删文件，按「先落盘、核对、再装」（指导 :1384；反过来会踩 `02-unsetup.py` 局限 1，指导 :505）：
   1. `crontab -l > <备份>`，退出码不是 0 就停下（指导 :1385）；
   2. 数总行数 N 与要删的行数 K，两类旧 auto 行都算（指导 :1386）；
   3. `grep -v -E` 写出 `<新表>`：退出码 1 只表示没有剩下的行，退出码 2 停下（指导 :1387）；
   4. 核对 `<新表>` 行数等于 N − K，不等就停下（指导 :1388）；
   5. `crontab <新表>`，再核对两类行计数为 0、总行数为 N − K（指导 :1389）；
   6. `<备份>` 按 0600 保留在操作员自己的目录里（指导 :1390）。
4. root 下清操作员的，每条 `crontab` 加 `-u <操作员>`；当年用 sudo 跑过 `--auto` 的，root 自己的 crontab 也按第 3 步
   做一遍（指导 :1384；`02-unsetup.py` 局限 4，指导 :508）。
5. 删文件（指导 :1391）：`auto.env` 用 `shred -u`；`auto-watch.state`、`auto-terminal.json`、`auto-crontab.lock`、
   `auto.lock` 用 `rm -f`；`auto-cron.log` 按现场习惯保留或归档。
6. 只有一个项目、指针还指着当年那个项目时，也可以改跑 `02-unsetup.py`（O11）：它只清当前用户（root 代表操作员时为
   操作员）crontab 里本项目的 auto 行和三个状态文件，不清 root 自己的 crontab，不删 `auto-crontab.lock`、`auto.lock`、
   `auto-cron.log`（指导 :505-509；`DAY0-Prepare/02-unsetup.py::_cleanup_req10c_auto_watch_locked`）。

### 预期结果

- 第 3 步之后两类旧 auto 行的计数为 0、总行数为 N − K（指导 :1389）。
- 其他 cron 行逐字保留（指导 :1386-1389 的行数核对；`DAY0-Prepare/02-unsetup.py::_cleanup_req10c_auto_watch_locked` 同一判定）。
- `crontab -l` 出错、grep 退出码 2 或行数不符时停下，不装新表（指导 :1385-1388）。
- 不允许：用管道一步装表（指导 :618）；读取或复制 `auto.env` 的内容（指导 :1382）。
- 证据：前后计数、`find -printf` 元数据、`<备份>` 的路径，不保存 `auto.env` 的内容（指导 :1392）。

### 故障注入与清理

- 只在隔离的测试服务器上演练 `crontab -l` 出错：第 3 步第 1 小步必须停下，crontab 不变。
- 出问题时用 `crontab <备份>` 恢复。
- 重复执行：第二次普查两类行计数为 0，不再改动。

### 自动化状态

- [x] `02-unsetup.py` 的旧 watch 清理由上列模块覆盖（WP-4）。
- [ ] 现场普查与清理（NOT RUN）。

## TC-REAL-D1-INITIAL-SETUP-MERGED-001 — 合流后的 initial-setup 替换现场 v15

### 基本信息

- Case ID：`TC-REAL-D1-INITIAL-SETUP-MERGED-001`。
- 名称：合流后的 initial-setup 部署到 AIR、替换现场 v15 后的真机核对。
- 类型：real-environment。
- 对应需求：I-020（以 v15 为底合流，owner 2026-11-06）；R-012 设计 §8.3 `--credentials-fd`（WP-5）；
  O8 `--project-dir` 按 v3.1.1 的布局读（WP-8，指导 :955）；O12 每次运行单独的报告文件名（WP-10，指导 :1071）；
  部署、替换与回退照指导 5.5（:1373-1379）、5.6（:1416）。
  本卡由 WP-3、WP-5、WP-8、WP-10 共同填写（指导 5.3 :1344），已经齐了：第 1～3 步 `--credentials-fd`（WP-5），
  第 4～6 步 `--project-dir`（WP-8）；第 7～14 步由 WP-10 并入：部署前后核对（sha256、`--version`）、只读检查与 v15 对比
  和报告文件名、`--apply` 与 `summary.json`、V15 REAL 01～04（原在 v15 真机矩阵
  `参考/initial-setup-v15/initial-setup-v15-test-cases/REAL_ENVIRONMENT.md`，指导 :1068，以本卡为准）、回退到 v15。
- 自动化文件与测试方法：`test_credentials_fd`（读入合同）；`test_initial_setup_credentials_fd_workflow`（真实 main、
  假 SSH/PTY 传输）；`test_initial_setup_project_names_workflow`（真实 setup 生成项目、真实 main，`--plan` 与只读检查）；
  `test_initial_setup_summary_output` 的 `PerRunReportNameTests`（报告文件名、`devices-*` 时间戳）；
  `test_initial_setup_offline_main`（真实 main 的只读流程、退出码）；`test_initial_setup_oob_spine`、
  `test_initial_setup_oob_spine_main`（Spine 跳板选择）。本机测试只替换 SSH，不连真实交换机。
- 适用平台：management-server（AIR）。
- 状态：**NOT RUN / REAL_ENV REQUIRED**

### 风险与目标

- 要防止的故障：口令出现在 `ps` 输出、`/proc/<pid>/environ`、报告或 `summary.json` 里；fd 模式下仍然提问。
- 成功标准：只读检查照常完成，上述位置都看不到口令（R-012 设计 :346；指导 :718）。
- `--project-dir`（WP-8）要防止的故障：给了 `--project-dir` 仍经脚本旁的链接读到激活项目的 global、公钥，
  或读 `02-devices_config.csv`、`<项目>/publickey/`；成功标准：只读检查读的是给定项目自己的文件（O8，指导 :915-924）。
- 替换 v15（WP-10）要防止的故障：部署命令返回 0 而文件没换（指导 :1376）；合流后只读检查的逐台结果与 v15 不一致；
  报告被下一次运行冲掉（O12）；Spine 跳板选到不合格的候选、或一台 Leaf 下的 IB 被拆到几台 Spine；强制改密或部分写入后
  换一台跳板重放不确定的写入；回退时找不到原来的 v15 文件。成功标准：第 7～14 步的预期都成立（指导 5.6 :1416）。
- V15 REAL 01、02、04 原卡的风险（指导 :1068）：apply、改密可能中断管理访问，本地 fake transport 不代表该场景真机通过（第 10 步）；
  实际 trunk、ND、IPv6 源接口、VRF、LLDP 输出换行可能与合成 fixture 不同，先检查证据再授权写入（第 11 步）；密码和管理网络变更有失联风险，
  入口互斥不能阻止另一服务器或旧版本的并发写入（第 13 步）。v15 与合流版用同一个运行锁 `/tmp/http-ib-bringup.runtime.lock`，同一台机器上互斥，
  但挡不住另一服务器或 Leaf 本地运行的写入（`infiniband/bringup/xdr-initial-setup/initial-setup.py::_runtime_instance_guard`）。
- 涉及的模块和状态边界：`infiniband/bringup/xdr-initial-setup/initial-setup.py`（入口 `_guarded_main`、`main`，逐台
  `execute_ib_task`，跳板 `prepare_routed_ib_tasks`，汇总 `print_initial_setup_summary`）；`tools/credentials_fd.py`、
  `tools/device_identity.py`（fd 跳板表）；`tools/operator_identity.py`（root 运行时）。状态边界：运行锁
  `/tmp/http-ib-bringup.runtime.lock`（与升级脚本共用）；运行目录的 `xdr-initial-setup-logs/`（报告、`devices-*`、快照、
  目标缓存）；项目目录（只读）；OOB Leaf、Spine 只读，IB 只在 `--apply` 时写；现场 v15 文件（保留，回退用）。

### 前置条件与输入

- AIR 上已部署合流后的代码树（`tools/credentials_fd.py` 随整棵树部署）；有一组可只读登录的跳板和 IB。
- 口令由操作员当场输入到生成 JSON 的进程里，不写进文件和 shell 历史。
- `--project-dir`：AIR 上有经 setup 生成的激活项目；最好另有一个经 setup 生成、当前没有激活的项目，
  它的 `ib.csv` 与 `02-devices_config.csv` 不同（指导 :935-936）。
- 替换与 V15 REAL 01～04：服务器上有现场 v15 文件 `initial-setup-20261019-v15_oob-spine.py` 和它最近一次的报告、
  `devices-*` 目录；隔离的测试设备：Leaf 上有目标 VLAN 的 SVI 和 IPv4 的一组（REAL 01），Leaf 上没有这个 SVI、上联两台
  登记为 `eth_jump` 的 Spine 的一组（REAL 02），实验网里可以制造不合格候选的端口（REAL 03），一台要求强制改密的 IB
  （REAL 04）；真实的 CSV MAC 和 P2P；项目 global 里有真实的 IB 目标哈希；可靠的私有日志空间。REAL 01 那一组里至少有一台 IB
  的只读检查不记 `FAILED`、`outcome` 是 `CHECK_ONLY` 或 `ALREADY_CONFIGURED`，最好是未配置的（第 10 步用它）。
- 所需权限：部署、回退和第 1、3～14 步由项目属主（操作员）执行；第 2 步核 environ 要在 root shell（`sudo -s`）或与被核进程
  同 uid 的 shell 里做；`--apply`、强制改密和第 12、13 步的故障注入要 owner 单独授权、只用隔离设备；prod 上的部署和写操作
  由现场人员执行，验证 AI 只读核对（owner 11-06「默认：AIR 可以写，prod 只读」，指导 :1426）。
- 执行顺序：先第 7、8 步（部署），再第 9 步、第 1～6 步、第 10～13 步，最后第 14 步（回退）。步骤编号沿用已有的第 1～6 步，
  别处按编号引用。

### 步骤

1. 用一个管道把 JSON 交给 fd（指导 :718）：调用进程建管道、把含 `jump_passwords`、`nvos_initial_password` 的 JSON 写进
   写端后关闭，再以 `python3 initial-setup.py --credentials-fd <读端> …`（不带 `--apply`）运行只读检查，读端由子进程继承。
2. 运行期间另开终端核口令不在进程参数和环境里；核法只输出 pid、行数和计数，不输出 environ 内容和口令（指导 :718；R-012 设计 :346）：
   1. 权限：在 root shell（`sudo -s`）里执行下面各项；不要写成 `sudo tr … < /proc/<pid>/environ`，那样重定向仍由普通用户的 shell 做，读不到；记录执行核对的用户（指导 :718）。
   2. 进程清单（含子进程）：`pgrep -f -- '--credentials-fd'` 取 initial-setup 主进程的 pid；再对主进程和已列出的每个 pid 反复执行 `pgrep -P <pid>`，直到没有新的 pid（含 worker 和它们起的 ssh 等子进程）；对清单里每个 pid 执行 `ps -o pid,ppid,args -p <pid>` 并记录输出（指导 :718；R-012 设计 :346）。
   3. 可读性：对清单里每个 pid 执行 `test -r /proc/<pid>/environ && tr '\0' '\n' < /proc/<pid>/environ | grep -c .`，记录是否可读和非空行数；列清单后已退出的 pid（`/proc/<pid>` 已不存在）记「已退出」，不算「无法核」，并重新取一次清单、对新出现的 pid 再核；仍在运行却不可读或行数为 0 的 pid 记为「无法核」，本步不通过，不得把它的计数当作 0（指导 :718）。
   4. 阳性对照：对每个 pid 用同一核法核它自己 environ 里 `PATH=` 那一行的值，计数须 ≥1：
      `V=$(tr '\0' '\n' < /proc/<pid>/environ | sed -n 's/^PATH=//p'); [ -n "$V" ] && printf '%s\n' "$V" | grep -c -F -f - <(tr '\0' '\n' < /proc/<pid>/environ); unset V`
      （对照值不是口令；用 `PATH=` 是因为口令哈希核验子进程的环境只有 PATH、LC_ALL、LANG、PYTHONDONTWRITEBYTECODE，没有 HOME（`infiniband/bringup/xdr-initial-setup/initial-setup.py::verify_password_hash`）；第 3 项核过之后才退出的 pid（`/proc/<pid>` 已不存在）记「已退出」，不算不通过；仍在运行的 pid 计数为 0 或取不到值，说明核法或 pid 有误，本步不通过；指导 :718）。
   5. 对 fd 里的每个口令（按 JSON 里的键编号记录，不记值）对清单里每个 pid 核一次：
      `IFS= read -rs P; if [ -n "$P" ]; then printf '%s\n' "$P" | grep -c -F -f - <(tr '\0' '\n' < /proc/<pid>/environ); else echo skipped-empty; fi; unset P`
      （`IFS=` 保留首尾空白，`read -s` 隐藏输入，`printf`、`[`、`echo` 是 shell 内建命令，口令只经管道进 `grep` 的标准输入，不进任何进程的参数、文件和输出；空值不核，记为跳过；核之前 pid 已退出（`/proc/<pid>` 已不存在）的记「已退出」，不算不通过；指导 :718；R-012 设计 :346）。
   6. 证据字段：执行核对的用户；进程清单（pid、ppid、args）；每个 pid 的可读性与非空行数（或「已退出」）；每个 pid 的阳性对照计数（或「已退出」）；每个口令编号对每个 pid 的计数、「跳过（空值）」或「已退出」（指导 :718）。
   7. 待 AIR 核实的两点（推断：本机是 macOS，没有 `/proc`，落地代理也不能 sudo，这两点没有实测；指导 :718，R-275）：
      第 1 项「root shell 里读得到 environ、写成 `sudo tr … < /proc/<pid>/environ` 读不到」；第 3～5 项「列清单后退出的 pid
      记「已退出」」。AIR 上实测与本卡不符时，按实测改卡并在证据里写明。
3. 结束后检查报告和 `summary.json`（指导 :718）。
4. `--project-dir` 只读检查（指导 :955，WP-8）：在一个与项目无关的新建空目录里运行
   `python3 <代码树>/infiniband/bringup/xdr-initial-setup/initial-setup.py --project-dir <项目>`（不带 `--apply`），
   先对激活项目、再对没有激活的项目各跑一次。
5. 每次记录报告开头的 `Input CSV:`、`Input P2P:`、`Input sources:`、`Public-key input:` 四行，以及报告和
   `initial-setup-targets.json` 所在的目录；把 cache 里的 `global`、`cache_authority.global_sha256`、`public_keys` 的
   文件名和指纹，与 `sha256sum <项目>/01-global.yaml` 和 `ssh-keygen -l -E sha256 -f <项目>/<名字>.pub` 对照（指导 :922、:926）。
6. 对激活项目，再从脚本目录不带 `--project-dir` 跑一次只读检查，比较两次 cache 的 `global_sha256` 和公钥的名字、指纹
   （指导 :937；`tools/project_contract.py::TRACKED_SETUP_BRIDGES`）。
7. 部署前（替换现场 v15，指导 5.5 部署方式第 1 步 :1374）：只读确认没有 initial-setup 或升级在跑：`ls -l /tmp/http-ib-bringup.runtime.lock`，
   存在时用 `fuser -v /tmp/http-ib-bringup.runtime.lock`（或 `lsof`）看有没有进程开着它；不用 `flock -n` 探测（锁文件不存在时 flock 会新建它，
   `infiniband/bringup/xdr-initial-setup/initial-setup.py::_runtime_instance_guard`）。记下现场 v15 文件的路径和 `sha256sum`，保留它、不删；
   归档 v15 最近一次的报告和 `devices-*` 目录（含 `summary.json`）。
8. 部署与部署后核对（指导 5.5 部署方式第 2～4 步 :1375-1377）：照常用 sync 或上传包部署整棵代码树，不只拷这一个文件。部署命令返回 0 不算证据：
   在服务器上对 `/var/www/html/infiniband/bringup/xdr-initial-setup/initial-setup.py` 执行 `sha256sum`，与发布包里的值比对；再在这个目录
   执行 `python3 initial-setup.py --version` 和 `python3 initial-setup.py --help`。
9. 只读检查与 v15 对比、报告文件名（指导 :1377、5.6 :1416；O12）：从脚本目录对一两台已配置的设备跑只读检查（不带 `--apply`），把
   `summary.json` 的逐台 `outcome`、`category`、`stage_status` 与第 7 步归档的 v15 `summary.json` 对比；紧接着再跑一次同样的只读检查，
   记下两次终端开头的 `Report:` 行，以及 `ls -l xdr-initial-setup-logs/` 里的 `initial-setup-report-*.log` 和 `devices-*`。
10. V15 REAL 01 原有三层 Leaf 路径（指导 :1068；`infiniband/bringup/xdr-initial-setup/initial-setup.py::prepare_routed_ib_tasks`）：
    Leaf 上目标 VLAN 有正确的 SVI 和 IPv4。先只读检查，核对没有登录无关的 Spine；再经单独授权，从这次只读检查里选一台没有记 `FAILED`、
    `outcome` 是 `CHECK_ONLY` 或 `ALREADY_CONFIGURED` 的 IB（最好是未配置的；`PASSWORD_CHANGE_REQUIRED` 的留给第 13 步），做一次 `--apply`
    （交互确认，或 `--apply --yes`）。只读检查记 `FAILED` 的不要选：例如 Network 只缺一部分、或读回不合格的设备，不带 `--force` 时在任何写入之前
    被拒（`infiniband/bringup/xdr-initial-setup/initial-setup.py::base_stage_needed`），那是正确行为，不是本步要核的结果。
    核对阶段顺序 Initial → Network → IPv4 就绪 → Infra Services → 公钥 → 管理服务器直连
    （`infiniband/bringup/xdr-initial-setup/initial-setup.py::execute_ib_task`；指导 5.6 :1416）。
11. V15 REAL 02 二层 Leaf 和双 Spine（指导 :1068；`infiniband/bringup/xdr-initial-setup/initial-setup.py::choose_oob_spine`）：Leaf 上没有
    目标 VLAN 的 SVI；两台 Spine 都在 CSV 里登记为 `eth_jump`，各有这个 VLAN 自己的 SVI、IPv4 和 IPv6 link-local，`vlan-v0` 只作网关；
    VLAN 已在上下联放行，LLDP 指向正确的 Spine。先只读运行，核对只用这台 Leaf 的 UP LLDP 邻居里的候选、一台 Leaf 只选一台 Spine、
    同一 Leaf 下的 IB 不拆开；Leaf 物理端口和 CSV MAC 在登录 IB 之前通过；缺 ND 时核对按 EUI-64 推出的候选
    （`infiniband/bringup/xdr-initial-setup/initial-setup.py::_spine_neighbor`）。经单独批准的 `--apply` 之后，核对管理服务器直连
    IB 的 eth0、eth0 失败才测 eth1（`infiniband/bringup/xdr-initial-setup/initial-setup.py::run_management_direct_checks`）。
12. V15 REAL 03 候选不合格和同 Leaf 多 VLAN（指导 :1068；`infiniband/bringup/xdr-initial-setup/initial-setup.py::lldp_spine_candidates`）：
    只在授权的实验环境准备没有 IPv4、没有 IPv6、VLAN 不对、LLDP 不对的 Spine 候选，不在生产上制造管理故障。逐项核对不合格的候选
    不被选中；只在 CSV 里、不在 LLDP 里的 Spine 不连接；同一台 Leaf 要上移的全部 VLAN 必须由一台 Spine 覆盖；一台候选不可达而另一台
    合格时，Leaf 的失败数不被无关 Spine 的失败带上；没有共同合格的 Spine 时明确跳过（`SKIPPED`）；一台 IB 缺 MAC 不挡其余目标。
13. V15 REAL 04 强制改密和部分写入后故障（指导 :1068；`infiniband/bringup/xdr-initial-setup/initial-setup.py::inspect_ib_device`）：用一台
    要求强制改密的测试 IB、项目真实的目标哈希和管理公钥，没有别的写入者。走 Spine 路径核对：改密前的首次改动确认、改密后用新连接
    读回、公钥核对（`infiniband/bringup/xdr-initial-setup/initial-setup.py::run_key_stage`）。只在另行批准的实验中模拟会话中断。
14. 回退到 v15（指导 5.5 回退 :1379）：先结算全部任务、归档现场事实；按第 7 步确认运行锁空闲，不删锁；以项目属主身份、不加 sudo，
    在同一目录显式运行保留的 v15 文件（`python3 initial-setup-20261019-v15_oob-spine.py …`），不带 `--project-dir`，从脚本目录跑一次只读检查。

### 预期结果

- 不出现任何提问（R-012 设计 :345；`infiniband/bringup/xdr-initial-setup/initial-setup.py::prompt_ethernet_passwords`）。
- `ps` 的参数里只有 `--credentials-fd <数字>`，没有口令（R-012 设计 :346；指导 :718）。
- 第 2 步清单里每个未退出的 pid 的 environ 都可读、非空行数 ≥1，阳性对照计数都 ≥1；每个非空口令对每个 pid 的计数都是 0；报告、`summary.json` 里都看不到口令（R-012 设计 :346；指导 :718）。
- 口令都被接受时，只读检查的逐台结果与同一批设备用交互方式检查时相同；退出码按 O10（指导 :263）：入口缺键 2，执行中被拒或 INCOMPLETE 也是 2。
- `--project-dir <项目>`：`Input CSV:` 是 `<项目>/ib.csv`（它是到 `02-devices_config.csv` 的默认链接时显示解析后的路径），
  `Input P2P:` 是 `<项目>/p2p.xlsx` 解析后的工作簿；cache 的 `global` 是 `<项目>/01-global.yaml`，`global_sha256` 等于它的
  sha256；公钥是 `<项目>` 根上非空 `*.pub` 的名字和指纹，空文件不在内（O8，指导 :922）。
- 报告、快照、cache 都在运行目录的 `xdr-initial-setup-logs/` 下，项目目录里没有多出文件（指导 :924）。
- `Input sources:` 一行写出 CSV、P2P 的目录和 global、公钥、中性默认值的目录；两者不同时注明，照常运行（指导 :913）。
- 激活项目上，给 `--project-dir` 与从脚本目录不给的两次运行，`global_sha256` 和公钥的名字、指纹都相同（指导 :937）。
- 项目根上没有非空 `*.pub` 时，报告有 `WARNING: no usable *.pub keys found; no IB public key will be installed.`，
  不装公钥，也不因此拒绝（指导 :938）。
- 第 7 步：锁文件不存在，或存在但没有进程开着它；v15 文件的 sha256 是
  `fce81cc8ce1378461111f49dc8496797b9662b755dea9d6bdb6d72b29c207422`（指导 :1374）。
- 第 8 步：部署后的 sha256 与发布包里的相同；`--version` 打印本版版本串（`http-v3.1.3`）、以 0 退出
  （`infiniband/bringup/xdr-initial-setup/initial-setup.py::_REPOSITORY_REVISION`；指导 5.6 :1416）；`--help` 里没有「Desktop review copy」（指导 :1377）。
- 第 9 步：逐台结果与 v15 相同；已知差别按本版的改动解释：只差 Initial 的设备 v15 记 `ALREADY_CONFIGURED`、整次 SUCCESS，本版记
  `CHECK_ONLY`、整次 INCOMPLETE、以 2 退出（指导 :1072、第 10 节 T20；`infiniband/bringup/xdr-initial-setup/initial-setup.py::execute_ib_task`）；
  带 fnm 或逗号接口的设备 v15 每次判成要 Network 配置，本版不再这样（I-005；O16）。别的差别逐台记下，交 http dev 判断（指导 5.6 :1416）。
- 第 9 步：两次只读检查各写一个 `xdr-initial-setup-logs/initial-setup-report-<YYYYmmdd-HHMMSS>.log`（同一秒里第二个带 `-<进程号>`），
  第一个不被第二次改动；`Report: <完整路径>` 是报告的第一行，也是终端开头打印的路径；每次的 `devices-*` 目录名以同一次报告文件名里的
  时间戳开头（O12；指导 :1071；`infiniband/bringup/xdr-initial-setup/initial-setup.py::run_prepared_tasks`）。
- 第 10 步：只读检查时 `spine-jump-routes.json` 里没有这组的 Spine，也没有登录无关 Spine；`--apply` 后 `summary.json` 里这台的
  `stage_status` 逐项是：`authentication`、`initial`、`ipv4_readiness` 记 `VERIFIED`；`day0` 写了 Network 时记 `VERIFIED`，Network 已完整时记
  `ALREADY_PRESENT`；`services` 记 `VERIFIED` 或 `ALREADY_PRESENT`，项目没有 global 时记 `NOT_CONFIGURED`；`public_keys` 记 `COMPLETED`，
  没有可装的公钥时记 `NO_KEYS_PROVIDED`；`direct_ssh` 记 `VERIFIED`（管理服务器直连有一行 `PASS`）；没有一项是 `FAILED`、`UNVERIFIED` 或
  `NOT_REACHED`。这台的 `outcome` 写了 Network 时是 `CONFIGURED`，否则是 `ALREADY_CONFIGURED`（指导 5.6 :1416；
  `infiniband/bringup/xdr-initial-setup/initial-setup.py::execute_ib_task`）。
- 第 11 步：每台 Leaf 在 `spine-jump-routes.json` 里恰好一台 Spine，同一 Leaf 下的 IB 都走它；Spine 不在 LLDP 里就不被选；
  Leaf 端口或 CSV MAC 不通过的 IB 不登录（指导 :1068；`infiniband/bringup/xdr-initial-setup/initial-setup.py::prepare_routed_ib_tasks`）。
  管理服务器直连先 eth0，eth0 PASS 时 eth1 记 `NOT_NEEDED`（`infiniband/bringup/xdr-initial-setup/initial-setup.py::run_management_direct_checks`）。
- 第 12 步：不合格的候选都不被选中，报告里逐个写出拒绝原因；这些 IB 零写入、零登录；没有共同合格 Spine 的一组，报告有 `[SKIP] <IB> | <类别> | …` 行，`summary.json` 里这几台的 `outcome` 记 `SKIPPED`
  （不伪造成功、不自动修网络；`infiniband/bringup/xdr-initial-setup/initial-setup.py::prepare_routed_ib_tasks`），整次 INCOMPLETE、
  以 2 退出（指导 :1068；指导表 6-1 第 11 行 :754）。
- 第 13 步：改密只在首次改动确认之后发生；改密后新连接读回成功、公钥核对通过；模拟中断时不换另一台 Spine 重复不确定的写入，这台记
  FAILED 并写明要人工核对，其他独立的 IB 照常继续（指导表 6-1 第 1 行 :744；`infiniband/bringup/xdr-initial-setup/initial-setup.py::execute_ib_task`）。
- 第 14 步：v15 文件仍在原处、sha256 不变；v15 的只读检查只按第 9 步那一两台设备判读：这几台成功，逐台结果与第 7 步归档的 v15
  `summary.json` 一致；第 12、13 步留下故障的设备不计入（指导 5.6 :1416；指导 :1379）。
- 需要保存的证据（`test_cases/CASE_TEMPLATE.md` 的这一栏；指导 :718、:1073）：
  - 第 2 步：执行核对的用户、进程清单、每个 pid 的可读性与行数、阳性对照计数和各口令编号的计数（或「已退出」「跳过（空值）」），
    不保存 environ 内容和口令（指导 :718）；
  - 第 7～9 步：锁的 `ls -l`、`fuser` 输出，v15 文件和部署后文件的 sha256，`--version`、`--help` 的输出，两次只读检查的 `Report:` 行、
    `ls -l xdr-initial-setup-logs/` 和 `summary.json`，以及归档的 v15 `summary.json`（指导 :1374-1377）；
  - 第 10～13 步：入口版本和 sha256、输入身份（CSV、P2P、global 的 sha256）、OOB 快照和 `*.addresses.json`、`spine-jump-routes.json`、
    每台设备的 JSON（`oob`、`port`、`jump`）、`summary.json`、准确的退出码、不含口令的阶段日志、公钥指纹、写入计数、配置读回，
    以及失败设备和后续设备的独立结果（指导 :1068）；
  - 第 14 步：回退后 v15 的报告和 `summary.json`、v15 文件的 sha256（指导 :1379）；
  - 不保存 fd 的 JSON 内容和任何口令（R-012 设计 :346）。

### 故障注入与清理

- 在隔离设备上演练：fd 里故意缺 `ib_target_password` 并给 `--apply`，应在碰设备之前以 2 退出（O10）。
- 证据里不保存 JSON 内容；用完关闭终端，不留含口令的文件。
- `--project-dir` 只读检查不写设备、不改项目文件；运行目录是新建的空目录，结束后整目录归档作证据（指导 :955）。
- 第 12 步的故障注入只在隔离端口和设备上做，要有带外恢复；做完恢复实验网络，保留原失败证据，不把历史状态改写成成功。
- 第 13 步的会话中断只在另行批准的实验中做；之后先人工核对实际配置和口令状态，再决定下一步，不盲目重放，不清除 UNKNOWN 和失败记录。
- 第 10、11 步的 `--apply` 之后，确认无本地、远端在途写入后，按现场批准恢复测试设备；不删其他设备的授权；不在 Leaf、Spine 上建 SVI、装公钥或改 trunk。
- 回退见第 14 步：部署不删现场的 v15 文件（推断，部署前第 7 步仍要核对一次）；回退时不删运行锁。
- 重复执行：只读检查可以重复，每次多一个报告和一个 `devices-*` 目录，脚本不自动清理（O12 的已知限制，指导 :1105）。

### 自动化状态

- [x] 读入合同与 fd 模式工作流已由上列模块覆盖（WP-5）。
- [x] `--project-dir` 的读法和「输入来源」一行由 `test_initial_setup_project_names_workflow` 覆盖（WP-8）。
- [x] 每次运行单独的报告文件名和 `devices-*` 的时间戳由 `test_initial_setup_summary_output` 的 `PerRunReportNameTests` 覆盖（WP-10）。
- [ ] AIR 真机核对（NOT RUN）：第 1～14 步，其中 V15 REAL 01～04 是第 10～13 步。

## TC-REAL-G1-REQ10BC-STRICT-FIXTURE-001 — initial-setup 严格管理路径测试夹具与私有前置输入

### 基本信息

- Case ID：`TC-REAL-G1-REQ10BC-STRICT-FIXTURE-001`。
- 名称：present-global 严格管理路径的测试夹具、口令 worker 合同与私有前置输入。
- 类型：workflow / fixture / real-environment 前置说明。
- 对应需求：I18（项目 global 存在时，新 IB 口令必须匹配 global 的目标哈希；需求原文：文档仓库 `参考/TEST问题跟踪/user-test-issue-tracker.md` 汇总表 :112、正文「bringup 输入密码与 global 目标缺少匹配门禁（I18）」:2748 起）。存在项目 global 的 manual
  管理运行（auto 已随 D1 退役，v3.1.3）构造 `ProjectPasswordPolicy`，每台 IB 经 `_authenticate_ib_read` → `_execute_ib_phase` 只读认证，
  业务命令经 `_run_authorized_ib_command` → `run_on_ib`；managed 运行同样走这条路径。
- 自动化：`test_req10b_services_keys_workflow`（严格路径方法，含 managed main 五轮用例）、
  `test_ibsw225_managed_outer_guard_workflow`（managed 成功与下一轮 monitor 消费）、
  `test_initial_setup_managed_merge_contract`（完成证明失败用例），共享 `strict_management_boundary` 与
  `assert_strict_management_path`（`test_req10c_auto_workflow` 的 `round_complete`、`first_round` 用例已随
  `--auto` 退役）；口令策略与 worker 合同见 `test_initial_setup_target_password_policy`。
- 适用平台：local；KAT 与私有夹具由操作员按路径提供。

### 风险与目标

- 路径见证：每次运行恰好用夹具 global 构造一次 strict policy；每台到达 IB 登录的设备都进入只读 phase 认证并
  绑定该 policy；真实 PTY 传输为零；业务命令只经授权 helper 到达 adapter，两边一一对应；设备模型代持的事实
  从不被写入。
- 夹具：global 中的 IB 目标哈希与 manual 目标口令提示的应答取自 KAT reader
  （`test_initial_setup_target_credentials_workflow.required_external_kat`），只在内存中使用；policy、缓存准入、
  目标取用与原生校验、授权 helper 和全部阶段消费者真实运行，只替换传输层。原断言一条不改。
- 设备模型：只读 pending diff 默认答空；REQ10B 读回保持 Initial（auto-save、ztp config-save）与保留管理口
  （eth0-1 link up、type eth）事实为已验证值，它们分别由 `test_initial_setup_initial_closed_facts`、
  `test_initial_setup_management_network` 覆盖；key 安装返回封闭收据；口令 worker 走真实子进程。适配器只建模
  只读认证探测，带私有 phase 操作（改密、改密后读回）的请求在适配器处 AssertionError。
- 口令 worker：唯一 argv 为同解释器 `-I -S -B <initial-setup.py> --_verify-password`，单次运行、8 秒上限，
  stdin 为 password／hash JSON，env 只含 PATH=os.defpath、LC_ALL=C、LANG=C、PYTHONDONTWRITEBYTECODE=1。
  只有恰好这一个私有参数才在运行锁与普通 CLI 之前进入纯 hash worker，带任何其他参数都不选中 worker。

### 前置条件与输入

- KAT：操作员显式提供绝对路径 `HTTP_TEST_INITIAL_SETUP_KAT_INPUT`。身份规则：固定完整 SHA256 与 135693 字节；
  NOFOLLOW|NONBLOCK 打开、regular、nlink 1；每遍最多读 135694 字节并到真实 EOF；同一 FD 两遍读取的 9 域身份、
  命名路径与 SHA 一致。只用 AST 取 PASSWORD、SHA512、YESCRYPT 三个唯一字符串常量，不 import／exec 该文件；
  其值不进入日志、argv、env、断言差异或任何公开文件。
- 原生后端：同一解释器可用的 libcrypt／libxcrypt，具备真实 SHA512 与 yescrypt（macOS 上为 libxcrypt）。
- 私有夹具：`HTTP_TEST_PUBLIC_FIXTURE_INPUT_PATH` 提供绝对定位路径；原内容长度与整份摘要固定在
  `private_public_fixture_input.py` 中，环境变量不能自行授权内容。
- 缺任何一项、身份不符或后端不可用：FIXTURE HOLD／前置 ERROR，不是行为 RED；不 skip、不生成替代向量、
  不自动安装。所需权限仅限测试自有临时目录。

### 步骤与预期

1. 在正式解释器（`/usr/bin/python3`，CLT 3.9.6）上，照 v3.1.3 指导附录 A.4（:2350-2360）在仓库根运行：`env -i` 带 HOME、USER、LOGNAME（同 USER）、SHELL=/bin/bash、PATH=/usr/bin:/bin:/usr/sbin:/sbin、LANG=en_US.UTF-8、TMPDIR（自有的 0700 目录，属组为用户主组）、PYTHONPYCACHEPREFIX=/tmp/http-test-pyc，按路径提供上述两项输入，`/usr/bin/python3 -B -m unittest -v`，stdin 接 `/dev/null`，
   运行本卡与 `test_cases/README.md` 列出的依赖模块（解释器：v3.1.3 指导 A.4 :2364；依赖模块：v3.1.3 指导 :738；KAT 按路径由 `test_cases/test_initial_setup_target_password_policy.py::required_external_kat` 读取）。
2. 预期（静态推断，未运行）：严格路径方法与口令策略方法 GREEN（I18，`参考/TEST问题跟踪/user-test-issue-tracker.md` :112、:2748）；不提供 KAT 时这些方法报 FIXTURE HOLD（v3.1.3 指导 :175、:738；`test_cases/test_initial_setup_target_password_policy.py::required_external_kat`）。
3. 保存完整输出、实际退出码、源码／测试／manifest 与解释器身份（v3.1.3 指导 A.4 :2363-2364；AGENTS.md「必须执行的验证」）；不得记录 KAT 值或私有夹具内容（v3.1.3 指导 A.4 :2365）。

### 故障注入、清理与风险

- 全部状态都在 TemporaryDirectory 中；不读私有 CSV／global，不连接设备。
- 风险：设备模型代持的 Initial／保留口事实与 pending diff 为空属于 REQ10B 之外的前提；若产品在这些前提下仍写入
  这些事实，见证会失败而不是被掩盖。
- 成本：严格路径的每次授权命令都会起一次原生校验子进程，相关模块运行时间增加。

### 自动化状态

- [x] 夹具迁移与路径见证已加入上述模块，原断言不改。
- [ ] 带 KAT 与私有夹具的正式运行（NOT RUN）。

## TC-REAL-MONITOR-001 — 轮次、重启与跨时区

- 手工 ZTP/reset 前后改变 timezone，验证 network/version 不会永久等待。
- boot ID、boot time、latest-log pointer 与 log mtime 必须共同证明本轮。
- 重启窗口的瞬态 SSH failure 不得提前把操作终止为失败。
- 旧日志、未来 mtime、同 boot DHCP renew 均不得晋级新轮次。

## TC-REAL-MONITOR-MULTI-IP-001 — eth0 与同网段 VLAN 双地址状态

- 前置条件：选择一台清单中同时包含静态 eth0 地址和同网段静态 VLAN/SVI 地址的隔离测试交换机；
  两个地址均可 SSH 到同一设备，hostname 与清单管理 MAC 一致。不得为本用例修改交换机、NIC、
  Netplan、DHCP 或宿主服务。
- 执行一次受支持的 ZTP 状态采集并保存本轮 JSON、管理服务器采集日志 delta、页面截图和两个
  地址的 SSH/身份结果。完整远端日志脚本必须只通过首个成功地址执行一次；另一个地址只能执行
  固定的轻量 hostname/MAC 身份探测。
- 页面必须把实际用于完整采集的 eth0 地址显示为绿色，把独立可达且身份匹配的 VLAN 地址显示为
  明显的淡绿色；不得新增单独的 `connected_ip` 展示字段。刷新页面后颜色和接口标签保持一致。
- 负例：在隔离 fixture 中让备用地址返回其他 hostname 或其他预期管理 MAC，必须显示红色且不得
  覆盖主地址的成功采集；未探测的旧报告仍为灰色，动态 DHCP/ZTP transit 地址仍按黄色规则显示。

## TC-REAL-MONITOR-SORT-001 — 统一 Monitor 全列排序

- 前置条件：在隔离浏览器中打开包含 AIR/Production、多设备、多端口及缺失采集值的统一
  `monitor.html`；同时准备 ZTP、SPX、InfiniBand 和 NVLink Link Monitor 数据。只读验证页面，
  不触发手工 ZTP、重置、时间同步或采集操作。
- ZTP：逐一点击 16 个可排序表头验证升序/降序。IP 必须按首个显示 IPv4 的数值排序，不能把
  `eth0:` 前缀当地址；多地址设备仍以第一个显示地址为主键。状态顺序覆盖失败、警告、进行中、
  等待、未知、跳过、不适用、成功；缺失值在两个方向都保持末尾，同值以设备名自然顺序稳定
  排列。环境及 OOBofOOB/OOB/TAN/IB/NVL/其他分组边界保持不变。
- Link Monitor：SPX、IB、NVLink 分别验证设备列会移动当前环境内的完整设备组，其他列只排序
  该设备的端口行；`leaf2 < leaf10`、`swp2 < swp10`，小数与科学计数法（例如
  `9E-9 < 1E-8`、`0.001 < 0.01`）按数值排序，温度使用未格式化数值，缺失值始终在末尾。
  历史差异分组表头不得显示可点击排序光标。
- 状态与可访问性：每个表仅显示一个 `aria-sort` 当前方向；折叠、筛选后行顺序不丢失；刷新及
  Auto-Refresh 后四张表各自恢复上次列和方向，损坏或跨列类型不匹配的 localStorage 状态被忽略。
  保存点击前后截图、DOM 中 `data-sort-*`/`aria-sort`、localStorage 项及刷新后顺序。

## TC-REAL-MANUAL-001 — 当前运行配置比较

- 在设备运行态增加一个 latest 中不存在的配置。
- preview 必须以 selector-normalized `nv config show` 对比 current latest 并显示变化路径。
- receipt 只作为审计/TOCTOU 证据，不能掩盖运行态漂移。
- preview 后修改运行配置或发布 release，confirm 必须拒绝旧指纹。
- 手工操作回执的目录重绑定验证仍为 **OPEN / NOT RUN**：仅在隔离 0700 项目副本和
  同账号测试写者可完全静默的前提下，记录 `manual-ztp.py`、`12-ztp-monitor.py`、
  `result.json` 及父目录的 inode/SHA256；在回执临时文件刷盘后、发布前把该 run 目录
  改名并将原路径重绑定到隔离攻击目录。预期发布 fail closed，攻击目录没有正式
  `result.json`，monitor 不将其计为新一轮；正常回执仍可被 monitor 读取。
  保存命令、退出码、目录链与 monitor 输出；只清理本案私有副本，不触碰当前项目、
  真实设备或生产回执。风险是服务侧可能把错误回执当成真实手工操作结果。

## TC-REAL-TIME-001 — 时间检测与同步按钮

- 验证同步前页面显示 offset/uncertainty，按钮只影响时间状态，不重置 ZTP round/index。
- `abs(offset) + uncertainty > 5s` 必须为 warning/failed，不能报告成功。
- 高 RTT、设备时间向前/向后跳变和 NTP 后续校时均需覆盖。

## TC-REAL-HANDOFF-001 — 不同采集类型错峰完成

- 在同一项目中让 AIR Ethernet、Production Ethernet、IB 和 NVLink 分别在不同时间完成 ZTP。
- 某组全部正式设备达到 100% 后应立即生成该组采集归档，不等待其他类型。
- 同组仍有设备等待、身份待定或动态转正时，该组不得提前交接，但不得阻塞兄弟组。
- 让一个采集器失败，确认只有该组退避/重试，其他就绪组仍能成功并持久化签名。
- 重启 ZTP monitor 后已成功组不重复采集；后完成组仍能独立交接。
- TAN、OOB、OOBofOOB 和角色等 AIR/Production 展示子类不作为独立门禁，按所属采集组验收。

## TC-REAL-F02-2-001 — 每设备配置方法与执行者绑定

- 对应 F02-2；本地 direct 为 `test_dhcp_optional_contract.py`，跨真实脚本场景为
  `test_eth_jump_transport_workflow.py`。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 前置条件：owner 分别批准的隔离 ETH、IB、NVL、server/UFM 目标及对应执行者，
  保存项目 CSV、每设备声明方法、实际执行器与启动前设备状态的 SHA256/身份快照。
- 对兼容方法分别留存设备级执行收据；对 ETH 声明 initial-setup、NVL 声明
  尚未实施的 initial-setup、IB 声明 ZTP 却进入 initial-setup 的反例，
  确认写入前拒绝且不产生伪成功。新增方法须先审查执行器兼容性再扩展矩阵。
- 清理：撤销隔离项目产生的候选配置、临时收据与临时账号，复核目标状态；
  不触碰 Production 设备。风险：错误方法可能覆盖设备配置或误报成功，
  本卡不授权真机执行。

## TC-REAL-F02-6-001 — 当前轮九阶段证据与交接一致性

- bootstrap 来源观察：私有真实固定 helper → 同一次完整 collector remote shell →
  共享 V1 decoder 已覆盖成功和持久 HOLD，来源 YAML 与 live 观察互不替代。真机 **NOT RUN**。
  精确授权后记录固定 noninteractive helper 命令、SSH 会话身份、helper/receipt/YAML
  owner/mode/no-follow、原始响应与完整退出码、当前本地代次和 live 摘要；缺失/拒绝/HOLD
  不得借旧来源晋升或阻断独立健康采集。清理只处理本案临时证据，不改历史成功文件或
  他方 pending writer；风险是旧 bootstrap 来源被误作当前配置成功，本卡不授权设备操作。
  来源 MAC 和清单身份须为合法 12 位或六组冒号格式，畸形输入不得归一化成有效身份。
  私有 manual/monitor 共同 decoder 反例已覆盖；真机仍 NOT RUN。

- 来源消费否决：私有 analyzer → JSON → HTML/机器流程覆盖本次来源缺失、严格布尔、
  摘要重放、原始 YAML 漂移及后续失联；来源必须同时绑定当前 BatchMode/live 和
  inventory 主接口，失败不借旧九阶段成功、不降低既有 failed。来源变化须产生独立
  快照，报告不保存原始 YAML 或新代次。真机 **NOT RUN**；精确授权后保留完整响应、
  同会话身份/摘要、前后报告与快照。沿用本卡清理和风险限制；这不替代本地代次与
  当前配置应用的因果证明，也不授权设备、服务或其他写者操作。

- 未采集当前轮：在精确授权后暂时禁用本案 SSH 采集或构造无采集资格的目标，保留旧
  九阶段成功快照；新报告须明示未验证的当前观察，overall/HTML/机器不得借旧阶段
  放行。恢复后仅凭实际同会话 BatchMode 身份和 live 证据再判定，保留旧快照及前后
  字节/inode/摘要。私有真实 load → 离线监控 → JSON → HTML workflow 已登记；真机
  NOT RUN，不因此取得设备/服务权限，不新建收据/代次或清除他方写者历史。

- 显式新观察否决：独立 direct 与真实 analyzer → report → HTML/机器 workflow 覆盖
  无手工配置 journal 的当前失败观察、闭合 schema、严格布尔、inventory 接口身份和
  digest；旧九阶段成功不得掩盖失败，所选 eth1 正例保留。真机仍 NOT RUN，需精确
  授权后保留实际 BatchMode 会话、原始 live 摘要与前后快照；不得据此铸造代次或应用
  成功，也不得清除原负向历史。与本案有关临时对象按原取证/清理合同处理。
  显式候选接口身份必须为合法映射；畸形的 falsy 值不能被当作没有映射而借主接口
  晋升。私有负例与合法空映射正例已登记，真机仍 NOT RUN。

- 类型资格：私有 direct 与真实报告写入 → HTML/机器判据 workflow 已证明 server/UFM、
  未知/空类型的九阶段成功声称不能成为 Switch/host 完成或类型组交接；六类已支持
  交换机正例保留。真实 server/UFM 部署属于既有独立合同，本地反例不取得远端权限，
  不放行尚未实施的 eth_jump schema，也不构成真实设备验收，仍 NOT RUN。

- 第二轮总体状态一致性：私有 direct 覆盖九阶段各自缺失、无效、无时区及过期时间，
  真实监控报告写入 → HTML/机器判据 workflow 核对总体不成功、无交接、诊断与旧快照
  保留，以及新鲜可比证据恢复。该本地证据没有铸造配置来源收据或真机代际；真机
  当前轮各阶段来源仍须另取证，仍 NOT RUN。

- 离线静态入口：私有真实 load → release → validate_monitor_mode → monitor_once
  已覆盖可信 disabled 无 DHCP 文件、传入但不读取的旧路径、enabled 正反例和入口后
  release 模式切换。离线绝不访问设备或服务、不放行完成交接；该本地证据不等于
  真机验收，真实目标仍 NOT RUN，也不因此取得文件移除、服务或设备权限。

- 独立健康分类：对分别受授权的 ETH/IB/NVL、没有本轮 ZTP 完成的合法监控目标，运行
  已有信息采集 → 页面流程，核对新鲜 OK、Not OK 和缺健康证据各自显示健康/异常/未知；
  九阶段未完成、配置收据缺失不能阻断该分类，也不能因此自动变成 overall success 或
  触发 handoff。保留完整信息文件、采集身份/时间、页面和九阶段 report；失败后确认本案
  临时锁清理，不清除历史来源。私有真实 shell workflow 已登记在
  `test_ztp_group_handoff_display.py`；真机仍 NOT RUN，本条不授权采集或设备操作。
  本条“未知”描述原始健康分类；v3.1.5 C4 的普通交换机卡片/列表仅 `ok` 显示 `OK`，
  其余显示 `NOT OK`。原始未知、配色、未采集告警、UFM 和本条独立采集/交接条件不变，
  详见 `TC-REAL-C4-THREE-PLATFORM-COLLECTION-001`。

- DHCP 模式跨真实 load/release → 监控轮次的静态路径：在单独授权的隔离部署机将当前
  parent release/global 置为 disabled，并保留旧租约/日志，再移走仅本案旧来源副本；两轮
  监控均不打开本地 DHCP 日志/租约，不查询 DHCP 服务，仍对同一静态设备做独立 SSH
  和 Apache 观察。恢复 enabled 的受管 release 后正向核对 DHCPACK 与服务观察。
  留存来源 open/argv 见证、report.dhcp_status、归属 input_digests、前后 inode/size/SHA，
  不因 disabled 凭空放行九阶段/handoff。本机 `test_config_sync_authority_workflow.py`
  已有实际 load/monitor_once 私有流程；真机步骤仍 NOT RUN，不授权服务切换。

- 对应 F02-6；自动化 direct 为 `test_ztp_group_handoff.py`，跨真实脚本场景为
  `test_ztp_group_handoff.py` 与 `test_ztp_group_handoff_display.py`。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 前置条件：owner 单独批准的隔离项目、受控交换机及采集窗口；保存监控脚本与页面生成器的
  SHA256、设备启动 ID、服务器本地轮次边界、九阶段来源收据和采集器启动前状态。
- 先产生 `complete=skipped`、未应用的 DNS/NTP/timezone/key、缺时间戳与上一轮旧阶段证据；
  逐一留存 `report.json`、HTML 页面和交接状态，均不得显示完成或启动该类型采集。
- 再完成同一轮九阶段并留存各阶段时间、来源与 `success_index`；允许有界手工时钟偏差，
  超界仅在精确命令日志 SHA256 与本轮 HTTP/bootstrap 证据共同绑定时接受。页面与机器
  判据必须同时转为完成，且该类型采集只执行一次；篡改摘要或把旧阶段伪造成当前索引须拒绝。
- 历史负例：已有快照不可读、JSON 非对象、devices 非列表、大小写重复主机，以及四个
  身份/晋升/轮次否决字段为 0/null/空串/容器，均不得因假值或后续轮询显示完成、开启采集。
  留存原损坏字节、连续两轮 JSON/CSV/Markdown 与 HTML 否决诊断；只在隔离项目注入，
  不清除真实历史来制造首轮。此增补仍 NOT RUN，本地临时目录回放不能替代现场证据。
- 保存采集命令/退出码、归档、交接签名和重启后的幂等结果。只清理本案私有项目/测试产物，
  不清理线上采集状态。风险：错误晋升会提前触发真实设备采集；本卡不授权执行。

## TC-REAL-F02-7-001 — 配置同步的同会话身份与 live-state 晋升

- 对应 F02-7；状态：**NOT RUN / REAL_ENV REQUIRED**。前置条件是 owner 单独批准的隔离
  Switch/host、受控项目和可回滚窗口；记录脚本/发布配置摘要、目标身份和启动前 live-state，
  不读取或归档私钥。server/UFM 不作为 Switch Status 设备或类型组 handoff 成员。
- 在同一配置同步执行会话中，保存 apply/save 命令退出码、随后非交互 BatchMode 再认证的
  目标 IP/接口/host-key 证据、`nv config show` 原始 SHA256 和去不可观测字段后的语义比对。
  只有再认证同一目标且 live-state 与发布配置匹配，才允许生成可晋升收据和成功状态。
- monitor 自己的同一次 BatchMode 采集须记录唯一 hostname/MAC frame、完整 hostname、
  选定管理接口 MAC 和当次 live digest；核对没有 eth1 的设备仍可按 eth0 取得观察，
  过渡 hostname、重复 frame 和错误接口不可取得配置证明。观察字段本身不是当前代次
  的持久成功收据，本卡仍为 NOT RUN，未授权真实设备操作。
- 当前 manual-config-sync 消费端另外核对采集前本地 generation、唯一安全当前回执及
  当次独立身份/live 摘要；在采集、读取回执后与 compare-and-revoke 边界分别启动新
  pending 写者，旧观察不得撤销新代或显示旧成功。关闭采集和既有 pending 不改写写者
  历史；漂移、缺回执、权限错误与重复当前回执须否决并保留原字节。匹配回执仅允许
  config_apply，不借旧日志完成九阶段；保留 report/HTML/handoff 与 journal 前后证据。
  本地自动化为 `test_config_sync_authority_workflow.py`，含真实 monitor_once/report 写入；
  上述真机并发、持久化与显示联动仍 NOT RUN，测试注入只在私有副本，清理不触及线上状态。
- 独立来源：bootstrap helper 缺失时，当前安全手工回执和该轮自身 BatchMode/live
  一致仍可显示 config_apply；不得放行 complete/HTML/handoff。畸形代次、摘要漂移、
  来源不匹配和非严格布尔仍拒绝，既有 failed 保留。私有实际 writer/collector/report
  自动化已覆盖；真机 **NOT RUN**，沿用本卡授权、留证、清理和风险限制。
- 分别注入交互密码认证、再认证失败、身份/路径变更、空 live-state、实际配置漂移、旧收据
  重放与收据摘要篡改；这些情况即使命令曾返回 0，worker 和页面也不得晋升成功。
- 保存 result/summary、worker 状态、页面与归档的前后摘要及拒绝原因。只清理本案隔离
  项目副本，设备配置按事先批准的回滚源恢复并复核；风险是错误成功会掩盖实际配置漂移。

## TC-REAL-F02-PUBLICATION-HOLD-001 — 应用/升级前撤销与监控负向否决

- 对应 F02-8/9；类型：transaction / integration / real-environment；状态：**NOT RUN / REAL_ENV REQUIRED**。
  本地 direct：`test_ztp_applied_receipt.py`、`test_monitor_stack_review.py`；多真实脚本 workflow：
  `test_manual_applied_config.py` 的 bootstrap→固定 helper→manual reader / monitor analyzer。
- 目标与前置：仅在另行精确授权的可丢弃 Cumulus/IB/NVL 设备及 SN/VX 升级环境执行；
  先记录 HEAD/tree、源码/渲染脚本/镜像 SHA、root 身份与文件系统、原收据/YAML/日志的
  inode/模式/大小/SHA、可恢复镜像和配置快照、单写者窗口与恢复责任人。禁止在在线设备注入。
- 步骤/预期：见证首个 NVUE 写入或 onie-install/reboot 前受控 HOLD 的文件与目录 fsync；
  在后续 staging、数据/收据 rename、最后目录 fsync 和 guard 清理边界注入失败。原收据即使
  与新 YAML 同字节也不得可信，helper 不输出成功，manual 不晋升，monitor 的 config_apply/
  complete 及 HTML/机器判据不显示成功。既存或被替换的外来 HOLD 保留并在写入前拒绝；
  只有本次 held 身份完成持久发布后才清理。旧 saved 日志、未知状态、不安全来源不可清除新 HOLD。
- 故障/证据/清理：保存脱敏命令/退出码、物理日志顺序、写入与刷盘故障点、前后文件身份、
  重启后 guard 保留及只读拒绝证据。只按授权快照回滚镜像与配置；不得为恢复成功删除 HOLD。
  本地安装/重启采用受控替身，真机仍 NOT RUN；负向 guard 不替代设备 generation/veto、
  同会话 BatchMode/live digest、回放/回滚拒绝或 F02 整项验收，也不授权生产发布。

## TC-REAL-F02-8-001 — 设备收据持久化、断电边界与读取身份

- 对应 F02-8；状态：**NOT RUN / REAL_ENV REQUIRED**。本地 direct 为
  `test_ztp_applied_receipt.py`，真实脚本 workflow 为
  `test_bootstrap_config_fetch_workflow.py`；两者不能替代隔离设备文件系统的断电验证。
- 前置条件：owner 另行批准的可恢复隔离 Cumulus/NVOS 设备或同文件系统特性的 VM；冻结
  HEAD/tree、bootstrap 模板及渲染脚本 SHA256、Python/coreutils 版本、设备文件系统类型、
  旧 `last-success.yaml`/`receipt.env` 的 inode/大小/SHA256、root 属主和权限，以及完整快照。
  不在 AIR/Production、真实客户设备或在线项目注入故障。
- 正向：写入 schema-1 最大合法 608 字节收据及匹配 YAML，确认固定 helper 原样接受，
  `fsync` 暂存文件、数据 rename 后目录和收据 rename 后目录均成功；检查 single-link、0600、
  受管 0711 目录及同源摘要。上界须由 schema 重新核算，不把本卡数值推广到后续版本。
- 拒绝：在暂存 fsync、数据目录 fsync 和收据目录 fsync 各边界分别故障注入并恢复快照；
  检查旧收据不被静默晋升、临时文件清理、旧收据／新 YAML 不匹配时读取失败。
  超限和上界低于合法正例时拒绝且不截断；软／硬链接、属主／权限错误、旧收据重放、
  generation 回退或撤销后再出现旧成功均不得取得当前权威。
- 证据与清理：保存脱敏命令/退出码、fsync/rename 顺序、故障注入点、文件身份与摘要、
  helper 输出和恢复后前像；只恢复隔离设备快照。当前仅大小、fsync、硬链接和管理端
  闭合 schema 的本地切片已验证；generation/veto、回放／回滚拒绝及本卡真机步骤均保持 OPEN。

## TC-REAL-F02-INITIAL-METHOD-001 — initial-setup 非交互配置观察

- 状态：**NOT RUN / REAL_ENV REQUIRED**；本地 direct 为
  `test_req10b_services_keys_contract.py`，真实脚本 workflow 为
  `test_req10b_services_keys_workflow.py`。本地只在隔离目录执行替代 SSH 的真实 shell，
  不连接真实设备；管理 main 的本地 pending/观察/发布/撤销已覆盖，不关闭消费端或 F02。
  本地消费端原语另验证 current-era latch → fresh observer 投影 → monitor/HTML 完成拒绝；
  monitor_once 本地入口另验证显式输入、前后绑定、晚期漂移、旧代撤销和较新写者保留；
  runtime/release 与远端 I/O 使用隔离替代，真机仍须核验真实项目输入与本轮实际 BatchMode 观察。
  本地 cache/parser 只消费同一次 owned/no-follow held 读取捕获的有限不可变像；
  cache/CSV/P2P/global/公钥在捕获后换绑外部文件或 FIFO 的负例不得重新打开该路径，
  必须拒绝本轮资格、保留外部字节、不创建方法权威；真机仍保持 NOT RUN。
  本地实际 unsetup 入口持排他部署锁，受管 initial CLI 必须在叶脚本输出/设备操作前拒绝；
  正常入口持共享部署锁直到方法收据撤销与报告清理结束，异常退出后释放锁。
  真机还须验证 load/setup/unsetup 与受管入口的互斥窗口，不据本地锁联测宣称已运行。
- 前置：owner 精确授权的可恢复 IB 隔离设备、管理主机和输入项目；冻结 HEAD/tree、
  CSV/P2P/global/cache/公钥摘要，管理私钥 owned 0600 single-link，固定 eth0 MAC/IP，
  已授权的 initial-setup 操作；只通过显式项目的管理入口和逐 IB `config_method=initial-setup`
  获取 V2 方法权威，原单文件离线入口不提供该权威。NVL 在支持合同建立前显式拒绝。
  非缺省布局须通过 `--tool-inputs` 显式绑定项目内 global/publickey 目录，留存目录身份、
  原像与摘要；不执行其中的代码，外部或不安全目录在输出/设备操作前拒绝。
  受管 tool 根必须有合格的 `infra-neutral.conf`（regular、非符号链接、单链接、
  当前 UID 所有、不可组/全局写入，内容满足 initial-setup 的中性服务语法），留存其身份与摘要；
  缺省 tool 根的这份由 setup（load 调用）从 `infra/infra-neutral.conf` 生成（v3.1.2 D-3），留证时核对它与
  `infra/infra-neutral.conf` 逐字节相同、属主是运行受管入口的用户；`--tool-inputs` 指定的目录仍须自带。
  缺失或不合格时在任何输出前拒绝，不回退到项目 `infra/`。
- 正向：保留原独立密钥登录探针；再用 public-key-only BatchMode 的同一会话读取
  hostname/eth0 MAC、`nv config show -o commands`、当前 authorized_keys。逐项核验
  本设备 Day-0、DNS/NTP/timezone 和所需公钥，不凭交互日志或旧收据晋升。
- 负向：独立制造一项配置/公钥漂移、会话失败、输入中途变化、管理密钥替换；
  必须保持未知/失败并撤销同代当前成功，不补造 bootstrap/complete/handoff。
  保存完整脱敏输出、退出码、当前代次与绑定摘要；私钥内容和密码不得进入证据。
- 风险与清理：本观察只读，制造漂移及执行 initial-setup 写入属于另行授权的设备操作。
  只恢复所批准隔离目标的配置/公钥前像；本地方法文件不能宣称抗整卷回滚。

## TC-REAL-MONITOR-INVENTORY-LINK-001 — Fresh load 重建采集清单入口

- 前置条件：使用受控 upload overlay 得到不携带 setup-managed runtime links 的 fresh 管理服务器
  HTTP root；项目包含非空、有效且与管理服务器私钥匹配的 `mgmt-server.pub`。不得手工创建链接、
  复制公钥或设置 `MGMT_PUBKEY_FILE` 绕过身份推导。
- 执行正式 Linux load 后，用 `lstat`/`readlink` 留证三条 single-link symlink 的原始目标分别严格为
  `../eth.csv`、`../ib.csv`、`../nvsw.csv`；用 `readlink -e` 证明三条链最终都落到当前项目的
  `02-devices_config.csv`，并确认它们已写入本轮 setup manifest。
- 用 `ssh-keygen -lf` 只记录项目管理公钥和一台已授权交换机上对应 key 的指纹，二者必须一致；
  不在证据中保存私钥或完整公钥。随后分别触发适用的 AIR/Production Switch Status 采集，必须不再
  出现 `active project mgmt-server.pub is missing or empty`，且归档写入当前项目的
  `99-output-monitor/<type>`。
- 在 InfiniBand/NVLink monitor 目录额外放置可解析、指向另一项目且带有效不同公钥的
  `eth.csv`/`ib.csv` 异类别名，并为进程设置指向该外部公钥的 `MGMT_PUBKEY_FILE`。Ethernet、
  InfiniBand、NVLink 三个真实入口仍必须分别选择 `eth.csv`、`ib.csv`、`nvsw.csv`；公钥按 owner
  2026-11-04（R-016 §5.2，v3.1.1 WP-9）只读各自的 `<类型>/publickey/mgmt-server.pub`（经
  `DAY0-Prepare/activate-project` 的链接），不从 inventory 推导，也不得接受环境覆盖。
- 删除任一 monitor CSV 别名并重新执行同一受支持 load，别名必须自动恢复；若上层网络 CSV 缺失或
  monitor 路径是普通文件，load 必须 fail closed 且不得覆盖该对象。上层链接指向其他项目时，缺少
  独立项目切换授权必须阻断；只有正式 load 明确确认目标后才能在同一事务内切换全部链接。清理只
  使用项目的 unload/setup 事务，不手工删除其他项目数据。
- 风险：链接串到旧项目会使采集器读取错误 inventory 或信任错误管理 key，因此任何目标、类型、
  manifest 或公钥指纹不匹配都阻断 Switch Status。

## TC-REAL-DEPLOY-001 — 上传、锁与常驻进程更新

- 中断 rsync 后从 `.partial` 续传并重新验证 SHA-256。
- 先只上传并记录本地/远端归档路径、size 和 SHA-256，再执行脚本输出的
  `--deploy-uploaded <ARCHIVE>`；确认命中远端同名同 SHA 归档，不会重新打包、不会重新传输，
  且只执行一次归档内绑定 guard 的持锁 overlay。禁止在管理服务器手工运行 `tar`。
- sync、tar deploy 与 load 竞争时只能有一个持有 `.deployment.lock`。
- marker 清除前 load 必须拒绝；失败 marker 保留供人工诊断。
- 成功后重新 load，确认 worker、monitor 页面、Apache policy 和 bootstrap 都加载新版本。

## TC-REAL-RELAY-UPLOAD-001 — 可信中转归档的服务器本地安全应用

- 前置条件：使用隔离的 Ubuntu 22.04/24.04 管理服务器；保存 live root、deployment lock、
  source owner/receipt、宿主服务及受管容器状态。由项目电脑生成已通过完整门禁的 upload archive，
  可信中转只传输该 archive 与归档中同字节的 `tools/deploy-upload-archive.py`。
- 以 root 私有 `0700` 目录、installer `0500`、archive `0600` 安装，记录两文件的 owner、mode、
  nlink、size 与外部批准 SHA-256。先执行 `--verify-only`，确认 installer/source manifest/embedded
  guard 绑定通过，且没有 lock、quiesce、marker、receipt 或 live 写入。
- 分别验证 `--runtime native` 与 `--runtime docker`。正式执行必须只由归档内绑定的 guard 通过
  私有 staging 和共享 deployment lock 应用 overlay；Native 只提示项目 `11-load.py`，Docker 或
  guard 的 rebuild marker 只提示 `deploy.sh deploy`，安装器本身不得执行二者。
- 负向注入：分别替换 installer、archive、manifest/guard record，制造 symlink/hardlink、错误
  owner/mode、重复/逃逸/特殊 tar member、多个项目、读时变化和锁竞争；全部必须在 live 写入前
  fail closed。正向确认归档内 P2P 的 `lldp-analyze-tool` 相对软链接只解析到同一归档已验证的
  `tools/lldp-analyze-tool/` 目录；模板 0 字节占位按 manifest 摘要验证但不得被当作非空权威脚本。
  禁止手工 `tar -xzf ... -C /var/www/html`。
- 风险与清理：内部摘要防止损坏和单边替换，但可信中转不等于制品来源认证；installer 与 upload
  archive 一起被恶意替换时必须由外部签名/批准摘要发现。保存 stdout/stderr、退出码、前后树
  manifest、marker/receipt 和锁时间线；按现有 unload/恢复流程回到测试前状态。

## TC-REAL-STP-001 — 终端二层端口 Edge 与 BPDU Guard

- 使用 schema v2，准备一个连接终端、带 bridge 配置的独立二层 `swp` 和一个带两个 member 的逻辑二层 bond；
  CSV 不增加 STP 策略字段。另准备 routed BGP、peerlink 和 bond member 作为负向样本。
- 分别使用 Cumulus 5.14 与 5.15+ 的隔离设备验证版本边界：5.14 应为
  `admin-edge=on`、`bpdu-guard=on`，5.15+ 应为 `admin-edge=enabled`、
  `bpdu-guard=enabled`；当前 2026-12 的 5.18.1 设备必须使用后一组枚举。应用生成配置后，
  确认独立 swp 与逻辑 bond 自动获得对应版本的精确字符串值；
  routed BGP、peerlink 和 bond member 本身没有这两个 bridge STP 配置。
- 以 `oobofoob-leaf` 的 `bond49b51` 及 `oobofoob-spine` 的 `bond1` 到 `bond11` 验证固定
  交换机互联例外：这些接口继续运行普通 STP，不得出现 Edge/Guard；同设备的其他合格独立
  二层接口仍应自动获得防护。
- 正常终端接入后端口立即 forwarding；使用隔离测试交换机向端口发送 BPDU，确认对应逻辑
  bridge port 进入 `protodown`，reason 为 `bpduguard`，且没有形成广播环路。
- 移除错误接线后运行 NVUE `bpduguardviolation` clear action，确认端口恢复；记录
  `nv show interface ... bridge domain ... stp`、`ip -p -j link show` 和 syslog 作为证据。
- 该案例会中断被测端口，具有破坏性，只能在无生产流量且已确认 console/OOB 管理可用时执行。

## TC-REAL-QOS-EVPN-001 — Border/TAN QoS 与 EVPN-MH uplink

- 风险：会在真实交换机上 apply QoS/PFC 与 EVPN-MH uplink tracking，需在维护窗口执行，
  并准备已验证的上一版 NVUE 配置用于回退。
- 前置：至少一台 Border（普通父物理口）、一台非 1G TAN（breakout BGP 子接口），其中
  一台启用 EVPN-MH；另准备一台 MLAG 或非 MH 设备作为负向对照。
- 步骤：用 v2 项目生成、发布并执行 ZTP；检查全局 RoCE lossless、目标物理端口
  PFC watchdog、所有接口型 BGP neighbor 的 MH uplink，以及 `peerlink.4094`/bond/非目标端口。
- 预期：Border 只在普通父口、TAN 只在 breakout 子口启用 watchdog；MH 的所有 BGP
  物理口均启用 uplink；非 MH 与 `peerlink.4094` 不出现 uplink。BGP/EVPN 邻接保持稳定，
  PFC watchdog 没有异常触发。
- 清理与证据：保存生成 YAML、`nv config show`、BGP/EVPN/PFC 状态和 ZTP applied receipt；
  如有异常立即 apply/save 上一版配置并保存回退日志。

## TC-REAL-CUMULUS-518-001 — 5.18 SVI MAC 与 AIR 拓扑策略

- 前置：隔离的 Cumulus 5.18 交换机、同版本 AIR image，以及一份经审批的 AIR-only
  link policy；保留未修改的原始 P2P 和旧配置用于回退。
- 生成并发布一个相同 SVI IP、没有 `vrr_ip`、但有派生 `vrr_mac` 的 schema-v2 配置；确认
  5.18 使用 `interface.vlan*.link.mac-address`，不生成旧的 ifupdown2 snippet，设备 apply/save
  后运行值与 latest 一致。再用一个 5.16 对照确认仍使用旧 snippet。
- AIR 转换应使用 global 中的 Cumulus 版本；获准的唯一错误链路只在 AIR DOT/JSON 中被
  替换，原 P2P 和 LLDPQ 输出逐字节不变。节点 allowlist 之外的防火墙、PDU 和计算节点
  不得进入 AIR；零命中、多命中、自连接或端口复用必须中止。
- 证据：保存源文件 SHA-256、AIR DOT/JSON、设备 `nv config show`、apply receipt、P2P/LLDPQ
  前后 hash。异常时恢复旧配置并销毁 AIR 仿真实例；该案例不得在生产端口直接执行。

## TC-REAL-AIR-MINI-H19-001 — 异构 AIR 容量与项目抽样策略

- 前置：隔离 AIR 环境，使用真实异构命名/角色容量和经审批的项目
  `03-air-topology-policy.json`；保留原始 P2P、客户 mini 清单、旧 canonical 与旧 release 供回退。
- 步骤：先以 `unknown_role_action=error` 执行 `11-load.py --mini`，再分别在副本中验证
  `keep`/`exclude`；让 `04-air-mini-devices.txt` 显式补入一台本应被抽样省略的已知角色设备，
  并覆盖 management-eth0 anchor。记录各角色真实可用容量、生成审计报告、AIR DOT/JSON、DHCP、
  parent release 和 `current-release.json`。
- 预期：选择数符合项目 `mini_sampling.roles`/anchor，显式 04 设备优先且原因确定；未知角色按
  显式动作处理。parent release 同时记录 policy 和最终 canonical 04 的 SHA-256。生成期间替换
  policy、客户源或 canonical 必须在提交前失败，旧 release 与旧发布保持完整。
- 清理与证据：保存命令、输入/输出 SHA-256、逐设备 selected/omitted 原因和容量对照；删除本轮
  AIR 实例并恢复旧输入/release。不得在 Production 端口执行容量或漂移注入。

## TC-REAL-AIR-FW-PORTS-001 — 动态 AIR 防火墙端口启动策略

- 状态：**NOT RUN / REAL_ENV REQUIRED**。准备一次性 AIR VM，节点名至少覆盖 `fw-01-north`、
  一个非防火墙 `myfwbox` 和一个零 `swp` 防火墙；P2P 拓扑由受管导入流程生成，保存 CSV、P2P、
  AIR JSON/DOT 与 effective default 的 size/SHA-256，不连接 Production 数据面。
- 步骤与预期：对 `fw-01-north` 配置两个实际 `swp` 链路，执行正式 AIR 生成与发布，确认最终
  NVUE 配置仅为 effective default、hostname 及这两个端口的 `type: swp`/`link.state.up`；零端口
  防火墙无接口片段，`myfwbox` 不被识别为防火墙。随后分别加入 splitter/breakout、重复端口和无效
  端口名，必须在 staging 发布前 fail closed；显式非 `fw` CSV template 必须按模板分派而不因名称覆盖。
- 单端链路（REQ-2 / REQ-14 依赖修复）：用真实 P2P producer 生成一个 `swp` 对
  `unconnected`，以及 ZTP server 对 `outbound` 的链路；固定 AIR JSON size/SHA256 后执行
  consumer。前者仍须生成该真实端口的 `type: swp`/`link.state.up`，后者不能合成交换机或
  ZTP server YAML；未知标记或双 sentinel 必须失败。离线 direct/workflow PASS 不替代 VM
  内应用后的 link-state 验证。与 9/10 历史发布比较时单列 REQ-2 接口策略差异，不混入 REQ-14。
- 证据、清理与风险：保存脱敏 generator/publisher 输出、air-config-manifest、最终 YAML hash、VM 内
  `nv config show` 与端口 link-state；不得保存凭据或真实 Production 地址。负例后从 VM 快照恢复并销毁
  staging/release。错误地启动未声明端口可能改变仿真连通性，只允许在隔离 AIR VM 验证。

## TC-REAL-CRASH-001 — 断电与磁盘故障

- 仅在隔离实验服务器执行磁盘满、SIGKILL 和断电注入。
- 覆盖 child latest、DHCP 四文件、parent release 和服务启动各提交边界。
- 重启后不得出现“新 parent + 旧/混合 DHCP”或对外暴露半代配置。

## TC-REAL-DOCKER-ZTP-001 — Ubuntu host-network 动态 DHCP 运行容器

- 前置条件：隔离 Ubuntu 22.04 和 24.04 管理服务器或 VM，rootful Docker 可用且 Compose
  插件可选；至少准备管理口、
  两个独立 ZTP 二层广播域接口及一个无关 Docker bridge。保存 Netplan、路由、防火墙、现有
  Apache/DHCP 状态和 `/var/www/html` 快照；测试口不得承载生产流量。
- 宿主/容器版本矩阵：在 22.04 与 24.04 宿主分别执行 `doctor → deploy → health → status`，
  保存宿主 `/etc/os-release`、架构、Docker daemon/context/socket 与最终 image/container inspect。
  两种宿主都必须运行同一个 Ubuntu 24.04 image contract；容器内 `/etc/os-release`、base-os label
  和 source receipt 不能随宿主变为 22.04。另用隔离 fixture/VM 验证非 Ubuntu、Ubuntu 20.04、
  23.10、25.04、26.04 均在 build/create/stop/remove 前 fail closed。Compose 缺失时必须由 plain
  Docker 路径得到相同的 labels、binds、caps、health 和服务结果。
- 输入与启动：使用经全量测试批准的 upload 包和 2026-12 项目；在宿主机给两个 ZTP 逻辑接口
  分别配置 `10.43.41.200/23`、`10.43.55.200/23`，通过 host network 启动容器。容器必须显式
  设置 `HTTP_ZTP_RUNTIME_BACKEND=supervisor`，不得使用 privileged、host PID、Docker socket
  或 host root/cgroup mount。
- 发布选择：分别验证 Production 全平台与 AIR mini 两个独立新容器。Production 使用
  `HTTP_ZTP_SCOPE=prod`、`HTTP_ZTP_SWITCH_SCOPE=all`、`HTTP_ZTP_MINI=disabled`；AIR simulation
  使用 `air`、`eth`、`enabled`。保存容器 inspect 环境、hostctl 的真实 11-load argv、parent
  release、runtime plan、activation marker 与 health 输出，证明五处选择完全一致。AIR mini
  不得生成或发布 Production、IB、NVL 配置；显式 AIR+IB/NVL、Production+mini、旧容器环境或旧
  release 必须在服务启动前 fail closed。不得用修改容器环境或手工调用宿主 load 绕过重建。
- 动态接口证据：保存容器启动前后的 `ip -j link show`、`ip -j -4 address show`、运行计划及
  DHCPD `/proc/<pid>/cmdline`。argv 后缀必须恰好是按项目行序解析出的两个 ZTP 接口；管理口、
  NAT 口和 `docker0` 均不能出现。`10.43.42.0/23` 通过 relay 使用现有入口，不能生成第三个
  监听接口。
- 正向 DHCP/HTTP：分别从两个直连广播域完成 DORA，并从 relayed `10.43.42.0/23` 完成 DORA；
  抓包证明 Offer/Ack 只从选定接口发出。验证两个 service IP 的 bootstrap、专属 YAML、镜像和
  Apache publication boundary；Supervisor 状态和容器日志能够替代 systemd/journald 证据。
- 失败注入：把第二个 shared-network 地址作为 secondary IP 临时加到第一个监听 ifindex，重新
  load/activate 必须在 `dhcpd -t`、服务 restart 和 desired-state 提交前因
  `multiple shared networks` 失败；旧服务/发布仍保持一致。再分别验证 required NIC 缺失、
  stale allowlist、重复 service IP、接口 DOWN/tentative、relay-only 无显式 ingress 和空 argv。
- Guardian 隔离：在已激活状态分别改动一个受管 runtime 源文件、改变选中 VLAN 的 ID/parent/MAC、
  让 health 命令超过硬超时。确认普通探测期间另一事务仍可取得 lock；第三次同 generation 失败后
  `activation.json` 消失、`quarantine.json` 留存，三个 worker、DHCP、Apache 均精确 `STOPPED`，
  `runtime-guardian` 自身仍为 `RUNNING`，Docker health 为 unhealthy。恢复文件/NIC 后不得自动拉起，
  必须显式 `deploy`（源码漂移）或 `load`（NIC/项目漂移）才能清 quarantine 并恢复。
- 锁与构建竞争：持有真实 `.deployment.lock` 时同时执行 sync、`deploy.sh build` 与 recreate，确认
  build/旧容器 stop 均先等待安全 regular-file lock，symlink/hardlink lock 会 fail closed；释放后生成
  的 image source manifest 必须覆盖固定运行闭包且无混合 hash。记录 lock inode、时间线和 image
  digest。该注入不得在生产管理服务器执行。
- 重启与扩展：移除故障地址后重建容器，确认 ifindex 改变时重新发现而非复用缓存；再使用一张
  trunk NIC 的两个 VLAN 子接口验证同一物理 parent 下两个 ifindex 独立监听，并增加第三个直连
  DHCP 网段确认无需代码改动即可得到三个 argv 接口。
- Service IP 换接口：在没有 source write 的已激活容器上，先保存容器/image ID、parent release、
  activation generation、runtime plan、dhcpd PID/argv、lease 文件元数据与宿主网络快照。由隔离
  simulation 的宿主网络工具把同一个 Service IP 从接口 A 移到接口 B（项目本身不得操作 NIC/
  Netplan），确认旧接口不再持有该地址、新接口唯一持有且网络/路由稳定；随后只执行
  `deploy.sh reload-network → health → status`。必须证明容器与 image/source identity 不变，listener name、
  ifindex、fingerprint 和 dhcpd PID/argv 精确切换到接口 B，endpoint/subnet 集合保持一致，lease
  文件未被截断，项目/YAML/DHCP/release 字节与 generation authority 保持可信且五个业务服务健康；
  保存 hostctl 输出，证明没有调用 `11-load.py`、没有 build/recreate、没有重置 worker control，
  并从新二层广播域完成 DORA/HTTP，证明旧
  广播域不再收到 Offer/Ack。不得运行宿主 `systemctl restart isc-dhcp-server` 或直接
  `supervisorctl restart dhcpd`。再分别注入双接口同时持有 Service IP、B 不在 allowlist、B 为
  DOWN/tentative、路由在双快照间变化、rebuild/quarantine/guardian fault、stale source/release，
  确认均在新 activation 与服务启动前 fail closed。注入 prepare/start/health 失败时必须确认
  activation/precommit 均撤销且五个业务服务停止，不得猜测恢复旧接口。
- 清理与恢复：停止并删除测试容器和专用 volume，恢复宿主机地址/路由/防火墙/Netplan及原服务，
  恢复 `/var/www/html` 快照。保存 Compose config、image digest、runtime plan、Supervisor 日志、
  DHCPD argv、pcap、HTTP/DHCP 请求结果、load 输出和清理后状态；该案例会占用 UDP 67/TCP 80
  并修改隔离接口地址，具有破坏性，禁止在未审批的生产管理服务器执行。

## TC-REAL-LOAD-SCOPE-001 — Native Production/AIR 端到端生成范围

- 前置条件：隔离的项目电脑副本与 Ubuntu 管理服务器，项目同时含 Production ETH/IB/NVL 和
  可导入的 AIR 拓扑；保存输入、现有 child/parent release、DHCP/YAML latest 和服务状态。
- 默认范围：本机不带 `--air`/`--prod` 正式 load，证明 Production 与 AIR 的 DHCP host、
  Cumulus YAML、NVOS YAML 及 child/parent release 全部生成，且全量测试证明与最终字节一致。
- 单一范围：在隔离管理服务器分别运行 `--prod` 与 `--air`；前者不得发布 AIR 设备，后者不得
  发布 Production/IB/NVL 设备。`--air --mini` 还必须只保留 mini 清单和安全最低集合中的 AIR
  设备；AIR full profile 可在 staging 临时渲染对应 Production 来源，但最终 release 不得包含它。
- monitor：单一范围使用 `--ztp-monitor-scope auto`，保存 worker argv/状态证明继承同一范围；
  显式冲突必须在部署锁、setup、配置生成和服务变更前失败。默认双环境非交互启动 monitor 时
  未明确 `--ztp-monitor-scope air|prod` 也必须失败关闭。
- 不启动 monitor 时的 worker 范围（v3.1.2 M3，I-028，O4）：Native 管理服务器上无论 HTTP、DHCP、ZTP 是否启用都起
  switch-collection worker。`--prod`/`--air`（含 `--mini`）时 worker 的 `--scope` 继承部署范围；默认 all 时有
  `--ztp-monitor-scope air|prod` 就用它；都没有时交互终端问一次（拒绝 monitor 也问，同意时与 monitor 共用同一次
  回答），非交互不起 worker，打印含 `--prod`、`--air`、`--ztp-monitor-scope` 的 WARN，load 仍返回 0。保存每种情形的
  worker argv（恰好一个 `--scope`，值为 air 或 prod）。
- release/恢复：保存 DHCP/Cumulus/NVOS/parent manifest 的 `deployment_scope`、设备集合、文件 hash
  和 latest target。把任一 child 换成另一 scope 必须拒绝 parent commit；失败后旧 release 和服务
  保持一致。完成后恢复原项目、latest 和服务状态。

## TC-REAL-LOAD-COLLECTION-WORKER-001 — 非 ZTP 项目 load 起采集 worker

### 基本信息

- Case ID：`TC-REAL-LOAD-COLLECTION-WORKER-001`。
- 名称：Native 管理服务器上，load 不依赖 ZTP、DHCP、HTTP 起 switch-collection worker；页面控制端点只在有 HTTP 时安装。
- 类型：real-environment / scenario。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：问题文档 I-028（owner 2026-11-03「采集worker的启动应该不依赖ztp/dhcp/http服务……所以我觉得不需要设置任何条件。」）；
  v3.1.2 详细工作指导 WP-3 与 O4、O5、O6（owner 2026-11-07「同意你在v3.1.2里的默认建议」，http dev 转述）。
- 自动化文件与测试方法（mock 掉重步骤、合成目录，未在 root、systemd、Apache 下运行）：
  `test_cases.test_load_collection_worker_contract.LoadCollectionWorkerStartTests`（范围映射、只问一次、
  非交互 WARN、dry-run、workstation、范围失败先于 quiesce、Supervisor 不变、无端点的启动函数）；
  `test_cases.test_load_collection_worker_workflow.LoadCollectionWorkerWorkflowTests.test_real_worker_starts_idle_with_deployment_scope_and_unload_stops_it`
  （真实启动函数 → 真实 worker idle → 真实 unload 按 PID 停止；macOS 上 unload 的 argv 改由 `ps` 读取）。
- 适用平台：management-server（AIR 管理服务器，Ubuntu 22.04 Native）/ AIR；prod 只读观察。

### 风险与目标

- 要防止的故障：非 ZTP 项目（HTTP-only、HTTP 与 DHCP 都禁用）load 之后没有 worker，页面「信息收集」「持续收集」「配置备份」
  不可用；没有 HTTP 时 load 因 control auth 或 Apache 边界缺失而失败；worker 拿到 `--scope all`；load 之后自动采集。
- 涉及的模块和状态边界：`DAY0-Prepare/11-load.py`（`main` 的范围预检与启动段、`start_switch_collection_worker`）；
  `monitor/switch-collection-worker.py`；`DAY0-Prepare/13-unload.py::stop_monitor_workers`。
- 成功标准：两份副本 load 都返回 0；worker 恰好一个 `--scope`，值等于部署范围；`switch-collection.status.json` 是
  `idle`；有 HTTP 时 CGI 已安装、页面点一次「信息收集」能完成一轮；没有 HTTP 时 `/usr/lib/cgi-bin` 没有新装的文件，写
  请求文件能触发一轮；不采集时不会自己去采集。
- 自动化不能证明的：root 下 `install -o root -g www-data` 的实际属主（没有 Apache 的服务器上 `www-data` 组是否存在，
  推断：Ubuntu 的 base-passwd 自带）；systemd 主机上 worker 被 load 重启时的真实耗时；真实设备上的采集结果。

### 前置条件与输入

- Fixture / 项目输入：owner 授权、可快照回滚的 AIR 管理服务器；同一项目的两份可写隔离副本：「HTTP-only」（HTTP 启用，
  DHCP、ZTP 禁用）与「都禁用」（HTTP、DHCP、ZTP 都禁用）。global 写明 `common.mgmt.{http,dhcp-server,ztp}.status`。
- 外部依赖：v3.1.2 候选源码的正式 full proof。
- 所需权限：Runbook 5 的 load 权限（sudo）。
- 初始状态（只读保存）：`pgrep -af switch-collection-worker`、`monitor/status/switch-collection.*` 的清单与内容、
  `ls -l /usr/lib/cgi-bin`、`crontab -l`、Apache 与 DHCP 服务状态。

### 步骤

1. 快照。对「HTTP-only」副本执行 `sudo python3 -B DAY0-Prepare/11-load.py DAY0-Prepare/<项目> --air --start-services`，
   保存输出与退出码。
2. 保存 worker 的 argv（`pgrep -af switch-collection-worker`）、PID 文件、`switch-collection.status.json`、
   `switch-collection.request`；`ls -l /usr/lib/cgi-bin/switch-collection-control`。在页面点一次「信息收集」，保存状态 JSON
   的变化与 `monitor/status/switch-collection.log` 的摘要。
3. 对「都禁用」副本执行同样的 load，保存同样的证据；确认 `/usr/lib/cgi-bin` 与第 1 步之后相比没有新文件；
   执行 `echo collect | sudo tee /var/www/html/monitor/status/switch-collection.request >/dev/null`，保存状态 JSON 的变化与日志摘要。
4. 范围规则（O4）：对任一副本不带 `--air`/`--prod` 各跑一次：交互终端（应问一次 air 或 prod）、非交互
   （`</dev/null`，应打印含 `--prod`、`--air`、`--ztp-monitor-scope` 的 WARN、不起 worker、返回 0）、
   `--ztp-monitor-scope air`（不问）。ZTP 项目拒绝 ZTP 监控时 worker 仍起；同意时 monitor、worker、manual-ztp 三个进程的
   `--scope` 一致。
5. 执行 Runbook 10 的 unload 或恢复快照。

### 预期结果

- 正向结果：每次 load 返回 0；worker 恰好一个 `--scope air|prod`，状态 JSON 为 `idle`、scope 相同；第 2、3 步的触发各完成
  一轮。
- 拒绝/失败结果：非交互、部署范围 all、没给范围时不起 worker，只有一条 WARN。
- 不允许发生的副作用：`--scope all`；没有 HTTP 时安装 CGI、校验 control auth 或重载 Apache；load 之后不经触发就开始采集；
  非 ZTP 项目起 12-ztp-monitor 或 manual-ztp worker。
- 需要保存的证据：脱敏的 argv、状态 JSON、`switch-collection.log` 摘要、`ls -l` 输出、load 输出中的 WARN 原文。

### 故障注入与清理

- 并发：load 重启 worker 时会结束正在运行的、argv 带绝对路径 cron.sh 的进程，持续模式也会被关掉（已登记的新发现，
  未修）；第 2 步之后不要让持续收集在跑时重跑 load，除非专门观察这一点。
- 清理/回滚验证：unload 之后 `pgrep -af switch-collection-worker` 为空、PID 文件删除；或恢复快照。
- 风险：AIR 上可写，prod 只读、只观察（不在 prod 上执行本卡的 load）。

## TC-REAL-LOAD-SWITCH-001 — Native 单平台选择性 release

- 前置条件：隔离项目电脑副本和 Ubuntu 管理服务器；项目同时包含有效 ETH、IB、NVL 输入与镜像。
  保存三个平台的生成目录、DHCP 四文件、child/parent manifest、`latest` 链接和服务状态。
- 分别执行 `--switch eth`、`--switch ib`、`--switch nvl`。每轮只允许读取所选平台的业务字段、
  校验对应镜像、运行对应配置生成器，并在 DHCP、child 与 parent manifest 中记录相同
  `switch_scope`；未选平台的人为字段错误不得阻断，所选平台同类错误必须阻断。
- `--switch eth` 的 release 只能包含 ETH/ETH-SPX/SPX/AIR，`--switch ib` 只能包含 IB，
  `--switch nvl` 只能包含 NVL。成功后未选平台旧 `latest` 必须退役，HTTP 不得继续暴露跨平台
  旧发布；在 parent 校验或 DHCP 安装阶段注入失败时，所有旧链接和服务状态必须恢复。
- AIR 不指定 `--switch` 时保存证据证明默认选择 `eth`；显式 `--air --switch ib` 或 `nvl` 必须在
  部署锁、setup、文件写入和服务变化之前失败。完成后执行不带 `--switch` 的正式 load 恢复全平台
  release，并记录三个平台及 DHCP/parent 再次属于同一代。
- 退役中断恢复补充（v3.1.1 WP-15，I-022；v3.1.2 BF-9，I-048；**NOT RUN / REAL_ENV REQUIRED**）：本机先决为
  `test_cases.test_load_release_transaction.LatestRetirementRecoveryTests` 的 7 个 direct 与 1 个
  真实发布器 → load → setup 读者 workflow，以及 `InterruptedLoadReceiptRecoveryTests` 的 9 个 direct 与
  1 个子进程 SIGKILL workflow GREEN；它们不证明真实进程被杀与断电后的行为。
  - 前置条件：AIR 隔离管理服务器；项目已完成一次不带 `--switch` 的正式 load，ETH 与 NVOS 都有带
    `.published-complete` 的发布目录；这次正式 load 本身就让本项目成为活动项目并有
    `99-output-ztp/current`（同项目 A 回执的路径，现场常态）。保存两条 `99-output-*/latest` 原文、
    `ztp/config/{cumulus,nvos}/latest_yaml` 的解析结果、`99-output-ztp/current` 是否存在以及服务状态。
  - 步骤：执行 `load --switch eth`，在 `99-output-ib_nvl/.latest.retired` 出现之后、父 release 提交
    之前对 load 进程执行 `kill -9`；记录此时 NVOS `latest` 不存在、`.latest.retired` 原文等于原
    `latest`。然后再执行一次同参数 load。
  - 期望：第二次 load 在停止服务之后、调用 setup 之前打印「按 A 回执恢复被打断的 load」，两条 `latest`
    回到 A 的原文，`.latest.retired` 不在（随后一行「latest 已存在，删除被打断留下的退役记录」）；随后同一
    scope 再次退役，提交后不残留 `.latest.retired` 和 `99-output-ztp/rollback-receipts/*.restore-pending`；
    `ztp/config/nvos/latest_yaml` 悬空属于预期（R-016 §3.4）。
  - 已知分支（推断，现场须记录）：工作站、项目第一次 load（没有 `99-output-ztp/current`）或跨项目 load
    时没有同项目 A 回执，第二次 load 走 WP-15 原来的恢复：日志「已恢复被打断的 latest 退役」早于 setup 段。
  - 负向：把 `.latest.retired` 换成真实文件或目录后再跑 load，必须在 setup 之前报错退出，内容不变、
    不删除。
  - 清理与证据：保存两次 load 的退出码与日志，kill 前后两条 `latest` 与 `.latest.retired` 的
    `ls -l` 原文，`latest_yaml` 解析结果；结束后执行不带 `--switch` 的正式 load 恢复全平台 release。
  - 风险：`kill -9` 只在 AIR 隔离环境执行；「父 release 已提交、`.latest.retired` 尚未删除」的窄窗口
    只记录不处理（编码准则 1），下一次 load 会先恢复再由同 scope 退役或发布器替换。

## TC-REAL-LOAD-INTERRUPT-001 — 同项目 load 被打断后重跑按 A 回执恢复

### 基本信息

- Case ID：`TC-REAL-LOAD-INTERRUPT-001`。
- 名称：Native 管理服务器上，同项目 load 在 setup 开始之后、父 release 提交之前被整组 `kill -9` 或断开 SSH（SIGHUP），
  重跑同参数 load 时在停止服务之后、setup 之前按 A 回执恢复，然后正常走完。
- 类型：real-environment / scenario。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：问题文档 I-048；待确认问题 I-022「被打断时，下一次 load 在调 setup 之前恢复」；owner 2026-11-09
  「Q-007 选 (a)」（05 P-010）；v3.1.2 详细工作指导 BF-9。
- 自动化文件与测试方法（synthetic 管理服务器、mock 掉服务与生成器，未在 root、systemd 下运行）：
  `test_cases.test_load_release_transaction.InterruptedLoadReceiptRecoveryTests`（9 个 direct；
  `test_workflow_killed_load_on_active_project_recovers_on_rerun` 用子进程跑第二次 load，退役之后对其进程组发 SIGKILL）。
- 适用平台：management-server（AIR 管理服务器，Ubuntu 22.04 Native）；prod 不执行。

### 风险与目标

- 要防止的故障：同项目、有 `99-output-ztp/current` 时被打断的 load 留下「半个 B」的运行态，重跑在「冻结旧版 release
  以供显式回退」处 HOLD、服务保持停止。
- 涉及的模块和状态边界：`DAY0-Prepare/11-load.py::main`（冻结步骤、停服务之后的恢复、setup 之前写标记、提交后清标记）、
  `99-output-ztp/rollback-receipts/<A 的 id>.restore-pending`、A 回执。
- 成功标准：重跑打印恢复行，恢复复核通过，然后正常走完；结束后没有 `.restore-pending`。
- 覆盖范围：setup 开始（写标记）到父 release 提交之间被打断的 load；这之外的窗口不在本卡验证。

### 前置条件与输入

- Fixture / 项目输入：owner 授权、可快照回滚的 AIR 隔离管理服务器；项目已完成一次正式 load（有 `99-output-ztp/current`，
  是活动项目）。
- 外部依赖：v3.1.2 候选源码的正式 full proof。
- 所需权限：Runbook 5 的 load 权限（sudo）。
- 初始状态（只读保存）：两条 `99-output-*/latest` 原文、`ztp/ztp.json` 与两个 bootstrap
  （`ztp/ztp-bootstrap_oob.sh`、`ztp/ztp-bootstrap_oobofoob.sh`）的 sha256、`ls -l 99-output-ztp/rollback-receipts/`、服务状态。

### 步骤

1. 快照。不带 `--switch` 执行 Runbook 5 的 load；在 setup 段或配置生成段对 load 所在的整个进程组执行 `kill -9`
   （例如 `sudo kill -9 -- -<load 的进程组号>`；只杀主进程时 setup 子进程会继续跑并持有部署锁，推断）。保存此时的
   `ls -l 99-output-ztp/rollback-receipts/`、两条 `latest` 与上面几项的 sha256。
2. 再执行一次同参数 load，保存输出与退出码。
3. 恢复快照，重做第 1、2 步，第 1 步改为在同一时点断开执行 load 的 SSH 会话（SIGHUP）。
4. 负向：恢复快照，重做第 1 步；然后删掉 `<A 的 id>.restore-pending`，手工改一个 bootstrap（保存改前改后的 sha256），
   再跑一次同参数 load。

### 预期结果

- 正向结果：第 2 步的 load 在停止服务之后、setup 之前打印「按 A 回执恢复被打断的 load」和
  「[OK] A runtime restore verified: <A 的 id>」（恢复后逐项复核过）；A 回执 `receipt.json` 记录的冻结文件 sha256 与
  kill 前保存的一致；随后正常走完，返回 0；结束后 `rollback-receipts/` 下没有 `.restore-pending`。第 3 步同样。
- 拒绝/失败结果：第 4 步在「冻结旧版 release 以供显式回退」处 HOLD（`existing rollback receipt no longer matches A runtime`
  一类原文），返回 1，文件不变。
- 不允许发生的副作用：没有标记时自动恢复；恢复覆盖 `99-output-ztp/current-release.json`、生成报告或已安装的 DHCP；
  正常走完后残留 `.restore-pending`。
- 需要保存的证据：每轮两次 load 的退出码与日志，kill 前后的 `ls -l` 和 sha256，脱敏后的恢复行原文。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：第 1 步 kill 的时点、第 3 步 SIGHUP；第 4 步删标记并改 bootstrap。
- 清理/回滚验证：每轮之后恢复快照；全部结束后跑一次正式 load。
- 风险：只在 AIR 执行；prod 不做 kill。现场真发生中断时，由 owner 或授权现场人员重跑 load，验证 AI 只读核对日志里的
  恢复行和恢复后的 sha256（RV31-21）。

## TC-REAL-NETWORK-SNAPSHOT-001 — Ubuntu 动态计时字段与拓扑稳定性

- 前置条件：隔离 Ubuntu 24.04 arm64、local rootful Docker、host-network managed candidate，
  至少有两个由当前项目 subnet 配置唯一选中的真实接口及一个无关 Linux bridge。执行前保存
  NIC/地址/路由与全部 Netplan 文件 hash；不得修改接口、Netplan 或宿主服务。
- 复现与预期：在同一 activation 观察窗口连续保存 `ip -d -j link show`、
  `ip -j -4 address show` 和 `ip -j -4 route show table all`。只出现 bridge 精确路径
  `linkinfo.info_data.gc_timer` 数值变化，或 DHCP `valid_life_time`/`preferred_life_time` 在 Linux
  uint32 有限范围 `1..4294967294` 内保持或递减时，稳定性检查必须通过，且 planner 使用第一次
  原始完整 link/address 快照得到与复测相同的 listener names、ifindexes 和 fingerprints。
  `0`、字符串 `forever`、数值 sentinel `4294967295`、增长、超界值、非规范值以及
  tentative/deprecated/dadfailed 边界不得被动态归一化；全表 IPv4 route 必须逐字段保持不变。
- 负向注入：只在 synthetic fixture 或专用隔离 VM 中逐项改变 ifindex/name、MAC、flags、
  operstate、link type/kind/parent、VLAN ID、IPv4 local/prefix/scope 或任一 IPv4 route 字段；
  必须在 runtime plan、Apache listener、activation/precommit 发布和服务启动前 fail closed，且
  不得产生部分发布。禁止在生产 NIC 或 route table 上注入这些变化。
- 本轮真实诊断证据：
  `/var/lib/http-ztp-container/logs/validation/http-ztp-evidence-20260906T133303Z-aed5fda7b1b7.tar.gz`
  （SHA-256 `36d442005cb4db1b662d271f153cfbc55c3db138c10f334d5183fbdd8cfeb0cd`）及同目录
  `http-ztp-evidence-20260906T133303Z-aed5fda7b1b7-diagnostic.tar.gz`
  （SHA-256 `0d872fc9ad6297937a36099a3db9883a11908cd4ce80f99035910cc1a75dfc32`）。证据只用于
  证明动态字段误报，不把 VM 地址、租约正文或凭据复制进公开 fixture。
- 清理与证据：保存前后 snapshot、activation 退出码/有界 stderr、发布路径不存在或 hash 未变、
  listener fingerprints，以及 NIC/Netplan/宿主 Apache/DHCP 前后对比。不得为了通过检查删除原始
  snapshot 的动态字段；失败容器只可在完整身份复核后按 immutable CID 通过受支持锁路径收口。

## TC-REAL-SWITCH-CONTINUOUS-BACKUP-001 — Web 独立持续收集与持续备份

- 前置条件：隔离的 Native 管理服务器，当前项目已完成 load，Switch collection worker
  正常运行，且至少一台测试交换机可用 SSH key 或受批准的共享密码登录。
  先保存 worker PID、收集/备份及两个持续模式状态 JSON、两类冷却文件和当前 YAML backup 目录清单；
  不得使用生产密码录屏或把密码写入证据。
- 正向步骤：首次打开 Switch Status，证明 Auto-Refresh 默认关闭。分别执行“信息收集”和
  “配置备份”，并在其中一项仍运行时启动另一项，证明收集与备份可以同时运行。核对两类成功后
  各自进入 10 分钟冷却，且一个冷却不会阻断另一类型。分别给“持续收集”和“持续备份”设置各自
  范围内的不同周期并启用；两者必须独立等待自己的同类型冷却，然后可以并行产生新的 Switch
  归档和 YAML backup，随后各自进入下一轮 scheduled。持续收集只接受 10–240 分钟，持续备份只接受
  60–1440 分钟，且两条车道的默认值分别等于 10 与 60。确认四个按钮的解释与按钮相邻：手工项
  为“单次执行；开始后不可中断”，持续项为“周期执行；停止只取消后续轮次”。两个手工按钮在
  点击后均显示运行中且不可用，直到各自任务收口；不得出现手工停止动作。
- 周期 authority 与边界证据：分别在 Native 服务和 container worker 中记录实际加载的
  `<HTTP_ROOT>/tools/project_contract.py` 路径、owner、mode、size/SHA-256，并证明 worker 消费其
  `MIN_CONTINUOUS_INTERVAL_MINUTES`、`MAX_CONTINUOUS_INTERVAL_MINUTES` 及由它们乘 6 导出的备份边界，
  不存在本地 fallback。分别实测收集 9、10、240、241 与备份 59、60、1440、1441：边界外 fail
  closed，边界值接受并精确转换为分钟乘 60；同时证明 CGI、worker 与生成页面消费/渲染同一 authority，
  页面 JavaScript 依据各自输入框的已渲染 min/max 校验，而非共享 10–1440 字面量；同时证明
  `switch_collection_gate.py` 的 collection cooldown、worker 的 YAML backup cooldown 和这个
  admission floor 是三个独立量，不能互相派生或共享状态。
- 互斥与安全证据：持续模式只禁用同类型手工按钮。直接构造同类型的同源 POST 必须返回 409，
  跨类型 POST 必须仍可下发。记录 collector argv、`/proc/<pid>/environ`、worker 状态/日志和 Unix socket
  元数据，确认密码不在 worker/collector argv、任何子进程 environment、状态文件、日志
  或 HTTP 响应中；单轮 SSH 密码只进入 inode 绑定的 `0600` FIFO，askpass 环境只含 FIFO
  路径和 inode 身份。证据不保存 POST body、FIFO payload 或任何子进程 environment 原文。
  收集时间间隔 9、241、备份时间间隔 59、1441，以及 0、非数字、重复字段、超长/换行密码都必须
  fail closed。
- 部分失败证据：在收集和备份各自的测试轮中保留至少一台可访问设备，并让另一台测试设备不可达
  或拒绝认证。确认可访问设备仍完成采集/备份并发布，页面显示“完成但有警告”，列出失败设备、
  阶段和原因，且部分成功进入冷却并允许持续模式下一轮继续。再在隔离清单中让全部目标不可达，
  以及注入一次清单/发布全局错误，二者都必须显示整体失败且不得冒充部分成功。
- 恢复与清理：分别在持续收集和持续备份的一轮任务仍在运行时按停止。确认页面显示“停止中，
  等待当前任务完成”，没有向当前 collector 发送 TERM/KILL，同类型手工按钮保持禁用，且另一类型
  的手工/持续任务不受影响；当前轮自然成功或失败收口后才显示 stopped，不再调度下一轮。两个
  手工按钮继续显示各自同类型剩余冷却，冷却结束后才恢复可下发。重新启用两个持续模式后重启
  worker，整体关闭路径必须有界终止当前子任务；重启后两个持续模式都显示 stopped 且不自动
  恢复；持续备份密码仅保存在内存。删除测试生成的归档前先保存文件清单、size/SHA-256 和终端日志；
  不修改生产设备配置、NIC/Netplan、Apache 或 DHCP。

## TC-REAL-BACKUP-KHC-SSHD-001 — Stock OpenSSH KnownHostsCommand 与严格 pre-pin

- 前置条件：隔离主机存在 stock `ssh`、`sshd`、`ssh-keygen` 和 root-trusted `/usr/bin/printf`；
  测试以普通用户在 loopback ephemeral port 启动临时 sshd，不要求 root，也不读取真实项目凭据。
  2026-09-12 本机 macOS 已实测 `OpenSSH_10.2p1, LibreSSL 3.3.6`，并执行完整正负向 loopback。
- CI 边界：GitHub Ubuntu 24.04 runner 只有 openssh-client、没有 sshd 时，本案例以明确命名的
  `C1 stock OpenSSH loopback/REAL_ENV` 原因报告 **CI NOT-COVERED**；不在测试中临时 apt 安装
  未钉定的 openssh-server。无论是否存在 sshd，离线 direct/workflow 仍必须验证同一规范 ssh
  二进制的 `-V` 与无网络 `-G` capability probe、OpenSSH 8.5 下限、GNU/BSD `/usr/bin/printf`
  的 `%%` 展开，以及精确 `KnownHostsCommand` argv。
- 步骤与证据：生成临时 server key A，先无秘密 keyscan 并通过 held project directory 原子
  pre-pin，再以 `StrictHostKeyChecking=yes`、user/global known-hosts `/dev/null`、
  `KnownHostsCommand` ORDER/HOSTNAME、精确 `HostKeyAlgorithms`、`CheckHostIP=no` 和
  `UpdateHostKeys=no` 连接。保存脱敏 argv、ssh/printf inode 与版本、pin basename/hash、退出码和
  helper 调用计数；不得保存私钥、密码、Authorization 或 FIFO 内容。
- 负向与清理：matching key 必须通过 host-key verification 并到达 authentication（若本案例配置了
  可用 user key 才要求完整登录成功）；把 A 换成同算法 B、不同算法 B，以及 helper missing、
  empty 或 nonzero 都必须拒绝，且不进入 askpass/sudo、不写 auth cache。确认没有继承 FD 伪证明，
  临时 sshd/子孙进程均有界终止，删除临时 host/user keys、配置、pin 和目录，并记录清理后 PID/FD。

## TC-REAL-BACKUP-SCOPE-PIN-002 — AIR/Production 同凭据、same-IP pin 隔离与轮换

- 前置条件：隔离管理网中准备可重用同一管理 IP 的测试交换机或三个经批准的等价 target；
  project-A/prod、project-A/air、project-B/prod 均使用相同用户名和密码。先保存三个项目/scope
  的 `.ssh-known-hosts` 目录元数据、现有 pin basename/SHA256 和 worker 状态；证据不记录凭据。
- 正向步骤：依次从真实 worker → `yaml-collect.py` 流程执行三次密码回退，核对三条 authority
  路径整体不同：同项目 prod/air 文件名不同、不同项目目录不同，每次 SSH 只使用本 scope 的
  精确 pin。AIR 与 Production 可以使用同一用户名和密码，但不会合并 host-key pin 身份或
  password auth cache；记录脱敏 task ID、项目、scope、target hash、pin basename/hash 与退出码。
- 改 key 证据：只把 project-A/air 的测试 target 换成已授权的新 key。该轮必须在 askpass/sudo 之前
  fail closed；日志显示由原始 key 计算的 pinned/offered SHA256 指纹和该精确 pin 的唯一
  `rm -- <pin>` 修复命令，且 project-A/prod、project-B/prod pin、输出和 cache 不变。先通过带外
  渠道核对新指纹与变更授权，再执行唯一修复命令并重试；首次连接 TOFU 不得被密码相同替代。
- 清理：恢复测试 key/设备状态，停止测试持续任务；仅在保存前后 basename、owner/mode、size 与
  SHA256 后删除本案例创建的精确 pin/backup，不删除整个 `.ssh-known-hosts`，不修改生产设备、
  NIC/Netplan、Apache 或 DHCP。

## TC-REAL-BUNDLE-GENERIC-001 — 项目无关 generic image 构建与离线导入

- 前置条件：准备同架构的联网 Ubuntu 22.04/24.04 rootful Docker 构建机和已阻断 Internet/registry
  的隔离目标机；源码已通过全量测试和 `--check`，`deployment-source-manifest.json` 与源码一致。
- 步骤与证据：在不存在项目目录和 `infra-runtime.conf` 的构建副本执行
  `sudo ./infra/docker/deploy.sh image-export /root/http-ztp-generic-<arch>`；保存命令输出、源码
  manifest SHA、image inspect 和输出目录清单。目录必须严格只有 OCI tar、`image-metadata.json`、
  `SHA256SUMS`。复制整个目录后在目标校验摘要，只执行一次 `docker load`，并保存完整 immutable ID。
- 拒绝与恢复：相对/源码树内/已存在输出、架构不符、篡改 metadata/tar、tag-only 和缺项均须在服务
  变化前拒绝。证明构建动作没有读取项目/runtime、生成 upload、启动或停止容器；目标导入期间无
  DNS/registry/APT 流量。清理测试 image、私有 bundle 和网络阻断，保留摘要与终端证据。

## TC-REAL-BUNDLE-UPLOAD-001 — 独立 upload release 与 matching installer

- 前置条件：项目电脑上的 `2026-12-vb-gb300` 已完成正式 load、全量测试与批准状态复核；准备隔离
  Native 和 Docker live root、可信中转介质及初始 source/owner/lock/容器证据。
- 步骤与证据：分别执行
  `tar-for-upload.py 2026-12-vb-gb300 --runtime native|docker --relay-bundle DIRECTORY`。输出必须严格
  只有项目 archive、matching `deploy-upload-archive.py`、`upload-metadata.json` 和 `SHA256SUMS`，
  且没有 image/apps/firmware。经中转复制后先校验摘要，再分别运行 installer `--verify-only` 和正式
  apply；保存 source manifest、archive/installer hash、共享锁、owner/rebuild-required 与下一步提示。
- 拒绝与恢复：将 installer 与另一 bundle 对调、篡改 archive/metadata、手工加入额外文件、混用
  runtime 或并发 writer，必须 fail closed；verify-only 不得写 live、锁服务或停止容器。清理隔离
  root/marker，恢复原 release；禁止在生产 live root 做故障注入。

## TC-REAL-GUARD-ARGV-001 — 大于 Linux 单参数上限的 guard 传输

- 执行环境（owner 2026-11-06）：由验证 AI 在 AIR 的 Ubuntu 22.04 管理服务器上执行，用
  `sync-code.py` 和 `tar-for-upload.py` 各部署一次；AIR 即本卡的隔离 Linux 管理 VM，prod 只读、
  不在 prod 执行本卡任何步骤。
- 前置条件：仅在隔离 Linux 管理 VM 与隔离 live root 验证；准备与当前源码、manifest、installer
  完全绑定且 `deployment_prewrite_guard.py` 超过 131072 字节的测试归档，并保存 root/lock、
  服务、source manifest、归档与 installer 的前后摘要及文件身份。不得用旧生产归档或生产 live
  root 做故障注入。
- 步骤与证据：记录 `uname -srm`、`getconf PAGESIZE`、归档内 guard 字节数及 SHA-256。
  在隔离 root 分别运行直连 SSH 归档部署、中转 installer 的 `--verify-only` 与正式 apply，
  再运行一次 `sync-code.py` holder 握手。保存远端 shell 命令的字节长度与 argv、stdin 来源摘要、
  archive FD/归档摘要、holder READY/PREWRITE/COMMIT 顺序及最终 live/marker 状态。
- 正向结果：各路径的单个 argv 均远小于 131072 字节；guard 从受验证源码或归档来源执行，
  正式 apply 与同步经过原有锁、no-follow、来源身份及 manifest 检查。`--verify-only` 不执行
  guard，其成功不能代替正式 apply 的验收。
- 拒绝与清理：在隔离 VM 单独注入截断/错误摘要的 guard 前缀、缺失 guard stdin、篡改归档
  或 installer、并发锁持有者；必须在 live 改动前 fail closed。保存拒绝输出及 root 前后摘要，
  仅清理由本案例创建的隔离 root/临时归档，恢复原服务状态；不得自动重试生产部署。

## TC-REAL-BUNDLE-SHARED-001 — 项目派生 shared artifacts 的选择与安装

- 前置条件：准备 `2026-12-vb-gb300` 项目输入、各平台合法 switch image、完整离线 APT fixture 和
  显式 firmware fixture；源码先完成全量测试与 `--check`。准备隔离目标 root 及已有同名/异内容
  artifact 对照。
- 步骤与证据：分别构建默认 scope/platform、`--no-upgrade`、显式 `--apps-platform` 和重复
  `--firmware` 组合。证明 switch image family/version 自动来自项目输入；apps 仅在 offline 平台被
  显式选择，firmware 仅运输指定文件，`--no-upgrade` 不含 switch image，零 payload 不创建空 bundle。
  目标端校验摘要，执行 shared installer verify/apply，保存 metadata、receipt、文件 SHA/mode 和锁。
- 拒绝与恢复：缺失/冲突 switch image、APT closure 不完整、路径逃逸、symlink/hardlink、项目输入
  漂移、同目标异内容及篡改 receipt 均须在发布前拒绝。证明 installer 只写
  `image/`、`apps/`、`firmware/`，不运行 load、离线 infra setup 或 firmware 刷写。清理 fixture 并
  恢复共享目录。

## TC-REAL-BUNDLE-PROJECT-001 — bootstrap-only project image

- 本地自动化边界（不替代下述现场步骤）：正常/重试流程只在本次工具拥有的私有目录中运行
  真实 shared/upload installer 与完整 guard；state/proc 指向空的隔离目录，不扫描宿主 PID，
  不执行 Docker、服务切换或真实 SSH。固定原解释器、原 snapshot FD/命名原件和内核 waitpid
  证据由测试夹具核验；失败/UNKNOWN/收尾救援不能作为成功。真实 Docker、真实设备、实际
  服务中断及下述恢复验收仍 **NOT RUN**；macOS/CP39 的本地证据不追认为其他平台证据。
- 前置条件：同架构 Ubuntu rootful Docker 主机已加载并验证 generic immutable ID；准备由
  `--runtime docker --relay-bundle` 生成的精确 `2026-12-vb-gb300` upload bundle，以及可选的同项目、
  同 scope/input hash shared bundle。源码先完成全量测试与 `--check`，目标 `/var/www/html` 为 fresh
  root，保存初始 metadata。
- 步骤与证据：在阻断 build network 的条件下执行 `package-project-image.py build`，分别覆盖无 shared
  与有 shared；证明 build 使用 `--network none --pull=false`，输出只有项目 OCI tar、
  `project-image-metadata.json` 和 `SHA256SUMS`。目标校验、一次 `docker load`，逐字执行 packager 打印
  的受限 bootstrap `docker run`，再 `init → doctor → deploy-project-preloaded <IMAGE_ID> → status`。
  有 shared 时还要分别保存 shared upgrade policy 的 enabled/disabled 两条部署路径证据：enabled
  只能使用无 `--no-upgrade` 的命令，disabled 只能使用带 `--no-upgrade` 的命令，反向组合必须拒绝。
- 拒绝与恢复：generic base/tag/架构错误、非 Docker upload、upload/source manifest 不同、shared
  项目或输入 hash 不同、非 fresh live root、篡改 embedded payload 均须在 live 写入或容器替换前
  拒绝。bootstrap 成功后再次执行 installer必须拒绝；日常更新走 tar/sync，不借 bootstrap 覆盖。
  清理 project image/container 和隔离 root，恢复网络与原服务。

## TC-REAL-DOCKER-PRELOADED-001 — 无 Internet 的 immutable generic image 部署

- 前置条件：两台 CPU 架构相同、宿主为 Ubuntu 22.04 或 24.04 的隔离主机或 VM；构建端可以访问
  Ubuntu APT，目标端
  已安装 local rootful Docker 但必须临时阻断外网/Docker registry。两端使用同一份已通过全量门禁
  的 upload 包；保存目标端 `/var/www/html`、既有受管容器、activation/owner marker、端口与服务状态。
- 输入与步骤：在构建端从可信 source manifest 执行
  `sudo ./infra/docker/deploy.sh image-export /root/http-ztp-generic-<arch>`（`build-export` 为兼容别名）；
  确认该动作没有读取项目/runtime 或创建、启动、停止、load、激活服务容器，并保存 generic bundle
  中的 image tar、`image-metadata.json`、两项 `SHA256SUMS` 与完整 `sha256:<64 hex>` image ID。项目
  电脑另行生成 Docker upload bundle，并按需生成 shared bundle。经批准通道分别传输完整目录，在
  目标端逐目录执行 `sha256sum --check SHA256SUMS`；先由 upload installer verify/apply archive，
  按需安装 shared artifacts，随后严格按 generic metadata 只执行一次
  `docker load --input http-ztp-ubuntu-24.04.tar`，确认完整 ID 存在；执行
  `sudo ./infra/docker/deploy.sh deploy-preloaded "$image_id"`。全过程抓取 registry/DNS 流量，必须证明
  wrapper 没有 build、pull 或 APT 请求，并保存 preloaded verifier 和 load/health 输出。
- 归档部署证据：核对独立 upload bundle 中的 current project upload archive，以及同目录、root-owned mode
  `0500` 的 matching `deploy-upload-archive.py`。先执行 installer 的 `--verify-only`，再由它以
  `--runtime docker` 安全应用归档；证明 installer 与归档内自身副本、source manifest 和 embedded
  guard 哈希绑定，且全过程没有手工解压 live `/var/www/html`。
- 正向证据：保存构建端与目标端 image ID/architecture/OS/config/labels、tar SHA-256、live 与 image
  source manifest、runtime contract、image-coupled record diff、最终容器 immutable ID、`docker inspect`、runtime plan、
  Supervisor/health 状态及 HTTP/DHCP 验证。目标必须由传入 image ID 启动，即使同名 tag 随后被改写
  也不能改变该次选择；记录 Ubuntu 24.04 的 `/etc/os-release -> ../usr/lib/os-release` 原始 link target
  及 `/usr/lib/os-release` regular-file 元数据。容器的全新 `/run` tmpfs 必须重建 mode `01777` 的
  `/run/lock`，并证明发行版原生 `/var/lock -> /run/lock` 能解析到运行中的 Apache 锁目录；有 Compose
  插件和没有 Compose 插件时都必须走相同 plain Docker 路径。另从不含 `ztp/status` 发布链接的全新
  HTTP root 启动一次，确认 Supervisor 能先在持久日志卷创建 `ztp-monitor-background.log`，再由 load
  发布项目 status，启动日志中不得出现日志父目录缺失错误。分别在三个控制文件完全不存在，以及
  预置 `paused`、`collect` 和旧手工 ZTP 请求队列的状态下执行 load；必须证明 hostctl 在 no-start
  `11-load.py` 成功之后、worker 获得启动权限之前，将 `ztp-monitor.control`、
  `switch-collection.request`、`manual-ztp.request.json` 初始化为 `running`、`idle`、空请求队列，且
  三者均为 root:www-data、mode `0664`、single-link regular file。把任一目标替换为 symlink、hardlink
  或 FIFO，或让 `ztp/status` 指向其他项目、让 `monitor/status` 逃逸 HTTP root，必须在任何队列被清空
  和任何 worker 启动前 fail closed。另在 activation marker 尚不存在的 fresh Supervisor 上，逐项保存
  五个 managed service 的 `supervisorctl pid` 原始 stdout 与退出码；Supervisor 4.2.5 的 STOPPED 合同
  必须为单行 `0` 和 LSB `NOT_RUNNING=7`，runtime-resume 与 guardian 应保持健康 inactive、不得误停或
  写 quarantine。注入 `rc=0/pid=0`、`rc=7/正 PID`、`rc=3`、空值、非数字、负数、多行及超大 PID 时
  必须全部 fail closed；RUNNING 服务仍须返回 `rc=0` 的规范正 PID。
- 失败注入：逐项使用缺失/短写/大写 image ID、错误 architecture/OS/contract label、Entrypoint、Cmd、
  User、WorkingDir、healthcheck、环境，及与 live tree 不同的 Dockerfile/脚本/source manifest。每项必须
  在移除旧受管容器或清 activation 前 fail closed。另放置同名但 label 或 `/var/www/html` bind 错误的
  foreign container，确认 wrapper 拒绝删除/复用它；把 `/etc/os-release` 分别替换为绝对 link、逃逸或
  非规范相对 link，并把 canonical target 替换为 symlink、hardlink、FIFO，必须全部拒绝。probe 必须是
  `network=none`、read-only、无 capability。
- 受限内存证据：分别记录 generic `image-export`、upload bundle installer 和 shared installer 的最大
  RSS、archive/member size 与退出码；验证大文件使用有界分块 SHA-256，不能按全局成员上限一次申请
  内存。资源不足必须返回结构化错误、清理私有 staging，且不得发布半成品 bundle。
- 并发与恢复：在 verifier 持锁时并发 sync/upload，确认 writer 等待；验证完成后、正式 start 前再改变
  live source，确认 entrypoint 二次验证阻止 Supervisor 启动。注入 probe/start/load 失败时保存 activation、
  rebuild-required、owner 与旧容器状态，确认失败不会回退到 tag 或自动 online build。
- 清理与风险：删除测试导入 image/tar 和新受管容器，恢复 `/var/www/html`、marker、端口、网络阻断和
  原服务；核对没有残留 probe container。该场景会加载/删除 Docker image、替换受管容器并占用 TCP 80
  与 UDP 67，只能在已审批隔离环境执行。image ID/源码 receipt 不等于制品签名，来源认证证据必须另存。

## TC-REAL-DEPLOYMENT-MATRIX-001 — 位置、后端与传输方式组合

- 前置条件：准备一台不连接交换机的 Mac canonical 工作区、一台由 Mac 直通 USB/UTP adapter 的
  Ubuntu 22.04/24.04 VM、一台可直连隔离管理服务器和一条可信中转链路。冻结项目输入、源码、
  full-suite attestation、upload archive、installer、目标 OS/架构与初始服务/网络状态。
- 步骤：Mac 只执行配置准备和全量测试；Ubuntu VM 分别验证 Native 与 Docker；可直连服务器分别
  验证 Native、Docker 在线 build、Docker 预构建；中转链路用同一 upload archive 和外部 installer
  重复上述三种后端（REQ16；`DAY0-Prepare/11-load.py::resolve_host_role`、`tools/tar-for-upload.py::build_relay_bundle`、
  `infra/docker/deploy.sh::build_image`、`infra/docker/deploy.sh::verify_preloaded_image`）。每轮只能选择一个生命周期，Docker 成功
  deploy 后不得重复 load（`DAY0-Prepare/11-load.py::service_runtime_backend`、`infra/docker/deploy.sh::run_load`）。
- 预期与证据：保存每轮 source manifest、archive/installer/image 摘要、完整 image/container ID、
  release/activation、服务、HTTP/DHCP 与命令时间线（证据的产生处：`tools/_package_common.py::write_deployment_source_manifest`、
  `tools/deploy-upload-archive.py::main`、`infra/docker/deploy.sh::show_status`）。Mac 不得启动 Apache/DHCP；VM 的 NAT 管理口
  不得成为 listener；中转不得手工解压或把 sync-code 当作离线增量包（REQ16；`DAY0-Prepare/11-load.py::resolve_host_role`、
  `infra/docker/activate.py::project_http_listener_ips`、`tools/deploy-upload-archive.py::deploy_archive`）。另保存一次 macOS sender
  到 Ubuntu rsync 3.2.x receiver 的 Docker sync argv 与最终 owner：sender 不得协商 `-o/-g`，
  receiver 命令不得含 `--chown`、`--usermap` 或 `--groupmap`；同一 deployment lock 的 commit
  阶段必须仅把 source manifest 精确登记的对象及 manifest 本身收敛为 `root:root`，远端额外文件
  owner 不变（`tools/sync-code.py::rsync_command`、`tools/deployment_prewrite_guard.py::finalize_source_update`）。Native 对照轮次：代码 job 保持原 owner/group 传输合同；项目 job 与 Docker 一样不发送 owner/group（I-058）。
- 清理与风险：所有服务、容器、地址和 adapter 直通仅在隔离环境操作；按对应 unload/down 和宿主
  网络恢复流程回到初始状态。任何组合缺少证据不得借用另一组合的 PASS。

## TC-REAL-SERVICE-IP-LIFECYCLE-001 — Service IP 接口漂移与地址值改变

- 前置条件：隔离 Ubuntu VM/服务器具有接口 A、B，项目当前 generation 已健康，保存项目输入、
  listener、route、DHCP argv、release、activation、lease 与宿主服务状态。allowlist 留空或首次已
  同时允许 A/B；地址移动由宿主现有网络工具完成，项目不得修改 NIC/Netplan。
- 同一地址换接口：先从 A 唯一移除并在 B 唯一配置相同地址，等待 link/address/route 稳定。Native
  重新执行完整 load；Docker 只执行 `reload-network → health → status`。证明 endpoint/subnet 不变，
  listener name/ifindex/fingerprint 和 DHCP argv 切到 B，旧广播域不再响应。
- 地址值改变：修改项目 DHCP subnet 输入后，必须回到项目电脑正式 load/full-suite，再受控
  upload/sync；Native 完整 load，Docker deploy 或匹配新 source manifest 的 deploy-preloaded。
  `reload-network` 必须拒绝用旧 release 接受新地址。
- 失败与清理：双接口同时持有地址、B 不在 allowlist、DOWN/tentative、route 不稳定、source/release
  漂移均在启动服务前阻断。恢复原地址、接口、路由和服务，保存前后网络与发布摘要。

## TC-REAL-RESTART-RECOVERY-001 — 重启与事务 checkpoint 恢复

- 前置条件：隔离 Native 与 Docker 管理服务器各一台，完成健康发布并保存服务 PID、release、
  activation、runtime plan、日志 inode/size、upload/image/container identity 和部署锁状态。
- 重启：分别执行宿主重启和 Docker 容器重启。Native 必须由 systemd 恢复同一发布；Docker 先
  `health → status`，只能按无 source write 的 load、网络专用 reload-network 或 source write 后的
  deploy 恢复，不得手工拉起单个业务进程。
- checkpoint：分别在 upload 完成、overlay 完成、docker load 完成、probe 完成、容器创建和 load
  提交后注入中断。重试必须复用已验证不可变项，不重复覆盖 upload 或导入 image，不回退 tag，
  foreign container 不得删除。
- 清理与证据：记录退出码、stderr、lock/marker、Supervisor/systemd、日志 append delta 和最终
  generation；恢复初始容器、服务和持久状态。该案例包含重启和故障注入，禁止在生产执行。

## TC-REAL-ARCHITECTURE-MATRIX-001 — amd64/arm64 在线与预构建镜像

- 前置条件：amd64 与 arm64 各有同版本 Ubuntu 22.04/24.04 隔离宿主、local rootful Docker 和同一
  已批准源码；各自准备联网构建端及阻断外网的同架构目标端。
- 步骤：每个架构独立执行 `image-export`（兼容别名 `build-export`），并分别生成/传输独立 upload
  release 与 matching external installer；按需另传 shared bundle。逐目录核对
  `SHA256SUMS`/metadata/source manifest，只执行一次 docker load，再用完整 immutable image ID
  deploy-preloaded。另执行在线 deploy 作为同架构对照；再发布一个只更新普通代码/项目数据且
  contract 仍兼容的 archive，证明旧 image 可复用；修改任一 image-coupled 文件并重签 live manifest，
  必须在替换容器前拒绝并要求新 image。
- 预期：目标 image/container 架构与宿主一致，容器始终为 Ubuntu 24.04；amd64 bundle 在 arm64
  目标及反向组合必须在容器替换前拒绝。Native 离线目标仍需独立 apps 仓库，不能把 image bundle
  当作宿主依赖。
- 清理与风险：保存两架构 tar/image ID、inspect、source receipt、activation 和网络阻断证据；删除
  测试 image/container 并恢复外网策略。制品摘要不替代组织批准的来源签名。

## TC-REAL-VM-ZTP-001 — Ubuntu 24.04 管理 VM 发布后只读验收

- 2026-10-19：`infra/infra-setup.sh` 保留，当前入口为 `infra/infra-setup.py`。VM 验收器改为
  以 AST 只读取出 `infra-setup.py` 的 `APACHE_PUBLIC_BOUNDARY` 常量（不导入、不执行），其字节须与
  `infra/docker/apache-ztp.conf` 及 load 钉住的 SHA-256 一致；未在真实 VM 上重跑，状态 NOT RUN。
- 前置条件：在隔离 Ubuntu 24.04 VM 中完成 upload、load 和所需服务启动；两个直连 DHCP
  shared-network 的 service IP 必须分别位于两个独立 vNIC。验收期间不得再次运行 load、
  sync、更新密码、重启服务或编辑项目输入。
- `test_cases/` 不进入 upload/sync 包，因此从 Mac 单独复制验收器：

  ```bash
  scp test_cases/run_vm_validation.py root@192.168.56.2:/tmp/
  ssh root@192.168.56.2 \
    'python3 /tmp/run_vm_validation.py 2026-12-vb-gb300 \
      --root /var/www/html --full-systemd --worker-scope prod \
      --control-auth-user nvis \
      --output /tmp/2026-12-systemd-full-validation.json'
  ```

- 验收器只读检查 Ubuntu/依赖、项目和同步门禁、parent/child release 与全部输入/配置 hash、
  身份 MAC、DHCP 输出、service IP/vNIC shared-network 唯一性、Apache/DHCP 服务、worker PID
  与 scope。`--full-systemd` 还检查全部部署源码语法、systemd enable/MainPID、DHCP 接口策略
  （`INTERFACESv4` 空值允许 systemd/dhcpd 自动发现；非空值必须与实际 argv 一致）、
  Apache 发布边界/CGI、worker 状态与报告，以及公共/私有 HTTP 边界；不会运行 load、修改密码、
  重启服务或改项目，但会留下普通 Apache GET/HEAD access-log 记录。JSON 证据默认写到
  `/tmp/http-vm-validation-*.json`。AIR 管理服务器改用 `--worker-scope air`；只有项目真实存在且
  parent release 绑定 `04-air-mini-devices.txt` 时才增加 `--expect-mini`。
- 通过条件：退出码为 0 且汇总 `FAIL=0`。`WARN` 必须逐项人工审核；临时假 MAC
  可产生预期 warning，不能把 warning 当成真实硬件身份验收。需要把 warning
  也作为失败时增加 `--strict-warnings`。
- 保存终端全文、退出码、报告绝对路径和报告 SHA-256。把报告复制回 Mac 后再做独立复核；
  报告不包含密码明文或私钥。清理时只删除 `/tmp/run_vm_validation.py` 与该次 `/tmp` 报告，
  不删除任何 release、DHCP lease 或运行日志。

## TC-REAL-MONITOR-ORIGIN-001 — exact service-IP Origin authority

- Status: OPEN / NOT RUN。本地自动化只使用隔离目录和进程替身；自动化 fixture 不得冒充真实 Apache/端口证据。
- 风险与前置：仅在无生产流量、可恢复快照的 Ubuntu 22.04/24.04 隔离 VM 执行；分别准备
  Native/systemd 和 Docker/Supervisor 后端。保存 Apache、systemd/Supervisor、容器、
  `/etc/apache2/ports.conf`、`000-default`、`http-ztp-listeners.conf` 及 Monitor 控制状态的初始
  inode/hash/mode；确认项目 `service_ips` 只含一个本机已配置、非 wildcard 的 canonical IPv4。
  用人工交互式 Basic 认证（例如 `curl --user nvis`由 curl 提示密码）；命令、HAR、shell
  history 和报告不得包含密码、Authorization 或 cookie。
- 只读步骤（两个后端分别执行并保存脱敏 stdout/stderr 与退出码）：
  `sudo apache2ctl -S`；`sudo ss -ltnp 'sport = :80 or sport = :443'`；
  `sudo sed -n '1,200p' /etc/apache2/conf-enabled/http-ztp-listeners.conf`。预期只有
  `<SERVICE_IP>:80`，不得有 `0.0.0.0`、`[::]`、任何 wildcard 或 `:443`；`apache2ctl -S`
  的 VirtualHost/ServerName 必须精确映射同一 `<SERVICE_IP>`。Docker 还要保存 host-network
  容器的 immutable image/container ID 与 Supervisor/Apache 健康状态。
- 真实 CGI 正向：通过 Apache 分别请求
  `/cgi-bin/manual-ztp-control`、`/cgi-bin/switch-collection-control`、
  `/cgi-bin/ztp-monitor-control`。记录 Apache 实际交付的 `SERVER_ADDR=<SERVICE_IP>`、
  `SERVER_PORT=80`、`REQUEST_SCHEME=http`、HTTPS absent/off、`HTTP_HOST=<SERVICE_IP>` 或
  `<SERVICE_IP>:80`、`HTTP_ORIGIN=http://<SERVICE_IP>` 或显式 `:80`。使用 exact
  XRW token：manual=`ManualZTPControl`、switch=`SwitchCollectionControl`、
  ztp=`ZTPMonitorControl`；`Sec-Fetch-Site: same-origin` 与不携带该 header 各验证一次。
  带伪造 `Forwarded`/`X-Forwarded-Proto` 的合法请求仍只依据上述 Apache-owned
  `SERVER_*` authority，不能被 proxy header 改写。
- 破坏性/负向步骤（每行从快照恢复，并在请求前保存三个 CGI 状态）：逐项制造
  missing/empty/malformed `SERVER_ADDR`、`SERVER_PORT`、`REQUEST_SCHEME`，https/443，DNS hostname、
  其他 IPv4、IPv6、leading-zero/非 canonical 地址；分开只改 `HTTP_HOST` 或只改
  `HTTP_ORIGIN` 为 `:81`/`:080`，并覆盖 userinfo、path、query、fragment、padding。另逐项
  验证 XRW missing/empty/generic `XMLHttpRequest`/wrong-case/duplicate-like；它们均必须返回 403
  且无 mutation。每个请求必须先通过 Basic 认证，再由
  authority/origin/XRW gate 拒绝；stdin/body parse、action、subprocess 和任何状态写入都不得到达。
- listener 事务故障注入：Native 在 candidate configtest 失败、publish 后目录 fsync 失败、
  recovery cleanup fsync 失败各执行一次；验证旧 listener 同 inode 回滚，或明确报告
  `新配置已提交`/`cleanup durability unknown`。空状态、单个/多个/混合
  `.rollback`/`.recovery`、symlink、directory 和 FIFO 必须在 configtest/活跃配置修改前
  fail closed；仅根据诊断停止 Apache 后人工处理，不手工编辑或删除未取证对象。
- 证据与成功标准：保存内核/平台身份、exact project/release hash、`apache2ctl -S`、
  `ss -ltnp`、listener config hash/stat、三 CGI 的脱敏 HTTP status/时间线、configtest 和失败前后
  state hash。Native/systemd 与 Docker/Supervisor 均须正向通过，全部负向在首次状态副作用前
  fail closed，才可将 Status 改为已执行；本条当前仍为 OPEN / NOT RUN。
- 清理/回滚：每个负例后先保存证据，再从 VM 快照恢复；用同一受支持
  setup/load/deploy 流程重建 listener，执行 `sudo apache2ctl configtest`并重复只读步骤。
  确认 Apache/systemd/Supervisor 健康、无候选/rollback/recovery 残留、三 CGI 状态与初始
  snapshot 一致；删除仅含脱敏数据的临时证据。

## TC-REAL-MONITOR-AUTH-001 — Monitor 首次登录与持久凭据

- 前置条件：隔离且有 ACL 的可信管理网；Ubuntu 22.04/24.04 Native 和 Docker contract-3 各一套；
  已健康发布真实 `monitor.html`，备份 auth 文件的 hash、inode、mode、owner/group 及 Docker
  container/image ID。准备 Chrome、Safari、Firefox 的全新私密会话。不得在共享网络执行，因为
  本案例的 plain HTTP Basic 不提供传输保密。
- 步骤：每个浏览器访问 `/monitor/monitor.html`，确认匿名请求收到 401 和 exact realm；登录后依次
  执行页面刷新、ZTP monitor 状态读取和不会造成设备写入的 invalid control action。三条
  `/monitor/control/*` canonical URL 必须自动复用凭据。另以 curl 验证无/错凭据的新旧六个控制
  URL 均为 401，正确凭据 GET 为 200；PATH_INFO、大小写、编码斜杠和前后缀变体拒绝。
  两组用户名各执行一次完整案例，但不在证据中记录 Authorization 或密码。
- 持久性：分别轮换 `nvis` 和 `cumulus`；Native 再次 load/unload，Docker 依次 recreate、
  deploy-preloaded、reload-network，确认 auth bytes/inode 仅在显式轮换时变化且常驻容器挂载为只读。
  unsafe symlink/hardlink/mode/owner 或 contract-2 image 必须在 Apache/worker/容器激活前 fail closed。
- 预期：每个新浏览器会话首次只有一次登录提示，后续操作不再出现第二次登录提示；服务端日志仍
  显示每个控制请求具备允许用户，公开 bootstrap/`ztp.json`/YAML/公钥无需凭据。页面与 auth 响应
  带 `Cache-Control: no-store`。`factory_records_active=false` 只记录 byte inequality，不冒充两用户
  已轮换证明。
- 证据与清理：保存去除 Authorization/cookie 的 HAR、401/200 状态、realm、Apache configtest、
  helper status JSON、权限、RO mount、recreate 前后 hashes 和浏览器录屏。恢复轮换前状态只能通过
  经批准的显式轮换，不复制旧文件覆盖；删除临时 HAR/curl 文件并确认服务仍健康。该案例不测试
  Internet 暴露，TLS/mTLS 仍为独立 blocker。

## TC-REAL-MONITOR-AUTH-HELPER-PIN-TRANSITION-001 — 控制凭据 helper 的 pin 升级与回滚

- 状态：**NOT RUN / REAL_ENV REQUIRED**。只在 owner 批准的隔离、可回滚 Ubuntu Native 与
  Docker contract-3 管理 VM 执行；本机单元与 workflow 不能证明安装过渡期的服务状态。
- 前置条件：绑定候选 HEAD/tree、完整交付包和已安装包身份，并独立计算
  `tools/control-auth.py` 的 SHA-256。旧包 helper/pin 为
  `5a133a353cb7ac7af5be0be71b4ef85b41345716103d6e28590140638ee11038`；新包 helper/pin 为
  `f5cea5266ab808250b718250a8a73d7d6f6452a199b97fa500643d7ed9e988db`。
  同时留存五处生产 pin 的脱敏位置/值、现有服务健康状态和 auth 文件的
  inode/hash/mode/owner；不得记录密码、Authorization 或 auth 文件内容。
- 步骤：先停止外部控制流量并冻结并发安装/部署，在 VM 快照的隔离副本分别制造“旧 helper +
  新 pin”和“新 helper + 旧 pin”两种 mixed-version 组合。确认 Native load/setup/teardown、
  Docker activate 与 Monitor control CGI 各自的真实 hash 门禁拒绝不匹配组合，不能靠动态计算
  helper hash、改写 pin、禁用验证或复制 auth 文件跨越拒绝。恢复快照后，仅以已批准的完整
  交付/部署事务一起安装新 helper 与五处新 pin；重新计算已安装 helper SHA，验证
  validate/status、Native 与 Docker 启动/控制入口和已轮换凭据仍保持原有语义。
- 回滚与判据：对新包启动/健康失败只恢复**整份旧包及其旧 pin**或 VM 快照，绝不单独回滚
  helper 或某一个消费点；若恢复后的 helper/pin 仍不一致，服务保持安全停止并标记 BLOCKED。
  auth 文件不是代码回滚对象，不复制、不覆盖、不 chmod；通过只读 validate/status 和原有
  凭据的脱敏状态证明其身份与权限连续。保存 exact 版本/hash、五处拒绝/通过结果、服务状态、
  回滚时间线及清理后快照身份；清理仅限隔离 VM 和脱敏证据。未实测升级、两种拒绝与回滚
  不得宣称本案例通过，更不能将其用于生产首测。

## TC-REAL-MONITOR-AUTHORITY-001 — 固定 Monitor cache authority 与生命周期保留

- 前置条件：隔离 Ubuntu 22.04/24.04 Native 与 local-rootful Docker contract-3 管理服务器各一套；
  `www-data` 的 uid/gid 均须为 33，已保存 Apache/systemd/Supervisor、container/image ID、相关
  mount、`/var/lib/http-ztp` 和目标 authority 的初始 `stat`/inode/hash。只能由获批 root 操作员
  执行；禁止在生产或共享服务器做 symlink/FIFO/rebind 故障注入。
- 正向步骤：Native 正常 setup/load 和 `--skip-infra` load，Docker deploy、down/recreate、
  deploy-preloaded、load、reload-network、health 与 guardian 各执行一次。逐次证明 Native
  `/var/lib/http-ztp-monitor-auth` 以及 Docker 宿主
  `/var/lib/http-ztp-container/monitor-auth`→容器 `/var/lib/http-ztp-monitor-auth` 的 RW bind 保持同一
  状态；root 必须是 `root:root 0755`，固定 `status.lock` 是 `root:www-data 0660`/nlink=1，
  `monitor-auth` 是 `www-data:www-data 0700`，私有叶子是 `0600`。确认原有
  `/var/lib/http-ztp` 仍为 `0700`，未被放宽。
- 语义与只读性：分别建立合法 empty、N=1、N=2、N=3 cache 记录，逐条保存 bytes、inode、
  uid/gid、mode、mtime、ctime；所有日常 provision、attest、setup/load、health、guardian 与 CGI
  路径都只能验收，不能改写任何既存对象。再对 cache/breaker 各执行 malformed JSON、额外字段、
  错 schema、越界计数/记录数和 helper digest 漂移等十个 metadata-perfect 坏 payload，确认 real CGI、
  health 与 Native/Docker lifecycle 在启动服务前一致拒绝。
- 故障注入：在快照可回滚的隔离副本依次替换 missing、owner、group、mode、symlink、hardlink、
  FIFO、可写祖先和 D1→D2/L1→L2 rebind 形态。Native `--skip-infra` 只能 attest、不得创建；Docker
  host provision 必须在 container create 之前，image entrypoint 必须在 Supervisor/Apache 之前
  再 attest。任一失败均须保持 Apache 停止或阻止启动，且 CGI 请求不能创建/repair authority。
- 显式恢复：只有 Apache 已确认 inactive 后才运行
  `sudo ./infra/infra-setup.py --recover-monitor-authority --apply`；Docker 必须运行
  `sudo ./infra/docker/deploy.sh recover-monitor-authority`，并确认现有 writer 已按 stop→inspect→remove
  顺序消失。Docker 恢复成功后仍保持 stopped，只接受输出给出的正常恢复命令
  `sudo ./infra/docker/deploy.sh deploy`。恢复的任何非零、中断、结构化输出缺失/额外字节或
  `restart_allowed=false` 都不得重启服务。分别在 in-progress marker 与
  committed-cleanup-pending marker 的 write/fsync/unlink/parent-fsync 边界断电复活，保存 distinct
  machine classification；只通过上述同一显式恢复入口重试，禁止手工删 marker。
- 自动化边界：独立 `.github/workflows/monitor-authority-root.yml` 只接受 `workflow_dispatch`。
  当前 source guard 使用最多 32 个唯一完整 OID 的有限批量读取，保留每个原路径/模式，
  严格校验二进制协议及原 Git 对象摘要，且所有读取成功前不能创建 export。macOS
  direct 与真实 Warden 加载/导出工作流已覆盖 SHA-1/SHA-256、后批截断、child 非零、
  repo/Git 改绑和批间改绑，但没有执行 root namespace。现场在原授权可丢弃 Linux
  副本保留正常多批导出、代表性后批损坏/改绑零发布、held FD/manifest 与最终封印见证；
  同机制其它帧组合由自动化承担。记录树/OID/路径模式集合、argv/exit、前后身份/摘要、
  destination 不存在及只清理私有副本的证据。此补充不改原 full、权限或发布门禁，
  Linux/root 仍 NOT RUN；不能用微基准代替该证据。该独立作业只在
  GitHub-hosted Ubuntu 24.04 disposable VM 上运行；它绑定一个 exact committed tree 的
  immutable `HEAD^{tree}`。该作业先运行 Linux 全量门禁 `--all --no-approve -v`，再运行
  ordinary `--check` (without `--require-full`)；它不得写批准 ledger，随后重新证明工作树 clean 才可
  进入 source guard 与 root 场景。三角色边界是 launcher、namespace PID-1 warden、
  exactly one close-all supervisor child。
  launcher 以 root 打开宿主 mount-namespace FD 9 并进入 mount/PID/net namespace；只有 warden 保留
  FD 9/source/sentinel，递归 private 后建立 minimal pivot root。supervisor 不继承这些引用，只从
  root-owned finite PATH 真实执行上述 Native/Docker recovery 与
  `./infra/infra-teardown.sh --non-interactive --yes`，并验证十个坏 payload、正常 lifecycle→real CGI、
  warning/argv 矩阵及 teardown preservation。这只是 disposable VM 上项目已评审代码的
  `correctness and accidental-damage containment`，`NOT an adversarial-PR sandbox`。
- Warden 最终提交顺序固定为 `reap/zero → freeze raw evidence → nonparsing postflight`，随后
  `close host authority → positive FD inventory → private parse`，最后才允许
  `no-replace/fsync/reread PASS` 及可选的外部 append-only receipt copy；任何 survivor、额外 FD、mount、
  artifact 或 identity 漂移都不得封印 PASS。普通 macOS 全量测试只记录精确机器字段
  `root-entrypoint-workflow: NOT COVERED (requires Linux EUID 0 private namespace)`；这不等同于远端 Linux
  runtime 已在本机执行，也不把 CI 结果写入本机 full-suite 证明。本地 candidate freeze 必须明确
  `Ubuntu root workflow remains pending`，直到同一 exact committed tree 的手工 dispatch 取得完整证据。
- 保留、封装与证据：跨 Native load/unload 及 Docker down/recreate 后比较 lock/cache inode 和内容；
  检查 upload tar、project/shared image bundle、Docker build context 与脱敏 diagnostics 均不含该
  host-level 状态。保存脱敏后的命令顺序、exit code、`stat`、mount inspect、服务状态和前后 hash；
  不保存 cache 内容或 Authorization。
- 清理与风险：只回滚故障注入副本并删除脱敏临时证据，不删除或覆盖健康的持久 authority，不放宽
  `/var/lib/http-ztp`。若真实 authority 已损坏，保持 Apache/容器停止，通过同版本 lifecycle
  显式 recovery 修复后重新验收；不要由 CGI、日常 provision、手工 `chmod -R`、手工删除 marker
  或 package restore 修复。Linux namespace runner 的 fixture/tmpfs、stub、临时 source copy 和证据必须
  在 namespace 销毁前清理；任一 unmount 失败以 97 阻断，不得报告 PASS。
- N3 人工判读与步骤：已受损或有缺陷的 `www-data` 可反复放入同一碰撞 contaminant inode；驱动
  `same-identity breaker N=1→2→3`，逐次证明 block/no refresher/no start。它造成 fail-closed 可用性
  拒绝，但 `N=3 is not proof of an attacker`，不得启动自动修复；`automatic repair loops are forbidden`。
  取证只保存安全时间戳、classification、stopped state 和 inode/type/mode/owner/hash metadata，绝不
  保存 payload、credential 或 Authorization bytes。确认 Native Apache 已停止后仅运行一次
  `sudo ./infra/infra-setup.py --recover-monitor-authority --apply` 并验收 exactly one fixed warning；Docker 仅运行
  `sudo ./infra/docker/deploy.sh recover-monitor-authority`，保持 stopped 后只按其打印的
  `sudo ./infra/docker/deploy.sh deploy` 恢复。随后再驱动同一 N=1/2/3，证明 re-wedging 仍然可能。
  此处机器可检索的固定结论是 `exactly one fixed warning` 与 `re-wedging remains possible`；
  不能把一次恢复误报成永久修复。
  操作员必须 `never manually unlink/chmod/rewrite` authority、breaker 或 recovery marker；再次 wedging
  时保持服务停止并调查 `www-data`/CGI，不得盲目重复 recovery。

## TC-REAL-DOCKER-MANAGEMENT-SSH-KEY-001 — 固定 Docker 管理 SSH 身份

- 前置条件：只在一次性 Ubuntu 22.04/24.04 root 管理主机或 disposable VM 上执行；固定
  `/usr/bin/ssh-keygen` 可用，Docker daemon/容器均可安全停止。先记录 kernel、filesystem、EUID/EGID、
  capabilities，并用一次匿名 `O_TMPFILE` + `linkat(AT_EMPTY_PATH)` 真调用确认支持；`EPERM`、`ENOSYS`
  或 `EINVAL` 都是 NOT COVERED/失败，不得改走 pathname fallback。保存目标目录与既存 pair 的脱敏
  stat/inode/mode/owner/nlink/hash；禁止在共享或生产服务器做 rebind/FIFO/故障注入。
- 状态矩阵：分别在隔离副本驱动 host `/root/.ssh/id_ed25519{,.pub}` 与 service
  `/var/lib/http-ztp-container/ssh/id_ed25519{,.pub}` 的 ABSENT/VALID/INVALID 完整 3×3。只允许
  ABSENT/ABSENT 生成 host 后复制、VALID/ABSENT 的 host→service、ABSENT/VALID 的 service→host，
  以及两端同 identity 的逐字节保留；另外五格必须在任何 project/container/activation 写入前拒绝。
  逐格复核 root:root、目录0700、私钥0600、公钥0644、single-link、Ed25519、空口令、公私一致与
  OpenSSH SHA256 fingerprint；注释差异只能影响 bytes，不能改变 identity。
- 真实入口：在同一受控树上依次执行 `sudo ./infra/docker/deploy.sh load`、`deploy`、
  `deploy-preloaded sha256:<64hex>` 与 `deploy-project-preloaded sha256:<64hex>`，证明每次都由
  hostlock 持有固定 deployment lock，并在首次 Docker lifecycle 操作前完成 helper reconcile。
  随后运行 `sudo ./infra/docker/deploy.sh doctor`，证明它只执行 helper `check`，完整 authority/project
  tree 的 bytes、inode、uid/gid、mode、mtime、ctime 全部不变。容器 Supervisor 内的 11-load 只能
  attest `/root/.ssh` bind，不生成/修复；Native systemd 入口才可显式授权 generation。
- 故障与不泄漏：在一次性 mount namespace 中逐项注入 missing/half/RSA/encrypted/mismatch、owner/group/
  mode、symlink/hardlink/FIFO/socket、oversize、ancestor/leaf rebind、hostile umask、keygen timeout/oversize、
  fsync 与 no-replace 冲突。确认失败保持目标未覆盖、子进程与 FD 全部回收。向 project `.ssh` 植入唯一
  sentinel，实际执行 upload/package、project image、sync exclude、public audit 与 diagnostics；所有
  archive/member/output/evidence 都不得出现 sentinel、固定私钥路径或私有内容。
- PK1 清理完成：在同一 disposable Linux root fixture 上保留原 held-pipe 子进程断言，固定重复
  100 次并保存全部结果。启动前要求 SIGCHLD=SIG_DFL，helper 是私有 Popen 的 sole reaper；不得
  自行改变 disposition。Linux WEXITED|WNOWAIT|WNOHANG waitid 在同一期限内观察退出，不能
  poll/wait/communicate/waitpid 提前回收锚点；缺少平台接口在启动前拒绝。增加真实 same-session
  晚加入子进程：kill#1 后、未回收锚点仍在时加入 leader group，确认 kill#2 真正终止它，之后才 wait。
  保存两个组信号、非回收退出事件、reap、最终 signal0 ESRCH 的顺序证据。macOS 对照还验证
  kqueue 的 exact ident/filter/EV_ERROR 与晚注册 ESRCH+正向 PID0 锚点，以及 zombie-only 组
  kill#2 返回 EPERM 后仍须完成 reap+ESRCH。错误事件/锚点丢失/过期时禁止第二次组信号。
  确认父进程已退出但后代仍持有 pipe 时，超时后直接子进程已 wait、整个
  owned process group 的 signal0 返回 ESRCH；观察退出、两次信号、wait 与 helper 自身 10ms 轮询
  共用最多 2 秒期限。Darwin kqueue 使用剩余期限；reap 使用 `Popen.wait`（内部退避可达 50ms），
  不是整个流程都以至多 10ms 间隔检查。EPERM 是未确认，
  不能算 group 消失；持续 EPERM/group 可见至期限，或其它观察错误，都必须报 bounded-cleanup
  错误，同时证明 selector/pipes 关闭；首次 publication 前的 bounded-command 失败必须证明
  未发布 canonical key pair。post-link 验证或稳定性复核失败可能留下 canonical leaves，须记录
  具体阶段并保留现场，不自动 unlink/回滚，不以失败退出证明零写入。退出观察失败后 reap 再超时
  时须保留最初 cleanup 原因的异常链。macOS fixed100 仅证明本机进程语义，不替代本 Linux/root 门禁；不因失败增加等待阈值、
  跳过原断言或反复跑到绿色。清理仅限本 fixture 的已确认 PID/group，保留失败证据，不碰其它进程。
  group SIGKILL 返回 ESRCH 后不再发组信号；锚点回收后亦只观察，不向可能复用的数字 PGID
  发信号。POSIX 只在 group 非空期间保留 PGID；此保证不覆盖主动切换 session 的后代。
- R1-D 边界：正式 fault matrix 必须证明 root:root、`0700`、随机命名的 generation stage 只由
  `hostlock` 串行化的官方 writer 使用；在 pre-publication、两次 leaf publication 之间和
  pre-cleanup 分别替换 private/public stage leaf，并注入 stage directory rebind、unexpected child、
  cleanup unlink/rmdir/fsync/revalidation 故障。每个边界都要证明尚未开始的 publication 不发生、
  replacement inode 不被删除、FD/子进程有界回收且成功路径无 staging residue。
  Linux has no conditional unlink-by-inode API；non-cooperating concurrent root is outside this trust boundary。
  这种 root already has strictly stronger capabilities：可绕过 hostlock、ptrace/改写 canonical authority、
  mount 或删除任意文件，因此最后一次 stat→unlink nanorace adds no capability；
  private mount namespace is not used。不得把该残余边界记录成受保护的 hostile-root race。
- 证据与清理：只保存 action、退出码、exact argv 顺序、stat/hash、两个公钥 fingerprint、Docker immutable
  ID 与脱敏日志；绝不保存密钥内容。恢复只删除一次性 namespace/VM 与脱敏证据；真实健康 pair 不删除、
  不覆盖、不 chmod。若匿名 held-inode publish 不受支持，保持部署停止并记录 errno，不得手工复制绕过。

## TC-REAL-DOCKER-AUTH-ROTATE-TTY-001 — Docker 人工终端凭据轮换

- 前置条件：Ubuntu 22.04/24.04 管理服务器上的 Docker contract-3 容器已健康启动，宿主 auth
  状态与 image/container ID 已取证；测试必须由人类操作员在本机真实交互终端执行，不可自动化，
  不得通过 CI、配置管理、cron、管道、重定向、远端无 TTY SSH 或计划任务运行。初始验收账号为
  `nvis` / `nvidia` 与 `cumulus` / `cumulus`；这是公开 bootstrap 默认值，首次登录后必须立即
  轮换两组账号，且不得把输入或 Authorization 保存到证据。
- 步骤：记录 `tty`、`test -t 0`、`test -t 1`、`test -t 2` 和 `/dev/tty` 的类型/owner/mode，分别
  运行 `sudo ./infra/docker/deploy.sh rotate-auth nvis` 与 `... rotate-auth cumulus`。逐次观察两个密码提示均不回显字符，
  容器提示/诊断只出现在当前终端，命令替换得到的 hostlock JSON 保持独立
  且只含 `valid` 与 `factory_records_active`。另从无 TTY SSH 和 pipe 各尝试一次，必须在任何
  `docker container inspect`、`docker image inspect`、`docker run` 或 auth byte 修改前拒绝。
- 预期：one-shot 使用 exact `docker run --rm --interactive --tty`、`--log-driver none`，同一个已验证
  `/dev/tty` descriptor 连接 stdin/stdout/stderr；secret 不进入 argv、environment、host JSON、
  container log 或 shell history。Docker 的 zero/nonzero/transport 三类结果都只执行一次 host
  post-validate/status，绝不自动重试，也不声称新旧哪个密码有效。成功时 hostlock JSON 为唯一机器
  记录；容器内文本只是 terminal-only 诊断。
- 证据、清理与风险：保存脱敏后的终端类型、两次退出码、exact hostlock JSON、轮换前后 auth
  hash/inode/mode/owner、`docker inspect` 只读挂载与 `docker logs` 无 secret 证明；不保存按键录制、
  密码、Authorization 或 helper 输出。失败后先运行只读 validate/status 并人工判断，不盲目重试或
  覆盖 auth 文件。清理只删除脱敏临时证据；恢复凭据只能再次通过获批的人类 TTY 轮换，不能复制
  旧文件。无人值守凭据轮换不受支持，这是本方案的明确运维成本。

## TC-REAL-MONITOR-WRITER-QUIESCE-001 — Native writer 写前停止 Monitor

- 本地分析器补充：原 owner/callsite 身份及显式容器携带 whole receiver 的拒绝已有独立 AST
  正反例与真实 feedback/runtime 私有夹具回归；包括显式 `+= [receiver]` 和
  `payload := [receiver]`，对应仅携带 DATA 字段的正控保持可接受。
  拼接／条件表达式及本地别名包裹的 whole receiver 同样保守拒绝；未赋予 operator
  执行语义；Call 结果在包含检测中保持 opaque，实际内层调用仍须通过原
  receiver-call/handoff 验证，未扩成任意 Python 解释器。
  comprehension 的原 `iter/ifs` 出现 whole 依赖时拒绝整个表达式；不解释 target、
  item 或迭代过程，也不提供自动解包／接管能力。
  仅限已登记的有限语法，不证明任意 Python
  动态分派、真实 PID/服务切换或断电安全。现场步骤、证据、清理及下列 NOT RUN 状态不变。
- 状态：**NOT RUN / REAL_ENV REQUIRED**。自动化只使用隔离目录与进程替身，未以 root 运行、未向
  真实 PID 发信号，也未启动或停止 systemd、Apache、DHCP 或真实 Monitor；不得把当前单元与 workflow
  结果当作真机证据。
- 前置条件：一次性 Ubuntu 22.04/24.04 Native 管理 VM；当前项目已正式 load；detached
  `12-ztp-monitor.py --watch` 正在运行；记录 deployment lock、Monitor PID/starttime/cmdline、
  `current-release.json`、项目 `01-global.yaml`、`02-devices_config.csv` 与 active `p2p-air.json`（v3.1.1 起
  是项目 `99-output-p2p/p2p-air.json` 固定名，I-031）的
  inode/hash。不得在生产服务器或仍服务真实交换机的环境执行。
- 步骤：分别从干净快照执行 setup、unsetup、load、unload、独立 DHCP generator、独立 P2P
  generator、password update、feedback global writeback，以及通过 deployment prewrite guard 的
  source/archive 更新。逐项证明同一 deployment lock 覆盖 identity 校验、停止确认和首次 authority
  mutation；load 的 generator/password 子流程只复用一次继承的 lock/quiesce。另注入 stale、复用、
  malformed、跨项目和不可读 PID，以及 SIGTERM 发送失败与退出确认超时，确认任何 authority byte 都未改变。
- 预期：仅严格匹配 Python/受支持 option grammar、精确 Monitor script、project 与 positive `--watch`
  的进程可被发信号；所有候选 identity 必须先全部验证，随后只发 SIGTERM 并有界确认退出，才允许
  writer 首次写入。Docker 路径继续由 hostlock/owner 合同处理，不套用 Native PID 停止逻辑；
  import-from-download 对既有四项 authority 必须逐字节保留，只能增加不存在的项目条目。
- 证据、清理与风险：保存脱敏后的 exact argv、PID/starttime、lock 时间线、信号/退出时间线和四项
  authority 的前后 hash，不保存密码或项目秘密。每个场景恢复 VM 快照并确认无残留 Monitor、lock
  holder、临时文件或被停止服务；信号目标错误可能终止无关进程，因此只能在一次性 VM 执行。

## TC-REAL-NS1-NATIVE-SCOPE-001 — Native 停旧 Monitor 时无关的超长命令行进程不挡 load

- 类型：real-environment。对应需求：R-034（问题 P052），v3.1.6 WP-NS1（指导 :642-:725，卡见指导 8.21.E2）。
- 自动化：`test_cases/test_monitor_writer_quiesce.py` 的 `test_ns1_*` 方法（canonical runtime 与独立 guard
  两份实现各跑一遍），`test_cases/test_monitor_writer_quiesce_workflow.py` 的
  `test_ns1_real_load_main_stops_only_the_monitor_past_unrelated_processes`、
  `test_ns1_real_unload_main_stops_only_the_monitor_past_unrelated_processes`、
  `test_ns1_real_guard_holder_and_archive_quiesce_past_unrelated_processes`。自动化只用假 `/proc`、
  注入的 kill 与时钟，未以 root 运行、未向真实 PID 发信号，不得当作真机证据。
- 状态：**NOT RUN / REAL_ENV REQUIRED**。
- 前置条件：获准的一次性 Ubuntu 22.04/24.04 Native 管理 VM，不服务真实交换机；项目、服务与
  authority 的前像可回退（VM 快照）。项目已正式 load，detached `12-ztp-monitor.py --watch` 正在运行；
  记录 Monitor 的 PID/starttime/cmdline、PID 文件的 inode/hash 与 deployment lock 状态。
- 步骤：
  1. 起一个与本工具无关、命令行约 70KB 的进程（argv0 为 ssh，尾部是长选项），确认它的 `/proc/<pid>/cmdline` 超过 64KiB（R-034，指导 :659）。
  2. 执行正式 load：只对真实 Monitor 发一次 SIGTERM，确认退出后按身份删除它的 PID 文件；无关进程不收任何信号，load 继续走到后续写者（`tools/ztp_service_runtime.py::stop_native_ztp_monitors`，指导 :671-:674、:692）。
  3. 重新起 Monitor，经 deployment prewrite guard 做一次 source/archive 更新：同一把锁内先停 Monitor，后续写者再到达（`tools/deployment_prewrite_guard.py::quiesce_for_source_update`，指导 :704-:708）。
  4. 疑似本工具：起一个 argv 是真实 `12-ztp-monitor.py`、带合法但超长 `--output-dir` 值（总长超过 64KiB）的进程，再执行正式 load 与 guard 更新：整轮拒绝、零 signal、后续写者零写，guard 不输出 `HTTP_ZTP_PREWRITE_READY`（指导 :675、:709）。
  5. `--dry-run`、`--help`、Supervisor 与纯装配（artifact）路径仍不停 Monitor（指导 :711）。
- 预期与证据：保存脱敏的进程摘要（只记 cmdline 长度与 argv0 basename）、exit code、同一把锁内的事件时间线、信号时间线、PID 文件与 authority 的前后 hash 和真实退出确认（R-034，指导 :692、:713）。
- 故障注入与清理：只结束本卡自己起的夹具进程，不向未知进程发 SIGKILL，不做整机 reset；失败时
  保留原始日志与 receipt，不删 stale 或损坏的 PID 文件，按 VM 快照恢复后由正式入口整轮重跑。
- 风险：判错信号目标会误停无关进程，或只停一部分 Monitor；因此只在一次性 VM 执行。

## TC-REAL-ZTP-MONITOR-WATCH-RESILIENCE-001 — Native/Docker 持续 Monitor 恢复与 PID 串行

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机 direct/workflow 使用隔离目录、真实脚本链与进程
  替身，未在 Ubuntu systemd 或 Docker/Supervisor 下持续运行真实 Monitor，也未制造真实磁盘、
  网络或 Supervisor transport 故障；不得把自动化结果当作服务级恢复证据。
- 前置条件：一次性 Ubuntu 22.04/24.04 Native VM 和 Ubuntu 24.04 Docker/Supervisor VM；同一
  测试项目、scope 和成功 load/activation 已取证；保存 `12-ztp-monitor.py` PID/starttime/argv、
  `.ztp-monitor.pid.lock` inode/owner/mode/nlink，以及 setup manifest、active inventory、current
  release 与四项 authority 的 inode/hash。不得在服务真实交换机的管理服务器执行。
- 步骤：分别在两个后端注入一次可恢复 runtime transport 故障和一次报告发布故障，证明每次先
  刷新 unhealthy sidecar，再从 last-good 报告刷新告警页面，且 `latest`/报告不变；恢复后同一
  进程成功并清零预算。再连续注入五次、注入边界外异常，并逐项原子替换 project/scope 关联的
  setup manifest、active inventory、current release、`01-global.yaml`、`02-devices_config.csv` 与
  active `p2p-air.json`（项目 `99-output-p2p/p2p-air.json` 固定名，I-031），确认下一轮工作前永久退出。用重复/变更 fingerprint 的故障核对首次日志、
  `max(300, 10 * max(watch, 5))` 摘要、恢复日志和无凭据泄漏。并发触发 Native load 与 Docker
  activation/Monitor cleanup，验证官方 writer/remover 都取得同一持久 sibling lock 后才发布或
  删除 PID，失败时没有孤儿子进程或残留自身 PID。
- 预期：A1-B 只重试命名边界且第五次不再 sleep；A2-B 每次失败都保持 last-good 数据并显示真实
  sidecar 的 unhealthy 横幅；A3-A 的 project/scope/输入身份固定只在当前进程有效，进程重启必须
  从完整受管输入重新建立基线，不声明跨进程 pin；C6 的日志限流/计数也仅在当前进程内，重启会
  重新发出首条告警。SIGTERM/SIGINT 分别返回 143/130、清理自己的 PID 且不消耗失败预算。
- 证据、清理与风险：保存脱敏 sidecar/HTML 摘要、`latest`/报告前后 hash、每轮时间线、退出码、
  锁/PID inode 与子进程回收证据；不得保存密码、Authorization、URI userinfo 或设备秘密。持久
  `.ztp-monitor.pid.lock` 只串行遵守协议的受支持 writer/remover；可绕过 advisory lock 的并发
  root 在保证边界外。每个场景恢复 VM 快照并确认无 Monitor、Supervisor child、临时 PID 或锁
  holder；锁文件本身按合同保留，不手工删除。

## TC-REAL-ACTIVATE-PROJECT-003 — 采集 worker 与 ZTP monitor 跨项目切换，AIR 上单项目重复 load

- 类型：real-environment。对应需求：R-016 详细设计 v1.1 §5.1、§6（Q3，owner 2026-11-03「好的」），
  owner 2026-11-04「cron.sh 改读 `<类型>/publickey/mgmt-server.pub`」，问题文档 I-030；v3.1.1 WP-9a。
- 自动化：`test_cases/test_activate_project_services_workflow.py`（worker 两个周期各用一个项目、monitor
  在指针换走或消失时退出、各类读者、I-030 的链接与悬空夹具）、`test_activate_project_contract.py`
  的 `WP9aServiceReaderTests`、`test_setup_collection_link_evidence_workflow.py`、
  `test_collector_inventory_pubkey.py`；`SetupActivatesServicesWorkflowTests` 用真实 setup 切换后核对读者与
  公钥。自动化只用合成目录、进程替身和 mock 的协调器，未在 systemd/AIR 下运行真实 worker、monitor 或 cron.sh。
- 状态：**NOT RUN / REAL_ENV REQUIRED**。
- 前置条件：
  - 切换：一次性 Ubuntu 22.04 Native 管理 VM（不服务真实交换机），两个合成测试项目 P、Q 都能单独
    load 成功；先对 P 正式 load，使 worker、monitor 由 load 启动。
  - AIR：一次性 AIR 仿真与一台 Ubuntu 22.04 Native 管理服务器，只有一个项目 P（单项目服务器前提，
    R-016 §5.1）；P 是 AIR 项目，`99-output-p2p/p2p-air.json` 存在。记录 `DAY0-Prepare/activate-project`
    原文、`<类型>/publickey/mgmt-server.pub` 链接原文与指纹、worker 与 monitor 的 PID/starttime/argv。
  - prod：只读核验，不在 prod 上做切换或重复 load。
- 步骤：
  1. 切换 VM：P 已 load，开启 10 分钟持续采集；在 worker 一个周期进行中执行 `01-a-setup.py Q --yes`
     （只切指针，不 load，R16-16 会提示混用）；等下一个周期开始。再执行 `02-unsetup.py`（删除指针），
     等再下一个周期。最后对 P 正式 load，恢复服务。
  2. AIR：对 P 连续执行两次正式 load（同一项目重复 load）；每次 load 后触发一次页面采集，并让 monitor
     至少跑两轮。
  3. AIR：临时把项目的 `99-output-p2p/p2p-air.json`（固定名，I-031）改名，使树链接
     `ztp/config/isc-dhcp-server/p2p-air.json` 悬空（模拟非 AIR 项目，I-030），
     让 monitor 与 worker 的 `ethernet/air` 槽各跑一轮，然后改回。
- 预期与证据：
  - 步骤 1：切换前开始的周期，其 `monitor/status/collection-cycles/<project_key>` 与冷却状态都属于 P；
    切换后的周期属于 Q。monitor 在下一轮开始前写一行「activate-project 已指向其他项目：Q；ZTP 监控退出，
    由下一次 load 重新启动」并以 0 退出，Q 的 `99-output-ztp` 里没有它写的 watch state，也没有
    `.ztp-monitor.pid.lock`；P 的 `99-output-ztp/ztp-monitor.pid` 已被它删除（第三轮审查 A2：输出和 PID 用这次
    运行解析出的项目目录，不经 `ztp/status`）；之后 setup/load 的 `stop_native_ztp_monitors` 不报陈旧 PID。unsetup 后
    worker 状态为 `skipped`、`reason` 为「没有激活的项目」，持续采集保持启用并显示等待；monitor 记
    「没有激活的项目」并退出。
  - 步骤 2：两次 load 后指针原文不变（仍为 P），worker、monitor、cron.sh 读到的项目与管理公钥指纹都是 P 的；
    monitor 不因重复 load 报 governed identity 漂移以外的错误；没有 `activate-project` 相关报错。
  - 步骤 3：monitor 与 worker 都不报 `O_NOFOLLOW`/「unsafe」错误；AIR json 不存在时 monitor 跳过它，
    worker 的 `ethernet/air` 槽只出 v1（`resolver_unavailable`）；改回后恢复 v2。
  - 保存：脱敏的 worker/monitor 日志片段、`switch-collection.status.json`、`continuous-collection.status.json`、
    watch state、指针与公钥链接原文、指纹（只记指纹，不存私钥或完整公钥）。
- 故障注入与清理：切换只用 setup，删除只用 unsetup；不手工改指针或删除锁、PID、request 文件。结束后
  对 P 正式 load，确认 worker、monitor 由 load 重新启动；切换 VM 与 AIR 都恢复快照。
- 风险：切换那一刻正在运行、经树链接读文件的工具（cron.sh 等）结果不保证（R16-01），只验证 worker 与
  monitor 的「一个周期一个项目」和「换项目就退出」；在服务真实交换机的服务器上切换会让发布内容混用两个
  项目，因此只在一次性 VM 和一次性 AIR 环境执行。

## TC-REAL-P-DEPENDENCY-CAPSULE-001 — macOS 正式证明的同 UID 并发边界

- 状态：**NOT RUN / REAL_ENV REQUIRED**。自动化会验证 anonymous read-only archive、逐个依赖 child 的 snapshot 与 `sandbox-exec` 写保护；只使用标准库的 orchestration harness 不套外层 sandbox。仅 `-B test_cases/run_related_tests.py --all -v`、`-B test_cases/run_related_tests.py --suite repository-governance -v` 与 `-B test_cases/run_related_tests.py --all --no-approve -v` 三组精确审定的 runner argv 会在进入 child sandbox 前，由父进程预启动受管 loopback OpenSSH fixture。sshd 本身不在该 child profile 内启动，但只监听 `127.0.0.1` ephemeral port，使用临时 host key、禁用交互认证且不读取真实项目凭据。父进程只传 routing marker，不传 fixture 路径或 FD；child 先认证既有 exact-nine environment protocol 与 exact-seven dependency descriptor，再从 authenticated `snapshot.parent` 派生固定 sibling 并自行验证 fixture。自动化不会创建一个独立恶意同 UID 进程去抢占 archive 建立窗口；不得把单元/workflow 结果解释为抵御该外部进程。
- 前置条件：绑定的 macOS/arm64/CPython 3.9 主机与专用本地会话；没有不受信任的同 UID watch、IDE agent、cron、测试或调试进程。正式 runner 必须在允许 `/usr/bin/sandbox-exec` 应用子 profile 的非嵌套 sandbox 环境运行。只记录脱敏 UID、OS/Python/sandbox identity 与 allowlisted 进程摘要，不保存完整 argv、环境、项目内容或凭据。
- 步骤与预期：先核对同 UID 进程摘要，再在允许 `/usr/bin/sandbox-exec` 建立顶层 profile 的非嵌套环境中执行正式 full/check/list/list-suites/repository/no-approve 链。保存 archive 的 dev/ino/mode/nlink/size/SHA-256、每个 fresh snapshot 与 `PYTHONHOME` 的 identity、精确三类父进程 loopback scope 的 `/usr/sbin/sshd` identity、临时 key/config/manifest/log 的持久 held identity、经 held root dirfd 对 PID file 执行的短持有 `NOFOLLOW` 双 `pread`/`fstat` 证据、父进程真实 KEX、child exact-seven FD 集合、fixture subtree 写入与重命名拒绝、完整 KnownHostsCommand 正负矩阵、daemon process-group 回收、退出码、ledger 与最终 clean tree；任何意外同 UID 进程、sandbox 不可用、依赖/ABI 漂移、ownership 漂移、daemon 未回收或临时对象残留都使本次证据无效，不能回退或手工批准。
- 清理与风险：确认所有 archive/snapshot/`PYTHONHOME`/loopback fixture FD 已关闭、受管 sshd process group 已回收且随机 state root 已删除；异常时终止本次证明、以有界 TERM→KILL 流程回收受管 daemon、清理受控临时目录，并在新的专用会话重跑。sshd 不在 child sandbox 内，但该自动化场景只使用 `127.0.0.1` loopback、ephemeral port、临时 key 与禁用交互认证的固定配置，属于非破坏性本机证明；它不发送外部网络流量、不读取真实凭据，也不修改系统 sshd 配置、服务或状态。独立恶意同 UID 进程仍可能在 transient named archive window 内预先取得 writable FD，这是用户明确接受且自动化不覆盖的剩余风险；root/ptrace 或内核级攻击同样不在该证明边界内。

## TC-REAL-FINISH-NATIVE-001 — Native finished-project 完整归档与 stop-only

- 状态：**NOT RUN / REAL_ENV REQUIRED**。仅在可回滚的 Ubuntu 22.04/24.04 Native 管理 VM 上执行；
  项目须已通过正式 load，Apache、DHCP、Monitor 与 worker 均健康。先冻结 exact source/release/setup、
  服务 PID/argv、DHCP leases、项目树、日志、`/var/lib/http-ztp-finish` 与可用空间证据。
- 步骤与预期：先执行只读 `plan`，再以同一 transaction 执行 finish；在 pre-stop 完成后制造一项
  项目输出和一项日志变化。证明 pending 在共享 deployment lock 内先提交，`13-unload.py --stop-only`
  只停止四类 writer，final delta 精确记录 create/replace/delete，最终 bundle 可重验且状态为
  `FINISHED_BACKUP_VERIFIED_RUNTIME_STOPPED`。项目、publication、DHCP 文件、软件包与 infra 均保留；
  unsetup 只作为未执行的精确建议输出。
- 证据、清理与风险：保存脱敏 argv/exit、阶段 receipt、服务前后状态、bundle size/SHA-256、component
  manifest、delta inventory、权限与 deletion plan；不得保存密钥、token 或密码明文。测试后只按受管
  setup/load 流程恢复 VM 快照，不手工清 pending/lock；错误停止真实服务会中断 ZTP，禁止在生产首测。

## TC-REAL-FINISH-DOCKER-001 — Docker identity-bound deactivate 与持久状态保留

- 状态：**NOT RUN / REAL_ENV REQUIRED**。一次性 Ubuntu 24.04 local-rootful Docker VM，contract-3
  容器已正式 deploy/load；记录 immutable container/image ID、labels、environment、所有 bind、Supervisor
  child、activation/precommit、项目与 `/var/lib/http-ztp-finish` 的 stat/hash。不得在外来同名容器上执行。
- 步骤与预期：验证 Compose 与 plain-run 均只有一个宿主/容器同路径
  `/var/lib/http-ztp-finish` RW bind；运行 plan/finish，确认 `deploy.sh stop <transaction>` 只对已重验的
  immutable ID 调用 hostctl deactivate。Supervisor 业务服务停止，activation/precommit 清除；控制容器、
  image、所有 bind 数据与 finish receipt 保留。逐项替换 CID、managed/http-root label、finish bind source/
  destination/RW 后重试，必须在首次 stop/clear 前 fail closed。
- 证据、清理与风险：保存脱敏 inspect、mount、Supervisor、receipt、bundle SHA 与 stop 时间线；不保存
  auth/cache payload。每个负例从 VM 快照恢复；成功案例只在人工审核后可另行执行建议的 `deploy.sh down`，
  finish 自身不得执行。容器身份判断错误会停止错误服务，只允许在隔离 VM 验证。

## TC-REAL-FINISH-RELAY-001 — finished bundle 可信中转与本机 import

- 状态：**NOT RUN / REAL_ENV REQUIRED**。准备不可由本机直连的隔离管理 VM、可信中转机和 macOS 审阅机；
  三端时钟、平台、可用空间和目标路径已记录，传输只使用受控临时目录。
- 步骤与预期：在管理 VM 完成并重验 bundle；逐跳复制到中转机和本机，每跳记录稳定 reopen 后的 size/
  SHA-256，不解包、不重打包。macOS 先 review-only，再显式 `--finish` 发布到不可变
  `Finished-projects/<project>/<record-id>`，确认 reconstructed-final 与冻结 inventory 一致、同 bundle 幂等，
  单字节篡改或同 record ID 异内容均拒绝且不降级 legacy import。
- 证据、清理与风险：保存三跳摘要、import report、inventory/mode 与无 Git/upload/sync 泄漏证明；删除
  中转和本机临时副本但保留受管 finished record。传输对象含私有配置/密码散列，必须使用 ACL 受限路径，
  不得上传公共制品库或记录 payload 内容。

## TC-REAL-FINISH-OFFLINE-RESTORE-001 — 离线 finished record 到新 DAY0 项目恢复

- Case ID：`TC-REAL-FINISH-OFFLINE-RESTORE-001`；类型：real-environment / disaster-restore /
  failure-injection；状态：**NOT RUN / REAL_ENV REQUIRED**。本机合成测试与 relay-import 案例只证明
  局部合同；前一案例停在 immutable record 发布，并未证明新项目的离线恢复。
- 前置条件：仅在 owner 批准的一次性、断网 VM 和独立私有可擦写磁盘上操作，使用虚构项目、
  无客户配置/凭据的固定夹具及快照；确认没有网络路由或真实管理服务，禁止将测试盘挂到生产主机。
  冻结同一候选 HEAD/tree、源码、测试、manifest、runner 完整证明、源项目树、目标空 DAY0、
  finished 状态目录、文件系统类型/容量/权限和各目录前像。测试操作者保留独立恢复通道，
  并把负例所需的文件、符号链接和故障注入限制在可回滚 VM/私有盘内。
- 正向步骤与预期：在隔离源 VM 用受管合成项目完成真实 finish，独立重验 bundle 与 pre-stop/final
  delta；断网后逐字节复制 bundle 到私有盘和恢复 VM，每跳稳定重开并记录 size/SHA-256，不重打包。
  在恢复 VM review-only 后将 bundle 导入唯一不可变 `Finished-projects/<project>/<record-id>`，
  再由正式显式 rehydrate 入口生成新的 DAY0 项目名。独立枚举 record inventory 的每项
  path/type/mode/size/SHA-256、目录/链接语义，与新项目逐项对应；记录源 bundle、import receipt、
  immutable record、rehydrate receipt、目标项目及 parent 目录的 inode/大小/摘要和时间线。
  核对默认配置与历史记录的选择：新项目只恢复受支持的 default/history，既有记录及目标项目不被
  覆盖，源项目、finished record、默认项与历史条目的摘要保持前像；新 DAY0 存在不等于可 load。
- 负例与故障注入：分别在隔离副本篡改/截断 bundle、修改 record 单条内容或 mode、制造同名目标
  冲突及 staged 目录 symlink-swap；在 stage 创建 `O_CREAT`、文件复制、fsync、目录 fsync 和
  原子发布边界中断。每例须在任何错误目标写入或 receipt 完成前 fail closed：目标若原本存在则
  inode/字节不变，外部哨兵不变；新目标失败后不得留下貌似完成的项目。并发重试只可按受管幂等
  合同处理，不允许手工改 receipt、批准账本或借早期局部 GREEN 消除同 UID 竞态缺口。
- 证据、清理与风险：保存脱敏命令、退出码、断网证明、每跳和逐项摘要、inode/mode、receipt、
  注入点、前后快照与删除清单；不保存原始配置、私钥、密码、token 或客户拓扑。每个负例恢复 VM/
  私有盘快照；正向结束后按受管步骤删除新建测试项目和传输副本，核对源/record/default/history
  前像及无临时 stage、外部写入和后台进程残留。本案例绝不运行 load、sync、服务启动或生产动作。
  任一文件身份、竞争窗口、故障拒绝、默认/历史项或清理证据缺失均保持 OPEN/BLOCKED；D57/D58
  stage-rebind 修复与同树全量证明另行验证，本卡不宣告它们已通过。

## TC-REAL-FINISH-RESUME-001 — 阶段故障恢复不重复停止或发布

- 状态：**NOT RUN / REAL_ENV REQUIRED**。在上述 Native 与 Docker disposable VM 各执行一次；为每个阶段
  准备可审计的一次性 failpoint，先记录服务、component inode/SHA、pending 与 completed receipt。
- 步骤与预期：分别在 pre-stop archive、pending commit、runtime stop、final delta 和 bundle finalize 后
  中断进程/SSH；只用原 transaction ID 执行 resume。已提交 component 与最终 bundle 必须逐字节复用，
  stop 事件只发生一次，no-replace 发布不覆盖既存对象；其他 transaction 必须报告 owner 后阻断。
  bundle 已发布但 pending 未清的案例只能重验 bundle/runtime 后清理 pending。
- 证据、清理与风险：保存每次故障前后阶段 JSON、inode/size/SHA、stop counter、服务状态和 resume 输出；
  不手工改 receipt 或 ledger。每个 failpoint 从快照恢复，确认无临时对象、锁 holder 或错误运行态；断电/
  kill 可能延长停机，禁止在生产或无回滚环境执行。

## TC-REAL-FINISH-LARGE-001 — 大项目容量预算与有界停机窗口

- 状态：**NOT RUN / REAL_ENV REQUIRED**。一次性 Ubuntu 管理 VM，使用不含真实秘密的代表性大项目副本，
  覆盖大型 `99-output-*`、backup、日志和可选 shared artifact；记录文件系统类型、free blocks/inodes、吞吐、
  项目精确 tree hash 和服务基线。
- 步骤与预期：先制造低于所需 staging+final reserve 的容量，plan/finish 必须在首个正式 component 写入和
 任何 stop 前零写入拒绝；恢复足够容量后运行完整 finish，证明大体积 pre-stop archive 在服务在线时完成，
  停机窗口只含 pending/stop/delta/final verification。显式 include 与默认 inventory-only 两种 shared artifact
  模式分别核对；临时双份、最终 size 与预测误差均记录。
- 证据、清理与风险：保存脱敏容量估算、df/statvfs、各阶段时长、bundle/component size/SHA、writer 停止
  窗口与最终空间；不保存大 payload 内容。删除仅测试生成的私有 stage/bundle 并恢复 VM 快照，确认项目和
  服务基线；容量耗尽可能影响宿主其他服务，必须使用独立文件系统/VM，禁止在共享管理服务器执行。

## TC-REAL-BACKUP-PERMISSION-001 — 采集器与 feedback 同身份权限边界

- 状态：**NOT RUN / REAL_ENV REQUIRED**。在可回滚的 Ubuntu 管理 VM 与项目电脑各执行一次；不得使用
  真实生产备份树做首次验证。管理服务器由正式 root worker 驱动采集器并以 root 运行 feedback；本机两者
  都以 joeyyang 运行。www-data 只读取树外状态 JSON，不授予备份树访问权。
- 步骤与预期：在 `umask 022` 下完成一轮 AIR 和一轮 Production 备份，验证批次/族目录均为 0700、所有
  文件均为 0600、每个 YAML 为当前采集身份拥有的 single-link regular file；随后以同一身份通过受管 sample
  link 运行 feedback 并确认 Production 与 AIR 证据均被读取。再以不同的非特权身份只读运行 feedback，必须
  明确报告 `backup-identity-mismatch`，不得把不可读 Production 证据当成不存在而让 AIR 静默胜出。
- 历史清扫：先在树外 root-private 0700 state 目录生成 exact manifest，保存公布的 SHA-256 后再显式 apply；
  中途终止后只用同一 manifest+journal 显式 resume。保存前后 dev/ino/uid/gid/mode/size/mtime/ctime/hash、逐项
  append-only journal 和全树独立扫描结果；所有 YAML mode 不得宽于 0600，且“宽于 0600 并含
  `hashed-password`”计数必须为 0。任何新文件、symlink/hardlink、owner/content 漂移都应在 chmod 前阻断并
  要求重新 inventory；不得自动 rollback 到更宽权限。
- 清理与风险：只保留脱敏 manifest/journal 摘要，不保存 YAML 内容或密码散列；从 VM/fixture 快照恢复，
  不手工修改真实历史树。身份配置错误会改变 feedback 的权威证据选择，因此任何错误都阻断后续优化流程。

## TC-REAL-BACKUP-RETENTION-001 — 历史批次迁移、逐设备去重与 last-copy 封顶

- 状态：**NOT RUN / REAL_ENV REQUIRED**。只在现网备份树的只读快照及其隔离可写副本上执行；真实树
  首次只允许 prepare migration inventory，不执行 approve、dedup 或 prune。记录 canonical root、顶层
  symlink identity、三类历史批次名、环境归属、批次/family/YAML 的 type/dev/ino/uid/gid/mode/nlink 与
  exact tree digest；不得记录 YAML 内容或密码散列。
- 步骤与预期：在隔离副本上 prepare 后人工核对 `20260624_111542` 的 Production 归属，再 approve；两步
  间分别注入内容、mode、link 与 owner 漂移，必须拒绝。用 `20260824_1542`/`20260831_2137` 实测关系证明
  46 个相同设备只删除旧副本、8 个不同设备双份保留，新增/离线两方向均不删除。以 cap=100 对四批运行时
  不得产生 last-copy 告警；仅在第二份隔离副本的测试常量 cap=3 下，必须钉住并命名
  `20260624_111542` 及其 104 个唯一旧设备身份，同时删除可淘汰批次。production CLI 不得出现 cap 参数。
  中断 journal 后重跑必须只调和已记录 identity，不能删除 rebound 路径；所有剩余 YAML 不宽于 0600，
  所有受管目录不宽于 0700，owner 不变。
- 清理与风险：保留脱敏 report、journal、批次/设备计数与前后 tree digest，销毁两个可写隔离副本；真实树
  只有 owner 另行批准后才可 approve 与执行。错误环境归属或 last-copy 判断会永久删除不可再生配置，任何
  inventory/hash/identity 不一致都必须阻断，禁止手工改 migration inventory 或事务 journal。

## TC-REAL-SPLITTER-PROFILE-001 — 部分 lane 接线下的 8x 硬件接受性

- 类型：real-environment；需求：REQ-14 / D-32。状态：**NOT RUN / OWNER-RULE ACCEPTED**。
  M-14a 由 owner「P2P 已写出 8 个子接口即默认设备接受」规则关闭；M-14b 已按该规则以工作簿测量
  关闭。二者不再构成实现或发布的新硬件窗口门禁，但不得把该规则或本机自动化标为物理验证 PASS。
  本项只记录尚未执行的可选现场验证与已接受残余，不重新打开 M-14a/M-14b。
- 自动化：`test_splitter_profile_breakout.py` 与 `test_splitter_profile_breakout_workflow.py`。
  本机只解析 P2P、生成临时 YAML、验证 filler/description，不连接或修改交换机。
  load 的严格默认/显式 legacy 路径另由 `test_load_release_transaction.py` 与
  `test_xlsx_zero_row_workflow.py` 覆盖；转录 fixture 与私有真实输入证据分开，不冒充物理验证。
- 风险与目标：硬件或 OS 若拒绝 8x，会在 apply 时才暴露；模式切换可能中断该 cage 全部现有链路。
  成功标准为目标硬件接受 8x / lanes-per-port=1，已接线 lane 保持预期链路、未接线 lane 不伪造邻居。
- 前置条件：仅在 owner 另行批准的可回滚实验交换机执行，具备独立 console/OOB；记录型号、OS、
  目标 cage、当前模式、物理接线与配置摘要。输入必须绑定确切 workbook、源码和已审定生成 YAML
  SHA-256，不能以 AIR 支持情况替代实机证据。
- 生成前置证据：记录 workbook、inventory、port map、LLDPQ DOT 及其 template、description intent、
  splitter sidecar、AIR policy、所选 AIR JSON、CSV/设备模型及源码摘要。旧列布局必须明确使用
  load `--p2p-legacy-columns`（producer `--legacy-columns`），不得自动降级或跳过错误 sheet。
  项目已声明的自连接 rewrite 只改变 AIR edge，LLDPQ 保留设计链路；真实 main()、临时
  generate_all()、正式 load 与设备 apply 分层记录。合成空 CSV 或显式选择旧 JSON 的离线
  对账不能关闭真实 CSV、JSON 选择及 basename 绑定残余。
- 步骤：先只读核对四个目标 cage 的 8 条声明及生成 8x；记录现有接口/邻居状态后，在批准窗口使用
  受管部署流程应用配置；检查全部 8 条子接口、已接线 lane 连通性、未用 lane 的最小配置与无虚假邻居；
  核对保存及重启后的模式（重启须单独获准）。若设备拒绝，保存拒绝与连通性证据，不伪造成功回执。
- 证据：脱敏型号/版本、前后模式、接口和邻居状态、NVUE 返回码、生成/运行态配置摘要及回滚结果；
  不在公共测试仓库保存客户拓扑、配置值或凭据。
- 故障与清理：在实验环境保留不支持模式的拒绝案例；通过独立 console 恢复原配置并核对全部原链路。
  仅清理本项生成的临时制品，保留脱敏报告。不在生产设备首测，也不由测试 runner 自动下发。

## TC-REAL-REQ14-ACTIVE-PROVENANCE-001 — 09:15 工作簿到当前发布的逐源绑定

- Case ID：`TC-REAL-REQ14-ACTIVE-PROVENANCE-001`；类型：real-input / local transaction /
  scenario；状态：**PARTIAL / PRIVATE REAL-INPUT POSITIVE + NINE NEGATIVE PASS;
  SOURCE-YAML FULL-PARENT PRIVATE PASS; LIVE RUNTIME OPEN**。
  历史 4,536 条 sidecar 与 436 个
  parent 的对账已经完成，不由本案重开；本案也不以 8x 硬件接受性作为新门禁。合成 direct/workflow
  测试、旧日期的 AIR/DOT、或从当前 YAML 反推预期值，都不能替代真实 09:15 source-to-release 证明。
- 2026-09-25 私有正向证据：一次性隔离 09:15 Stage H 的 P2P、DHCP、Cumulus child、publisher、
  parent 五步均 exit 0；真实 sidecar 4,536 条、child 两组各 539 份 YAML、432/436 原 parent
  不变与 4/436 预期变动、当前 parent receipt/provenance 均经冻结 oracle 核对。完整私有收据
  SHA-256 `bfc4144da8a6b049fc5c2e501acfeb6bcb2400ac21658ad1f3394f2717fb06a1`；
  原件/候选 43+7 文件、15 条 stage 链接及隔离外 sentinel 后像一致。未写 live、设备或生产。
  本项仅关闭本地真实输入正向子门禁，不证明 AIR/prod、整树验收或部署许可。
- 2026-09-25 私有负向证据：从上述冻结 Stage H 独立复制的 11 个一次性副本中，C0
  无变异 `publish=False` 验证和 C1 精确 `source_yaml_b64` 直接正控通过；N1–N9 九个
  负例均在直接溯源和完整父流程中以对应 `LoadError` 拒绝，父回执与隔离外 sentinel
  逐字节不变。覆盖错误 profile、缺失/等长改写 LLDPQ、同字节改 workbook basename、
  等长改 inventory/port mapping、child YAML 冲突、伪造 metadata 摘要、内部摘要一致但
  source YAML 与 child 发布字节不一致。脱敏汇总报告 SHA-256
  `9336a3bc779708ad11504784986f0b50b07b60747c8f9247995d0a22ac65386a`；
  原始正例树和回执后像仍与冻结身份一致。N4 证明新 basename 的派生 sidecar 缺失时
  fail closed，不单独证明密码学 basename 绑定；C1 仅是直接正控，须与下述 C2 完整父流程
  正向提交分别计数，不能把本地负例通过写作 REQ-14 验收。
- 2026-09-25 私有 source-YAML 完整父流程正控：另一个一次性隔离 C2 副本仅改设备 CSV
  的合法 source/fields 摘要与同一设备在 P2P sidecar 中的 13 条 profile；原 sidecar 其余
  4,523 条顺序和内容不变。直接溯源与复制的 parent validate→prepare→commit 均 exit 0，
  新 parent receipt 的 source-YAML 摘要仅绑定该设备的已发布 child 字节；原 104 台发布
  设备全部不变，generator profile 仅移除该设备，其余 103 台逐项不变。最终持久变更
  限定为隔离副本的 CSV、sidecar 与 parent receipt 三个文件，原正例树及隔离外 sentinel
  仍逐字节不变。脱敏 C2 收据 SHA-256
  `72985e000ab0a6f2862f5d84ed9486d1752e15e1efa7eef7408711f04377ccd9`；
  新私有 parent receipt SHA-256
  `a1d8a6726f8e158a6bd77d132934748e145e6aea12c942375fde22683368680d`。
  这只关闭本地 source-YAML 完整父流程正控，不证明当前 live 09:15 runtime 发布、AIR/prod、
  整树验收或部署许可；上述真实环境门禁继续 OPEN。
- 前置条件与隔离：只在 owner 已授权的本机私有隔离项目副本操作，不改 live dirty root、原始工作簿、
  当前发布链接或设备。先以 inode、大小、SHA-256 绑定所选真实工作簿及其项目根 basename、
  `p2p.xlsx` 相对链接文字、inventory、port mapping、LLDPQ template、generator/load 源码、
  manifest、候选 HEAD/tree 与隔离副本前像；固定显式 legacy-columns 选择。缺任一输入、
  链接逃逸或候选未冻结即 STOP。客户工作簿和拓扑原文仅留在私有证据域。
- 正向链：对隔离副本运行真实 P2P producer，再运行真实 Cumulus child generator 与 parent
  load publisher，不用手写 sidecar、DOT、child manifest 或 parent current-release 冒充生产者。
  逐字节冻结 `*-lldpq.dot`、`*-splitter-profiles.json`、所选 workbook/inventory/port mapping、
  发布 child YAML/manifest、parent current-release；独立解析 sidecar 的 source_workbook 与四个
  source SHA、每个相关 `(device,parent,profile)`，并与发布 YAML 的 breakout 和来源行对应。
  四个已知目标 parent 变化须由事先保存的真实输入 oracle 判定，其他 parent 不变；记录
  prod 与 with_desc 两组各 539 份实际 YAML consumer 覆盖，以及 432/436 不变、
  4/436 有意变动的独立比较结果，不能把
  历史 4,536/436 对账当作本次发布结果。parent release_id 必须绑定本次 source identity，
  消费者只能选择该次发布的 child/parent，不能选 09/06 DOT 或 09/10 AIR 旧制品。
- 负例与事务：在可丢弃副本中分别于 child 生成后、parent commit 前替换合法形状但错误
  profile 的 sidecar、移除或同大小改写 LLDPQ、更换同字节不同 basename 工作簿、改写
  inventory/port mapping、使 child YAML 与 sidecar profile 冲突，均须在 parent 提交前
  fail closed 且旧 current-release 字节不变。单独用合法 `source_yaml_b64` breakout
  作正例：只有 CSV source/fields 摘要及发布 child 字节一致时才允许无 generator sidecar；
  伪造或陈旧 metadata 不得成为绕过途径。故障注入不得写真实项目或生产设备。
- 证据与清理：记录脱敏 argv、退出码、各检查时间、文件 stat/SHA、源行定位、前后
  release identity、拒绝原因和隔离副本清理核对；保留原始客户输入仅在私有受控域，不把
  拓扑正文或凭据写入公共日志。此案证明本地真实输入的生成/发布来源，不证明 AIR/prod
  设备接受性；任一链条或拒绝断言缺证据时保持 OPEN。

## TC-REAL-CONFIG-SYNC-001 — 受保护完整配置同步与会话连续性

- 状态：**NOT RUN / REAL_ENV REQUIRED**。自动化仅在隔离 fixture 中验证规范化门禁、完整回执、
  preview/confirm 指纹、固定 `nv config replace` 命令与页面状态机；未连接或修改真实交换机，不得把
  direct/workflow GREEN 当作真机 replace、ACL 连通性或 NVUE 持久化证据。
- 前置条件：可回滚的 Cumulus/NVOS 实验交换机，已通过能产生 trusted full-replace receipt 的受管 ZTP
  流程完成配置；管理面有独立 console/OOB 恢复路径。冻结设备身份、当前 `nv config show`、startup、
  receipt、latest 专属 YAML、release binding、eth0/SSH/全部 AAA 用户和 control-plane ACL 的脱敏摘要。
  AIR patch/baseline receipt 不得伪造成 full prior；没有完整 B 的设备只验证明确拒绝。
- 步骤与预期：先生成仅改变 hostname/ACL 等非保护字段的新配置，经 CLI 与页面分别完成只读 preview，
  核对确认前设备字节和会话均不变；确认文案必须明确“本机手工配置若未出现在新生成配置中，将被删除”。
  执行一次 `--replace-config`，验证只出现 `nv config replace`、apply、save，状态依次为同步中/已同步，
  startup 与 latest 规范化一致且原 SSH 会话及新登录可用。随后逐项改变 eth0、ssh-server、AAA role、单/多
  用户 hash、新增/删除用户，注入 patch receipt、缺失 AAA、损坏 prior、运行态漂移、preview 后 receipt/
  release/current 变化和设备 ZTP 正在运行；全部必须在首次 replace 前以区分原因拒绝。ACL 变化按 owner
  已接受风险允许进入执行，但必须通过 console 同时观察 SSH 是否被 ACL 中断。
- 证据、清理与风险：保存脱敏后的 operation/trigger ID、状态时间线、原因码、value-free changed paths、
  receipt/release/current/expected SHA-256、NVUE exit、apply/save 与重连结果；不得保存配置值、密码散列或
  SSH 凭据。每个负例从交换机/VM 快照恢复；成功例使用受管生成/replace 流程恢复原配置并再次验证
  startup 与登录。完整 replace 会删除未生成的现场配置，ACL 变化可能立即中断 SSH，因此首次只能在有
  console/OOB 和可回滚快照的实验设备执行，禁止在生产交换机首测。

## TC-REAL-COLLECTION-CYCLE-001 — AIR/Production cycle、进程绑定与真实制品

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机自动化已用真实 coordinator 子进程、匿名 context/result
  FD、私有 lifecycle records 和 SIGKILL 验证 live-HOLD→dead-`cycle_crashed`→下一 sequence；fixture
  collector 及合成 inventory/sidecar 不构成真实交换机、真实 archive 数量或真实 IB/NVLink 内容证据。
- 前置条件：仅在隔离管理 VM 与批准的可回滚实验交换机执行，冻结源码/测试/manifest SHA-256、项目
  identity、scope、所选 inventory 和 `monitor/status/collection-cycles` 前置树摘要；为 coordinator 及
  全部 family child 提供独立进程观测和有界 TERM/KILL 清理能力，不使用生产设备或生产凭据。先独立
  冻结每个 slot 的 CSV、AIR inventory/lease/JSON、Production lease/log 或 journal-derived rows 的
  SHA-256，并确认 cron.lock 从无采集 plan 阶段连续持有至 full 阶段；动态来源不具备可信预运行快照时
  必须退回 nonqualifying v1，不能补写 v2。Production 未提供显式 DHCP log 时必须由管理 VM 在 cron
  前成功读取并冻结 journal 原文字节，之后只以该私有 log 快照驱动 runtime resolver；resolver 脚本、
  lease 或 AIR JSON 缺失均不得等同于“零动态设备”。
- 步骤与预期：分别运行 AIR、Production 和 all scope，证明实际 slot 顺序、每个真实 collector 的一次
  执行、archive/CSV/info/link 的真实数量和内容类别、inventory binding、专用 coordinator PID/boot/start
  identity，以及 completion 早于 cooldown/UI success。核对私有 plan/context FD 在全程不被替换、
  seek 或重新读取动态源，验证 v2 sidecar 的有序 slot/role、输入快照散列、archive/manifest 身份及
  worker 独立资格判定；伪造 digest、路径逃逸、跨阶段源变更和 archive 失败均不得发布 v2 权威证据。
  另在 launch 后分别保持 coordinator 存活、令
  process inspection 不可用、再 SIGKILL；前两者必须 HOLD 且所有 durable bytes 不变，只有精确 dead
  binding 才能发布 `cycle_crashed`，其后新 cycle 使用下一 sequence。busy/cooldown/取消须证明 witness、
  records 与 sidecar 逐字节不变。
- 发布父目录隔离负例：只在上述可回滚 VM 的私有 status 副本中，分别把 `monitor/status`
  换成指向隔离哨兵目录的符号链接、把 `.publish.lock` 换成指向哨兵文件的符号链接
  或硬链接，
  以及在发布前重绑可见的 `monitor/status` 路径。前两例必须在发布前拒绝且哨兵字节
  不变；重绑例不得把权威 sidecar 发布到**新绑定**的可见目录。若重绑发生于最终
  路径检查之后，只允许 FD 绑定的原目录承接 rename；发布后路径复核必须拒绝并清理
  该次写入，不能把它当作当前可见目录的成功证据。记录发布前后父目录 dev/ino、
  sidecar 摘要、拒绝类别和哨兵摘要；先停
  止本案 collector，再从快照恢复私有 status 树。此故障注入绝不在 live/生产
  `monitor/status`、共享服务或真实客户项目执行。
- 证据：只保存脱敏 identity、sequence、cycle_id、PID/boot/start 摘要、record/tree SHA-256、slot/outcome
  计数、冻结输入/plan/sidecar SHA-256、archive 成员类别与退出码；不得保存设备输出、拓扑正文、密码、
  私钥或客户地址。AIR 无 IB/NVLink
  的事实不得推广为 Production 内容为空，fixture v1 nonqualifying 结果不得宣称 artifact authority。
- 清理与风险：停止 coordinator 进程组并核对无遗留 collector，保留只读脱敏 records 报告后销毁隔离
  status/artifact 副本，从 VM/交换机快照恢复。错误 kill 目标、PID 复用或不完整 archive 可能造成错误
  crash 判定或证据丢失；任何 process binding/cleanup/真实制品不确定均记 BLOCKED，不得降级为 PASS。

## TC-REAL-REQ13-PASSWORD-001 — 占位密码拒绝、受控轮换与真实设备登录

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机与 AIR 自动化只证明占位符识别、失败顺序、完整/部分
  轮换后的 load 门禁结果；不得据此宣称 Cumulus、IB 或 NVLink 真机认证成功。
- 前置条件：仅在批准的凭据轮换窗口及可回滚实验设备上执行，具备独立 console/OOB、当前凭据撤销方案、
  三个平台的受管测试账户和审计批准。绑定源码、测试、manifest、项目输入与设备身份 SHA-256；任何证据
  不得记录明文密码、密码散列、私钥或可复用认证材料。
- 步骤与预期：从三平台均含占位符的隔离项目开始，确认无更新参数的 load 在生成、复制、密钥准备和
  服务变更前拒绝并只列出平台与修复命令；仅轮换一个平台后必须继续拒绝其余平台。随后在批准窗口完成
  三平台轮换，同一次 `--update-passwords` load 应通过该门禁；部署到实验设备后分别验证 Cumulus、IB、
  NVLink 新凭据可登录且占位符/旧测试凭据不可登录。任一平台未验证即保持 OPEN/BLOCKED，不得降级。
- 证据、清理与风险：保存脱敏的平台名、命令退出码、门禁阶段、轮换事务摘要、设备身份和登录成功/拒绝
  结果，不保存 secret/hash。结束后立即通过受管流程再次轮换或撤销测试凭据，恢复设备快照并验证原有
  管理访问。错误轮换可能锁死管理面，因此无 console/OOB、撤销步骤或审批时禁止执行，更不得在生产首测。

## TC-REAL-REQ12-NVOS-DEFAULT-001 — NVOS family release default 与降级应用

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机与 AIR 自动化只证明 IB/NVLink family 选择、发布字节、
  child/parent manifest 绑定、预取顺序和失败关闭；不得据此宣称真实 NVOS patch、保存或登录成功。
- 前置条件：批准的可回滚 IB 与 NVLink 实验设备各一台，独立 console/OOB，已按受管流程轮换的测试凭据，
  可控制的 HTTP 404 与 NVUE apply-failure 注入点。绑定源码、测试、manifest、global、设备身份和 release
  SHA-256；任何证据不得记录明文密码、密码散列、私钥或可复用认证材料。
- 步骤与预期：分别对 IB 与 NVLink 强制专属 MAC YAML 404，再强制专属配置 apply 失败；证明 bootstrap
  预取并只 patch 当前 release 的 <code>default_ib.yaml</code> 或 <code>default_nvl.yaml</code>，timezone、DNS、
  NTP 与 family 凭据来自正确输入，receipt 分别为 <code>default</code>/<code>fallback_default</code>，且另一
  family 的值从未出现。删除或损坏所选 family artifact 时，fallback 必须拒绝，不能访问中性 default。
  成功 patch 后核对 config-save、重启持久性和轮换凭据登录；任一设备未完成即保持 OPEN/BLOCKED。
- 证据、清理与风险：保存脱敏设备型号/版本、release/manifest SHA、HTTP 请求 basename、NVUE exit、
  receipt source_kind、配置字段存在性和登录成功/拒绝结果，不保存值或 secret/hash。恢复专属配置与原始
  故障注入，撤销或再次轮换测试凭据，验证两台设备管理访问和 startup 配置。错误 family 或失败 patch
  可能锁死设备，因此无审批、console/OOB、回滚快照和凭据撤销步骤时禁止执行，更不得在生产设备首测。

## TC-REAL-DHCP-BANNER-FILTER-001 — rsyslog 语法、横幅抑制与运行证据保留

- Status: OPEN / NOT RUN。自动化用独立语料证明七类已测 ISC 启动横幅被匹配、未知横幅式变体会触发
  stale-filter 检测、`Listening on`/`Sending on`/DHCP/ZTP 事件不匹配，且样本窗口残留横幅字节不超过
  5%；本机没有用目标镜像中的 rsyslog/dhcpd 真进程解析或重载该配置，不得把静态 GREEN 当成现场 PASS。
- 前置条件：只在隔离 Ubuntu Docker 管理 VM 和测试项目执行，绑定 image/source manifest、容器 image ID、
  `rsyslog-dhcp.conf`、dhcpd 配置及日志目录的 SHA-256；保留可恢复快照，不读取或保存租约中的客户地址、
  hostname、MAC 或凭据正文。
- 步骤与预期：先用目标镜像的 `rsyslogd -N1` 验证语法；启动受管服务并重启 dhcpd，记录专用日志增量，
  七类横幅均不得落盘，而 listener、发送路径和一轮合成 DORA/ZTP 诊断事件必须逐类出现。再注入一条
  未知但横幅式的安全测试消息，stale-filter 诊断必须命名它而不能扩大过滤；按同一明确窗口计算横幅
  字节占比，结果必须不超过 5%。同时核对 10 秒 guardian 使用 serving/liveness 模式、30 秒 Docker
  healthcheck 仍执行 `dhcpd -t` 与 `apache2ctl configtest`，两者故障隔离语义不变。
- 证据、清理与风险：只保存脱敏后的 rsyslog 语法退出码、消息类别/计数、窗口总字节与横幅字节、探针
  argv/退出码和配置摘要，不保存原始租约或设备身份。恢复日志与服务快照并确认无测试消息残留。过滤过宽
  会删除故障证据，过滤失效会重新造成噪声与轮转压力；任一类别无法证明时保持 OPEN/BLOCKED。

## TC-REAL-REQ11-SHARED-ATTRIBUTION-001 — 共用地址事后身份归属与持久缓存

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机自动化仅用合成 SSH 身份结果验证每周期每个不同共用
  地址至多一次未决探测、恰一清单行匹配、逐行缓存调和、第三方来源往返与原子私有写入；不得把这些
  fixture 宣称为真实 AIR/Production 共址设备、第三方 provider 或现场 SSH 认证 PASS。
- 前置条件：仅在 owner 批准的隔离管理 VM 和一对可回滚的 AIR/Production 实验交换机执行；两台设备
  使用相同管理地址但具有不同 hostname 与管理接口 MAC，并有独立 console/OOB。冻结源码、测试、
  manifest、两份清单输入、known_hosts 与设备身份的 SHA-256；凭据只经受管 SSH agent/identity 使用，
  不写入证据。
- 步骤与预期：先清空本项私有归属 sidecar，在两行均缺少 HTTP/DHCP 所有权时运行一轮，证明只对共用
  地址发起一次未决身份探测，远端 hostname、指定接口与 MAC 精确匹配恰一行后才允许该行完整采集并
  原子持久化 provenance。切换地址实际 holder 后，较新的精确事后证据必须推翻旧绑定；注入 hostname
  与 MAC 分属两行、零匹配、多匹配、SSH 失败和第三方来源时，均须显式显示失败且不得把结果写入他行。
  修改无关清单行须保留仍成立绑定；删除、改 MAC 或改地址须逐行丢弃冲突绑定，mtime-only 变化不得失效。
- 证据、清理与风险：仅保存脱敏的 source/source_kind、输入与 sidecar 摘要、观测时间、地址代号、匹配
  行代号、探测次数与失败类别，不保存客户地址、hostname、MAC、设备输出或凭据正文。结束后停止隔离
  monitor，核对无遗留 SSH/collector 进程，删除本项隔离 sidecar 并恢复 VM/交换机快照。错误归属会造成
  AIR/Production 串写，是 fail-closed 门禁；任一真实身份信号或清理不确定即保持 BLOCKED。

## TC-REAL-SERVICE-ENDPOINT-001 — 本机 HTTP service endpoint 与真实接口绑定

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机自动化已验证共享 endpoint 值对象、默认端口、九个调用
  锚点、恶意地址拒绝和 Apache 渲染逐字节兼容；mock 的 `ip`/`ifconfig` 输出不能证明目标管理 VM 的
  实际接口枚举、路由源地址或 Apache bind 成功。
- 前置条件：仅在批准的隔离 Linux 与 macOS 管理 VM 各执行一次；VM 具有一个可回滚的非 loopback、
  非 link-local IPv4，且允许临时运行 Apache configtest。冻结源码、测试、manifest、接口清单及路由
  摘要；不得使用生产设备、生产地址或生产服务端口。
- 步骤与预期：分别从仓库外任意 cwd 导入并运行 `infra/deploy_infra.py`，确认显式本机地址通过、未分配
  单播地址与 loopback/link-local/multicast/all-ones 均在任何网络或文件写入前拒绝；再由真实路由推导
  同一地址。Native 与 container renderer 对同一地址必须生成既有逐字节 listener 配置，Apache
  configtest 通过且只绑定该地址的 port 80；停止/恢复接口后必须 fail closed，重复地址只要求至少一个
  本机接口持有。
- 证据、清理与风险：保存脱敏的平台版本、cwd、接口/路由命令退出码、候选地址类别、listener SHA-256、
  configtest 与 bind 结果，不保存客户地址或完整接口清单。恢复 Apache 与接口快照并确认无 listener、
  route 或进程残留。错误接口归属会把 `/apps` 指向不可达或错误主机；任一真实枚举、路由或 bind 证据
  缺失均保持 OPEN/BLOCKED，不得把模拟测试宣称为现场 PASS。

## TC-REAL-ETH-JUMP-ZERO-CONFIG-001 — jump host schema admission 与零配置产物

- 状态：**NOT RUN / REAL_ENV REQUIRED**。本机 direct/workflow 已验证安全的 `type=eth_jump` 行可通过
  两个 schema gate，配置意图字段会 fail closed，两个 generator pass 会逐实际类型计数，且 YAML、DHCP、
  ZTP publication、Day-0 monitor、Switch Status HTML、collection gate/worker、diagnostics、backup/yaml-collect
  与 manual ZTP/reset inventory 均不为该行产出设备制品或目标；三个真实 collector 入口也不会向该行部署
  `sw-info.sh`。这些 fixture 不能证明真实跳板机在受管 load 前后逐字节未变。
- 前置条件：仅在 owner 批准的隔离项目和可回滚实验跳板交换机执行；CSV 中该行须具有唯一 hostname、
  可用管理 IPv4，template 与 VLAN/SVI/BGP/bond/peerlink/VRL/EVPN/DHCP-relay 配置意图字段为空或 NA。
  冻结源码、测试、manifest、CSV、global、P2P 与跳板机 running/startup 配置摘要 SHA-256；具备独立
  console/OOB 和恢复快照，不使用生产项目或生产凭据。
- 步骤与预期：先记录跳板机 running/startup 配置、DHCP reservation、已发布 YAML/MAC 链接及 manual
  ZTP/reset inventory；运行正式隔离 load，并分别核对 Cumulus 与 NVOS generator report 均把该行命名为
  `type=eth_jump` 的显式排除项。运行后该 hostname 不得出现在任何设备 YAML、DHCP reservation、ZTP
  publication、Day-0 monitor、Switch Status HTML（hostname 出现次数必须为零）、collection gate/worker、
  diagnostics、backup/yaml-collect、reset/manual inventory 或向设备发起的监控、备份、配置、复位命令中；
  Ethernet、InfiniBand、NVLink 三个 collector 均不得向该主机 `scp sw-info.sh`，且跳板机 running/startup
  配置摘要必须与前像一致。另在隔离副本逐项填入配置意图
  字段，两个 schema gate 都必须在任何生成、网络或设备写入前拒绝。
- 证据、清理与风险：保存脱敏的 gate 结果、逐类型排除计数、各制品目录/manifest 摘要、设备前后配置摘要、
  网络命令计数和回滚结果，不保存配置正文、地址、MAC、凭据或客户拓扑。销毁隔离输出并恢复设备/VM
  快照。`_EXCLUDED_CONFIG_TYPES` 是防止未来 whitelist 扩展的显式计数信号；当前阻断仍由 downstream
  type whitelist 承担，不得把 frozen-set 成员误报为唯一安全机制。任何制品、设备摘要或命令不确定均
  记 BLOCKED，不得弱化为警告。

## TC-REAL-HTTP-PORT-001 — 非默认 HTTP 端口的 AIR 管理服务闭环

- Case ID：`TC-REAL-HTTP-PORT-001`；名称：非默认 HTTP 端口的 AIR 管理服务闭环；类型：
  real-environment / scenario；对应需求：REQ-14 port P2；适用平台：隔离管理 VM、AIR 实验交换机。
- 状态：**NOT RUN / REAL_ENV REQUIRED**。自动化 direct/workflow 仅证明配置渲染和 CGI 请求语义，
  不能冒充真实 Apache bind、DHCP DORA、设备 bootstrap 或现场端口可达性。
- 前置条件：仅由 owner 在批准的隔离管理 VM 与可回滚 AIR 实验交换机执行；准备一份
  `common.mgmt.http.port=8080` 的非生产项目和一份缺省端口对照项目，独立 console/OOB、
  可回滚 Apache/DHCP 配置及设备快照。冻结 candidate HEAD/tree、源码、测试、manifest、
  global YAML、生成配置与服务监听地址摘要；先确认 8080 未被占用，不使用生产地址、凭据或设备。
- 步骤与预期：在隔离项目完成正式 load，分别检查 native/container Apache renderer 生成的
  `Listen`、`VirtualHost` 与 `CONTROL_SERVICE_PORT` 一致，`apache2ctl configtest` 成功且只在
  指定服务 IPv4 的 8080 监听；DHCP option 239/67、manual ZTP URL、NVOS JSON 与 bootstrap
  三个目标 URL 均指向相同 `http://<SERVICE_IP>:8080` origin。用真实实验交换机完成一次 DHCP
  与 bootstrap 读取，核对实际 HTTP 请求抵达该 listener；三条 CGI 分别验证正确 Host/Origin/
  SERVER_PORT 被接受，错端口、错 host、错 origin 在动作执行前拒绝。缺省对照项目仍用 80，
  且不输出额外 `SetEnv`。另注入 8080 已占用、Apache configtest 失败、DHCP 发布失败和设备无法
  回连，均须显式阻断，不能回退到错误端口或悄然继续。
- 证据：只保留脱敏的完整命令、退出码、端口/listener 与网络请求计数、配置/制品 SHA-256、
  Apache/DHCP 状态、失败注入和回滚时间线，不保存客户地址、设备输出、凭据或原始租约。
  每条请求须绑定请求端与监听端的端口证据，不能仅凭配置文本宣告通过。
- 清理与风险：恢复 Apache/DHCP、接口和实验交换机快照，确认没有 8080 listener、租约、
  测试进程或发布制品残留；复跑缺省 80 的最小可达性。端口错配会使设备无法启动配置，
  错 listener 可能暴露管理服务；真实闭环、故障拒绝或清理任一缺失均保持 OPEN/BLOCKED。

## TC-REAL-HTTP-ADDRESS-001 — 独立 HTTP 地址与多接口归属的真实服务门禁

- Case ID：`TC-REAL-HTTP-ADDRESS-001`；类型：real-environment / scenario / failure-injection；
  对应 F02-5 独立 HTTP 来源、endpoint/address convergence 与 REQ-14 port；状态：**NOT RUN / REAL_ENV REQUIRED**。
  本机 direct/workflow 只证明解析、计划、写前拒绝和配置字节，不能证明真实接口归属、Apache bind、
  Docker/Supervisor 启停及健康检查。
- 前置条件：仅在 owner 后续批准的隔离 Native 与 Docker 管理 VM 中运行；每台具备可回滚的接口、
  Apache/容器/项目快照、独立控制台及不与生产互通的两枚单播测试 IPv4。冻结同一干净候选的
  HEAD/tree、源码/测试/manifest/ledger、global YAML、接口名称与 ifindex、地址/路由、服务配置
  摘要；记录 80 与非默认 8080 的端口占用前像。不得使用生产地址、凭据、设备或服务。
- 正向矩阵：分别运行没有 ZTP endpoint 的 `common.mgmt.http.address` HTTP-only 项目，以及 HTTP
  地址与 ZTP endpoint 相等和不等的项目。Native 与 Docker 均须只生成显式 HTTP 地址对应的
  单条 `Listen <IP>:<port>`，即使 ZTP endpoint 不同也不得为其另开 HTTP listener；DHCP
  地址来源与 HTTP listener 身份仍各自独立。HTTP-only 只启动 Apache，不产生 DHCP、ZTP monitor、manual-ztp
  worker、DORA 或 bootstrap 发布身份；Native 的 switch-collection worker 按 I-028 启动（`--scope` 取部署范围），
  Docker 仍不启动它。两种后端的实际 listener、服务集、precommit/committed marker、健康检查
  与 HTTP 回读必须一致；默认端口仍为 80，8080 不得回退 80 或 wildcard。
- 归属与拒绝矩阵：记录指定 HTTP 地址的**全部**观测接口及其 ifindex、up/down/可监听资格、
  不合格原因和配置的接口 allowlist。无 allowlist 时至少一个可监听 owner 方可通过；配置
  allowlist 时至少一个可监听 owner 须在其中，且所有其他当前可监听 owner 也须在其中。
  两个允许且可监听 owner 通过；允许+仍可监听但不允许的 owner 在任何服务/文件/网络写入前拒绝；
  允许+down 或其他不可监听 owner 可以通过但须记录两者；零可监听 owner、未分配地址、
  loopback/link-local/multicast/unspecified/all-ones、错误端口及接口顺序变化均验证确定性的
  fail-closed 或等价结果。ZTP endpoint 的原有全局唯一规则不因 HTTP 重复归属而放宽。
- 故障注入与证据：分别在解析后、服务启动前、Apache bind、健康检查及接口漂移时注入失败，
  核对没有错误 listener、过期 marker、部分启动的 DHCP、ZTP monitor 或 manual-ztp worker，或未回滚服务；
  Native switch-collection worker 只在 release 提交之后按 I-028 启动。保留脱敏
  命令/退出码、完整 owner 类别/ifindex、配置和制品 SHA-256、实际监听及 HTTP 请求计数、
  前后服务状态与回滚时间线；不保存客户地址、原始设备输出或凭据。任何真实绑定、owner 上限、
  健康或清理证据缺失即保持 OPEN/BLOCKED，不能以本机 mock PASS 代替。
- 清理与风险：停止仅本案创建的隔离服务并恢复接口、项目、Apache/容器快照；独立确认没有
  测试端口 listener、进程、路由、租约、临时发布物或 marker 残留。错误 HTTP owner 可能将
  管理服务暴露在未经允许的接口；无完整清理证据不得复用环境。

## TC-REAL-DHCP-OPTIONAL-001 — 显式 DHCP 开关的发布与服务隔离

- Case ID：`TC-REAL-DHCP-OPTIONAL-001`；类型：real-environment / scenario；对应需求：
  DHCP-optional；适用平台：owner 批准的隔离 Ubuntu 管理 VM、可回滚 HTTP/DHCP 服务。
  状态：**NOT RUN / REAL_ENV REQUIRED**。本机 direct/workflow 证明发布身份和调用分支，
  不能代替真实服务、文件系统及网络隔离的观察。
- 前置条件：在隔离项目准备启用与禁用两份明确写有
  `common.mgmt.dhcp-server.status` 的 global；冻结同一候选 HEAD/tree、测试与 manifest、
  输入文件、当前发布记录、HTTP 根目录五个 DHCP 制品及 Apache/DHCP 服务状态的前像和摘要。
  保留独立 console/OOB 与回滚快照，不使用生产设备、客户地址、凭据或租约。
- 禁用路径：执行经全量证明的正式 load，核对新 parent `schema_version=2`、
  `release_basis.dhcp_status=disabled` 与 canonical `release_id`，且无 `components.dhcp`。
  即使旧的四个 DHCP 输出及 manifest 存在，也不得读作本次发布证据、生成、覆盖、安装或启动 DHCP；
  五项字节与 mtime 应保持前像，`isc-dhcp-server`/容器 `dhcpd` 不得 active。
  Apache、HTTP endpoint、ZTP 静态发布及非 DHCP monitor/VM 检查必须继续成立，
  不得把“没有 DHCP 文件”误当成禁用意图。
- 启用对照：切回显式 `enabled` 并重新正式 load，核对 parent status、DHCP component、
  当前 manifest 和四个输出摘要、服务 listener/接口、HTTP endpoint 与发布身份同代；
  旧 v1 parent 只可按严格 enabled 合同读取，不得解释为 disabled。
  两个模式之间不得沿用前一模式的 release_id 或混合不同代制品。
- 故障与拒绝：在隔离副本分别注入 parent status/release_id 与当前 global 不一致、
  global 输入摘要漂移、禁用记录夹带 DHCP component、启用记录缺 component/输出摘要、
  stale manifest、DHCP 端口占用以及 Apache 检查失败。前五项必须在消费或服务动作前拒绝；
  后两项必须保持服务安全停止或回滚，不得退回另一模式、放松 HTTP/worker/source 证明，
  也不得改写已有 DHCP 文件来制造通过证据。
- 证据与清理：保存脱敏命令、退出码、时间线、模式字段、release/输入/五制品摘要及 mtime、
  Apache/DHCP 服务 PID/argv、switch-collection worker 的 argv（I-028：禁用 DHCP 时 Native 仍启动，`--scope`
  取部署范围）、监听端口、HTTP 可达性与拒绝点；不保存客户数据或原始租约。
  恢复项目、服务、接口、文件及隔离 VM 快照，逐项核对前像。任一服务实测、故障拒绝、
  证据或清理缺失均保持 OPEN/BLOCKED，不得以本机测试 GREEN 代替现场验收。

## TC-REAL-REQ15-P2P-001 — 工作簿选择与旧列布局的真实语料核对

- Case ID：`TC-REAL-REQ15-P2P-001`；对应 REQ-15 / R15-1..16。状态：**NOT RUN / REAL_ENV REQUIRED**。
  合成 direct/workflow 证明排序、链接、无覆盖归档与单份传输，不证明客户工作簿列含义，也不代替 AIR/prod 验证。
- 前置条件：在隔离、可回滚的项目副本中绑定 HEAD/tree、四份治理文件、manifest、loader、producer、
  0915 P2P 与两个现代对照工作簿的真实路径/大小/SHA-256；先核对 `p2p.xlsx` 是否为项目根目录内相对链接。
  不在 live dirty root、生产服务或客户设备上运行生成/部署。保留隔离副本前像及清理清单。
- A/B：旗舰 0915 工作簿只在显式 `--p2p-legacy-columns` 时向 producer 传入一次精确
  `--legacy-columns`；移除开关须在 `OOB Fabric` 表头检测处失败，改成 `--legacy-columnsX` 也须失败。
  不得自动重试、跳过 sheet、推断零行或默认启用旧列。
- C/D：不带开关的 `2026-06-vb-b300`、`2026-07-vb-gb300-staging` 对照分别保持 **1994**、
  **338** 条；stderr 不出现 `WARNING: --legacy-columns 使用固定列`。将任一预期数改动 ±1 应使该断言 RED。
- E/F：对自动表头可成功识别的工作簿，带/不带旧列开关的生成输出须逐字节一致；对自动识别失败且
  fallback 落到错误字段的隔离负例，必须有独立断言 RED 并阻止错误拓扑进入 DOT/AIR。旧项目 A 的
  87 条错位链接与旧项目 B 的 3008 条 `#ERROR!` 不是“legacy 成功”证据。
- 选择/传输：重复验证根目录版本/日期/mtime 裁决、旧版显式钉选、`p2p.xlsx: 旧 -> 新` 变更行、
  非空 canonical 无覆盖归档及摘要、tar/sync 仅含解引用的选中真实工作簿；部署记录同时绑定路径与摘要。
  同版本日期/mtime 全等、坏日期、逃逸链接、缺失 canonical 或无原子无覆盖原语必须在输出发布前拒绝。
- 证据、清理与风险：保存脱敏命令、退出码、行数、stderr、生成制品摘要、所选路径/摘要与负例的阻断点；
  不保存客户工作簿或拓扑正文。销毁隔离生成物、恢复链接/占位文件和权限并核对前像。旧列开关在某些
  客户表上可把显式错误变成看似成功的错误链路，任何负例未阻断或证据不全均保持 OPEN，不得因日期临近放行。
- 旧记录迁移：先在隔离副本保存旧 `schema_version=1` current-release 前像，确认缺少
  `input_sources.p2p` 时手工部署门禁 fail closed；重新运行正式 load 后，确认新记录为 schema 2、
  含显式且与当前 global 绑定的 `dhcp_status`；`input_sources.p2p.path` 是项目根目录真实选中工作簿名
  而非 `p2p.xlsx`、其摘要与真实字节一致，
  且该字段参与 release_id。对两份字节相同但文件名不同的候选重指 canonical，旧记录也必须拒绝；
  不得把旧/新 current-release 混用，也不得以手工改写 release_id 代替重新 load。

## TC-REAL-REQ16-GENERATION-REPORT-001 — 实际发布公钥报告与两文件故障窗口

- Case ID：`TC-REAL-REQ16-GENERATION-REPORT-001`；类型：real-environment / transaction / scenario；
  对应 REQ-16 R16-9。状态：**NOT RUN / REAL_ENV REQUIRED**。本机
  `test_generation_report_contract.py`、`test_generation_report_workflow.py` 与相关 load 事务测试
  只验证隔离合成输入和调用次序，不证明真实 Native/Supervisor 路径、权限、服务状态或断电恢复。
- 风险与目标：报告可能把计划中的空占位、另一项目的链接或过期父 release 说成「本次实际使用」；
  `current-release.json` 与 `generation-report.json` 是**两个独立原子替换，不是一个原子事务**。
  父记录已提交而报告仍缺失/陈旧时，检查器必须拒绝，受管服务不得因普通报告提交失败而启动；
  后续由持有 deployment lock 的**完整** load 重跑重建。报告仅证明本地实际发布的公钥身份，
  **不证明持有私钥、设备已安装该密钥或旧设备密钥已撤销**。
- 前置条件与输入：只有 owner 明确授权后，分别在可回滚的一次性 Ubuntu Native 管理 VM 和
  rootful Docker/Supervisor VM 内执行，使用不含客户秘密的隔离项目、两把不同的有效公钥、
  可观测且可恢复的服务和 VM 快照；真实生产服务/设备不用于故障注入。先绑定同一干净落地树的
  HEAD/tree、manifest、helper、`11-load.py`、setup、测试及 full-proof 身份；逐项保存项目目录、
  `ztp/config/publickey/{laptop,mgmt-server}.pub` 两条**实际发布链接**、各自同名项目根常规公钥叶子、
  `99-output-ztp/{current-release,generation-report}.json` 的路径、链接文字、owner/EUID、mode、
  inode、大小、SHA-256 和服务/PID/监听前像。确认同一运行时内 reporter 使用的 published-dir
  与 setup 发布目录逐字相同；目录属主或 `/var` 路径别名不合合同时 STOP，不能为通过而改权限。
  owner 已裁定：既有有效公钥与 HOME 不一致时拒绝，原有公钥逐字节不动；
  RSA-only 管理服务器 HOME 在 PRE 范围内 fail closed，不读取 RSA 私钥。本案仍须实测
  实际发布链接、两文件故障窗口与 Linux 笔记本/管理服务器角色事实，不得据此宣告验收。
- 正向步骤与预期：在每种后端的隔离项目完成获准的正式 load，再在**同一运行时**用显式
  published-dir 执行 `tools/generation_report.py inspect PROJECT --json`；分别对两条发布链接落到的
  项目公钥叶子用固定 `/usr/bin/ssh-keygen -lf` 独立取得 OpenSSH SHA256 指纹，不读取私钥（REQ16 R16-9）。
  父记录必须是已验证 schema 2，其 release_id 可由既定 release basis 重算；报告只在
  `project/99-output-ztp/generation-report.json`，具有 schema 3、固定 record_type、相同的
  project/release_id/generated_at 与按 laptop、management 排序的两条 type + SSH wire-blob 指纹
  （REQ16 R16-9，`tools/generation_report.py::build_report`）。
  Native 管理服务器且项目没有电脑公钥（`laptop.pub` 缺失或 0 字节、没有 laptop 发布链接）时报告只有
  management 一条（R-035/P053，v3.1.6 WP-NS2，指导 :811；`tools/generation_report.py::build_report`），
  另见 `TC-REAL-NS2-NATIVE-NO-LAPTOP-001`；Supervisor/Docker 仍为两条。
  检查器成功输出必须与报告记录一致；项目根旧 ad-hoc schema-2 同名文件保持逐字节不变
  （`tools/generation_report.py::inspect_generation_report`）。
  独立 macOS/config-only 与 `--dry-run` 隔离对照不得声称或生成两把实际管理/笔记本公钥报告
  （`DAY0-Prepare/11-load.py::main` 只在本机服务、非 dry-run 时准备报告）。
- 拒绝、故障注入与重复执行：只在可回滚 VM/项目副本中分别制造空管理公钥占位、跨项目/错角色/
  回弹的发布链接、单把公钥轮换、父 release 身份改变、缺失或畸形/未知版本报告、symlink/FIFO/
  hardlink 目的地；检查器须非零，不能回退读项目根 ad-hoc 文件，外部哨兵不变。分别在报告
  stage 前、**父 commit 后报告 commit 前**、报告 replace 与目录 fsync 失败处注入中断/故障；
  保存每个 checkpoint 的父/报告前后身份和服务状态。父已提交而报告缺失/旧代的窗口必须
  fail closed，不能宣称两文件同时回滚；普通提交失败须保持服务安全停止。修复输入后完整持锁
  重跑，报告与父记录、当前发布公钥重新收敛；重复运行不得复制私钥或替换无关文件。
- 证据、清理与风险：在 0700 私有证据目录保存脱敏 argv、退出码、时间线、OS/backend/EUID、
  HEAD/tree、manifest/full-proof、链接文字与 stat、文件 SHA、两个独立公钥指纹、checkpoint、
  deployment-lock 身份、服务 PID/监听状态和恢复前后比对；原始报告/负例制品若必须留存则 0600
  且只在受控证据域，不回传原始 JSON、公钥行、客户配置或任何私钥字节。恢复一次性 VM 快照和
  测试服务，逐项核对前像；不删除/覆盖真实健康密钥，也不以人工写报告代替正式 load。
  公钥指纹、项目名、release_id、时间是可经 HTTP 暴露的运维元数据，需实测访问边界并按 owner
  的披露策略处置；任一后端未测、故障拒绝或清理证据缺失均保持 OPEN/BLOCKED。

## TC-REAL-NS2-NATIVE-NO-LAPTOP-001 — Native 管理服务器没有电脑公钥时只发布管理服务器公钥

- 类型：real-environment / workflow。对应需求：R-035（问题 P053），v3.1.6 WP-NS2（指导 :727-:820，卡见指导 8.21.E2 :2458）。
- 自动化：`test_cases/test_ssh_key_preparation_contract.py` 的 `NativeLaptopOptionalLoadContract`、
  `NativeDelegatedSetupContract`，`test_cases/test_ssh_key_preparation_workflow.py` 的
  `NativeNoLaptopKeyLifecycleWorkflow`，`test_cases/test_generation_report_contract.py` 的 `test_native_*`、
  `test_cli_accepts_an_independent_single_management_report_only_without_a_laptop`、
  `test_policy_false_never_accepts_a_single_management_record`，`test_cases/test_generation_report_workflow.py` 的
  `NativeNoLaptopLoadMainWorkflow` 与 `test_native_no_laptop_http_source_gate_and_probes_name_only_management`。
  自动化用假 systemd backend、一次性公钥对和私有目录，未以 root 运行、未起真实服务或设备，不得当作真机证据。
- 状态：**NOT RUN / REAL_ENV REQUIRED**。
- 前置条件：由 owner 或授权现场人员执行，验证 AI 只读（指导 :1713）。获准的一次性 Ubuntu 24.04 Native 管理 VM
  与隔离测试项目，不服务真实交换机；项目 `laptop.pub` 为 0 字节或不存在，管理服务器公钥对合格；VM 快照可回退。
  记录四个公钥目录、项目公钥叶子、`99-output-ztp/{current-release,generation-report}.json` 的链接文字、inode、
  SHA-256 前像；只取公钥指纹，不读私钥、不遍历真实 HOME（指导 :2458）。
- 步骤与预期：
  1. 执行正式 load：load 打印 `[KEY] 本项目没有电脑公钥 laptop.pub：本次只发布管理服务器公钥；…` 后继续；setup
     子进程的 `HTTP_SETUP_KEY_MODE` 是 `server-delegated-native`，strict 第 1 步把缺失或 0 字节的 laptop.pub 记为警告
     （R-035，指导 :743-:764；`11-load.py::main` 先选定 backend 再判 Native 管理角色，`11-load.py::run` 设模式值）。
  2. 四个公钥目录只有 `mgmt-server.pub` 链接；`tools/generation_report.py inspect PROJECT --json` 只有 management
     一条，指纹等于 `/usr/bin/ssh-keygen -lf` 对管理服务器公钥的独立结果（指导 :766-:770）。
  3. 同一棵树上，ZTP bootstrap 的 `PUBKEY_PATHS` 只有 management；IB initial-setup 与 UFM 读公钥目录只得到
     management、没有错误；HTTP 发布探测不访问 laptop 的 URL（HEAD 只证明可达，指导 :794-:795）。
  4. 放入有效且与管理服务器不同的电脑公钥并重跑 load：四个目录恢复 laptop 链接，报告两条；再跑一次不改变链接
     （指导 :790-:792、:809）。本项目已有成功 load 的 A 时，这次重跑先检查 A 的公钥报告
     （`11-load.py::prepare_runtime_rollback_receipt`），记录这一步的实际结果（WP-NS2 落地报告待决点）。
  5. 反向：非空但畸形、只有空白、与管理服务器同 blob 的 laptop.pub，坏的其它 *.pub，坏的管理 marker 或占位，
     都按原错误失败、零发布；目录里链接文字不是 activate-project 目标的 laptop.pub 链接保留并打印 WARN
     （指导 :751-:752、:766、:771）。
  6. 打包与同步：`tools/_package_common.py::managed_pubkey_paths` 排除运行时管理 key，远端保留原 key
     （指导 :797、:2458）。
- 证据：脱敏 argv、exit code、四个目录的链接文字与 stat、报告的指纹字段、两把公钥的独立指纹、设备侧
  authorized_keys 的指纹摘要。设备上原有的 authorized_keys 不被本次删除：提示只说本次发布了哪把公钥，
  不是设备只接受这一把（指导 :755、:1661）。
- 故障注入与清理：管理 key 坏 → load 失败、零发布；报告提交失败 → 主错误与次错误都在输出，服务保持停止
  （指导 :796）。只恢复本卡自己的 VM 快照与项目副本；失败时 HOLD 交现场，不删真实健康 key。
- 风险：错误公钥、半发布、权限、设备失联；只在一次性 VM 执行。

## TC-REAL-REQ16-HOST-ROLE-001 — Linux 工作站、管理服务器与 Service IP 暂缺

- Case ID：`TC-REAL-REQ16-HOST-ROLE-001`；类型：real-environment / role / workflow；
  对应 REQ-16 R16-1。状态：**NOT RUN / REAL_ENV REQUIRED**。现有 Ubuntu 24.04
  Docker 合成 HOME 探针和 direct/workflow 测试不是物理角色或真实部署证明；本案与
  `TC-REAL-REQ16-GENERATION-REPORT-001` 互相不能替代。
- 前置条件：仅在 owner 授权的可回滚一次性 Ubuntu 24.04 工作站 VM、Native 管理 VM、
  rootful Docker/Supervisor VM 中执行，分别绑定干净最终 HEAD/tree、manifest、CLI help、
  exact full-proof 状态、OS/backend/EUID、声明角色、Service IP/接口计划、deployment lock
  和 VM 快照。使用两个独立合成 Ed25519 key pair 与 0700 一次性 HOME/项目；观察者不打开
  私钥，旧真实公钥只可 stat，绝不当 fixture 读取、写入或复制。不得碰生产主机或真实 cron。
- 拒绝 N1：Linux 上 `11-load.py` 与 standalone `01-a-setup.py --create` 的缺失、无效及
  与 delegated context 冲突的角色必须在合成公钥、模板、发布链接、Monitor、服务写入前
  非零停止；记录明确角色错误而非无关配置错误。逐项比对合成叶子字节与 inode/mode/mtime、
  服务 PID/监听和锁前后像；把 Linux OS 单独当 server 的旧行为作为应被拒绝的反例。
- 工作站 W1：在明确支持的隔离 Linux 工作站范围内声明 workstation，完成配置准备且只从
  该合成 HOME 准备 `laptop.pub`，不读取或创建管理服务器 HOME 公钥、不委托 server setup、
  不启动 Apache/DHCP/Monitor。若实际平台范围不支持完整 Linux workstation load，必须
  记录早期明确拒绝，W1 保持 NOT RUN/OPEN，不得把拒绝算作正向通过。
- 服务器 S1：Native 管理 VM 显式声明 management-server，即使配置的 Service IP 暂不可用，
  仍以 server 角色准备合成管理公钥并委托持锁 setup，保留项目原有独立笔记本公钥；服务
  就绪门禁安全停止。恢复隔离网络后按同一角色完整重跑。分别测新公钥和已有有效公钥；
  冲突公钥必须原样保留且拒绝，不能降格成 workstation。
- Docker D1：受管 `deploy.sh` → `hostctl.py` → 容器 `11-load.py` 的真实子命令必须固定携带
  management-server 角色，不从环境变量或宿主 HOME 猜测；Supervisor 的 root identity
  配对与公钥证明保持原有合同，容器 load 不生成 SSH 私钥。删除子命令角色参数须使测试失败。
- 故障、证据和清理：分别注入角色缺失/冲突、公钥冲突与服务 IP 暂缺；保存脱敏 argv、退出码、
  时间线、独立合成公钥指纹、安全 stat/SHA、服务 PID/监听、网络状态、锁和快照恢复回执。
  只修角色声明或隔离网络后持锁重试，验证无重复 append 或无关覆盖。恢复 VM 快照并逐项核对
  前像；任一 N1/W1/S1/D1 帧未测、失败或恢复证据不足时本案保持 OPEN。

## TC-REAL-REQ19-INFRA-LOG-RECOVERY-001 — 项目日志恢复与跨设备迁移边界

- Case ID：`TC-REAL-REQ19-INFRA-LOG-RECOVERY-001`；类型：real-environment / transaction / disaster-recovery / scenario；对应 REQ-19 R19-2、R19-2a、R19-3、R19-3a、R19-4、R19-5、R19-7a。状态：**BLOCKED / NOT RUN / REAL_ENV REQUIRED**。本机 `test_cases.test_req19_infra_log_contract` direct 与 `test_cases.test_req19_infra_log_workflow` 多真实脚本 workflow 是自动化先决，不能代替真实文件系统、断电和现场日志归属见证；本卡迄今未运行。旧聚合只读盘点记录的是实现前 `infra/logs` 存量，不是本卡的恢复或跨设备验收。
- 风险与目标：`infra/logs` 的真实目录迁移跨越 `01-a-setup.py`、`infra-setup.sh`、`check_infra.py`、`deploy_infra.py` 的写者/读者边界。掉电、目标重名、恢复凭据损坏或跨设备硬链接失败可能造成日志丢失、重复归属，或将旧项目日志标成新项目。目标是证明失败时原目录与可核验恢复证据仍在，不覆盖已有目标；只有完整迁移后才可宣称项目归属。
- 前置条件与输入：仅在 owner 另行书面授权的一次性、隔离、可回滚 Ubuntu Native 管理 VM 与无客户数据的两个合成项目上执行；若拟支持 Docker/独立挂载卷，须对该实际后端另取证。先绑定干净候选 HEAD/tree、manifest、测试与正式验证证明、OS/文件系统/挂载身份、EUID、deployment lock、服务/写者 PID、VM 快照和恢复责任人。`infra/logs` 初始为含顶层及嵌套普通文件的真实目录，目标 `<项目>/99-output-infra` 仅含模板 `.gitkeep`；另准备含已知不同 SHA-256 的目标重名负例。两个项目、源目录与项目输出目录的路径、`st_dev`/inode/mode/owner 及脱敏文件清单先独立记录。整个读—迁—校验—重指窗口须停止其它日志写者；不能在生产、live 项目、客户设备或真实 cron 上故障注入。
- 同设备正向：在源与目标 `st_dev` 相同的隔离卷上，先允许无项目的 `infra-setup.sh` 写入真实 `infra/logs`；随后执行获准的 setup/load。核对 `.logs-migration.json` 在首次文件转移前已持久发布，清单和源身份与前像一致；完成后 `infra/logs` 为词法与解析目标都指向当前项目真实 `99-output-infra` 的规范链接，目标各文件大小/SHA-256 等于独立前像，原目录备份 `.logs-migration-source` 与凭据按提交阶段安全结清。`check_infra.py` 的 `log.file=logs/<basename>` 保留词法路径，同时 `log.owner.project` 绑定项目；`deploy_infra.py` 写入本项目。切到第二项目后旧日志仍只在第一项目、绝不移动或重归属。
- 故障与恢复：只在 VM 快照副本上，于凭据发布前后、首个/第二个文件转移、目录改名后建链前、建链后 manifest 提交前，以及 `finalizing` 清理期间分别注入进程中断/断电并冷启动。每个 checkpoint 保存退出码、时间线、`infra/logs` 类型、`.logs-migration.json` 与 `.logs-migration-source` 的身份/内容摘要、两侧逐文件 SHA-256、manifest 和服务前后像。待决凭据或孤儿 `.logs-migration.*` 存在时写者与采集者须 fail closed；恢复或重试须按绑定项目身份进行，不覆盖目标、不把未核验副本删除；无法自动恢复时保留原目录和证据、停止操作并交 owner 判定。重名、链接/特殊源对象、悬空/外部日志链接、凭据不符及恢复路径竞争均须在越界写入前拒绝；unsetup 不得掩盖待决迁移。
- 支持范围裁定：2026-10-07 owner 明确要求 **限定同文件系统、跨设备明确拒绝**。该裁定只限定真实目录迁移，不改变规范链接重指不移动旧项目内容的合同，不授权真实挂载、VM 或生产操作。本地 direct/workflow 验证源根、源父目录、目标根与两侧嵌套对象的设备身份；跨设备必须在凭据发布和首次转移之前以明确 `EXDEV` 拒绝，空源目录也拒绝，不产生新迁移凭据、备份或已提交项目链接，源字节及 inode 保留。拒绝后项目前写者与采集者仍可使用真实日志根并报告未归属。已存在的中断迁移凭据不能删除或绕过，恢复和清理仍须依绑定身份及原合同进行。
- 跨设备边界：在同一隔离 VM 的两个真实挂载文件系统上证明源与 `99-output-infra` 的 `st_dev` 不同，验证上述 fail closed 拒绝及源保留；不得用 mock 出的 `EXDEV` 或设备身份代替真实现场证据。本卡仍为 BLOCKED / NOT RUN / REAL_ENV REQUIRED，未运行。记录真实 errno、源与目标清单/SHA-256、凭据和链接状态，重试不得覆盖或误归属。跨设备正向迁移不在裁定后的支持范围内，拒绝证据不得称作跨设备正向成功；同设备断电恢复仍需按前述授权另行执行，不能手工复制、删凭据或以禁用错误掩盖缺口。
- 证据、清理与风险：在私有 0700 证据目录保存脱敏 argv、退出码、时间线、HEAD/tree/manifest/proof、`st_dev`/inode/mode/owner、链接词法及解析目标、receipt 阶段、文件名与大小/SHA-256、服务/写者静默证明、快照恢复回执；不回传日志正文、客户配置或凭据。仅恢复隔离 VM 快照与合成项目，逐项核对目录、服务、挂载和链接前像；证据未充分封存前不得删除残留源或目标。任一同设备故障窗口、跨设备结果、项目归属、清理或 owner 授权缺失，均保持 **BLOCKED / NOT RUN / REAL_ENV REQUIRED**，不授权 AIR/prod 发布。

- pending 备份 rename-back 的父文件系统补充（**NOT RUN / REAL_ENV REQUIRED**）：在上述另行
  授权的一次性 VM 快照中保留原 receipt、备份(dev/inode/字节)和规范日志链接，再改变实际
  `infra/logs` 父目录所在文件系统；冷恢复与真实 manifest 失败后的进程内 rollback 都必须在
  删除链接或尝试 rename-back 前明确 EXDEV，
  原链接 inode/词法目标、备份和 receipt 不变。待决证据仍阻断 deploy writer/check collector，
  不把“链接仍可达”解释为允许新写入或已完成迁移。返回原受支持同文件系统后按原恢复合同
  重试；已提交 finalizing 的清理分流不改作回滚，也不加跨设备复制兜底。仅注入 st_dev/EXDEV
  的本地 direct 和真实 setup→deploy/check 流程不代替真实挂载或掉电；既有场景无省略/合并，
  无新增风险接受确认人、真实挂载/服务操作授权或发布证明。

## TC-REAL-ISSUE-0001 — Cumulus 14 角色 DNS/NTP VRF 真机验证

- Case ID：`TC-REAL-ISSUE-0001`；类型：real-environment / scenario；对应缺陷：ISSUE-0001；
  自动化：`test_cases.test_v2_generation_flow.V2GenerationWorkflowTests.test_issue0001_all_fourteen_roles_honor_independent_dns_and_ntp_vrfs`
  与 `test_issue0001_global_to_render_missing_vrf_falls_back_to_mgmt`；适用平台：隔离 Cumulus
  实验交换机及管理 VM。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 风险与目标：模板可能在 YAML 层显示正确 `vrf`，但实际 DNS 查询或 NTP 同步走错 VRF。
  本机 direct/workflow 的 14 角色渲染不能代替设备数据面验证。
- 前置条件：owner 批准的可回滚隔离项目；至少一台可分别承载典型普通角色、原硬编码角色和
  `oobofoob` 动态角色的实验设备，独立 console/OOB；可区分的 DNS 与 NTP 服务端点及 `mgmt`、
  `DNS-CONTROL`、`NTP-CONTROL` 测试 VRF。冻结 candidate HEAD/tree、global、CSV、manifest、
  生成 YAML 与设备前像 SHA-256；不使用生产地址、凭据或服务。
- 步骤与预期：用显式非 `mgmt` 的 DNS/NTP VRF 做正式隔离 load，核对 14 角色生成 YAML
  的每个 DNS server VRF 和 NTP 顶层 VRF；在代表设备上观测真实 DNS 查询和 NTP 同步均从
  指定 VRF 出口到达对应测试端点。随后在隔离副本移除两项 global VRF，重新生成并验证
  14 角色均退回 `mgmt`，代表设备的真实流量亦转回 `mgmt`。两次运行都核对 Docker、
  管理接口及租户 VRF 未被 ISSUE-0001 意外改写；错误或不可观测必须保持 BLOCKED。
- 故障注入、证据与清理：在隔离设备断开目标 VRF 路由，确认 DNS/NTP 不会静默从其他 VRF
  成功；保存脱敏命令、退出码、路由/接口/抓包计数、服务端接收记录、生成配置摘要和回滚
  时间线，不保存客户拓扑或凭据。恢复配置、测试服务与设备快照并核对前像。真实设备
  运行、故障拒绝或清理任一缺失时不得把本机 GREEN 误称为真机验收。

## TC-REAL-R22-DHCP-C2-TRANSACTION-001 — C1 私有候选至父 release 提交

- Case ID：`TC-REAL-R22-DHCP-C2-TRANSACTION-001`；类型：real-environment / transaction / service；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。自动先决为 `test_cases.test_load_release_transaction` 的 C1 私有候选、C2 拒绝、发布失败和旧 inode 回滚 direct，以及 `test_cases.test_dhcp_optional_workflow`、`test_cases.test_dhcp_switch_scope_preservation_workflow` 多脚本 GREEN；本机结果不是本卡 PASS。
- 前置条件：仅在 owner 明确批准的可丢弃管理 VM 与隔离项目副本执行；冻结 HEAD/tree、manifest、正式 full proof、C1/C2 源码与测试 SHA，保存五个受管输出、父 release、当前服务/监听/租约的 dev/ino/mode/mtime/SHA 前像和可恢复快照。非协作同 UID 写者须在整个窗口静默；不得触及真实 `/etc/dhcp`、客户项目或线上服务。
- 步骤与预期：先验证健康 A 父 release 可激活；将合法 subnet 输入改为 B，执行真实 `11-load.py`→`c1-generate_dhcp.py`→`90-c2-generate_configs.py`。在 C1 完成、C2 前注入受控拒绝，五个公开输出及 A 父 release 内容、inode、mtime 均应保持不变，B 只能在私有 0700 候选中，服务仍保持原健康态。再次运行正常链，检查五个 B 输出与新父 release、实际 Native `/etc/dhcp` 安装及 `dhcpd -t` 对齐；分别注入 C2 失败、DHCP 第 2 个文件替换失败、父 release 验证失败，逐项证明 A 的原 inode/字节恢复、无混代 manifest、私有候选清理且未启动半成品服务。
- 证据、清理与风险：保存脱敏精确 argv/exit、锁与写者静默见证、C1/C2/父 release 时间线、五文件和候选目录前后身份/SHA、服务与监听前后像、注入点、回滚日志；按 VM 快照恢复并逐项核对 A。若需触碰真实服务、缺独立快照/正式证明/写者静默、未实际验证 Native 安装，保持 OPEN，不能以本机测试代替真机证据。

## TC-REAL-DHCP-PUBLISH-REBOUND-001 — DHCP 候选发布目录改绑

- Case ID：`TC-REAL-DHCP-PUBLISH-REBOUND-001`；类型：real-environment / transaction / race；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。本机先决测试为 `test_cases.test_dhcp_switch_scope_preservation` 的父目录改绑 direct 与真实生成流程用例，以及 `test_cases.test_dhcp_switch_scope_preservation_workflow`；其 GREEN 不等于本卡通过。
- 前置条件：仅在 owner 批准的可丢弃 Ubuntu 24.04 管理 VM 和隔离 DHCP 项目副本中运行，先冻结 HEAD/tree、manifest、全量证明、项目/输出目录及服务的前像、真实写者静默窗口和快照。两个目录必须是单独的私有 0700 测试目录，攻击者同 UID 只操作本案副本，不碰 `/etc/dhcp`、服务或真实项目。
- 步骤与预期：分别在持有输出父目录描述符后、分配 stage 前，候选 stage 已写入而发布前，以及第一次 replace 期间，把项目 DHCP 输出父目录移到隔离名字并将原路径改绑至另一个私有目录；后者预置同名 stage 和带独立哈希的外部哨兵。正式生成应非零拒绝；分配前改绑不得在外部目录留下空 stage；外部哨兵字节/inode 不变，已移走目录的旧输出保持可恢复，回滚和 stage 清理只触碰持有的目录描述符，不通过改绑路径清除外部对象。正常无竞态运行的 conf/hosts/manifest 则须保持事务一致和原有 mode。stage 内容写入仍使用路径，故没有可核验的真实写者静默时不得把此卡视为同 UID 任意竞态免疫。
- 证据与清理：保存脱敏 argv、注入时序、退出码、父目录及 stage/目标的 dev/ino/模式/SHA、服务 PID/监听前后像、回滚和目录清理记录。恢复 VM 快照并逐项核对哨兵与原始 DHCP 前像；任何中途写入外部目录、混代 manifest、无法证明写者静默/恢复或未实测状态均保持 OPEN，绝不用于真实 DHCP 切换。

## TC-REAL-DHCP-INVENTORY-REBOUND-001 — DHCP 运行时盘点发布目录改绑

- Case ID：`TC-REAL-DHCP-INVENTORY-REBOUND-001`；类型：real-environment / transaction / same-UID race；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。自动先决为 `test_cases.test_dhcp_runtime_reassignment` direct、`test_cases.test_full_flow_integration` workflow 与 manifest 绑定；本机 GREEN 不构成真机通过。
- 前置条件：只在 owner 批准的可丢弃 Ubuntu 24.04 管理 VM、私有 0700 项目副本及隔离输出目录执行；冻结 HEAD/tree、父目录与盘点 JSON 的 dev/ino/mode/SHA、服务/进程前像和快照，确认其他同 UID 写者全程静默。不得写 `/var/lib/dhcp`、真实项目或服务目录，不得把测试输出放到 Web 发布路径。
- 步骤与预期：在写盘点暂存文件后、原子替换前改绑可见输出父目录；外部目录预置同名暂存和目标哨兵。真实 `ztp/tools/dhcp_runtime_inventory.py --output` 应非零拒绝，外部哨兵字节/inode 不变，已移走目录的旧盘点可恢复，失败暂存与备份不得遗留或逃逸至改绑目录；无竞态正例须发布合法 JSON、0644 mode 并清除暂存。记录 argv/exit、注入时序、目录和文件身份、前后 SHA 与独立写者静默见证。结束后用快照恢复并逐项核对；无静默见证、外部写入、旧目标不可恢复或未实测均保持 OPEN。

## TC-REAL-NVOS-CVT-REBOUND-001 — P2P CVT 验证工作簿发布目录改绑

- Case ID：`TC-REAL-NVOS-CVT-REBOUND-001`；类型：real-environment / generated-evidence / same-UID race；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。自动先决为 `test_cases.test_topology_consistency` direct 与 `topology_inventory_and_lldp_identity` 多脚本 workflow；本机定向 GREEN 不构成真机验收。
- 前置条件：只在 owner 批准的可丢弃 Ubuntu 24.04 VM、私有 0700 项目副本与隔离输出目录执行。记录 HEAD/tree、输入 P2P 与输出目录 dev/ino/mode/SHA、原工作簿及 `.bak` 前像、其他同 UID 写者静默见证与可恢复快照；不得触碰 live 项目、服务发布目录、真实设备或生产数据。
- 步骤与预期：用真实 `p2p-to-validation.py` 生成可解析 CVT；在暂存后、发布原子替换前，将原输出父目录移走并把可见名称改绑到预置同名暂存/目标哨兵的外部私有目录。脚本必须非零拒绝，外部哨兵字节和 inode 不变，原目录中的旧 CVT 与备份可恢复；无竞态正例须保持旧字节于 `.bak` 并发布与输入对应的新 CVT。保存脱敏 argv/exit、注入时序、前后 SHA/身份、回滚与清理记录；恢复快照并核对。若外部写入、旧目标丢失、缺静默见证或未实测，保持 OPEN；不宣称对任意不合作同 UID 写者免疫。

## TC-REAL-DOWNLOAD-ARCHIVE-REBOUND-001 — 项目下载归档发布目录改绑

- Case ID：`TC-REAL-DOWNLOAD-ARCHIVE-REBOUND-001`；类型：real-environment / packaging / same-UID race；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。本机先决为 `test_cases.test_download_cli_contract` 与 `test_cases.test_upload_package_contract` 的父目录改绑、stage 替换及并发无覆盖 direct，和 `package_sync_load` 多脚本 workflow；本机 GREEN 不构成管理服务器验收。
- 前置条件：只在 owner 批准的可丢弃 Ubuntu 24.04 VM 与私有 0700 项目副本运行，指定待打包 DAY0 副本及位于其外的两个私有输出目录；先记录最终整树 HEAD/tree、测试证明、输入、输出父目录、同名目标与外部哨兵的 dev/ino/mode/SHA、卷快照及同 UID 写者静默见证。不得写 `/var/www/html`、真实客户项目或生产下载目录。
- 步骤与预期：分别在归档校验之后、发布之前改绑可见父目录，并在外部目录预置同名 stage/目标哨兵；另在保持父目录不变时替换暂存 inode、并发创建无 `--force` 的最终目标。`tar-for-download.py` 的项目及 `--all-day0` 模式、`--full-workspace` 和共享上传包入口分别执行，均须非零拒绝，外部和并发目标字节/inode 不变，不能打印假 `[OK]`；无竞态正例须产出可重新打开的 tar.gz、准确 mode（项目下载 0644、共享包 0600）与摘要，`--force` 仅替换受控同目录普通文件。共享上传包仍须独立通过正式全量证明门禁；本卡不授权实际上传或部署。
- 证据、清理与风险：保存脱敏 argv/exit、注入时序、父目录及 stage/目标身份、归档摘要、源数据前像、恢复与快照核对；仅清理本卡隔离目录。若缺 writer 静默、外部哨兵变化、归档身份或恢复证据不全，则保持 OPEN。此实现持有目录/暂存描述符并在发布前重验，不宣称抵抗任意不合作的同 UID 写者在最后一次重验和发布之间的竞态。

## TC-REAL-IB-INFO-LINK-REBOUND-001 — IB 分析输入链接的发布目录改绑

- Case ID：`TC-REAL-IB-INFO-LINK-REBOUND-001`；类型：real-environment / input-provenance / same-UID race；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。自动先决为 `test_cases.test_ib_analysis_domain.IbInfoLinkPublicationTests` 和 `offline_network_analysis` 多脚本 workflow；隔离本机测试通过不能证明真实分析目录与服务写者边界。
- 前置条件：只在 owner 授权的可丢弃 Ubuntu 24.04 VM、私有 0700 项目副本和独立输出目录执行；先保存 HEAD/tree、manifest/full-proof、ib-info 来源与旧绝对链接、输出目录/哨兵 dev/ino/mode/SHA、服务/分析进程状态、同 UID 写者静默见证及快照。不得碰真实项目的 `99-output-p2p`、客户 IB 快照或生产设备。
- 步骤与预期：用真实 `tools/ibdiagnet-analyze-tool/analyze.py` 对隔离 ib-info 源做正常发现，旧绝对链接须转成同源相对链接，新输入须创建正确相对链接；然后在暂存链接建立后、替换旧链接前，把可见输出目录移走并改绑到含同名暂存/目标哨兵的外部私有目录。应非零拒绝，外部哨兵字节/inode 保持不变，已移走目录的旧输入仍可辨认/恢复；不得把被改绑的路径展示为成功来源。记录精确 argv/exit、链接文字、源与目标的身份和摘要、目录重绑时序、前后服务状态及回滚。
- 清理与风险：恢复 VM 快照并逐项核对前像，只清理本案隔离目录。此实现将链接创建/替换约束在持有的输出目录描述符并重验可见目录；它不保证最后一次核验与发布之间面对任意不合作同 UID 写者的原子隔离。缺 writer 静默、外部哨兵变化、旧链接无法恢复或未真机执行时保持 OPEN。

## TC-REAL-REQ7-IB-LOCAL-SOURCE-001 — 本地 IB 拓扑报告逐字节见证（不授予 cycle 资格）

- Case ID：`TC-REAL-REQ7-IB-LOCAL-SOURCE-001`；类型：real-environment / integration / input-provenance；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。本机自动化先决为 `test_cases.test_req7_ib_provenance` 与 `test_cases.test_req7_ib_provenance_workflow` 的 direct/workflow GREEN；这些本地结果不代替真实 IB 输入见证。
- 前置条件：只用 owner 许可的隔离 0700 stage 和经脱敏的真实 09:15 P2P、inventory、port map、splitter、profile 与 iblinkinfo 输入，或可丢弃 Ubuntu 24.04 Docker/VM 中的授权副本。先记录输入来源、权限、dev/ino/size/SHA、操作者、工具版本、候选 HEAD/tree、manifest/full-proof 状态及同 UID 写者静默窗口；不得写 live 项目、生产 UFM、真实 crontab 或管理服务器。
- 步骤与预期：真实转换器产生 CVT 和六源 provenance，真实 IB validator 产生报告和侧车。每次仅改变 P2P、CVT、iblinkinfo 或 profile 中一项的字节并恢复原 mtime，本地见证必须 fail closed；恢复前像后通过。
- 证据、清理与风险：保存脱敏精确 argv/exit、输入/输出及侧车 SHA、负例拒绝、权限、前后目录清单和独立回滚核验；只清理该私有 stage 或恢复 VM 快照。若缺真实授权输入、writer 静默、前像/回滚证据、或有任何 live/生产副作用，保持 OPEN。此卡只证明本地报告边界，绝不证明受保护 collection cycle。

## TC-IBSW3-SCP-SOURCE-CONTENT-20261020 — NOT RUN

- 类型/需求/平台：SCP 来源/接收端内容边界，management-server/Linux/NVOS；真实环境 NOT RUN，未授予真实 SSH、包源或设备操作权限。
- 历史来源库阶段仅落来源/receiver，非空载荷和源端 preflight HOLD、CLI HTTP-only；该阶段收据不追认为后续 native 组证明。同批 native 组落地后的固定 OS/BIOS/CPLD 路径另按下列现场案例验收。独立 direct、真实跨脚本及 helper/PTY 配合私有命令都不等于真实 SSH/安装。
- 前置：另获精确维护授权、可信独立核验的源指纹、获准原包和必要备份、真实原件/请求绑定及持久化/ACK 实现验收完成；不可用任意字典、同大小、格式正确摘要或旧报告授权。无需系统 host-key 文件读取来证明物理本机，不扩大第三方仓库支持。
- 现场保留：正常三组件、等长错误内容、缺摘要、CPLD 第二包失败零 NV、源/原件漂移、可靠记录或关键清理失败、OS 下载后确认前中断与冷恢复。HTTP 原无包摘要合同不追认为有 SHA 保证；现场和真实断电均不可由模拟或 SIGKILL 代替。
- 证据：精确源码/测试/manifest、Python/平台、原请求与包原件身份、完整日志/退出码、关键 fsync/close 和 ACK 顺序。不得持久化口令、token 或私钥。
- 清理/风险：只清理本轮确认持有的测试对象；FAIL/UNKNOWN 保留请求/原件和人工检查记录，零自动重试/刷新基线/接管。远端已派发写入、同 UID/root 并发与 helper 返回后换包风险仍须单独验证；无新增风险接受人，不能报告已可用。


### TC-IBSW3-LOCAL-PACKAGE-COMPANION-20261020 — NOT RUN

- Scope: actual management-server/NVOS parent/child originals, source companion,
  source drift and reliable native download/ACK boundaries. Local DATA tests
  do not grant SCP execution or stand in for real devices or power-loss tests.
- Preconditions: separate precise maintenance authorization, independently
  approved source host-key pin/original packages, backup and rollback owner;
  the exact native request/dispatch/ACK implementation must be reviewed and
  separately qualified on the field deployment; local candidate evidence is not
  a real-environment acceptance or permission.
- Retain normal flow, commit boundaries, interruption/cold recovery, both CPLD
  packages, source drift, fsync/critical-close failure and safe post-failure state.
  No risk-based omission or new residual-risk acceptance is asserted here.
- Evidence: exact HEAD/tree/dirty, source/test/manifest and runtime identities,
  original requests/FD identities, complete logs/exit/END and sync/close/ACK order;
  never store passwords, tokens or private keys. Only clean proven-owned objects;
  retain UNKNOWN originals and do not retry numeric descriptors or reset state.
- Status: NOT RUN. No real SSH/device/Cloud, full proof or publication authorized.


### SCP declaration-only supplement — NOT RUN

Historical declaration-only source epoch: the renderer/request graph admitted lexical SCP, but actual source
preflight, native SCP dispatch, content verification and real manager ACK
remain unimplemented/HOLD. OS/BIOS/CPLD private Bash+EOF/no-wire exit64 is
local negative evidence only, not a successful SCP transfer or device test.
The existing TC-IBSW3-SCP-SOURCE-CONTENT-20261020 prerequisites, normal/commit/
interruption/cold-recovery cases, retained failure evidence and cleanup rules
remain required. No new real SSH/device/source permissions or risk waivers;
That epoch's CLI remained HTTP-only; REAL_ENV stays NOT RUN and ordinary release
gates are unchanged. This is not a current native-group implementation verdict.


### SCP original-request companion supplement — NOT RUN

Existing TC-IBSW3-SCP-SOURCE-CONTENT-20261020 and
TC-IBSW3-LOCAL-PACKAGE-COMPANION-20261020 maintenance authorization, independently
approved source pin/packages, backup and rollback prerequisites remain mandatory.
Retain normal/commit/interruption/cold recovery, both CPLD sources, source/request
drift, required fsync/critical-close failure and safe retained UNKNOWN scenarios.
Evidence must bind original parent/child owners, five request/runner originals,
full logs/exit and real native download/ACK order; never store secrets. Clean only
proven-owned test objects; retain failures, no unknown-FD retry, source-baseline
refresh, reset or adoption. No cases waived or new residual-risk acceptance.
Local dual-source DATA PASS is not SCP/device/firmware/power-loss/ACK proof.
At that DATA-only epoch CLI was HTTP-only and native was HOLD. REAL_ENV NOT RUN;
ordinary release gates are unchanged; no historical PASS is promoted to a later epoch.

## TC-IBSW3-NATIVE-SCP-LIFECYCLE-20261020 — NOT RUN

- 名称/类型/对应需求：固定 OS、BIOS、CPLD 的 native SCP 来源、下载、可靠记录与故障保留；integration / scenario / real-environment。适用 management-server/Linux/NVOS；真实 SSH、SCP、设备安装、断电及现场验收全部 NOT RUN。
- 风险与目标：只准固定原 parent/native child/包原件/request/schema 2 同 lease 链；源预检或 public DATA 不签发安装许可，非空 public `launch_payload` 及 public `preflight_source` 仍 HOLD。不能把内容摘要、状态字典、旧 ACK 或命令 exit 0 当作完成。
- 前置与权限：另获精确设备/管理服务器维护授权、维护窗口、原备份及回滚负责人、受保护项目 CSV/global 与已批准原包；独立核准源端 endpoint/key 和目标 known_hosts 原件。源信任首次 pin 后不换代、不 TOFU、不自动刷新；source 与 switch 凭据分离且不落日志/argv/env/脚本。无需新增读取系统 host-key 或私钥的权限。
- 输入与初态：默认 HTTP；交互未指定方式时回车或 15 秒超时选 HTTP，可显式 SCP，HTTPS/local 拒绝且无自动 fallback。操作者须确认获准本地原包与源端实际读取路径对应；needed 包 once-hash/同原件及接收端路径、大小、SHA 绑定不证明物理本机、数字签名或第三方源的通用真实性，不追认旧 HTTP 摘要保证。FAIL/UNKNOWN 不作为可重放初态。
- 正常步骤：按明确组件选择及 policy 运行；先实际身份/源 pin/备份与固定 source preflight，再 OpenSSH `scp -O` 拉包，不以 SFTP 上传替代。OS 沿原有序版本链；每个固件步骤前实际确认最终 OS。组件金丝雀和独立状态继续有效，不增加硬件/源版本兼容预检查。
- 正向验收：CPLD 两包全部接收验证前必须零 NV；OS 的真实 manager 记录完成 file/dir fsync、关键 finish/close 和同 lease 尾核验后才可 SFTP 发布本次 marker/request 的 SCP V2 ACK，之后才可继续 NV。HTTP V1 行为单独保留，不能伪造 HTTP 200/curl 字段通过 SCP 流程。安装/实际 boot、版本、配置及健康均须原现场验证，不由下载或 ACK 推导。
- 拒绝/故障步骤：等长错误内容、缺摘要、第二 CPLD 包失败、重复/畸形 reserved marker、源 pin/包/request/companion/owner 漂移、file-sync/dir-sync/关键 close 失败、deadline/通道收尾不确定及安装中断均需保留。坏 peer 内容本台 HOLD；原件/共享来源或可靠记录错误共享停批。不得自动 retry 故障安装、重放、清 UNKNOWN 槽补派、reset/adopt 或刷新信任。
- 中断与冷恢复：覆盖下载→可靠 record→ACK→NV 各边界及组件间断点；UNKNOWN 保留证据供人工判定。实际断电、失联和冷恢复另须精确现场授权，不能用 SIGKILL/正常重启/模拟 boot 宣称等价。无场景省略或新增残余风险接受。
- 证据：当前 source/test/manifest、Python/平台/依赖、完整命令/原始日志/END/退出码、包 once-read 和请求六原件身份、真实 fsync/close/record-return/ACK/NV 顺序、最终版本与健康。不得保存密码/token/私钥。每次明确列出真正到达与 NOT_REACHED 阶段，保留历史 FAIL/UNKNOWN 及其原 epoch。
- 清理与回滚：只关闭/清理明确本轮持有的资源，不扫描或重试未知 FD/PID/路径；保留失败原件，不自动重新初始化或接管。真实远端已生效后的恢复由现场负责人执行，须验证安全失败状态与备份回收。
- 自动化/未验边界：本地 canonical cold-image、固定 SSH/SCP 可执行桩、真实 Python/Bash/PTY/helper、manager durable record/ACK 仅是定向本地证据；private NV fetch exit 93 不是安装成功/真机验收。自动化文件以同批 manifest 精确 direct/workflow/helper 映射为准，本文不预填 PASS 数。full NOT RUN，普通 load/sync/package 精确发布门不变；未映射源码等治理阻塞必须保留。REQ7 最终完成发行/冷成功 OPEN，F01/UFM 开发 STOP，不被本案例替代。

## TC-REAL-INFRA-SETUP-PY-001 — infra-setup.py 在真实 Ubuntu 主机上的 setup 与 bash teardown 回滚

- 类型：real-environment；平台：management-server（Ubuntu 22.04 与 24.04，amd64/arm64 各一）与经
  `deploy_infra.py` 部署的 client。自动化部分：`test_cases.test_infra_setup_py`（direct，沙箱+假命令）与
  `test_cases.test_infra_setup_py_workflow`（deploy_infra → infra-setup.py → check_infra）。
- 风险与目标：本机测试只在沙箱中以假 systemctl/timedatectl/apt-get/dpkg/a2enmod 运行，无法证明真实
  systemd、apt/dpkg、Apache configtest、`/proc` 描述符持有者扫描、`flock(2)` 与 bash teardown 的
  `flock(1)` 互斥，以及 `sudo` 下 `python3 -B` 与 `ubuntu24_host.py` 同目录导入在真机上的行为。
- 前置：可快照回滚的隔离主机；当前精确源码树；`infra/01-global.yaml` 为 setup 建立的项目链接；
  已登记的 root/sudo 权限；不允许在 live 管理服务器上首次验证。
- 步骤：1）记录 `/etc/hosts`、resolved/timesyncd.conf、时区、apt 包集、`/etc/apache2`、
  `/usr/sbin/policy-rc.d` 原状；2）先不加 `--apply` 运行一次，核对 `WOULD APPLY` 与退出码 3（用法错误才是 2）且无任何写入，再加 `--apply --yes` 执行
  `sudo python3 -B infra/infra-setup.py --mgmt --defer-services --install-apache --install-dhcp --skip-doca`，再在 client 上经 `deploy_infra.py` 执行 `--client`；
  3）核对 DNS/NTP/时区等于 global（缺键回退 infra-neutral.conf）、managed-files/installed-packages/
  run-info/infra-status 格式、Apache 边界 SHA-256、policy-rc.d 恢复、无 root 拥有的 `__pycache__`；
  4）`check_infra.py` 判定；apply 后再不加 `--apply` 检查一次应退出 0：管理服务器上离线缓存只读核对
  `apps/ubuntu-<ver>/<arch>/Packages.gz` 的必需顶层包（打印“离线缓存完整”，不核对依赖闭包），
  删除其中一个必需包的 .deb 后再检查应退出 3 并列出包名；5）`sudo bash infra/infra-teardown.sh --non-interactive --yes` 回滚并比对原状；
  5′）（v3.1.1 UNL，另一轮快照替代第 5 步）`01-a-setup.py` 激活项目后执行
  `sudo python3 -B DAY0-Prepare/13-unload.py DAY0-Prepare/<project> --teardown-infra --yes`：unsetup 删除指针
  （`infra/logs` 悬空，R-016 Q7）之后 teardown 收到 `--log-dir <project>/99-output-infra`，回滚成功、
  `infra-teardown-*.log` 落在该项目的 `99-output-infra`；同一状态下不带 `--log-dir` 手工运行 teardown 应以 1
  退出并提示 `--log-dir`，且不写日志、不改动任何安装状态；
  6）`sudo ./infra/infra-setup.py --recover-monitor-authority --apply` 走 Native 恢复矩阵（亦见 root warden）。
- 预期：setup exit 0、teardown 回到原状；任一失败都写 `status=failed` 且 policy-rc.d 已恢复；不得留下
  `/run/http-ztp-monitor-decision.*`。
- 清理与风险：恢复快照；删除测试日志与 client release 目录。未执行前状态为 NOT RUN，不得写 PASS。

## TC-REAL-INFRA-SETUP-PY-002 — 已装 Docker CE 的管理服务器上 infra-setup.py 不再装 docker.io；load 失败主次错误（NS3）

- Case ID：`TC-REAL-INFRA-SETUP-PY-002`；类型：real-environment / 包管理 / 服务切换；状态：**NOT RUN / REAL_ENV REQUIRED**。
  扩展 `TC-REAL-INFRA-SETUP-PY-001`（v3.1.6 指导 WP-NS3 :908-:910、8.21.E2 :2459）。执行人：owner 或授权现场人员；验证 AI 只读核验
  （分栏写执行人、核验人；没人执行的步骤标「未执行」，不算通过）。
- 本机先决：`test_cases.test_infra_setup_py.InfraSetupPyDockerEngine`（direct，沙箱+假 dpkg-query/apt-get）与
  `test_cases.test_load_release_transaction.NS3PrimarySecondaryReportTests`、`NS3RealInfraChainWorkflowTests`
  （真 main → 真 prepare_infra → 真 deploy_infra.py → 真 infra-setup.py 子进程）全部通过。假命令只证明判定与报告，
  不证明真实 apt solver、dpkg 数据库、Docker CE 版本/架构支持与现有容器不受影响。
- 依据：需求 R-036、问题 P054；owner 2026-11-20 第 3 条在已装 Docker CE 的管理服务器上执行的只读
  `LC_ALL=C dpkg-query -W -f='${binary:Package}\t${Architecture}\t${Status}\n' docker.io docker-ce docker-ce-cli containerd.io`
  真实输出（CE 三件 `install ok installed`、docker.io `unknown ok not-installed`、rc=0）；问题文件 §32.9 登记的现场手改
  `infra/infra-setup.py`（v3.1.4 原 sha256 `2926d6bb1b1ceed26b1d4cb20b5f3dae1de357013209cb388da8e1fac3943707`，
  现场改后 `000d4f496d00c64989e2c12273466eb41eaa38fc0e57f7df5719bdf11bf3104f`）。
- 前置条件：
  - 第 0 步「在已装 CE 的管理服务器上采集真实 dpkg-query 输出」已由 owner 2026-11-20 完成，据此关闭（指导 :909）；
    其它 Ubuntu 版本或架构的输出仍按本卡记录；
  - 获准可快照回滚的 Ubuntu 24.04（或 22.04）管理服务器，已装受支持的 Docker CE（docker-ce、docker-ce-cli、containerd.io）；
    另有一台无 CE 的离线客户端用于核对缓存；
  - 包管理静默窗口：期间没有其它 apt/dpkg 写者；
  - 记录前像：`dpkg -l docker.io docker-ce docker-ce-cli containerd.io`、`apt-mark showhold`、`/etc/apt/sources.list*`
    与 keyring、`docker ps -a`、`systemctl is-active docker containerd`、`/var/lib/http-infra/installed-packages`。
- 步骤与预期（每步括注出处与控制路径）：
  1. 升级前记录现场 `infra/infra-setup.py` 的 sha256，应等于上面的手改值（R:B-ns-09，指导 :910）；sync 或升级后再算一次，
     应等于发布版字节（`git show <发布 tag>:infra/infra-setup.py | sha256sum`）。
  2. 先不加 `--apply`：`sudo python3 -B infra/infra-setup.py --mgmt --defer-services --install-apache --skip-doca`。
     Step 6 打印「docker.io 由已安装的 Docker CE 满足（docker-ce、docker-ce-cli、containerd.io），不安装」，`WOULD APPLY`
     里没有 docker.io（指导 :864；`infra-setup.py::InfraSetup.install_missing` 先经 `docker_engine_state` 再判 dpkg）。
  3. 正式路径：在本机执行 load（legacy 列表），Step 6 不再请求 docker.io，apt 不因 containerd 冲突以 100 退出；
     `installed-packages` 没有 docker.io（不记 ownership，指导 :864、:866）。
  4. 核对 CE 与容器不变：第 0 步前像中的包版本、hold、软件源、keyring、`docker ps -a`、docker/containerd 服务状态
     与执行后逐项相同（指导 :870：不卸载、不降级、不停止，不改源、keyring、hold）。
  5. 离线缓存：`apps/ubuntu-<ver>/<arch>/` 仍含 docker.io 的 .deb（22 个顶层包不变，指导 :831、:870）；在无 CE 的离线
     客户端经 `deploy_infra.py` 执行 `--client` 时照旧安装 docker.io 并记 ownership（指导 :866）。
  6. （另一轮快照）主次错误：在快照上制造一次 common apt 失败（例如临时不可达的软件源）且 Apache 尚未安装、显式 HTTP-only，
     load 输出先有 infra 的 apt 错误、`[FAILED] load 阶段失败` 与 `[ERROR] 命令执行失败（exit=1）…`，其后是
     `[ERROR] 服务停止清理失败：…`，最后一行 `[HOLD] 无法确认受管服务已停止：…`；不出现
     `[SAFE] 受管服务保持停止` 与 `[STATE]`（指导 :872-:873；`11-load.py::main` 的 BaseException 分支）。
- 证伪条件：Step 6 仍请求 docker.io；任何 CE 包被替换、降级、卸载或停止；缓存缺 docker.io；清理失败时仍打印 `[SAFE]`
  （指导 :864、:870、:873）。
- 证据：第 1 步两次 sha256；第 2、3 步 infra 日志与 apt 日志全文；前像与后像对照表；第 6 步 load 的 stderr 全文。
- 清理与风险：恢复快照；不手改 ownership、不自动移除 CE（指导 :2459）。真实 solver 与 Docker 运行态只有现场能证明，
  本地假命令不证明。未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-UFM-HA-SETUP-001 — ufm-setup-upgrade 的 ha-setup 与 ha-post-config 在真实 UFM 对上运行

- Case ID：`TC-REAL-UFM-HA-SETUP-001`；类型：real-environment / destructive / HA；状态：**OPEN / NOT RUN（工具未在真机运行）**。
- 本机先决：`test_cases.test_ufm_setup_upgrade` 中 `SimulatedUpgradeAndHaTest`、`HaPostConfigTest`、`HaPostConfigPureTest`、`HaStatusTest` 全部通过，以及 `test_cases.test_ufm_ha_status_parity` 通过。假设备 GREEN 不等于现场验收。
- 依据：owner 2026-10-22 在 `ufm-manual.log` 第 698–2088 行手工完成同一流程（standby、master config，`drbdadm status`，`ufm_ha_cluster start`、`status`，license，gv.cfg，root_guid.conf，failover）。这是手工证据，不是工具运行。
- 前置条件：
  - 两台 UFM 已通过 `config-upgrade --apply`；
  - 两台都是 global 的目标版本（`/etc/ufm-release` 的 `UFM_APPLIANCE` 等于 `servers.ufm.version`），否则 ha-setup 报 `HA_NOT_READY`（v3.1.6 WP-1）；
  - config-upgrade 已把 HA 口的 ignore-carrier 写进 netplan，`check` 的 `netplan` 为 `UNCHANGED`（v3.1.6 WP-11，I-055）；
  - owner 书面授权维护窗口：master config 会备份并清空 `/opt/ha_data`、格式化 DRBD、销毁两台原有集群；failover 会短暂中断 UFM 服务；
  - 记录两台的 `ufm_ha_cluster status`、`/opt/ufm/files/conf/gv.cfg`、`root_guid.conf`、`licenses/`；
  - 工具目录下有 setup 建的 `image` 链接，`ib.csv` 含 spine（或 core）。
- 步骤与预期：
  1. `check` 只读；HA 未配置时 `ha_config` 为 `WOULD_CHANGE`。
  2. `ha-setup --apply` 只确认一次。依次为 standby、master config（输出写入 `/root/.setup/<运行目录>/ha-config-*.log`），每 100 秒一行 DRBD 进度，`start`，status 判定；接着自动 ha-post-config：license、gv.cfg、root_guid.conf，有改动则 failover 一次，结果 `HA_CONFIGURED`。
  3. 再跑 `ha-setup --apply`：`HA_EXISTS`，不做任何事，最后提示清除或改用 ha-post-config。
  4. `ha-post-config --apply`：`HA_POST_UP_TO_DATE`，不 failover。
  5. 登录 VIP 全程不改 `~/.ssh/known_hosts`，failover 后能照常登录。
- 证据：
  - 部署服务器 `ufm-setup-upgrade-logs/<运行目录>/` 下的 `report.log`、`result.json`、`vip-known-hosts`；
  - UFM 上 `/root/.setup/<运行目录>/` 的脚本和日志、`/root/ufm-setup-upgrade-backup/<运行目录>/post-ha/`；
  - failover 前后的 `ufm_ha_cluster status`、`grep smi /opt/ufm/files/log/opensm-smdb.dump`、`docker exec ufm ufmlicense`。
- 清理与风险：
  - 部署本身不回滚；中途失败时按 owner 的方式清除 HA 后重跑；gv.cfg 和 root_guid.conf 可从备份恢复。
  - `ufmlicense` 的实际输出格式待 owner 提供样本后核对：判据是新主机 eno8303 MAC 那一行为 Valid。
  - 未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-UFM-ROOT-PORT-GROUP-001 — ha-post-config 按主机名形状设置 root port group 并留下核对脚本（R-031）

- Case ID：`TC-REAL-UFM-ROOT-PORT-GROUP-001`；类型：real-environment / HA / OpenSM 配置；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 本机先决：`test_cases.test_ufm_setup_upgrade` 中 `UfmRootRoleTest`、`UfmRootScriptRunTest`、`HaPostConfigTest` 和 `test_cases.test_ufm_setup_upgrade_workflow` 中 `UfmRootPortGroupScenarioTest` 全部通过。替身 GREEN 不等于现场验收：替身的 OpenSM 只按本仓库对 `port-regexp` 的理解排 Rank、写那一行日志。
- 依据：需求文档 R-031 及其后继（需求文档 :1464、:1472、:1474、:1491）；问题文档 18.2、18.4、18.5、20.4；v3.1.6 指导 8.18「现场卡」（指导 :2384）。
- 执行人与核验人（分栏写；没人执行的一栏标「未执行」，不算通过）：执行人 owner 或 owner 授权的现场人员；核验人验证 AI，在 prod 只读已保存的结果（check 会写远端脚本，同 8.7）。
- 前置条件：
  - 两台 HA 正常：`check` 的 `ha_config` 为 `OK`；owner 书面授权维护窗口（会 failover 一次）；
  - 改前在 VIP 所在主机记：`opensm.conf` 里 `pgrp_policy_file`、`root_guid_file` 两行；策略文件和 `root_guid.conf` 全文（脱敏）；`stat -c %y /opt/ufm/files/log/opensm-smdb.dump`；`opensm.log` 的行数；
  - ib.csv 的 root 形状（只记形状和台数，不记主机名）。
- 步骤与预期：
  0. `check`（执行人跑）：HA 正常，无改动（指导 :2384；沿 `ufm-setup-upgrade.py::Session.check` 只读）。
  1. `ha-post-config --apply`：三个文件按指导 8.18 第 3、4 条改（指导 :2354、:2355），默认状态时 `opensm.conf` 两行紧挨、`#pgrp_policy_file (null)` 的下一行是标准路径（问题文档 :1302；`ufm-setup-upgrade.py::conf_key_update`）。
  2. 同一次运行：备份在 `/root/ufm-setup-upgrade-backup/<运行目录>/post-ha/`，两个目录里同名的文件按语义名分开（指导 :2355；`ufm-setup-upgrade.py::Session.post_root`）；只 failover 一次（指导 :2356）。
  3. 同一次运行：failover 返回后固定等 60 秒，再进入 `wait_ha_status`、`post_verify` 两阶段，各自原期限（需求文档 :1472、:1491；`ufm-setup-upgrade.py::Session.post_failover` 先等再调 `wait_ha_status`）。
  4. 同一次运行的结果：`post_ha_root_verify` 为 `VERIFIED`（root 生效台数和 ASIC 数），或按 R-031 后继的分级写 `HA_POST_CONFIG_FAILED` 或 `NOT_VERIFIED` 的原因（需求文档 :1474；`ufm-setup-upgrade.py::root_grade`）。
  5. （只读）新主机上 smdb 修改时间晚于本次 failover，`opensm.log` 新增部分有 `New Port Group Added: root_switches`，在线 root 的全部 ASIC Rank 为 0、其余大于 0（问题文档 :1321、:1330）。
  6. 再跑 `ha-post-config --apply`：`HA_POST_UP_TO_DATE`、零 failover、零等待、仍生成脚本（指导 :2357；需求文档 :1493；`ufm-setup-upgrade.py::Session.ha_post_config` 无改动分支调 `post_root_script`）。
  7. （只读）VIP 所在主机上 `post-ha/ufm-root-switches.py` 权限 0700，文件头有 ib.csv sha256 和规则（指导 :2360；`ufm-setup-upgrade.py::root_script_text`）；默认模式执行只读，符合且证据齐全退出 0，否则 3（指导 :2362）。
  8. （只读）在另一台（非 primary）执行脚本：只提示、零写、退出 3（指导 :2361；脚本 `main` 先判 `DRBD_ROLE`）。
  9. （可选，owner 定）脚本 `--apply` 在已符合时零改动零 failover、退出 3（指导 :2362）。
  10. 记 `port-regexp` 是整段还是部分匹配、长度限制的观察，做得到时（问题文档 :1347）；记 `opensm.log` 是否在 `/opt/ufm/files/log/opensm.log`、smdb 两段是否有表头行（本仓库按 `ufm-setup-upgrade.py::smdb_switches` 的格式读，格式取自 `tools/ibdiagnet-analyze-tool/lib/parsers/smdb.py`，现场未核）。
- 不允许的副作用：第二次 failover；改到三文件以外的 OpenSM 配置；在非 primary 上写任何文件；建新的认证、密钥或信任（需求文档 :1464）。
- 证据：`report.log`、`result.json`；备份目录里三文件改前副本；改后三文件全文（脱敏）；smdb 修改时间、Rank 汇总、`opensm.log` 那一行；脚本头和两台上的执行输出。
- 故障注入与清理：
  - 需要撤回时由 owner 决定用备份目录里的三文件手工还原并再 failover 一次（代码不自动回退，I-038）。
  - 不做破坏性注入；Q-085 的硬失败分级由本机 `HaPostConfigTest` 覆盖。
- 风险：中；failover 期间 UFM 服务切换；`port-regexp` 匹配语义未核（问题文档 18.5），不符时 root 可能不生效，会报 `HA_POST_CONFIG_FAILED`，不回滚。未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-UFM-HA-DEFAULT-CLUSTER-001 — ha-setup 处理新 UFM 上 pacemaker 自带的默认单节点集群（I-009）

- Case ID：`TC-REAL-UFM-HA-DEFAULT-CLUSTER-001`；类型：real-environment / destructive / HA；状态：**OPEN / NOT RUN**。
- 本机先决：`test_cases.test_ufm_setup_upgrade` 中 `HaStatusTest`、`HaProblemsTest`、`SimulatedUpgradeAndHaTest` 全部通过，以及 `test_cases.test_ufm_ha_status_parity` 通过。假设备 GREEN 不等于现场验收。
- 依据：问题文档 I-009（owner 2026-11-01 现场发现并手工处理）；v3.1.6 指导 WP-1、5.3。
- 前置条件：
  - 两台刚升级完、还没做过 HA 的新 UFM（推断：每台新升级的 UFM 都会有默认集群）；
  - 两台都是 global 的目标版本，`config-upgrade` 结果 `UP_TO_DATE`；
  - 维护窗口和授权同 `TC-REAL-UFM-HA-SETUP-001`；执行人 owner 或现场人员，验证 AI 只读核验（分栏写执行人、核验人，没人执行的步骤标「未执行」、不算通过）。
- 步骤与预期：
  0. 两台各记一份完整的 `ufm_ha_cluster status` 输出（脱敏后交 http dev，把夹具从节选换成全文）和退出码，再记 `pcs status` 的前几行。
  1. `check`：`ha_config` 为 `WOULD_CHANGE`，说明只有默认单节点集群；`ha_preconditions` 不含版本问题。
  2. `ha-setup --apply` 第一次回答 N：`NOT_AUTHORIZED`，两台的默认集群仍在。
  3. 再跑、回答 y：确认文字列出两台的 `pcs cluster stop --force`；停后 status 是 `Error: HA Cluster is not configured!`；之后照 `TC-REAL-UFM-HA-SETUP-001` 第 2 步完成，结果 `HA_CONFIGURED`。
  4. （不碰设备）把 global 的 `servers.ufm.version` 注释掉，放到 `--input-dir` 指向的副本目录里跑 `ha-setup --apply`：两台 `HA_SKIPPED_NO_VERSION`、退出 0、report 里没有任何设备登录；`check` 的 `ha_config` 是 `SKIPPED`。
- 不允许的副作用：回答 N 时设备上有任何改动。
- 证据：第 0 步两份 status 全文（脱敏）；部署服务器 `ufm-setup-upgrade-logs/<运行目录>/` 的 `report.log`、`result.json`；设备上 `/root/.setup/<运行目录>/` 的脚本。
- 清理与风险：
  - 第 3 步停掉默认集群后中止时用 `pcs cluster start` 恢复；第 4 步只改副本目录，删掉即可。
  - 风险同 `TC-REAL-UFM-HA-SETUP-001`（master 的 config 会清空 `/opt/ha_data`、格式化 DRBD）；现有两台已做好 HA，这张卡要等下一对新 UFM。
  - 未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-UFM-UPGRADE-001 — ufm-setup-upgrade 的升级：needrestart、本次完成判定、在途检测、卡住时的输出（I-008）

- Case ID：`TC-REAL-UFM-UPGRADE-001`；类型：real-environment / destructive（升级会重启、刷 BIOS）；状态：**OPEN / NOT RUN**。
- 本机先决：`test_cases.test_ufm_setup_upgrade` 中 `UpgradeScriptTest`、`SimulatedUpgradeAndHaTest` 全部通过。替身 GREEN 不等于现场验收：替身只证明 `systemd-run --setenv` 进了替身升级的环境，设备上是否一路传到 apt-get 只能在这里核实。
- 依据：问题文档 I-008（owner 2026-11-01 现场发现）；v3.1.6 指导 WP-2、5.3、第 7 节第 4、5 条。
- 前置条件：
  - 至少一台 UFM 低于 global 的 `servers.ufm.version`，部署服务器的 `image/` 有对应镜像；
  - owner 书面授权维护窗口；执行人 owner 或现场人员，验证 AI 只读核验（分栏写执行人、核验人，没人执行的步骤标「未执行」、不算通过）；
  - 升级前记录：`/etc/ufm-release`、`ls -l /var/log/ufm_os_upgrade_*_status.log`、`cat /proc/sys/kernel/random/boot_id`、`timedatectl`。
- 步骤与预期：
  0. （不碰设备）附上落地前 B2-O11 (a) 的核对结果：从镜像 tar 里只读取出 `ufm-os-upgrade.sh`，查它调 `apt-get` 时会不会清环境（`env -i`、`sudo -i`、`su -` 一类）；没做过就在这里做，会清就停下报 http dev。目标版本已读（04 Q-105 注，ufm-appliance-2.6.1-5 的 `ufm-os-upgrade.sh`：没有清环境写法，只有 `source /etc/environment`），所以另在设备上只读核 `grep -n NEEDRESTART /etc/environment` 无输出（有 NEEDRESTART 行就停下报 http dev）。
  1. `check`：这台的 `upgrade` 是 `WOULD_CHANGE`。
  2. `config-upgrade --apply`；进入 Upgrading packages 后在设备上只读执行 `systemctl show -p Environment <单元>`（应含 `NEEDRESTART_SUSPEND=1`）、读 apt-get 进程的环境（`NEEDRESTART_SUSPEND` 应为 1）、`pgrep -af '^systemctl restart'`（应为空）。
  3. 升级期间在另一个终端跑 `check`：`UPGRADE_IN_PROGRESS`；再跑一次 `config-upgrade --apply`：`UPGRADE_IN_PROGRESS`，不下载、设备上只有一个升级单元。背景（读目标版本脚本所得，推断）：厂商脚本自身用 `pidof` 防重入，第二个实例 `exit 100`；本工具在启动前已拦下，若在设备 `/var/log/ufm-setup-upgrade-os-upgrade.log` 里见到 exit 100 就记下。
  4. 第一个终端的探测行有最后一步、多久没有进展、单元 active、重启后 boot id 变化（「已重启」）；结果 `UPGRADED`；再跑一次 `UP_TO_DATE`。`-r` 时厂商脚本写完 `UFM-OS-UPGRADE` 后约 10 秒自动重启（推断，读脚本所得），之后的探测行「暂不可达」属正常。状态日志里若有 `UFMCLI-PREPERATION`、`UFMCLI-UPGRADE`、`CYBERAI-UPGRADE` 的 FAILED（厂商脚本记下后继续；04 Q-111 (a)、Q-114 (a')，v3.1.6 B2FIX）：探测行、升级完成行和再跑时的跳过行显示「注意: …其它步骤 FAILED（不改变升级结论）」，结论仍是 `UPGRADED` / `UP_TO_DATE`，不是 `STEP_FAILED_UPGRADE`；其它任一步 FAILED（厂商致命步骤写下 FAILED 即退出，不写 `UFM-OS-UPGRADE FAILED`）或 `UFM-OS-FIRSTBOOT FAILED` 为 `STEP_FAILED_UPGRADE`、不重起升级；原行抄进证据。
  5. 升级后再列一次状态日志文件：同一份追加还是新建一份、旧段还在不在（B2-O1、B2-O2 的残余风险）。目标版本脚本每次开始会删掉旧的 status 文件（读脚本所得，推断）：预期只剩本次一份、旧段不在，现场核实；判定只看本次 STARTED 之后的行（04 Q-114 (a')），旧段在不在都不改变结论。
  6. 维护窗口尽量排在当月第一个周日起的那几天（`mdcheck_start.timer` 在每月 1～7 日的周日起）；碰上 mdcheck 正在运行时记下升级没有卡住。不为验证手工启动 mdcheck、不为验证给设备加负载（对问题文档「在 mdcheck 正在运行时做升级」的有意收窄）。
  7. 重启后 NTP 同步、时钟跳变时记下仍判成完成。
- 不允许的副作用：第二个升级单元；结束 apt-get 或升级单元。
- 证据：部署服务器 `ufm-setup-upgrade-logs/<运行目录>/` 的 `report.log`、`result.json`；状态日志副本（主机名、地址脱敏）；第 2 步三条命令的输出；第 5 步的文件清单。按目标版本脚本的两处已知盲区取证（读脚本所得，推断）：Dell 段 `set -e` 之后没有恢复，之后任一步失败会在写 PASSED 或 FAILED 之前直接退出，状态日志只剩 STARTED（或停在某步），B2 判未完成、等到 `--wait-max` 报 `UPGRADE_IN_PROGRESS`；遇到时保存 `systemctl status <单元>`（退出码）、设备 `/var/log/ufm-setup-upgrade-os-upgrade.log` 末尾和状态日志全文。另有一条 `apt install … > /dev/null 2>&1` 的失败不进任何日志：结论完成但功能缺失时以 `dpkg -l` 对照取证。
- 清理与风险：
  - 升级本身不回滚；卡住时照问题文档 I-008「现场临时处理」（不结束 apt-get、不停升级单元）。
  - 风险：升级重启和刷 BIOS 期间 UFM 服务中断；prod 改动要 owner 授权。
  - 未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-UFM-HA-LINK-CARRIER-001 — HA 直连口 ignore-carrier：HA 已配置的 UFM 只 reload HA 口（I-055）

- Case ID：`TC-REAL-UFM-HA-LINK-CARRIER-001`；类型：real-environment / HA / network；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 本机先决：`test_cases.test_ubuntu24_host` 的 `NetplanTest`、`NetplanReloadScriptTest`，`test_cases.test_ufm_setup_upgrade` 的 B6 用例（`InitPureTest.test_only_the_ha_link_of_a_pair_is_ignore_carrier`、`SimulatedUpgradeAndHaTest` 里名字含 `running_ha_pair`、`default_single_node`、`without_ha` 的五个），`test_cases.test_ufm_setup_upgrade_workflow.UfmHaLinkCarrierScenarioTest` 通过。替身 GREEN 不等于现场验收：替身的 networkd 文件版式是合成的。
- 依据：问题文档 I-055（修法 :1891-1894，验证 :1895）；v3.1.6 指导 WP-11、3.2 B6-O1～O10、5.3、第 7 节第 15～19 条、8.7。
- 执行人与核验人（分栏写；没人执行的步骤标「未执行」，不算通过）：执行人是 owner 或 owner 授权的现场人员；核验人是验证 AI，在 prod 只读核验日志、状态和结果（指导 5.3 :1641）。第 0、5 步的 `check` 会在 UFM 上留脚本副本，也由 owner 或明确授权的现场人员执行，验证 AI 只读已保存结果（指导 8.7 :2100）。
- 前置条件：
  - 两台已是 HA 且正常（`check` 的 `ha_config` 为 `OK`）；owner 书面授权维护窗口（主节点那台）；先做备节点（问题文档 :1894 的现场做法，B6-O9 (a)）。
  - 改前两台各记：`/etc/netplan/*.yaml`（脱敏）、`ls -l /run/systemd/network/`、`networkctl status <HA口>`、`ip -4 addr show <HA口>`、`drbdadm status`、`ufm_ha_cluster status`、`systemctl show -p ActiveEnterTimestamp ufm-enterprise ufm-ha-watcher`、netplan 和 systemd 的版本。
- 步骤与预期：
  0. `check`（owner 或明确授权现场人员执行）：没手工改过的那台 `netplan` 为 `WOULD_CHANGE`，文字是 generate 加 `networkctl reload` 的路径；手工改过的为 `UNCHANGED`（B6-O7 (a)；`ufm-setup-upgrade.py::Session.step_netplan` 先比文件，要改时读 `ufm_ha_cluster status`，HA 已配置且只差 HA 口这一项时 check 只预告；手工改过的由 `ubuntu24_host.py::netplan_equivalent` 判为符合，问题文档 :1892）。
  1. （只读）`/run/systemd/network/` 里有 `10-netplan-<HA口>.network`（B6 的文件名假设，指导第 7 节第 15 条；名字对不上时第 2 步按超范围拒绝，`ubuntu24_host.py::netplan_reload_script` 只在变化集合恰好是这个文件时 reload，B6-O5 (a)）。
  2. 备节点 `config-upgrade --apply --node <备节点>`：`netplan` 为 `CHANGED`，`report.log` 里 `changed=` 只有 `10-netplan-<HA口>.network`，该文件含 `ConfigureWithoutCarrier=yes`、`IgnoreCarrierLoss=yes`，`networkctl status <HA口>` 能看到忽略 carrier 的设置（问题文档 :1893、:1895；`Session.step_netplan` → `netplan_reload_script` 打印 `changed=`、`result=reloaded`，再用当前会话核对网络）。另开终端每秒 `drbdadm status`：reload 前后保持 Connected（若短暂断开，记下多久恢复）；资源仍 Started 在原节点；ufm-enterprise、ufm-ha-watcher 的 `ActiveEnterTimestamp` 不变；VIP 没有迁移（指导第 7 节第 16 条，推断待核）。
  3. 主节点在维护窗口里同样做，预期同第 2 步（问题文档 :1894）。
  4. 在一台上拔 HA 口的线或 `ip link set <HA口> down`，保持约 60 秒：`ip -4 addr show <HA口>` 地址仍在，`drbdadm status` 不是 StandAlone，恢复后自动 Connected 并补同步，没有 failover，VIP 和 UFM 服务不重启（问题文档 :1895；指导第 7 节第 19 条）。
  5. 由 owner 或明确授权现场人员再跑 `check`：`netplan` 为 `UNCHANGED`；再跑 `config-upgrade --apply --node <任一台>`：`UP_TO_DATE`，没有新的 generate、reload（`Session.step_netplan` 文件与运行状态都符合时直接 `UNCHANGED`，不读 HA 状态，指导 WP-11 改什么第 3 条）。
- 不允许的副作用：任何整机 `netplan apply`（备份目录里没有新的 `netplan-apply.rc`、`netplan-apply.log`）；VIP 迁移、资源重启；DRBD 进入 StandAlone；管理口地址、默认路由变化；改到 HA 口以外的 networkd 文件（问题文档 :1893）。
- 拒绝路径（能构造时记录，不为验证故意改 global）：差别不只 HA 口这一项时两台 `STEP_FAILED_NETPLAN`，detail 写明不整机 netplan apply，设备上不写（B6-O4 (a)）；文件已符合只有运行状态不符时同样报失败、请人工处理（B6-O3 (a)）。
- 证据：部署服务器 `ufm-setup-upgrade-logs/<运行目录>/` 的 `report.log`、`result.json`（`netplan` 步骤和 `netplan_reload`）；UFM 上 `/root/.setup/<运行目录>/` 的脚本和输出、`/root/ufm-setup-upgrade-backup/<运行目录>/`（`netplan/`、`networkd-before/`）；改前改后的 `ls -l`、`cmp` 结果、`drbdadm status` 时间序列、`ufm_ha_cluster status`、`ActiveEnterTimestamp`；第 4 步 `journalctl -k` 里 HA 口的 Link down/up 和 drbd 行。主机名、地址、MAC 脱敏。
- 故障注入与清理：
  - 第 4 步恢复连线；DRBD 若仍进入 StandAlone，按现场做法手工 `drbdadm connect <资源>`（问题文档 :1882），记下并停止后续步骤报 http dev。
  - reload 后异常时由 owner 决定是否用备份目录里的 netplan 手工还原（代码不自动回退，I-038，问题文档 :1666）。
- 风险：中。`networkctl reload` 会让 networkd 重新配置 HA 口，DRBD 连接可能短暂断开（推断）；会断的话 B6-O9 回到 http dev 重定（指导第 7 节第 16 条）。第 4 步会让 DRBD 断开约 1 分钟、期间不复制；主节点要维护窗口；prod 写操作要 owner 授权。
- 未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-I037-UFM-LOGIN-PATH-001 — ufm-setup-upgrade 的清单比对、登录前归类、线路核对、直接登录、身份核对和主机密钥（I-037 UFM 侧、I-054）

- Case ID：`TC-REAL-I037-UFM-LOGIN-PATH-001`；类型：real-environment / login-path；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 本机先决：`test_cases.test_ufm_login_routes`、`test_cases.test_ufm_host_key_refresh`、`test_cases.test_ufm_login_routes_workflow`、`test_cases.test_ufm_setup_upgrade` 通过。替身 GREEN 不等于现场验收：交换机、UFM 和本机的 ssh、ping、`ip` 都是替身。
- 依据：问题文档 I-037（:1544-1656）、I-054（:1867-1874）；需求文档 R-016（:970-977）；v3.1.6 指导 WP-3～WP-7、3.2 B0-O1～O13、5.3。
- 执行人与核验人（分栏写；没人执行的步骤标「未执行」，不算通过）：执行人是 owner 或 owner 授权的现场人员；prod 上有写操作的步骤要 owner 授权；验证 AI 在 prod 只读核验日志和结果。`check` 会在 UFM 上留检查脚本副本，也由 owner 或现场人员执行，验证 AI 只读已保存的结果。
- 前置条件：一对 UFM（或一台）；P2P 管理口接在 `eth_jump` 上；部署服务器与 UFM 管理口同网段一台、不同网段一台（做得到时）；有控制台。
- 步骤与预期：
  1. 只读（prod 也可）：UFM 管理口的 link-local 是否就是 MAC 的 EUI-64（`ip -6 addr show dev <管理口> scope link`，与 eth0 MAC 比）。不是时经跳板和同网段 link-local 的登录都会失败，记下并报 http dev。
  2. 经跳板 `check`：`report.log` 的快照有 `bridge vlan show`、没有 `ip neighbor`；线路核对出现 `MATCH`；能构造时记录 `ELSEWHERE`（写出预期和实际的跳板、端口）和 `NOT_LEARNED`（预期跳板上 ping 一次、再读一次 FDB，「ping 后仍没学到」）；运行中没有任何提问；`--ignore-cable-check` 时这台仍登录，汇总单列。
  3. `--direct-access <一台>`：同网段时先走 `LINK-LOCAL`；人为让 link-local 不通时，改 IPv4 之前本机 `ip -4 neigh show <地址>` 的 MAC 是 CSV MAC。
  4. 身份核对的网关：有默认路由、没有默认路由两种都通过；默认路由经别的网关时 `IDENTITY_MISMATCH`，零写入。
  5. factory reset 后的主机密钥（AIR 或现场有可 reset 的 UFM 时）：本机 known_hosts 只删这一条（删前确认一次），跳板上的 known_hosts 不动；check 只记 `WOULD_REFRESH`。
  6. `ib.csv` 与 02 不一致：逐条打印 `INVENTORY MISMATCH`、以 2 退出，没有提问、没有运行目录、没有任何会话。
  7. 跳板 eth0_mac：没填（报告有「跳板 eth0_mac 未填，eth0 入口只核了地址」）、填了且正确、填了但写错（这台跳板停用，它下面的 UFM 失败）三种。
  8. 没有跳板、DHCP 按 MAC 分规划地址的 UFM（问题文档 :1643，做得到时）。
  9. `--direct-access` 指定一两台，分别走 link-local 和 IPv4 两条直连路径（问题文档 :1654）。
  10. 留一份跳板 `ip -j address show` 里 eth0 那一段的样本（脱敏），核对 MAC 的字段名是 `address`（B0-O1 (a) 的 eth0 入口按它比）。
  11. 公钥直连登录到身份不符的机器时这台停、不发口令（B0-O13 (a)，构造不出就标「未执行」）。
  12. `--refresh-host-key` 指定一台只能经 IPv4 的 UFM（factory reset 后，做得到时）：记录写「未核实（操作员指定）」。
- 不允许的副作用：跳板零改动（00 原则 :68）；`check` 零写入（脚本副本除外）。
- 证据：`report.log`、`result.json` 各台的 `login_route`、`path`、`facts.cabling`、`identity`、`host_key`；跳板 `nv config diff` 前后为空、跳板 known_hosts 不变；本机 known_hosts 删前后的行数，以及去掉这台之后的 SHA-256 相同。主机名、地址、MAC 脱敏。
- 清理：设备按项目恢复；`known_hosts.old` 按 v3.1.4 D34-O3 的决定处理。
- 风险：中（config-upgrade 会改地址）；prod 上验证 AI 只读，第 1 步的只读命令由 owner 或现场人员执行并给出输出。
- 未执行前保持 NOT RUN，不得写 PASS。

## TC-REAL-UFM-MONITOR-001 — UFM 监控采集、降级、failover 期间的取回、保留期与日志轮转

- Case ID：`TC-REAL-UFM-MONITOR-001`；类型：real-environment / collection / failover；状态：**BLOCKED / NOT RUN**。前提是 setup 已建 `infiniband/monitor/{ufm-info,ufm-ibdiagnet,01-global.yaml,99-output-p2p}` 链接（2026-10-22 起 setup 会建立，见 `infiniband/monitor/UFM-MONITOR.md` 14.3；已部署的服务器要先重跑一次 setup）。
- 本机先决：`test_cases.test_ufm_monitor_scripts`、`test_cases.test_ufm_monitor_cron_workflow`、`test_cases.test_ib_post_collect`、`test_cases.test_monitor_ufm_status` 全部通过。
- 依据：owner 2026-10-22 实测 ibdiagnet 约 6 分钟（`ufm-manual.log` 第 2099–3100 行），归档约 100 MB；iblinkinfo 约 12 MB；failover 时经 VIP 的会话被重置（第 2009 行）。
- 前置条件：HA 正常运行；owner 授权的采集窗口（ibdiagnet 会给 fabric 带来负载）；如测试 failover，需要另行授权。容器方式；宿主方式见 TC-REAL-UFM-HOST-COLLECTOR-001。
- 步骤与预期：
  1. 页面发起一轮 IB 采集：`ufm-info/<UTC>.tar.gz` 含两台 `.info` 和主机 `.ha`；`ufm-ibdiagnet/<run-id>_<节点>_ibdiagnet2.tgz` 含 `ibdiagnet2/ibdiagnet2.net_dump`，旁边有 `.done`；`99-output-p2p` 有报告、provenance、收据；IB Link Validation 显示「采集：UFM <节点> · ibdiagnet · run-id …」。
  2. 采集中途在 VIP 上执行 failover：本轮 HA 状态和 ibdiagnet 都从启动时的那台取回，不会取到另一台的旧文件，最多记一条 UFM 警告。
  3. 人为让 ibdiagnet 连续失败 3 次（例如停掉 ufm 容器）：第 4 轮改采 iblinkinfo，页面标为降级；恢复后第 6 轮再试 ibdiagnet，成功即清零。
  4. 跨日后：前两天的文件在 `YYYYMMDD-daily.tar.gz` 里，更早的被删除；CSV 不打包；`cronjob.log` 超过 10 MB 被压缩，最多保留 7 个。
  5. 改清单后不需重生成 CVT（v3.1.6 DEVHASH，owner 2026-11-27 04 Q-115 (c)；本机先决另加 `test_cases.test_req7_ib_provenance`、`test_cases.test_req7_ib_provenance_workflow`、`test_cases.test_ib_cvt_project_output`）：
     - 升级过渡（先观察）：v3.1.6 改了 `p2p-to-validation.py`，CVT provenance 的 `converter` 来源记的是它的字节，所以升级前生成的 CVT 在同步代码后、load 前会被拒：这期间每轮 `cronjob.log` 有 `converter source bytes changed` 和一行 `[IB-CLOSED-LOOP] [stderr] [CVT-REMEDY] CVT 的来源 converter自生成 CVT 后已变：请在 ztp/config/nvos/template/P2P 下重跑 python3 p2p-to-validation.py 重生成 CVT（或重新 load）`，本轮不出报告。按正常升级流程 load 后（load 重生成 CVT），下一轮恢复。记下这段时间的轮数和恢复的那一轮 run-id。现场在升级并 load 之后不会再有「provenance 含 `devices`、不记名称列」的旧 CVT，本步只验证本版 CVT。
     - 前置：升级并 load 完成后，记录当前 `99-output-p2p/<P2P 源文件名>-cvt.xlsx` 与其 `.provenance.json` 的 sha256，以及 provenance 里 `sources` 的键（只有 6 个，没有 `devices`）和 `advisory`（用到清单时才有：`devices_sha256`、`name_column`、`"verified": false`）。
     - 步骤：在获准窗口按正常流程改 `ib.csv`（即项目的 `02-devices_config.csv`，例如加一行或改一个 IP），不跑转换器、不 load；等下一轮 IB 采集（或页面发起一轮）。
     - 预期：`cronjob.log` 不出现 `devices source bytes changed`，本轮报告、provenance、收据照常生成，IB Link Validation 显示本轮 run-id；CVT 与其 `.provenance.json` 的 sha256 不变（没有被重生成或改写）。本轮 `cronjob.log` 有且只有一行 `[IB-CLOSED-LOOP] [stdout] [CVT-DEVICES-CHANGED] 设备清单 02-devices_config.csv 自生成 CVT 后已变；CVT 未重生成，名称列沿用生成时的选择：…；若清单改了名称，可能需重跑 p2p-to-validation.py`，其中名称列是 `advisory.name_column`（如「hostname」，空串写「紧挨端口的那一列」）；「旧 CVT 未记录」只在本机替身里出现，现场升级并 load 后不会出现。清单改回原字节（或未改）的一轮不出现这一行。页面 Switch Status 的规划口数不因只改清单而变成「—」。
     - 不允许：IB 链路检查因改清单而停做；CVT 被自动重写；P2P、inventory、port_map、splitter、converter、topology_rules 任一变化时也被放行（这些仍应报 `<角色> source bytes changed`、带一行 `[CVT-REMEDY]` 并停做本轮分析）。
     - 证据：改前后 `02-devices_config.csv` 的 sha256、CVT 与 provenance 的 sha256、本轮 `cronjob.log` 的 `[IB-CLOSED-LOOP]` 片段、`99-output-p2p` 本轮报告与收据文件名、页面截图。
- 证据：各 lane 的 `cronjob.log` 片段（C3（I-053）之后，worker 驱动的轮次也有内容：`[SWITCH-COLLECTION]` 段）、`ufm-ibdiagnet/` 目录清单、`.ibdiagnet-state`、页面截图、`du -sh` 磁盘占用。
- 清理与风险：
  - 采集对 UFM 只写 `/root/monitor/`；停容器制造失败需要维护窗口。
  - 磁盘：每轮 100 MB 时，3 天约 43 GB。
  - 未执行前保持 NOT RUN。

## TC-REAL-WORKER-CRON-LOG-001 — worker 驱动的采集把 cron.sh 输出留在 lane 的 cronjob.log

- 基本信息：real-environment / logging；I-053（v3.1.6 C3，指导 WP-10 :1519-1562、5.3）；状态 **OPEN / NOT RUN**。本卡只写验收条件，不授权连接设备、点按钮或写线上 Tracker。
- 风险与目标：页面的信息收集和持续收集由 root 运行的 worker 起 cron.sh，输出只留摘要，lane 的 `cronjob.log` 没有这些轮次的内容（问题文档 I-053）。C3 之后 worker 仍持有本 lane 的 `cron.lock` 时把规划、正式两次的输出追加进来，满 10 MB 由 worker 轮转；只写普通文件或经 setup 写法的链接写（C3-O7 (a)）。要防止的是：root 经用户可控的链接写或截断别的文件、链接被换成普通文件、操作员手工跑 cron.sh 时轮转失效。
- 本机先决：同版本的 `test_cases.test_collection_cycle_worker_contract`、`test_cases.test_collection_cycle_handoff_workflow`、`test_cases.test_log_rotation` 通过，且是精确的发布版本。
- 前置条件：AIR 管理服务器（指导 5.3 本卡行）；执行人是 owner 或其明确授权的现场人员，验证 AI 只读核验；记录 `sha256sum monitor/switch-collection-worker.py tools/log_rotation.py`。

### 步骤

1. 点一次「信息收集」；记录前后 `ls -l <网络>/monitor/cronjob.log` 和它指向的 `99-output-monitor/<网络>/cronjob.log`（指导 5.3 本卡行）。
2. lane 的 `cronjob.log` 到 10 MB 后（测试项目里可以先把它扩到 10 MB）再点一次；记录 `.1.gz` 的位置和属主（指导 5.3 本卡行）。
3. 操作员手工跑一次 `cron.sh`，看 `rotate_log` 仍能轮转（指导 5.3 本卡行）。
4. `curl -sI http://<服务地址>/<网络>/monitor/cronjob.log.1.gz`，看轮转副本能不能不经认证读到（指导第 6 节第 8 条；N43 随 K4）。
5. 在隔离的测试项目里把 lane 的 `cronjob.log` 换成指向别处的链接，再点一次（C3-O7 (a)）。

### 预期结果

- 有设备的 lane 的 `cronjob.log` 有 `[SWITCH-COLLECTION]` 段：plan、collect 各一段，从 `[SWITCH-COLLECTION][RUN] slot=… cycle=… phase=…` 到 `[SWITCH-COLLECTION][EXIT] <返回码>`，中间是 cron.sh 自己的行（含 `cron start`），stderr 行前有 `[stderr]`；清单里没有这类设备而跳过的 slot 是一行 `[SWITCH-COLLECTION][SKIP]`（指导 :1532-1533）。
- root 运行的 worker 追加前后文件属主不变；到 10 MB 时真实文件旁出现 `.1.gz`，链接还在（指导 :1536，5.3 本卡行）。
- 第 5 步：worker 不写不转，被换的链接指向的文件不变（指导 :1537）；WARN 在哪里看得到见「自动化状态」。
- 不允许的副作用：链接被换成普通文件；被换的链接指向的文件被写或被截断（指导 5.3 本卡行）。
- 证据：源码 sha256、`ls -l` 前后、日志片段、curl 的状态行（指导 5.3 本卡行）。

### 故障注入与清理

- 第 5 步只在测试项目里换链接，结束后恢复 setup 写的链接文本；此外无清理（指导 5.3 本卡行）。
- 风险：低（指导 5.3 本卡行）；点「信息收集」会让 cron.sh 写交换机 `authorized_keys`，prod 上验证 AI 只读观察。

### 自动化状态

- 本机 direct：`test_collection_cycle_worker_contract` 的 `test_each_slot_appends_cron_output_to_its_lane_log` 等 8 条（含链接核对、规划失败也写、跳过行，10 MB 轮转用稀疏文件）；workflow：`test_collection_cycle_handoff_workflow.CollectionCycleHandoffWorkflowTests.test_worker_cycle_leaves_cron_output_in_each_lane_log`（真实 worker 与真实 cron.sh，lane 日志为普通文件）。WARN 由 worker 的内部周期子进程打到 stderr，`WORKER::run_collection_cycle_coordinator` 只在子进程失败时转出它的 stderr，所以现场第 5 步以「不写不转」为准。现场仍为 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-UFM-HOST-COLLECTOR-001 — UFM 直接安装（无 docker）时 ibdiagnet、iblinkinfo 在宿主采集

- 基本信息：real-environment / collection；R-037（L4，v3.1.6 C1，指导 8.23）；状态 **OPEN / NOT RUN**，不能用本机替身关闭。本卡只是验收条件，不授权连接设备或制造故障。与 `TC-REAL-UFM-MONITOR-001` 分开：那张卡的前置是容器方式，第 3 步「停掉 ufm 容器制造失败」只适用于容器方式。
- 风险与目标：UFM 由 ufm-enterprise 包直接安装、没有 docker 时，`ufm-ibdiagnet.sh` 在宿主执行 ibdiagnet／iblinkinfo（owner 记录 :1877「应该直接跑」）；两种模式都先用固定全路径、没有再按 PATH（owner 2026-11-20）。要防止的是：无 docker 时 exit 127 失败（记录 :1884-1886）、未知 docker 状态被当成没有容器、固定路径真实失败后又去跑 PATH 里的另一个。
- 本机先决：同版本的 `test_cases.test_ufm_monitor_scripts`（direct）、`test_cases.test_ufm_monitor_cron_workflow`（workflow）、`test_cases.test_ufm_worker_collection`、`test_cases.test_ib_post_collect` 通过，且是精确的发布版本（指导 8.23「REAL_ENV」）。
- 前置条件：owner 授权的采集窗口（ibdiagnet 会给 fabric 带来负载）；执行人是 owner 或授权的现场人员，AI 只读证据（指导 8.23「REAL_ENV」）。仍以 root 登录、root 执行，不用 sudo（owner 记录 :1877「脚本还是都用 root」）。

### 步骤

1. 只读记录：UFM 上 `command -v docker`、`ls -l /opt/ufm/opensm/bin/ibdiagnet /opt/ufm/opensm/sbin/iblinkinfo`、root 经 ssh 非交互执行的 `echo $PATH`；另有容器方式的 UFM 时再记 `docker exec ufm sh -c 'ls -l /opt/ufm/opensm/bin/ibdiagnet; command -v ibdiagnet'`（指导 :2671 第 1 步；PATH 未核见指导 :2626）。
2. 部署前后在管理服务器记录 `sha256sum infiniband/monitor/ufm-ibdiagnet.sh`：现场临时补丁（问题记录 §32.9 登记的改后版本）应被正式版覆盖（指导 :2625、:2671 第 2 步）。
3. 页面发起一轮 IB 采集，取 UFM 上的 `monitor/ibdiagnet/ibdiagnet2_<run-id>.{done,node}`、部署服务器 `ufm-ibdiagnet/<run-id>_<节点>_ibdiagnet2.{tgz,done}` 及 tgz 清单、`99-output-p2p` 的 `.receipt.json`、`ufm-ibdiagnet/<run-id>.ufm-run.json`、IB Link Validation 的「采集：」一行（指导 :2671 第 3 步）。
4. 另有容器方式的 UFM 时同样跑一轮，作回归（指导 :2671 第 4 步）。

### 预期结果

- 无 docker 的 UFM：`.done` 为 `result=ok`、`kind=ibdiagnet`；tgz 里有 `ibdiagnet2/ibdiagnet2.net_dump`；收据 `collector` 来自这份 `.done`，运行记录 `outcome=ok`，失败计数清零（指导 :2630、:2637；控制路径：`infiniband/monitor/ufm-ibdiagnet.sh` 先取锁、建目录、判模式，`command -v docker` 不成立即宿主模式；`ethernet/monitor/cron.sh::ufm_ibdiag_record` 计数）。
- 第 1 步固定路径存在时，UFM 上的执行命令是 `/opt/ufm/opensm/bin/ibdiagnet` 加周期参数（无 `--routing`，指导 :2646）；固定路径不在而 PATH 里有时用 PATH 那个；两处都没有时 `.done` 为 failed，reason 含 `not found on the host`，不运行任何工具（指导 :2632，owner 2026-11-20）。
- 容器方式的 UFM（第 4 步）：命令仍是 `docker exec ufm sh -c <限时包装> sh /opt/ufm/opensm/bin/ibdiagnet …`，结果与改前相同（指导 :2635）。
- 不允许的副作用：在宿主和容器之间换着重试、固定路径真实失败后再跑 PATH 里的另一个（指导 :2636）、`docker ps` 失败时当作没有容器在宿主执行（指导 :2631）、引入 sudo 或改登录账号（指导 :2638）。

### 清理与风险

- 清理：无持久改动；只读核对，不删现场产物。
- 风险：ibdiagnet 的 fabric 负载；不为验证降级在 prod 上人为制造失败（指导 8.23「REAL_ENV」）。

### 自动化状态

- 本机 direct／workflow 只用替身工具、替身 docker 和 ssh/scp 验证逻辑；真实 UFM 上的宿主采集仍为 **OPEN / NOT RUN**。

## TC-REAL-IBSW-V2-001 — IB 交换机升级 v2（upgrade.py）在真实 ib-sw 与 ztp-server 上运行

- Case ID：`TC-REAL-IBSW-V2-001`；类型：real-environment / destructive / reboot；状态：**OPEN / NOT RUN / REAL_ENV REQUIRED（本卡未执行）**。
- 本机先决：当前 manifest 的完整 `fleet-upgrade-v2`、所有相关 direct/workflow、全仓普查及精确 full proof；原九模块是历史基线，不代表 v3.1.4 全部。模拟交换机 GREEN 不等于现场验收。
- 依据：owner 2026-10-23 的引擎设计（三类 worker、两个探测队列、按 ztp-server 接口速率分发）；2026-10-22/23 CPLD 批量升级中 v1 的全局锁排队（推断，见设计文档第 0 节）。
- 前置条件：
  - owner 书面授权维护窗口：OS/BIOS 安装和 CPLD 烧写会重启交换机；
  - 记录每台的 `nv show system version`、`nv show platform firmware`、`nv show system health`、`nv config show -o commands`；
  - ztp-server 上 `ip -o addr`、`ip route get <交换机IP>`、`/sys/class/net/<出口>/` 的实际内容，用来核对 `[LINK]` 判定；
  - 管理密钥对、`~/.ssh/known_hosts` 里每台交换机的条目、P2P 文件。
- 步骤与预期：
  1. `python3 -B infiniband/bringup/xdr-upgrade/upgrade.py --project <项目> --plan`：打印 `[LINK]`、`[GROUPS]`、`[PREFLIGHT PROGRESS]` 和汇总，不在任何交换机上留下 `.ibsw-*` 目录，也不改 authorized_keys（v3.1.9 指导 WP-4b；`upgrade.py::parser`）。
  2. 选 2–3 台用 `--devices` 做小批量 `--upgrade -y`：金丝雀先完成全部跳数；其余设备的镜像在金丝雀运行期间分发；探测按 upgrading Q 30 秒 ping、2 分钟 SSH，rebooting Q 15 秒 ping → TCP/22 → SSH boot_id → nvued → `nv show system version` 推进；验证通过后记 UPGRADED（同目录 `DESIGN.md` 设计 §3 流程、§6 探测）。
  3. 扩大到一个 OOB leaf 的全部交换机（分组边界见同目录 `DESIGN.md` 设计 §7、`test_cases/test_fleet_distribution.py::OobGroupTest.test_management_links_in_p2p_group_switches_by_oob_leaf`）。
  4. ztp-server 是 1G 时，在同组持有者可用的正常 OS 镜像批次，逐个 OOB leaf 核对：同一批镜像只从服务器拉一次，其余由同组持有者用 scp + 密码接力；持有者在服务期间不重启。BIOS/CPLD 一律直拉，无可用持有者时可回退服务器，不用上述“一次”判失败（同目录 `DESIGN.md` 设计 §3、§7；`test_cases/test_fleet_distribution.py::RelayTest.test_a_full_queue_of_48_needs_four_pulls_and_only_one_comes_from_the_server`、`test_cases/test_fleet_distribution.py::RelayTest.test_a_queue_without_a_usable_holder_falls_back_to_the_server`）。
  5. 密码输错（先确认账户锁定策略允许一次失败）：在 `--plan --password` 第一次故意输错一次，入口打印 `[AUTH] … Attempt 2/3`，
     只有第一台响应 TCP/22 的设备的认证日志里有一次失败；再输入正确密码后继续。用以确认 NVOS sshd 的拒绝被识别为 PASSWORD_REJECTED（同目录 `DESIGN.md` 设计 §4「密码校验与输错保护」；`upgrade.py::_check_password`）。
- 需要现场确认的事项（设计文档 15.15）：
  - `/home/admin` 在 OS 重启后是否保留，以及 CPLD、BIOS 重启后是否保留；
  - NVOS sshd 用 password 还是 keyboard-interactive；交换机上的 `scp -O` 和 `/usr/bin/python3` 是否可用；
  - CPLD 烧写的实际耗时与 30 分钟停留上限的关系；
  - OS 安装后主机密钥是否变化；
  - `nv action fetch system image file://…` 把镜像复制到哪里、需要多少磁盘；
  - ztp-server 的实际接口栈（物理口、bond、bridge）是否与 `[LINK]` 判定一致；
  - ztp-server 的 sshd `MaxStartups`（`--method scp` 时）。
  - 配置多个 HTTP 地址（列表）时：`[HTTP]` 为每台选的地址与它所在网络上 Apache 的监听地址一致；某个网络没有监听地址时，该网络的设备记 FAILED `HTTP_SERVICE_ADDRESS_NONE`，设备上没有任何写入。
- 证据：
  - 新证据在 `<项目>/99-output-ib_nvl/bringup/xdr-upgrade-logs/<运行编号>/` 下：`plan.json`、`packages.json`、`events.jsonl`、`run-report.json`（v3.1.9 指导 WP-4b；`upgrade.py::_run_directory`）。旧 `xdr-upgrade-v2-logs/` 下的运行记录只作历史对照，不搬移、不改写；
  - 每台的 `precheck.json`、`distribution-*.json`、`dispatch.json`、`timeline.jsonl`、`verify-*.json`、`before-*.commands`；
  - stderr 的进度块；每台升级前后的版本、健康和配置导出。
- 清理与风险：
  - 已安装的版本不回滚；没有升级成功的设备上暂存的镜像保留在 `/home/admin`，重跑时直接复用，需要时手工删除；
  - 第一次 Ctrl-C 只停止新的下发，正在升级的设备继续被跟踪直到有结果；第二次 Ctrl-C 立即退出，在途设备记 UNKNOWN，需要人工确认；
  - 未执行前保持 NOT RUN，不得写 PASS。

### v3.1.4 扩展（仍 OPEN / NOT RUN）

- 前置：原维护窗口/设备回滚/证据条件不减，另绑定当前代码、测试、manifest、Python/平台及正式证明。ICMP 默认现场可 ping，owner 已取消额外最小实测，不将此前提写成新实测通过。
- 步骤/预期：分别显式项目及活动指针运行，缺项目安全拒绝；运行目录都在项目下且起始打印 `[RUN] evidence:`（v3.1.4 指导 :1063–1064；`upgrade.py::_run`）。独立 ib.csv 与02不一致在凭据/设备/证据前以2拒绝，内部 `--inventory-checked` 不跳输入检查（R-016；`upgrade.py::_run`：该参数只略过重复清单比对，原输入仍解析）。
- 核 root→操作员→固定 venv 至多一次 exec→guard 的真实顺序、完整参数和继承FD；裁剪v1布局依旧能用v2，缺选定模板拒绝不借别树。OS备选逐必经阶段校验，缺阶段仅受影响设备 REVIEW_REQUIRED，已选固件缺失整轮 HOLD。
- CPLD烧录/OS重启的真实断开应回探测，认证/主机密钥失败不放宽；记录 REQUESTED 前后及实际 SDK/平台，确认不明不重发。配置修复上传失败不重发。
- 在授权AIR维护窗口、仅操作员自有可丢弃 known_hosts 中新增/替换测试记录时，当前快照继续使用、每路径恰好一条英文 KNOWN_HOSTS 提示，不HOLD/重载。私钥/管理公钥/venv被改的HOLD反例只在隔离本机workflow做，不在现场升级中制造凭据故障。
- 并行初始化或升级已占共用锁时，v2以75/ALREADY_RUNNING拒绝，不删除或变更锁；不安全锁错误为2只在本机受控模型证明。prod的plan也写本地项目证据，须由现场人员获准执行，验证AI只读已有结果。
- 证据：完整命令/END/退出码、源码/输入/测试/manifest/SDK/平台身份、时间线、前后版本/健康/配置与证据路径；凭据只留布尔核验结论，不留原值。canary跨轮另见 TC-REAL-IBSW-UPGRADE-CANARY-ROUTES-001。

### v3.1.6 A4b/U2 扩展（R-024，仍 OPEN / NOT RUN）

- 步骤/预期：每次真实重启后 rebooting Q 交回 READY，主进程固定再等 30 秒（主循环定时器，设备仍占在途名额）
  才提交验证；等待前和到点都按下发起的原设备期限判定，超期按原 `DEVICE_DEADLINE_EXCEEDED`（UNKNOWN），不重置
  下发时刻、不加预算（预期出处：需求 R-024、指导 8.12；控制路径 `tools/fleet_engine.py::Engine._on_handback`）。
  不重启的作业（`COMPLETED_WITHOUT_REBOOT`）和同一次开机内的验证重试不再等；`--plan` 只读不等（R-024，仅真实重启交回后的额外等待；`tools/fleet_engine.py::Engine._on_handback`、`tools/fleet_engine.py::Engine._retry_verify`）。
- 执行人 owner 或授权现场人员，验证 AI 只读。证据：每台 `timeline.jsonl` 的 VERIFYING（boot_id）时刻与
  `verify-*.json` 写入时刻、`events.jsonl`、原始 health 输出。清理与风险同本卡；30 秒不保证健康可用。

### v3.1.6 A4c 扩展（G1、G6、U8/G5、G8、G7、G9，仍 OPEN / NOT RUN）

- 前置：同本卡；同版 `test_fleet_engine`、`test_ibsw_device`、`test_ibsw_entry`、`test_ibsw_workflow` 通过（模拟交换机，不代表现场；模块名按 v3.1.9 指导 WP-4b）。
  只在 prod（AIR 没有 IB-SW，owner 2026-11-20 第4条）；执行人 owner 或授权现场人员，验证 AI 只读。
- 观察项（步骤/预期，现场出现才记，不为验证制造故障）：
  1. 配置 `packages.ssd.version` 时，`run-report.json` 的 `ssd` 每台一行，逐台与 `nv show platform firmware` 的 SSD 行比对；文本汇总有 `SSD (informational): passed=N warnings=M` 一节，PASS 计数，MISMATCH／UNAVAILABLE 必须逐台列出。不一致不改变结果和退出码（U8/G5；`guide-v3.1.6-approved-r929` 的 v3.1.6 指导 :2812；`tools/fleet_engine.py::render_summary`）。
  2. 每次下发前多一次只用密码的登录（只执行 `true`），在会话日志或 `report` 可见；被拒记 `FAILED PASSWORD_PREWRITE_REJECTED`（G6；v3.1.6 指导 :2783、2878；`tools/ibsw_device.py::LiveOps.dispatch`）。
  3. 有组件判定问题时 OS 照升，该台 `REVIEW_REQUIRED <码> (partly upgraded: os)`（G1；v3.1.6 指导 :2878：该观察项针对不阻断 OS 的组件判定问题）。
  4. 启动命令立即返回，`launch.record` 的 PID 是 runner，`dispatch.json` 后 `confirmed` 为 true（G8，对照 prod 11-24 的 `"confirmed": null`；v3.1.6 指导 :2889；`tools/ibsw_device.py::launch_command`、`tools/ibsw_device.py::LiveOps.dispatch`）。
  5. 升级后健康 `status N/A` 时出现 `health-wait-<n>.json`，最多 2 分钟后有结论（G7；v3.1.6 指导 :2897；`tools/fleet_engine.py::Engine._health_recheck`）。
  6. 上次中断（UNKNOWN）的设备重跑时记 `UPGRADED RECHECKED_AFTER_INTERRUPTION run=<编号>`，旧证据不被改写（G9；v3.1.6 指导 :2910；`tools/fleet_engine.py::Engine._on_recheck` 的 VERIFIED 分支，非核对失败分支）。
- 证据：汇总全文、`run-report.json` 的 `ssd`、各台 `precheck.json`、`dispatch.json`（含 `health`）、`verify-*.json`、
  `health-wait-*.json`、`verify-recheck.json`、`launch.record`。清理与风险同本卡；未执行前 OPEN / NOT RUN。

### v3.1.9 A6 现场实测补项（**NOT RUN / REAL_ENV REQUIRED**）

- 前置及边界：与本卡相同；只在本就经 owner 书面授权的维护窗口中，由 owner 或授权现场人员执行，验证 AI 只读已留证据。
  这两项未执行不阻塞 A6，也不新增或重判前提 (i)（04 Q-112；v3.1.9 指导 WP-4 第 10 项）。正常现场出现才记录，
  不为验证人为造成超时、UNKNOWN、重启或额外的设备写入；本段不授予现场执行或清理权限。
- 步骤 1（分阶段实测）：在 `--check-workers 32` 的已授权运行里，逐台从 `timeline.jsonl`、`precheck.json`、`verify-*.json`
  按实际记录的粒度提取预检查询、镜像分发、下发到 REQUESTED、重启后探测及验证的耗时；没有逐查询或逐事件记录的项目标为未取证，
  不以 `queued_seconds` 或阶段汇总反推单项耗时，不为本项添加记录代码（I-073；v3.1.9 指导 WP-4 第 10 项）。
  每阶段记中位数和最大值，并核对没有只读查询因共享期限超时；如有，留失败或未定证据，不写 PASS（I-073；`upgrade.py::parser`）。
  同时记实际 `--in-flight`、`--check-workers`、`--upgrade-workers`、`--probe-workers` 值和该次源码身份：
  .10 的 V2C 在 A6 后接入，04 第 136 项决定的最终默认顺序是 64 / 32 / 48 / 32，不能据此推定 A6 或该现场实际值（WP-17，R-981；v3.1.10 指导 §8.1）。
- 步骤 2（UNKNOWN 名额）：每次自然出现 UNKNOWN，按 `events.jsonl` 辨别探测交回或验证阶段，再对照进度块
  `in-flight N/M` 记录前后在途数和后续是否继续下发（v3.1.9 指导 WP-4 第 10 项）。预期探测交回的 UNKNOWN 保留名额到本轮结束，
  验证阶段的 UNKNOWN 释放名额（I-015 的旧 V1 日志仅作对照；v3.1.9 指导 WP-4 第 10 项；
  `tools/fleet_engine.py::Engine._on_handback` 的 `keep_slot=True`、`Engine._on_verify` 的默认释放及 `Engine._in_flight`）。
- 证据和清理：保存当前运行编号、执行人／核验人、上述事件及进度片段和参数，不保存凭据原值。未出现或证据缺项保持
  NOT RUN 或不足以判定；沿用本卡暂停、清理和风险约束，不凭观察结果清理旧目录或重新下发。

### V2C 扩展步骤（OPEN / NOT RUN，仅生产现场）

1. 沿用本卡前置，只有 owner 或经授权的现场人员可先按默认值运行 `--plan`，再于另经授权的维护窗口观察一次 `--upgrade -y`；记实际提交和参数，验证 AI 只读证据，本节不授予设备或升级权限（WP-17）。
2. 保存进度块的 check busy/queued/longest-wait、probe threads busy/queued/longest-wait、upgrading-Q/rebooting-Q 和 `in-flight N/64`；probe 的两个状态队列不是 worker 池等待数，逐事件等待只认对应的 `queued_seconds`，未输出的量标未取证（WP-17；`fleet_engine.py::Engine._print_progress`）。
3. 在该次运行记录本进程的 Max open files 和已打开描述符数，据实测等待判断 32 个检查、32 个探测 worker 是否足以服务 64 台在途；缺数据保留未取证，不据模拟或推断改值，结束沿用本卡暂停/清理边界（WP-17；`fleet_engine.py::Engine._raise_fd_limit`）。

## TC-REAL-IBSW-V2-HOSTKEY-PIN-001 — upgrade.py --pin-unknown-host-keys 首次登记未登记的交换机主机密钥

- Case ID：`TC-REAL-IBSW-V2-HOSTKEY-PIN-001`；状态 **OPEN / NOT RUN**；类型：real-environment / known_hosts 写入。
- 依据：问题文件 §36（U7）、指导 8.25.6、owner 11-20 P-06 (a)（信任依据是登录后的主机名＋eth0 MAC 核对，指纹记进证据）。
- 前置：同版 `test_login_path`、`test_fleet_ssh`、`test_ibsw_entry`、`test_ibsw_workflow` 通过；现场有若干台按 IP
  未登记的 IB 交换机；只在 prod，执行人 owner 或授权现场人员，验证 AI 只读。
- 步骤：① 只读 `ssh-keygen -F <IP>` 列出未登记清单；② `python3 -B infiniband/bringup/xdr-upgrade/upgrade.py --plan --pin-unknown-host-keys`
  只列 `would pin` 和指纹，known_hosts 字节不变；③ `python3 -B infiniband/bringup/xdr-upgrade/upgrade.py --upgrade --yes --pin-unknown-host-keys`
  是本卡要求授权的登记写入，不是只读检查。该命令未指定项目或设备，使用实际推断的活动项目，并默认选其实际输入清单的全部 IB 设备，
  每台默认选 OS、BIOS、CPLD。③之前必须独立列清并核对该整个项目、每台实际选中的 IB 设备及每个实际选中的组件均在授权范围内，
  并逐个确认组件已到目标；不能只凭 OS 达标或仅抽查部分设备。无法确认完整范围、授权或目标状态时，停在只读设备的②，
  不把③当作无写入检查（U7；`upgrade.py::parser`、`upgrade.py::main`、`upgrade.py::_run`）。
- 预期：身份一致的设备追加一行 `<IP> <类型> <base64>`，原有字节不变，读回一致后照常核对；身份不符记
  `REVIEW_REQUIRED DEVICE_IDENTITY_MISMATCH` 并列指纹，不写；已登记或 `@` 标记行的设备不连接。
- 证据：登记台数、指纹清单、`host-key-pins.json`、备份文件名 `known_hosts.pin-<运行编号>`、前后 `known_hosts` 行数。
- 清理：如需撤销按备份还原（owner 决定）。
- 风险：信任依据是身份核对而不是带外指纹；未执行前保持 OPEN / NOT RUN。

## TC-REAL-IBSW-V2-PUSH-001 — upgrade.py --push：管理服务器推送、交换机之间转发

- Case ID：`TC-REAL-IBSW-V2-PUSH-001`；状态 **OPEN / NOT RUN**；类型：real-environment / destructive / reboot。
- 依据：问题文件 §41（U10）、owner 11-20 第7条、指导 8.25.5。
- 前置：同版 `test_fleet_engine`、`test_ibsw_device`、`test_ibsw_entry`、`test_ibsw_workflow` 通过；交换机连不回
  服务器的现场（问题文件 :2496-2498 那一类）；owner 书面授权维护窗口；只在 prod，执行人 owner 或授权现场人员，验证 AI 只读。
- 步骤：`--push` 做一次 OS 升级，先 canary 一台，再一个 OOB leaf。
- 预期：每队第一份由服务器推送（临时名、交换机上 sha256 一致才改名），其余由交换机之间 scp 转发；没有交换机连回服务器；
  空间不够的设备在任何传输之前记 `FAILED NO_SPACE need=… free=…`；汇总有 `[PUSH]` 一行。
- 证据：推送和转发路径、耗时、各台 sha256、`distribution-*.json`（`pushed`、`sha256`）、汇总全文。
- 清理：交换机 `/home/admin` 上暂存的镜像和遗留的 `.<文件>.push-<运行编号>` 临时文件按需手工清理。
- 风险：升级重启；管理网封 ICMP 时 v2 预检整批 `PING_UNREACHABLE`（I2，本版不改）；未执行前保持 OPEN / NOT RUN。

## TC-REAL-DEPS-ENGINE-IMAGE-001 — 重建镜像，在容器和原生 venv 里验证 CableTracker 引擎依赖

### 基本信息

- Case ID：`TC-REAL-DEPS-ENGINE-IMAGE-001`；类型：real-environment / Docker 镜像重建 / 原生 venv；状态：**OPEN / NOT RUN**。
- 对应需求：owner 2026-10-23 统一依赖表第一阶段（步骤 3a）。镜像安装 `infra/docker/requirements-issue-tracker-engine.txt`，并由 `activate.py verify-issue-tracker-engine-runtime` 把关；原生服务器用 `infra/deps.py install --target venv-cabletracker`；`cron.sh` 的 `issue_tracker_sync()` 选择引擎解释器。步骤 3b（2026-10-24，REQ7 退役）删除旧的两份 REQ7 锁和它们的两项构建校验，再次改了 Dockerfile 和 `activate.py`，同样要按本卡重建镜像。
- 自动化文件：`test_cases.test_deps_table`、`test_cases.test_issue_tracker_engine_runtime`、`test_cases.test_deps_table_workflow`。这三个模块用假 python、假 pip、临时 HOME 和合成的 venv 元数据运行，不下载 wheel，不建镜像，不导入 Google/OpenAI 库。
- 适用平台：management-server，Ubuntu 24.04 amd64 与 arm64 各一台；Docker 后端和原生各做一次。

### 风险与目标

- 本机测试证明不了这些事：pip 在真实 CPython 3.12 上按哈希装齐 36 个分发；引擎模块在镜像 venv 里能真实导入；原生 venv 在执行 11-load.py 的用户下可用。
- 每台 Docker 主机都必须在下一次 load 之前重建镜像：`activate.py` 与镜像耦合，并且这次改了它，引擎清单也是新增的耦合文件。旧镜像激活新 release 时会报 `image-coupled source is missing/differs … build a compatible image` 并拒绝，根本走不到 cron 记 WARNING 那一步。
- 构建机要能访问 PyPI（或组织批准的镜像源）；第二阶段的离线 bundle 做好之前，没有离线构建路径。
- 成功标准：新镜像构建通过引擎关卡；容器和原生两边的 `deps.py check` 都退出 0；下一轮 prod 采集的 `[ISSUE-TRACKER]` 行不再是导入失败。

### 前置条件与输入

- owner 书面授权的维护窗口：重建并替换镜像会重启容器内的服务。
- 构建机能访问 PyPI，或组织批准的镜像源。
- 当前精确源码树。记录现有 image ID、容器状态和 `cronjob.log` 末尾。
- 原生一侧：确认执行 11-load.py 的用户。`cron.sh` 由 load 启动的 switch-collection worker 运行，setup 和 load 都不安装 crontab。该用户能执行 `python3 -m venv`（需要 `python3-venv`）。

### 步骤

1. 在联网、同架构的构建机上，按 `infra/docker/README.md` 的构建流程执行 `sudo ./infra/docker/deploy.sh build`。构建日志里两次 `pip install`（TOPLEVEL-5 和引擎清单）都成功，没有 `verify-req7-*` 步骤；`verify-issue-tracker-engine-runtime` 输出 `"verified": true`、`"distributions": 36`。这个关卡还逐个检查 36 个分发记录的每个文件都是 venv 内的单链接普通文件（步骤 3b 从已退役的 REQ7 关卡移来）；若报 `has a file outside` 或 `has no file inventory`，记录分发名和路径，按构建失败处理，不要绕过。
2. 在新容器的源码根目录执行：
   - `/opt/http-ztp/venv/bin/python -c 'import googleapiclient, httpx, openai, socks'`；
   - `/opt/http-ztp/venv/bin/python infra/deps.py check --target container --json`，退出 0。
3. 项目已启用 issue-tracker 且凭据就位时，执行 `python3 monitor/issue-tracker/issue-tracker-sync.py --precheck-only`：只做转换和格式预检，不写表。记录退出码。
4. 原生 Ubuntu 24.04，以执行 11-load.py 的用户执行（load 用 sudo 执行时这个用户是 root：用普通 sudo，不用 sudo -E）：
   - `python3 infra/deps.py install --target venv-cabletracker`，然后 `python3 infra/deps.py check --target venv-cabletracker`，退出 0；
   - `python3 infra/deps.py install --target venv-ibsw-upgrade`，然后确认 `upgrade.py` 自动切换到该 venv。
5. 等下一轮 prod 采集，检查 `cronjob.log` 的 `[ISSUE-TRACKER]` 行。

### 预期结果

- 正向：步骤 1–5 全部如上。
- 拒绝：以 root 身份、但 HOME 不是 root 家目录（例如 `sudo -E`）执行 `deps.py install` 退出 2；在 Ubuntu 22.04（cp310）上执行 `install` 退出 2，并提示「planned for phase 2」；venv 只建了一半时 install 退出 1，报出要删除的目录和重跑命令，不删除任何东西。
- 不允许的副作用：构建和 check 不读取、不打印任何凭据；`deps.py` 不写 `~/.venvs/http/` 以外的位置（pip 以 `-I --isolated --no-cache-dir` 运行，不读 `PIP_*` 和 pip.conf，不写 `~/.cache/pip`）。
- 需要保存的证据：构建日志、新旧 image ID、两边 check 的 JSON 输出、每个 venv 的 `pip list --format=freeze`、`cronjob.log` 片段。

### 故障注入与清理

- 在构建机的临时源码副本里改坏引擎清单的一个哈希：构建应在 pip 阶段失败。删除 openai 一行：构建应在 `verify-issue-tracker-engine-runtime` 失败。两种情况都不得产出可部署镜像。
- 清理：保留旧镜像以便回滚。原生 venv 可以直接删除 `~/.venvs/http/cabletracker` 后重建。
- 在没有 `python3-venv` 的主机上先执行一次 install：应失败，并报出要删除的目录；装好 `python3-venv`、按提示删除后重跑应成功。
- 把 `~/.venvs/http` 改成组可写：下一轮 cron 应改用 `python3`，并在 cronjob.log 记一次原因。
- 重复执行：venv 完整时，`install` 先确认 venv 里的 pip 能运行，再按哈希补装，最后做一次 check。

### 自动化状态

- [x] 已加入 `test_cases/test_deps_table.py`、`test_cases/test_issue_tracker_engine_runtime.py`、`test_cases/test_deps_table_workflow.py`
- [x] 修复前能够稳定失败（新模块在基线 4583161 上失败）
- [x] 修复后通过（定向运行）
- [x] 2026-10-24 复核修正（S1–S6）：先在 0545163 上用新测试复现失败，修复后定向运行通过
- [ ] 已纳入全量 discovery（需正式本机 load 的全量证明，未执行）
- [ ] 真实镜像重建与原生 venv 验证（本卡，NOT RUN）

## TC-REAL-DEPS-ENGINE-IMAGE-FLEET-001 — REQ7 退役后逐台 Docker 主机重建镜像并核对容器 sync 依赖

### 基本信息

- Case ID：`TC-REAL-DEPS-ENGINE-IMAGE-FLEET-001`；类型：real-environment / Docker 镜像重建 / 逐台滚动；状态：**OPEN / NOT RUN**。
- 对应需求：REQ7 旧链退役第 3b 批（`925f417`、`082811d`）删除了两份旧 REQ7 依赖锁和它们的两项构建校验，并修改了 `infra/docker/Dockerfile` 与镜像耦合文件 `infra/docker/activate.py`。镜像的 Issue Tracker 依赖现在只来自 `infra/docker/requirements-issue-tracker-engine.txt`（36 个分发），由 `activate.py verify-issue-tracker-engine-runtime` 把关。
- 与 `TC-REAL-DEPS-ENGINE-IMAGE-001` 的分工：那张卡定义单台主机的构建、容器与原生 venv 检查和故障注入；本卡只登记退役之后的逐台滚动，即每台 Docker 主机都重建、旧镜像先被拒绝的见证、在运行中的新容器里复核引擎依赖，以及全部主机的汇总。两张卡都完成，镜像侧才算验收。
- 自动化文件：`test_cases.test_issue_tracker_engine_runtime`（引擎关卡与逐文件检查）、`test_cases.test_deps_table`、`test_cases.test_deps_table_workflow`（Dockerfile 只装 TOPLEVEL-5 与引擎清单，没有 `verify-req7-*`）、`test_cases.test_ztp_container_runtime`（镜像耦合文件集合）。这些模块用合成元数据和假命令运行，不建镜像、不下载 wheel、不连接任何 Docker 主机。
- 适用平台：management-server，使用 Docker 后端的每一台主机（Ubuntu 24.04，amd64 与 arm64）。

### 风险与目标

- 要防止的故障：漏掉一台 Docker 主机。该主机的旧镜像在下一次 load 激活新 release 时会被 `activate.py` 拒绝（`image-coupled source is missing/differs … build a compatible image`），主机停在旧 release。或者镜像已经重建，但运行中的容器仍是旧镜像：构建关卡通过，不代表实际运行的容器具备 sync 依赖。
- 涉及的模块和状态边界：`infra/docker/Dockerfile`、`infra/docker/activate.py`（`verify-issue-tracker-engine-runtime`、`verify_compatible_live_source`）、`infra/docker/requirements-issue-tracker-engine.txt`、`infra/deps.py check --target container`、`ethernet/monitor/cron.sh` 的 `issue_tracker_sync()`、`monitor/issue-tracker/issue-tracker-sync.py`。
- 成功标准：主机清单中的每一台都有：重建前的拒绝记录（或「在本卡之前已重建」的证据）、新 image ID、在运行中的新容器里执行引擎关卡输出 `"verified": true` 与 `"distributions": 36`、`deps.py check --target container` 退出 0、首轮 prod 采集的 `[ISSUE-TRACKER]` 行不是导入失败。

### 前置条件与输入

- 项目输入：当前精确源码树（记录 HEAD 与 tree）；owner 确认的 Docker 主机清单，证据里只记编号和架构，不记主机名或地址。
- 外部依赖：构建机能访问 PyPI 或组织批准的镜像源；第二阶段离线 bundle 做好之前，没有离线构建路径。
- 所需权限：owner 书面授权的维护窗口（替换镜像会重启容器内的服务）；各主机的 sudo。
- 初始状态：逐台记录现有 image ID、容器状态、当前 release 和 `cronjob.log` 末尾。

### 步骤

1. 先选一台 amd64、一台 arm64 主机作金丝雀；金丝雀完成全部步骤后，再做其余主机。
2. 拒绝见证（建议至少在金丝雀上做，只在维护窗口内做）：主机已同步新 release、仍是旧镜像时执行一次 load。预期在激活前拒绝，报 `image-coupled source is missing/differs … build a compatible image`，当前 release 和服务不变。记录退出码和完整消息。
3. 按 `TC-REAL-DEPS-ENGINE-IMAGE-001` 第 1 步构建并替换镜像（`sudo ./infra/docker/deploy.sh build`），保存构建日志。
4. 在运行中的新容器里（`docker exec http-ztp …`）执行：
   - `/opt/http-ztp/venv/bin/python /opt/http-ztp/source-tree/infra/docker/activate.py verify-issue-tracker-engine-runtime`，不带其他参数：输出 `"verified": true`、`"distributions": 36`，与构建日志一致；
   - 在容器源码根目录执行 `/opt/http-ztp/venv/bin/python infra/deps.py check --target container --json`：退出 0。
5. 执行一次正常 load，确认激活成功；等下一轮 prod 采集，记录 `cronjob.log` 的 `[ISSUE-TRACKER]` 行（项目已启用 issue-tracker 时）。
6. 汇总：每台一行，列出编号、架构、新旧 image ID、步骤 2 的拒绝消息或「本卡前已重建」、步骤 4 的两份输出、load 退出码、首轮 `[ISSUE-TRACKER]` 行。清单中的每台都有一行，本卡才算完成。

### 预期结果

- 正向结果：每台主机的步骤 3–5 如上，汇总完整。
- 拒绝/失败结果：旧镜像加新 release 在激活前拒绝，当前 release 与服务不变。引擎关卡报缺分发、版本不符、`has a file outside` 或 `has no file inventory` 时，按构建失败处理，不部署该镜像，记录分发名和路径。
- 不允许的副作用：不读取、不打印任何凭据；有主机没做就不宣称完成；不为让关卡通过而修改引擎清单或 `activate.py`；不用构建机的结果代替运行中容器的复核。
- 需要保存的证据：每台的构建日志、新旧 image ID、步骤 2 的退出码和消息、步骤 4 的两份输出、load 退出码、`cronjob.log` 片段，以及源码 HEAD 与 tree。

### 故障注入与清理

- 故障注入：改坏哈希、删掉 openai 一行等构建失败注入沿用 `TC-REAL-DEPS-ENGINE-IMAGE-001`，不在每台主机重复。某台重建中途失败：保留旧镜像和旧容器，该主机留在旧 release，记录失败后重新构建。
- 清理与回滚：保留旧镜像，至少到该主机首轮 `[ISSUE-TRACKER]` 行确认之后；是否删除由 owner 决定。回滚到旧镜像时必须同时回到旧 release，因为旧镜像不能激活新 release。
- 重复执行：对已重建的主机再做步骤 4，输出应相同；再次 build 不改变引擎关卡的输出。

### 自动化状态

- [x] 本地合同已在 `test_cases/test_issue_tracker_engine_runtime.py`、`test_cases/test_deps_table.py`、`test_cases/test_deps_table_workflow.py`、`test_cases/test_ztp_container_runtime.py`（不建镜像，不连主机）
- [ ] 修复前能够稳定失败：不适用，本卡登记退役后的现场滚动，不对应新的代码修复
- [ ] 修复后通过：本卡不预填，定向运行结果以测试窗口的记录为准
- [ ] 已纳入全量 discovery（需正式本机 load 的全量证明，未执行）
- [ ] 逐台 Docker 主机重建与运行中容器复核（本卡，NOT RUN）

## TC-REAL-FULL-SHARD-001 — 两阶段分片全量的专用会话同版对照、原超时余量与收益

- 状态：**PASSED（DEV，2 对，2026-11-06～07）**。自动化（`test_change_aware_test_runner.FullShardDirectTests`、`FullShardReviewFixTests`、`test_full_shard_workflow`）只证明计划、覆盖与跳过等价和门禁机制；收益、原超时余量与负载下稳定性只能在本卡的专用会话中测得。完成前 `--all --sharded` 只作候选，不用于正式 load、同步或发布证明；DEV 在下面「结果」所列的对照通过后，分片全量可以签正式证明（owner 11-06）。
- 前置条件：macOS/APFS 本机，接电源、不合盖、无睡眠；没有不受信任的同 UID 进程，也没有其他全量、Docker 或计时作业；可用空间足够容纳 10 个 APFS clone 与证据目录；`--sharded` 目标目录位于仓库外、与仓库同卷、父目录 gid 等于用户主 gid；`TMPDIR` 指向用户自有目录，且它与 `--sharded` 目标目录都不在 `/tmp`、`/var/tmp`（按 realpath，含 `/private/tmp` 下的任何子目录）之下——runner 在任何车道运行前拒绝（按 realpath 与各级祖先 dev/inode）。两者应放在同一个专用父目录下：新建、0700、gid 为用户主 gid，不被任何进程当作 TMPDIR，运行期间没有其他作业在它或它的祖先中新建条目（不要用共用的 `runs/`；`getconf DARWIN_USER_TEMP_DIR` 比 `/private/tmp` 安静但仍是本用户各进程共用的 TMPDIR）；开跑前与结束后各记录一次该父目录及其祖先的 `stat`，审计 `chain_drift` 逐阶段记录（2026-10-24 S0：车道 TMPDIR 在 `/private/tmp` 下时，9 个按祖先 stat 九元组检查的用例 HOLD，证据与 `test_load_release_transaction` 车道对 `/tmp` 的直接写入一致，机器其他进程的写入份额未能排除）；两臂所用 checkout 在开跑前都已有空的被忽略文件 `.deployment.lock` 与 `monitor/.generate-monitor-html.lock`（测试经产品打包代码读到它们，计划不审阅这两个形态；缺少时分片按未审阅的被忽略文件变化拒签）；主 checkout 带有已 fetch 的 `refs/remotes/origin/v2`（历史 P 锚点），HEAD 到它的第一父链无 merge，并在开跑前记录 `git rev-parse refs/remotes/origin/v2` 与 `git rev-list --first-parent --merges refs/remotes/origin/v2..HEAD`（须为空）的原样输出。所用候选树、计划 sha256、预登记文件 sha256 在第一次运行前冻结。
- 步骤与预期：在同一候选树的克隆中，按预登记顺序交替运行「串行 `--all -v`」与「`--all --sharded DIR -v`」；对数按 owner 11-06「看时间」：至少 1 对，时间够再加，任何一对不通过都不签（TEST 原写至少 3 对、覆盖早晨、夜间、下午三个时段）；每对两臂都必须全绿，分片审计的执行集合与串行 `-v` 日志的用例集合逐项相等，分片审计的 `skips`（跳过项 id 与原因）与串行 `-v` 日志的全部 `skipped` 行逐项相等（在有私有文档层的正式 checkout 中，两臂都不得出现私有层 holder 跳过）；分片的 `full_suite_attestation` 与串行逐字节相等；分片审计的 `problems`（含 `gate_problems` 与 `non_gate_problems`）为空；各车道 `leftovers`（新增、消失与未审阅的被忽略文件，私有 TMPDIR 内容；清单、个数与 sha256）逐对原样留存，全部车道新增被忽略文件的并集按形态（随机后缀归一）须与串行运行后主 checkout 新增的被忽略文件逐项相等（S0 与串行 armG 已实测相等：611 个文件、4 种形态），私有 TMPDIR 内容的并集按前缀与串行运行后 TMPDIR 的新增内容对照记录；`chain_drift` 逐对留存。逐次记录 run_wall、total_wall、阶段 A/B（含 `phase_*_started_epoch`/`ended_epoch`）、各车道秒数（`started_epoch`、`ended_epoch`、`wall_seconds`、`prepare_seconds`、`gate_seconds` 与车道自报的 `lane_tests_started_epoch`、`lane_finished_epoch`）、10 次 clone（7 条车道时 9 次；`cp -c -R`）各自的耗时与被忽略文件扫描（`ls-files --others --ignored`）的总耗时、主 checkout 的被忽略文件个数（审计 `ignored_inventory.count`）、胶囊用例秒数与 1500 秒回放余量、时限敏感用例（计划 `phase_b_reasons` 所列各项，以及阶段 A 中 handoff `test_all_scope_order_and_every_slot_echo_mutation_fail_closed` 等同族用例）的通过与可测余量、load1 与外部进程采样。判据（全绿、覆盖等价、墙钟门槛、最小余量）在运行前写定，不事后调整。
- 清理与风险：成功运行由 runner 删除 clone、私有 TMPDIR 与 pyc 前缀（被忽略遗留与 TMPDIR 遗留随之删除，只留审计清单）；失败运行保留全部证据，审阅后由操作员删除。阶段 A 只有测试结果失败或未审阅的被忽略文件变化时阶段 B 仍运行（整次失败、不签证明），runner 能直接检出的隔离或门禁问题才跳过阶段 B。被忽略文件形态的审阅（计划 `leftover_allowlist`）依据测试源码的静态普查，可能遗漏经产品代码间接读取的情形，也看不到就地改写已有被忽略文件；任何一对中串行臂失败而分片臂通过，都按跨车道遗留依赖处理：撤回相应审阅条目，不改测试、不放宽判据。只影响断言检出力、两臂用正确代码都绿的差异，本卡的对照发现不了，只能靠审阅时检查产品代码中的遍历。任何红按 `CHANGE_AWARE_TESTING.md` 全量失败规则处理，不重跑、不放宽、不改时限。风险：同 UID 进程干扰、端点安全软件对新 clone 的首次打开开销、共享机负载使时限敏感用例变红；本卡不证明任意负载下稳定，也不授予 AIR/prod 验证或最终发布资格。克隆风险（REVIEW-1 L4，代码不改）：车道 clone 用 `cp -c -R` 复制整个工作树，包括被忽略数据（REVIEW-1 实测正式 checkout 有 94,753 个被忽略文件，devSHARD 克隆为 0），一次运行做 10 次 clone 和 21 次被忽略文件扫描（7 条车道时 9 次、19 次；次数由审计的 `lanes_prepared` 推出：每条车道在 prepare 和 leftover 门禁各扫一次，主 checkout 另扫一次）；`cp -R` 遇到不可读、socket 或他人属主的被忽略项时会继续复制但退出码非 0，整次运行以「clonefile copy of the checkout failed」加 cp 的 stderr fail closed，须先清理或修正这些被忽略项再重跑；`cp -c` 不能克隆时会静默退回完整拷贝，现有同卷（st_dev）检查不能证明 APFS clonefile 生效，磁盘与时间开销须按完整拷贝预留并以上述 clone 计时确认。容器风险（REVIEW-1 L7，代码不改）：在没有回收型 PID 1 的 Linux 容器里，`test_lane_deadline_terminates_the_whole_process_group` 的孙进程被终止后成为僵尸，`os.kill(pid, 0)` 仍然成功，该直测会红；CI 的两个 workflow 都直接跑在 ubuntu-24.04 VM（systemd 为 PID 1）上不受影响。在容器中运行治理测试前须确认 PID 1 会回收子进程（例如 `docker run --init`），否则该红按环境缺口登记，不得据此修改或跳过该测试。
- 结果（DEV，候选 `b09cf72`）：预登记 `http-v3.1-doc/设计/v3.1.0分片对照预登记.md`（写定后只读）；每臂都在候选的新克隆里跑，两臂工作区字节清单相同；判读工具 `scripts/shard/judge_pair_v2.py`（v1 漏读 Python 3.9 打印的裸 `skipped '<原因>'` 类级跳过行，勘误后换 v2，第 2 对的数据产生前已登记）。
  - 第 1 对（串行 11-06 21:35 起，分片 23:44 起）：C1～C6 全部通过；串行 7376 s，分片 `total_wall_seconds` 2246.8 s。
  - 第 2 对（分片 11-07 10:09 起，串行 10:53 起）：C1～C6 全部通过；串行 7626 s，分片 2283.6 s。
  - 两对的胶囊回放都在 700 s 以内，没有车道触发 deadline，没有 `TimeoutExpired`、`timed out`、`deadline` 行；两臂唯一的跳过 holder 是新克隆缺私有文档层时按合同出现一次的 `PrivateDocumentationContractTests` 跳过。v3.1.2 起 phase A 8 条车道（UFM 3 片）；同版对照的 2 对是 7 条车道时的结果，8 条车道下的负载由 v3.1.2 的正式分片全量证明。

## TC-REAL-LINUX-FDINFO-001 — Linux 当前 FD 的 flock 归属只读查询（R22 分步，取自 TEST `6595761`）

- 状态：**NOT RUN / REAL_ENV REQUIRED**。生产代码随 v3.1.0 的 11-load 批进入（`11-load.py`：`_read_runtime_lock_fdinfo`、
  `_require_runtime_lock_guard`，经 `_require_runtime_restore_guard` 保护同项目 A 运行时回执的恢复）。自动化
  `test_runtime_lock_fdinfo`（取 TEST `f384f73` 整份，去掉两个依赖已删 setup 切换 WAL 测试的用例，见 v3.1.0 AP-b）
  在 macOS 上只能用明确声明的 Linux fdinfo 模型；真实 `/proc/self/fdinfo` 的锁行只能在 Linux 上测。
- 前置条件：Ubuntu 22.04（AIR 管理服务器）或 24.04；当前精确干净树；不在运行的 load、setup、bringup；普通私有实文件
  作为锁文件；不需要 root。
- 步骤与预期：
  1. 在同一锁文件上依次构造：自己持 SH、自己持 EX、另一进程持 EX 后释放、dup 后 exec 的子进程、UN 后复用；
     每一步读本进程 `/proc/self/fdinfo/<fd>` 的 `lock:` 行，记录 READ/WRITE/空。
  2. 预期：只有调用方当前 FD 自己持有的 EX 被认作 WRITE；他方持有或已释放的锁不被当作授权；查询本身不取锁
     （独立 SH witness 在查询前后都能取得）。
  3. 运行 `python3 -B test_cases/run_related_tests.py` 选中的 `test_runtime_lock_fdinfo`，结果与 macOS 模型一致。
- 证据：每一步的 fdinfo 原文、dev/inode、进程关系；不记录任何秘密。
- 清理与风险：删除测试锁文件；只读查询，不改 OFD flags。Linux 内核 fdinfo 格式若与模型不同，以实测为准修模型，
  不放宽生产判定。

## TC-REAL-AIR-DERIVED-INVENTORY-001 — load 派生 AIR 清单与 manual-ztp、12-ztp-monitor 的消费（取自 TEST `3403f30`，不含 Docker）

### 基本信息

- Case ID：`TC-REAL-AIR-DERIVED-INVENTORY-001`。
- 名称：load 把客户输入与派生 AIR 清单分开绑定；manual-ztp 与 12-ztp-monitor 按 parent 的
  `generated_inputs` 消费。
- 类型：real-environment / scenario / failure-injection。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：TEST F22 子包 1、2（`3403f30`）及 REQ23 的 `imported_configs` 摘要（`3e7f8c9`）。v3.1.0 M1a：
  生产者随 11-load 批进入（L0 的 `11-load.py`、P4 的 `c1-generate_dhcp.py --inventory-output`），两个消费者在 FP1
  诊断后补入（manual-ztp、12-ztp-monitor）。TEST 原卡的 Docker 部分不在本卡：`infra/docker/activate.py` 还不认
  `generated_inputs`，是 v3.1.0 的已知限制，放到阶段 6。第三个消费者是 90-c2 的 AIR 生成（读 load 经 `--csv`
  交来的派生清单），v3.1.0 的 11-load 批漏带，v3.1.2 BF-11 补入（问题文档 I-057）。
- 自动化文件与测试方法：
  - 生产者：`test_load_release_transaction` 的 `test_parent_binds_source_and_effective_inventory_independently`；
  - manual-ztp：`test_load_release_transaction` 的 `test_manual_consumes_real_derived_parent_and_rejects_derived_drift`、
    `test_manual_real_parent_rejects_derived_permissions_and_empty_content`、
    `test_manual_derived_authority_rejects_unsafe_paths_before_release_id`、
    `test_manual_derived_authority_direct_rejects_alias_hardlink_and_writable_file`、
    `test_manual_derived_inventory_exact_producer_contract_direct`；
  - 12-ztp-monitor：`test_monitor_derived_parent_release`（direct，以及 load→monitor workflow）、
    `test_monitor_imported_configs_parent_release`；
  - 90-c2 的 AIR 生成：`test_air_link_endpoint_contract` 的 `test_air_generation_uses_explicit_csv_not_stale_default`。
- 适用平台：management-server（Native，AIR 管理服务器 Ubuntu 22.04）/ AIR。

### 风险与目标

- 要防止的故障：AIR load 后 parent 的 `release_id` 含 `generated_inputs`（用了 `--import-configs` 时还含
  `imported_configs`），消费者却按旧的摘要基础重算，结果 manual-ztp 拒绝每一台设备、ZTP monitor 每轮失败；
  或者反过来，消费者接受了被改动、被替换或权限被放宽的派生清单。
- 涉及的模块和状态边界：`DAY0-Prepare/11-load.py`（生成私有派生清单，写 parent）、
  `ztp/config/isc-dhcp-server/c1-generate_dhcp.py --inventory-output`、
  `ztp/manual-ztp.py::validate_parent_release_binding` 与 `verify_prepared_release_binding`、
  `DAY0-Prepare/12-ztp-monitor.py::load_release_identity`、
  `ztp/config/cumulus/template/90-c2-generate_configs.py::generate_air_hostname_configs`。
- 成功标准：客户设备 CSV 的字节、inode、mtime 不变；parent 同时绑定 `inputs.devices`（源）和
  `generated_inputs.effective_devices`（派生）；manual-ztp 预检和 monitor 都接受这个 parent；派生清单被改动后，
  两者都在动设备或发布页面之前拒绝。

### 前置条件与输入

- owner 授权的隔离 AIR 管理服务器和项目副本；当前源码的正式 full proof。
- 项目有 AIR 拓扑（项目 `99-output-p2p/p2p-air.json`：v3.1.1 起 `b-xlsx_to_dot.py` 以这个固定名写出，旧的
  `<P2P 文件名>-air.json` 不再被读取，I-031），`--switch` 为 all 或 eth，部署范围不是 prod。只有这时 load 才生成派生清单。
- 先保存客户设备 CSV、P2P、global、拓扑策略和健康 parent release 的 SHA-256，并记录服务状态。
- 不在真实客户源文件上做篡改负例，负例只在隔离副本上做。
- 权限：运行 load 和 manual-ztp 的正常操作员权限。

### 步骤

1. 执行 AIR load，DHCP enabled、disabled 各一次。确认项目下生成 `.load-inventory-*/02-devices_config.csv`：目录
   0700，文件 0600、单链接；parent 含 `generated_inputs.effective_devices` 的 path 和 sha256。
2. 对一台 eth 设备、一台 AIR 设备运行 `ztp/manual-ztp.py`，不加 `-y`。预检会先做 release 绑定检查，然后在
   执行前确认提示处回答否，不改设备。
3. 等 12-ztp-monitor 完成至少一轮，确认报告引用的 release_id 等于 parent 的 release_id。
4. 在隔离副本上逐项篡改，每项做完后重做第 2、3 步，再恢复：
   - 派生清单改一个字节；
   - 派生目录改成 0755；
   - 派生文件改成 0644；
   - 用软链接替换派生文件；
   - parent 的 path 改成 `../02-devices_config.csv`，并按同一摘要基础重算 release_id。
5. 两次 load 之间合法修改客户输入后重新 load，确认建立新的派生快照，第 2、3 步重新通过。
6. 如果现场使用 `--import-configs`：确认 parent 含 `imported_configs`，第 2、3 步通过。
7. 隔离副本上让客户 CSV 留一条当前 AIR JSON 没有的 air 行（例如先全量 AIR load 再 `--mini`，或副本的 P2P 删一台
   后重新生成 AIR json），再做 AIR load：load 不因「02-devices_config.csv 中的 AIR 设备不在 AIR JSON」失败；
   `99-output/<ts>_air/` 的设备集合与派生清单的 air 行一致；客户 CSV 字节不变。

### 预期结果

- 正向结果：第 1～3、5～7 步通过；源 CSV 不变；DHCP disabled 时五个 DHCP 输出不变。
- 拒绝/失败结果：第 4 步的每一项，manual-ztp 预检报 derived inventory 相关错误，monitor 报「派生 inventory」
  相关错误，都发生在连接或改动设备、发布页面之前。
- 不允许发生的副作用：消费者不写、不修复派生清单；不回退去读客户源 CSV；不改设备配置。
- 需要保存的证据：完整终端；源与派生清单的摘要；parent 的 `inputs.devices` 和
  `generated_inputs.effective_devices`；manual-ztp 预检输出；monitor 日志中的拒绝行；子 release 的设备集合。
  不记录任何秘密。

### 故障注入与清理

- 输入篡改：只做第 4 步列出的几项。同一轮生成期间修改客户源或派生文件，load 应在提交前拒绝（生产者行为，
  自动化见 `test_parent_binds_source_and_effective_inventory_independently`）。
- 清理/回滚验证：保留已提交 parent 引用的派生目录和审计证据；只清理本轮失败的私有暂存目录；恢复隔离副本和
  服务前像。不得删除其他运行或现有 parent 使用的目录。
- 重复执行与幂等性：同一输入重复 load，派生清单摘要相同；消费者重复预检的结果一致。
- 风险：AIR 地址冲突、服务切换。失败时服务保持停止，不自动重试，不放宽输入漂移门禁。

### 自动化状态

- [x] 已加入上述测试模块（manual-ztp 与 `test_monitor_derived_parent_release` 是 TEST 原文；
  `test_monitor_imported_configs_parent_release` 是 v3.1.0 补的 DEV 侧 direct）。
- [x] 修复前能够稳定失败。
- [x] 修复后通过。
- [x] 已纳入全量 discovery（模块已登记 manifest、已分到车道，2026-11-09 在 `81bb842` 上核对）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。

## TC-REAL-ACTIVATE-PROJECT-001 — setup 经 activate-project 指针切换项目（本机两个项目；服务器单项目重复 load）

- 类型：real-environment / scenario / failure-injection。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应：R-016 详细设计 v1.1 §1、§2、§4.2、§11；v3.1.1 详细工作指导 WP-3（Q1、Q4、N4、O6、O13、Q5）。
  自动化部分：`test_cases.test_activate_project_contract`（direct：6 步、退出码、切换、参数、崩溃后重跑）与
  `test_cases.test_activate_project_workflow`（复制的工作区里 setup P → load `--dry-run` → setup Q → 读者看到 Q）。
- 平台：local（macOS 工作站）；management-server（AIR 管理服务器，Ubuntu 22.04，单项目，R-016 的前提）。
- 风险与目标：自动化只在临时工作区里跑合成项目，无法证明：真实工作区第一次运行时把直连原文改成经指针的原文、
  用户自建链接（`02-devices_config.csv`、`p2p.xlsx -> p2p/<工作簿>`、`p2p/` 指向外部目录）在切换前后不被改写、
  交互终端里的一次询问、切换中途被打断后重跑能补齐，以及服务器上 load 调 setup 后各读者经指针取到同一个项目。
- 前置：本机两个完整项目 P、Q（脱敏副本或 owner 授权的项目），工作区为当前精确源码；服务器为可快照回滚的
  AIR 管理服务器，已部署当前源码。开始前保存：`ls -l DAY0-Prepare/activate-project`、
  `find . -path ./DAY0-Prepare -prune -o -type l -print0 | xargs -0 ls -l` 的输出、两个项目目录的文件清单与 SHA-256。
- 步骤：
  1）本机交互终端 `python3 DAY0-Prepare/01-a-setup.py P`：指针 -> P，不询问；`--status`（WP-4）正常。
  2）`python3 DAY0-Prepare/01-a-setup.py Q`：只问一次；输入 `y` 拒绝并以 1 退出，指针仍 -> P；再运行并输入 `yes` 切换。
  3）对比第 1、2 步后的链接清单：除 `activate-project` 外，规格表各行与逐把公钥链接的原文不变。
  4）给 Q 制造一个输入错误（例如 02 里一行 type 写错），`-y` 运行：以 2 退出，工作区与两个项目的清单、SHA-256 不变；
     加 `--force` 再运行：只警告并完成切换。改回 Q 的输入。
  5）在第 3 步（核对）和第 4 步（切换）处各用 Ctrl-C 打断一次，再运行 `-y`：结果与一次完整运行的链接清单一致，
     `DAY0-Prepare` 下没有残留的 `.activate-project.*.tmp`。
  6）`--csv-dir` 被拒绝（退出码 2），提示改用项目里 `02-devices_config.csv -> 外部文件` 的链接；
     项目参数写成 `template`、`P/子目录` 或工作区外的路径时以 2 退出。
  7）服务器：对同一个项目连续两次 `11-load.py`；第二次 setup 打印 activate-project 已指向该项目，服务、worker、
     页面读到的项目不变。
- 预期：本机切换只改指针；校验失败什么都不改；切换后的错误以 1 退出但指针已切换，重跑补齐；服务器上不跨项目切换。
- 不允许：项目目录里的用户文件或用户链接被改写、删除；工作区出现指向项目外的写入；服务器上只跑 setup 切换（R16-16）。
- 证据：每一步的命令输出、退出码、上述清单与 SHA-256 前后对比。
- 清理与风险：本机用 `-y` 切回原项目并核对清单；服务器恢复快照。未执行前为 NOT RUN，不得写 PASS。
- 补充段（WP-11，R-014 第 3 条；v3.1.1 LP 补齐 `laptop.pub` 一条）：**P2P 放在 `p2p/` 链接目录的项目，上传到 AIR 后能正常 load**。
  自动化部分：`test_cases.test_project_link_inputs_workflow`（`ProjectLinkInputsWorkflowTests` 四例，合起来覆盖 setup、load
  `--dry-run`、打包、写前守卫落盘与 sync；`LPLaptopKeyLinkLoadWorkflowTests`：`laptop.pub` 链到项目外时 setup → load `--dry-run`
  → load 计划的 setup 子命令；`RV5FormalLoadWithUserLinksWorkflowTests` 三例：02 链到项目外、`p2p/` 链到项目外、schema 2
  项目两种链接同时存在，真实 setup + 真实 `11-load.py main()` 非 dry-run 跑到提交，pin 等于链接目标的 sha256——v3.1.1
  RV5、RV6 补，第四轮审查 B1）与 `test_cases.test_ssh_key_preparation_contract.LPLinkedLaptopKeyConfigOnlyPreflightContract`
  （本机 load 的公钥预检）。自动化不能证明：真实 AIR 管理服务器上的受控部署与服务器 load、本机工作区上的正式 load（测试里
  的正式 load 跑在替身服务和 DHCP 上）、真实外部资料目录。
  - 前置：本机项目 `p2p -> <外部资料目录>`、`p2p.xlsx -> p2p/<工作簿>.xlsx`；`02-devices_config.csv` 与 `laptop.pub`
    都是指向项目外的链接（`laptop.pub -> <操作员自己的公钥>`）；本机 setup、load `--dry-run`、本机正式 load 均通过；
    `test_cases.test_project_link_inputs_workflow` 绿。开始前保存：各链接的原文与 realpath、链接目标的 sha256、
    外部资料目录的文件清单（只记文件名与 sha256，不拷贝内容）。
  - 步骤：本机正式 load → `tar-for-upload.py` 打包 → 上传到 AIR 管理服务器并受控部署 → 服务器 load。之后改一次外部 02，
    `sync-code.py` 同步，再跑服务器 load。
  - 预期与证据：
    - 本机正式 load 走完：输出「输入检查通过：…keys=laptop.pub,mgmt-server.pub」，没有「项目公钥身份无效」；load 之后
      `laptop.pub` 仍是原链接、外部公钥字节不变，`~/.ssh` 里的 key 没有被换进项目（WP-11 D1，v3.1.1 LP 修复）。
    - 包内 `03-linked-inputs.json` 列出每个链接、真实路径和 sha256；服务器项目目录里这些名字都是普通文件，字节与回执
      sha256 一致；没有 `p2p`、`p2p.xlsx` 悬空链接；服务器 load 用 `03-selected-p2p.json` 选中根目录工作簿并成功生成；
      外部资料目录的其它工作簿没有被上传。
    - sync 之后：服务器上 02 仍是普通文件、内容更新，服务器 load 成功；`laptop.pub` 仍是普通文件，字节等于外部公钥。
  - 清理：按 unload 卡；本机外部目录与操作员的公钥不受影响。
  - 风险：服务器 load 会停、起服务（同第 7 步）；外部资料目录里是现场资料，证据只记文件名与 sha256。

## TC-REAL-IB-CSV-001 — 混合场景（ETH 走 ZTP、IB 走 bringup）下的独立 ib.csv

### 基本信息

- Case ID：`TC-REAL-IB-CSV-001`。
- 名称：IB 用项目自己的 `ib.csv`（总清单的子集）时，本机 setup、本机正式 load、上传与同步、服务器 load、IB/UFM
  采集和监控页都使用这份清单；ETH 照常走 ZTP。
- 类型：real-environment / scenario。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：R-016 详细设计 v1.1 §10.2（owner 2026-11-04 决定 E「按照默认处理」）；需求文档 R-016 的
  2026-11-05 一段（`ib.csv` 是 `02-devices_config.csv` 的子集，只允许以太网类型改成 `eth_jump`；使用方是 bringup
  系列和采集，不是 load）；v3.1.1 详细工作指导 WP-12（AP-c）。
- 自动化文件与测试方法：`test_cases/test_independent_ib_csv_workflow.py`：
  `IndependentIbInventoryWorkflowTests` 的三个用例（setup → load `--dry-run` → 打包 / 安装校验 / 同步 → 读者；三种
  形态；R22 字节绑定），以及 `IndependentIbInventoryDirectTests`。
- 适用平台：local（macOS 本机）/ management-server（Native，AIR 管理服务器 Ubuntu 22.04）/ AIR。

### 风险与目标

- 要防止的故障：IB 的采集、监控页或 bringup 工具仍读总清单，看到不属于 IB 清单的设备；`ib.csv` 是链接时，上传或
  同步后服务器上留下悬空链接；`ib.csv` 在打包后被改动，服务器拿到的与本机审过的不是同一份；没有 `ib.csv` 的旧项目
  打包失败。
- 涉及的模块和状态边界：`DAY0-Prepare/01-a-setup.py`（模板补齐、`infiniband/ib.csv` 链接）、`DAY0-Prepare/11-load.py`、
  `tools/_package_common.py`（物化、R22 字节绑定）、`tools/tar-for-upload.py`、`tools/sync-code.py`、
  `tools/deploy-upload-archive.py`、`monitor/generate-monitor-html.py`、`monitor/tools/switch_collection_gate.py`、
  `infiniband/monitor/cron.sh` 与采集 worker（读 `infiniband/monitor/ib.csv`）。
- 成功标准：`infiniband/ib.csv` 及其 4 个别名都到达项目的 `ib.csv`；服务器项目里的 `ib.csv` 是普通文件，字节与本机
  一致；监控页 IB/UFM 区和采集只出现 `ib.csv` 里的设备；ETH 的 ZTP、DHCP 输出与不拆清单时相同。

### 前置条件与输入

- owner 授权的隔离 AIR 管理服务器和项目副本；当前源码的正式 full proof。
- 项目的 `02-devices_config.csv` 含 ETH（ZTP）设备和 IB 设备；`ib.csv` 是它的子集：总清单的一部分 IB 行，加上
  type 改成 `eth_jump` 的 oob-leaf。另准备 `ib.csv -> p2p/ib.csv`（`p2p/` 链到项目外资料目录）的同一项目副本。
- 外部依赖：AIR 仿真里的 ETH 交换机走 ZTP；IB 交换机和 UFM 可达（bringup 的真实写操作不在本卡）。
- 所需权限：本机操作员；服务器上 load 的正常权限。
- 初始状态：记录本机与服务器上 `02-devices_config.csv`、`ib.csv` 的 sha256，以及服务状态。

### 步骤

1. 本机：普通文件形态的 `ib.csv`，跑 setup、本机正式 load。核对 `infiniband/ib.csv`、`infiniband/monitor/ib.csv`、
   `infiniband/bringup/{xdr-upgrade,ufm-setup-upgrade,xdr-initial-setup}/ib.csv` 的 realpath 都是项目的 `ib.csv`；
   `ethernet/eth.csv`、`nvlink/nvsw.csv` 仍到 `02-devices_config.csv`。
2. `tar-for-upload.py` 打包，受控部署到 AIR 管理服务器，服务器 load。
3. 等 IB/UFM 采集至少一轮，打开监控页；查看采集门禁的 yaml-backup 目标。
4. 改本机 `ib.csv` 的一行（仍是子集），`sync-code.py` 同步，服务器 load，重复第 3 步。
5. 换成 `ib.csv -> p2p/ib.csv` 的项目副本，重复第 1～3 步。
6. 换成不拆的项目（删掉项目里的 `ib.csv` 后跑 setup，得到模板默认链接 `ib.csv -> 02-devices_config.csv`），重复
   第 1～3 步。

### 预期结果

- 正向结果：每一步 setup、load 返回 0；服务器项目里的 `ib.csv` 是普通文件，sha256 等于本机 `ib.csv`（或链接
  目标）的 sha256；链接形态时包内 `03-linked-inputs.json` 有 `ib.csv` 一条（链接原文、真实路径、sha256）；监控页
  IB/UFM 区和采集只有 `ib.csv` 里的设备，总清单里多出的 IB 行不出现；第 6 步与拆分前的行为相同（IB 设备来自总清单）。
- 拒绝/失败结果：打包过程中改动 `ib.csv`（或它的链接目标），打包以「package input drifted before publication」或
  「packaged ib.csv differs from its bound bytes」拒绝，不留下包。
- 不允许发生的副作用：setup 不改写用户自己的 `ib.csv` 或链接；不往 `p2p/` 指向的外部资料目录里写；服务器上没有
  指向打包机路径的悬空 `ib.csv` 链接；ETH 的 ZTP、DHCP 输出不因 `ib.csv` 改变。
- 需要保存的证据：完整终端；各链接的 realpath；本机与服务器 `ib.csv` 的 sha256；包的成员清单与
  `03-linked-inputs.json`；监控页截图或生成的 IB/UFM 设备清单；采集日志里本轮的设备名单。不记录任何秘密。

### 故障注入与清理

- 输入篡改：只在隔离副本上做「打包过程中改 `ib.csv`」；`ib.csv` 不是子集时的比对随 bringup 系列接入（D1b、A2、
  B0、BU1.3），不在本卡。
- 清理/回滚验证：恢复隔离副本与服务前像；服务器项目里的 `ib.csv` 按需求是用户文件，清理时按 unload 卡处理，不单独
  删除。
- 重复执行与幂等性：同一输入重复 setup、load、打包，`ib.csv` 字节和包成员一致；setup 不改动已有的 `ib.csv`。
- 风险：AIR 地址冲突、服务切换；失败时服务保持停止，按 load 的提示重跑。

### 自动化状态

- [x] 已加入 `test_cases/test_independent_ib_csv_workflow.py`。
- [x] 修复前能够稳定失败（实现前 20 处红在预期断言上）。
- [x] 修复后通过。
- [x] 已纳入全量 discovery（模块已登记 manifest、已分到车道，2026-11-09 在 `81bb842` 上核对）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。

## TC-REAL-ACTIVATE-PROJECT-002 — 从旧部署迁移：v3.1.0 部署的 AIR 管理服务器第一次跑 v3.1.1 的 load，再看 `--status`

### 基本信息

- Case ID：`TC-REAL-ACTIVATE-PROJECT-002`。
- 名称：已由 v3.1.0 部署的环境，第一次运行 v3.1.1 的 load（load 调 setup）就把树里的直连链接迁移到
  `DAY0-Prepare/activate-project` 指针；再跑一次没有任何变化；`--status` 正常。
- 类型：real-environment / scenario / migration / failure-injection。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：R-016 详细设计 v1.1 §8 第 1～5 条与 R16-09；§4.3 与 §1 第 4 条（owner 2026-11-03：同名真实文件
  或目录报错、不中断、不删除）；v3.1.1 详细工作指导 WP-10（REAL_ENV 一行）。
- 自动化文件与测试方法：`test_cases.test_activate_project_workflow.DirectLayoutMigrationTests`：
  - `test_first_setup_migrates_the_direct_layout_and_a_second_run_changes_nothing`（含迁移后 `--status`、load `--dry-run`）；
  - `test_a_v310_tree_with_a_real_log_directory_migrates_it_by_the_receipt`；
  - `test_a_real_file_or_directory_at_a_link_position_is_reported_and_kept_while_the_rest_migrates`；
  - `test_a_real_directory_at_a_retired_link_position_is_warned_about_kept_and_not_an_error`；
  - `test_a_migration_cut_off_midway_is_finished_by_the_next_setup`（R16-09）；
  - `test_after_the_migration_the_infra_writer_logs_beside_the_migrated_logs`（依赖 WP-9b）。
- 适用平台：management-server（AIR 管理服务器，Ubuntu 22.04，单项目，R-016 的前提）/ AIR。

### 风险与目标

- 要防止的故障：第一次 v3.1.1 load 之后，有固定链接还停在直连写法 `../DAY0-Prepare/<项目>/…`；指针没建或指错；
  公钥目录被换成链接、目录里的真实文件被删；`infra/logs` 仍是直连、日志丢失或迁移凭据残留；`ztp/.setup_manifest`
  还是旧内容；第二次 load 又改动链接；页面、worker、cron.sh、infra 写者读不到项目。
- 涉及的模块和状态边界：`DAY0-Prepare/11-load.py` → `DAY0-Prepare/01-a-setup.py`（`_reconcile_links`、
  `_switch_active_project`、`_process_pubkeys`、`_bind_infra_logs` 及回执函数、`_write_manifest`、`--status`）；
  `tools/project_contract.py`（`pointer_link_specs`、`active_project_dir`、`managed_infra_log_project`）。
- 成功标准：第一次 load 返回 0；规格表里 setup 写的每一行都是 `pointer_link_specs()` 的原文；指针 → 当前项目；
  4 个公钥目录是真实目录，每把非空 key 一条经指针的链接；`infra/logs` 经指针、日志都在；manifest 首行
  `# setup manifest — proj: <项目真实路径>`；第二次 load 前后链接清单逐行相同；`--status` 退出码 0。
- 自动化不能证明的：真实的 v3.1.0 树（夹具按 `f741269` 的规格表实测构造：v3.1.0 有 74 行，v3.1.1 新加的 19 行
  在旧树里没有，`monitor/99-output-ufm` 只在旧树里有；公钥目录只有 2 个）、Linux 上 `renameat2` 的日志迁移、
  以 root 运行的 load、sync/tar 带到服务器的代码与服务器上已有的链接、真实服务与页面、worker 的读取。

### 前置条件与输入

- Fixture / 项目输入：owner 授权的 AIR 管理服务器，可快照回滚；已由 v3.1.0 部署并 load 过一个项目 P（单项目），
  服务在运行。
- 外部依赖：v3.1.1 候选源码的正式 full proof；按手册 Runbook 3/4 的正常发布路径把 v3.1.1 带到服务器。
- 所需权限：Runbook 5 的 load 权限（sudo）。
- 初始状态（开始前只读保存）：`ls -l DAY0-Prepare/activate-project`（应当不存在）；
  `find . -path ./DAY0-Prepare -prune -o -type l -printf '%p -> %l\n' | sort`；4 个公钥目录的 `ls -la`；
  `ls -la infra infra/logs`；`ztp/.setup_manifest`；项目 `99-output-infra` 的文件清单与 SHA-256；
  服务状态（Apache、DHCP、12-ztp-monitor、worker、crontab）。不记录任何秘密。

### 步骤

1. 快照，保存上面的初始状态。
2. v3.1.1 代码到位、load 之前：`python3 -B DAY0-Prepare/01-a-setup.py --status`。只读；按手册 Runbook 5
   「迁移前的 status」，预期退出码 1，报没有激活的项目，规格表各行「指向别处」。
3. 按 Runbook 5 的命令对 P 跑一次 load。保存 setup 段的输出：`[LINK] <路径>: <旧原文> → <新原文>`、
   `[SWITCH] activate-project → P`、`[DEL] 旧公钥链接 …`。
4. `python3 -B DAY0-Prepare/01-a-setup.py --status`：退出码 0，`[OK] activate-project 与链接规格表一致`。
5. 与第 1 步对比：规格表各行改成经指针的原文；4 个公钥目录仍是真实目录（另 2 个由 setup 新建为真实目录），
   项目里没有的 key 的链接被删，目录里的真实文件还在；`infra/logs` → `../DAY0-Prepare/activate-project/99-output-infra`，
   日志的清单与 SHA-256 不变；`infra/` 下没有 `.logs-migration*`；manifest 首行指向 P 的真实路径。
   v3.1.0 留下的退役链接 `monitor/99-output-ufm` 已被删除（http dev 2026-11-08：与 4 个旧名同样处理）；
   这个位置如果是真实文件或目录，setup 只打 `[WARN]`、不计错、不删。
6. 对 P 再跑一次同一条 load：链接清单与第 5 步逐行相同，manifest 内容相同。
7. 读者：状态页、worker 一个周期、cron.sh 一次采集、`infra/deploy_infra.py` 写一条日志、`check_infra.py` 采集，
   都落在 P（infra 写者依赖 WP-9b）。
8. 故障注入（只在快照上）：
   - a）重做第 1～3 步，在 load 的 setup 段中途打断（Ctrl-C 或结束 load 进程），再跑 load：结果与第 5 步一致（R16-09）。
   - b）重做第 1～2 步，在一个固定链接位置放一个真实文件（例如 `ethernet/eth.csv`），跑 load：load 报失败（setup 以 1
     退出），这个文件不被删、其余链接照常迁移、指针已建；把文件移走后重跑 load 正常。
   - c）如果服务器上的 `infra/logs` 还是真实目录（REQ-19 之前的部署）：第一次 load 按回执把日志迁入项目；在迁移中途
     打断后重跑能完成；凭据残留时 setup 拒绝继续，按手册 V2 §12「infra/logs 迁移凭据残留」处理。

### 预期结果

- 正向结果：第 3～7 步通过；8a 重跑后与一次完整迁移一致；8c 日志的清单与 SHA-256 不变。
- 拒绝/失败结果：第 2 步退出码 1（迁移前的预期）；8b 的 load 失败、真实文件保留；8c 凭据残留时 setup 以 1 退出并
  给出凭据相关的报错。
- 不允许发生的副作用：项目里的用户文件或用户链接被改写、删除；公钥目录变成链接；日志丢失或重复；第二次 load
  改动任何链接；服务器上跨项目切换；手工改链接或删凭据来「修好」。
- 需要保存的证据：每一步的完整命令、输出和退出码；第 1、5、6 步的链接清单与 diff；公钥目录、`infra/`、
  `99-output-infra` 的清单与 SHA-256；manifest 前后内容；服务状态前后对比；指针和链接的属主（`stat`，R16-23 的
  降权在 v3.1.2 的 M6）。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：只做第 8 步列出的几项；不在真实客户源文件上做篡改。
- 清理/回滚验证：恢复快照，核对服务、链接清单与快照前一致；不手工删除锁、凭据或 manifest。
- 重复执行与幂等性：第 6 步；8a 打断后重跑。
- 风险：load 会停、起服务（服务切换）；AIR 地址冲突。失败时服务保持停止，按 DEV 规则修正后重跑 load，
  不自动回退到旧项目。

### 自动化状态

- [x] 已加入 `test_cases/test_activate_project_workflow.py`（`DirectLayoutMigrationTests`，6 例；infra 写者一例依赖 WP-9b）。
- [ ] 修复前能够稳定失败（迁移没有单独的实现，这是验收测试；改用变异对照，见 agentWP10 报告。退役链接一项是先红后绿）。
- [x] 修复后通过（集成头 `0ef1f7f` 加本包：除依赖 WP-9b 的一例外全部通过；叠加 WP-9b 的生产改动后全部通过）。
- [x] 已纳入全量 discovery（模块已在 suite `deployment-runtime` 和 workflow `activate_project_pointer_lifecycle` 的 tests 里；
  分片车道在集成时按 `lane_for_new_modules.py` 定，WP-3 建议 w0）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。未执行前不得写 PASS。

## TC-REAL-ACTIVATE-PROJECT-004 — unsetup 之后读者和页面的表现（服务器单项目；再 load 恢复）

### 基本信息

- Case ID：`TC-REAL-ACTIVATE-PROJECT-004`。
- 名称：管理服务器上 `02-unsetup.py` 删除指针以后，树里的固定链接保留并悬空，表示没有激活的项目；各读者、常驻服务和
  监控页按「没有激活的项目」跳过、等待或报错，不读到任何项目、不往任何项目写；对同一项目再 load 一次就恢复。
- 类型：real-environment / scenario / failure-injection。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：R-016 详细设计 v1.1 §4.4、§4.5、§5.1、§6、Q3 与 Q7（owner 2026-11-03「好的」）、§11「真机」一行的
  unsetup；v3.1.1 详细工作指导 WP-3「REAL_ENV」、WP-6（O14，owner 2026-11-07「同意你的建议。」）、5.3 表；WP-9a、WP-9b
  与 UNL 的落地（worker、monitor、读者、infra 日志、`13-unload --teardown-infra`）。
- 自动化文件与测试方法（合成目录、进程替身，未在 systemd/Supervisor、Apache、浏览器或 root 下运行）：
  - `test_cases.test_activate_project_unsetup_workflow`：`ActivateProjectUnsetupWorkflowTests.test_unsetup_leaves_dangling_fixed_links_and_setup_restores_them`、
    `UNLUnloadTeardownAfterUnsetupWorkflowTests.test_unload_hands_teardown_the_project_log_dir_that_survives_real_unsetup`；
  - `test_cases.test_activate_project_contract`：`WP6UnsetupTests`、`WP4StatusTests.test_no_pointer_is_reported_and_exits_1`、
    `WP9aServiceReaderTests`；
  - `test_cases.test_activate_project_services_workflow.ActivateProjectServicesWorkflowTests`：`test_worker_skips_a_cycle_without_a_pointer_and_resumes_after_setup`、
    `test_monitor_exits_when_the_pointer_names_another_project_or_is_gone`、
    `test_every_reader_names_the_pointer_project_not_where_a_linked_input_resolves`；
  - `test_cases.test_activate_project_readers_workflow.PointerReadersWorkflowTests.test_unload_and_infra_readers_follow_the_pointer_across_a_switch`；
  - `test_cases.test_req19_infra_log_contract`：`test_python_writer_and_collector_refuse_when_no_project_is_active`、`UNLTeardownLogDirTests`。
- 适用平台：management-server（AIR 管理服务器或一次性 Ubuntu 22.04 Native 管理 VM，单项目，R-016 的前提）/ AIR。

### 风险与目标

- 要防止的故障：unsetup 之后某个读者经一条仍能解析的链接或旧缓存读到原项目；把「没有激活的项目」当成别的错误
  （崩溃、`failed` 并关掉持续采集、Native 上 monitor 被反复拉起）；monitor 或 worker 往原项目写状态；经悬空链接在
  `DAY0-Prepare/activate-project` 位置建出东西；再 load 不能恢复。
- 涉及的模块和状态边界：`DAY0-Prepare/02-unsetup.py`；`DAY0-Prepare/01-a-setup.py`（`--status`、再激活）；
  `DAY0-Prepare/12-ztp-monitor.py`；`monitor/switch-collection-worker.py` 与 `monitor/tools/switch_collection_gate.py`；
  `monitor/manual-ztp-worker.py`、`ztp/manual-ztp.py`；`monitor/issue-tracker/issue-tracker-sync.py`、
  `monitor/issue-tracker/switch-status.py`；`ethernet/monitor/cron.sh`；`infra/deploy_infra.py`、`infra/check_infra.py`、
  `infra/infra-teardown.sh`；`DAY0-Prepare/13-unload.py`；`monitor/generate-monitor-html.py`（页面）；
  `DAY0-Prepare/11-load.py`（恢复）。
- 成功标准：第 2 步 unsetup 返回 0；第 3～8 步每个读者都给出下面写明的「没有激活的项目」表现，没有任何读者读到或写入
  原项目；第 9 步 load 返回 0，指针、链接和 manifest 恢复到第 1 步的状态，monitor、采集 worker、manual-ztp worker 重新运行；
  load 重启采集 worker 会清掉持续模式，所以 load 之后持续收集、持续备份是「未启用」，按第 9 步在页面上重新开启（这是预期，
  不是 load 回归）；页面由 load 启动的 monitor 在第一轮之后重新生成。
- 自动化不能证明的：服务后端（systemd 或 Supervisor）下仍在运行的 worker、monitor 对删指针的真实反应；Apache 对悬空
  链接的响应；浏览器里页面的显示；crontab 触发的 cron.sh；root 运行的 unsetup；AIR 上再 load 后全部服务恢复。

### 前置条件与输入

- Fixture / 项目输入：owner 授权、可快照回滚的 AIR 管理服务器或一次性 Ubuntu 22.04 Native 管理 VM，不服务真实交换机；
  只有一个项目 `<项目>`，已按手册 Runbook 5 正式 load，Apache、DHCP、12-ztp-monitor、采集 worker、manual-ztp worker 在运行。
- 外部依赖：v3.1.1 候选源码的正式 full proof；AIR 仿真可选（monitor 跑一轮需要 ZTP 设备）。
- 所需权限：Runbook 5 的 load 权限（sudo）。
- 初始状态（开始前只读保存，不记录任何秘密）：`ls -l DAY0-Prepare/activate-project`；
  `find . -path ./DAY0-Prepare -prune -o -type l -printf '%p -> %l\n' | sort`；4 个公钥目录的 `ls -la`；
  `ztp/.setup_manifest`；`monitor/status/*.json`；worker、monitor 的 PID/starttime/argv；`crontab -l`；
  `monitor/monitor.html` 的 mtime 与 SHA-256；项目输入（`01-global.yaml`、`02-*.csv`、`*.pub`、`p2p.xlsx` 选中的工作簿）
  与 `99-output-*` 的文件清单和 SHA-256；公钥只记指纹。另记两项：服务后端（`HTTP_ZTP_RUNTIME_BACKEND`，未设置即 `systemd`，
  下文称 Native；`supervisor` 是容器部署）；`<项目>/99-output-ib_nvl/bringup/xdr-initial-setup-logs` 是否存在，存在时记录它的
  属主、权限和文件清单（unsetup 的 REQ10C 清理在这里加锁，要求它属于操作员（项目目录的属主；v3.1.2 WP-8 起，以 root 运行而
  项目属于普通用户时就是那个用户，清理的也是他的 crontab，其余情况是执行 unsetup 的有效用户）、组和其他用户不可写，否则
  unsetup 以 1 退出，见 `DAY0-Prepare/02-unsetup.py::_req10c_crontab_lock`）。

### 步骤

1. 快照，保存上面的初始状态。在监控页开启持续收集（间隔 10 分钟，允许的最小值）和持续备份（如本项目启用；间隔 60 分钟，
   允许的最小值；按页面要求输入密码，不记录），等它们各完成一个周期。
2. 不事先停任何服务，执行 `sudo python3 -B DAY0-Prepare/02-unsetup.py -y`，保存输出和退出码；随后保存进程列表。
3. 只读核对树（与第 1 步对比）：指针、manifest、规格表各行、4 个公钥目录、`ztp/optimize/*-sample/*`、项目文件。
4. `python3 -B DAY0-Prepare/01-a-setup.py --status`，保存输出和退出码。
5. 常驻服务，按 5a、5b、5c 的顺序做。持续模式开着时，手工收集和手工备份在页面按钮、CGI、worker 三层都被禁止，所以手工
   核对放在关掉持续模式之后：
   - 5a：不动页面，等持续收集、持续备份各到下一个周期（持续备份要等一个备份间隔，不少于 60 分钟）。保存
     `monitor/status/*.json`、worker 与 monitor 的日志片段、进程列表；记录监控页上持续收集、持续备份两处的文字，以及
     「信息收集」「配置备份」两个按钮能否点击。
   - 5b：在监控页点「停止后续持续收集」「停止后续持续备份」，等两处都显示「未启用」；保存两份 `continuous-*.status.json`。
   - 5c：手工点一次「信息收集」和「配置备份」（配置备份按页面要求输入密码，不记录；页面仍显示冷却时等冷却结束再点）。
     保存 `monitor/status/*.json` 和 worker 日志片段。
6. 页面：浏览器刷新监控页，记录 ZTP 监控、信息收集、配置备份、持续收集、持续备份几处的文字；对页面引用的、经固定链接的
   资源（例如 `monitor/ztp-status/` 下的文件、`monitor/99-output-p2p/` 下的拓扑图）各取一次 HTTP 状态码。
7. 命令行读者（各一次，不带项目参数）：`python3 -B monitor/issue-tracker/issue-tracker-sync.py`、
   `python3 -B monitor/issue-tracker/switch-status.py`、`python3 -B ztp/manual-ztp.py <设备> --dry-run`（不带 `-p`；按 `--help`，
   设备名或通配符是必需的位置参数，`<设备>` 取 02 里的一台；`main` 先调 `resolve_project` 再进 dry-run 分支，加 `--dry-run`
   只为防止误触发）、`bash <类型>/monitor/cron.sh`（`<类型>` 依次为 `ethernet`、`infiniband`、`nvlink`）、
   `python3 -B infra/check_infra.py`。
8. 再执行一次 `sudo python3 -B DAY0-Prepare/02-unsetup.py -y`，以及 `sudo python3 -B DAY0-Prepare/02-unsetup.py <项目> -y`。
9. 恢复：按 Runbook 5 的命令对 `<项目>` 再跑一次 `11-load.py`。之后重复第 3、4、6 步的核对；再在监控页重新开启持续收集和
   持续备份（与第 1 步同样的间隔，持续备份重新输入密码），等它们各完成一个周期，保存 `monitor/status/*.json`。
10. 可选（另一轮快照，会回滚 infra 安装的软件，只在一次性 VM 上做）：`sudo python3 -B DAY0-Prepare/13-unload.py <项目> --teardown-infra --yes`；
    再在同一状态下不带 `--log-dir` 手工运行 `sudo bash infra/infra-teardown.sh --non-interactive --yes`。详细核对项在
    `TC-REAL-INFRA-SETUP-PY-001` 第 5′ 步，本卡只核对 unload 之后第 3～7 步的表现与第 2 步之后相同。

### 预期结果

- 正向结果（编号供报告逐条给出处）：
  1. 第 2 步 unsetup 以 0 退出；输出「当前激活的项目：<项目的真实路径>」，列出要删除的指针、逐把公钥链接和 setup 清单，并写明
     「树里的固定链接保留：删除指针后它们悬空，表示没有激活的项目；再 setup 一次就恢复。」
  2. 第 3 步：`DAY0-Prepare/activate-project` 和 `ztp/.setup_manifest` 不在；规格表每一行的链接原文与第 1 步逐行相同，指向项目的
     各行悬空；指向 `http/image` 的共享链接原文不变且仍能解析；4 个公钥目录仍是真实目录，里面的逐把公钥链接都被删除，目录里的
     普通文件还在；`ztp/optimize/*-sample/*` 的链接被删除，sample 目录里的普通文件还在；项目输入文件的清单与 SHA-256 不变。
  3. 第 3 步：原项目 `99-output-ztp` 下 `manual-config-sync` 与 `configuration-methods` 的配置权威已撤销（例如 configuration-methods
     的当前记录变为 `failed`；unsetup 按指针所指的项目撤销，R16-20）。比对项目输出的 SHA-256 时按下面三条处理：
     - Native 上 `99-output-ztp/ztp-monitor.pid` 被删除（停 monitor 之后，见预期 7）；
     - `99-output-ib_nvl/bringup/xdr-initial-setup-logs` 存在时，unsetup 以 `O_CREAT` 打开其中的 `auto-crontab.lock`（REQ10C 与
       initial-setup 共用的锁；原来没有就新建一个 0600 的空文件）。那里若还有 REQ10C 自动监视的 `auto.env`、`auto-watch.state`、
       `auto-terminal.json`，unsetup 会删除它们并去掉 crontab 里对应的行；开始前应当没有，有就在初始状态里记录；
     - 其余 `99-output-*` 的清单与 SHA-256 不变（推断：unsetup 不写别的项目输出）。
  4. 第 4 步 `--status` 以 1 退出，指针一行是「DAY0-Prepare/activate-project：没有（没有激活的项目）」；规格表各行仍按原文判为
     「正确」（没有指针时只看原文；自动化只断言了退出码和指针一行）。
  5. 第 5c 步手工信息收集：`monitor/status/switch-collection.status.json` 的 `state` 为 `skipped`、`reason` 为「没有激活的项目」，
     没有连任何交换机；手工配置备份：`yaml-backup.status.json` 同样是 `skipped`、「没有激活的项目」。
  6. 第 5a 步持续收集与持续备份：两份 `continuous-*.status.json` 的状态为 `waiting`，`enabled` 仍为 true，`wait_reason` 为
     「没有激活的项目」，`remaining_seconds` 等于一个间隔（秒）；不是 `failed`，也没有被关掉。页面上两处分别显示
     「持续收集：等待收集冷却结束（约 <收集间隔> 分钟）」
     「持续备份：等待备份冷却结束（约 <备份间隔> 分钟）」，
     备份间隔不少于 60 分钟（第 1 步用 10、60 时即约 10、约 60 分钟）。「信息收集」「配置备份」两个按钮不可点：持续模式开着时
     手工操作被禁止，页面禁用按钮，直接 POST 时 CGI 返回 409（`manual collection is disabled during continuous collection`、
     `manual backup is disabled during continuous backup`），这是设计行为，不是故障。第 5b 步之后两份状态为 `stopped`、
     `enabled` false、`reason` 为 `operator`，页面显示「持续收集：未启用」「持续备份：未启用」。
  7. monitor（按服务后端分开）：
     - Native（monitor 是 load 直接起的后台进程，没有后端管它）：第 2 步 unsetup 在打印任何内容、删除指针之前，先向 monitor
       发 SIGTERM 并确认它退出；它的 PID 文件 `<项目>/99-output-ztp/ztp-monitor.pid` 由 monitor 退出时自己删，unsetup 确认退出后
       也会清理；这一步不打印，monitor 收到 SIGTERM 也不写「没有激活的项目」那行日志。第 2 步之后 monitor
       进程已经不在：第 5 步不会再有它的新日志（它在下一轮之前因没有激活的项目自行退出的那条路径到不了），也没有任何东西把它
       拉起，直到第 9 步 load 重新启动它。停不下来时 unsetup 报「[ERROR] 部署/Monitor 写前保护失败：…」并以 1 退出、
       不删任何东西（按预期 1 判失败）。
     - Supervisor（容器部署，`[program:ztp-monitor]` 是 `autorestart=true`；推断，没有在容器里执行过）：monitor 不论是被第 2 步
       的 unsetup 停掉，还是在下一轮开始前自己记下面这行日志并以 0 退出，都会被 Supervisor 重新拉起：
       「[INFO] 没有激活的项目（DAY0-Prepare/activate-project 不存在）；ZTP 监控退出，由下一次 load 重新启动」。
       重新拉起的进程在启动检查处因没有激活的项目报错退出，不跑新的一轮，之后 Supervisor 重试或进入 FATAL。按
       `supervisorctl status ztp-monitor` 和 Supervisor 日志如实记录，不判为 unsetup 的故障。
  8. 第 6 步页面（推断，依据 `generate-monitor-html.py` 的页面脚本；没有自动化在浏览器里跑过）：
     - unsetup 之后没有任何在运行的路径重新生成 `monitor/monitor.html`（Native 的 monitor 第 2 步已被停掉，worker 跳过收集，
       cron.sh 在公钥预检处停止），所以页面文件停在第 2 步之前最后一次生成的内容，mtime 与 SHA-256 与第 2 步前相同；页面上
       各控制处的文字由页面脚本实时向 CGI 取状态；
     - ZTP 监控一处（Native）显示「监控未运行」「需按当前后端恢复」；第 5c 步之后手工收集、配置备份的状态是 `skipped`，
       页面落到默认文字「可手工采集」「YAML：可手工备份」（冷却期内则显示冷却）；持续收集、持续备份在第 5b 步之后显示
       「持续收集：未启用」「持续备份：未启用」（第 5a 步等待时的文字见预期 6）。页面上不出现「没有激活的项目」的字样
       （见报告待决点）；
     - 经悬空固定链接的资源取不到（Apache 对悬空链接返回 404 或 403，以实测为准），页面本身仍能打开。
  9. 第 7 步：switch-status 以 2 退出、issue-tracker-sync 以非 0 退出（推断），错误都含
     「no active project (DAY0-Prepare/activate-project is missing)」；`ztp/manual-ztp.py` 不带 `-p` 时以 2 退出，报
     「[ERROR] 没有激活的项目（DAY0-Prepare/activate-project 不存在）；请先运行 setup 或使用 -p/--project」，
     没有连任何设备；manual-ztp worker 认不出项目（`active_project()` 为 None），手工 ZTP 请求不写进任何项目（推断）；
     三个 `cron.sh` 都以 1 退出，报
     「[ERROR] active project mgmt-server.pub is missing or empty: …/<类型>/publickey/mgmt-server.pub」，没有连任何设备；
     `check_infra.py` 以 1 退出，报一行 `[ERROR]`，提示先运行 `01-a-setup.py <项目>` 激活项目，没有崩溃栈（随 RV5）。
  10. 第 8 步：两次 unsetup 都以 0 退出、不改动任何东西；带项目参数的一次输出
      「没有激活的项目（DAY0-Prepare/activate-project 不存在），<项目> 未激活；无需操作」。
  11. 第 9 步 load 以 0 退出，输出「当前没有有效活动项目；将激活 <项目>」；之后指针 → `<项目>`，规格表各行原文与第 1 步相同且都能
      解析，逐把公钥链接与 manifest 重建，`--status` 以 0 退出；monitor 由 load 重新启动。load 在同一处无条件重启采集 worker，
      旧 worker 退出时、新 worker 启动时都把持续模式清掉（持续模式和持续备份的密码只存在 worker 内存里），所以 load 之后两份
      `continuous-*.status.json` 是 `stopped`、`enabled` false、`reason` 为 `worker started`，页面显示「持续收集：未启用」
      「持续备份：未启用」，持续收集不会自己恢复，要按第 9 步在页面上重新开启；重新开启后各自的下一个周期用的是 `<项目>`
      （不再 `waiting` 或 `skipped`）。`monitor/monitor.html` 不是 load 生成的（load 只检查生成脚本存在），由 load 启动的
      monitor 每轮之后重新生成，第一轮之后 mtime 更新。
  12. 第 10 步：unload 把 `--log-dir <项目>/99-output-infra` 交给 teardown，回滚成功，`infra-teardown-*.log` 落在该项目的
      `99-output-infra`；不带 `--log-dir` 的手工 teardown 以 1 退出，报
      「ERROR: no active project: … pass --log-dir DAY0-Prepare/<project>/99-output-infra」，不写日志、不改安装状态。
- 拒绝/失败结果：第 4 步 `--status` 的 1、第 7 步各读者的非 0 退出、第 10 步不带 `--log-dir` 的 teardown 都是预期的拒绝，
  报错文字要能看出原因是「没有激活的项目」，而不是崩溃栈或泛泛的「failed」。
- 不允许发生的副作用：第 2 步到第 9 步之间 `DAY0-Prepare/activate-project` 始终不存在（没有任何读者或写者经悬空链接把它建出来）；
  原项目的输入文件被改写；原项目的 `99-output-*` 出现预期 3 所列（配置权威撤销、Native monitor 的 PID 文件被删、REQ10C 锁
  文件）以外的改动；第 5b 步之前 worker 因为没有项目而关掉持续收集或备份；Native 上 monitor 在第 2～8 步之间被任何东西重新
  拉起；公钥目录变成链接；规格表的固定链接被删或原文被改；任何手工改链接、删锁、删凭据来「修好」。
- 需要保存的证据：每一步的完整命令、输出和退出码；第 1、3、9 步的链接清单与 diff；公钥目录、manifest 的前后内容；
  `monitor/status/*.json` 在第 1、5a、5b、5c、9 步的内容；worker 与 monitor 的日志片段和进程列表（Supervisor 部署另存
  `supervisorctl status`）；页面截图与各资源的 HTTP 状态码；`monitor/monitor.html` 的 mtime 与 SHA-256；项目文件清单与
  SHA-256 前后对比。不记录任何秘密（含配置备份密码），公钥只记指纹。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：第 5 步在 worker 一个周期进行中执行 unsetup 的情形由 `TC-REAL-ACTIVATE-PROJECT-003` 第 1 步
  覆盖，本卡不重复；不在真实客户源文件上做篡改。
- 清理/回滚验证：第 9 步的 load 就是恢复；第 10 步做过的话恢复快照。结束时核对服务、链接清单与第 1 步一致（持续收集、
  持续备份按第 9 步重新开启之后再比）；不手工改指针或删除锁、PID、request 文件。
- 重复执行与幂等性：第 8 步重复 unsetup 不改动任何东西；第 9 步之后再跑一次同一条 load，链接清单与第 9 步相同。
- 风险：unsetup 只停 Native 的 ZTP monitor，不停 Apache、DHCP、采集 worker 和 manual-ztp worker；第 2～9 步之间 ZTP、采集、
  页面都处于「没有激活的项目」状态，只能在不服务真实交换机的一次性 VM 或 AIR 上执行；第 9、10 步会停、起服务；第 10 步会回滚
  infra 安装的软件。失败时服务保持停止，按 DEV 规则修正后重跑 load。

### 自动化状态

- [x] 已加入 `test_cases/`（见「自动化文件与测试方法」，分属 WP-6、WP-4、WP-9a、WP-9b、UNL）。
- [x] 修复前能够稳定失败（各包报告里的先红记录）。
- [x] 修复后通过（集成头 `12bcc56` 上（rebase 前为 `a8f7468`，树相同），上面列出的用例全绿：v3.1.1 LP 改前运行的 146 个模块）。
- [x] 已纳入全量 discovery（各模块都已在 manifest 登记：`activate_project_*` 在 workflow `activate_project_pointer_lifecycle`
  或 rule `day0_release_operations`，`test_req19_infra_log_contract` 在 rule `infra_lifecycle` 与 `day0_release_operations`）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。未执行前不得写 PASS。

## TC-REAL-I006-OPERATOR-REEXEC-001 — 被 root 运行的 upgrade.py（现行 v2）及 cron.sh 降权为项目属主重新执行

> 版本说明：保留 v3.1.2/3 的 WP-10、WP-11、WP-9 历史验收出处。旧 V1 的 `upgrade.py --inspect-only`、
> 旧 V2 的 `upgrade2.py` 和旧 `xdr-upgrade-v2-logs` 平台描述只供读历史证据，不是现行命令或路径。
> v3.1.9 A6 起第 1～6 步的 IB 升级入口只有现行 V2 的 `upgrade.py`；v3.1.4 M6b 的 keep 值不进 argv
> 以本卡 M6b 段为准，不把第 9.1 的旧已知限制套到当前实现。

### 基本信息

- Case ID：`TC-REAL-I006-OPERATOR-REEXEC-001`。
- 名称：管理服务器上以「普通用户 + sudo」（方式 A）、「root 直接登录」（方式 B）和两者混用运行现行 V2 `upgrade.py`；
  root 的运行以项目属主（操作员）身份重新执行一次；其他用户的运行被拒绝。
- 类型：real-environment / scenario（真实 uid 切换、PAM、终端）。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：问题文档 I-006（owner 2026-10-27 同意的方案第 1、7 条，:290-306；身份一致 :351）；设计
  `设计/I-006与R-005实现计划.md` §4.2、§4.3（:97）；v3.1.2 详细工作指导 WP-4、WP-10、WP-11，第 3 节已定 2、O13、O15 (a)。
- 自动化文件与测试方法：`test_cases/test_upgrade_operator_reexec.py`（`UpgradeReexecEntryTests`、
  `InlineReexecParityTests`）、`test_cases/test_upgrade_operator_reexec_workflow.py`（`UpgradeReexecWorkflowTests`）、
  `test_cases/test_operator_identity.py`；cron.sh 的是 `test_cases/test_cron_operator_identity.py`、
  `test_cases/test_cron_operator_identity_workflow.py`；initial-setup 的是 `test_cases/test_initial_setup_operator_reexec.py`
  （`InitialSetupOperatorReexecTests`、`LeafLayoutImportTests`）、`test_cases/test_initial_setup_operator_reexec_workflow.py`
  和 `test_cases/test_initial_setup_offline_main.py` 的 `RefusalExitCodeTests`。本机不能切换 uid：这些测试只替换身份规则的
  输入（euid、passwd），`runuser` 用记录替身。
- 覆盖范围：
  - `infiniband/bringup/xdr-upgrade/upgrade.py`：本卡第 1～6 步（v3.1.2 WP-10；v3.1.9 指导 WP-4b）。
  - `ethernet/monitor/cron.sh`：交互登录的 root 运行（降权）、sudo 运行（降权）、root crontab（不降权）、worker 跑的
    （root，用操作员的 key），以及操作员直接运行，见第 8 步（WP-11，agentW11 报告第 6 节）。
  - `infiniband/bringup/xdr-initial-setup/initial-setup.py`：被 root 运行时以子进程等待方式降为项目属主（v3.1.3 D1），
    见第 9 步（v3.1.3 指导 WP-9 :1042-1047）。
- 适用平台：

| 平台 | 怎么跑 |
|---|---|
| 22.04（AIR 管理服务器） | 方式 A、方式 B、混用全做（AIR 可写） |
| 24.04（prod） | 只由 owner 或授权现场人员执行，验证 AI 只核对已留输出：现行入口的 `--plan` 可能访问设备并在所选／激活项目的 `99-output-ib_nvl/bringup/xdr-upgrade-logs/` 留本地证据，不写交换机（`upgrade.py::parser`、`upgrade.py::_run_directory`）。方式 B 只在 owner 允许 root 登录时做 |
| 26.04 | pending（M7）：原版 sudo 与 sudo-rs 的 `SUDO_USER`、`runuser` 行为留给 M7。prod 正好是 26.04 时，下面的输出只作机会性证据，**不作为通过条件** |

### 风险与目标

- 要防止的故障：root 运行时读 root 的 `~/.ssh` 和 venv、往项目里写 root 属主的文件；身份切换发生在运行锁、
  venv 切换或密码提示之后（父进程拿着运行锁时子进程会 `ALREADY_RUNNING`）；切换后丢了交互终端或继承的 fd；
  切换循环；其他用户在别人的项目上运行。
- 涉及的模块和状态边界：现行 `upgrade.py::main` 在 venv 和运行锁之前调用 `tools/operator_identity.py::resolve_operator`／
  `exec_as_operator`（历史 V1 内联版见 v3.1.2 O15 (a)）；共用运行锁
  `/tmp/http-ib-bringup.runtime.lock`；`runuser`、PAM、sudo 的环境变量。
- 成功标准：root 的运行只切换一次，切换后进程的 uid、gid、附加组、`HOME`、`USER`、`LOGNAME` 都是操作员的；
  只有白名单变量（`PATH`、`LANG`、`LC_ALL`、`TERM`）被带过去；密码提示出现在原终端；退出码与操作员那次运行一致；
  项目里新出现的文件属于操作员（设计 §4.3；v3.1.2 指导 WP-10）。

### 前置条件与输入

- owner 授权的 AIR 管理服务器（22.04）。项目目录（经 `DAY0-Prepare/activate-project` 选中）属于操作员 `U`，
  另有一个普通用户 `V`。`U` 的 `~/.ssh` 有管理 key 对和交换机的 known_hosts，`~/.venvs/http/ibsw-upgrade` 已装好。
- 当前源码的正式 full proof。
- 所需权限：`U` 可以 sudo；方式 B 需要 root 登录（prod 上要 owner 允许）。
- 初始状态：记录 `id U`、`id V`、`stat -c '%U:%G %a' <项目>`、`ls -l /tmp/http-ib-bringup.runtime.lock`、项目
  `99-output-ib_nvl/bringup/` 下现有的文件清单。

### 步骤

1. 方式 A：`U` 登录后核对已激活的仍是获准项目，执行 `sudo python3 -B infiniband/bringup/xdr-upgrade/upgrade.py --plan --devices <一台>`。
   在另一个终端用 `ps -o user,group,supgrp,args -p <pid>` 看切换后的进程；需要密码时看提示出现在哪个终端（v3.1.2 指导 WP-10）。
2. 方式 B：root 直接登录，在操作员能进的目录里执行同一条命令（v3.1.2 指导 WP-10）。
3. 混用：`U` 不加 sudo 跑一次，再用方式 A、方式 B 各跑一次，确认三次的身份说明行里操作员都是 `U`（I-006 :352；v3.1.2 指导 WP-10）。
4. 显式项目：用现行 `python3 -B infiniband/bringup/xdr-upgrade/upgrade.py --project <同一获准项目> --plan --devices <一台>`
   重复第 1～3 步，核对与活动项目入口的身份结果一致（v3.1.2 指导 WP-10；`upgrade.py::main`）。
5. 拒绝：`V` 直接运行、`V` 经 sudo 运行（`U` 的项目），各一次；把指针临时改成普通文件后 root 运行一次（只在隔离副本上做），
   然后恢复指针（I-006 :351；v3.1.2 指导 :510-511、:516，WP-10）。
6. 带标记：仅由授权人员在隔离场景沿用框架 root 父进程实际传递的标记，观察使用第 1 步的现行入口与 `--plan` 时不再切换；
   不在生产手工伪造标记（历史规则：v3.1.2 已定 2、指导 WP-4；`tools/operator_identity.py::resolve_operator`）。
7. 补充推断（指导第 7 节第 3 条）：`sudo python3 -c 'from pathlib import Path; print(Path.home())'`；
   `runuser -u U -- env -i PATH="$PATH" HOME=/home/U python3 -c 'import os; print(os.listdir("/proc/self/fd"))' 3</dev/null`
   看 fd 3 是否还在；以 root 运行 OpenSSH 时默认身份文件取哪个家目录（v3.1.2 指导 :1455）。
8. cron.sh（WP-11；agentW11 报告第 6 节的 9 条，本卡第 8.1～8.9 步）：
   1. 交互 root（方式 A，项目属于 `U`）：root 在终端执行 `bash /var/www/html/infiniband/monitor/cron.sh --type ib`。
      证据：stderr 有 `[IDENTITY] 操作员：U…；当前：root 直接运行 → …`；`ps -o user,pid,ppid,args` 显示 cron.sh 以 `U` 运行，
      没有残留的 root 进程；`/proc/<pid>/environ` 里只有白名单里的变量名（v3.1.2 指导 WP-11）。降权后的那次运行（R-038，v3.1.6 起，
      v3.1.6 指导 8.24；原预期「出现「非 root 运行只采集」；`monitor.html` 的 mtime 不变」由此替代）：`U` 有 sudo 权限时出现
      `[ROOT-STEP]` 经 sudo 执行的行，`monitor.html` 的 mtime 变化；没有权限时打出「未刷新（sudo 未通过）」和
      `请执行：sudo python3 -B …`，`monitor.html` 的 mtime 不变。sudo 的各种情形另见 `TC-REAL-CRON-OPERATOR-SUDO-REFRESH-001`。
   2. sudo：`U` 执行 `sudo bash …/cron.sh`，结果同第 8.1 步（含 R-038 的经 sudo 刷新预期）；`V` 执行同一命令被拒绝，提示项目属于 `U`、当前是
      `root 经 sudo（发起人 V）`，退出码非 0，`cron.lock` 不变（v3.1.2 指导 WP-11）。
   3. root crontab：在 root 的 crontab 里临时加一行 `bash …/cron.sh >> …/cronjob.log 2>&1`。证据：以 root 运行；ssh 命令行带
      `-i /home/U/.ssh/id_ed25519`；页面刷新。清理：删掉这一行（v3.1.2 指导 WP-11）。
   4. worker（页面「采集」）：cron.sh 的 `/proc/<pid>/environ` 里有 `HTTP_ZTP_ROOT_PARENT=1`；`/proc/<pid>/fd` 里能看到 worker
      交过来的 fd；以 root 运行；用操作员的 key；采集结果 accepted（v3.1.2 指导 WP-11）。
   5. 12-ztp-monitor 交接（native）：cronjob.log 的 `[ZTP-HANDOFF]` 段里，`[IDENTITY]` 行显示 root 父进程或 sudo 发起人（v3.1.2 指导 WP-11）。
   6. 操作员直接运行：采集照常；ETH post-collect 和页面刷新经 sudo 完成（R-038，v3.1.6 指导 8.24；原预期「只采集」由此替代：
      免密 sudo 时刷新，有终端要密码时提示，没有终端时只采集并打出要执行的命令）。load 预建过 `cron.lock` 时能拿到锁，没预建时报「无法打开采集锁…Permission denied」；
      终端输出里没有 `tee` 报错（v3.1.2 指导 WP-11）。
   7. 方式 B（项目属于 root）：root 运行不降权，页面照常刷新（本机测不了；v3.1.2 指导 WP-11）。
   8. 迁移期：交换机只认 root 的 key 时，worker 和 crontab 仍能登录（root 的 key 作后备）；只认 `U` 的 key 时也能登录（v3.1.2 指导 WP-11）。
   9. Docker（现场有的话）：只读核对，没有 `[IDENTITY]` 行，行为与 v3.1.1 一致（v3.1.2 指导 WP-11）。

   平台：22.04 AIR 全部做；24.04 prod 由现场人员执行，AI 只读核对；26.04 pending。不碰 `/etc/hosts`，不改 eth_jump。
9. initial-setup（v3.1.3 D1，WP-9；项目经 `DAY0-Prepare/activate-project` 选中、属于 `U`）：
   1. 交互登录的 root、`U` 加 `sudo` 各跑一次只读检查
      `python3 -B /var/www/html/infiniband/bringup/xdr-initial-setup/initial-setup.py --execution-mode management`：stderr 的身份说明行
      写「以 U 执行」；运行中在另一个终端用 `ps -o user,pid,ppid,args` 看到子进程属主是 `U`、父进程是 root，运行锁由 `U` 的子进程
      持有；同时记下 `runuser` 那一行的参数里有没有口令环境变量的值（只记有或没有，不记值）（v3.1.3 指导 :1043；沿
      `initial-setup.py::_guarded_main` → `initial-setup.py::_run_as_operator_if_root` → `tools/operator_identity.py::run_as_operator` 推出）。
      为了核对口令变量会不会出现在 `runuser` 的参数里，另做两次只读检查，先放一个假的口令变量（假值不得是真实口令）：root 直接登录时
      `export NVOS_INITIAL_PASSWORD=<假值>` 后跑一次；`U` 用 `sudo NVOS_INITIAL_PASSWORD=<假值> python3 -B …/initial-setup.py
      --execution-mode management` 再跑一次。运行期间在另一个终端反复执行 `ps -o pid,ppid,user,args`，看 `runuser` 那一行：只记假值
      「有没有」出现和看到的时刻（`runuser` 是否一直留到子进程结束），不记值；做完 `unset NVOS_INITIAL_PASSWORD`（owner 2026-11-11 选 (a)，
      本版不改 M6、发布说明写已知限制，`设计/版本计划/04-待owner答复.md:53`；`tools/operator_identity.py::reexec_command`）。
   2. 降权后的口令提示仍是隐藏输入；root 直接登录时终端设备属于 root，记录子进程能否打开 `/dev/tty`、提示出现在哪个终端
      （v3.1.3 指导 :1044，待实测）。
   3. 终端上按一次 Ctrl-C，分三个时机各做一次：执行阶段（设备命令进行中）父进程以 1 退出；口令提示处以 2 退出；快照阶段父进程
      以 130 退出。三种都只取消一次、没有残留进程、没有写到一半的设备（v3.1.3 指导 :1045；表 6-1 第 11 行，指导 :754）。
   4. 用管道 fd 给 `--credentials-fd`（JSON 对象由操作员在终端输入，不进命令历史）：降权后子进程仍能读到，只读检查照常进行
      （v3.1.3 指导 :1046；fd 经 `pass_fds` 交给子进程，指导 :987）。
   5. 在 AIR 上对一台待配置的 IB 跑 `--apply`，首次改动确认回答 `n`：整次 FAILED，父进程以 1 退出，设备没有写入（N18；v3.1.3
      指导 :1047）。

### 预期结果

- 正向结果：第 1、2、4 步 root 的那次运行只出现一次 `runuser`；工作进程打印一行身份说明，含「以 U 执行」；
  进程属主是 `U`，附加组是 `U` 的；只有白名单环境变量；`SSH_AUTH_SOCK` 不在（用 ssh-agent 的操作员会失去 agent，
  已知限制）；交互密码提示出现在原终端；运行锁由 `U` 的进程持有；退出码与 `U` 直接运行同一命令时相同；
  项目里新文件属主是 `U`。第 3 步三次的操作员都是 `U`。第 6 步不切换。第 8、9 步各小项的预期写在各小项里（设计 §4.3；v3.1.2 指导 WP-10、WP-11；v3.1.3 指导 WP-9）。
- 拒绝/失败结果：第 5 步退出码 2，提示写明项目属于 `U`、当前是 `V`（或 `root 经 sudo（发起人 V）`）和可行的办法；
  指针无效时提示含 `activate-project`，什么都不做（I-006 :351；v3.1.2 指导 :510-511、:516）。
- 不允许发生的副作用：切换前读 key、问密码、拿运行锁或切换 venv；切换两次；root 属主的新文件出现在项目里（v3.1.2 指导 :1427；设计 §4.3）。
- 需要保存的证据：每次运行记录 `id`、`SUDO_USER`、子进程的 uid/gid/附加组、`HOME`/`USER`/`LOGNAME`、环境变量名单
  （只记名字，不记值）、继承 fd 清单、交互密码提示是否在原终端、退出码、项目里新文件的属主；终端全文（v3.1.2 指导 WP-10）。不记录任何秘密。

### 故障注入与清理

- 故障注入：在 root 不可进入给 `U` 的目录（例如 `/root`）里运行，记录相对路径参数是否失效（推断会失效，README 已写
  先 `cd`）；等待方式（D1 起才有生产调用方）的 Ctrl-C：终端的 SIGINT 会同时到达父子进程，父进程再转发一次，子进程
  可能收到两次（推断），由 D1 在 AIR 上验证并写回本卡（initial-setup 见第 9 步第 3 小步）。
- 清理/回滚验证：删掉测试加的 crontab 行；恢复临时改动的指针；不碰 `/etc/hosts`；不删除运行锁文件。
- 重复执行与幂等性：同一命令重复运行，切换次数和身份说明行不变。
- 风险：`runuser` 的 PAM 设置可能改 `HOME`、`USER`、`LOGNAME` 或资源限制；fd 是否穿过 `runuser`；方式 B 下子进程能否
  打开 `/dev/tty`；「由 root 父进程启动」标记会被所有后代继承，带标记的 root 后代去跑 upgrade 时不会降权（推断，概率低）；root 运行 initial-setup 时，
  `--ib-initial-password-env` 指定的变量以 `NAME=值` 写在 `runuser … env -i` 的参数里（`tools/operator_identity.py::reexec_command`），
  `runuser` 在子进程运行期间留在进程表里时同机用户可用 `ps` 看到（推断，第 9 步第 1 小步核对）。

### v3.1.4 M6b 现场增量（OPEN / NOT RUN）

- 前置/权限：只在届时owner明确批准的隔离Linux本机root/U与终端场景，合成环境输入及独立业务凭据管道，不用真实口令制造反例；先绑定当前源码/测试/manifest/解释器/平台与正式证明。不是本卡文字授权AI连接设备、启停服务或部署。
- 步骤：按原身份矩阵运行initial真实重新执行链，同时传入显式keep环境和独立 `--credentials-fd`；记录子进程原值相等、唯一业务读/关、两通道均到达的布尔结论及UID/GID/附加组/marker。Linux runuser/PAM须真正保留本次环境reader与原业务FD，不能以macOS替身代替。
- 预期：原值及其编码载荷均不出现在runuser/重新执行链argv；passwd HOME/USER/LOGNAME、框架marker优先级、无关环境排除保持。空keep的setup、现行 `upgrade.py`（M6b 历史原名 `upgrade2.py`）和cron不创建额外载荷FD；exec同PID替换无新增等待父，wait原信号转发/handler还原及128+信号号不变。
- 错误/证据：普通bootstrap错误在业务入口前固定无值消息/2，中断不吞。仅对本轮合成值作“argv无原值/编码值”布尔观察，留命令结构/身份/FD关闭/退出END与终端结论，不保存含值的ps/environ、环境载荷或真实秘密。
- 清理/风险：只清理本次隔离目录、合成输入和自有子进程，恢复原状态；不删用户key、锁、旧证明或项目资料。PAM可能关闭FD、改变环境或影响终端，必须现场如实留失败/NOT RUN，未达到不得改断言或伪称通过。

### 自动化状态

- [x] 已加入 `test_cases/test_upgrade_operator_reexec.py` 与 `test_cases/test_upgrade_operator_reexec_workflow.py`。
- [x] 修复前能够稳定失败（实现前红在预期断言上）。
- [x] 修复后通过。
- [x] 已纳入全量 discovery（模块已登记 manifest、已分到车道，2026-11-09 在 `81bb842` 上核对）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。

## TC-REAL-CRON-OPERATOR-SUDO-REFRESH-001 — 普通账号手工执行 cron.sh 时，ETH post-collect 和页面刷新经 sudo 完成

### 基本信息

- Case ID：`TC-REAL-CRON-OPERATOR-SUDO-REFRESH-001`。
- 名称：操作员（项目目录属主）手工或在自己的 crontab 里运行 `cron.sh`，只采集的那次运行把 Ethernet 的 `post-collect.py`
  或页面生成器交给 sudo：免密、要密码有终端、没有终端、取消密码，以及与 worker 同时刷新。
- 类型：real-environment / scenario（真实 sudoers、PAM、终端、root 写 `monitor.html`）。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：需求文档 R-038；05 P-056；owner 原话「我觉得这种情况下应该自动用 sudo 命令来跑，需要密码的话就提示用户输入」
  （http dev 记录第 29 节 :1944）；v3.1.6 详细工作指导 8.24（REAL_ENV 段）。
- 自动化文件与测试方法：`test_cases/test_cron_operator_identity.py`（`CronOperatorSudoRefreshTests`，以及
  `CronOperatorIdentityTests.test_non_root_run_skips_page_refresh`）、`test_cases/test_cron_operator_identity_workflow.py`
  （`CronOperatorSudoRefreshWorkflowTests`）。本机不能切换 uid、不改 sudoers：这些测试的 `sudo` 是记录替身，按环境变量模拟免密、
  要密码、拒绝，放行时以当前用户执行。
- 适用平台：22.04（AIR 管理服务器）全部做；24.04 prod 由现场人员执行，验证 AI 只读核对；26.04 pending（sudo-rs 的
  `-n`、`-v` 行为留给 M7）。

### 风险与目标

- 要防止的故障：普通账号手工采集后页面不刷新；没有终端时等密码挂住；密码被拒或取消时丢掉本轮采集产物或把采集判为失败；
  刷新失败被当成认证失败、或者跑两次；root、worker、`12-ztp-monitor`、root crontab 意外调用 sudo；项目里可写的内容决定 root 执行什么。
- 涉及的模块和状态边界：`ethernet/monitor/cron.sh` 的 `run_root_step` 与两处调用（ETH 闭环、IB/NV 页面）；
  `ethernet/monitor/post-collect.py`；`monitor/generate-monitor-html.py` 的 `generation_lock`；sudoers、`/var/log/auth.log`。
- 成功标准：只采集的操作员运行恰好一次经 `sudo -n -- python3 -B <代码树里的程序> <固定参数>` 刷新，或按下面的预期不刷新并打出命令；
  采集产物与退出码不因 sudo 未通过而改变。

### 前置条件与输入

- 同版 direct／workflow 通过（上面两个模块）；当前源码的正式 full proof。
- owner 授权的 AIR 管理服务器（22.04）；项目经 `DAY0-Prepare/activate-project` 选中、属于操作员 `U`；有 Ethernet 与 IB 清单。
- 执行人：owner。**密码由 owner 本人输入，AI 不经手。** 验证 AI 只读证据。
- 第 0 步（开工核对 ①，v3.1.6 指导 8.24）：`U` 执行 `sudo -l`，记录 sudoers 形态（全部命令要密码、全部免密，或只给特定命令
  NOPASSWD——这时 `sudo -v` 会要密码而 `sudo -n -- <命令>` 能成功）。
- 初始状态：记录 `ls -l --time-style=full-iso /var/www/html/monitor/monitor.html`、`id U`、`sudo -l` 输出。

### 步骤

1. 免密（只在 sudoers 已经给 `U` 免密时做，不为此改 sudoers）：`U` 在终端执行 `bash /var/www/html/ethernet/monitor/cron.sh --air`。
   证据：日志 `[ROOT-STEP] ETH-CLOSED-LOOP：普通账号运行，经 sudo 执行：sudo python3 -B …/post-collect.py --archive <本轮> --environment air`，
   没有密码提示；post-collect 的「closed loop complete」；`monitor.html` 的 mtime 变化一次。
2. 要密码、有终端：`U` 在终端执行 `bash /var/www/html/infiniband/monitor/cron.sh`。证据：出现一次 sudo 的密码提示（owner 输入），
   之后页面生成恰好一次，`[MONITOR-HTML] refreshed scope=prod`，`monitor.html` 的 mtime 变化。
3. 操作员 crontab、没有终端：在 `U` 的 crontab 里临时加一行 `bash …/ethernet/monitor/cron.sh --air >> <日志> 2>&1`。证据：日志有
   `[ROOT-STEP] 需要 sudo 密码但没有终端：monitor.html 未刷新；请执行：sudo python3 -B …`（免密的 sudoers 下改为刷新一次）；
   本轮归档在；退出码与只采集时相同；没有挂住的进程。清理：删掉这一行。
4. 故意取消密码：同第 2 步，在密码提示处按 Ctrl-C 或输错三次。证据：「未刷新（sudo 未通过）」和要执行的命令；本轮归档在；
   不出现 `refresh failed`；`monitor.html` 的 mtime 不变。
5. 与 worker 同时刷新：页面上点一次「采集」，同时 `U` 在终端按第 2 步运行一次。证据：两个页面生成依次完成（`generate-monitor.log`
   两段完整的 `=== generate-monitor-html end ===`，没有交错），`monitor.html` 完整可打开。
6. 对照两条实际 sudo 调用：普通账号经由 ETH post-collect 和直接页面入口时，记录的命令末尾均有 `--no-p2p-convert`；
   前者传给页面。二者都可刷新显示，不从 Excel 生成 P2P 产物。不要把已有 DOT 的 HTML 刷新计为 Excel 转换。

### 预期结果

- 正向结果：第 1、2 步各刷新一次；第 5 步先后各刷新一次、页面完整。
- 拒绝/失败结果：第 3、4 步不刷新，打出完整命令，采集产物与退出码不变；程序本身失败时（不在本卡人为制造）与 root 运行同样报错、
  算本轮失败、不重试。
- 不允许发生的副作用：root、worker、`12-ztp-monitor`、root crontab 调用 sudo；sudo 带 `-E`；同一步执行两次；没有终端时等待。
- 需要保存的证据：cron 日志的 `[ROOT-STEP]` 行；每步前后 `monitor.html` 的 mtime；`/var/log/auth.log` 中对应 sudo 行（只摘命令部分，
  不摘其他内容）；`sudo -l` 输出。不记录任何密码。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：第 4 步取消密码；第 5 步与 worker 并发。不在 prod 上人为制造刷新失败。
- 清理/回滚验证：删掉第 3 步临时加的 crontab 行；为测试临时改的 sudoers 由 owner 还原（`visudo -c` 通过）。
- 重复执行与幂等性：同一步重复运行，每次至多刷新一次页面。
- 风险：sudoers 改动；页面生成与 worker 同时运行（由 `generation_lock` 串行）。

### 自动化状态

- [x] 已加入 `test_cases/test_cron_operator_identity.py` 与 `test_cases/test_cron_operator_identity_workflow.py`。
- [x] 修复前能够稳定失败（实现前红在预期断言上）。
- [x] 修复后通过。
- [ ] 已纳入全量 discovery（两个模块已登记；workflow 成员在 v3.1.6 manifest 统一收尾时加入）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。

## TC-REAL-I006-OPERATOR-LOAD-001 — 两种运行方式下的 load、unload 与操作员身份

### 基本信息

- Case ID：`TC-REAL-I006-OPERATOR-LOAD-001`。
- 名称：管理服务器上以「普通用户 + sudo」（方式 A）、「root 直接登录」（方式 B）和两者混用运行 load、upgrade、unload；
  操作员始终是项目目录的属主，项目文件属于操作员，用操作员的 key，crontab 在操作员名下。
- 类型：real-environment / scenario（真实 uid 切换、sudo、属主改正）。状态：**OPEN / NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：问题文档 I-006（owner 2026-10-27 同意的方案第 1～4、7 条，:290-306；load 开头检查并改正权限 :331、:407；
  身份一致 :351；混用 :352）、I-014（owner 2026-11-01，:906）、I-029（:1311-1329）；设计 `设计/I-006与R-005实现计划.md`
  §1、§4.2～§4.6；v3.1.2 详细工作指导 WP-5～WP-9、WP-12、WP-13，第 3 节 O7～O14（owner 2026-11-07「同意你在v3.1.2里的
  默认建议」，http dev 转述；O8 已定为改合同：闸门之前的改正有 `[PERM]` 行并通过闸门）；问题文档 I-058（owner 2026-11-10
  答复 04 Q-021，改为 (b)：sync-code 同步项目不带开发机属主；v3.1.3 详细工作指导第 9 节，第 0、7 步）。
- 自动化文件与测试方法：`test_cases/test_load_operator_workflow.py`（`OperatorModesWorkflowTests`、
  `LoadCrossScriptOwnershipWorkflowTests`、`SyncThenLoadOperatorWorkflowTests`（I-058：真实的项目 job 在本机目录之间回放，
  接收端属主按 rsync(1) 建模，再跑真实的 load））、`test_deployment_writer_lock.py` 的 I-058 两条 direct 测试，以及各包的 direct 测试 `test_load_operator_contract.py`、
  `test_load_permission_repair_contract.py`（WP-6）、`test_unsetup_operator_crontab.py`、`test_collection_lock_owner.py`、
  `test_operator_peripheral_contract.py`，单独运行的 setup 是 `test_setup_operator_identity.py`、
  `test_setup_operator_identity_workflow.py`（v3.1.3 指导第 8 节）。本机不能切换 uid：这些测试只替换身份规则的输入（euid、sudo 环境、passwd、项目属主），
  `fchown`、`runuser`、`crontab` 都用记录替身；真实的 uid 切换、属主改正和 crontab 只能在本卡验证。
- 覆盖范围：`DAY0-Prepare/11-load.py`、`01-a-setup.py`（load 进程内的模板补齐）、单独运行的 `01-a-setup.py`（v3.1.3 指导第 8 节）、`13-unload.py`、`02-unsetup.py`、
  `12-ztp-monitor.py`（load 起的常驻进程）、`infra/deploy_infra.py`、`infra/infra-setup.py`、`tools/collect-ztp-diagnostics.py`、
  `monitor/switch-collection-worker.py` 与三个 `cron.lock`；`tools/sync-code.py`（第 0、7 步：项目同步后的属主，I-058）；现行 V2 `upgrade.py`、`cron.sh` 的降权见
  `TC-REAL-I006-OPERATOR-REEXEC-001`，initial-setup 被 root 运行时的降权见该卡第 9 步（v3.1.3 指导 WP-9）。
- 适用平台：

| 平台 | 怎么跑 |
|---|---|
| 22.04（AIR 管理服务器） | 第 0～9 步全做（AIR 可写） |
| 24.04（prod） | 由现场人员执行，验证 AI 只读核对输出；load 会改正项目属主和模式（第 2 步），unload 会改 crontab，prod 上不由 AI 执行。方式 B 只在 owner 允许 root 登录时做 |
| 26.04 | pending（M7）：原版 sudo 与 sudo-rs 的 `SUDO_USER`、`SUDO_UID` 行为留给 M7；prod 正好是 26.04 时，下面的输出只作机会性证据，**不作为通过条件** |

### 风险与目标

- 要防止的故障：sudo load 读 root 的 `~/.ssh`、替 root 生成 key；往项目里写 root 属主的文件，之后操作员不加 sudo 读写不了；
  权限改正碰到 root 私有状态，打坏 sudo unload、monitor、c1 或回执；sudo unload 清的是 root 的 crontab 而不是操作员的；
  load 准备公钥期间别的用户动了 `~/.ssh` 就中止；混用两种方式时操作员来回变。
- 涉及的模块和状态边界：`tools/operator_identity.py`；11-load 的 root 检查、加锁失败分类、`--ssh-dir` 缺省、属主比较、
  新建条目交接、权限改正（`[PERM]`）和三个 `cron.lock` 预建；02-unsetup 的 `crontab -u`、`auto-crontab.lock`；项目内 root 私有
  状态（agentOP 报告 4.4 的 12 类，11-load `ROOT_PRIVATE_PROJECT_STATE`）；`/var/www/html/.deployment.lock`。
- 成功标准：方式 A 跑完项目除 root 私有状态外都属于 `U`（组是 `U` 的 passwd 主组），key 从 `U` 的家目录读，crontab 在 `U`
  名下；方式 B 全程 root，没有 `runuser`，key 是 `/root/.ssh` 的；混用时每一步的身份说明行里操作员都是 `U`（I-006 方案第 1～4 条；设计 §4.2～§4.6）。

### 前置条件与输入

- owner 授权的 AIR 管理服务器（22.04）；可写、隔离的项目副本 `<项目>`（经 `DAY0-Prepare/activate-project` 选中）。
  `U` 是普通用户、能 sudo；另有一个普通用户 `V`。`U` 的 `~/.ssh` 有管理 key 对 `id_ed25519`/`id_ed25519.pub`。
- `<项目>/mgmt-server.pub` 已换成 `U` 的公钥（或是空占位）：否则第 2 步的 load 停在「management public key mismatch」，
  不替换已有的 key（设计 §4.4 最后一条、§4.5；`11-load.py::prepare_pubkeys`，http dev 2026-11-09 读码核对）。
- 当前源码的正式 full proof；代码树用 `tools/sync-code.py` 同步到 `/var/www/html`。
- 第 0 步的新项目子步：开发机上另备两个隔离的项目副本 `<新项目A>`、`<新项目B>`，名字在服务器的 `DAY0-Prepare/` 下还不存在
  （`ls -d /var/www/html/DAY0-Prepare/<新项目A> /var/www/html/DAY0-Prepare/<新项目B>` 都报不存在）；不在 prod 上做。
- 所需权限：`U` 可以 sudo；方式 B 需要 root 登录（prod 上要 owner 允许）。
- 初始状态（只记路径、属主、模式，不记内容）：
  - `stat -c '%U:%G %a %n' /var/www/html /var/www/html/DAY0-Prepare /var/www/html/DAY0-Prepare/<项目>`，以及
    `find /var/www/html/DAY0-Prepare/<项目> -printf '%u:%g %m %p\n'` 的快照，用于清理时恢复；
  - `sudo crontab -u U -l`、`sudo crontab -l`（脱敏）；`ls -ln <项目>/99-output-ib_nvl/bringup/xdr-initial-setup-logs`；
  - `id U`、`id V`。

### 步骤

0. 同步之后（agentOP 报告第 7 节第 9 条；v3.1.3 起项目同步不带开发机属主）：同步前先记录
   `stat -c '%U:%G %a %n' /var/www/html/DAY0-Prepare/<项目>`；从开发机用 `tools/sync-code.py <项目> --host <登录身份>@<服务器> --runtime native`
   （默认 `--sudo`；方式 A 以 `U` 登录，方式 B 以 root 登录）同步一次，保存它的输出（`[SYNC] project:<项目>` 段里逐条的
   `--itemize-changes` 行），再 `stat -c '%U:%G %a %n' /var/www/html /var/www/html/DAY0-Prepare/<项目>`，并对 itemize 行里 `>f`、`cd`、`cL`
   开头（新写的文件、新建的目录、新建或改了指向的符号链接）的每个条目 `stat -c '%U:%G %n'`（不加 `-L`：`cL` 看链接本身，不看它指向的文件）：
   - 期望：项目目录的属主、属组与同步前相同（方式 A 是 `U`，方式 B 是 root）；`>f`、`cd`、`cL` 开头的条目是 `root:root`，只改了属性的
     （`.` 开头）属主不变。项目 job 不发送 owner/group，接收端是经 `sudo -n rsync` 或 root 登录的 root，沿
     `tools/sync-code.py::main` → `run_job` → `tools/sync-code.py::rsync_command`（项目 job 用 `-rlptDz`）推出（I-058；指导 :2090-2094）。
     `cL` 是推断（读码，未实测）：`-rlptDz` 的 `-l` 让链接作为链接传过去，不带 `-o`、`-g`，接收端的 root 进程新建链接，链接本身的属主就是
     `root:root`；改了指向的链接同样由接收端删掉重建（`tools/sync-code.py::rsync_command`；I-058）。没有 itemize 行的已有链接、
     或 itemize 行以 `.` 开头的链接不核，它们的属主可能是更早的同步或脚本留下的；本机没有测试经过同步后的符号链接（建模的
     `test_cases/test_load_operator_workflow.py::SyncThenLoadOperatorWorkflowTests` 也没有），`cL` 是 `root:root` 只能在 AIR 上实测（I-058）。
   - 证伪条件：项目目录属主变成开发机账户或开发机的 uid，或 `>f`、`cd`、`cL` 条目带上开发机属主（I-058；指导 :2210）。
   - 新项目子步（隔离副本）：`U` 登录、默认 `--sudo` 同步 `<新项目A>` 后，`stat -c '%U:%G %n'` 显示目录是 `U:<U 主组>`，同步输出有
     一行 `[OWNER]`；root 登录同步 `<新项目B>` 后目录是 `root:root`。沿 `tools/sync-code.py::main` → `tools/sync-code.py::ensure_remote_directories`
     推出：目录原来不存在时，`mkdir -p` 之后经 sudo 执行 `chown "$SUDO_UID:$(id -g -- "$SUDO_USER")"` 并打印 `[OWNER]`；不经 sudo 时由
     登录用户自己建（I-058；指导 :2097、:2127-2129）。
   - 接着对两个新项目各跑一次 load 加 `--dry-run`（`<新项目A>` 由 `U` 加 sudo，`<新项目B>` 由 root）：身份说明行分别是「操作员：U（项目目录属主）；
     当前：root 经 sudo（发起人 U）→ 项目侧以 U 执行」和「操作员：root（项目目录属主）；当前：root 直接运行 → 以 root 执行」。11-load 在
     `tools/operator_identity.py::resolve_operator` 按项目目录属主判出操作员后打印这一行（问题文档 I-006 操作员即项目目录属主；I-058；指导 :2211）。
1. `U` 直接运行 `/usr/bin/python3 /var/www/html/DAY0-Prepare/11-load.py <项目>/ --host-role=management-server`：
   在加锁之前退出，提示「Linux 管理服务器上 load 需要 root：请用 sudo 运行」并给出完整的 sudo 命令（WP-5）；
   `--dry-run` 不要求 root。加锁失败另做两次：另一个终端持有部署锁时报「另一个 load…」；锁文件异常：以 root 给
   `/var/www/html/.deployment.lock`（跑过一次 load 后就有）临时多建一个硬链接（`ln /var/www/html/.deployment.lock /var/www/html/.deployment.lock.extra`，
   `stat -c '%h %n'` 看到链接数 2），再用 sudo 跑同样的 load，在加锁时停下，报「部署锁文件异常（须是单链接普通文件，继承的锁描述符须有效）：
   deployment lock must have exactly one hard link」，做完 `rm /var/www/html/.deployment.lock.extra`、`stat` 回到 1（WP-5，四类中至少这两类；
   v3.1.3 指导 :2221「卡第 1 步改为「锁文件多一个硬链接」」：U 不加 sudo 在加锁前就被拒，root 不受 `chmod 000` 限制，原写法在 Linux 上做不出来）。
   沿 `DAY0-Prepare/11-load.py::main`（先 `_require_root_for_load`，非 dry-run 才加锁）→ `DAY0-Prepare/11-load.py::acquire_deployment_lock`
   → `tools/deployment_lock.py::deployment_lock` → `tools/deployment_lock.py::_validate_regular_fd`（单链接检查）推出：这个异常不带底层 `OSError`，
   落在「部署锁文件异常」那一类。报错里的「部署锁文件异常」和「exactly one hard link」两段由本机测试
   `test_cases/test_load_operator_contract.py::LoadRootAndLockTests.test_lock_file_abnormal_reports_abnormal_lock` 钉住（真实的
   `DAY0-Prepare/11-load.py::acquire_deployment_lock`，临时目录里的锁多一个硬链接）；AIR 上经 sudo load 的完整输出仍未实测（WP-5）。
2. 把项目目录本身 `chmod 0700`（O9 只把项目目录本身固定为 0755；子目录 0700 只收紧、不会被改，也没有 `[PERM]` 行），再把项目里
   一个不属于 root 私有状态的普通子目录 `chmod 0775`（看「其余只去组和其他人写」），然后
   `sudo /usr/bin/python3 /var/www/html/DAY0-Prepare/11-load.py <项目>/ --host-role=management-server`：
   - stdout 有一行身份说明「操作员：U（项目目录属主）；当前：root 经 sudo（发起人 U）→ 项目侧以 U 执行」（I-006 方案第 1 条；v3.1.2 指导 WP-5）；
   - O8 已定为改合同：权限改正在 HTTP 闸门之前进行，项目目录和其余要改的条目逐项打印
     `[PERM] <路径> <原属主:组 原模式> -> <新属主:组 新模式>`，结尾有汇总，然后通过闸门；那个子目录有一行 `… 0775 -> … 0755`；
   - 紧接着再跑一次 load。两次之间不触发任何采集：不在页面点采集、不开连续采集；第二次 load 之前查
     `99-output-ztp/ztp-monitor-background.log`，第一次 load 结束以来没有 `[RUN] … cron.sh` 行（load 重启的 ZTP 监控带
     `--collect-on-complete`，某类设备已全部 100% 时会以 root 自动采集一次，`11-load.py::reset_completion_handoff_state`）。
     有这类行、或 root 的 worker 起过 cron.sh 时，闸门前那次列出的 `99-output-p2p/`、`99-output-monitor/` 下 `0:0 -> U` 的条目
     （以及被改写的 `99-output-ztp/ztp-known-hosts*`）属于预期，只把其余逐项行按证伪条件判读。
     一次实际 load 有三处改正，各打一行汇总 `[PERM] 权限检查完成：改正 N 项（…）`，按出现顺序是闸门前、
     release 交接（启动 ZTP 监控之前）、load 结束时（`11-load.py::main` 里 `repair_project_permissions` 的三个调用点）：
     - 闸门前那次没有逐项的 `[PERM]` 行，汇总写改正 0 项（幂等，设计 §4.6）；
     - release 交接那次会逐项列出这次 load 由 root 新提交的 release 成员（例如 `99-output-ztp/current-release.json`、
       `99-output-<网络>/<release>/` 下的清单和配置、提交后的 DHCP 发布文件，`0:0 <模式> -> U:<U 主组> <模式>`），属于预期：
       发布提交由 root 建文件、不在提交时 fchown，交接那次才把它们交给 `U`（推断，读码；v3.1.2 指导 :722，WP-6）；
     - load 结束时那次只列 release 交接之后 root 新写进项目的文件（例如重启 ZTP 监控时 load 重写的 `99-output-ztp/ztp-monitor.pid`，
       推断），没有别的逐项行（v3.1.2 指导 WP-6）；
     - 证伪条件：闸门前那次在第二次 load 仍有逐项行，或结束时那次列出交接之后没有被 root 新写或重写的条目，说明改正不幂等或交接漏改，是缺陷，
       记录证据后停下；release 交接那次在第二次 load 没有任何逐项行，说明「release 成员每次由 root 新建」这条推断不成立，
       按实测改本卡（设计 §4.6；v3.1.2 指导 WP-6）；
   - 在 chmod 之后、本步正式 load 之前先跑这两次 dry-run：`sudo … --dry-run` 只列出 `[PERM]` 行、不改（汇总写「只列出，没有改动」）；`U` 不加 sudo 的 `--dry-run` 也逐项列出同样的 `[PERM]` 行、不改（c-16）。排在正式 load 之后跑时改正已做完，两次都是 0 项，不能作为 c-16 的证据（审核 k-1；v3.1.2 指导 WP-6）；
   - 在隔离副本里放一个属于 `V` 的文件再跑：load 列出全部第三方属主条目（路径、实际和期望的 uid:gid、`sudo chown` 命令）后停下，
     `stat` 前后不变；恢复后继续（agentW6 报告第 9 节 ④；I-006 方案第 7 条，v3.1.2 指导 WP-6）；
   - 跑完：项目除 root 私有状态外都属于 `U`、组是 `U` 的主组；`cre.json`、`auto.env` 一类 0600 文件仍是 0600；
     本次新建的条目（模板补齐、`laptop.pub` 占位、新项目目录本身）有 `[OWNER]` 汇总行且属于 `U`（I-006 方案第 4 条；v3.1.2 指导 WP-5、WP-6）；
   - key 从 `U` 的 passwd 家目录读（`/home/U/.ssh`，不是 `/root/.ssh`）；临时把 `U` 的 `id_ed25519` 改名后重跑：load 停下并打印
     让 `U` 不加 sudo 执行的 `ssh-keygen -t ed25519 …` 命令，什么都不生成；改回后继续（I-006 方案第 1、3 条；v3.1.2 指导 :614-615）；
   - 在隔离副本上把 `mgmt-server.pub` 临时换回 root 的公钥再跑一次：load 停在「management public key mismatch」，key 不被替换；
     恢复后继续（设计 §4.5；`DAY0-Prepare/11-load.py::prepare_pubkeys`）。
3. 第 2 步的 load 准备公钥期间，在另一个终端执行 `touch ~U/.ssh` 并在 `~U/.ssh` 里新建一个无关文件：load 不中止（WP-7，I-014）；
   改 `id_ed25519.pub` 的内容则照旧中止（只在隔离副本上做，做完恢复）。
4. `stat -c '%U:%G %a %n' /var/www/html/{ethernet,infiniband,nvlink}/monitor/cron.lock`：三把锁都属于 `U`，新建的是 0600，
   原来就有的保持原模式（WP-9）；`U` 不加 sudo 运行 `bash /var/www/html/ethernet/monitor/cron.sh --air`（或 `--prod`）能拿到锁，
   不出现「上一轮采集仍在运行」。在页面触发一次采集之后，锁仍属于 `U`（worker 的 fchown）。
5. 属主核对（`stat -c '%U:%G %a %n'`）：
   - `99-output-infra` 下 load 期间新写的 `deploy_infra-*.log`、`infra-setup-*.log` 属于 `U:<U 的主组>`（WP-12）；
   - `99-output-ztp/<时间戳>/`、`.collection-attribution.json`、`.ztp-monitor-watch-state.json`、`.ztp-completion-handoff.json`
     属于 `U`（v3.1.2 指导 WP-12）；
   - 仍属于 root 的 root 私有状态：`99-output-ztp/manual-config-sync`、`99-output-ztp/configuration-methods`（含 `.authority`）、
     `99-output-ztp/.ztp-monitor.pid.lock`、`99-output-ztp/..collection-attribution.json.lock`、`99-output-ztp/generations`、
     `99-output-ztp/rollback-receipts`、`99-output-ztp/ztp-monitor.control`（`root:www-data 0664`）、`99-output-backup`、
     `99-output-dhcp/.load-dhcp-candidate-*`、项目根下的 `.load-inventory-*` 和 `.99-output-backup.retention*`
     （`DAY0-Prepare/11-load.py::ROOT_PRIVATE_PROJECT_STATE`；v3.1.2 指导 WP-6）；
   - monitor 日志的第一行有身份说明行；`ps -o args` 里 monitor 的命令不带 `-i`（load 不传），它登录交换机用的是
     `/home/U/.ssh/id_ed25519`（在设备上用 `last` 或 ssh 日志看登录 key 的指纹；v3.1.2 指导 WP-12）；
   - `sudo python3 tools/collect-ztp-diagnostics.py -p <项目> --prod --host <设备>`：stdout 有身份说明行，默认用 `U` 的
     key 和 known_hosts 登录；在一个没装 PyYAML 的环境里跑同一命令，stderr 有一行「无法判定操作员（模块缺失：…）」，仍生成诊断包（v3.1.2 指导 WP-12）。
6. `U` 执行 `sudo python3 -B /var/www/html/DAY0-Prepare/13-unload.py DAY0-Prepare/<项目> --yes`（WP-8）：
   - 13-unload、02-unsetup 各打印一行身份说明「操作员：U（项目目录属主）；当前：root 经 sudo（发起人 U）→ 项目侧以 U 执行」
     （v3.1.2 指导 WP-8）；
   - 拆除成功；`U` 的 crontab 里带 `# http-v3-req10c-auto` 的行没了、其他行逐字保留；root 的 crontab 前后逐字相同；
     `auto.env`、`auto-watch.state`、`auto-terminal.json` 删除；`auto-crontab.lock` 存在、属主 `U`、0600（v3.1.2 指导 WP-8）；
   - 在第 2 步改正之后，unload 撤销配置权威仍成功（`manual-config-sync`、`configuration-methods` 未被改正交给 `U`；v3.1.2 指导 WP-6、WP-8）。
7. 方式 B（root 直接登录）在一个属于 root 的项目副本上，把第 2、4、6 步各走一遍：身份说明行是「操作员：root（项目目录属主）；
   当前：root 直接运行 → 以 root 执行」；没有 `runuser`；key 从 `/root/.ssh` 读；三把锁属于 root；crontab 是 root 自己的
   （`crontab -l`，不带 `-u`）。混用：方式 A 的 sudo load → root 登录运行 upgrade → `U` 不加 sudo 运行 upgrade → root 登录
   unload，四步的身份说明行里操作员都是 `U`，root 的 unload 清的是 `U` 的 crontab（upgrade 的细节见
   `TC-REAL-I006-OPERATOR-REEXEC-001`）。方式 B 的属主检查（owner 2026-11-09 同意，v3.1.2 的决定，`设计/版本计划/04-待owner答复.md:25`）：在这个 root 的项目副本里把一个文件
   `chown U`，先以 root 跑 load 加 `--dry-run`：列出这一项（路径、实际和期望的 uid:gid、`sudo chown` 命令）后停下，什么都不改；
   不带 `--dry-run` 再跑一次结果相同；按提示 chown 回 root 后重跑通过。同步之后（I-058）：root 登录、用 `tools/sync-code.py` 把这个 root 的
   项目副本同步一次，再以 root 跑 load 加 `--dry-run`：身份说明行是「操作员：root（项目目录属主）；当前：root 直接运行 → 以 root 执行」，
   没有「项目权限检查停止」。项目 job 不带开发机属主，项目目录仍属 root、同步写的条目是 root:root，`11-load.py` 闸门前的
   `repair_project_permissions` 只见到 root 属主（`tools/sync-code.py::rsync_command`；指导 :2212）。
8. 拒绝（owner 2026-11-09 选 (b)，v3.1.2 的决定，`设计/版本计划/04-待owner答复.md:13`；v3.1.2 指导 :2214）：`V` 经 sudo 对 `U` 的项目运行 13-unload，有、没有 REQ10C watch 各一次，再直接 `sudo` 运行 02-unsetup：都以 1 退出，`[ERROR]` 点名 `U` 与 `V`；
   monitor、服务、DHCP 文件、`U` 的 crontab、状态文件、指针和链接都不动（运行前后对照服务状态、`/etc/dhcp` 下 load 管理的文件、`sudo crontab -u U -l`、状态目录和指针）。
   `V` 经 sudo 运行 load：在任何写之前拒绝，提示项目属于 `U`、sudo 发起人是 `V`。`V` 经 sudo 单独运行
   `01-a-setup.py --host-role workstation <项目>`：以 1 退出，`[ERROR]` 点名 `U` 与 `V`，指针、链接、项目前后不变（v3.1.3 指导 :1969；
   沿 `01-a-setup.py::main` → `01-a-setup.py::_main_locked` → `01-a-setup.py::_setup_operator` 推出）。
9. Docker（现场有的话，只读核对）：容器内的 load、unload、monitor、diagnostics 没有身份说明行，三把锁与 `/root/.ssh` 的用法和文件属主与
   v3.1.1 相同；容器内 unload 一个属主 uid 不在容器 passwd 里、没有 REQ10C 状态的项目，结果与 v3.1.1 相同（成功），没有身份说明行、没有 WARN。
10. 单独运行的 setup（v3.1.3 指导第 8 节 :1970），在当前活动项目的隔离副本上做（第 4 步不切换）：
    1. `laptop.pub` 保持笔记本的 key，`U` 执行 `sudo /usr/bin/python3 /var/www/html/DAY0-Prepare/01-a-setup.py --host-role workstation <项目>`：
       身份说明行「…→ 项目侧以 U 执行」；第 2 步以 1 退出，报错里的 `source=` 在 `/home/U/.ssh/` 下而不是 `/root/.ssh/`；没有切换；
       `ls -ln /root/.ssh` 前后相同（v3.1.3 指导 :1971；沿 `01-a-setup.py::_main_locked` → `01-a-setup.py::_prepare_laptop_public_key`
       → `tools/operator_identity.py::run_as_operator` 推出）。
    2. 把 `laptop.pub` 换成指向项目里一份副本的用户链接（R-014 第 3 条），删掉项目里的 `infiniband/bringup/xdr-initial-setup/` 和一个
       模板条目后再跑：成功；有 `[OWNER]` 行；这两项重新出现并属于 `U:<U 主组>`；`find <项目> -user root` 只剩本卡第 5 步列的
       root 私有状态（v3.1.3 指导 :1972；I-006 方案第 4、5 条）。
    3. 临时把 `U` 的 `id_ed25519*` 改名、`laptop.pub` 恢复成空的普通文件后再跑：以 1 退出，打印让 `U` 不加 sudo 执行的 `ssh-keygen`
       命令；`/home/U/.ssh`、`/root/.ssh` 都没有新文件（v3.1.3 指导 :1973；D1S-O4 (a)）。
    4. root 直接登录重复第 1 小步；在方式 B（root 的项目）副本上跑一次：「以 root 执行」，没有 `runuser`，`source=` 在 `/root/.ssh/` 下
       （v3.1.3 指导 :1974）。
    - 清理：恢复 `laptop.pub`、`U` 的 key 名字和删掉的条目，`stat` 快照与第 0 步前一致。风险：低，只动隔离副本和 `U` 自己的 key 名字
      （v3.1.3 指导 :1975）。

### 预期结果

- 正向结果：见各步。方式 A 结束时，除第 5 步列出的 root 私有状态外，项目里的条目都属于 `U`；第 2 步的第二次 load 在闸门前那次
  改正没有改动，release 交接和结束时那两次的逐项行按第 2 步判读（I-006 方案第 4 条；设计 §4.6）。
- 拒绝/失败结果：第 1 步在加锁之前以非 0 退出；第 0 步项目目录或同步新写的条目带上开发机账户或开发机 uid 是缺陷，记录证据后停下
  （I-058）；用 v3.1.2 及更早的 sync-code 同步过、项目目录属主已是 passwd 里查不到的 uid 的服务器，load 照旧拒绝并给出
  `sudo chown` 提示（`tools/operator_identity.py::resolve_operator`），按用户手册里 I-058 的迁移步骤只改目录本身后再继续；第 2 步遇到第三方（`V`）属主时列出全部
  第三方属主条目后停下，什么都不改；第 8 步按所列退出码和提示。
- 不允许发生的副作用：替 root 生成 key；改动 root 私有状态的属主或模式；跟随项目里的链接改到项目外；
  动 `V` 或 root 的 crontab；碰 `/etc/hosts`；改 eth_jump（I-006 方案第 3、4 条；v3.1.2 指导 WP-6、WP-8）。
- 需要保存的证据：脱敏的命令输出（身份说明行、`[PERM]` 汇总、`[OWNER]` 汇总、拒绝提示）、`id`、各步的属主列表
  （`stat -c '%U:%G %a %n'`）、`crontab -u U -l` 与 `crontab -l` 的脱敏结果、monitor 登录用 key 的指纹（v3.1.2 指导 WP-13）。不记录任何秘密。

### 故障注入与清理

- 故障注入：第 1 步的两类加锁失败；第 2 步的 0700 目录、缺 key、属于 `V` 的文件和 `--dry-run`；第 3 步的 `touch ~/.ssh`；
  第 8 步的 `V`。
- 清理/回滚验证：按初始快照恢复项目的属主和模式（`chown`、`chmod`，只针对快照里的路径）；删掉第 2 步放的 `V` 属主文件；
  删掉第 0 步新项目子步在服务器上新建的 `/var/www/html/DAY0-Prepare/<新项目A>`、`<新项目B>` 两个目录（只针对这两个名字）；
  删掉测试加的 cron 行；
  删掉第 1 步多建的硬链接 `/var/www/html/.deployment.lock.extra`，再用 `stat -c '%h %n' /var/www/html/.deployment.lock` 确认链接数回到 1；
  恢复临时改名的 key 文件名；不删除运行锁和 `cron.lock`；不碰 `/etc/hosts`，不改 eth_jump。
- 重复执行与幂等性：第 2 步重复 load 时，闸门前那次改正没有逐项的 `[PERM]` 行（汇总为改正 0 项），release 交接和结束时那两次的
  逐项行按第 2 步判读；重复 unload 不再动 crontab。
- 风险：第 1 步多出硬链接期间，经 `tools/deployment_lock.py` 拿部署锁 `/var/www/html/.deployment.lock` 的脚本都过不了单链接检查
  （`tools/deployment_lock.py::_open_lock` → `tools/deployment_lock.py::_validate_regular_fd`），load 报「部署锁文件异常」，做完立即删掉多出的链接；
  load 会 chown、chmod 项目（prod 上不由 AI 执行）；unload 会读写 `U` 的整个 crontab，按 `TC-REAL-REQ10C-AUTO-001` 的同 UID
  静默要求执行；迁移期间交换机只认 root 的 key 时，monitor 和采集靠 root 的默认 key 作后备（O12 ①）；`U` 用 ssh-agent 时 sudo
  会丢掉 agent。已知限制（不在本卡验证）：方式 A 下要拿代码树 `.deployment.lock` 的操作员 CLI（`ztp/manual-ztp.py`、
  `ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py`、单独运行的 c1）必须加 sudo（`user-manual.html` 的示例已带 sudo）；方式 A 下
  `feedback.py`、`sample_links.py` 用不了，要用就以 root 登录（I-051，已知限制）。

### 自动化状态

- [x] 已加入 `test_cases/test_load_operator_workflow.py`（第一段：方式 A、方式 B、混用，monitor 的 key，infra 日志属主）。
- [x] 修复前能够稳定失败：workflow 针对已合入的实现，用变异对照证明断言有效（去掉某项已合入的实现后对应用例变红）。
- [x] 修复后通过。
- [x] 第二段（WP-6 合入后）：方式 A 用例补「load 的改正指向 U」，加 `test_sudo_unload_after_repair_still_withdraws_config_authorities`；
  逐项的 direct 测试在 `test_cases/test_load_permission_repair_contract.py`。
- [x] 已纳入全量 discovery（模块已登记 manifest、已分到车道，2026-11-09 在 `81bb842` 上核对）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。

## TC-REAL-I005-COMMA-INTERFACE-001 — 带 fnm 接口或 NVUE 逗号合并接口的 IB：initial-setup 只读检查与 selector 普查

### 基本信息

- Case ID：`TC-REAL-I005-COMMA-INTERFACE-001`。
- 名称：对样本 A（`eth0-1,fnm1` 逗号行加 `fnm1 type fnm`）和样本 B（同一位置是 `eth0-1` 单独一行、没有 fnm1）
  结构的设备各跑一次 initial-setup 只读检查，并只读普查全部 IB 的 `nv set interface` selector 名字。
- 类型：real-environment / scenario（真 NVOS 的 `nv config show -o commands` 输出）。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：问题文档 I-005（:158-216）；v3.1.3 详细工作指导 WP-12（:1142-1224），第 3 节 O15、O16。
- 自动化文件与测试方法：`test_cases/test_initial_setup_comma_interfaces.py`（`CommaInterfaceSelectorTests`）、
  `test_cases/test_initial_setup_comma_interfaces_workflow.py`（`CommaInterfaceMainWorkflowTests`）。本机只用问题文档
  样本结构的文本和自有 SSH 对端模型，不碰真机。
- 适用平台：

| 平台 | 怎么跑 |
|---|---|
| AIR（NVOS 模拟器） | 只读检查；模拟器有 fnm 接口时再跑一次 `--apply`（有没有 fnm 接口不确定） |
| prod | 由现场人员执行，验证 AI 只读核对输出（owner 11-06「AIR 可以写，prod 只读」）；只做只读检查和普查 |

### 风险与目标

- 要防止的故障：带 fnm 接口或逗号合并接口的设备被判成管理网读回不合格、或每次都要求 base 配置；陌生接口名被放过；
  报错丢掉位置，或把地址带进报告。
- 涉及的模块和状态边界：`initial-setup.py` 的读回入口 `_split_comma_interface_lines`、选择器规则
  `_management_selector_ports`、定位 `_management_selector_location` 和 `execute_ib_task` 的网络阶段；设备配置只读。
- 成功标准：两台的逐台结果都是不需要 base 配置、待补为空；普查给出全部 selector 名字和计数（指导 :1210），并给出每台 IB 上 selector 带逗号的 `ipv4 address`、`ipv4 gateway` 行各自的个数（O16；06 WP12-C：WP-12 待决点 2 等这个数再定受管证明要不要过读回入口）。

### 前置条件与输入

- 合流后的版本（v3.1.3 起）的正式 full proof；项目的 `ib.csv`、P2P 和 `01-global.yaml` 已就绪，`--generate-json` 通过。
- 样本 A、B 结构的设备各一台（问题文档 :182-194）。
- 所需权限：只读登录 IB；prod 由现场人员执行。
- 初始状态：记录两台设备 `nv config show -o commands` 里 `nv set interface` 行的 selector（只记名字，不记值）。

### 步骤

1. 对包含这两台设备的项目执行一次只读检查 `python3 initial-setup.py`（不带 `--apply`）（指导 :1209）。
2. 只读普查全部 IB 的 selector 名字（指导 :1209，O16）：在每台 IB 上执行
   `nv config show -o commands | awk '$1=="nv" && $2=="set" && $3=="interface" {print $4}' | tr ',' '\n' | sort | uniq -c`，
   只留名字和计数，不保存配置的其他内容。同一次普查顺带数 selector 带逗号的 `ipv4 address`、`ipv4 gateway` 行（O16；06 WP12-C；只数个数，不记值）：
   `nv config show -o commands | awk '$1=="nv" && $2=="set" && $3=="interface" && $4 ~ /,/ && $5=="ipv4" && ($6=="address" || $6=="gateway") {n[$6]++} END {print "address", n["address"]+0; print "gateway", n["gateway"]+0}'`。
3. 只在 AIR、且 NVOS 模拟器有 fnm 接口时，对样本 A 结构的设备再跑一次 `--apply`（指导 :1211）。

### 预期结果

- 正向结果：两台的逐台结果相同，网络阶段都是已存在（`base=ALREADY_PRESENT`），没有网络命令的 `WOULD APPLY` 或 `PLAN` 行，
  待补为空（指导 :1210，问题文档 :211）。普查记下每台 IB 的 selector 名字和计数，以及 selector 带逗号的
  `ipv4 address`、`ipv4 gateway` 行各自的个数，0 也照记，只记个数不记地址（O16；06 WP12-C）。
- 拒绝/失败结果：普查之外的陌生接口名仍让该台失败，报错还是固定文字，报告里另有一行
  `LOCATION: readback line <行号>, interface <名字>, setting <设置项>`，不带地址（O15，问题文档 :212）。
- 不允许发生的副作用：设备配置不变（问题文档 :207）；只读检查不执行 `nv set`、`nv config apply`、`nv config save`
  （`infiniband/bringup/xdr-initial-setup/initial-setup.py::execute_ib_task`）。
- 需要保存的证据：两台的报告和 `summary.json` 里这两台的逐台结果；普查出的名字和计数（指导 :1210）；每台 IB 带逗号的 `ipv4 address`、`ipv4 gateway` 行的个数（O16；06 WP12-C）。

### 故障注入与清理

- 清理/回滚验证：无，只读（指导 :1211）。
- 风险：低，不改设备配置（问题文档 :207）。普查之前只认 fnm；`ib0` 一类名字现在也不认，遇到会被拒（指导 :1220）。
- 重复执行与幂等性：只读，重复执行结果相同。

### 自动化状态

- [x] 已加入 `test_cases/test_initial_setup_comma_interfaces.py` 与 `test_cases/test_initial_setup_comma_interfaces_workflow.py`。
- [x] 修复前能够稳定失败（RED 提交上红在预期断言上）。
- [x] 修复后通过。
- [ ] 已纳入全量 discovery（manifest 和分片车道在集成时按本包的 manifest spec 登记）。
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN）。

## TC-REAL-I004-HOSTKEY-REFRESH-001 — reset后新主机密钥的核实与单目标刷新

- 基本信息：real-environment / destructive，I-004、WP3–5；状态 **OPEN / NOT RUN**。本机自动化见test_login_path、test_initial_setup_host_key_refresh及其真实workflow；不代替现场。
- 风险与目标：防止把中间人、认证错误或不相关known_hosts行当reset自动删除；reset会丢配置，只在授权AIR隔离设备做，prod由现场人员仅按明确范围只读留证。
- 前置条件与输入：独立批准的维护窗口、可恢复配置/控制台、当前精确full proof和源码/测试/manifest/平台身份。记跳板HashKnownHosts、known_hosts行数及去目标后的摘要，不留文件或密钥内容。
- 步骤：分别reset后改回项目密码和保留出厂密码；先只读观察IPv6 link-local/IPv4/管理直连的变化类别，再获准apply核实已认证link-local取回的新指纹并单目标刷新。无法核实的单独手工名单仅按已批 `--refresh-host-key` 处理，不扩其他设备。
- 预期结果：只读只记录pending/核实结果，不删不重试；apply核实一致后只删目标地址全部旧记录并重试一次；核实不一致拒绝。父进程串行跳板删除，真实指纹只用共同计算器，结构化报告无原告警banner。
- 证据：OpenSSH warning/CRLF/地址与Offending结构（脱敏）、旧/新指纹核实布尔、删除目标/次数/重试、summary字段；去目标后其余行摘要相同。记录`.old`实际出现/覆盖、inode/权限前后事实，远端未采得不补造数值。
- 故障注入与清理：仅在另行批准的AIR隔离环境观察删除中断和accept-new并发；中间人/不匹配反例留本机模型，不篡改真实跳板。恢复项目配置；默认ssh-keygen -R的known_hosts.old保留，不自动删备份。
- 自动化状态：本机合成文件/IPC绿与现场分开；此卡 **OPEN / NOT RUN**，未现场执行不勾通过。

## TC-REAL-I013-JUMP-MULTIPLEX-001 — 多台IB共享跳板master及按跳板并发

- 基本信息：real-environment / scenario，I-013/D4 WP1–2；状态 **OPEN / NOT RUN**，本机test_initial_setup_jump_sessions/jump_gate/真实unreachable workflow不是现场证明。
- 风险与目标：减少重复登录及限速误判，同时保认证边界和每跳板最多8台在途，不误杀他人SSH进程。
- 前置条件与输入：授权AIR下同跳板多台IB、控制台与完整源码/测试/manifest/full proof；现场人员记录MaxSessions、原连接和登录计数，不由本卡授权系统配置。
- 步骤：
  1. 先授权只读检查，再在AIR维护窗口apply；分别用公钥与密码建立master，观察子进程复用及需要时重建。（出处：指导 §8.2 :1012、1040；I-013/D4 WP1–2。）
  2. prod只由现场人员执行已准只读步骤，AI仅核结果。（出处：指导 §5.3 :864、§8.2 :1040。）
- 预期结果：
  1. 公钥通常1次/密码通常2次登录，每跳板TCP数为1加实际重建；在途不超8，master后台化成功，原设备密码/角色与错误类别不混。（出处：指导 §8.2 :1012、1020、1027；I-013/D4 WP1–2。）
- 证据：连接数、登录次数、master建立/检查/重建/结束时间及归属；运行结束自己的0700 isj目录和master不残留；不保存口令或私钥。
- I013-H 补证步骤：
  1. 由已获准的现场人员只读记录跳板有效的 sshd MaxSessions，以及本轮前后 INPUT rule_id 110、130 包计数。（出处：指导 §8.2 :1012、1040。）
  2. 逐跳对照新 TCP 数、实际发起的 -M 次数、复用拒绝标记和预算拒绝；在成功的复用命令上验证没有执行拒绝代理。缺失这些数据时不宣称现场通过，也不为此卡修改防火墙或创建连接负载。（出处：指导 §8.2 :1014–1020、1040。）
- 故障注入与清理：仅关闭本轮可确认归属的master、精确清理本轮目录；不能按宽进程名杀或删旧目录。风险是连接/会话残留；恢复前后现场事实并保日志。
- 自动化状态：**OPEN / NOT RUN**；master/PTY真实行为尚需现场。

## TC-REAL-I013-JUMP-BLOCKED-001 — 跳板端点暂时不可达的冷却与重排

- 基本信息：real-environment / scenario，I-013/D4 WP2；状态 **OPEN / NOT RUN**。
- 风险与目标：确定性跳板失败归类、连续2次不可达冷却240秒/最多2轮重排、已经写入不重放；不得改跳板防火墙或其他设备。
- 前置条件与输入：另行授权的AIR管理服务器隔离出方向规则窗口、root/控制台恢复、指定单一跳板地址及22端口；完整full proof/源码身份，原规则快照。没有这些权限就NOT RUN。
- 步骤：现场人员临时只丢管理服务器发往目标TCP/22的包，约3分钟后移除；记录已有master挂起/断开/检查结果、组冷却重排和其他组推进。不得在prod执行该注入。
- 预期结果：受影响设备解封后完成或 FAILED_OOB_JUMP_UNREACHABLE且含跳板；认证错误不归端点不可达，写过的设备不重放，未写设备按已批规则重排，不丢已完成结果。
- 证据：规则前后列表及一致性、每次失败/冷却/重排时间、writes_attempted与新下发次数、master实际表现；无原始口令。
- 故障注入与清理：立即删本次精确规则、比对原规则恢复；不得重置整个防火墙。风险是规则误伤或忘清导致失联，只在有控制台的隔离AIR安排。
- 自动化状态：**OPEN / NOT RUN**；本机假时钟不替现场限流位置实测。

## TC-REAL-I013-IPV4-READINESS-001 — Network完成到IPv4就绪的有界探测

- 基本信息：real-environment，I-013/WP3；状态 **OPEN / NOT RUN**。
- 风险与目标：容纳普通网络收敛而不重试认证/主机密钥/强制改密/不完整帧错误；不把185秒估算称严格上界。
- 前置条件与输入：授权AIR可配置IB、维护窗口和恢复配置、当前full proof及源码/测试/manifest/平台，保存Network apply/save/readback完成时间。
- 步骤：一次确有Network改动的apply、一次无Network改动运行；逐次记录IPv4探测起止/结果。只做既定配置动作，不新增ICMP测量前置。
- 预期结果：有改动首等15秒、无改动立即首探测，之后每10秒最多9次；跑满九次有改动95秒、无改动80秒，提前就绪等待更少；若每探测10秒总耗时分别约185/170秒，都非最坏上界；原PTY预算/任务截止不变。端点未就绪有界重试，其他致命错误一次停止，外层跳板错误保原类。
- 证据：原始命令/退出END、每次时间戳与类别、选中凭据角色和master重建；无密码值。现场真实就绪耗时单列，不按本机假时钟推算PASS。
- 故障注入与清理：不在现场人为制造主机密钥或口令故障；按项目恢复配置，保原证据。风险为既定Network配置写入；readiness查询自身只读但accept-new可按原行为新增主机记录。
- 自动化状态：**OPEN / NOT RUN**，直接/假时钟/多脚本本机证据分别保留。

## TC-REAL-IBSW-UPGRADE-CANARY-ROUTES-001 — 真实路线首轮验证与同项目次轮覆盖

- 基本信息：real-environment / destructive / reboot，I-017/R-007/WP-A4；状态 **OPEN / NOT RUN**。
- 风险与目标：证明强制设备只代表健康组未覆盖的独有段、健康全组件门禁及跨轮记录正确；升级可能重启/不可直接回滚，本机SimFleet不替现场。
- 前置条件与输入：另行批准的AIR维护窗口、可恢复版本/配置/控制台、健康组与一台明确force设备、实际镜像SHA/路线；绑定代码/测试/manifest/SDK/平台/full proof，不在prod写设备。
- 步骤：首轮获准upgrade，观察健康最长未覆盖路线/CSV同长、强制独有段和BIOS/CPLD单代表；第二轮同项目plan后再获准upgrade。无记录/无强制对照须所有健康canary完成才放行。
- 预期结果：强制设备失败只挡依赖独有段的设备，不能反挡健康组；AT_TARGET不记通过，真正VERIFIED的每段及skip才追加。第二轮plan只展示已有run/host覆盖，不选择代表；镜像或SHA不同不得套用覆盖。
- 证据：逐段dispatch/verify时间线、实际代表及阻断依赖、九字段JSONL（不抄真实主机名）、操作员属主/权限、两次运行来源与完整END/退出码；CPLD两个镜像SHA均在身份内。
- 故障注入与清理：坏行/不可读/记录写失败等只在可丢弃本机模型，不破坏现场证据；设备恢复按独立维护计划，路线文件保留，旧版本不读它但不删除。风险中等且需设备恢复窗口，不把回退代码当固件已回滚。
- 自动化状态：**OPEN / NOT RUN**；无额外ICMP最小实测要求，默认现场可ping不等于已测。

## TC-REAL-D7-REPLACE-001 — IB发布配置整份替换与回退

- 基本信息：real-environment / destructive，R-019 / WP8-D7；状态 **NOT RUN / REAL_ENV REQUIRED**。本卡记录现场验收，不授权真机、SSH 或上线操作；prod 仅已授权人员只读。
- 风险与目标：整份替换会清除 YAML 外配置，应用时原 link-local 会话可能中断。验证发布件、单台身份、恢复与最终管理接通；不能把命令成功标记当系统已生效。
- 前置条件与输入：另行批准的 AIR 隔离窗口、可恢复控制台/项目配置和一台含额外配置的测试 IB；已运行该项目 load，现场同时核 IB 实际发布目录、`latest`、`current-release.json`、marker、manifest 及各自绑定。AIR 实际不具备完整 IB 发布前提时仍 NOT RUN，不改 load 的支持范围来凑验收。绑定本轮源码、测试、manifest、平台、正式通过证明及授权设备范围。
- 步骤：先对同一发布件、选中设备只读查看整份替换预期；后由获准现场人员在 AIR 按原合同行使单台替换、复读状态与登录（指导 :1117）。若尚无 setup 所属的 `latest_yaml` 链接，用指导指定的显式项目入口取发布件；不让 publisher 接管 setup 别名，不扩到跳板或未选中设备（指导 :996、指导 :1005、指导 :1117）。
- 预期结果：只读、跳板、未选设备零写（指导 :1117）。选中设备按原核身份/确认/写许可和备份顺序执行；ZTP 在替换前与配置回读后均为 disabled；额外配置已清、auto-save/DNS/NTP/时区和公钥符合合同、最终管理 IPv4 可直连，授权人验证项目目标凭据可用，不保存凭据值（指导 :1000–1001、指导 :1022、指导 :1117）。对相同 NVOS 版本独立核原默认导出能否原样恢复（指导 :1117、需求文档 :1205）。
- 证据：原 `current_<时间戳>.yaml` 备份的存在及受限身份、有效目标范围、发布件摘要、运行完整 END/退出、各阶段顺序、ZTP 与服务/KEY/D4 的分项回读、link-local 生效时实际断连及恢复时间线，区分已写/未验证/已验证；不公开配置正文、密码、密钥或原始私有标识。
- 故障注入与清理：仅在另行批准、可恢复的 AIR 测试项目核对摘要吻合但 NVOS 不接受的测试件；确认只在已证明本次 replace 或 apply 失败且原许可仍有效时清理，核 detach、保留设备侧证据、停止本台且不自动重放。save、准备阶段失败或不明状态不据此清理。按原备份或既定项目恢复方案由现场人员恢复，再验证身份、配置与联通；保脱敏证据和写入事实，不作宽范围清理。
- 自动化状态：本地 `test_initial_setup_config_mode`、`test_initial_setup_replace_workflow`、`test_initial_setup_latest_yaml_link_workflow` 和现场证明分别结账；发布/只读模型绿不等本卡或整条写链绿。本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-D6-INITIAL-RESULTS-001 — IB 逐台结果、零写拒绝和公钥只读核验

- 基本信息：real-environment / scenario，R-012、I-040（D6 WP-6/WP-7）；状态 **NOT RUN / REAL_ENV REQUIRED**。本卡记录已定义的现场验收要求，不授权执行、连接设备或写入。
- 风险与目标：AIR 变更可能使管理通道短时中断；以逐台结果、实际写入事实、管理接通和脱敏证据区分“已有且匹配”“需要补齐”“已有配置冲突”和“尚不能验证”，不要把可本机复现的结构测试当成设备行为已验。
- 前置条件与输入：须另行获准的隔离 AIR 项目、正式候选源码/测试/manifest/平台与全量证明身份、明确设备名单、管理及可恢复控制台、运行前配置基线和获准恢复方案。至少四台：出厂、项目已配好、已有地址与期望冲突、曾由 ZTP 配好的设备（AIR 能提供 ZTP 时）；预先记录已配好设备预期公钥在位。不满足原场景或权限的部分保持 NOT RUN。prod 只允许获准现场人员做只读观测。

### 步骤

1. 由现场人员先在获准 AIR 项目用 `--devices` 固定同三台（出厂、已按项目配好且公钥齐全、已有地址冲突）及初始状态；以同一选择做只读轮。观察逐台结果、选择分母、状态、冲突、ZTP 与公钥结论，不写选中设备、未选设备或跳板配置（指导 :885、指导 :889、指导 :1116）。
2. 在另行批准的 AIR 测试写窗口，按同一选择核本次应用结果；冲突台保持拒绝，比较其受控环境内同口径的前后配置 SHA256，不保存配置正文；必须保留实际写入与成功核验的区别（指导 :894、指导 :1116）。曾 ZTP 成功一台若不在应用名单，可另留已获准的只读样本；未提供即记 NOT RUN（指导 :944、指导 :1116）。
3. prod 仅由获准现场人员做一次只读核对，确认已有配置且公钥齐全的设备不因旧的“计划安装”提示被批量列为需关注；不冒称其它异常不存在或全体通过（I-040、问题文档 :1689、指导 :954、指导 :1164）。

### 预期结果

- `summary.json` 的本次选择与逐台结果一一对得上；main用选中名称给出本次分母，每个选中的名称仅在 records 或 selection.unmapped 出现一次，未选中不进本次分母或两处结果；合法无 P2P 连线的直连目标若出现，不得因此被归为 unmapped（R-012、指导 :889、指导 :909、initial-setup.py::main）。
- 留存 `selection`、`device_state`、`existing_configuration`、`conflicts`（有限脱敏期望与实值）、`ztp.status` 以及完整退出；地址冲突台为 `FAILED/BLOCKED_NETWORK_CONFLICT`、`writes_attempted=False`，在构造网络写入操作前停止、无备份及后续写入，前后配置 SHA256 一致（指导 :894、指导 :1116、initial-setup.py::management_conflicts）。
- 公钥都在记 `ALREADY_PRESENT`，不凭此进入坏阶段；缺指定公钥时按原合同保持 `PLANNED_NOT_APPLIED` 和现场提示，不指出哪一把，不回传设备上公钥文件内容。项目未提供公钥不是“缺指定公钥”。不改变其它需关注原因，只读零设备写入，跳板零改动（I-040、指导 :953、指导 :954、指导 :955、指导 :1116）。
- 有真实 ZTP `status success` 时保存不含主机名/设备标识的结构样本，核其被解析为成功，并将脱敏结构补入解析测试样本；缺 status 行不推定成功。没有真实样本时该分项仍 NOT RUN，不以模型冒现场（指导 :914、指导 :944、指导 :1116、initial-setup.py::parse_ztp_status）。

### 故障注入与清理

- 冲突场景仅在获准、可恢复的 AIR 项目使用事先准备的测试设备，不在 prod 制造故障；原值与写入见证放受限现场记录，不外带配置正文、凭据或密钥。
- 由现场人员按已批准恢复方案恢复冲突台和本次改动的测试设备，验证管理可达和配置回读；若授权、初始状态、恢复通道或前后证据不完整，停止并记实际已写/未证，不能用自动补写或扩大范围替代。保留源码/测试/manifest/平台身份、有效设备选择、运行完整 END/退出及脱敏证据；仅清理本卡自有测试物料。

### 自动化状态

- 本机已保存的 WP-6/WP-7 定向执行与正式整模块/全量和现场分别结账。相关两模块：`test_initial_setup_bringup_results`、`test_initial_setup_bringup_results_workflow`。
- 现场状态 **NOT RUN / REAL_ENV REQUIRED**；本卡登记不代表现场执行、正式全量或通过。

## TC-REAL-C4-THREE-PLATFORM-COLLECTION-001 — SPX、InfiniBand、NVLink 同批采集与消费

- 基本信息：real-environment / scenario；I-059、I-060、I-063、I-064、I-066、I-068 和本版 N24 监视字段部分。状态 **NOT RUN / REAL_ENV REQUIRED**。本卡只是验收条件，不授权采集、下发或连接设备。
- 风险与目标：确认真实设备输出格式能够沿现有采集、聚合、归档、页面及本地状态链一致消费。页面不是状态真源；历史样本和本机夹具不证明本版现场已运行（指导 :1254、指导 :1285、指导 :1326）。
- 前置条件：另获准的现场人员、窗口和只读采集方式；每类至少一台已在当前项目清单中的合法 SPX／IB／NVL 目标；已验明版本与两采集 canonical、四个发布别名、原有聚合器和消费者；输出仅限获准工作区。不存在合法设备、同批原始证据或只读窗口的分项保持 NOT RUN。不触发正式 cron、探测未授权目标或线上 Tracker；需下发或改变环境时另取授权，不以本卡授权执行。

### 步骤

1. 由获准人员在已有采集流程中留存各平台选定新轮次的逐设备完整 `.link`、`.info`（头、命令分节及尾部）、平台身份、UTC 批次、实际退出和 SHA256；核归档和合并 CSV 对应同轮原件、固定表头仅一份，旧发布不覆盖。“同批”要求每平台原件与派生物同轮绑定，不要求三平台同时调度。四个 IB/NVL 入口核仍落在 Ethernet 两个对应 canonical（指导 :1310、指导 :1318、指导 :1326）。
2. 核 SPX 已知 up 无 LLDP 样本时 Peer／Peer-Interface 为空，IPv4/IPv6 Summary 不是 LLDP，PFC 来自 QoS Port Statistics 的 Pause Frames；核三平台 CSV 表头仍是 Effective-Error、解析输入为 effective-errors，IB QP1 Receive/Transmit 独立且顺序不换；核 NVL `acp` 端口／`nvl` 类型及既有 ASIC 命令输出。以获准的有效旧快照核 N24 的 Effective-Error、Link-Downed、QP1-Drops 和差值，不改变历史选择或保留（指导 :1276、指导 :1277、指导 :1278、指导 :1279）。
3. 将同份归档及清单身份与卡片、列表对账。本地状态 JSON 仅核已获准适用的 prod 同批产物，优先核已存产物或另获准的自有工作区，不把 AIR 归档当状态 CLI 的适用输入；不接线上 Tracker。另用已授权的历史只读样本或公共夹具核自然未出现的反例，注明来源，不冒当轮现场。不修改真实项目清单以显示旧 NVL 归档；当前清单缺该项的证据另记或保未验（指导 :1285、指导 :1287、指导 :1311、指导 :1312）。

### 预期结果

- IB／NVL 仅 State up 且 Active 计 Up，其余合法接口只计一次 Down；两视图标题均为“Down接口”，总数不截断，名称最多20个并保留更多提示。不新增端口 High；ETH Admin/Oper 和 UFM 原规则保持。固件列表取 Actual FW 整列，只有 BIOS 的 Not Specified 转 NA，不新增固件或 ASIC 卡片字段（指导 :1282、指导 :1283、指导 :1312）。
- 普通交换机两视图仅解析后 `ok` 显示 `OK`，其余（含 unknown、N/A、空和缺采集）均显示 `NOT OK`；采集原值、配色、缺采集原因及原缺采集告警不变。原 `.info` 的明确非 OK 经共享 parser 规范成 `not ok` 后沿原规则报健康 High，未知不因标签新增健康 High；健康 OK 加坏 PSU 仍仅有独立 PSU 问题。同设备 Type=psu 的一行 Model 和 Serial 都为 N/A，且另一 PSU 至少有一个真实身份字段时才判该行 absent；全 N/A 仍按原 State。UFM 原语义保持（指导 :1280、指导 :1281、指导 :1285、指导 :1311）。
- 证据记录精确源码/测试/manifest、平台与 canonical、授权执行人及可分享的脱敏设备标识、UTC、实际完整退出、每份原件及派生文件 SHA256；完整原始证据仅存现场获准位置，不公开真实项目输入或任何秘密。缺反例、输入与输出不匹配或证据不全，分项不得作通过（指导 :1310、指导 :1326）。

### 故障注入、清理与自动化状态

- 不拔线、不关端口、不制造 PSU/健康故障、不改设备、服务、cron 或清单；异常用现成获准历史样本或公共夹具对照，现场未观察到的事实不作通过。只清本次自有输出，保留原始归档、旧证明和留证，不清除历史。
- 自动化映射：`test_monitor_c4_contract` 与 `test_monitor_c4_workflow`；本卡不证明真实设备、浏览器交互或正式整版通过。Link 的后序 JS 验收不包含在此（指导 :1313、指导 :1314、指导 :1326）。
- 本卡仍为 **NOT RUN / REAL_ENV REQUIRED**；本卡登记不代表现场执行、正式全量或通过。

## TC-REAL-I037-IB-LOGIN-PATH-001 — IB 登录路径、设备身份与延后生效

- 基本信息：real-environment / scenario，I-037（D1b WP-1～WP-5）、R-011/I20；状态 **NOT RUN / REAL_ENV REQUIRED**。本卡不授权设备连接、任何写入、生产检查或真机测试。
- 风险与目标：DHCP 改静态或后台 apply 可能使管理会话中断；区分入口成功、设备身份核对、实际写入、断线后完成与最终可达，不能将单次登录或进程启动当成配置已生效。
- 前置条件与输入：另行批准的 AIR 隔离项目、明确设备清单与合法凭据、Ubuntu 22.04 管理服务器、至少一台配置了 eth0 与 VLAN SVI 登录入口且下挂 NVOS IB 的 eth_jump、至少一台与管理服务器同网段的测试 IB、可恢复控制台和已验证的恢复路径；绑定源码、测试、manifest、平台、正常证明及有效现场授权。缺失的子项保持 NOT RUN，不借生产代测。

### 步骤

1. EUI-64：由获准人员读取测试 IB eth0 的 MAC 和 link-local，对照由 CSV MAC 推得的 IID 和实测值，保留一致台数/总台数与脱敏差异；对获准的现场 GB300 旧快照只保存只读分析计数。发现不一致须记录，不能修改预期或以历史计数替代本轮样本（指导 :1115、问题文档 :1626）。
2. 学习与线缆：仅在另获准的 AIR 样本中，对冷启动、尚未学习 MAC 的合法测试设备记录获准的预期跳板/端口。核第一次 FDB、经已授权 SVI 的原限定探测、第二次 FDB 与端口比对顺序；只有仍未学习才保该项失败，记录探测与学习两个独立结论，区分学在错误端口（指导 :642、指导 :1115）。
3. IPv4 变更：只在另获准的 AIR 写窗口运行选中设备的原直接 IPv4 `--apply`；核 eth0、默认/VRF 路由、DNS 和 ZTP 的实际前后结果，记录 DHCP 地址、路由、DNS 是否残存。未核验或存在残留单独记录，不以退出0推断配置正确（指导 :1115、问题文档 :1548）。
4. 命令输出证据：就授权场景记录 `bridge vlan show` 文本与 JSON 的脱敏结构、默认 VRF 探测、`ip addr show eth0` 和路由命令的适用输出及退出码；不保存地址、主机名、凭据或原始现场内容，缺对应有效输出的子项保持 NOT RUN（指导 :1115）。
5. 备份与延后执行：核设备侧备份先于第一次写、`current_<时间戳>.yaml` 非空且不回传；分别记录本环境 `systemd-run` 是否可用、原 `setsid nohup` 路径是否在会话断开后仍完成 apply 和 save，核设备 rc、重连后回读取证并区分未完成与未证实（指导 :1115、指导 :1137）。
6. 管理直连：在授权管理接口分别核带作用域的 link-local 访问和同网段 IPv4 流程；留存邻居条目是否在授权探测后出现、管理端 known_hosts 是否包含接口后缀，以及首次身份回读。不能用邻居存在或 host-key 文字代替实际设备身份核对（指导 :1115、指导 :1136）。
7. I20：仅用获准的 AIR 隔离样本使跳板 eth0 入口不可达，保持合法 VLAN SVI；只读执行应转到合格 VLAN 并报告实际入口。不把身份失配当网络错误重试，不改跳板配置（指导 :453、指导 :645、指导 :1115）。

### 预期结果

- 授权范围内每一步独立留存版本/平台、脱敏装置角色、输入/输出身份、完整 END 和退出以及恢复检查；只读阶段、跳板、未选或跳过的设备零配置写入，跳板配置与 known_hosts 前后不变，设备备份不回传。生产只允许另外明确批准的原①和④纯只读观察，绝不默认含 ping、写入或故障注入（指导 :1115）。

### 故障注入与清理

- 任何断链、入口不可达、冷启动或写入场景仅由已获准的 AIR 现场人员在可恢复项目内操作；不能保证身份、控制台回退或零非目标写入时立即中止对应项。按原项目恢复测试 IB，并确认身份、配置与管理连通；管理服务器本次新增的 known_hosts 记录依 D3 处置，只清本次记录，设备侧备份由 owner 决定保留或移除。保留脱敏前后、实际写入和未完成证据（指导 :1115）。

### 自动化状态

- WP-1～WP-5 的本机 direct／workflow 验证只覆盖逻辑与合成边界；不用于宣布真实 EUI-64、FDB、DHCP、控制台回退或断线后完成。现场继续 **NOT RUN / REAL_ENV REQUIRED**（指导 :1115）。

## TC-REAL-CRON-MAC-SPELLING-001 — cron.sh 的 MAC 写法、具体原因、结尾与 scp 输出

- 基本信息：real-environment / collection；I-018（v3.1.6 C1，WP-8）；状态 **NOT RUN / REAL_ENV REQUIRED**。本卡只是验收条件，不授权连接设备或改项目清单。
- 风险与目标：cron.sh 在 Ubuntu 上用的 awk（mawk）可能不支持正则区间 `{n}`，改动前的 `load_inventory_macs` 在那台机器上可能一个 MAC 都读不出（指导 :1412、:1976）；本卡在真实管理服务器上确认新的 MAC 写法规则、具体原因、结尾和 scp 输出。
- 本机先决：`test_cases.test_cron_inventory_identity`、`test_cases.test_cron_mac_rule_workflow`、`test_cases.test_ufm_monitor_cron_workflow` 通过；第 4 步（I-067，指导 8.5 第 5 条）另要 `test_cases.test_cron_single_environment_workflow` 通过。
- 前置条件：AIR 上隔离的项目副本；记录 `sha256sum ethernet/monitor/cron.sh` 和 `git status --short`，看是否有现场手改（指导 :1638，E-collection-05）。

### 步骤

0. 记录 `readlink -f "$(command -v awk)"`、`dpkg -s mawk | grep Version`，用 `echo 02:00:00:00:00:01 | awk '/^([0-9a-f][0-9a-f]:){5}[0-9a-f][0-9a-f]$/{print "match"}'` 试 `{5}` 区间（指导 :1976）。
1. 一台交换机行把 `eth0_mac` 改成大写短横线写法，另造一行认不出的 MAC（如少一组），在终端手工执行 `bash ethernet/monitor/cron.sh`（指导 :1638）。
2. 看结果 JSON 的 `failed_devices[].reason`（指导 :1638）。
3. AIR 有 UFM 时，UFM 行同样做一次（指导 :1638）。
4. （I-067，现场需要时）隔离副本的 `eth.csv` 只有一边有有效行（例如只有 `air` 行，没有 Production 行、没有 `type` 为空的行）时，在终端手工执行 `bash ethernet/monitor/cron.sh`，不带 `--prod`／`--air`／`--type`；只核这次的终端输出和 `cronjob.log`，不为此改设备写入许可（指导 8.5 第 5 条）。

### 预期结果

- 第 0 步：如实记录是否输出 `match`；不输出说明改动前的 `load_inventory_macs` 在这台机器上读不出任何 MAC，改动后不再依赖区间（指导 :1976；`ethernet/monitor/cron.sh::load_inventory_macs` 不写 `{n}`）。
- 第 1 步：大写短横线那台按 MAC 通过；认不出的那台打 `[KEY][ETH0-MAC-INVALID]` 并且没有任何 ssh（问题文档 I-018 期望 2；`ethernet/monitor/cron.sh::prepare_ssh_host_resilient` 先判 `invalid` 再 ssh）。终端没有 scp 进度条，scp 失败时有错误行（C1-O6 (b)；下发模板 `2>&1 >/dev/null` 只丢 stdout）。两种警告都有时最后一行是 `cron finish with device warnings and UFM warnings`，退出码与改前相同（C1-O7；主流程结尾）。
- 第 2 步：`failed_devices[].reason` 是具体原因（如 `eth0_mac not recognised`），不是 `SSH authentication or transport unavailable`（C1-O5 (a)，问题文档 I-018 期望 4；`ethernet/monitor/cron.sh::deploy_ssh_keys` 按行取原因）。
- 第 3 步：UFM 同样按 MAC 通过或以具体原因被拒；全部被拒时 `ufm-ibdiagnet/` 下有 `skipped` 运行记录，`reason` 写各台原因（C1-O8 (a)；`ufm_run_record_write`）。
- 第 4 步：日志有 `[ENV] single valid inventory selected: air (单一有效清单选择; …)`，本轮归档名以 `-air` 结尾；之后每台仍按原登录核对 hostname／eth0 MAC，不符的那台打 `[KEY][IDENTITY-MISMATCH]` 被拒（问题文档 I-067 合同；指导 8.3 第 1 条；`ethernet/monitor/cron.sh::detect_eth_environment` 只在无环境参数时带 `--allow-single-environment` 调 `ztp/tools/environment_probe.py`，再由 `prepare_ssh_host_resilient` 核身份）。
- 不允许的副作用：认不出 MAC 的那台被登录（问题文档 I-018 期望 2）；第 4 步因选了环境而跳过身份核对，或清单两边都有行时被当成单环境（指导 8.3 第 2 条）。
- 证据：终端输出、`cronjob.log` 片段、结果 JSON、运行记录（指导 :1638）。

### 故障注入与清理

- 只改隔离副本里的 CSV 两行；完成后恢复 CSV 原文并核对 sha256（指导 :1638）。
- 风险：公钥准备会写交换机的 `authorized_keys`（与现在相同）；改动后 CSV 里 MAC 写错的设备会从按主机名通过变成被拒，先在 AIR 跑一轮看有没有新增的 `management MAC identity mismatch`（指导 :1976）。

### 自动化状态

- 本机 direct／workflow 只覆盖 macOS 的 BWK awk 与替身 ssh/scp；mawk 和真实 OpenSSH 的行为由本卡核实，仍为 **NOT RUN / REAL_ENV REQUIRED**（指导 :1976）。

## TC-REAL-UFM-PARTIAL-NOTICE-001 — ibdiagnet 超时但输出可用：仍为成功，提醒贯穿证据链

- 基本信息：real-environment / collection；I-065（v3.1.6 C1，指导 8.2、8.5 第 4 条）；状态 **OPEN / NOT RUN**，不能用本机替身关闭。本卡只是验收条件，不授权连接设备、制造故障或写线上 Tracker。
- 风险与目标：ibdiagnet 在 900 秒上限内没跑完（rc 124/137）但本轮 `ibdiagnet2.net_dump` 已写出时，采集仍算成功并带固定提醒；`--routing` 去掉后参数其余不变。要防止的是：把可用的部分结果当失败计数、把失败或旧产物说成部分成功、提醒串到别的轮次或节点。
- 本机先决：同版本的 `test_cases.test_ufm_monitor_scripts`、`test_cases.test_ib_post_collect`、`test_cases.test_ufm_monitor_cron_workflow`、`test_cases.test_issue_tracker_sync` 和 `test_cases.test_ufm_partial_notice_workflow` 通过，且是精确的发布版本。
- 前置条件：执行人是 owner 或明确授权的现场人员；核验人只读证据。记录 `sha256sum infiniband/monitor/ufm-ibdiagnet.sh ethernet/monitor/cron.sh`。不在普通 prod 上主动制造超时；只在现场自然出现超时、或在授权的隔离环境里观察。

### 步骤

1. 记录 UFM 上实际执行的命令行（`infiniband/monitor/ufm-ibdiagnet.sh` 的 `IBDIAGNET_ARGV`）：没有 `--routing`，其余参数的内容和顺序与 owner 2026-10-21 命令相同；限时仍是 `timeout -k 30 900`，`cron.sh` 外层等待仍是 1020 秒（指导 8.2 第 6 条）。
2. 出现一轮 ibdiagnet 超时（rc 124 或 137）但写出了本轮 `ibdiagnet2.net_dump` 的采集后，分别记录：UFM 上的 `ibdiagnet2_<run-id>.done`（`result`、`rc`、`reason`）、归档 sha256、部署服务器 `ufm-ibdiagnet/<run-id>_<节点>_ibdiagnet2.{tgz,done}`、`99-output-p2p` 的 `.receipt.json`、`ufm-ibdiagnet/<run-id>.ufm-run.json`、IB Link Validation 的「采集：」一行、`99-output-monitor/issue-tracker-sync.log` 中的对应行（在线同步已启用的项目；未启用时由核验人用 `--convert-only` 只读核对）。
3. 记录 `ufm-ibdiagnet/.ibdiagnet-state` 在这轮前后的 `failures`。

### 预期结果

- `.done`：`result=ok`、`rc` 为原值（124 或 137）、`reason=ibdiagnet timed out after 900s; partial output`；收据 `collector` 的 `rc`、`reason` 相同，收据的 `done.sha256` 是这份 `.done` 的；运行记录 `outcome=ok`、`reason` 相同、`ibdiagnet_failures_in_a_row=0`；页面「采集：」原文后有橙色「（超时，部分结果）」；同步日志有一行 `[IB] ibdiagnet timed out after 900s; partial output (run-id <run-id>)`（指导 8.2 第 1 条固定预期）。
- 失败计数清零，不出现 `cron finish with UFM warnings`（这轮没有别的 UFM 问题时）。
- 证据中区分 ok 与提醒：提醒不是失败，也不说明所有诊断阶段都已完成。
- 不允许的副作用：串用旧产物或别台节点的 `.done`/收据、增加失败计数、放宽身份或哈希核对、向线上 Tracker 写测试项。

### 清理与风险

- 清理：只读核对，不删现场产物；若在授权隔离环境里观察，按原采集卡恢复，原件保留。
- 风险：ibdiagnet 的设备负载和现场超时；去掉 `--routing` 不能保证不再超时。

### 自动化状态

- 本机 direct／workflow 只用替身 docker、ssh/scp 和离线分析器验证逻辑；真实 UFM 上的超时与部分输出仍为 **OPEN / NOT RUN**。

## TC-REAL-D1C-PENDING-DETACH-001 — 写阶段前本台自有待提交改动记录后 detach 再做

- 基本信息：real-environment / scenario，R-025／U3（v3.1.6 D1c，指导 :2124-2159）；状态 **NOT RUN / REAL_ENV REQUIRED**。卡名按指导 :2159「默认新立拟名卡」，由 http dev 最终定是新立还是并入 `TC-REAL-D1-INITIAL-SETUP-MERGED-001`。本卡只写验收条件，不授权连接设备、写入或 prod 操作。
- 风险与目标：`nv config detach` 是配置写，会丢掉设备上全部待提交改动。验证只有全部属于本台 CSV 与本次 services profile 的待提交才会在记录、确认、写前备份和写许可之后被 detach，复读为空后照常做本阶段；含外来改动的设备照旧拒绝、零 detach；D7 replace 的三个空 pending 门（`TC-REAL-D7-REPLACE-001`）不变。
- 前置条件与输入：prod 或有 IB-SW 的现场，由 owner 或授权人员执行、验证 AI 只读（v3.1.10 指导 :819；owner 11-20：AIR 默认没有 IB-SW）；获准的两台测试 IB 与可恢复控制台、项目 `01-global.yaml`（含 DNS/NTP/时区）；一台只含本台自有待提交（例如 Infra Services 写了一条 profile 里的 DNS 后中断，未 apply），另一台含一条 profile 以外的待提交；绑定本轮源码、测试、manifest、平台与正式全量证明。缺任一条件的分项保持 NOT RUN。

### 步骤

1. 现场人员在两台测试 IB 上各记录 `nv config diff -o commands` 与 `nv config show -o commands` 的脱敏结构和 SHA256（不外带配置正文）。
2. 同一选择先跑一次只读检查：自有那台报告「有 N 行自有待提交，`--apply` 时会 detach 后重做」，`planned_changes` 含 `pending` 项；外来那台报告不认识的行数，均不发 detach。
3. 在获准写窗口跑 `--apply`：自有那台依次出现记录（日志与 `summary.json` 的 `pending_detached`）、确认、写前备份 `current_<时间戳>.yaml`、`nv config detach`、复读为空，再补齐 DNS/NTP/时区、apply、save、回读通过；外来那台失败，原因含不认识的行数和「用 `nv config diff -o commands` 核对，确认后在设备上手工 detach 或 apply，再重跑」，没有备份和任何写入。
4. 两台各再取一次 diff 与 show 的脱敏结构和 SHA256，与第 1 步对照。

### 预期结果

- 自有那台：detach 恰一次，在备份之后、Infra Services 第一条写之前；`metrics.nvue_write_commands` 计入 detach；`pending_detached` 记原行与阶段；最终配置含 profile 的 DNS/NTP/时区，待提交为空。
- 外来那台：`writes_attempted=false`、无备份、待提交前后 SHA256 一致。
- 不允许：Keys-only 或改密阶段新增待提交查询；D7 replace 吞掉全自有待提交；只读检查发出 detach。
- 证据：源码/测试/manifest/平台身份、两台 diff/show 前后 SHA256、detach 与复读的日志行、两台 `summary.json` 记录、运行完整 END 与退出码；不保存配置正文、口令或私有标识。

### 故障注入与清理

- 只在获准的测试 IB 上预置待提交；不在 prod 制造待提交。外来那台的待提交由现场人员按记录手工 detach；自有那台按项目恢复方案恢复，再核身份、配置和管理连通。设备侧备份由 owner 决定保留或移除。

### 自动化状态

- 本机 direct：`test_initial_setup_pending_diff`（`OwnedPendingDetachTests`）、`test_initial_setup_base_and_subset`、`test_initial_setup_config_mode`；workflow：`test_initial_setup_bringup_results_workflow`（`OwnedPendingWorkflowTests`）、`test_initial_setup_main_caller_precommit`。本机模型通过不代表现场通过；本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-D1D-LINUX-HOSTNAME-001 — NVUE 主机名已正确、Linux 主机名为默认名时一次受控补设

- 基本信息：real-environment / scenario，R-026／U4（v3.1.6 D1d，指导 :2161-2181）；状态 **NOT RUN / REAL_ENV REQUIRED**。卡名按指导 :2181「默认新立拟名卡」，由 http dev 最终定是新立还是并入 `TC-REAL-D1-INITIAL-SETUP-MERGED-001`。本卡只写验收条件，不授权连接设备、写入或 prod 操作。
- 风险与目标：故障态 NVOS（提示符带 `[System_Fatal_State]`）上 NVUE 主机名已正确，Linux `hostname` 仍是 `nvos`，升级身份核对因此跳过它（问题文件 12.2）。验证 initial-setup `--apply` 只在 Linux 名为默认名（`nvos` 或读回为空）时执行一次 `sudo -n hostnamectl hostname <CSV 完整名>` 并读回、主机名重登录后仍在；其它不同名只报告；`sudo: unable to resolve host` 只进报告（指导 :2176-2179；`initial-setup.py::_settle_linux_hostname`）。本机替身不能关闭本卡（指导 :2181）。
- 前置条件与输入：prod 或有 IB-SW 的现场，由 owner 或授权人员执行、验证 AI 只读（指导 :2181；v3.1.10 指导 :819；owner 11-20：AIR 默认没有 IB-SW）；获准的一台故障态测试 IB（NVUE 主机名等于 CSV 完整名、Linux `hostname` 为 `nvos`）与可恢复控制台，另一台 Linux 名是其它非默认名的测试 IB；admin 默认可免口令 sudo（owner 2026-11-15，问题文件 :877）；绑定本轮源码、测试、manifest、平台与正式全量证明。缺任一条件的分项保持 NOT RUN。

### 步骤

1. 现场人员在两台测试 IB 上各记录 `hostname`、`cat /sys/class/net/eth0/address`、`nv config show -o commands` 中 `system hostname` 一行，以及 `getent hosts <CSV 完整名>` 的结果。
2. 同一选择先跑一次只读检查：故障那台报告「NVUE 已配置，Linux 主机名未生效，--apply 时会补设」，`planned_changes` 含 `{"item": "linux hostname", …}`，不发 sudo（指导 :2179，`execute_ib_task` 只读分支）；另一台报告「Linux 主机名与 ib.csv 不同且不是默认名，不自动修改」（指导 :2176）。
3. 在获准写窗口跑 `--apply`：故障那台在 IPv4 就绪之后、Infra Services 之前依次出现读 `hostname`、写前备份、`sudo -n hostnamectl hostname <CSV 完整名>` 恰一次、再读 `hostname` 等于 CSV 完整名（指导 :2175-2177）；另一台不发 sudo。
4. 退出登录后重新登录故障那台，再读 `hostname`，确认补设仍在；记录登录时是否出现 `sudo: unable to resolve host`。
5. 历史 V1 对照（v3.1.9 A6 已退役，现行 V2 不运行 `upgrade.py --inspect-only`；v3.1.9 指导 WP-4a）：
   旧只读检查的原预期为故障那台身份核对 `hostname; cat /sys/class/net/eth0/address` 通过，另一台仍按原规则
   `DEVICE_IDENTITY_MISMATCH`（`tools/ibsw_upgrade_observer.py::_validate_identity`）。

### 预期结果

- 故障那台：`summary.json` 记录 `linux_hostname` 为 `{"observed": "nvos", "action": "SET", …}`；`metrics.nvue_write_commands` 计入 sudo；结果类别 `CHECKED_AND_CONFIGURED`；sudo 若输出 `sudo: unable to resolve host`，`warning` 记已知警告、不算失败、不改 `/etc/hosts`（指导 :2179）。
- 另一台：`action` 为 `REFUSED`，无 sudo，Linux 名前后不变。
- 不允许：sudo 要口令时送口令或重放；补设失败后仍进入 Infra Services；改 `/etc/hosts`；新增健康查询；放宽升级的主机名与 MAC 身份核对（指导 :2178、:2181）。
- 证据：源码/测试/manifest/平台身份、两台读前/补设/回读的设备日志行、重登录后的 `hostname`、`getent hosts` 前后结果、两台 `summary.json` 记录、升级只读检查的身份结论、运行完整 END 与退出码；不保存配置正文、口令或私有标识。

### 故障注入与清理

- 只在获准的测试 IB 上验证；不在 prod 制造故障态。sudo 要口令（`-n` 直接失败）一项只在现场人员明确同意时临时调整 sudoers 验证，结束后按记录恢复。补设后的 Linux 主机名即目标名，不回退；另一台由现场人员按第 1 步记录恢复原名。设备侧配置备份由 owner 决定保留或移除。

### 自动化状态

- 本机 direct 与 workflow：`test_initial_setup_linux_hostname_workflow`（`LinuxHostnameDirectTests`、`LinuxHostnameToUpgradeWorkflowTests`）、`test_initial_setup_config_mode`（replace 模式）。本机替身通过不代表现场通过；本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-COLLECTION-SLOT-SELECTION-001 — Production 只跑清单里有设备的通道

- 基本信息：real-environment / collection；I-052（v3.1.6 C2，指导 WP-9 :1467-1517、5.3）；状态 **OPEN / NOT RUN**。本卡只写验收条件，不授权连接设备、点按钮或写线上 Tracker。
- 风险与目标：只有 `eth_jump`、`ib`、`server_ufm` 的项目（B300 类）里，worker 的 prod scope 不再因为 ETH、NVL 两条通道选出 0 台而整轮失败；IB、UFM 照常采集。要防止的是：IB 通道被跳过、清单读不出或运行期解析器不可用时被当作没有设备（问题文档 I-052；指导 :1481-1486）。
- 本机先决：同版本的 `test_cases.test_collection_cycle_worker_contract`、`test_cases.test_collection_cycle_handoff_workflow` 通过，且是精确的发布版本。
- 前置条件：Linux 管理服务器上一个只有 `eth_jump`、`ib`、`server_ufm` 的项目；执行人是 owner 或其明确授权的现场人员；记录 `sha256sum monitor/switch-collection-worker.py ethernet/monitor/cron.sh`。AIR 上 load 只许 `--switch eth`，prod scope 三个 slot 不一定能整套跑：做不到时只验证 AIR slot 行为不变（指导 :1700，C2-O4）。

### 步骤

1. C2 前后各点一次「信息收集」、开一轮持续收集（指导 5.3 本卡行；I-052 的验证方法，待确认问题 N21）。
2. 每轮记录 `monitor/status/switch-collection.status.json`、`switch-collection.log` 本轮的行、页面截图（指导 :1639 本卡行「证据」）。

### 预期结果

- C2 后：状态文件不是 failed，`reason` 里没有 `worker_error`；`switch-collection.log` 有两行 `[SKIP] ethernet/prod: 清单里没有这类设备`、`[SKIP] nvlink/prod: 清单里没有这类设备`（指导 :1487，`WORKER::collect`）；IB、UFM 数据照常（指导 5.3 本卡行）。
- 本轮不 qualifying，页面走 legacy 刷新照常刷新（指导 :1489，C2-O7；`WORKER::collect` 在 summary 为 None 时走 legacy 刷新分支）。
- 不允许的副作用：IB slot 被跳过（指导 :1483，`server_ufm` 也算 IB 通道的设备）；AIR slot 行为变化（C2-O4）。
- 证据：源码 sha256、状态文件、worker 日志行、页面截图；不外带清单正文（指导 :1639 本卡行「证据」）。

### 故障注入与清理

- 不制造故障；清理：无。
- 风险：点「信息收集」会让 cron.sh 写交换机 `authorized_keys`；prod 上验证 AI 只读观察，是否点按钮由 owner 定（指导 5.3 本卡行）。

### 自动化状态

- 本机 direct：`test_collection_cycle_worker_contract`（`test_prod_slot_without_its_device_type_is_not_run` 等 8 条）；workflow：`test_collection_cycle_handoff_workflow.CollectionCycleHandoffWorkflowTests.test_b300_layout_runs_only_the_infiniband_slot`（真实 worker 与真实 cron.sh）。现场仍为 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-W1-LINUX-GROUP-REAP-001 — Linux 上停采集进程组：最后一个组信号在回收组长之前

- 基本信息：real-environment / process lifecycle；R-048（v3.1.6 C2/W1，指导 8.28 :2964-2977）；状态 **NOT RUN / REAL_ENV REQUIRED**。本卡只写验收条件，不授权在 prod 上停服务。
- 风险与目标：Linux 管理服务器（原生或容器）上，worker 停采集进程时用 `os.waitid(P_PID, pid, WEXITED|WNOHANG|WNOWAIT)` 不回收地等组长退出，组长退出或宽限到时先对组发一次 KILL，再 `poll()` 回收，之后不再按组号发信号（指导 :2970，`WORKER::terminate_collector_process`）。本机 macOS 的 Python 没有 `os.waitid`，Linux 分支在本机只用替身核了调用参数（指导 :2973）。
- 前置条件：Linux 测试服务器或隔离容器；与发布版本一致的 `monitor/switch-collection-worker.py`（记录 sha256）；`/usr/bin/python3` 版本；`strace` 可用；一个只为本卡准备的测试项目，不连真实交换机。

### 步骤

1. 在测试项目里把 `ethernet/monitor/cron.sh` 换成测试替身：起一个忽略 TERM 的子进程后 `sleep 600`（只在测试项目里）（指导 :2973 Linux 验证卡；组内残余见指导 :2970）。
2. `strace -f -e trace=kill,waitid,wait4 -o <证据文件>` 跟踪 worker；点一次「信息收集」后在页面点「停止」（或给 worker 发 SIGTERM）（指导 :2970；`WORKER::run_interruptible` 取消时调用 `WORKER::terminate_collector_process`）。
3. 另做一轮替身不忽略 TERM（组长随 TERM 退出）的同样操作（指导 :2970「组长退出或宽限到时」两种情形）。

### 预期结果

- 两轮都是：`kill(-<pgid>, SIGTERM)` → 若干次 `waitid(P_PID, <pid>, …, WEXITED|WNOHANG|WNOWAIT)` → 一次 `kill(-<pgid>, SIGKILL)` → `wait4(<pid>, …)` 回收；回收之后 `terminate_collector_process` 不再出现对该组号的 `kill(-<pgid>, …)`（指导 :2970，R-048 合同）。
- TERM 宽限 5 秒、KILL 升级、0.2 秒取消上限、超时返回 124 不变（指导 :2970）；替身的子进程也被清掉（`ps -o pid,pgid` 无残留）。
- 证据：worker sha256、Python 版本、strace 片段（只含本组号的 kill/waitid/wait4 行）、`ps` 前后输出（指导 :2973）。

### 故障注入与清理

- 只在测试项目里换替身；结束后恢复原 `cron.sh` 并核对 sha256，确认测试项目没有残留进程。
- 风险：在 prod 上做会中断真实采集，所以只在测试服务器或隔离容器做。

### 自动化状态

- 本机 direct：`test_monitor_stack_review.SwitchWorkerProcessLifecycleTests` 的 `test_group_number_is_never_signalled_after_the_leader_is_reaped`、`test_group_kill_follows_leader_exit_and_precedes_the_reap`（macOS 分支真实子进程组）、`test_linux_leader_wait_uses_waitid_without_reaping`（Linux 分支替身）。Linux 实跑仍为 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-SWITCH-STATUS-V2-PIE-001 — Switch Status 饼图、组按钮、标签与地址栏 hash 的浏览器交互

- 基本信息：real-environment / scenario；R-027（v3.1.6 C1/V2，指导 :2198-2223）。状态 **NOT RUN / REAL_ENV REQUIRED**。执行人为 owner 或其授权人员；本卡只写验收条件，不授权采集、下发或修改项目与设备。本机不执行页面 JS（指导 :2208「本版不新增JS执行器或浏览器依赖」），以下交互只在浏览器里见证。
- 风险与目标：Python 端已把三色 bucket、CSV 分类、组按钮计数、饼图计数写进行 `data-*` 和静态数字（`test_monitor_switch_status_view`、`test_monitor_switch_status_view_workflow` 断言结构）；浏览器里的点击、筛选、hash 写入与恢复只能现场看。要防的是：按钮跨组串状态、数字随搜索变、饼图标签筛到别的族、刷新或分享后状态丢失、旧 `card` 偏好使页面空白（指导 :2206、:2211、:2219）。
- 前置条件与输入：已部署本版的管理服务器上一个有 Production（及可选 AIR）采集归档的项目；同一项目里至少一个子类同时有 OK、NOT OK（健康原值如 FATAL）和未采集设备；`02-devices_config.csv` 里另有一行 template 归不了类的 Ethernet 设备时可一并核红字（没有就该分项 NOT RUN）；一台浏览器。记录本轮源码提交、页面生成时间与 `monitor.html` 的 SHA256。

### 步骤

1. 打开 Switch Status：默认显示饼图；每个数量不为 0 的子类一个环形图，标题如「IB · Leaf（68）」；只有一种状态的子类画完整圆环；有红或黄的饼图有红框；CSV 归不了类的主机名在饼图上方红字列出（指导 :2206，`monitor/generate-monitor-html.py::render_switch_pie`、`render_switch_status`）。
2. 点某饼图的红块（或其数字）：切到列表，顶部出现「饼图：IB · Leaf · NOT OK ×」标签；本组只剩该子类的 NOT OK 行，别的设备族照常显示，本组按钮都不高亮（指导 :2206，`selectPieSlice`/`applySwitchFilters`）。
3. 依次点本组任一按钮、标签上的 ×、「清除」：各自都撤销标签；无标签时本组按钮只有一个高亮（加粗、同色描边），「全部」恢复本组全部设备；点一组按钮不影响别的组（指导 :2206，`selectGroupButton`、`removeSwitchPieTag`、`clearSwitchFilters`）。
4. 在搜索框输入主机名片段：只按主机名匹配；各组按钮上的数字不变；没有可见行的分组和子类标题隐藏（指导 :2206）。
5. 设好视图、一组按钮、一个标签和搜索词后：复制地址栏链接到新标签页打开、再按 F5、再打开 Auto-Refresh 等它自动刷新，三次都完整恢复视图、各组按钮、标签与搜索词（指导 :2206，`switchHashSuffix`、`reloadActiveTab`、`initSwitchStatus`）。
6. 勾选「有问题的排前面」：只在每个子类内把有问题的行排前，取消后恢复原顺序；默认不勾选（指导 :2206、:2279）。
7. 点「复制主机名」：剪贴板内容是当前实际可见的全部主机名，以空格分隔（指导 :2206）。
8. 在浏览器开发者工具里把 localStorage 的 `network-monitor:switch-view:<路径>` 改为 `card` 后刷新：显示饼图，不报错；旧的 `#eth` 链接和其它页签照常（指导 :2206）。

### 预期结果

- 正向：上面每步的现象成立；未采集设备留在其 CSV 子类里计黄，已采得 unknown 计红，二者 Health 文字都是 NOT OK；红桶 Health 悬停显示采集原值（指导 :2200、:2202、:2206；`monitor/generate-monitor-html.py::switch_status_bucket` → `render_sw_list_row`）。
- 拒绝/不允许：按钮数字随搜索变化；点一组按钮改变别组；饼图标签筛掉别的设备族；刷新或分享后状态丢失；`card` 偏好导致空白；出现卡片视图入口或「其他」「未采集 · 可能掉线」分组（指导 :2206、:2221；数字由 `render_switch_group_buttons` 写成静态值，JS `applySwitchFilters` 只读 `data-*`）。
- 证据：每步一张截图（脱敏主机名）、地址栏 hash 原文、`monitor.html` 的 SHA256、本轮源码提交与生成时间；不外带真实项目输入（指导 :2219「执行人为owner或授权人员，NOT RUN」）。

### 故障注入与清理

- 只操作浏览器与 localStorage；不改项目文件、设备、服务或 cron。结束后把 localStorage 的视图值改回原值。
- 自动化映射：`test_monitor_switch_status_view.SwitchStatusV2Tests`、`test_monitor_switch_status_view_workflow.SwitchStatusV2Workflow`；本机结构断言通过不代表浏览器交互通过。本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-SWITCH-STATUS-V3V4-VERSION-001 — CPLD 逐槽显示、复制，以及按 global 目标的组件需升级

- 基本信息：real-environment / scenario；R-028、R-029、Q-080（v3.1.6 C1/V3、V4，指导 :2231-2302）。状态 **NOT RUN / REAL_ENV REQUIRED**。执行人为 owner 或其授权人员；本卡只写验收条件，不授权升级、下发或改动 `01-global.yaml`。页面目标只是显示投影，不是升级许可（指导 :2259「只读投影，不是升级许可」）。
- 风险与目标：页面按 `nv show platform firmware` 的 `Actual FW` 整列逐槽读 CPLD（`monitor/generate-monitor-html.py::parse_cpld_slots`），按项目 `01-global.yaml` 的点名字段读目标（`load_version_targets`），逐组件比较（`compare_switch_versions`）。要防的是：槽序或槽数被压缩串改写、部分 N/A 槽被当成一致或不一致、型号与包不对应仍计需升级、UFM 用 ENTERPRISE 版本冒充 APPLIANCE、页面为显示放宽升级器严格 N/A 判断（指导 :2240、:2272-2275、:2265、:2234）。
- 前置条件与输入：已部署本版的管理服务器上的一个 IB 项目，`01-global.yaml` 的 `switches.ib.upgrade.packages` 有 BIOS、SSD、CPLD burn 目标，`servers.ufm.version` 有目标；至少一台 IB 交换机（例如 6 槽 CPLD）已采集；如现场有部分槽 N/A、型号与包不对应、版本低于目标或未采集的设备，各作一个分项，没有的分项 NOT RUN。记录本轮源码提交、`monitor.html` 与对应 `.info` 原件的 SHA256。

### 步骤

1. 列表视图里该 IB 交换机的「CPLD 版本」列位于「SSD 版本」之后，短串形如 `232_0900/383_1001/389_0600/368_0300`，与 `.info` 固件表逐槽 Actual FW 对照：按槽号数字序、相同型号与版本只写一次、版本前导 0 保留、N/A 槽写成 `CPLD<n>=N/A`（指导 :2240，`cpld_short_text`）。
2. 点短串展开逐槽明细：每槽的槽位、Actual FW 原值、目标、是否一致；点「复制完整串」，剪贴板内容是全部槽 `CPLD<n>=<原值>`，不是压缩摘要（指导 :2241，`toggleCpldDetail`、`copyCpld`）。
3. 「组件需升级」列（在「健康」之前）：全部有目标的组件已知一致显示绿色 NA；不一致组件橙色标签（SW、BIOS、SSD、CPLD）；当前值缺失或不可解析（含部分 CPLD 槽 N/A）显示橙色「<组件> Unknown」；未采集设备显示橙色 Unknown；CPLD 型号或槽数与包不对应时 CPLD 列注「型号与包不匹配」、不计需升级（指导 :2272-2278）。
4. 不一致的版本值深灰底白字，悬停显示目标，没有箭头；有问题设备（需升级或需检查）的主机名同样反色，行最左侧有橙色竖条；只有「<组件> Unknown」的设备不算有问题（指导 :2278-2279）。
5. 本组按钮「SW/BIOS/SSD/CPLD 不一致」「需升级」的数字与列表一致，一台设备只算一次；没有目标的组件按钮灰色不可点（指导 :2280）。
6. UFM 行：`/etc/ufm-release` 的 `UFM_APPLIANCE` 等于目标时显示 NA；只有 `UFM_ENTERPRISE` 时 SW 显示 Unknown（指导 :2265）。
7. 在同一台设备上用升级器的只读检查确认：页面显示 N/A 槽时，升级器仍按原合同拒绝该槽（`tools/ibsw_upgrade_contract.py::_documented_firmware_fields`），页面没有改变升级结论（指导 :2234、:2268）。

### 预期结果

- 正向：每步现象成立；短串、明细和复制串与 `.info` 原件逐槽一致；按钮计数与列表行一致（指导 :2240-2241、:2278-2280；`parse_cpld_slots` → `render_cpld_cell`，`compare_switch_versions` → `render_switch_group_buttons`）。
- 拒绝/不允许：任何「未知」显示成绿色 NA 或灰色/中文「未知」；以一个未知吞掉已知的 SW 差异；按槽数或组件数累计设备数；升级器因页面而接受 N/A 槽或降级（指导 :2274-2275、:2289；升级器 `tools/ibsw_upgrade_contract.py::_documented_firmware_fields` 本版未改）。
- 证据：脱敏截图、`monitor.html` 与 `.info` 的 SHA256、`01-global.yaml` 版本字段的脱敏摘录、复制串原文、本轮源码提交；不外带真实项目输入或口令（指导 :2253「AI本地PUBLIC替身不能声称AIR/prod设备验收」）。

### 故障注入与清理

- 不改设备固件、不升级、不改 `01-global.yaml`；只观察现有状态。结束时不留文件。
- 自动化映射：`test_monitor_switch_status_view.SwitchStatusV3CpldTests`、`SwitchStatusV4VersionTests`，`test_monitor_switch_status_view_workflow.SwitchStatusV3V4Workflow`；本机模型通过不代表现场通过。本卡 **NOT RUN / REAL_ENV REQUIRED**。


## TC-REAL-SWITCH-STATUS-V5-INTERFACE-001 — 接口「可用 / 规划 / 总数」与现存 P2P 产物

- 基本信息：real-environment / scenario；R-030（v3.1.6 C1/V5，指导 :2304-2343），owner 2026-11-20 第 1 条 (a)。状态 **NOT RUN / REAL_ENV REQUIRED**。执行人为 owner 或其授权人员；本卡只写验收条件，不授权跑 load、转换器或改项目。
- 范围：v3.1.6 只验证读取现存产物；以下新增条件用于 V5R 候选（批准设计 §8.1、04 Q-126），未在现场验收。
  有效规划产物复用；默认刷新可在部署锁内补当前项目的规划产物，已有 DOT 也可独立刷新 HTML。普通账号经 sudo 的 cron 不做 Excel 转换。
- 风险与目标：规划数 P 按（网络，短名）只查本网络产物，两端都数、按端口去重、只数业务口；A、T 沿 C4；颜色只给 A：有 Down 时橙色加「(n↓)」优先，否则 A=P 绿、不等黄；P 拿不到为「—」不为 0（指导 :2327-2330）。
- 前置条件与输入：已部署本版的管理服务器上的项目，已由正常 load 生成当前 P2P 的 CVT（含 provenance）和/或 DOT（含两份伴随文件）；至少一台有规划连线的 IB 或 Ethernet 交换机已采集。记录本轮源码提交、`99-output-p2p/` 文件列表及各产物 SHA256、`monitor.html` 的 SHA256。

### 步骤

1. 列表「接口 可用/规划/总数」列：与设备 `nv show interface` 及 CVT `Links`/DOT 逐端口连线对照三个数（指导 :2327，`planned_port_counts`、`load_planned_ports`）。
2. 颜色与悬停：无 Down 且 A=P 绿；A≠P 黄；有 Down 时橙色加红「(n↓)」，悬停写「实际可用 A，P2P 规划 P，设备总口数 T」并照旧列出故障口名；例如 owner 例 `112/120/144 (32↓)` 为橙色（指导 :2329-2330）。
3. 观察 UFM 与 NVLink 行的 P 固定为「—」；不在 P2P 里的设备、产物里没有业务口的设备 P 为「—」，悬停写原因（指导 :2306、:2328）。
4. 先用有效产物刷新；核对计数不变、规划文件未被替换。已有 DOT 的 HTML 缺失或落后时单列它的变化。
5. 在获准的正常变更窗口改动工作簿或 inventory，重新 load 前观察一轮 root 刷新。记录刷新前后名称、SHA256、uid/gid、模式。
   ETH 只允许当前 stem 的 LLDPQ DOT、description intent、splitter profiles 按输入更新；不要把 AIR DOT 或其它 stem 的变化当作预期。
   对 IB 分别观察产物缺失和已有有效来源记录但输入过期两种情况；后者核新 CVT/出处及备份保有旧 CVT 原内容。
   源输入、锁或校验不满足时不得把旧件判为有效。核 Q-126：替换件继承旧件 uid/gid/模式；
   新件继承父目录 uid/gid，CVT/provenance 为 0600，其余规划产物为 0644。跨用户归属以现场 stat 为证。
   DOT 完全缺失的正例从 worker、12-ztp-monitor 或 IB/NV 刷新观察，不用会提前返回的 ETH post-collect 充当正例。
6. 在观察到页面生成期间，由授权操作员同时运行 load；预期报锁忙、没有发布写入，页面结束后重试成功。未撞到窗口记「未复现」，不记通过或失败。
7. 普通账号经 cron 的两条 sudo 路径只刷新页面；规划文件缺失时原因含「本次为手工提权刷新，不生成」。
8. 选用需要 legacy columns 的工作簿；页面不得回退用旧列生成，记录拒绝原因。
9. 记录一次大工作簿的转换和页面总耗时，与 180 秒预算对照；不从小样本外推。
10. 每次观察后列出输出目录隐藏的 `.keep.tmp`、`.new.tmp`、`.tmp` 残留，正常结束应为零。按 ETH/IB monitor README 的锁空闲、目标及摘要核对步骤处理，打包前复查。

### 预期结果

- 正向：上述每步成立；三个数与原件可逐一对账（指导 :2327-2329；`load_planned_ports` → `planned_port_counts` → `planned_ports_for` → `render_sw_list_row`）。
- 拒绝/不允许：把不可用的 P 显示为 0、跨网络取数、因接口不一致新增健康或 Tracker High；为测试停服，删除其它 stem 或生成 AIR DOT，
  load 持部署锁时仍发布、普通账号 sudo cron 仍执行 Excel 转换、发布中已存在的目标名消失。
- 证据：脱敏截图、`99-output-p2p/` 文件列表与 SHA256（前后各一份）、本轮源码提交；不外带真实 P2P（指导 :2343「现场设备/服务只由owner或授权人员执行」）。

### 故障注入与清理

- 不改设备端口、不为本卡制造停服。工作簿变更、load 与并发观察仅由现场授权人员在正常变更窗口执行；
  保留脱敏日志与摘要，按第 10 步检查残留并恢复正常配置。本文不是现场执行授权。
- 自动化映射：`test_monitor_switch_status_view.SwitchStatusV5InterfaceTests`、`SwitchStatusV5SourceTests`，`test_monitor_switch_status_view_workflow.SwitchStatusV5Workflow`；本机模型通过不代表现场通过。本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-ZTP-STATUS-V6-FILTER-001 — ZTP Status 行头子状态筛选、标签与地址栏 hash 的浏览器交互

- 基本信息：real-environment / scenario；R-045（v3.1.6 C1/V6，指导 :2940-2962）。状态 **NOT RUN / REAL_ENV REQUIRED**。执行人为 owner 或其授权人员；AIR 上就能做（AIR 有 eth-sw 的 ZTP）。本卡只写验收条件，不授权触发 ZTP、下发或修改项目与设备。本机不执行页面 JS（指导 :2208「本版不新增JS执行器或浏览器依赖」），以下交互只在浏览器里见证。
- 风险与目标：Python 端已把行头三行计数写进按钮的 `data-count`、每行写 `data-overall`（`test_project_contracts.MonitorContractTests` 的 `test_v6_*` 断言结构）；浏览器里的多选并集、删标签、与搜索取交集、hash 写入与恢复只能现场看。要防的是：点数字触发行头折叠、筛错范围或状态、标签删不掉、按状态筛选时行头被隐藏、刷新或分享后状态丢失（指导 :2949、:2956，需求 R-045 合同 4、5）。
- 前置条件与输入：已部署本版的管理服务器上一个有 ZTP 报告的项目（AIR 即可）；至少一个 wave 里同时有两种以上 overall 状态的设备，另有一个计数为 0 的子状态；一台浏览器。记录本轮源码提交、页面生成时间与 `monitor.html` 的 SHA256。

### 步骤

1. 打开 ZTP Status：每个环境行头和 wave 行头显示三行「<名> Total: N – 完成 a 未完成 b」「完成: a – 成功 x 警告 y」「未完成: b – 进行中 p 等待 q 失败 r 未知 u」，数字与该范围的设备行逐个数一致；计数为 0 的按钮置灰、不可点；「未知」只显示计数（R-045 合同 1～4，`monitor/generate-monitor-html.py::render_ztp_status_rows`）。
2. 点某 wave 行头的一个非 0 子状态数字：只留下该范围该状态的设备，行头不折叠；工具栏下出现「范围 · 状态 n ×」标签和「清除全部」（R-045 合同 4，指导 :2949；`monitor/generate-monitor-html.py::render_ztp_status_rows`，页面函数 `toggleZtpStatusTag`、`renderZtpStatusTags`）。
3. 再点另一范围（例如环境行头）的另一个子状态数字：显示两者的并集，出现两个标签；行头始终显示，数字不变（R-045 合同 4、5，指导 :2949）。
4. 再点第 2 步的同一数字：该标签消失；点剩下标签的 ×：恢复全部；再加两个标签后点「清除全部」：全部恢复（R-045 合同 4，指导 :2949；页面函数 `removeZtpStatusTag`、`clearZtpStatusTags`）。
5. 有标签时在搜索框输入主机名片段：显示的是标签并集与搜索的交集；只因搜索没有命中的分组行头隐藏（R-045 合同 4、5，指导 :2949；页面函数 `filterZtpStatus`）。
6. 设好两个标签和搜索词后：复制地址栏链接（形如 `#ztp?st=…&q=…`）到新标签页打开、再按 F5、再打开 Auto-Refresh 等它自动刷新，三次都完整恢复标签与搜索词（R-045 合同 4，指导 :2949；页面函数 `ztpHashSuffix`、`reloadActiveTab`、`initZtpStatusFilter`）。
7. 用键盘 Tab 到一个子状态数字按回车：只切换筛选，不折叠行头；行头本身按回车仍折叠或展开；折叠/展开、排序、手工 ZTP 按钮照常（R-045 合同 5，指导 :2949）。

### 预期结果

- 正向：上面每步的现象成立；每行「完成」列、总体状态徽章、工具栏原统计文字和机器交接与改前相同（R-045「不做」，指导 :2962）。
- 拒绝/不允许：点数字触发折叠；0 或「未知」可点；筛出别的范围或状态；按状态筛选时行头消失或数字变化；刷新、分享后标签或搜索词丢失（R-045 合同 3～5，指导 :2947、:2949）。
- 证据：每步一张截图（脱敏主机名）、地址栏 hash 原文、`monitor.html` 的 SHA256、本轮源码提交与生成时间；不外带真实项目输入（指导 :2956）。

### 故障注入与清理

- 只操作浏览器；不改项目文件、设备、服务或 cron，不触发 ZTP。
- 自动化映射：`test_project_contracts.MonitorContractTests` 的 `test_v6_ztp_heads_three_lines_count_overall_not_ztp_completed`、`test_v6_only_five_sub_status_counts_are_buttons_and_zero_is_disabled`、`test_v6_row_overall_and_head_counts_share_one_source`、`test_v6_ztp_filter_page_structure_follows_v2`、`test_ztp_status_renders_ib_and_nvl_as_separate_groups`；本机结构断言通过不代表浏览器交互通过。本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-N11-RETENTION-001 — 人工 ZTP 运行目录与采集周期台账超过保留阈值后的目录数与读者结果

- 基本信息：real-environment / scenario；v3.1.10 WP-4（N11/N23，指导 :439-467），保留值按 OD-1（04 Q-122 默认执行，非 owner 原话，指导 :281）。状态 **NOT RUN / REAL_ENV REQUIRED**，未经 owner 授权不执行。执行人为 owner 或其授权的现场人员，验证 AI 只读核验。
- 风险与目标：本机测试只用合成数据（指导 :454）。要防的是：真实 root/操作员属主、真实持续采集节奏下清理删了当前、最近一次成功或被引用的组；清理后 Monitor 交换机状态页或 ZTP 监控取到错的「最近」结果；清理失败让预检、执行或采集失败。
- 前置条件与输入：AIR 管理服务器，已部署本版；一个 AIR 项目，持续采集已开（周期最短 10 分钟，`tools/project_contract.py::MIN_CONTINUOUS_INTERVAL_MINUTES`）；一台可反复预检的 AIR 交换机。开始前把该项目的 `99-output-ztp` 与 `monitor/status/collection-cycles` 各打一个只读 tar 备份，记录 SHA256、源码提交、`ztp/manual-ztp.py` 与 `monitor/switch-collection-worker.py` 的 SHA256。

### 步骤

1. 只读记录：`99-output-ztp/manual-trigger` 下的运行目录清单与各 `summary.json` 的 `state`、`generated_at`；该项目 air 台账 `records/` 的轮次范围、`high-water.json`；Monitor 交换机状态页每台设备的最近操作；ZTP 监控页的手工触发边界（指导 :460「AIR 上连续运行超过保留阈值后核目录数与读者结果」）。
2. 在 Monitor 页面对同一台设备反复做手工 ZTP 预检（预览后取消），直到 `manual-trigger` 下的终态运行超过 48 个；之后每多做一次，再按第 1 步记录一次（每新建一个运行目录清一次，`ztp/manual-ztp.py::main` 调 `ztp/manual-ztp.py::prune_operation_runs`，指导 :451「写者在新建本轮目录后、持原锁时清一次」）。
3. 让持续采集连续运行超过 49 轮（10 分钟周期约 8 小时 20 分钟），之后按第 1 步记录台账（每分配新一轮清一次，`monitor/switch-collection-worker.py::CollectionCycleStore.allocate_start` 调 `monitor/switch-collection-worker.py::CollectionCycleStore.prune_retained`，指导 :451「写者在新建本轮目录后、持原锁时清一次」）。
4. 在第 2、3 步之后各核对一次 Monitor 交换机状态页与 ZTP 监控页（只读；指导 :454「manual-ztp→worker 读者在清理后仍取到正确的最新结果」）。
5. 在 Linux 管理服务器上，先让同一项目 `manual-config-sync` 下的终态运行超过 48 个（反复预检配置同步后取消），再从 Monitor 页面对一台实验设备做一次完整的网页配置同步（预览、确认、执行），记录页面结果和该次 `result.json`、`summary.json` 的 inode；24 小时内再做一次，之后核对 `.retention-trash/` 里挪走的运行和标记（独审 F1：`monitor/manual-ztp-worker.py::execute` 在子进程前记下回执 (dev, ino)，`ztp/manual-ztp.py::remove_operation_runs` 只挪不删，满 `MANUAL_RUN_TRASH_GRACE_SECONDS` 才释放）。

### 预期结果

- 运行目录：`manual-trigger` 下终态运行不超过 48 个，另加本次运行、每台设备最近一次与最近一次 `triggered` 的运行；被删的都是 `generated_at` 最早的终态运行（OD-1，指导 :281；`ztp/manual-ztp.py::select_operation_runs`）。
- 读者：交换机状态页每台设备的最近操作、ZTP 监控的手工触发边界与清理前一致（指导 :454「manual-ztp→worker 读者在清理后仍取到正确的最新结果」；`monitor/manual-ztp-worker.py::latest_cli_operations`、`DAY0-Prepare/12-ztp-monitor.py::latest_manual_trigger_markers`）。
- 台账：`records/` 只剩 `retention.json` 的 `pruned_through` 之后的轮次与 `kept` 列出的旧轮次，`pruned_through` 等于 `high-water.json` 减 49；`artifacts/` 同步；新一轮照常分配，采集结果照常出（OD-1，指导 :281；`monitor/switch-collection-worker.py::CollectionCycleStore.prune_retained`、`monitor/switch-collection-worker.py::CollectionCycleStore._scan_and_reconcile`）。
- 网页配置同步：第 5 步两次都显示成功（`config_sync_success`），不出现「远程命令返回成功，但未找到本次 trigger_id 的持久化接受报告」；挪走的运行在 24 小时内仍占着原 inode，满 24 小时后才被删除（独审 F1；`monitor/manual-ztp-worker.py::accepted_result`、`ztp/manual-ztp.py::remove_operation_runs`）。
- 不允许：删除当前、运行中、别的项目或 scope 的目录；跟随链接；清理出错导致预检、执行或采集失败（指导 :451「活动/未知/错误/外项目/新旧合格组保护」「越根或未认证链接拒绝」）。
- 证据：每次记录的清单与 SHA256、两个报告文件（`.retention-report.json`、`retention-report.json`）原文、页面截图（脱敏主机名）；不外带真实项目输入（指导 :460；`test_cases/CASE_TEMPLATE.md` 「需要保存的证据」）。

### 故障注入与清理

- 只在第 2 步做一次：在 `manual-trigger` 里放一个指向项目外临时目录的链接，再做一次预检；预期链接和链接目标都不变，报告把它列为 `link`（指导 :451）。结束后删去这个链接与临时目录。
- 清理删掉的历史不能恢复；需要回到开始前状态时，停采集、用开始前的 tar 备份恢复两个目录，再开采集。
- 自动化映射：`test_writer_retention_workflow.ManualRunRetentionTests`、`test_writer_retention_workflow.ManualZtpRetentionWorkflowTests`、`test_writer_retention_workflow.CollectionCycleRetentionTests`；本机通过不代表真机通过。本卡 **NOT RUN / REAL_ENV REQUIRED**。

## TC-REAL-N30-FINISH-001 — finish 只打锁定项目白名单与部署源码清单，容量与大包（已于 v3.1.22 REQ27 退役，由 TC-REAL-V3122-HOTFIX-DOCTOR-DOWNLOAD-001 替代）

- Case ID：`TC-REAL-N30-FINISH-001`；类型：real-environment / 容量 / 大包；状态：**RETIRED in v3.1.22（REQ27：`finish-project` 四件套已归档退役，结项停服封存、磁盘容量预检与 `archive-manifest.json` SHA-256 核验已统一并入 `tools/tar-for-download.py --stop-services`，现场验收以 `TC-REAL-V3122-HOTFIX-DOCTOR-DOWNLOAD-001` 为准）**。
- 本机先决：`test_cases.test_finished_bundle`（`FinishedBundleWhitelistTests`）、`test_cases.test_finish_whitelist_workflow`、`test_cases.test_finish_project` 全绿。本机用例的容量不足是替换 `os.statvfs` 得来的，大包是 48 MiB 稀疏文件，GREEN 不等于现场验收。
- 依据：指导 :475「逐路径白名单」、:476「分块读写与验包；计划阶段和真正写之前按受控目标算剩余空间（临时＋包＋必要副本），ENOSPC 与源变化 fail closed，清自己的临时文件，保旧 bundle」、:477「正式证明通过前手册保留「不要在现场用」」。
- 前置条件：一次性 Ubuntu 管理 VM（Native），独立文件系统承载 `/var/lib/http-ztp-finish` 与 `TMPDIR`；代表性项目副本，不含真实秘密，含：几 GiB 的 `99-output-*`、一个 ≥1 GiB 的受管输入替身（如 `02-*.csv` 名字的大文件）、项目根 `.bin` 镜像、`cre.json` 替身、`.management-pubkeys` 及其列出的 `*.pub`、一个指向项目外的链接；仓库根有 `image/`、`apps/`、`firmware/` 与另一个 `DAY0-Prepare/<其它>` 项目。执行人 owner 或授权现场人员，验证 AI 只读核验。
- 步骤与预期：
  1. `plan`：输出 `rejected_project_paths` 逐条列出上面每一类（输出组、镜像、凭据、管理服务器公钥及其标记、链接）；`source_members` 与同一树上 `infra/docker/activate.py build-source-manifest` 的行数相同；`capacity.targets` 给出每个文件系统的需求与可用字节；仓库与项目字节不变。（出处：指导 WP-5 :475–476；tools/finish-project.py::build_plan 取锁定项目拒绝清单、同源部署清单及容量估算；test_cases/test_finish_whitelist_workflow.py::test_plan_lists_rejections_and_bounds_capacity_of_the_real_finish 校对计划不落状态。）
  2. 用填充文件把 `TMPDIR` 所在文件系统压到 `capacity` 需求以下 1 MiB：`finish` 在建事务前拒绝（「insufficient free space」），`/var/lib/http-ztp-finish` 下没有新事务，服务未停。（出处：指导 WP-5 :476；tools/finish-project.py::execute_finish 在创建事务前调用 _require_capacity；test_cases/test_finish_whitelist_workflow.py::test_capacity_boundary_is_checked_before_any_state_write 核拒绝、无状态写入及未停服务。）
  3. 释放空间后 `finish`：完成；`verify` 通过；bundle 的 `pre-stop/project.tar.gz` 只含白名单成员（受管输入链接为普通文件），`pre-stop/deployment-source.tar.gz` 只含清单成员加 `infra/docker/deployment-source-manifest.json`，不含 `image/`、`apps/`、`firmware/`、其它项目、`99-output-*`；finish 期间进程 RSS 峰值不随大文件大小线性增长（记录 `/proc/<pid>/status` 的 VmHWM）。（出处：指导 WP-5 :475–479；tools/finished_bundle.py::_write_tar、_write_source_tar 按受管清单分块写入，tools/finished_bundle.py::verify_finished_bundle 验包；test_cases/test_finished_bundle.py::test_bundle_memory_does_not_grow_with_member_size 核分块内存边界。）
  4. 另起一次：在 bundle 发布（`components/` 下出现 `.<名>.partial-*`）时把事务目录所在文件系统写满：finish 失败，`components/` 下无 partial、无半个 bundle，`TMPDIR` 下无 `http-finish*` 残留；释放空间后 `resume` 完成且不再停服务。（出处：指导 WP-5 :476、479；tools/finished_bundle.py::create_finished_bundle 负责失败清理，tools/finish-project.py::execute_resume 接续既有事务；test_cases/test_finished_bundle.py::test_late_enospc_cleans_temporary_files_and_leaves_no_output 覆盖晚期空间不足。）
  5. 在 import 端 `import-from-download.py <bundle> --finish`，再 `rehydrate-finished.py`：新项目只含白名单输入，`01-global.yaml` 为停后内容。（出处：指导 WP-5 :476、479；tools/import-from-download.py::main 与 tools/rehydrate-finished.py::rehydrate_record 由 test_cases/test_finish_whitelist_workflow.py::test_real_finish_verify_import_rehydrate_carries_only_whitelist 串起，核恢复后的停后内容与白名单。）
- 不允许的副作用：项目、仓库、其它项目、`image/`/`apps/`/`firmware/` 的任何字节变化；第 2 步之前服务被停。
- 证据：脱敏的 plan JSON、df/statvfs、各阶段时长、bundle 与组件 size/SHA-256、两层 tar 成员清单、VmHWM、`components/` 与 `TMPDIR` 的列目录。
- 清理与风险：只删本卡生成的事务与填充文件并恢复 VM 快照；写满文件系统可能影响宿主其他服务，必须用独立文件系统/VM，禁止在共享管理服务器执行。

## TC-REAL-ZTPMOVE-001 — 共用模块迁到 ztp/tools/、monitor/tools/ 后的受管重启与发布/HTTP/包边界

- Case ID：`TC-REAL-ZTPMOVE-001`；类型：real-environment / 升级 / 发布边界；状态：**NOT RUN / REAL_ENV REQUIRED**。
- 本机先决：`test_cases.test_ztp_monitor_shared_module_move` 全绿；`test_collection_cycle_handoff_workflow`、`test_cron_single_environment_workflow`、`test_load_ib_cvt`、`test_backup_bounded_process_workflow`、`test_upload_package_contract`、`test_apache_publication_boundary` 在本包头上与基准同结果。本机不能证明真实服务的重启、真实 Apache 与真实升级顺序。
- 依据：批准指导 `guide-v3.1.10-approved-r1156` 的 WP-6 实现步骤 1～11、先写的测试与 REAL_ENV 卡（:530–549），以及 §5.5 旧路径兼容提示（:893）。以下源码符号按本卡所在版本核对。
- 前置：AIR 管理 VM（Native），已装上一发布版本、一个 ETH 项目（含 AIR）在跑 cron 采集，`ztp-monitor`、`switch-collection`、`manual-ztp` 三个受管服务在运行；可另备一个 IB 项目（有 `*-cvt.xlsx`，需 IB-SW 的部分只在 prod 或有 IB-SW 的现场）。执行人 owner 或授权现场人员；验证 AI 只读核验。
- 步骤与预期：
  1. 按正常路径升级（`tar-for-upload` → 部署 → `11-load`）。包和源码清单应含迁到 `ztp/tools/`、`monitor/tools/` 的 16 个模块，不含这 16 个模块的旧路径；在包中点核 `./ztp/tools/nvue_normalizer.py` 和 `./ztp/tools/sample_links.py` 两个必需成员。（出处：指导 WP-6 实现步骤 1、2、11；`tools/_package_common.py` 的包成员校验。）
  2. 用启用了监控和交换机采集、且 HTTP/DHCP 均可用的 Native 管理端成功执行 load；逐项核 `ztp-monitor`、`switch-collection` 和 `manual-ztp` 的实际新进程启动时间都晚于本次 load 开始，并核相关服务和 cron 日志没有 `ModuleNotFoundError` 或 `No such file`。出现上述错误须保留原错误和归因，不能按通过记。不满足启动条件的项记未覆盖，不能以容器 Supervisor 的结果替代。（出处：指导 WP-6 REAL_ENV 卡；`DAY0-Prepare/11-load.py::main` 及其 `start_ztp_monitor`、`start_switch_collection_worker`、`start_manual_ztp_worker` 的 Native 分支。）
  3. 等一轮 cron 采集：ETH 周期完成、证据与页面照常生成，`monitor.html` 的拓扑页可打开。（出处：指导 WP-6 实现步骤 6、7 及「先写的测试」中 cron→emitter→worker、post→页面/证据的真实工作流。）
  4. HTTP：用 `curl -s -o /dev/null -w '%{http_code}'` 分别读 `/ztp/tools/dynamic_air_inventory.py`、`/ztp/tools/_bounded_process.py`、`/monitor/tools/dot_to_html.py` 和 `/monitor/tools/`；必须取得真实 HTTP 响应，均不是 200，目录不列出；连接失败或 curl 状态 000 不是拒绝访问的证据。（出处：指导 WP-6 实现步骤 3、先写的测试及 REAL_ENV 卡；`infra/infra-setup.sh::render_apache_publication_boundary` 生成脚本拒绝与 `Options -Indexes`；`test_cases/test_apache_publication_boundary.py` 对照规则。）
  5. 等一轮 YAML 备份：worker 成功，collector 从 `ztp/tools/` 读取并校验 `_bounded_process.py`、`_bounded_process_launcher.py` 两个固定原件。（出处：指导 WP-6 实现步骤 2、先写的测试；`ztp/backup/yaml-collect.py::_verify_bounded_sources` 及 `_read_bounded_source`。）
  6. IB（有条件时）：先保留前一版本的 CVT、出处和相关日志。在重新生成之前，从保留的旧出处中取 `sources.topology_rules.path` 的原值，记录该路径在升级后是否仍可验证，以及闭环/页面的实际结果和原因，不把拒绝或通过预填为结果（ZM-P2）。按正常 `11-load` 重新生成后，核新出处的 `sources.topology_rules.path` 对应 `ztp/tools/topology_rules.py`，确认下一轮 IB 闭环正常。没有合格 IB 环境就保留 NOT RUN。（出处：指导 WP-6 实现步骤 2、11；WP-8 的旧 provenance 真实前序产物验证；`ztp/tools/ib_topology_provenance.py::read_cvt_provenance` 通过 `_same_file_identity` 核旧记录；`capture_sources` 绑定重生成时的来源。）
  7. 故障注入（ZM-P3，仅已授权的 AIR VM）：只 `sync-code`、暂不 load，记录磁盘上旧路径是否留存，以及仍驻留的旧 worker 在下一次惰性 import 时的实际表现；不预设一定会报错。按正常 Native load 重启后，确认下一轮采集恢复正常。无此现场授权则该步保持 NOT RUN；不能用本机结果代签。（出处：指导 WP-6 REAL_ENV 卡及 §5.5 旧路径兼容提示；`tools/sync-code.py` 明示默认不删远端多余文件、不热加载 resident worker。）
- 不允许的副作用：项目输入字节变化；Apache 配置变化；任何 `.py` 经 HTTP 可读。
- 证据：脱敏的包成员清单、三服务进程启动时间、cron/worker 日志相关行、HTTP 状态码、CVT provenance 的 `sources.topology_rules.path` 前后值。
- 清理与风险：第 7 步可能让一轮采集失败，只在 AIR VM 做；结束后跑一次 load 恢复。

## TC-REAL-L1-CREDENTIALS-FD-001 — AIR 上 UFM、交换机升级与 cron 的登录提示

状态：**NOT RUN / REAL_ENV REQUIRED**。出处：v3.1.10 详细工作指导 WP-1（L1，计划 §2.1）。执行人：owner 或其指定的现场人员；AI 仅核对脱敏回执。本卡不授予访问设备、读取凭据或执行升级的权限。

前置：记录本次安装的版本和提交。该提交的 UFM 与升级入口须已支持 `--credentials-fd`，cron 须已具备本版公钥优先路径。使用经现场批准的 AIR 测试目标和既有受管会话，使用现场惯用方式将凭据经匿名管道交给两次独立调用，每次使用新的只读描述符；不要把值放入命令行、环境变量、磁盘文件、日志或回执。先确认 cron 对本次选定目标已有可用公钥。任何一个前提未满足，对应项保留 NOT RUN，不以替身或本机测试代替。

- 步骤与预期（各一次）：
  1. 运行安装版本的 UFM `ufm-setup-upgrade.py check --credentials-fd <FD>`，使用批准的项目及目标。不要用 `--inputs-only` 代替设备检查，不要传设备写入确认或配置、升级选项。 通过条件：实际走到选定目标的只读检查；终端未出现凭据提示或二次确认，原生检查摘要及退出状态均符合该目标预期。（出处：指导 WP-1 :361（guide-v3.1.10-approved-r1164），TC-REAL-L1-CREDENTIALS-FD-001。）
  2. 运行安装版本的 `upgrade.py --plan --credentials-fd <FD>`，使用批准的目标和组件；不运行 `--upgrade`。 通过条件：实际完成 plan 预检并得到该目标的计划；凭据提示次数为 0，未进入写交换机阶段。（出处：指导 WP-1 :361（guide-v3.1.10-approved-r1164），TC-REAL-L1-CREDENTIALS-FD-001。）
  3. 在现场批准的采集窗口内，对已确认能公钥登录的目标手工运行一次原有 `ethernet/monitor/cron.sh` 入口；不更改定时配置，不临时添加/替换公钥来使测试通过。 通过条件：本次实际采集走公钥成功路径，登录口令提示次数为 0；核对同一次运行的采集摘要，不拿旧 cron 记录作证。（出处：指导 WP-1 :361（guide-v3.1.10-approved-r1164），TC-REAL-L1-CREDENTIALS-FD-001。）

- 记录与清理：每项只记录时间（含时区）、版本提交、入口和模式、脱敏目标代号、退出状态、提示次数及摘要结论；关闭本次专用 FD，不收集原始凭据或真实设备清单。若出现口令提示、意外写入请求或授权范围外的目标，停止该步，不输入口令、不放宽保护，记下发生阶段交 owner 核实。三项分别记 PASS / FAIL / NOT RUN；只有三项都有本次现场回执才可给整卡结论。

## TC-REAL-HIC-FULL-001 — 核对原生只读采集的设备覆盖和输出元数据

**OPEN / NOT RUN — REAL_ENV REQUIRED。** 依据：v3.1.10 WP‑20 §8.4（Q‑149/Q‑150）。由 owner 在 prod 的获准窗口只读执行 `--full`，验证者只读核对；本地合成用例与只读命令表检查均不算本卡通过。预计现场 1～2 小时。

### 集成后如何交给现场

HIC-FULL 在正式 Q117 之后集成并交接，即把实际 HIC 提交号和本卡交给 owner；不必等整版发布。可用以下任一方式取得程序：

1. 管理机已有与该提交一致、可用的程序树：核对下列七个路径和链接目标，直接使用，无须另行复制。
2. 需要单交 helper：接手方从该次实际 HIC 提交用 `git archive` 按原相对路径仅取 `ethernet/monitor/helper-info-collect.py`、`infiniband/monitor/helper-info-collect.py`、`nvlink/monitor/helper-info-collect.py` 三个软链，和 `tools/helper-info-collect.py`、`tools/helper-info-collect.sh`、`tools/hostname_ranges.py`、`tools/device_identity.py` 四个公开常规文件。交前核归档不含其余非目录成员，三链目标都是 `../../tools/helper-info-collect.py`，四文件字节与该提交一致；不解引用链接，不从工作目录打包。此为公开 helper 源码包，不是发布包，不含项目清单、凭据、原始样本或 `99-output-info`。

两种方式均沿用现场管理机原有程序目录布局、已选项目和本地清单，从原族入口执行。源码包不包含、也不创建现场项目。是否及何时接入、如何操作由 owner 在获准窗口决定，交件人不代部署、不在交换机上安装。若链接、版本或活动项目不符，停在准备步骤，不用 sudo 或换输出位置绕过。

### 预期结果

- 从本项目的设备清单各选至少一台：eth、eth_spx 或 spx、ib、nvl、server_ufm、server 或 server_mgmt、eth_jump。按正常操作说明将 `--full` 限定到这些设备；eth_jump 不传 `--user`，核对默认以 cumulus 登录。避开正在运行的 UFM ibdiagnet 采集窗口。（出处：指导 WP-20 §8.4「REAL_ENV」及文档第 10 步，R-1156 :1215、:1182。）
- 核对实际生成的 `meta.json`：所选设备与输出计数是否对应，只读检查 `readonly_check` 的结果，以及型号/版本的 `observed` 是否实际取到值。若有失败、未覆盖类型或未取到值，逐类记明，不能按整卡通过。（出处：指导 WP-20 §8.4「REAL_ENV」，R-1156 :1215。）
- 可带出项目供验证的记录仅为各 `meta.json` 的 SHA‑256、计数、`readonly_check` 结果及 `observed` 是否取到值。原始输出和元数据内容留在项目目录，不写入本卡、聊天或文档。验证者只读核对，不代做现场采集。（出处：指导 WP-20 §8.4「REAL_ENV」，R-1156 :1215。）

## Q116-IB-1：规则变化但 CVT 内容不变（NOT RUN / REAL_ENV REQUIRED）

前置：经维护窗口授权的隔离 IB 项目、当前 load 的 CVT/sidecar、正常采集权限。记录当前源码、操作员角色、run-id、CVT 与 sidecar 的 SHA-256；保存能恢复的规则和项目快照。

### 步骤

1. 给当前 inventory 加一条不会命中该项目端点的规则，下一个正常采集周期观察 IB 闭环（不手工生成“通过”回执）。（出处：指导 WP-8 实现步骤 2、闭环 workflow 与现场卡，R-1156 :616–622、:628、:633。）
2. 通过条件：同一 run-id 仅一条 `[CVT-RENEWED] inventory`；CVT 的 SHA 不变、sidecar 的 inventory 更新、advisory 不变，同轮真实 IBVAL 报告、收据及页面匹配。load 已持独占锁时只应提示忙；续签持共享锁期间 load 可能报告忙，等下一轮，不解除别人的锁。（出处：指导 WP-8 实现步骤 2a、2d、2f 与闭环 workflow，R-1156 :617、:620、:622、:628。）
3. 若无写权限或重生成失败，原 sidecar 不应改变，日志须说明原因和手工重生成/重新 load 的途径；无授权不提权。结束后按快照恢复，在原批准窗口核恢复后的下一轮。（出处：指导 WP-8 实现步骤 2e、失败负控与现场卡，R-1156 :621、:627、:633。）

## Q116-IB-2：P2P 内容已变不得续签（NOT RUN / REAL_ENV REQUIRED）

### 预期结果

- 在同类隔离维护窗口另起一轮：保留旧 CVT 与 sidecar，使用经批准的 P2P 变更，记录变更前后摘要。检查新的采集 run-id：无 `[CVT-RENEWED]`、有 P2P 变化及重新 load 的提示、无该轮新的成功报告，旧 CVT 和 sidecar 摘要均不变。不要把旧报告或其他站点的结果作为通过。（出处：指导 WP-8 实现步骤 2 的 P2P 拒绝条件、负控及现场卡，R-1156 :616、:627、:629、:633。）

- 若出现自动续签或错误发布，保留脱敏 run-id、原/新 SHA 和日志，停止该现场试验、回退快照并报告；无需发真实 XLSX、凭据或设备地址。只有操作员按正常维护程序重新 load 后，下一轮分析才可作为恢复证据。（出处：指导 WP-8 实现步骤 2、负控及现场卡，R-1156 :616、:621、:627、:633；指导 §5.3。）

## TC-REAL-Q143-NTP-IBURST-001 — 交换机完整配置、NTP 参数与应用状态

**OPEN / NOT RUN**。本记录列验收条件，不是操作授权。先记录获准环境、发布版本、范围、
变更窗口及现有恢复方案；不得将实验室产生的 YAML 或应用收据替代设备读回。

### 预期结果

- ETH：在普通 leaf、OOB 角色与 oobofoob-leaf 各选一台，按批准流程 full replace。
  读回每台服务器的 iburst/state、系统 NTP state、DNS/VRF、AAA extra 用户及 full-name；
  oobofoob-leaf 还应保留角色定义的 listen。只记脱敏结果，不抄录口令或哈希。
  再从 monitor 核对本次重新应用后不再提示未应用/输入已变化。另验一台使用默认配置的
  patch 路径，不用其结果替代 full replace。ETH 可在获准 AIR 环境验。（出处：指导 WP-19 §8.3 REAL_ENV :1120–1121。）
- IB/NVL：只在 prod 或有 IB-SW 且已有授权的现场，由 owner 或被授权现场人员执行，
  验证方只读核结果。IB initial-setup 在一次 APPLY 后重跑计划应为空；IB 和 NVL 各验
  一台 ZTP，读回 server 的两项参数，并核第二次操作没有多余变更。至少覆盖一次显式 disabled。（出处：指导 WP-19 §8.3 REAL_ENV :1122。）
- 每项分别记录目标角色、方法、预期/实际参数、幂等证据和时间；环境缺设备则保留
  NOT RUN，应用失败或读回不符则停止该现场步骤并交由现场负责人处置。（出处：指导 WP-19 §8.3 REAL_ENV :1120–1123、§5.3 :875–877、§5.6 :904。）

## TC-REAL-LR-RECEIPT-001 — AIR 上一次 Native load 的回执和查询提示

**NOT RUN / REAL_ENV REQUIRED**。只在已有维护授权的 AIR Linux Native 管理机及隔离项目执行。由现场操作员操作；验证方只读核对脱敏结果。没有维护窗口、读取权限或真实 Native load 时保留 NOT RUN；不为本卡提权或更改锁和回执权限。（出处：v3.1.10 指导 WP-14 :785–799、:807。）

### 步骤

1. 操作员独立记录实际代码 commit/tree、调用时的目录及项目代号、所选角色和 scope。执行本已获准的正常 load 时保留退出状态及新增的 `[RECEIPT]` 行；不要从回执倒推这些预期，亦不要复制回执里的命令重跑。（出处：指导 WP-14 :785–799。）
2. 对该活动项目，核管理机实际选中 generation、release ID 与当前 release manifest 的字节摘要。正常成功并已启动服务的这次尝试才应成为当前成功记录；尝试票、当前成功票和上述独立值要指向同一发布。用有既有读取权限的账号运行 `python3 tools/load-record.py show --json`（在相应代码根下）：应退出 0 且身份一致，不得将提示解释为服务此刻仍在线。若现场的正常操作是未启动或失败，应只核其真实尝试和旧成功票保持原值，不能把它当成功正例。（出处：指导 WP-14 :787–799。）
3. 如现场原本有预览或失败输出，检查旧 `[NEXT]` 原文保留、相邻 `[RECEIPT]` 的原目录转义和查询命令正确，dry-run 不新建记录。Linux 正在独占写入时查询应为 5；完成后即使锁文件仍在，也不能仅据它存在就报忙。未观察到的分支逐项标明，不人为停服务、触发失败或删除锁来取证。（出处：正式指导 WP-14 第 5、6 步 :787–803；Linux 探测按 R-1142 批准正文 :799。）

### 预期结果与留证

保存北京时间、代码与所选发布标识、预期/实际摘要、退出码、状态分类及脱敏提示。不要上传完整 argv、用户路径、项目输入或原票。结果不符时保留失败与当时的 selector，不手改 `current_success.json`；由现场负责人按既有恢复流程处理并复核。Mac 合成测试和本卡文本都不替代这次现场回执。（出处：指导 WP-14 :799–807、§5.3。）

## TC-REAL-IMG-UPSTREAM-001 — 缺失 OS 镜像经许可的上游取得

**NOT RUN / REAL_ENV REQUIRED**。WP-13 / R6-2、R6-4、R6-8、R6-11、R6-12。本卡不授权
访问上游、写生产站点或启动设备。只有环境负责人另行确认时间、目标类型/版本、上游许可和可用磁盘后执行；
使用获准的 AIR 或管理服务器隔离项目。Docker 首版只验既有 `infra/docker` 宿主路径，不改容器或镜像。

### 步骤

1. 选一个已允许获取、项目中确有声明、共享及项目目录均无同名文件的 OS 包；先留存已脱敏的
   提交、清单版本、目录初态和空间。确认没有既有部署事务，暂存为同盘且位于 Web 根之外的私有目录。（指导 WP-13「写入」。）
2. 运行该项目的 `python3 tools/os-image-download.py --check --type <类型> --project <项目>`。
   缺包非零、未写入。只对获准的该源去掉 `--check`：公共 DNS 与目标 HTTPS 都必须可达，
   SSL 验证开启，空间足够，锁内不覆盖同名或 receipt 管理文件。若需要登录/EULA，终止在线取得，
   另行接受许可后才能走 `--import`，不把导入当作上游下载通过。（指导 WP-13「网络」「完整性」「写入」。）
3. 读取本次私有 JSONL 的版本键、UTC 时间、大小和 SHA-256，与落地文件独立计算结果核对；由现场人员
   与厂商公开发布资料或其获准副本做事后人工核对，注明可核范围。不得保存带 query 的 URL、代理认证
   或项目秘密。记录退出码、精确源码提交和脱敏结果。对照同名已有文件，第二次不覆盖、不再下载。（指导 WP-13「网络」「完整性」「写入」。）
4. 任一预检失败、锁忙、文件超限、证书不可信或摘要不一致即停止；记录失败阶段和无越界写入证据，
   不运行 LOAD、升级或部署。结束后只由环境负责人清理本次隔离项目和本次创建的制品/暂存；
   不改既有现场文件、全局私有清单、既有记录或部署锁。（指导 WP-13「网络」「完整性」「写入」。）

### 预期结果

获准的上游取得须有双预检、落地摘要和大小、事后人工核对；缺任何一项均不得记作现场通过。（指导 WP-13 现场验证要求。）

### 离线测试对应关系

离线自动化映射：`test_cases.test_os_image_download` 中的 `ImageTransferProtocolTests`、
`LocalStagingTests`、`ProjectImageLoadCopyTests`。合成 TLS/HTTP、临时目录和 LOAD dry-run
不代替本卡的实际授权、网络和人工核对。

## TC-REAL-V3116-R2-SUMMARY-001 — v3.1.11～v3.1.16（3.1.6R2）采集收口、本地转发、P2P 选源与在线同步现场核验

**NOT RUN / REAL_ENV REQUIRED**。出处：v3.1.11～v3.1.16（`3.1.6R2`）合并发布说明与现场授权边界（5A）。仅在环境负责人确认维护窗口、目标项目与既有访问权限后，由被授权现场人员在获准的 AIR Linux 管理机或合格生产环境执行，验证方只读核对脱敏结果；未执行前保持 NOT RUN，不得以本机单测或替身结果代签 PASS。

### 前置条件

1. 已取得绑定当前 `v3.1.16` 精确源码树的正式全量证明（`--check --require-full` 返回 0），并记录部署提交号、角色与所选项目标识。
2. 涉及 AIR ETH、本机 SSH `-L` / `monitor-loopback-proxy.py`、`p2p/` 子目录选源、采集收口点 A/B 及在线 Issue Tracker 同步的各子项，仅在对应依赖与既有凭据已就绪的环境中分别核验；任一子项无合格环境时保留 NOT RUN。

### 步骤与预期

1. **本机字面 `127.0.0.1` 浏览器转发与可选受管代理（C210 / C218）**：在操作员本机通过 `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8088:192.0.2.40:80 operator@bastion.example`（替换为实际服务 IPv4 与跳板）或 `tools/monitor-loopback-proxy.py` 打开 `monitor.html` 完成 Apache Basic 登录；核对三个 `/monitor/control/*` 响应含 `Cache-Control: no-store`，字面 `127.0.0.1` 同源控制请求可正常受理，`localhost` 或跨端口 Origin 被服务端拒绝。
2. **`p2p/` 候选池选源与选定工作簿收据（I-021 / F12 / Risk D）**：在隔离项目中放置 `p2p/<workbook>.xlsx`，执行 `01-a-setup.py`、受控代码与项目目录交付及管理端 `11-load.py`；核对 `03-selected-p2p.json` 收据摘要一致、`99-output-p2p/<stem>-location.json` 生成且 Cumulus 描述补丁与 `d-hostname2mac.py` 严格绑定本轮输出目录。
3. **三网络采集完成点 A/B、`04-device-aliases.csv` 与在线同步（.11 / .12）**：在获准采集窗口观察一轮 `cron.sh` → `post-collect.py`（ETH / IB / NVL），确认 `cron.lock` 在进入 `post-collect.py` 前释放、`<network>-status/latest-b.json` 与 `switch-status.py` 物理身份历史原子落盘、`04-device-aliases.csv` 手工段原字节不变；开启在线同步的隔离表仅消费 `latest-b.json` 与状态 JSON 且不重跑底层分析脚本。

### 证据、清理与风险

- 证据：脱敏后的响应头摘录、`03-selected-p2p.json` 与 `latest-b.json` 摘要、采集与同步日志时间戳及退出码；严禁留存真实凭据、`cre.json`、私网拓扑原表或客户敏感信息。
- 清理与风险：本机转发进程验证后 Ctrl-C 退出；隔离项目试验结束后按既有 `02-unsetup.py` / 快照流程清理，不自动回滚已提交生产项目或交换机运行配置。

## TC-REAL-V3117-LINK-STATUS-XLSX-BROWSER-001 — 三 Link 页问题并集、筛选与折叠解耦、独立 sessionStorage 及双 CSV / Switch Status 22 列（分类 + 21 列）全文本 XLSX 浏览器交互验证

### 基本信息

- Case ID：`TC-REAL-V3117-LINK-STATUS-XLSX-BROWSER-001`
- 名称：IB / SPX / NVL 三 Link 页问题并集默认视图、筛选与折叠分离、独立 `sessionStorage`、10 分钟刷新、全量/问题双 CSV 下载，以及 Switch Status 5 态展示、Bringup 只读进度看板与 22 列（分类 + 21 列）全文本 XLSX 导出在真实浏览器与桌面表格软件中的交互核验。
- 类型：real-environment / scenario（浏览器 DOM / `sessionStorage` / 文件下载与 Excel 打开验证）。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.17` `E1`（`R-010` / `I-061` / `I-062` / `N24` / `N68`）、`E4`（`R-018` + `R-022` 共享 5 态表）、`E2`（`R-009` Switch Status XLSX 导出）、`ARCH-A1`（`monitor/templates/*` 静态模板外置）与 `v3.1.20` `BU2`（Bringup 只读进度看板）；遵循 `R21-4` 不在单元测试门禁引入无头浏览器引擎。
- 自动化文件与测试方法：`test_cases/test_v3121_monitor_link_status_xlsx.py`、`test_cases/test_v3121_monitor_tpl_extract.py`、`test_cases/test_v3121_retention_168h.py`（覆盖注入 JSON 数据结构、纯逻辑筛选/NEW/Flapping 计算及独立 Python XML/ZIP 读取器校验 XLSX 单元格类型与防公式注入；真实浏览器 DOM 渲染、会话存储与 Excel 打开体验由本卡验收）。
- 适用平台：management-server（Ubuntu 22.04 AIR 或 Ubuntu 24.04 prod 已生成 `monitor/monitor.html`）+ 桌面浏览器（Chrome / Edge / Safari）+ Microsoft Excel（或兼容桌面电子表格软件）。执行人为 owner 或获授权现场人员，验证 AI 只读核对脱敏截图与摘要。

### 风险与目标

- 要防止的故障：三 Link 页筛选状态跨标签页互相污染；点击设备分组折叠行意外篡改端口筛选计数或筛选操作破坏手工折叠记忆；无问题端口的搜索命中设备被误隐藏或搜索排除设备被误标绿；导出的 CSV 存在合并表头错列或受当前 UI 筛选/排序裁剪；导出的 XLSX 在 Excel 中触发损坏修复弹窗、序列号/版本号前导零丢失、科学计数法变形或以 `=`/`+`/`-`/`@` 开头的文本触发公式执行；Bringup 看板意外暴露写控制入口或敏感凭据。
- 涉及的模块和状态边界：`monitor/generate-monitor-html.py`、`monitor/templates/monitor_shell.html`、`monitor/templates/monitor_styles.css`、`monitor/templates/monitor_app.js`、`monitor/tools/switch_status_xlsx.py`、`monitor/issue-tracker/switch-status.py`、`tools/bringup_state.py`。仅浏览器端只读浏览与本地下载验证，零管理端配置或设备写入。
- 成功标准：三 Link 页默认准确聚焦问题并集、独立持久化 `sessionStorage`、筛选（`tr.hidden`）与折叠（`tr.grp-hidden`）完全解耦、双 CSV 与 22 列（`分类` + 21 列）全文本 XLSX 在 Excel 中零告警干净打开且格式/行数与页面真源逐项吻合。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 源码树的正式全量证明（`--check --require-full` 返回 `0`）；管理服务器活动项目具备至少两轮同域采集快照（支撑 `NEW` 与 24h 最早快照 Flapping 对比）及 `*-status/<kind>-device-status.json`（含 `Online`、曾成功但本轮未采到的 `Offline`、从未成功的 `MISSING` 样本；如有 `99-output-bringup/device-state.json` 一并核对 `BU2` 只读看板，缺某类真实样本的分项记 `NOT RUN`）。
- 外部依赖：桌面浏览器与桌面版 Excel。
- 所需权限：网页只读账号 `admin`（或 `nvis`）访问 `/monitor/monitor.html`；无需设备 SSH 权限。
- 初始状态：记录当前源码提交 SHA、`monitor/monitor.html` 的 SHA-256 与生成时间戳；首次测试前清空该站点旧 `sessionStorage` 或使用全新无痕窗口。

### 步骤

1. **三 Link 页默认问题并集与 `sessionStorage` 隔离核验**：打开 `/monitor/monitor.html` 依次切到 `IB Link`（`ibl`）、`SPX Link`（`spx`）、`NVLink`（`nvl`）：核对初始模式均为 `problems`，`IB`/`SPX` 默认激活 `down`、`ber`（`> 15E-255`）、`flap`（24h 内最早有效快照增量换算事件 `>= 2`）、`temp` 四项问题按钮，`NVLink` 默认激活 `down`、`ber`、`flap` 三项按钮；核对 `NEW` 徽章仅标记相对最近一次有效同域快照新增的链路（无历史时 `new=0`）。在 `IB Link` 取消 `temp` 并切换 `NEW` 徽章筛选，按 `F5` 刷新并检查浏览器开发者工具 `Application -> Session Storage` 中 `network-monitor:link-ui:ibl`、`network-monitor:link-ui:spx`、`network-monitor:link-ui:nvl` 三键：确认 `IB Link` 状态完整恢复，而切换到 `SPX Link` 与 `NVLink` 仍保持各自独立状态不串改；核对三 Link 页 Auto-Refresh 默认周期为 10 分钟（可在 `1～60` 分钟调整），且不影响 `ZTP Status` / `Switch Status` 原 15 秒刷新设置（`network-monitor:auto-refresh-v3117-migrated`）。
2. **筛选与折叠严格分离及 `B4` 无问题绿标核验**：在任一有数据的 Link 页记录右上角 `<vis> / <total> 端口` 数字；点击若干设备分组标题行（`tr.grp`）执行折叠与展开，确认只切换子行 `grp-hidden` 类而 `<vis> / <total> 端口` 分母与分子均恒定不变；保持某设备组折叠后切换问题类别按钮或输入搜索词再恢复，确认原先手工折叠的设备组仍保持折叠（`network-monitor:collapse-state:<path>`）；输入命中某台健康设备的搜索词并保持问题筛选开启，确认该设备保留绿色分组头并显示「当前没有问题端口（共 N 个端口）」，而未命中搜索词的设备分组整组隐藏、绝不误显绿标。
3. **全量 / 问题双 CSV 下载与 Excel 打开核验**：在自定义搜索词、列排序与分组折叠状态下，分别点击 Link 页「导出全部 CSV」与「导出问题 CSV」；用文本编辑器与桌面 Excel 打开两份 CSV，确认导出行数不受当前搜索/折叠裁剪、排序保持确定性原始顺序、首行为一列一表头扁平单行（例如 IB Link 固定 37 列），无错列或乱码。
4. **Switch Status 5 态展示、`BU2` 只读看板与 22 列（分类 + 21 列）全文本 XLSX 下载核验**：切到 `Switch Status` 页，核对曾采集成功但本轮离线设备保留在原设备分类组内显示 `Offline`、附上次成功采集时间与旧数据提示，从未成功采集设备标 `MISSING`；若活动项目存在 `99-output-bringup/device-state.json`，核对页面只读展示 IB（`initial_setup`/`os`/`bios`/`cpld`/`collect`）与 UFM（`config`/`upgrade`/`ha`/`collect`）各阶段台数汇总且页面无任何启动/停止 bringup 写按钮或新 CGI 请求。点击「导出 XLSX」下载 `switch-status.xlsx` 并在桌面 Excel 打开：确认零修复弹窗、首行冻结（`A2`）、自动筛选已启用、总列数为 22 列（`分类` + 21 个状态列）、总行数等于当前合法 scope 全部设备数加表头行，且所有单元格均为文本格式（`@`，长数字 SN、带前导零的 CPLD/BIOS 版本号不变形，含 `=`/`+`/`-`/`@` 前缀文本不作为公式求值）。

### 预期结果

- 正向结果：上述第 1～4 步全部浏览器视觉表现、`sessionStorage` 键值隔离、计数不变量及 CSV/XLSX 在桌面 Excel 中的打开效果均成立。
- 拒绝/失败结果：若 `*-status/<kind>-device-status.json` 损坏或项目身份不匹配，页面按 fail-closed 规则显式告警，不回退解包旧 `.tar.gz` 冒充最新在线状态。
- 不允许发生的副作用：页面浏览或导出触发任何后端文件改写、跨页签状态串扰、Excel 公式注入执行或科学计数法截断。
- 需要保存的证据：源码提交 SHA、`monitor/monitor.html` 及导出的脱敏 CSV/XLSX 文件 SHA-256、浏览器 `Session Storage` 键值截图（脱敏主机名）、Excel 打开冻结首行与单元格格式属性截图；严禁外带含客户真实主机名/IP/序列号的原始导出表。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：在浏览器开发者工具中向 `network-monitor:link-ui:ibl` 写入非法 JSON 字符串后按 `F5` 刷新，确认页面不抛未捕获异常并自动回退至默认 `problems` 并集视图。
- 清理/回滚验证：验证完成后删除本机浏览器临时下载的 CSV/XLSX 副本并还原浏览器存储测试项；管理服务器零改动无需回滚。
- 重复执行与幂等性：纯只读浏览器与本地导出验证，可任意次重复执行且结果一致。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_monitor_link_status_xlsx.py` 与 `test_cases/test_v3121_monitor_tpl_extract.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3118-K4-APACHE-NONROOT-ROLE-001 — Native 树属主非 root 运行、家目录 0750 + www-data:x ACL、Apache Alias 精确白名单与 admin/nvis 角色实拒现场验证

### 基本信息

- Case ID：`TC-REAL-V3118-K4-APACHE-NONROOT-ROLE-001`
- 名称：Native 管理服务器迁至 `/home/<operator>/http`（含旧 `/var/www/html` 5 步人工迁移）、操作员家目录 `0750` + `www-data:x` 最小穿越 ACL、单系统锁 `/run/http-ztp/deployment.lock`、常驻 worker 非 root 属主运行、Apache `Alias` 精确白名单及网页 `admin`（只读 `403` POST）/ `nvis`（读写 `200` POST）双层实拒现场验证。
- 类型：real-environment / scenario / security-boundary。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.18` `K4`（`R-005` `OWNER` / `LOCK` / `APACHE` / `MIGRATE`、`I-003` `ROLE`、`N15` 轮转日志与状态目录封堵）、`ARCH-A3`（`tools/control_auth.py` + `tools/control-auth.py` 成对安装与 `fs_atomic`）及 `FB6 F1/F2/W4`、`FB7 A3/A4/A5/B1/B2`。
- 自动化文件与测试方法：`test_cases/test_v3121_apache_alias_k4.py`、`test_cases/test_v3121_day0_owner_lock.py`、`test_cases/test_v3121_worker_nonroot.py`、`test_cases/test_v3121_mk_auth_atomic.py`（本机已完成独立 Apache 配置解析器评估、CGI 环境模拟与锁/权限契约单测；真实 Ubuntu Apache 2.4 + POSIX ACL + Linux `runuser`/进程属主与旧树人工迁移在真机/VM 验证）。
- 适用平台：management-server（Ubuntu 22.04 AIR 或 Ubuntu 24.04 prod Native/systemd 管理服务器；prod 写操作仅由 owner 或获授权现场人员在维护窗口执行，验证 AI 只读核验）。

### 风险与目标

- 要防止的故障：Apache 仍暴露代码树目录、`.py`/`.cgi` 源码、项目 CSV/YAML、`*.log.1.gz` 轮转日志、`*-status` 或 `99-output-bringup`（`N15`）；`/home/<operator>` 权限过宽泄露私密文件或缺少 `www-data:x` ACL 导致设备拉取 ZTP `403`；`cumulus -> admin` 迁移把现场已轮换密码重置回出厂口令（`FB6 F2`）；`control-auth.py` 与 `control_auth.py` 未成对部署导致鉴权失效（`FB6 W4` / `FB7 A5`）；`admin` 只读账号仍能发起控制 CGI `POST` 触发采集或手工 ZTP；常驻 worker 仍以 `root` 运行产生 root 属主产物阻塞后续非 root 周期。
- 涉及的模块和状态边界：`infra/infra-setup.py`、`infra/apache/boundary.py`、`tools/operator_identity.py`、`tools/deployment_lock.py`、`tools/control_auth.py`、`tools/control-auth.py`、`DAY0-Prepare/{01-a-setup,02-unsetup,11-load,13-unload}.py`、`DAY0-Prepare/12-ztp-monitor.py`、`monitor/*-worker.py`、`monitor/*-control.cgi`。
- 成功标准：5 步迁移或新装一步到位；Apache 精确放行设备 ZTP 与受控监控路由、对一切非白名单路径返回真实 HTTP `403`；常驻 worker 100% 以 `<operator>` UID/GID 运行；`admin` `GET` 为 `200`、`POST` 实拒 `403`，`nvis` 同源 `POST` 为 `200`。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 精确源码树的全量证明（`--check --require-full` 返回 `0`）；一台具备普通操作员账号 `<operator>` 与管理网 Service IP（示例记为 `192.0.2.10`）的 Ubuntu Native 管理服务器（若为存量 `/var/www/html` 机器则兼测 5 步人工迁移）。
- 外部依赖：Ubuntu `apache2`、`acl`（`setfacl`/`getfacl`）、`isc-dhcp-server`、`curl`。
- 所需权限：`<operator>` 普通登录权限与 `sudo` 权限（prod 仅由授权人员执行命令，验证方只读核对脱敏回执）。
- 初始状态：记录迁移或部署前 `/etc/apache2/conf-enabled/`、`crontab`、`/etc/http-ztp/control-users.htpasswd` 账号名列表（不记录密码哈希原文）及活动项目摘要。

### 步骤

1. **5 步迁移 / 新树准备与 ACL 核验（含 `FB8/FB9-N5` 私有目录与递归属主加固）**：按 [`user-manual.html`](../user-manual.html) 与 [`docs/scripts/DAY0-Prepare/11-load.md`](../docs/scripts/DAY0-Prepare/11-load.md) 的「存量 `/var/www/html` 管理服务器 5 步标准人工迁移指南」执行（新机直接从第 2 步起在 `/home/<operator>/http` 部署）：核对第 1 步先通过 `install -d -m 0700 -o <operator> -g <operator> /tmp/http-migrate-<operator>` 建立操作员私有目录并将备份包收紧为 `0600` 属主归发起操作员（`FB7 A3` / `FB8/FB9-N5`）；核对第 3 步执行 `chown -R <operator>:<operator>` 递归修正项目目录属主并检查外部软链与自定义 `ztp_url_prefix`；核对第 2/4 步后 `stat -c '%U:%G %a' /home/<operator>` 为 `<operator>:<operator> 750`、`getfacl -p /home/<operator>` 含 `user:www-data:--x`，实测 `sudo -u www-data ls /home/<operator>` 被拒绝（非 0）而 `sudo -u www-data test -x /home/<operator>` 返回 `0`。
2. **成对鉴权模块、`cumulus -> admin` 迁移与正式 `11-load` 启动核验**：执行 `sudo python3 infra/infra-setup.py --mgmt --apply`、`python3 DAY0-Prepare/01-a-setup.py -y <project>` 与 `sudo python3 DAY0-Prepare/11-load.py --host-role=management-server --start-services DAY0-Prepare/<project>`（按实际追加 `--air` 或 `--prod`）：
   - 核对 `/usr/local/lib/http-ztp/control-auth.py` 与 `/usr/local/lib/http-ztp/control_auth.py` 均存在、`0755`/`0644` root 属主且 SHA-256 与当前源码树完全一致，`python3 -IB /usr/local/lib/http-ztp/control-auth.py --help` 返回 `0`；
   - 核对 `/etc/http-ztp/control-users.htpasswd` 仅含 `nvis` 与 `admin` 两行（原已改密的旧 `cumulus` 记录迁移后 `admin` 直接沿用原口令登录成功，未重置回出厂口令，`FB6 F2` / `FB7 B1`）；
   - 核对系统部署锁位于 `/run/http-ztp/deployment.lock`，且 `ps -eo user:20,group:20,pid,args | grep -E '12-ztp-monitor|switch-collection-worker|manual-ztp-worker'` 显示三个常驻进程全部以 `<operator>`（非 `root`）身份运行于 `/home/<operator>/http`。
3. **Apache `Alias` 精确白名单正向与负向实测**：在管理网或本机对 `http://192.0.2.10`（若项目配置自定义 `common.mgmt.ztp.ztp_url_prefix` 同步测试该前缀，`FB7 A4`）用 `curl -s -o /dev/null -w '%{http_code}\n'` 实测：
   - 免认证 ZTP 正向路径（均须返回 `200`）：`/ztp/ztp.json`、`/ztp/ztp-bootstrap_oob.sh`、`/ztp/config/nvos/disable-password-hardening.nv` 及已发布的 `/ztp/config/publickey/<key>.pub`、`/ztp/config/cumulus/latest_yaml/<switch>.yaml`（或 NVOS YAML）；
   - 敏感路径封堵负向路径（均须返回真实 HTTP `403`，绝非 `200` 或连接失败 `000`）：`/`、`/DAY0-Prepare/01-a-setup.py`、`/tools/control_auth.py`、`/monitor/generate-monitor-html.py`、`/01-global.yaml`、`/02-devices_config.csv`、`/monitor/status/switch-collection.status.json`、`/eth-status/eth-device-status.json`、`/99-output-bringup/device-state.json` 及任意 `*.log` / `*.log.1.gz`。
4. **网页 `admin` 只读 vs `nvis` 读写控制实测**：
   - 用旧用户名 `cumulus` 请求 `/monitor/monitor.html`：返回 `401`；
   - 用 `admin` 凭据请求 `GET /monitor/monitor.html`、`GET /monitor/control/ztp-monitor`、`GET /monitor/control/switch-collection`、`GET /monitor/control/manual-ztp`：均返回 `200` 且含 `Cache-Control: no-store`；
   - 用 `admin` 凭据携带合法同源头 `-H 'Origin: http://192.0.2.10'` 对 `/monitor/control/switch-collection`、`/monitor/control/ztp-monitor`、`/monitor/control/manual-ztp` 及兼容路径 `/cgi-bin/switch-collection-control` 发起 `POST`：**全部返回 `403 Forbidden`**，后台日志与状态文件确认未触发任何动作；
   - 用 `nvis` 凭据携带同源头发起安全控制 `POST`（例如在隔离环境触发一次状态/采集动作或受控操作）：**返回 `200`**，且生成的状态与采集产物属主保持为 `<operator>:<operator>`。

### 预期结果

- 正向结果：设备 ZTP 拉取路径与旧版 100% 兼容（`200`），常驻进程非 root 正常运行完至少一轮采集/刷新，Apache 白名单与角色读写矩阵完全符合上述状态码表。
- 拒绝/失败结果：任何非白名单 URI、`admin` 的一切 `POST`/`PUT`/`PATCH`/`DELETE` 请求、旧 `cumulus` 网页账号及缺省/篡改 `control_auth.py` 均 fail closed 拒绝。
- 不允许发生的副作用：`/var/www` 仍可被访问；操作员家目录被放宽为 `0755` 或被授予 `www-data:r`；worker 重新产生 `root` 属主状态文件；交换机 SSH 侧 `cumulus` 配置被误改。
- 需要保存的证据：脱敏后的 `stat` / `getfacl` 输出、`apache2ctl -t` 与边界配置 SHA-256（对照 `python3 -B infra/apache/boundary.py --sha256 --http-root /home/<operator>/http --global-file DAY0-Prepare/<project>/01-global.yaml`）、`ps` 非 root 进程表、各 `curl` 测试 URL 对应的 HTTP 状态码清单及 `load-record.py show --json` 脱敏输出；严禁记录任何明文口令或 htpasswd 哈希值。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅在获准的 AIR 隔离 VM 上，临时移走 `/usr/local/lib/http-ztp/control_auth.py` 保留壳文件后请求 CGI 或运行 `11-load.py`，验证 CGI 直接返回 `503` 拒绝（零静默内联降级，`FB6 W4`）且 `11-load.py` 在提权前报错拦截（`FB7 A5`），随后运行 `sudo python3 infra/infra-setup.py --mgmt --apply` 恢复成对文件。
- 清理/回滚验证：AIR 测试项恢复成对模块并复核服务正常；存量迁移机器在确认新树稳定运行前保留 `/tmp/http-migrate-<operator>/<project>-pre-v3121-migrate.tar.gz` 与归档后的旧树备份。
- 重复执行与幂等性：重复运行 `sudo python3 infra/infra-setup.py --mgmt` 返回退出码 `0`（零待改动），重复运行 `11-load.py` 门禁前 `[PERM]` 改正项数为 `0`。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_apache_alias_k4.py`、`test_cases/test_v3121_day0_owner_lock.py`、`test_cases/test_v3121_worker_nonroot.py`、`test_cases/test_v3121_mk_auth_atomic.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3119-BU14-INITIAL-BRINGUP-001 — 一站式 bringup.py 全新开局双通道（IB 交换机 + UFM 双机 HA）端到端现场验证

### 基本信息

- Case ID：`TC-REAL-V3119-BU14-INITIAL-BRINGUP-001`
- 名称：全新开局场景下 `infiniband/bringup/bringup.py` 双通道并行编排 IB 交换机（`initial_setup -> os -> bios -> cpld -> collect`）与 UFM 双机（`config -> upgrade -> ha -> collect`）、`device-state.json` 断点续跑及 `BU1.5` 普通采集 worker 自动避让现场验证（`BU1.4` 现场卡 1/4）。
- 类型：real-environment / scenario / destructive / reboot。状态：**NOT RUN / REAL_ENV REQUIRED**。本卡仅定义验收条件，不构成真机连接或写操作授权。
- 对应需求或缺陷：`v3.1.19` `R-012`（`BU1.1 STATE`、`BU1.2 FAMILY`、`BU1.3 CLI`、`BU1.4 FIELD`、`BU1.5 WORKER`）与 `v3.1.21` `Y21-1`（默认单轮汇总退出，`--watch` 按需长轮询）、`FB6 F3/F4/F7/W3`、`FB7 B4`。
- 自动化文件与测试方法：`test_cases/test_v3121_bringup_cli_workflow.py`、`test_cases/test_v3121_mk_bringup_state.py`、`test_cases/test_v3121_worker_nonroot.py`（本机已完成双通道子进程脱离终端、`--credentials-fd` 管道透传、UFM 双机 HA 解锁门禁、锁忙 `75` 推迟与 worker 避让模拟测试；真实 NVOS 交换机与 UFM 设备双通道开局由本卡验证）。
- 适用平台：management-server + NVOS IB 交换机 + UFM Appliance（仅在具备授权 IB 交换机与 UFM 测试/新开局设备的现场维护窗口由 owner 或获授权人员执行，验证 AI 全程只读核对脱敏记录；缺 UFM 或缺 IB 设备时对应通道记 `NOT RUN`）。

### 风险与目标

- 要防止的故障：开局中途多次重复弹出密码提示或把明文口令落盘/写入命令行；UFM 仅单台完成配置/升级就提前触发 `ha` 导致脑裂或建集群失败；`bringup` 运行期间后台常驻 `switch-collection-worker.py` 同时登录正在重启/刷写的 IB 交换机抢锁或造成假离线告警；偶发单台未就绪挂死终端数小时或重跑时重复刷写已完成阶段。
- 涉及的模块和状态边界：`infiniband/bringup/bringup.py`（及 `ethernet`/`nvlink` 软链接）、`tools/bringup_state.py`、`tools/bringup_family_ibsw.py`、`tools/bringup_family_ufm.py`、`infiniband/bringup/xdr-initial-setup/initial-setup.py`、`infiniband/bringup/xdr-upgrade/upgrade.py`、`infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py`、`monitor/switch-collection-worker.py`、`<project>/99-output-bringup/{device-state.json,.bringup.lock,plan.json}`。
- 成功标准：一次问密（或 `--credentials-fd` 零交互提示）走通 P1～P4 预检确认，IB 与 UFM 双通道并行推进且 UFM `ha` 严格在两台均完成 `config`+`upgrade` 后解锁，常驻采集 worker 在 `.bringup.lock` 持有期间只采集已完成全部阶段或不在范围内的设备，当轮结束后清晰打印 Completed / Incomplete / Manual-Required 汇总退出且重跑自动续跑未完成项。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 源码树的全量证明；获准的新开局项目（`01-global.yaml`、`02-devices_config.csv`、P2P 及所需 NVOS/BIOS/CPLD/UFM 包已就位并校验 SHA-256）。
- 外部依赖：受管跳板 `eth_jump`（若经跳板管理 IB）、HTTP 镜像服务可达、设备控制台回退通道可用。
- 所需权限：代码树属主 `<operator>` 执行权限（`bringup.py` 原生非 root 运行），设备与 UFM 合法凭据由获授权操作员当场输入或经匿名管道传入。
- 初始状态：记录执行前 `<project>/99-output-bringup/` 目录初态（首次开局不存在 `device-state.json`）、各目标设备初始 OS/固件版本与 UFM 节点状态。

### 步骤

1. **只读状态与 `--plan` 预检**：在代码树下先运行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --status --json`（确认未初始化项目零文件创建），再运行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --devices <获准设备选择式> --plan`：核对 P2 仅集中询问一次所需密码，P3 并行完成 IB 与 UFM 只读预检，输出 `plan.json` 与终端计划表，设备侧零配置改动。
2. **双通道 `--apply` 执行与 `BU1.5` 采集避让核验**：在获准写窗口运行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --devices <获准设备选择式> --apply`，核对 P4 计划表后输入 `yes`：
   - 观察 IB 通道按 `initial_setup -> os -> bios -> cpld -> collect` 顺序推进，UFM 通道按 `config -> upgrade -> ha -> collect` 推进；核对 `device-state.json` 时间戳证明只有两台 UFM 的 `config` 与 `upgrade` 全部进入 `finished` 后，`ha` 阶段才从门禁等待转为执行（若项目仅配置 1 台 UFM，核对 `ha` 自动安全跳过不报错）；
   - 在 `.bringup.lock` 持有期间，另开只读终端执行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --status` 查看实时阶段与 `events.jsonl` 进度，并观察后台 `switch-collection-worker.py` 的一轮 IB 槽位日志：确认未完成开局的设备被自动过滤避让（若全部目标均在开局中则记 `no_devices` 跳过本轮，绝不抢登正在重启的交换机）。
3. **单轮退出与断点续跑核验（`Y21-1`）**：核对当轮执行（含本批已完成设备的 `cron.sh --devices` 采集）完毕后，`bringup.py` 打印 Completed / Incomplete / Manual-Required 汇总表并正常退出（不挂死终端）；若存在暂未上电或需人工排障后重跑的设备，排障后重跑同一 `--apply` 命令，核对已 `finished` 阶段设备不再重复写入或重启，仅从未完成阶段断点续跑。

### 预期结果

- 正向结果：双通道按契约收敛至 `finished` 并完成首轮监控采集；监控页 `Switch Status` 只读展示最新 `Bringup Progress` 台数汇总与采集后的设备在线数据；全程密码零落盘。
- 拒绝/失败结果：锁忙（另一 `bringup.py` 实例持 `.bringup.lock`）立即以退出码 `75` 拒绝启动；底层工具锁忙 `75` 在 `bringup` 内记为推迟而非永久 `manual` 失败；真实配置冲突或硬件异常标为 `manual` 保留证据停在该台，不波及其他健康设备。
- 不允许发生的副作用：子进程抢读终端 `stdin` 卡死；单台 UFM 未就绪时误跑 `ha`；重跑时覆盖或丢失既有失败证据目录。
- 需要保存的证据：脱敏后的 `plan.json`、`device-state.json` 前后快照与 SHA-256、各子阶段 `summary.json`/`run-report.json`/`result.json` 摘要、worker 避让日志行、完整退出码与耗时记录；严禁留存凭据或私网敏感清单。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：在 `bringup.py` 运行持锁期间从另一终端再起一个 `bringup.py --apply`，确认第二个实例立即返回退出码 `75` 且不修改 `device-state.json`。
- 清理/回滚验证：新开局目标完成后即为期望投产状态；若在 AIR/实验室隔离台验证需回退，由现场负责人按既定设备备份与 UFM 恢复流程还原，保留 `99-output-bringup` 审计证据。
- 重复执行与幂等性：全部目标 `finished` 后再次运行 `--plan` 或 `--apply` 不产生任何重复刷写或重启。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_bringup_cli_workflow.py` 与 `test_cases/test_v3121_mk_bringup_state.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3119-BU14-SETUP-WITHOUT-LOAD-001 — 仅执行 01-a-setup.py 未执行 11-load.py 场景下 bringup.py 独立开局现场验证

### 基本信息

- Case ID：`TC-REAL-V3119-BU14-SETUP-WITHOUT-LOAD-001`
- 名称：仅执行 `DAY0-Prepare/01-a-setup.py` 建立项目指针与 `infiniband/bringup/99-output-bringup` 受管链接、未执行 `11-load.py` 场景下运行 `bringup.py`，以及 `02-unsetup.py` 拆链保留历史记录的现场验证（`BU1.4` 现场卡 2/4）。
- 类型：real-environment / scenario。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.19` `BU0.5`（`R-012` `DIR`：`01-a-setup.py` 受管链接 `infiniband/bringup/99-output-bringup`，`unsetup` 只拆链接不删历史，运行不要求先 `11-load.py`）与 `BU1.3`/`BU1.4`、`WT-21-1B` `#11`。
- 自动化文件与测试方法：`test_cases/test_v3121_day0_owner_lock.py`、`test_cases/test_v3121_bringup_cli_workflow.py`（本机已验证 `01-a-setup` / `02-unsetup` 指针链接契约与无 `load` 回执下的 `bringup.py` 运行；真实管理服务器环境与设备侧连接在现场验证）。
- 适用平台：management-server + NVOS IB 交换机 / UFM（由 owner 或获授权现场人员在尚未启动 ZTP/DHCP 服务的管理服务器项目上执行，验证 AI 只读核验）。

### 风险与目标

- 要防止的故障：现场纯手工带外/跳板开局项目（不需要 DHCP ZTP 服务、尚未执行 `sudo python3 DAY0-Prepare/11-load.py`）被错误要求先通过 `11-load.py` 才能运行 `bringup.py`；或执行 `02-unsetup.py` 切换/撤销活动项目时误删 `<project>/99-output-bringup/device-state.json` 历史进度导致重激活后丢失已完成记录。
- 涉及的模块和状态边界：`DAY0-Prepare/01-a-setup.py`、`DAY0-Prepare/02-unsetup.py`、`tools/project_contract.py`、`infiniband/bringup/bringup.py`、`infiniband/bringup/99-output-bringup`、`<project>/99-output-bringup/device-state.json`。
- 成功标准：仅完成 `01-a-setup.py`（无 `99-output-ztp/load-records` 成功回执、未启动 DHCP 服务；若需升级包拉取则基础 Apache `infra-setup.py` 已就位，或只验 `--plan` / 初始配置）即可正常执行 `bringup.py`；`02-unsetup.py` 后历史 `device-state.json` 逐字节完好保留，再次 `01-a-setup.py` 后 `bringup.py --status` 原样读回。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 源码树的全量证明；管理服务器上一个尚未运行 `11-load.py` 的合法 DAY0 项目副本（含 `01-global.yaml`、`02-devices_config.csv` 与 P2P）。
- 外部依赖：至少 1 台获准测试 IB 交换机或 UFM 节点可达（只读 `--plan` 亦可在 prod 获准只读窗口先行验证）。
- 所需权限：代码树属主 `<operator>` 普通用户权限（无需 `sudo` 运行 `01-a-setup.py`、`02-unsetup.py` 与 `bringup.py`）。
- 初始状态：确认 `<project>/99-output-ztp/load-records/` 为空（未执行过 `11-load.py`）。

### 步骤

1. **执行 `01-a-setup.py` 并核验受管链接**：以 `<operator>` 运行 `python3 DAY0-Prepare/01-a-setup.py -y <project>`；核对 `DAY0-Prepare/activate-project` 指向 `<project>`，`readlink infiniband/bringup/99-output-bringup` 经活动项目指针解析至 `<project>/99-output-bringup` 且 `<project>/99-output-bringup` 目录属主为 `<operator>`。
2. **未 `load` 状态下运行 `bringup.py`**：不执行 `11-load.py`，直接运行 `python3 infiniband/bringup/bringup.py --devices <获准目标> --plan`（默认读取活动项目，默认 `--config-mode patch` 不依赖 ZTP 发布的 `latest_yaml`）；在获准写窗口下可继续对测试目标运行 `--apply`，记录 `<project>/99-output-bringup/device-state.json` 与 `plan.json` 的 SHA-256。
3. **`02-unsetup.py` 拆链保历史与重绑核验**：运行 `python3 DAY0-Prepare/02-unsetup.py -y <project>`；核对 `DAY0-Prepare/activate-project` 已移除，但 `<project>/99-output-bringup/device-state.json` 及其同目录历史文件逐字节未变（SHA-256 与第 2 步完全相同）；再次运行 `python3 DAY0-Prepare/01-a-setup.py -y <project>` 后执行 `python3 infiniband/bringup/bringup.py --status --json`，确认原历史状态完整恢复。

### 预期结果

- 正向结果：无 `11-load.py` 前置下 `bringup.py` `--plan`（及获准 `--apply`）顺畅完成，不报缺少 load 回执或 DHCP 发布件；`unsetup` -> `setup` 往返零历史丢失。
- 拒绝/失败结果：若在未运行 `11-load.py` 发布 NVOS YAML 的情况下显式指定依赖发布件的 `replace` 模式，按 `D7` 契约明确报告缺少已验证发布件 `YAML_MISSING_OR_INVALID`、绝不静默降级为 `patch`。
- 不允许发生的副作用：`02-unsetup.py` 删除或清空 `<project>/99-output-bringup/` 下的任何历史 JSON/日志；无 `sudo` 运行意外触碰 `/etc/dhcp` 或 `/etc/hosts`。
- 需要保存的证据：`readlink` 输出、`load-records` 空目录证明、`unsetup` 前后 `device-state.json` 的 `stat` 与 SHA-256、`bringup.py --status --json` 脱敏输出。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：在 `02-unsetup.py` 已撤销指针后不传 `--project-dir` 直接运行 `bringup.py --status`，确认干净报错提示无活动项目（退出码 `2`），不误写仓库模板目录。
- 清理/回滚验证：测试副本验证结束后按需要保留或 `02-unsetup.py` 切回原活动项目。
- 重复执行与幂等性：重复 `01-a-setup.py` / `02-unsetup.py` 往返幂等，`device-state.json` 字节摘要恒定。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_day0_owner_lock.py` 与 `test_cases/test_v3121_bringup_cli_workflow.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3119-BU14-DEPLOYED-ZERO-MUTATION-001 — 已投产达标环境运行 bringup.py 零配置改动与零重启幂等核验

### 基本信息

- Case ID：`TC-REAL-V3119-BU14-DEPLOYED-ZERO-MUTATION-001`
- 名称：已部署且配置与固件均达标的 IB 交换机及 UFM 环境运行 `bringup.py`（`--plan` 与获准子集 `--apply`）零配置写入、零重启、仅收敛状态与只读采集的现场核验（`BU1.4` 现场卡 3/4）。
- 类型：real-environment / scenario / idempotency。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.19` `BU1.4`（已部署环境零改动验证）、`BU1.2`/`BU1.3`、`REQ-BIOS-AUTO`（`Actual FW >= bios.version` 最高优先 `UP_TO_DATE` 零写入短路）与 `I-040`。
- 自动化文件与测试方法：`test_cases/test_v3121_bringup_cli_workflow.py`、`test_cases/test_v3121_bios_auto_update.py`（本机已验证达标设备 `ALREADY_PRESENT` / `UP_TO_DATE` 零写收敛流；真实已投产设备配置回读与运行时间不变量在现场核验）。
- 适用平台：management-server + NVOS IB 交换机 + UFM（prod 默认只由获授权现场人员执行只读 `--plan`；`--apply` 仅在获准维护窗口对明确指定的已达标测试/代表子集 `--devices` 执行，验证 AI 全程只读核对）。

### 风险与目标

- 要防止的故障：对已正常投产且固件已等于或高于 `01-global.yaml` 目标版本的交换机或 UFM 运行 `bringup.py` 时，因主机名格式、逗号接口、公钥比对或 BIOS 高于目标版本误判而触发不必要的 `nv set`、`nv config apply`、删分区、设备重启或 UFM HA 切换导致业务闪断。
- 涉及的模块和状态边界：`infiniband/bringup/bringup.py`、`tools/bringup_family_ibsw.py`、`tools/bringup_family_ufm.py`、`infiniband/bringup/xdr-initial-setup/initial-setup.py`、`infiniband/bringup/xdr-upgrade/upgrade.py`、`infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py`。
- 成功标准：`--plan` 显示所有选中已达标设备的配置与 OS/BIOS/CPLD/UFM 阶段均无需改动；获准 `--apply` 运行中设备侧 `writes_attempted=false`、零 `nv set`/零镜像卸载/零重启/零 UFM 服务重启，设备 `uptime` 连续递增、前后配置 SHA-256 完全一致，`device-state.json` 各阶段直接标记 `finished` 并顺利完成只读采集。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 源码树的全量证明；管理服务器项目清单中至少 1～2 台已完成配置且 OS/BIOS/CPLD（及可选 UFM）版本均 `>=` `01-global.yaml` 目标版本的设备。
- 外部依赖：设备 SSH 只读/管理访问可达。
- 所需权限：由 owner 或获授权现场人员执行，验证 AI 只读核对脱敏摘要。
- 初始状态：执行前只读记录选中设备的 `nv config show -o commands | sha256sum`、`/proc/sys/kernel/random/boot_id`（或 `nv show system` uptime）、`nv show system image` 分区表以及 UFM 集群主备状态与服务 PID/启动时间。

### 步骤

1. **只读 `--plan` 核验**：对选中的已达标设备运行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --devices <已达标设备子集> --plan`；检查终端计划表与 `plan.json`：确认 IB `initial_setup` 为无需写改动（`base=ALREADY_PRESENT`、公钥在位）、`os`/`bios`/`cpld` 均为 `AT_TARGET` / `UP_TO_DATE`（含现场设备 BIOS `Actual FW > bios.version` 时的 `>=` 达标短路），UFM `check` 全部达标。
2. **获准窗口 `--apply` 零变更核验**：仅在 owner 另行批准的维护窗口内，对同一受控已达标测试子集运行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --devices <已达标设备子集> --apply`（若 prod 窗口仅批只读，则此步在 AIR/实验室已达标设备上执行，prod 记只读完成）：确认执行迅速收敛完成并运行 `cron.sh --devices` 采集，退出码为 `0`。
3. **事后零副作用逐项复核**：重新读取同一批设备的 `nv config show -o commands | sha256sum`、`boot_id`/uptime、`nv show system image` 及 UFM 主备/服务启动时间，与初始状态逐一比对。

### 预期结果

- 正向结果：前后配置 SHA-256、`boot_id`、双分区镜像表与 UFM 服务启动时间 100% 不变（uptime 连续未归零）；子任务报告中 `writes_attempted=false`、`metrics.nvue_write_commands=0`；`device-state.json` 中选中设备全部阶段为 `finished`。
- 拒绝/失败结果：若选中子集中混有真实未达标或配置冲突的设备，`--plan` 必须在 P4 明确列出预计动作或冲突原因，绝不伪报零改动。
- 不允许发生的副作用：对已达标设备生成多余设备侧 `current_<时间戳>.yaml` 写前备份、修改 `BIOS auto-update` 配置项、卸载备用分区镜像或触发任何网络/服务闪断。
- 需要保存的证据：运行前后脱敏 `boot_id`/uptime 与配置 SHA-256 对照表、`plan.json`、`summary.json`、`run-report.json` 及 `device-state.json` 摘要。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：不在已投产环境注入任何故障。
- 清理/回滚验证：设备零改动，无需回滚设备配置。
- 重复执行与幂等性：连续两次运行 `--plan` 输出等价，连续两次获准运行 `--apply` 保持零设备写入。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_bringup_cli_workflow.py` 与 `test_cases/test_v3121_bios_auto_update.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3119-BU14-ZTP-PROVISIONED-PROJECT-001 — 已由 ZTP 完成开局的 IB 项目衔接 bringup.py 状态识别与升级/采集现场验证

### 基本信息

- Case ID：`TC-REAL-V3119-BU14-ZTP-PROVISIONED-PROJECT-001`
- 名称：已通过 DHCP/HTTP ZTP 完成初始配置的 NVOS IB 交换机项目接入 `bringup.py` 时，准确识别 ZTP 已配状态、零冲突衔接后续固件升级（`os -> bios -> cpld`）与监控采集，且不破坏 `99-output-ztp` 归因记录的现场验证（`BU1.4` 现场卡 4/4）。
- 类型：real-environment / scenario。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.19` `BU1.4`（ZTP 项目现场验证卡）、`R-012`（`BU1.2`/`BU1.3`）及 `TC-REAL-D6-INITIAL-RESULTS-001` ZTP 状态协同。
- 自动化文件与测试方法：`test_cases/test_v3121_bringup_cli_workflow.py`、`test_cases/test_initial_setup_bringup_results.py`、`test_cases/test_initial_setup_bringup_results_workflow.py`（本机已覆盖 ZTP `status success` 解析与 `bringup` 阶段衔接；真实 NVOS ZTP 落盘配置与 `bringup.py` 实机衔接由本卡验收）。
- 适用平台：management-server + NVOS IB 交换机（具备真实 NVOS ZTP 已完成设备的授权现场或完整模拟 ZTP 的隔离环境；执行人为 owner 或获授权现场人员，验证 AI 只读核验）。

### 风险与目标

- 要防止的故障：已通过 ZTP 自动下发 `latest_yaml` 完成配置的 IB 交换机在运行 `bringup.py` 时，被 `initial_setup` 阶段误判为管理地址冲突、未知接口或未关闭 ZTP 而阻断后续 BIOS/CPLD 固件补齐；或 `bringup.py` 误改 `99-output-ztp/{configuration-methods,attribution}` 既有 ZTP 归因台账与 `ztp/config/nvos/latest_yaml` 发布软链。
- 涉及的模块和状态边界：`infiniband/bringup/bringup.py`、`tools/bringup_family_ibsw.py`、`infiniband/bringup/xdr-initial-setup/initial-setup.py`、`infiniband/bringup/xdr-upgrade/upgrade.py`、`<project>/99-output-ztp/`、`<project>/99-output-bringup/device-state.json`。
- 成功标准：`bringup.py --plan` 对已由同项目 ZTP 成功配好的 IB 交换机准确识别 ZTP 状态与既有合规配置（无假性 `BLOCKED_NETWORK_CONFLICT`）；获准 `--apply` 顺畅通过 `initial_setup`（仅补齐确有差异的允许项或零写直通）并衔接执行所需 `os`/`bios`/`cpld` 检查或升级与 `collect`；`<project>/99-output-ztp/` 原有 ZTP 归因记录保持完好。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 源码树的全量证明；管理服务器活动项目已运行过 `11-load.py` 且至少 1 台目标 IB 交换机已通过该项目 ZTP 完成开局（`nv show system ztp` 具真实 ZTP 完成态样本）。
- 外部依赖：管理服务器与该 ZTP 已开局 IB 交换机管理网连通。
- 所需权限：由 owner 或获授权现场人员执行，验证 AI 只读核验。
- 初始状态：执行前记录 `<project>/99-output-ztp/` 下 `configuration-methods` 与归因文件的 SHA-256，以及目标交换机 `nv show system ztp` 与 `nv config show -o commands` 的脱敏摘要。

### 步骤

1. **ZTP 项目 `bringup.py --plan` 预检**：运行 `python3 infiniband/bringup/bringup.py --project-dir DAY0-Prepare/<project> --devices <ZTP已配IB设备> --plan`；检查 `plan.json` 与 `initial-setup` 预检 `summary.json` 中 `ztp.status`、`existing_configuration` 与 `conflicts` 字段：确认与同项目 `01-global.yaml`/`02-devices_config.csv` 一致的 ZTP 配置不产生任何假冲突，OS 已在目标版本时标记 `AT_TARGET`、待升固件（如 BIOS/CPLD）准确排入计划。
2. **获准窗口 `--apply` 衔接核验**：在获准维护窗口（若 prod 仅批只读则只核第 1 步，写阶段保持 `NOT RUN`）执行 `--apply`：观察 `initial_setup` 阶段平滑收敛为 `finished`、按需执行未达标固件升级并完成 `cron.sh --devices` 采集。
3. **ZTP 台账与发布件无损复核**：核对 `<project>/99-output-ztp/configuration-methods`、ZTP `initial_method` 归因及 `ztp/config/nvos/latest_yaml` 发布软链在 `bringup.py` 运行前后未被篡改或误清。

### 预期结果

- 正向结果：ZTP 已开局设备无缝纳入 `bringup.py` 状态机管理，`device-state.json` 与 `Monitor` 页面 `Bringup Progress` / `ZTP Status` 各自准确反映开局与固件状态，互不覆盖。
- 拒绝/失败结果：若某台交换机 ZTP 仍在 `in-progress` 未完成或实际落盘 IP/主机名与当前项目 CSV 真实不符，`bringup.py` 必须在写入前明确拦截报告，不强行覆盖在途 ZTP。
- 不允许发生的副作用：篡改 `initial_method=ztp` 的历史首次开局归因、改动 `ztp/config/nvos/latest_yaml` 发布目录或干扰正在监听其他未开局设备的 `12-ztp-monitor.py`。
- 需要保存的证据：脱敏后的 `nv show system ztp` 结构样本、`plan.json`、`summary.json`、`device-state.json` 及 `99-output-ztp/` 关键台账前后 SHA-256。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：不在真实 ZTP 环境中人为破坏设备配置；如有自然出现的 ZTP 半完成样本，仅只读运行 `--plan` 验证其被安全识别拦截。
- 清理/回滚验证：只读 `--plan` 无改动；获准 `--apply` 升级后按现场目标版本保持，保留全部运行报告。
- 重复执行与幂等性：衔接完成后重跑 `--plan` 所有阶段均为已达标零改动。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_bringup_cli_workflow.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3119-REQ-BIOS-AUTO-001 — 无 BMC IB 交换机（如 Q3400-RA）BIOS auto-update 双槽非运行镜像清理、启动目标保护与 bios.file 兜底真机验证

### 基本信息

- Case ID：`TC-REAL-V3119-REQ-BIOS-AUTO-001`
- 名称：无 BMC NVOS IB 交换机（如 Q3400-RA）`xdr-upgrade/upgrade.py` 执行 `BIOS auto-update`（含 `Actual FW >= version` 最高优先短路、双分区非运行镜像安全卸载与事后复验、启动目标 `next`/回退保护、`BIOS auto-update enabled` 重启生效、`compare_commands` 精确放行及可选 `bios.file` 自动兜底）真机验证。
- 类型：real-environment / destructive / reboot。状态：**NOT RUN / REAL_ENV REQUIRED**。本卡仅登记真机验收条件，不授予真机刷写或重启权限。
- 对应需求或缺陷：`v3.1.19` `REQ-BIOS-AUTO`（含 `R3-03`/`R3-04` 安全修订）、`BUG-10`（动态匹配目标 BIOS 代号前缀、放宽无关固件行空格与 `status-led` 解析、`ibsw-check.sh` `base64` 防折行）、`FB6 W1/W2`（双槽冲突 `HOLD`/空槽 `SKIP`、`auto+file` 独立步骤渲染与顺序兜底）及 `FB7 A1/A2`（仅对合法版本+明确非运行态卸载且卸载后实读核验槽位清空与 `current`/`next` 未变，`plan.issues` 优先于 `AT_TARGET`）。
- 自动化文件与测试方法：`test_cases/test_v3121_bios_auto_update.py`、`test_cases/test_v3121_mk_bringup_state.py`、`test_cases/test_v3121_ndr_and_jump_probes.py`（本机 SimFleet 与 NVOS 替身已覆盖全部三种 YAML 组合、卸载前后安全门、BMC 拦截与回退链；真实无 BMC 交换机分区卸载、重启期间主板 BIOS 自升级耗时与硬件固件读回必须在真机验证）。
- 适用平台：management-server + 无 BMC NVOS IB 交换机（如 Quantum-3 Q3400-RA；仅在具备控制台恢复能力与明确维护窗口的实验室/AIR 真机或获准新开局现场由 owner 或获授权人员执行，验证 AI 只读核对脱敏报告）。

### 风险与目标

- 要防止的故障：BIOS 已达标（`Actual FW >= bios.version`）仍误触发删镜像或重启（违反 `t100u` 铁律）；在含独立 BMC 的机型上误跑免包 `BIOS auto-update`；双分区占满导致 NVOS 拒绝启用 `BIOS auto-update` 或在清理镜像时误删 `current`、`next` 待启动槽位、在途安装槽位或卸载后未复验即盲目重启（`R3-04` / `FB6 W1` / `FB7 A1`）；SSH 超时或固件表读取失败被误判为“版本低于目标”触发刷写；重启后持久保留的 `nv set platform firmware BIOS auto-update enabled` 被 `compare_commands` 误判为配置漂移失败；OS 捆绑 BIOS 版本低于项目目标时缺少受控 `bios.file` 兜底或两步证据互相覆盖。
- 涉及的模块和状态边界：`tools/project_contract.py`（`switches[].ib.upgrade.packages.bios` 三种合法组合）、`infiniband/bringup/xdr-upgrade/upgrade.py`、`infiniband/bringup/xdr-upgrade/upgrade-component.sh`、`infiniband/bringup/xdr-upgrade/ibsw-check.sh`、`tools/ibsw_device.py`、`tools/ibsw_upgrade_{contract,schedule,component,observer,executor}.py`。严格限定于 `bios` 组件分支，绝不改变 `os`、`cpld` 或 `90-c2` ZTP 行为。
- 成功标准：已达标设备 100% 零写跳过；未达标无 BMC 设备按安全门精准处理双分区（单槽 `SKIP`、合法非运行槽 `UNINSTALL` 并复验清空、`next` 异槽或未知态立即 `HOLD`），启用 `BIOS auto-update enabled` 重启并等满 `NVUE_READY` + 30 秒稳定期后准确读回新 `Actual FW`；配置了 `bios.file` 且自升级后仍 `< version` 时平滑衔接独立包刷写且两步证据独立留存。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.21` 源码树的全量证明；隔离测试项目的 `01-global.yaml` 按需验证 `switches[].ib.upgrade.packages.bios` 支持的组合（① `auto_update: true` + `version`；② `file` + `version`；③ `auto_update: true` + `file` + `version`），若含 `file` 则 BIOS 包已置于 HTTP `package_dir` 并核对 SHA-256。
- 外部依赖：至少 1 台目标 OS 已在位（或随同轮先升到目标 OS）的无 BMC NVOS IB 交换机（如 Q3400-RA），带串口/带外电源恢复手段；如有含 `BMC` 行的交换机可做只读 `--plan` 负向核验。
- 所需权限：代码树属主 `<operator>` 执行 `upgrade.py`（或经 `bringup.py` 调用），获授权现场人员操作。
- 初始状态：执行前在目标交换机只读保存 `nv show system version`、`nv show system image`、`nv show platform firmware`、`nv show system health` 及 `nv config show -o commands | sha256sum`。

### 步骤

1. **前置拦截与 `Actual FW >= version` 短路只读/无损核验**：
   - 若现场有固件表含 `BMC` 行的测试设备，在隔离副本配 `auto_update: true` 运行 `upgrade.py --plan --devices <含BMC设备>`：确认计划阶段即明确报错拦截（`FB7 A2`：即使当前 BIOS 版本已 `>= target` 也先报 `plan.issues` 阻断，不误标 `AT_TARGET`）；
   - 对无 BMC 且当前 `BIOS Actual FW >= bios.version` 的设备运行 `upgrade.py --plan` 与获准 `--upgrade --bios-only`：确认直接判定 `UP_TO_DATE` 零写入跳过——不执行 `nv action uninstall system image force`、不改 `BIOS auto-update`、不重启。
2. **双槽位非运行镜像安全清理与 `BIOS auto-update enabled` 重启验证**：选用一台目标 OS 已在位、`BIOS Actual FW < bios.version` 且 `nv show system image` 双分区均有合法镜像（例如槽 1 `current next`、槽 2 为旧版合法非运行状态）的无 BMC 测试交换机，先跑 `upgrade.py --plan --devices <测试台>` 核对计划显示 `BIOS_AUTO` 步骤，再在获准窗口执行升级：
   - 核对执行日志与证据：事前记录双分区版本号 -> 执行 `nv action uninstall system image force` -> **卸载后立即复查 `nv show system image` 确认备用槽已清空且 `current`/`next` 分区未变（`FB7 A1`）** -> 执行写前配置备份 -> `nv set platform firmware BIOS auto-update enabled` -> `nv config apply -y` -> `nv config save` -> `nv action reboot system`；
   - 若测试前另一台设备处于单分区镜像（另一槽为 `empty` / `none`），确认其自动 `SKIP` 卸载直接进入 `BIOS auto-update enabled` 重启。
3. **重启后 30 秒稳定期、`compare_commands` 放行与可选 `bios.file` 顺序兜底验证**：
   - 重启恢复后，核对升级器等待新 `boot_id` 达成 `NVUE_READY` 并走完固定 30 秒稳定等待后读取 `nv show platform firmware` 的 `BIOS Actual FW`（动态匹配目标代号前缀，`BUG-10`）及配置对比：确认持久保留的 `nv set platform firmware BIOS auto-update enabled` 在 `compare_commands` 中被精确放行，不报配置差异；
   - 若重启后实读 `Actual FW >= bios.version`：确认该台直接 `PASS` 结束（即使同时配置了 `bios.file` 也不再刷独立包）；
   - 若目标 `bios.version` 高于当前 OS 内置自升级版本且同时配置了 `auto_update: true` + `file` + `version`（组合 ③）：确认重启实读 `< bios.version` 后自动衔接执行独立 `bios.file` 升级，且 `BIOS_AUTO` 与 `BIOS_FILE` 两步请求/回执/证据文件分开保存互不覆盖，金丝雀设备跑完全部所需步骤验证通过后才放行后续批次（`FB6 W2`）。

### 预期结果

- 正向结果：上述各场景严格按状态机收敛，最终 `nv show platform firmware` 中 `BIOS Actual FW >= bios.version`、系统健康与管理连通正常、`os` 与 `cpld` 分支行为零回归。
- 拒绝/失败结果：若执行前 `nv show system image` 中 `next` 指向非 `current` 分区、存在在途安装或分区状态无法识别，升级器必须在卸载前立即 `HOLD`/中止该单台并保留原始分区表证据，严禁盲删镜像；若卸载后复读发现目标槽未清空或 `current`/`next` 异常，立即停止该台，零 `enable`、零 `reboot`（`FB7 A1`）；SSH 超时或固件表查询失败按异常停机，绝不当作低版本触发卸载或兜底刷包。
- 不允许发生的副作用：误删运行中或待启动系统镜像；篡改 `os`/`cpld`/`90-c2` 配置逻辑；在重启前丢失设备侧配置备份。
- 需要保存的证据：脱敏后的运行前后 `nv show system image`、`nv show platform firmware`、`run-report.json`（含 `verification_timeline`、双槽卸载前后快照、两步独立证据摘要）、源码提交与包 SHA-256；严禁保存口令或私钥。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅在获准的实验室测试交换机（带串口控制台）上，若需验证 `next != current` 保护门，可只读观察或按厂商手册安全检验升级器在卸载前 `HOLD` 拒绝且零修改分区表；严禁在重启刷写 BIOS 过程中人为断电。
- 清理/回滚验证：升级达标后保留目标 BIOS 版本与持久化的 `BIOS auto-update enabled`（符合 NVOS 推荐态）；测试项目配置按快照复原。
- 重复执行与幂等性：达标后再次运行 `upgrade.py --plan` 或 `--upgrade` 命中第 1 步最高优先短路（`UP_TO_DATE`），零卸载、零配置写、零重启。

### 自动化状态

- [x] 已加入 `test_cases/test_v3121_bios_auto_update.py`、`test_cases/test_v3121_mk_bringup_state.py`、`test_cases/test_v3121_ndr_and_jump_probes.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-21-3A` 在 `R3-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-FABRICSTUDIO-SN-ZTP-001 — Fabric Studio 双网生成、硬件 SN ZTP 三态闭环与 FB9-J1/J2 双键/跨代防篡改真机验证

### 基本信息

- Case ID：`TC-REAL-V3122-FABRICSTUDIO-SN-ZTP-001`
- 名称：Fabric Studio（`spx_config` SPX + `site_network` ETH）离线双网配置生成与受管字段合并、基于交换机硬件 `SN` 的 ZTP Provision 三种身份组合（纯 `SN` / 纯 `MAC` / `MAC+SN` 强互验），以及 `FB9-J1/J2` 双填 `sn_exp_sn` 核对与下载期跨代 `yaml_sha256` 防篡改真机验证。
- 类型：real-environment / scenario / security-boundary。状态：**NOT RUN / REAL_ENV REQUIRED**。本卡仅登记验收条件，不授予真机写操作或重置权限。
- 对应需求或缺陷：`v3.1.22` `P1 / REQ1`（Fabric Studio 双引擎零修改接入、分网络 `import-configs/{eth,spx,ib,nvl}/`、`04-device-aliases.csv` `Generator Name`、`Y22-2` Loopback 替换、`R22-4` 异盐双向验密、独立 SPX bootstrap URL 与 `fabricstudio_web_url`）、`REQ25`（`tools/devices_csv.py` 扩展列）、`REQ24`（6 处卡点打通纯 SN ZTP）及 `FB9-J1/J2`（`sn_exp_sn == DEV_SN` 与 `<stem>.id` `yaml_sha256` + `release.id` 代次复核）。
- 自动化文件与测试方法：`test_cases/test_v3122_spx_dualhash.py`、`test_cases/test_v3122_ztp_sn_provision.py`、`test_cases/test_v3122_cli_unified.py`、`test_cases/test_v3122_fb8_hardening.py`（本机已完成双引擎合成生成、异盐验密、Apache `.id` 白名单、`ztp-bootstrap.sh` 模拟 EEPROM/NVOS 身份预检与跨代切包拦截单测；真实 Cumulus/NVOS 交换机 DHCP Option 61 / 动态池收敛与 `decode-syseeprom` 在现场核验）。
- 适用平台：management-server + Cumulus（ETH / 独立 SPX）交换机 + NVOS（IB / NVLink）交换机（仅在获准隔离实验室/AIR 真机或新开局窗口由 owner 或获授权人员执行，验证 AI 全程只读核验）。

### 风险与目标

- 要防止的故障：Fabric Studio 生成结果污染 `<project>/fabricstudio/` 原始输入或遗漏合并项目权威管理 IP/密码哈希/NTP；`external` 异盐外部 YAML 被篡改原字节或未经双向验密放行；同子网混跑异版本 ETH 与独立 SPX 且含纯 `sn` Cumulus 设备时拿租约无声卡死；双填 `MAC+SN` 录入错配时先误触发 `onie-install` 系统重装才发现身份不符；或 bootstrap 预检后、下载 YAML 期间管理端并发 `11-load` 切代导致跨代配置混刷（`FB9-J1/J2`）。
- 涉及的模块和状态边界：`ztp/tools/spx_integration.py`、`ztp/tools/spx_config/**`（零修改）、`tools/devices_csv.py`、`tools/device_identity.py`、`DAY0-Prepare/{01-a-setup,11-load,12-ztp-monitor}.py`、`infra/apache/boundary.py`、`ztp/config/{cumulus,nvos}/d-hostname2mac.py`、`ztp/config/isc-dhcp-server/c1-generate_dhcp.py`、`ztp/templates/ztp-bootstrap.sh`、`ztp/{manual-ztp,backup/yaml-collect}.py`。
- 成功标准：`fabricstudio` 与 `external` 选源精准生成并保持原输入零改动；纯 `SN` 设备（Cumulus 动态池拿临时 IP 收敛静态 `eth0_ip`、NVOS Option 61 `NVOS##<Product>##<SN>` 直发固定 IP）顺利拉取 `sn-<SN>.yaml` 完成 ZTP 且 `12-ztp-monitor.py` 达 `100% complete`；`MAC+SN` 错配或 `.id` `yaml_sha256`/代次不一致时在 `onie-install` 与任何 `nv config` 写入前零副作用阻断退出（`[ZTP] ERROR: IDENTITY_MISMATCH`）。

### 前置条件与输入

- Fixture / 项目输入：已取得绑定当前 `v3.1.22` 精确源码树的全量证明（`--check --require-full` 返回 `0`）；隔离测试项目含 `fabricstudio/spx.yaml`、`fabricstudio/eth-inventory.xlsx`、3 列 `04-device-aliases.csv`（含 `Generator Name`），以及 `02-devices_config.csv` 尾部扩展列 `sn` 覆盖纯 `SN`、纯 `MAC`、`MAC+SN` 三种测试行。
- 外部依赖：管理服务器 Apache / ISC-DHCP 可达，至少 1 台获准测试 Cumulus 交换机与 1 台 NVOS 交换机（带串口控制台回退）。
- 所需权限：授权现场人员持 `sudo` 运行管理端 `11-load.py`，验证方只读核对日志与回执。
- 初始状态：记录测试前 `<project>/fabricstudio/` 与 `import-configs/` 各文件 SHA-256，以及测试交换机 `decode-syseeprom`（`0x23`）或 `nv show platform` 真实硬件序列号与 `eth0` MAC。

### 步骤

1. **Fabric Studio 双网生成、Loopback 替换与异盐双向验密核验**：在隔离项目配置 `eth` / `spx` `yaml-file.source: fabricstudio`（及一组异盐 `source: external` 批次）执行 `01-a-setup.py --validate <project>` 与 `sudo python3 DAY0-Prepare/11-load.py --host-role=management-server --start-services DAY0-Prepare/<project>`：核对 `<project>/fabricstudio/` 与外部源目录 SHA-256 逐字节未变，生成配置已合并 `01-global.yaml` 账户/DNS/NTP 与 CSV `eth0`/`lo_ip`，`latest_yaml/` 同步产出 `sn-<SN_UPPER>.yaml` 与含 `yaml_sha256` 的 `.id` 侧车且 `curl` `GET /ztp/config/cumulus/latest_yaml/sn-<SN>.id` 返回 `200`（`POST` 返回 `403`/`405`）。
2. **纯 `SN` 与同款 `MAC+SN` 正向 ZTP 闭环核验**：对仅填写 `sn`（`eth0_mac` 留空）的测试 Cumulus 交换机（经 DHCP `range` 动态池）与 NVOS 交换机（经 Option 61 `NVOS##<Product>##<SN>`）触发 ZTP：核对设备侧 `read_local_serial_number()` 命中 `sn-<SN>.id/.yaml`、校验本地下载文件 `sha256sum == expected_yaml_sha256`（`FB9-J2`）后应用配置收敛至静态 `eth0_ip`，`12-ztp-monitor.py`、`yaml-collect.py` 与 `manual-ztp.py --dry-run` 均凭硬件 `SN` 核验通过并显示 `100% complete`。
3. **`MAC+SN` 错配拦截（`FB9-J1`）与跨代切包保护（`FB9-J2`）核验**：在获准隔离测试台上将 CSV 中该台的 `sn` 故意改为另一测试序列号重跑 `11-load.py` 后触发 bootstrap 预检：确认脚本在调用 `onie-install`、刷配置或重启**之前**立即输出 `[ZTP] ERROR: IDENTITY_MISMATCH` 并以退出码 `1` 停止（零镜像安装、零回落 `default_*.yaml`），`12-ztp-monitor.py` 高亮报告 `IDENTITY_MISMATCH`；在隔离环境模拟预检与下载之间执行一次切代 `11-load.py`，确认 `ztp-bootstrap.sh` 检测到 `release.id` / `yaml_sha256` 跨代后丢弃重检或零烧写安全退出。

### 预期结果

- 正向结果：双网配置、分流 bootstrap URL、可选 `index.html` Fabric Studio Web 入口及三种合法 `SN`/`MAC` 组合全链路收敛。
- 拒绝/失败结果：同生产子网混用异版本 ETH+SPX 且存在无 `eth0_mac` 的纯 `sn` Cumulus 设备时，`01-a-setup --validate` 与 `11-load.py` 直接在发布前报错拦截；任何 `.id` 缺失/`403`/超时、`sn_exp_sn != DEV_SN` 或 `yaml_sha256` 不符一律硬阻断，绝不滑落默认配置。
- 不允许发生的副作用：改写 `<project>/fabricstudio/` 或 `external` 原始输入文件；身份冲突时仍执行 `onie-install` 或覆盖现网运行配置；`.id` 侧车泄露除预期 `mac/sn`/代次/`yaml_sha256`/`apply_mode` 以外的敏感字段。
- 需要保存的证据：脱敏后的 `.id` 侧车 JSON、Apache `sn-<SN>.yaml` 访问日志、设备 `/var/lib/nvidia-ztp/logs/ztp-last-run.log`（含正向匹配与 `IDENTITY_MISMATCH` 零副作用日志）、`12-ztp-monitor` 报告摘要；严禁留存明文口令或真实客户密钥。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅在隔离测试项目执行上述第 3 步 `MAC+SN` 错配与切代验证，严禁在生产交换机注入错配序列号。
- 清理/回滚验证：验证结束后恢复测试台正确 `MAC+SN` 记录并重跑 `11-load.py` 收敛正常。
- 重复执行与幂等性：相同输入重复运行 `11-load.py` 生成等价 YAML 与 `.id` 摘要。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_spx_dualhash.py`、`test_cases/test_v3122_ztp_sn_provision.py`、`test_cases/test_v3122_fb8_hardening.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-22-4B` 在 `v22-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-BCM-HOST-MISWIRE-001 — REQ26 BCM 主机接口同步、交换机三类 Bond 反解与 REQ18 错线自动归因现场验证

### 基本信息

- Case ID：`TC-REAL-V3122-BCM-HOST-MISWIRE-001`
- 名称：`tools/bcm-device-sync.py` 在线 mTLS / 离线同步与 `helper-host-info-collect.py` 维护 8 列 `04-host-interfaces.csv`（首次 `timestamp` 幂等保时）、Cumulus 三类二层 `bond` 动态 FDB + 全局 ARP 反解，以及 `REQ18` 三类错线模式自动归因（`Fix_Group` + `Suggested_Action`）现场验证。
- 类型：real-environment / integration / topology-validation。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.22` `REQ26`（`04-host-interfaces.csv` 8 列幂等契约、五大输入统一 `report_provenance` 去重摘要、单口/跨机 LACP/同机多口 LACP 与静态 `mode: static` Bond 证据分离、OS 随机 `bond0` MAC 全局 ARP 二跳解析）与 `REQ18`（`Swap` / `Spare-Shift` / `Splitter-Flip` 错线归因）、`BUG-14`。
- 自动化文件与测试方法：`test_cases/test_v3122_miswire_attribution.py`、`test_cases/test_v3122_cli_unified.py`（本机已完成 7,046 条真实脱敏 BCM 样本幂等导入、三类 Bond FDB/ARP 反解与三类错线图匹配测试；现场验证真实 BCM mTLS API、无 LLDP 主机/BMC 口实测收敛与监控页渲染）。
- 适用平台：management-server + BCM 管理节点（可选）+ Cumulus Leaf / IB 交换机（prod 只读运行 `bcm-device-sync.py`、`helper-host-info-collect.py` 与监控分析，零交换机配置写入）。

### 风险与目标

- 要防止的故障：重跑 `bcm-device-sync.py` 无变化却刷新 `timestamp` 或覆盖人工维护的 `source=manual` 行；把跨叶 `extern_learn`、`permanent`/`self`/`local` FDB 条目或缺逐口独立证据的同机多口静态 Bond 误判为单根物理线 `Matching`；无 LLDP 的主机口在未补齐 CSV 前被误塞入 `Miswired_Links` 制造假错线工单；单边缺失证据不足时乱给对调换线指令。
- 涉及的模块和状态边界：`tools/bcm-device-sync.py`、`ethernet/monitor/helper-host-info-collect.py`、`tools/topology_miswire_attribution.py`、`tools/lldp-analyze-tool/{analyze_lldp,build_report}.py`、`tools/ibdiagnet-analyze-tool/**`、`ethernet/monitor/post-collect.py`、`monitor/generate-monitor-html.py`、`<project>/04-host-interfaces.csv`。
- 成功标准：`bcm-device-sync.py` 连续两次拉取未变设备时第二次零写盘（文件 `mtime` 与 SHA-256 恒定）且 100% 保留 `source=manual` 行；交换机下联无 LLDP 主机口（含单口/LACP/静态 Bond 与 BMC `rf0`）按四级证据精准落入 `Matching`/`Miswired`/`Undefined`；仅修改一行 `04-host-interfaces.csv` 时 `post-collect.py` 精确重算更新一次；双向确证的 `Swap`/`Spare-Shift`/`Splitter-Flip` 在 `.xlsx` 与 `monitor.html` 准确生成 `Fix_Group` 与 `Suggested_Action`。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.22` 全量证明；项目配置 `common.mgmt.bcm`（含 `0600` mTLS 证书密钥，或现场导出的 BCM JSON 文件）及存在真实服务器下联口（物理口 / MLAG LACP / 静态 Bond / 分光器）的采集归档。
- 外部依赖：BCM API 可达（在线模式）或计算/存储服务器 SSH 只读可达（`helper-host-info-collect.py` 辅助模式）。
- 所需权限：操作员 `<operator>` 权限运行同步与分析工具，验证 AI 只读核对脱敏摘要。
- 初始状态：若项目已有 `04-host-interfaces.csv`（含 `source=manual` 样本行），预先记录其 SHA-256、`mtime` 与行数。

### 步骤

1. **BCM 增量同步幂等性与 `helper-host-info-collect.py` 零副作用核验**：运行 `python3 -B tools/bcm-device-sync.py -p <project>` 生成或更新 `04-host-interfaces.csv`，记录其 `stat` `mtime` 与 SHA-256；在现场设备无变更时立即执行第二次 `bcm-device-sync.py -p <project> --json`，核对返回 `wrote_file=false`、`mtime` 与 SHA-256 完全不变且原 `source=manual` 行逐字保留；对非 BCM 服务器运行 `python3 -B ethernet/monitor/helper-host-info-collect.py --devices <host> -o /tmp/manual-hosts.csv`，确认仅写指定临时文件、绝不自动改写项目受管文件。
2. **三类 `bond` 反解与五大输入 `report_provenance` 联动核验**：触发一轮 `ethernet/monitor/post-collect.py`（或采集），核对验证 `.xlsx` 与 `monitor.html`：从 v3.1.26 起，无 LLDP 的 Up 口统一按本机 `swp` 或所属 `bond` 学到的动态 MAC 核验。抽取 static、LACP、LACP bypass 各一个样本，留存同轮 `ip -d link`、`/proc/net/bonding/*`、`bridge -j fdb show` 和 BCM 登记。单成员命中预期 MAC 或多成员聚合口明确学到目标接口独有 MAC 时应进入 `Loose_Matching_Links`，缺少 Partner MAC 或处于 churned 不阻断。仅有 Partner MAC、远端 `extern_learn` 或其他成员的 MAC 时保持 `Undefined`。物理口明确学到错误主机时进入 `Miswired`，留存 `Detail`，尚未录入 CSV 的无 LLDP 主机口归入 `Undefined_Links`；随后手工向 `04-host-interfaces.csv` 增补 1 条已知主机 MAC 并重跑 `post-collect.py`，确认 `report_provenance` 摘要变化驱动报告与页面精确刷新一次。
3. **`REQ18` 错线自动归因核验**：在含已知现场错线样本（或实验室可控对调口/插偏空口/Y 型分光尾纤反接样本）的 ETH 或 IB 验证报告中，检查 `Miswired_Links` 与 `Missing_Links` 末尾 `Fix_Group`、`Suggested_Action` 两列及监控页 Topology 异常表：确认双向唯一闭环样本给出明确对调/移回/仅换服务器侧分支尾纤指令，单边缺失样本仅给出保守核查提示。

### 预期结果

- 正向结果：主机边链路核验率提升、零假性 `Miswired` 刷屏，`.xlsx`（`Miswired_Links`/`Missing_Links` 18 列，`Matching_Links`/`Undefined_Links` 列布局不变）与 `monitor.html` 归因一致。
- 拒绝/失败结果：BCM 凭据权限不安全或表头非法时明确报错退出，不半写损坏 `04-host-interfaces.csv`。
- 不允许发生的副作用：`post-collect.py` 或 `analyze_lldp.py` 内部私自发起 BCM 网络请求阻塞采集；`helper-host-info-collect.py` 修改仓库或项目受管文件。
- 需要保存的证据：两次运行前后 `04-host-interfaces.csv` 的 `stat`/`sha256sum`、`--json` 脱敏统计、`latest-b.json` 的 `provenance_sha256` 变化记录及脱敏 `.xlsx` 归因行截图。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：不在生产交换机人为制造物理错线；仅使用现场自然错线样本或实验室测试口验证。
- 清理/回滚验证：清理 `/tmp/manual-hosts.csv` 临时文件；测试增补行按备份还原 `04-host-interfaces.csv`。
- 重复执行与幂等性：五大输入未变时重复运行 `post-collect.py` 与 `issue-tracker-sync.py` 命中同一 `provenance_sha256`，零重复重算或推送。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_miswire_attribution.py` 与 `test_cases/test_v3122_cli_unified.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-22-4B` 在 `v22-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-NVSW-MONITOR-OPTICAL-001 — 液冷 NVSW（N5500_LD）Switch Status 五合一、局部采集展示合并与光模块 Signal/Bad Signal 现场验证

### 基本信息

- Case ID：`TC-REAL-V3122-NVSW-MONITOR-OPTICAL-001`
- 名称：GB200 液冷 NVLink 交换机（`N5500_LD`）Switch Status 新指标（逐颗 `ASIC LID`、`Leaking` 漏液告警、`NMX-C/T`、`BMC`/`FPGA`/`ERoT` 在役固件、分类型选列、手工归类与 `Data Hall -> Pod/SU -> Row -> Rack` 自然排序）、`collector-cron.py --devices` 局部重采展示层增量合并，以及 Link Monitor 光功率 `Signal`（`H/N/L`）列与 `Bad Signal` 筛选按钮现场与浏览器核验。
- 类型：real-environment / scenario（NVSW 实机只读采集 + 桌面浏览器交互验证）。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.22` `P7 / P8`（含 `R22-5` 浏览器交互归现场卡）、`ARCH-B2` + `REQ16`（`monitor/collector-cron.py` `15s/10s` 取回、局部 `.tar.gz` 原始保真与页面展示层合并）、`REQ17`（光模块 `RX/TX Power` 阈值判定与 `Bad Signal` 按钮）。
- 自动化文件与测试方法：`test_cases/test_v3122_collector_cron.py`、`test_cases/test_v3122_monitor_5in1.py`（本机已完成 `nvsw.log` 实机文本解析、局部合并纯函数、光功率阈值分类与 Node JS 函数体校验；真实 `N5500_LD` SSH 探针采样与浏览器 `localStorage` 交互由本卡验收）。
- 适用平台：management-server + GB200 液冷 NVSW（`N5500_LD`）+ ETH/IB 交换机 + 桌面浏览器（全程只读采集与网页浏览，零设备配置改动）。

### 风险与目标

- 要防止的故障：无独立 PSU/Fan 的液冷 `N5500_LD` 被误判 PSU/Fan 故障；`nv show ib device` 中带空格的 `NVLink-5 switch` 或 `SYSTEM` 行错位、真实 `LID 0` 被当空值丢弃；漏液探头非 `ok` 未置红 `YES` / `NOT OK`；`FPGA` 与 `EROT-FPGA` 版本串列；`collector-cron.py --devices <subset>` 把未选中正常交换机冲成“消失”或用旧成功快照掩盖本轮选中但采集失败的离线机；未插线 Down 口被误判为光模块低光衰坏件。
- 涉及的模块和状态边界：`monitor/collector-cron.py`、`ethernet/monitor/sw-info.sh`（`NV_CMDS` 分支）、`monitor/issue-tracker/switch-status.py`、`monitor/generate-monitor-html.py`、`monitor/templates/{monitor_app.js,monitor_styles.css}`。
- 成功标准：`N5500_LD` 各新列与实机命令回显 100% 吻合、液冷机型 PSU/Fan `N/A` 健康正常；`--devices` 原始 `.tar.gz` 仅含当轮被采设备，而 `monitor.html` 完整保留未选中设备最近快照并如实显示本轮失败机；`Signal` 列颜色/Tooltip 与 `Bad Signal` 筛选按钮交互准确。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.22` 全量证明；已完成至少 1 轮全量三网采集的现场或实验室管理服务器（含 `type=nvl` 液冷 `N5500_LD` 交换机）。
- 外部依赖：管理服务器对目标交换机免密 SSH 只读可达，桌面浏览器可访问 `/monitor/monitor.html`。
- 所需权限：操作员 `<operator>` 运行只读采集，网页 `admin`/`nvis` 浏览核对。
- 初始状态：记录全量采集产出的最新 `.tar.gz` 成员列表与全网在线交换机台数。

### 步骤

1. **液冷 NVSW `Switch Status` 指标、分类型选列、手工归类与位置排序核验**：对 `N5500_LD` 执行一轮 `nvlink/monitor/cron.sh` 采集并在浏览器打开 `Switch Status`：
   - 对照实机 `nv show ib device`、`nv show platform environment leakage`、`nv show cluster apps running`、`nv show platform firmware`，核对页面 `ASIC LID` 展开详情、`Leaking`（全 `ok` 为绿 `NO`）、`NMX-C/T`（`Yes`/`No`/`—`）、`BMC`/`FPGA`/`ERoT` 三列（严格区分 `FPGA` 与 `EROT-FPGA`）及液冷 PSU/Fan `N/A` 不判故障；
   - 核对 `NVLINK SWITCHES` 按 `Data Hall -> Pod/SU -> Row -> Rack` 自然序分组（如 `Row 2` 排在 `Row 10` 前，缺层级跳级不建“未知”组）；分别调整 ETH/IB/NVL「显示列」菜单（验证 7 个公共固定列不可隐藏）并对“其他/未归类”设备执行本地手工归类与恢复自动，刷新浏览器确认 `localStorage` 持久化生效且后端 JSON 与饼图分母未变。
2. **`REQ16` `collector-cron.py --devices` 局部快速重采与展示层合并核验**：指定 1～2 台交换机运行 `python3 -B monitor/collector-cron.py --entry-path nvlink/monitor/cron.sh --scope prod --devices <单台或子集>`：核对触发后按 `15s` 首等 + `10s` 轮询快速取回，新生成的 `.tar.gz` 内 `tar -tzf` **仅含本次指定设备文件**（且 `collection.json` 标记 `subset: true`，未触发 `issue-tracker-sync.py`），刷新 `monitor.html` 确认其余未选中交换机仍保留上次有效状态与原采集时间戳、绝不消失。
3. **`REQ17` 光模块 `Signal` 列与 `Bad Signal` 筛选核验**：切到 `SPX Link` / `IB Link` / `NVLink` 页，核对 `Temp` 旁新增 `Signal` 列（正常为绿 `N`，超阈值为红 `H`/`L`/`H/L`，无模块为 `—`，未接线 Down 口不误标坏件），悬停单元格核对各通道 `RX/TX (dBm)` Tooltip；点击工具栏 `Bad Signal` 按钮，确认精准过滤出所有红色 `H`/`L`/`H/L` 异常光路并与其他筛选按钮及折叠状态解耦。

### 预期结果

- 正向结果：上述 NVSW 实机指标、浏览器选列/归类/分组、局部重采保真合并及光衰筛选全部准确无误。
- 拒绝/失败结果：若局部重采选中一台当前不可达设备，该台在页面必须如实更新为离线/失败，严禁被其旧成功快照掩盖；若任一漏液探头非 `ok`，`Leaking` 立即显红 `YES` 且整机健康置 `NOT OK`。
- 不允许发生的副作用：`sw-info.sh` 新增的 NVSW 命令被误跑在 ETH/IB 分支；局部采集污染原始 `.tar.gz` 或误关在线工单；手工归类改写服务端文件。
- 需要保存的证据：脱敏后的 `N5500_LD` 4 条实机命令输出与页面列对照表、局部 `.tar.gz` `collection.json` 与成员列表、浏览器 `Switch Status` 及 `Bad Signal` 筛选脱敏截图。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：不在真机模拟物理漏液；旧归档缺漏液节样本可只读验证显示「未采集」不误判故障。
- 清理/回滚验证：在浏览器恢复默认显示列与自动归类，运行一次全量采集恢复全网最新时间戳。
- 重复执行与幂等性：只读采集与页面生成幂等，可安全重复验证。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_collector_cron.py` 与 `test_cases/test_v3122_monitor_5in1.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-22-4B` 在 `v22-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-CABLETRACKER-V30-SYNC-001 — cabletracker-v3.0 + cre.json 在线 Google Sheet 三表无损增量同步与跨日归档保护现场验证

### 基本信息

- Case ID：`TC-REAL-V3122-CABLETRACKER-V30-SYNC-001`
- 名称：基于 `DAY0-Prepare/<project>/cre.json`（`0600`）与 `cabletracker-v3.0` 将本仓采集分析数据增量同步至在线 Google Sheet（`Tracker_template_v3.xlsx` 克隆测试表）仅三张目标表（`ETH&IB Switch`、`ETH Cabling`、`IB Cabling`）、保留公式与人工列、阻断局部采集误关单及跨 UTC 日归档竞态保护现场验证。
- 类型：real-environment / integration / external-service。状态：**NOT RUN / REAL_ENV REQUIRED**。严禁直接指向客户正式生产工单表做破坏性试验，必须先在独立克隆测试 Sheet 验证！
- 对应需求或缺陷：`v3.1.22` `P10 / REQ10`（严守只同步 3 张业务表铁律、`cre.json` + `google_proxy` 脱敏、`ETH&IB Switch` `NV1xxxx` 增量开关单与 `RU`/`Model` `VLOOKUP` 公式保留、`format_precheck.py` 末尾两列窄豁免）、`FB8/FB9-N7`（`latest-b.json` 严格布尔/整数回执门禁）及 `FB9-J8` / `FB8-N9`（UTC 零点 `-daily.tar.gz` 硬链接快照无竞态）。
- 自动化文件与测试方法：`test_cases/test_v3122_cabletracker_p10.py`、`test_cases/test_v3121_retention_168h.py`、`test_cases/test_v3122_cli_unified.py`（本机已完成假 Google Sheets API 全协议、公式列保护、未启用功能门禁拒绝与跨 UTC 日并发测试；真实 Google Sheets API 网络/代理连通与在线公式求值在克隆真表核验）。
- 适用平台：management-server + Google Sheets API（隔离测试副本 `Copy of Tracker_template_v3`）。

### 风险与目标

- 要防止的故障：同步脚本误触碰其余 12 张无关工作表或启用 `CVT_SUM`/`AI`/`Agent`/`BCM`；覆盖 `ETH&IB Switch` 第 5 列 `RU`、第 9 列 `Model` 的 `VLOOKUP` 公式或冲掉人工填写的 `Owner`/`Action Description`/`P-Status`/`Replacement *`/`Remark *`；`--devices` 局部采集触发 `close_missing_lldpq_cases` 把全网未采链路批量误置 `Closed`；代理账密或 `cre.json` 私钥泄露进日志或 Apache 目录；UTC 00:00 散包打入 `-daily.tar.gz` 导致后台 `post-collect.py` 读包报 `FileNotFoundError`。
- 涉及的模块和状态边界：`monitor/issue-tracker/{issue-tracker-sync,format_precheck,update-engine,switch-status}.py`、`monitor/issue-tracker/cabletracker/cabletracker_runner.py`（零修改）、`ethernet/monitor/post-collect.py`、`monitor/collector-cron.py`、`<project>/cre.json`。
- 成功标准：`format_precheck.py` 影子预检 `rc=0`；全量轮次仅更新 `ETH&IB Switch`、`ETH Cabling`（含 `LLDPQ_Import`）、`IB Cabling`（含 `CVT_Import_GMI`），`RU`/`Model` 公式与人工列 100% 完好，恢复健康的 `CVT` 行自动置 `Closed`；局部 `--devices` 或半失败轮次 100% 拒绝同步；日志零凭据泄露。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.22` 全量证明；一份从标准 `Tracker_template_v3.xlsx` 新建的隔离测试在线 Google Sheet；项目目录下放置权限为 `0600` 的普通单链接文件 `cre.json`（确认不在任何 Web 软链下且被 `git check-ignore` 忽略），`01-global.yaml` 配置 `common.mgmt.issue-tracker`（`status: enabled`、测试表 `spreadsheet_id`/URL 及现场所需 `google_proxy`）。
- 外部依赖：管理服务器直连或经 `google_proxy`（`http://` / `socks5h://`）访问 Google Sheets API；`~/.venvs/http/cabletracker` 已通过 `infra/deps.py` 就绪。
- 所需权限：操作员 `<operator>` 权限执行同步与核对。
- 初始状态：在测试在线表的 `ETH&IB Switch` 预填一行带 `VLOOKUP` 公式（`RU`/`Model`）及人工 `Owner`/`Remark` 的测试记录，并记录其余 12 张无关 Sheet 的表头与内容快照。

### 步骤

1. **权限、影子预检与 `--dry-run` 核验**：核对 `stat -c '%a %h' DAY0-Prepare/<project>/cre.json` 为 `600 1`；运行 `format_precheck.py` 与 `python3 -B monitor/issue-tracker/issue-tracker-sync.py -p <project> --dry-run`，确认双域影子门禁返回 `rc=0` 且日志对 `google_proxy` 口令（若有）完全脱敏。
2. **全量轮次三表增量同步、公式与人工列保护核验**：在完成一轮全量有效采集（`latest-b.json` 满足 `full_network_complete=true`、`subset=false`、`partial=false`、`failed_count=0`）后执行 `python3 -B monitor/issue-tracker/issue-tracker-sync.py -p <project>`：
   - 打开在线测试 Sheet 核对：`ETH Cabling`（含 `REQ18` `remediation_action`）与 `IB Cabling` 数据刷新；`ETH&IB Switch` 新异常设备分配递增 `NV1xxxx` 且 `Status=New`，第 5 列 `RU` 与第 9 列 `Model` 仍为原 `VLOOKUP` 公式（非静态文本覆盖），人工填写的 `Owner`/`Action Description`/`P-Status`/`Replacement *`/`Remark *` 逐字保留；当异常设备在下一轮全量采集恢复正常后再同步，对应 `CVT` 活跃行自动变为 `Status=Closed`；其余 12 张工作表零改动。
3. **局部采集硬隔离与相同摘要防重推核验**：运行一次 `collector-cron.py --devices <单台>` 局部采集后观察日志并手动试跑非强制同步：确认采集器与 `issue-tracker-sync.py` 均拦截局部子集轮次，在线测试表活跃工单数量与状态零变化；在全量输入未变时再次运行 `issue-tracker-sync.py`（不加 `--resync`），确认命中去重键直接跳过写表。

### 预期结果

- 正向结果：仅上述 3 张业务表与两张 `*_Import` 底表按契约精确增量同步，本机 `monitor.html` 保持自有独立渲染逻辑不变。
- 拒绝/失败结果：`cre.json` 权限非 `0600`/为软链、在线表被人工改坏受管表头、或 `latest-b.json` 非全量完整轮次时，同步器在写表前立即拒绝退出。
- 不允许发生的副作用：局部重采或单机超时把现网未采链路误关单；覆盖在线表公式或人工排障备注；日志打印 Service Account 私钥或代理密码。
- 需要保存的证据：脱敏后的 `post-collect.log` / 同步日志（含耗时与返回码，`FB8-N9`）、测试在线表 `ETH&IB Switch` 公式栏截图与前后状态对比；严禁保存 `cre.json` 内容。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：将测试副本 `cre.json` 临时改为 `0644` 运行 `issue-tracker-sync.py`，确认立即因权限不安全被拒，随后改回 `0600`。
- 清理/回滚验证：测试完成后将隔离项目 `issue-tracker.status` 置回期望值，清理或归档克隆测试 Sheet。
- 重复执行与幂等性：相同全量摘要重复运行（无 `--resync`）零 API 写操作；加 `--resync` 重推不产生重复 `NV1xxxx` 工单行。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_cabletracker_p10.py` 与 `test_cases/test_v3121_retention_168h.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-22-4B` 在 `v22-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-NVSW-BRINGUP-RELAY-NMX-001 — NVSW 初始化、单层 Rack 接力升级、nmx-setup.py 与 FB8/FB9-N1/N3 保护真机验证

### 基本信息

- Case ID：`TC-REAL-V3122-NVSW-BRINGUP-RELAY-NMX-001`
- 名称：GB200 NVLink 交换机（`N5500_LD`）`nvlink/bringup/initial-setup/initial-setup.py`、`nvlink/bringup/upgrade/upgrade.py`（`< 10G` `Intra-Rack` 单层 SCP 镜像接力、`CPLD1` 整组更新、`BMC`/`FPGA`/`ERoT` 只读台账与纯 `SN` 身份门禁）、独立 `nvlink/bringup/nmx-setup/nmx-setup.py` 机柜级 NMX-C/T 开局，以及 `FB8/FB9-N1` BIOS 卸载前槽位复读与 `FB8-N2/N3` 人工锁忙避让真机验证。
- 类型：real-environment / destructive / reboot。状态：**NOT RUN / REAL_ENV REQUIRED**。本卡仅定义真机验收条件，不授予真机刷写或重启权限。
- 对应需求或缺陷：`v3.1.22` `P11`（NVSW 5 处实机命令差异、`p2p.xlsx` `Intra-Rack` 工作表、`Y22-3` 单层首跳接力、`nmx-setup.py` 与 `helper-info-collect` `acp*` 口适配）、`REQ24` 卡点 6（纯 `SN` 升级门禁）、`BUG-15`（自定义 `--eth-user` 跳板 `known_hosts`）、`FB8/FB9-N1`（4 字段 `UNINSTALL_APPROVED` 卸载前无条件重读 `nv show system image`）、`FB8-N2/N3`（预检异常阻断与 `.manual-operation-locks` `deferred` 避让）及 `FB8/FB9-N4`（专属报告绑定）。
- 自动化文件与测试方法：`test_cases/test_v3122_p2p_intra_rack.py`、`test_cases/test_v3122_nvsw_bringup_relay.py`、`test_cases/test_v3122_nmx_setup.py`、`test_cases/test_v3122_fb8_hardening.py`（本机已完成 NVSW 命令渲染、单层 Rack 接力回退、NMX 选主与 BIOS/人工锁防护模拟测试；真实 `N5500_LD` 镜像安装、CPLD 回读与 NMX 控制面收敛在真机验收）。
- 适用平台：management-server + GB200 NVLink 交换机（`N5500_LD`）+ 可选无 BMC IB 交换机（仅在获准维护窗口由 owner 或获授权现场人员执行，验证 AI 全程只读核验）。

### 风险与目标

- 要防止的故障：NVSW 被错发 IB 的 `eth0 ipv4/ipv6`、`nv action fetch system image files ...` 或双 `.vme` CPLD 命令；`< 10G` 出口混入 `@unknown` 组或二级动态晋升失控；整机柜误启两个 NMX-Controller 造成控制面双主冲突；`BIOS_AUTO` 许可签发后槽位/版本漂移仍盲删镜像（`FB8/FB9-N1`）；`manual-ztp.py` 正在操作某台交换机时 `bringup.py` 强行并发派发同一台子进程（`FB8-N3`）。
- 涉及的模块和状态边界：`nvlink/bringup/initial-setup/initial-setup.py`、`nvlink/bringup/upgrade/upgrade.py`、`nvlink/bringup/nmx-setup/nmx-setup.py`、`infiniband/bringup/{bringup.py,xdr-upgrade/upgrade-component.sh}`、`tools/ibsw_{device,upgrade_contract,upgrade_schedule,upgrade_executor}.py`、`tools/bringup_family_ibsw.py`、`ztp/tools/p2p_standardize.py`、`tools/helper-info-collect.{py,sh}`。
- 成功标准：NVSW 初始化与升级严格使用 NVOS 25.02+ 命令语法，`readonly-firmware.json` 只读记录 `BMC`/`FPGA`/`ERoT`（零主动刷写），`< 10G` 按 `<rack_id>@<oob_short_key>` 单层首跳 1 拖 8 SCP 接力（首跳不可用自动回退服务器直发）；`nmx-setup.py` 全机柜只读探测后唯一启用或复用首台 `fm_config` 并核验 `nmx-controller` 达 `CONTROL_PLANE_STATE_CONFIGURED` 及 `nmx-telemetry` `ok`；`FB8/FB9-N1` 与 `FB8-N3` 零误操作生效。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.22` 全量证明；项目含 `nvsw.csv`、`switches[].nvl.upgrade`（NVOS/BIOS/CPLD 包已就位并校验 SHA-256）及含可选 `Intra-Rack` 表的 `p2p.xlsx`。
- 外部依赖：至少 1 个获准测试 NVLink 交换机机柜（或实验室单台 `N5500_LD`），具备带外控制台恢复手段。
- 所需权限：操作员 `<operator>` 权限运行，获授权现场人员输入凭据。
- 初始状态：执行前只读保存各目标 NVSW 的 `nv show system image`、`nv show platform firmware`、`nv show cluster` / `nv show cluster apps running` 及 `eth0` 配置快照。

### 步骤

1. **NVSW `initial-setup`、`helper-info-collect` 与单层 Rack 接力 `upgrade` 核验**：
   - 先运行 `python3 -B tools/helper-info-collect.py --device-type nvl --devices <测试NVSW>`，确认无 `nv show nvlink device/port` 报错且 `acp*` 物理口通过 `link phy-detail` 与 `link counters` 正常采集；
   - 运行 `python3 -B nvlink/bringup/initial-setup/initial-setup.py --project-dir DAY0-Prepare/<project> --devices <测试NVSW> --plan`（若经非 `cumulus` 跳板用户加 `--eth-user <user>` 核验 `BUG-15` `known_hosts` 路径），核对管理口使用 `ip address`/`gateway` 树；
   - 运行 `python3 -B nvlink/bringup/upgrade/upgrade.py --project-dir DAY0-Prepare/<project> --devices <测试Rack> --plan`（及获准窗口 `--upgrade`）：核对纯 `SN` 设备通过 `nv show platform` 序列号门禁，`< 10G` 环境下同 Rack 首台拉包校验后其余设备从首跳 SCP 拉取（`--relay-fanout 8`、无二级晋升，缺 `Intra-Rack` 或首跳失败回退管理端 HTTP），镜像执行无 `files` 关键字的 `nv action fetch system image <URL>` -> `install system image files <NAME> reboot no`，CPLD 走单入口 `CPLD1` 并回读 `CPLD1..3`，BIOS 升级后核对是否联动 `ERoT`，同时产出 `readonly-firmware.json` 只读记录 `BMC`/`FPGA`/`ERoT`。
2. **独立 `nmx-setup.py` 机柜预检、复用与首主收敛核验**：运行 `python3 -B nvlink/bringup/nmx-setup/nmx-setup.py -p <project> --devices <同Rack任一或全部NVSW> --plan`（确认 `--plan` 零写且扫描整 Rack 全部 `type=nvl` 设备）；在获准窗口对未启用机柜执行 `--apply`，核对仅物理首台配置 `fm_config` 且 `nmx-controller` 收敛至 `ok` + `CONTROL_PLANE_STATE_CONFIGURED`、`nmx-telemetry` 达 `ok`；再次运行 `--plan` / `--apply` 确认识别唯一现有 leader 零写复用。
3. **`FB8/FB9-N1` BIOS 槽位复读与 `FB8-N3` 人工锁忙避让核验**：在隔离实验室测试台上，验证 `upgrade-component.sh` 执行 `BIOS_AUTO` 卸载前无条件重读 `nv show system image`（备用槽已空时安全跳过卸载，运行槽/版本相对 4 字段许可发生漂移时立即零卸载、零重启退出）；另在一终端持某台测试交换机的 `manual-ztp.py` 操作锁期间运行 `bringup.py --apply`，确认该锁忙设备被标为 `deferred` 避让（零并发子进程冲突），锁释放后重跑正常完成。

### 预期结果

- 正向结果：NVSW 开局、单层接力升级、只读固件台账与 NMX 控制面一步收敛，重复运行 `--plan` 全达标零改动。
- 拒绝/失败结果：同 Rack 发现 `>= 2` 台已启用 NMX leader 或管理网确定了 OOB 链路但现场核线失败时，如实报错停止，绝不盲猜覆盖或伪装缺表改直连。
- 不允许发生的副作用：主动刷写 `BMC`/`FPGA`/`ERoT`；`--plan` 或取消确认时改写正式 `device-state.json`（`FB8-N2`）；重跑串用历史升级报告（`FB8/FB9-N4`）。
- 需要保存的证据：脱敏后的 `plan` 输出、`run-report.json`、`readonly-firmware.json`、`nmx-setup` `--json` 前后集群状态与 `deferred` 避让记录。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅通过持只读/dry-run 人工锁验证 `FB8-N3` `deferred` 避让，严禁在 CPLD/BIOS 刷写重启期间断电。
- 清理/回滚验证：释放测试锁，保留升级与 NMX 运行报告。
- 重复执行与幂等性：已达标 NVSW 与已配置 NMX 机柜重复运行 `--plan` / `--apply` 零配置写入、零重启。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_p2p_intra_rack.py`、`test_cases/test_v3122_nvsw_bringup_relay.py`、`test_cases/test_v3122_nmx_setup.py`、`test_cases/test_v3122_fb8_hardening.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-22-4B` 在 `v22-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-HOTFIX-DOCTOR-DOWNLOAD-001 — Native hotfix.py 热修与在途保护、http-doctor.py 全局体检及 tar-for-download.py --stop-services 现场验证

### 基本信息

- Case ID：`TC-REAL-V3122-HOTFIX-DOCTOR-DOWNLOAD-001`
- 名称：Native 管理服务器单入口 `tools/hotfix.py`（备份原子替换、`ACTIVE_REQUEST_STATES` 请求队列在途保护与 `FB9-J3` 回滚校验）、`tools/http-doctor.py` 一屏只读全局体检（含离线 `--wheelhouse` 依赖核验），以及 root / 非 root `tools/tar-for-download.py [--stop-services]` 三大层全景备份与结项静止封存现场验证。
- 类型：real-environment / scenario / operations。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.22` `P5 / REQ5`（`R22-1` 极简热修与队列保护）、`REQ13`（`http-doctor.py`）、`REQ15`（`infra/deps.py --wheelhouse` + `BUG-16` 离线 `libcrypt.so.1`）、`REQ22-B` + `REQ27`（退役 `finish-project` 并入 `tar-for-download.py --stop-services` + `archive-manifest.json`）及 `FB9-J3/J4/J5/J6`。
- 自动化文件与测试方法：`test_cases/test_v3122_hotfix_doctor_download.py`、`test_cases/test_v3122_offline_wheelhouse.py`、`test_cases/test_v3122_legacy_retire.py`、`test_cases/test_v3122_fb8_hardening.py`（本机已完成四类消费者分流、队列忙延迟重启、回滚校验、容量/切项目/无 `.git` 快照测试；真实 Ubuntu `systemctl restart`、`journalctl` 与多权限日志读取在管理机验证）。
- 适用平台：management-server（Ubuntu 22.04 AIR 或 Ubuntu 24.04 prod Native/systemd 管理服务器；`--stop-services` 仅在 AIR 隔离管理机或正式结项停服窗口执行）。

### 风险与目标

- 要防止的故障：`hotfix.py` 靠同名盲猜路径、在 `manual-ztp-worker` / `switch-collection-worker` 有排队或在途请求时强行 `systemctl restart` 清空队列，或替换异常回滚未校验原字节即伪报 `"rolled_back"`（`FB9-J3`）；`http-doctor.py` 对无权限项假报正常或漏报持续采集 `stopped`/锁占用 PID；`tar-for-download.py --stop-services` 在确认窗口项目被切换（`FB9-J4`）或外链大文件磁盘空间不足（`FB9-J5`）时先误停服务，或在无 `.git` 部署树漏采 Linux 服务快照（`FB9-J6`）。
- 涉及的模块和状态边界：`tools/hotfix.py`、`tools/http-doctor.py`、`tools/tar-for-download.py`、`tools/import-from-download.py`、`DAY0-Prepare/13-unload.py`、`infra/deps.py`、`tools/password-update.py`。
- 成功标准：`hotfix.py` 准确分四类报告“文件已替换 / 等待重启 / 已重启 / 已验证生效”且绝不清空请求队列；`http-doctor.py [--json]` 1 秒准确呈现全局态势；`tar-for-download.py`（root 与非 root 热备，及授权 `--stop-services` 停服封存）产出的 `0600` 归档完整包含三大层与 `archive-manifest.json`，并经 `import-from-download.py --review-only` SHA-256 校验通过。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.22` 全量证明；已完成 Native `11-load.py` 部署的 Ubuntu 管理服务器（可选准备本地离线 Wheelhouse 目录验证 `infra/deps.py install --wheelhouse <dir>`）。
- 外部依赖：Ubuntu `systemd`（`apache2`、`isc-dhcp-server`、受管 worker units）、`journalctl`。
- 所需权限：`<operator>` 普通权限（测只读 `http-doctor.py` 与非 root 在线热备）及 `sudo` 权限（测 `hotfix.py`、root 完整日志热备与隔离机 `--stop-services`）。
- 初始状态：记录热修前目标脚本 SHA-256、worker PID/队列文件 SHA-256 及磁盘剩余空间 `df -BM`。

### 步骤

1. **`http-doctor.py` 只读全局体检与离线 Wheelhouse 核验**：分别以普通用户与 `sudo` 运行 `python3 -B tools/http-doctor.py` 及 `--json`：核对活动部署根、激活项目与上次 `11-load` 回执漂移判定、旧 `/var/www/html` 与 `finish-pending.json` 残留检查、Apache/DHCP/3 个 worker 存活与持续采集 `stopped` 提示、持锁进程 `PID`/命令行/时长（可在另一终端短持锁观测）及双 Python venv 健康度（无权限项显式标 `UNKNOWN`）；如有离线环境同步验证 `python3 -B infra/deps.py install --target venv-cabletracker --wheelhouse <dir>` 零公网请求成功。
2. **`hotfix.py` 备份替换、四类消费者提示与在途队列保护核验**：在 AIR 隔离管理机准备一份注释微调的受管第 1 类脚本（如 `generate-monitor-html.py`）与第 2 类常驻脚本（如 `manual-ztp-worker.py`）副本，运行 `sudo python3 -B tools/hotfix.py <副本> -p <project>`：
   - 核对预检打印完整目标路径与消费者类别，确认后在 `<受管私有状态根>/hotfix-backup/<YYYYMMDD_HHMMSS>/` 生成原文件备份与事件日志；
   - 验证队列空闲时询问 `[y/N]` 执行 `systemctl restart` 后请求队列文件原样保留且新进程生效；验证存在排队/在途状态（`ACTIVE_REQUEST_STATES`）时默认延迟重启，分开报告“文件已替换 / 等待重启”。
3. **root / 非 root 在线热备与 `--stop-services` 结项封存核验**：
   - 先以非 root `<operator>` 运行在线热备 `python3 -B tools/tar-for-download.py -p <project> -o /tmp/nonroot-hot.tar.gz`，确认正常产出 `0600` 包并将无读权限的系统日志记入 `collection-notes.json` 不崩溃；
   - 再以 `sudo` 运行在线热备（不停任何服务），以及在 AIR 隔离机结项窗口运行 `sudo python3 -B tools/tar-for-download.py -p <project> --stop-services -o /tmp/stop-final.tar.gz`：核对父进程全程持 `deployment_lock` 调用 `13-unload.py --stop-only` 停服后打包，包内含完整 `DAY0-Prepare/<project>/`（含凭据与外链物化 `symlink-manifest.json`）、`runtime-tree/`、`service-snapshot/`（即使部署目录无 `.git` 亦正常采集服务快照并标 `git_head: unknown`，`FB9-J6`）及 `archive-manifest.json`（`"services_stopped_before_archive": true`）；将归档传至工作站运行 `python3 -B tools/import-from-download.py <archive> --review-only` 校验全部成员 SHA-256 通过。

### 预期结果

- 正向结果：日常诊断、应急微修与全景备份/结项封存全闭环畅通，彻底替代旧 `sync-code` / `finish-project`。
- 拒绝/失败结果：对软链接或树外路径调用 `hotfix.py` 立即拒收；`--stop-services` 在非激活项目、确认期间项目/inode 变化（`FB9-J4`）或计入外链目标大小后剩余空间不足（`FB9-J5`）时，在调用 `13-unload` 停服**之前**零副作用拒绝退出；`import-from-download.py` 检测到包内任意成员字节篡改立即拒导。
- 不允许发生的副作用：热修清空 worker 请求队列；在线默认 `tar-for-download.py`（未加 `--stop-services`）中断任何线上服务；归档权限宽于 `0600`。
- 需要保存的证据：`http-doctor.py --json` 脱敏输出、`hotfix-backup` 事件日志摘要、热备与停服包的 `archive-manifest.json`（脱敏项目名）及 `import-from-download.py --review-only` 校验回执。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：在 AIR 隔离机用备份目录原文件跑一次 `hotfix.py` 恢复原字节，并重跑 `11-load.py --host-role=management-server --start-services` 恢复 `--stop-services` 停止的服务。
- 清理/回滚验证：清理 `/tmp/*.tar.gz` 测试归档（含敏感凭据副本），确认 `http-doctor.py` 返回全绿。
- 重复执行与幂等性：`http-doctor.py` 纯只读任意次幂等；在线热备任意次执行零服务抖动。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_hotfix_doctor_download.py`、`test_cases/test_v3122_offline_wheelhouse.py`、`test_cases/test_v3122_legacy_retire.py`、`test_cases/test_v3122_fb8_hardening.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [ ] 已纳入全量 discovery（由 `WT-22-4B` 在 `v22-Close` 统一合入 `script_test_manifest.json` 与 `full_shard_plan.json`）
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001 — Ubuntu 24.04 linux/amd64 通用 Docker 容器 host-tools/deploy.sh 双路径只读挂载、FB10 K4～K9 加固与宿主回执现场验证

### 基本信息

- Case ID：`TC-REAL-V3122-GENERIC-DOCKER-DEPLOY-001`
- 名称：Linux Ubuntu 24.04 `linux/amd64` 通用 Docker 镜像无缓存构建（`passlib` 版本锁定）、`host-tools/deploy.sh` 九子命令生命周期、`image`/`firmware` 双路径内核级 `:ro` 只读挂载实测、`FB10` `K4`～`K9` 全链路加固（冷启动 `STARTING` 轮询、`runtime-env.json` 参数跨重启保持、`apache2` 故障检出、`deploy.lock` 并发互斥与 TTY 确认、停服前预检、镜像 `sha256:` 绑定）、动态 `infra/apache/boundary.py` 边界、20 行宿主 `docker-load-receipt.json` 回执及宿主服务隔离现场验证。
- 类型：real-environment / integration / container-runtime。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.22` `P2 / REQ2`、`P4 / REQ4 Docker`（`R22-3` 宿主侧 20 行极简 `docker-load-receipt.json` 回执）、`REQ23` CLI 统一，以及 `v3.1.23` `FB10-CORE` `K4`～`K9` 容器运行态与部署安全加固。
- 自动化文件与测试方法：`test_cases/test_v3122_generic_docker_deploy.py`、`test_cases/test_v3123_fb10_docker_bootstrap.py`、`test_cases/test_v3122_legacy_retire.py`、`test_cases/test_all_script_entrypoints.py`（本机已完成 `Dockerfile` `/bin/sh` `passlib` 提取求值、父进程持锁与 PTY 确认、`expected_services` 故障检出、`runtime-env.json` 跨重启保持与停服前预检测试；真实 Linux 内核 bind-mount `:ro` 只读拦截与 rootful Docker Supervisor 运行态在 Linux 主机验证）。
- 适用平台：management-server（具备 rootful Linux Docker 的隔离 Ubuntu 24.04 `amd64` VM 或主机；宿主原生 `apache2` / `isc-dhcp-server` 保持未占用 ZTP 监听端口）。

### 风险与目标

- 要防止的故障：`Dockerfile` 单引号转义缺陷导致无缓存构建提取 `passlib` 失败（`K4`）；`deploy.sh` `exec` 丢失 `deploy.lock` 或吞掉原终端 `stdin` 交互确认（`K5`）；`apache2=FATAL` 时健康检查仅看存活进程误判健康（`K6`）；`archive --stop-services` 未检查宿主输出路径/空间先误停服务或停止失败伪报全停（`K7`）；`load` 指定的 `air` 与 `17s` 间隔在 `restart` 后退回默认 `prod`/`30s`（`K8`）；缺清单、清单含多条矛盾 `# image-id:` 声明或镜像 ID 不符即停掉旧容器（`K9` / `FB13-L5`）；卸载纯监控项目（`dhcp-server.status=disabled`）时误向宿主机或运行态后端发起停止外部活动 DHCP 服务的指令（`FB13-M1`）；通过 `/srv/http-ztp/DAY0-Prepare/<project>/{image,firmware}` 写穿只读挂载或污染宿主 `/etc/hosts`。
- 涉及的模块和状态边界：`Dockerfile`、`.dockerignore`、`docker/{entrypoint.py,healthcheck.py,supervisord.conf,logrotate-http-ztp.conf,rsyslog-dhcp.conf}`、`host-tools/deploy.sh`、`/var/lib/http-ztp/runtime-env.json`、`infra/apache/boundary.py`、`DAY0-Prepare/{11-load,13-unload}.py`、`tools/tar-for-download.py`、`~/.local/state/http-ztp/docker-load-receipt.json`。
- 成功标准：`--no-cache` 镜像构建与 `passlib` 锁定校验通过；正式交付 `SHA256SUMS`（`--require-manifest` 门禁准则 / 唯一无冲突 `# image-id: sha256:...`）与本地构建双模式均在动旧容器前绑定精确 `sha256:` ID；四处挂载路径写尝试均报 `Read-only file system`；冷启动 `STARTING -> RUNNING` 收敛、`air` + `17s` 跨 `restart` 保持、`apache2` 停止立即判不健康、`deploy.lock` 互斥、`archive --stop-services` 停服前预检以及纯监控（`dhcp-server.status=disabled`）执行 `13-unload.py` 时宿主外部活动 DHCP 零受扰并保持运行逐项成立。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.23` 全量证明；Linux Docker 主机上的代码树（含生成的根目录 `SHA256SUMS`）及操作员 `<operator>` 属主的隔离测试项目目录（故意先不创建空 `image/`、`firmware/` 子目录以验证自动补齐）。
- 外部依赖：Ubuntu 24.04 `amd64` rootful Docker Engine，测试接口已配置项目声明的 Service IP（如 `192.0.2.10`）。
- 所需权限：宿主非 root 操作员 `<operator>` 经 `sudo` 或 Docker 权限执行。
- 初始状态：记录启动前宿主机 `/etc/hosts` 的 SHA-256、`docker ps -a` 预存无关容器列表及宿主 `systemctl is-active apache2 isc-dhcp-server` 状态。

### 步骤

1. **`K4` + `K9` 无缓存镜像构建、`passlib` 提取核验、精确镜像 ID 绑定与双路径 `:ro` 实测**：
   - 执行 `docker build --no-cache --platform=linux/amd64 -t http-ztp:ubuntu-24.04 .`，运行 `docker run --rm http-ztp:ubuntu-24.04 /opt/http-ztp/venv/bin/python -c "import passlib; print(passlib.__version__)"` 确认版本号与 `infra/dependencies.json` 一致且非空（`K4`）；
   - 验证正式交付与本地构建边界（`K9`）：核验根目录 `sha256sum -c SHA256SUMS` 及 `# image-id: sha256:<64hex>`（或 `HTTP_ZTP_EXPECTED_IMAGE_ID` / `--require-manifest` 正式交付门禁准则：当预期镜像 `sha256:` 不匹配或清单校验失败时在停止旧实例前直接拒绝）；随后执行 `./host-tools/deploy.sh up --project-dir /path/to/<project> --deployment-scope air --no-upgrade`，核对 `docker inspect` 容器绑定同一精确 `sha256:` 镜像 ID 且自动补齐 `<project>/{image,firmware}`；
   - 在容器内实测四条挂载路径写保护：`for p in /srv/http-ztp/image /srv/http-ztp/firmware /srv/http-ztp/DAY0-Prepare/<project>/image /srv/http-ztp/DAY0-Prepare/<project>/firmware; do docker exec http-ztp sh -c "touch $p/.ro-probe" && exit 1 || true; done`，确认四处均报 `Read-only file system` 拒绝写入，而 `/srv/http-ztp/DAY0-Prepare/<project>/99-output-ztp` 可正常读写。
2. **`K6` + `K8` 冷启动 `STARTING` 轮询、`air` + `17s` 跨 `restart` 持久化与 `apache2` 故障检出核验**：
   - 执行 `./host-tools/deploy.sh load --deployment-scope air --ztp-monitor-scope air --monitor-interval 17 --no-upgrade --start-services --start-ztp-monitor`：确认冷启动 `STARTING -> RUNNING` 有界轮询收敛后返回 `0`，宿主生成 `0600` `~/.local/state/http-ztp/docker-load-receipt.json`，容器内 `/var/lib/http-ztp/runtime-env.json`（`0600`）记录 `worker_scope="air"` 与 `ztp_monitor_interval=17`；
   - 执行 `./host-tools/deploy.sh restart`，重启后检查容器内 `ps -ef` 与 `./host-tools/deploy.sh health --require-active`，确认 Supervisor 拉起的 `ztp-monitor`、`switch-collection`、`manual-ztp` 仍携带 `air` 与 `17s` 参数运行（`K8`）；
   - 在隔离容器内临时执行 `docker exec http-ztp supervisorctl stop apache2`，运行 `./host-tools/deploy.sh health --require-active` 确认依据 `expected_services` 立即返回非零失败（`K6`），随后 `supervisorctl start apache2` 恢复健康；用 `curl` 验证 `/ztp/ztp.json` 返回 `200`、敏感源码/CSV 返回 `403`。
3. **`K5` + `K7` 并发 `deploy.lock` 互斥、真实 TTY `stdin` 确认与 `archive --stop-services` 停服前预检核验**：
   - 双终端并发测试（`K5`）：终端 A 持锁执行长耗时子命令期间，终端 B 并发调用 `./host-tools/deploy.sh status` 之外的写子命令，确认父进程全程持有 `(DOCKER_HOST, CONTAINER_NAME)` 独占锁 `deploy.lock` 立即互斥；在真实 TTY 终端不加 `-y` 运行 `archive --stop-services` / `unload`，验证正常读取原终端 `stdin` 输入 `n` 零副作用取消，输入 `y` 前后复核容器 ID 与挂载项目未变；
   - 停服前预检测试（`K7`）：先构造一个普通文件 `/tmp/not-a-dir` 并执行 `./host-tools/deploy.sh archive --stop-services -y -o /tmp/not-a-dir/out.tar.gz`，确认在触发 `stop-control-services` 停服**之前**即报错退出且容器内 Apache/worker 全程保持 `RUNNING`；再指定合法输出路径分别执行在线热备与 `--stop-services -y` 静止封存，确认 `0600` 归档流式写入 `archive-manifest.json`（`services_stopped_before_archive` 分别为 `false` 与验证全停后的 `true`）；
   - 执行 `./host-tools/deploy.sh unload --expect-project <project> --yes` 与 `./host-tools/deploy.sh down --yes`：核对宿主机 `/etc/hosts` SHA-256、预存无关容器及宿主 `<project>` 源数据 100% 完好未变；
   - **`FB13-M1` 纯监控模式（`dhcp-server.status=disabled`）与宿主活动外部 DHCP 共存卸载验证**：在运行着独立外部 DHCP 服务的测试主机上（分别覆盖 Native `sudo python3 -B DAY0-Prepare/13-unload.py --expect-project <pure-mon-project> -y` 与容器 `deploy.sh unload`），加载并卸载 `01-global.yaml` 设 `dhcp-server.status: disabled` 且 `ztp.status: disabled` 的纯监控项目：记录卸载前后外部 `isc-dhcp-server`（或独立 DHCP 守护进程）的 `MainPID`、`ActiveEnterTimestamp` 与 `/etc/dhcp/dhcpd.conf` SHA-256，确认 `13-unload.py` 仅停止本项目持有的受管 HTTP/监控组件，**未向活动外部 DHCP 发出 `stop` 指令、未删除外部 DHCP 配置/租约文件，且外部 DHCP 服务全程保持 `active (running)` 不中断**；同时核验 `SHA256SUMS` 含先 `B` 后 `A` 或先 `A` 后 `B` 双 `# image-id:` 冲突声明时，`./host-tools/deploy.sh up --project-dir ... --require-manifest` 在触碰旧容器前一律非零拒绝（`FB13-L5`）。

### 预期结果

- 正向结果：九个标准子命令与 `FB10` `K4`～`K9` 全链路闭环通过，双路径 `:ro` 内核只读保护、`runtime-env.json` 跨重启保持、`expected_services` 健康门禁与宿主 `0600` 回执逐项成立。
- 拒绝/失败结果：`SHA256SUMS` 或预期镜像 `sha256:` 不匹配、项目目录 UID 与发起操作员不一致、`apache2` 处于 `FATAL`/`STOPPED`、`-o` 父路径非法/宿主空间不足、或误传退役参数（`--type`/`--force`/`-v`）时，`deploy.sh` 立即在破坏性动作前失败退出。
- 不允许发生的副作用：经项目子目录写穿 `image/` 或 `firmware/`；停服前预检失败却误停容器服务；`restart` 后 worker 丢失 `air`/`17s` 作用域；容器改写宿主机 `/etc/hosts` 或干扰其他容器。
- 需要保存的证据：`--no-cache` 构建与 `passlib` 版本输出、镜像完整 `sha256:` ID、`docker inspect http-ztp` Mounts JSON、4 处 `Read-only file system` 输出、`/var/lib/http-ztp/runtime-env.json` 与重启后 `ps` 参数、`apache2` 停止时 `health --require-active` 失败回执、停服前预检拦截回执、脱敏 `docker-load-receipt.json` 及前后宿主机 `/etc/hosts` SHA-256。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：覆盖 `supervisorctl stop apache2` 故障检出、`/tmp/not-a-dir/out.tar.gz` 停服前预检拦截、双终端 `deploy.lock` 并发竞争及错误 `--expect-project wrong-name` 拒绝测试。
- 清理/回滚验证：验证完成后通过 `./host-tools/deploy.sh down --yes` 移除测试容器并清理 `/tmp/docker-*.tar.gz` 与 `/tmp/not-a-dir` 临时文件。
- 重复执行与幂等性：重复执行 `deploy.sh status` / `health` 纯只读幂等；`down` 后重新 `up` -> `load` 可干净重建一致运行态。

### 自动化状态

- [x] 已加入 `test_cases/test_v3122_generic_docker_deploy.py`、`test_cases/test_v3123_fb10_docker_bootstrap.py`、`test_cases/test_v3122_legacy_retire.py`、`test_cases/test_all_script_entrypoints.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3123-EXEC-TRACE-AND-DOCTOR-BUDGET-001 — 脚本运行自证黑匣子 exec_trace.py（四池轮转、跨块脱敏与 Fail-Open）及 http-doctor.py st_blocks 占盘体检现场验证

### 基本信息

- Case ID：`TC-REAL-V3123-EXEC-TRACE-AND-DOCTOR-BUDGET-001`
- 名称：生产脚本运行黑匣子 `tools/exec_trace.py`（`off/light/verbose` 三层开关、`0700` 四池 `200MB` 避让在写句柄轮转、流式跨块脱敏与 `--credentials-fd` 零触碰、父子 `HTTP_TRACE_SESSION_ID` 串联、绝对 Fail-Open 及 `export --anonymize` 零凭据打包）与 `tools/http-doctor.py` 硬链去重真实占盘（`storage_budget.py`）及 Excel 数字型 `SN` 前导零拦截（`01-a-setup.py --validate`）现场验证。
- 类型：real-environment / scenario / operations。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.23` `REQ20`（`ET-1` + `ET-2` 脚本自身执行追踪黑匣子与全入口防重入挂载）与 `OBS-4`（`B12` `tools/storage_budget.py` `(st_dev, st_ino)` 硬链去重 `st_blocks * 512` 分目录占盘扫描、`U7` Excel 数值型 `SN` 前导零防吞门禁）。
- 自动化文件与测试方法：`test_cases/test_v3123_mk_exec_trace.py`、`test_cases/test_v3123_bringup_reentry_trace.py`、`test_cases/test_v3123_load_diff_drift.py`（本机已完成跨块脱敏、脱敏异常 `[SCRUB-DROPPED]`、四池配额裁剪避让存活锁、Fail-Open、硬链去重与 `data_type == "n"` 单元测试；真实 Linux 多文件系统挂载点 `st_blocks`、高频 `collector-cron` 并发写锁避让与真实 TTY `getpass` 交互在管理服务器核验）。
- 适用平台：management-server（Ubuntu 22.04 AIR 或 Ubuntu 24.04 prod Native/Docker 管理服务器）。

### 风险与目标

- 要防止的故障：追踪日志意外记录明文口令、`$6$`/`$y$` 哈希、`cre.json` 私钥或读取 `--credentials-fd` 管道字节；旁路 Tee 破坏终端 `isatty()`/`getpass` 问密或污染 worker 单行 JSON `stdout` 协议；`200MB` 配额裁剪误删并发运行中会话的在写目录；磁盘满或只读挂载导致生产脚本崩溃改变真实退出码；`.22` 采集硬链接快照与 `-daily.tar.gz` 在占盘体检中被重复双倍计费；Excel 数字格式 `SN` 静默吞掉前导 `0` 导致 ZTP 失配。
- 涉及的模块和状态边界：`tools/exec_trace.py`、`tools/storage_budget.py`、`tools/project_loader.py`、`tools/project_contract.py`、`tools/http-doctor.py`、`DAY0-Prepare/{01-a-setup,11-load}.py`、`infiniband/bringup/bringup.py`、`monitor/collector-cron.py`、`<project>/99-output-trace/`（`0700`）。
- 成功标准：热开关免重跑 `11-load` 即时生效，父子脚本完整归入同一会话 `children/`，`crashes/` 独立锁存异常栈不被高频 `periodic/` 冲刷，磁盘/权限异常最多输出 1 行 `[TRACE-WARN]` 且原脚本退出码不变，`export --anonymize` 产出 `0600` 零凭据归档；`http-doctor.py` 硬链去重占盘与 `du -sh` 真实分配一致；数字单元格 `SN` 被精确定位行号与列名阻断。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.23` 全量证明；已激活测试项目的 Linux 管理服务器（含存在硬链接日包的 `99-output-monitor/` 目录，以及一份故意将 `SN` 单元格设为 Excel 数值格式含前导零的测试 `.xlsx` 副本）。
- 外部依赖：Linux 文件系统（含 `tmpfs` 或只读 bind-mount 用于测试跨挂载点与只读 Fail-Open）。
- 所需权限：操作员 `<operator>` 权限运行日常追踪与体检，获批 `sudo` 用于只读挂载 Fail-Open 演练。
- 初始状态：`01-global.yaml` 默认 `execution-trace.status: disabled`，确认默认运行状态下不产生追踪 I/O。

### 步骤

1. **三层开关优先级、父子会话串联、TTY 无损交互与跨块脱敏核验**：
   - 运行 `python3 -B tools/exec_trace.py on --mode verbose -p <project>`（验证 `0700` `99-output-trace/` 与 `0600` `.trace-mode` 生成，且 `http-doctor.py` 识别分域豁免提示无需重跑 `11-load`）；
   - 执行一次交互式 `password-update.py --dry-run`、`11-load.py --diff` 及后台一轮 `collector-cron.py`：确认 `getpass` 隐藏回显正常、worker JSON `stdout` 无损，人工命令落入 `sessions/<id>/`（子进程归入 `children/`），周期采集落入 `periodic/`（滚动保留最近 8 轮），且 `console.log` / `session.json` 中口令哈希、代理账密与私钥 100% 脱敏；测试 `HTTP_TRACE=off` 单次环境变量最高优先级覆盖停写。
2. **`200MB` 配额在写避让、只读挂载 Fail-Open 与 `export --anonymize` 核验**：
   - 在一终端保持长耗时受管命令持会话锁期间触发小配额轮转，确认按 `periodic -> 旧 sessions -> metrics 截断 -> 超龄 crashes` 回收且在写会话目录完好无损；
   - 将测试项目独立 `trace_dir` 临时以 `:ro` 只读挂载后运行 `01-a-setup.py --validate <project>`，确认 `stderr` 至多打印 1 行 `[TRACE-WARN]` 且真实退出码保持 `0`；
   - 恢复可写后运行 `python3 -B tools/exec_trace.py report --json` 与 `python3 -B tools/exec_trace.py export --anonymize -p <project> -o /tmp/trace-anon.tar.gz`：核对导出包权限 `0600`、`trace-manifest.json` 标记 `"contains_project_credentials": false`、包内不含 `cre.json`/`*.key` 且主机名/IP/MAC 已匿名化。
3. **`http-doctor.py` `st_blocks` 硬链去重占盘与 Excel 数字 `SN` 前导零门禁核验**：
   - 运行 `python3 -B tools/http-doctor.py --json`，核对 `storage_budget` 分项输出 `image/`、`firmware/`、`99-output-monitor`、`99-output-backup`、`99-output-trace` 的真实占盘字节：验证同一 inode 硬链接快照与 `-daily.tar.gz` 仅计费一次（与 `du -B1` 去重结果一致，且不跨挂载点）；
   - 对含数值型 `SN` 单元格的测试工作簿运行校验，确认精确定位工作表、行号与列名报错拦截并提示改为文本格式（`@`）。

### 预期结果

- 正向结果：全生命周期脚本执行可回溯、零凭据落盘、零终端干扰、磁盘异常绝对 Fail-Open；存储预算硬链去重准确，Excel 前导零静默丢失风险被彻底拦截。
- 拒绝/失败结果：将 `execution-trace.dir` 指向受管源码目录或 Apache Alias 公开目录时，契约校验立即拒绝；数值型 `SN` 单元格在 `01-a-setup.py --validate` 阶段以非零退出码阻断。
- 不允许发生的副作用：追踪器读取或消费 `--credentials-fd`；`export` 归档混入项目凭据文件；`storage_budget` 扫描超时/无权限目录时伪报 `0` 字节（须返回 `"unknown"`）或自动删除任何文件。
- 需要保存的证据：`exec_trace.py status` / `report --json` 脱敏输出、只读挂载 `[TRACE-WARN]` 与退出码 `0` 记录、`trace-manifest.json`、`http-doctor.py --json` 占盘节与 `du` 对照记录。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：覆盖 `:ro` 只读挂载 Fail-Open、单次 `HTTP_TRACE=off` 覆盖及数值型 `SN` 负例工作簿拦截。
- 清理/回滚验证：卸载临时只读挂载，执行 `python3 -B tools/exec_trace.py off -p <project>` 关闭动态热开关并清理 `/tmp/trace-anon.tar.gz`。
- 重复执行与幂等性：`install_entrypoint_trace` 进程内多次调用幂等单挂；`status`/`report`/`http-doctor.py` 纯只读任意次幂等。

### 自动化状态

- [x] 已加入 `test_cases/test_v3123_mk_exec_trace.py`、`test_cases/test_v3123_bringup_reentry_trace.py`、`test_cases/test_v3123_load_diff_drift.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3123-INFLIGHT-REFRESH-DHCP-AUDIT-AND-RMA-001 — 2s 免 sudo 拓扑热刷、11-load --diff/Apache 保活、单 IP 租约门禁、ZTP 时间线与 DOA/RMA 换机清障现场验证

### 基本信息

- Case ID：`TC-REAL-V3123-INFLIGHT-REFRESH-DHCP-AUDIT-AND-RMA-001`
- 名称：驻场免 `sudo` 2 秒拓扑与验证热刷新（`tools/topology_refresh.py` + `post-collect.py` `K2/K3`）、`11-load.py --diff` 六类预览与 Apache 在途下载零重启保活、`dhcp_lease_audit.py` 单 IP 最终态池余量与活跃租约冲突门禁、`c1-generate_dhcp.py` + `ztp_event_timeline.py` 六项 Option 时间线/未认领队列、`ztp-bootstrap.sh` `K1` 专用 `.id`/`.mode` 强校验、以及 `device_lifecycle.py` 双端目标冻结五步换机与 `bringup` `v2` 智能重入现场验证。
- 类型：real-environment / workflow / operations。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.23` `DYN-1` + `FB10-K2/K3/N9`、`DYN-2` + `OBS-2`（`FB10-D2`）、`OBS-3`（`FB10-D3`）、`FB10-K1`、`DYN-3`（`FB10-D4`）及 `DYN-4`。
- 自动化文件与测试方法：`test_cases/test_v3123_topology_refresh.py`、`test_cases/test_v3123_load_diff_drift.py`、`test_cases/test_v3123_ztp_timeline_unassociated.py`、`test_cases/test_v3123_fb10_docker_bootstrap.py`、`test_cases/test_v3123_device_replace_rma.py`、`test_cases/test_v3123_bringup_reentry_trace.py`（本机已完成全部契约与故障负例回归；真实 ISC-DHCP Option 日志、Apache 大文件并发下载保活、SSH `known_hosts` 跳板清理与实机 RMA 换机重入在隔离机房/AIR 验证）。
- 适用平台：management-server + Cumulus（`SN5600` / AIR）+ NVOS（`QM9700` / `N5500_LD`）隔离测试环境。

### 风险与目标

- 要防止的故障：改一行 `p2p-rules` 或主机表被迫重跑重型 `sudo 11-load` 中断在途下载；`post-collect.py` 误信外部路径删除无关文件（`K2`）或回调偶发失败即丢弃固定归档失去重试能力（`K3`）；同 MAC 多 IP 租约折叠漏报池耗尽或活跃冲突（`D2`）；增量 `11-load` 无脑 `systemctl restart apache2` 打断正在拉取数 GB OS 镜像的交换机；专用配置 `.id` 缺 `yaml_sha256` 或缺 `.mode` 静默降级 `fallback_default`（`K1`）；DOA/RMA 换机遗留旧 `MAC/SN` 链接、旧 `known_hosts` 公钥或 `jump_pending` 期间目标 B 改 C 误清 C（`D4`）；调高固件目标版本导致 `bringup` 重刷已完成的基础配置。
- 涉及的模块和状态边界：`tools/topology_refresh.py`、`ethernet/monitor/post-collect.py`、`DAY0-Prepare/{11-load,12-ztp-monitor}.py`、`ztp/tools/{dhcp_lease_audit,ztp_event_timeline}.py`、`ztp/config/isc-dhcp-server/c1-generate_dhcp.py`、`ztp/templates/ztp-bootstrap.sh`、`tools/device_lifecycle.py`、`monitor/issue-tracker/switch-status.py`、`tools/bringup_state.py`、`infiniband/bringup/bringup.py`。
- 成功标准：`topology_refresh.py` 免 `sudo` 2～3 秒更新验证报告与 `monitor.html` 且准确区分 `[CONFIG-DRIFT-NOTICE]`；`11-load` 在 Apache 配置未变时保持长连接零断流；`dhcp_lease_audit` 精确识别单 IP 最终态冲突与池余量；`12-ztp-monitor` 呈现完整 Option `12/43/60/61/77/93` 单机时间线与未认领队列；`device_lifecycle.py` 五步清障与 `bringup` `v2` 阶段精准重入零误伤达成。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.23` 全量证明；已部署运行的隔离管理服务器项目（含至少 1 轮合格三网采集归档、ISC-DHCP `/var/lib/dhcp/dhcpd.leases` 与 Apache 日志，以及 1～2 台可做换机/重入演练的测试交换机）。
- 外部依赖：Ubuntu Native 管理服务器（`apache2`、`isc-dhcp-server`、`rsyslog`）及隔离测试交换机。
- 所需权限：普通操作员 `<operator>`（运行 `topology_refresh.py`、`11-load.py --diff`、`bringup.py --plan`）与 `sudo`（正式 `11-load.py`、`device_lifecycle.py replace --apply`）。
- 初始状态：记录当前 `apache2` 主进程 PID、`latest_yaml/` 链接列表、`~/.ssh/known_hosts` 行数与 `device-state.json` 快照。

### 步骤

1. **免 `sudo` 2s 拓扑热刷新、`[CONFIG-DRIFT-NOTICE]` 与 `post-collect` 退避保留核验**：
   - 以普通操作员身份修改 `04-host-interfaces.csv` 或 `04-device-aliases.csv` 前两列显示别名，运行 `python3 -B tools/topology_refresh.py -p <project> --json`（及 `11-load.py --refresh-topology`）：确认免 `sudo` 2～3 秒刷新 `99-output-p2p/`、验证报告与 `monitor.html`，`latest_yaml/` 与 `current-release.json` 零变化且未触发在线关单；
   - 再修改 `04-device-aliases.csv` 第 3 列 `Generator Name`，重跑 `topology_refresh.py` 确认终端与 JSON 显式提示 `[CONFIG-DRIFT-NOTICE]`；验证 `post-collect.py` 回调非零时保留 `.inflight-round.json`（仅相对路径与 `(st_dev, st_ino)`）及硬链接副本进入退避，恢复后下轮成功消费清理。
2. **`11-load.py --diff`、单 IP 租约冲突门禁、Apache 零断流保活与 ZTP 时间线核验**：
   - 运行 `python3 -B DAY0-Prepare/11-load.py --diff -p <project> --json` 审阅六类设备变更汇总与输入摘要；在另一终端用 `curl --limit-rate 1M -O http://192.0.2.10/ztp/...` 模拟大镜像持续下载期间，运行不改变 Apache 边界的 `sudo python3 -B DAY0-Prepare/11-load.py --host-role=management-server --expected-input-digest <sha256> -p <project>`：确认打印 `[OK] Apache 边界配置未变，保持现有连接不断流`、`apache2` 主进程 PID 不变且在途 `curl` 下载 100% 无损完成；
   - 核验 `http-doctor.py` 与 `--diff` 中的 `dhcp_lease_audit` 子网余量，并在隔离测试租约中验证跨机活跃租约冲突（`active_conflict`）或末条残缺块（`truncated_tail_record`）被立即阻断；
   - 观察测试设备请求 DHCP 与 bootstrap：核对 `12-ztp-monitor.py --json` 解码 Option `12/43/60/61/77/93`（旧日志缺项标 `Not recorded`）、串联单机六阶段时间线并列出未认领请求原因（`unregistered_sn`/`unregistered_mac`）；验证专用 `.id` 缺 `.mode` 或哈希失配时 `ztp-bootstrap.sh` 以 `rc=1` 零副作用拒绝（`K1`）。
3. **DOA/RMA 四形态换机清障（`FB10-D4`）、同短名跨网络精确隔离与中断重试及 `transit_dynamic` 策略保持（`FB13` `N1/N2/N5/N6`）与 `bringup` `schema_version: 2` 智能重入核验**：
   - 先对同机补录第二标识（形态 D）运行 `device_lifecycle.py replace --devices <host> --plan` / `--apply`，确认仅更新 `latest_yaml/` 与 DHCP 而不误删健康 `known_hosts` 或 `device-state.json`；同时验证委派参数保护（`FB13` `M9/M10/N8`）：`11-load.py --refresh-topology --dry-run` 显式报错拒绝零写盘，`11-load.py --diff --prod --switch ib` 生成的 `next_apply_command` 完整保留 `--prod --switch ib` 范围，`11-load.py --replace-device` 拒绝矛盾的 `--switch`/`--deployment-scope` 并在锁内首次写前复核 `--expected-input-digest`；
   - 再构造同短名跨网络设备对（如 `sw01.eth.example` 与 `sw01.ib.example`）及非服务子网过渡动态地址设备（规划策略为 `transit_dynamic`，无 `fixed-address`）模拟硬件更换（形态 A/B/C，替换 CSV 中选中设备的 `MAC`/`SN`，包含单选 `sw01.eth.example` 以及双选 `sw01.eth.example,sw01.ib.example` 中断后同命令重试）：运行 `sudo python3 -B tools/device_lifecycle.py replace --devices <fqdn_expr> -p <project> --apply -y`，核对：① 仅改 `sw01.eth.example` 时，同短名 `sw01.ib.example` 的 `device-state.json` `finished` 阶段、`manual-config-sync/` 回执位置与 `ib-device-status.json` `Online` 历史 100% 原封不动（`FB13-N1`）；② 双选 `sw01.eth.example,sw01.ib.example` 执行及模拟中途中断后重跑同一命令，双端 `replace-journal.json` 与 `device-replacements.json` 按完整 FQDN 独立核对收敛返回 `0`（`FB13-N2`）；③ `transit_dynamic` 过渡设备换机后 `dhcpd_*.hosts` 保持动态无 `fixed-address` 声明，增删 `eth1` 后 `dhcp-release-manifest.json` 的 `counts` 与 `hosts` 完全一致且通过 `http-doctor.py` 与下次 `11-load.py` 复核（`FB13-N5/N6`）；④ 若 `jump_pending` 期间又将 CSV 改为新备件 C，重跑自动将旧事务标 `superseded_by_new_target` 不误清 C；
   - 运行 `bringup.py --plan`（确认只读零写盘）与调高 `01-global.yaml` 独立升级目标版本后的 `bringup.py --plan`，确认未换机设备保留 `initial_setup=finished`、仅目标升级阶段置 `ready` 且下游标 `recheck_required: true`。

### 预期结果

- 正向结果：日常拓扑微调、增量 `load`、在途下载保活、租约防撞、ZTP 精细排障、RMA 单机换机与金丝雀扩面升级全闭环平滑衔接。
- 拒绝/失败结果：`--expected-input-digest` 摘要过期、新 `MAC/SN` 与他机重复、活跃租约跨机冲突、或专用 `.id`/`.mode` 缺失失配时，均在写入/烧写前确定性拒绝。
- 不允许发生的副作用：`topology_refresh.py` 改动 `latest_yaml/` 或误关线上工单；未变 Apache 被重启断流；换机误删其他主机 `known_hosts` 或用旧事务误清最新备件 C；`bringup.py --plan` 改写磁盘 `device-state.json`。
- 需要保存的证据：`topology_refresh.py --json` 输出、`11-load --diff --json` 报告、Apache 保活日志与持续下载成功记录、`12-ztp-monitor.py --json` 时间线与未认领队列样本、脱敏 `replace-journal.json` 及 `bringup.py --plan --json` 重入计划。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：覆盖预览后改 CSV 触发 `--expected-input-digest` 拦截、末条残缺租约块拦截、`jump_pending` 期间 B→C 目标切换保护及专用 `.mode` 缺失负例。
- 清理/回滚验证：恢复测试项目原始 CSV 与 `01-global.yaml` 配置，重跑 `11-load.py` 收敛回测试前基线。
- 重复执行与幂等性：`topology_refresh.py`、`11-load.py --diff`、`device_lifecycle.py replace`（已达标目标）重复执行均完全幂等。

### 自动化状态

- [x] 已加入 `test_cases/test_v3123_topology_refresh.py`、`test_cases/test_v3123_load_diff_drift.py`、`test_cases/test_v3123_ztp_timeline_unassociated.py`、`test_cases/test_v3123_fb10_docker_bootstrap.py`、`test_cases/test_v3123_device_replace_rma.py`、`test_cases/test_v3123_bringup_reentry_trace.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3123-UFM-OBS-ARCHIVE-AND-UNHEALTHY-PORT-UI-001 — UFM 全量观测归档、Unhealthy Port 双页面展示、CSV 任意列 sn 与采集期 MAC/SN/Hostname 身份核验真机验证

### 基本信息

- Case ID：`TC-REAL-V3123-UFM-OBS-ARCHIVE-AND-UNHEALTHY-PORT-UI-001`
- 名称：UFM 活动主节点 6 类 REST + 主/辅 Telemetry CSV + 核心日志全量 `.tar.gz` 归档（`ufm_rest_snapshot.py` `FB10-D1` 三口径归一化）、`Switch Status`（UFM/IB 表）与 `IB Link` `Unhealthy Port` 列/筛选按钮及 `FB10-N6` 代次失步告警、`02-devices_config.csv` `hostname,sn,type,...` 任意非重复列扩展支持（`CSV-EXT-ANY`）与 `collector-cron.py` 采集期 `MAC/SN/Hostname` 三级统一身份核验（`COL-ID-GUARD`）真机验证。
- 类型：real-environment / integration / monitoring-ui。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.23` `OBS-1` + `FB10-D1` + `FB10-N6`（收编 `ib_monitor` 全量采集归档与 `Unhealthy Port` 双页面展示，不做 `PKey` 页面展示）、`CSV-EXT-ANY`（`02-devices_config.csv` 注册扩展列任意单值列位置支持与第 2 列 `sn` 新模板）及 `COL-ID-GUARD`（ETH/SPX/IB/NVL 交换机与 `server_ufm` 采集期三级身份核验与失配报错跳过）。
- 自动化文件与测试方法：`test_cases/test_v3123_ufm_obs_unhealthy_port.py`、`test_cases/test_v3123_device_replace_rma.py`、`test_cases/test_v3123_csv_ext_any_column.py` 及 `COL-ID-GUARD` 采集核验单测（本机已完成 REST/Telemetry 边界解析、Node v24 前端筛选持久化、`generation` 失步横幅、`hostname,sn,type` 全链路与三级身份核验测试；真实 UFM HA `127.0.0.1:8000`/`9001`/`9002` 快照与实机序列号/MAC 探测在现场只读验证）。
- 适用平台：management-server + Active/Standby UFM HA 集群 + ETH/IB/NVL 交换机 + 现代桌面浏览器。

### 风险与目标

- 要防止的故障：UFM REST 超时或半截响应被误判成合法空数组 `[]` 显示绿色 `0` 个不健康口；仅对端主机 HCA 口被标为 Unhealthy 却把健康的本端 IB 交换机整机硬件状态误标红 `NOT OK`（`D1`）；双故障回滚后 `switch-status` 历史与问题状态文件 `generation` 不一致却静默显示空故障（`N6`）；用户将 `sn` 放在第 2 列 `hostname,sn,type,...` 导致按下标硬编码脚本错位崩溃；管理 IP 漂移或接错线后采集器未核验 `MAC/SN/Hostname` 把 A 设备状态张冠李戴归档到 B 设备名下（`COL-ID-GUARD`）。
- 涉及的模块和状态边界：`infiniband/monitor/ufm-info.sh`、`tools/ufm_rest_snapshot.py`、`monitor/collector-cron.py`、`monitor/issue-tracker/switch-status.py`、`monitor/generate-monitor-html.py`、`monitor/templates/monitor_app.js`、`tools/devices_csv.py`、`DAY0-Prepare/01-a-setup.py` 及全仓表头感知 CSV 读取方。
- 成功标准：`ufm-info/*.tar.gz` 完整包含 `ufm-obs/` 六类 JSON、Telemetry CSV、脱敏日志尾部与 `obs-manifest.json`；`Switch Status`（UFM + IB 表）与 `IB Link` `Unhealthy Port` 计数、分级徽章、筛选持久化与 CSV 导出三口径 100% 一致（无多余 `PKey` 列）；`hostname,sn,type,...` 表头在校验、发布与采集中畅通无阻；采集期 `MAC/SN/Hostname` 失配精准报 `[ETH0-MAC-MISMATCH]`/`[SN-MISMATCH]`/`[HOSTNAME-MISMATCH]` 单台跳过且不波及其他健康设备。

### 前置条件与输入

- Fixture / 项目输入：已取得当前 `v3.1.23` 全量证明；测试项目采用 `hostname,sn,type,template,eth0_ip,...` 表头（含 8 列短行或留空 `eth0_mac` 的纯监控 `server_ufm` 行及不同身份填写组合的交换机行），可选配置 `01-global.yaml` `ufm.rest` / `ufm.telemetry`。
- 外部依赖：运行中的 UFM HA 主备节点与至少各 1 台可达 ETH / IB（或 NVL）交换机。
- 所需权限：操作员 `<operator>` 只读采集与页面生成权限。
- 初始状态：在活动主 UFM 上只读记录当前 `/ufmRest/app/unhealthy_ports` 原始输出条数及各测试设备真实 `eth0` MAC、硬件序列号与 `hostname -s`。

### 步骤

1. **`hostname,sn,type,...` 任意列 CSV 校验与 `COL-ID-GUARD` 采集期三级身份核验实测**：
   - 对使用 `hostname,sn,type,template,eth0_ip,...`（及留空 `server_ufm` `eth0_mac`）的测试项目执行 `python3 -B DAY0-Prepare/01-a-setup.py --validate <project>`，确认 `rc=0` 零错位通过；
   - 执行一轮真实信息采集，确认填了匹配的 `MAC`、匹配的 `SN`、双填匹配、以及双空但 `hostname -s` 匹配的交换机与 `server_ufm` 全部正常收录归档；
   - 在隔离测试副本中分别对单台测试行构造错 `eth0_mac`、错 `sn`、以及双空但错 `hostname` 执行局部只读采集，验证分别精准输出 `[ETH0-MAC-MISMATCH][ERROR]`、`[SN-MISMATCH][ERROR]`、`[HOSTNAME-MISMATCH][ERROR]` 并跳过该失配单机，其余健康设备照常完成采集归档。
2. **UFM 全量观测采集归档、HA 故障切换对端名防串包与 `nohup` 前 VIP 持有人核验（`OBS-1` + `FB10-D1` + `FB13-M2/M3`）**：
   - 运行 `infiniband/monitor/cron.sh`（经 `collector-cron.py` 编排），解压检查新生成的 `ufm-info/*.tar.gz`：确认 `ufm-obs/` 内完整包含 `ufm_version.json`、`alarms.json`、`events.json`、`unhealthy_ports.json`、`unhealthy_devices.json`、`pkeys.json`、主/辅 Telemetry CSV（未开启路在 `obs-manifest.json` 记 `unavailable` 不阻断采集）及 `/opt/ufm/files/log/{ufm,opensm,event,ufmhealth}.log` 有界脱敏尾部（`<= 256 KiB`/文件）；
   - 在 UFM 主备机上只读执行 `ipmitool lan print 1`，分别核对本机 `MAC Address` 和对应 `.info`。只保留该 MAC 行作为证据，避开网关地址和 SNMP 团体名。确认 `.ha` 没有新增查询。若通道不可用，记录错误，勿将系统内部 `idrac` 接口的 MAC 用作替代。
   - R26-26、29 在有两台 UFM 和至少一台 IB 交换机的隔离项目先备份接口表。记录默认采集两路启动时间、上轮耗时、本轮超时参数和归档回执。核对本机物理端口及真实 BMC、排除 VIP、接口表中 source=ufm 的新增行和未改变的 GUID。连续两轮相同 MAC 不重复登记。真实冲突应保留原值并告警。归档时脱敏，不在生产环境人为制造超时或切换。结束后恢复测试项目输入、停止测试调度，防止写入正式接口表或增加设备负载。
   - **UFM HA 主备切换与正文对端主机名防串包演练（`FB13-M2/M3`）**：在维护窗口触发一次 UFM HA 主备切换（此时集群状态/日志命令输出正文中同时出现主备对端主机名如 `ufm01.site-a` 与 `ufm02.site-a`），执行 `collector-cron.py` 与 `switch-status.py`：确认 `collector-cron.py` 在向 VIP 下发后台 `nohup ufm-info.sh` 之前先严格依据权威头部字段（`Device:`、`Short Host:`、`hostname -s`、`dmidecode` 序列号）核定当前真实 VIP 持有人身份，绝不因命令正文出现对端节点名而将 `ufm02` 快照错归档为 `ufm01.info`；且在存在跨域同名短名别名候选时，`switch-status.py` 执行整轮 1 对 1 唯一快照认领（精确完整域名优先，绝不让两台 UFM 同时认领同一份 `.info` 快照）；
   - 核对 `ufm_rest_snapshot` 聚合输出：合法空数组 `[]` 与接口超时/截断（`incomplete`/`failed`）严格区分，`total_records`、`dedup_unhealthy_ports`、`resolved_link_ports` 及 `sw` / `peer-host` / `unknown` 分类与 UFM 原始接口一致。
3. **`Switch Status` 与 `IB Link` `Unhealthy Port` 双页面交互及 `FB10-N6` 失步告警核验**：
   - 在浏览器打开 `monitor.html` 的 `Switch Status` 页：核对 `UFM` 表 Active 节点显示绿 `0` 或分类异常徽章（点击可展开明细表，Standby 节点显示 `— (Standby)`），`IB 交换机` 表「显示列」默认勾选 `Unhealthy Port`（本机口异常显红 `N (sw)`，仅对端主机或未知类型异常显琥珀色 `N (peer-host)`/`N (peer-unknown)` 且不将健康交换机标为 `NOT OK`，无 `PKey` 列）；
   - 切换到 `IB Link` 页：点击顶部工具栏 `Unhealthy Port (<count>)` 筛选按钮，确认精准筛选带 `UFM-Unhealthy` 徽章与悬停详情的端口行，刷新页面验证 `sessionStorage` 保持筛选状态，点击「导出全部 CSV / 导出问题 CSV」确认包含 `UFM_Unhealthy` 与 `UFM_Condition` 列；
   - 在离线测试目录构造历史与问题状态双文件 `generation` 不一致样本渲染页面，确认顶部显式出现「历史与问题状态不同步，请执行拓扑/状态重算」告警横幅（`FB10-N6`）。

### 预期结果

- 正向结果：UFM 全量观测数据零数据库依赖随标准 `.tar.gz` 归档留存，`Unhealthy Port` 双页交互清晰精准，任意单值列 `sn` 与采集期三级身份门禁全链路可靠生效。
- 拒绝/失败结果：将 `sn` 插入重复多列组内部（如拆断 `vlan_id..vlan_ports`）时 `01-a-setup.py --validate` 立即拒绝；采集期任一设备 `MAC`/`SN`/`Hostname` 失配时立即报错跳过该台；UFM REST 采集失败时显示 `采集异常`/`未采集`，绝不伪报绿色 `0`。
- 不允许发生的副作用：单台设备身份失配导致整轮三网采集崩溃中断；Telemetry 未启用导致常规 UFM 状态采集失败；页面出现未经批准的 `PKey` 展示列。
- 需要保存的证据：`ufm-info/*.tar.gz` 的 `tar -tvzf` 列表与脱敏 `obs-manifest.json`、三级身份核验拦截日志摘录、`Switch Status` 与 `IB Link` `Unhealthy Port` 展开/筛选脱敏截图及导出 CSV 表头样本。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅在隔离测试副本上构造 CSV 错 `MAC`/`SN`/`hostname` 与离线双文件 `generation` 错配验证拦截与告警，严禁修改真实交换机系统配置或线上 UFM 服务。
- 清理/回滚验证：恢复正确 CSV 测试副本并执行一轮正常采集，确认监控大盘全部设备状态恢复实时正常。
- 重复执行与幂等性：UFM 观测只读采集、身份核验与页面渲染完全幂等，可任意次安全重跑。

### 自动化状态

- [x] 已加入 `test_cases/test_v3123_ufm_obs_unhealthy_port.py`、`test_cases/test_v3123_device_replace_rma.py`、`test_cases/test_v3123_csv_ext_any_column.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3124-UBUNTU2604-PARALLEL-MONITOR-AND-BACKUP-001 — Ubuntu 26.04 LTS + ExecCGI、三网 64 并发并行采集、分平台备份与在线工单 A-SU 真机验证

### 基本信息

- Case ID：`TC-REAL-V3124-UBUNTU2604-PARALLEL-MONITOR-AND-BACKUP-001`
- 名称：Ubuntu 26.04 LTS (`resolute` / Python 3.14) Native 部署与 Apache `+ExecCGI`、`11-load.py` 操作员家目录 `0750 + ACL` 与初始 `monitor.html`、`switch-collection-worker.py` 三网并行 64 并发采集与 `collection_v2_emitter` 部分失败发布、分平台 3 口令 64MiB `yaml-collect.py`、BF3 固件态 LLDP + BCM 联动及在线 Google Sheet `A-SU` 列同步真机验证。
- 类型：real-environment / integration / monitoring-ui / apache-cgi。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.24` 4K GB300 集群实测收口全集（`#1`～`#42` 及 Codex 第 19 轮审查 `F01`～`F09`）。
- 自动化文件与测试方法：`test_cases/test_v3124_mk24a_core.py`、`test_cases/test_v3124_infra_ubuntu2604_cgi.py`、`test_cases/test_v3124_load_home_acl_and_perms.py`、`test_cases/test_v3124_parallel_worker_and_collector.py`、`test_cases/test_v3124_extract_snmac_and_backup.py`、`test_cases/test_v3124_lldp_bf3_asu_and_refresh.py`、`test_cases/test_v3124_monitor_ui_and_switch_status.py`（本机已完成离线单元测试、Node v24 前端 DOM 测试及 907 节点归档数据端到端回放；真实 Ubuntu 26.04 Apache CGI、百台级并发 SSH 与在线 Google Sheet 写入在目标管理机实测留证）。
- 适用平台：Ubuntu 24.04 / 26.04 LTS Native 管理服务器 + ETH/SPX/IB/NVL 交换机与 UFM + 现代桌面浏览器。

### 风险与目标

- 要防止的故障：Ubuntu 26.04 LTS 被硬编码版本表拦截或 `/usr/lib/cgi-bin` 缺 `+ExecCGI` 返回 HTTP `403`；`/home/<operator>/http` 默认 `0750` 被误判拒载；三网串行采集耗时超 30 分钟或部分节点不可达触发 v2 发布 `ValueError` 导致整域误报失败；千端口交换机 `startup.yaml > 64 KiB` 备份截断失败；数百台失败节点名撑爆 `monitor.html` 顶栏遮挡主表。
- 涉及的模块和状态边界：`infra/`、`DAY0-Prepare/11-load.py`、`monitor/switch-collection-worker.py`、`monitor/collector-cron.py`、`monitor/tools/collection_v2_emitter.py`、`ztp/backup/yaml-collect.py`、`tools/helper-extract-snmac.py`、`tools/lldp-analyze-tool/analyze_lldp.py`、`monitor/issue-tracker/issue-tracker-sync.py`、`monitor/generate-monitor-html.py` 及 `monitor/templates/`。
- 成功标准：Ubuntu 26.04 管理机 `infra-setup.py --mgmt`、`deps.py install` 与 `11-load.py --no-upgrade --prod` 一次通过且生成初始 `monitor.html`；浏览器点击 `Collect Switch Info`（三网并行）与 `Backup Switch Config`（折叠三口令）返回 HTTP `200` 并正常推进，部分不可达设备精准归入 `failed_devices` 不污染已成功设备；顶栏状态摘要自适应压缩限高不遮挡表格；`Switch Status` / `Link Monitor` 新增筛选与折叠按钮交互符合预期。

### 前置条件与输入

- Fixture / 项目输入：已取得 `v3.1.24` 全量测试证明；目标项目位于 `/home/<operator>/http/DAY0-Prepare/<project>`，配置 `ber-threshold: 1.5E-12` 及可选 `bcm` / `issue-tracker`。
- 外部依赖：Ubuntu 24.04 / 26.04 LTS 管理机、Apache2、可达交换机群及（可选）测试用 Google Sheet。
- 所需权限：操作员 `<operator>` 具备 `sudo` 权限及 Web 控制账户凭据。
- 初始状态：记录管理机 `lsb_release -a`、`python3 --version`、`getfacl /home/<operator>` 及交换机可达基线。

### 步骤

1. **Ubuntu 26.04 准入、家目录 ACL 与初始 `monitor.html` 验证**：执行 `sudo python3 infra/infra-setup.py --mgmt --http-root /home/<operator>/http`、`python3 infra/deps.py check` 与 `sudo python3 DAY0-Prepare/11-load.py -p <project> --no-upgrade --prod -y`，核查 `monitor/monitor.html` 立即生成、`generations/<id>` 可供非 root 监控脚本只读校验、修改 `ber-threshold` 后 `http-doctor.py` 不报欠 `load`。
2. **Web CGI `+ExecCGI`、三网并行采集、顶栏限高与分平台 64MiB 备份验证**：浏览器登录 `monitor.html`，测试 `Auto-Refresh` 显示 `Checked HH:MM:SS`；点击 `Collect Switch Info` 观察 ETH/IB/NVL 三槽位并行运行及耗时下降，且含不可达节点时状态准确报告 `partial (succeeded/failed)` 且顶栏单行/双行限高不挤压主表；点击 `Backup Switch Config` 展开平台 `sudo` 密码框执行备份，验证 `> 64 KiB` 的 `startup.yaml` 完整落盘且 `helper-extract-snmac.py --check` 零冲突通过。
3. **监控 UI 增强、BF3 固件态核线与在线工单 `A-SU` 验证**：核查 `Switch Status`（浅蓝子表头、`SN2201_M` `-` 无误报、NVLink `nmx-c`/`nmx-t`、蓝色 `Collapse All` 按钮）、`Link Monitor`（绿色 `Show Good`、蓝色 `Collapse Devices`、`Effective-Error` 着黄、三级 `BER`、7 天历史窗口及 `0` 增量显示）及 `issue-tracker-sync.py` 自动选用 `cabletracker` venv 同步 `A-SU` 列。

### 预期结果

- 正向结果：全链路一次通过无手工改权限/改配置绕行，采集与备份耗时显著缩短，UI 交互清晰稳定。
- 拒绝/失败结果：只读账户 `nvis` 调用写操作 CGI 仍严格返回 `403`；修改交付域配置（如 `eth0_ip` 或 HTTP 端口）仍严格阻断提示重跑 `11-load.py`；口令不落盘、不进 `ps`/日志/`exec_trace`。
- 不允许发生的副作用：单台交换机不可达导致整域采集中断；大屏顶栏溢出遮挡主表滚动区。
- 需要保存的证据：`11-load.py` / `http-doctor.py` 输出、`switch-collection.status.json` 三槽位时间戳、`monitor.html` 各标签页脱敏截图及 `tar-for-download.py` 产出的 `<project>-download-<YYYYMMDD>.tar.gz` 清单校验回执。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅通过隔离项目副本测试 `01-global.yaml` 交付域与运维域变更门禁，不篡改生产交换机运行配置。
- 清理/回滚验证：测试完成后确认无残留 `.partial-*` 备份目录与挂起锁。
- 重复执行与幂等性：重复执行采集、备份、`topology_refresh.py` 与 `helper-extract-snmac.py --check` 均完全幂等。

### 自动化状态

- [x] 已加入 `test_cases/test_v3124_*.py` 七套自动化回归模块
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3124-NV-VERIFY-BENCHMARK-001 — `tools/helper-nv-verify.py` 三平台 NVUE 文本/JSON 采证对照、纯 NV 探针门禁与消费回放真机验证

### 基本信息

- Case ID：`TC-REAL-V3124-NV-VERIFY-BENCHMARK-001`
- 名称：`tools/helper-nv-verify.py` 在 Cumulus（SPX/ETH）、NVOS IB、NVOS NVLink 真机上的 `--dry-run` 与实采命令计划一致性、默认纯 NV 批量探针（`--probe-batch`）与显式非 NV 探针门禁（`--allow-non-nv-probes`）、基准/探针指标隔离留档及 `--replay --http-root` 离线消费一致性验证。
- 类型：real-environment / integration / benchmark-verification。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.24` Codex 第 22 轮复审 `2.5`（预览与实执命令计划统一、纯 NV 默认边界、非 NV 探针原始 `stderr`/退出码留存、探针指标与基准隔离，以及移出 `helper-*` 窄例外纳入正式测试治理）。
- 自动化文件与测试方法：`test_cases/test_v3124_parallel_worker_and_collector.py`（`HelperNvVerifyGovernanceAndParityTests`）与 `test_cases/test_all_script_entrypoints.py`（本机已完成三平台 `--dry-run` 对 `measure_device` 命令逐条比对、探针指标分离、非 NV 门禁拦截与原始 `stderr`/非零返回码保留、空输出/超时边界及联调 `monitor/generate-monitor-html.py` 离线 `--replay` 消费核验；真实 SSH ControlMaster 耗时分布与硬件计数器语义在现场只读验证）。
- 适用平台：management-server + Cumulus Linux（ETH/SPX）+ NVOS IB（QM9700/Q3400）+ NVOS NVLink（N5500_LD/MNV3400）。

### 风险与目标

- 要防止的故障：`--dry-run` 预览展示了 `ProbeBatch` 但 `CSV candidate`/`compare` 阶段未实际执行导致现场采集包缺失探针证据；默认模式夹带 `/sbin/ip`、`ethtool`、`perfquery` 等非 NV Shell 命令违背纯 NV 只读承诺；`perfquery` 使用 `2>/dev/null || true` 吞没权限/驱动报错并将失败伪装为 `rc=0` 空输出；探针耗时和字节混入 `calls`/`command_ms`/`stdout_bytes` 污染新旧方案提速比；`settings.json` 缺失探针开关记录导致离线归档不可追溯。
- 涉及的模块和状态边界：`tools/helper-nv-verify.py`、`monitor/generate-monitor-html.py`（`--replay --http-root` 只读离线消费边界）及 `02-devices_config.csv` 只读清单输入。
- 成功标准：三平台 `--dry-run` 输出的命令序列与 `commands.csv` 实录命令 100% 一致；未加 `--allow-non-nv-probes` 时仅执行 `nv show ...` 命令；显式开启 `--probe-batch --allow-non-nv-probes` 时完整保留各探针原始 `stdout`/`stderr` 与真实退出码，且 `devices.csv`/`phases.csv` 中基准 `calls`/`command_ms`/`stdout_bytes` 不受探针污染（探针单独记入 `probe_calls`/`probe_ms`/`probe_bytes`）；`--mode verify --all` 产物经 `--replay --http-root` 复核生成完整 `consumer.json` 与 `settings.json`。

### 前置条件与输入

- Fixture / 项目输入：已取得当前版本全量测试证明；准备包含至少各 1 台可达 `eth`/`spx`、`ib`、`nvl` 交换机的只读 `02-devices_config.csv` 副本（确认 `known_hosts` 已完成严格主机公钥登记）。
- 外部依赖：管理服务器 OpenSSH 客户端（支持 `ControlMaster`）、免密只读或运维 SSH 密钥、可选本机 `PyYAML`。
- 所需权限：管理机普通操作员 `<operator>` 权限及交换机只读 `nv show` 执行权限；全程不修改任何交换机配置或监控运行目录。
- 初始状态：创建独立输出目录（权限 `0700`），记录 `helper-nv-verify.py` SHA-256 与目标交换机 `nv show system version`。

### 步骤

1. **纯 NV 默认预览与实执计划一致性核验**：
   - 运行 `python3 -B tools/helper-nv-verify.py --csv <csv> --mode candidate --skip-config --probe-batch --dry-run` 保存预览输出；确认仅含 `nv show ...` 探针，不包含 `ip`/`ethtool`/`perfquery`，且单独传 `--allow-non-nv-probes`（不带 `--probe-batch`）立即以 `rc=2` 拒绝；
   - 分别在不带 `--probe-batch` 与带 `--probe-batch`（不带 `--allow-non-nv-probes`）下对同一测试 CSV 执行 `--mode candidate --skip-config --out <dir>`：核对 `settings.json` 准确记录 `"probe_batch"` 与 `"allow_non_nv_probes"`，`commands.csv` 中 `ProbeBatch` 行与 `--dry-run` 逐条一致，且 `devices.csv` 的基准 `calls` 在两次运行中保持不变、探针单独计入 `probe_calls`/`probe_ms`/`probe_bytes`。
2. **显式 `--allow-non-nv-probes` 原始错误流留存与 `compare` 对照核验**：
   - 在维护允许范围内运行 `python3 -B tools/helper-nv-verify.py --csv <csv> --mode compare --rounds 2 --jobs 8 --skip-config --probe-batch --allow-non-nv-probes --out <dir>`；
   - 解压核查 `r01/candidate/*/raw.zip` 与 `commands.csv`：确认 Cumulus/IB/NVLink 非 NV 探针按预览计划完整执行，若某台设备无 `perfquery` 权限或接口缺失，原始 `stderr` 字节与非零 `rc` 原样保存在 `.stderr` 与 `commands.csv` 中，绝不被抹平为 `rc=0`。
3. **双格式 `--mode verify --all` 与离线 `--replay --http-root` 消费一致性核验**：
   - 对代表性三平台样本运行 `python3 -B tools/helper-nv-verify.py --csv <sample_csv> --mode verify --all --samples 4 --skip-config --out <dir>`；
   - 在断网或纯本地条件下运行 `python3 -B tools/helper-nv-verify.py --replay <capture_dir> --http-root /home/<operator>/http --out <replay_dir>`：核对 `settings.json`、`summary.json`、`differences.csv` 与 `consumer.json`，确认 `text`/`single`/`batch` 三路经 `generate-monitor-html.py` 解析后的端口集、告警计数与导出摘要可逐项审计。

### 预期结果

- 正向结果：预览、实采、压缩归档与离线回放四环节命令计划与元数据严密闭环，基准计时纯净可比，敏感输出目录保持 `0700` 私有权限。
- 拒绝/失败结果：未显式传入 `--allow-non-nv-probes` 时绝不触发非 NV 命令；SSH 主机密钥未登记、超时（`rc=124`）或空输出设备被诚实标为 `error` 或 `review`，不计入无异常提速分母。
- 不允许发生的副作用：向交换机下发任何写配置命令；改动项目 `99-output-monitor/`、`99-output-backup/` 或线上监控状态文件；在公开页面暴露原始配置输出。
- 需要保存的证据：脱敏后的 `settings.json`、`phases.csv`、`devices.csv`、`comparison.csv`、`commands.csv` 探针行摘录及离线回放产出的 `summary.md` 与 `consumer.json`。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：用极小 `--timeout 1` 或隔离不可达测试行验证超时记 `rc=124` 且自动关闭 `ControlMaster` 套接字无残留进程。
- 清理/回滚验证：核查 `/tmp/nv-*` 控制套接字目录已自动清理；测试生成的含配置归档按敏感资料规程妥善归档或安全清理。
- 重复执行与幂等性：脚本全程只读查询交换机状态并输出至新建时间戳子目录，重复执行对交换机与现有项目目录完全无副作用。

### 自动化状态

- [x] 已加入 `test_cases/test_v3124_parallel_worker_and_collector.py` 与 `test_cases/test_all_script_entrypoints.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3125-MONITOR-PERF-BENCHMARK-001 — 4K 集群真实 Chrome 浏览器 5 场景 × 20 次中位数/P95 性能（含同机 `v3.1.24` 冷加载对照）、离线 `file://` 自包含与 Apache 在线热更新验收

### 基本信息

- Case ID：`TC-REAL-V3125-MONITOR-PERF-BENCHMARK-001`
- 名称：4K 交换机/6 万+ 端口规模项目在真实受控 Chrome 浏览器（`1920 × 1080` 无扩展独立 Profile）下的 `S1～S5` 五场景 × 20 次中位数/P95 性能基准（含同机 `v3.1.24` 冷启动对照）、`monitor.html <= 8 MiB` 离线 `file://` 全功能自包含、`monitor/data/summary.json`（`<= 8,192 B` 原始 / `<= 2,048 B` gzip）与 `MDB1` 分块增量热更新验收。
- 类型：real-environment / scenario / benchmark-verification。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.25` `R25-01`～`R25-16`、`R25-32`、`R25-33`（无自指纯数据 `MonitorDomainBundle v1` + `MDB1` `deflate-raw`、共享根锁 `.summary-publish.lock`、剩余预算 `VirtualTableController` `<td> <= 8,000`、SPX 48 列与 Validation 五类 15 核心列统一）。
- 自动化文件与测试方法：`test_cases/test_v3125_mk25a_health_and_summary.py`、`test_cases/test_v3125_deflate_bundle_and_incremental_ui.py`、`test_cases/test_v3125_viewport_sort_filter_export.py` 与 `test_cases/test_v3125_joint_multifreq_workflow.py`（本机已完成 `MDB1` 双解码器逐字节恒等、虚拟视口预算、缓存失效、代次配对与 Node 渲染验证；真实 Chrome 渲染管线 TTI/Long Tasks 与 Apache 线上 gzip 传输字节须在真实环境实测，禁止用静态文本解析代替真实浏览器计时）。
- 适用平台：management-server（Apache2 + Basic Auth）+ 受控桌面 Chrome 浏览器（`1920 × 1080`）。

### 风险与目标

- 要防止的故障：4K 集群全量端口 DOM 撑爆浏览器内存或切页卡顿；在线首屏重复拉取已内嵌的 `.bin` 分块；同值新轮次采集因包内混入时间戳触发全量重下载；`S4` 单域增量发布持锁过久阻塞并发读取；角色切换（`nvis` / `admin`）或项目激活切换（`activation_epoch` 递增）后残留上一身份内存/搜索/导出缓存或旧 `.bin` 文件。
- 涉及的模块和状态边界：`monitor/generate-monitor-html.py`、`monitor/tools/{domain_bundle_store.py,health_classifier.py}`、`monitor/templates/{monitor_shell.html,monitor_styles.css,monitor_app.js,topology_viewer.html}`、`infra/apache/boundary.py`、`tools/{tar-for-download.py,http-doctor.py}`。
- 成功标准：`S1` 离线 `file://` 单文件 `<= 8,388,608 B`、外部请求 `== 0`、三网切页 Median `<= 120 ms`（SPX/NVL `<= 50 ms`）、`Show All` Median `<= 100 ms`、实时 `<td> <= 8,000`；`S2` 服务端冷生成 Median `<= 6.0 s`（P95 `<= 8.5 s`）、浏览器首屏 TTI Median `<= min(350 ms, 0.50 × v3.1.24_median)`、首屏编码体 `<= 0.40 × v3.1.24_gzip_bytes` 且重复 `.bin` 请求 `== 0`；`S3` `summary.json` 原始 `<= 8,192 B`/gzip `<= 2,048 B`、轮询处理 Median `<= 8 ms`、`reload == 0`；`S4` 四段计时 `server_total_wall_ms` Median `<= 3.0 s`、持锁 `lock_hold_ms` Median `<= 50 ms`、前端增量应用 Median `<= 90 ms`；`S5` 后台非激活域更新 `.bin` 预下载字节 `== 0`、顶栏徽章更新 Median `<= 5 ms`。

### 前置条件与输入

- Fixture / 项目输入：已取得当前候选树全量测试证明；管理服务器部署 9 域完整大规模项目快照，并在同一台机器、同一 Apache 压缩配置与同一无扩展 Chrome Profile（`1920 × 1080`）下先完成 20 次 `v3.1.24` 冷加载基线测量。
- 外部依赖：Ubuntu Native 管理服务器 `apache2`（启用 `mod_deflate`、`mod_headers`、Basic Auth `nvis`/`admin`）与桌面 Chrome DevTools Performance/Network 采证环境。
- 所需权限：管理机 `<operator>`（配合受控 `sudo` 触发增量重生成）与浏览器 Web 登录凭据。
- 初始状态：记录候选 Git Commit SHA、`bundle_generation_id`、`monitor/monitor.html` 与 `monitor/data/summary.json` SHA-256，`python3 -B tools/http-doctor.py --json` 状态为 `OK`。

### 步骤

1. **`S1` 离线 `file://` 自包含与 `tar-for-download.py` 断网审阅（20 次）**：
   - 运行 `sudo python3 -B tools/tar-for-download.py -p <project> -o /tmp/proj-download.tar.gz`，解压后在断网 Chrome 打开 `file:///.../runtime-tree/monitor/monitor.html`；
   - 逐一切换全部 9 个 Tab，在 `NVLink` 点击 `Show All`、自然端口排序、批量展开组、滚动到底部并执行 `Export Attention CSV`，连续记录 20 轮 TTI、切页耗时、实时 `<td>` 峰值与导出记录数。
2. **`S2 / S3 / S4 / S5` Apache 在线冷加载与分块热更新基准（各 20 次）**：
   - `S2`：清空缓存与 `sessionStorage`，分步测量服务端空缓存冷生成耗时与浏览器打开 `http://192.0.2.10:8080/monitor/monitor.html` 首屏 TTI、响应头（`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`X-Authenticated-Principal`）及额外 `.bin` 请求数；
   - `S3`：停留在 `IB` 域（设搜索词与排序），执行 20 次无变化轮询与同值新轮次核验，记录 `summary.json` 原始/gzip/含头字节、JS 耗时与焦点/滚动锚点保持情况；
   - `S4`：每轮更新 `IB` 快照（新增 2 告警、恢复 1 告警），记录后端四段计时（`domain_build_ms`、`lock_wait_ms`、`lock_hold_ms`、`server_total_wall_ms`）与前端热更新耗时；
   - `S5`：停留在 `IB` 域，仅更新后台 `NVLink` 与 `ZTP` 域 20 次，验证后台 `.bin` 预下载字节为 `0`、切入 `NVLink` 时才按需拉取最新分块。
3. **代次淘汰、鉴权失权与跨项目激活隔离核验**：
   - 连续发布推进 `>= 3` 代验证 `N-2` 旧 `.bin` 回收与前端 `404` 自动重取新 `summary.json` 恢复；切换 `nvis <-> admin` 账号、模拟 `401` 响应及执行 `01-a-setup.py` 切换项目推进 `activation_epoch`，核查旧项目的 `.bin` 文件与前端 DOM/内存缓存立即清零。

### 预期结果

- 正向结果：全部 5 个场景 × 20 次观测的 Median 与 P95 均满足量化门禁，失败次数 `== 0`，离线单文件与在线增量视图展示、筛选、排序和 CSV/XLSX 导出逐行一致。
- 拒绝/失败结果：未授权或 `401/403` 立即停止轮询并清空敏感视图缓存；旧代次退至 `<= N-2` 后访问旧 `.bin` 返回 `404` 并由前端无感收敛至最新代次。
- 不允许发生的副作用：首屏重复请求内嵌分块；后台非激活域静默拉取大体积 `.bin`；跨项目切换后残留上一项目 `.bin` 可被 URL 直接读取。
- `v3.1.26` 复用本卡进行同机 Apache 实测，保留 `v3.1.24` 基线。冷生成 P50 ≤ 6.0 秒、P95 ≤ 8.5 秒，热生成 P50 ≤ 5.0 秒。解析开始即采样全页单元格峰值，核验六表滚动、三网四档 CSV 与三档 XLSX，切换用户后验证轮询停止及旧数据清场。本地回环测试仅覆盖浏览器和协议行为。
- 需要保存的证据：同机 `v3.1.24` 与 `v3.1.25` 5×20 原始计时/字节 CSV、HTTP 响应头快照、`http-doctor.py --json` 输出及离线/在线关键 Tab 脱敏截图。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：在 `.summary-publish.lock` 外并发触发渲染验证锁等待与代次单调性；模拟 `404` 旧分块与 `401` 失权验证前端恢复与清缓存。
- 清理/回滚验证：测试结束后清理 `/tmp/proj-download.tar.gz` 与临时解压目录，复核活动项目归位且 `http-doctor.py` 全绿。
- 重复执行与幂等性：重复运行 `generate-monitor-html.py --scope prod --no-p2p-convert` 产出的各域 `content_sha256` 逐字节恒等。

### 自动化状态

- [x] 已加入 `test_cases/test_v3125_deflate_bundle_and_incremental_ui.py`、`test_cases/test_v3125_viewport_sort_filter_export.py` 与 `test_cases/test_v3125_joint_multifreq_workflow.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3125-MULTIFREQ-AUTO-AND-RAM-VAULT-001 — Linux 管理服务器 Apache CGI + `systemd` 常驻 Worker 多频调度、Linux `root` 私有命名空间降权入口、真实交换机配置备份恢复、RAM 口令熔断及轨道 B `device_lifecycle` 系统 DHCP 重载 / `hotfix --rollback` 真机验证

### 基本信息

- Case ID：`TC-REAL-V3125-MULTIFREQ-AUTO-AND-RAM-VAULT-001`
- 名称：Ubuntu Native 管理服务器上的 Apache CGI 多频 `Auto` 调度器（`Device / Link / Config` + CAS + 四元组回执）、Linux `EUID 0` 私有命名空间特权降权入口、真实交换机非空公钥登录与 `yaml-collect.py` `startup.yaml` 备份恢复、RAM 口令首台熔断防锁号、轨道 B `device_lifecycle.py replace` 系统 DHCP 重载及 `tools/hotfix.py` 宿主 CGI 同步与 `--rollback latest` 真机验证。
- 类型：real-environment / integration / transaction / security。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.25` `R25-17`～`R25-24`、`R25-28`～`R25-31`、`R25-37`（分频自动任务与 RAM 口令保险箱、双轨免 `load` 身份更新、官方 20 位封存微发布与系统 DHCP 闭环、`hotfix.py` 七项生产加固及 `exec_trace` 退出码保真）。
- 自动化文件与测试方法：`test_cases/test_v3125_auto_scheduler_and_ram_auth.py`、`test_cases/test_v3125_lifecycle_diff_and_hotfix.py`、`test_cases/test_v3125_mk25a_health_and_summary.py` 与 `test_cases/test_v3125_joint_multifreq_workflow.py`（本机已完成状态机、CAS、口令熔断、20 位封存 5 路读取器、Pin 守卫与 `--rollback` 三重核验模拟；真实 Linux `systemd` 命名空间、`AF_UNIX` 套接字、真实交换机 `sudo` 备份恢复与 `isc-dhcp-server` 实机放行须现场验证）。
- 适用平台：Ubuntu 22.04 / 24.04 Native management-server + Cumulus / NVOS 交换机 + ISC DHCP Server。

### 风险与目标

- 要防止的故障：双浏览器并发修改 `Auto` 周期互相静默覆盖；错误 `sudo` 口令并发打爆全网交换机导致账号锁定；Worker 重启后丢失周期配置或将空密码发往交换机；轨道 B `device_lifecycle.py replace` 只改仓库文件未重载系统 `isc-dhcp-server` 导致新换交换机拿不到管理 IP；`hotfix.py` 热修 CGI 未同步 `/usr/lib/cgi-bin/*-control` 导致线上未生效或回滚破坏文件。
- 涉及的模块和状态边界：`monitor/switch-collection-control.cgi`、`monitor/switch-collection-worker.py`、`monitor/tools/auto_schedule_contract.py`、`ztp/backup/yaml-collect.py`、`tools/{release_publisher.py,device_lifecycle.py,hotfix.py,http-doctor.py}`、`DAY0-Prepare/11-load.py`。
- 成功标准：CGI 鉴权与 `AF_UNIX` `.yaml-backup.sock` 权限/inode 绑定严密，过期 `expected_schedule_version` 返回 `409`；Linux `EUID 0` 私有命名空间入口正确降权且解释器异常立即 Fail-Closed；真实交换机完成 `startup.yaml` 备份与恢复闭环；单平台首台认证失败立即阻断同批未发交换机并置 `auth_halted=True`，`systemctl restart http-ztp-collection-worker` 后保留已保存周期、清空 RAM 口令且零历史补跑；轨道 B `replace` 在 `< 2s` 内完成 20 位封存发布、`dhcpd -t` 校验与 `isc-dhcp-server` 重载；`hotfix.py` 同步更新 `/usr/lib/cgi-bin/*-control` 并经 `--rollback latest` 逐字节无损回退。

### 前置条件与输入

- Fixture / 项目输入：已取得当前候选树全量测试证明；Ubuntu Native 管理服务器位于 `/home/<operator>/http`，包含测试或维护窗口授权的可控交换机样本与非生产测试台账（未获明确授权严禁写入生产在线 Google Sheet）。
- 外部依赖：`apache2`、`isc-dhcp-server`、`http-ztp-collection-worker.service`、至少 1 台可达测试交换机。
- 所需权限：Web `nvis`（读写）与 `admin`（只读）账号、管理机 `<operator>` 与 `sudo` 权限。
- 初始状态：先用 `tar-for-download.py` 留存项目热备快照；确认 `http-doctor.py` 与 `systemctl is-active apache2 http-ztp-collection-worker` 正常。

### 步骤

1. **Apache CGI 双标签页 CAS、多频 `Auto` 调度与 Linux 特权降权入口核验**：
   - 用 `admin` 账号向 `/cgi-bin/switch-collection-control` 发送 `POST` 验证返回 `403`；用两个 `nvis` 浏览器标签页同时打开 `Auto` 弹窗，标签页 1 提交勾选 `Device (1h) + Link (30m)` `Apply` 确认四元组回执 `confirmed=true`，标签页 2 持旧 `expected_schedule_version` 提交验证返回 `409`；
   - 核查运行中 Worker 进程 UID/GID 为非 root `<operator>`、`.yaml-backup.sock` 权限与目录隔离符合最小权限契约。
2. **真实交换机 `startup.yaml` 备份恢复闭环、RAM 口令首台熔断与 Worker 重启核验**：
   - 对至少 1 台测试交换机验证非空 SSH 公钥登录，在 Web `Auto` / `Backup Config` 注入正确口令触发 `yaml-collect.py` 拉取 `startup.yaml`，核验备份产物完整性并在受控测试机演练配置恢复；
   - 在测试批次故意输入 1 次错误备份口令（`cred_ver=1`），确认首台认证失败后立即熔断跳过同平台剩余未发交换机（防账号锁定），随后更新正确口令（`cred_ver=2`）验证恢复；执行 `sudo systemctl restart http-ztp-collection-worker`，确认周期保留、RAM 口令清空（`has_password == false`）且不补跑历史轮次。
3. **轨道 B `device_lifecycle.py replace` 系统 DHCP 重载与 `hotfix.py --rollback` 实机演练**：
   - 在启用 DHCP 的测试环境运行 `sudo python3 -B tools/device_lifecycle.py replace -p <project> --devices <test-sw> --new-mac 02:00:00:00:09:99 --new-sn TESTSN0999 --intent rma --apply -y`，验证 `< 2s` 生成 20 位 `generations/<id>`（内部无 `generation-report.json`）、通过 `dhcpd -t` 并重载 `isc-dhcp-server`，测试客户端凭新 MAC 领到预期固定 IP；
   - 对 `monitor/switch-collection-control.cgi` 执行 `sudo python3 -B tools/hotfix.py --dry-run`、正向热修、`sudo python3 -B tools/hotfix.py --list --json` 与 `sudo python3 -B tools/hotfix.py --rollback latest -y`，核查仓库文件与 `/usr/lib/cgi-bin/switch-collection-control` 同步更新并逐字节恢复原 SHA-256，`http-doctor.py` 全绿；若获授权配置非生产测试在线表，仅在 `--precheck-only` 通过后验证冲突保护（无授权跳过在线写表）。

### 预期结果

- 正向结果：多频自动调度、RAM 口令保护、真实备份恢复、`< 2s` 换机 DHCP 闭环与 `hotfix` 正反向操作全部一次通过且审计留痕完整。
- 拒绝/失败结果：只读账号 `POST` 返 `403`；过期 `schedule_version` 返 `409`；单改 `control_auth.py` 漏传持锚文件被 `hotfix.py` 零写盘拦截；错密首台即停。
- 不允许发生的副作用：口令明文落盘或出现在 `ps` / 日志 / `99-output-trace/`；未授权写入生产在线 Google Sheet；换机破坏其余在线设备 DHCP 服务。
- 需要保存的证据：CGI 请求/响应脱敏日志、`auto-schedule.status.json`、`generations/<20位id>` 目录清单、`systemctl status isc-dhcp-server`、`hotfix --list --json` 前后输出与 `http-doctor.py --json` 回执。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：注入双标签页旧版本号并发 `POST`、单次错密熔断、单边修改锚定文件触发 Pin-Integrity Guard 拦截及 Worker 服务重启。
- 清理/回滚验证：通过 `hotfix.py --rollback latest` 恢复系统 CGI 端点，通过 `device_lifecycle.py replace` 恢复测试交换机原 MAC/SN，确认所有文件 SHA-256 与初始快照一致。
- 重复执行与幂等性：目标身份未变时重跑 `device_lifecycle.py replace` 立即 `0` 写盘幂等返回 `0`；`hotfix --list` 纯只读零副作用。

### 自动化状态

- [x] 已加入 `test_cases/test_v3125_auto_scheduler_and_ram_auth.py` 与 `test_cases/test_v3125_lifecycle_diff_and_hotfix.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）

## TC-REAL-V3125-PLATFORM-JSON-PARITY-AND-IB-ARCHIVE-001 — 多型号交换机（`SN2201` 复测、带光模块/非空应用/非零 `QP1` 的 `NVLink`、Cumulus OOB 非交互 SSH `$PATH` 下 BMC FDB 实采恢复核验、XDR `IB` 原始 `.tgz` 与真实 HCA `PortGUID`）双格式采证与真实 UFM 绿色零条闭环

### 基本信息

- Case ID：`TC-REAL-V3125-PLATFORM-JSON-PARITY-AND-IB-ARCHIVE-001`
- 名称：多型号真实交换机（`SN2201` 直流 PSU 例外复测、含光模块/非空应用/非零 `QP1` 计数的 `NVLink`、Cumulus OOB 非交互 SSH `$PATH` 补齐后 `bridge -j fdb` BMC 端口实采恢复、XDR `IB` 完整 `.tgz` `.aports`/`.pm_agg` 完整性与真实服务器 HCA `PortGUID` 宽松匹配）双格式采证及在线健康 UFM `green_zero_eligible == True` 全绿闭环验证。
- 类型：real-environment / integration / hardware-parity。状态：**NOT RUN / REAL_ENV REQUIRED**。
- 对应需求或缺陷：`v3.1.25` `R25-05`、`R25-17`～`R25-20`、`R25-34`～`R25-36`（升级衔接 `TC-REAL-V3124-NV-VERIFY-BENCHMARK-001`：Layer-2/3 NVUE JSON 归一化、Step 0 `SN2201_M` 前置归一、非交互 SSH `$PATH` 补齐、XDR `.aports` 缺件拦截、真实 HCA `PortGUID` 宽松核线与 UFM 绿色零条资格门禁）。
- 自动化文件与测试方法：`test_cases/test_v3125_switch_json_collectors_and_cron.py`、`test_cases/test_v3125_json_collectors_and_normalizer.py` 与 `test_cases/test_v3125_mk25a_health_and_summary.py`（本机已完成归一化真值表、`$PATH` 注入、`.aports`/`.pm_agg` 损坏负例、`PortGUID` 宽松匹配与八段计时缓存等价验证；真实硬件计数器、非交互 SSH 权限环境与健康 UFM 实时快照须在现场只读核验）。
- 适用平台：management-server + Cumulus Linux（`SN2201` / `SN5600` OOB & SPX）+ NVOS XDR IB（`QM9700` / `Q3400` + UFM HA）+ NVOS NVLink（`N5500_LD`）。

### 风险与目标

- 要防止的故障：非交互 SSH 下 `/sbin`/`/usr/sbin` 不在默认 `$PATH` 导致 `bridge -j fdb` 静默漏采机柜内服务器 BMC MAC；部分交换机 `lldpcli` 权限拒绝被吞没错误码；`SN2201_M` 直流机型正常 `PSU == "-"` 被误判故障或反过来掩盖同机真实红口故障；XDR `ibdiagnet` 归档缺失 `.aports` 静默退化漏检拆分口；UFM 采集缺包/失败时被误标为绿色 `0` 条异常口。
- 涉及的模块和状态边界：`ethernet/monitor/{sw-info.sh,sw-link.sh}`、`monitor/collector-cron.py`、`monitor/tools/{nvue_json_normalizer.py,legacy_projection_adapter.py,health_classifier.py}`、`tools/{helper-nv-verify.py,bcm-device-sync.py,topology_refresh.py}`、`tools/lldp-analyze-tool/`、`tools/ibdiagnet-analyze-tool/`。
- 成功标准：① 完成受管交换机 `known_hosts` 严格身份登记后，记录首个可用域发布时延与全域采集完成时延；② 相同操作员账号、相同非交互 SSH 发射路径下，`sw-info.sh` 补齐 `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` 后真实恢复 OOB 交换机 `bridge -j fdb` 可归属主机 BMC 端口，且若存在 `lldpcli` 权限受限设备原样保留非零退出码与 `stderr` 诊断；③ `SN2201_M` 单纯直流 `PSU == "-"` 归入 `Good`，若叠加红口/部分采集异常仍准确落入 `Problem` / `Incomplete`；④ 含真实光模块与非零 `QP1` 的 `NVLink`、带 `.aports`/`.pm_agg` 的 XDR `IB` `.tgz` 与真实服务器 `0x[0-9a-f]{16}` HCA `PortGUID` 经 `topology_refresh.py` 准确分离 `Matching` 与 `Loose_Matching_Links`；⑤ 在线健康主 UFM 6 类 REST 包齐全且 `unhealthy_ports == []` 时，`green_zero_eligible == True` 并在页面展示绿色 `0`。

### 前置条件与输入

- Fixture / 项目输入：已取得当前候选树全量测试证明；现场项目具备包含 `SN2201`、OOB Leaf、SPX、XDR IB、NVLink 及 `server_ufm` 的 `02-devices_config.csv`，以及含真实服务器网卡 MAC 与可选第 9 列 HCA `guid` 的 `04-host-interfaces.csv`。
- 外部依赖：管理服务器免密 SSH 密钥与已完成严格公钥核验的 `known_hosts`、在线主备 UFM 服务。
- 所需权限：管理机 `<operator>` 只读采集权限；全程只读采集与本地拓扑重算，不改动交换机运行配置。
- 初始状态：记录采集前 `summary.json` 代次与 `topology_refresh.py` 基准报告摘要。

### 步骤

1. **`known_hosts` 严格登记核查与非交互 SSH `$PATH` 下 BMC FDB 实采恢复验证**：
   - 核实目标交换机（含曾发生更换或重装的 OOB Leaf）SSH 主机密钥已在管理机 `known_hosts` 严格登记；
   - 以运行采集器的同一 `<operator>` 账号触发 `python3 -B monitor/collector-cron.py --network ethernet --scope prod`，检查生成的 `.info` 归档中 `bridge -j fdb` 采回的下行 BMC MAC 数量与 `Eth Link Validation` 恢复归属端口数，同时核查无权限命令是否诚实记录非零 `rc` 与 `stderr`。
2. **多平台 `helper-nv-verify.py` 双格式对账、`SN2201` 真值与 XDR IB `.tgz` / HCA `PortGUID` 核线**：
   - 对 `SN2201`、带光模块/非零 `QP1` 的 `NVLink` 与 XDR `IB` 代表样本执行 `python3 -B tools/helper-nv-verify.py --csv <sample_csv> --mode verify --all --skip-config --out <dir>`，确认 JSON 与文本路径关键链路字段、光模块原生告警及 `QP1` 计数对齐；
   - 核验最新 `ufm-ibdiagnet` `.tgz` 内含非空 `.aports` 与 `.pm_agg`，填入真实服务器 HCA `PortGUID` 至 `04-host-interfaces.csv` 后连续运行两次 `python3 -B tools/topology_refresh.py -p <project> --scope prod --json`，比对八段冷/热刷新耗时及 `Matching` / `Loose_Matching_Links` 稳定性（新增 SSH 连接数 `== 0`）。
3. **在线健康 UFM 全量观测与绿色零条闭环验证**：
   - 执行 `python3 -B monitor/collector-cron.py --network infiniband --scope prod` 与 `python3 -B monitor/generate-monitor-html.py --scope prod --no-p2p-convert`；
   - 在健康 UFM 主节点返回完整 6 类 REST 快照条件下验证 `green_zero_eligible == True`、`Switch Status` 与 `IB Link` 正确呈现绿色 `0`（若存在真实不健康口则精确区分 `sw` 红标与 `peer-host` 琥珀标，绝不漏报）。

### 预期结果

- 正向结果：三网多型号交换机批量 JSON 采集、OOB FDB 主机归属、HCA `PortGUID` 宽松核线与 UFM 健康状态闭环准确无误，热增量 `topology_refresh.py` 秒级收敛且结果与干净冷算 100% 一致。
- 拒绝/失败结果：未登记 `known_hosts`、`COL-ID-GUARD` 身份失配、缺 `.aports` 或 UFM REST 超时截断均被诚实标记隔离，绝不伪造全绿状态。
- 不允许发生的副作用：为规避权限提示而在采集脚本中静默提权或使用 `2>/dev/null || true` 抹平真实错误码；改动任何交换机或 UFM 配置。
- 需要保存的证据：脱敏后的首域/全域采集耗时记录、`helper-nv-verify.py` `summary.json`/`consumer.json`、`topology_refresh.py --json` 冷热八段计时回执及 `monitor.html` 对应视图截图。

### 故障注入与清理

- 并发、超时、异常、重启或输入篡改：仅在 `/tmp` 隔离私有副本上复测删除 `.aports` 触发 `DataIncompleteError` 拒绝，绝不篡改项目 `99-output-monitor/` 正式归档。
- 清理/回滚验证：清理 `/tmp` 下的离线测试副本与 `helper-nv-verify` 临时采证目录（`0700`），确认无残留 SSH `ControlMaster` 套接字。
- 重复执行与幂等性：连续执行只读采集与 `topology_refresh.py` 完全幂等，对生产网络零写操作。

### 自动化状态

- [x] 已加入 `test_cases/test_v3125_switch_json_collectors_and_cron.py`、`test_cases/test_v3125_json_collectors_and_normalizer.py` 与 `test_cases/test_v3125_mk25a_health_and_summary.py`
- [x] 修复前能够稳定失败
- [x] 修复后通过
- [x] 已纳入全量 discovery
- [x] 需要真机的部分已加入 `REAL_ENVIRONMENT.md`（本卡，NOT RUN；未现场执行前不得写 PASS）



## TC-REAL-27-01 — 管理机、设备分类、监控和真实 Apache

**OPEN / NOT RUN / REAL_ENV REQUIRED**。R27-01、02、04～12、18～24。由获授权人员使用隔离的 Ubuntu 管理机及测试交换机执行。生产验证限只读。使用原生 Apache、实际浏览器、两轮时间明确的设备归档、P2P、独立机柜模板和有权限读取 startup.yaml 的操作员密钥。先留存当前版本、备份目录、分类表、调度状态、Apache 配置与系统解释器路径。测试帐号和设备须与生产隔离。

1. 普通操作员执行带 --no-upgrade 的 --diff，检查下一步命令。确认只读操作不修改部署。核对专用 venv 及 Doctor 的平台选择。经批准运行测试项目 setup/load 后核对本轮 P2P 和 IB、NVSwitch 管理端点。局部升级计划只出现所选设备，普通采集仍用完整项目。单机验证 SSH 公钥准备、初始化跳板和指定直连，勿对生产重置。
2. 在真实 Apache 下登录，检查 Ethernet Diagram 内嵌和新窗口的 HTML 与 SVG 首次 GET 均返回 200，搜索、缩放、拖动、导出可用。记录响应类型和耗时。确认项目清单、私钥、目录索引不可读取。检查新拓扑与局部刷新同步生效，规划缺失时显示 Unknown。
3. 验证手动和周期 Device、Link、Backup 的进度、日志、Last-Run 和按钮互斥。用测试账号核对 root Worker 下的操作员身份。检查同一轮 ibdiagnet 只运行一次，成功后失败计数清零。对照 SPX 并发耗时、ETH 异步写入和浏览器 Collection，保留同一轮的脱敏状态、时间和请求回执。不得记录密码。
4. 失败或超时保留上一轮有效报告。停止测试调度，确认任务退出，恢复测试清单和服务配置，清除临时授权与隔离输出，核对无生产变更。离线覆盖见 test_v3127_inventory、test_v3125_auto_scheduler_and_ram_auth、test_v3126_monitor_page_workflow 及 test_apache_publication_boundary。

## TC-REAL-27-02 — 镜像完整性和已有 HA 双机升级

**OPEN / NOT RUN / REAL_ENV REQUIRED**。R27-13～17。仅获授权人员在隔离设备维护窗口执行。存在业务切换、重启和数据不可用风险。准备已核准的升级包、恢复镜像、控制台、配置备份、两台同步的 HA 测试节点与明确回退方案。先确认版本、健康、VIP、quorum 和 DRBD。

1. 只读检查无安装包的设备版本、按别名识别的管理分组和 canary 显示。分别在 XDR、NVLink、NDR、UFM、ZTP 测试可用的复用和新传方式。核对缺少 .sha256 时原检查保留，存在时使用实际镜像对应的文件。隔离环境注入不匹配后确认未安装、未解包、未重启，清除测试副本并复测。
2. 新部署按原流程。已有集群先运行 ha-upgrade 计划，核对在线主备，再按批准方案执行。记录各节点版本与 HA 状态、切换次数、VIP 归属。备用达标且健康后才允许切换，确认服务恢复再处理原主节点。任一状态不明立即停止，按现场恢复方案处理。重跑计划不得重复升级达标节点。
3. 保存脱敏日志与镜像摘要，移除临时文件，复核服务和副本同步，不自动切回。模拟验证见 test_v3127_operations、test_ufm_setup_upgrade 和 test_fleet_engine。

## TC-V3128-001　独立 SPX 与三网核线、现场发布验收

**OPEN / NOT RUN / REAL_ENV REQUIRED**。R28-01～04、06、07。自动化基线见 test_v3128_inputs、test_v3128_validation、test_v3128_passwords、test_v3128_pages。使用获授权的隔离项目、Ubuntu 原生 Apache、两台测试交换机和实际 SPX P2P、sw-info、sw-link 样例。准备不同的 ETH 和 SPX 凭据、两个目标版本、带明确接口冲突和额外未知地址的单成员 bond、独立备份目录。不得使用生产设备测试错误密码。

1. 备份输入与当前发布指针，在隔离机运行分类和部署预检。验证 eth_spx 只进入 ETH，SPX 独立选版本，两个入口均有单独锁。使用三种 SPX 角色、mini 及第三方来源，核对配置和备份路径。断开测试来源时旧发布不变。
2. 单次与自动采集各跑一轮，核对四组凭据互不回退，单独清空 SPX 后 ETH 不受影响。核对旧书签、11 页、同批 ETH/SPX/IB 工作表和浏览器六类、端口身份及刷新时间。已登记冲突不得放行，额外未知 MAC 不单独否决。核对认证后的报告、分片、图表下载和状态目录拒绝访问。
3. 留存提交、审批窗口、脱敏状态、时间、数量和文件摘要。核对失败立即暂停测试，避免重复认证。停止隔离调度，清空内存密码，恢复测试配置与原发布指针，回收测试文件。真实 SPX 样例到位前仅可记录样例覆盖。

## TC-V3128-002　BCM 与 Minerva 只读设备采集

**OPEN / NOT RUN / REAL_ENV REQUIRED**。R28-04、05、08。自动化基线见 test_v3128_collection、test_v3128_pages。经授权使用隔离项目与 root SSH 免密的 Ubuntu 节点，准备一对 BCM、Minerva 官方只读接口、脱敏响应及独立证书。禁止主动切换 HA 或修改受管节点。

1. 单次和周期 Device 各采集一次，核对 BCM 初始安装版本、Ubuntu 版本、主备、当前 HA 检查、Interfaces 本机接口、BGP 受管统计。对照原始 Category 和 UP，空分类不计入。只用已保存的 FAILED 输出回放异常。服务器不进入 Link、Backup、升级和 ZTP。
2. 比较本机 MAC 回填前后来源行，其他来源不变。检查 Minerva 在 SPX 首组。关闭 REST 时只用 SSH，启用后按确认的 API 与证书查询，不使用 BCM 的私钥。记录脱敏结果、涉及的输入及摘要，禁止保存私钥或密码。
3. 缺授权或真实响应时标为未测。异常时停用隔离任务并保存只读证据，恢复原接口表和项目，撤销临时授权并清理证书。
