# InfiniBand 交换机统一升级脚本

## v2 入口：upgrade2.py（2026-10-23，与下面的 upgrade.py 并存）

`upgrade2.py` 是可选升级引擎，v1 仍是默认；`upgrade.py` 本身不变，
只读巡检仍用 `upgrade.py --inspect-only`。v2 有独立的输入、运行时和路线覆盖规则，不能套用 v1 的全部规则。真实设备验收 NOT RUN，
见 `test_cases/REAL_ENVIRONMENT.md` 的 `TC-REAL-IBSW-V2-001`。

v2 的渲染和 owned runner 不依赖 v1 专用文件：无需 `upgrade.py`、`upgrade.sh`、
`requirements.txt` 或 v1 的 driver、inputs、pipeline、scp、`_package_common` 模块。
它仍使用同一套共用模块，以及同一选定脚本目录的 `upgrade-component.sh`、
`upgrade-owned-runner.sh`；缺入口或选定模板时拒绝，不拿另一目录的模板顶替。
仅有 v1 入口的旧 canonical/flat 布局仍执行原来的完整性检查；同一脚本目录内 v1/v2 并存不算布局冲突。

### v3.1.4 的入口、输入与运行中变化

- 顺序是 root 操作员身份切换 → 固定 venv 审核及至多一次重新执行 → 共用运行守卫。依次检查
  `~/.venvs/http/ibsw-upgrade`、`~/.venv-upgrade`，使用固定的八项 SSH 运行时版本和 PyYAML；不自动安装，
  不读取 v1 的 `requirements.txt` 作为 v2 依赖。保留原解释器参数、脚本参数和继承的业务 FD。
- `--project` 优先，否则使用当前激活项目；没有项目或指针错误以 2 退出，不把输出写回代码树。
  有项目 `ib.csv` 就用它，否则用 `02-devices_config.csv`。默认 P2P 是项目 `p2p.xlsx`。
  先比对独立 `ib.csv` 与项目 02 清单，再解析凭据、联系设备或创建证据；没有独立 ib.csv 不做此比较。
  差异逐条写 `INVENTORY MISMATCH: <hostname>; <column>; ib.csv=<value>; 02=<value>; <kind>`。
  内部调用的 `--inventory-checked` 只跳过这次比较，不跳过输入校验或设备选择。
- 缺失或不可读的可选 OS 候选被排除，但每个必经阶段仍须有可读镜像，不能跨过缺失阶段；仅受影响设备记
  `REVIEW_REQUIRED / OS_PACKAGE_ROUTE_UNAVAILABLE`。已选择的 BIOS/CPLD 镜像不可读则整轮 HOLD，未选择的不要求。
- 运行中锁定私钥、管理公钥及 venv RECORD 列出的文件元数据（排除 pycache）；CSV/global/P2P 不锁。
  缺 RECORD 打 `[LOCK] WARN`，单个 RECORD 条目 stat 失败时不锁该条目；这不豁免必需的私钥/管理公钥。
  锁定项变化后停止新的传输/升级，在途工作跟踪完，汇总 `INPUT_CHANGED: <路径>`、以 2 退出。
  适用的 known_hosts 只取启动快照，不锁、不重载；每个发生变化的路径只提示一次
  `[KNOWN_HOSTS] <path>: modified during the run; this run keeps the snapshot taken at start`，继续本轮。
- SDK 基类的精确 `SSHException` 断开与 inactive 会话按连接中断回到探测；认证/主机密钥子类不被放宽。
  REQUESTED 前失败与请求后确认不明保持区分；修复配置上传失败不自动重发。

### canary 与项目路线记录

OS 优先选择预检 PASS 的健康设备，按未覆盖路线长度从长到短、同长按 CSV 顺序；强制放行设备只承担健康组未覆盖的独有段。
没有历史记录、没有强制设备时，所有健康 canary 均完成该组件才放行其余设备，不能任一成功就放行。
记录覆盖及强制独有段采用逐段证明，第一跳前所有必需段都须就绪；强制设备失败只挡依赖其独有段的设备。
BIOS/CPLD 组件只选第一个健康代表（全为强制设备时选第一个），不按不同起点额外增加代表。

默认记录在项目 `99-output-ib_nvl/bringup/xdr-upgrade-v2-logs/canary-routes.jsonl`，无额外锁或过期策略。
九字段为 `component`、`from_version`、`to_version`、`image_files`、`sha256`、`run_id`、`hostname`、`utc`、`canary`；
CPLD 同时绑定烧录和刷新镜像及各自 SHA。只有实际下发并 VERIFIED 的段追加，AT_TARGET 不作为通过证明；显式 skip-canary
仍记录实际已验证段。用 O_APPEND、flush/fsync 追加，旧尾半行只补换行；坏行忽略，不可读提示一次并视为无覆盖，写失败按证据错误停止。
`--plan` 只说明每段已有记录依据，不选择 canary；实际运行的逐段输出说明记录 run/host、当前代表或明确的 skip。

```bash
python3 -B upgrade2.py --project <项目目录>                       # 只出计划，不写交换机
python3 -B upgrade2.py --project <项目目录> --os --upgrade -y      # 升级 OS
python3 -B upgrade2.py --project <项目目录> --devices 'spine*' --upgrade -y
```

- **先判定 ztp-server 接口速率**（问密码、连设备之前），打印一行 `[LINK]`：
  - 低于 10G：OS 镜像按 OOB leaf 接力。每组只从 ztp-server 拉一份，其余由已拿到的交换机用 scp + 密码传给同组，每台同时最多供 4 台；
  - 10G 到 100G 以下：每台直接从 ztp-server 拉，错峰窗口 `60 × ceil(N/16)` 秒，同时下载不超过接口 Gbps × 0.8；
  - 100G 及以上：错峰窗口 `60 × ceil(N/32)` 秒，不设并发上限；
  - 判定不了的接口栈按 1G 处理（接力）；`--server-link` 可以指定。
  - P2P 管理链路与清单按短名（第一个「.」之前、不分大小写）对应 OOB leaf；对不上时仍按「带 `-` 边界的后缀」兜底（v3.1.7）。
- **名字规则**（v3.1.7，I-007）：每台的身份核对（含 `--pin-unknown-host-keys` 首次登记前的核对）按短名比主机名，
  eth0 MAC 照旧必须相同；清单里两行 IB 短名相同（不同域也算）时打印 `ERROR: duplicate short host names: <短名>: <主机名>, …`
  并以 2 退出，在选设备和连任何交换机之前。
- **`--devices` 的写法**（v3.1.7，R-003）：与 initial-setup、UFM 的 `--node`、cron.sh 共用 `tools/hostname_ranges.py`。
  一个参数里可写逗号名单（如 `example-ib01,example-ib02`），每一项由三种成分自由组合：固定文字加 `*`（`ew-leaf*`、`*spine*`）、
  两端位数相同的数字范围（`ew-leaf[001-039]`）、单个字母的范围（`ib-pod[a-d]`，区分大小写）；R-002 的合并输出可以原样复制进来。
  不带「.」的项按短名比（清单写全名也能用短名选中），带「.」的项比清单原值；其余部分不分大小写。
  已取消的 glob 写法（`?`、`[abc]`、`[!a-c]`）和 `[1-12]`、`[a-D]` 这类写法在找项目之前就报 `ERROR: --devices: …` 并以 2 退出，
  错误里列出三种写法；有项没匹配上时一次列出全部没匹配上的项（`ERROR: --devices: no device matches …`），同样以 2 退出，
  不连任何交换机。输入被挡的设备（如缺 eth0_mac）照旧在候选里，被选中时照旧记为输入问题。
- **多个 HTTP 地址**（2026-10-24）：`common.mgmt.http.address` 可以是一个地址或地址列表（每个 ztp-server 网络一个）。
  每台交换机用 `ip route get <交换机>` 出口上配置的那个地址下载（`[HTTP]` 一行列出）；出口上没有、有多个而无法确定、
  或者没有路由时，该设备只做只读预检，需要升级就记 FAILED（`HTTP_SERVICE_ADDRESS_NONE` / `_AMBIGUOUS` / `_NO_ROUTE`），
  不写任何东西，也不会改用别的网络上的地址。多个出口时按最慢的出口决定分发方式。
- **OOB 分组**来自 `--p2p`（默认项目里的 `p2p.xlsx`）中每台 eth0/mgmt 的对端，打印一行 `[GROUPS]`。
- **所有包都先暂存再安装**：OS、BIOS、CPLD 都先放到 `/home/admin` 并在交换机上校验 sha256，
  再用 `local` 方法安装。`--method http|scp` 只决定交换机从 ztp-server 拉包的方式。
- **主进程加三类 worker**：检查（预检、验证，验证优先）、升级（OS/BIOS/CPLD 各一池，脚本启动即交出设备）、
  探测。探测分两个队列：
  - upgrading Q：每 30 秒 ping，每 2 分钟 SSH 读 boot_id 和脚本状态；ping 不通 1 分钟后进入 rebooting Q；
  - rebooting Q：每 15 秒 ping → TCP/22 → SSH 读 boot_id → nvued → `nv show system version`；
  - 第 5 步成功后交回主进程；真实重启的设备先固定等 30 秒（主循环定时器，计入下发起的设备期限，
    不重置；R-024），再安排验证。不重启的作业和同一次开机内的验证重试不再等。
- **超时只算设备时间**：下发到就绪 60 分钟、upgrading Q 停留 30 分钟、就绪检查 15 分钟，都从下发起累计；
  在本机排队的时间只记录，不计入。就绪检查按 2026-10-24 的 v1 日志放宽（最慢 718 秒，见 V2-DESIGN 第 11 节）。
- **密码输错保护**：问到密码时（`--upgrade` 或 `--password`），先在第一台 TCP/22 有响应的设备上只用密码登录一次、
  只执行 `true`，不写任何东西；被拒就重输，最多 3 次，第 3 次仍被拒退出（退出码 2），什么都没改。预检中若仍有设备
  拒绝密码，整批 HOLD：不再启动新的预检，尚未预检的设备记 SKIPPED（`PASSWORD_REJECTED_HOLD`），汇总写明这些设备没有写入。
- **进度**每 30 秒一块：`main` 显示未处理的事件数，`check`、`upgrade`、`probe`、`distrib` 各显示忙碌数、排队数和最长等待；
  另外列出停留过久的设备。
- **防重复下发**：下发前在同一会话内复查。设备上还有升级步骤在跑记 BUSY；本次开机以来请求过安装记
  `PREVIOUS_INSTALL_PENDING`。两者都不下发，记 REVIEW_REQUIRED。发出启动命令前先写 `dispatch.json`（REQUESTED）。
- **并发默认值**：检查 worker 16（只读），升级 worker 8，在途 32。
- **汇总里的「MANAGEMENT KEY REJECTED」**：预检时管理公钥被拒的设备单独列出，只报告。不需要安装的设备公钥不会被改，
  带 `--upgrade` 重跑也补不上，汇总给出 `ssh-copy-id -i <管理公钥> admin@<地址>`；`--plan` 没带 `--password` 时说明没有尝试密码。
- **Ctrl-C**：第一次停止新的分发和下发，继续跟踪在途设备直到有结果；第二次立即退出，在途设备记 UNKNOWN。
- **v3.1.6 增量**（指导 8.25）：
  - **组件判定出错只挡该组件**（G1）：BIOS/CPLD 的固件查询或版本判定出错，只挡这一个组件，OS 和其他组件照升；
    该台结尾 `REVIEW_REQUIRED <第一个问题码> (partly upgraded: <做了的组件>)`，什么都没做时不加括号。OS 的问题
    （路线不可用、OS 未达最终版）仍挡整台。
  - **下发前密码复核**（G6）：每次下发前（复核全部通过后、上传步骤和写 `dispatch.json` 之前）只用密码登录一次、只执行
    `true`；被拒记该台 `FAILED PASSWORD_PREWRITE_REJECTED`，什么都没写，可安全重跑。
  - **SSD 提示性比对**（U8、G5）：配置了 `packages.ssd.version` 时，OS 已在目标的设备在预检用同一份
    `nv show platform firmware` 比对（不加登录、不加命令），升级过 OS 的设备在升级后比对；汇总加一节
    `SSD (informational): passed=N warnings=M`，每台只列一行（有升级后结果就用升级后的），逐台列 MISMATCH/UNAVAILABLE；
    SSD 固件随 OS 安装，不一致不影响本次结果和退出码。没有配置时没有这一节。
  - **`--push`**（U10）：管理服务器用自己的密钥会话把包写到交换机的临时文件，交换机上 `sha256sum` 核对通过才改成正式名；
    OOB leaf 队列的第一份由服务器推，其余由已核对的交换机按 `--relay-fanout` 用 scp 转发，交换机不需要连回服务器。
    不再需要 `--method` 和 scp 参数，同时给了 `--method` 会提示 `--method ignored with --push`。推送前先查空间，不够记
    `FAILED NO_SPACE need=<字节> free=<字节>`（OS 镜像两倍，加本台要推的 BIOS/CPLD 包各一倍），在任何传输之前。
    注意：v2 预检仍要求 ICMP 可达，管理网封 ICMP 的现场 `--push` 也会整批 `PING_UNREACHABLE`；`--push` 仍要交换机密码（转发用）。
  - **`--pin-unknown-host-keys`**（U7，默认关闭）：只在 `--known-hosts` 就是本用户 `~/.ssh/known_hosts` 时可用，否则退出 2、
    什么都不连。对 known_hosts 里完全没有记录的选中设备，登录后核对主机名和 eth0 MAC 与清单一致，才把它报的主机密钥
    按 IP 追加一行（先备份为同目录 `known_hosts.pin-<运行编号>`），读回一致后本次运行照常核对；已有记录、`@` 标记行的设备
    不碰也不连。身份不符记 `REVIEW_REQUIRED DEVICE_IDENTITY_MISMATCH` 并列指纹；`--plan` 只列 `would pin`。结果写进证据
    `host-key-pins.json`，每台打印 `[HOSTKEY] ...`。信任依据是登录后的身份核对，不是带外指纹（owner 11-20 P-06 (a)）。
    不加选项时汇总只多一行 `N switch(es) HOST_KEY_UNKNOWN: --pin-unknown-host-keys ...` 提示。
  - **启动命令不占住 SSH 通道**（G8）：`cd` 在前台，只有 runner 进后台，`launch.record` 里的 PID 就是 runner。
  - **升级后健康 N/A 有界重查**（G7）：验证读到 `status N/A` 时，每 15 秒重新验证一次，从第一次 N/A 起最多 2 分钟，
    每次写 `health-wait-<n>.json`；拿到结果按原规则判，到时仍 N/A 记 `UNKNOWN HEALTH_STATUS_UNAVAILABLE`。`--force` 时
    N/A 按 FORCED 放行，不重查；NOT OK 等其他结果不重查。
  - **上次无最终结论的补核**（G9）：已在目标的设备，若本项目最近一次写过它 `dispatch.json` 的 `--upgrade` 运行对它是
    UNKNOWN 或没有结果，`--upgrade` 用那次的证据（只读）补做升级后核对，通过记 `UPGRADED RECHECKED_AFTER_INTERRUPTION run=<编号>`；
    缺证据记 `REVIEW_REQUIRED RECHECK_EVIDENCE_MISSING: ...`；`--plan` 列为 `RECHECK_NEEDED`。`dispatch.json` 现在保存下发前的健康原文；
    旧证据没有时只认当前健康正常，否则 `REVIEW_REQUIRED HEALTH_BASELINE_MISSING`。
- **证据**在 `<项目>/99-output-ib_nvl/bringup/xdr-upgrade-v2-logs/<运行编号>/`，与 v1 的运行目录分开；目录创建后立即打印 `[RUN] evidence: <绝对路径>`，结束仍保留 `evidence:` 行。
- **参数错误**（v3.1.9，I-001）：argparse 认不出的参数、缺值、取值不在可选范围里时，先照原样给 argparse 的原因（`ERROR: unrecognized arguments: --ignore-canary`、`ERROR: argument --method: invalid choice: …`），
  再给一行 `correct form:`，取自本脚本 usage 里那个参数的写法（如 `--method {http,scp}`）；不认识的参数给最接近的真实参数（`--skip-canary (upgrade2.py has no --ignore-canary)`），
  没有足够接近的就指向随后打印的 usage 行。组合错误同样写出参数和正确写法：`--upgrade needs --yes; correct form: --upgrade --yes`、
  `choose --plan or --upgrade, not both; correct form: --plan (precheck only) or --upgrade --yes (upgrade)`，`--identity`/`--management-public-key`、`--method scp` 的缺项也一样。
  这些都以 2 退出，不加「只读检查未完成」一类前缀，不连任何交换机、不问密码、不建运行目录；`--devices` 选择器的报错不变。
- **`--refresh-host-key <交换机>`**（v3.1.9，R-023/U1，默认不用）：只刷新一台主机密钥已经变了的交换机，本次不升级。
  - 名字用 `--devices` 的同一写法，必须恰好匹配本次选中的一台（有 `--devices` 时在它选出的设备里找），否则退出 2；
    与 `--upgrade`、`--pin-unknown-host-keys`、`--push`、`--plan`、`--password` 同给也退出 2；`--known-hosts` 必须就是本用户
    `~/.ssh/known_hosts`（不能是链接），别的文件只读不改，同样退出 2；这台的地址在 known_hosts 里没有记录（那是
    `--pin-unknown-host-keys` 的事）或只有 `@` 标记行，也退出 2；这台的地址和主机名写在同一行（如 `<主机名>,<IP> ...`）
    时也退出 2：`ssh-keygen -R <IP>` 会删掉整行、连主机名记录一起删，请先手工把这一行拆成主机名、IP 各一行再重跑。
    以上都在连任何设备之前。刷新前仍和普通运行一样读 P2P 文件、判定 ztp-server 链路（只在本机），P2P 文件无效时同样退出 2。
  - 只用管理公钥登录（不问密码、不回退到密码），读 `hostname` 和 eth0 MAC，与清单核对（短名比较，同首次登记）；
    一致后才用 `tools/login_path.py` 的 D3 编辑器删掉这个地址的旧记录（`ssh-keygen -R`，旧文件留在 `known_hosts.old`）、
    追加设备送来的新密钥，然后从同一个文件重新读入 pins，用它们再登录一次、再核一次身份。其余行原样保留。
  - 每次打印一行 `[HOSTKEY] refreshed|unchanged|not refreshed|refresh not verified ...`，带旧/新指纹、地址、
    known_hosts 的确切路径；证据目录写 `plan.json` 和 `host-key-refresh.json`（另含身份的期望值与实际值）。记录写
    `operator-forced-unverified`：新指纹没有经过独立渠道核实，请通过独立可信渠道核对后，再不带此参数另跑一次计划或升级。
  - 重新读入的 pins 里这个地址必须只剩新指纹（例如手写的 `[<IP>]:22` 旧行不会被 `ssh-keygen -R <IP>` 删掉），
    否则不再登录、不报成功。
  - 刷新成功或密钥本来就一致退出 0；登录失败、身份不符退出 3，known_hosts 不动；文件已经动过（旧行开始删除之后）
    而后续追加或再核失败时打印 `refresh not verified`，写明旧行已删、新密钥有没有追加，退出 3。
  - 名字写法与 `--devices` 相同，通配或范围只要恰好命中一台也接受。
  - 这台的地址只由手写的 `[<IP>]:22` 行登记（没有只写 `<IP>` 的行）时也退出 2，在连接之前：`ssh-keygen -R <IP>` 删不掉这种行，
    请先把它改成只写 `<IP>`（22 端口不需要方括号）再重跑。登录阶段的本机错误（如打开文件数用尽）记 `CONNECT_OS_ERROR`，
    只有读写 known_hosts 时的错误才记 `KNOWN_HOSTS_OS_ERROR`。
- **v1 退役前补齐的三处报告**（v3.1.9 A6P，问题文件 §40.1 G2～G4；只报告，不改分类、准入和退出码）：
  - **预检出错也写 `precheck.json`**（G2）：内容是 `state=PRECHECK_FAILED`、原因码和简短说明 `detail`；检查脚本没跑完
    （`CHECK_INCOMPLETE`）时 `detail` 写明是哪一项没回来，例如 `precheck: staged`。验证每次写的 `verify-<阶段>.json`
    多一个 `observed`：本次验证读到的身份、boot_id、`nv show system version`、`nv show platform firmware`、
    `nv show system health` 原文（base64，同 `dispatch.json` 的 `health`）；`nv config show`/`nv config diff` 只记字节数和
    sha256，不存原文（可能含账号口令哈希；升级前的配置导出仍在 `before-<阶段>.commands`）。
  - **逐台逐组件**（G3）：`--plan` 和升级的汇总都多一节 `COMPONENTS (current -> target, result, canary):`，每台一行，
    每个选中的组件写预检时的当前版本、目标版本、该组件的结果（`UPGRADED`、`AT_TARGET`、`REVIEW_REQUIRED`、
    `NOT_EXECUTED`，或这台停下时的分类）和它作为该组件 canary 的结果（`canary=PASSED|FAILED|NOT_FINISHED`，不是 canary 不写）；
    `run-report.json` 每台多 `components`、`health` 两个字段。`--json` 另把 `run-report.json` 的全文打印到标准输出
    （汇总仍在标准错误），退出码不变；与 `--refresh-host-key` 同给退出 2。
  - **健康节与 `--force` 警告**（G4）：汇总多一行 `HEALTH (precheck): PASS=… FAIL=… UNAVAILABLE=… NOT_CHECKED=…`
    （只写出现过的状态），并按状态列出不是 PASS 的设备（`NOT_CHECKED` 是预检没读到健康的设备）。健康不是 PASS、只因 `--force` 才通过健康门的
    设备，在汇总最前面 `WARNING: HEALTH OVERRIDE USED (--force) ...` 下逐台列出（主机名、观测、原因码）；
    `run-report.json` 的 `health` 有计数和这份清单。
- **退出码**：0 全部完成，3 有未完成的设备，2 输入/运行时错误、HOLD 或密码 3 次都被拒；75 只表示 `ALREADY_RUNNING`，守卫文件不安全等其他守卫错误是 2；130 中止。
- **root 运行时切到项目属主**（v3.1.2，I-006）：规则与 `upgrade.py` 相同，见下文「root 运行时切换到项目属主」；`upgrade2.py` 直接用 `tools/operator_identity.py`，切换在运行锁之前。
- **模块分层**（以后 nvl-sw 的配置和升级可以直接复用）：
  - 通用部分：`tools/fleet_engine.py`（主进程、worker 池、证据、进度）、`fleet_probe.py`、`fleet_distribution.py`、
    `fleet_link.py`、`fleet_ssh.py`、`fleet_fetch_helper.py`（交换机上的取包助手）；
  - IB 专用部分：`tools/ibsw_v2_device.py`（`IbFamily` 和 `LiveOps`）、本目录的 `ibsw-v2-check.sh`（通过 SSH stdin 执行，不留文件）；
  - 新设备族只需提供自己的 Family、ops 和检查脚本；不重启的作业（如只改配置）走同一套探测，脚本退出 0 即就绪。
- 落地设计见 [V2-DESIGN.md](V2-DESIGN.md)。测试域 `fleet-upgrade-v2` 用本机模拟交换机，不连真机。

## 当前入口：IBSW 2.25 本地集成

开发代码继承与独立测试见 [IBSW Upgrade 开发测试交接](HANDOFF-CODEX-TEST.md)。

本节新增 SCP 合同须与同批 native 代码、来源 oracle、测试及 manifest 一起核准落地；
不得单独套用到此前 HTTP-only 主树或仅来源库版本。本文不提供发布或设备操作许可。

当前使用 `python3 -B upgrade.py --help` 或 `bash upgrade.sh --help`。
`upgrade.sh` 已是兼容入口；必须与 Python 入口、`tools/ibsw_upgrade_*.py`、
共同运行锁模块及三个 shell 文件成套使用，不可只复制一个 shell。
依赖见本目录 `requirements.txt`，在独立 Python 环境安装，不自动修改系统 Python。
直接 `python3 upgrade.py` 时会自动切换到固定 venv（不创建、不安装），见下文“SSH 运行环境”。

当前默认 **HTTP**，可显式选择 **SCP** 由交换机通过 OpenSSH `scp -O` 拉包，
不是 SFTP 传包。交互终端未指定方式时，回车或等待 15 秒均选 HTTP；非交互、
离线输入检查及仅生成脚本不等待菜单。`--method http` / `--method scp` 固定选择，
HTTPS 和 local 仍拒绝，失败不自动切换方式。
项目 CSV/global 可用显式 `--project` 指定，不依赖先 load/setup。
身份、主机密钥、包来源、可靠备份、金丝雀、实际 OS 前置验证及失败保留门禁仍有效。

2026-10-20 早期仅落来源/接收端库时的 HTTP-only、非空载荷 HOLD 收据仍按其历史
源码阶段保留；不能据此否认同批 native SCP 接线，也不能将旧收据追认为当前整树证明。
当前 SCP 路径限固定 OS、BIOS、CPLD 生产流程及其原 parent/child、包原件、请求和
同 lease 的可靠伴随记录；不接受任意命令或调用者字典作为执行许可。public DATA 和
`launch_payload` 非空包接口及 public `preflight_source` 仍 HOLD，不是 native 授权入口。
真实设备验收仍 NOT RUN。
`--inspect-only` 会访问目标执行只读查询，不是离线操作；本次开发没有执行设备访问。
`--scripts-only` 只生成脚本，不能据此宣称升级完成；执行参数以当前 `--help` 为准。

初始化和升级共用本机内核运行锁，忙时退出 75。不要删除锁文件、重放 UNKNOWN 请求，
也不要把状态 JSON 当成授权。OS/BIOS/CPLD 各自保留组件状态和金丝雀结果。

每次真实重启后（OS 每一跳、BIOS、CPLD 各一次），nvued 运行且 `nv show system version` 可用之后，
固定再等 30 秒才开始版本、配置、健康核对；这 30 秒计入该组件原期限，不延长。同一次开机内的复核、
不重启的步骤、只读检查和 `--verify-only` 不等（R-024）。`run-report.json` 的 `verification_timeline`
记录 `POST_READY_SETTLE_STARTED`/`POST_READY_SETTLE_ENDED`。

逐台 `[READY i/n]` 块每个组件两行（R-032）：第一行按工具已有的 action 标记，`= target`
（已在目标或 OS 先决已核）、`!= target=…`（需要升级）、`? target=…`（需复核或其它）；第二行是原
`action=…`，OS 有升级路径时同一行接 `, OS path: …`。CPLD 按槽全量显示。

完整 flat bundle 可放在任意目录名下，包括 `tools`；模板必须来自同一选定布局。
若固定 canonical 入口和其 `tools/upgrade.py` 同时存在，按布局歧义停止，不猜测来源。
缺模块、shell 或 requirements 不尝试另一棵树；模块已缓存时仍重核入口与模板布局，
布局改变即拒绝，不沿用旧模板或自动切换。程序不会替操作者删除冲突入口。

### SCP 来源与失败边界

SCP 的管理服务器账号与交换机账号分开。`--mgmt-server`、`--mgmt-user`、
`--mgmt-port`（默认 22）及 `--scp-known-hosts` 只描述包来源，不替代目标设备的
`--known-hosts`。需要升级时使用交互 TTY 隐藏输入独立源密码；回车仅尝试交换机已有
源端密钥，不上传私钥。密码不进入 argv、env、生成脚本或公开日志。
源信任文件须预先独立核准；`--scp-known-hosts` 未指定时使用所选 known_hosts 文件。
源 host/port/public-key 精确 pin 到首次原件，提示前后及使用时不采纳被替换的信任文件，
不 TOFU、不换代、不刷新基线、不关闭 host-key 检查。源与目标信任都必须由操作者确认。

只对本次真正需要的本地原包 once-hash，并保持同一原件；接收端核对应路径、大小和
SHA-256 内容绑定。相同大小不等于相同内容。操作者仍须确认源端实际读取的是这些
获准原包；本地摘要及 SSH pin 不证明源端是物理本机，不提供数字签名或第三方包源的
通用真实性保证，也不追认为 HTTP 原路径已经具有包摘要保证。无需新增系统密钥读取。
CPLD 两包必须全部接收并验证后才允许任何 NV 安装；任一包失败必须零 NV。
OS 下载的真实管理端记录须完成 file/dir fsync、关键 finish/close 及原 lease 尾核验后，
才可发送绑定本次 marker/请求的 SCP V2 ACK；旧 HTTP V1 ACK 不替代它。

保留原组件独立金丝雀、OS 有序链及固件前现场最终 OS 验证，不新增硬件/源版本兼容
预检查。坏 peer 内容使本台 HOLD；原件、共享来源或可靠记录失败按共享停止处理。
失败安装或 UNKNOWN 不自动重试、不释放未知槽以补派，不重放请求或 reset/adopt。

### SSH 运行环境（自动切换固定 venv）

SSH 依赖仍只装在独立 venv 里；`upgrade.py` 不创建 venv、不联网、不安装任何包。
直接运行 `python3 upgrade.py …` 或 `bash upgrade.sh …` 时：

1. 当前解释器已满足本目录 `requirements.txt`（8 个 `==` 钉值，且 PyYAML 已安装）时直接运行，不切换。
2. 否则按固定顺序查找候选（owner 2026-10-23 裁定；集中在 `upgrade.py` 的
   `_RUNTIME_VENV_PATHS` / `_runtime_venv_candidates()`，用 `os.path.expanduser` 展开；
   项目级依赖表确定后只替换这一处）：
   1. `~/.venvs/http/ibsw-upgrade`：指定位置，也是找不到时提示创建的位置；
   2. `~/.venv-upgrade`：兼容现场已有环境。
   脚本目录下的 `.venv` 不是候选。不要在源码树内建 venv：传输合同不排除 `.venv`，
   会被 sync/打包带走，开发树中还会被治理发现当作未登记脚本。
3. 候选须通过有界审核：家目录内的上级目录、venv 根、`bin`、`lib`、唯一的
   `lib/python3.*/site-packages`、`pyvenv.cfg` 和 `bin/python3`（跟随链接）都是真实目录/文件，
   属主为当前账户或 root，其他用户不可写（组可写仅限私有用户组）；site-packages 元数据须满足
   `requirements.txt` 全部条目。这不是对整个 venv 树逐文件审计。
4. 第一个通过的候选用 `os.execve` 以原参数重新执行一次，只透传 `-B`；环境只增加循环保护标记
   `IBSW_UPGRADE_VENV_REEXEC=1`（不含秘密），新进程读到后立即移除且不再切换。切换发生在运行锁、
   传输方式菜单和任何密码提示之前，密码不可能进入 argv 或环境。stderr 打印一行
   `[RUNTIME] … Re-running once with fixed venv …`。
5. 都不可用时照旧 `HOLD [SSH_RUNTIME]`，并列出两个候选及拒绝原因，给出创建命令：

```bash
python3 -m venv ~/.venvs/http/ibsw-upgrade
~/.venvs/http/ibsw-upgrade/bin/python -m pip install -r /absolute/http/infiniband/bringup/xdr-upgrade/requirements.txt
```

Ubuntu 需要 `python3-venv`；pip 需要可达的包源，离线包方案待项目依赖表确定。
`--help`、`--version`、`--scripts-only`、`--diagnose-inputs` 及参数错误不切换。

### root 运行时切换到项目属主（v3.1.2，I-006）

操作员是项目目录的属主：项目取 `--project`，没给时取 `DAY0-Prepare/activate-project` 指向的项目。
`upgrade.py`、`upgrade2.py` 一开始先判定身份，在 venv 切换、运行锁、传输方式菜单和任何密码提示之前：

1. 带 `-h`、`--help`、`--version` 时不判定。参数有错时也不判定，照旧报参数错误。
2. 没有项目（flat 包、干净克隆、没有指针）时不判定，原样运行。指针存在但无效时报错退出（退出码 2），什么都不做。
3. 当前用户就是项目属主时照常运行；root 运行 root 的项目时以 root 运行。
4. root（直接登录或经 `sudo`）运行别人的项目时，用 `runuser -u <操作员> -- env -i …` 以操作员身份重新执行一次，
   参数不变。环境只带 `PATH`、`LANG`、`LC_ALL`、`TERM`；`HOME`、`USER`、`LOGNAME` 设成操作员的（取自 passwd，
   不看当前的 `HOME`）。所以读的是操作员 `~/.ssh` 下的 key 和 known_hosts，用的是操作员的
   `~/.venvs/http/ibsw-upgrade`（venv 切换在身份切换之后）。`SSH_AUTH_SOCK` 等其他变量不会带过去。
5. 其他普通用户运行别人的项目，或者别的用户经 `sudo` 运行操作员的项目，都拒绝（退出码 2），提示项目属于谁、
   当前是谁、可行的办法。`SUDO_USER` 在 passwd 里查不到、是 root，或与 `SUDO_UID` 不一致时也拒绝。
6. 环境里有 `HTTP_ZTP_ROOT_PARENT=1`（「由 root 父进程启动」）时不重新执行。
7. 真正干活的那个进程在 stderr 打印一行身份说明，例如
   `操作员：opuser（项目目录属主）；当前：opuser → 以 opuser 执行`。

- `upgrade.py` 的这段规则是 `tools/operator_identity.py` 的内联副本：flat 包里没有这个模块，成员表也不变。
  `test_cases/test_upgrade_operator_reexec.py` 逐项比较两份的判定、runuser 参数和环境；`upgrade2.py` 直接用
  `tools/operator_identity.py`。
- 重新执行沿用当前目录。root 在操作员进不去的目录（例如 `/root`）里运行时，先 `cd` 到操作员能进的目录。
- 真实的 uid 切换只在服务器上验证：`test_cases/REAL_ENVIRONMENT.md` 的 `TC-REAL-I006-OPERATOR-REEXEC-001`（NOT RUN）。

### 打开文件数（FD）软限制

预检和升级的 FD 预算是软限制的一半。`_collect_readiness` 判断预算之前，`upgrade.py` 把本进程的
`RLIMIT_NOFILE` 软限制提高到 min(硬限制, 估算需求)，估算需求 = 2 ×（当前已占用 + 64 预留 +
每台设备 16 个保留证据 FD + max(每个预检 64, 升级时每台在途 128 + 64 × OS 跳数)）。
stderr 打印 `[FD] Raised this process's open-file soft limit 1024 -> N …`，运行报告的
`readiness_scheduler.soft_limit` 记录原值、新值、硬限制和估算需求。

rlimit 属于进程：只影响本进程及之后启动的子进程，调用它的 shell 保持原值，所以不需要“恢复”。
硬限制从不修改；硬限制低于估算时打印 `[FD] Open-file hard limit … is below the estimated need …`，
预算仍不够则照旧 `HOLD [FD_BUDGET_INSUFFICIENT]`：缩小 `--devices` 批次或由管理员提高硬限制。

提高软限制后，预检并发回到设计值 min(32, ceil(N/2))；现场观察到此前 1024 软限制把 192 台的预检
并发压到约 5。按代码，`FD_BUDGET_INSUFFICIENT` 在已无进行中的预检、而已保留的证据 FD 仍占满半个
软限制时触发。2026-10-23 现场在并发 32 时多出 7 台
`HEALTH_QUERY_FAILED`（健康查询未完成）。大批量建议显式加 `--parallel-limit 8`（或 12、16），
它同时降低预检和升级并发；健康门本身不变，`HEALTH_QUERY_FAILED` 不自动重试。

### 默认检查后直接升级

只有默认检查（未带 `--inspect-only`、`--dry-run`、`--verify-only`、`--scripts-only`、`--upgrade`、
`--diagnose-inputs`），stdin、stdout、stderr 都是终端，且没有 `--json` 时，才会在检查报告保存后提示：

- 提示对象：本次检查中 READY、所选组件至少一项 `UPGRADE_REQUIRED`、启动健康检查 PASS 且无需复核的设备。
  健康非 PASS、需复核和预检跳过的设备单独列出，不进入本次升级。
- 必须精确输入 `yes`；回车、其他内容、EOF 或 300 秒无应答都按否处理。提示前会丢弃已键入的预输入。
- 确认后在同一进程（运行锁一直持有）按 `--upgrade --yes` 新建一个 run，只升级确认的设备；
  交换机密码只问一次。
- 复用：进程、运行锁、venv、已选传输方式（不再弹菜单）、命令行参数、确认的设备集合
  （不可达、健康异常、已在目标版本的设备不再重新探测）。
- 重做：输入与计划重新绑定；每台的升级预检（host key、身份、版本、OS 路由、启动健康门、
  key 与 password 双登录、authorized_keys 备份）；每个组件派发前的版本、访问、密码复核、配置备份、
  健康与挂起检查、金丝雀和重启后验证。升级证据链绑定在它自己的 run 目录，检查阶段不做访问准备也
  不执行健康门，且检查与确认之间存在时间差，所以这些不复用。
- 确认后当前输入不再选中全部确认设备时，`HOLD [INSPECTION_HANDOFF]`，不问密码、不升级。
- 升级报告新增 `inspection_handoff`（检查 run 目录、确认设备、各组件设备、排除名单）。
- 非交互、`--json` 及显式只读模式行为不变。

### 当前操作顺序（以下示例不自动执行）

先完整保留本仓库布局，再用独立 Python 3.12 环境安装本目录依赖；不要只复制
`upgrade.sh`，也不要安装到系统 Python。推荐使用上文固定位置，此后可直接 `python3 upgrade.py`；
`/absolute/http` 须替换为操作者自己的绝对路径：

```bash
python3.12 -m venv ~/.venvs/http/ibsw-upgrade
~/.venvs/http/ibsw-upgrade/bin/python -m pip install -r /absolute/http/infiniband/bringup/xdr-upgrade/requirements.txt
python3 -B /absolute/http/infiniband/bringup/xdr-upgrade/upgrade.py --help
```

requirements 固定八个 SSH 依赖版本；其中 PyYAML 原文未锁版本，不能称九包完整锁定。
实际设备检查/升级会核对 SSH 版本，不匹配即拒绝，不自动安装或修复环境。

先离线检查明确项目的输入；`--project` 使用该项目的 `02-devices_config.csv` 和
`01-global.yaml`，无需先 load/setup。不会把样例 global 覆盖到项目：

```bash
/absolute/ibsw-venv/bin/python -B /absolute/http/infiniband/bringup/xdr-upgrade/upgrade.py --project /absolute/project --method http --os-only --diagnose-inputs
```

输入检查不访问 SSH、不问密码、不生成 run；它不是设备健康或升级验收。

### 最小 os-only global 声明（离线输入检查）

项目模板中的 `ib.version` 不是升级包声明。当前入口不再读取旧 shell 的
`TARGET_OS_FILES` 常量，也不会自动为项目补 `upgrade`。缺少该块必须拒绝。
下面是独立的最小 schema 2 示例；实际项目应将这些字段合并进已有 `common` 和
`switches` 列表中唯一的 `ib` 项，保留其余业务字段，不要用这个最小示例覆盖完整 global。
示例地址是文档地址，路径和版本链须由操作者核对；不会据此下载包或授予设备操作权限。

<!-- IBSW_OS_ONLY_GLOBAL_BEGIN -->
```yaml
schema_version: 2
common:
  mgmt:
    http:
      status: enabled
      address: 192.0.2.254
      port: 8088
      http_root: /srv/ibsw-http
switches:
- ib:
    version: '25.02.8008'
    upgrade:
      package_dir: /srv/ibsw-http
      packages:
        os:
          sub_dir: image
          files:
          - file: nvos-amd64-25.02.6077.bin
          - file: nvos-amd64-25.02.7002.bin
          - file: nvos-amd64-25.02.8008.bin
```
<!-- IBSW_OS_ONLY_GLOBAL_END -->

`package_dir` 加 `sub_dir` 得到本地包路径；该路径必须处于 `http_root` 内，
URL 才能按 `http://address:port/` 加相对路径构成。上例的最终包 URL 是
`http://192.0.2.254:8088/image/nvos-amd64-25.02.8008.bin`。
有序 OS 链的末项必须等于 `ib.version`。这只是配置声明，不证明包存在、HTTP可达、
当前设备基线或健康，也不是升级成功记录。

该示例只声明 OS，所以命令必须带 `--os-only`；若不选组件则默认选 OS、BIOS、CPLD，
必须分别提供三个组件的完整 policy，不能以这个 os-only 示例满足。先做离线检查：

```bash
/absolute/ibsw-venv/bin/python -B /absolute/http/infiniband/bringup/xdr-upgrade/upgrade.py --project /absolute/project --method http --os-only --diagnose-inputs
```

离线检查保留 CSV/global 原件，不问密码、不做 SSH/HTTP 请求、不生成 run。
`--inspect-only` / `--dry-run` 则会访问设备；`--upgrade --yes` 才是另行授权的安装入口。

后续 `--inspect-only`（包括 `--dry-run`）会访问设备，可能提示隐藏密码，并写本地事实/报告；
它不是离线 dry-run，也不会安装组件。应先由操作者独立核验目标的 known_hosts 信任；
默认读取当前用户 `~/.ssh/known_hosts`，可用 `--known-hosts /absolute/known_hosts` 显式指定。

```bash
/absolute/ibsw-venv/bin/python -B /absolute/http/infiniband/bringup/xdr-upgrade/upgrade.py --project /absolute/project --method http --devices 'ew-spine*' --inspect-only
```

只想声明脚本用 `--scripts-only`，不会认证或执行安装；`NOT_EXECUTED` 不能写成升级成功。
实际升级必须另行明确选择 `--upgrade --yes`，不要把以下历史命令的 `--all` 当作升级授权。
`--os-only` / `--bios-only` / `--cpld-only` 只消费所选组件状态；只选 BIOS/CPLD 仍须每台
现场确认最终 OS，不采用旧 OS 状态文件代替。某组件金丝雀失败阻止该组件其余目标；
普通目标失败停止自身后续写入，不自动抹掉其他组件已取得的放行事实。

保留失败/UNKNOWN 原 run、请求及证据；不要自动重试、删除锁文件、重置状态或以
`--verify-only` 追认旧请求。HTTP 下载来源来自项目 global 的升级配置；不支持通过旧
`--http-server` 参数补地址；HTTP 策略失败不自动切 SCP，显式 SCP 也不是绕过其他门禁。
local/HTTPS 仍不支持。实际操作前仍须满足现场授权。

本地 direct/workflow 的外部设备 IO 为固定夹具。实际 Python/Bash/PTY/helper、
请求落盘及管理端 ACK 观察不等于设备访问；私有 NV 桩 fetch exit 93 不是安装成功。
未跑 full，不产生正式发布证明或真机验收；普通 load/sync/package 精确证明门禁不变，
未映射源码等治理拒绝也不得忽略。REQ7 最终发行/冷成功仍 OPEN，F01/UFM 开发保持 STOP。
现场用例见 `test_cases/REAL_ENVIRONMENT.md`，均不得由上述本地证据改为已完成。

**以下正文保留旧 shell 版本历史，旧传输菜单、参数和输出目录不再是当前运行合同。**

## 在整体架构中的位置

本目录是部署后的 IB 固件/系统专项维护模块，不参与 DHCP、配置生成或 ZTP 轮次。它读取明确
设备与升级包，逐设备记录可审计结果；项目级输出应进入 setup 管理的 bringup 结果目录并随
download/import 回收。整体实施顺序见根目录 `USER_MANUAL.md`。

本目录使用 `upgrade.sh` 统一完成 InfiniBand 交换机的 OS、BIOS 和 CPLD 升级。脚本支持四种升级包传输方式，共用同一套设备读取、版本判断、确认、并发、等待、日志和升级后验证逻辑。

## 1. 运行环境

管理服务器需要：

- Linux 和 Bash 4 或更高版本。
- Python 3，仅使用标准库 `csv` 和 `ipaddress` 解析、校验设备CSV，不需要安装 `openpyxl` 或其他pip包。
- `ssh`、`scp`、`awk`、`sed`、`sort`、`mktemp` 等常用命令。
- 能够通过管理网络 SSH 登录目标交换机。
- 使用 local 或 SCP 方式时，管理服务器上需要存在相应升级包。

交换机需要：

- 可以使用 `admin` 账号登录。
- `admin` 能执行脚本需要的 `sudo` 命令。
- 支持 NVUE `nv action fetch/install` 命令。
- 使用 SCP 方式时，交换机需要安装 OpenSSH `scp` 客户端和Python 3，并能回连管理服务器；Python PTY用于安全响应NVUE的交互密码提示。
- 使用 HTTPS 方式时，交换机上的 NVUE 必须能访问 HTTPS 服务。NVOS 的直接 HTTPS fetch 要求服务器使用交换机信任的有效 CA 证书。
- 使用 HTTP 方式时，交换机需要 `curl`，并能访问HTTP服务；文件下载到 `/home/admin` 后再由NVUE通过 `file://` fetch。

## 2. 快速开始

直接运行：

```bash
bash upgrade.sh
```

没有指定传输方式时会提示：

```text
Select package delivery method:
  1. scp    Switch pulls packages from management server [default]
  2. http   Switch downloads through HTTP, then uses local file fetch
  3. local  Uses local files [pre-stage packages in the user's home directory]
  4. https  Direct NVUE fetch [requires a valid CA certificate trusted by the switch]
Choice [1/2/3/4] (default: scp in 10s):
```

直接回车或等待10秒均选择默认的 `scp`。

建议先执行只读检查：

```bash
bash upgrade.sh --method scp --dry-run
```

确认结果后执行升级：

```bash
bash upgrade.sh --method scp --all
```

## 3. 四种传输方式

| 方式 | 传输方向 | 管理服务器源 | 交换机暂存目录 |
| --- | --- | --- | --- |
| `scp` | NVUE通过SCP URI直接从管理服务器fetch | `--scp-root`，默认与`upgrade.sh`同目录 | 不提前暂存 |
| `http` | 交换机通过curl下载，再由NVUE执行file fetch | HTTP `/image`、`/firmware` | `/home/admin` |
| `local` | 使用交换机用户家目录中的文件；缺失时可由管理服务器补推 | `--source-root`，默认脚本目录 | `/home/admin` |
| `https` | NVUE通过HTTPS URL直接fetch；服务器证书必须被交换机信任 | HTTPS `/image`、`/firmware` | 不提前暂存 |

### 3.1 SCP方式

```bash
bash upgrade.sh --method scp --all
```

默认升级包目录是 `upgrade.sh` 所在目录。脚本先查询所有目标交换机的实际版本，只检查本轮确实需要的包：

- OS 只检查每台交换机当前版本的下一步包。
- 当前 OS 为 `25.02.7002` 时只需要 `25.02.8008`，不会检查 `25.02.6077` 或 `25.02.7002`。
- 所有交换机 BIOS 已达标时不检查 CAB。
- 所有交换机 CPLD 已达标时不检查 BURN/REFRESH VME。
- 多种当前 OS 基线需要不同下一步包时，对实际需要的文件去重后统一检查。

需求发现对每台设备只建立一次SSH连接，在该连接中同时取得OS、BIOS和CPLD信息；不同设备按 `--parallel-limit` 并发查询，默认最多8台。相比原先逐设备串行执行三次SSH，24台设备从最多72次串行握手降为24次、8并发。

如果默认目录缺少实际需要的包，脚本会列出缺失文件并提示指定目录。显式使用 `--scp-root` 时，该目录缺包会直接报错。

管理服务器地址默认按设备探测：

1. 读取管理服务器非回环接口 IPv4 地址。
2. SSH 到目标交换机。
3. 通过交换机 `w` 输出取得当前 SSH 会话来源地址。
4. 确认该地址属于管理服务器本地接口。
5. 使用匹配地址供交换机回连 SCP。

可以显式指定地址、用户名和目录：

```bash
bash upgrade.sh --method scp --os \
  --mgmt-server 192.0.2.10 \
  --mgmt-user cumulus \
  --scp-root /srv/firmware
```

脚本通过 `id -un` 获取当前管理服务器用户名，并显示为默认值：

```text
Management-server SCP username [cumulus]:
```

直接回车使用该用户。随后输入一次管理服务器密码，供本次运行所有交换机使用。

生成的 SCP 子脚本不会先运行 `scp` 下载，也不会再通过交换机本地 `file://` 路径 fetch。NVUE 直接使用管理服务器 URI，fetch 成功后再按 basename install。假设 `upgrade.sh` 位于 `/root/IB_Packages`，示例为：

```bash
nv action fetch platform firmware BIOS scp://root@192.0.2.10/root/IB_Packages/0ACQF.cab
nv action install platform firmware BIOS files 0ACQF.cab force skip-version-check
```

URI 不包含密码。真实日志证明NVUE的交互包装器不会读取 `SSH_ASKPASS`，因此生成脚本使用Python PTY为NVUE提供控制终端：检测到 `Password:` 后才注入已经验证的管理服务器密码，并保持终端关闭回显。密码不进入URI、命令行或日志。OS、BIOS和CPLD均使用同一直接fetch模式。

真实SCP运行会在进入OS/BIOS/CPLD阶段前，从第一台交换机沿实际回连路径验证管理服务器凭据：

- 先确定该交换机应使用的管理服务器接口地址。
- 在交换机上发起只读的 `ssh -C <user>@<management-server> true`，不传输升级包。
- 密码错误时最多允许3次隐藏输入；全部失败后在升级阶段前退出。
- 路由、超时等连接问题不会反复提示密码，而是直接报告连接错误。
- 没有任何组件需要传输升级包时，不探测管理服务器地址、不询问管理服务器用户名或密码，并跳过回连验证。
- dry-run不提示或验证管理服务器密码。

### 3.2 local方式

```bash
bash upgrade.sh --method local --all
```

local 方式默认从脚本目录读取文件，并推送到交换机：

```text
/home/admin
```

使用该方式前，用户应先把升级包放入交换机用户家目录（默认 `/home/admin`）。若目标文件缺失，编排器仍可从管理服务器源目录补推。

处理规则：

1. 先确认该设备的组件确实需要升级。
2. 检查交换机对应文件是否存在且非空。
3. 文件有效时直接复用，不检查或推送管理服务器源文件。
4. 文件缺失或为空时，先在管理服务器日志中打印交换机、组件和完整缺失路径，再只检查当前组件实际需要的管理服务器源文件。
5. 通过 SCP 推送后再次执行非空检查。
6. BIN、CAB和VME均直接使用 `/home/admin` 下已经验证为非空的完整文件路径执行 NVUE fetch。
7. 不再复制到 `/host/fw-images`。

指定其他源目录或交换机暂存目录：

```bash
bash upgrade.sh --method local --os \
  --source-root /srv/firmware \
  --local-dir /home/admin
```

### 3.3 HTTPS方式

```bash
bash upgrade.sh --method https --all
```

正式命令行方法名为 `https`。默认不硬编码服务器地址，而是对每台交换机使用与 SCP 相同的地址探测：先读取管理服务器接口 IPv4，再通过该交换机当前 SSH 会话的 `w` 输出识别回源地址，并要求两者匹配。也可显式覆盖：

```bash
bash upgrade.sh --method https --all --http-server 192.0.2.10
```

文件映射：

```text
OS BIN  -> https://<server>/image/<file>.bin
CAB/VME -> https://<server>/firmware/<file>
```

生成脚本不再调用 `curl`，也不先下载到 `/home/admin`。OS、BIOS和CPLD均把完整HTTPS URL直接传给NVUE，fetch成功后再用basename执行install：

```bash
nv action fetch platform firmware BIOS https://<server>/firmware/0ACQF.cab
nv action install platform firmware BIOS files 0ACQF.cab force skip-version-check
```

NVOS没有为该命令记录“跳过HTTPS证书验证”的参数，因此服务器必须提供交换机信任的有效CA证书。若客户环境只能使用未受信任的自签名证书，应改用默认SCP方式，或先把签发CA加入交换机信任链。

生成脚本不包含固定服务器地址。编排器在部署时通过加密 SSH 标准输入传入每台设备应使用的 `HTTP_SERVER_IP`。

### 3.4 HTTP方式

```bash
bash upgrade.sh --method http --all
```

HTTP与HTTPS使用相同的服务器地址探测和URL路径映射，但处理方式不同：

1. 使用 `curl -fsSL --retry 3 --retry-delay 5` 下载到 `/home/admin/<file>.part.<pid>`。
2. 下载失败或临时文件为空时删除临时文件并停止，不执行NVUE。
3. 校验成功后原子移动为 `/home/admin/<file>`。
4. 执行 `nv action fetch ... file:///home/admin/<file>`。
5. fetch成功后以basename执行install。

BIOS示例：

```bash
curl -fsSL --retry 3 --retry-delay 5 http://<server>/firmware/0ACQF.cab -o /home/admin/0ACQF.cab.part.<pid>
mv /home/admin/0ACQF.cab.part.<pid> /home/admin/0ACQF.cab
nv action fetch platform firmware BIOS file:///home/admin/0ACQF.cab
nv action install platform firmware BIOS files 0ACQF.cab force skip-version-check
```

## 4. 设备清单

### 4.1 ib.csv

默认优先读取脚本目录中的 `ib.csv`。`type` 和 `eth0_ip` 是必需列；建议同时提供 `hostname` 用于一致性检查：

```csv
hostname,type,eth0_ip
IB-Leaf01,ib,198.51.100.11
IB-Leaf02,IB,198.51.100.12
OOB-Leaf01,eth,203.0.113.21
```

规则：

- `type` 忽略大小写和首尾空格。
- 只读取 `type=ib` 的设备。
- 使用 `eth0_ip` 登录，不使用 hostname。
- 登录后执行远端 `hostname`，并与 CSV 的 hostname 做大小写不敏感比较；结尾的 `.` 不影响比较。
- hostname 不一致、CSV hostname 为空或远端查询失败时会打印 ERROR，并统一提示是否继续；10秒超时和直接回车默认停止。
- 用户确认继续后，日志优先使用交换机实际 hostname，格式为 `[hostname eth0_ip]`。
- 当前只接受合法 IPv4。
- 重复地址去重，保留第一次出现顺序。
- 支持 UTF-8 BOM 和标准 CSV 引号。
- 任意 IB 行地址为空或非法时停止，不静默跳过。
- CSV 存在但格式错误时不会回退到 `ib.log`。

指定其他 CSV：

```bash
bash upgrade.sh --dry-run --ib-csv /path/devices.csv
```

### 4.2 ib.log兼容输入

只有 CSV 不存在时才读取 `ib.log`：

```text
# 每行一个目标
198.51.100.11
198.51.100.12
```

支持空行、整行注释、行尾注释和去重。`ib.log` 没有类型字段，因此其中所有有效目标都会进入处理范围。

使用 `ib.log` 时没有可比较的 CSV hostname。脚本仍会登录交换机执行 `hostname`，并把获取结果用于后续日志；查询失败时同样要求用户确认是否继续。

```bash
bash upgrade.sh --ib-csv /not/exist.csv --ib-log ./ib.log --dry-run
```

## 5. 升级阶段和目标版本

阶段执行顺序：

```text
OS -> 等待 -> BIOS -> 等待 -> CPLD -> 等待 -> dry-run验证
```

可以单独或组合选择：

```bash
bash upgrade.sh --os
bash upgrade.sh --bios --cpld
bash upgrade.sh --all
bash upgrade.sh --os-first
```

`--os-first` 会自动选择 OS、BIOS 和 CPLD，并使用 `TARGET_OS_FILES` 最后一个条目作为最终 OS 目标：

1. 每轮只把交换机推进一个配置的 OS 版本节点。
2. 等待交换机重启后重新查询版本。
3. 仍低于最终目标时继续下一轮 OS。
4. 所有交换机达到最终 OS 后才执行 BIOS 和 CPLD。
5. 任意 OS 查询/升级失败，或仍有设备低于目标但本轮没有部署时，阻止 BIOS/CPLD。
6. 最多运行与 `TARGET_OS_FILES` 数量相同的轮次；达到安全上限后版本仍未推进会报错并阻止 BIOS/CPLD，避免设备持续报告旧版本时无限循环。

例如当前版本为 `25.02.6077`，会先升级到 `25.02.7002`，等待并确认后再升级到 `25.02.8008`，最后才进入 BIOS/CPLD。

没有阶段参数时，交互运行会询问阶段；`--dry-run`、`--scripts-only` 或 `--yes` 默认选择全部阶段。

当前 OS 路径：

```text
25.02.6077 -> 25.02.7002 -> 25.02.8008
```

`TARGET_OS_FILES` 中的 NVOS 镜像名同时支持新式
`nvos-amd64-25.03.1010.bin` 和旧式 `nvosv25-03-1010amd64.bin`；脚本会把两者解析为
同一个 `25.03.1010` 版本。文件名必须完整匹配其中一种格式。

每次运行只推进到第一个高于当前版本的节点。例如当前版本是 `25.02.7002`，本轮目标是 `25.02.8008`。

当前 BIOS 目标：

```text
0ACQF_06.01.006 --[0ACQF.cab]--> 0ACQF_06.01.009
```

BIOS 不进行数值大小比较：当前版本精确为 `0ACQF_06.01.006` 时使用 `upgrade.sh` 所在目录下的 `0ACQF.cab`；精确为 `0ACQF_06.01.009` 时不升级；其他版本按不支持处理并报错跳过，避免对未知基线强制刷写。

CPLD 目标版本从 BURN 文件名解析，并逐项核对目标 CPLD ID。任意目标 ID 在设备查询结果中缺失时按查询失败处理，不会误报已达标。

## 6. 并发、确认和错峰

每个升级基线的第一台设备顺序执行并确认；确认后，其余同基线设备在显式子 shell 中并行处理。显式子 shell 用来避免 Bash 对后台函数末尾 SSH/SCP 命令做进程替换而跳过回调剩余逻辑。

默认并发上限为8，低于常见 OpenSSH `MaxStartups` 起始阈值，避免大量交换机同时通过 SCP 回连管理服务器时被随机断开。`--parallel-limit 0` 可显式取消限制，但仅建议在已经调高并验证管理服务器 SSH 容量后使用。

```bash
bash upgrade.sh --method local --all --parallel-limit 10
```

## 7. 逻辑架构

脚本由一个管理服务器编排器和按方式动态生成的交换机子脚本组成。

```text
命令行和静态目标配置
        |
        v
参数/配置安全校验
        |
        v
CSV优先、ib.log回退 -> hostname查询与一致性检查
        |
        v
当前OS/BIOS/CPLD发现 -> 计算本设备下一动作
        |
        +--> dry-run：记录需求、打印建议命令、默认不执行
        |
        +--> real run：准备实际需要的包 -> 生成/部署子脚本
                                      |
                   +------------------+------------------+
                   |                  |                  |
                  SCP               HTTPS              local              HTTP
             NVUE直接SCP fetch    NVUE直接HTTPS      管理服务器推送      curl后file fetch
                   +------------------+------------------+------------------+
                                      |
                                      v
                          NVUE fetch完整路径/install文件名
                                      |
                                      v
                              等待、汇总、dry-run验证
```

主要代码层次：

- 输入和配置层：参数解析、`validate_configuration`、设备清单解析及 hostname 校验。
- 发现和决策层：版本查询、版本比较、下一 OS 节点计算、CPLD 逐 ID 比较。
- 传输策略层：`method_prepare_package` 将 local/SCP/HTTPS/HTTP 差异隔离在统一入口。
- 生成层：四种 `generate_scripts_*` 生成共20个交换机子脚本。
- 调度层：代表设备顺序确认，其余设备显式子 shell 并发，`--parallel-limit` 分批回收。
- 执行层：`deploy_and_run` 只负责远端目录、子脚本部署、运行时秘密传递和退出码收集。
- 汇总和验证层：组件计数、部署计数、自动只读复查和可选二次升级。

逐分支执行流程、dry-run、参数、日志、等待和升级后验证均已合并在本 README 的
第 10–16 节中，避免维护另一份容易与 `upgrade.sh` 漂移的流程文档。

## 8. 验证测试记录

本轮测试在隔离 mock 环境中执行。`ssh`、`scp`、`ip` 和 `nv` 均被测试替身接管，没有连接或升级真实交换机。测试覆盖的是编排逻辑、命令构造、状态转换、错误传播和生成脚本行为；真实 NVOS 硬件兼容性仍应使用一台测试交换机做最终验收。

| 分类 | 场景 | 结果 |
| --- | --- | --- |
| 静态 | 主脚本 `bash -n` | 通过 |
| 生成 | SCP/HTTPS/local/HTTP各生成5个脚本，共20个 | 通过 |
| 生成 | 20个子脚本逐个 `bash -n` | 通过 |
| HTTP | curl临时下载、非空检查、原子移动、file fetch | 通过 |
| 配置 | OS路径严格递增、CAB格式、BURN/REFRESH FUI和CPLD目标一致 | 通过 |
| 输入 | 合法CSV、type大小写、非IB过滤、旧版日志回退 | 通过 |
| 输入异常 | 缺列、非法IPv4、无IB设备、危险旧日志目标 | 正确失败 |
| hostname | CSV一致、默认拒绝不一致、`--yes`确认继续 | 通过 |
| local E2E | OS 6077→7002→8008，再BIOS/CPLD，最后验证 | 通过 |
| 并行E2E | 两台设备并行执行OS/BIOS/CPLD，二次验证为零需求 | 通过 |
| OS-first异常 | 升级命令成功但版本不推进 | 3轮安全上限后正确失败 |
| SCP | 设备为7002时只要求8008包 | 通过 |
| SCP异常 | 需要8008但显式目录为空 | 正确失败 |
| SCP边界 | 所有设备达标且目录为空 | 不要求无关包，通过 |
| SCP自动化 | 用户名/密码已提供且无TTY | 通过 |
| SCP回连认证 | 从第一台交换机验证管理服务器密码，错误重试3次 | 通过 |
| 地址探测 | 本机接口IP与交换机`w`来源地址匹配 | SCP/HTTPS/HTTP均通过 |
| HTTPS | 默认生成`https://` URL，不指定服务器时逐设备自动注入地址 | 通过 |
| 子脚本 | SCP/HTTPS使用完整远端URL；local/HTTP使用`file:///home/admin/...`；install使用basename | OS/BIOS/CPLD均通过 |
| HTTPS直取 | 不调用curl、不预下载、不使用`file://` | 通过 |
| NVUE异常 | `nv`返回非零 | 正确失败 |
| SSH异常 | 版本查询失败 | 组件失败并返回非零 |
| 升级异常 | 远端子脚本返回非零 | 组件失败并返回非零 |
| dry-run | 需求计数、设备明细、建议命令、30秒默认否 | 通过 |
| dry-run确认 | 明确输入yes后执行相应组件并再次验证 | 通过 |
| 无TTY | dry-run检测出需求 | 打印提示并安全地不执行，无系统TTY报错 |

## 9. 代码审查结论和后续改进建议

本轮已经修复的高价值问题：

- 移除 HTTP 服务器地址硬编码，改为安全的逐设备自动探测或显式参数。
- 为静态目标文件和版本路径增加启动期一致性校验，错误配置在连接设备前失败。
- 加强 `ib.log` 目标校验，拒绝可能进入 SSH 参数或日志的危险内容。
- 修复后台函数的 Bash 尾部外部命令优化问题；否则第二台及后续设备可能只打印“自动升级”但不实际部署。
- 修复已有 SCP 环境凭据时仍强制要求 TTY 的问题。
- 修复无控制终端时 dry-run 直接操作 `/dev/tty` 的问题。
- 为 `--os-first` 增加最大轮次保护及查询/停滞错误计数。
- local方式统一使用 `/home/admin` 下的文件路径；HTTPS方式改为NVUE直接fetch远端URL。
- 修复NVUE直接SCP fetch在无TTY远端执行中调用`getpass()`并报`EOFError`：改由生成脚本的Python PTY安全响应密码提示。

仍可继续优化，但不影响本轮功能验收：

1. 生成器去重：SCP PTY helper和三类子脚本的日志骨架仍有部分重复。建议下一步继续使用小型模板函数输出公共段，组件函数只提供 NVUE 命令和文件列表。生成脚本属于高风险代码，重构时必须保留15脚本快照对比和黑盒回归。
2. 配置集中化：目标包文件名、交换机用户、远端脚本目录、local交换机包目录、SSH超时、OS错峰120秒和默认阶段等待480秒仍是代码顶部常量。它们是有意的部署默认值，不是隐藏地址硬编码；若多环境差异增大，建议迁移到只读配置文件并继续使用当前 `validate_configuration` 校验。
3. 完整性校验：当前只使用“文件非空”防止0字节包，无法发现非空但损坏的包。建议为每个发布包维护SHA-256清单；传输前后都校验，成功后才执行 NVUE。
4. SSH主机身份：当前为了新设备批量部署使用 `StrictHostKeyChecking=no`。安全要求较高的环境应预置 `known_hosts`，并改为 `StrictHostKeyChecking=yes` 或 `accept-new`。
5. HTTP预检：dry-run不会对每个URL做HEAD/GET探测，这是为了保持只读和避免传输。可以增加可选 `--verify-http-packages`，只检查实际需要的URL、Content-Length和摘要。
6. 测试可维护性：建议把本轮 mock 黑盒场景固化为仓库测试脚本，并在每次修改后自动运行语法、生成脚本快照、输入异常和双设备并行回归。
7. 统计语义：`--os-first` 的OS `ok` 是“设备轮次检查次数”，不是唯一设备数；日志已能正确表达过程，但可额外增加“唯一设备达标数”汇总减少误解。

当前没有发现会阻止这套流程上线试运行的已知逻辑缺陷。由于测试未在真实交换机上执行固件写入，生产前仍建议按第16节先完成单台硬件验收。

`--parallel-limit`：

- 默认值 `8`：每批最多并发8台，等待该批完成后继续。
- `0`：显式取消限制，其余设备一次并发执行。
- 其他大于0的值：每批最多并发指定数量，等待该批完成后继续。

OS 传输使用 `OS_DOWNLOAD_JITTER=120`：

- 每个 OS 基线用于顺序确认和验证的第一台交换机不等待，立即传输 BIN 并执行升级。
- 只有确认后的其余批量并行设备才应用错峰。
- 实际随机等待范围是 `0-119` 秒。
- local 在管理服务器推送缺失 OS 包前等待。
- SCP/HTTPS/HTTP 在交换机拉取或下载 OS 包前等待。
- local 发现交换机已有有效 OS 包时不等待。
- BIOS/CPLD 不应用 OS 错峰。

`-y` 会自动确认升级操作，但不会跳过必要的密码输入，也不会自动确认下述公钥安装。
它也会自动确认 hostname 不一致或查询失败；批量生产运行前建议先不带 `-y` 执行一次验证。

## 10. 密码和SSH处理

脚本以 `admin` 登录交换机；只有公钥不能覆盖全部设备时，才隐藏输入一次密码：

```text
Switch password for admin (attempt 1/3, used for all devices):
```

读取设备清单后，脚本先对所有目标逐台执行仅允许公钥认证的只读 SSH 登录预检：

- 全部设备均可免密登录时不提示输入交换机密码，后续 SSH/SCP 也保持批处理公钥认证。
- 只要有一台设备不能免密登录，就提示输入一次共享密码，并在第一台免密失败的设备上强制关闭公钥认证来验证密码，避免其他设备已有 key 时把错误密码误判为有效。
- 只有明确的认证拒绝才会触发密码提示。连接超时、路由不可达、端口拒绝和主机密钥错误会保留原始 SSH 错误，但不会中断清单扫描；脚本继续尝试其他设备。
- Phase 0 中发生上述非认证类 SSH 错误的设备会立即从活动目标列表移除，不再参与 key 安装、hostname、包需求发现、OS、BIOS、CPLD、部署或验证操作。
- 如果部分设备连接异常，但所有可连接设备均可免密登录，则不询问密码，也不提示部署 key。
- 只有清单内所有设备都无法建立 SSH 连接时，才在扫描结束后退出且不询问密码。
- 密码验证目标临时发生连接异常时，脚本会依次尝试其他预检时可连接的设备；验证命令会强制关闭公钥认证，因此已有 key 的设备也能安全用于验证密码。所有候选设备都无法连接时才退出。
- 进程退出前会通过统一清理流程单独打印 Phase 0 跳过设备汇总，即使后续中途报错也不会遗漏；汇总包含输入目标、CSV hostname（如有）和首次 SSH 错误原因。这些设备不计入各组件的 checked/failed 数量。
- 密码验证成功后，同一密码用于尚未部署 key 或公钥认证失败的设备。

- 密码认证失败时明确打印 `attempt N/3`，并提示重新隐藏输入。
- 最多允许3次密码尝试；全部失败后立即退出，不把认证失败误报为 hostname 异常。
- 连接超时、路由不可达和其他非认证故障不会反复询问密码，而是直接报告 SSH 连接问题。
密码处理：

- 不写入日志或生成脚本。
- 不作为 SSH/SCP 命令行参数。
- 交换机登录密码使用权限为 `700` 的管理服务器临时 `SSH_ASKPASS`。
- 管理服务器SCP密码经加密SSH标准输入传到子脚本环境，再由Python PTY在NVUE显示`Password:`后注入；不进入URI或命令行。
- 本次运行和升级后验证复用密码。
- 退出时删除临时文件并清除变量。
- 不依赖 `sshpass`。
- 如果 `MGMT_SCP_USER` 和 `MGMT_SCP_PASSWORD` 已由受控自动化环境提供，SCP 方式不要求 TTY；只有缺少凭据时才交互提示。
- 脚本会实际尝试打开 `/dev/tty`，而不是只检查设备节点权限，避免 cron/CI 中出现 `Device not configured`。

SSH/SCP 使用压缩参数 `-C`。默认连接超时10秒，每次连接最多提示一次密码。

### 可选公钥安装

如果至少一台设备不能免密登录，且共享密码已在该设备验证成功，脚本会询问是否把管理服务器当前账户的公钥安装到本次 `--ib-csv` 或 `--ib-log` 选中的全部交换机。若所有设备一开始就能免密登录，则不再提示安装：

```text
Install public key SHA256:... (ED25519) on all 8 selected switch(es)? [y/N] (default: no in 10s):
```

- 默认依次查找 `~/.ssh/id_ed25519.pub`、`id_rsa.pub`、`id_ecdsa.pub`；也可通过 `--public-key FILE` 明确指定。
- 只有输入 `y` 或 `yes` 才执行；直接回车、其他输入或等待10秒均跳过。`-y` 不改变这个默认行为。
- 脚本保留原有 `authorized_keys`，设置 `.ssh`/`authorized_keys` 权限为 `700`/`600`，同一完整公钥已存在时不重复追加。
- 每台写入后都会强制关闭密码和键盘交互认证，以纯公钥 SSH 再验证一次，并汇总安装、已存在和失败数量。
- 自动验证子运行以及 dry-run 确认后启动的真实升级子运行不会重复询问。
- 找不到默认公钥时只记录并跳过；显式指定的文件不存在、不可读或不是单个有效 OpenSSH 公钥时退出并报错。

## 11. NVUE文件参数规则

OS BIN统一遵循：

```text
/home/admin/<os-file>.bin
```

local方式先验证 `/home/admin/<file>` 非空；HTTP方式下载并验证后使用同一路径。两者都从本地完整路径执行fetch。HTTPS和SCP方式直接使用服务器URI。所有方式的install均使用导入后的basename：

```text
fetch   local/HTTP使用file:///home/admin/<file>；HTTPS使用https://服务器/路径/文件；SCP使用scp://用户@管理地址/脚本目录/文件
install 使用导入后的文件名 basename
```

BIOS 示例：

```bash
nv action fetch platform firmware BIOS file:///home/admin/0ACQF.cab
nv action install platform firmware BIOS files 0ACQF.cab force skip-version-check
```

这样可以避免 `fetch` 消耗或清空源文件后，`install` 继续引用原始完整路径导致失败。

## 12. dry-run和scripts-only

### dry-run

```bash
bash upgrade.sh --method local --dry-run
```

dry-run会：

- 读取设备并查询 OS、BIOS、CPLD 版本。
- 判断本轮需要升级的组件。
- 检查实际需要的本地/SCP源包。
- 输出设备级需求和组件计数。

dry-run不会：

- 生成、部署或执行子脚本。
- 下载、推送或复制升级包。
- 执行 `nv action fetch/install`。
- 提示管理服务器 SCP 密码。

固件和升级包检查在 dry-run 中保持只读。公钥安装是独立的可选准备操作，因此即使使用 `--dry-run`，在10秒提示中明确输入 `y` 仍会修改交换机的 `authorized_keys`；默认不执行。

如果 dry-run 检测到至少一个设备/组件需要升级，并且所有版本查询和升级包检查均成功，汇总后会提示：

```text
Dry-run found 3 device/component upgrade requirement(s).
Suggested command: bash upgrade.sh --method local ... --bios --yes
Start the real upgrade for all listed requirements now? [y/N] (default: no in 30s):
```

- 汇总会根据实际需要的组件生成并打印一条可复制的真实升级命令；例如只有 BIOS 需要升级时只包含 `--bios`。
- 输入 `y` 或 `yes`：执行显示的命令，保留传输方式、设备文件、目录、并发和等待参数，并自动确认刚才列出的升级计划。
- 直接回车、输入其他内容或等待30秒：不执行真实升级。
- dry-run 存在查询失败、hostname校验未确认或升级包检查失败时，不提供真实升级入口。
- 真实升级完成后的自动验证 dry-run 如果仍检测到升级需求，也会显示此提示；默认不执行下一轮。
- 只有用户明确输入 `y` 或 `yes` 才会按最新验证结果升级相应交换机仍然需要升级的组件。下一轮完成后会再次验证和询问，不会无人值守地自动递归。

除上述明确确认的公钥安装外，dry-run 的固件流程保持只读；只有用户在最终提示中明确输入 `y` 后，才会启动新的真实升级运行。

示例汇总：

```text
Dry-run upgrade requirements
Components requiring upgrade: OS=0  BIOS=1  CPLD=0
  [198.51.100.12] BIOS: 0ACQF_06.01.006 -> 0ACQF_06.01.009
```

### scripts-only

```bash
bash upgrade.sh --method scp --scripts-only --all
```

只在 `xdr-upgrade-logs/upgrade_scripts/<method>/` 生成子脚本，不读取设备、不检查版本、不连接交换机，也不检查升级包是否存在。

## 13. 等待和升级后验证

某阶段有实际部署时，默认等待：

```text
BIOS_PHASE_WAIT=600秒（10分钟）
OS/CPLD PHASE_WAIT=480秒
```

`--phase-wait` 会同时覆盖BIOS、OS和CPLD等待时间：

```bash
bash upgrade.sh --all --phase-wait 600
```

随机传输错峰发生在传输之前，并行任务结束后只执行对应组件的阶段等待，不会再次叠加120秒。

只要本次至少部署了一个组件，脚本最后会使用相同方式、设备输入和阶段参数自动执行一次 `--dry-run` 验证。

## 14. 完整参数

| 参数 | 说明 |
| --- | --- |
| `-h`, `--help` | 显示帮助。 |
| `--method scp\|http\|local\|https` | 选择传输方式；未提供时10秒默认 SCP。 |
| `-y`, `--yes` | 自动确认升级。 |
| `-A`, `--all` | 选择 OS、BIOS、CPLD。 |
| `--os` | 只选择 OS。 |
| `--bios` | 只选择 BIOS。 |
| `--cpld` | 只选择 CPLD。 |
| `--os-first` | 按配置路径把所有设备 OS 逐轮升级到最终目标，再执行 BIOS/CPLD。 |
| `--dry-run` | 只读版本和升级需求检查。 |
| `--scripts-only` | 只生成子脚本。 |
| `--ib-csv FILE` | 指定设备 CSV。 |
| `--ib-log FILE` | 指定 CSV 不存在时使用的旧清单。 |
| `--public-key FILE` | 指定在可选安装提示中使用的 OpenSSH 公钥。 |
| `--mgmt-server HOST` | SCP管理服务器地址；默认逐设备探测。 |
| `--mgmt-user USER` | SCP管理服务器用户；默认 `id -un`。 |
| `--scp-root DIR` | SCP源目录；默认脚本目录。 |
| `--source-root DIR` | local源目录；默认脚本目录。 |
| `--local-dir DIR` | local/HTTP交换机升级包目录；默认 `/home/admin`。 |
| `--http-server HOST` | HTTPS/HTTP服务地址；默认逐设备通过交换机 `w` 自动探测。 |
| `--http-scheme https\|http` | 兼容参数，用于在HTTPS/HTTP之间选择；新命令应优先使用 `--method`。 |
| `--parallel-limit N` | 并发上限；默认8，`0`表示显式不限制。 |
| `--phase-wait SEC` | 覆盖所有组件的部署后等待时间；默认BIOS为600秒，OS/CPLD为480秒。 |

## 15. 日志和生成文件

当前目录的 `xdr-upgrade-logs/` 由 DAY0 setup 链接到当前项目的
`99-output-ib_nvl/bringup/xdr-upgrade-logs/`；切换项目后，日志和生成脚本会随项目归档。

编排日志：

```text
xdr-upgrade-logs/upgrade-scp-YYYYMMDD-HHMM.log
xdr-upgrade-logs/upgrade-local-YYYYMMDD-HHMM.log
xdr-upgrade-logs/upgrade-https-YYYYMMDD-HHMM.log
xdr-upgrade-logs/upgrade-http-YYYYMMDD-HHMM.log
```

设备登录成功并取得 hostname 后，日志会同时打印交换机实际主机名和管理地址：

```text
[2026-08-08 15:01:37] Phase 1: OS Upgrade  (final target: 25.02.8008)
[2026-08-08 15:01:37]   [IB-Leaf01 198.51.100.11] Current OS: 25.02.7002
[2026-08-08 15:01:38]   [IB-Leaf01 198.51.100.11]   File fetched successfully
```

日志使用固定层级缩进：主标题、阶段标题、`Phase 1 round N` 和每个 `Phase N result` 最终汇总不缩进；每条 round/result 检查点后输出两个不带时间戳的空白行。主标题下的目标版本、传输方式和运行模式缩进两格；编排器在各阶段产生的设备查询、判断和传输日志同样缩进两格；交换机远端子脚本及NVUE输出在设备标签后再缩进一层。准备工作单列为 `Phase 0: Preparation`，因此任何单条业务日志都能从最近的顶层标题和缩进判断所属阶段。

并行设备的编排日志使用进程锁逐行写入终端和主日志，不再由多个 `tee` 进程竞争输出。远端输出进入主日志前会把回车进度更新拆成独立记录，并清除 ANSI/光标控制字符，避免出现大段前导空格、半行拼接或阶段汇总被挤偏。

SSH 始终使用 `eth0_ip`，主机名只用于一致性检查和提高日志可读性。如果交换机 hostname 查询失败且用户确认继续，则该设备回退为 CSV 标签或 `[目标地址]`。

生成脚本：

```text
xdr-upgrade-logs/upgrade_scripts/scp/
xdr-upgrade-logs/upgrade_scripts/http/
xdr-upgrade-logs/upgrade_scripts/local/
xdr-upgrade-logs/upgrade_scripts/https/
```

`upgrade.sh` 是生成脚本的唯一来源。每次修改它之后，必须在该目录重新生成并检查四套脚本：

```bash
bash upgrade.sh --method scp --scripts-only --all --scp-root /root/IB_Packages
bash upgrade.sh --method http --scripts-only --all
bash upgrade.sh --method local --scripts-only --all
bash upgrade.sh --method https --scripts-only --all
find xdr-upgrade-logs/upgrade_scripts -mindepth 2 -maxdepth 2 -type f -name '*.sh' -print0 | xargs -0 -n1 bash -n
```

交换机远端工作目录：

```text
/home/admin/upgrade
```

生成的远端脚本使用 `tee` 同时保留远端日志并把 NVUE 错误返回到管理服务器编排日志。

## 16. 推荐生产流程

1. 检查 `ib.csv` 中设备范围。
2. 确认目标文件名和目标版本配置。
3. 使用相同传输方式执行 `--dry-run`。
4. 确认最终汇总只包含预期组件和设备。
5. 先使用一台测试交换机执行真实升级。
6. 确认重启、版本和日志正常。
7. 设置合理的 `--parallel-limit` 后扩大范围。

示例：

```bash
bash upgrade.sh --method local --all --dry-run --parallel-limit 10
bash upgrade.sh --method local --all --parallel-limit 10
```
