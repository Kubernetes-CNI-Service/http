# InfiniBand 交换机统一升级脚本

## 入口：upgrade.py（v3.1.9 起唯一的升级入口）

v3.1.9 A6 退役了 v1（R-015：v1 的 `upgrade.py`、`tools/ibsw_upgrade_driver.py`、`ibsw_upgrade_inputs.py`、
`ibsw_upgrade_pipeline.py`、`ibsw_upgrade_scp.py` 和本目录的 `requirements.txt`），并按 owner 11-05「脚本和日志文件不要体现版本」
去掉了版本号：原 `upgrade2.py` 改名为 `upgrade.py`，`tools/ibsw_v2_device.py` 改名为 `tools/ibsw_device.py`，
`V2-DESIGN.md`、`ibsw-v2-check.sh` 改名为 `DESIGN.md`、`ibsw-check.sh`；`bash upgrade.sh …` 照旧转到 `upgrade.py`。
只读预检用 `--plan`（连设备做预检，不写交换机；v1 的只读巡检参数随 v1 退役）。真实设备验收 NOT RUN，
见 `test_cases/REAL_ENVIRONMENT.md` 的 `TC-REAL-IBSW-V2-001`。

渲染和 owned runner 使用共用模块（`tools/ibsw_upgrade_contract.py`、`_component`、`_schedule`、`_observer`、
`_executor`、`_access`）以及同一选定脚本目录的 `upgrade-component.sh`、`upgrade-owned-runner.sh`；
缺入口或选定模板时拒绝，不拿另一目录的模板顶替。

native 部署不删除已从源码删除的文件：现场升级后，旧文件（`upgrade.py` 的 v1 版本已被覆盖；
`upgrade2.py`、`ibsw-v2-check.sh`、`V2-DESIGN.md`、`requirements.txt`，`tools/ibsw_v2_device.py`、
`tools/ibsw_upgrade_driver.py`、`_inputs.py`、`_pipeline.py`、`_scp.py`）可能仍留在部署目录，
请按发布说明手工清理，不要再运行它们。

### v3.1.4 的入口、输入与运行中变化

- 顺序是 root 操作员身份切换 → 固定 venv 审核及至多一次重新执行 → 共用运行守卫。依次检查
  `~/.venvs/http/ibsw-upgrade`、`~/.venv-upgrade`，使用固定的八项 SSH 运行时版本和 PyYAML；不自动安装，
  不读取任何 requirements 文件。普通入口保留原解释器和脚本参数；显式凭据管道只交给下一层同一升级入口，不能仅凭 root 父进程标记跳过属主核对。
- `--project` 优先，否则使用当前激活项目；没有项目或指针错误以 2 退出，不把输出写回代码树。
  有项目 `ib.csv` 就用它，否则用 `02-devices_config.csv`。默认 P2P 是项目 `p2p.xlsx`。
  先比对独立 `ib.csv` 与项目 02 清单，再交互询问密码、联系设备或创建证据；显式凭据管道在入口先读取。没有独立 ib.csv 不做此比较。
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

### 离线准备升级路线的 OS 包

升级前若只需确认管理服务器上的 OS 文件，请在管理服务器的仓库根以 root 身份运行（`--check` 也要求 root）：
`python3 tools/os-image-download.py --type ib --project <项目目录> --check`。
这和本升级入口的 `--plan` 不同：前者不连接任何设备，也不会执行升级。它跳过链首，
按合同核对每个必经中间阶段及最终目标；同阶段已有任一可用候选便不重复备包，否则只备首选。
中间包的真实目录不是本机 `HTTP_ROOT/image`、文件名无法登记或 IB/NVL 共用同版目标时，
它只报告问题，不替操作员移动或改名。取得、导入和私有清单的用法见
[缺失 OS 镜像的运维说明](../../../docs/operations/README.md)。

### canary 与项目路线记录

OS 优先选择预检 PASS 的健康设备，按未覆盖路线长度从长到短、同长按 CSV 顺序；强制放行设备只承担健康组未覆盖的独有段。
没有历史记录、没有强制设备时，所有健康 canary 均完成该组件才放行其余设备，不能任一成功就放行。
记录覆盖及强制独有段采用逐段证明，第一跳前所有必需段都须就绪；强制设备失败只挡依赖其独有段的设备。
BIOS/CPLD 组件只选第一个健康代表（全为强制设备时选第一个），不按不同起点额外增加代表。

默认记录在项目 `99-output-ib_nvl/bringup/xdr-upgrade-logs/canary-routes.jsonl`，无额外锁或过期策略。
v3.1.9 以前的记录在 `xdr-upgrade-v2-logs/canary-routes.jsonl`：第一次在该项目运行（输入检查都通过之后、建运行目录之前，仍在运行锁内）时整份移到新位置（硬链接，字节不变）。新位置已有相同内容时只删旧名；已有不同内容时两份都不动、打印 `[CANARY ROUTES] WARN …` 写明两个路径，本次只读新位置；移动失败时旧文件保留并同样提示。`xdr-upgrade-v2-logs/` 里以前的运行目录不移动。
九字段为 `component`、`from_version`、`to_version`、`image_files`、`sha256`、`run_id`、`hostname`、`utc`、`canary`；
CPLD 同时绑定烧录和刷新镜像及各自 SHA。只有实际下发并 VERIFIED 的段追加，AT_TARGET 不作为通过证明；显式 skip-canary
仍记录实际已验证段。用 O_APPEND、flush/fsync 追加，旧尾半行只补换行；坏行忽略，不可读提示一次并视为无覆盖，写失败按证据错误停止。
`--plan` 只说明每段已有记录依据，不选择 canary；实际运行的逐段输出说明记录 run/host、当前代表或明确的 skip。

```bash
python3 -B upgrade.py --project <项目目录>                       # 只出计划，不写交换机
python3 -B upgrade.py --project <项目目录> --os --upgrade -y      # 升级 OS
python3 -B upgrade.py --project <项目目录> --devices 'spine*' --upgrade -y
python3 -B upgrade.py --project <项目目录> --method scp --mgmt-server 192.0.2.10 --mgmt-user <账户> \
    --scp-known-hosts ~/.ssh/known_hosts                         # SCP 只读计划，不拉包；实际升级另加 --upgrade --yes
# 父进程已将凭据管道的读端作为 FD 3 传入；当前 python3 已满足固定运行时要求
python3 -B upgrade.py --project <项目目录> --devices 'sw01,sw02' --plan --credentials-fd 3
```

- **非交互凭据（直连 HTTP、SCP 拉取或 push）**：可直接以项目操作员身份在满足固定依赖的解释器中启动。`--credentials-fd N`（N ≥ 3）只接受继承的管道；最终入口读一个 UTF-8 JSON 对象后关闭，请勿把密码写进命令行。
  root 代非 root 项目属主启动时，通过 `runuser` 降权，用经检查的系统 `/usr/bin/python3` 启动同一入口；只有成为非 root 操作员后，当前依赖不符才查固定 venv。每次只显式传这一条业务 FD；所需身份、系统解释器或运行时不符合要求即拒绝。交接已用公开用例模拟核对，未在现场验证真实身份切换或已安装的操作员 venv。
  项目与设备选择不变：可用激活项目或 `--project`，可选一台、多台或省略 `--devices` 用默认清单。省略模式就是只读计划；`--plan --push` 不上传包或修改交换机。`--upgrade --yes --push` 才按原推送流程升级，照常检查已有主机密钥、目标空间和包摘要；FD 不代替升级确认，也不接受 `--password`、登记或刷新主机密钥，不提供跳板登录。
  计划和升级都要提供 `switch_password`。每台预检先用管理公钥，明确拒绝才用这份交换机密码试一次；密码再被拒即 HOLD（退出 2），不会提示重输。`--method scp` 的计划不需要也不使用服务器密码；SCP 升级另需 `scp_password`，只给 `--mgmt-user` 指定的 ztp-server 拉包账户，不与交换机登录混用。服务器拒绝这份 FD 密码退出 2；认证已过、源文件拒读则为设备未完成（退出 3）。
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
- **交互密码输错保护（无凭据 FD）**：普通升级先用管理公钥只读检查。所选设备都能用公钥读取且已达标时不问密码。有设备明确拒绝公钥，或确实需要升级并核验恢复口令时，才询问共享的交换机密码。按所选顺序在第一台需要口令的设备上核验；其他设备先应答也不会收到试错的口令。显式 `--plan --password` 仍在第一台可校验口令的设备上核验。登录后
  只执行 `true`，不写任何东西；被拒就重输，最多 3 次，第 3 次仍被拒退出（退出码 2），什么都没改。预检中若仍有设备
  拒绝密码，整批 HOLD：不再启动新的预检，尚未预检的设备记 SKIPPED（`PASSWORD_REJECTED_HOLD`），汇总写明这些设备没有写入。
- **进度**每 30 秒一块：`main` 显示未处理的事件数，`check`、`upgrade`、`probe`、`distrib` 各显示忙碌数、排队数和最长等待；
  另外列出停留过久的设备。
- **防重复下发**：下发前在同一会话内复查。设备上还有升级步骤在跑记 BUSY；本次开机以来请求过安装记
  `PREVIOUS_INSTALL_PENDING`。两者都不下发，记 REVIEW_REQUIRED。发出启动命令前先写 `dispatch.json`（REQUESTED）。
- **新部署的并发默认值**：检查 32、升级 48、探测 32（各可设 1～64）；在途 64（可设 1～128）。显式指定的旧默认值仍然有效。
- **汇总里的「MANAGEMENT KEY REJECTED」**：预检时管理公钥被拒的设备单独列出，只报告。不需要安装的设备公钥不会被改，
  带 `--upgrade` 重跑也补不上，汇总给出 `ssh-copy-id -i <管理公钥> admin@<地址>`；只读计划既没带 `--password` 也没带 `--credentials-fd` 时说明没有尝试密码。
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
- **证据**在 `<项目>/99-output-ib_nvl/bringup/xdr-upgrade-logs/<运行编号>/`，运行编号形如 `<UTC>_upgrade_<32位十六进制>`（v3.1.9 起不带版本号；以前的运行仍在 `xdr-upgrade-v2-logs/`）；同目录里 v1 留下的旧运行目录（同样的编号格式）不读也不改；目录创建后立即打印 `[RUN] evidence: <绝对路径>`，结束仍保留 `evidence:` 行。
- **参数错误**（v3.1.9，I-001）：argparse 认不出的参数、缺值、取值不在可选范围里时，先照原样给 argparse 的原因（`ERROR: unrecognized arguments: --ignore-canary`、`ERROR: argument --method: invalid choice: …`），
  再给一行 `correct form:`，取自本脚本 usage 里那个参数的写法（如 `--method {http,scp}`）；不认识的参数给最接近的真实参数（`--skip-canary (upgrade.py has no --ignore-canary)`），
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
- **root 运行时切到项目属主**（v3.1.2，I-006）：见下文「root 运行时切换到项目属主」；`upgrade.py` 直接用 `tools/operator_identity.py`，切换在运行锁之前。
- **模块分层**（以后 nvl-sw 的配置和升级可以直接复用）：
  - 通用部分：`tools/fleet_engine.py`（主进程、worker 池、证据、进度）、`fleet_probe.py`、`fleet_distribution.py`、
    `fleet_link.py`、`fleet_ssh.py`、`fleet_fetch_helper.py`（交换机上的取包助手）；
  - IB 专用部分：`tools/ibsw_device.py`（`IbFamily` 和 `LiveOps`）、本目录的 `ibsw-check.sh`（通过 SSH stdin 执行，不留文件）；
  - 新设备族只需提供自己的 Family、ops 和检查脚本；不重启的作业（如只改配置）走同一套探测，脚本退出 0 即就绪。
- 落地设计见 [DESIGN.md](DESIGN.md)。测试域 `fleet-upgrade-v2` 用本机模拟交换机，不连真机。

### root 运行时切换到项目属主（v3.1.2，I-006）

操作员是项目目录的属主：项目取 `--project`，没给时取 `DAY0-Prepare/activate-project` 指向的项目。
`upgrade.py` 一开始先判定身份，在 venv 切换、运行锁和任何密码提示之前：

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

- 规则在 `tools/operator_identity.py`，`upgrade.py` 直接调用它。
- 重新执行沿用当前目录。root 在操作员进不去的目录（例如 `/root`）里运行时，先 `cd` 到操作员能进的目录。
- 真实的 uid 切换只在服务器上验证：`test_cases/REAL_ENVIRONMENT.md` 的 `TC-REAL-I006-OPERATOR-REEXEC-001`（NOT RUN）。
