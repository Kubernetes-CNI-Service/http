# UFM 初始化与升级

`ufm-setup-upgrade.py` 只读取本目录下的输入和总清单 02，除公共模块 `infra/ubuntu24_host.py` 和 `tools/` 的
4 个公共模块（`login_path.py`、`inventory_subset.py`、`device_identity.py`、`hostname_ranges.py`，v3.1.6 起）外
不依赖仓库其它文件，也不依赖 load、git 或 load 生成的锁文件；输入文件正确即可运行。独立运行时带上这几个模块和
总清单 `02-devices_config.csv`（默认目录取 `<仓库>/infiniband/02-devices_config.csv`，显式 `--input-dir` 取它下面的
`02-devices_config.csv`，不回退到仓库的）：

```text
ufm-setup-upgrade/
  ufm-setup-upgrade.py
  01-global.yaml -> ../../01-global.yaml      servers: - ufm: 段（仓库跟踪的链接）
  publickey -> ../../publickey               部署服务器公钥（仓库跟踪的链接）
  ib.csv -> ../../ib.csv                     setup 创建；server_ufm 行及 OOB Leaf/Spine 的 eth_jump 行
  p2p.xlsx -> ../../p2p.xlsx                 setup 创建；UFM 各接口接在哪台设备的哪个口
  ufm-setup-upgrade-logs -> ../../../DAY0-Prepare/<项目>/99-output-ib_nvl/bringup/ufm-setup-upgrade-logs   setup 创建
```

`ib.csv`、`p2p.xlsx` 和日志目录与 xdr-initial-setup 一样由 setup 按当前项目创建；unsetup 之后链接保留，悬空表示没有激活的项目，再 setup 一次就恢复；
不运行 setup 时也可以手工建立同样的链接，或用 `--input-dir` 指向放有这些文件的目录。

运行环境：Python 3.9+、PyYAML、系统 `ssh`。

## 需要预先准备的链接（2026-10-22 起由 setup 建立）

脚本运行前，本目录下要有以下 6 个链接。前 2 个随代码提交；后 4 个依赖当前项目或管理服务器，由 setup
创建，unsetup 之后保留（`image` 只有 ha-post-config 用到；`http/image/` 不存在时 setup 跳过它）。除 `image` 外，
所有链接最终都指向 `DAY0-Prepare/<项目>/` 下的文件：

| 本目录下的链接 | 链接内容 | 最终指向 | 谁来建 |
|---|---|---|---|
| `01-global.yaml` | `../../01-global.yaml` | `infiniband/01-global.yaml` → `DAY0-Prepare/<项目>/01-global.yaml` | 本链接随代码提交（git 跟踪的 symlink）；`infiniband/01-global.yaml` 由 setup 建（已有） |
| `publickey` | `../../publickey` | `infiniband/publickey/`（`mgmt-server.pub`、`laptop.pub`） | 本链接随代码提交；`infiniband/publickey` 由 setup 准备（已有） |
| `ib.csv` | `../../ib.csv` | `infiniband/ib.csv` → `DAY0-Prepare/<项目>/02-devices_config.csv` | **setup 新增**（`infiniband/ib.csv` 已有） |
| `p2p.xlsx` | `../../p2p.xlsx` | `infiniband/p2p.xlsx` → `DAY0-Prepare/<项目>/p2p.xlsx` | **setup 新增**（`infiniband/p2p.xlsx` 已有） |
| `ufm-setup-upgrade-logs` | `../../../DAY0-Prepare/<项目>/99-output-ib_nvl/bringup/ufm-setup-upgrade-logs` | 项目输出目录 | **setup 新增**；目标目录不存在时脚本只创建最后一级 |
| `image` | `../../../image` | 管理服务器 http 树的 `image/`（`{common.mgmt.http}/image/` 对外提供的目录） | **setup 新增**（owner 2026-10-22）；`ha-post-config` 在这里找 `*.lic`，没有链接或没有 `.lic` 时跳过 license，只在最后提示 |

脚本还依赖公共模块 `infra/ubuntu24_host.py`（按 `../../../infra/` 相对路径导入），
打包或同步时必须一起带上。

setup 中的实现（2026-10-22 合入 http）：
- `tools/project_contract.py`：
  - `BRINGUP_OUTPUT_SPECS` 含 `("ufm-setup-upgrade", "ufm-setup-upgrade-logs")`；
  - `BRINGUP_INPUT_SPECS` 含 `ib.csv`、`p2p.xlsx`（链接到 `infiniband/` 下的当前别名）；
  - `BRINGUP_IMAGE_LINKS` 含 `image`。
- `DAY0-Prepare/01-a-setup.py`：`_process_bringup_links`、`_process_bringup_input_links`、`_process_bringup_image_links`。
- unsetup 保留这 4 个链接：它们是规格表里的固定链接，`DAY0-Prepare/02-unsetup.py` 只删指针、`.setup_manifest` 和动态链接（v3.1.1 WP-6，R-016 Q7、O14）。
- 打包和同步的排除名单 `tools/_package_common.py::setup_managed_links()` 从 `project_contract` 的链接规格表派生（v3.1.1 G12，`STATIC_SETUP_MANAGED_LINKS` 已删除），含上面 4 个 setup 链接和 2 个仓库桥接（`TRACKED_SETUP_BRIDGES`）。
- `test_cases/audit_public_tree.py::SETUP_RUNTIME_BRIDGES` 登记 `01-global.yaml`、`publickey` 两个仓库桥接。
- `.gitignore` 与三份 dockerignore 已同步。
- 测试：`test_setup_ufm_links_workflow`、`test_ufm_setup_upgrade_workflow`。

所有读取 CSV `type` 列的脚本都已兼容下面「CSV 新增 type」一节的两个类型：setup 校验 `server_ufm` 的格式，
其余脚本跳过服务器行，`server_mgmt` 按 `server` 处理（`test_server_device_types`、`test_server_device_types_workflow`）。

## CSV 新增 type（所有脚本都要兼容）

`02-devices_config.csv` 的 `type` 列新增两个服务器类型：

| type | 设备 | 使用的列 | 处理方 |
|---|---|---|---|
| `server_ufm` | UFM 设备 | 只用前 7 列：`hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac`，其余列留空 | `infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py` |
| `server_mgmt` | 其他 Ubuntu 管理服务器（原来写作 `server`） | 与 `server` 相同 | `infra/` 的部署脚本 |

列的写法：
- `hostname` 为 FQDN（如 `ufm01.site01.example.test`）。
- `eth0_ip` 为不带前缀的 IPv4。
- `netmask` 写前缀长度（如 `23`，也接受 `/23`）。
- `server_ufm` 的 `eth0_gw`、`eth0_mac` 必填。

兼容规则：**所有读取 CSV `type` 列的脚本都必须接受这两个类型**。不处理该类型的脚本直接跳过这些行：
- 不报错；
- 不当成交换机或其他设备去生成配置、DHCP 条目、监控对象或打包内容；
- 也不因为这些行只填了前 7 列而报列数或字段错误。

setup 的输入校验只需按上表核对这些行的格式（地址、掩码、MAC 合法，`eth0_ip`/`eth0_mac` 不与其他行重复）。
行宽仍要与表头一致：schema v2 的整行宽度检查先于 type 过滤，所以后面的列留空，但逗号不能省。

需要改的地方（2026-10-19 只读排查，共 33 个文件、40 条路径；其余 27 条路径是白名单过滤，已经安全）。
2026-10-22 合入 http 时第 1、2、3、5 条已全部完成，另外修了排查时漏掉的 `90-c2-generate_configs.py`（CSV 带
`config_method` 列时先跳过 `server_ufm`）和 `tools/project_contract.py` 的配置方法表（`server_mgmt` 绑定
`deploy_infra`）；当时未改第 4 条的旧输入桥，现已随 v3.1.10 H2 退役（见文末「为什么没有复用 f01 的 UFM 工具」）：

1. 遇到新 type 会报错，整次运行失败。把两个 type 加入跳过集合或允许集合：
   - `DAY0-Prepare/01-a-setup.py` 的 `_SUPPORTED_TYPES` / `_SERVER_TYPES`。
   - `DAY0-Prepare/11-load.py` 的 `VALID_TYPES`，以及 `_release_inventory` 中跳过 `server` 的地方。
   - `ztp/config/cumulus/d-hostname2mac.py::load_csv`。
   - `ztp/config/isc-dhcp-server/c1-generate_dhcp.py::load_csv`。
   - `ztp/backup/yaml-collect.py::load_devices_csv`。
   - `ztp/manual-ztp.py::read_devices`。
2. **会被当成交换机，危险**：`DAY0-Prepare/12-ztp-monitor.py::read_devices` 目前只跳过 `server`/`eth_jump`。
   一旦上面的校验放开，它会以 `cumulus@` 去 SSH UFM 和管理服务器。必须与第 1 条同时修改。
   建议 `monitor/generate-monitor-html.py` 的 ZTP 报告和 `tools/collect-ztp-diagnostics.py::select_devices` 也排除服务器类型。
3. `infra/deploy_infra.py::load_servers`（`check_infra.py` 共用）只选 `type == "server"`。
   `server_mgmt` 要按 `server` 部署；`server_ufm` 不能进入 infra 部署。
4. 原 `tools/ufm_input_contract.py` 只认旧 type `ufm`（f01 遗留）；v3.1.10 按 OD-2 = A 下线，不迁到 `server_ufm`（owner 2026-11-28，04 Q-124）。
5. `DAY0-Prepare/template/README.txt` 仍写着「infra 只选择 type=server 行」。

## 输入格式

`ib.csv` 中 UFM 只使用前 7 列，`netmask` 写前缀长度：

```csv
hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac
ufm01.site01.example.test,server_ufm,NA,198.51.101.130,23,198.51.101.254,02:00:00:00:01:01
ufm02.site01.example.test,server_ufm,NA,198.51.101.132,23,198.51.101.254,02:00:00:00:02:01
```

`01-global.yaml`：

```yaml
servers:
  - ufm:
      version: "2.6.1-5"
      vip: "198.51.101.133"
      interfaces:
        alias:
          eth0: eno8303            # 逻辑管理接口 -> 实际接口
        primary:
          ipmi:
            address: "198.51.101.129/23"
            # gateway: "198.51.101.254"   # 可选，见下
          eno8403: "192.0.2.1/30"
          ib0: "100.126.255.1/16"
          ib1: "100.126.255.2/16"
        secondary:
          ipmi:
            address: "198.51.101.131/23"
          eno8403: "192.0.2.2/30"
          ib0: "100.126.255.3/16"
          ib1: "100.126.255.4/16"
```

- `ipmi` 只接受 `address`/`gateway` 写法（owner 2026-10-21），`gateway` 可选：
  - 不写 `gateway`：IPMI 地址与 eno8303 同网段时，网关用 ib.csv 的 `eth0_gw`；不同网段时报错，提示 ipmi 没有提供 gateway。
  - 写了 `gateway`：IPMI 可以在自己的网段，网关必须是该网段内的可用地址，且不能等于 IPMI 地址本身。
  - 旧的字符串写法 `ipmi: "x.x.x.x/nn"` 会报错，并提示改写成 `address` 写法。
- 另外使用 global 的 `common.switch.system`（DNS/NTP/时区）和 `common.mgmt.http`（address/port，升级镜像下载地址）。
- 主机名第一段以 `ufm01` 结尾的是安装期 primary，另一台是 secondary；不看 CSV 行序。
- primary 与 secondary 的接口集合必须相同，同名接口必须在同一网段；所有地址不得重复。
- P2P 与 ib.csv 的名字按短名对应（第一个「.」之前、不分大小写，P2P 写 `ufm01`、CSV 写 `ufm01.site01...` 是同一台）。
  P2P 里 UFM 的名字要和 CSV 同短名，`ufm-01` 这种去掉 `-`/`_` 才对得上的写法不再认（v3.1.7 起）。
- 两台 `server_ufm` 的短名不能相同（不同域、同短名也算重复），否则报错、不登录。
- root 交换机只看主机名的短名（见下文 root port group），域名部分不影响。
- P2P 中 UFM 一侧的端口写法统一换算成设备上的接口：`8303`、`eno8303`、`eth0` 都是 eno8303；
  `8403`、`eno8403`、`eth1` 都是 eno8403。规则：先按实际接口名，再按 alias 逻辑名，
  纯数字按以太网接口名结尾的数字唯一匹配（不会匹配 ib0/ib1）。
- `eth1` 是 HA 直连接口：alias 中写了 `eth1` 以 alias 为准；没写时取 primary/secondary 中唯一的
  非 IPMI、非 IB 接口（这里是 eno8403），不唯一则提示在 alias 中声明。
- ib.csv 里有两台 `server_ufm`、`eth1` 能确定时，HA 直连口在 netplan 里带 `ignore-carrier: true`
  （I-055，v3.1.6）：对端掉电或拔线时这个口的地址仍在，DRBD 停在等待连接、恢复后自动重连。
  只有一台 `server_ufm` 或 `eth1` 不能确定时不加；台数按 ib.csv 全部 `server_ufm` 行算，不看 `--node`。
- `check` 会核对 P2P 中两台 UFM 的 eno8403 是否互相直连；交换机侧的数字端口在 Leaf 上对应 `swpN`。

## 使用：三个流程（owner 2026-10-20）

```bash
python3 ufm-setup-upgrade.py                              # = check：检查输入文件和设备状态（只读）
python3 ufm-setup-upgrade.py check --inputs-only          # 只检查输入文件，不登录设备
python3 ufm-setup-upgrade.py config-upgrade --apply       # 部署基本配置，然后升级 UFM
python3 ufm-setup-upgrade.py ha-setup --apply             # 没有 HA 时做 HA 部署（含互信），完成后自动 ha-post-config
python3 ufm-setup-upgrade.py ha-post-config --apply       # 在已有且正常的 HA 上做 HA 之后的配置
```

- `--input-dir` 默认是脚本所在目录；`--node` 默认是 ib.csv 中全部 `server_ufm`。
  `ha-setup` 总是同时处理两台，不能用 `--node` 只选一台；名单写两台时照常执行。
- `--node <名单>`（v3.1.7，R-003）：写法与 upgrade v2、initial-setup 的 `--devices` 相同（`tools/hostname_ranges.py`）：
  逗号名单，每一项可用 `*`、两端位数相同的数字范围（`ufm0[1-2]`）、单个字母的范围（区分大小写）；不带「.」的项按短名比，
  带「.」的项比清单原值。名单与 ib.csv 里全部 `server_ufm` 比（含输入不齐、本次跳过的那台：选中它时照旧记
  `INPUT_INCOMPLETE`、不问密码）。写法错误（如 `?`、`[abc]`、`[1-12]`）或有项没匹配上时打印 `ERROR: --node: …`
  （一次列出全部没匹配上的项），在问密码和登录之前以 **2** 退出；`check --inputs-only` 也做这一检查。
  `--direct-access`、`--refresh-host-key` 不受 `--node` 影响。
- `config-upgrade` 和 `ha-setup` 必须带 `--apply` 才执行；不带时是用法错误（退出码 2），
  并提示改用 `check`。只查看状态一律用 `check`。
- 清单比对（需求文档 R-016，v3.1.6）：任何提问、建运行目录和登录之前，先比对 `ib.csv` 与总清单 02：`ib.csv` 必须是
  02 本身或它的子集（02 里是 `eth` 等以太网类型、`ib.csv` 里写 `eth_jump` 允许）。不一致时每处打印一行
  `INVENTORY MISMATCH: <主机>; <列>; ib.csv=<值>; 02=<值>; <类别>`，以 **2** 退出；02 不在或读不了也以 2 退出并写明路径。
  `check --inputs-only` 也比对。bringup 调用时带 `--inventory-checked`（隐藏参数）跳过。
- v3.1.6 新参数（I-037，四个子命令都有；名单与 ib.csv 里全部 `server_ufm` 比，不受 `--node` 影响，某项没匹配上
  在碰任何设备之前以 2 退出）：
  - `--direct-access <名单>`：这些 UFM 不经跳板、直接登录。写法同 `--devices`：逗号分隔，可用 `*`、`[01-04]`
    这类范围，`all` 表示全部。
  - `--ignore-cable-check`：线路核对失败时仍用 CSV MAC 的 link-local、经预期端口所属 VLAN 的 SVI 登录并继续，
    汇总单列这台和 MAC 实际所在的位置。
  - `--refresh-host-key <名单>`：factory reset 后只能经 IPv4 登录的 UFM，本机 known_hosts 的主机密钥变化跳过核实处理
    （见「主机密钥」一节）。写法同上，但 `all` 不是关键字；手工参数，bringup 不传。
- 登录前归类（I-037 规则 3）：输入检查之后、任何会话之前打印一张归类表（设备、路径、原因、跳板和端口、是否同网段、
  跳过原因），`check --inputs-only` 也打印，并写进 `report.log` 和 `result.json` 各台的 `login_route`：
  - P2P 管理口接在类型以 `jump` 结尾的行（`eth_jump`）上：经跳板（`JUMP_LINK`）；
  - `--direct-access` 指定（`DIRECT_ACCESS`）、P2P 里没有管理口连线（`NO_MGMT_LINK`）、对端不是 `*jump` 或不在 ib.csv
    （`PEER_NOT_JUMP`）：直接登录。不是 `*jump` 的以太网行不读登录地址，也不因此报错。

| 命令 | 对应需求文档 | 做什么 |
|---|---|---|
| `check` | 输入合法性 + 设备状态 | 输入检查 → 地址占用检查 → 每台只读登录核验；新设备到此为止，已改过密码的设备做全部只读检查 |
| `config-upgrade --apply` | 阶段一 + 步骤 1 + 步骤 3 | 先做与 check 相同的检查，列出改动计划，确认一次；新设备先改密；每一步只改不符合或缺少的项；最后升级 UFM |
| `ha-setup --apply` | 步骤 2 + 步骤 4 | 先读两台的 `ufm_ha_cluster status`：已有 HA 配置就不做任何事并提示（清除后重跑，或直接 ha-post-config）；没有集群时检查 HA 六项前提，确认一次后做互信、配置 standby 和 master、等 DRBD 同步、启动，以 status 判定，再自动做 ha-post-config |
| `ha-post-config --apply` | HA 之后的配置 | 只在已有且正常的 HA 上运行：经 VIP 安装 license、改 gv.cfg 的 [Server] 三项、按 ib.csv 主机名形状写 root port group（opensm.conf、策略文件、root_guid.conf）；任何一项有改动就 failover 一次、等 60 秒，再只核对改过的项；最后在 VIP 所在主机留一个 root 核对脚本 |

### check（默认，只读）

1. **输入文件合法性**：
   - 格式、主备角色、子网一致；
   - 地址和 MAC 互不冲突；
   - UFM 的地址和 MAC 不能已在 ib.csv 中分配给其它设备（别的行的 MAC 认 `:`、`-`、`.`、不分隔各种写法）；
   - VIP 不能与任何地址重复。
   - 逐台和整次分开（I-037 规则 1，v3.1.6 B0-O7）：一台 UFM 自己的数据有问题（eth0_ip/掩码、eth0_gw、eth0_mac 缺或错，
     网关等于 eth0_ip，地址前缀与掩码列不一致，第 8 列起有值，与 ib.csv 别的行地址或 MAC 冲突，两台之间 eth0_ip 或 MAC
     重复，两台 eth0 不在同一网段，P2P 管理口或 HA 口多条连线、对端端口名无效）只跳过涉及的那台，记为
     `INPUT_INCOMPLETE` 并写明缺什么，其他照常；`check --inputs-only` 这时退出码 1。
   - 仍是整次错误、不登录任何设备的：主机名非法或重名、`type=ufm`、没有或多于两台 `server_ufm`、角色认不出、
     global（HA 接口、VIP、IPMI、DNS 等）、p2p.xlsx 解析失败、publickey。
   - 一台被跳过时 ha-setup 只剩一台：照旧 `INPUT_ERROR`「HA 需要两台 UFM」，两台都不登录、不改。
2. **地址占用检查**：在 OOB Leaf/Spine 上检查输入地址是否被现网设备占用，只读。只登录类型以 `jump` 结尾的交换机
   （v3.1.6 B0-O11）：管理口或 BMC 接在 `eth` 类 Leaf 上时这两项记 `UNCHECKED`；要保留检查就把这些 Leaf 在 ib.csv
   里改成 `eth_jump`。
   - 检查对象：每台的管理 IPv4、IPMI 地址和 VIP。
   - 选一台在该网段有自有 IPv4 SVI 的交换机：先选 P2P 中该 UFM 管理口/BMC 所接的 Leaf，再选 Leaf 的 LLDP 显示的 Spine。在它上面 `ip vrf exec <vrf> ping -I <svi>` 让交换机去 ARP，再读邻居表。
   - 结果：
     - 无应答：`FREE`。
     - 由本机应答：管理口 MAC 与 CSV 相同，或 IPMI 的 MAC 出现在 P2P 中该 UFM BMC 口的 FDB 里，记为 `SELF`。
     - VIP 由 UFM 之一应答：`IN_USE_BY_UFM`，表示 HA 可能已配置。
     - 其它设备应答：`CONFLICT`，状态记为 `ADDRESS_CONFLICT`，按失败处理。
   - 只有已确认的邻居记录（REACHABLE）才算占用，残留的 STALE/FAILED 缓存不算。
   - 该网段没有带 IPv4 的 SVI 时报 `UNCHECKED`（只提示）。
   - P2P 没有 BMC 连线时，IPMI 地址有应答报 `UNVERIFIED`（只提示）。
3. **线路核对**（I-037 规则 4～6，v3.1.6；线路核对和 link-local 由同一个函数 `tools/login_path.py::check_cable` 给出）：
   check、config-upgrade 对经跳板的 UFM 在登录前核对（公钥能直连也核对）；ha-setup、ha-post-config 只在真的经跳板
   登录时核对；直接登录的（含 `--direct-access`）不核对，记 `UNCHECKED`。
   - 在预期跳板（P2P 里管理口所接的 `*jump`）上读 `bridge fdb show`，CSV 的 `eth0_mac` 学在预期端口上为 `MATCH`；
     端口上另有别的 MAC 而 CSV MAC 也学到，照样通过并在 `observed` 里列出。bond 成员按 bond 主接口查；
     P2P 中两端都是 `*jump` 的级联口上学到的 MAC 不算实际位置。
   - 预期跳板上没学到时，再读 ib.csv 其它 `*jump` 的 `ip -d link show`、`bridge fdb show`（每台每次运行一次）：
     学在同一台的别的口、或另一台跳板的口为 `ELSEWHERE`，报告写出预期和实际的跳板、端口。
   - 哪里都没学到：在预期跳板上 `ip vrf exec <vrf> ping -6 -c 2 -W 1 <CSV MAC 的 link-local>%<预期端口 VLAN 的 SVI>`
     一次（Leaf 上这个 VLAN 没有 SVI 时从选中的 Spine 的 SVI ping），再读一次 FDB，重做核对；仍没学到为
     `NOT_LEARNED`，报告写「ping 后仍没学到」、ping 通没通和端口状态。端口 down 不单列，也走这条。ping 不改交换机配置。
   - `ELSEWHERE`、`NOT_LEARNED`：这台记 `CABLE_CHECK_FAILED`，不登录、不改动；运行中不提问（v3.1.6 B0-O3，取代
     2026-10-20 的 15 秒提问）。确认要继续时加 `--ignore-cable-check` 重跑。
   - 读不到交换机时记为 `UNCHECKED`，只提示，不阻止。
   - `facts["cabling"]`：`outcome`（`MATCH`/`ELSEWHERE`/`NOT_LEARNED`/`UNCHECKED`）、`detail`、`expected`（CSV MAC）、
     `observed`（预期端口上学到的动态 MAC），v3.1.6 加 `expected_port`、`actual_ports`、`after_ping`、`ping_ok`、`ignored`。
   - BMC 口 down 不检查，BMC 只在地址占用检查里用 FDB 核对应答 MAC。
4. **登录每台 UFM**（I-037 规则 3、7、8）：先试部署服务器公钥直连 CSV IPv4；不成（被拒、连不上、主机密钥冲突）才按
   归类走一条路，先新密码，再出厂密码。选定的路失败就记失败，不改走另一条：
   - 经跳板：`ip vrf exec <vrf> ssh -6 -B <SVI> root@<CSV MAC 的 link-local>`，不先试 IPv4 密码；失败的提示里有
     `--direct-access <这台>` 的重试写法；跳板连不上为 `JUMP_UNREACHABLE`（写明跳板），跳板在 ib.csv 里没有可用登录地址为
     `JUMP_ADDRESS_INVALID`。
   - 直接登录、与部署服务器同网段（本机 `ip -j address show` 有同网段且带 IPv6 link-local 的接口）：先
     `ssh -6 root@<CSV MAC 的 link-local>%<本机接口>`（路径 `LINK-LOCAL`）；只有连不上（不可达、超时、拒绝连接）才改
     IPv4，改之前本机 `ip -4 neigh show <地址>` 的 MAC 必须是 CSV MAC（没有记录先 ping 一次再读，仍没有或不符就不登录）；
     密码被拒、身份不符都记失败、不改试。
   - 直接登录、不同网段，或本机没有 `ip`（例如 macOS）：直接 CSV IPv4。
   - 登录后核对身份（`tools/login_path.py::check_identity`）：所有路径核管理口 MAC；`IPv4`、`IPv4-KEY` 两条 IPv4 路径还核
     地址和掩码、默认路由的网关（没有默认路由算通过）。不符就停这台（`IDENTITY_MISMATCH`，`result.json` 的 `identity`
     写预期和实际），公钥直连登录成功但身份不符时也停，不再改用口令（I-054）。
   - **需要改出厂密码说明是新设备**：状态 `NEW_DEVICE`，到此为止，下一步执行 `config-upgrade --apply`。
   - 能用公钥或新密码登录的，**做全部只读检查**：
     - 基本配置各项是否符合：netplan、公钥、hostname、IPMI、DNS/搜索域、NTP、时区、`/etc/hosts`；
       netplan 要改时先读这台的 `ufm_ha_cluster status`（只读）：HA 已配置的节点预告 config-upgrade 的做法
       （只差 HA 口的 ignore-carrier 时为 generate 后 `networkctl reload`，不整机 apply），
       差别不只这一项、或文件已符合只有运行状态不符时报 `STEP_FAILED_NETPLAN`（I-055，v3.1.6）；
     - 版本是否已是 global 的目标版本；
     - 两台都能检查时，再查互信，并在 master 上读 `ufm_ha_cluster status`（结果记在 `ha_config`）：
       - `OK`：已是这两台、这个 VIP，状态正常；此时不再检查 HA 前提（`ha_preconditions` 为 `SKIPPED`，因为 HA 运行时 ufm-enterprise 在运行、VIP 已被占用）。
       - `WOULD_CHANGE`：两台都没有集群（同时检查 HA 六项前提，含两台的 `UFM_APPLIANCE` 都等于 global 的目标版本）；只有 pacemaker 自带的默认单节点集群时同样是 `WOULD_CHANGE`，说明「只有 pacemaker 自带的默认单节点集群，ha-setup 会先停掉它再配置」（I-009）。
       - `UNHEALTHY`：是这两台，但状态不正常（含已配置未启动）；`MISMATCH`：集群节点或 VIP 与输入不符。这两种都需要人工处理，`ha-setup` 不处理已有的 HA 配置。
       - `UNKNOWN`：读不到 status（例如设备上没有 `ufm_ha_cluster`）。
       - `SKIPPED`：global 没有声明 `servers.ufm.version`，不做 HA（owner 2026-11-03）：不读 status，也不查互信和 HA 前提，不计入需要改动。
       - 已有 HA（`OK`、`UNHEALTHY`、`MISMATCH`）时，互信只作提示：`ha-setup` 不改动已有 HA，也就不会建互信，
         所以缺少的 root 密钥对、对端公钥记为 `NOT_NEEDED`，不计入需要改动（owner 2026-10-23；实验环境手工部署的 HA 即如此）。
5. 结果：
   - 全部符合为 `COMPLIANT`，退出码 0。
   - 有需要改动的为 `NEEDS_CONFIGURATION`，或者有新设备 `NEW_DEVICE`，退出码 3。
   - 升级在途或没有完成为 `UPGRADE_IN_PROGRESS`，退出码 1（I-008，v3.1.6）：设备上有正在运行的升级单元 `ufm-os-upgrade-*`，或 `UFM_APPLIANCE` 已是目标版本、但最近一次升级的状态日志还没有 `UFM-OS-UPGRADE` 和 `UFM-OS-FIRSTBOOT` 都 PASSED。这时不报 `COMPLIANT`。
   - 失败（含地址冲突、`CABLE_CHECK_FAILED`、`INPUT_INCOMPLETE`）退出码 1。

### config-upgrade --apply

1. 先做与 check 相同的只读检查，包括地址占用。任何输入地址被其它设备占用时，本次不改动任何设备。
2. 列出改动计划，例如「新设备——先改密再全部配置并升级」「需要改动 netplan, dns, upgrade」，然后**只确认一次**。`--yes` 跳过确认。
3. 逐台执行：
   - 新设备先把出厂密码改为新密码，并用新密码重新登录确认。
   - 经 OOB 进来的先写 netplan 配好 IPv4。
   - 然后依次处理 netplan、公钥、公钥直连验证、hostname、IPMI LAN、IPMI 用户、IPMI 电源测试、DNS、搜索域、NTP、时区、`/etc/hosts`。**每一步执行前再检查一次，只改不符合或缺少的项**。
   - HA 已配置的节点（`ufm_ha_cluster status` 有集群、不是 pacemaker 自带的默认单节点集群）netplan 不整机 apply（I-055，v3.1.6）：
     只差 HA 口的 ignore-carrier 时写入文件、`netplan generate`，核对 `/run/systemd/network` 只有
     `10-netplan-<HA口>.network` 变化后 `networkctl reload`；变化超出这个文件（或没有变化）就还原 netplan 文件、
     不 reload；差别不只这一项、有别的 netplan 文件也配置了这些接口、或文件已符合只有运行状态不符时，
     设备上不写任何东西。这几种都报 `STEP_FAILED_NETPLAN`，这台停止，需人工处理。
     建议先对备节点 `--node <备节点>` 执行，主节点放在维护窗口（问题文档 I-055 的现场做法）。
   - IPMI LAN、IPMI 用户、IPMI 电源测试这三步失败时（例如 BMC 拒绝主机侧写入），记下失败并继续后面的步骤和升级；整台最后仍标为失败，汇总里逐条列出 IPMI 的错误（owner 2026-10-20）。其它步骤失败时，这台立即停止。
4. 最后升级（只针对 UFM）。是否已经升级完成按本次标记判断，不只看版本号（I-008，v3.1.6）：
   - 有正在运行的升级单元 `ufm-os-upgrade-*`：`UPGRADE_IN_PROGRESS`，不发起第二次升级；
   - `UFM_APPLIANCE` 已是目标版本，且最近一次升级的状态日志 `UFM-OS-UPGRADE`、`UFM-OS-FIRSTBOOT` 都 PASSED，或者设备上一份状态日志都没有（出厂就是目标版本）：跳过（`UNCHANGED`）；
   - 已是目标版本、最近一次升级有 FAILED（`UFMCLI-PREPERATION`、`UFMCLI-UPGRADE`、`CYBERAI-UPGRADE` 三步的 FAILED 除外）：`STEP_FAILED_UPGRADE`，不重新发起，需人工处理；
   - 已是目标版本、最近一次升级既没有两行都 PASSED、也没有上述会判失败的 FAILED（例如只走到 `APPLIANCE-UPGRADE`）：`UPGRADE_IN_PROGRESS`，不跳过、也不重新发起，并写出状态日志的最后一步；
   - 版本不是目标版本：照常升级（上一次留下的 PASSED、FAILED 都不算）。
   - 起升级的脚本在下载前和启动前各再查一次在途升级，发现就以 `UPGRADE_IN_PROGRESS` 结束。所以等待超时以后（手工或 bringup）重跑 config-upgrade 是安全的，不会再起一个升级。
5. 升级重启后：重新登录，确认 `UFM_APPLIANCE` 已是目标版本，再把全部配置步骤检查一遍。
   升级改动过的配置会列出来，并当场重新配置（步骤名前缀 `post_upgrade_`；被重新配置的项记在 `result.json` 的 `post_upgrade_reconfigured`）。
6. 结果：
   - `STEP_FAILED_IPMI_LAN` / `STEP_FAILED_IPMI_USER`：其余步骤（含升级）都已完成，只有 IPMI 失败；修好 BMC 后重跑，已完成的步骤不会重复改动。
   - `UPGRADED`：已升级，升级后的复查也通过。
   - `CONFIGURED`：有配置改动，版本本来就是目标版本或 global 未声明版本。
   - `UP_TO_DATE`：什么都没改。
   - `UPGRADE_IN_PROGRESS`（退出码 1）：升级在途、没有完成或等待超时；这台的其它配置也不改。稍后重跑即可，不会重复启动升级。

### ha-setup --apply

global 没有声明 `servers.ufm.version` 时不做 HA（owner 2026-11-03）：在任何输入检查和登录之前直接结束，两台的结果都是 `HA_SKIPPED_NO_VERSION`（退出码 0），说明「global 未声明 servers.ufm.version，不做 HA」。

两台都要能登录，否则停止。以下「master」指安装期的 primary（hostname 以 ufm01 结尾的那台），「standby」指另一台。

1. **先判断是否已有 HA 配置**（owner 2026-10-22）：在两台上各读一次 `ufm_ha_cluster status`。
   - 任何一台读到 HA 集群（有节点列表或节点数），不论状态正常与否、节点和 VIP 是否与输入相同：**不做任何 HA 配置**，结果 `HA_EXISTS`（退出码 1）。
   - 本次运行的最后一行之后提示：「当前 UFM 已有 HA 配置（在哪台上读到、节点、VIRTUAL_IP、status 是否正常或前几项问题）。本次没有做任何 HA 配置。要重新部署 HA，请先清除现有的 HA 配置，再运行 ha-setup --apply；如果确认当前 HA 正常，可直接运行 ha-post-config --apply 完成 HA 之后的配置」。
   - 清除 HA 配置的命令不在提示里给出：情况各不相同，由用户自己操作（owner 2026-10-22）。
   - pacemaker 自带的默认单节点集群不算已有 HA 配置（I-009）：status 同时满足报「HA is not configured」、节点只有读的这一台、资源数为 0、没有 DRBD 和 VIRTUAL_IP。新升级的 UFM 上常见。它会列进第 3 步的确认，确认后在第 4 步停掉；任何一条不满足（例如有资源、有其他节点、有 VIP）仍按已有 HA 配置处理。一台是默认集群、另一台是真集群时按已有 HA 配置处理。
   - 两台都读不到集群（或只有默认单节点集群）：继续第 2 步。读 status 本身失败（例如没有 `ufm_ha_cluster`）：`HA_NOT_READY`。

1'. **只读复核两台的配置和升级**（I-008，owner 2026-11-01；v3.1.6）：在做任何 HA 改动之前，对两台各跑一遍 check 的全部配置项（含 hostname 按 CSV 原值精确比较、`/etc/hosts`）和上面的升级判定。
   - 任何一项不符合（`WOULD_CHANGE`、某步失败、`UPGRADE_IN_PROGRESS`、IPMI 失败）：这台 `HA_NOT_READY`，逐项列出不符合的内容，并提示「请先运行 config-upgrade --apply 完成配置和升级，再运行 ha-setup --apply」；另一台 `WAITING_PEER`；两台都不做任何 HA 改动。
   - 复核结果写进 `result.json` 的 `ha_review`，不算作步骤。
   - 只告警、config-upgrade 也改不了的项（NTP 没有同步、部署服务器不能用公钥直连、服务没有安装、待验证的网络项）不阻止 HA，记在 `attention`，在第 3 步的确认内容开头列出。
2. 查 HA 六项前提：
   - ① ufm-enterprise 未运行
   - ② eth0（eno8303）互通
   - ③ eth1（eno8403）互通
   - ④ VIP 未被占用
   - ⑤ 每台至少一个 IB 口 LinkUp
   - ⑥ 每台 `/etc/ufm-release` 的 `UFM_APPLIANCE` 等于 global 的 `servers.ufm.version`（owner 2026-11-03；读不到也算不满足；不满足时先运行 `config-upgrade --apply`）。确认后的复查同样查这一项。

   除 ①（ufm-enterprise 在运行）以外的任何一项不满足时停止（`HA_NOT_READY`），不做改动。
3. **确认一次**：先列出第 1' 步的注意项（不阻止 HA），再列出全部要做的事，包括要停止默认单节点集群的设备（`pcs cluster stop --force`；可用 `pcs cluster start` 恢复）、要停止 ufm-enterprise 的设备、互信、standby 和 master 的完整 `ufm_ha_cluster config` 命令。
   - 确认内容里写明代价：两台的 `/opt/ha_data` 备份到 `/ha_backup/<时间>/` 后清空并交给 DRBD，在 master 上格式化 `/dev/drbd0`，并销毁两台上原有的集群配置。
   - 这一次确认覆盖本次运行的全部改动；回答 N 则什么都不改（`NOT_AUTHORIZED`）。
4. 先在有默认单节点集群的设备上执行 `pcs cluster stop --force`，再读一次 `ufm_ha_cluster status`，必须已没有集群（步骤记 `ha_default_cluster: STOPPED`）；停失败或复读仍有集群时两台 `HA_NOT_READY`，这时还没有任何 HA 改动。然后停止 ufm-enterprise（如在运行），做互信，再查一次全部前提。
   - 互信：两端各自确保有 ed25519 密钥对，交换公钥，再从两端按 IP 登录对端，核对对端接口上确实有这个地址。
5. **配置**：先 standby，再 master（带 `--virtual-ip`），命令见下一节。
   - 两条命令的全部输出都写进设备上的日志 `/root/.setup/<运行目录名>/ha-config-standby.log`、`ha-config-master.log`，只把退出码、是否出现 `[*] Configuring HA cluster done.` 和日志末尾 15 行（去掉含 password 的行）带回来。
   - 原因：`ufm_ha_cluster` 自己给 hacluster 设密码，会打印 `passwd` 的两个提示（New password、Retype new password）。如果这些提示回到本工具的会话里，应答器会把它当成强制改密提示并中止会话，配置就会断在中途。
   - 命令用 `nohup` 运行，SSH 会话意外断开时配置会继续完成。
   - standby 失败：`HA_CONFIG_FAILED`，master 不动（`INCOMPLETE`）。master 失败：`HA_CONFIG_FAILED`，standby 记 `INCOMPLETE`。排除问题后重跑；如果重跑提示已有 HA 配置，需先清除。
6. **等 DRBD 同步**：在 master 上每 100 秒执行一次 `drbdadm status`，每次打印一行带时间戳的进度（含 `done:` 百分比），最长 2 小时。
   - 同步完成的判据：`disk:UpToDate`，且 `replication:Established peer-disk:UpToDate`。
   - 超时：`HA_SYNC_TIMEOUT`，不启动。此时 HA 已配置，重跑 `ha-setup` 会按第 1 步判为已有 HA 配置而不做任何操作；同步完成后在 master 上手工执行 `ufm_ha_cluster start`，再用 `ufm_ha_cluster status` 确认。
7. **启动**：在 master 上 `ufm_ha_cluster start`，输出同样写进 `ha-start.log`。退出码非 0 为 `HA_START_FAILED`。
8. **判定**：每 15 秒读一次 `ufm_ha_cluster status`，最长 15 分钟，直到满足下面全部条件（owner 2026-10-22）：
   - master 在 Promoted 中，两台都在线，集群有 quorum；
   - 每个资源都是 Started，且都在 master 上，其中必须有 ufm-enterprise；
   - corosync、pacemaker、pcsd 都是 active；
   - `DRBD_CONNECTIVITY` 为 Connected，`DISK_STATE` 和 `PEER_DISK_STATE` 都是 UpToDate，`VIRTUAL_IP` 等于 global 的 VIP。
   - 读不到的字段算不满足，不当作正常。
   - 全部满足为 `HA_CONFIGURED`；到时间仍不满足为 `HA_UNHEALTHY`，列出最后一次的问题，需要人工处理（重跑同样会判为已有 HA 配置）。
9. **最后在 Promoted 的那台上执行 `ufm_enterprise_sanity.sh`**（限时 60 秒）。未通过、没有输出或没有这个命令都**只提示**：写进 `result.json` 的 `notes`，并在本次运行输出的最后一行之后以「提示:」列出，不影响结果和退出码。

8'. **接着自动做 ha-post-config**（owner 2026-10-22：确实新做了 HA 之后自动调用），见下一节。失败为 `HA_POST_CONFIG_FAILED`。sanity 在 ha-post-config 之后、在当时 Promoted 的那台上执行（failover 后就是另一台）。

完成状态（退出码 0）是 `HA_CONFIGURED`（本次配置并启动，ha-post-config 也已完成）和 `HA_SKIPPED_NO_VERSION`（global 没有声明目标版本，不做 HA）。`HA_EXISTS`（已有 HA 配置，未做任何改动）和 `HA_READY`（只满足了前提）都不是完成状态。

### ha-post-config --apply（owner 2026-10-22，ufm-manual.log 第 1143–2088 行）

HA 的操作分成两块：`ha-setup` 只负责部署 HA；`ha-post-config` 负责 HA 之后的配置。`ha-setup` 新部署完 HA 会自动调用 `ha-post-config`；已有 HA 时，确认 HA 正常后可以单独运行它。

1. **前提**：两台都能登录，`ufm_ha_cluster status` 显示是这两台、这个 VIP，并且状态正常（不要求 Promoted 是哪一台）。否则 `HA_NOT_READY`，不做任何事。
   - 之后、任何改动之前，与 ha-setup 第 1' 步相同地只读复核两台的配置和升级（v3.1.6，B2-O8）：不符合的那台 `HA_NOT_READY`（提示先运行 config-upgrade --apply，再运行 ha-post-config --apply），另一台 `WAITING_PEER`；gv.cfg 不变、不 failover。
2. **登录 VIP**：全部操作都经 VIP 在当时的主机上执行。
   - failover 后 VIP 的主机密钥会变（ufm-manual.log 第 2014–2028 行）。所以先经两台各自的地址读出它们的 SSH 主机密钥（`/etc/ssh/ssh_host_*_key.pub`），写进本次运行目录下的 `vip-known-hosts`。
   - 登录 VIP 时用 `StrictHostKeyChecking=yes` 加这个文件：只接受这两台的密钥，不读也不改 `~/.ssh/known_hosts`。
   - 再按管理口 MAC 认出 VIP 当时在哪台上。
3. **license**：
   - 在本工具目录下 `image` 链接（setup 建，指向管理服务器的 `image/`）里找 `*.lic`；
   - 让主机从 `{common.mgmt.http}/image/<文件名>` 下载到 `/opt/ufm/files/licenses/`，核对 sha256 与本地文件相同；
   - 全部复制，同名覆盖，覆盖前备份；内容已相同的不算改动。
   - 没有 `.lic` 就跳过这一步，只在最后提示，并带上当前评估 license 的到期日。
4. **gv.cfg**（`/opt/ufm/files/conf/gv.cfg`）：
   - 只改 `[Server]` 段的三个键：`fabric_interface = ib0`、`multi_port_sm = ha_enabled`、`additional_fabric_interfaces = ib1`，所有项目相同；
   - 其它内容一个字节都不动，键不存在就加在 `[Server]` 段末尾；
   - 改前备份到 `/root/ufm-setup-upgrade-backup/<运行目录>/post-ha/`。
5. **root port group**（v3.1.6 R-031；owner 2026-11-17 现场手工验证的写法：按交换机主机名定义 OpenSM 的 port group `root_switches`，换设备只要主机名不变就不用再改）：
   - **判断 root**：取 ib.csv 中 `type=ib` 每个主机名的第一段，数字串换成占位得到「形状」（例如 `site-spine{n}`、`sp{n}-{n}`），同形状一组。按形状里的完整词定角色：有 `core` 的是 core 组；有 `spine`、`sp`、`ibsp`，或以 `EDIBS` 结尾的是 spine 组；有 `leaf`、`lf`，或以 `EDIBLE` 结尾的是 leaf 组。有 core 组时只用 core 组，否则用 spine 组，可以有多组。认不出角色的组在最后提示；同时像 spine 和 leaf 的组报错，什么都不改。
   - **认不出 core/spine 时整个 root 配置不做**：三个文件都不动、不生成脚本，结果里写「ib.csv 主机名里认不出 core/spine，root 配置未做」并列出各组形状；license 和 gv.cfg 照常。
   - **规则**：每个 root 组的形状直接变成正则，占位换成 `[0-9]+`、其它正则符号转义（`-` 不转义），多组用 `|` 合并，两头是 `^(…)(\..*)?$`，例如 `^(site-spine[0-9]+)(\..*)?$`；短名、带域名的长名都能匹配，`site-spine-test` 不匹配。用这条规则过滤 ib.csv 必须正好得到判出的 root，否则报错不写。
   - **写入前核对**（只提示，不阻止写入）：`ibswitches` 里按短名去重（一台多个 ASIC 算一台），缺的 root 提示「未上线，或主机名还没生效」，ib.csv 没有但符合规则的另行提示，读不到就跳过；一致时结果里记「root 规则匹配 N 台 / M 个 ASIC」。
   - **三个文件**，先全部读出、规划完，才开始任何写入（策略文件分不出块等错误时三个都不写，license、gv.cfg 也还没写）：
     - `opensm.conf`：生效的 `pgrp_policy_file` 是 `(null)` 或空（默认状态）时，原行改成注释、紧接着下一行写 `pgrp_policy_file /opt/ufm/files/conf/opensm/port_groups_policy_file.conf`；没有这个键时加在文件末尾；生效行不止一行时只留最后一行、其余改成注释；指向 `/opt/ufm/files/` 下别的文件时沿用那个文件、不改这一行；在 `/opt/ufm/files/` 之外、含 `..` 或认不出时报错，请人工确认。`root_guid_file` 同样处理（标准路径 `/opt/ufm/files/conf/opensm/root_guid.conf`）。两个键指向同一个文件时报错。
     - 策略文件：没有就新建 `port-group` / `name: root_switches` / `port-regexp: <规则>` / `end-port-group` 这一块；已有文件只新增或替换 `root_switches` 这一块，其它块、注释、空行原样；分不出块时不改并报错。
     - `root_guid.conf`（或沿用的文件）：不存在、为空、只有注释或只有旧的 GUID 列表时写成一行 `root_switches`；已有这一行不动；有别的内容时保留，在末尾加 `root_switches` 并提示。
   - 内容相同不改；改前备份到 `/root/ufm-setup-upgrade-backup/<运行目录>/post-ha/`，备份名带语义（`opensm.conf`、`pgrp_policy_file.<文件名>`、`root_guid_file.<文件名>`），两个目录里同名的文件不会互相覆盖。写到一半失败（例如目录不存在）时列出本次已写的文件和备份位置，停止，不 failover、不回滚。
6. **failover**：
   - 3–5 步任何一项有改动，就只做一次 `ufm_ha_cluster failover`；都没改动就不做；
   - 经 VIP 的会话会被切断，这是预期的；
   - 命令返回或会话因 VIP 切换断开后，固定等 60 秒（只等这一次，不计入下面两个阶段的时限）；
   - 之后经新主机自己的地址读 `ufm_ha_cluster status`，等它正常，且 Promoted 是另一台（默认每 15 秒一次、最长 900 秒，从这一步开始计）；
   - 不切回，不清除 move constraint（owner 2026-10-22）。
7. **核对**（经 VIP，在新主机上；只核本次改过的项，默认每 15 秒一轮、最长 900 秒，从这一步开始计）：
   - VIP 在新主机上：做了 failover 就核；
   - gv.cfg 本次改了：`grep smi /opt/ufm/files/log/opensm-smdb.dump` 有 2 行，说明 gv.cfg 已生效；未配置时只有 1 行；
   - license 本次装了或换了：`ufmlicense` 里新主机 eno8303 MAC 的那一行为 Valid（owner 2026-10-22；输出样本待 owner 提供后再核对格式）；
   - root 本次改了：读 `opensm-smdb.dump` 的 `START_NODES`（NodeType 2 的 NodeDesc 里的主机名）和 `START_SWITCHES`（每个 ASIC 的 Rank），以及 `opensm.log` 在本次 failover 之后新增的部分。在线 root 的全部 ASIC 为 rank 0、其余交换机大于 0、smdb 晚于本次 failover、日志里有 `New Port Group Added: root_switches`，才写 `post_ha_root_verify` 为 `VERIFIED`（「root 生效：N 台 / M 个 ASIC 为 rank 0」）。
     - 在线 root 有 ASIC 不是 rank 0、有在线 root 时非 root 是 rank 0、smdb 一直早于本次 failover、日志没有那一行：在时限内继续等，到时限仍不符和其它项一样报「failover 后核对未通过」，结果 `HA_POST_CONFIG_FAILED`；
     - root 未上线、没有在线的 root、交换机主机名还没生效、文件或段读不到：只提示，`post_ha_root_verify` 为 `NOT_VERIFIED`，不算失败；有已确认的问题时这些提示一起列出，不会掩盖问题；
     - ib.csv 没有、但符合规则的交换机只提示，不当成非 root；
     - `post_ha_verify` 的 `OK` 只说明它列出的那几项，不代表 root 已生效；没改的项不核、不写成已核对。
   - 都不回滚，不再 failover。
8. **root 核对脚本**：判出了 root 就在最后经 VIP 确认的那台主机上生成 `/root/ufm-setup-upgrade-backup/<运行目录>/post-ha/ufm-root-switches.py`（权限 0700，自包含的 python3，只放这一台），没有改动、没有 failover 时也生成；认不出 core/spine 时不生成。文件头写着生成时间、运行目录、所用 ib.csv 的 sha256、规则、root 清单和标准路径。规则和 root 清单在生成时写死：**ib.csv 改了要重跑 ha-post-config 重新生成**；换设备但主机名不变不用重跑。
   - 只能在当前 HA 主机（`DRBD_ROLE: [Primary]`）上起作用，在另一台上只提示、不改任何文件；
   - 不带参数：只读，显示三个文件是否符合，再读 smdb 和 `opensm.log` 核对生效；
   - `--apply`：按第 5 步同样的规则写不符合的文件（改前备份到脚本旁边按时间命名的子目录），都已符合就不写、不 failover、不做生效核对；有改动时 failover 一次，固定等 60 秒，再在 900 秒内确认 HA 恢复。切换后这台已不是主机，脚本不在这台读文件判断生效，输出 ATTENTION：到新主机（经 VIP 登录）把脚本复制过去不带参数执行，或重跑 ha-post-config；60 秒已经等过，不用再等。脚本不建认证、密钥、信任，也不向另一台远程执行命令；
   - 退出码：`--help` 为 0；参数错误 2；核对生效（`VERIFIED`）0；不是主机、证据不全、切换后转人工、无改动的 `--apply` 都是 3（`NOT_VERIFIED`）；已确认的问题（例如 root 的 ASIC 不是 rank 0）或读写、执行、格式错误为 1，同时有提示时仍为 1。
9. **结果**：
   - `HA_POST_CONFIGURED`：有改动，已 failover 并核对通过（root 的生效另见 `post_ha_root_verify`）；
   - `HA_POST_UP_TO_DATE`：都已符合，没有改动；
   - `HA_POST_CONFIG_FAILED`：失败，原因写在 detail 里。

#### HA 配置命令（owner 2026-10-22 在 ufm02/ufm01 上实测，已实现）
owner 在对话中给出了实测命令和输出，下面用文档地址段示意。`ufm-manual.log` 是 owner 的工作记录，不改动它。

| 参数 | 含义 | 在我们输入里的来源 |
|---|---|---|
| `-r standby` / `-r master` | 本机在 HA 中的角色 | master = 工具里的 primary（hostname 第一段以 ufm01 结尾的那台）；standby = secondary |
| `--local-primary-ip` / `--peer-primary-ip` | HA 直连口 `eno8403`（别名 eth1）的地址，不带掩码 | global `servers.ufm.interfaces.<primary/secondary>.eno8403` |
| `--local-secondary-ip` / `--peer-secondary-ip` | 管理口 `eno8303`（别名 eth0）的地址 | CSV 中两台的 `eth0_ip` |
| `--virtual-ip` | VIP，只在 master 上给 | global `servers.ufm.vip` |

**注意**：`ufm_ha_cluster` 里的 primary/secondary 指的是两条链路（直连口和管理口），和本工具里「安装期 primary/secondary 两台机器」不是一回事。

顺序（实测）：
1. **standby（ufm02）**：

   ```bash
   systemctl stop ufm-enterprise.service
   ufm_ha_cluster config -r standby --local-primary-ip 192.0.2.2 --peer-primary-ip 192.0.2.1 --local-secondary-ip 198.51.100.132 --peer-secondary-ip 198.51.100.130
   ```

   - 成功标志：输出 `[*] Configuring HA cluster done.`
   - 副作用：
     - `/opt/ha_data` 备份到 `/ha_backup/<时间>/` 后清空、卸载，交给 DRBD（`/dev/md0p1` → `/dev/drbd0`）。
     - pcsd、pacemaker、corosync 设为开机自启。
     - `ufm-enterprise`、`ufm-ha-watcher`、`ha-monitor` 从 systemd 开机自启中去掉，改由 pacemaker 控制。
2. **master（ufm01）**：

   ```bash
   systemctl stop ufm-enterprise
   ufm_ha_cluster config -r master --local-primary-ip 192.0.2.1 --peer-primary-ip 192.0.2.2 --local-secondary-ip 198.51.100.130 --peer-secondary-ip 198.51.100.132 --virtual-ip 198.51.100.133
   ```

   - 先检查 VIP 是否合法，以及四个地址上的 pcsd 端口 2224。
   - 用 `mke2fs` 格式化 `/dev/drbd0`，再挂载到 `/opt/ha_data`。
   - **先销毁两台上原有的集群**，再分发密钥并启动两台的集群服务，等两台都上线（最长 120 秒）。
   - 创建 DRBD、文件系统、VIP、`ha-monitor`、`ufm-ha-watcher`、`ufm-enterprise` 等 pacemaker 资源，优先放在 master 上。
   - 成功标志：`[*] Configuring HA cluster done.`，并提示：`Once DRBD sync is completed, you can start HA cluster using: ufm_ha_cluster start`。
3. **等 DRBD 同步完成**（owner 2026-10-22 用 `drbdadm status` 确认）。同步完成时 master 上显示：

   ```
   ha_data role:Primary
     disk:UpToDate
     peer role:Secondary
       replication:Established peer-disk:UpToDate
   ```

   这次实测：master config 在 04:57 完成，05:30 前后已同步并启动，同步大约在 30 分钟以内（推断，没有单独计时）。
4. **在 master 上执行 `ufm_ha_cluster start`**，之后用 `ufm_ha_cluster status` 验收。ufm01 实测（Pacemaker 2 格式）：
   - `* Online: [ ufm01 ufm02 ]`；
   - `Promoted: [ ufm01 ]`、`Unpromoted: [ ufm02 ]`；
   - `ha_data_file_system`、`cluster_virtual_ip_0`、`ufm-ha-watcher`、`ufm-enterprise`、`ha-monitor` 都是 `Started ufm01`；
   - corosync、pacemaker、pcsd 都是 `active/enabled`；
   - DRBD 段缩进两格、值带方括号：`DRBD_CONNECTIVITY: [Connected]`、`DISK_STATE` 和 `PEER_DISK_STATE` 都是 `[UpToDate]`；`VIRTUAL_IP: [<vip>]`。
5. **在 master 上执行 `ufm_enterprise_sanity.sh`**，正常时最后一行为 `Sanity tests completed successfully!`。

**判定规则（owner 2026-10-22）**：
- **HA 是否成功只看 `ufm_ha_cluster status` 的结果**：master 在 Promoted 中、两台都在线、资源都是 Started、DRBD 两端都是 UpToDate 且 Connected。
- **`ufm_enterprise_sanity.sh` 失败不算失败**，只在本次运行的最后提示，不影响结果和退出码。
- 监控页面用的也是同一条规则。

监控页面的 HA 判定（`monitor/generate-monitor-html.py::parse_ufm_ha_status`）已按这份新格式修正，新旧两种格式都能读。
本工具有自己的一份解析（`parse_ha_status`）。两边各自独立运行，监控不依赖本工具的公共模块。`test_cases/test_ufm_ha_status_parity.py` 用全部已记录的格式（启动后、failover 后、未启动、没有集群、Pacemaker 1）核对两边读出的字段完全相同；改任一边都会触发这个测试。

**failover 之后**（ufm-manual.log 第 2001–2084 行）：Promoted 变成 ufm02，status 开头多一段 `WARNINGS:`（move constraint 仍在）。工具读这份输出时：
- 这段 WARNINGS 不影响解析；
- 不要求必须是 master Promoted（只有本次刚启动时才要求），只要求所有资源都在 Promoted 的那台上；
- 所以 failover 后 `check` 仍是 `OK`；`ha-setup` 按第 1 步判为已有 HA 配置。

集群（hacluster）密码由 `ufm_ha_cluster` 自己设置默认值，本工具不处理（owner 2026-10-22）。输出里 `passwd` 的两个提示（New password、Retype new password）是它自己应答的，不需要人工输入。

master 的 config 会销毁旧集群并格式化 DRBD，代价很大，所以 `ha-setup` 先读两台的 `ufm_ha_cluster status`，已有 HA 配置就什么都不做（见上面第 1 步）；需要配置时只在确认后执行。

`ufm_ha_cluster status` 在没有集群的设备上的输出已有实测（I-009，2026-11-01）：新升级的 UFM 上是 pacemaker 自带的默认单节点集群（第一行 `Error: HA is not configured ...`，集群名 `debian`，只有本机一个节点，资源为 0），工具按上面第 1 步认出它；`pcs cluster stop --force` 停掉以后只输出 `Error: HA Cluster is not configured!`。工具按「读不到节点列表和节点数」判为没有集群。这样判断是安全的：集群在运行时 VIP 在线，第 2 步的 VIP 检查会拦下来。未启动状态下 status 的样子同样是推断（资源为 Stopped (disabled)），它同样算已有 HA 配置。

### 连通测试与验证只用地址

所有连通测试（ping、ssh）的目标都是 IP/IPv6 字面地址；所有身份核验都比对地址或 MAC，从不比对主机名：
- UFM：核对管理口 MAC；经 IPv4（含公钥直连）登录时还核对地址、掩码和默认路由的网关（v3.1.6）。
- OOB Leaf/Spine：登录用的 IP 必须在它自己的接口上。登录地址按候选依次试（I20，v3.1.6 B0-O1）：eth0_ip 在前，
  再按 CSV 列组顺序的各 VLAN svi_ip；只有连不上才换下一个，认证被拒、身份不符不换；选中的地址本次运行一直用，写进
  `result.json` 的 `route`。经 eth0 进入且 CSV 填了合法的跳板 eth0_mac 时，还要比 `ip -j address show` 里 eth0 的 MAC，
  不符这台跳板停用；没填或写法不合法时照用，报告写「跳板 eth0_mac 未填，eth0 入口只核了地址」。
- 互信：对端接口上要有我们连接的那个地址。
- 地址占用：应答的 MAC 与 CSV 或 BMC 口的 FDB 比对。

主机名只作为配置项（hostnamectl、/etc/hosts）写入。

### 确认、退出码与设备上的痕迹

- check 不改密码，不做任何配置：
  - 设备上只留下执行过的检查脚本副本（见下表 `/root/.setup/`），不改任何配置；
  - 不记录主机密钥。
  - 只清除一条邻居缓存：HA 前提检查 VIP 时，没有 arping 才会这样做。
- `--apply` 在**第一次改动设备之前**询问一次 `[y/N]`，授权对本次运行的后续设备同样有效。
  - 回答 N 则不做任何改动：设备为 `NOT_AUTHORIZED`，其余为 `NOT_ATTEMPTED`。
  - 没有交互终端时必须加 `--yes`。
- 生成的脚本放在 UFM 上的位置：

  | 内容 | 位置 |
  |---|---|
  | 在 UFM 上执行过的全部 sh 脚本（check、config-upgrade、ha-setup 都包括） | `/root/.setup/<运行目录名>/<序号>-<步骤>.sh` |
  | 改动前备份的原文件 | `/root/ufm-setup-upgrade-backup/<运行目录名>/`（HA 节点的 netplan 另有 `netplan/`、`networkd-before/`） |

  - owner 2026-10-20：真正在 UFM 上执行过的 sh 脚本都保留在 `/root/.setup/`，方便在设备上手工操作，脚本名前加执行顺序的序号。
    - 序号由 UFM 在脚本落盘时分配（目录中最大序号 + 1），每台从 001 起连续编号。
    - 同一步骤在只读检查、正式执行和升级后复查中各执行一次，三份互不覆盖。
    - 没连上设备的尝试（例如升级重启期间的状态探测）和 sha256 校验失败的传送不占序号，设备上也不留文件。
  - 运行目录名与部署服务器 `ufm-setup-upgrade-logs/` 下的日志目录同名，格式为 `年月日-时分秒-命令`。
  - 脚本在本地生成，base64 传送，在 UFM 上核对 sha256 后才执行；脚本里没有密码，ipmitool/SSH 的密码提示由本地 pty 应答。
  - 本地日志目录里（已脱敏）：
    - 在 UFM 上执行过的脚本存为 `<主机名>-<序号>-<步骤>.sh`，输出存为同名 `.out.txt`，序号与设备上一致。
    - 没有在 UFM 上执行的尝试存为 `<本次运行顺序号>-<主机名>-<步骤>-not-run.sh` / `.out.txt`，输出里有原因。
- 退出码：
  - 0：全部已是目标状态。
  - 3：check 发现需要改动。
  - 1：失败或未完成。
  - 2：命令行用法错误；`ib.csv` 与总清单 02 不一致或 02 读不了（需求文档 :975，v3.1.6 B0-O12）；`--direct-access`、
    `--refresh-host-key` 的名单有一项没匹配上。都在碰任何设备之前。

### 密码

**交互运行。** UFM 登录先试部署服务器的公钥。所有选中设备都通过公钥和身份核对，且没有其它步骤需要凭据时，不询问密码。需要改走已确定的口令路径时，才输入一次 UFM root 新密码，本次运行复用；公钥登录后发现设备身份不符则停止，不向它发送密码。没有 `--credentials-fd` 时，需要访问设备的正常路径若标准输入不是终端会直接拒绝，即使预期公钥可用也不会登录；只做本地输入检查请用 `check --inputs-only`。

- **IPMI 是另一项凭据需求。** `config-upgrade` 选中的节点配置了 IPMI 时，即使 SSH 公钥可用，也会在连接前取得目标密码，供 BMC 的 IPMI 用户（`--ipmi-user`，默认 `admin`）使用。它与 root 新密码相同，按 UTF-8 计不得超过 16 字节。只读 `check` 若实际要验证 BMC 密码或查询电源，也需要该密码；SSH 登录成功并不能证明 BMC 验证已通过。
- **出厂密码**仅适用于 `check` 和 `config-upgrade` 的首次登录回退：新密码被拒后才尝试出厂密码。未指定 `--ask-factory-password` 时，工具预置厂商公开的 `UFMappliance`，不提问、不等待，也不因预置而向设备发送密码；若设备使用不同的出厂密码，在子命令后加 `--ask-factory-password`。当该问题出现时，直接回车或 5 秒内未输入即选默认值；已开始输入则等回车，不会在中途用默认值替换答案。两个 HA 子命令不使用出厂密码。
- **强制改密和跳板。** 交互模式下，真正要把新设备的出厂密码改成新密码前，再次输入本次取得的新密码；不一致则不改。OOB Leaf/Spine 也先用部署服务器公钥，被拒后才询问交换机密码，本次交互运行最多问一次；直接回车则不登录该交换机，相关占用或连线检查记为 `UNCHECKED`。

**通过继承的 FD 运行。** 将 `--credentials-fd N` 放在子命令后；`N` 是已打开的文件描述符编号，不是密码。父进程可通过管道交付一个 UTF-8 JSON 对象，并关闭写端；工具读取一次，不回退到交互提问或要求重输密码。缺必需键、值类型错误或跳板主机名有歧义时，以 2 退出。`--credentials-fd` 不与 `--ask-factory-password` 或 `check --inputs-only` 同用，也不代替设备改动确认：非交互写操作仍要求 `--apply --yes`。

| UFM 读取的键 | 用途 |
| --- | --- |
| `ufm_root_password` | 必需，非空字符串。即使预计公钥可登录，显式选择 FD 模式仍需提供此键。 |
| `ufm_factory_password` | 仅 `check`、`config-upgrade` 可选；不提供时用出厂默认值。出厂密码不能与 root 新密码相同。 |
| `jump_passwords` | 可选，跳板主机名到非空密码的对象。仅对已选、已核验且公钥被拒的对应跳板使用；不可把同一短主机名写两次。 |

密码不放在命令行参数或环境变量中，日志不记录密码。单独拷贝工具运行时，FD 模式还需要本版本的 `tools/credentials_fd.py`；不使用 FD 的原有独立运行布局不变。

### 各步骤的细节

- **hostname**：/etc/hosts 中没有本机 FQDN 时追加 127.0.1.1。按 /etc/hosts 文件本身判断，不走 DNS 解析。原因是改名后 systemd-resolved 会合成解析结果，而 DNS 不可达时 getent 会卡住约一分钟。
- **netplan**：
  - 用 routes 写法，`gateway4` 会被改写。
  - apply 延后 3 秒执行（定时器精度 100ms），apply 的退出码写入备份目录；核验时要先看到这个退出码，再看网络状态。
  - 经 OOB 配好 IPv4 后，用新会话核验；部署服务器到 IPv4 不通时，经 OOB 新会话核验。
  - 两台 HA 时 HA 直连口带 `ignore-carrier: true`；比较时期望里带这一项的接口，现有文件也要为真（`true`、`yes`），
    期望里不带的接口不比这一项。
  - HA 已配置的节点（I-055，v3.1.6）：只读核对用不带 ignore-carrier 的期望再比一次，只差这一项而且没有冲突文件才写。
    设备上的脚本先把 `/etc/netplan` 备份到备份目录的 `netplan/`、`/run/systemd/network` 备份到 `networkd-before/`
    （`/run/systemd/network` 不在时什么都不写），写入后 `netplan generate`，再用 `cmp` 逐个比较两边的普通文件，
    一边没有也算变化；变化恰好是 `10-netplan-<HA口>.network` 才 `networkctl reload`，之后在当前会话核对管理口与各接口。
    reload 或核对失败时报错并给出备份目录，不自动回退。
- **公钥**：把 `publickey/*.pub`（mgmt-server.pub、laptop.pub）追加到 root 的 `authorized_keys`。之后试一次部署服务器公钥直连，不通只给警告。
- **IPMI 用户**：核对用户槽位、权限和启用状态，再用 `ipmitool user test <id> 16` 核对密码是否就是 root 新密码。密码在 ipmitool 提示时由终端应答输入，不进命令行参数。三项都符合就不改动；否则重设。
  - 设置后再读回权限、启用状态，并用 `user test` 校验密码。ufm01 上实测过：新建用户后第一次设置的密码没有生效。所以校验不通过时会再设一次密码并重新校验，仍不通过则这一步失败（按 IPMI 失败处理：不阻断后续步骤，最后整台标为失败）。
  - 新建用户时，设置用户名后先等 10 秒再设置密码（I-010，owner 2026-11-01：两台新 UFM 上新建后马上设置的密码都没有生效，每台都要重设一次）；更新已有用户不等。等待写在设备上执行的脚本里（`infra/ubuntu24_host.py::ipmi_user_set_script`），用户名设置失败时脚本立即停止，不等待也不设置密码。等待之后校验仍不通过时，照旧再设一次并在输出里提示。
- **IPMI LAN**：设置时每条 `ipmitool lan set` 都执行并记录退出码和输出，成败按 `lan print` 的读回判定；失败时报错里列出每条命令的结果。
  - 同时检查 IPMI over LAN（owner 2026-10-21）：`ipmitool channel info 1` 中 volatile 与 non-volatile 的 `Access Mode` 都必须是 `always available`；不是时执行 `ipmitool lan set 1 access on` 并读回。ufm01 实测：Access Mode 为 disabled 时，admin 和 root 都无法经网络（lanplus）建立会话。
- **IPMI 电源测试**（`ipmi_power`，只读，owner 2026-10-21）：admin 用户用于查看和管理电源。在 UFM 上执行 `ipmitool -I lanplus -H <BMC 地址> -U admin -a chassis power status`，必须返回 `Chassis Power is on/off`。
  - 密码与 OS 的 root 新密码相同，在 `-a` 的提示下由终端应答，不进命令行参数。
  - IPMI LAN 或用户还需要改动、或者已经失败时，记为 `NOT_TESTED`；`--apply` 没有提供 IPMI 密码时记为 `SKIPPED`。
  - 测试失败按 IPMI 失败处理：不阻断后续步骤，最后整台标为失败。
- **DNS/NTP/时区**：取自 global 的 `common.switch.system`，与 infra 相同。DNS 搜索域 `Domains=` 取 CSV 主机名后缀，没有后缀则跳过。
  - global 没有配置 DNS 时 DNS 步骤为 SKIPPED，并给一条「注意」：改成静态地址后 DHCP 给的 DNS 会失效（I-042）。
  - DNS/NTP 排查（I-011，只出「注意」，不改变任何步骤的结果和退出码，也不询问）：时区检查的同一个远端脚本里顺带执行，不另外登录。对 global 的每台 DNS 服务器各执行一次 `dig @<服务器> <名字> +time=2 +tries=1`，名字取 global 里第一个 NTP 域名（没有域名时只看有没有应答，「名字不存在」也算有应答）；没有应答的服务器逐台点名，全部没有应答时提示 DNS 不可用。NTP 没有同步时，提示后面附上 `timedatectl timesync-status` 的当前服务器、有没有收到应答，以及 NTP 域名经 global 的 DNS 的解析结果。每台排查最多 10 秒（每条 dig 和 `timesync-status` 都用 `timeout` 限在剩余时间内），超过就停止并注明「排查超时」；设备上没有 `dig`、或 `timesync-status` 的输出认不出时，跳过并注明。
  - 时区检查在哪里跑，排查就在哪里跑，每一遍各自最多 10 秒：check；config-upgrade 的只读检查、执行和升级后复查（每台最多 3 遍）；ha-setup、ha-post-config 改动之前的只读复核。复核里的排查结果：ha-setup 列在确认前的「注意（不阻止 HA）」里；ha-post-config 在复核时打印「注意」行；两者都不阻止 HA。
  - DNS 排查被 10 秒上限截断（`timeout` 退出码 124）的服务器算「排查超时」，不算查询出错；这时 NTP 提示里的域名写「未解析（排查超时）」，不写「global 的 DNS 没有应答」（v3.1.9）。
- **`/etc/hosts`**（步骤 `hosts`，owner 2026-10-22，照 `ufm-manual.log` 中 ufm02 的做法）：
  - 两台 UFM 都写进 `/etc/hosts`：`<HA 直连口 eno8403 地址>    <FQDN>  <短名>`，primary（ufm01）在前。地址取自 global 的 `interfaces.<primary/secondary>.eno8403`（别名 eth1），去掉掩码。
  - **只追加缺少的条目，文件里其它行一律不动**（owner：「只需要新增后面两条，前面的不用管」）。判断一个条目已存在的标准：有一行未被注释、第一列是这个地址、并且这一行里有这个 FQDN。
  - 改之前备份到本次运行的备份目录；检查模式只报告。单台部署、或 global 没有给出两台的直连口地址时，这一步为 SKIPPED。
  - 实现：公共模块 `infra/ubuntu24_host.py::hosts_entries_script`。
- **升级**：
  - 镜像来自 `common.mgmt.http`：`http://<address>:<port>/image/ufm-appliance-<version>-omu.x86_64.tar`，不做镜像校验。
  - `/root/` 下已有的同名文件，只有大小与服务器 Content-Length 一致才复用，否则重新下载。
  - 停止 `ufm-enterprise` 后确认它不再运行；停不下来就不升级。
  - 以 systemd 临时单元在后台执行 `ufm-os-upgrade.sh --appliance-sw-upgrade -r -y`，输出写入设备的 `/var/log/ufm-setup-upgrade-os-upgrade.log`。这样做是因为升级结束设备会自动重启。
  - 单元带 `--setenv=NEEDRESTART_SUSPEND=1`（I-008）：apt 的 needrestart 钩子见到它就跳过，不会在没有终端时自动重启服务（每月第一个周日起 mdcheck 在跑时，重启 `mdcheck_start.service` 会让升级卡住数小时）。升级最后总会重启，跳过 needrestart 没有损失。单元名（`ufm-os-upgrade-<n>`）和起升级时的 boot id 会打印出来，等待时用。
  - 先等 `--wait-initial`（默认 600s），再每 `--wait-interval`（30s）探测一次，最长 `--wait-max`（默认 2400s；手工升级约 23 分钟）。
  - 判定规则：
    - 重启期间连不上视为正常。
    - 状态日志只看本次这一段：最新的状态日志里最后一个时间戳不早于起升级时间的 `UFM_OS_UPGRADE [STARTED]` 行之后的所有行，不再看这些行自己的时间戳（重启后 NTP 把设备时钟拨回也能判成完成；I-008）。
    - `UFM_APPLIANCE` 等于目标版本、且本次这一段 `UFM-OS-UPGRADE` 和 `UFM-OS-FIRSTBOOT` 都为 PASSED 才算完成。
    - 本次这一段出现 `[FAILED]` 立即停止（`STEP_FAILED_UPGRADE`）：厂商脚本致命步骤写下自己的 FAILED 就退出，从不写 `UFM-OS-UPGRADE FAILED`；首启失败写 `UFM-OS-FIRSTBOOT FAILED`（04 Q-114，v3.1.6）。只有厂商脚本记下后继续的三步例外（04 Q-111）：`UFMCLI-PREPERATION`、首启的 `UFMCLI-UPGRADE`、`CYBERAI-UPGRADE` 的 FAILED 不改变结论，作为「注意」打印在探测行、升级完成行和已是目标版本的跳过行里，也列进 ha-setup 确认前的注意项。
    - 每次探测打印：状态日志的最后一步和它的设备时间、距上次状态日志变化多少秒（部署服务器的单调时钟）、升级单元是否还在运行、设备是否已重启（boot id 与起升级时比较）。
    - 状态日志 600 秒没有进展、升级单元仍在运行、设备还没有重启时：打印一次 `systemctl list-jobs --no-pager` 和 `systemctl status <单元> --no-pager` 的 CGroup 段，提示「卡在 <最后一步> 之后的阶段」和只读排查命令（`pgrep -af '^systemctl restart'`、`cat /proc/mdstat`），之后每过 600 秒再打一次。只报告：不提前结束，不结束任何进程，照旧等到 `--wait-max`。不要结束 apt-get，也不要停掉升级单元。
    - 超时为 `UPGRADE_IN_PROGRESS`（退出码 1），提示登录设备查看日志；可以重跑 config-upgrade：会先检测在途升级，不会重复启动。
- **互信**：验证登录时先不记录主机密钥（StrictHostKeyChecking=yes）；失败后才以 accept-new 记录对端主机密钥再重试。
- **HA 的 VIP 检查**：
  - 先清掉该地址的邻居缓存；
  - 有 arping 时以 ARP 重复地址检测为准；
  - 没有 arping 时用 ping 加邻居表，屏蔽 ICMP 的设备也能发现。
  - `ibstat` 按物理状态 `Physical state: LinkUp` 判断，因为 SM 未运行时 State 不会是 Active。
- **远端执行方式**：每一步在部署服务器上生成一个小 bash 脚本，经 base64 传到设备，在设备上用 sha256 校验后再用 bash 执行。
  - 口令从不写进脚本。
  - 脚本副本、每次会话输出和 `result.json`（含输入文件摘要）保存在 `ufm-setup-upgrade-logs/<时间>-<命令>/`。
- **结果按阶段**（v3.1.9，R-012）：`result.json` 每台在原有字段之外加 `phases`，分 `config`（基础配置）和 `upgrade`（升级）
  两段，每段是 `status` 和 `reason`。只从这台的步骤和状态读出，原有字段和状态名不变：
  - `DONE`：已是要求的状态（本次改好的，或本来就符合；升级后以升级后复查 `post_upgrade_*` 为准）；
  - `WOULD_CHANGE`：check 发现要改，未改动；`FAILED`：这一段的步骤失败（`STEP_FAILED_*`；升级后登录不上或版本不对也算升级失败）；
  - `IN_PROGRESS`：升级在途或等待超时（`UPGRADE_IN_PROGRESS`，可重试）；`NOT_NEEDED`：global 没有声明目标版本，不升级；
  - `NOT_RUN`、`INCOMPLETE`：这一段没有执行、或没有执行完（原因写这台的状态），从不记成 `DONE`。ha-setup、ha-post-config
    不执行配置和升级，两段都是 `NOT_RUN`。
  - 升级后没有复查（登录不上或版本不对）时，配置段的原因注明「升级后未复查」；被地址检查拦下的台
    （`ADDRESS_CONFLICT`、`NOT_ATTEMPTED`），两段的原因都附上节点状态。
- **按 UFM 设备加锁**（v3.1.9，R-012 N20）：会登录 UFM 的运行（check、config-upgrade、ha-setup、ha-post-config；
  `check --inputs-only` 不加）在输入检查之后、问密码之前，给选中的每台 UFM 拿一把锁
  `ufm-setup-upgrade-logs/.locks/<主机名>.lock`（setup 的链接下即项目的 `99-output-ib_nvl/bringup/ufm-setup-upgrade-logs/.locks/`），
  两台时按主机名排序拿，不等待。有一把被另一次运行占着：已拿到的立即放开，打印被占的 UFM 和锁文件里记的持有者
  （进程号、命令、时间），以 75 退出；这时没有问密码、没有建运行目录、没有登录任何设备，也没有写持有者行
  （全部锁都拿到后才写）。锁随本次运行结束（进程退出）放开。
  不同的 UFM 互不影响，可以同时跑。
- **出错处理**：选定的登录路径失败不改走另一条（I-037 规则 7），唯一例外是同网段 link-local 连不上时改 IPv4；
  认证拒绝不会切换访问路径；MAC、地址、掩码或网关不符、输出无法识别都会停止，不重试；主机密钥冲突按「主机密钥」一节处理。
- 与 Ubuntu 24.04 主机相关的配置脚本在公共模块 `infra/ubuntu24_host.py`。check 和 config 计划进一步做成模块，供 `server_mgmt` 复用。

## 为什么没有复用 f01 的 UFM 工具（2026-10-20 记录）

f01 分支（`http-f01-ufm-validation`）有一套 UFM 工具：
- `tools/ufm_initial_setup.py`：入口。
- `ufm_bootstrap_auth_adapter.py`：首次登录与认证观察。
- `ufm_project_key_install.py`：公钥安装。
- `ufm_deployment_script_builder/_syntax/_staging_owner/_staging_sftp.py`：生成、检查、暂存并经 SFTP 上传只读探测脚本。
- `f01_ssh_dependency_identity.py`：核对 SSH 依赖版本。

本工具没有复用它们，而是另写。原因如下，均为 2026-10-20 在本沙箱对 f01 原件实测：

1. **不做实际部署**：`ufm_initial_setup.py` 的说明写明只给出计划和只读探测，不执行任何厂商写入步骤。
   要求是按 `ufm-manual.log` 真正完成四阶段七步，这部分 f01 没有。
2. **违反独立运行**：`ufm_initial_setup.py` 要求项目必须是 setup 当前激活的项目，否则停止。
   本工具只凭本目录的输入文件运行，不依赖 setup/load/git/锁文件。
3. **输入格式不同**：`tools/ufm_input_contract.py` 只认旧的 `type=ufm`，不接受 `/23` 写法的掩码。
   当前格式是 `type=server_ufm`、只用前 7 列，global 为 `servers: - ufm:` 的 primary/secondary 结构。
4. **依赖的模块不存在**：`ufm_project_key_install.py`、`ufm_deployment_script_syntax.py`、`ufm_deployment_staging_owner.py`
   会在运行中途导入 `ufm_managed_output_binding`、`ufm_deployment_access`、`ufm_oob_relay`，这三个模块在任何分支都不存在。
   公钥安装、OOB 暂存等路径一执行就会报错。
5. **技术路线不同**：f01 用 paramiko，并要求精确的依赖版本。owner 指定参考 `ib-initial-setup` v15，与手工流程一致：
   系统 `ssh` 加 pty 应答密码，OOB 经 Leaf/Spine 的 `ip vrf exec … ssh -6` 嵌套登录；现场只需 Python 与 PyYAML。

另外，这些 f01 文件在沙箱里既没有在 `script_test_manifest.json` 登记，也没有被任何生产代码使用，
却让变更感知测试、CLI 帮助合同和公开审计都不通过。经 owner 同意，2026-10-20 已从沙箱删除以下 13 个文件。
它们与 `~/Desktop/http-f01-ufm-validation` 中的原件逐字节一致，需要时可从那里取回：
- 上面 8 个工具；
- `test_cases/test_f01_initial_setup_entry.py`、`test_f01_initial_setup_live_gate.py`、`test_f01_ssh_dependency_identity.py`；
- `UFM-AUTH-KEY-EXTENSION.md`、`UFM-INITIAL-SETUP-README.md`。

f01 改过的 6 个已跟踪文件（`tools/ufm_input_contract.py`、`tools/ufm_identity_binding.py`、`tools/ufm-discover.py`、
`infra/ufm_jump_transport.py` 及其两个测试）保留未动。

v3.1.10 H2：D-6 的 8 个工具与 12 个专属测试、`test_cases/f01_sdk_venv.py`、`requirements-f01-ssh.lock`、
`UFM-AUTH-KEY-EXTENSION.md`、`UFM-INITIAL-SETUP-README.md`（owner 2026-11-02「退役，不补齐」），
以及 OD-2 = A 批准的五个本地源码桥 `tools/ufm-discover.py`、`tools/ufm_identity_binding.py`、
`tools/ufm_input_contract.py`、`infra/ufm_jump_transport.py`、`tools/ufm_collection_contract.py` 和相应退役测试
从源码树移除。`test_ufm_jump_transport_workflow` 保留现役 initial-setup 的 typed argv 测试。
本目录的 `ufm-setup-upgrade.py` 不依赖上述退役文件，现行流程不变；原生部署不会自动删除已部署目录的旧文件，
后续按正式发布说明「要手工清理的旧文件」核对。

## 主机密钥（v3.1.6，I-037 设计 :116；B0-O2、O8）

- 只处理管理服务器上当前用户（按 passwd 的家目录）的 `~/.ssh/known_hosts`，只删告警里这台 UFM 的那一个地址
  （CSV IPv4，或同网段 link-local 带本机接口），由 `tools/login_path.py` 的 `refresh_target_host_key` 删除并重试；
  其它文件一律只报告：跳板上 cumulus 的 known_hosts（经跳板的内层 ssh）不删、不向跳板发任何写命令；VIP 用的本次运行目录里的
  `vip-known-hosts` 不变（owner 2026-10-22）。
- 公钥直连报主机密钥变化时：先按归类经跳板（或同网段 link-local）登录并核 MAC，用这条会话读设备主机公钥、算指纹，与告警一致
  才处理。check 只记 `host_key: WOULD_REFRESH`（算需要改动，退出码 3），文件不动；`--apply` 时在删除前确认一次（`--yes`
  时不问），只删这一条，重试一次公钥直连：factory reset 后部署公钥也没了、重试被拒不算失败，以重试后 known_hosts 里的
  指纹为准，这台继续用已核验的会话，部署公钥由配置步骤装回。指纹不符、重试连不上都按 `HOSTKEY_CONFLICT` 报告。
- 只能经 IPv4 登录的 UFM（不同网段、没有跳板）没有另一条会话可以核实：只报冲突，写手工命令和
  `--refresh-host-key <这台>` 的重跑写法；操作员确认做过 factory reset 后带上它重跑，跳过核实只删这一条、重试一次，
  再走口令 IPv4 路径，记录写「未核实（操作员指定）」。
- `result.json` 这台的 `host_key` 记旧、新指纹、核实方式和结果，报告不放原始告警。

## OOB 跳板选择（移植自 ib-initial-setup v15；v3.1.6 按 I-037 改）

经跳板的 UFM（P2P 管理口接在 `*jump` 上），先只读登录 P2P 指定的 Leaf，读取 `ip -j address show`、`nv show interface`、
`ip -d link show`、`bridge fdb show`、`bridge vlan show`（每台交换机每次运行只读一次；v3.1.6 起不读 `ip neighbor`）：

1. 线路核对见 check 第 3 步；不通过且没有 `--ignore-cable-check` 时不登录。登录目标一律是 CSV MAC 的 EUI-64 link-local
   （来源 `CSV_EUI64`），不读邻居表；登录 VLAN 取预期端口在 `bridge vlan show` 里的 VLAN。
2. Leaf 上该 VLAN 有唯一真实 SVI 且该 SVI 有 IPv4：从 Leaf 跳（`reason=LEAF`）。
3. SVI 不存在（`LEAF_SVI_MISSING`）或没有 IPv4（`LEAF_SVI_HAS_NO_IPV4`）：改走 Spine。
   - 候选只取 Leaf `nv show interface` 中 Oper Status=up 的 LLDP Remote Host，并且必须与
     ib.csv 中的 Spine 库存唯一对应；默认库存是短名以 `oob-spine` 开头的 eth_jump，
     也可用 `--oob-spines a,b` 指定。只在 CSV 中登记但 LLDP 中没有的 Spine 不会登录。
   - 候选 Spine 的身份按地址核对：登录用的 IP 必须出现在它的 `ip -j address show` 里；该 VLAN 上有唯一真实 SVI（`vlan1000-v0` 这类 VRR
     macvlan 不算），SVI 为 UP 且有自有 IPv4 和 link-local，能查到 VRF；目标同样是 CSV MAC 的 link-local。
   - 合格候选中随机选一台，同一 Leaf 下的两台 UFM 使用同一台 Spine；不合格原因写入结果。
   - Spine、Leaf 的登录地址按候选依次试（见「连通测试与验证只用地址」）。交互模式可复用同一 OOB 密码；FD 模式按已核验的跳板主机选取凭据（见「密码」）。
4. 从选定的跳板执行 `ip vrf exec <vrf> ssh -6 -B <svi> root@<link-local>`，登录后照常核对 MAC。

Leaf、Spine 只做只读查询，不修改任何交换机配置。
- 密码不接受命令行参数或环境变量，日志中做脱敏。每次运行的报告、各次 SSH 会话输出和
  `result.json` 保存在 `ufm-setup-upgrade-logs/<时间>-<命令>/`。

HA 配置（config、DRBD 同步、start、status 判定）和 HA 之后的配置（license、gv.cfg、root port group（v3.1.6 R-031）、failover、核对）都已按 owner 2026-10-22 在 `ufm-manual.log` 中的实测记录实现，见「ha-setup」「ha-post-config」两节。`ufmlicense` 的实际输出样本还在等 owner 提供，届时再核对 license 判定的格式。
