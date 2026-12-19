#!/bin/bash
# Collection items for the .py of the same name in this directory (read-only by convention).
#
# This file is never run as a whole.  The .py of the same name reads it, picks the items you ask
# for, and sends only those to each switch (ssh ... bash -s); nothing is written on the switch.
#
# Two levels: a group holds items.  Select a whole group (`firmware`) or one item
# (`firmware.ssd`), several separated by commas; `--list` shows everything below.
#
#   #@group <group-name>  <description>
#   #@item  <item-name>   <description>
#   #@family ib,nvl            optional: device families the item applies to (ib, eth, nvl);
#                              default all.  Other devices skip the item and say so.
#   #@pick  <regex>            optional: the value shown in the summary is the first match's
#                              group 1 (or whole match); default the first non-empty line.
#   #@compare <csv-column> <mac|text>
#                              optional: compare the picked value with that inventory column.
#   #@type eth_jump,server     optional: CSV types (the inventory's type column) the item applies to.
#                              An item runs where #@type names the CSV type or #@family the family.
#   #@timeout <seconds>        optional: this item's own limit (default --timeout, else 60 s for
#                              full-* items and 120 s for others); exit 124 when it stops the item.
#   #@origin <file:function>   full-* items: where the command comes from (one line per source);
#                              `#@origin none <reason>` for a command of your own.
#   #@meta model|os_version <regex>
#                              full-* items: group 1 of the first match goes into meta.json.
#   <shell commands ...>       until the next #@item / #@group or the end of the file.
#
# Names: letters, digits, '-' and '_'.  Keep items read-only: they run as the login user.  A full-*
# item needs #@family or #@type and must pass the read-only check of the .py before any login.
# Each item runs on its own: stdin is /dev/null, it has its own time limit and process group, and
# exit/cd/export/set -e stay inside it.  kill, pkill or killall in an item (or --commands) can still
# end that device's whole run: do not use them.
# To add your own: append a #@group (or reuse one) and #@item blocks in the same format.

# Run directly it only prints usage: the items below are for the collector, not for this host.
case "${1:-}" in
    -h|--help) echo "usage: python3 <same name>.py --list   (this file only holds the collection items)"; exit 0 ;;
    *) echo "usage: python3 <same name>.py --list   (this file only holds the collection items)" >&2; exit 2 ;;
esac

#@group identity  设备身份
#@item  eth0-mac  eth0 MAC（身份核对用，与清单 eth0_mac 比对）
#@compare eth0_mac mac
cat /sys/class/net/eth0/address

#@item  hostname  交换机报的主机名
#@compare hostname text
hostname

#@item  sn  硬件序列号（身份核对用，与清单 sn 比对）
#@compare sn text
sn_v=$(cat /sys/class/dmi/id/product_serial 2>/dev/null | head -n 1 | tr -d '\r')
case "$(printf '%s' "$sn_v" | tr '[:lower:]' '[:upper:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')" in
    ""|NA|N/A|NONE|NULL|TBD|UNKNOWN|DEFAULT|"DEFAULT STRING"|"TO BE FILLED BY O.E.M."|"NOT SPECIFIED"|UNSPECIFIED|PLACEHOLDER|-|TODO|DUMMY|EXAMPLE|TEST) sn_v="" ;;
esac
if [ -z "$sn_v" ] && command -v decode-syseeprom >/dev/null 2>&1; then
    sn_v=$(decode-syseeprom -s 2>/dev/null | head -n 1 | tr -d '\r')
    [ -n "$sn_v" ] || sn_v=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit} /^Serial Number/ {print $NF; exit}')
fi
[ -n "$sn_v" ] || { command -v nv >/dev/null 2>&1 && sn_v=$(nv show platform 2>/dev/null | awk 'tolower($1)=="serial-number" {print $NF; exit} /^Serial Number/ {print $NF; exit}'); }
[ -n "$sn_v" ] || { command -v dmidecode >/dev/null 2>&1 && sn_v=$(dmidecode -s system-serial-number 2>/dev/null | head -n 1 | tr -d '\r'); }
printf '%s\n' "$sn_v" | tr '[:lower:]' '[:upper:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'

#@item  platform  型号、system-type、序列号等（sw-info 第 1 条）
#@pick  ^\s*system-type\s+(\S+)
nv show platform

#@group version  版本与固件
#@item  os  当前运行的系统版本
#@family ib,nvl
#@pick  ^\s*image\s+(\S.*?\S|\S)(?:[ \t]{2,}|[ \t\r]*$)
nv show system version

#@item  image  两个分区装的版本、当前和下次启动分区
#@family ib,nvl
#@pick  ^current\s+(\S+)
nv show system image

#@item  firmware  ASIC/BIOS/CPLD/SSD 实际版本
#@family ib,nvl
#@pick  ^BIOS\s+(\S.*?\S|\S)(?:[ \t]{2,}|[ \t\r]*$)
nv show platform firmware

#@item  ssd  SSD 固件版本
#@family ib,nvl
#@pick  ^SSD\s+(\S.*?\S|\S)(?:[ \t]{2,}|[ \t\r]*$)
nv show platform firmware | awk 'NR<=2 || $1=="SSD"'

#@item  bios  BIOS 版本
#@family ib,nvl
#@pick  ^BIOS\s+(\S.*?\S|\S)(?:[ \t]{2,}|[ \t\r]*$)
nv show platform firmware | awk 'NR<=2 || $1=="BIOS"'

#@item  cumulus  Cumulus 系统版本
#@family eth
#@pick  ^\s*build\s+(.+)$
nv show system

#@group health  健康与硬件
#@item  system  交换机自己的健康检查
#@pick  ^\s*status\s+(\S.*?\S|\S)(?:[ \t]{2,}|[ \t\r]*$)
nv show system health

#@item  inventory  PSU/风扇等部件在位与状态
nv show platform inventory

#@item  temperature  温度传感器
nv show platform environment temperature

#@item  disk  登录用户家目录剩余空间（放升级镜像用）
#@pick  (\d+%)
df -Ph "$HOME" | tail -1

#@item  staged  家目录下已放好的升级包（第一行是个数）
#@pick  ^(\d+)$
ls -l "$HOME"/*.bin "$HOME"/*.cab "$HOME"/*.vme 2>/dev/null | wc -l; ls -l "$HOME"/*.bin "$HOME"/*.cab "$HOME"/*.vme 2>/dev/null

#@group system  系统资源与时间
#@item  uptime  运行时间和负载
uptime

#@item  time  时间、时区和 NTP 同步
#@pick  synchronized:\s*(\S+)
timedatectl

#@item  filesystems  全部文件系统用量
df -PT

#@item  memory  内存
free -b

#@item  cpu  CPU 与进程快照
top -bn2 -d 1

#@group config  配置
#@item  pending  未提交的配置改动（为空说明没有 pending）
#@pick  ^(.+)$
nv config diff 2>&1 | head -200

#@item  history  最近几次配置 apply
nv config history 2>&1 | head -20

#@item  applied  当前生效的完整配置（输出较大）
nv config show

#@group link  端口与光模块
#@item  interfaces  全部端口状态（输出较大）
nv show interface

#@item  transceiver  光模块详情（输出很大）
nv show platform transceiver detail

#@group ib  IB 专有
#@item  device  IB 设备（ASIC）
#@family ib
nv show ib device

#@group nvl  NVLink 专有
#@item  device  NVLink 设备（ASIC 与 LID）
#@family nvl
nv show ib device

#@item  leakage  液冷漏液传感器状态
#@family nvl
nv show platform environment leakage

#@item  cluster  NMX 集群与应用运行状态
#@family nvl
nv show cluster
nv show cluster apps running

#@item  ports  NVSW acp* 物理口抽样 phy-detail 与 counters（只抽 up 前 4 口与非 up 前 4 口）
#@family nvl
#@timeout 300
for i in $(nv show interface | awk '$1 ~ /^acp[0-9]+$/ && $2=="up"{print $1}' | head -n 4) $(nv show interface | awk '$1 ~ /^acp[0-9]+$/ && $2!="up"{print $1}' | head -n 4); do
    echo "### $i"
    nv show interface "$i" link phy-detail
    nv show interface "$i" link counters
done

#@group eth  以太网专有
#@item  clag  MLAG 状态
#@family eth
clagctl

#@item  evpn-esi  EVPN multihoming ESI
#@family eth
nv show evpn multihoming esi

#@item  bgp  BGP 邻居
#@family eth
nv show vrf default router bgp neighbor

# ==================================================================== full-* : 全量只读样本（04 Q-149）
# 每种设备类型一组 full-* 条目，列出可在该类设备上采集的全部只读命令（--full 全选，或选某组/某条），
# 用作以后页面展示与取值的真机样例。条目取生产采集命令管道的第一段（原始输出），#@origin 指到出处；
# 逐口命令只抽 8 个口（up 的前 4 口加非 up 的前 4 口），是唯一有意偏离生产的地方。设计与条目清单见
# 调研报告 3.2 节（device-samples/report.md，sha256
# caafbf7c71ee1e35541121967f8e929e768aab721d94f4439b5c888cb4975ea6），出处逐条写在 #@origin。
# 用户可按同样格式新增 full 条目，须写 #@family 或 #@type，并自行保证命令只读、有效；
# 载入时 full 条目要过只读检查（.py 的规则表，报告 3.4 节），不过则整次不运行（退出 2）。
#
# 有意不放进 full 的命令（报告 3.2 节）：
#   ibdiagnet（ufm-ibdiagnet.sh）  全网扫描 6～15 分钟并写 /var/tmp；改由 owner 手工取 cron 已产出的
#                                  99-output-monitor/infiniband/ufm-ibdiagnet/ 归档放进私有样例集
#   mst start（ufm-info.sh）       会加载驱动
#   ha_check_script（ufm-setup-upgrade.py）  含 ip neigh flush 与 arping
#   ipmitool user test、lanplus    需要口令
#   wget --spider（check_infra.py、upgrade_probe_script）  访问外部
#   gv.cfg、opensm.conf            可能含密钥
#   staged（ibsw-check.sh）     要升级时给出的镜像文件名，平时没有输入
# 原始样本含口令哈希、密钥与公钥（nv config show、-o commands、startup.yaml、applied-config、
# authorized_keys、netplan），只留在项目 99-output-info。

#@group full-eth  全量样本：以太网交换机（eth、eth_spx、spx、air；cumulus 登录）
#@item  platform  型号、system-type
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@origin ethernet/monitor/cron.sh:exclude_vx_from_spx
#@meta  model ^[ \t]*system-type[ \t]+(\S+)
nv show platform

#@item  inventory  部件与序列号
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@origin ztp/backup/yaml-collect.py:SN_CMD
nv show platform inventory

#@item  firmware  固件版本
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform firmware

#@item  temperature  温度传感器
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform environment temperature

#@item  transceiver  光模块详情（输出很大）
#@family eth
#@timeout 300
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform transceiver detail

#@item  image  两个分区的版本
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show system image

#@item  version  系统版本
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
#@meta  os_version ^[ \t]*product-release[ \t]+(\S+)
nv show system version

#@item  health  健康检查
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show system health

#@item  interfaces  全部端口
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:collect_ethernet_interfaces
nv show interface

#@item  config  当前生效配置（含口令哈希）
#@family eth
#@timeout 300
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_LIVE_CONFIG_SCRIPT
nv config show

#@item  time  时间与 NTP
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
timedatectl

#@item  filesystems  文件系统
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
df -PT

#@item  memory  内存
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
free -b

#@item  cpu  CPU 与进程
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
top -bn2 -d 1

#@item  uptime  运行时间
#@family eth
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
uptime -p

#@item  clag  MLAG
#@family eth
#@origin ethernet/monitor/sw-info.sh:ETH_CMDS
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
clagctl

#@item  evpn-esi  EVPN multihoming ESI
#@family eth
#@origin ethernet/monitor/sw-info.sh:ETH_CMDS
nv show evpn multihoming esi

#@item  bgp  BGP 邻居
#@family eth
#@origin ethernet/monitor/sw-info.sh:ETH_CMDS
nv show vrf default router bgp neighbor

#@item  router-bgp  BGP 全局
#@family eth
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
nv show router bgp

#@item  link-ports  逐口 phy、状态与计数（只抽 up 前 4 口与非 up 前 4 口）
#@type  eth_spx,spx
#@timeout 300
#@origin ethernet/monitor/sw-link.sh:SPX
for i in $(nv show interface | grep "^swp.*s[0-7]" | awk '$3=="up"{print $1}' | head -n 4) $(nv show interface | grep "^swp.*s[0-7]" | awk '$3!="up"{print $1}' | head -n 4); do
    echo "### $i"
    nv show interface "$i" link phy health
    nv show interface "$i"
    nv show interface "$i" counter
done

#@item  ztp-readback  ZTP 读回（12-ztp-monitor 的远端脚本原文，MAC 取本机 eth0）
#@family eth
#@timeout 120
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_SCRIPT
set +e
printf '__REMOTE_TIME_START_BEGIN__\n'
date -u '+%s.%N' 2>/dev/null || date -u '+%s' 2>/dev/null || true
printf '__REMOTE_TIME_START_END__\n'
printf '__HOSTNAME_BEGIN__\n'
hostname 2>/dev/null || true
printf '__HOSTNAME_END__\n'
printf '__ETH0_MAC_BEGIN__\n'
cat /sys/class/net/eth0/address 2>/dev/null || true
printf '__ETH0_MAC_END__\n'
printf '__ETH1_MAC_BEGIN__\n'
cat /sys/class/net/eth1/address 2>/dev/null || true
printf '__ETH1_MAC_END__\n'
printf '__INTERFACE_MACS_BEGIN__\n'
for mac_file in /sys/class/net/*/address; do
    [ -f "$mac_file" ] || continue
    interface=${mac_file%/address}
    interface=${interface##*/}
    mac=$(cat "$mac_file" 2>/dev/null || true)
    [ -n "$interface" ] && [ -n "$mac" ] && printf '%s=%s\n' "$interface" "$mac"
done
printf '__INTERFACE_MACS_END__\n'
printf '__BOOT_ID_BEGIN__\n'
cat /proc/sys/kernel/random/boot_id 2>/dev/null || true
printf '__BOOT_ID_END__\n'
printf '__BOOT_TIME_BEGIN__\n'
awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true
printf '__BOOT_TIME_END__\n'
log_dir=/var/lib/nvidia-ztp/logs
log_pointer="$log_dir/latest-log"
log_pointer_state=absent
latest=""
if [ -e "$log_pointer" ] || [ -L "$log_pointer" ]; then
    log_pointer_state=invalid
    if [ -f "$log_pointer" ] && [ ! -L "$log_pointer" ] &&
       [ "$(stat -c '%U:%a' -- "$log_pointer" 2>/dev/null)" = root:644 ] &&
       [ "$(wc -l < "$log_pointer" 2>/dev/null | tr -d ' ')" = 1 ] &&
       [ "$(wc -c < "$log_pointer" 2>/dev/null | tr -d ' ')" -le 256 ] 2>/dev/null; then
        IFS= read -r pointed_log < "$log_pointer" || pointed_log=""
        case "$pointed_log" in
            ztp-result.log_*) ;;
            *) pointed_log="" ;;
        esac
        case "$pointed_log" in
            *[!A-Za-z0-9._-]*) pointed_log="" ;;
        esac
        candidate="$log_dir/$pointed_log"
        if [ -n "$pointed_log" ] && [ -f "$candidate" ] && [ ! -L "$candidate" ] &&
           [ "$(stat -c '%U:%a' -- "$candidate" 2>/dev/null)" = root:644 ]; then
            latest="$candidate"
            log_pointer_state=valid
        fi
    fi
fi
printf '__ZTP_LOG_POINTER_STATE_BEGIN__\n%s\n__ZTP_LOG_POINTER_STATE_END__\n' "$log_pointer_state"
if [ "$log_pointer_state" = absent ]; then
    for candidate in $(ls -1t "$log_dir"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
if [ "$log_pointer_state" = absent ] && [ -z "$latest" ]; then
    for candidate in $(ls -1t "$HOME"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
printf '__ZTP_LOG_BEGIN__\n'
if [ -n "$latest" ]; then printf '__FILE__=%s\n' "$latest"; cat -- "$latest"; fi
printf '__ZTP_LOG_END__\n'
printf '__ZTP_LOG_MTIME_BEGIN__\n'
if [ -n "$latest" ]; then stat -c '%Y' -- "$latest" 2>/dev/null || true; fi
printf '__ZTP_LOG_MTIME_END__\n'
printf '__IFRELOAD_BEGIN__\n'
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || true
log=$(ls -1t /var/log/ifupdown2/network_config_ifupdown2_* 2>/dev/null | head -n 1)
if [ -n "$log" ]; then sudo -n tail -n 160 "$log" 2>/dev/null || tail -n 160 "$log" 2>/dev/null || true; fi
printf '__IFRELOAD_END__\n'
printf '__FAILED_YAML_BEGIN__\n'
failed=$(ls -1t "$HOME"/ztp-failed-configs/$(tr -d : </sys/class/net/eth0/address)_*.yaml 2>/dev/null | head -n 1)
if [ -z "$failed" ]; then failed="/tmp/ztp/$(tr -d : </sys/class/net/eth0/address).yaml"; fi
if [ ! -f "$failed" ]; then failed=$(ls -1t /tmp/ztp/*.yaml 2>/dev/null | head -n 1); fi
if [ -n "$failed" ]; then printf '__FILE__=%s\n' "$failed"; cat "$failed"; fi
printf '__FAILED_YAML_END__\n'

#@item  ztp-applied  manual-ztp 已应用配置
#@family eth
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_APPLIED_CONFIG_SCRIPT
#@origin ztp/manual-ztp.py:collect_applied_config
sudo -n -- /usr/local/sbin/http-manual-ztp-applied-config

#@item  ztp-state  ZTP 诊断状态
#@family eth
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
date -Is 2>/dev/null || date
uname -a
cat /run/ztp.dhcp 2>/dev/null || cat /var/run/ztp.dhcp 2>/dev/null || true
sudo -n ztp -s 2>&1 || ztp -s 2>&1 || true
stat -c '%U:%G %a %s %n' /usr/local/sbin/http-manual-ztp-* 2>/dev/null || true
ssh-keygen -lf "$HOME/.ssh/authorized_keys" 2>/dev/null || true
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 200 2>/dev/null || true

#@item  net-tables  地址、链路、路由、规则、VRF 与邻居表
#@family eth
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
ip -br address 2>&1 || true
ip -details link show 2>&1 || true
ip -4 route show table all 2>&1 || true
ip -6 route show table all 2>&1 || true
ip rule show 2>&1 || true
ip vrf show 2>&1 || true
ip neigh show 2>&1 || true

#@item  mgmt-addr  管理口地址与默认路由
#@family eth
#@origin ztp/backup/yaml-collect.py:collect_device
#@origin ztp/tools/environment_probe.py:ssh_identity
hostname -s 2>/dev/null
cat /sys/class/net/eth0/address 2>/dev/null
cat /sys/class/net/eth1/address 2>/dev/null
ip -4 addr show eth0 2>/dev/null
ip -4 addr show eth1 2>/dev/null
ip route show default 2>/dev/null
ip route show default dev eth1 2>/dev/null

#@item  oob-tables  OOB 网络表
#@family eth
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:collect_ethernet_network_tables
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:fetch_oob_addresses
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:snapshot
ip -j address show
ip -d link show
bridge fdb show
bridge vlan show

#@item  ifquery  前 4 个 swp 口的 ifquery（取 VRF）
#@family eth
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:interface_vrf
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:switch_vrf
for i in $(ls /sys/class/net | grep '^swp' | head -n 4); do
    ifquery "$i"
done

#@item  startup-yaml  startup.yaml（含口令哈希）
#@family eth
#@origin ztp/backup/yaml-collect.py:ETH_YAML_PATH
#@origin ztp/backup/yaml-collect.py:collect_device
sudo -n cat /etc/nvue.d/startup.yaml

#@group full-eth_jump  全量样本：Cumulus 跳板（eth_jump；默认 cumulus 登录）
#@item  platform  型号、system-type
#@type  eth_jump
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:_verify_jump_master_identity
#@meta  model ^[ \t]*system-type[ \t]+(\S+)
nv show platform

#@item  version  系统版本
#@type  eth_jump
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@meta  os_version ^[ \t]*product-release[ \t]+(\S+)
nv show system version

#@item  interfaces  全部端口
#@type  eth_jump
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:collect_ethernet_interfaces
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show interface

#@item  oob-tables  OOB 网络表
#@type  eth_jump
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:collect_ethernet_network_tables
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:verify_jump_identity
ip -j address show
ip -d link show
bridge fdb show
bridge vlan show

#@item  ifquery  前 4 个 swp 口的 ifquery（取 VRF）
#@type  eth_jump
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:interface_vrf
for i in $(ls /sys/class/net | grep '^swp' | head -n 4); do
    ifquery "$i"
done

#@item  mgmt-addr  管理口地址与默认路由
#@type  eth_jump
#@origin ztp/backup/yaml-collect.py:collect_device
hostname -s 2>/dev/null
cat /sys/class/net/eth0/address 2>/dev/null
cat /sys/class/net/eth1/address 2>/dev/null
ip -4 addr show eth0 2>/dev/null
ip -4 addr show eth1 2>/dev/null
ip route show default 2>/dev/null
ip route show default dev eth1 2>/dev/null

#@item  known-hosts  跳板 known_hosts 指纹
#@type  eth_jump
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:remove_jump_known_hosts_entries
ssh-keygen -l -f "$HOME/.ssh/known_hosts"

#@group full-ib  全量样本：IB 交换机（ib；admin 登录）
#@item  platform  型号、system-type
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@meta  model ^[ \t]*system-type[ \t]+(\S+)
nv show platform

#@item  inventory  部件与序列号
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform inventory

#@item  firmware  固件版本
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform firmware

#@item  temperature  温度传感器
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform environment temperature

#@item  transceiver  光模块详情（输出很大）
#@family ib
#@timeout 300
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform transceiver detail

#@item  image  两个分区的版本
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show system image

#@item  version  系统版本
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@meta  os_version ^[ \t]*product-release[ \t]+(\S+)
nv show system version

#@item  health  健康检查
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show system health

#@item  interfaces  全部端口
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show interface

#@item  config  当前生效配置（含口令哈希）
#@family ib
#@timeout 300
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv config show

#@item  time  时间与 NTP
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
timedatectl

#@item  filesystems  文件系统
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
df -PT

#@item  memory  内存
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
free -b

#@item  cpu  CPU 与进程
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
top -bn2 -d 1

#@item  uptime  运行时间
#@family ib
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
uptime -p

#@item  ib-device  IB 设备（ASIC）
#@family ib
#@origin ethernet/monitor/sw-info.sh:IB_CMDS
nv show ib device

#@item  link-ports  逐口 phy 与计数（只抽 up 前 4 口与非 up 前 4 口）
#@family ib
#@timeout 300
#@origin ethernet/monitor/sw-link.sh:IB
for i in $(nv show interface | grep "^sw.*p[1-2]" | awk '$2=="up"{print $1}' | head -n 4) $(nv show interface | grep "^sw.*p[1-2]" | awk '$2!="up"{print $1}' | head -n 4); do
    echo "### $i"
    nv show interface "$i" link phy health
    nv show interface "$i" counter
done

#@item  config-commands  配置命令形式（含口令哈希）
#@family ib
#@timeout 300
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:main
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:observe_managed_initial_configuration
nv config show -o commands

#@item  config-diff  未提交的配置改动（命令形式）
#@family ib
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:main
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:report_pending
nv config diff -o commands

#@item  upgrade-facts  升级前置事实（身份、boot_id、uptime、时间、账号、nvued、家目录空间）
#@family ib
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:main
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:ROOT
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:identity
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:boot_id
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:uptime_seconds
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:now_seconds
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:account
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:nvued
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:free_kib
ROOT="${IBSW_SYSROOT:-}"
identity() { hostname && cat "$ROOT/sys/class/net/eth0/address"; }
boot_id() { cat "$ROOT/proc/sys/kernel/random/boot_id"; }
uptime_seconds() { cut -d' ' -f1 "$ROOT/proc/uptime"; }
now_seconds() { date +%s; }
account() { id -u && getent passwd "$(id -u)"; }
nvued() { systemctl show nvued.service --property=ActiveState --property=SubState --no-pager; }
free_kib() { df -Pk "$1" | awk 'NR==2 {print $4}'; }
echo "### identity"; identity
echo "### boot_id"; boot_id
echo "### uptime"; uptime_seconds
echo "### now"; now_seconds
echo "### account"; account
echo "### nvued"; nvued
echo "### free_kib"; free_kib "$HOME"

#@item  upgrade-capability  升级所需程序是否齐全
#@family ib
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:capability
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:ROOT
ROOT="${IBSW_SYSROOT:-}"
capability() {
    local missing=""
    for program in /bin/bash /usr/bin/nohup /usr/bin/setsid /usr/bin/python3 /usr/bin/scp /usr/bin/ssh \
                   /usr/bin/curl /usr/bin/sha256sum /usr/bin/timeout; do
        [[ -x "$ROOT$program" ]] || missing="$missing $program"
    done
    [[ -z "$missing" ]] || { printf 'missing:%s\n' "$missing"; return 1; }
}
capability

#@item  upgrade-runs  家目录下的升级步骤目录
#@family ib
#@origin infiniband/bringup/xdr-upgrade/ibsw-check.sh:runs
runs() {
    # Every upgrade step directory (v1 or v2) under DIR: name, boot_id at launch or -,
    # stdout mtime, process alive (1/0), post-install marker seen (1/0), exit code or -.
    local dir="$1" step stdout launch boot alive marker code
    for step in "$dir"/.ibsw-*/; do
        step="${step%/}"
        [[ -d "$step" && ! -L "$step" ]] || continue
        [[ -f "$step/runner.sh" || -f "$step/step.sh" ]] || continue
        stdout="$step/execution.stdout"
        boot=-
        launch="$step/launch.record"
        [[ -f "$launch" ]] && boot=$(cut -d' ' -f1 "$launch")
        alive=0
        if pgrep -f -- "$step/(runner|step)\.sh" >/dev/null 2>&1; then alive=1; fi
        marker=0
        if [[ -f "$stdout" ]] && grep -Eq '^(IBSW_STAGE=(INSTALL_REQUESTED|CPLD_BURN|CPLD_REFRESH)|IBSW_COMPONENT_STAGE=|IBSW_EXPECTED_EFFECT=)' "$stdout"; then
            marker=1
        fi
        code=-
        [[ -f "$step/owned-exit.record" ]] && code=$(tail -n 1 "$step/owned-exit.record")
        printf '%s %s %s %s %s %s\n' "${step##*/}" "$boot" "$( [[ -f "$stdout" ]] && stat -c %Y -- "$stdout" || echo -)" \
            "$alive" "$marker" "$code"
    done
}
runs "$HOME"

#@item  ztp-status  ZTP 状态
#@family ib
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:execute_ib_task
nv show system ztp

#@item  ib-identity  eth0 地址与路由
#@family ib
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:execute_ib_task
ip addr show eth0
ip route

#@item  host-keys  SSH 主机公钥
#@family ib
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:ib_host_key_reader
cat /etc/ssh/ssh_host_rsa_key.pub /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_ed25519_key.pub

#@item  authorized-keys  登录用户的 authorized_keys（公钥）
#@family ib
#@origin infiniband/bringup/xdr-initial-setup/initial-setup.py:observe_managed_initial_configuration
cat "$HOME/.ssh/authorized_keys"

#@item  ztp-readback  ZTP 读回（12-ztp-monitor 的远端脚本原文，MAC 取本机 eth0）
#@family ib
#@timeout 120
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_SCRIPT
set +e
printf '__REMOTE_TIME_START_BEGIN__\n'
date -u '+%s.%N' 2>/dev/null || date -u '+%s' 2>/dev/null || true
printf '__REMOTE_TIME_START_END__\n'
printf '__HOSTNAME_BEGIN__\n'
hostname 2>/dev/null || true
printf '__HOSTNAME_END__\n'
printf '__ETH0_MAC_BEGIN__\n'
cat /sys/class/net/eth0/address 2>/dev/null || true
printf '__ETH0_MAC_END__\n'
printf '__ETH1_MAC_BEGIN__\n'
cat /sys/class/net/eth1/address 2>/dev/null || true
printf '__ETH1_MAC_END__\n'
printf '__INTERFACE_MACS_BEGIN__\n'
for mac_file in /sys/class/net/*/address; do
    [ -f "$mac_file" ] || continue
    interface=${mac_file%/address}
    interface=${interface##*/}
    mac=$(cat "$mac_file" 2>/dev/null || true)
    [ -n "$interface" ] && [ -n "$mac" ] && printf '%s=%s\n' "$interface" "$mac"
done
printf '__INTERFACE_MACS_END__\n'
printf '__BOOT_ID_BEGIN__\n'
cat /proc/sys/kernel/random/boot_id 2>/dev/null || true
printf '__BOOT_ID_END__\n'
printf '__BOOT_TIME_BEGIN__\n'
awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true
printf '__BOOT_TIME_END__\n'
log_dir=/var/lib/nvidia-ztp/logs
log_pointer="$log_dir/latest-log"
log_pointer_state=absent
latest=""
if [ -e "$log_pointer" ] || [ -L "$log_pointer" ]; then
    log_pointer_state=invalid
    if [ -f "$log_pointer" ] && [ ! -L "$log_pointer" ] &&
       [ "$(stat -c '%U:%a' -- "$log_pointer" 2>/dev/null)" = root:644 ] &&
       [ "$(wc -l < "$log_pointer" 2>/dev/null | tr -d ' ')" = 1 ] &&
       [ "$(wc -c < "$log_pointer" 2>/dev/null | tr -d ' ')" -le 256 ] 2>/dev/null; then
        IFS= read -r pointed_log < "$log_pointer" || pointed_log=""
        case "$pointed_log" in
            ztp-result.log_*) ;;
            *) pointed_log="" ;;
        esac
        case "$pointed_log" in
            *[!A-Za-z0-9._-]*) pointed_log="" ;;
        esac
        candidate="$log_dir/$pointed_log"
        if [ -n "$pointed_log" ] && [ -f "$candidate" ] && [ ! -L "$candidate" ] &&
           [ "$(stat -c '%U:%a' -- "$candidate" 2>/dev/null)" = root:644 ]; then
            latest="$candidate"
            log_pointer_state=valid
        fi
    fi
fi
printf '__ZTP_LOG_POINTER_STATE_BEGIN__\n%s\n__ZTP_LOG_POINTER_STATE_END__\n' "$log_pointer_state"
if [ "$log_pointer_state" = absent ]; then
    for candidate in $(ls -1t "$log_dir"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
if [ "$log_pointer_state" = absent ] && [ -z "$latest" ]; then
    for candidate in $(ls -1t "$HOME"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
printf '__ZTP_LOG_BEGIN__\n'
if [ -n "$latest" ]; then printf '__FILE__=%s\n' "$latest"; cat -- "$latest"; fi
printf '__ZTP_LOG_END__\n'
printf '__ZTP_LOG_MTIME_BEGIN__\n'
if [ -n "$latest" ]; then stat -c '%Y' -- "$latest" 2>/dev/null || true; fi
printf '__ZTP_LOG_MTIME_END__\n'
printf '__IFRELOAD_BEGIN__\n'
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || true
log=$(ls -1t /var/log/ifupdown2/network_config_ifupdown2_* 2>/dev/null | head -n 1)
if [ -n "$log" ]; then sudo -n tail -n 160 "$log" 2>/dev/null || tail -n 160 "$log" 2>/dev/null || true; fi
printf '__IFRELOAD_END__\n'
printf '__FAILED_YAML_BEGIN__\n'
failed=$(ls -1t "$HOME"/ztp-failed-configs/$(tr -d : </sys/class/net/eth0/address)_*.yaml 2>/dev/null | head -n 1)
if [ -z "$failed" ]; then failed="/tmp/ztp/$(tr -d : </sys/class/net/eth0/address).yaml"; fi
if [ ! -f "$failed" ]; then failed=$(ls -1t /tmp/ztp/*.yaml 2>/dev/null | head -n 1); fi
if [ -n "$failed" ]; then printf '__FILE__=%s\n' "$failed"; cat "$failed"; fi
printf '__FAILED_YAML_END__\n'

#@item  ztp-applied  manual-ztp 已应用配置
#@family ib
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_APPLIED_CONFIG_SCRIPT
#@origin ztp/manual-ztp.py:collect_applied_config
sudo -n -- /usr/local/sbin/http-manual-ztp-applied-config

#@item  ztp-state  ZTP 诊断状态
#@family ib
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
date -Is 2>/dev/null || date
uname -a
cat /run/ztp.dhcp 2>/dev/null || cat /var/run/ztp.dhcp 2>/dev/null || true
sudo -n ztp -s 2>&1 || ztp -s 2>&1 || true
stat -c '%U:%G %a %s %n' /usr/local/sbin/http-manual-ztp-* 2>/dev/null || true
ssh-keygen -lf "$HOME/.ssh/authorized_keys" 2>/dev/null || true
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 200 2>/dev/null || true

#@item  net-tables  地址、链路、路由、规则、VRF 与邻居表
#@family ib
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
ip -br address 2>&1 || true
ip -details link show 2>&1 || true
ip -4 route show table all 2>&1 || true
ip -6 route show table all 2>&1 || true
ip rule show 2>&1 || true
ip vrf show 2>&1 || true
ip neigh show 2>&1 || true

#@item  mgmt-addr  管理口地址与默认路由
#@family ib
#@origin ztp/backup/yaml-collect.py:collect_device
#@origin ztp/tools/environment_probe.py:ssh_identity
hostname -s 2>/dev/null
cat /sys/class/net/eth0/address 2>/dev/null
cat /sys/class/net/eth1/address 2>/dev/null
ip -4 addr show eth0 2>/dev/null
ip -4 addr show eth1 2>/dev/null
ip route show default 2>/dev/null
ip route show default dev eth1 2>/dev/null

#@item  startup-yaml  startup.yaml（含口令哈希）
#@family ib
#@origin ztp/backup/yaml-collect.py:IB_YAML_PATH
#@origin ztp/backup/yaml-collect.py:collect_device
sudo -n cat /etc/sonic/nvue.d/startup.yaml

#@group full-nvl  全量样本：NVLink 交换机（nvl；admin 登录）
#@item  platform  型号、system-type
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@meta  model ^[ \t]*system-type[ \t]+(\S+)
nv show platform

#@item  inventory  部件与序列号
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform inventory

#@item  firmware  固件版本
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform firmware

#@item  temperature  温度传感器
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform environment temperature

#@item  transceiver  光模块详情（输出很大）
#@family nvl
#@timeout 300
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show platform transceiver detail

#@item  image  两个分区的版本
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show system image

#@item  version  系统版本
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
#@meta  os_version ^[ \t]*product-release[ \t]+(\S+)
nv show system version

#@item  health  健康检查
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show system health

#@item  interfaces  全部端口
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv show interface

#@item  config  当前生效配置（含口令哈希）
#@family nvl
#@timeout 300
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
nv config show

#@item  time  时间与 NTP
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
timedatectl

#@item  filesystems  文件系统
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
df -PT

#@item  memory  内存
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
free -b

#@item  cpu  CPU 与进程
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
top -bn2 -d 1

#@item  uptime  运行时间
#@family nvl
#@origin ethernet/monitor/sw-info.sh:COMMON_CMDS
uptime -p

#@item  ib-device  IB 设备（ASIC）
#@family nvl
#@origin ethernet/monitor/sw-info.sh:NV_CMDS
nv show ib device

#@item  link-ports  逐口 acp* 物理口 phy-detail 与计数（只抽 up 前 4 口与非 up 前 4 口）
#@family nvl
#@timeout 300
#@origin ethernet/monitor/sw-link.sh:NVLINK
for i in $(nv show interface | awk '$1 ~ /^acp[0-9]+$/ && $2=="up"{print $1}' | head -n 4) $(nv show interface | awk '$1 ~ /^acp[0-9]+$/ && $2!="up"{print $1}' | head -n 4); do
    echo "### $i"
    nv show interface "$i" link phy-detail
    nv show interface "$i" link counters
done

#@item  ztp-readback  ZTP 读回（12-ztp-monitor 的远端脚本原文，MAC 取本机 eth0）
#@family nvl
#@timeout 120
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_SCRIPT
set +e
printf '__REMOTE_TIME_START_BEGIN__\n'
date -u '+%s.%N' 2>/dev/null || date -u '+%s' 2>/dev/null || true
printf '__REMOTE_TIME_START_END__\n'
printf '__HOSTNAME_BEGIN__\n'
hostname 2>/dev/null || true
printf '__HOSTNAME_END__\n'
printf '__ETH0_MAC_BEGIN__\n'
cat /sys/class/net/eth0/address 2>/dev/null || true
printf '__ETH0_MAC_END__\n'
printf '__ETH1_MAC_BEGIN__\n'
cat /sys/class/net/eth1/address 2>/dev/null || true
printf '__ETH1_MAC_END__\n'
printf '__INTERFACE_MACS_BEGIN__\n'
for mac_file in /sys/class/net/*/address; do
    [ -f "$mac_file" ] || continue
    interface=${mac_file%/address}
    interface=${interface##*/}
    mac=$(cat "$mac_file" 2>/dev/null || true)
    [ -n "$interface" ] && [ -n "$mac" ] && printf '%s=%s\n' "$interface" "$mac"
done
printf '__INTERFACE_MACS_END__\n'
printf '__BOOT_ID_BEGIN__\n'
cat /proc/sys/kernel/random/boot_id 2>/dev/null || true
printf '__BOOT_ID_END__\n'
printf '__BOOT_TIME_BEGIN__\n'
awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true
printf '__BOOT_TIME_END__\n'
log_dir=/var/lib/nvidia-ztp/logs
log_pointer="$log_dir/latest-log"
log_pointer_state=absent
latest=""
if [ -e "$log_pointer" ] || [ -L "$log_pointer" ]; then
    log_pointer_state=invalid
    if [ -f "$log_pointer" ] && [ ! -L "$log_pointer" ] &&
       [ "$(stat -c '%U:%a' -- "$log_pointer" 2>/dev/null)" = root:644 ] &&
       [ "$(wc -l < "$log_pointer" 2>/dev/null | tr -d ' ')" = 1 ] &&
       [ "$(wc -c < "$log_pointer" 2>/dev/null | tr -d ' ')" -le 256 ] 2>/dev/null; then
        IFS= read -r pointed_log < "$log_pointer" || pointed_log=""
        case "$pointed_log" in
            ztp-result.log_*) ;;
            *) pointed_log="" ;;
        esac
        case "$pointed_log" in
            *[!A-Za-z0-9._-]*) pointed_log="" ;;
        esac
        candidate="$log_dir/$pointed_log"
        if [ -n "$pointed_log" ] && [ -f "$candidate" ] && [ ! -L "$candidate" ] &&
           [ "$(stat -c '%U:%a' -- "$candidate" 2>/dev/null)" = root:644 ]; then
            latest="$candidate"
            log_pointer_state=valid
        fi
    fi
fi
printf '__ZTP_LOG_POINTER_STATE_BEGIN__\n%s\n__ZTP_LOG_POINTER_STATE_END__\n' "$log_pointer_state"
if [ "$log_pointer_state" = absent ]; then
    for candidate in $(ls -1t "$log_dir"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
if [ "$log_pointer_state" = absent ] && [ -z "$latest" ]; then
    for candidate in $(ls -1t "$HOME"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
printf '__ZTP_LOG_BEGIN__\n'
if [ -n "$latest" ]; then printf '__FILE__=%s\n' "$latest"; cat -- "$latest"; fi
printf '__ZTP_LOG_END__\n'
printf '__ZTP_LOG_MTIME_BEGIN__\n'
if [ -n "$latest" ]; then stat -c '%Y' -- "$latest" 2>/dev/null || true; fi
printf '__ZTP_LOG_MTIME_END__\n'
printf '__IFRELOAD_BEGIN__\n'
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || true
log=$(ls -1t /var/log/ifupdown2/network_config_ifupdown2_* 2>/dev/null | head -n 1)
if [ -n "$log" ]; then sudo -n tail -n 160 "$log" 2>/dev/null || tail -n 160 "$log" 2>/dev/null || true; fi
printf '__IFRELOAD_END__\n'
printf '__FAILED_YAML_BEGIN__\n'
failed=$(ls -1t "$HOME"/ztp-failed-configs/$(tr -d : </sys/class/net/eth0/address)_*.yaml 2>/dev/null | head -n 1)
if [ -z "$failed" ]; then failed="/tmp/ztp/$(tr -d : </sys/class/net/eth0/address).yaml"; fi
if [ ! -f "$failed" ]; then failed=$(ls -1t /tmp/ztp/*.yaml 2>/dev/null | head -n 1); fi
if [ -n "$failed" ]; then printf '__FILE__=%s\n' "$failed"; cat "$failed"; fi
printf '__FAILED_YAML_END__\n'

#@item  ztp-applied  manual-ztp 已应用配置
#@family nvl
#@origin DAY0-Prepare/12-ztp-monitor.py:REMOTE_APPLIED_CONFIG_SCRIPT
#@origin ztp/manual-ztp.py:collect_applied_config
sudo -n -- /usr/local/sbin/http-manual-ztp-applied-config

#@item  ztp-state  ZTP 诊断状态
#@family nvl
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
date -Is 2>/dev/null || date
uname -a
cat /run/ztp.dhcp 2>/dev/null || cat /var/run/ztp.dhcp 2>/dev/null || true
sudo -n ztp -s 2>&1 || ztp -s 2>&1 || true
stat -c '%U:%G %a %s %n' /usr/local/sbin/http-manual-ztp-* 2>/dev/null || true
ssh-keygen -lf "$HOME/.ssh/authorized_keys" 2>/dev/null || true
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 200 2>/dev/null || true

#@item  net-tables  地址、链路、路由、规则、VRF 与邻居表
#@family nvl
#@origin tools/collect-ztp-diagnostics.py:REMOTE_PROBE
ip -br address 2>&1 || true
ip -details link show 2>&1 || true
ip -4 route show table all 2>&1 || true
ip -6 route show table all 2>&1 || true
ip rule show 2>&1 || true
ip vrf show 2>&1 || true
ip neigh show 2>&1 || true

#@item  mgmt-addr  管理口地址与默认路由
#@family nvl
#@origin ztp/backup/yaml-collect.py:collect_device
#@origin ztp/tools/environment_probe.py:ssh_identity
hostname -s 2>/dev/null
cat /sys/class/net/eth0/address 2>/dev/null
cat /sys/class/net/eth1/address 2>/dev/null
ip -4 addr show eth0 2>/dev/null
ip -4 addr show eth1 2>/dev/null
ip route show default 2>/dev/null
ip route show default dev eth1 2>/dev/null

#@item  startup-yaml  startup.yaml（含口令哈希）
#@family nvl
#@origin ztp/backup/yaml-collect.py:NVL_YAML_PATH
#@origin ztp/backup/yaml-collect.py:collect_device
sudo -n cat /etc/sonic/nvue.d/startup.yaml

#@item  leakage  液冷漏液传感器状态
#@family nvl
#@origin ethernet/monitor/sw-info.sh:NV_CMDS
nv show platform environment leakage

#@item  cluster-apps  NMX 集群与应用运行状态
#@family nvl
#@origin ethernet/monitor/sw-info.sh:NV_CMDS
nv show cluster
nv show cluster apps running

#@group full-ufm  全量样本：UFM（server_ufm；root 登录；每条命令 timeout 60，与 ufm-info.sh 一致）
# 每项的 #@timeout 取项内各 timeout 之和加 10 秒（循环按至多 10 块 HCA、10 个 DNS 服务器估，推断），
# 外层逐条超时不早于项内的 timeout；net-facts、netplan 是生产脚本原文，项内不另加 timeout 60，由外层 60 秒覆盖。
#@item  hostname  主机名
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 hostname

#@item  dmi  序列号、厂商、BIOS 版本
#@type  server_ufm
#@timeout 200
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 dmidecode -s system-serial-number
timeout 60 dmidecode -s system-manufacturer
timeout 60 dmidecode -s bios-version

#@item  product  型号
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
#@meta  model \A[ \t]*(\S[^\n]*?)[ \t]*$
timeout 60 dmidecode -s system-product-name

#@item  release  UFM 版本
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:upgrade_probe_script
#@meta  os_version ^UFM_APPLIANCE=(\S+)
timeout 60 cat /etc/ufm-release

#@item  os  系统版本与内核
#@type  server_ufm
#@timeout 130
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 cat /etc/os-release
timeout 60 uname -r

#@item  disks  磁盘
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 lsblk -d -o NAME,MODEL,SERIAL,REV,SIZE,TYPE

#@item  ibstat  HCA 端口状态
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 ibstat

#@item  mst  MST 设备（不执行 mst start）
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:MST_CMDS
timeout 60 mst status -v

#@item  hca-temp  每个 mlx5 HCA 的温度（没有 /dev/mst 时报 mopen，也是一种样例）
#@type  server_ufm
#@timeout 610
#@origin infiniband/monitor/ufm-info.sh:HCA_TEMP_CMDS
#@origin infiniband/monitor/ufm-info.sh:IB_SYSFS
IB_SYSFS="${UFM_INFO_IB_SYSFS:-/sys/class/infiniband}"
for device in "$IB_SYSFS"/mlx5_*; do
    [[ -e "$device" ]] || continue
    name=${device##*/}
    [[ "$name" =~ ^mlx5_[0-9]+$ ]] || continue
    echo "### $name"
    timeout 60 mget_temp -d ${name}
done

#@item  bmc-sdr  BMC 传感器（温度、电源、风扇）
#@type  server_ufm
#@timeout 200
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 ipmitool sdr type Temperature
timeout 60 ipmitool sdr type 'Power Supply'
timeout 60 ipmitool sdr type Fan

#@item  resources  CPU、文件系统、内存、时间、运行时间
#@type  server_ufm
#@timeout 310
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 top -bn2 -d 1
timeout 60 df -PT
timeout 60 free -b
timeout 60 timedatectl
timeout 60 uptime -p

#@item  links  接口与地址
#@type  server_ufm
#@timeout 130
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
#@origin ethernet/monitor/cron.sh:ufm_vip_holder
timeout 60 ip -br link
timeout 60 ip -br addr

#@item  services  UFM 服务
#@type  server_ufm
#@timeout 130
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
timeout 60 systemctl is-active ufm-enterprise
timeout 60 systemctl list-units 'ufm*' --no-pager

#@item  ha-status  HA 状态（主备两台都取）
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:ha_status_script
timeout 60 ufm_ha_cluster status

#@item  ha-sanity  HA sanity
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-info.sh:CMD_LIST
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:HA_SANITY_SCRIPT
timeout 60 ufm_enterprise_sanity.sh

#@item  drbd  DRBD 状态
#@type  server_ufm
#@timeout 70
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:DRBD_STATUS_SCRIPT
timeout 60 drbdadm status

#@item  container  ufm 容器
#@type  server_ufm
#@timeout 70
#@origin infiniband/monitor/ufm-ibdiagnet.sh:CONTAINER
#@origin infiniband/monitor/ufm-ibdiagnet.sh:listed
timeout 60 docker ps -a --filter 'name=^/ufm$' --format '{{.Names}}'

#@item  iblinkinfo  全网 iblinkinfo（只走固定路径，输出上限 64 MiB）
#@type  server_ufm
#@timeout 370
#@origin infiniband/monitor/ufm-ibdiagnet.sh:IBLINKINFO
#@origin infiniband/monitor/ufm-ibdiagnet.sh:listed
if [ -n "$(timeout 60 docker ps -a --filter 'name=^/ufm$' --format '{{.Names}}')" ]; then
    timeout 300 docker exec ufm /opt/ufm/opensm/sbin/iblinkinfo | head -c 67108864
else
    timeout 300 /opt/ufm/opensm/sbin/iblinkinfo | head -c 67108864
fi

#@item  identity  管理口地址与默认路由
#@type  server_ufm
#@timeout 130
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:identity_command
timeout 60 ip -4 -o addr show dev eth0
timeout 60 ip route show default

#@item  net-facts  eth0、eth1 的状态、MAC、地址与默认路由
#@type  server_ufm
#@origin infra/ubuntu24_host.py:network_facts_script
set -u
for d in eth0 eth1; do
  printf 'dev=%s oper=%s mac=%s addrs=%s\n' "$d" "$(cat /sys/class/net/$d/operstate 2>/dev/null)" "$(cat /sys/class/net/$d/address 2>/dev/null)" "$(ip -4 -o addr show dev $d 2>/dev/null | awk '{print $4}' | tr '\n' ',')"
done
printf 'default=%s\n' "$(ip route show default 2>/dev/null | head -n 1)"

#@item  netplan  netplan 文件（base64，可能含口令）
#@type  server_ufm
#@origin infra/ubuntu24_host.py:NETPLAN_READ_SCRIPT
set -eu
for f in /etc/netplan/*.yaml; do
  [ -e "$f" ] || continue
  printf '__NETPLAN_FILE__ %s\n' "$(basename "$f")"
  base64 < "$f" | tr -d '\n'
  printf '\n'
done

#@item  ipmi-lan  BMC LAN、通道与用户列表（通道 1）
#@type  server_ufm
#@timeout 200
#@origin infra/ubuntu24_host.py:ipmi_lan_read_script
#@origin infra/ubuntu24_host.py:ipmi_channel_access_script
#@origin infra/ubuntu24_host.py:ipmi_user_list_script
timeout 60 ipmitool lan print 1
timeout 60 ipmitool channel info 1
timeout 60 ipmitool user list 1

#@item  upgrade-state  在跑的 ufm-os-upgrade 单元
#@type  server_ufm
#@timeout 70
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:UPGRADE_UNITS
timeout 60 systemctl list-units --state=active --no-legend --plain 'ufm-os-upgrade-*'

#@item  dns-ntp  NTP 同步、时区、DNS 与 NTP 配置、逐个 DNS 服务器 dig
#@type  server_ufm
#@timeout 280
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:dns_ntp_diagnosis_script
#@origin infra/check_infra.py:remote_probe_script
timeout 60 timedatectl timesync-status
timeout 60 timedatectl show -p Timezone --value
timeout 60 cat /etc/systemd/resolved.conf
timeout 60 cat /etc/systemd/timesyncd.conf
for s in $(awk -F= '/^[[:space:]]*DNS[[:space:]]*=/{print $2}' /etc/systemd/resolved.conf); do
    echo "### $s"
    timeout 3 dig @"$s" . +time=2 +tries=1 +short
done

#@item  ibswitches  ibswitches
#@type  server_ufm
#@timeout 70
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:post_read_script
timeout 60 docker exec ufm /opt/ufm/opensm/sbin/ibswitches

#@item  license  UFM license
#@type  server_ufm
#@timeout 70
#@origin infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py:post_read_script
timeout 60 docker exec ufm ufmlicense

#@group full-server  全量样本：管理服务器（server、server_mgmt；默认 root，可用 --user 改为操作员）
#@item  infra-status  infra-status
#@type  server,server_mgmt
#@origin infra/check_infra.py:remote_probe_script
base="${INFRA_BASE:-$HOME/http-infra}"
cat "$base/infra-status"

#@item  os  系统版本与主机名
#@type  server,server_mgmt
#@origin infra/check_infra.py:remote_probe_script
#@meta  os_version ^VERSION_ID="?([^"\n]+)
cat /etc/os-release
hostname -f

#@item  services  服务状态
#@type  server,server_mgmt
#@origin infra/check_infra.py:remote_probe_script
for service in systemd-resolved systemd-timesyncd lldpd apache2 isc-dhcp-server; do
  printf '%s=' "$service"
  systemctl is-active "$service"
done

#@item  dns-ntp-tz  DNS、NTP 配置与时区
#@type  server,server_mgmt
#@origin infra/check_infra.py:remote_probe_script
sudo -n cat /etc/systemd/resolved.conf
sudo -n cat /etc/systemd/timesyncd.conf
timedatectl show -p Timezone --value
cat /etc/timezone

#@item  run-info  infra 运行信息与已装包
#@type  server,server_mgmt
#@origin infra/check_infra.py:remote_probe_script
sudo -n cat /var/lib/http-infra/run-info
sudo -n cat /var/lib/http-infra/installed-packages

#@item  infra-logs  infra 目录与日志
#@type  server,server_mgmt
#@origin infra/check_infra.py:remote_probe_script
base="${INFRA_BASE:-$HOME/http-infra}"
ls -l "$base" "$base/logs"

#@item  time  时间与 NTP
#@type  server,server_mgmt
#@origin none 没有生产采集点，覆盖 NTP 状态
timedatectl

#@item  filesystems  文件系统
#@type  server,server_mgmt
#@origin none 没有生产采集点
df -PT

#@item  memory  内存
#@type  server,server_mgmt
#@origin none 没有生产采集点
free -b

#@item  uptime  运行时间
#@type  server,server_mgmt
#@origin none 没有生产采集点
uptime -p

#@item  addresses  接口地址
#@type  server,server_mgmt
#@origin none 没有生产采集点，覆盖 DNS、NTP 所在网络
ip -br addr

#@item  failed-units  失败的 systemd 单元
#@type  server,server_mgmt
#@origin none 没有生产采集点
systemctl --failed --no-pager

#@item  product  型号
#@type  server,server_mgmt
#@origin none 没有生产采集点，取型号写进 meta
#@meta  model \A[ \t]*(\S[^\n]*?)[ \t]*$
sudo -n dmidecode -s system-product-name
